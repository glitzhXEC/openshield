package Network::Shield::PlayGuard::OOB;

# Pure-Perl replacement for the old oob.py helper.
#
# Reproduces the two Eternal Origin out-of-band channels:
#   1. Assist HTTP POST /userconfig/load (AID, WorldName)
#   2. Monitor WebSocket GET /ws?user=<account>
#
# The monitor channel is driven from PlayGuard::tick() so it never blocks the
# OpenKore main loop: the handshake and HTTP posts use short socket timeouts,
# then the socket is switched to non-blocking and frames are pumped in tick().
#
# On the GM "screencap" command we answer with a black PNG encrypted exactly
# like PlayGuard's moniter.enc: AES-256-GCM, blob = nonce(12) || tag(16) || ct,
# uploaded as multipart/form-data to POST /screenshot.

use strict;
use warnings;
use IO::Socket::INET;
use Time::HiRes qw(time);
use Digest::SHA qw(sha256);
use FindBin qw($RealBin);
require Network::Shield::PlayGuard::AESGCM;

# Avoid non-bundled helper modules in the compiled start.exe: use the
# built-in select() and a tiny base64 encoder instead of IO::Select /
# MIME::Base64, and treat undef reads as "try again next tick" instead of
# importing Errno constants.
sub _can_read {
    my ($sock, $timeout) = @_;
    my $rin = '';
    vec($rin, fileno($sock), 1) = 1;
    my $rout = $rin;
    return select($rout, undef, undef, $timeout) > 0;
}

sub _b64 {
    my $data = shift;
    my $chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    my $out = '';
    while (length($data) >= 3) {
        my ($a, $b, $c) = unpack('C3', substr($data, 0, 3, ''));
        $out .= substr($chars, $a >> 2, 1)
            . substr($chars, (($a & 3) << 4) | ($b >> 4), 1)
            . substr($chars, (($b & 15) << 2) | ($c >> 6), 1)
            . substr($chars, $c & 63, 1);
    }
    if (length($data) == 1) {
        my $a = ord($data);
        $out .= substr($chars, $a >> 2, 1)
            . substr($chars, ($a & 3) << 4, 1) . '==';
    } elsif (length($data) == 2) {
        my ($a, $b) = unpack('C2', $data);
        $out .= substr($chars, $a >> 2, 1)
            . substr($chars, (($a & 3) << 4) | ($b >> 4), 1)
            . substr($chars, ($b & 15) << 2, 1) . '=';
    }
    return $out;
}

my $MONITOR_KEY = pack('H*',
    '2def63a892f3e85eb670fbc3c0c024ac2f0bb79ea74e8cdba09a2a52f8db62bf');
my $BOUNDARY = '----PlayGuardMoniterBoundary7MA4YWxkTrZu0gW';

sub new {
    my ($class, %args) = @_;
    my $self = bless {
        user         => defined($args{user}) ? $args{user} : '',
        aid          => int($args{aid} || 0),
        world        => defined($args{world}) ? $args{world} : 'Eternal Origin Era',
        monitor_host => $args{monitor_host} || '168.222.60.37',
        monitor_port => int($args{monitor_port} || 8080),
        assist_host  => $args{assist_host} || '168.222.60.40',
        assist_port  => int($args{assist_port} || 3000),
        log          => $args{log},
        quiet        => $args{quiet} ? 1 : 0,

        monitor_sock    => undef,
        monitor_buf     => '',
        monitor_state   => 'idle',
        monitor_retry   => 0,
        monitor_started => 0,
        last_ping       => 0,
        last_log        => 0,
        assist_started  => 0,
        png             => _load_png(),
    }, $class;
    $self->_log('oob: start user_len=' . length($self->{user})
        . ' aid=' . $self->{aid} . ' world=' . $self->{world});
    return $self;
}

sub _load_png {
    my @candidates = (
        "$RealBin/src/Network/Shield/PlayGuard/black720p.png",
        "$RealBin/Network/Shield/PlayGuard/black720p.png",
        "$RealBin/PlayGuard/black720p.png",
        "$RealBin/black720p.png",
        'src/Network/Shield/PlayGuard/black720p.png',
        'Network/Shield/PlayGuard/black720p.png',
    );
    for my $path (@candidates) {
        next unless -f $path;
        open my $fh, '<:raw', $path or next;
        local $/;
        my $data = <$fh>;
        close $fh;
        return $data if defined($data) && $data =~ /^\x89PNG/;
    }
    return '';
}

sub _log {
    my ($self, $msg) = @_;
    my $line = localtime() . ' ' . $msg;
    if ($self->{log}) {
        if (open my $fh, '>>', $self->{log}) {
            print $fh $line, "\n";
            close $fh;
        }
    }
    warn "PlayGuard OOB: $msg\n" unless $self->{quiet};
}

sub _nonce {
    my $seed = join('|', $$, time(), rand(), int(rand(0x7FFFFFFF)),
        scalar(localtime()), {});
    return substr(sha256($seed . pack('V', int(rand(0xFFFFFFFF)))), 0, 12);
}

# --------------------------------------------------------------- HTTP client
sub _read_response {
    my ($sock, $timeout, $limit) = @_;
    my $deadline = time() + ($timeout || 2);
    my $resp = '';
    $limit ||= 4096;
    while (time() < $deadline && length($resp) < $limit) {
        last unless _can_read($sock, 0.2);
        my $n = sysread($sock, my $tmp, 4096);
        last unless defined($n) && $n > 0;
        $resp .= $tmp;
        last if $resp =~ /\r\n\r\n/ && length($resp) >= 32;
    }
    return $resp;
}

sub _http_post {
    my ($self, $host, $port, $path, $content_type, $body, $timeout) = @_;
    $timeout ||= 3;
    my $sock = IO::Socket::INET->new(
        PeerAddr => $host,
        PeerPort => $port,
        Proto    => 'tcp',
        Timeout  => $timeout,
    );
    return (0, 'connect failed: ' . ($@ || $!)) unless $sock;
    my $req = "POST $path HTTP/1.1\r\n"
        . "Host: $host:$port\r\n"
        . "Accept: */*\r\n"
        . "Connection: close\r\n"
        . 'Content-Length: ' . length($body) . "\r\n"
        . "Content-Type: $content_type\r\n"
        . "\r\n"
        . $body;
    my $off = 0;
    my $len = length($req);
    my $deadline = time() + $timeout;
    while ($off < $len && time() < $deadline) {
        my $n = syswrite($sock, $req, $len - $off, $off);
        last unless defined($n) && $n > 0;
        $off += $n;
    }
    my $resp = _read_response($sock, $timeout, 2048);
    close $sock;
    my $status = ($resp =~ m{^HTTP/\S+\s+([^\r\n]+)}) ? $1 : '(no response)';
    return ($off == $len, $status);
}

sub start_assist {
    my ($self) = @_;
    return 1 if $self->{assist_started};
    $self->{assist_started} = 1;
    if (!$self->{aid}) {
        $self->_log('assist: skipped (no AID)');
        return 1;
    }
    my $body = '--' . $BOUNDARY . "\r\n"
        . 'Content-Disposition: form-data; name="AID"' . "\r\n\r\n"
        . $self->{aid} . "\r\n"
        . '--' . $BOUNDARY . "\r\n"
        . 'Content-Disposition: form-data; name="WorldName"' . "\r\n\r\n"
        . $self->{world} . "\r\n"
        . '--' . $BOUNDARY . "--\r\n";
    my ($ok, $status) = $self->_http_post(
        $self->{assist_host}, $self->{assist_port},
        '/userconfig/load',
        "multipart/form-data; boundary=$BOUNDARY",
        $body, 2);
    $self->_log('assist: POST /userconfig/load -> ' . $status);
    return $ok;
}

# ---------------------------------------------------------- websocket client
sub _ws_frame {
    my ($opcode, $payload) = @_;
    $payload = '' unless defined $payload;
    my $mask = _nonce() . "\0\0\0\0";
    $mask = substr($mask, 0, 4);
    my $n = length($payload);
    my $head;
    if ($n < 126) {
        $head = pack('CC', 0x80 | $opcode, 0x80 | $n);
    } elsif ($n < 65536) {
        $head = pack('CCn', 0x80 | $opcode, 0x80 | 126, $n);
    } else {
        $head = pack('CCNN', 0x80 | $opcode, 0x80 | 127, 0, $n);
    }
    my $masked = $payload ^ ($mask x (int(($n + 3) / 4) + 1));
    return $head . $mask . substr($masked, 0, $n);
}

sub _send_all {
    my ($sock, $data) = @_;
    my $off = 0;
    my $len = length($data);
    while ($off < $len) {
        my $n = syswrite($sock, $data, $len - $off, $off);
        return 0 unless defined($n) && $n > 0;
        $off += $n;
    }
    return 1;
}

sub start_monitor {
    my ($self) = @_;
    return 1 if $self->{monitor_state} eq 'open';
    $self->{monitor_started} = 1;
    $self->{monitor_state} = 'connecting';

    my $host = $self->{monitor_host};
    my $port = $self->{monitor_port};
    my $sock = IO::Socket::INET->new(
        PeerAddr => $host,
        PeerPort => $port,
        Proto    => 'tcp',
        Timeout  => 2,
    );
    if (!$sock) {
        $self->_log("monitor: connect failed: " . ($@ || $!));
        $self->{monitor_state} = 'retry';
        $self->{monitor_retry} = time() + 30;
        return 0;
    }

    my $key = _b64(substr(sha256(_nonce() . $$ . time()), 0, 16));
    my $path = '/ws?user=' . _urlencode($self->{user});
    my $req = "GET $path HTTP/1.1\r\n"
        . "Host: $host:$port\r\n"
        . "Upgrade: websocket\r\n"
        . "Connection: Upgrade\r\n"
        . "Sec-WebSocket-Key: $key\r\n"
        . "Sec-WebSocket-Version: 13\r\n"
        . "\r\n";
    if (!_send_all($sock, $req)) {
        $self->_log('monitor: handshake send failed');
        close $sock;
        $self->{monitor_state} = 'retry';
        $self->{monitor_retry} = time() + 30;
        return 0;
    }

    my $deadline = time() + 5;
    my $buf = '';
    while (time() < $deadline && index($buf, "\r\n\r\n") < 0) {
        last unless _can_read($sock, 0.2);
        my $n = sysread($sock, my $tmp, 4096);
        last unless defined($n) && $n > 0;
        $buf .= $tmp;
    }
    my ($head, $rest) = split(/\r\n\r\n/, $buf, 2);
    $rest = '' unless defined $rest;
    my ($first) = split(/\r\n/, defined($head) ? $head : '', 1);
    if (!defined($first) || $first !~ m{^HTTP/\S+\s+101\b}) {
        $self->_log('monitor: handshake failed: '
            . (defined($first) ? $first : '(closed)'));
        close $sock;
        $self->{monitor_state} = 'retry';
        $self->{monitor_retry} = time() + 30;
        return 0;
    }

    $sock->blocking(0);
    $self->{monitor_sock} = $sock;
    $self->{monitor_buf} = $rest;
    $self->{monitor_state} = 'open';
    $self->{last_ping} = time();
    $self->_log("monitor: connected to $host:$port (idle keepalive)");
    return 1;
}

sub _urlencode {
    my $s = shift;
    $s = '' unless defined $s;
    $s =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X', ord($1))/ge;
    return $s;
}

sub _close_monitor {
    my ($self, $why) = @_;
    if ($self->{monitor_sock}) {
        close $self->{monitor_sock};
        $self->{monitor_sock} = undef;
    }
    if ($self->{monitor_state} eq 'open') {
        $self->_log('monitor: closed' . (defined($why) ? " ($why)" : ''));
    }
    $self->{monitor_buf} = '';
    if (defined($why) && $why eq 'shutdown') {
        $self->{monitor_state} = 'closed';
    } else {
        # The official client keeps the monitor socket for the whole map
        # session; reconnect if the server drops it.
        $self->{monitor_state} = 'retry';
        $self->{monitor_retry} = time() + 30;
    }
}

sub send_screenshot {
    my ($self, $flag) = @_;
    if (!$self->{png}) {
        $self->_log('screencap: black PNG asset missing');
        return 0;
    }
    $self->{screencap_count}++;
    my $blob = Network::Shield::PlayGuard::AESGCM::encrypt_moniter(
        $MONITOR_KEY, $self->{png}, _nonce());
    if (defined($blob) && ref($blob) eq 'ARRAY') {
        $blob = join('', @$blob);
    }
    if (!defined($blob) || !length($blob)) {
        $self->_log('screencap: encryption failed');
        return 0;
    }

    my $body = '--' . $BOUNDARY . "\r\n"
        . 'Content-Disposition: form-data; name="username"' . "\r\n\r\n"
        . $self->{user} . "\r\n"
        . '--' . $BOUNDARY . "\r\n"
        . 'Content-Disposition: form-data; name="flag"' . "\r\n\r\n"
        . int($flag || 0) . "\r\n"
        . '--' . $BOUNDARY . "\r\n"
        . 'Content-Disposition: form-data; name="image"; filename="moniter.enc"'
        . "\r\n"
        . 'Content-Type: application/octet-stream' . "\r\n\r\n"
        . $blob . "\r\n"
        . '--' . $BOUNDARY . "--\r\n";

    my ($ok, $status) = $self->_http_post(
        $self->{monitor_host}, $self->{monitor_port},
        '/screenshot',
        "multipart/form-data; boundary=$BOUNDARY",
        $body, 5);
    $self->_log('screencap: POST /screenshot -> ' . $status
        . ' (flag=' . int($flag || 0) . ' enc=' . length($blob) . ')');
    return $ok;
}

sub _handle_frame {
    my ($self, $opcode, $payload) = @_;
    if ($opcode == 0x9) {                      # ping
        _send_all($self->{monitor_sock}, _ws_frame(0xA, $payload));
        return;
    }
    if ($opcode == 0xA) {                      # pong
        return;
    }
    if ($opcode == 0x8) {                      # close
        $self->_close_monitor('close frame');
        return;
    }
    return unless $opcode == 0x1 || $opcode == 0x2;

    my $text = $payload;
    if ($text =~ /screencap/i) {
        my $flag = ($text =~ /"flag"\s*:\s*(\d+)/) ? $1 : 0;
        $self->_log('screencap: command received (flag=' . $flag . ')');
        $self->send_screenshot($flag);
        return;
    }
    if (length($text) > 200) {
        $text = substr($text, 0, 200) . '...';
    }
    $text =~ s/[^\x20-\x7E]/?/g;
    $self->_log('monitor: frame op=' . $opcode
        . ' len=' . length($payload) . ' text=' . $text);
}

sub _pump_monitor {
    my ($self) = @_;
    return unless $self->{monitor_sock};

    my $now = time();
    if ($now - $self->{last_ping} >= 30) {
        _send_all($self->{monitor_sock}, _ws_frame(0x9, 'eo'));
        $self->{last_ping} = $now;
    }

    while (1) {
        last unless _can_read($self->{monitor_sock}, 0);
        my $n = sysread($self->{monitor_sock}, my $tmp, 65536);
        last unless defined($n);
        if ($n == 0) {
            $self->_close_monitor('closed by server');
            return;
        }
        $self->{monitor_buf} .= $tmp;
    }

    my $buf = \$self->{monitor_buf};
    while (length($$buf) >= 2) {
        my ($b1, $b2) = unpack('CC', substr($$buf, 0, 2));
        my $opcode = $b1 & 0x0F;
        my $masked = $b2 & 0x80;
        my $n = $b2 & 0x7F;
        my $off = 2;
        if ($n == 126) {
            last if length($$buf) < 4;
            $n = unpack('n', substr($$buf, 2, 2));
            $off = 4;
        } elsif ($n == 127) {
            last if length($$buf) < 10;
            my ($hi, $lo) = unpack('NN', substr($$buf, 2, 8));
            $n = $lo;   # frames this small never use the high word
            $off = 10;
        }
        my $mask = '';
        if ($masked) {
            last if length($$buf) < $off + 4;
            $mask = substr($$buf, $off, 4);
            $off += 4;
        }
        last if length($$buf) < $off + $n;
        my $payload = substr($$buf, $off, $n);
        substr($$buf, 0, $off + $n, '');
        if ($masked) {
            $payload = $payload ^ ($mask x (int(($n + 3) / 4) + 1));
            $payload = substr($payload, 0, $n);
        }
        $self->_handle_frame($opcode, $payload);
        last unless $self->{monitor_sock};
    }
}

sub tick {
    my ($self) = @_;
    if (!$self->{monitor_started}) {
        return 1;
    }
    if ($self->{monitor_state} eq 'retry') {
        if (time() >= $self->{monitor_retry}) {
            $self->start_monitor();
        }
        return 1;
    }
    if ($self->{monitor_state} eq 'open') {
        $self->_pump_monitor();
    }
    return 1;
}

sub stop {
    my ($self) = @_;
    $self->_close_monitor('shutdown');
    $self->{monitor_started} = 0;
    $self->{monitor_state} = 'idle';
    $self->{monitor_retry} = 0;
    return 1;
}

1;
