package Network::Shield::PlayGuard;

# Eternal Origin — PlayGuard 0x556x side-channel provider.
#
# RO game packets are plaintext; PlayGuard frames are injected in-band.
# Ported from the live-tested eoPlayGuard plugin (wiki: servers/eternal-origin).
#
# Config keys (tables/servers.txt):
#   shield playguard
#   shield_identity     64-char PlayGuard identity (constant per build)
#   shield_grf_a        Patch-specific 0x5567 hash A
#   shield_block1       SHA256(PlayGuard.dll).upper() (64 hex)
#   shield_hwid         optional 64 uppercase hex; generated if omitted
#   shield_session_id_source random|account|char|0x...
#   shield_oob_enabled  0|1 (OOB helper is not implemented here yet)

use strict;
use base qw(Network::Shield::Provider);
use FindBin;
use lib "$FindBin::RealBin/PlayGuard/lib";
use Digest::SHA qw(sha256_hex hmac_sha256_hex);
use Time::HiRes qw(time);

sub _u32_id {
    my $v = shift;
    return 0 unless defined $v;
    return unpack('V', $v) if length($v) == 4;
    return ($v =~ /^\d+$/) ? int($v) : 0;
}

sub _tick {
    return int(time() * 1000) & 0xFFFFFFFF;
}

sub new {
    my ($class, $master, $net) = @_;
    my $self = $class->SUPER::new($master, $net);

    $self->{identity} = $master->{shield_identity} || '';
    $self->{grf_a} = lc($master->{shield_grf_a} || '');
    $self->{block1} = uc($master->{shield_block1} || '');
    $self->{hwid} = uc($master->{shield_hwid} || '');

    if (!$self->{hwid}) {
        my $seed = 'OpenShield|EO|' . ($main::config{username} || 'anonymous')
            . '|' . ($master->{name} || 'Eternal Origin');
        $self->{hwid} = uc(sha256_hex($seed));
    }

    $self->{session_id_source} = $master->{shield_session_id_source} || 'random';
    $self->{session_id} = $master->{shield_session_id};
    $self->{profile_ram_mb} = $master->{shield_profile_ram_mb} || 16384;
    $self->{profile_cpus} = $master->{shield_profile_cpus} || 12;
    $self->{profile_free_mb} = $master->{shield_profile_free_mb} || 512000;
    $self->{profile_cpu} = $master->{shield_profile_cpu} || 'AMD Ryzen 5 5600X';
    $self->{profile_disk} = $master->{shield_profile_disk} || 'SATA';
    $self->{profile_drive} = $master->{shield_profile_drive} || 'C';
    $self->{oob_enabled} = $master->{shield_oob_enabled} || 0;

    $self->{map_login_sent} = 0;
    $self->{sent_5561} = 0;
    return $self;
}

sub connect {
    my ($self, $host, $port, $role) = @_;
    $self->{role} = $role || '';

    # The tokenizer must split the custom frames even when recvpackets_eo
    # does not list them.
    $main::rpackets{'5564'} = { length => 16 };
    $main::rpackets{'5560'} = { length => 209 };
    $main::rpackets{'5561'} = { length => 144 };
    $main::rpackets{'5568'} = { length => 196 };
    $main::rpackets{'5562'} = { length => 12 };
    # Rune/EO map gate ack (12 B, u16 length at +2).
    $main::rpackets{'5395'} = { length => 12 };
    $main::rpackets{'0BF6'} ||= { length => -1 };

    # The map phase sends a 34 B 0x0283 wrapper: account id, a 12 B 0x5395
    # ack and the 12 B 0x5562 key at +0x12. Forcing 6 B splits the wrapper
    # into fake standalone packets and leaves 4 bytes of padding in the
    # stream. Keep 6 B only on login/char.
    my $len0283 = ($role eq 'map')
        ? $self->config('shield_0283_len', 34) : 6;
    $main::rpackets{'0283'} = { length => $len0283 };

    $self->{map_login_sent} = 0;
    $self->{sent_5561} = 0;

    my $id_ok = length($self->{identity}) == 64;
    my $grf_ok = $self->{grf_a} =~ /^[0-9a-f]{64}$/;
    my $hwid_ok = $self->{hwid} =~ /^[0-9A-F]{64}$/;
    my $b1_ok = $self->{block1} =~ /^[0-9A-F]{64}$/;
    if (!$id_ok || !$grf_ok || !$hwid_ok || !$b1_ok) {
        my $msg = "incomplete config (identity=$id_ok grf_a=$grf_ok "
            . "hwid=$hwid_ok block1=$b1_ok)";
        warn "Network::Shield::PlayGuard: $msg\n";
        return 0;
    }
    return 1;
}

sub on_send {
    my ($self, $msg_ref) = @_;
    my $msg = $$msg_ref;
    return 1 unless defined($msg) && length($msg) >= 2;
    if (unpack('v', substr($msg, 0, 2)) == 0x0436) {
        $self->{map_login_sent} = 1;
        $self->{sent_5561} = 0;
        # If the map key arrived before 0x0436, answer it now.
        if (defined($self->{a2}) && !$self->{sent_5561}) {
            $self->send_map_frames();
            $self->{sent_5561} = 1;
        }
    }
    return 1;
}

sub on_recv {
    my ($self, $msg_ref) = @_;
    my $buf = $$msg_ref;
    return 1 unless defined($buf) && length($buf) >= 4;

    my $off = 0;
    while ($off + 4 <= length($buf)) {
        my $op = unpack('v', substr($buf, $off, 2));
        my $key = sprintf('%04X', $op);
        my $entry = $main::rpackets{$key};
        my $len = $entry ? $entry->{length} : -2;
        if (!defined($len) || $len == -1) {
            $len = unpack('v', substr($buf, $off + 2, 2));
        }
        last if $len < 4 || $off + $len > length($buf);
        my $pkt = substr($buf, $off, $len);

        if ($op == 0x5564) {
            $self->handle_5564($pkt);
        } elsif ($op == 0x0283 && $self->{role} eq 'map') {
            $self->handle_0283($pkt);
        } elsif ($op == 0x5562 && $self->{role} eq 'map') {
            $self->handle_5562($pkt);
        }
        $off += $len;
    }
    return 1;
}

sub handle_5564 {
    my ($self, $msg) = @_;
    return unless length($msg) >= 16;
    my ($op, $len, $a, $b, $c) = unpack('v v V V V', substr($msg, 0, 16));

    my $a_hex = $self->{grf_a};
    return unless length($a_hex) == 64;

    # B = SHA256(HMAC-SHA256(identity, decimal(C) || A_hex))
    my $inner = hmac_sha256_hex($c . $a_hex, $self->{identity});
    my $b_hex = sha256_hex(pack('H*', $inner));

    my $reply = pack('v v', 0x5567, 0x8A)
        . $a_hex . "\0" . $b_hex . "\0" . pack('V', $c);
    $self->send_packet($reply);
    $self->send_5560($a, $b);
}

sub send_5560 {
    my ($self, $a, $b) = @_;
    return unless length($self->{hwid}) == 64 && length($self->{block1}) == 64;

    my $r = int(rand(0xFFFFFFFF));
    my $block2 = uc(sha256_hex(
        $self->{hwid}
        . sprintf('%08X', $r)
        . sprintf('%08X', $a)
        . sprintf('%08X', $b)
        . $self->{block1}
        . 'P0T2'
        . $self->{identity}
    ));
    my $pkt = pack('v v', 0x5560, 0xD1)
        . $self->{hwid}
        . pack('V', $r)
        . pack('V', $a)
        . pack('V', $b)
        . $self->{block1}
        . $block2
        . pack('C', 0);
    $self->send_packet($pkt);
}

sub _map_key {
    my ($self, $a2, $b2) = @_;
    $self->{a2} = $a2;
    $self->{b2} = $b2;
    if ($self->{map_login_sent} && !$self->{sent_5561}) {
        $self->send_map_frames();
        $self->{sent_5561} = 1;
    }
}

sub handle_0283 {
    my ($self, $msg) = @_;
    return unless length($msg) >= 34;

    # Embedded 0x5562 at frame +0x12: op(2) len(2) A(4) B(4).
    $self->_map_key(
        unpack('V', substr($msg, 0x16, 4)),
        unpack('V', substr($msg, 0x1A, 4)));
}

# Some builds send the 12-byte 0x5562 frame on its own instead of wrapping it
# in the 34-byte 0x0283 map key exchange.
sub handle_5562 {
    my ($self, $msg) = @_;
    return unless length($msg) >= 12;
    my ($op, $len, $a2, $b2) = unpack('v v V V', substr($msg, 0, 12));
    return unless $len == 12;
    $self->_map_key($a2, $b2);
}

sub _cpu_token {
    my $s = shift;
    $s = '' unless defined $s;
    $s =~ s/[()]//g;
    $s =~ s/\s+/_/g;
    return substr($s, 0, 23);
}

sub _fake_5568_mid {
    my ($self) = @_;
    my $ram = int($self->{profile_ram_mb}) & 0xFFFFFFFF;
    my $cpus = int($self->{profile_cpus}) & 0xFFFF;
    my $free = int($self->{profile_free_mb}) & 0xFFFFFFFF;
    my $cpu = _cpu_token($self->{profile_cpu});
    my $disk = substr($self->{profile_disk} || 'SATA', 0, 4);
    $disk .= "\0" x (4 - length($disk));
    my $drive = substr($self->{profile_drive} || 'C', 0, 1);
    return pack('V v v V', $ram, $cpus, 0, $free)
        . pack('a24', $cpu)
        . ("\0" x 8)
        . $disk
        . pack('C', ord($drive))
        . ("\0" x 3);
}

sub send_map_frames {
    my ($self) = @_;
    return unless defined($self->{a2});

    my $sid;
    if (defined($self->{session_id}) && $self->{session_id} =~ /^0x[0-9a-f]+$/i) {
        $sid = hex($self->{session_id});
    } elsif (($self->{session_id_source} || 'random') eq 'char') {
        $sid = _u32_id($main::charID);
    } elsif (($self->{session_id_source} || 'random') eq 'account') {
        $sid = _u32_id($main::accountID);
    } else {
        $sid = int(rand(0xFFFFFFFF));
    }

    my $key = uc(sha256_hex(
        $self->{hwid}
        . sprintf('%08X', $self->{a2})
        . sprintf('%08X', $self->{b2})
        . 'PLAYSYNC'
        . $self->{identity}
    ));
    my $tick = _tick();
    my $proof = uc(sha256_hex($key . sprintf('%08X', $tick) . 'SYNC'));

    my $p61 = pack('v v', 0x5561, 0x90)
        . pack('V', $self->{a2})
        . pack('V', $sid)
        . $self->{hwid}
        . pack('V', $tick)
        . $proof;
    $self->send_packet($p61);

    my $mid = $self->_fake_5568_mid();
    my $b2 = uc(sha256_hex($key . sprintf('%08X', $tick) . 'SPEC'));
    my $p68 = pack('v v', 0x5568, 0xC4)
        . pack('V', $self->{a2})
        . pack('V', $sid)
        . pack('V', $tick)
        . $self->{hwid}
        . $mid
        . $b2;
    $self->send_packet($p68);
}

sub tick {
    return 1;
}

sub disconnect {
    my ($self) = @_;
    $self->{map_login_sent} = 0;
    $self->{sent_5561} = 0;
    return 1;
}

1;
