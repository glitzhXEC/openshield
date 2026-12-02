package Network::Shield::RoRe;

# RoRe : Rewrite The Story — `rog_shield` provider.
#
# Transport: X25519 + RSHS2 + ChaCha20-Poly1305 (RoRe::Protocol).
# Control: RSHB/RSUP/RSMC/RSLP/0x0C5C (RoRe::Control, RoRe::LiveProof).
#
# Per-server keys:
#   shield rore
#   shield_game_dir      optional; auto-detected
#   shield_identity_file optional (hwid/parts/s_byte)
#   shield_hwid / shield_parts / shield_s_byte  optional inline identity
#   shield_client_priv   optional hex (test only)
#   shield_liveproof     0|1 (default 1; advertised as |lp=)

use strict;
use Time::HiRes ();
use base qw(Network::Shield::Provider);
use Network::Shield::RoRe::Build;
use Network::Shield::RoRe::Identity;
use Network::Shield::RoRe::Protocol;
use Network::Shield::RoRe::Control;
use Network::Shield::RoRe::LiveProof;

sub new {
    my ($class, $master, $net) = @_;
    my $self = $class->SUPER::new($master, $net);
    $self->{build} = Network::Shield::RoRe::Build->new($master);
    $self->{identity} = Network::Shield::RoRe::Identity->new(
        $master, ($main::config{username} || 'anonymous'));
    $self->{render_flags} = 0x07;
    $self->{render_flag_64} = 0;
    $self->{lp_fps} = 26;
    $self->{lp_t0} = Time::HiRes::time();
    $self->{lp_last} = undef;
    return $self;
}

# LiveProof host clock. `tick` (GetTickCount equivalent) has no portable core
# accessor, so use monotonic wall-clock milliseconds; the server only checks
# that the record is self-consistent.
sub liveproof_tick {
    return int(Time::HiRes::time() * 1000) & 0xFFFFFFFF;
}

sub liveproof_frames {
    my ($self) = @_;
    my $frame = int((Time::HiRes::time() - $self->{lp_t0}) * $self->{lp_fps})
        & 0xFFFFFFFF;
    my $prev = defined($self->{lp_last}) ? $self->{lp_last}
        : (($frame - 1) & 0xFFFFFFFF);
    $self->{lp_last} = $frame;
    return ($frame, $prev);
}

sub _num32 {
    my ($v) = @_;
    return 0 unless defined $v;
    return ($v & 0xFFFFFFFF) if $v =~ /^\d+$/;
    return unpack('V', $v) if length($v) == 4;
    return 0;
}

# Session values the real client keeps at 0x15D4700. LiveProof programs may
# hash them, so feed the relay's own AID/GID/map instead of zeros.
sub liveproof_identity {
    my ($self) = @_;
    my $aid = _num32($main::accountID);
    my $gid = eval { $main::char ? _num32($main::char->{charID}) : 0 } || 0;
    my $map = eval { $main::field ? $main::field->baseName : '' } || '';
    return { aid => $aid, gid => $gid, map => $map };
}

sub liveproof_memory {
    my ($self) = @_;
    return Network::Shield::RoRe::LiveProof::memory_for_build(
        $self->{build}, $self->liveproof_identity);
}

sub connect {
    my ($self, $host, $port, $role) = @_;
    $self->{role} = $role || '';
    if (!$self->{build}->game_dir) {
        warn "Network::Shield::RoRe: RoRe_Client.exe / rog_shield.dll not found "
            . "(set shield_game_dir or RORE_GAME_DIR)\n";
        return 0;
    }
    my $sock = $self->{net} ? $self->{net}->{remote_socket} : undef;
    return 0 unless $sock;

    my $priv;
    if ($self->{master}{shield_client_priv}) {
        my $hex = $self->{master}{shield_client_priv};
        $hex =~ s/[^0-9A-Fa-f]//g;
        $priv = pack('H*', $hex) if length($hex) == 64;
    }
    my $proto = Network::Shield::RoRe::Protocol->new(
        $self->{build}, $self->{identity},
        client_priv => $priv,
        liveproof => exists($self->{master}{shield_liveproof})
            ? $self->{master}{shield_liveproof} : 1);
    return 0 unless $proto->handshake($sock);
    return 0 unless $proto->send_attestation($sock);

    $self->{proto} = $proto;
    $self->{active} = 1;
    $self->{control} = Network::Shield::RoRe::Control->new(
        $self, $proto, $self->{build});
    return 1;
}

sub encode {
    my ($self, $plain) = @_;
    return undef unless $self->{active} && $self->{proto};
    return $self->{proto}->seal($plain);
}

sub decode {
    my ($self, $wire) = @_;
    return $wire unless $self->{active} && $self->{proto};
    my $sock = $self->{net} ? $self->{net}->{remote_socket} : undef;
    return $self->{proto}->open($wire, $sock);
}

sub on_recv {
    my ($self, $msg_ref) = @_;
    my $chunk = $msg_ref ? $$msg_ref : undef;
    $self->{recv_buf} = '' unless defined $self->{recv_buf};
    $self->{recv_buf} .= $chunk if defined($chunk) && length($chunk);
    my $buf = $self->{recv_buf};
    return 1 unless length($buf) >= 4 && $self->{control};

    my $off = 0;
    while ($off + 4 <= length($buf)) {
        my $op = unpack('v', substr($buf, $off, 2));
        my $len;
        if ($op >= 0x0C50 && $op <= 0x0C67) {
            # All RoRe control frames carry their length at +2.
            $len = unpack('v', substr($buf, $off + 2, 2));
        } else {
            my $key = sprintf('%04X', $op);
            my $entry = $main::rpackets{$key};
            $len = $entry ? $entry->{length} : -2;
            if (!defined($len) || $len == -1) {
                $len = unpack('v', substr($buf, $off + 2, 2));
            }
        }
        last if $len < 4 || $off + $len > length($buf);
        my $pkt = substr($buf, $off, $len);
        $self->{control}->on_packet($pkt);
        $off += $len;
    }
    substr($buf, 0, $off) = '' if $off;
    $self->{recv_buf} = $buf;
    # A malformed stream must not grow without bound.
    $self->{recv_buf} = '' if length($self->{recv_buf}) > 1024 * 1024;
    return 1;
}

sub on_char_select { return 1 }
sub tick { return 1 }

sub disconnect {
    my ($self) = @_;
    $self->{active} = 0;
    $self->{proto} = undef;
    $self->{control} = undef;
    $self->{recv_buf} = '';
    $self->{lp_last} = undef;
    return 1;
}

1;
