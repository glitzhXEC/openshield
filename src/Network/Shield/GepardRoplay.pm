package Network::Shield::GepardRoplay;

# Rune Classic — Gepard / RoPlay gate provider.
#
# The RO transport is plaintext. The provider implements the gate packets and
# keepalive; the packet layouts live in Network::Receive/Send::kRO::RuneRO.
#
# Flow (wiki: servers/rune-classic/gepard/01-protocol-and-gates.md):
#   Login: S 0x4753 -> C 0x0825 (hash=0) -> re-send master login
#   Char : C 0x0065 first, then PIN 0x08B9 -> C 0x0066 on the same socket
#   Map  : C 0x0AF5 + 0x0825 + 23 B 0x0436 -> S 0x0B18 -> second 0x0AF5
#   Ping : S 0x0B1D -> C 0x0B1C
#   Tick : C 0x0360 every 10 s

use strict;
use base qw(Network::Shield::Provider);
use Network ();
use Time::HiRes qw(time);

my $HOOKS_INSTALLED = 0;

sub _install_receive_hooks {
    return if $HOOKS_INSTALLED;
    return unless defined &Network::Receive::login_pin_code_request;
    $HOOKS_INSTALLED = 1;

    no warnings 'redefine';

    my $orig_pin = \&Network::Receive::login_pin_code_request;
    *Network::Receive::login_pin_code_request = sub {
        my ($self, $args) = @_;
        my $rv = $orig_pin ? $orig_pin->($self, $args) : undef;

        # Rune keeps 0x0065 -> PIN -> 0x0066 on one TCP connection.
        if (($args->{flag} == 0 || $args->{flag} == 7)
            && $main::net && $main::net->{runeCharSelect}) {
            $main::net->{runeCharSelect} = 0;
            if (defined($main::config{char}) && $main::config{char} ne ''
                && $main::messageSender) {
                $main::messageSender->sendCharLogin($main::config{char});
            }
        }
        return $rv;
    };

    # RuneRO.pm registers 0x4753 to this handler; stock OpenKore lacks it.
    *Network::Receive::gepard_request = sub {
        my ($self, $args) = @_;
        return unless $main::messageSender;
        $main::messageSender->sendToServer(pack('v v V', 0x0825, 8, 0));
        $main::messageSender->sendMasterLogin(
            $main::config{username}, $main::config{password},
            $main::masterServer->{master_version}, $main::masterServer->{version});
    };
}

sub new {
    my ($class, $master, $net) = @_;
    my $self = $class->SUPER::new($master, $net);
    _install_receive_hooks();
    return $self;
}

sub connect {
    my ($self, $host, $port, $role) = @_;
    $self->{role} = $role || '';
    $self->{last_tick} = 0;
    _install_receive_hooks();
    return 1;
}

sub on_char_select {
    my ($self) = @_;
    my $net = $self->{net} || $main::net;
    return 1 unless $net && $main::messageSender;
    $net->{runeCharSelect} = 1;
    $main::messageSender->sendGameLogin(
        $main::accountID, $main::sessionID, $main::sessionID2, $main::accountSex);
    $main::timeout{charlogin}{time} = time;
    return 0;
}

sub on_recv {
    my ($self, $msg_ref) = @_;
    my $msg = $$msg_ref;
    return 1 unless defined($msg) && length($msg);

    # Keepalive: S 0x0B1D -> C 0x0B1C (2 bytes each).
    if (index($msg, pack('v', 0x0B1D)) >= 0) {
        $self->send_packet(pack('v', 0x0B1C));
    }
    return 1;
}

sub tick {
    my ($self) = @_;
    my $net = $self->{net} || $main::net;
    return 1 unless $net && $main::messageSender;
    return 1 unless $net->getState() == Network::IN_GAME;

    my $now = time;
    return 1 if $self->{last_tick} && $now - $self->{last_tick} < 10;
    $self->{last_tick} = $now;
    $self->send_packet(pack('v V', 0x0360, int($now * 1000) & 0xFFFFFFFF));
    return 1;
}

sub disconnect {
    my ($self) = @_;
    $self->{last_tick} = 0;
    return 1;
}

1;
