package Network::Shield::Provider;

# Base class for all server shield providers.
#
# Transport providers (RoRe) override encode/decode.
# Gate / side-channel providers (Gepard, PlayGuard) use on_send/on_recv plus
# the raw-packet helpers in their own modules.
#
# All methods are no-ops by default so a provider only implements what its
# server needs.

use strict;

sub new {
    my ($class, $master, $net) = @_;
    my $self = {
        master  => $master,
        net     => $net,
        in_send => 0,
    };
    return bless $self, $class;
}

sub master { return $_[0]->{master} }
sub net    { return $_[0]->{net} }
sub in_send { return $_[0]->{in_send} ? 1 : 0 }
sub active { return $_[0]->{active} ? 1 : 0 }

sub config {
    my ($self, $key, $default) = @_;
    return $default unless ref($self->{master}) eq 'HASH';
    return exists($self->{master}{$key}) ? $self->{master}{$key} : $default;
}

# Called after TCP connect, before the first RO packet.
sub connect { return 1 }

# Transport layer. Pass-through by default.
sub encode { return $_[1] }
sub decode { return $_[1] }

# Packet hooks on the plaintext stream.
# on_send: may modify $$msg_ref; return false to drop the packet.
# on_recv: may modify $$msg_ref (the core does not close on a modified chunk).
sub on_send {
    my ($self, $msg_ref) = @_;
    return 1 if $self->{in_send};
    return 1;
}

sub on_recv {
    my ($self, $msg_ref) = @_;
    return 1;
}

# Return false to suppress OpenKore's default sendCharLogin().
sub on_char_select { return 1 }

# Periodic tick (keepalive, OOB, timers), called from mainLoop_pre.
sub tick { return 1 }

sub disconnect { return 1 }

# Send an extra plaintext packet without re-entering the provider's on_send.
# It still goes through encode() and the normal serverSend path.
sub send_packet {
    my ($self, $plain) = @_;
    return unless defined($plain) && length($plain);
    return unless $self->{net};
    local $self->{in_send} = 1;
    $self->{net}->serverSend($plain);
}

1;
