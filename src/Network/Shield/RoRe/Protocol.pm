package Network::Shield::RoRe::Protocol;

# `rog_shield` transport: RSHS2 handshake, attestation and ChaCha20-Poly1305
# record layer. Ported from tools/python/rore_proto.py.

use strict;
use Network::Shield::RoRe::Crypto ();
use Network::Shield::RoRe::Quote ();

my $LABEL_NOISE = 'rog_shield-noise-nk-v1';
# hkdf_expand appends the counter byte itself; the labels are un-suffixed.
my $LABEL_C2S = 'rog_shield c2s';
my $LABEL_S2C = 'rog_shield s2c';
my $RSHS2 = 'RSHS2';
my $ATTEST_SALT = 'RS-ATTEST-1';

sub _be64 {
    my ($v) = @_;
    return pack('NN', int($v / 4294967296) & 0xFFFFFFFF, $v & 0xFFFFFFFF);
}

sub _nonce {
    my ($counter) = @_;
    return "\0\0\0\0" . _be64($counter);
}

sub _aad {
    my ($direction, $counter) = @_;
    return chr($direction) . _be64($counter);
}

sub _recv_exact {
    my ($sock, $n) = @_;
    my $out = '';
    while (length($out) < $n) {
        my $chunk = '';
        # Perl's recv() returns the peer address, not the byte count.
        my $ok = $sock->recv($chunk, $n - length($out));
        return undef unless defined($ok) && length($chunk) > 0;
        $out .= $chunk;
    }
    return $out;
}

sub _send_all {
    my ($sock, $data) = @_;
    my $off = 0;
    while ($off < length($data)) {
        my $n = $sock->send(substr($data, $off));
        return 0 unless defined($n) && $n > 0;
        $off += $n;
    }
    return 1;
}

sub _random_priv {
    my $out = '';
    for (1 .. 8) {
        $out .= pack('V', int(rand(0xFFFFFFFF)));
    }
    return $out;
}

sub new {
    my ($class, $build, $identity, %opt) = @_;
    my $self = {
        build => $build,
        identity => $identity,
        client_priv => $opt{client_priv} || _random_priv(),
        liveproof => exists($opt{liveproof}) ? ($opt{liveproof} ? 1 : 0) : 1,
        tx => 0,
        rx => 1,
        rx_buf => '',
        active => 0,
    };
    return bless $self, $class;
}

sub _x25519_base {
    my ($priv) = @_;
    return Network::Shield::RoRe::Crypto::x25519($priv, "\x09" . ("\0" x 31));
}

sub derive_keys {
    my ($class, $client_priv, $client_key, $server_pub, $shared1) = @_;
    $shared1 = Network::Shield::RoRe::Crypto::x25519($client_priv, $client_key)
        unless defined $shared1;
    my $shared2 = Network::Shield::RoRe::Crypto::x25519($client_priv, $server_pub);
    my $noise = Network::Shield::RoRe::Crypto::hmac_sha256($LABEL_NOISE, $shared1 . $shared2);
    return {
        shared1 => $shared1,
        shared2 => $shared2,
        noise => $noise,
        c2s => Network::Shield::RoRe::Crypto::hkdf_expand($noise, $LABEL_C2S, 32),
        s2c => Network::Shield::RoRe::Crypto::hkdf_expand($noise, $LABEL_S2C, 32),
    };
}

sub handshake {
    my ($self, $sock) = @_;
    my $build = $self->{build};
    my $priv = $self->{client_priv};
    my $client_pub = _x25519_base($priv);
    my $shared1 = Network::Shield::RoRe::Crypto::x25519($priv, $build->client_key());
    my $token = substr(Network::Shield::RoRe::Crypto::hmac_sha256(
        $build->hello_key(), $RSHS2 . $client_pub . $shared1), 0, 16);
    my $hello = $client_pub . $token;
    return 0 unless _send_all($sock, $hello);

    my $reply = _recv_exact($sock, 48);
    return 0 unless defined($reply);
    my $server_pub = substr($reply, 0, 32);
    my $tag = substr($reply, 32, 16);

    my $keys = __PACKAGE__->derive_keys(
        $priv, $build->client_key(), $server_pub, $shared1);
    my $expected = substr(Network::Shield::RoRe::Crypto::aead_encrypt(
        $keys->{s2c}, "\0" x 12, "\x01" . ("\0" x 8), ''), -16);
    return 0 unless $expected eq $tag;

    $self->{client_pub} = $client_pub;
    $self->{server_pub} = $server_pub;
    $self->{keys} = $keys;
    $self->{tx} = 0;
    $self->{rx} = 1;
    $self->{rx_buf} = '';
    $self->{active} = 1;
    return 1;
}

sub _attest_proof {
    my ($self) = @_;
    my $build = $self->{build};
    my $data = $ATTEST_SALT
        . $self->{client_pub}
        . $self->{server_pub}
        . pack('V', 1)
        . $build->exe_hash()
        . $build->dll_hash()
        . $build->grf_hash();
    return Network::Shield::RoRe::Crypto::hmac_sha256($build->attest_key(), $data);
}

sub _attestation_plain {
    my ($self, $proof) = @_;
    my $id = $self->{identity};
    my $q = '-';
    if ($self->{build}->host_exe) {
        my $got = Network::Shield::RoRe::Quote::q_quote(
            $self->{server_pub}, $self->{client_pub}, $self->{build}->host_exe);
        $q = $got if defined($got);
    }
    return $id->hwid . '|1|' . unpack('H*', $proof) . '|1|p=' . $id->parts
        . '|s=' . $id->s_byte . '|q=' . $q
        . '|sv=1|lp=' . ($self->{liveproof} ? 1 : 0)
        . '|id=1|up=1|conn=1|mc=1|relic=1|lockdeal=1|pramool=1';
}

sub send_attestation {
    my ($self, $sock) = @_;
    return 0 unless $self->{active};
    my $plain = $self->_attestation_plain($self->_attest_proof());
    my $frame = $self->seal($plain);
    return 0 unless _send_all($sock, $frame);
    return 1;
}

sub seal {
    my ($self, $plain) = @_;
    my $counter = $self->{tx};
    my $frame = pack('N', length($plain) + 16)
        . Network::Shield::RoRe::Crypto::aead_encrypt(
            $self->{keys}{c2s}, _nonce($counter), _aad(0, $counter), $plain);
    $self->{tx} = $counter + 1;
    return $frame;
}

sub open {
    my ($self, $wire, $sock) = @_;
    $self->{rx_buf} .= $wire if defined($wire) && length($wire);

    my $out = '';
    while (1) {
        last if length($self->{rx_buf}) < 4;
        my $total = unpack('N', substr($self->{rx_buf}, 0, 4));
        last if $total < 16;
        return '' if $total > 4 * 1024 * 1024;
        my $need = 4 + $total;
        if (length($self->{rx_buf}) < $need) {
            return '' unless $sock;
            my $more = _recv_exact($sock, $need - length($self->{rx_buf}));
            return '' unless defined($more);
            $self->{rx_buf} .= $more;
        }
        my $frame = substr($self->{rx_buf}, 0, $need, '');
        my $plain = Network::Shield::RoRe::Crypto::aead_decrypt(
            $self->{keys}{s2c}, _nonce($self->{rx}), _aad(1, $self->{rx}),
            substr($frame, 4));
        return '' unless defined($plain);
        $out .= $plain;
        $self->{rx}++;
    }
    return $out;
}

1;
