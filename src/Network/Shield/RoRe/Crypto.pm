package Network::Shield::RoRe::Crypto;

# Pure-Perl crypto for the RoRe (`rog_shield`) transport.
#
# The Windows OpenKore build is 32-bit Perl 5.12 (PerlApp); external XS modules
# such as CryptX are not a portable option. X25519 uses Math::BigInt; ChaCha20
# and Poly1305 are implemented with 32-bit / 13-bit limbs.

use strict;
use Math::BigInt;
use Digest::SHA qw(sha256_hex hmac_sha256_hex);

# ---------------------------------------------------------------------------
# SHA-256 / HMAC / HKDF
# ---------------------------------------------------------------------------

sub sha256 {
    return pack('H*', sha256_hex($_[0]));
}

sub hmac_sha256 {
    my ($key, $data) = @_;
    return pack('H*', hmac_sha256_hex($data, $key));
}

sub hkdf_expand {
    my ($prk, $info, $length) = @_;
    $length ||= 32;
    my $out = '';
    my $t = '';
    my $counter = 1;
    while (length($out) < $length) {
        $t = hmac_sha256($prk, $t . $info . chr($counter));
        $out .= $t;
        $counter++;
    }
    return substr($out, 0, $length);
}

# ---------------------------------------------------------------------------
# X25519 (RFC 7748) — BigInt field arithmetic
# ---------------------------------------------------------------------------

sub _le_to_int {
    my ($bytes) = @_;
    my $v = Math::BigInt->new(0);
    for (my $i = length($bytes) - 1; $i >= 0; $i--) {
        $v->blsft(8)->badd(ord(substr($bytes, $i, 1)));
    }
    return $v;
}

sub _int_to_le {
    my ($v, $n) = @_;
    $v = $v->copy;
    my $out = '';
    for (1 .. $n) {
        my $b = $v->copy->bmod(256)->numify;
        $out .= chr($b);
        $v->brsft(8);
    }
    return $out;
}

sub x25519 {
    my ($scalar, $point) = @_;
    my @k = unpack('C*', $scalar);
    $k[0] &= 248;
    $k[31] &= 127;
    $k[31] |= 64;
    my $kint = _le_to_int(pack('C*', @k));

    my $p = Math::BigInt->new(2)->bpow(255)->bsub(19);
    my $x1 = _le_to_int($point)->bmod($p);
    my $x2 = Math::BigInt->bone();
    my $z2 = Math::BigInt->bzero();
    my $x3 = $x1->copy();
    my $z3 = Math::BigInt->bone();
    my $a24 = Math::BigInt->new(121665);

    for (my $t = 254; $t >= 0; $t--) {
        my $bit = $kint->copy()->brsft($t)->band(1)->numify();
        if ($bit) {
            ($x2, $x3) = ($x3, $x2);
            ($z2, $z3) = ($z3, $z2);
        }

        my $A  = $x2->copy()->badd($z2)->bmod($p);
        my $AA = $A->copy()->bmul($A)->bmod($p);
        my $B  = $x2->copy()->bsub($z2)->bmod($p);
        my $BB = $B->copy()->bmul($B)->bmod($p);
        my $E  = $AA->copy()->bsub($BB)->bmod($p);
        my $C  = $x3->copy()->badd($z3)->bmod($p);
        my $D  = $x3->copy()->bsub($z3)->bmod($p);
        my $DA = $D->copy()->bmul($A)->bmod($p);
        my $CB = $C->copy()->bmul($B)->bmod($p);

        $x3 = $DA->copy()->badd($CB)->bpow(2)->bmod($p);
        my $t1 = $DA->copy()->bsub($CB)->bpow(2)->bmod($p);
        $z3 = $x1->copy()->bmul($t1)->bmod($p);

        $x2 = $AA->copy()->bmul($BB)->bmod($p);
        my $t2 = $AA->copy()->badd($a24->copy()->bmul($E))->bmod($p);
        $z2 = $E->copy()->bmul($t2)->bmod($p);

        if ($bit) {
            ($x2, $x3) = ($x3, $x2);
            ($z2, $z3) = ($z3, $z2);
        }
    }

    my $inv = $z2->copy()->bmodpow($p->copy()->bsub(2), $p);
    my $res = $x2->copy()->bmul($inv)->bmod($p);
    return _int_to_le($res, 32);
}

# ---------------------------------------------------------------------------
# ChaCha20 (RFC 8439)
# ---------------------------------------------------------------------------

# 32-bit-safe helpers (no intermediate above 2^32, so 32-bit Perl is exact).
sub _add32 {
    my ($x, $y) = @_;
    my $lo = ($x & 0xFFFF) + ($y & 0xFFFF);
    my $hi = (($x >> 16) & 0xFFFF) + (($y >> 16) & 0xFFFF) + ($lo >> 16);
    return ((($hi & 0xFFFF) << 16) | ($lo & 0xFFFF)) & 0xFFFFFFFF;
}

sub _rotl32 {
    my ($v, $n) = @_;
    $n &= 31;
    return $v & 0xFFFFFFFF if $n == 0;
    my $lo = $v & 0xFFFF;
    my $hi = ($v >> 16) & 0xFFFF;
    my ($nlo, $nhi);
    if ($n < 16) {
        $nlo = (($lo << $n) | ($hi >> (16 - $n))) & 0xFFFF;
        $nhi = (($hi << $n) | ($lo >> (16 - $n))) & 0xFFFF;
    } else {
        my $d = $n - 16;
        if ($d == 0) {
            ($nlo, $nhi) = ($hi, $lo);
        } else {
            $nlo = (($hi << $d) | ($lo >> (16 - $d))) & 0xFFFF;
            $nhi = (($lo << $d) | ($hi >> (16 - $d))) & 0xFFFF;
        }
    }
    return (($nhi << 16) | $nlo) & 0xFFFFFFFF;
}

sub _qr {
    my ($s, $a, $b, $c, $d) = @_;
    $s->[$a] = _add32($s->[$a], $s->[$b]);
    $s->[$d] ^= $s->[$a];
    $s->[$d] = _rotl32($s->[$d], 16);
    $s->[$c] = _add32($s->[$c], $s->[$d]);
    $s->[$b] ^= $s->[$c];
    $s->[$b] = _rotl32($s->[$b], 12);
    $s->[$a] = _add32($s->[$a], $s->[$b]);
    $s->[$d] ^= $s->[$a];
    $s->[$d] = _rotl32($s->[$d], 8);
    $s->[$c] = _add32($s->[$c], $s->[$d]);
    $s->[$b] ^= $s->[$c];
    $s->[$b] = _rotl32($s->[$b], 7);
}

sub chacha20_block {
    my ($key, $counter, $nonce) = @_;
    my @k = unpack('V8', $key);
    my @n = unpack('V3', $nonce);
    my @s = (
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        @k,
        $counter & 0xFFFFFFFF,
        @n,
    );
    my @x = @s;
    for (1 .. 10) {
        _qr(\@x, 0, 4, 8, 12);
        _qr(\@x, 1, 5, 9, 13);
        _qr(\@x, 2, 6, 10, 14);
        _qr(\@x, 3, 7, 11, 15);
        _qr(\@x, 0, 5, 10, 15);
        _qr(\@x, 1, 6, 11, 12);
        _qr(\@x, 2, 7, 8, 13);
        _qr(\@x, 3, 4, 9, 14);
    }
    for my $i (0 .. 15) {
        $x[$i] = _add32($x[$i], $s[$i]);
    }
    return pack('V16', @x);
}

sub chacha20_xor {
    my ($key, $counter, $nonce, $data) = @_;
    my $out = '';
    my $off = 0;
    while ($off < length($data)) {
        my $ks = chacha20_block($key, $counter, $nonce);
        my $chunk = substr($data, $off, 64);
        my $n = length($chunk);
        my $x = substr($ks, 0, $n) ^ $chunk;
        $out .= $x;
        $off += $n;
        $counter = _add32($counter, 1);
    }
    return $out;
}

# ---------------------------------------------------------------------------
# Poly1305 (13-bit limbs, 10 limbs = 130 bits)
# ---------------------------------------------------------------------------

sub _bytes_to_limbs {
    my ($bytes, $limbs, $maxbits) = @_;
    my @b = unpack('C*', $bytes);
    my @v = (0) x $limbs;
    for my $i (0 .. $limbs - 1) {
        my $val = 0;
        for my $bit (0 .. 12) {
            my $pos = $i * 13 + $bit;
            last if defined($maxbits) && $pos >= $maxbits;
            my $byte = int($pos / 8);
            next if $byte >= @b;
            my $bp = $pos % 8;
            $val |= (($b[$byte] >> $bp) & 1) << $bit;
        }
        $v[$i] = $val;
    }
    return @v;
}

sub _limbs_to_bytes {
    my ($v, $nbytes) = @_;
    my @b = (0) x $nbytes;
    for my $i (0 .. 9) {
        my $val = $v->[$i] || 0;
        for my $bit (0 .. 12) {
            my $pos = $i * 13 + $bit;
            last if $pos >= $nbytes * 8;
            $b[int($pos / 8)] |= 1 << ($pos % 8) if ($val >> $bit) & 1;
        }
    }
    return pack('C*', @b);
}

sub _poly_carry {
    my ($t) = @_;
    for (1 .. 10) {
        my $changed = 0;
        for my $i (0 .. 9) {
            next if $t->[$i] < 8192;
            my $c = int($t->[$i] / 8192);
            $t->[$i] %= 8192;
            if ($i == 9) {
                $t->[0] += 5 * $c;
            } else {
                $t->[$i + 1] += $c;
            }
            $changed = 1;
        }
        last unless $changed;
    }
}

sub poly1305 {
    my ($key, $msg) = @_;
    my @rbytes = unpack('C*', substr($key, 0, 16));
    $rbytes[3] &= 15; $rbytes[7] &= 15; $rbytes[11] &= 15; $rbytes[15] &= 15;
    $rbytes[4] &= 252; $rbytes[8] &= 252; $rbytes[12] &= 252;
    my @r = _bytes_to_limbs(pack('C*', @rbytes), 10, 128);

    my @h = (0) x 10;
    for (my $off = 0; $off < length($msg); $off += 16) {
        my $block = substr($msg, $off, 16);
        my @m = _bytes_to_limbs($block, 10, length($block) * 8);
        for my $i (0 .. 9) {
            $h[$i] += $m[$i];
        }
        my $bits = length($block) * 8;
        my $li = int($bits / 13);
        $h[$li] += 1 << ($bits % 13) if $li < 10;

        my @t = (0) x 19;
        for my $i (0 .. 9) {
            my $hi = $h[$i];
            next unless $hi;
            for my $j (0 .. 9) {
                $t[$i + $j] += $hi * $r[$j];
            }
        }
        for my $i (10 .. 18) {
            $t[$i - 10] += 5 * $t[$i];
            $t[$i] = 0;
        }
        _poly_carry(\@t);
        @h = @t[0 .. 9];
    }

    my @s = _bytes_to_limbs(substr($key, 16, 16), 10, 128);
    my (@out, $carry);
    $carry = 0;
    for my $i (0 .. 8) {
        my $v = $h[$i] + $s[$i] + $carry;
        $out[$i] = $v & 0x1FFF;
        $carry = int($v / 8192);
    }
    $out[9] = ($h[9] + $s[9] + $carry) & 0x7FF;
    return _limbs_to_bytes(\@out, 16);
}

# ---------------------------------------------------------------------------
# ChaCha20-Poly1305 AEAD
# ---------------------------------------------------------------------------

sub _aead_mac_data {
    my ($aad, $ct) = @_;
    my $out = $aad;
    $out .= "\0" x ((16 - length($out) % 16) % 16);
    $out .= $ct;
    $out .= "\0" x ((16 - length($out) % 16) % 16);
    # 64-bit little-endian length via two 32-bit words: the bundled 32-bit
    # Perl does not implement pack/unpack 'Q'.
    $out .= pack('V2', length($aad) & 0xFFFFFFFF, 0)
        . pack('V2', length($ct) & 0xFFFFFFFF, 0);
    return $out;
}

sub aead_encrypt {
    my ($key, $nonce, $aad, $plain) = @_;
    my $polykey = substr(chacha20_block($key, 0, $nonce), 0, 32);
    my $ct = chacha20_xor($key, 1, $nonce, $plain);
    my $tag = poly1305($polykey, _aead_mac_data($aad, $ct));
    return $ct . $tag;
}

sub aead_decrypt {
    my ($key, $nonce, $aad, $data) = @_;
    return undef if length($data) < 16;
    my $ct = substr($data, 0, length($data) - 16);
    my $tag = substr($data, -16);
    my $polykey = substr(chacha20_block($key, 0, $nonce), 0, 32);
    my $want = poly1305($polykey, _aead_mac_data($aad, $ct));
    return undef unless $tag eq $want;
    return chacha20_xor($key, 1, $nonce, $ct);
}

1;
