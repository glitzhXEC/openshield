package Network::Shield::PlayGuard::AESGCM;

# Minimal AES-256-GCM (encrypt-only, 12-byte nonce, no AAD) in pure Perl.
# Used for the PlayGuard monitor screenshot (`moniter.enc`): the wire blob is
# nonce(12) || tag(16) || ciphertext.
#
# 32-bit-safe: AES uses 32-bit words, GHASH uses four 32-bit limbs and never
# needs a 64-bit integer.

use strict;

my @SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
);

my @RCON = (0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36);

sub _xtime {
    my ($x) = @_;
    $x &= 0xFF;
    return (($x << 1) ^ (($x & 0x80) ? 0x1b : 0)) & 0xFF;
}

sub _sub_word {
    my ($w) = @_;
    return (($SBOX[($w >> 24) & 0xFF] << 24)
        | ($SBOX[($w >> 16) & 0xFF] << 16)
        | ($SBOX[($w >> 8) & 0xFF] << 8)
        | $SBOX[$w & 0xFF]) & 0xFFFFFFFF;
}

sub expand_key {
    my ($key) = @_;
    return undef unless defined($key) && length($key) == 32;
    my @w = unpack('N8', $key);
    my $r = 0;
    for my $i (8 .. 59) {
        my $t = $w[$i - 1];
        if ($i % 8 == 0) {
            $t = (($t << 8) & 0xFFFFFFFF) | (($t >> 24) & 0xFF);
            $t = _sub_word($t) ^ ($RCON[$r++] << 24);
        } elsif ($i % 8 == 4) {
            $t = _sub_word($t);
        }
        $w[$i] = ($w[$i - 8] ^ $t) & 0xFFFFFFFF;
    }
    return \@w;
}

sub _mix_column {
    my ($a) = @_;
    my $b0 = ($a >> 24) & 0xFF;
    my $b1 = ($a >> 16) & 0xFF;
    my $b2 = ($a >> 8) & 0xFF;
    my $b3 = $a & 0xFF;
    my $t = $b0 ^ $b1 ^ $b2 ^ $b3;
    my $u = $b0;
    $b0 ^= $t ^ _xtime($b0 ^ $b1);
    $b1 ^= $t ^ _xtime($b1 ^ $b2);
    $b2 ^= $t ^ _xtime($b2 ^ $b3);
    $b3 ^= $t ^ _xtime($b3 ^ $u);
    return (($b0 << 24) | ($b1 << 16) | ($b2 << 8) | $b3) & 0xFFFFFFFF;
}

sub encrypt_block {
    my ($w, $block) = @_;
    return undef unless defined($w) && defined($block) && length($block) == 16;
    my @s = unpack('N4', $block);
    for my $i (0 .. 3) { $s[$i] ^= $w->[$i]; }

    for my $round (1 .. 13) {
        my @t;
        $t[0] = (($SBOX[($s[0] >> 24) & 0xFF] << 24)
            | ($SBOX[($s[1] >> 16) & 0xFF] << 16)
            | ($SBOX[($s[2] >> 8) & 0xFF] << 8)
            | $SBOX[$s[3] & 0xFF]) & 0xFFFFFFFF;
        $t[1] = (($SBOX[($s[1] >> 24) & 0xFF] << 24)
            | ($SBOX[($s[2] >> 16) & 0xFF] << 16)
            | ($SBOX[($s[3] >> 8) & 0xFF] << 8)
            | $SBOX[$s[0] & 0xFF]) & 0xFFFFFFFF;
        $t[2] = (($SBOX[($s[2] >> 24) & 0xFF] << 24)
            | ($SBOX[($s[3] >> 16) & 0xFF] << 16)
            | ($SBOX[($s[0] >> 8) & 0xFF] << 8)
            | $SBOX[$s[1] & 0xFF]) & 0xFFFFFFFF;
        $t[3] = (($SBOX[($s[3] >> 24) & 0xFF] << 24)
            | ($SBOX[($s[0] >> 16) & 0xFF] << 16)
            | ($SBOX[($s[1] >> 8) & 0xFF] << 8)
            | $SBOX[$s[2] & 0xFF]) & 0xFFFFFFFF;
        @s = @t;
        for my $c (0 .. 3) { $s[$c] = _mix_column($s[$c]); }
        for my $i (0 .. 3) { $s[$i] ^= $w->[$round * 4 + $i]; }
    }

    my @t;
    $t[0] = (($SBOX[($s[0] >> 24) & 0xFF] << 24)
        | ($SBOX[($s[1] >> 16) & 0xFF] << 16)
        | ($SBOX[($s[2] >> 8) & 0xFF] << 8)
        | $SBOX[$s[3] & 0xFF]) & 0xFFFFFFFF;
    $t[1] = (($SBOX[($s[1] >> 24) & 0xFF] << 24)
        | ($SBOX[($s[2] >> 16) & 0xFF] << 16)
        | ($SBOX[($s[3] >> 8) & 0xFF] << 8)
        | $SBOX[$s[0] & 0xFF]) & 0xFFFFFFFF;
    $t[2] = (($SBOX[($s[2] >> 24) & 0xFF] << 24)
        | ($SBOX[($s[3] >> 16) & 0xFF] << 16)
        | ($SBOX[($s[0] >> 8) & 0xFF] << 8)
        | $SBOX[$s[1] & 0xFF]) & 0xFFFFFFFF;
    $t[3] = (($SBOX[($s[3] >> 24) & 0xFF] << 24)
        | ($SBOX[($s[0] >> 16) & 0xFF] << 16)
        | ($SBOX[($s[1] >> 8) & 0xFF] << 8)
        | $SBOX[$s[2] & 0xFF]) & 0xFFFFFFFF;
    for my $i (0 .. 3) { $t[$i] ^= $w->[56 + $i]; }
    return pack('N4', @t);
}

sub _gf_mul {
    my ($x, $y) = @_;
    my @z = (0, 0, 0, 0);
    my @v = @$y;
    for my $i (0 .. 127) {
        my $bit = ($x->[$i >> 5] >> (31 - ($i & 31))) & 1;
        if ($bit) {
            for my $k (0 .. 3) { $z[$k] ^= $v[$k]; }
        }
        my $lsb = $v[3] & 1;
        $v[3] = (($v[3] >> 1) | (($v[2] & 1) << 31)) & 0xFFFFFFFF;
        $v[2] = (($v[2] >> 1) | (($v[1] & 1) << 31)) & 0xFFFFFFFF;
        $v[1] = (($v[1] >> 1) | (($v[0] & 1) << 31)) & 0xFFFFFFFF;
        $v[0] = ($v[0] >> 1) & 0xFFFFFFFF;
        $v[0] ^= 0xE1000000 if $lsb;
    }
    return \@z;
}

sub _ghash {
    my ($h, $ct) = @_;
    my @y = (0, 0, 0, 0);
    for (my $off = 0; $off < length($ct); $off += 16) {
        my $block = substr($ct, $off, 16);
        $block .= "\0" x (16 - length($block));
        my @w = unpack('N4', $block);
        for my $i (0 .. 3) { $y[$i] ^= $w[$i]; }
        my $yr = _gf_mul(\@y, $h);
        @y = @$yr;
    }
    my $len = length($ct) * 8;
    my @lw = unpack('N4', pack('N4', 0, 0, 0, $len & 0xFFFFFFFF));
    for my $i (0 .. 3) { $y[$i] ^= $lw[$i]; }
    my $yr = _gf_mul(\@y, $h);
    @y = @$yr;
    return \@y;
}

sub gcm_encrypt {
    my ($key, $nonce, $plain) = @_;
    return undef unless defined($key) && length($key) == 32;
    return undef unless defined($nonce) && length($nonce) == 12;
    $plain = '' unless defined $plain;

    my $w = expand_key($key);
    my $h = [unpack('N4', encrypt_block($w, "\0" x 16))];
    my $j0 = $nonce . "\0\0\0\1";
    my $mask = [unpack('N4', encrypt_block($w, $j0))];

    my $ct = '';
    my $counter = 2;
    for (my $off = 0; $off < length($plain); $off += 16) {
        my $block = substr($plain, $off, 16);
        my $ks = encrypt_block($w, $nonce . pack('N', $counter));
        $ct .= $block ^ substr($ks, 0, length($block));
        $counter = ($counter + 1) & 0xFFFFFFFF;
    }

    my $gh = _ghash($h, $ct);
    my @tag;
    for my $i (0 .. 3) { $tag[$i] = $gh->[$i] ^ $mask->[$i]; }
    return ($ct, pack('N4', @tag));
}

# PlayGuard `moniter.enc`: nonce || tag || ciphertext.
sub encrypt_moniter {
    my ($key, $plain, $nonce) = @_;
    $nonce = pack('C*', map { int(rand(256)) } 1 .. 12) unless defined $nonce;
    my ($ct, $tag) = gcm_encrypt($key, $nonce, $plain);
    return undef unless defined $ct;
    return $nonce . $tag . $ct;
}

1;
