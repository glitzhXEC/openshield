package Network::Shield::RoRe::Quote;

# Patch-86 `|q=` quote, ported from tools/python/patch86_q.py.
# Verified 352/352 offline against the real DLL; this Perl port is checked
# against the Python implementation on the installed RoRe_Client.exe.

use strict;
use Network::Shield::RoRe::Crypto ();

my $A = pack('H*', 'b22d47395bb0b857b7b7f8e58ed90e57');

my @T1 = (0x01A3, 0x01EE, 0x01F1, 0x018F, 0x013E, 0x0117, 0x01BA, 0x0077,
          0x016E, 0x01EF, 0x006C, 0x00AC, 0x0050, 0x00AF, 0x0139, 0x010D);
my @T2 = (0xF647, 0xF829, 0x8FA1, 0x63E5, 0x926E, 0x0D1D, 0x02AA, 0x149C,
          0xED64, 0x916E, 0xF392, 0xB971, 0x68EE, 0xCB99, 0x3BF8, 0xBC61);
my @USES_B = (1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1);

my %VARIANTS = (
    0  => ['dbe01876', [qw(sp A_rev B_rev cp_rev)], [[-7,0x7C],[6,0x53]], 1,  0x70, [15,31]],
    1  => ['db781340', [qw(cp_rev B sp_rev A_rev)], [[-4,0xB3],[-5,0xA8],[-8,0xC7]], 8, 0xD4, [14,30]],
    2  => ['f8f61e3c', [qw(sp cp A_rev B_rev)], [[-7,0x92],[2,0xED],[7,0x13]], 11, 0xF1, [1,17]],
    3  => ['93f22552', [qw(A sp B cp_rev)], [[-4,0xB3],[-1,0x5E]], 12, 0x59, [9,25]],
    4  => ['9f9f5d50', [qw(A_rev cp_rev sp B)], [[4,0xC3],[-5,0x6F],[-2,0xFD],[2,0x68]], 9, 0xE2, [0,16]],
    5  => ['7a69b010', [qw(A_rev sp_rev cp)], [[-1,0x61]], 15, 0x90, [13,29]],
    6  => ['4011614b', [qw(sp cp_rev B A)], [[-3,0xA9],[-6,0xAD]], 15, 0xBB, [5,21]],
    7  => ['d08d6c91', [qw(A sp cp_rev)], [[3,0xFF],[2,0x77],[-6,0x86],[6,0x3A]], 3, 0x6E, [14,30]],
    8  => ['33ca1b52', [qw(sp B cp_rev A)], [[-5,0xF1],[-7,0x12],[2,0x11],[1,0x98]], 14, 0x34, [4,20]],
    9  => ['12206c0b', [qw(B_rev sp_rev cp_rev A)], [[2,0x52],[-3,0xD7]], 11, 0xEE, [0,16]],
    10 => ['16e6ddff', [qw(sp_rev B cp A)], [[-1,0x87]], 10, 0xD3, [1,17]],
);

sub _rev { return scalar reverse $_[0] }

sub b_value {
    my ($host, $nibble) = @_;
    my $t1 = $T1[$nibble];
    my $t2 = $T2[$nibble];
    my $offset = int(($t2 * length($host)) / 65536);
    return undef if $offset + $t1 > length($host);
    return substr(Network::Shield::RoRe::Crypto::sha256(substr($host, $offset, $t1)), 0, 16);
}

sub q_variant {
    my ($n, $sp, $cp, $b) = @_;
    return undef unless $n >= 0 && $n <= 10;
    my ($const_hex, $order, $rounds, $key_shift, $key_xor, $slice) = @{$VARIANTS{$n}};
    my %parts = (
        sp => $sp, sp_rev => _rev($sp),
        cp => $cp, cp_rev => _rev($cp),
        A => $A, A_rev => _rev($A),
        B => $b, B_rev => _rev($b),
    );
    my $buf = pack('H*', $const_hex);
    $buf .= $parts{$_} for @$order;
    my $h = Network::Shield::RoRe::Crypto::sha256($buf);

    for my $round (@$rounds) {
        my ($shift, $tail) = @$round;
        my $k = '';
        for my $i (0 .. 15) {
            $k .= substr($A, ($i + $shift) & 0xF, 1);
        }
        $h = Network::Shield::RoRe::Crypto::sha256($h . $k . chr($tail));
    }

    my $key = '';
    for my $i (0 .. 15) {
        $key .= chr(ord(substr($A, ($i + $key_shift) & 0xF, 1) ) ^ $key_xor);
    }
    my $mac = Network::Shield::RoRe::Crypto::hmac_sha256($key, $h . $sp);
    return substr($mac, $slice->[0], $slice->[1] - $slice->[0]);
}

sub q_quote {
    my ($sp, $cp, $host_path) = @_;
    return undef unless length($sp) == 32 && length($cp) == 32;
    open my $fh, '<', $host_path or return undef;
    binmode $fh;
    local $/;
    my $host = <$fh>;
    close $fh;
    return undef unless defined($host) && length($host) > 0;

    my $variant = ord(substr($sp, 0x0D, 1)) % 11;
    my $nibble = ord(substr($sp, 0x16, 1)) & 0x0F;
    my $b = $USES_B[$variant] ? b_value($host, $nibble) : ("\0" x 16);
    return undef unless defined($b);
    my $q = q_variant($variant, $sp, $cp, $b);
    return undef unless defined($q);
    return unpack('H*', $q);
}

1;
