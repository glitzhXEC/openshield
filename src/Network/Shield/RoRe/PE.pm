package Network::Shield::RoRe::PE;

# Minimal PE image mapper for RSMC: read a PE file into its loaded-image view
# and apply .reloc entries when the DLL is rebased.

use strict;
use Network::Shield::RoRe::Crypto ();

sub new {
    my ($class, $path, $target_base) = @_;
    open my $fh, '<', $path or return undef;
    binmode $fh;
    local $/;
    my $data = <$fh>;
    close $fh;
    return undef unless defined($data) && length($data) > 0x40;
    return undef unless substr($data, 0, 2) eq 'MZ';

    my $pe = unpack('V', substr($data, 0x3C, 4));
    return undef unless substr($data, $pe, 4) eq "PE\0\0";
    my $coff = $pe + 4;
    my $nsec = unpack('v', substr($data, $coff + 2, 2));
    my $optsz = unpack('v', substr($data, $coff + 16, 2));
    my $opt = $coff + 20;
    my $magic = unpack('v', substr($data, $opt, 2));

    my ($preferred, $size_image, $size_headers, $dir_off);
    if ($magic == 0x10B) {
        $preferred = unpack('V', substr($data, $opt + 28, 4));
        $size_image = unpack('V', substr($data, $opt + 56, 4));
        $size_headers = unpack('V', substr($data, $opt + 60, 4));
        $dir_off = $opt + 96;
    } elsif ($magic == 0x20B) {
        # PE32+ ImageBase is 64-bit, but a 32-bit process only needs the low
        # 32 bits for the rebase delta. Avoid unpack 'Q' on the bundled Perl.
        my ($pref_lo, $pref_hi) = unpack('V2', substr($data, $opt + 24, 8));
        $preferred = $pref_lo;
        $size_image = unpack('V', substr($data, $opt + 56, 4));
        $size_headers = unpack('V', substr($data, $opt + 60, 4));
        $dir_off = $opt + 112;
    } else {
        return undef;
    }
    return undef if $size_image <= 0 || $size_image > 256 * 1024 * 1024;

    my $image = "\0" x $size_image;
    my $hdr = $size_headers < length($data) ? $size_headers : length($data);
    substr($image, 0, $hdr) = substr($data, 0, $hdr);

    my $sec = $opt + $optsz;
    for my $i (0 .. $nsec - 1) {
        my $o = $sec + $i * 40;
        last if $o + 40 > length($data);
        my $vsize = unpack('V', substr($data, $o + 8, 4));
        my $vaddr = unpack('V', substr($data, $o + 12, 4));
        my $rawsz = unpack('V', substr($data, $o + 16, 4));
        my $rawptr = unpack('V', substr($data, $o + 20, 4));
        my $n = $rawsz;
        $n = length($data) - $rawptr if $rawptr + $n > length($data);
        next if $n <= 0 || $vaddr + $n > $size_image;
        substr($image, $vaddr, $n) = substr($data, $rawptr, $n);
    }

    my $base = $target_base || $preferred;
    my $delta = ($base - $preferred) & 0xFFFFFFFF;
    if ($delta && $dir_off + 6 * 8 <= length($data)) {
        my $reloc_rva = unpack('V', substr($data, $dir_off + 5 * 8, 4));
        my $reloc_size = unpack('V', substr($data, $dir_off + 5 * 8 + 4, 4));
        if ($reloc_rva && $reloc_size && $reloc_rva + $reloc_size <= length($image)) {
            my $off = $reloc_rva;
            my $end = $reloc_rva + $reloc_size;
            while ($off + 8 <= $end) {
                my $page = unpack('V', substr($image, $off, 4));
                my $block = unpack('V', substr($image, $off + 4, 4));
                last if $block < 8 || $off + $block > $end;
                my $p = $off + 8;
                while ($p + 2 <= $off + $block) {
                    my $ent = unpack('v', substr($image, $p, 2));
                    my $type = ($ent >> 12) & 0xF;
                    my $ofs = $ent & 0xFFF;
                    if ($type == 3 && $page + $ofs + 4 <= length($image)) {
                        my $v = unpack('V', substr($image, $page + $ofs, 4));
                        $v = ($v + $delta) & 0xFFFFFFFF;
                        substr($image, $page + $ofs, 4) = pack('V', $v);
                    }
                    $p += 2;
                }
                $off += $block;
            }
        }
    }

    return bless {
        image => $image,
        preferred_base => $preferred,
        module_base => $base,
        size_image => $size_image,
    }, $class;
}

sub digest {
    my ($self, $rva, $size) = @_;
    return undef if !defined($rva) || !defined($size);
    return undef if $rva < 0 || $size <= 0 || $rva + $size > length($self->{image});
    return Network::Shield::RoRe::Crypto::sha256(substr($self->{image}, $rva, $size));
}

sub image { $_[0]->{image} }
sub module_base { $_[0]->{module_base} }
sub size_image { $_[0]->{size_image} }

1;
