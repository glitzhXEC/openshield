package Network::Shield::RoRe::Identity;

# Synthetic, internally consistent RoRe HWID / p= block.
# No real machine identifiers are read. The value is deterministic from the
# account name + server block, so it stays stable across runs without a file.
# An existing identity can be supplied with shield_hwid/shield_parts or
# shield_identity_file.

use strict;
use Network::Shield::RoRe::Crypto ();

sub _rand {
    my ($seed, $label, $n) = @_;
    my $out = '';
    my $i = 0;
    while (length($out) < $n) {
        $out .= Network::Shield::RoRe::Crypto::sha256($seed . '|' . $label . '|' . $i);
        $i++;
    }
    return substr($out, 0, $n);
}

sub _sha10 {
    my ($label, $raw) = @_;
    my $hex = unpack('H*', Network::Shield::RoRe::Crypto::sha256($label . '|' . $raw));
    return substr($hex, 0, 10);
}

sub _uuid_from {
    my ($b) = @_;
    my $hex = unpack('H*', $b);
    substr($hex, 12, 1) = '4';
    my $v = hex(substr($hex, 16, 1));
    $v = ($v & 0x3) | 0x8;
    substr($hex, 16, 1) = sprintf('%x', $v);
    return substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-'
        . substr($hex, 12, 4) . '-' . substr($hex, 16, 4) . '-'
        . substr($hex, 20, 12);
}

sub generate {
    my ($class, $master, $username) = @_;
    $username = '' unless defined $username;
    my $name = (ref($master) eq 'HASH' && $master->{name}) ? $master->{name} : 'RoRe';
    my $seed = Network::Shield::RoRe::Crypto::sha256("OpenShield|RoRe|$username|$name");

    my $machine_guid = _uuid_from(_rand($seed, 'machine_guid', 16));
    my $vol = unpack('V', _rand($seed, 'vol', 4));
    my $smbios = _rand($seed, 'smbios', 16); # already little-endian bytes
    my $board = 'SYN' . uc(unpack('H*', _rand($seed, 'board', 6)));
    my $disk_serial = uc(unpack('H*', _rand($seed, 'disk_serial', 8)));
    my $disk_model = 'SyntheticDisk 1TB';
    my $mac = _rand($seed, 'mac', 6);

    my @cpuid0 = unpack('V4', _rand($seed, 'cpuid0', 16));
    my @cpuid1 = unpack('V4', _rand($seed, 'cpuid1', 16));
    $cpuid1[1] &= ~(1 << 29);

    my $p_guid = _sha10('guid', $machine_guid);
    my $p_vol = _sha10('vol', pack('V', $vol));
    my $p_smbios = _sha10('smbios', $smbios . '||' . $board);
    my $p_disk = _sha10('disk', $disk_serial . '||' . $disk_model);
    my $p_mac = _sha10('mac', $mac);

    my $id8 = substr(unpack('H*', Network::Shield::RoRe::Crypto::sha256(
        $machine_guid . "\0" . pack('V', $vol)
        . pack('V4', @cpuid0) . pack('V4', @cpuid1)
    )), 0, 16);

    my $hwid = substr(unpack('H*', Network::Shield::RoRe::Crypto::sha256(
        'RSID2|' . $p_smbios . '|' . $p_disk
    )), 0, 16);

    my $parts = join(',', $p_guid, $p_vol, $p_smbios, $p_disk, $p_mac, $id8, 0);
    return {
        hwid => $hwid,
        parts => $parts,
        s_byte => '80',
    };
}

sub _read_identity_file {
    my ($path) = @_;
    open my $fh, '<', $path or return undef;
    local $/;
    my $text = <$fh>;
    close $fh;
    my %v;
    while ($text =~ /"(hwid|parts|s_byte)"\s*:\s*"([^"]*)"/g) {
        $v{$1} = $2;
    }
    while ($text =~ /^\s*(hwid|parts|s_byte)\s*[=:]\s*(\S.*?)\s*$/mg) {
        $v{$1} = $2;
    }
    return undef unless $v{hwid} && $v{parts};
    $v{s_byte} ||= '80';
    return \%v;
}

sub new {
    my ($class, $master, $username) = @_;
    $master ||= {};

    if ($master->{shield_hwid} && $master->{shield_parts}) {
        return bless {
            hwid => $master->{shield_hwid},
            parts => $master->{shield_parts},
            s_byte => $master->{shield_s_byte} || '80',
        }, $class;
    }

    if ($master->{shield_identity_file}) {
        my $id = _read_identity_file($master->{shield_identity_file});
        if ($id) {
            return bless {
                hwid => $id->{hwid},
                parts => $id->{parts},
                s_byte => $id->{s_byte},
            }, $class;
        }
    }

    my $gen = $class->generate($master, $username);
    return bless $gen, $class;
}

sub hwid { $_[0]->{hwid} }
sub parts { $_[0]->{parts} }
sub s_byte { $_[0]->{s_byte} }

1;
