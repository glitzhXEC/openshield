package Network::Shield::RoRe::Build;

# Patch-86 build identity for RoRe. The values are the documented `783a6b6f`
# constants; the host executable is still needed for |q= (B slices) and later
# for RSMC/LiveProof memory reads.

use strict;
use Network::Shield::RoRe::PE;
use FindBin;
use Cwd qw(abs_path getcwd);
use File::Spec;

my %P86 = (
    attest_key  => '2a41b6fea1c26435d7cc62b2b2c8921ff7690d91105348b992f3cbefa5ab4ad2',
    dll_hash    => '9b63dd1b83afc3a7dfc0a997f1245f1d1e313b5e490345e9d7cfba4e4a448e98',
    exe_hash    => 'c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730',
    grf_hash    => '741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2',
    client_key  => '8932edac188375553146a10690b0f5f40151341efd62647cafad74f1035fb008',
    hello_key   => 'b22d47395bb0b857b7b7f8e58ed90e57',
    dll_base    => 0x68B30000,
);

sub resolve_game_dir {
    my ($class, $master) = @_;
    my @candidates;
    push @candidates, $master->{shield_game_dir} if ref($master) eq 'HASH' && $master->{shield_game_dir};
    push @candidates, $ENV{RORE_GAME_DIR} if $ENV{RORE_GAME_DIR};

    my $module_dir = abs_path($FindBin::RealBin);
    my @ups = ($module_dir);
    for (1 .. 7) {
        $module_dir = File::Spec->catdir($module_dir, '..');
        push @ups, abs_path($module_dir);
    }
    for my $base (@ups) {
        push @candidates,
            File::Spec->catdir($base, 'RoRe_v6'),
            File::Spec->catdir($base, 'game'),
            File::Spec->catdir($base, 'RoRe');
    }
    my $cwd = getcwd();
    push @candidates,
        File::Spec->catdir($cwd, 'RoRe_v6'),
        File::Spec->catdir($cwd, '..', 'RoRe_v6'),
        File::Spec->catdir($cwd, '..', '..', 'RoRe_v6');

    my %seen;
    for my $dir (@candidates) {
        next unless defined($dir) && length($dir);
        $dir = abs_path($dir) if -d $dir;
        next if !$dir || $seen{$dir}++;
        next unless -f File::Spec->catfile($dir, 'RoRe_Client.exe');
        next unless -f File::Spec->catfile($dir, 'rog_shield.dll');
        return $dir;
    }
    return undef;
}

sub new {
    my ($class, $master) = @_;
    my $dir = $class->resolve_game_dir($master);
    my $self = {
        game_dir => $dir,
        host_exe => $dir ? File::Spec->catfile($dir, 'RoRe_Client.exe') : undef,
        dll      => $dir ? File::Spec->catfile($dir, 'rog_shield.dll') : undef,
        grf      => $dir ? File::Spec->catfile($dir, 'rog_shield.grf') : undef,
        pe_cache => {},
        %P86,
    };
    return bless $self, $class;
}

sub game_dir { $_[0]->{game_dir} }
sub host_exe { $_[0]->{host_exe} }
sub attest_key { pack('H*', $_[0]->{attest_key}) }
sub dll_hash { pack('H*', $_[0]->{dll_hash}) }
sub exe_hash { pack('H*', $_[0]->{exe_hash}) }
sub grf_hash { pack('H*', $_[0]->{grf_hash}) }
sub client_key { pack('H*', $_[0]->{client_key}) }
sub hello_key { pack('H*', $_[0]->{hello_key}) }
sub dll_base { $_[0]->{dll_base} }

sub _pe {
    my ($self, $kind) = @_;
    return undef unless $self->{game_dir};
    my $key = $kind == 0 ? 'exe' : 'dll';
    return $self->{pe_cache}{$key} if exists($self->{pe_cache}{$key});
    my $path = $kind == 0 ? $self->{host_exe} : $self->{dll};
    my $base = $kind == 0 ? 0x400000 : $self->{dll_base};
    $self->{pe_cache}{$key} = Network::Shield::RoRe::PE->new($path, $base);
    return $self->{pe_cache}{$key};
}

sub pe_image {
    my ($self, $kind) = @_;
    my $pe = $self->_pe($kind == 0 ? 0 : 1);
    return undef unless $pe;
    return ($pe->image, $pe->module_base);
}

sub memcheck {
    my ($self, $kind, $rva, $size) = @_;
    return (undef, undef, undef, 2) unless $kind == 0 || $kind == 1;
    my $pe = $self->_pe($kind);
    return (undef, undef, undef, 2) unless $pe;
    my $digest = $pe->digest($rva, $size);
    return ("\0" x 32, $pe->module_base, $pe->size_image, 3) unless defined($digest);
    return ($digest, $pe->module_base, $pe->size_image, 0);
}

1;
