package Network::Shield;

# Core shield registry for OpenKore (module, not a plugin).
#
# A server block in tables/servers.txt selects a provider with:
#     shield rore | gepard_roplay | playguard
#
# Network::DirectConnection calls the provider for transport setup, send/recv
# hooks, char-select control and periodic ticks. Servers without a `shield`
# key keep stock OpenKore behaviour.

use strict;
use Scalar::Util qw(refaddr);

my %PROVIDERS = (
    none          => 'Network::Shield::None',
    rore          => 'Network::Shield::RoRe',          # RoRe : Rewrite The Story
    gepard        => 'Network::Shield::GepardRoplay',  # legacy alias
    gepard_roplay => 'Network::Shield::GepardRoplay',  # Rune Classic (RoPlay/Gepard)
    playguard     => 'Network::Shield::PlayGuard',     # Eternal Origin (PlayGuard)
);

my %ACTIVE;
my $tick_hook;

sub create {
    my ($class, $master, $net) = @_;
    return undef unless ref($master) eq 'HASH';

    my $name = $master->{shield};
    return undef unless defined($name) && length($name);
    $name = lc($name);
    $name =~ s/^\s+|\s+$//g;
    return undef if $name eq '' || $name eq 'none';

    my $pkg = $PROVIDERS{$name};
    if (!$pkg) {
        my $safe = $name;
        $safe =~ s/[^a-z0-9_]//g;
        $pkg = 'Network::Shield::' . ucfirst($safe);
    }

    my $file = $pkg;
    $file =~ s{::}{/}g;
    $file .= '.pm';
    eval { require $file; 1 };
    if ($@) {
        warn "Network::Shield: provider '$name' is not available: $@";
        return undef;
    }

    return $pkg->new($master, $net);
}

sub register {
    my ($class, $provider) = @_;
    return unless $provider;
    $ACTIVE{refaddr($provider)} = $provider;
    _ensure_tick_hook();
}

sub unregister {
    my ($class, $provider) = @_;
    return unless $provider;
    delete $ACTIVE{refaddr($provider)};
}

sub _ensure_tick_hook {
    return if $tick_hook;
    eval {
        require Plugins;
        $tick_hook = Plugins::addHook('mainLoop_pre', \&tick_all);
        1;
    } or warn "Network::Shield: cannot install tick hook: $@";
}

sub tick_all {
    foreach my $provider (values %ACTIVE) {
        eval { $provider->tick(); 1 } or warn "Network::Shield: tick failed: $@";
    }
}

1;
