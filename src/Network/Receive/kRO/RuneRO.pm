#########################################################################
#  OpenKore - Packet Receiveing
#  This module contains functions for Receiveing packets to the server.
#
#  This software is open source, licensed under the GNU General Public
#  License, version 2.
########################################################################
# Rune Classic (Thai private server, Gepard Shield 3.0)
#
# The server is based on kRO RagexeRE 2021-11-03 but reuses some packet
# IDs for custom purposes.  Most notably 0x0B18 is the map-login packet
# (map name + coordinates) instead of kRO's inventory expansion result.
package Network::Receive::kRO::RuneRO;

use strict;
use base qw(Network::Receive::kRO::RagexeRE_2021_11_03);
use Time::HiRes qw(time);

use Globals;
use Log qw(message warning error debug);
use Misc;
use Network;
use Field;
use Plugins;
use Translation qw(T TF);

sub new {
	my ($class) = @_;
	my $self = $class->SUPER::new(@_);

	# The account-server reply must be 0x0AC4 (AC_ACCEPT_LOGIN3).  The
	# inherited packet list contains both 0069 and 0AC4 for the same
	# handler, and reconstruct() picks the lowest id by default.  roBrowser
	# at packetver 20211103 only hooks ACCEPT_LOGIN3, so an 0x0069 reply is
	# silently ignored and the login appears to disconnect.
	$self->{packet_lut}{account_server_info} = '0AC4';

	# Gepard Shield init challenge (0x4753, 36 B) sent by the login server
	# right after 0x0064. Must be registered here so PacketParser dispatches
	# to Network::Receive::gepard_request instead of logging Unknown switch
	# and stalling login before 0x0AC4.
	$self->{packet_list}{'4753'} = ['gepard_request', 'a*', [qw(data)]];

	# Rune Classic map-login packet.
	# Layout (88 bytes):
	#   [0]  18 0B
	#   [68] map name, 16 bytes, NUL padded ("prt_fild08.gat")
	#   [84] x (uint16 LE)
	#   [86] y (uint16 LE)
	#
	# PacketParser prepends "x2" to the unpack string, so x66 skips from
	# offset 2 to offset 68.
	$self->{packet_list}{'0B18'} = ['rune_map_login', 'x66 a16 v v', [qw(map x y)]];

	# RoPlay ack, custom 12-byte packet sent right after the accept-enter.
	# Nothing in it is needed for automation, but without a handler the
	# parser logs "Unknown switch: 5395" on every login.
	$self->{packet_list}{'5395'} = ['rune_roplay_ack', 'a*', [qw(data)]];

	return $self;
}

sub rune_roplay_ack {
	my ($self, $args) = @_;
	debug "Received RoPlay ack (0x5395)\n", 'parseMsg', 2;
}

# RuneRO's map server sends no 0x007F sync while the player is idle, so the
# stock 40-second "play" watchdog (timeouts.txt: play 40) would reconnect a
# perfectly healthy session.  Keep it disarmed after every map change too.
sub map_changed {
	my ($self, $args) = @_;
	$self->SUPER::map_changed($args);
	$timeout{play}{time} = time;
	$timeout{play}{timeout} = 86400;
}

sub rune_map_login {
	my ($self, $args) = @_;

	my $map = $args->{map};
	$map =~ s/\x00.*//s;
	$map =~ s/\.gat$//i;
	return unless $map;

	# RoPlay's map client repeats ROPLAY_IDENTIFY (0x0AF5) when the
	# accept-enter packet lands (MapEngine onConnectionAccepted ->
	# sendRoPlayIdentify).  Without it the map server stays silent after
	# the initial burst and OpenKore times the connection out.
	$messageSender->sendRoPlayIdentify() if $messageSender;

	# This packet is RuneRO's accept-enter.  Unlike the stock 0x02EB
	# handler (map_loaded), changeToInGameState() only moves the network
	# state for XKore 1/3, so XKore 0 would stay in "connected to map
	# server" and hit the 12-second maplogin timeout.  Do the transition
	# here exactly like map_loaded does.
	$net->setState(Network::IN_GAME);
	undef $conState_tries;
	# timeOut() returns true when either field is 0, so "disable" means a
	# huge timeout, not a zero timestamp.
	$timeout{maplogin}{time} = time;
	$timeout{maplogin}{timeout} = 86400;

	# Pick the character selected by the client.  In X-Kore mode the
	# client sends 0x0066 (char_login), but the map packet can arrive in
	# the same main-loop iteration, so fall back to the charID from the
	# character-server packet.
	if (!UNIVERSAL::isa($char, 'Actor::You')) {
		if (defined $charID && length($charID) == 4) {
			foreach my $c (@chars) {
				next unless $c && $c->{charID};
				if ($c->{charID} eq $charID) {
					$char = $c;
					last;
				}
			}
		}
		my $slot = ($config{char} =~ /^\d+$/) ? $config{char} : 0;
		$char ||= $chars[$slot] || $chars[0];
	}

	return unless $self->changeToInGameState();

	# Mirror Network::Receive::map_loaded: reset per-map state and tell the
	# server the client finished loading (CZ_NOTIFY_ACTORINIT 0x007D).  The
	# stock 0x02EB packet never arrives here, so without this the map stays
	# empty and the server sends no further traffic.
	main::initMapChangeVars();
	# Idle-quiet server: the stock 40 s "no sync" watchdog would reconnect a
	# healthy session.  Keep socket-level liveness only.
	$timeout{play}{time} = time;
	$timeout{play}{timeout} = 86400;
	$messageSender->sendMapLoaded() if $messageSender;
	$messageSender->sendSync(1) if $messageSender;

	# Field data is optional at this stage: without an extracted .gat
	# file the bot cannot path-find, but it must not abort the login.
	if (!$field || $field->name() ne $map) {
		eval { $field = new Field(name => $map); };
		if ($@) {
			warning TF("Cannot load field %s: %s\n", $map, $@);
			# Temporary stand-in so map/coordinate commands work.  All
			# cells are marked walkable; replace with real .gat data
			# before relying on path-finding.
			$field = bless {
				name     => $map,
				baseName => $map,
				width    => 1024,
				height   => 1024,
				rawMap   => ("\x01" x (1024 * 1024)),
			}, 'Field';
		}
	}

	$char->{pos} = { x => $args->{x}, y => $args->{y} };
	$char->{pos_to} = { x => $args->{x}, y => $args->{y} };
	$char->{time_move} = time;
	$char->{time_move_calc} = 0;
	$char->{solution} = [];

	message T("You are now in the game\n"), "connection";
	message TF("Your Coordinates: %s, %s\n", $args->{x}, $args->{y}), undef, 1;

	Plugins::callHook('in_game');
	$timeout{ai}{time} = time;
}

1;
