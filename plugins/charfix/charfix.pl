# charfix.pl - make the RoRe map entry survivable for OpenKore.
#
# Problems on this server:
#  1. ZC_NPCACK_MAPMOVE (0x0091) arrives before any own-character packet, so
#     Network::Receive::map_change() bails out and $char stays undef; every
#     later handler that touches $char (inventory, status, spawn) then dies.
#     Fix: pre-create $char as an Actor::You on connect.
#  2. The server never sends ZC_ACCEPT_ENTER (0x0073/0x02EB/0x0A18), so
#     OpenKore never runs map_loaded and never sends CZ_MAP_LOADED.
#     Fix: the shim translates 0x0091 into 0x0A18; as a fallback this plugin
#     also drives sendMapLoaded + the AI timer from the map_changed hook.
#  3. The server never echoes the player's own movement, so OpenKore's route
#     module never sees the character advance and logs "Stuck at ..." on every
#     route, forever. Routing is therefore driven here, one cell at a time,
#     with our own position model (see the movement driver at the bottom).
#
# OpenKore loads plugins from disk, so this patches the runtime without
# touching the modules embedded in start.exe.
package charfix;

use strict;
use Plugins;
use Globals qw($char $net $messageSender $field %config %monsters %timeout);
use Log qw(message debug);
use Scalar::Util qw(blessed);
use Time::HiRes qw(time);

Plugins::register('charfix', 'pre-create $char and drive RoRe movement', \&on_unload);

my @all_hooks;
sub _add_hooks { push @all_hooks, Plugins::addHooks(@_); }
sub _add_hook  { my ($name, $cb) = @_; push @all_hooks, Plugins::addHooks([$name, $cb]); }
sub _roam_enabled { return (defined $config{charfix_roam} && $config{charfix_roam} ne '0') ? 1 : 0; }

_add_hooks(
	['Network::connectTo', \&ensure_char],
	['Network::serverConnect/special', \&ensure_char],
	['Network::Receive::map_changed', \&drive_map_entry],
);

sub ensure_char {
	my ($hook, $args) = @_;
	return unless $net;                 # only while a session exists
	return if (blessed($char));
	eval {
		require Actor::You;
		$char = Actor::You->new();
	};
	if ($@) {
		message "charfix: failed to create \$char: $@\n", "error";
	} else {
		message "charfix: pre-created \$char (Actor::You)\n", "info";
	}
}

# Fallback for the case where 0x0091 is passed through raw (RORE_RAW_0091):
# make sure the server still gets CZ_MAP_LOADED and the AI gets a tick.
sub drive_map_entry {
	my ($hook, $args) = @_;
	eval {
		$messageSender->sendMapLoaded() if $messageSender;
		$messageSender->sendSync(1) if $messageSender;
		$timeout{ai}{time} = time;
	};
	message "charfix: map_changed -> CZ_MAP_LOADED sent\n", "info" unless $@;
}

# Same idea as Network::Receive::kRO::RuneRO: this server is idle-quiet and
# never sends the 0x007F sync, so the stock watchdogs would reconnect a healthy
# session.  timeOut() treats 0 as expired, so "disable" means a huge timeout.
sub relax_watchdogs {
	$timeout{play}{time} = time;
	$timeout{play}{timeout} = 86400;
	$timeout{maplogin}{time} = time;
	$timeout{maplogin}{timeout} = 86400;
}

_add_hooks(
	['in_game', sub { relax_watchdogs(); message "charfix: watchdogs relaxed (play/maplogin = 86400)\n", "info"; }],
	['Network::Receive::map_changed', sub { relax_watchdogs(); }],
);

# RoRe only starts streaming other actors to a client that sent
# CZ_NOTIFY_ACTORINIT (0x007D) at the right moment. The single send in
# drive_map_entry often lands too early and the map stays empty (no players,
# no monsters) even though the character walked in fine. Re-send it a few
# times after entering the game instead of guessing one timing.
my $notify_left = 0;
my $next_notify = 0;
_add_hook('in_game', sub {
	$notify_left = 5;
	$next_notify = 0;
});
_add_hook('AI_pre', sub {
	return unless ($net && $messageSender && $notify_left > 0);
	return unless ($net->getState() == Network::IN_GAME());
	my $now = time;
	return if ($now < $next_notify);
	$messageSender->sendMapLoaded();
	$notify_left--;
	$next_notify = $now + 2;
	message "charfix: re-sent CZ_NOTIFY_ACTORINIT ($notify_left left)\n", "info";
});

# RoRe drops a session that stops sending the client tick. Send
# CZ_TICK (0x0360, u32 ms) every 10 s from mainLoop_pre so the session stays
# alive even when AI is paused.
my $next_tick = 0;
_add_hook('mainLoop_pre', sub {
	return unless ($net && $messageSender && $net->getState() == Network::IN_GAME());
	my $now = time;
	return if ($now < $next_tick);
	$next_tick = $now + 10;
	eval {
		$messageSender->sendToServer(pack('v V', 0x0360, int($now * 1000) & 0xFFFFFFFF));
	};
});

# CZ_PING (0x0B1C, 2 bytes). The real client sends "1c 0b" every ~25-35 s.
# rAthena declares PACKET_CZ_PING_LIVE but has no parse handler, so there is no
# reply; ZC_PING_LIVE (0x0B1D) is the server's own 30 s write-idle keepalive,
# not a pong. Send every 25 s to match the client, but do NOT expect 0x0B1D and
# do NOT treat its absence as the cause of 0x0C57 code 20.
my $next_ping = 0;
_add_hook('mainLoop_pre', sub {
	return unless ($net && $messageSender && $net->getState() == Network::IN_GAME());
	my $now = time;
	return if ($now < $next_ping);
	$next_ping = $now + 25;
	eval {
		$messageSender->sendToServer(pack('v', 0x0B1C));
	};
});

# ---------------------------------------------------------------------------
# Movement driver
# ---------------------------------------------------------------------------
# OpenKore's own routing cannot be used: the server never echoes our steps, so
# $char->{pos} never advances and every route ends with "Stuck at ...". The
# driver below owns walking and attacking:
#
#   * /goto target (control channel) has priority - used to prove server-side
#     movement, e.g. walk onto a portal cell and watch the map change
#   * nearest monster within 14 cells: step one cell toward it, then attack
#   * otherwise roam with a random short hop
#
# Every step is a raw CZ_REQUEST_MOVE2 (0x035F) with a real direction nibble,
# and our own position model is advanced with it.

our $goto_target;        # optional {x=>,y=>} target from an external control bridge
our $stand_until = 0;    # pause walking for a moment after standing up from rest
our $step_interval = 0.4;    # seconds between our steps
our $attack_interval = 1.0;  # seconds between re-sends of the attack packet

my $next_step = 0;
my $roam_target;          # {x=>,y=>} far spot the roam walks to
my $roam_since = 0;       # when that spot was chosen (re-pick after 60 s)
my $next_byte = 0;        # next heartbeat

# The user's settings-panel values, saved while OpenKore's AI runs with
# route_randomWalk forced to 0 (AI_pre/AI_post hooks at the bottom). The
# driver reads them through _user_cfg so it never sees the forced 0.
my %user_switch;
sub _user_cfg {
	my ($key) = @_;
	return exists $user_switch{$key} ? $user_switch{$key} : $config{$key};
}
my %atk_sent;             # monsterID => earliest time for the next attack send
my %attack_since;         # monsterID => when we started standing next to it
my $last_atk_log = 0;

sub _cheb {
	my ($dx, $dy) = @_;
	$dx = abs($dx);
	$dy = abs($dy);
	return $dx > $dy ? $dx : $dy;
}

sub _can_step {
	return 0 unless ($net && $messageSender);
	return 0 unless ($char && $char->{pos} && defined $char->{pos}{x} && $char->{pos}{x} > 0);
	return 0 unless ($net->getState() == Network::IN_GAME());
	return 1;
}

# RO facing: 0=S 1=SW 2=W 3=NW 4=N 5=NE 6=E 7=SE
sub _dir_of {
	my ($dx, $dy) = @_;
	return 4 if ($dx == 0 && $dy < 0);
	return 0 if ($dx == 0 && $dy > 0);
	return 6 if ($dy == 0 && $dx > 0);
	return 2 if ($dy == 0 && $dx < 0);
	return 5 if ($dx > 0 && $dy < 0);
	return 7 if ($dx > 0 && $dy > 0);
	return 3 if ($dx < 0 && $dy < 0);
	return 1 if ($dx < 0 && $dy > 0);
	return 0;
}

# CZ_REQUEST_MOVE2: 3 coordinate bytes, same packing as the official client.
sub _move_packet {
	my ($x, $y, $dir) = @_;
	my $b0 = ($x >> 2) & 0xFF;
	my $b1 = (($x & 0x03) << 6) | (($y >> 4) & 0x3F);
	my $b2 = (($y & 0x0F) << 4) | ($dir & 0x0F);
	return pack('v C3', 0x035F, $b0, $b1, $b2);
}

# Move one cell toward ($tx,$ty). Returns 1 when a packet was sent.
sub step_to {
	my ($tx, $ty) = @_;
	my ($x, $y) = ($char->{pos}{x}, $char->{pos}{y});
	my $nx = $x + ($tx <=> $x);
	my $ny = $y + ($ty <=> $y);
	return 0 if ($nx == $x && $ny == $y);
	my $pkt = _move_packet($nx, $ny, _dir_of($nx - $x, $ny - $y));
	eval {
		$messageSender->sendToServer($pkt);
		$char->{pos}{x} = $nx;
		$char->{pos}{y} = $ny;
		$char->{pos_to} = { x => $nx, y => $ny };
	};
	return 0 if $@;
	return 1;
}

# Is this monster fighting us? (it hit or missed us)
sub _attacks_me {
	my ($m) = @_;
	return ($m->{dmgToYou} || $m->{missedYou}) ? 1 : 0;
}

# May the driver go for this monster? Follows the settings panel:
#   attackAuto 0 = never chase, 1 = only monsters fighting us, 2 = any;
#   mon_control (panel's per-monster choice): attack_auto -1 = never,
#   0 = only when it fights us; attack_lvl = minimum own level.
sub _may_attack {
	my ($m, $mode) = @_;
	return 0 unless $mode;
	my $fighting = _attacks_me($m);
	return $fighting if ($mode == 1);
	my $rule = Misc::mon_control($m->{name}, $m->{nameID}) || {};
	my $auto = defined $rule->{attack_auto} ? $rule->{attack_auto} : 1;
	return 0 if ($auto < 0);
	return $fighting if ($auto == 0);
	return $fighting if ($rule->{attack_lvl} && $char->{lv} && $char->{lv} < $rule->{attack_lvl});
	return 1;
}

sub _nearest_monster {
	my ($max, $mode) = @_;
	$max ||= 14;
	$mode = 2 unless defined $mode;
	my ($best, $bd);
	foreach my $m (values %monsters) {
		next unless ($m && $m->{pos_to} && defined $m->{pos_to}{x} && $m->{pos_to}{x} > 0);
		next unless _may_attack($m, $mode);
		my $d = _cheb($m->{pos_to}{x} - $char->{pos}{x}, $m->{pos_to}{y} - $char->{pos}{y});
		next if $d > $max;
		($best, $bd) = ($m, $d) if (!defined $bd || $d < $bd);
	}
	return ($best, $bd);
}

_add_hook('AI_pre', sub {
	my $now = time;

	# Heartbeat: proves the plugin is alive even when every branch returns.
	if ($now >= $next_byte) {
		$next_byte = $now + 10;
		my $pos = ($char && $char->{pos} && defined $char->{pos}{x})
			? "$char->{pos}{x},$char->{pos}{y}" : 'none';
		my $g = $goto_target ? "$goto_target->{x},$goto_target->{y}" : '-';
		# Diagnostics: what the driver and OpenKore's AI are doing.
		my $mode = _user_cfg('attackAuto');
		my ($nm, $nd) = eval { _nearest_monster(30, 2) };
		my $err = $@ ? ' ERR=' . (split /\n/, $@)[0] : '';
		my $near = $nm
			? sprintf('%s(%d) d=%d may=%d', $nm->{name} // '?', $nm->{nameID} // 0, $nd,
				_may_attack($nm, defined $mode ? int($mode) : 2))
			: '-';
		# Every monster we know of: name#id@x,y distance, may-attack flag.
		my @seen;
		eval {
			for my $m (values %monsters) {
				next unless $m;
				my $p = $m->{pos_to} || {};
				my $d = (defined $p->{x} && $char->{pos})
					? _cheb(($p->{x} || 0) - $char->{pos}{x}, ($p->{y} || 0) - $char->{pos}{y}) : -1;
				my $may = eval { _may_attack($m, defined $mode ? int($mode) : 2) };
				push @seen, sprintf('%s#%s@%s,%s d=%d may=%s', $m->{name} // '?', $m->{nameID} // '?',
					$p->{x} // '?', $p->{y} // '?', $d, defined $may ? $may : 'E');
				last if @seen >= 5;
			}
		};
		$near .= ' [' . join('; ', @seen) . ']' . $err;
		my $ai = eval { join(',', grep { defined } (AI::action(), AI::action(1), AI::action(2))) } || '-';
		message "charfix: alive pos=$pos goto=$g monsters=" . scalar(keys %monsters)
			. " attack=" . ($mode // '') . " roam=" . (_user_cfg('route_randomWalk') // '')
			. " near=$near ai=$ai\n", "info";
	}

	return unless _can_step();
	return if $now < $next_step;
	return if ($stand_until && $now < $stand_until);

	# Nothing for this driver to do (chase and roam off, no /goto): leave the
	# character to OpenKore. Standing it up here every second, while
	# OpenKore sat down to rest at low HP, made it sit/stand once a second.
	my $chase_on = !defined $config{charfix_chase} || $config{charfix_chase} ne '0';
	my $roam_on  = _roam_enabled();
	return unless ($goto_target || $chase_on || $roam_on);

	# A sitting character ignores move requests, exactly like the real client.
	if ($char->{sitting}) {
		# OpenKore sat down on purpose (resting for HP/SP, idle sit): do not
		# fight it. Only an explicit /goto stands the character up.
		return if (!$goto_target && (AI::inQueue('sitAuto') || AI::inQueue('sitting')));
		eval { $messageSender->sendAction(pack('V', 0), Network::PacketParser::ACTION_STAND()) };
		$next_step = $now + 1;
		return;
	}

	# 1) explicit destination (control channel / portal test)
	if ($goto_target) {
		my ($gx, $gy) = ($goto_target->{x}, $goto_target->{y});
		if ($char->{pos}{x} == $gx && $char->{pos}{y} == $gy) {
			message "charfix: goto done $gx,$gy\n", "info";
			$goto_target = undef;
			return;
		}
		if (step_to($gx, $gy)) {
			$next_step = $now + $step_interval;
			if ($char->{pos}{x} == $gx && $char->{pos}{y} == $gy) {
				message "charfix: goto done $gx,$gy\n", "info";
				$goto_target = undef;
			}
		} else {
			$goto_target = undef;
		}
		return;
	}

	# 2) chase and attack the nearest monster
	# attackAuto is the settings panel's "fight" mode (see _may_attack).
	my $attack_mode = defined _user_cfg('attackAuto') ? int(_user_cfg('attackAuto')) : 2;
	if ($attack_mode > 0 && (!defined $config{charfix_chase} || $config{charfix_chase} ne '0')) {
		my $range = (defined $config{charfix_target_range} && $config{charfix_target_range} =~ /^\d+$/) ? $config{charfix_target_range} : 13;
		my ($m, $d) = _nearest_monster($range, $attack_mode);
		if ($m) {
			my $id = $m->{ID};
			my $mx = $m->{pos_to}{x};
			my $my = $m->{pos_to}{y};
			# Attack range is Chebyshev, not Manhattan: (2,0) is two cells
			# away and the server rejects the attack, (1,1) is in range.
			my $cheb = _cheb($mx - $char->{pos}{x}, $my - $char->{pos}{y});
			if ($cheb <= 1) {
				my $t = $atk_sent{$id} || 0;
				if ($now >= $t) {
					$atk_sent{$id} = $now + $attack_interval;
					eval { $char->sendAttack($id) };
					if ($now >= $last_atk_log) {
						$last_atk_log = $now + 5;
						my $shown = (defined $id && length($id) == 4) ? unpack('V', $id) : $id;
						message "charfix: attack $shown (d=$cheb)\n", "info";
					}
				}
				# Parked next to it but nothing happens: our position model
				# probably drifted after a rejected step, so shift to another
				# adjacent cell to resync with the server.
				my $since = $attack_since{$id};
				if (!defined $since) {
					$attack_since{$id} = $now;
				} elsif ($now - $since > 8) {
					$attack_since{$id} = $now;
					my @shift = ([-1,-1], [-1,0], [-1,1], [0,-1], [0,1], [1,-1], [1,0], [1,1]);
					my $c = $shift[int(rand(scalar(@shift)))];
					if (step_to($mx + $c->[0], $my + $c->[1])) {
						$next_step = $now + $step_interval;
						return;
					}
				}
				$next_step = $now + 0.2;
				return;
			}
			$attack_since{$id} = undef;
			if (step_to($mx, $my)) {
				$next_step = $now + $step_interval;
				return;
			}
		}
	}

	# 3) roam: walk to a far random spot to find monsters. The old roam was a
	# +-2 cell jiggle around the same point, so on a 400x400 field with a
	# ~14 cell view the bot only fought what wandered next to it.
	return unless _roam_enabled();
	# The panel's "random walk" switch.
	return if (defined _user_cfg('route_randomWalk') && _user_cfg('route_randomWalk') eq '0');
	my ($x, $y) = ($char->{pos}{x}, $char->{pos}{y});
	if (!$roam_target || ($x == $roam_target->{x} && $y == $roam_target->{y})
		|| $now - $roam_since > 60) {
		$roam_target = _pick_roam_target($x, $y);
		$roam_since = $now;
		return unless $roam_target;
	}
	my $next = _walkable_step($x, $y, $roam_target->{x}, $roam_target->{y});
	if (!$next) {
		# Blocked (wall, water): choose another destination next time.
		$roam_target = undef;
		$next_step = $now + 0.5;
		return;
	}
	if (step_to(@$next)) {
		$next_step = $now + $step_interval;
	}
});

# Walkable cell on this field? Without field data, assume yes.
sub _walkable {
	my ($x, $y) = @_;
	return 0 if ($x < 1 || $y < 1);
	return 1 unless ($field && $field->can('isWalkable'));
	my $ok = eval { $field->isWalkable($x, $y) };
	return $@ ? 1 : ($ok ? 1 : 0);
}

# A random walkable spot 15-35 cells away.
sub _pick_roam_target {
	my ($x, $y) = @_;
	my $w = ($field && $field->width()) ? $field->width() - 2 : 1021;
	my $h = ($field && $field->height()) ? $field->height() - 2 : 1021;
	for (1 .. 40) {
		my $r = 15 + int(rand(21));
		my $a = rand(6.2831853);
		my $tx = int($x + $r * cos($a));
		my $ty = int($y + $r * sin($a));
		next if ($tx < 2 || $ty < 2 || $tx > $w || $ty > $h);
		return { x => $tx, y => $ty } if _walkable($tx, $ty);
	}
	return undef;
}

# Next cell toward (tx,ty) that is walkable: straight/diagonal first, then
# the two axis-only moves, so a wall corner does not stop the walk.
sub _walkable_step {
	my ($x, $y, $tx, $ty) = @_;
	my $dx = $tx <=> $x;
	my $dy = $ty <=> $y;
	for my $c ([$dx, $dy], [$dx, 0], [0, $dy]) {
		next if ($c->[0] == 0 && $c->[1] == 0);
		my ($nx, $ny) = ($x + $c->[0], $y + $c->[1]);
		return [$nx, $ny] if _walkable($nx, $ny);
	}
	return undef;
}

# OpenKore's own walking/attacking must not run in parallel: it would send
# move packets computed from a position it cannot verify, and the two drivers
# would fight over the character. The AI itself stays enabled so the rest of
# the bot (status, inventory, chat) still works.
#
# The two switches used to be set to 0 for good on every map entry, which
# threw away what the user chose in the settings panel (the panel then showed
# them off after a reopen, and the driver ignored them). Now they are 0 only
# while OpenKore's AI runs (AI_pre .. AI_post) and the user's values are back
# right after. This hook is registered after the driver's AI_pre, so the
# driver still reads the user's values (%user_switch is declared at the top).
#
# attackAuto is NOT zeroed any more: the chase above never reached an attack
# on its own (no "charfix: attack" in any log), every kill came from
# OpenKore's attack AI, and turning that off left the bot not fighting at all.
# A disconnect at 14:41 with OpenKore's attack off also showed it was not
# the cause of the drops.
#
# OpenKore's random walk is NOT "Stuck" either: with charfix_roam 0 it walks
# long routes smoothly and fights on the way (logs 14:06-14:18, and the
# rore-runtime copy that runs the stock plugin). The one-cell-per-0.4 s roam
# of this driver looked like walk-stop-walk. So OpenKore walks, and its
# random walk is held off only while this driver's own roam is switched on
# (charfix_roam 1), so the two never walk at the same time.
_add_hook('AI_pre', sub {
	return if !_roam_enabled() && !%user_switch;
	# Still holding values: the last AI pass died before AI_post. Keep them,
	# or the zeros would be saved as the user's choice.
	%user_switch = (route_randomWalk => $config{route_randomWalk})
		unless %user_switch;
	$config{route_randomWalk} = 0
		if _roam_enabled();
});
_add_hook('AI_post', sub {
	return unless %user_switch;
	$config{$_} = $user_switch{$_} for keys %user_switch;
	%user_switch = ();
});
_add_hook('in_game', sub {
	message "charfix: movement driver owns walking/attacking (attackAuto=" . ($config{attackAuto} // '') .
		" route_randomWalk=" . ($config{route_randomWalk} // '') . " from the settings)\n", "info";
});

# ---------------------------------------------------------------------------
# Post-rest pause
# ---------------------------------------------------------------------------
# After OpenKore's sitAuto stands the character up (HP recovered), hold walking
# for a moment instead of stepping off immediately. The native random walk is
# cancelled while the pause lasts; the driver above has its own guard.
my $was_sitting = 0;
my %stand_saved;

sub _stand_delay {
    my $lo = $config{charfix_stand_delay_min};
    my $hi = $config{charfix_stand_delay_max};
    $lo = 0.6 unless (defined $lo && $lo =~ /^\d+(?:\.\d+)?$/);
    $hi = 1.3 unless (defined $hi && $hi =~ /^\d+(?:\.\d+)?$/);
    $lo += 0;
    $hi += 0;
    $hi = $lo if $hi < $lo;
    return $lo + ($hi > $lo ? rand($hi - $lo) : 0);
}

_add_hook('AI_pre', sub {
    my $now = time;
    my $sitting = ($char && $char->{sitting}) ? 1 : 0;

    if ($was_sitting && !$sitting) {
        my $delay = _stand_delay();
        $stand_until = $now + $delay;
        message sprintf("charfix: rest over -- waiting %.1fs before walking\n", $delay), "info";
    }
    $was_sitting = $sitting;

    return unless ($stand_until && $now < $stand_until);

    # With the native random walk (charfix_roam 0) OpenKore would step off at
    # once: cancel its route/move and keep random walk off until the pause ends.
    return if _roam_enabled();
    if (!%stand_saved) {
        $stand_saved{route_randomWalk} = $config{route_randomWalk};
    }
    $config{route_randomWalk} = 0;
    AI::dequeue() while (AI::is('move') || AI::is('route'));
});

_add_hook('AI_post', sub {
    return unless %stand_saved;
    $config{route_randomWalk} = $stand_saved{route_randomWalk};
    %stand_saved = ();
});

sub on_unload {
	for my $h (@all_hooks) {
		Plugins::delHooks($h) if $h;
	}
	@all_hooks = ();
}

1;
