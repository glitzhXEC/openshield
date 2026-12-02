#########################################################################
#  OpenKore - Packet sending
#  This module contains functions for sending packets to the server.
#
#  This software is open source, licensed under the GNU General Public
#  License, version 2.
########################################################################
# Rune Classic (Thai private server, Gepard Shield 3.0)
package Network::Send::kRO::RuneRO;

use strict;
use base qw(Network::Send::kRO::RagexeRE_2021_11_03);
use Log qw(debug);

# RoPlay's MAP_FLAG_MAGIC (PACKET['ROPLAY']['MAP_FLAG_MAGIC']) - sent as the
# CZ_ENTER clientTime when the server runs the RoPlay map patch.
use constant RO_PLAY_MAP_FLAG => 0x524F504C;

sub new {
	my ($class) = @_;
	my $self = $class->SUPER::new(@_);

	# Rune Classic PIN packet is exactly 10 bytes:
	#   id(2) + AID(4) + 4 encoded digits(4)
	# The inherited definition uses Z*, which appends a NUL terminator and
	# leaves a stray 0x00 in the server's receive buffer.  The server then
	# reads that byte as the start of the next packet header and drops the
	# connection on the following CZ_SELECT_CHAR - the char list arrives,
	# but 0x0066 never gets a 0x0AC5 answer.
	$self->{packet_list}{'08B8'} = ['send_pin_password', 'a4 a4', [qw(accountID pin)]];

	# The client this server was built for sends the 23-byte CZ_ENTER
	# (AID, GID, AuthCode, clientTime, unknown, Sex).  A 19-byte packet is
	# silently dropped - the map server closes the socket without a reply.
	$self->{packet_list}{'0436'} = ['map_login', 'a4 a4 a4 V2 C', [qw(accountID charID sessionID unknown tick sex)]];

	# XKore 2 receives these client->server prelude packets from the viewer.
	# recvpackets_rune.txt marks 0AF5 as 3 bytes, which makes the tokenizer
	# split the real 8-byte packet; define both as 8 bytes so they are
	# consumed as one packet and can be suppressed.
	$self->{packet_list}{'0AF5'} = ['roplay_identify', 'v V', [qw(len magic)]];
	$self->{packet_list}{'0825'} = ['gepard_bypass', 'v V', [qw(len hash)]];

	return $self;
}

# RoPlay map-server connection sequence (MapEngine connect callback):
#
#   0x0AF5 ROPLAY_IDENTIFY  id(2) len(2)=8 magic(4)=0x524F504C
#   0x0825 Gepard bypass    id(2) len(2)=8 hash(4)   (not validated -> 0)
#   0x0436 CZ_ENTER         AID, GID, AuthCode, clientTime=MAP_FLAG_MAGIC,
#                           unknown=0, Sex   (23 bytes)
#
# The client then repeats 0x0AF5 once the accept-enter packet arrives
# (onConnectionAccepted -> sendRoPlayIdentify), which tells the map server
# to flush the rest of the login stream.  See Receive/kRO/RuneRO.pm.
#
# Gepard Shield closes the connection on 0x0436 without the two preceding
# packets, and the auth server wants its own 0x0825 before 0x0064 on login.
sub sendRoPlayIdentify {
	my ($self) = @_;
	$self->sendToServer(pack('v v V', 0x0AF5, 8, RO_PLAY_MAP_FLAG));
	debug "Sent RoPlay identify (0x0AF5)\n", "sendPacket", 2;
}

sub sendMapLogin {
	my ($self, $accountID, $charID, $sessionID, $sex) = @_;
	$sex = 0 if ($sex > 1 || $sex < 0);

	$self->sendRoPlayIdentify();
	$self->sendToServer(pack('v v V', 0x0825, 8, 0));
	$self->sendToServer(pack('v a4 a4 a4 V V C', 0x0436,
		$accountID, $charID, $sessionID, RO_PLAY_MAP_FLAG, 0, $sex));

	debug "Sent RoPlay map login (0x0AF5 + 0x0825 + 0x0436)\n", "sendPacket", 2;
}

1;
