package Network::Shield::RoRe::Control;

# Server control frames for RoRe: 0x0C54 RSHB, 0x0C58 RSUP, 0x0C5A RSMC,
# 0x0C5C renderer flags. LiveProof (0x0C5B) is handled separately.

use strict;
use Network::Shield::RoRe::Crypto ();
use Network::Shield::RoRe::LiveProof ();

sub new {
    my ($class, $provider, $proto, $build) = @_;
    return bless {
        provider => $provider,
        proto => $proto,
        build => $build,
        unitpos_counter => 0,
    }, $class;
}

sub on_packet {
    my ($self, $pkt) = @_;
    return 1 unless defined($pkt) && length($pkt) >= 2;
    my $op = unpack('v', substr($pkt, 0, 2));

    if ($op == 0x0C54) {
        return 1 unless length($pkt) >= 20;
        my $challenge = substr($pkt, 4, 16);
        my $data = 'RS-HB-1'
            . $self->{proto}{client_pub}
            . $self->{proto}{server_pub}
            . $challenge
            . $self->{build}->exe_hash
            . $self->{build}->dll_hash
            . $self->{build}->grf_hash;
        my $mac = Network::Shield::RoRe::Crypto::hmac_sha256($self->{build}->attest_key, $data);
        $self->{provider}->send_packet('RSHB' . $challenge . $mac);
        return 1;
    }

    if ($op == 0x0C58) {
        return 1 unless length($pkt) >= 28;
        my ($qid, $unit) = unpack('V2', substr($pkt, 4, 8));
        my $nonce = substr($pkt, 12, 16);
        $self->{unitpos_counter}++;

        my $p = 'RSUP' . pack('V2', $qid, $unit) . $nonce;
        $p .= pack('C', 2) . "\0" . pack('v', 0); # status=2, range=0
        $p .= pack('V', 0);                         # elapsed_ms
        $p .= "\0" x 28;                             # 36..64
        $p .= pack('V', $self->{unitpos_counter} & 0xFFFFFFFF);
        my $mac = Network::Shield::RoRe::Crypto::hmac_sha256(
            $self->{build}->attest_key,
            'RS-UP-1' . $self->{proto}{client_pub} . $self->{proto}{server_pub}
            . substr($p, 0, 68));
        $self->{provider}->send_packet($p . $mac);
        return 1;
    }

    if ($op == 0x0C5C) {
        return 1 unless length($pkt) >= 8;
        my $raw = unpack('V', substr($pkt, 4, 4));
        $self->{provider}->{render_flags} = $raw & 0x7;
        $self->{provider}->{render_flag_64} = 1 if $raw & 0x10000;
        return 1;
    }

    if ($op == 0x0C5A) {
        return 1 unless length($pkt) >= 36;
        my ($seq, $kind, $rva, $size) = unpack('V4', substr($pkt, 4, 16));
        my $nonce = substr($pkt, 20, 16);
        my ($digest, $base, $image_size, $status) = $self->{build}->memcheck($kind, $rva, $size);
        $digest = "\0" x 32 unless defined($digest);
        my $flags = defined($self->{provider}{render_flags})
            ? $self->{provider}{render_flags} : 0x07;
        my $p = 'RSMC' . pack('V', $seq) . pack('C', $kind) . pack('C', $status) . "\0\0"
            . pack('V2', $rva, $size)
            . pack('V2', $base || 0, $image_size || 0)
            . $nonce . $digest
            . pack('V', $flags)
            . pack('V', 0);
        my $mac = Network::Shield::RoRe::Crypto::hmac_sha256(
            $self->{build}->attest_key,
            'RS-MC-1' . $self->{proto}{client_pub} . $self->{proto}{server_pub}
            . substr($p, 0, 84));
        $self->{provider}->send_packet($p . $mac);
        return 1;
    }

    if ($op == 0x0C5B) {
        my $proto = $self->{proto};
        my $build = $self->{build};
        return 0 unless $proto && $build && $proto->{keys};
        my ($frame, $prev) = $self->{provider}->liveproof_frames;
        my $ans = Network::Shield::RoRe::LiveProof::answer(
            $pkt,
            attest => $build->attest_key,
            conn => $proto->{client_pub} . $proto->{server_pub},
            memory => $self->{provider}->liveproof_memory,
            host => [
                $self->{provider}->liveproof_tick,
                $frame,
                defined($self->{provider}{render_flags})
                    ? $self->{provider}{render_flags} : 0x07,
            ],
            frame_now => $frame,
            frame_prev => $prev,
            c2s => $proto->{keys}{c2s},
            s2c => $proto->{keys}{s2c},
        );
        $self->{provider}->send_packet($ans) if defined $ans;
        return 1;
    }

    if ($op == 0x0C57) {
        my $text = substr($pkt, 4);
        $text =~ s/[^\x20-\x7E]//g;
        warn "RoRe server notice: $text\n" if length($text);
        return 1;
    }

    # 0x0C5A RSMC and 0x0C5B RSLP are not answered yet.
    return 0;
}

1;
