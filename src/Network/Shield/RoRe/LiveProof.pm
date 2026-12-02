package Network::Shield::RoRe::LiveProof;

# 0x0C5B LiveProof: the sandboxed "RSLP" program VM and answer builder.
# Ported from tools/python/liveproof_vm.py and rslp_build.py.
#
# The server sends a small blob; the client removes a SHA-256 keystream,
# permutes the opcode bytes, executes the program over the loaded PE images
# and answers with a 116-byte "RSLP" record. The MAC is bound to the session
# record keys (K2 = HMAC(AttestKey, "RS-LP-K2" || c2s || s2c)).

use strict;
use Time::HiRes ();
use Network::Shield::RoRe::Crypto ();

use constant {
    DOMAIN_SHUFFLE   => 0x50,
    DOMAIN_KEYSTREAM => 0x4B,
    MAX_STEPS        => 0x100,
    MAX_BACK_JUMPS   => 0x40,
    MAX_BYTES        => 0x4000,
    NO_FAULT         => 0xFF,
};

use constant {
    OP_HALT     => 0,
    OP_LDI      => 1,
    OP_LD8      => 2,
    OP_LD16     => 3,
    OP_LD32     => 4,
    OP_MOV      => 5,
    OP_ADD      => 6,
    OP_SUB      => 7,
    OP_XOR      => 8,
    OP_AND      => 9,
    OP_OR       => 10,
    OP_MUL      => 11,
    OP_ADDI     => 12,
    OP_XORI     => 13,
    OP_ANDI     => 14,
    OP_MULI     => 15,
    OP_ROL      => 16,
    OP_SHR      => 17,
    OP_TEST     => 18,
    OP_HASHREG  => 19,
    OP_HASHMEM  => 20,
    OP_HASHRANGE => 21,
    OP_WALK     => 22,
    OP_HOST     => 23,
    OP_SETOUT   => 24,
    OP_JNZ      => 25,
    OP_DJNZ     => 26,
    OP_NOP      => 27,
    OP_SKIP4    => 28,
};

my %OPERANDS = (
    OP_HALT() => 0, OP_NOP() => 0, OP_SKIP4() => 0,
    OP_LDI() => 5,
    OP_LD8() => 6, OP_LD16() => 6, OP_LD32() => 6,
    OP_MOV() => 2, OP_ADD() => 2, OP_SUB() => 2, OP_XOR() => 2, OP_AND() => 2,
    OP_OR() => 2, OP_MUL() => 2,
    OP_ADDI() => 5, OP_XORI() => 5, OP_ANDI() => 5, OP_MULI() => 5,
    OP_SHR() => 2, OP_ROL() => 2,
    OP_TEST() => 1,
    OP_HASHREG() => 1,
    OP_HASHMEM() => 6,
    OP_HASHRANGE() => 7,
    OP_WALK() => 7,
    OP_HOST() => 2,
    OP_SETOUT() => 2,
    OP_JNZ() => 3, OP_DJNZ() => 3,
);

my %LOAD_SIZE = (OP_LD8() => 1, OP_LD16() => 2, OP_LD32() => 4);

# ---------------------------------------------------------------------------
# 32-bit helpers (exact on 32-bit Perl: no >2^32 intermediate)
# ---------------------------------------------------------------------------

sub _add32 {
    my ($x, $y) = @_;
    my $lo = ($x & 0xFFFF) + ($y & 0xFFFF);
    my $hi = ($x >> 16) + ($y >> 16) + ($lo >> 16);
    return ((($hi & 0xFFFF) << 16) | ($lo & 0xFFFF)) & 0xFFFFFFFF;
}

sub _sub32 {
    my ($x, $y) = @_;
    my $lo = ($x & 0xFFFF) - ($y & 0xFFFF);
    my $hi = ($x >> 16) - ($y >> 16);
    if ($lo < 0) { $lo += 0x10000; $hi -= 1; }
    return ((($hi & 0xFFFF) << 16) | ($lo & 0xFFFF)) & 0xFFFFFFFF;
}

sub _mul32 {
    my ($x, $y) = @_;
    my $x0 = $x & 0xFFFF;
    my $x1 = ($x >> 16) & 0xFFFF;
    my $y0 = $y & 0xFFFF;
    my $y1 = ($y >> 16) & 0xFFFF;
    my $p0 = $x0 * $y0;
    my $lo = $p0 & 0xFFFF;
    my $t = (($x0 * $y1) & 0xFFFF) + (($x1 * $y0) & 0xFFFF) + ($p0 >> 16);
    my $hi = $t & 0xFFFF;
    return (($hi << 16) | $lo) & 0xFFFFFFFF;
}

sub _rol32 {
    my ($v, $c) = @_;
    $c &= 31;
    return $v & 0xFFFFFFFF if $c == 0;
    my $lo = $v & 0xFFFF;
    my $hi = ($v >> 16) & 0xFFFF;
    my ($nlo, $nhi);
    if ($c < 16) {
        $nlo = (($lo << $c) | ($hi >> (16 - $c))) & 0xFFFF;
        $nhi = (($hi << $c) | ($lo >> (16 - $c))) & 0xFFFF;
    } else {
        my $d = $c - 16;
        if ($d == 0) {
            ($nlo, $nhi) = ($hi, $lo);
        } else {
            $nlo = (($hi << $d) | ($lo >> (16 - $d))) & 0xFFFF;
            $nhi = (($lo << $d) | ($hi >> (16 - $d))) & 0xFFFF;
        }
    }
    return (($nhi << 16) | $nlo) & 0xFFFFFFFF;
}

# ---------------------------------------------------------------------------
# Key stream / opcode permutation
# ---------------------------------------------------------------------------

sub _block {
    my ($seed, $domain, $counter) = @_;
    return Network::Shield::RoRe::Crypto::sha256(
        $seed . chr($domain) . pack('V', $counter & 0xFFFFFFFF));
}

sub derive_seed {
    my ($attest, $conn64, $slot, $hdr16) = @_;
    return undef unless defined($conn64) && length($conn64) == 64;
    return undef unless defined($hdr16) && length($hdr16) == 16;
    return Network::Shield::RoRe::Crypto::hmac_sha256(
        $attest, 'RS-LP-S' . $conn64 . pack('V', $slot & 0xFFFFFFFF) . $hdr16);
}

sub permutation {
    my ($seed) = @_;
    my @table = (0 .. 255);
    my $counter = 0;
    my $block = _block($seed, DOMAIN_SHUFFLE, $counter++);
    my $idx = 0;
    for (my $i = 0xFF; $i > 0; $i--) {
        if ($idx == 8) {
            $block = _block($seed, DOMAIN_SHUFFLE, $counter++);
            $idx = 0;
        }
        my $j = unpack('V', substr($block, $idx * 4, 4)) % ($i + 1);
        $idx++;
        @table[$i, $j] = @table[$j, $i];
    }
    return \@table;
}

sub opcode_table {
    my ($seed) = @_;
    my $table = permutation($seed);
    my @inv = (0xFF) x 256;
    for my $i (0 .. 28) {
        $inv[$table->[$i]] = $i;
    }
    return \@inv;
}

sub xor_keystream {
    my ($data, $seed) = @_;
    my $out = '';
    my $off = 0;
    my $counter = 0;
    while ($off < length($data)) {
        my $block = _block($seed, DOMAIN_KEYSTREAM, $counter++);
        my $n = length($data) - $off;
        $n = 32 if $n > 32;
        $out .= substr($data, $off, $n) ^ substr($block, 0, $n);
        $off += $n;
    }
    return $out;
}

sub decode_blob { return xor_keystream($_[0], $_[1]) }
sub encode_blob { return xor_keystream($_[0], $_[1]) }

sub assemble {
    my ($ops, $seed) = @_;
    my $table = permutation($seed);
    my $out = '';
    my $i = 0;
    while ($i < @$ops) {
        my $op = $ops->[$i];
        return undef unless exists $OPERANDS{$op};
        $out .= chr($table->[$op]);
        my $n = $OPERANDS{$op};
        for my $k (1 .. $n) {
            return undef if $i + $k >= @$ops;
            $out .= chr($ops->[$i + $k] & 0xFF);
        }
        $i += 1 + $n;
    }
    return $out;
}

# ---------------------------------------------------------------------------
# VM memory
# ---------------------------------------------------------------------------

sub _mem_read {
    my ($mem, $addr, $size) = @_;
    return undef if $size < 0;
    return '' if $size == 0;
    my $overlay = $mem->{overlay} || [];
    my $out = '';
    my $cur = $addr;
    my $left = $size;
    while ($left > 0) {
        my $hit = 0;
        for my $e (@$overlay) {
            my ($va, $data) = @$e;
            if ($va <= $cur && $cur < $va + length($data)) {
                my $n = $va + length($data) - $cur;
                $n = $left if $n > $left;
                $out .= substr($data, $cur - $va, $n);
                $cur += $n;
                $left -= $n;
                $hit = 1;
                last;
            }
        }
        next if $hit;
        my $got = _base_read($mem, $cur, $left);
        return undef unless defined $got;
        $out .= $got;
        last;
    }
    return $out;
}

sub _base_read {
    my ($mem, $addr, $size) = @_;
    for my $r (@{$mem->{regions}}) {
        my ($base, $data) = @$r;
        if ($base <= $addr && $addr + $size <= $base + length($data)) {
            return substr($data, $addr - $base, $size);
        }
    }
    return undef;
}

sub memory_for_build {
    my ($build, $identity) = @_;
    my @regions;
    for my $kind (0, 1) {
        my ($img, $base) = $build->pe_image($kind);
        push @regions, [$base, $img] if defined $img;
    }
    my $id = $identity || {};
    my $map = defined($id->{map}) ? $id->{map} : '';
    $map = substr($map, 0, 16);
    $map .= "\0" x (16 - length($map));
    my @overlay = (
        [0x15D4700, pack('V', 0xFFFFFFFF)],
        [0x15D4704, pack('V', ($id->{aid} || 0) & 0xFFFFFFFF)],
        [0x15D4708, pack('V', ($id->{gid} || 0) & 0xFFFFFFFF)],
        [0x15D470C, $map],
        [0x15D4750, "\x01"],
        [0x15D4758, "\x01"],
        [0x15D47F0, "\0\0\0\0"],
    );
    return { regions => \@regions, overlay => \@overlay };
}

# ---------------------------------------------------------------------------
# VM execution
# ---------------------------------------------------------------------------

sub run {
    my ($blob, $seed, $dword, $hdr16, $mem, $host) = @_;
    $mem ||= { regions => [] };
    $host ||= [0, 0, 0];
    my $hashbuf = 'RS-LP-T' . pack('V', $dword & 0xFFFFFFFF) . $hdr16;
    my $program = xor_keystream($blob, $seed);
    my $inv = opcode_table($seed);
    my $len = length($program);

    my @regs = (0) x 8;
    my @outputs = (0) x 4;
    my ($pc, $steps, $back, $budget, $memops) = (0, 0, 0, 0, 0);
    my $status = 0;
    my $fault = NO_FAULT;

    my $read = sub {
        my ($addr, $size) = @_;
        $budget += $size;
        return undef if $budget > MAX_BYTES;
        my $d = _mem_read($mem, $addr & 0xFFFFFFFF, $size);
        $memops++ if defined $d;
        return $d;
    };
    my $raw = sub { return _mem_read($mem, $_[0] & 0xFFFFFFFF, $_[1]) };

    OUTER: while (1) {
        if ($steps >= MAX_STEPS) { $status = 1; last; }
        if ($pc >= $len) { $status = 3; last; }
        my $op = $inv->[ord(substr($program, $pc, 1))];
        if ($op == 0xFF) { $status = 3; last; }
        $pc++;
        $steps++;

        if ($op == OP_HALT) { last; }

        if ($op == OP_LDI) {
            if ($pc + 5 > $len) { $status = 3; last; }
            my $d = ord(substr($program, $pc, 1)) & 7;
            $regs[$d] = unpack('V', substr($program, $pc + 1, 4));
            $pc += 5;
            next;
        }

        if (exists $LOAD_SIZE{$op}) {
            if ($pc + 6 > $len) { $status = 3; last; }
            my $d = ord(substr($program, $pc, 1)) & 7;
            my $b = ord(substr($program, $pc + 1, 1)) & 7;
            my $imm = unpack('V', substr($program, $pc + 2, 4));
            $pc += 6;
            my $size = $LOAD_SIZE{$op};
            my $data = $read->(_add32($regs[$b], $imm), $size);
            if (!defined $data) {
                $status = 2;
                $fault = $memops < 0xFE ? $memops : 0xFE;
                last;
            }
            my $v = 0;
            $v = ord($data) if $size == 1;
            $v = unpack('v', $data) if $size == 2;
            $v = unpack('V', $data) if $size == 4;
            $regs[$d] = $v & 0xFFFFFFFF;
            next;
        }

        if ($op == OP_MOV || $op == OP_ADD || $op == OP_SUB || $op == OP_XOR
            || $op == OP_AND || $op == OP_OR || $op == OP_MUL) {
            if ($pc + 2 > $len) { $status = 3; last; }
            my $dst = ord(substr($program, $pc, 1)) & 7;
            my $src = ord(substr($program, $pc + 1, 1)) & 7;
            $pc += 2;
            my $a = $regs[$src];
            my $b = $regs[$dst];
            if ($op == OP_MOV) {
                $regs[$dst] = $a;
            } elsif ($op == OP_ADD) {
                $regs[$dst] = _add32($b, $a);
            } elsif ($op == OP_SUB) {
                $regs[$dst] = _sub32($b, $a);
            } elsif ($op == OP_XOR) {
                $regs[$dst] = ($b ^ $a) & 0xFFFFFFFF;
            } elsif ($op == OP_AND) {
                $regs[$dst] = ($b & $a) & 0xFFFFFFFF;
            } elsif ($op == OP_OR) {
                $regs[$dst] = ($b | $a) & 0xFFFFFFFF;
            } else {
                $regs[$dst] = _mul32($b, $a);
            }
            next;
        }

        if ($op == OP_ADDI || $op == OP_XORI || $op == OP_ANDI || $op == OP_MULI) {
            if ($pc + 5 > $len) { $status = 3; last; }
            my $d = ord(substr($program, $pc, 1)) & 7;
            my $imm = unpack('V', substr($program, $pc + 1, 4));
            $pc += 5;
            my $b = $regs[$d];
            if ($op == OP_ADDI) {
                $regs[$d] = _add32($b, $imm);
            } elsif ($op == OP_XORI) {
                $regs[$d] = ($b ^ $imm) & 0xFFFFFFFF;
            } elsif ($op == OP_ANDI) {
                $regs[$d] = ($b & $imm) & 0xFFFFFFFF;
            } else {
                $regs[$d] = _mul32($b, $imm);
            }
            next;
        }

        if ($op == OP_SHR || $op == OP_ROL) {
            if ($pc + 2 > $len) { $status = 3; last; }
            my $d = ord(substr($program, $pc, 1)) & 7;
            my $cnt = ord(substr($program, $pc + 1, 1)) & 0x1F;
            $pc += 2;
            if ($op == OP_SHR) {
                $regs[$d] = ($regs[$d] >> $cnt) & 0xFFFFFFFF;
            } else {
                $regs[$d] = _rol32($regs[$d], $cnt);
            }
            next;
        }

        if ($op == OP_TEST) {
            if ($pc + 1 > $len) { $status = 3; last; }
            my $d = ord(substr($program, $pc, 1)) & 7;
            $pc += 1;
            $regs[$d] = $regs[$d] ? 1 : 0;
            next;
        }

        if ($op == OP_HASHREG) {
            if ($pc + 1 > $len) { $status = 3; last; }
            my $d = ord(substr($program, $pc, 1)) & 7;
            $pc += 1;
            $hashbuf .= pack('V', $regs[$d] & 0xFFFFFFFF);
            next;
        }

        if ($op == OP_HASHMEM) {
            if ($pc + 6 > $len) { $status = 3; last; }
            my $d = ord(substr($program, $pc, 1)) & 7;
            my $imm = unpack('V', substr($program, $pc + 1, 4));
            my $ln = ord(substr($program, $pc + 5, 1));
            $pc += 6;
            if ($ln > 0x20) { $status = 3; last; }
            my $base = _add32($regs[$d], $imm);
            my $got = 0;
            my $buf = '';
            while ($got < $ln) {
                if ($budget + 1 > MAX_BYTES) { $status = 1; last OUTER; }
                $budget += 1;
                my $one = $raw->(_add32($base, $got), 1);
                if (!defined $one) {
                    $status = 2;
                    $fault = $memops < 0xFE ? $memops : 0xFE;
                    last OUTER;
                }
                last if ord($one) == 0;
                $memops++;
                $buf .= $one;
                $got++;
            }
            $hashbuf .= chr($got) . $buf;
            next;
        }

        if ($op == OP_HASHRANGE) {
            if ($pc + 7 > $len) { $status = 3; last; }
            my $d = ord(substr($program, $pc, 1)) & 7;
            my $imm = unpack('V', substr($program, $pc + 1, 4));
            my $ln = unpack('v', substr($program, $pc + 5, 2));
            $pc += 7;
            if ($ln == 0 || $ln > 0x1000) { $status = 3; last; }
            my $data = $read->(_add32($regs[$d], $imm), $ln);
            if (!defined $data) {
                $status = 2;
                $fault = $memops < 0xFE ? $memops : 0xFE;
                last;
            }
            $hashbuf .= Network::Shield::RoRe::Crypto::sha256($data);
            next;
        }

        if ($op == OP_WALK) {
            if ($pc + 7 > $len) { $status = 3; last; }
            my $dst = ord(substr($program, $pc, 1)) & 7;
            my $b = ord(substr($program, $pc + 1, 1)) & 7;
            my $off1 = unpack('v', substr($program, $pc + 2, 2));
            my $off2 = unpack('v', substr($program, $pc + 4, 2));
            my $limit = ord(substr($program, $pc + 6, 1));
            $pc += 7;
            my $head = $regs[$b] & 0xFFFFFFFF;
            $budget += 4;
            my $node = $read->(_add32($head, $off1), 4);
            if (!defined $node) {
                $status = 2;
                $fault = $memops < 0xFE ? $memops : 0xFE;
                last;
            }
            my $value = 0;
            while ($limit) {
                my $cur = unpack('V', $node);
                last if $cur == 0 || $cur == $head;
                $budget += 8;
                if ($budget > MAX_BYTES) { $status = 1; last OUTER; }
                $node = $raw->(_add32($off2, $cur), 4);
                if (!defined $node) {
                    $status = 2;
                    $fault = $memops < 0xFE ? $memops : 0xFE;
                    last OUTER;
                }
                $value = $cur;
                $limit--;
            }
            $regs[$dst] = $value;
            next;
        }

        if ($op == OP_HOST) {
            if ($pc + 2 > $len) { $status = 3; last; }
            my $d = ord(substr($program, $pc, 1)) & 7;
            my $sel = ord(substr($program, $pc + 1, 1));
            $pc += 2;
            $regs[$d] = $sel < 3 ? ($host->[$sel] & 0xFFFFFFFF) : 0;
            next;
        }

        if ($op == OP_SETOUT) {
            if ($pc + 2 > $len) { $status = 3; last; }
            my $sel = ord(substr($program, $pc, 1)) & 3;
            my $d = ord(substr($program, $pc + 1, 1)) & 7;
            $pc += 2;
            $outputs[$sel] = $regs[$d];
            next;
        }

        if ($op == OP_JNZ || $op == OP_DJNZ) {
            if ($pc + 3 > $len) { $status = 3; last; }
            my $d = ord(substr($program, $pc, 1)) & 7;
            my $rel = unpack('v', substr($program, $pc + 1, 2));
            $rel -= 0x10000 if $rel >= 0x8000;
            $pc += 3;
            if ($op == OP_DJNZ) {
                $regs[$d] = _sub32($regs[$d], 1);
            }
            next if $regs[$d] == 0;
            my $target = $pc + $rel;
            if ($target < 0 || $target >= $len) { $status = 3; last; }
            if ($rel < 0) {
                $back++;
                if ($back > MAX_BACK_JUMPS) { $status = 1; last; }
            }
            $pc = $target;
            next;
        }

        if ($op == OP_NOP) { next; }

        if ($op == OP_SKIP4) {
            $pc += 4;
            if ($pc > $len) { $status = 3; last; }
            next;
        }

        $status = 3;
        last;
    }

    return {
        status  => $status,
        fault   => $fault,
        steps   => $steps > 0xFFFF ? 0xFFFF : $steps,
        digest  => Network::Shield::RoRe::Crypto::sha256($hashbuf),
        outputs => \@outputs,
    };
}

# ---------------------------------------------------------------------------
# RSLP answer
# ---------------------------------------------------------------------------

sub answer {
    my ($request, %a) = @_;
    return undef unless defined($request) && length($request) >= 0x1C;
    return undef unless unpack('v', substr($request, 0, 2)) == 0x0C5B;
    my $total = unpack('v', substr($request, 2, 2));
    my $count = unpack('v', substr($request, 0x18, 2));
    return undef unless $total == length($request)
        && $total == 0x1C + $count
        && $count >= 1 && $count <= 0x200;
    my $slot = unpack('V', substr($request, 4, 4));
    my $hdr = substr($request, 8, 16);
    my $blob = substr($request, 0x1C, $count);
    my $attest = $a{attest};
    my $conn = $a{conn};
    return undef unless defined($attest) && length($attest) == 32;
    return undef unless defined($conn) && length($conn) == 64;

    my $seed = derive_seed($attest, $conn, $slot, $hdr);
    return undef unless defined $seed;
    my $t0 = Time::HiRes::time();
    my $res = run($blob, $seed, $slot, $hdr, $a{memory}, $a{host});
    my $elapsed = defined($a{elapsed_ms}) ? $a{elapsed_ms}
        : int((Time::HiRes::time() - $t0) * 1000) + 1;

    return build_rslp(
        attest => $attest, conn => $conn, slot => $slot, hdr => $hdr,
        result => $res, frame_now => $a{frame_now}, frame_prev => $a{frame_prev},
        elapsed_ms => $elapsed, c2s => $a{c2s}, s2c => $a{s2c});
}

sub build_rslp {
    my (%a) = @_;
    my $attest = $a{attest};
    my $conn = $a{conn};
    my $slot = $a{slot} & 0xFFFFFFFF;
    my $hdr = $a{hdr};
    my $res = $a{result};
    return undef unless defined($attest) && length($attest) == 32;
    return undef unless defined($conn) && length($conn) == 64;
    return undef unless defined($hdr) && length($hdr) == 16;
    return undef unless $res;

    my $ans = 'RSLP'
        . pack('V', $slot)
        . pack('C', $res->{status} & 0xFF)
        . pack('C', $res->{fault} & 0xFF)
        . pack('v', $res->{steps} & 0xFFFF)
        . $res->{digest};

    my $outs = $res->{outputs} || [];
    for my $i (0 .. 3) {
        $ans .= pack('V', ($outs->[$i] || 0) & 0xFFFFFFFF);
    }

    my $delta = (($a{frame_now} || 0) - ($a{frame_prev} || 0)) & 0xFFFFFFFF;
    $ans .= pack('V', $delta);
    $ans .= pack('V', ($a{elapsed_ms} || 0) & 0xFFFFFFFF);
    $ans .= $hdr;

    my $mac_key = $attest;
    my $label = 'RS-LP-1';
    if (defined($a{c2s}) && defined($a{s2c})
        && length($a{c2s}) == 32 && length($a{s2c}) == 32) {
        $mac_key = Network::Shield::RoRe::Crypto::hmac_sha256(
            $attest, 'RS-LP-K2' . $a{c2s} . $a{s2c});
        $label = 'RS-LP-2';
    }
    $ans .= Network::Shield::RoRe::Crypto::hmac_sha256(
        $mac_key, $label . $conn . $ans);
    return $ans;
}

1;
