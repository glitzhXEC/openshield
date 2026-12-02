# OpenShield — multi-server shield core

`openshield` is an OpenKore **XKore 0** build with a core shield layer. The
shield logic is a module (`src/Network/Shield*`), not a plugin, and not an
external Python relay.

## Core hooks

`Network::DirectConnection` owns the socket and calls the selected provider:

| Stage | Call | Purpose |
|---|---|---|
| after TCP connect | `connect($host, $port)` | transport handshake / gate setup |
| every outgoing packet | `on_send(\$msg)` then `encode($msg)` | gate/side-channel injection, encryption |
| every incoming chunk | `decode($wire)` then `on_recv(\$msg)` | decryption, side-channel handling |
| char-select branch | `on_char_select()` | return false to suppress OpenKore's default `sendCharLogin` |
| `mainLoop_pre` | `tick()` | keepalives, OOB, timers |
| disconnect | `disconnect()` | state cleanup |

Servers without a `shield` key keep stock OpenKore behaviour.

## Provider contract

`src/Network/Shield/Provider.pm`:

```perl
new($masterServer, $net)
connect($host, $port)     # 1 = ok, 0 = fail closed
encode($plaintext)        # transport encryption (pass-through by default)
decode($wire)             # transport decryption (pass-through by default)
on_send(\$msg)            # may modify/drop; return false to drop
on_recv(\$msg)            # may modify the plaintext chunk
on_char_select()          # return false to suppress default sendCharLogin
tick()                    # periodic; keepalive/OOB
disconnect()
send_packet($plaintext)   # extra packet, bypasses recursive on_send
config($key, $default)    # read shield_* from the servers.txt block
```

## Server families

### `rore` — RoRe : Rewrite The Story (`rog_shield`)

- Transport: 48 B `RSHS2` → derive `c2s`/`s2c` → attestation → ChaCha20-Poly1305 record layer.
- Control: `0x0C54` RSHB, `0x0C58` RSUP, `0x0C5A` RSMC, `0x0C5B` RSLP, `0x0C5C`.
- Build: `AttestKey`, `DllSelfHash`, `exe_hash`, `grf_hash`, `|q=`, PE memory for RSMC/LiveProof.
- Identity: synthetic HWID/`p=`; deterministic from account + server block, no required file.
- LiveProof: `0x0C5B` VM blob → `RSLP` transcript with the session-bound `RS-LP-2` MAC.
- `connect()` fails closed if the client files or the handshake are unavailable.

### `gepard_roplay` — Rune Classic (Gepard/RoPlay)

- No RO packet encryption.
- Login gate: `S 0x4753` → `C 0x0825` (8 B, hash=0) → replay `C 0x0064`.
- Char: never send `0x0825`; `0x0065` → `0x082D`/`0x006B` → PIN `0x08B9`/`0x08B8` → `0x0066` on one connection.
- Map: `0x0AF5` + `0x0825` + 23 B `0x0436` → `0x0B18` → second `0x0AF5`; keepalive `0x0B1D` → `0x0B1C`.
- Server type: `kRO_RuneRO`; tables: `recvpackets_rune.txt`.

### `playguard` — Eternal Origin (PlayGuard)

- No RO packet encryption; `0x556x` frames are in-band on the same sockets.
- Login: `0x0064` → `S 0x5564` → `C 0x5567` (138 B) + `C 0x5560` (209 B).
- Map: `0x0436` (23 B) → `S 0x0283` (contains `0x5562`) → `C 0x5561` + `C 0x5568`.
- Identity: 64-char PlayGuard HWID + `identity` + `block1` + Patch-specific `grf_a`.
- OOB: monitor WS + assist HTTP (optional).
- Server type: `kRO_RagexeRE_2021_11_03`; tables: `recvpackets_eo.txt`.

## Configuration

`tables/servers.txt` is parsed by `parseSectionedFile`; every `key value` line
lands in `%masterServers`, including custom keys.

```ini
[RoRe : Rewrite The Story]
...
shield rore
# optional; auto-detected if omitted
# shield_game_dir C:\path\to\RoRe_v6
# optional; generated/persisted if omitted
# shield_identity_file control/rore-identity.txt
# shield_liveproof 1

[Rune Classic - Rune RO (Thailand)]
...
shield gepard_roplay

[Eternal Origin (20250716)]
...
shield playguard
# shield_grf_a <patch-specific>
# shield_identity <64-char constant>
# shield_block1 <SHA256(PlayGuard.dll).upper()>
# shield_hwid <optional 64 uppercase hex>
# shield_oob_enabled 0
```

## Multi-server selection

The existing `profiles` plugin lists `profiles/*`. Ship one profile per server:

```text
profiles/
  rore/             config.txt + sys.txt
  rune-classic/     config.txt + sys.txt + timeouts.txt
  eternal-origin/   config.txt + sys.txt
```

`start.exe` → Profiles Selector → choose server → the matching `servers.txt`
block selects its `shield` provider. No per-server plugin installation.

## Layout

```text
src/Network/Shield.pm                    registry + tick dispatch
src/Network/Shield/Provider.pm           base contract
src/Network/Shield/None.pm
src/Network/Shield/RoRe.pm               transport + control
src/Network/Shield/RoRe/Crypto.pm        X25519, ChaCha20-Poly1305, HKDF
src/Network/Shield/RoRe/Protocol.pm      RSHS2, records, attestation
src/Network/Shield/RoRe/Build.pm         Patch-86 constants + game dir
src/Network/Shield/RoRe/Quote.pm         |q= 11 variants
src/Network/Shield/RoRe/Identity.pm      synthetic HWID / p=
src/Network/Shield/RoRe/Control.pm       RSHB/RSUP/RSMC/RSLP/0x0C5C
src/Network/Shield/RoRe/LiveProof.pm     0x0C5B VM + RSLP builder
src/Network/Shield/RoRe/PE.pm            PE image / rebase / digest
src/deps/Math/BigInt.pm                  pure-Perl X25519 backend for PerlApp
src/deps/Digest/SHA.pm                   pure-Perl SHA-256 / HMAC for PerlApp
src/Network/Shield/GepardRoplay.pm       Rune gate
src/Network/Shield/PlayGuard.pm          EO side-channel
src/Network/Shield/PlayGuard/lib/Digest/SHA.pm  pure-Perl SHA for PerlApp
src/Network/Receive/kRO/RuneRO.pm        Rune packet module (wiki)
src/Network/Send/kRO/RuneRO.pm           Rune send module (wiki)
tables/kRO/recvpackets_rore.txt
tables/kRO/recvpackets_rune.txt
tables/kRO/recvpackets_eo.txt
```

## Status

| Provider | Status |
|---|---|
| `none` | complete |
| `rore` | **implemented** (RSHS2 + attestation + ChaCha20-Poly1305, RSHB/RSUP/RSMC/RSLP/0x0C5C; VM/RSLP vectors match the reference); needs live test |
| `gepard_roplay` | **implemented** (0x4753 gate, char-select, PIN hook, 0x0B1D/0x0360); needs live test |
| `playguard` | **implemented** (0x5564/5567/5560, 0x0283/5561/5568); OOB helper not ported; needs live test |

All three providers are implemented at the protocol level. The remaining work
is live-testing each server with a throwaway account and fixing any per-build
constants (Patch 86 is currently hardcoded).
