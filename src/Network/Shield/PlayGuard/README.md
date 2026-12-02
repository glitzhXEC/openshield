# `Network::Shield::PlayGuard` — Eternal Origin

Pure-Perl, in-process implementation of the Eternal Origin `PlayGuard` side
channel. It replaces the external `oob.py` helper for this repository.

## Files

| File | Purpose |
|---|---|
| `../PlayGuard.pm` | EO provider: `0x556x` frames, `0x0283` map wrapper, fake `0x5568` profile, periodic `0x5561`, OOB lifecycle |
| `AESGCM.pm` | AES-256-GCM (encrypt-only, 12-byte nonce, 16-byte tag, no AAD) |
| `OOB.pm` | Assist HTTP, monitor WebSocket, GM `screencap` responder, reconnect |
| `black720p.png` | Synthetic all-black 1280×720 PNG used for `moniter.enc` |

The provider is selected from `tables/servers.txt` with:

```ini
shield playguard
```

## Provider configuration

| Key | Meaning |
|---|---|
| `shield_identity` | 64-char PlayGuard identity (per build) |
| `shield_grf_a` | Patch-specific `0x5567` GRF hash A (64 lowercase hex) |
| `shield_block1` | `SHA256(PlayGuard.dll)` uppercase (64 hex) |
| `shield_hwid` | Optional 64 uppercase hex; generated from the account if omitted |
| `shield_session_id_source` | `random` (default), `account`, `char`, or `0x...` |
| `shield_0283_len` | Map `0x0283` length; default 34 |
| `shield_profile_*` | Fake `0x5568` hardware values (`ram_mb`, `cpus`, `free_mb`, `cpu`, `disk`, `drive`) |
| `shield_oob_enabled` | `1` to run assist/monitor in-process (default 1) |
| `shield_oob_log` | OOB log path; default `logs/eo-oob.log` |
| `shield_world` | Assist `WorldName`; default `Eternal Origin Era` |
| `shield_monitor_host` / `shield_monitor_port` | Monitor WS + `/screenshot`; default `168.222.60.37:8080` |
| `shield_assist_host` / `shield_assist_port` | Assist HTTP; default `168.222.60.40:3000` |

The old `shield_oob_python` / `shield_oob_script` keys are no longer used.

## Frame flow

- **Login:** `0x5564` → `0x5567` + `0x5560`.
- **Map key:** the 34-byte `0x0283` wrapper carries the 12-byte `0x5562`
  (`A` at `+0x16`, `B` at `+0x1A`). If it arrives before `0x0436`, the
  provider stores `A`/`B` and sends the map frames after `0x0436`.
- **Map frames:** initial `0x5561` (144 B) + `0x5568` (196 B).
- **Periodic proof:** `0x5561` is re-sent every 15 s (inside PlayGuard's
  12–18 s watchdog window). `0x5568` is first-time only.

The `0x5568` hardware middle is always the fake `shield_profile_*` values;
the real CPU/RAM/disk is never sent.

## Out-of-band channels

`OOB.pm` starts at the same points as the official client:

- After char connect: `POST /userconfig/load` with `AID` + `WorldName`.
- After map accept `0x02EB`: `GET /ws?user=<account>` to the monitor host.

The monitor socket is non-blocking after the handshake and is pumped from
`PlayGuard::tick()` (`mainLoop_pre`). It answers ping/pong, reconnects after a
drop, and parses GM text frames.

### `screencap`

When a text frame contains `"screencap"`, the module parses `"flag":N` and:

1. loads `black720p.png`;
2. encrypts it with AES-256-GCM:
   - key `2def63a892f3e85eb670fbc3c0c024ac2f0bb79ea74e8cdba09a2a52f8db62bf`
   - random 12-byte nonce
   - 16-byte tag, no AAD
   - blob `nonce[12] || tag[16] || ciphertext`
3. uploads it to `POST /screenshot` as multipart `username`, `flag`,
   `image` (`filename="moniter.enc"`, `application/octet-stream`).

Boundary: `----PlayGuardMoniterBoundary7MA4YWxkTrZu0gW`.

This path is **offline/mock verified**, not live-confirmed. The official
client also uses a GDI+ PNG, so the decrypted plaintext has the expected
format.

### Hwban

Hwban (`map_cache.grf`, `168.222.20.58:8080`) is **not** emulated here. Its
AES key, `/screenshot` path, boundary, and blob shape are documented in the
wiki; the initial WS/auth frame was not captured. OpenKore never loads
`map_cache.grf`, so no real Hwban telemetry is emitted.

## Crypto implementation

`AESGCM.pm` is 32-bit-safe and needs no external module. It was checked
against the FIPS AES-256 block vector and random AES-256-GCM vectors.

`OOB.pm` gives the screenshot plaintext as a valid PNG; a local mock
WS/HTTP server decrypted the uploaded blob and verified the PNG signature.

## Testing

```powershell
perl -Isrc -c src/Network/Shield/PlayGuard.pm
perl -Isrc -c src/Network/Shield/PlayGuard/AESGCM.pm
perl -Isrc -c src/Network/Shield/PlayGuard/OOB.pm
```

Mock test outline:

1. Start a local HTTP/WebSocket server with `/ws` and `/screenshot`.
2. Send a text frame `{"command":"screencap","flag":1}`.
3. Decrypt the uploaded `moniter.enc` with the key above.
4. Verify `blob[0:12]` is the nonce, `blob[12:28]` the tag, and the rest a
   PNG (`89 50 4E 47 0D 0A 1A 0A`).

## Security

- `logs/` and `profiles/` are local-only and ignored by git.
- Never commit `hwid.txt`, `block1.txt`, `*.log`, `*.enc`, `.env`, or
  account profiles.
- The only hardcoded keys are the PlayGuard/Hwban protocol keys from the
  binaries, not account credentials.
