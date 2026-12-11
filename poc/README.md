# AutoJB4 Python PoC (no ESP hardware)

`autojb4_poc.py` is a proof-of-concept that runs the AutoJB4 logic directly
on a PC or laptop — no ESP32/ESP32-C3, no extra hardware. The PC only needs
to be on the same LAN as the PS4.

Everything the firmware does over the wire is reproduced in pure Python
(stdlib + `cryptography`): UDP 987 discovery (SRCH/WAKEUP), TCP 997
pairing/login (RSA-2048 OAEP-SHA1 + AES-128-CBC), RemoteControl macro or
startTitle launch, the UDP 53 DNS redirect/Sony-blocklist/forwarder, the
HTTP/HTTPS manuals redirect with `/__autojb4/*` handshake endpoints, MiM
credential capture, and a `--watch` daemon that auto-triggers once per PS4
boot / Rest-Mode wake (latched, like the firmware FSM).

## ESP firmware → PC PoC mapping

| ESP32 firmware | Python PoC |
|---|---|
| BOOT button short/long press | CLI actions (`--launch-guide`, `--key`, `--macro`) or `--watch` daemon |
| SoftAP setup portal `AutoJB4-Setup` | Not needed — the PC is already on your LAN; pass `--credential` / `--decimal-account-id` on the command line |
| NVS config store | CLI flags (or env `AUTOJB4_CREDENTIAL`) |
| `idf.py` build / `esptool` flash | `python poc/autojb4_poc.py ...` — nothing to build |
| HTTP dashboard + API | Status page + `/api/status` on `--http-port`; control stays on the CLI/`--watch` |
| HTTPS 443 redirect server (embedded cert) | `--https-port` with a freshly generated self-signed cert for `manuals.playstation.net/.com` |
| Always-on 5 V USB power | The PC must stay on (and awake) on the LAN |

## Requirements

- Python 3.10+
- `cryptography`: `python -m pip install cryptography`
- Same LAN/subnet as the PS4 (no AP/client isolation)
- Windows Firewall: allow Python on private networks when prompted
- Ports 53 / 80 / 443 must be free (stop IIS or other services using them,
  or pick alternate `--dns-port` / `--http-port` / `--https-port` values)

## Interactive mode (recommended — no manual arguments)

Run with no arguments (or `--interactive`) to get a numbered menu,
mirroring how the firmware setup portal works:

```powershell
python poc/autojb4_poc.py
```

```
PS4: (not set) | credential: not set | not paired | mode: users_guide
  1. Discover PS4 (UDP 987)          8. PS4 standby
  2. Set PS4 IP manually             9. Wake PS4 (Rest Mode)
  3. Credential setup                10. DNS/HTTP/HTTPS servers
  4. Pair / test login               11. Watch (auto-trigger)
  5. Launch User's Guide now         12. Settings
  6. Launch by Title ID              13. Show saved config
  7. Send single remote key          14. Erase saved data
  0. Exit
```

Everything is **saved automatically** to `poc/autojb4_poc.json` (the PC
equivalent of the firmware NVS store) the moment it happens — discovery
results, manual IP, derived/captured/pasted credential, the PIN that
paired successfully, pairing state, and every settings change. Repeat
runs (interactive or CLI) then need no `--ps4-ip`/`--credential`/`--pin`
arguments at all. Override the location with `--config <path>` or env
`AUTOJB4_POC_CONFIG`. The file contains your credential/PIN in plain
text: it is gitignored — treat it like a password.

## Verify without a PS4 (loopback test)

```powershell
python poc/autojb4_poc.py --loopback-test
```

This drives the full client against the repo's mock PS4
(`src/tests/host/mock_ps4.py`) on 127.0.0.1 and also exercises discovery,
the DNS server, and the HTTP/HTTPS redirect servers. Expected output ends
with `ALL LOOPBACK TESTS PASSED`.

## Usage against a real PS4

### 1. Discover the PS4

```powershell
python poc/autojb4_poc.py --discover
```

### 2. Get a credential (pick one)

```powershell
# Option A: offline/jailbroken PS4 — decimal Account ID (auto-hashes to SHA-256)
python poc/autojb4_poc.py --ps4-ip <PS4_IP> --decimal-account-id <DECIMAL_ID> --launch-guide

# Option B: 64-hex user-credential captured via the Second Screen app (MiM)
python poc/autojb4_poc.py --capture-credential
#   ...then open the PS4 Second Screen app on your phone, select this PoC,
#      and copy the printed credential for the next commands.
```

### 3. Pair + launch once (manual test)

```powershell
python poc/autojb4_poc.py --ps4-ip <PS4_IP> --credential <64HEX> --launch-guide
# First run: the PS4 shows an 8-digit PIN (Settings > Remote Play Connection
# Settings > Add Device — SystemCompanion is the firmware default). The script
# prompts for it interactively, or pass it directly: --pin 12345678.
# Use --no-system-companion only with a PIN from Mobile App Connection Settings.
```

Other one-shot actions: `--boot-title NPXS20102` (startTitle mode),
`--key ps`, `--macro "up,right*3,enter,wait:600,ps"`, `--standby`,
`--wake` (Rest Mode wake over UDP 987),
`--press-ps-after-delay-ms 15000` (wait for the exploit, then press PS).

### 4. Full hands-free mode (equivalent of the flashed firmware)

```powershell
python poc/autojb4_poc.py --watch --credential <64HEX> --pin 12345678 `
  --dns-server --http-port 80 --https-port 443
# After the first interactive setup, plain `--watch` works too — IP,
# credential, PIN and ports are loaded from the saved config.
```

Then configure the PS4 once (same as for the firmware):

- **Settings → Network → Set Up Internet Connection → Custom**
  - DNS: Primary and Secondary = your PC's LAN IP (printed by the script)
  - MTU: Automatic, Proxy: Do Not Use
- Keep the PC on, awake, with a stable LAN IP (DHCP reservation recommended)

Now turning the PS4 on (or waking it from Rest Mode) triggers the launch
automatically via the User's Guide macro. Watch can optionally try opening
the browser **directly** via startTitle `NPXS20102` first (Settings → 11,
Boot2 variant in Settings → 12; macro fallback if Boot is rejected) — note
direct Boot returns OK but does not foreground the browser on FW 11.00, so
the macro is the default there. Alternatively select the **VueAfterFree
app** launch mode (Settings → 1 → 3): watch spawns the Vue app
(`CUSA00960`, a regular user title) via Boot2, verifies it is actually
running via discovery, and falls back to the macro when it is not.
Regular/homebrew titles spawn reliably this way; built-in system
titles (NPXS*) do not foreground via Boot.
`manuals.playstation.net/.com` resolves to this PC, the
HTTPS server redirects the browser to your exploit host (default `https://cnsllg.github.io/psx`),
and DNS/HTTP handshake signals are logged. Ctrl+C stops everything.

## Troubleshooting

- **Login fails with code 21 after a correct PIN:** the derived credential
  does not match the credential stored in the PS4's user record. This happens
  for restored-backup profiles (e.g. VueUser from a Vue system backup), whose
  `np/account.dat` credential is tied to the donor console's online ID, not
  derived from the local account ID. Fix: credential setup option **4**
  imports the stored credential straight from the PS4 over GoldHEN FTP
  (`/user/home/<id>/np/account.dat`, credential field at offset `0x10`), or
  paste it manually via option 1. Chiaki pairing with the local account ID
  still working does not imply the derived credential is correct — the sen
  (Remote Play) and Second Screen protocols look up different identifiers.
- **TCP 997 connection refused before pairing:** some PS4s only start the
  pairing listener after a DDP WAKEUP/LAUNCH prep (now sent automatically).
  Also exit any running app (e.g. Apollo) to the XMB home screen first.
- **Exploit page stuck at "PS4 AppCache interface detected" (GitHub Pages):**
  serve the sibling `../psx` project locally instead — set Redirect Target
  to `https://<PC_LAN_IP>` (Settings → 7). The PoC auto-detects
  `../psx/public` and serves it from its own HTTPS server after the
  manuals redirect (do not run psx `host.py` at the same time; both want
  port 443). Accept the self-signed cert warning on the PS4 once.

## Limitations vs the ESP firmware

- The PC must stay powered on and on the same LAN; OS sleep/hibernate stops it.
- Status page is read-only — PS4 control is via CLI flags or `--watch`.
- HTTPS uses a self-signed certificate generated at startup (same trust
  model as the firmware); check the PS4 date/time if the browser warns.
- Pairing PIN is prompted in the terminal on first login (or pass `--pin`).
- One process handles one PS4 session at a time (same as the firmware).
