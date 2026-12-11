> [!IMPORTANT]
> This fork targets the **ESP32-C3**. Upstream `autojb4.bin` binaries were built for the Xtensa ESP32 and **must not** be flashed to a C3 — the device will not boot. Always build from source with `CONFIG_IDF_TARGET="esp32c3"` and flash with `--chip esp32c3`.

> [!IMPORTANT]
> The default jailbreak host (`cnsllg.github.io/psx`) is **experimental** and may only support certain firmware versions — if your firmware isn't supported, change it to a different jailbreak host in the settings (upstream Entry4 at `e4.alexutzu.pro` remains compatible). **AutoJB4** itself has been tested, just not thoroughly enough yet, though the method should work on most PS4 firmwares.

# AutoJB4 — PS4 Auto-Jailbreak (**ESP32-C3**)

Firmware for an **ESP32-C3** that automates triggering a browser-based PS4 jailbreak (such as **Entry4**) when the console boots—no PC or manual controller input required after initial setup.

> **Runs standalone on a 4 MB ESP32-C3.** Polls the PS4 over **UDP 987** (Device Discovery Protocol), connects over **TCP 997** (PS4 Companion / Second Screen protocol using RSA-2048 OAEP-SHA1 + AES-128-CBC), navigates **Settings → User's Guide** via a RemoteControl macro or launches a Title ID (such as `NPXS20102`), redirects `manuals.playstation.net` / `manuals.playstation.com` through its built-in **UDP 53 DNS** and **HTTP/HTTPS** servers, and latches per session so it only triggers once per boot.

## Install & Usage

Requirements: a **4 MB ESP32-C3** board (2.4 GHz Wi-Fi), **Python + `esptool`** (or **ESP-IDF v6.0.2**) to flash, and a **PS4** on the same local network.

### 1. Flash the ESP32-C3

Plug the ESP32-C3 into your PC over USB. Check your serial port in Device Manager (Windows, e.g. `COM3`), `/dev/ttyUSB*` (Linux), or `/dev/cu.usbserial-*` (macOS).

#### Option A: Flash prebuilt binaries (`esptool`)

If you already have the built files under `build/firmware/` (from a release package or prior C3 build; `build/` is gitignored in a fresh clone):

```powershell
python -m pip install esptool
python -m esptool --chip esp32c3 -p <PORT> -b 460800 --before default_reset --after hard_reset write_flash `
  --flash-mode dio --flash-freq 80m --flash-size 4MB `
  0x0 build/firmware/bootloader/bootloader.bin `
  0x8000 build/firmware/partition_table/partition-table.bin `
  0x10000 build/firmware/autojb4.bin
```

> Only use binaries from this fork's `autojb4-esp32c3` release. Binaries from upstream are for the original ESP32 and are incompatible.

#### Option B: Build and flash with ESP-IDF

```powershell
idf.py -C src/firmware -B build/firmware set-target esp32c3
idf.py -C src/firmware -B build/firmware build
idf.py -C src/firmware -B build/firmware -p <PORT> flash monitor
```

> If flashing fails to connect on some ESP32-C3 boards, hold the **BOOT** button (**GPIO 9 by default on C3 boards**) until `Writing at 0x...` starts.

### 2. Connect AutoJB4 to your Wi-Fi

On first boot (or if Wi-Fi connection fails after 5 retries / 15s, or if you hold **BOOT (`GPIO 9` by default on C3)** at power-on or for **>3 seconds**), the ESP32-C3 creates an open setup Wi-Fi network named **`AutoJB4-Setup`** at `http://192.168.4.1/`.

1. Connect a phone or PC to the **`AutoJB4-Setup`** Wi-Fi network and open `http://192.168.4.1/`.
2. Under **2. Settings & Wi-Fi**, enter your home **Wi-Fi SSID** and **Wi-Fi Password** (must be **2.4 GHz**—ESP32-C3 does not support 5 GHz).
3. Click **Save Config**, then click **Reboot ESP32** at the top of the page so it connects to your router.
4. Find the ESP32-C3's new IP address on your router's DHCP client list (or serial monitor: `AutoJB4 running (IP: ...)`), then open `http://<ESP32C3_IP>/` from any browser on your LAN (no authentication—use on a trusted network only).

> For reliable auto-triggering on boot, power the ESP32-C3 from a wall USB adapter or router USB port so it stays online before the PS4 turns on.

### 3. Prepare your PS4

On the PS4, configure these settings once:

1. **Enable Auto-Login & disable Login Passcode (recommended for hands-free boot):** While signed into your user, remove any login passcode under **Settings → Login Settings → Login Passcode Management**, then enable **Settings → Login Settings → Log In to PS4 Automatically**. *(PS4 disables Auto-Login when a passcode is active. If you keep a passcode on the paired account, cold-boot login will fail once AutoJB4's ~16.5s retry window expires unless you configure the matching 4-digit **PS4 Login Passcode**—leaving AutoJB4 latched until you manually trigger **Launch Now** or reboot the PS4.)*
2. **Allow Rest Mode wake/standby control (optional):** Go to **Settings → Power Save Settings → Set Features Available in Rest Mode** and enable **Stay Connected to the Internet** and **Enable Turning On PS4 from Network**.
3. **Disable auto-updates (recommended):** Go to **Settings → System → Automatic Downloads** and uncheck **System Software Update Files**.
4. **Point PS4 DNS to AutoJB4:** Go to **Settings → Network → Set Up Internet Connection**, choose **Use Wi-Fi** or **Use a LAN Cable**, select **Custom**, and set:
   - **IP Address Settings:** `Automatic`
   - **DHCP Host Name:** `Do Not Specify`
   - **DNS Settings:** `Manual` → **Primary DNS:** `<ESP32C3_IP>`, **Secondary DNS:** `<ESP32C3_IP>` *(or `0.0.0.0` if your PS4 accepts it—do **not** set a public DNS like `8.8.8.8`, or the PS4 can bypass AutoJB4's redirect and Sony blocklist)*
   - **MTU Settings:** `Automatic`
   - **Proxy Server:** `Do Not Use`

### 4. Get your PS4 credential & pair

Make sure the PS4 is turned on and sitting on the home screen (same router/subnet as the ESP32-C3, with no AP/client isolation). Open `http://<ESP32C3_IP>/` and confirm the status bar shows `PS4: <PS4_IP> (200)` (if it stays on `searching`, enter your PS4's IP manually in **PS4 IP**).

In **1. Credential Setup**, provide your 64-character `user-credential` using either method:

- **Option A — Offline / Jailbroken PS4 (Account ID → SHA-256):**
  1. Your PS4 profile needs an **Account ID**. If the profile was never linked to PSN, activate it offline first using **Apollo Save Tool → User Tools → Activate PS4 Account**.
  2. Find your 16-character **hex Account ID** in **Apollo Save Tool** (standard big-endian 64-bit hex). *(Note: if you read the folder name under `PS4/SAVEDATA/<16-hex>/` from a USB save export instead, its 8 bytes are little-endian and must be byte-reversed first.)*
  3. Convert that big-endian 16-character hex ID to **unsigned decimal** (e.g. Windows Calculator in **Programmer** mode → `HEX` to `DEC`, or `int("0x<HEX_ID>", 16)` in Python).
  4. Paste the decimal number into **Or Decimal PSN / Offline Account ID (auto-hashes to SHA-256)** in AutoJB4's Web UI and click **Save Config**.

- **Option B — Official PS4 Second Screen App (MiM Capture):**
  1. Click **Capture via MiM (UDP 987)** in AutoJB4's Web UI (listens for 60 seconds).
  2. Open the **PS4 Second Screen** app on your phone (on the same Wi-Fi) and select **`AutoJB4`** from the console list.
  3. AutoJB4 captures and saves your `user-credential` automatically.

Next, **pair AutoJB4 with the PS4**:

1. Click **Launch Now** (or wait for the **PS4 Pairing PIN Required** card to appear when AutoJB4 connects over TCP 997).
2. On the PS4, open **Settings → Mobile App Connection Settings → Add Device** (**PlayStation App Connection Settings** on older firmwares) to display an **8-digit PIN** (valid for ~5 minutes).
3. Enter the **8-digit PIN** in AutoJB4's Web UI and click **Pair Now**.

### 5. Configure auto-jailbreak & test

In **2. Settings & Wi-Fi** and **3. DNS Server (UDP 53)** on `http://<ESP32C3_IP>/`:

- **Launch Mode:** Keep **`User's Guide (RemoteControl)`** (default). AutoJB4 navigates **Settings → User's Guide** using the **Remote Macro** (`up,right*10,left,enter,wait:600,up*10,enter,wait:400,enter`).
- **DNS Server (UDP 53):** Keep **Enable DNS Forwarding & Redirect Server** and **Built-in Sony Update/Telemetry Blocklist** checked. By default, `manuals.playstation.net` and `manuals.playstation.com` redirect to `https://cnsllg.github.io/psx` (or enter a local exploit host's **LAN IPv4** in **Redirect Target** to resolve directly to that server).
- **Auto-trigger:** Keep **Auto-trigger on PS4 boot/idle** and **Only auto-trigger on Standby/Offline → Boot transition** checked so AutoJB4 runs once every time the PS4 boots or wakes from Rest Mode.
- **Auto-exit browser (optional):** Check **Press PS button after exploit / handshake** and keep **Wait for Entry4 /auto completion handshake** checked. AutoJB4 waits for Entry4 to signal completion (plus 0.5s), then presses **PS** to return to the home screen. *(If using a host without Entry4 handshake, uncheck **Wait for Entry4 /auto completion handshake** and set **Exploit Delay (ms)** instead.)*
- Click **Save Config**, then click **Launch Now** (or press **BOOT (`GPIO 9` by default on C3)** briefly on the ESP32-C3) to verify the PS4 opens **User's Guide** and loads your exploit host.

### Daily use & troubleshooting

- **Automatic:** Turn on or wake your PS4 normally. Once the home screen settles (`status 200`, no running app), AutoJB4 waits 1.5s, logs in over TCP 997, opens **User's Guide**, and optionally exits the browser after completion.
- **Manual controls:** Short-press **BOOT (`GPIO 9` by default on C3)** to trigger a launch immediately; hold **BOOT** for **>3 seconds** to return to `AutoJB4-Setup` SoftAP mode. Use `http://<ESP32C3_IP>/` for **Launch Now**, **PS4 Standby**, **Reboot ESP32**, and live **Remote Control** keys (`UP`, `DOWN`, `LEFT`, `RIGHT`, `ENTER`, `BACK`, `OPTION`, `PS`).

**Troubleshooting:**

- **`Login error 21: No matching PSN/offline Account ID on PS4`:** The decimal Account ID / `user-credential` does not match any profile on the PS4. Re-check your hex-to-decimal conversion or activate the offline profile in **Apollo Save Tool**.
- **`PS4 Passcode required (code 22)` or `TCP 997 login failed (code 24)`:** The paired PS4 profile has a Login Passcode enabled (or the 4-digit passcode entered in AutoJB4 doesn't match). Either remove the passcode under **Settings → Login Settings → Login Passcode Management** (recommended for cold-boot Auto-Login) or enter the matching 4-digit code in **PS4 Login Passcode** and click **Save Config**. Because a failed auto-run stays latched for that boot session, click **Launch Now** (or short-press **BOOT**) manually after unlocking.
- **User's Guide loads Sony's manual instead of the exploit:** Ensure PS4 **Primary DNS** and **Secondary DNS** are set to `<ESP32C3_IP>` (or `0.0.0.0` for Secondary), clear the PS4 browser's cookies/history, and verify the **Redirected** counter increments on `http://<ESP32C3_IP>/`.
- **SSL / date warning on User's Guide:** Make sure your PS4's system date/time is set accurately (`Settings → Date and Time`), and test **User's Guide** manually once if the browser prompts about the self-signed HTTPS redirect certificate.
- **Remote macro lands on the wrong menu item:** Use the **Remote Control** buttons in the Web UI to step through your PS4's **Settings** menu and adjust **Remote Macro** / **Remote Key Delay (ms)** (default `80` ms).
- **BOOT button does nothing:** Your board may wire BOOT to a different GPIO. Rebuild with `idf.py -C src/firmware -B build/firmware menuconfig` and set **AutoJB4 Configuration → BOOT/Trigger Button GPIO** to the pin used by your board (GPIO 9 is the C3 default; GPIO 0 is a strapping pin and should not be used).

## HTTP API & Handshake

The HTTP server (port `80`) serves the dashboard and JSON API (plus `302` redirects when `Host` matches `dns_redirect_domain`); the HTTPS server (port `443`) serves `302` redirects and `/__autojb4/*` handshake endpoints:

| Endpoint | Method | Description |
|---|---|---|
| `/` | `GET` | Web dashboard (or `302` redirect if `Host` matches `dns_redirect_domain`) |
| `/api/status` | `GET` | FSM state, PS4 discovery info, DNS counters, and active config |
| `/api/config` | `POST` | Update and persist settings in NVS |
| `/api/pair` | `POST` | Submit 8-digit pairing PIN (`{"pin":"12345678"}`) |
| `/api/mim/start`, `/api/mim/stop` | `POST` | Start or cancel 60s UDP 987 MiM credential capture |
| `/api/trigger` | `POST` | Trigger browser launch sequence immediately |
| `/api/standby` | `POST` | Send PS4 standby command over TCP 997 |
| `/api/key` | `POST` | Send a single RemoteControl button (`{"key":"ps"}`) |
| `/api/reboot` | `POST` | Restart the ESP32-C3 |
| `/__autojb4/start`, `/__autojb4/done`, `/__autojb4/fail` | `GET` | Entry4 HTTP/HTTPS completion handshake signals |

The browser payload can also signal progress without CORS/HTTPS requests via DNS lookups for `autojb4-start.playstation.net`, `autojb4-done.playstation.net`, or `autojb4-fail.playstation.net` (and `.com`), which the ESP32-C3 intercepts on UDP 53.

## Files

| Path | Description |
|---|---|
| `build/firmware/autojb4.bin` | Built ESP32-C3 application binary |
| `build/host/test_protocol.exe` | Built host protocol unit test binary |
| `src/components/ps4_protocol/` | Portable C++17 PS4 DDP, encrypted TCP 997 packets, RemoteControl macro, and DNS codec library |
| `src/firmware/main/` | ESP-IDF firmware (FSM, Wi-Fi manager, NVS config store, UDP 53 DNS server, HTTP/HTTPS server, PS4 client & crypto) |
| `src/firmware/partitions.csv` | Custom 4 MB flash partition table (`nvs`, `phy_init`, `factory`) |
| `src/firmware/sdkconfig.defaults` | Default ESP32-C3 SDK configuration (4 MB flash, HTTPS server, mbedTLS SHA-1 / RSA-OAEP) |
| `src/tests/host/` | Host C++ protocol unit tests (`test_protocol.cpp`) and Python mock PS4 server / self-test (`mock_ps4.py`) |

## Build & test from source

Requires **ESP-IDF v6.0.2** (configured for `esp32c3`) for the firmware, and **CMake** + a **C++17** compiler + Python 3 (`cryptography`) for the host tests:

```powershell
# ESP32-C3 firmware
idf.py -C src/firmware -B build/firmware set-target esp32c3
idf.py -C src/firmware -B build/firmware build

# Host protocol unit tests + mock PS4 wire self-test
python -m pip install cryptography
cmake -S src/tests/host -B build/host
cmake --build build/host
./build/host/test_protocol.exe
python src/tests/host/mock_ps4.py --self-test
```

## Python PoC (no ESP hardware)

[`poc/autojb4_poc.py`](poc/README.md) reimplements the core AutoJB4 behaviour (UDP 987 discovery, TCP 997 pairing/login, User's Guide macro / startTitle launch, UDP 53 DNS redirect + Sony blocklist, HTTP/HTTPS manuals redirect, latched auto-trigger watch daemon) as a single Python script that runs directly on a PC/laptop on the same LAN as the PS4 — no ESP board needed. Running it with no arguments opens a numbered interactive menu, and discovery results, credentials, pairing PIN and settings are saved automatically to a local JSON config (the PC equivalent of the firmware NVS store), so repeat runs need no manual arguments. Verify it without a PS4 via `python poc/autojb4_poc.py --loopback-test`.

## Credits & Licenses

- Original idea inspired by [The Taint of Greatness](https://www.youtube.com/@taintofgreatness) (YouTube) — thanks for the ESP32 auto-jailbreak concept.
- Built with [ESP-IDF](https://github.com/espressif/esp-idf) (mbedTLS and lwIP).
- Built to pair with browser-based PS4 jailbreak hosts such as the default host (`https://cnsllg.github.io/psx`) or Entry4 (`https://e4.alexutzu.pro/auto`).
- Project code is released under the [MIT License](LICENSE).
