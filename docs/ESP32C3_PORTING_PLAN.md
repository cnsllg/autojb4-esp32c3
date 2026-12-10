# AutoJB4 ESP32-C3 Porting Plan

| Field | Value |
|---|---|
| Document | `docs/ESP32C3_PORTING_PLAN.md` |
| Repository | `cnsllg/autojb4-esp32c3` (fork of `alexutzusoft/autojb4`) |
| Local path | `Downloads/Code/autojb4-esp32c3` |
| Target hardware | ESP32-C3 (RISC-V, single core, 2.4 GHz Wi-Fi, 4 MB flash) |
| Current upstream target | ESP32 classic (Xtensa dual core, 4 MB flash) |
| Document language | English |
| Created | 2026-12-11 |
| Status | Plan only. No firmware source code has been ported yet. |

---

## 1. Executive Summary

AutoJB4 is an ESP32 firmware that automates a browser-based PS4 jailbreak. It discovers the PS4 over UDP 987, logs in over TCP 997 with RSA-OAEP-SHA1 and AES-128-CBC, navigates the PS4 user guide, redirects Sony manual hosts with a local UDP 53 DNS server, and serves a dashboard over HTTP port 80 and HTTPS port 443.

**Verdict:** The ESP32-C3 is **functionally capable** of running every feature in this project. All APIs used by the firmware (Wi-Fi STA/SoftAP, NVS, lwIP sockets, ESP HTTP/HTTPS server, PSA Crypto, GPIO, `esp_timer`, FreeRTOS) exist on the C3, and the protocol library is portable C++17 with no Xtensa-specific code.

**However, the project is not C3-compatible as-is.** The upstream build targets `esp32`, the released binaries were compiled for the Xtensa ESP32, and the flash command uses `--chip esp32`. The prebuilt `autojb4.bin` must **not** be flashed to an ESP32-C3. A clean rebuild with `CONFIG_IDF_TARGET="esp32c3"` is mandatory.

The main open risks are tighter memory (400 KB SRAM vs 520 KB), lower single-core performance (160 MHz vs 240 MHz dual core), the BOOT button GPIO default of 0 being a strapping pin on C3, and PSA crypto performance for RSA-2048. None of these are blockers; they are validation items.

---

## 2. Current State Analysis

### 2.1 Upstream baseline (verified from source and CI)

| Item | Upstream value | Source |
|---|---|---|
| ESP-IDF version | `v6.0.2` | `.github/workflows/build.yml`, workflow installs `v6.0.2` |
| IDF install target | `esp32` | `install.sh esp32` |
| Target config | `CONFIG_IDF_TARGET="esp32"` | `src/firmware/sdkconfig.defaults` |
| Flash size | `CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y` | same file |
| Partition table | `nvs 0x9000/0x6000`, `phy_init 0xf000/0x1000`, `factory 0x10000/0x180000` (1.5 MB app) | `src/firmware/partitions.csv` |
| Released app binary | 948,992 bytes (~949 KB) | GitHub release `v1.0.0`, asset `autojb4.bin` |
| Project build command | `idf.py -C src/firmware -B build/firmware build` | README and CI |
| C++ requirement | C++17 for firmware and `ps4_protocol` component | both `CMakeLists.txt` files |
| Crypto API style | PSA-first (`psa_crypto_init`, `psa_asymmetric_encrypt`, `psa_cipher_*`, `psa_hash_compute`) | `src/firmware/main/ps4_crypto.cpp` |
| Host tests | CMake + C++17 + Python `cryptography` + `mock_ps4.py --self-test` | README and CI |

Verification performed for this plan: `CONFIG_MBEDTLS_SHA1_C` and `CONFIG_MBEDTLS_PKCS1_V21` still exist in the ESP-IDF v6.0.2 mbedTLS Kconfig, so the existing `sdkconfig.defaults` crypto options remain valid on the C3 target.

### 2.2 Why the release binary cannot be reused

1. The binary was compiled for Xtensa; the C3 executes RISC-V instructions.
2. The bootloader, partition table and app image are target-specific.
3. `esptool --chip esp32` is the wrong chip argument for a C3.
4. Flash layout is tied to the target's bootloader and partition offset assumptions.

**Action:** discard upstream binaries for this port and build from source.

### 2.3 Hardware comparison

| Capability | ESP32 classic | ESP32-C3 | Impact on AutoJB4 |
|---|---|---|---|
| CPU | Dual core Xtensa, up to 240 MHz | Single core RISC-V, 160 MHz | Functional, but less headroom during concurrent TLS handshakes |
| SRAM | 520 KB | 400 KB | Should fit; verify with `idf.py size` |
| Flash | 2/4 MB variants | 4 MB variants | Use a 4 MB C3 module; 2 MB modules cannot hold a 1.5 MB app partition |
| Wi-Fi | 2.4 GHz b/g/n, STA/AP/coex | 2.4 GHz b/g/n, STA/AP/coex | No change needed |
| AES | AES-128/192/256 | AES-128/256 | AES-128-CBC session is supported |
| SHA | SHA-1/SHA-256/384/512 | SHA-1/SHA-224/SHA-256 | RSA-OAEP-SHA1 and SHA-256 credential hashing are supported |
| RSA | Up to 4096-bit accelerator | Up to 3072-bit; DS peripheral for sign/decrypt with eFuse keys | This project performs **public-key encryption** with a fixed Sony public key via PSA, so the DS peripheral is not used; software PSA is acceptable |
| PSRAM | Available on some modules | Not available | Firmware has no PSRAM dependency |
| GPIO 0 | BOOT button on many boards | Strapping pin; BOOT button is often GPIO 9 on C3 boards | Change `CONFIG_AUTOJB4_BOOT_BTN_GPIO` to match the board |

### 2.4 Feature-by-feature compatibility matrix

| Feature | Implementation | C3 status | Notes |
|---|---|---|---|
| Wi-Fi setup portal | `WifiManager`, `esp_wifi`, `esp_netif`, SoftAP `192.168.4.1` | Compatible | STA-first with SoftAP fallback; C3 supports both modes |
| Configuration persistence | `ConfigStore`, `nvs_flash` | Compatible | NVS partition unchanged |
| BOOT button short/long press | `driver/gpio`, `gpio_get_level`, `esp_timer` | Compatible with config change | Default GPIO 0; set GPIO 9 on common C3 boards |
| PS4 discovery | UDP 987 broadcast poll, `ps4_protocol` DDP | Compatible | Portable C++17 |
| PS4 pairing / control | TCP 997, RSA-OAEP-SHA1, AES-128-CBC, RemoteControl macro | Compatible | Crypto runs through PSA; expect slower handshake on single core |
| Credential derivation | Decimal Account ID → SHA-256 → 64 hex chars | Compatible | PSA `psa_hash_compute(PSA_ALG_SHA_256, ...)` |
| DNS redirect | UDP 53 server, Sony blocklist, forwarding | Compatible | lwIP sockets; `CONFIG_LWIP_MAX_SOCKETS=24` retained |
| Dashboard and API | HTTP port 80, `esp_http_server` | Compatible | Stack size 6 KB |
| HTTPS handshake endpoints | HTTPS port 443, `esp_https_server`, self-signed cert | Compatible | Stack size 8 KB; recheck TLS behavior under IDF v6.0.2 |
| FSM and auto-trigger | `AutoJbFsm`, FreeRTOS task, no core pinning | Compatible | No `xTaskCreatePinnedToCore` or Xtensa assembly found |
| Host protocol tests | CMake host binary + Python mock PS4 | Compatible | Target independent; run unchanged |

### 2.5 Resource budget

- App partition: 1,572,864 bytes (0x180000).
- Upstream app binary: 948,992 bytes; headroom about 623 KB.
- RISC-V code density may differ from Xtensa. Rebuild and compare with `idf.py size`.
- Static task stacks found: HTTP server 6,144 bytes, HTTPS server 8,192 bytes, DNS server 4,096 bytes, FSM task 4,096 bytes (plus IDF system tasks).
- 400 KB SRAM should be sufficient, but DRAM usage, TLS heap and lwIP socket buffers must be measured, not assumed.

---

## 3. Definition of Done

The port is complete when all of the following are true:

- [ ] `cnsllg/autojb4-esp32c3` builds successfully from a clean checkout with ESP-IDF v6.0.2 and target `esp32c3`.
- [ ] No `esp32`-only target string remains in build configuration, CI, or documentation (except historical references).
- [ ] `idf.py size` shows DRAM and IRAM usage within the C3 budget with margin.
- [ ] Host protocol tests and `mock_ps4.py --self-test` pass unchanged.
- [ ] Firmware flashes to a real ESP32-C3 using `--chip esp32c3` and boots to a stable IP.
- [ ] SoftAP setup portal works, saves Wi-Fi credentials, and STA mode connects after reboot.
- [ ] Web dashboard loads over HTTP and HTTPS; all documented API endpoints respond.
- [ ] PS4 is discovered (UDP 987), paired with an 8-digit PIN, and controlled over TCP 997.
- [ ] DNS redirect for `manuals.playstation.net` / `.com` works and the redirect counter increments.
- [ ] Manual `Launch Now` and BOOT button short-press open the PS4 User's Guide.
- [ ] Auto-trigger on PS4 boot / Rest Mode wake works at least 3 consecutive times.
- [ ] Long-press BOOT returns the device to SoftAP setup mode.
- [ ] README, CI artifact names and release notes describe the C3 target only, in English.

---

## 4. Prerequisites and Environment Setup

### 4.1 Current state of this machine (audited 2026-12-11)

| Tool | Status |
|---|---|
| Windows 11 (build 26300) | Present |
| Python 3.13.15 + pip 26.2.1 | Present |
| Git 2.55.0 + GitHub CLI 2.99.0 | Present, authenticated as `dickymuliafiqri` with org access to `cnsllg` |
| CMake 4.4.4 | Present |
| ESP-IDF / `idf.py` | Missing |
| `esptool` Python module | Missing |
| `cryptography` Python module | Missing |
| Ninja and standalone C++ compiler | Missing (both are supplied by the ESP-IDF Windows toolchain) |
| Serial ports | `COM3`, `COM5`, `COM11` and others are visible; identify the C3 port before flashing |

### 4.2 Installation steps (PowerShell)

```powershell
$env:IDF_PATH = "$env:USERPROFILE\esp-idf-v6.0.2"
$env:IDF_TOOLS_PATH = "$env:USERPROFILE\.espressif"

git clone --depth 1 --branch v6.0.2 --recurse-submodules `
  https://github.com/espressif/esp-idf.git $env:IDF_PATH

& "$env:IDF_PATH\install.bat" esp32c3
. "$env:IDF_PATH\export.ps1"

python -m pip install esptool cryptography

idf.py --version        # expect v6.0.2
python -m esptool version
```

Acceptance: `idf.py --version` reports v6.0.2 and the toolchain directory contains the `riscv32-esp-elf` compiler.

---

## 5. Work Breakdown

### Phase 0 - Repository setup (DONE)

| Step | Action | Acceptance |
|---|---|---|
| 0.1 | Fork `alexutzusoft/autojb4` into org `cnsllg` as `autojb4-esp32c3` | `https://github.com/cnsllg/autojb4-esp32c3` exists and is a fork |
| 0.2 | Clone into `Downloads/Code/autojb4-esp32c3` | `git remote -v` points to the fork |
| 0.3 | Set an English repository description | Description reads "PS4 auto-jailbreak firmware ported to ESP32-C3 (work in progress)" |
| 0.4 | Add this planning document | `docs/ESP32C3_PORTING_PLAN.md` committed and pushed |

### Phase 1 - Create a working branch

```powershell
cd "$env:USERPROFILE\Downloads\Code\autojb4-esp32c3"
git checkout -b port/esp32c3
```

Acceptance: all porting work happens on `port/esp32c3`; `main` remains an untouched mirror of upstream.

### Phase 2 - Target configuration changes

Files: `src/firmware/sdkconfig.defaults`, `src/firmware/main/Kconfig.projbuild`.

| Change | From | To | Reason |
|---|---|---|---|
| Target | `CONFIG_IDF_TARGET="esp32"` | `CONFIG_IDF_TARGET="esp32c3"` | Generate RISC-V binaries |
| Flash size | `4MB` | keep `4MB` | C3 module must have 4 MB flash |
| Partition table | custom 4 MB layout | keep, then verify | 1.5 MB app partition fits the ~949 KB binary |
| mbedTLS SHA1 / PKCS1 v2.1 | enabled | keep | Required by RSA-OAEP-SHA1; confirmed present in IDF v6.0.2 |
| HTTP/HTTPS buffer sizes | keep | keep | Existing values validated upstream |
| BOOT GPIO default | `default 0` | `default 9` | Common C3 DevKit boards expose BOOT on GPIO 9; GPIO 0 is a strapping pin |
| GPIO range help text | generic | mention C3 strapping pins | Documentation only, English |

Important: edit `sdkconfig.defaults` **before** running `idf.py set-target`, otherwise IDF warns that the default target conflicts with the requested target.

Acceptance: `idf.py -C src/firmware -B build/firmware reconfigure` runs with no target conflict and `sdkconfig` contains `CONFIG_IDF_TARGET_ESP32C3=y`.

### Phase 3 - Build system and CI

Files: `.github/workflows/build.yml`, `README.md`, any packaging script.

| Line / item | Current | Required |
|---|---|---|
| Workflow name | `Build ESP32 Firmware` | `Build ESP32-C3 Firmware` |
| Step name (line 172) | `Install ESP-IDF v6.0.2 (esp32)` | `Install ESP-IDF v6.0.2 (esp32c3)` |
| Install command (line 181) | `"$IDF_PATH/install.sh" esp32` | `"$IDF_PATH/install.sh" esp32c3` |
| Build step name (line 183) | `Build ESP32 firmware` | `Build ESP32-C3 firmware` |
| Archive (line 209) | `build/autojb4-esp32.zip` | `build/autojb4-esp32c3.zip` |
| Artifact name (line 217) | `autojb4-esp32` | `autojb4-esp32c3` |
| Artifact path (line 220) | `build/autojb4-esp32.zip` | `build/autojb4-esp32c3.zip` |
| Release files (line 235) | `build/autojb4-esp32.zip` | `build/autojb4-esp32c3.zip` |
| Release text (line 232) | `AutoJB4 vX` | `AutoJB4-ESP32C3 vX` (optional but recommended) |
| README flash command | `--chip esp32` | `--chip esp32c3` |
| README requirements | "4 MB ESP32 board" | "4 MB ESP32-C3 board (2.4 GHz Wi-Fi)" |
| README troubleshooting | "hold BOOT (GPIO 0)" | "hold BOOT (GPIO 9 by default on C3)" |

Acceptance: a `workflow_dispatch` run produces `autojb4-esp32c3.zip` containing bootloader, partition table, app binary and flash arguments.

### Phase 4 - Source code review (expected: minimal or no changes)

Review the following files against the C3 target. No Xtensa-specific code was found during analysis; the goal of this phase is confirmation, not rewriting.

| File | Review focus |
|---|---|
| `src/firmware/main/main.cpp` | GPIO config and button polling; no target-specific calls |
| `src/firmware/main/wifi_manager.cpp` | STA/AP mode switching; `WIFI_INIT_CONFIG_DEFAULT()` is target-neutral |
| `src/firmware/main/ps4_crypto.cpp` | PSA calls (`psa_crypto_init`, OAEP-SHA1, AES-CBC, SHA-256); confirm all return values at runtime |
| `src/firmware/main/web_server.cpp` | `httpd_ssl_start`, certificate data, stack sizes, socket reuse |
| `src/firmware/main/dns_server.cpp`, `autojb_fsm.cpp`, `ps4_client.cpp` | Task priorities, stack sizes, socket timeouts |
| `src/firmware/main/config_store.cpp` | NVS schema unchanged |
| `src/components/ps4_protocol/*` | Pure C++17 protocol library; no target conditionals |

Rule: change code only if compilation or runtime tests fail. Keep the upstream logic intact to simplify future merges.

Acceptance: every source file either compiles unchanged or has a recorded, justified diff in this plan.

### Phase 5 - Build and size validation

```powershell
. "$env:IDF_PATH\export.ps1"
idf.py -C src/firmware -B build/firmware set-target esp32c3
idf.py -C src/firmware -B build/firmware reconfigure
idf.py -C src/firmware -B build/firmware build
idf.py -C src/firmware -B build/firmware size
```

Host tests (target independent, must stay green):

```powershell
python -m pip install cryptography
cmake -S src/tests/host -B build/host
cmake --build build/host
.\build\host\test_protocol.exe
python src/tests/host/mock_ps4.py --self-test
```

Acceptance criteria:

- Build exits 0 with no PSA/mbedTLS errors.
- `autojb4.bin` is smaller than 0x180000 (1,572,864 bytes).
- DRAM free after linking is positive and leaves practical room for TLS (target: at least 60 KB free DRAM).
- Host tests pass.

### Phase 6 - Flash and smoke test

Identify the C3 serial port in Device Manager first.

```powershell
python -m esptool --chip esp32c3 -p COM3 -b 460800 `
  --before default_reset --after hard_reset write_flash `
  --flash_mode dio --flash_freq 40m --flash_size 4MB `
  0x1000 build/firmware/bootloader/bootloader.bin `
  0x8000 build/firmware/partition_table/partition-table.bin `
  0x10000 build/firmware/autojb4.bin

idf.py -C src/firmware -B build/firmware -p COM3 monitor
```

If connection fails, hold BOOT (GPIO 9 on most C3 boards) until writing starts.

Acceptance: serial log shows `AutoJB4 v... starting`, PSA init OK, Wi-Fi event, `AutoJB4 running (IP: ...)`, and no `Guru Meditation` or repeated reboot loop.

### Phase 7 - Functional test matrix

| # | Test | Expected result | Pass criteria |
|---|---|---|---|
| 7.1 | Hold BOOT >3 s at power-on | `AutoJB4-Setup` SoftAP at `192.168.4.1` | Portal opens in a browser |
| 7.2 | Save 2.4 GHz SSID/password, reboot | STA connects, IP shown in serial log | Dashboard loads at `http://<IP>/` |
| 7.3 | Open dashboard over HTTP and HTTPS | Page renders, no certificate error after accepting self-signed cert | Both ports respond |
| 7.4 | `/api/status` | FSM state, PS4 discovery, DNS counters | Valid JSON |
| 7.5 | PS4 on same LAN, UDP 987 poll | Status bar shows `PS4: <IP> (200)` | Within ~5 s |
| 7.6 | Enter credential (Account ID decimal or MiM capture) | 64-hex credential saved in NVS | Value persists after reboot |
| 7.7 | Pairing with 8-digit PIN | TCP 997 login succeeds, no code 24 | Status shows paired |
| 7.8 | DNS check from another device | `manuals.playstation.net` resolves to C3 IP | Redirect counter increments |
| 7.9 | `Launch Now` | PS4 opens User's Guide, exploit host loads | Entry4 handshake observed |
| 7.10 | Short-press BOOT | Same as 7.9 | Trigger within ~1 s |
| 7.11 | Long-press BOOT >3 s | Returns to SoftAP setup | SSID visible again |
| 7.12 | Auto-trigger on PS4 boot / Rest Mode wake | One launch per boot, latched | 3/3 consecutive boots |
| 7.13 | Auto-exit browser after handshake | PS button pressed, home screen returns | With `Wait for Entry4` enabled |

### Phase 8 - Performance and stability

- Run the device for 24 hours with the PS4 cycling through boot and Rest Mode at least 10 times.
- Monitor serial log for `psa_*` failures, socket errors, TLS handshake failures and watchdog resets.
- Measure RSA-OAEP latency during pairing; record it. A slow handshake is acceptable, a timeout is not.
- Check heap with `idf.py monitor` plus `esp_get_free_heap_size()` logging if needed.
- If latency or memory is marginal: reduce `CONFIG_LWIP_MAX_SOCKETS` from 24 toward actual usage, lower HTTPS stack from 8192 only if measurements allow, or raise the PS4 response timeout.

Exit criteria: no crashes, no missed auto-trigger, and stable memory over the full run.

### Phase 9 - Documentation and release

- Rewrite `README.md` in English for the C3 target: requirements, build, flash, setup, API table, troubleshooting, known limitations.
- State clearly that upstream Xtensa binaries are not compatible with this fork.
- Add a `CHANGELOG.md` entry, for example `1.0.0-c3.1 - Initial ESP32-C3 port`.
- Bump `src/firmware/main/version.hpp` so the CI gate passes (`src/` changed + newer version).
- Push `port/esp32c3`, open a PR to `main`, then tag `v<version>` for a GitHub Release.
- Confirm the release contains `autojb4-esp32c3.zip` and C3-named assets.

---

## 6. Consolidated File Change Matrix

| File | Change type | Phase | Risk |
|---|---|---|---|
| `src/firmware/sdkconfig.defaults` | Target string, BOOT GPIO note | 2 | Low |
| `src/firmware/main/Kconfig.projbuild` | BOOT GPIO default and help text | 2 | Low |
| `.github/workflows/build.yml` | Target, toolchain, artifact and release names | 3 | Low |
| `README.md` | All English, C3 requirements and commands | 3, 9 | Low |
| `src/firmware/main/ps4_crypto.cpp` | None expected; only if PSA returns an error on C3 | 4 | Medium |
| `src/firmware/main/web_server.cpp` | None expected; TLS tuning only if tests fail | 4, 8 | Medium |
| `src/firmware/main/main.cpp` | GPIO default usage follows Kconfig | 2, 4 | Low |
| `src/firmware/partitions.csv` | No change expected; verify size only | 2, 5 | Low |
| `src/firmware/main/version.hpp` | Version bump | 9 | Low |
| `docs/ESP32C3_PORTING_PLAN.md` | New file (this document) | 0 | None |

---

## 7. Risks and Mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Prebuilt upstream binary flashed to C3 by mistake | Medium | Device will not boot | Remove legacy binaries from docs, use `--chip esp32c3` everywhere |
| Target conflict from `sdkconfig.defaults` | High if skipped | Build uses wrong architecture | Edit defaults to `esp32c3` before `set-target`, verify `CONFIG_IDF_TARGET_ESP32C3=y` |
| BOOT button wired to GPIO 9 on C3 | High | Button features do nothing | Set `CONFIG_AUTOJB4_BOOT_BTN_GPIO=9`; never short GPIO 0 at boot |
| RAM pressure from HTTPS server + 24 sockets | Medium | Allocation failures, resets | Run `idf.py size`, monitor free heap, reduce socket count/stack sizes if needed |
| Single-core TLS handshakes delay PS4 protocol timing | Medium | Missed trigger window | Measure, then increase timeouts or lower task contention; no core pinning exists |
| PSA RSA-OAEP-SHA1 unsupported at runtime on C3 | Low | Pairing fails | Add explicit return-code logging, verify with `test_protocol` and real pairing; fall back to legacy mbedTLS RSA API only if unavoidable |
| 4 MB app partition too small after RISC-V rebuild | Low | Build/link fails | Current binary is ~949 KB vs 1.5 MB partition; if exceeded, trim features or use a larger partition with a 8/16 MB C3 module |
| CI gate skips the build | Medium | No release produced | Keep `src/` changes and bump `version.hpp` together; use `workflow_dispatch` for a manual verification run |
| English-only requirement broken by inherited text | Low | Review friction | Search repo for non-English prose before release and translate it |

---

## 8. Rollback Plan

1. Keep `main` as the untouched upstream mirror; never force-push it.
2. Perform all porting work on `port/esp32c3`; revert individual commits with `git revert`.
3. If a field test fails, restore the last known-good `sdkconfig` and binaries from the CI artifact and reflash with `--chip esp32c3`.
4. If a hardware build is unusable, fall back to the recommended upstream ESP32 classic board and the upstream binaries; the PS4-side configuration is unchanged.

---

## 9. Estimated Timeline

| Phase | Estimate |
|---|---|
| Environment setup and first successful C3 build | 0.5-1 day |
| Config, CI and documentation changes | 0.5 day |
| Source review and size validation | 0.5 day |
| Hardware smoke and functional matrix | 1 day |
| 24-hour stability and performance run | 1 day |
| Documentation, version bump, release | 0.5 day |
| **Total** | **3.5-4.5 working days**, excluding hardware procurement |

---

## 10. References

- Upstream project: https://github.com/alexutzusoft/autojb4
- This fork: https://github.com/cnsllg/autojb4-esp32c3
- ESP-IDF v6.0.2: https://github.com/espressif/esp-idf/releases/tag/v6.0
- ESP32-C3 chip series comparison: https://docs.espressif.com/projects/esp-idf/en/release-v5.0/esp32/hw-reference/chip-series-comparison.html
- ESP32-C3 Wi-Fi overview: https://docs.espressif.com/projects/esp-idf/en/latest/esp32c3/api-guides/wifi-driver/overview.html
- ESP-IDF v6.0 security / PSA Crypto migration: https://docs.espressif.com/projects/esp-idf/en/v6.0/esp32/migration-guides/release-6.x/6.0/security.html
- ESP32-C3 RSA Digital Signature peripheral: https://docs.espressif.com/projects/esp-idf/en/stable/esp32c3/api-reference/peripherals/ds.html
- ESP32-C3 HTTPS server: https://docs.espressif.com/projects/esp-idf/en/stable/esp32c3/api-reference/protocols/esp_https_server.html
