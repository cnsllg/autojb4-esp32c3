# Changelog

All notable changes to this project are documented in this file.

## 1.2.0 - Default exploit host changed

- Default redirect target is now `https://cnsllg.github.io/psx` instead of upstream Entry4 (`https://e4.alexutzu.pro/auto`) in firmware and Python PoC; existing firmware installs migrate the old default once via NVS `host_v1`.
- Default User's Guide macro saturates upward navigation (`up*3` → `up*10`) so the Settings selection starts from a known top position regardless of prior XMB focus.
- RemoteControl sequences pause briefly (200 ms) only when the button changes; same-button repeats stay fast (PoC-configurable in Settings).
- Python PoC verified end-to-end on a real PS4 (FW 11.00, VueUser restored-backup profile): pairing, User's Guide launch. Credential import from PS4 `np/account.dat` via FTP added for restored-backup profiles whose stored credential is not derived from the local account ID.

## 1.1.0 - Initial ESP32-C3 port

- Switched the build target from the Xtensa ESP32 to the RISC-V ESP32-C3 (`CONFIG_IDF_TARGET="esp32c3"`).
- Default BOOT/trigger button changed from GPIO 0 (a strapping pin on the C3) to GPIO 9; valid range narrowed to GPIO 0-21.
- CI now installs the ESP32-C3 toolchain, runs `idf.py set-target esp32c3`, and publishes `autojb4-esp32c3` artifacts.
- README rewritten for the ESP32-C3 target, including `--chip esp32c3` flashing instructions and a warning that upstream Xtensa binaries cannot be used.
- Firmware and protocol source code kept unchanged: no Xtensa-specific code was found during review.
