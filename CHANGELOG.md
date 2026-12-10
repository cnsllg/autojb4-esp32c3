# Changelog

All notable changes to this project are documented in this file.

## 1.1.0 - Initial ESP32-C3 port

- Switched the build target from the Xtensa ESP32 to the RISC-V ESP32-C3 (`CONFIG_IDF_TARGET="esp32c3"`).
- Default BOOT/trigger button changed from GPIO 0 (a strapping pin on the C3) to GPIO 9; valid range narrowed to GPIO 0-21.
- CI now installs the ESP32-C3 toolchain, runs `idf.py set-target esp32c3`, and publishes `autojb4-esp32c3` artifacts.
- README rewritten for the ESP32-C3 target, including `--chip esp32c3` flashing instructions and a warning that upstream Xtensa binaries cannot be used.
- Firmware and protocol source code kept unchanged: no Xtensa-specific code was found during review.
