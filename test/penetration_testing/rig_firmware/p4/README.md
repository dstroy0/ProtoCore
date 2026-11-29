# ESP32-P4 HTTPS rig (arduino-cli)

The `rig_s3_tls` firmware for wired Ethernet, for the **Waveshare ESP32-P4-POE-ETH**. It measures the TLS
handshake on a board with a **hardware ECC accelerator** (P-256 through the mbedTLS `ecc_alt`). It compares
that to the S3, which does the curve math in software. See `docs/FEATURE_PERFORMANCE.md`, "Device-CPU
breakdown + the ESP32-P4 (HW ECC)".

The P4 is not an S3. Thus it does not use the PlatformIO environments of `penetration_testing/rig_firmware`,
which fix the S3 arduino 2.x core. It builds with **`arduino-cli` and the arduino-esp32 3.x core**
(`esp32:esp32`). It has no radio, and thus it starts the **wired PHY** (`Physical.eth->init`) in place of
WiFi.

## What it exposes

The same as `rig_s3_tls`: HTTP/80 (`/`, `/health`, `/status`, `/diag`) and **HTTPS/443**, with the same
self-signed ECDSA-P256 test certificate. `GET /bench/tls` gives the CCOUNT parts of the handshake ECC cost.
Those are the ECDHE key generation and shared secret for x25519 / P-256 / P-521, and one ECDSA-P256 sign.
The unit is `us/op` at the reported `cpu_mhz`. The build has `PROTOCORE_TLS_HS_BENCH`, and thus it also
writes `TLSHSBENCH cpu_us=.. wall_us=..` for each handshake.

## Build + flash

```sh
# In WSL (arduino-cli with the esp32:esp32 3.x core installed). Builds on ext4, prints the flash command.
REPO=/path/to/ProtoCore ./build_p4_tls.sh

# Flash from Windows (WSL cannot reach the COM port). esptool >= 5.x for esp32p4 support; COM9 = the P4.
esptool --chip esp32p4 --port COM9 --baud 921600 write-flash -z \
  0x2000 P4TlsRig.ino.bootloader.bin 0x8000 P4TlsRig.ino.partitions.bin \
  0xe000 boot_app0.bin 0x10000 P4TlsRig.ino.bin
```

Read `RIG_IP=` from the serial port of the P4 (COM9). Then drive it with
`performance_benching/tls/tls_hs_time.py <ip>` (the wall time of the client, and `/bench/tls`).

The CH343 has an automatic reset. To boot the application after a flash, keep DTR off, and pulse only RTS.
When DTR is on, it pulls IO0 low, and the P4 goes into the ROM download mode.
