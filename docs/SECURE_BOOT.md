<!-- Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com> -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception -->

# Secure Boot & Flash Encryption (ESP32 hardening)

This guide tells how to protect a device that runs ProtoCore against a **physically present attacker**. That
is an attacker who can read the SPI flash, connect a debugger, or flash the chip again. Two ESP32 hardware
features close those gaps:

- **Secure Boot v2**: only firmware that you signed can run.
- **Flash Encryption**: nobody can read the flash without the key of each device, which the chip holds
  in its eFuses.

The crypto of the library itself (TLS, SSH, SNMPv3, JWT/OIDC, the audit log with its hash chain) protects
the network. Secure Boot and Flash Encryption protect the silicon.

⚠️ **Each step here writes to eFuses, and you cannot undo that.** A wrong key, a lost key or the wrong
mode **can damage the chip permanently, or lock you out**. Practice on a board that you can lose. Read the
official documents from the start to the end, and keep a backup of the signing keys offline. This is an
ESP-IDF / `espefuse.py` / `espsecure.py` workflow. You configure it at the bootloader level, and **not**
from an Arduino sketch.

## What is at risk without it

The library holds these secrets and assets in flash. Without Flash Encryption, `esptool.py read_flash` can
copy them out. Without Secure Boot, an attacker can replace the firmware with a malicious build:

| Asset                                             | Where it lives                    | Protected by                   |
| ------------------------------------------------- | --------------------------------- | ------------------------------ |
| Firmware image (your logic + keys)                | app partition                     | Secure Boot + Flash Encryption |
| SSH RSA host private key                          | NVS (`ssh_host_key` / `priv_der`) | Flash Encryption (+NVS enc)    |
| TLS server key & certificate                      | flash / NVS (your storage)        | Flash Encryption               |
| SNMPv3 USM auth/priv keys, JWT secret             | flash / NVS / build constants     | Flash Encryption               |
| WiFi credentials, config blobs                    | NVS (`config_store`)              | Flash Encryption (+NVS enc)    |
| Audit-log chain (`src/server/security/audit_log`) | RAM ring (+ your sink)            | see "Audit log" below          |

The SSH private key is never in static RAM (`ssh_rsa.h`). It is in a private mbedTLS context on the ESP32,
and the code sets the DER that it came from to zero after the load. Flash Encryption protects the copy in
NVS, and that completes the chain.

## Secure Boot v2 - only your firmware runs

With Secure Boot v2, the ROM of the chip verifies a digital signature on the bootloader at each boot. The
bootloader then verifies the signature on the app. The chip holds the SHA-256 digest of the **public** key
in its eFuses. The **private** signing key stays on your build machine.

- **Algorithm:** RSA-3072 (PSS) on all chips with Secure Boot v2. ECDSA (P-256/P-384) is also available on
  the ESP32-S3 and the C series. The first ESP32 needs silicon revision v3 (ECO3) for v2. Earlier
  revisions have only the older v1 that uses AES. Thus use a chip that can do v2.
- You can write **up to two** public key digests. Thus you can change the signing key once, before both
  positions lock.

```sh
# 1. Generate a signing key (KEEP THIS OFFLINE AND BACKED UP).
espsecure.py generate_signing_key --version 2 secure_boot_signing_key.pem

# 2. Enable in the project config and build (ESP-IDF):
idf.py menuconfig         # Security features -> Enable hardware Secure Boot in bootloader
idf.py build

# 3. First flash burns the digest eFuse; subsequent boots verify signatures.
idf.py flash
```

When Secure Boot is active, the chip refuses each image that your key did not sign. That includes a
development build that you flash again. Thus you must sign each update after that with the same key.

## Flash Encryption - the flash is unreadable

Flash Encryption encrypts the bootloader, the app and each partition marked `encrypted`, and the app does
not see it. It uses a key that the device makes **on the device**, in an eFuse block with read and write
protection. The key never leaves the chip. Thus a copy of the flash is only ciphertext.

- **Cipher:** AES-256-XTS (ESP32-S2/S3 and the C series), or AES-256 (the first ESP32).
- **Development mode:** you can still flash the device again, and the host tool can use the key. This is
  easy for the first tests, but it is **not** for production.
- **Release mode:** plaintext flash is permanently off, and nothing can read the key. **You cannot go
  back.** Use this only on the units that you ship.

```sh
idf.py menuconfig   # Security features -> Enable flash encryption on boot
                    #   (choose Release mode for production)
idf.py flash        # first boot encrypts in place; thereafter flash is ciphertext
```

### Encrypt NVS too (protects the stored keys)

Flash Encryption does **not** encrypt the NVS partition by itself. To protect the SSH host key and the
`config_store` blobs, turn on **NVS encryption**. Add an `nvs_keys` partition, which Flash Encryption
protects, and start NVS with `nvs_flash_secure_init()`. See the ESP-IDF guide "NVS Encryption".

## Recommended production posture

1. **Secure Boot v2 and Flash Encryption (Release mode)** together. Neither is sufficient alone. Secure
   Boot alone still leaves the secrets readable. Flash Encryption alone still runs unsigned code.
2. **NVS encryption** for the SSH host key, the TLS key and the credentials.
3. **Turn off JTAG and the recovery interfaces** with eFuses. That is JTAG
   (`espefuse.py burn_efuse DIS_PAD_JTAG`, or the soft disable). It is also the UART download mode, or the
   Secure Download Mode (`ENABLE_SECURITY_DOWNLOAD`). Thus nobody can use the bootloader to read the
   memory.
4. **At build time:** ship a release build with **`PROTOCORE_ENABLE_DIAG` off**, because it shows the
   compile time configuration. Use **HTTPS/WSS** (`PROTOCORE_ENABLE_TLS`) for the control planes. Protect
   each route that changes state (authentication and `PROTOCORE_ENABLE_CSRF`).

## Audit log under a physical attacker

The hash chain in [`src/server/security/audit_log`](FEATURES.md#audit-log) lets you detect a change on the
device. But in principle, an attacker who has the Flash Encryption key can calculate the chain again.

For **true tamper evidence off the device**, install a sink (`protocore_audit_set_sink`). It sends each
record, with its chain hash, to a remote store that only accepts additions. That can be syslog, an HTTP log
service, or a write-once SD file that the device cannot write again later. Secure Boot and Flash
Encryption make that key much harder to get. If an attacker gets it, the remote sink is the copy that
survives.

## Caveats with the Arduino core

The Arduino-ESP32 core uses ESP-IDF. But Secure Boot and Flash Encryption are bootloader and eFuse
settings, and not sketch options. To use them, build with ESP-IDF (with Arduino as a component). Or give
your PlatformIO build a custom `sdkconfig`, partition table and bootloader, and then write the eFuses with
`espefuse.py`. The application code in this library does not change in either case. These features
protect the image and the flash below it.

## References

- ESP-IDF: [Secure Boot v2](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/security/secure-boot-v2.html)
- ESP-IDF: [Flash Encryption](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/security/flash-encryption.html)
- ESP-IDF: [NVS Encryption](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-reference/storage/nvs_encryption.html)
- ESP-IDF: [Security workflow / `espefuse.py`](https://docs.espressif.com/projects/esptool/en/latest/esp32/espefuse/index.html)
