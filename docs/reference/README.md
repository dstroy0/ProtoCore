# Espressif SoC datasheets (reference)

The authoritative hardware references for the default values of each variant in
[`src/ports/board_profiles/`](../../src/ports/board_profiles/). The board profiles set the size of each static
pool of the library, and turn the hardware crypto paths on or off for each die. Thus the numbers below
(internal SRAM, crypto accelerators, radios, PSRAM support) come directly from these data sheets, and from
the ESP-IDF `soc_caps.h` of each target.

The repository does **not include** the data sheet PDFs. They are large binary files, and this is a
published library (see [`.gitignore`](../../.gitignore)). The links below go to the online copies of
Espressif. To pull them locally for offline reference:

```sh
base="https://www.espressif.com/sites/default/files/documentation"
mkdir -p docs/reference
for f in esp32 esp32-s2 esp32-s3 esp32-s31 esp32-c3 esp32-c5 esp32-c6 esp32-c61 esp32-h2 esp32-p4 esp8684; do
  curl -fL -o "docs/reference/${f}_datasheet_en.pdf" "$base/${f}_datasheet_en.pdf"
done
```

## Datasheets by die

Each die maps to one ESP-IDF target macro (`CONFIG_IDF_TARGET_*`), which is how
`board_profile.h` selects its chip profile.

| SoC                 | Target macro                 | Internal SRAM  | Datasheet                                                                                     |
| ------------------- | ---------------------------- | -------------- | --------------------------------------------------------------------------------------------- |
| ESP32 (classic)     | `CONFIG_IDF_TARGET_ESP32`    | 520 KB         | [PDF](https://www.espressif.com/sites/default/files/documentation/esp32_datasheet_en.pdf)     |
| ESP32-S2            | `CONFIG_IDF_TARGET_ESP32S2`  | 320 KB         | [PDF](https://www.espressif.com/sites/default/files/documentation/esp32-s2_datasheet_en.pdf)  |
| ESP32-S3            | `CONFIG_IDF_TARGET_ESP32S3`  | 512 KB         | [PDF](https://www.espressif.com/sites/default/files/documentation/esp32-s3_datasheet_en.pdf)  |
| ESP32-C2 (ESP8684)  | `CONFIG_IDF_TARGET_ESP32C2`  | 272 KB         | [PDF](https://www.espressif.com/sites/default/files/documentation/esp8684_datasheet_en.pdf)   |
| ESP32-C3            | `CONFIG_IDF_TARGET_ESP32C3`  | 400 KB         | [PDF](https://www.espressif.com/sites/default/files/documentation/esp32-c3_datasheet_en.pdf)  |
| ESP32-C5            | `CONFIG_IDF_TARGET_ESP32C5`  | 384 KB         | [PDF](https://www.espressif.com/sites/default/files/documentation/esp32-c5_datasheet_en.pdf)  |
| ESP32-C6            | `CONFIG_IDF_TARGET_ESP32C6`  | 512 KB         | [PDF](https://www.espressif.com/sites/default/files/documentation/esp32-c6_datasheet_en.pdf)  |
| ESP32-C61           | `CONFIG_IDF_TARGET_ESP32C61` | 320 KB         | [PDF](https://www.espressif.com/sites/default/files/documentation/esp32-c61_datasheet_en.pdf) |
| ESP32-H2            | `CONFIG_IDF_TARGET_ESP32H2`  | 320 KB         | [PDF](https://www.espressif.com/sites/default/files/documentation/esp32-h2_datasheet_en.pdf)  |
| ESP32-P4            | `CONFIG_IDF_TARGET_ESP32P4`  | 768 KB (L2MEM) | [PDF](https://www.espressif.com/sites/default/files/documentation/esp32-p4_datasheet_en.pdf)  |
| ESP32-S31 (preview) | `CONFIG_IDF_TARGET_ESP32S31` | 512 KB         | [PDF](https://www.espressif.com/sites/default/files/documentation/esp32-s31_datasheet_en.pdf) |

Early parts that have no published data sheet PDF yet. The target is only in the ESP-IDF `master`, and
the profiles turn it off by default: **ESP32-H4**, **ESP32-H21**. **ESP32-E22** is a Wi-Fi 6E
connectivity co-processor, not a standalone application target (no `CONFIG_IDF_TARGET`).

The hardware design guidelines are online only, at
<https://docs.espressif.com/projects/esp-hardware-design-guidelines/>.

Lineup: <https://www.espressif.com/en/products/socs>.
