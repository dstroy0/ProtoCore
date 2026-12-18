# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The ESP port: the answers header, the AES, SHA and bignum accelerators, the I2C and SPI buses, the
# platform facts the IDF reports, the station link of idemIP, the physical layer, the NVS and the mount.
#
# Each source includes an ESP-IDF header. ESP_PLATFORM is the variable that the build system of the IDF
# sets. Thus a host build takes the answers header alone, and compiles no source here.
#
# The accelerator files each take a FreeRTOS semaphore around the peripheral. The peripheral is one
# block, and two tasks that hash at once would interleave in it.

if(ESP_PLATFORM)
  protocore_add_module(ports/esp
    SOURCES
      esp_aes_hal.c
      esp_bignum.c
      esp_bus.c
      esp_crypto_hal.c
      esp_format.c
      esp_nvs.c
      esp_platform.c
      esp_sha_hal.c
      esp_string_anchors.c
      esp_wifi_link.c
      physical_esp.c
    DEPS
      ports
      crypto/asymmetric/bignum
      mmgr
      ports/idemip
  )
else()
  protocore_add_module(ports/esp
    HEADER_ONLY
    DEPS
      ports
  )
endif()
