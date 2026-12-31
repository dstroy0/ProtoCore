# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The ESP port: the answers header, the AES, SHA and RSA accelerators, the I2C and SPI buses, the
# platform facts the IDF reports, the station link of idemIP, the physical layer, the NVS and the mount. It also
# has the names of the C library, the C++ library and the WPA library that the vendor objects call.
#
# Each source includes an ESP-IDF header. ESP_PLATFORM is the variable that the build system of the IDF
# sets. Thus a host build takes the answers header, esp_format_words, esp_stdlib and esp_time, and no other
# source.
#
# The accelerator files take the locks that the crypto library of the vendor takes. Thus
# two tasks do not mix their work in one block.

add_subdirectory(esp_format_words)
add_subdirectory(esp_stdlib)
add_subdirectory(esp_time)

if(ESP_PLATFORM)
  protocore_add_module(ports/esp
    SOURCES
      esp_aes_hal.c
      esp_bus.c
      esp_crypto_engines.c
      esp_crypto_hal.c
      esp_dump_hash.c
      esp_file.c
      esp_file_names.c
      esp_little_fs.c
      esp_format.c
      esp_nvs.c
      esp_platform.c
      esp_runtime.c
      esp_sha_hal.c
      esp_string.c
      esp_wifi_link.c
      esp_wifi_start.c
      physical_esp.c
    DEPS
      ports
      ports/esp/esp_format_words
      ports/esp/esp_stdlib
      ports/esp/esp_time
      network_drivers/datalink/channel_switch
      network_drivers/datalink/rsn
      idemip
      mmgr
    shared/octets
      ports/idemip
  )
else()
  protocore_add_module(ports/esp
    HEADER_ONLY
    DEPS
      ports
  )
endif()
