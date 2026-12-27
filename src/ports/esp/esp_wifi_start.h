// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_wifi_start.h
 * @brief The key of the Wi-Fi network, and the beacons that the key exchange needs. See esp_wifi_start.c.
 */

#ifndef PROTOCORE_ESP_WIFI_START_H
#define PROTOCORE_ESP_WIFI_START_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief Makes the key of the network @p name from @p password. The call takes some tenths of a second.
 *
 * @param name     the network name, a text of 1 to 32 octets
 * @param password 8 to 63 characters, or the key as 64 hexadecimal digits. EMBED_NULL or "" is a network with no
 * encryption
 * @return         EMBED_FALSE for a password out of its bounds, or where the secure pool has no room
 */
embed_bool protocore_esp_wifi_key_set(const char *name, const char *password);

/** @brief Asks the radio for each beacon and each probe response. The call needs a radio that runs. */
void protocore_esp_wifi_beacons_take(void);

EMBED_END_DECLS

#endif // PROTOCORE_ESP_WIFI_START_H
