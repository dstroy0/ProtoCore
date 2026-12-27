// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_wifi_link.h
 * @brief The Espressif answer to the link of interface 0: one 802.11 station, its frames given to idemIP.
 *
 * The radio gives each received frame to this file in the task of the Wi-Fi driver, on core 0. The file copies the
 * frame into a free receive buffer of the stack and wakes the stack task. The stack task sends a frame through
 * esp_wifi_internal_tx.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_ESP_WIFI_LINK_H
#define PROTOCORE_ESP_WIFI_LINK_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief Start the station on @p ssid, and start the stack. The station joins the network when the radio runs, and
 *        joins it again when it leaves.
 *
 * The network has a pre-shared key with CCMP (WPA2). A EMBED_NULL or empty @p password is a network with no encryption,
 * and the station then joins no other. The call makes the key from the password, which takes some tenths of a second.
 *
 * @return EMBED_TRUE when the radio started
 */
embed_bool protocore_esp_wifi_link_start(const char *ssid, const char *password);

/**
 * @brief Start the radio in the station mode with no join, for ESP-NOW and for capture. A @p channel of 0 keeps the
 *        channel of the driver.
 *
 * @return EMBED_TRUE when the radio runs on the channel
 */
embed_bool protocore_esp_wifi_radio_start(embed_u8 channel);

/** @brief EMBED_TRUE while the station has a join to its network. */
embed_bool protocore_esp_wifi_link_up(void);

EMBED_END_DECLS

#endif // PROTOCORE_ESP_WIFI_LINK_H
