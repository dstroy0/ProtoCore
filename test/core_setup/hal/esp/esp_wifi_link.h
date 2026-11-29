// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file esp_wifi_link.h
 * @brief The Espressif answer to the link of interface 0: one 802.11 station, its frames given to idemIP.
 *
 * The radio gives each received frame to this file in the task of the Wi-Fi driver, on core 0. The file copies the
 * frame into a free receive buffer of the stack and wakes the stack task. The stack task sends a frame through
 * esp_wifi_internal_tx. No lwIP interface runs on the station.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_ESP_WIFI_LINK_H
#define PROTOCORE_ESP_WIFI_LINK_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief Start the station on @p ssid with @p password, and start the stack. The station joins the network when the
 *        radio runs, and joins it again when it leaves.
 *
 * @return EMBED_TRUE when the radio started
 */
embed_bool protocore_esp_wifi_link_start(const char *ssid, const char *password);

/** @brief EMBED_TRUE while the station is joined to its network. */
embed_bool protocore_esp_wifi_link_up(void);

EMBED_END_DECLS

#endif // PROTOCORE_ESP_WIFI_LINK_H
