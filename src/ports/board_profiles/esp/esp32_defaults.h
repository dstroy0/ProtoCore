// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp32_defaults.h
 * @brief Classic ESP32 die profile - dual Xtensa LX6, 520 KB SRAM, Wi-Fi 4 + BT 4.2, no PSRAM assumed.
 *
 * The static data of the classic die has the smallest ceiling of the ESP family. This profile sets
 * the sizes of the pools that sit in that static data. A PSRAM profile comes first and sets its own
 * sizes. classic_defaults.h comes last as the floor. Each macro has an `#ifndef` guard. Thus a -D
 * override wins.
 */

#ifndef PROTOCORE_ESP32_DEFAULTS_H
#define PROTOCORE_ESP32_DEFAULTS_H

// --- Bodies ---
// The room for the bodies that wait for the send window. The scratch of the features comes on top of it.
#ifndef PROTOCORE_PLAINTEXT_BODY_ROOM
#define PROTOCORE_PLAINTEXT_BODY_ROOM 4096
#endif

#endif // PROTOCORE_ESP32_DEFAULTS_H
