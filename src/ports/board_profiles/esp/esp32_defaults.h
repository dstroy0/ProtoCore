// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

// --- Connection pools ---
// stack_profile.h gives the classic die 2 TCBs. Thus the server pool keeps 2 connections.
#ifndef MAX_CONNS
#define MAX_CONNS 2
#endif

// A WebSocket and an SSE stream each hold a connection. With both on, each pool takes one of the 2.
#if PROTOCORE_ENABLE_WEBSOCKET && PROTOCORE_ENABLE_SSE
#ifndef MAX_WS_CONNS
#define MAX_WS_CONNS 1
#endif
#ifndef MAX_SSE_CONNS
#define MAX_SSE_CONNS 1
#endif
#endif

// --- Bodies ---
// The room for the bodies that wait for the send window. The scratch of the features comes on top of it.
#ifndef PROTOCORE_PLAINTEXT_BODY_ROOM
#define PROTOCORE_PLAINTEXT_BODY_ROOM 4096
#endif

// --- Features ---
// Each feature that protocore_config.h turns on is off here, except the HTTP parser, which the core feeds on
// every build. A build turns on what it needs with a compile definition or a build_opt.h, as each demo does.
// A primitive is on exactly when a feature that uses it is on. The tool named below writes these defaults.
// BEGIN GENERATED primitive_defaults (tools/ci_tooling/generate/gen_profile_primitives.py)
// clang-format off
#ifndef PROTOCORE_ENABLE_SSH_RSA
#define PROTOCORE_ENABLE_SSH_RSA (PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT)
#endif
#ifndef PROTOCORE_ENABLE_BASE64
#define PROTOCORE_ENABLE_BASE64 ((PROTOCORE_ENABLE_OTA && PROTOCORE_HAS_VENDOR_OTA) || PROTOCORE_ENABLE_AUTH || \
    PROTOCORE_ENABLE_JWT || PROTOCORE_ENABLE_OIDC || PROTOCORE_ENABLE_SMTP || PROTOCORE_ENABLE_WEBSOCKET || \
    PROTOCORE_ENABLE_WS_CLIENT)
#endif
#ifndef PROTOCORE_ENABLE_RNG
#define PROTOCORE_ENABLE_RNG ( \
    ((PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT) && PROTOCORE_ENABLE_SSH_SNTRUP761) || \
    (PROTOCORE_ENABLE_HTTP3 && PROTOCORE_ENABLE_PQC_KEX) || \
    (PROTOCORE_ENABLE_PQC_KEX && (PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT)) || \
    (PROTOCORE_ENABLE_WS_CLIENT && PROTOCORE_HAS_NET_STACK) || PROTOCORE_ENABLE_COAP || PROTOCORE_ENABLE_CSRF || \
    PROTOCORE_ENABLE_SMB || PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT || PROTOCORE_ENABLE_TLS || \
    PROTOCORE_ENABLE_WEBDAV)
#endif
// clang-format on
// END GENERATED primitive_defaults

#endif // PROTOCORE_ESP32_DEFAULTS_H
