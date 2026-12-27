// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file proto_handler.h
 * @brief Core server - per-protocol connection handler dispatch table.
 *
 * Every application protocol (HTTP, Telnet, SSH, and optional services such as
 * MQTT or Modbus) implements one ProtoHandler and registers it with the session
 * layer, which owns the registry and the storage behind it: the server tick
 * (server_tick) routes each connection event - and the main loop (handle())
 * polls each active slot - through ::Protocols by ProtoConn. Thus a new protocol
 * plugs in by registering a handler instead of editing the dispatchers.
 *
 * This file declares the callback record and nothing else. Registering a handler
 * means opening, closing and tracking the lifetime of a connection, which is the
 * session layer's job and not the server's - so ::Protocols is published by
 * network_drivers/session/session.h, beside the SessionCtx field it writes.
 *
 * All callbacks are nullable, run on the main-loop task, and take the affected
 * connection slot index. The built-in HTTP/Telnet/SSH handlers are registered
 * lazily on first lookup. Thus dispatch works even before begin() (the native
 * test harness drives server_tick() directly).
 */

#ifndef PROTOCORE_PROTO_HANDLER_H
#define PROTOCORE_PROTO_HANDLER_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief Per-protocol connection event/poll callbacks (the server's dispatch vtable).
 */
typedef struct ProtoHandler
{
    void (*on_accept)(embed_u8 slot); ///< EvtType::EVT_CONNECT: a new connection was accepted.
    void (*on_data)(embed_u8 slot);   ///< EvtType::EVT_DATA: bytes are available in the slot's rx ring.
    void (*on_close)(embed_u8 slot);  ///< EvtType::EVT_DISCONNECT: the peer closed normally.
    /// EvtType::EVT_ERROR: the connection was aborted, not closed. RFC 9293 sec 3.6 MUST-12 - "the
    /// local application MUST be informed whether it closed normally or was aborted" - so the two
    /// arrive separately. Null falls back to on_close, which cannot tell them apart.
    void (*on_abort)(embed_u8 slot);
    void (*on_poll)(embed_u8 slot); ///< Called for an active slot each handle() loop (nullable).
} ProtoHandler;

/**
 * @brief Install every handler the build compiled in. Defined in server/protocore_builtins.c, the
 *        policy list: this layer owns the mechanism and names no protocol.
 */
void protocore_register_builtins(void);

EMBED_END_DECLS

#endif // PROTOCORE_PROTO_HANDLER_H
