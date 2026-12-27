// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file iface_bridge_hw.h
 * @brief Bus glue for the interface bridge (PROTOCORE_ENABLE_IFACE_BRIDGE): the PROTO_BRIDGE listener that
 *        wires an accepted connection to a UART / SPI / I2C endpoint, plus the bus I/O.
 *
 * The pure core (iface_bridge.h) owns the rule table and the transaction frame codec. This file owns the
 * side that reaches the seam: a ProtoConn::PROTO_BRIDGE connection handler and the uart.h / spi.h / i2c.h
 * transfers. Layered exactly like server/net/relay - the app opens the listener, then publishes a target:
 *
 * @code
 *   embed_i32 li = server.listen(2323, ProtoConn::PROTO_BRIDGE);          // front port 2323
 *   BridgeTarget uart = {BRIDGE_BUS_UART, BRIDGE_MODE_STREAM, 1, 0, 115200, 0, 0};
 *   protocore_iface_bridge_publish((embed_u8)li, 2323, BRIDGE_PROTO_TCP, &uart);     // -> UART1 raw passthrough
 *
 *   embed_i32 ls = server.listen(2324, ProtoConn::PROTO_BRIDGE);
 *   BridgeTarget spi = {BRIDGE_BUS_SPI, BRIDGE_MODE_TRANSACTION, 0, 5, 1000000, 0, 0}; // 5 = CS gpio
 *   protocore_iface_bridge_publish((embed_u8)ls, 2324, BRIDGE_PROTO_TCP, &spi);      // -> SPI write-then-read frames
 * @endcode
 *
 * Security: a published port is a direct pipe to the bus. Only expose it on a trusted interface / behind
 * an upstream ACL; there is no authentication at this layer.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_IFACE_BRIDGE_HW_H
#define PROTOCORE_IFACE_BRIDGE_HW_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_IFACE_BRIDGE

EMBED_BEGIN_DECLS

// PROTOCORE_IFACE_BRIDGE_HW_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

/** @brief BridgeTarget, as the caller already knows it. */
struct BridgeTarget;

/** @brief What publish takes: listener_id, port, proto, target. */
typedef struct
{
    embed_u8 listener_id;              ///< the id returned by `server.listen(port, ProtoConn::PROTO_BRIDGE)`
    embed_u16 port;                    ///< the same listen port (the dispatch key into the rule table)
    BridgeProto proto;                 ///< TCP or UDP (matches how the listener was opened)
    const struct BridgeTarget *target; ///< the UART / SPI / I2C endpoint (copied into the rule)
} IfaceBridgeHwPublishArgs;

/**
 * @brief Bus glue for the interface bridge (PROTOCORE_ENABLE_IFACE_BRIDGE): the PROTO_BRIDGE listener that wires an ...
 *
 * A caller sets the members a call takes, invokes it through ::IfaceBridgeHw with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   IfaceBridgeHw.publish_args.listener_id = ...;
 *   IfaceBridgeHw.publish_args.port = ...;
 *   IfaceBridgeHw.publish_args.proto = ...;
 *   IfaceBridgeHw.publish_args.target = ...;
 *   IfaceBridgeHw.publish(work);
 *   // Result: IfaceBridgeHw.ok
 * @endcode
 *
 * @var IfaceBridgeHwVars::publish_args
 *                                       what publish takes: listener_id, port, proto, target
 * @var IfaceBridgeHwVars::ok
 *                             true; false if target is null, the rule table is full, or the ...
 * @var IfaceBridgeHwNs::publish
 *                                bind a PROTO_BRIDGE listener to a hardware target and install the ...
 * @var IfaceBridgeHwNs::reset
 *                              clear all listener bindings and rules (start from empty)
 *
 * @c work is PROTOCORE_IFACE_BRIDGE_HW_BORROW bytes the CALLER took, at an address it knows. It is not held past the
 * call. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */
typedef struct
{
    IfaceBridgeHwPublishArgs publish_args;
    embed_bool ok;
} IfaceBridgeHwVars;

/** @brief The operands and the outcome. */
extern IfaceBridgeHwVars IfaceBridgeHwV;

/** @brief The entries. */
typedef struct
{
    void (*const publish)(embed_u8 *work);
    void (*const reset)(embed_u8 *work);
} IfaceBridgeHwNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in IfaceBridgeHwV, or a region of the borrow at a fixed offset.
void protocore_iface_bridge_hw_publish(embed_u8 *work);
void protocore_iface_bridge_hw_reset(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `IfaceBridgeHw.publish(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const IfaceBridgeHwNs IfaceBridgeHw __attribute__((unused)) = {
    .publish = protocore_iface_bridge_hw_publish,
    .reset = protocore_iface_bridge_hw_reset,
};

/**
 * @brief The PROTOCORE_IFACE_BRIDGE_HW_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_iface_bridge_hw_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_IFACE_BRIDGE

#endif // PROTOCORE_IFACE_BRIDGE_HW_H
