// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file iface_bridge.h
 * @brief User-defined address:port -> hardware-bus translation (PROTOCORE_ENABLE_IFACE_BRIDGE).
 *
 * A configurable "device server": the application registers rules mapping a listen address:port (plus
 * TCP/UDP) to a hardware endpoint - a UART, an SPI chip-select, or an I2C address - so a network client
 * talking to `x.x.x.x:nnnn` is transparently bridged to that bus. Two payload models:
 *
 *   - STREAM (UART): raw bidirectional passthrough. Socket bytes are written to the UART and UART bytes
 *     flow back to the socket, with no framing (a classic serial-device server / ser2net).
 *   - TRANSACTION (SPI / I2C, also usable for UART): the socket carries framed write-then-read
 *     transactions, which is what master-initiated buses need. Each request frame is
 *         uint16 write_len (big-endian) || uint16 read_len (big-endian) || write_bytes[write_len]
 *     and the reply is the read_len bytes clocked/read back. The bus address (I2C 7-bit addr) or
 *     chip-select (SPI CS gpio) + clock/mode come from the rule's target. Thus the frame stays generic.
 *
 * This header is the pure, host-tested core: the fixed-capacity rule table (zero heap) and the
 * transaction frame codec. The actual bus I/O (uart.h / spi.h / i2c.h) and the PROTO_BRIDGE listener are
 * the bus step (iface_bridge_hw.*), kept separate exactly like the peripheral services.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_IFACE_BRIDGE_H
#define PROTOCORE_IFACE_BRIDGE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_IFACE_BRIDGE

#include "shared/ip/ip.h" // the complete type a public struct below holds by value

EMBED_BEGIN_DECLS

// PROTOCORE_IFACE_BRIDGE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

#define PROTOCORE_BRIDGE_TXN_HDR 4 ///< transaction frame header: write_len(2) + read_len(2), big-endian

EMBED_ENUM_BYTE(BridgeBus, BRIDGE_BUS_UART = 0, BRIDGE_BUS_SPI = 1, BRIDGE_BUS_I2C = 2);

EMBED_ENUM_BYTE(BridgeMode,
                BRIDGE_MODE_STREAM = 0,     ///< raw bidirectional passthrough (UART)
                BRIDGE_MODE_TRANSACTION = 1 ///< framed write-then-read (SPI / I2C; also usable for UART)
);

EMBED_ENUM_BYTE(BridgeProto, BRIDGE_PROTO_TCP = 0, BRIDGE_PROTO_UDP = 1);

typedef struct BridgeTarget
{
    BridgeBus bus;
    BridgeMode mode;
    embed_u8 unit;      ///< UART port # / SPI host # / I2C bus #
    embed_u16 addr_cs;  ///< I2C 7-bit address, or SPI chip-select GPIO
    embed_u32 rate;     ///< UART baud, or SPI/I2C clock (Hz)
    embed_u8 spi_mode;  ///< SPI mode 0..3 (SPI only)
    embed_u8 bit_order; ///< 0 = MSB-first, 1 = LSB-first (SPI only)
} BridgeTarget;

typedef struct
{
    protocore_ip listen_ip; ///< bind address (x.x.x.x / [v6]); family PROTOCORE_IP_NONE = any interface
    embed_u16 listen_port;  ///< nnnn
    BridgeProto proto;      ///< TCP or UDP
    BridgeTarget target;
    embed_bool used;
} BridgeRule;

/** @brief What add takes: rule. */
typedef struct
{
    const BridgeRule *rule;
} IfaceBridgeAddArgs;

/** @brief What map takes: ip, port, proto, target. */
typedef struct
{
    const char *ip;
    embed_u16 port;
    BridgeProto proto;
    const BridgeTarget *target;
} IfaceBridgeMapArgs;

/** @brief What find takes: port, proto. */
typedef struct
{
    embed_u16 port;
    BridgeProto proto;
} IfaceBridgeFindArgs;

/** @brief What txn_parse takes: buf, len, write_len, read_len, ... */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    embed_u16 *write_len;
    embed_u16 *read_len;
    const embed_u8 **write_data;
} IfaceBridgeTxnParseArgs;

/** @brief What txn_build takes: out, cap, write_data, write_len, ... */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    const embed_u8 *write_data;
    embed_u16 write_len;
    embed_u16 read_len;
} IfaceBridgeTxnBuildArgs;

/**
 * @brief User-defined address:port -> hardware-bus translation (PROTOCORE_ENABLE_IFACE_BRIDGE). A configurable "device
 * ...
 *
 * A caller sets the members a call takes, invokes it through ::IfaceBridge with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   IfaceBridge.clear(work);
 * @endcode
 *
 * @var IfaceBridgeVars::add_args
 *                                 what add takes: rule
 * @var IfaceBridgeVars::map_args
 *                                 what map takes: ip, port, proto, target
 * @var IfaceBridgeVars::find_args
 *                                  what find takes: port, proto
 * @var IfaceBridgeVars::txn_parse_args
 *                                       what txn_parse takes: buf, len, write_len, read_len,
 * @var IfaceBridgeVars::txn_build_args
 *                                       what txn_build takes: out, cap, write_data, write_len,
 * @var IfaceBridgeVars::ok
 *                           a call's true/false outcome
 * @var IfaceBridgeVars::rule
 *                             what a call reports
 * @var IfaceBridgeVars::u8
 *                           what a call reports
 * @var IfaceBridgeVars::n
 *                          bytes written, or 0 if out is too small
 * @var IfaceBridgeNs::clear
 *                            clear
 * @var IfaceBridgeNs::add
 *                          add
 * @var IfaceBridgeNs::map
 *                          map
 * @var IfaceBridgeNs::find
 *                           find
 * @var IfaceBridgeNs::count
 *                            count
 * @var IfaceBridgeNs::txn_parse
 *                                parse a transaction request from a socket buffer. On a complete ...
 * @var IfaceBridgeNs::txn_build
 *                                build a transaction request frame (header + write payload) into out
 *
 * @c work is PROTOCORE_IFACE_BRIDGE_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    IfaceBridgeAddArgs add_args;
    IfaceBridgeMapArgs map_args;
    IfaceBridgeFindArgs find_args;
    IfaceBridgeTxnParseArgs txn_parse_args;
    IfaceBridgeTxnBuildArgs txn_build_args;
    embed_bool ok;
    const BridgeRule *rule;
    embed_u8 u8;
    embed_word n;
} IfaceBridgeVars;

/** @brief The operands and the outcome. */
extern IfaceBridgeVars IfaceBridgeV;

/** @brief The entries. */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const add)(embed_u8 *work);
    void (*const map)(embed_u8 *work);
    void (*const find)(embed_u8 *work);
    void (*const count)(embed_u8 *work);
    void (*const txn_parse)(const embed_u8 *work);
    void (*const txn_build)(const embed_u8 *work);
} IfaceBridgeNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in IfaceBridgeV, or a region of the borrow at a fixed offset.
void protocore_iface_bridge_clear(embed_u8 *work);
void protocore_iface_bridge_add(embed_u8 *work);
void protocore_iface_bridge_map(embed_u8 *work);
void protocore_iface_bridge_find(embed_u8 *work);
void protocore_iface_bridge_count(embed_u8 *work);
void protocore_iface_bridge_txn_parse(const embed_u8 *work);
void protocore_iface_bridge_txn_build(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `IfaceBridge.clear(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const IfaceBridgeNs IfaceBridge __attribute__((unused)) = {
    .clear = protocore_iface_bridge_clear,
    .add = protocore_iface_bridge_add,
    .map = protocore_iface_bridge_map,
    .find = protocore_iface_bridge_find,
    .count = protocore_iface_bridge_count,
    .txn_parse = protocore_iface_bridge_txn_parse,
    .txn_build = protocore_iface_bridge_txn_build,
};

/**
 * @brief The PROTOCORE_IFACE_BRIDGE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_iface_bridge_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_IFACE_BRIDGE

#endif // PROTOCORE_IFACE_BRIDGE_H
