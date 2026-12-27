// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file lower.h
 * @brief Layer 4 (Transport) - the TCP/lower-level interface (RFC 9293 sec 3.9.2).
 *
 * "The TCP endpoint calls on a lower-level protocol module to actually send and receive
 * information over a network." Every such call of this library goes through here: the write, the push, the close, the
 * reset, the window update, and the DS field. Sec 3.9.2 names the Diffserv value as a value that the
 * user gives to the lower layer.
 *
 * The byte stream is the floor. This file has no model of what is below the TCP of the platform.
 * Only this module names that TCP. Thus no other file in the layer holds a raw stack call.
 *
 * **The reason for the marshal of the ops**
 * The raw stack API is not thread-safe. Its callbacks run in the task of the stack, and this library
 * sends writes and closes from a worker. A write at the same time as the stack reads an inbound
 * segment corrupts the connection state. The portable fix is the marshal call of the stack. It runs
 * a function inside the stack context, and blocks the caller until the function completes.
 *
 * A raw callback runs in that context, and must NOT marshal again. It does its op inline. Otherwise
 * it blocks on the mailbox that its own thread serves.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TCP_LOWER_H
#define PROTOCORE_TCP_LOWER_H

#include "network_drivers/transport/tcp/common/common.h"

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief The TTL of outbound TCP segments.
 *
 * RFC 9293 sec 3.9.2 MUST-49: "The TTL value used to send TCP segments MUST be configurable." A build can
 * change it. The entry ::TcpLowerNs::set_ttl sets the value at run time, with the candidate in
 * @c len. The entry ::TcpLowerNs::apply_ttl puts it on a control block.
 */
#ifndef PROTOCORE_TCP_TTL
#define PROTOCORE_TCP_TTL 64
#endif

/** @brief Which call into the lower-level module a marshaled op performs. */
EMBED_ENUM_BYTE(protocore_tcp_op, PROTOCORE_OP_SEND, PROTOCORE_OP_OUTPUT, PROTOCORE_OP_CLOSE, PROTOCORE_OP_ABORT,
                PROTOCORE_OP_DETACH,
                PROTOCORE_OP_RAWSEND,     // Raw write of encrypted bytes (TLS BIO), with no TLS re-entry.
                PROTOCORE_OP_CLOSE_CHECK, // In stack context: end a CONN_CLOSING connection if its TX drained.
                PROTOCORE_OP_RECVED,      // In stack context: open the receive window again (ack-on-consume).
                PROTOCORE_OP_SET_TTL,     // In stack context: put the TTL on a control block. `len` has the value.
);
EMBED_STATIC_ASSERT(EMBED_SIZEOF(protocore_tcp_op) == 1, "protocore_tcp_op must stay one byte (EMBED_ENUM_BYTE)");

/**
 * @brief The lower-level interface: what this endpoint can ask the module below it to do.
 *
 * A caller sets the op that it wants and what the op acts on, and calls it through ::TcpLower. The
 * caller then reads the outcome off the same handle. The state of the seam is internal, and this
 * file does not show it. That state is the TTL for a control block, and the call records.
 *
 * @var TcpLowerVars::op
 *                              which call into the lower module to make
 * @var TcpLowerVars::slot
 *                              the connection the op acts on
 * @var TcpLowerVars::pcb
 *                              the control block the op acts on
 * @var TcpLowerVars::data
 *                              bytes for a write
 * @var TcpLowerVars::len
 *                              how many, or the byte that a TTL op carries
 * @var TcpLowerVars::flush
 *                              SEND: push after a successful write
 * @var TcpLowerVars::result
 *                              what the op reported
 * @var TcpLowerVars::ok
 *                              a call's true/false outcome
 * @var TcpLowerNs::marshal
 *                              run the op above in the stack context, the one context where it is safe. The
 *                              outcome goes in @c result.
 * @var TcpLowerNs::detach
 *                              drop the back-reference of the control block. Thus a late callback finds a null arg.
 * @var TcpLowerNs::abort
 *                              reset the control block (RFC 9293 sec 3.10.5): a hard close, with no FIN
 * @var TcpLowerNs::set_ttl
 *                              install the TTL of outbound segments. The candidate comes in @c len, and the
 *                              verdict goes in @c ok.
 * @var TcpLowerNs::apply_ttl
 *                              put the configured TTL on the control block above
 */
typedef struct
{
    protocore_tcp_op op;
    embed_u8 slot;
    protocore_pcb *pcb;
    const void *data;
    embed_u16 len;
    embed_bool flush;
    protocore_net_err result;
    embed_bool ok;
} TcpLowerVars;

/** @brief The operands and the outcome. */
extern TcpLowerVars TcpLowerV;

/** @brief The entries. */
typedef struct
{
    void (*const marshal)(embed_u8 *work);
    void (*const detach)(embed_u8 *work);
    void (*const abort)(embed_u8 *work);
    void (*const set_ttl)(embed_u8 *work);
    void (*const apply_ttl)(embed_u8 *work);
} TcpLowerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TcpLowerV, or a region of the borrow at a fixed offset.
void protocore_tcp_lower_marshal(embed_u8 *work);
void protocore_tcp_lower_detach(embed_u8 *work);
void protocore_tcp_lower_abort(embed_u8 *work);
void protocore_tcp_lower_set_ttl(embed_u8 *work);
void protocore_tcp_lower_apply_ttl(embed_u8 *work);

/**
 * @brief Stamp @p pcb with the configured TTL, from the stack task (RFC 9293 sec 3.9.2 MUST-49).
 * @note The accept callback runs in the stack task while the worker fills TcpLowerV for its ops. Thus this call takes
 *       the block as a parameter and writes no member of TcpLowerV.
 */
void protocore_tcp_lower_stamp_ttl(protocore_pcb *pcb);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `TcpLower.marshal(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const TcpLowerNs TcpLower __attribute__((unused)) = {
    .marshal = protocore_tcp_lower_marshal,
    .detach = protocore_tcp_lower_detach,
    .abort = protocore_tcp_lower_abort,
    .set_ttl = protocore_tcp_lower_set_ttl,
    .apply_ttl = protocore_tcp_lower_apply_ttl,
};

/**
 * @brief The PROTOCORE_TCP_LOWER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_tcp_lower_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_TCP_LOWER_H
