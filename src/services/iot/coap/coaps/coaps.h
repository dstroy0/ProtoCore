// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file coaps.h
 * @brief CoAP over DTLS (RFC 7252 sec 9): the bridge between one DTLS connection and the CoAP server.
 *
 * RFC 7252 sec 9.1 has the rules of CoAP over DTLS. Sec 6.2 gives it the "coaps" URI scheme, and sec 12.7 gives it the
 * port 5684. This file drives one @ref DtlsConn through its handshake. After that it opens each application record,
 * gives the CoAP message in it to @ref Coap, and puts the response into one record. The sockets and the peers are in
 * coaps_server.h. Thus a test on the host can drive all of this with a DTLS client of its own.
 *
 * The record layer is RFC 9147 (DTLS 1.3), and sec 4 Figure 3 has the unified header of a DTLSCiphertext. The three
 * high bits of the first byte are 001. The C bit (0x10) tells that a connection ID is there, and the two low bits
 * (0x03) are those of the epoch. Epoch 3 and each one after it has application data. Each other record goes to the
 * state machine of the handshake, which answers a second copy of the client Finished (sec 5.8.3).
 *
 * The module exports one symbol, @ref Coaps. Everything in coaps.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_COAPS_H
#define PROTOCORE_COAPS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_DTLS && PROTOCORE_ENABLE_COAP

#include "network_drivers/presentation/security/dtls/dtls_conn/dtls_conn.h" // DtlsConn: the connection a call drives

EMBED_BEGIN_DECLS

/** @brief One inbound datagram, and the buffer for the answer. */
typedef struct
{
    const embed_u8 *data; ///< the received datagram's octets
    embed_word len;       ///< how many
    embed_u8 *out;        ///< the place of the outbound datagram
    embed_word out_cap;   ///< how much room that has
    embed_word taken;     ///< the octets of data that the call read. A caller gives the rest to the next call
} CoapsBridgeArgs;

/**
 * @brief CoAP carried over one DTLS connection.
 *
 * A caller sets the operands of a call, makes the call through ::Coaps, and then reads the outcome.
 *
 * No storage member: the connection is the caller's @ref DtlsConn and the plaintext scratch lives for
 * one call. Thus the bridge holds nothing between calls.
 *
 * @var CoapsVars::conn
 *                           the DTLS connection every call acts on
 * @var CoapsVars::dgram
 *                           the datagram a call reads and the buffer it writes
 * @var CoapsVars::i32
 *                           the octets in @c dgram.out, and 0 for no answer. It is -1 after a handshake that
 *                         failed. DtlsServer.control then gives the alert
 * @var CoapsNs::process
 *                         take one datagram: drive the handshake, or answer the CoAP message in an application
 *                         record
 */
typedef struct
{
    DtlsConn *conn;        ///< the connection every call names
    CoapsBridgeArgs dgram; ///< the datagram and its answer
    embed_i32 i32;
} CoapsVars;

/** @brief The operands and the outcome. */
extern CoapsVars CoapsV;

/** @brief The entries. */
typedef struct
{
    void (*const process)(const embed_u8 *work);
} CoapsNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in CoapsV, or a region of the borrow at a fixed offset.
void protocore_coaps_process(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Coaps.process(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const CoapsNs Coaps __attribute__((unused)) = {
    .process = protocore_coaps_process,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DTLS && PROTOCORE_ENABLE_COAP

#endif // PROTOCORE_COAPS_H
