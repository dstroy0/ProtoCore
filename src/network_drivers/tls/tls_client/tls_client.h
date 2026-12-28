// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tls_client.h
 * @brief TLS 1.3 for the connections that this device opens (RFC 8446), under the TCP client.
 *
 * An application states one time which servers it trusts. The call @ref TlsClientNs::trust takes that, and puts this
 * layer under ::TcpClient. A dial that asks for TLS then gets a TLS connection from the same calls that move plain
 * octets. Thus an https:// request, a wss:// connection and an mqtts:// session need no other call.
 *
 * The server must prove its identity (RFC 9110 sec 4.3.4). It proves it with a certificate that the CA of
 * @c trust.ca_der signed, for the name that the dial states. Or it proves it with the one raw public key of
 * @c trust.peer_pub (RFC 7250). With neither of the two, each dial that asks for TLS fails.
 *
 * Each connection takes one of the MAX_TLS_CONNS connections of the engine. A server and a client at the same time
 * need two.
 *
 * @note The calls write the operands of the TLS engine. Thus they run in the task that runs the server.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TLS_CLIENT_H
#define PROTOCORE_TLS_CLIENT_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TLS_CLIENT && PROTOCORE_ENABLE_TCP_CLIENT

EMBED_BEGIN_DECLS

/** @brief Which servers this device trusts. Each pointer must stay valid while the device opens connections. */
typedef struct
{
    /// The DER certificate of the CA that this device trusts, or EMBED_NULL. Other CAs can be between it and a server
    /// (PROTOCORE_X509_PATH_MAX).
    const embed_u8 *ca_der;
    embed_word ca_len; ///< its length
    embed_u64 (*unix_time)(
        void);                ///< the seconds since the POSIX epoch now. A certificate needs it (RFC 5280 sec 4.1.2.5)
    const embed_u8 *peer_pub; ///< the 32-byte Ed25519 key of the one server, when there is no @c ca_der
} TlsTrustArgs;

/**
 * @brief The TLS layer of the outbound connections.
 *
 * A caller sets the members that a call takes, invokes it through ::TlsClient, and reads the outcome off the same
 * handle.
 *
 * @var TlsClientVars::trust
 *                              which servers this device trusts
 * @var TlsClientVars::ok
 *                              the outcome of a call
 * @var TlsClientVars::alert
 *                              the alert that a call reports (RFC 8446 sec 6)
 * @var TlsClientNs::trust
 *                              take @c trust for each later dial. False when it names no CA and no key, or a CA with
 *                              no clock. Each dial that asks for TLS then fails
 * @var TlsClientNs::alert
 *                              report the alert that this end sent on the last connection. It is 0 when that
 *                              connection failed before its handshake
 */
typedef struct
{
    TlsTrustArgs trust;
    embed_bool ok;
    embed_u8 alert;
} TlsClientVars;

/** @brief The operands and the outcome. */
extern TlsClientVars TlsClientV;

/** @brief The entries. */
typedef struct
{
    void (*const trust)(embed_u8 *work);
    void (*const alert)(const embed_u8 *work);
} TlsClientNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs is an
// operand in TlsClientV.
void protocore_tls_client_trust(embed_u8 *work);
void protocore_tls_client_alert(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `TlsClient.trust(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const TlsClientNs TlsClient __attribute__((unused)) = {
    .trust = protocore_tls_client_trust,
    .alert = protocore_tls_client_alert,
};

/**
 * @brief The PROTOCORE_TLS_CLIENT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 *
 * @return the span, or EMBED_NULL when the pool was short.
 */
embed_u8 *protocore_tls_client_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TLS_CLIENT && PROTOCORE_ENABLE_TCP_CLIENT

#endif // PROTOCORE_TLS_CLIENT_H
