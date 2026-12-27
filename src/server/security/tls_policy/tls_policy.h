// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tls_policy.h
 * @brief TLS version negotiation + pinned cipher-suite policy (PROTOCORE_ENABLE_TLS_POLICY).
 *
 * The transport TLS layer already runs the record and handshake and floors the version at TLS 1.2,
 * so both TLS 1.2 (RFC 5246) and TLS 1.3 (RFC 8446) are negotiated. What this adds on top is a
 * policy: pin the negotiated version to an audited [min,max] range and make the chosen version
 * observable, and pin the cipher suites to an audited allowlist selected by server preference
 * (AEAD-only for a hardened profile).
 *
 * The pure policy core: @ref TlsPolicyNs::negotiate picks the version the way a server does (the
 * highest it supports not above the client's), @ref TlsPolicyNs::name names it for a status
 * endpoint, @ref TlsPolicyNs::select picks a suite by server preference from the offered set, and
 * @ref TlsPolicyNs::is_aead classifies one. Host-testable; the app feeds the results to the TLS
 * config. No heap, no stdlib.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TLS_POLICY_H
#define PROTOCORE_TLS_POLICY_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_TLS_POLICY

EMBED_BEGIN_DECLS

/** @brief TLS protocol version wire words. */
#define TLS_VERSION_1_2 0x0303
#define TLS_VERSION_1_3 0x0304

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief The client's offer and the server's supported range. */
typedef struct
{
    embed_u16 client_max; ///< the client's highest offered version
    embed_u16 server_min; ///< the lowest version this server accepts
    embed_u16 server_max; ///< the highest it supports
} TlsPolicyNegotiateArgs;

/** @brief The version word a name is asked for. */
typedef struct
{
    embed_u16 version; ///< the wire word
} TlsPolicyNameArgs;

/** @brief The offered suites, and the pinned list that orders the choice. */
typedef struct
{
    const embed_u16 *client_offered; ///< what the client sent
    embed_word n_client;             ///< how many
    const embed_u16 *server_pinned;  ///< the audited allowlist, in preference order
    embed_word n_server;             ///< how many
} TlsPolicySelectArgs;

/** @brief The suite a classification is asked about. */
typedef struct
{
    embed_u16 suite; ///< the wire id
} TlsPolicyAeadArgs;

/**
 * @brief TLS version and cipher-suite policy.
 *
 * A caller sets the members a call takes, invokes it through ::TlsPolicy with the bytes it runs out
 * of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   TlsPolicy.negotiate_args.client_max = TLS_VERSION_1_3;
 *   TlsPolicy.negotiate_args.server_min = TLS_VERSION_1_2;
 *   TlsPolicy.negotiate_args.server_max = TLS_VERSION_1_3;
 *   TlsPolicy.negotiate(work);
 *   // TlsPolicy.version is the chosen word, 0 when the ranges do not overlap
 * @endcode
 *
 * @var TlsPolicyVars::negotiate_args
 *                                     the client's offer and the server's supported range
 * @var TlsPolicyVars::name_args
 *                                     the version word a name is asked for
 * @var TlsPolicyVars::select_args
 *                                     the offered suites, and the pinned list that orders the choice
 * @var TlsPolicyVars::aead_args
 *                                     the suite a classification is asked about
 * @var TlsPolicyVars::ok
 *                                     a call's true/false outcome
 * @var TlsPolicyVars::version
 *                                     the negotiated version word, 0 when the ranges do not overlap
 * @var TlsPolicyVars::suite
 *                                     the selected suite id, 0 when none of the pinned suites was offered
 * @var TlsPolicyVars::text
 *                                     the version's human name: "TLS 1.2", "TLS 1.3", or "unknown"
 * @var TlsPolicyVars::aead
 *                                     whether the suite is one of the modern AEAD suites
 * @var TlsPolicyNs::negotiate
 *                                   the highest supported version not above the client's
 * @var TlsPolicyNs::name
 *                                   name a version word for a status endpoint
 * @var TlsPolicyNs::select
 *                                   the first pinned suite the client also offered (server preference)
 * @var TlsPolicyNs::is_aead
 *                                   classify a suite as GCM / ChaCha20-Poly1305 or not
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * No storage member and no context: a caller sets operands and reads @ref TlsPolicyVars::ok, and that
 * is all the surface there is.
 */
typedef struct
{
    TlsPolicyNegotiateArgs negotiate_args;
    TlsPolicyNameArgs name_args;
    TlsPolicySelectArgs select_args;
    TlsPolicyAeadArgs aead_args;
    embed_bool ok;
    embed_u16 version;
    embed_u16 suite;
    const char *text;
    embed_bool aead;
} TlsPolicyVars;

/** @brief The operands and the outcome. */
extern TlsPolicyVars TlsPolicyV;

/** @brief The entries. */
typedef struct
{
    void (*const negotiate)(const embed_u8 *work);
    void (*const name)(const embed_u8 *work);
    void (*const select)(const embed_u8 *work);
    void (*const is_aead)(const embed_u8 *work);
} TlsPolicyNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TlsPolicyV, or a region of the borrow at a fixed offset.
void protocore_tls_policy_negotiate(const embed_u8 *work);
void protocore_tls_policy_name(const embed_u8 *work);
void protocore_tls_policy_select(const embed_u8 *work);
void protocore_tls_policy_is_aead(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `TlsPolicy.negotiate(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const TlsPolicyNs TlsPolicy __attribute__((unused)) = {
    .negotiate = protocore_tls_policy_negotiate,
    .name = protocore_tls_policy_name,
    .select = protocore_tls_policy_select,
    .is_aead = protocore_tls_policy_is_aead,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TLS_POLICY

#endif // PROTOCORE_TLS_POLICY_H
