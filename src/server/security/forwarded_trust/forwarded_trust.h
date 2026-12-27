// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file forwarded_trust.h
 * @brief Trusted-reverse-proxy resolution of a forwarded client address (PROTOCORE_ENABLE_FORWARDED_TRUST).
 *
 * A `Forwarded` (RFC 7239) / `X-Forwarded-For` header is CLIENT-SPOOFABLE. Thus the client address it
 * carries may only be believed when the connection's real TCP peer is a reverse proxy the operator
 * trusts. This keeps a fixed BSS table of trusted-upstream CIDRs and resolves the effective client
 * address for the abuse-prevention layer: when the TCP peer matches a trusted CIDR and the forwarded
 * token is a valid, specified address, the forwarded client is used; otherwise the real TCP peer is
 * used. Fail-safe by construction - an empty table trusts no header, and a malformed / obfuscated /
 * unspecified token falls back to the TCP peer. Thus a direct (untrusted) client cannot spoof its way
 * out of, or another peer into, the auth lockout. Pure (no sockets, no heap), host-tested.
 *
 * The table is a single owned instance reached only through this API (mirrors the source-IP allowlist
 * and the auth-lockout table). Register upstreams with protocore_forwarded_trust_add_cidr("10.0.0.0/8").
 */

#ifndef PROTOCORE_FORWARDED_TRUST_H
#define PROTOCORE_FORWARDED_TRUST_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_FORWARDED_TRUST

EMBED_BEGIN_DECLS

// PROTOCORE_FORWARDED_TRUST_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

/** @brief protocore_ip, as the caller already knows it. */
struct protocore_ip;

/** @brief What add takes. */
typedef struct
{
    const struct protocore_ip *network;
    embed_u8 prefix_len;
} ForwardedTrustAddArgs;

/** @brief What add_cidr takes. */
typedef struct
{
    const char *cidr;
} ForwardedTrustAddCidrArgs;

/** @brief What contains takes. */
typedef struct
{
    const struct protocore_ip *peer;
} ForwardedTrustContainsArgs;

/** @brief What effective_ip takes. */
typedef struct
{
    const struct protocore_ip *peer;
    const char *fwd_ip_str;
    struct protocore_ip *out;
} ForwardedTrustEffectiveIpArgs;
typedef struct
{
    ForwardedTrustAddArgs add_args;
    ForwardedTrustAddCidrArgs add_cidr_args;
    ForwardedTrustContainsArgs contains_args;
    ForwardedTrustEffectiveIpArgs effective_ip_args;
    embed_bool ok;
} ForwardedTrustVars;

/** @brief The operands and the outcome. */
extern ForwardedTrustVars ForwardedTrustV;

/** @brief The entries. */
typedef struct
{
    void (*const reset)(embed_u8 *work);
    void (*const add)(embed_u8 *work);
    void (*const add_cidr)(embed_u8 *work);
    void (*const contains)(embed_u8 *work);
    void (*const effective_ip)(embed_u8 *work);
} ForwardedTrustNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ForwardedTrustV, or a region of the borrow at a fixed offset.
void protocore_forwarded_trust_reset(embed_u8 *work);
void protocore_forwarded_trust_add(embed_u8 *work);
void protocore_forwarded_trust_add_cidr(embed_u8 *work);
void protocore_forwarded_trust_contains(embed_u8 *work);
void protocore_forwarded_trust_effective_ip(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `ForwardedTrust.reset(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const ForwardedTrustNs ForwardedTrust __attribute__((unused)) = {
    .reset = protocore_forwarded_trust_reset,
    .add = protocore_forwarded_trust_add,
    .add_cidr = protocore_forwarded_trust_add_cidr,
    .contains = protocore_forwarded_trust_contains,
    .effective_ip = protocore_forwarded_trust_effective_ip,
};

/**
 * @brief The PROTOCORE_FORWARDED_TRUST_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_forwarded_trust_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FORWARDED_TRUST

#endif // PROTOCORE_FORWARDED_TRUST_H
