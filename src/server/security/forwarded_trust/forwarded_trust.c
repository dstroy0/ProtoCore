// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#include "server/security/forwarded_trust/forwarded_trust.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "shared/ip/ip.h"

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FORWARDED_TRUST

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"

EMBED_BEGIN_DECLS

typedef struct
{
    protocore_ip network; // network address (family V4/V6; PROTOCORE_NONE marks unused).
    embed_u8 prefix_len;  // CIDR prefix length: 0..32 for v4, 0..128 for v6.
} protocore_forwarded_trust_rule;

// The CIDR rule table and its count (empty = trust no forwarded header). Only what is not
// derivable: the region lives at a fixed offset in the caller's borrow. Thus the macro below computes
// it from the pointer and not from the context that holds it.
typedef struct
{
    protocore_forwarded_trust_rule rules[PROTOCORE_TRUSTED_PROXY_MAX];
    embed_u8 count;
} protocore_forwarded_trust_ctx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define FORWARDED_TRUST_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    FORWARDED_TRUST_OFF_CTX + EMBED_SIZEOF(protocore_forwarded_trust_ctx) <= PROTOCORE_FORWARDED_TRUST_BORROW,
    "PROTOCORE_FORWARDED_TRUST_BORROW is short of the module context - raise it in protocore_config.h, which\n"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(FORWARDED_TRUST_OFF_CTX % EMBED_ALIGNOF(protocore_forwarded_trust_ctx) == 0,
                    "FORWARDED_TRUST_OFF_CTX is not a multiple of alignof(protocore_forwarded_trust_ctx) - "
                    "FORWARDED_TRUST_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define FORWARDED_TRUST_CTX(w)                                                                                         \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const protocore_forwarded_trust_ctx *)(const void *)((w) + FORWARDED_TRUST_OFF_CTX),        \
        default: (protocore_forwarded_trust_ctx *)(void *)((w) + FORWARDED_TRUST_OFF_CTX))

// Read @p text as an address into @p out.
static embed_bool ip_parse(const char *text, protocore_ip *out)
{
    IpV.args.text = text;
    IpV.args.out = out;
    Ip.parse(protocore_forwarded_trust_span());
    return IpV.ok;
}

// Whether @p addr falls inside @p net at @p prefix_len bits.
static embed_bool ip_in_prefix(const protocore_ip *addr, const protocore_ip *net, embed_u8 prefix_len)
{
    IpV.args.ip = addr;
    IpV.args.b = net;
    IpV.args.prefix_len = prefix_len;
    Ip.prefix_match(protocore_forwarded_trust_span());
    return IpV.ok;
}

// Whether @p ip names nothing: no family, or the all-zero address.
static embed_bool ip_none(const protocore_ip *ip)
{
    IpV.args.ip = ip;
    Ip.is_unspecified(protocore_forwarded_trust_span());
    return IpV.ok;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_FORWARDED_TRUST_BORROW persistent bytes
} ForwardedTrustOwnCtx;
static ForwardedTrustOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(forwarded_trust_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_FORWARDED_TRUST_BORROW));
LocusCarcerum(forwarded_trust_span_site, MMGR_MAXIMUM_SECURITY(forwarded_trust_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_forwarded_trust_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&forwarded_trust_span_site.forwarded_trust_span_cells,
                                                                 PROTOCORE_FORWARDED_TRUST_BORROW);
    }
    return s_own.borrow;
}

void protocore_forwarded_trust_reset(embed_u8 *work)
{
    (void)work;

    FORWARDED_TRUST_CTX(work)->count = 0;
}

void protocore_forwarded_trust_add(embed_u8 *work)
{
    (void)work;
    const protocore_ip *network = ForwardedTrustV.add_args.network;
    embed_u8 prefix_len = ForwardedTrustV.add_args.prefix_len;

    if (!network)
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return;
    }
    int bits = -1; // stays negative for a family we do not recognize
    if (network->family == PROTOCORE_IP_V4)
    {
        bits = 32;
    }
    else if (network->family == PROTOCORE_IP_V6)
    {
        bits = 128;
    }
    if (bits < 0 || prefix_len > (embed_u8)bits)
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return; // reject a malformed family or an over-long prefix
    }
    if (FORWARDED_TRUST_CTX(work)->count >= PROTOCORE_TRUSTED_PROXY_MAX)
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return;
    }
    FORWARDED_TRUST_CTX(work)->rules[FORWARDED_TRUST_CTX(work)->count].network = *network;
    FORWARDED_TRUST_CTX(work)->rules[FORWARDED_TRUST_CTX(work)->count].prefix_len = prefix_len;
    FORWARDED_TRUST_CTX(work)->count++;
    ForwardedTrustV.ok = EMBED_TRUE;
    return;
}

void protocore_forwarded_trust_add_cidr(embed_u8 *work)
{
    (void)work;
    const char *cidr = ForwardedTrustV.add_cidr_args.cidr;

    if (!cidr)
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return;
    }

    // A CIDR text is an address of PROTOCORE_IP_STR_MAX - 1 characters at most, then "/" and three prefix digits at
    // most. The read bound holds that text and one more byte. Thus a longer text reaches the bound and is a refusal.
    const embed_word cidr_cap = PROTOCORE_IP_STR_MAX + 4u;
    const embed_word total = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = cidr, .cap = cidr_cap);
    if (total >= cidr_cap)
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return;
    }

    // Split "address/prefix" at the slash, and copy the address half into a bounded buffer for the parser.
    const char *const slash = EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = cidr, .cap = total, .byte = '/');
    embed_word addr_len = total;
    if (slash)
    {
        addr_len =
            (embed_word)(slash - cidr); // Explicit cast: slash is inside cidr, thus the difference is not negative
    }
    char addr[PROTOCORE_IP_STR_MAX];
    if (addr_len >= EMBED_SIZEOF(addr))
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return; // address text too long to be valid
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = addr, .src = cidr, .bytes = addr_len);
    addr[addr_len] = '\0';

    protocore_ip net;
    net.family = PROTOCORE_IP_NONE;
    if (!ip_parse(addr, &net))
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return;
    }

    embed_u8 width = (net.family == PROTOCORE_IP_V4) ? 32 : 128;
    embed_u8 prefix = width; // bare address -> host route
    if (slash)
    {
        // The prefix is one or more decimal digits with no other byte, and its value is at most the width.
        const char *const digits = slash + 1;
        const embed_word digits_len = total - addr_len - 1u;
        const embed_word run =
            EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = digits, .cap = digits_len, .other = "0123456789");
        if (run == 0u || run != digits_len)
        {
            ForwardedTrustV.ok = EMBED_FALSE;
            return;
        }
        const embed_word value = EMBED_CALL(cellul.to_ulong_in, TransfiguroCfg, .src = digits, .base = 10u);
        if (value > width)
        {
            ForwardedTrustV.ok = EMBED_FALSE;
            return; // out of range for the family
        }
        prefix = (embed_u8)value; // Explicit cast: value is at most 128 here
    }

    ForwardedTrustV.add_args.network = &net;
    ForwardedTrustV.add_args.prefix_len = prefix;
    protocore_forwarded_trust_add(work);
    ForwardedTrustV.add_args.network = EMBED_NULL;
    return;
}

void protocore_forwarded_trust_contains(embed_u8 *work)
{
    (void)work;
    const protocore_ip *peer = ForwardedTrustV.contains_args.peer;

    if (!peer)
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return;
    }
    for (embed_u8 i = 0; i < FORWARDED_TRUST_CTX(work)->count; i++)
    {
        if (ip_in_prefix(peer, &FORWARDED_TRUST_CTX(work)->rules[i].network,
                         FORWARDED_TRUST_CTX(work)->rules[i].prefix_len))
        {
            ForwardedTrustV.ok = EMBED_TRUE;
            return;
        }
    }
    ForwardedTrustV.ok = EMBED_FALSE;
    return;
}

void protocore_forwarded_trust_effective_ip(embed_u8 *work)
{
    (void)work;
    const protocore_ip *peer = ForwardedTrustV.effective_ip_args.peer;
    const char *fwd_ip_str = ForwardedTrustV.effective_ip_args.fwd_ip_str;
    protocore_ip *out = ForwardedTrustV.effective_ip_args.out;

    if (!out)
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return;
    }
    if (peer)
    {
        *out = *peer; // default: the real TCP source
    }
    else
    {
        out->family = PROTOCORE_IP_NONE;
    }

    ForwardedTrustV.contains_args.peer = peer;
    protocore_forwarded_trust_contains(work);
    if (!peer || !ForwardedTrustV.ok)
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return; // peer is not a trusted upstream -> ignore the spoofable header
    }
    if (!fwd_ip_str || !fwd_ip_str[0])
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return; // no forwarded client present
    }

    protocore_ip fip;
    fip.family = PROTOCORE_IP_NONE;
    if (!ip_parse(fwd_ip_str, &fip) || ip_none(&fip))
    {
        ForwardedTrustV.ok = EMBED_FALSE;
        return; // malformed / obfuscated / unspecified -> keep the proxy's address
    }

    *out = fip;
    ForwardedTrustV.ok = EMBED_TRUE;
    return;
}

/** @brief The operands and the outcome. */
ForwardedTrustVars ForwardedTrustV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FORWARDED_TRUST
