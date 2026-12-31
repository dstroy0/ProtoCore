// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file diffserv.c
 * @brief DiffServ QoS marking (RFC 2474) - the two server-wide DSCP defaults.
 *
 * This file owns the default DSCP of outbound TCP connections, and the default of UDP datagrams. A
 * caller sets the override of a listener or a connection through that object, next to its pcb pool.
 * Both overrides read these defaults.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DIFFSERV

#include "diffserv.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.

EMBED_BEGIN_DECLS

/**
 * @brief The two code points of the marks of this server, kept where only this file describes them.
 *
 * RFC 2474 sec 3 names the six-bit selector in the DS field the DSCP; these are the defaults each
 * outbound object starts from. Both start at 0: RFC 2474 sec 4.1 makes the all-zero DSCP the
 * default PHB, best effort.
 */
struct DiffServStorage
{
    embed_u8 tcp_dscp; ///< server-wide default DSCP for outbound TCP connections (0 = best-effort)
    embed_u8 udp_dscp; ///< default DSCP for outbound UDP datagrams (0 = best-effort)
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define DIFFSERV_OFF_CTX 0u
EMBED_STATIC_ASSERT(DIFFSERV_OFF_CTX + EMBED_SIZEOF(struct DiffServStorage) <= PROTOCORE_DIFFSERV_BORROW,
                    "PROTOCORE_DIFFSERV_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define DIFFSERV_CTX(w)                                                                                                \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct DiffServStorage *)(const void *)((w) + DIFFSERV_OFF_CTX),                      \
        default: (struct DiffServStorage *)(void *)((w) + DIFFSERV_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_DIFFSERV_BORROW persistent bytes
} DiffServOwnCtx;
static DiffServOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(diffserv_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_DIFFSERV_BORROW));
LocusCarcerum(diffserv_span_site, MMGR_MINIMUM_SECURITY(diffserv_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_diffserv_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&diffserv_span_site.diffserv_span_cells,
                                                                PROTOCORE_DIFFSERV_BORROW);
    }
    return s_own.borrow;
}

// The write masks the value to six bits. Thus a caller cannot spill into the two bits that have no use now.
void protocore_diff_serv_set_default(embed_u8 *work)
{
    DIFFSERV_CTX(work)->tcp_dscp = (embed_u8)(DiffServV.dscp & 0x3F);
}

void protocore_diff_serv_default_dscp(embed_u8 *work)
{
    DiffServV.u8 = DIFFSERV_CTX(work)->tcp_dscp;
}

void protocore_diff_serv_set_udp(embed_u8 *work)
{
    DIFFSERV_CTX(work)->udp_dscp = (embed_u8)(DiffServV.dscp & 0x3F);
}

void protocore_diff_serv_udp_dscp(embed_u8 *work)
{
    DiffServV.u8 = DIFFSERV_CTX(work)->udp_dscp;
}

// Not entries: these take no borrow. Thus they read the span of the module. The span has a cellblock of its own at
// the size of one span, and the module takes it once. Thus the span is never null.
embed_u8 protocore_diffserv_default_dscp(void)
{
    return DIFFSERV_CTX(protocore_diffserv_span())->tcp_dscp;
}

embed_u8 protocore_diffserv_udp_dscp(void)
{
    return DIFFSERV_CTX(protocore_diffserv_span())->udp_dscp;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
DiffServVars DiffServV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DIFFSERV
