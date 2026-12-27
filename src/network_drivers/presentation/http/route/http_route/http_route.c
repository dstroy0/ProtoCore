// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_route.c
 * @brief The route table and its one owner. See http_route.h.
 *
 * The table is internal server state and holds no key material. Thus it takes the plaintext pool.
 * The borrow is aligned and padded like every other, and the pool zeroes it on hand-out. No
 * release reclaims it.
 *
 * The one symbol this file exports is @ref HttpRoutes.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HTTP_ROUTE

#include "memoria_operor/memoria_operor.h" // memor.set: the hand-out wipe
#include "network_drivers/presentation/http/route/http_route/http_route.h"
#include "protocore.h"                 // completes HttpRoute; http_route.h names it only as an opaque tag
#include "server/core/worker/worker.h" // the cellblock the table lives in

// The table's layout, known only here. The storage behind it belongs to the plaintext pool.
struct HttpRouteCtx
{
    HttpRoute entry[MAX_ROUTES];
    embed_u8 count;
};

// The caller's borrow, split: the table at its offset. One pointer arrives and every region is that
// pointer plus a compile-time offset. Thus the assert below proves the span covers it before anything
// runs.
#define ROUTE_OFF_CTX 0u
EMBED_STATIC_ASSERT(ROUTE_OFF_CTX + EMBED_SIZEOF(struct HttpRouteCtx) <= PROTOCORE_HTTP_ROUTE_BORROW,
                    "PROTOCORE_HTTP_ROUTE_BORROW is short of the route table - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define ROUTE_CTX(w)                                                                                                   \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct HttpRouteCtx *)(const void *)((w) + ROUTE_OFF_CTX),                            \
        default: (struct HttpRouteCtx *)(void *)((w) + ROUTE_OFF_CTX))

// The one owned instance, private to this TU: the pointer to the bytes taken for the table.
static embed_u8 *s_span;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(http_route_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HTTP_ROUTE_BORROW));
LocusCarcerum(http_route_span_site, MMGR_MINIMUM_SECURITY(http_route_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow. Every registrar and
// every reader drives the same table. Thus the bytes are the module's and not any one caller's. Taken from the
// persistent end, which no mark walks and no release reclaims, and it comes back zeroed.
embed_u8 *protocore_http_route_span(void)
{
    if (s_span == EMBED_NULL)
    {
        s_span = (embed_u8 *)protocore_plain_persist_from(&http_route_span_site.http_route_span_cells,
                                                          PROTOCORE_HTTP_ROUTE_BORROW);
    }
    return s_span;
}

// --- the entries -----------------------------------------------------------

// The table is the borrow: every entry reads it through ROUTE_CTX.

HttpRoute *protocore_http_routes_add(embed_u8 *work)
{
    struct HttpRouteCtx *t = ROUTE_CTX(work);
    if (t->count >= MAX_ROUTES)
    {
        return EMBED_NULL;
    }
    HttpRoute *r = &t->entry[t->count];
    t->count++;

    // Zeroed on hand-out, not on release. A registration fills the fields its route kind uses and
    // leaves the rest. Thus an entry carrying a previous tenant's handler or backend pointer would
    // dispatch to it. There is no release path - routes are registered at setup and live forever -
    // so hand-out is the only moment this can be done.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = r, .val = 0, .bytes = EMBED_SIZEOF(*r));
    return r;
}

embed_u8 protocore_http_routes_count(embed_u8 *work)
{
    return ROUTE_CTX(work)->count;
}

HttpRoute *protocore_http_routes_at(embed_u8 *work, embed_u8 i)
{
    if (i >= ROUTE_CTX(work)->count)
    {
        return EMBED_NULL;
    }
    return &ROUTE_CTX(work)->entry[i];
}

void protocore_http_routes_reset(embed_u8 *work)
{
    // The count is the table: add() zeroes an entry on hand-out. Thus nothing below the count can carry
    // a previous tenant's fields and there is nothing to wipe here.
    ROUTE_CTX(work)->count = 0;
}

#endif // PROTOCORE_ENABLE_HTTP_ROUTE
