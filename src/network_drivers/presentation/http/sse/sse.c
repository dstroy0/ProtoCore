// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sse.c
 * @brief Server-Sent Events connection pool implementation.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SSE

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the slot a stream sends on
#include "server/core/worker/worker.h"                       // The persistent end that holds the state of this module.
#include "spatium/spatium.h"                                 // spat.ok: whether the pool had the bytes
#include "sse.h"

EMBED_BEGIN_DECLS

SseConn protocore_sse_pool[MAX_SSE_CONNS];

// The per-route subscribe handlers and the framing buffer. A handler belongs here and not in
// the route table: a route decides where a request goes, and what runs once a client subscribes is
// this module's business. A route carries the id that names the set. Only what is not derivable:
// the regions live at fixed offsets in the caller's borrow. Thus the macro below computes them from
// the pointer and not the context storing them.
typedef struct
{
    SseConnectHandler on_connect[MAX_ROUTES]; ///< one subscribe handler per route
    uint8_t count;                            ///< how many routes recorded one
    char buf[SSE_BUF_SIZE];                   ///< where a write frames its record
} SseCtx;

// The caller's borrow, split: the context at its offset. One pointer arrives and every region is
// that pointer plus a compile-time offset. Thus the assert below proves the span covers them before
// anything runs.
#define SSE_OFF_CTX 0u
static_assert(SSE_OFF_CTX + sizeof(SseCtx) <= PROTOCORE_SSE_BORROW,
              "PROTOCORE_SSE_BORROW is short of the module context - raise it in protocore_config.h,"
              " which sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(SSE_OFF_CTX % _Alignof(SseCtx) == 0,
              "SSE_OFF_CTX is not a multiple of alignof(SseCtx) - SSE_CTX() would return a misaligned "
              "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SSE_CTX(w)                                                                                                     \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const SseCtx *)(const void *)((w) + SSE_OFF_CTX),                                            \
        default: (SseCtx *)(void *)((w) + SSE_OFF_CTX))

void protocore_sse_route_add(uint8_t *work)
{
    if (SSE_CTX(work)->count >= MAX_ROUTES)
    {
        SseV.u8 = PROTOCORE_SSE_NONE;
        return;
    }
    SSE_CTX(work)->on_connect[SSE_CTX(work)->count] = SseV.route.on_connect;
    SseV.u8 = SSE_CTX(work)->count++;
}

// Empty the handler table. A route holds the id an add returned. Thus this belongs with whatever
// empties the routes - otherwise every re-registration appends a handler nothing can reach any
// more, and the table, which is bounded, fills and starts refusing.
void protocore_sse_route_reset(uint8_t *work)
{
    SSE_CTX(work)->count = 0;
}

void protocore_sse_route_connect(uint8_t *work)
{
    SseV.handler = (SseV.id >= SSE_CTX(work)->count) ? NULL : SSE_CTX(work)->on_connect[SseV.id];
}

void protocore_sse_init(uint8_t *work)
{
    (void)work;
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        protocore_sse_pool[i] = (SseConn){0};
        protocore_sse_pool[i].protocore_sse_id = (uint8_t)i;
    }
}

void protocore_sse_alloc(uint8_t *work)
{
    (void)work;
    SseV.conn = NULL;
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        if (!protocore_sse_pool[i].active)
        {
            protocore_sse_pool[i] = (SseConn){0};
            protocore_sse_pool[i].protocore_sse_id = (uint8_t)i;
            protocore_sse_pool[i].slot_id = SseV.slot;
            protocore_sse_pool[i].active = EMBED_TRUE;
            EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = protocore_sse_pool[i].path, .src = SseV.route.path,
                       .cap = sizeof(protocore_sse_pool[i].path));
            protocore_sse_pool[i].path[MAX_PATH_LEN - 1] = '\0';
            SseV.conn = &protocore_sse_pool[i];
            return;
        }
    }
}

void protocore_sse_find(uint8_t *work)
{
    (void)work;
    SseV.conn = NULL;
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        if (protocore_sse_pool[i].active && protocore_sse_pool[i].slot_id == SseV.slot)
        {
            SseV.conn = &protocore_sse_pool[i];
            return;
        }
    }
}

void protocore_sse_free(uint8_t *work)
{
    (void)work;
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        if (protocore_sse_pool[i].active && protocore_sse_pool[i].slot_id == SseV.slot)
        {
            protocore_sse_pool[i] = (SseConn){0};
            protocore_sse_pool[i].protocore_sse_id = (uint8_t)i;
            return;
        }
    }
}

// Run the connect of the route for the stream that Sse.alloc took. The caller sends the header fields between the two.
// Thus a full table refuses the request, and the first event of a connect handler comes behind the header fields.
void protocore_sse_stream_open(uint8_t *work)
{
    Sse.find(work);
    SseV.ok = SseV.conn != NULL;
    if (!SseV.ok)
    {
        return; // no stream on this connection
    }
    Sse.route_connect(work);
    if (SseV.handler != NULL)
    {
        SseV.handler(SseV.conn->protocore_sse_id);
    }
}

// Release the stream of the connection that the caller named. RFC 4254 sec 5.3: after the close, the number is free
// for a new stream.
void protocore_sse_stream_close(uint8_t *work)
{
    Sse.find(work);
    SseV.ok = SseV.conn != NULL;
    if (!SseV.ok)
    {
        return; // no stream on this connection: nothing to release
    }
    Sse.free(work);
}

// Append `len` bytes of `src` at *pos if the whole record still leaves room for a trailing NUL (content must
// fit in n-1). Returns false the moment it would not fit. Thus a record that overflows reports 0 and not a
// truncated frame. memcpy of a known-length span, no format parsing.
static inline embed_bool sse_append(char *buf, size_t n, size_t *pos, const char *src, size_t len)
{
    if (*pos + len > n - 1)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + *pos, .src = src, .bytes = len);
    *pos += len;
    return EMBED_TRUE;
}

void protocore_sse_format(uint8_t *work)
{
    (void)work;
    SseV.n = 0;
    char *buf = SseV.out.buf;
    const size_t n = SseV.out.cap;
    if (!SseV.event_args.data || n == 0)
    {
        return;
    }

    // WHATWG event-stream field order: event, then id, then data (blank line terminates the record). A
    // branchless memcpy framer - fixed prefixes + cellul.len/memcpy of each value + the terminators - instead of
    // three snprintf("%s") calls; ~an order of magnitude cheaper on the Xtensa vsnprintf path, which matters
    // for a high-rate broadcast fan-out (many subscribers). Byte-identical output (test_sse_format).
    // Bounded lengths (cellul.len, cap n): a field can never exceed the output buffer (an over-long value makes
    // the append fail and the record report 0), and cellul.len never reads past `n` if a value is unterminated.
    size_t pos = 0;
    const char *event = SseV.event_args.event;
    const char *id = SseV.event_args.event_id;
    if (event && (!sse_append(buf, n, &pos, "event: ", 7) ||
                  !sse_append(buf, n, &pos, event, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = event, .cap = n)) ||
                  !sse_append(buf, n, &pos, "\n", 1)))
    {
        return;
    }
    if (id && (!sse_append(buf, n, &pos, "id: ", 4) ||
               !sse_append(buf, n, &pos, id, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = id, .cap = n)) ||
               !sse_append(buf, n, &pos, "\n", 1)))
    {
        return;
    }
    if (!sse_append(buf, n, &pos, "data: ", 6) ||
        !sse_append(buf, n, &pos, SseV.event_args.data,
                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = SseV.event_args.data, .cap = n)) ||
        !sse_append(buf, n, &pos, "\n\n", 2))
    {
        return;
    }

    buf[pos] = '\0'; // pos <= n-1 by construction. Thus the NUL always fits
    SseV.n = (int)pos;
}

void protocore_sse_write(uint8_t *work)
{
    SseV.ok = EMBED_FALSE;
    ConnPoolV.slot = SseV.stream->slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return;
    }

    SseV.out.buf = SSE_CTX(work)->buf;
    SseV.out.cap = sizeof(SSE_CTX(work)->buf);
    protocore_sse_format(work);
    if (SseV.n <= 0)
    {
        return;
    }

    ConnPoolV.io.data = SSE_CTX(work)->buf;
    ConnPoolV.io.len = (embed_u16)SseV.n;
    ConnPool.send(protocore_conn_pool_span());
    SseV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(sse_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSE_BORROW));
LocusCarcerum(sse_span_site, MMGR_MAXIMUM_SECURITY(sse_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_sse_span(void)
{
    static uint8_t *s_span;
    if (s_span == NULL)
    {
        s_span = (uint8_t *)protocore_secure_persist_from(&sse_span_site.sse_span_cells, PROTOCORE_SSE_BORROW);
    }
    return s_span;
}

/** @brief The operands and the outcome. */
SseVars SseV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSE
