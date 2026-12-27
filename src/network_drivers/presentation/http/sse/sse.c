// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sse.c
 * @brief Server-Sent Events connection pool implementation.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SSE

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the connection of a stream.
#include "server/core/worker/worker.h"                       // The persistent end that holds the state of this module.
#include "spatium/spatium.h"                                 // spat.ok: whether the pool had the bytes
#include "sse.h"

EMBED_BEGIN_DECLS

SseConn protocore_sse_pool[MAX_SSE_CONNS];

// The subscribe handler of each route, and the buffer of the format. The route table decides where a request goes, and
// this module decides what runs when a client subscribes. Thus the handler is here, and a route has its id. Each region
// has a fixed offset in the borrow of the caller. Thus the macro below computes it from the pointer.
typedef struct
{
    SseConnectHandler on_connect[MAX_ROUTES]; ///< one subscribe handler per route
    embed_u8 count;                           ///< how many routes recorded one
    char buf[SSE_BUF_SIZE];                   ///< where a write frames its record
} SseCtx;

// The caller's borrow, split: the context at its offset. One pointer arrives and every region is
// that pointer plus a compile-time offset. Thus the assert below proves the span covers them before
// anything runs.
#define SSE_OFF_CTX 0u
EMBED_STATIC_ASSERT(SSE_OFF_CTX + EMBED_SIZEOF(SseCtx) <= PROTOCORE_SSE_BORROW,
                    "PROTOCORE_SSE_BORROW is short of the module context - raise it in protocore_config.h,"
                    " which sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(SSE_OFF_CTX % EMBED_ALIGNOF(SseCtx) == 0,
                    "SSE_OFF_CTX is not a multiple of alignof(SseCtx) - SSE_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SSE_CTX(w)                                                                                                     \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const SseCtx *)(const void *)((w) + SSE_OFF_CTX),                                           \
        default: (SseCtx *)(void *)((w) + SSE_OFF_CTX))

void protocore_sse_route_add(embed_u8 *work)
{
    if (SSE_CTX(work)->count >= MAX_ROUTES)
    {
        SseV.u8 = PROTOCORE_SSE_NONE;
        return;
    }
    SSE_CTX(work)->on_connect[SSE_CTX(work)->count] = SseV.route.on_connect;
    SseV.u8 = SSE_CTX(work)->count++;
}

// Empty the handler table. A route has the id that an add gave. Thus this call goes with the call that empties the
// routes. Without it, each new set of routes adds handlers that nothing can reach, until the table has no free row.
void protocore_sse_route_reset(embed_u8 *work)
{
    SSE_CTX(work)->count = 0;
}

void protocore_sse_route_connect(embed_u8 *work)
{
    SseV.handler = (SseV.id >= SSE_CTX(work)->count) ? EMBED_NULL : SSE_CTX(work)->on_connect[SseV.id];
}

void protocore_sse_init(embed_u8 *work)
{
    (void)work;
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        protocore_sse_pool[i] = (SseConn){0};
        protocore_sse_pool[i].protocore_sse_id = (embed_u8)i;
    }
}

void protocore_sse_alloc(embed_u8 *work)
{
    (void)work;
    SseV.conn = EMBED_NULL;
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        if (!protocore_sse_pool[i].active)
        {
            protocore_sse_pool[i] = (SseConn){0};
            protocore_sse_pool[i].protocore_sse_id = (embed_u8)i;
            protocore_sse_pool[i].slot_id = SseV.slot;
            protocore_sse_pool[i].active = EMBED_TRUE;
            EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = protocore_sse_pool[i].path, .src = SseV.route.path,
                       .cap = EMBED_SIZEOF(protocore_sse_pool[i].path));
            protocore_sse_pool[i].path[MAX_PATH_LEN - 1] = '\0';
            SseV.conn = &protocore_sse_pool[i];
            return;
        }
    }
}

void protocore_sse_find(embed_u8 *work)
{
    (void)work;
    SseV.conn = EMBED_NULL;
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        if (protocore_sse_pool[i].active && protocore_sse_pool[i].slot_id == SseV.slot)
        {
            SseV.conn = &protocore_sse_pool[i];
            return;
        }
    }
}

void protocore_sse_free(embed_u8 *work)
{
    (void)work;
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        if (protocore_sse_pool[i].active && protocore_sse_pool[i].slot_id == SseV.slot)
        {
            protocore_sse_pool[i] = (SseConn){0};
            protocore_sse_pool[i].protocore_sse_id = (embed_u8)i;
            return;
        }
    }
}

// Run the connect of the route for the stream that Sse.alloc took. The caller sends the header fields between the two.
// Thus a full table refuses the request, and the first event of a connect handler comes behind the header fields.
void protocore_sse_stream_open(embed_u8 *work)
{
    Sse.find(work);
    SseV.ok = SseV.conn != EMBED_NULL;
    if (!SseV.ok)
    {
        return; // no stream on this connection
    }
    Sse.route_connect(work);
    if (SseV.handler != EMBED_NULL)
    {
        SseV.handler(SseV.conn->protocore_sse_id);
    }
}

// Release the stream of the connection that the caller named. RFC 4254 sec 5.3: after the close, the number is free
// for a new stream.
void protocore_sse_stream_close(embed_u8 *work)
{
    Sse.find(work);
    SseV.ok = SseV.conn != EMBED_NULL;
    if (!SseV.ok)
    {
        return; // no stream on this connection: nothing to release
    }
    Sse.free(work);
}

// Append `len` bytes of `src` at *pos when they fit in n-1 bytes, because a NUL ends the record. The result is false
// when they do not fit. Thus a record that is too long gives 0, and no cut record goes out.
static inline embed_bool sse_append(char *buf, embed_word n, embed_word *pos, const char *src, embed_word len)
{
    if (*pos + len > n - 1)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + *pos, .src = src, .bytes = len);
    *pos += len;
    return EMBED_TRUE;
}

// True when `text` has no line end in its first `n` bytes. A line end in an event name or in an id starts a new field.
static embed_bool sse_one_line(const char *text, embed_word n)
{
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = n);
    return (embed_bool)(EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = text, .cap = len, .other = "\r\n") == len);
}

// Append one data field for each line of `data`. The client puts the lines together again, with a line feed between two
// of them. A line ends with CR LF, with LF or with CR.
static embed_bool sse_append_lines(char *buf, embed_word n, embed_word *pos, const char *data)
{
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = data, .cap = n);
    embed_word at = 0u;
    embed_bool more = EMBED_TRUE;
    while (more)
    {
        const embed_word line =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = data + at, .cap = len - at, .other = "\r\n");
        if (!sse_append(buf, n, pos, "data: ", 6u) || !sse_append(buf, n, pos, data + at, line) ||
            !sse_append(buf, n, pos, "\n", 1u))
        {
            return EMBED_FALSE;
        }
        at += line;
        more = at < len;
        if (more)
        {
            at += (data[at] == '\r' && data[at + 1u] == '\n') ? 2u : 1u;
        }
    }
    return EMBED_TRUE;
}

void protocore_sse_format(embed_u8 *work)
{
    (void)work;
    SseV.n = 0;
    char *buf = SseV.out.buf;
    const embed_word n = SseV.out.cap;
    if (!SseV.event_args.data || n == 0)
    {
        return;
    }

    // The fields go in the order event, id, data, and an empty line ends the record. Each length has the bound n. Thus
    // a value that does not fit makes the append fail, and the record gives 0.
    embed_word pos = 0;
    const char *event = SseV.event_args.event;
    const char *id = SseV.event_args.event_id;
    if ((event && !sse_one_line(event, n)) || (id && !sse_one_line(id, n)))
    {
        return;
    }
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
    if (!sse_append_lines(buf, n, &pos, SseV.event_args.data) || !sse_append(buf, n, &pos, "\n", 1))
    {
        return;
    }

    buf[pos] = '\0'; // each append leaves one byte free
    SseV.n = (int)pos;
}

void protocore_sse_write(embed_u8 *work)
{
    SseV.ok = EMBED_FALSE;
    ConnPoolV.slot = SseV.stream->slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return;
    }

    SseV.out.buf = SSE_CTX(work)->buf;
    SseV.out.cap = EMBED_SIZEOF(SSE_CTX(work)->buf);
    protocore_sse_format(work);
    if (SseV.n <= 0)
    {
        return;
    }

    ConnPoolV.io.data = SSE_CTX(work)->buf;
    ConnPoolV.io.len = (embed_u16)SseV.n;
    ConnPool.send(protocore_conn_pool_span());
    SseV.ok = ConnPoolV.ok;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(sse_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSE_BORROW));
LocusCarcerum(sse_span_site, MMGR_MAXIMUM_SECURITY(sse_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_sse_span(void)
{
    static embed_u8 *s_span;
    if (s_span == EMBED_NULL)
    {
        s_span = (embed_u8 *)protocore_secure_persist_from(&sse_span_site.sse_span_cells, PROTOCORE_SSE_BORROW);
    }
    return s_span;
}

/** @brief The operands and the outcome. */
SseVars SseV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSE
