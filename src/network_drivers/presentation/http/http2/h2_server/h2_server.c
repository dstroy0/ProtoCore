// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protocore_h2_server.c
 * @brief HTTP/2 engine <-> request-pipeline bridge - implementation. See protocore_h2_server.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS

#include "cellularum_laboro/cellularum_laboro.h" // cellul.span: the name and length reads
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http2/h2_conn/h2_conn.h"
#include "network_drivers/presentation/http/http2/h2_server/h2_server.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "network_drivers/session/session.h" // the per-connection tables this reads
#include "network_drivers/tls/tls.h"
#include "network_drivers/transport/tcp/tcp.h"

EMBED_BEGIN_DECLS

// The engine of each connection is large (~28 KB). Thus the pool does not fit internal DRAM beside
// TLS, and PSRAM holds it (PROTOCORE_H2_POOL_IN_PSRAM). Same mechanism/caveat as the TLS arena: it
// needs a framework built with CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y. Without it, EXT_RAM_BSS_ATTR does
// nothing. See tools/psram/README.md.
#if PROTOCORE_H2_POOL_IN_PSRAM && PROTOCORE_HAS_PSRAM
#include <esp_attr.h> // pulls in sdkconfig.h -> CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY
#if !defined(CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY)
#error                                                                                                                 \
    "PROTOCORE_H2_POOL_IN_PSRAM needs a framework built with CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y. Without it, EXT_RAM_BSS_ATTR does nothing, and the pool would overflow internal DRAM. Rebuild the core (tools/psram/README.md) or unset PROTOCORE_H2_POOL_IN_PSRAM."
#endif
#if defined(EXT_RAM_BSS_ATTR)
#define PROTOCORE_H2_POOL_ATTR EXT_RAM_BSS_ATTR // IDF v5 / arduino-esp32 3.x
#elif defined(EXT_RAM_ATTR)
#define PROTOCORE_H2_POOL_ATTR EXT_RAM_ATTR // IDF v4 / arduino-esp32 2.x
#else
#define PROTOCORE_H2_POOL_ATTR
#endif
#else
#define PROTOCORE_H2_POOL_ATTR
#endif

// RFC 9113 sec 8.3 defines five request pseudo-headers and sec 8.3.1 makes three of them mandatory.
// Each has one bit. Thus a repeat is an AND that comes back nonzero, and the mandatory set is one XOR
// at the end of the block. A pseudo-header after a regular field is one bit that a field already set.
enum
{
    H2_PH_METHOD = 1u << 0,
    H2_PH_SCHEME = 1u << 1,
    H2_PH_PATH = 1u << 2,
    H2_PH_AUTHORITY = 1u << 3,
    H2_PH_PROTOCOL = 1u << 4,
    H2_PH_REQUIRED = H2_PH_METHOD | H2_PH_SCHEME | H2_PH_PATH,
    H2_HDR_REGULAR = 1u << 5, ///< a non-pseudo field came; no pseudo-header may follow
    H2_HDR_BAD = 1u << 6,     ///< the block is malformed (sec 8.2 / 8.3)
};

/**
 * @brief The engine's compile-time storage: one HTTP/2 connection for each transport connection.
 *
 * One named owner, unreachable from any other translation unit.
 */
// The state of one connection: the bits of the header block that the bridge judges now. The regions
// are at fixed offsets in the borrow of the caller. Thus the macro below computes them from the
// pointer, and no context stores them.
typedef struct
{
    uint8_t hmask; ///< header-block bits; cb_headers_end clears them when it judges the block
} H2Slot;

// One entry for each transport connection. Only what is not derivable: the region is at a fixed
// offset in the caller's borrow. Thus the macro below computes it from the pointer.
typedef struct
{
    H2Slot slot[MAX_CONNS];
} H2ServerCtx;

// The caller's borrow, split: the context at its offset. One pointer arrives and every region is
// that pointer plus a compile-time offset. Thus the assert below proves the span covers them before
// anything runs.
#define H2_SERVER_OFF_CTX 0u
static_assert(H2_SERVER_OFF_CTX + sizeof(H2ServerCtx) <= PROTOCORE_H2_SERVER_BORROW,
              "PROTOCORE_H2_SERVER_BORROW is short of the module context - raise it in"
              " protocore_config.h, which sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(H2_SERVER_OFF_CTX % _Alignof(H2ServerCtx) == 0,
              "H2_SERVER_OFF_CTX is not a multiple of alignof(H2ServerCtx) - H2_SERVER_CTX() would return a misaligned "
              "pointer; pad the region ahead of it");

// The engine's bytes, stated at link time. Every width here is a compile-time constant. Thus the
// storage is BSS that the loader zeroes, and no run-time draw. It is one engine borrow for each
// transport connection, and the table of connection entries.
static uint8_t s_conn[MAX_CONNS][PROTOCORE_H2_CONN_BORROW];
static uint8_t s_work[PROTOCORE_H2_SERVER_BORROW];

// The region, at its offset in the caller's borrow.
#define H2_SERVER_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const H2ServerCtx *)(const void *)((w) + H2_SERVER_OFF_CTX),                                 \
        default: (H2ServerCtx *)(void *)((w) + H2_SERVER_OFF_CTX))

// The bytes of a field name: an RFC 9110 token without the uppercase letters that RFC 9113 sec 8.2.1 forbids. The
// set has no ':', because a ':' is legal only as the pseudo-header marker of sec 8.3 at index 0.
static const char H2_NAME_BYTES[] = "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyz";

// The most digits of a Content-Length that this server reads. A longer run is past each body that it takes, and its
// value can wrap a size_t.
#define H2_LENGTH_DIGITS 9u
static_assert(999999999ULL <= (unsigned long long)SIZE_MAX, "H2_LENGTH_DIGITS must fit in a size_t");

// RFC 9113 sec 8.2.1 and 8.3: a name of one or more bytes of H2_NAME_BYTES, after one ':' at index 0 at most.
static embed_bool name_ok(const char *n, size_t nl)
{
    size_t lead = 0u;
    if (nl > 0u && n[0] == ':')
    {
        lead = 1u;
    }
    if (nl == lead)
    {
        return EMBED_FALSE;
    }
    const size_t run =
        EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = n + lead, .cap = nl - lead, .other = H2_NAME_BYTES);
    return run == nl - lead;
}

// RFC 9113 sec 8.2.1: a field value has no NUL, CR or LF. It does not start or end with a space or a horizontal tab.
static embed_bool value_ok(const char *v, size_t vl)
{
    if (vl == 0u)
    {
        return EMBED_TRUE;
    }
    if (EMBED_CALL(memor.chr, MemoriaCfg, .src = v, .bytes = vl, .val = 0x00u) != NULL ||
        EMBED_CALL(memor.chr, MemoriaCfg, .src = v, .bytes = vl, .val = 0x0Au) != NULL ||
        EMBED_CALL(memor.chr, MemoriaCfg, .src = v, .bytes = vl, .val = 0x0Du) != NULL)
    {
        return EMBED_FALSE;
    }
    const char first = v[0];
    const char last = v[vl - 1u];
    return first != ' ' && first != '\t' && last != ' ' && last != '\t';
}

// The first refusal of a request holds. A later field does not change it.
static void refuse(HttpReq *r, ParseState state)
{
    if (r->parse_state == PARSE_METHOD)
    {
        r->parse_state = state;
    }
}

// RFC 9113 sec 8.2.2: these are connection-specific and make a message malformed. TE is legal but
// only with the value "trailers".
static embed_bool connection_specific(const char *n, size_t nl)
{
    return (nl == 10 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = "connection", .bytes = 10) == 0) ||
           (nl == 16 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = "proxy-connection", .bytes = 16) == 0) ||
           (nl == 10 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = "keep-alive", .bytes = 10) == 0) ||
           (nl == 17 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = "transfer-encoding", .bytes = 17) == 0) ||
           (nl == 7 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = "upgrade", .bytes = 7) == 0);
}

// The pseudo-header's bit, or 0 for a name that is not one this server knows (sec 8.3: an undefined
// pseudo-header is malformed).
static uint8_t pseudo_bit(const char *n, size_t nl)
{
    if (nl == 7 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = ":method", .bytes = 7) == 0)
    {
        return H2_PH_METHOD;
    }
    if (nl == 7 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = ":scheme", .bytes = 7) == 0)
    {
        return H2_PH_SCHEME;
    }
    if (nl == 5 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = ":path", .bytes = 5) == 0)
    {
        return H2_PH_PATH;
    }
    if (nl == 10 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = ":authority", .bytes = 10) == 0)
    {
        return H2_PH_AUTHORITY;
    }
    if (nl == 9 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = ":protocol", .bytes = 9) == 0)
    {
        return H2_PH_PROTOCOL;
    }
    return 0;
}

// Copies @p n bytes into a NUL-terminated field of @p cap bytes. A text of @p cap bytes or more gives FALSE, and the
// call writes nothing.
static embed_bool take_field(char *dst, size_t cap, const char *src, size_t n)
{
    if (n >= cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = src, .bytes = n);
    dst[n] = 0;
    return EMBED_TRUE;
}

// Copies at most @p cap - 1 bytes of a header name or value into a NUL-terminated field. The HTTP/1.1 parser holds
// the same capacity limit: a longer key or value keeps its first bytes, and the request goes on.
static void header_field(char *dst, size_t cap, const char *src, size_t n)
{
    size_t kept = n;
    if (kept >= cap)
    {
        kept = cap - 1u;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = src, .bytes = kept);
    dst[kept] = 0;
}

// The first Content-Length of the request. The engine resets the stream on a value that is not 1*DIGIT, or on a
// second value. It also resets it when the sum of the body does not equal the value (RFC 9113 sec 8.1.1). This call
// reads a valid value. A run of more than H2_LENGTH_DIGITS digits, or a length past BODY_BUF_SIZE, gives 413, as in
// the HTTP/1.1 parser.
static void content_length_take(HttpReq *r, const char *v, size_t vl)
{
    const size_t digits = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = v, .cap = vl, .other = "0123456789");
    if (r->content_length_count > 0u || vl == 0u || digits != vl)
    {
        return;
    }
    r->content_length_count = 1u;
    if (vl > H2_LENGTH_DIGITS)
    {
        refuse(r, PARSE_ENTITY_TOO_LARGE);
        return;
    }
    // The value has no NUL after it, and to_ulong reads to the first byte that is not a digit. Thus each of the digits
    // is one step of the value here. H2_LENGTH_DIGITS digits fit in a size_t, and the value does not wrap.
    size_t cl = 0u;
    for (size_t i = 0u; i < vl; i++)
    {
        cl = cl * 10u + (size_t)(uint8_t)(v[i] - '0');
    }
    r->content_length = cl;
    if (r->content_length > BODY_BUF_SIZE)
    {
        refuse(r, PARSE_ENTITY_TOO_LARGE);
    }
}

// The ":path" pseudo-header of the request. RFC 9113 sec 8.3.1 forbids an empty ":path" for an http or https URI. A
// path or a query too long for its field gives 414, as in the HTTP/1.1 parser. A cut path can name another resource.
static void path_take(HttpReq *r, uint8_t *header_bits, const char *v, size_t vl)
{
    if (vl == 0u)
    {
        *header_bits |= H2_HDR_BAD;
        return;
    }
    const char *q = (const char *)EMBED_CALL(memor.chr, MemoriaCfg, .src = v, .bytes = vl, .val = (uint8_t)'?');
    size_t plen = vl;
    if (q)
    {
        plen = (size_t)(q - v);
    }
    if (!take_field(r->path, sizeof r->path, v, plen))
    {
        refuse(r, PARSE_URI_TOO_LONG);
        return;
    }
    r->path_idx = plen;
    if (!q)
    {
        return;
    }
    if (!take_field(r->query, sizeof r->query, q + 1, vl - plen - 1u))
    {
        refuse(r, PARSE_URI_TOO_LONG);
        return;
    }
    r->query_idx = vl - plen - 1u;
}

// --- engine callbacks (io / app carry the index of the connection) ---------------------------

static void cb_write(void *io, const uint8_t *data, size_t len)
{
    uint8_t slot = (uint8_t)(uintptr_t)io;
    size_t off = 0;
    while (off < len)
    {
        int w = protocore_tls_write(slot, data + off, len - off);
        if (w <= 0)
        {
            break; // error / would-block: best-effort for this path
        }
        off += (size_t)w;
    }
}

static void cb_header(void *app, uint32_t stream_id, const char *n, size_t nl, const char *v, size_t vl)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    uint8_t *work = protocore_h2_server_span();
    const uint8_t slot = (uint8_t)(uintptr_t)app;
    uint8_t *header_bits = &H2_SERVER_CTX(work)->slot[slot].hmask;
    HttpReq *r = &http_pool[slot];

    // The connection has one request at a time. The first field of a block starts the request of its stream. A
    // request of another stream gives way to it, and none of its fields stay.
    if (*header_bits == 0u)
    {
        if (r->parse_state != PARSE_METHOD)
        {
            HttpParser.reset(protocore_http_parser_span(), r);
        }
        http_h2_stream[slot] = stream_id;
    }
    if ((*header_bits & H2_HDR_BAD) != 0)
    {
        return; // cb_headers_end resets the stream
    }
    if (!name_ok(n, nl) || !value_ok(v, vl))
    {
        *header_bits |= H2_HDR_BAD;
        return;
    }

    if (n[0] == ':')
    {
        const uint8_t bit = pseudo_bit(n, nl);
        // sec 8.3: an undefined pseudo-header, a second copy of one already seen, or one that
        // follows a regular field. One AND covers the repeat and the ordering violation together.
        if (bit == 0 || (*header_bits & (bit | H2_HDR_REGULAR)) != 0)
        {
            *header_bits |= H2_HDR_BAD;
            return;
        }
        *header_bits |= bit;
        if (bit == H2_PH_METHOD)
        {
            // The HTTP/1.1 parser gives 400 for a method too long for its field. A cut method can name another one.
            if (!take_field(r->method, sizeof r->method, v, vl))
            {
                refuse(r, PARSE_ERROR);
            }
        }
        else if (bit == H2_PH_PATH)
        {
            path_take(r, header_bits, v, vl);
        }
        else if (bit == H2_PH_AUTHORITY && r->header_count < MAX_HEADERS)
        {
            Header *h = &r->headers[r->header_count++];
            header_field(h->key, sizeof h->key, "host", 4);
            header_field(h->val, sizeof h->val, v, vl);
        }
        return; // the mask holds :scheme and :protocol, and the dispatcher does not read them
    }

    *header_bits |= H2_HDR_REGULAR;
    // sec 8.2.2: the connection-specific fields are malformed here, and TE carries only "trailers".
    if (connection_specific(n, nl))
    {
        *header_bits |= H2_HDR_BAD;
        return;
    }
    if (nl == 2 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = "te", .bytes = 2) == 0 &&
        !(vl == 8 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = v, .other = "trailers", .bytes = 8) == 0))
    {
        *header_bits |= H2_HDR_BAD;
        return;
    }
    if (r->header_count < MAX_HEADERS)
    {
        Header *h = &r->headers[r->header_count++];
        header_field(h->key, sizeof h->key, n, nl);
        header_field(h->val, sizeof h->val, v, vl);
    }
    // The HTTP/1.1 parser gives 400 for a value that does not fit the buffer of its header.
    if (!HttpParser.keep_header(protocore_http_parser_span(), r, n, nl, v, vl))
    {
        refuse(r, PARSE_ERROR);
    }
    if (nl == 14 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = n, .other = "content-length", .bytes = 14) == 0)
    {
        content_length_take(r, v, vl);
    }
}

static embed_bool cb_headers_end(void *app, uint32_t sid, embed_bool end_stream)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    uint8_t *work = protocore_h2_server_span();
    const uint8_t slot = (uint8_t)(uintptr_t)app;
    const uint8_t header_bits = H2_SERVER_CTX(work)->slot[slot].hmask;
    H2_SERVER_CTX(work)->slot[slot].hmask = 0; // this call judges the block; the next one starts clean
    HttpReq *const r = &http_pool[slot];

    // A block with no field is malformed. It started no request. Thus the engine resets its stream, and the request of
    // another stream stays.
    if (header_bits == 0u && r->parse_state != PARSE_METHOD)
    {
        return EMBED_FALSE;
    }
    // sec 8.3.1: ":method", ":scheme" and ":path" are all required. Thus the XOR of what arrived
    // against the required set is zero exactly when all three came.
    if (((header_bits & H2_PH_REQUIRED) ^ H2_PH_REQUIRED) != 0 || (header_bits & H2_HDR_BAD) != 0)
    {
        HttpParser.reset(protocore_http_parser_span(), r); // never dispatch a malformed request
        return EMBED_FALSE;                                // the engine resets the stream
    }
    http_h2_stream[slot] = sid;
    // A refusal stays, and the handle() loop of the worker answers it on this stream.
    if (r->parse_state != PARSE_METHOD)
    {
        return EMBED_TRUE;
    }
    if (end_stream)
    {
        r->parse_state = PARSE_COMPLETE;
    }
    else
    {
        r->parse_state = PARSE_BODY; // the DATA frames of this stream fill the body
    }
    return EMBED_TRUE;
}

// The DATA of the stream that has a request in PARSE_BODY goes into its body. END_STREAM ends the body, and the
// handle() loop of the worker then dispatches the request. A body past BODY_BUF_SIZE gives 413. The call drops DATA of
// each other stream, and DATA after the request has a verdict.
static void cb_data(void *app, uint32_t stream_id, const uint8_t *data, size_t len, embed_bool end_stream)
{
    const uint8_t slot = (uint8_t)(uintptr_t)app;
    HttpReq *const r = &http_pool[slot];
    if (r->parse_state != PARSE_BODY || stream_id != http_h2_stream[slot])
    {
        return;
    }
    if (len > BODY_BUF_SIZE - r->body_len)
    {
        r->parse_state = PARSE_ENTITY_TOO_LARGE;
        return;
    }
    // The end of a trailer section comes with no bytes and a NULL data.
    if (len > 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r->body + r->body_len, .src = data, .bytes = len);
        r->body_len += len;
        r->body[r->body_len] = 0;
        r->body_bytes_read += len;
    }
    if (end_stream)
    {
        r->parse_state = PARSE_COMPLETE;
    }
}

// The engine reset the stream of the request on this connection. The request gets no response. Thus this call drops
// it, and the handle() loop of the worker does not dispatch it.
static void cb_stream_reset(void *app, uint32_t stream_id)
{
    const uint8_t slot = (uint8_t)(uintptr_t)app;
    if (stream_id == http_h2_stream[slot] && http_pool[slot].parse_state != PARSE_METHOD)
    {
        HttpParser.reset(protocore_http_parser_span(), &http_pool[slot]);
    }
}

static void open_conn(uint8_t *work)
{
    (void)work;
    const uint8_t slot = H2Server.slot;
    H2Callbacks cb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &cb, .val = 0, .bytes = sizeof cb);
    cb.write = cb_write;
    cb.on_header = cb_header;
    cb.on_headers_end = cb_headers_end;
    cb.on_data = cb_data;
    cb.on_stream_reset = cb_stream_reset;
    cb.io = (void *)(uintptr_t)slot;
    cb.app = (void *)(uintptr_t)slot;
    H2_SERVER_CTX(work)->slot[slot].hmask = 0;
    H2ConnV.init_args.cb = &cb;
    H2Conn.init(s_conn[slot]); // emits our SETTINGS through cb_write
    HttpParser.reset(protocore_http_parser_span(), &http_pool[slot]);
}

static void data(const uint8_t *work)
{
    (void)work;
    const uint8_t slot = H2Server.slot;
    uint8_t buf[512];
    for (;;)
    {
        const int n = protocore_tls_read(slot, buf, sizeof buf);
        if (n <= 0)
        {
            return;
        }
        H2ConnV.recv_args.data = buf;
        H2ConnV.recv_args.len = (size_t)n;
        H2Conn.recv(s_conn[slot]);
        if (!H2ConnV.ok)
        {
            H2ConnV.goaway_args.error = 1; // PROTOCOL_ERROR
            H2Conn.goaway(s_conn[slot]);
            return;
        }
    }
}

static void respond(const uint8_t *work)
{
    (void)work;
    const uint8_t slot = H2Server.slot;
    H2ConnV.respond_args.stream_id = http_h2_stream[slot];
    H2ConnV.respond_args.status = H2Server.resp.code;
    H2ConnV.respond_args.content_type = H2Server.resp.content_type;
    H2ConnV.respond_args.body = H2Server.resp.body;
    H2ConnV.respond_args.body_len = H2Server.resp.len;
    H2Conn.respond(s_conn[slot]);
    H2Server.ok = H2ConnV.ok;
    HttpParser.reset(protocore_http_parser_span(),
                     &http_pool[slot]); // ready for the next stream; keep the connection open
}

static void close_conn(const uint8_t *work)
{
    (void)work;
    const uint8_t slot = H2Server.slot;
    http_h2[slot] = 0;
    http_h2_checked[slot] = 0;
    http_resp_sink[slot] = NULL;
}

// The presentation layer installs this at ALPN; its shape is the seam's, not this module's.
embed_bool protocore_h2_server_respond(uint8_t slot, int code, const char *content_type, const char *body, size_t len)
{
    H2Server.slot = slot;
    H2Server.resp.code = code;
    H2Server.resp.content_type = content_type;
    H2Server.resp.body = body;
    H2Server.resp.len = len;
    respond(protocore_h2_server_span());
    return H2Server.ok;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_h2_server_span(void)
{
    return s_work;
}

H2ServerNs H2Server = {.open = open_conn, .data = data, .respond = respond, .close = close_conn};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS
