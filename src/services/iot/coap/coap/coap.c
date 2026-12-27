// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file coap.c
 * @brief The CoAP server: the RFC 7252 sec 3 codec, the resource table, and the UDP binding.
 *
 * process() parses one request datagram, rejoins the Uri-Path and Uri-Query, dispatches against the
 * resource table, and writes a piggybacked response into the caller's buffer. It touches no socket.
 * begin() binds the receive port and feeds every datagram it delivers through the same path.
 */

#include "services/iot/coap/coap/coap.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#if PROTOCORE_ENABLE_COAP

#include "cellularum_laboro/cellularum_laboro.h"         // cellul.len, eq, copy: the bounded text moves.
#include "crypto/rng/rng.h"                              // Rng.fill: the first Message ID of the server.
#include "memoria_operor/memoria_operor.h"               // memor.cpy, set, cmp: the spans of a message.
#include "network_drivers/transport/udp/server/server.h" // UdpListener: the receive port and its replies.
#include "server/clock/clock.h"                          // Clock.ms: the age of a cached answer.
#include "shared/ip/ip.h"                                // Ip.parse: the address of an observer

EMBED_BEGIN_DECLS

// The option numbers this server reads (RFC 7252 sec 5.10, RFC 7641 sec 2, RFC 7959 sec 2.1). Every
// other option number falls to the critical/elective rule in sec 5.4.1.
#define COAP_OPT_URI_HOST 3        ///< Uri-Host (sec 5.10.1)
#define COAP_OPT_OBSERVE 6         ///< Observe (RFC 7641 sec 2)
#define COAP_OPT_URI_PORT 7        ///< Uri-Port (sec 5.10.1)
#define COAP_OPT_URI_PATH 11       ///< Uri-Path (RFC 7252 sec 5.10.1)
#define COAP_OPT_CONTENT_FORMAT 12 ///< Content-Format (sec 5.10.3)
#define COAP_OPT_URI_QUERY 15      ///< Uri-Query (sec 5.10.1)
#define COAP_OPT_ACCEPT 17         ///< Accept (sec 5.10.4)
#define COAP_OPT_BLOCK2 23         ///< Block2 (RFC 7959 sec 2.1)
#define COAP_OPT_BLOCK1 27         ///< Block1 (RFC 7959 sec 2.1)
#define COAP_OPT_PROXY_URI 35      ///< Proxy-Uri (sec 5.10.2)
#define COAP_OPT_PROXY_SCHEME 39   ///< Proxy-Scheme (sec 5.10.2)

#define COAP_PAYLOAD_MARKER 0xFFu ///< RFC 7252 sec 3: the byte between the options and the payload
#define COAP_MAX_TOKEN 8u         ///< RFC 7252 sec 3: TKL 0..8, 9..15 reserved
#define COAP_HDR_LEN 4u           ///< RFC 7252 sec 3: Ver, T, TKL, Code and Message ID
#define COAP_SZX_RESERVED 7u      ///< RFC 7959 sec 2.2: the reserved block-size exponent
#define COAP_OBSERVE_LEN_MAX 3u   ///< RFC 7641 sec 2: the most octets of an Observe value
#define COAP_FORMAT_LEN_MAX 2u    ///< RFC 7252 sec 5.10: the most octets of Content-Format, Accept and Uri-Port
#define COAP_HOST_LEN_MAX 255u    ///< RFC 7252 sec 5.10: the most octets of a Uri-Host, which has one at least
#define COAP_ENDPOINT_TEXT PROTOCORE_IP_STR_MAX ///< the text of an IPv4 or IPv6 address, with its NUL

/** @brief RFC 6690 sec 4: the well-known resource a discovery GET names. */
#define COAP_WELL_KNOWN_CORE "/.well-known/core"

/** @brief One resource-table row. */
typedef struct
{
    const char *path;
    embed_u8 methods;
    CoapHandler handler;
} CoapResource;

#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
/**
 * @brief One cached exchange (RFC 7252 sec 4.5).
 *
 * The key is the whole source endpoint and the Message ID, and never a hash. Thus two endpoints cannot share one row,
 * and cannot read the response of the other. When a repeated Confirmable message hits a fresh row, the server answers
 * it from @c resp, and does not run the handler again.
 */
typedef struct
{
    embed_bool valid;
    char ip[COAP_ENDPOINT_TEXT];
    embed_u16 port;
    embed_u16 mid;
    embed_u32 stamp_ms; ///< the clock at store; the row expires PROTOCORE_COAP_DEDUP_LIFETIME_MS later
    embed_u16 len;      ///< octets of @c resp in use
    embed_u8 resp[PROTOCORE_COAP_DEDUP_RESP_MAX];
} CoapDedupEntry;
#endif

#if PROTOCORE_ENABLE_COAP_OBSERVE
/** @brief One entry in the list of observers (RFC 7641 sec 4.1): a client endpoint and its Token. */
typedef struct
{
    embed_bool active;
    char ip[COAP_ENDPOINT_TEXT];
    embed_u16 port;
    embed_u8 token[COAP_MAX_TOKEN];
    embed_u8 tkl;
    embed_bool notified; ///< the entry sent a notification, thus mid holds a Message ID
    embed_u16 mid;       ///< the Message ID of the last notification, which a Reset names (sec 3.6)
    embed_i32 res_idx;
    embed_u32 seq;                        ///< the sequence number the last notification carried (sec 4.4)
    CoapContentFormat accept;             ///< the Accept of the request, which each notification obeys
    char query[PROTOCORE_COAP_MAX_QUERY]; ///< its Uri-Query, which names the representation
} CoapObserver;
#endif

/**
 * @brief The server's compile-time storage: the resource table, the codec scratch, and the caches.
 *
 * All of it is BSS. Thus the answer to a request costs no heap, and puts nothing on a task stack.
 */
struct CoapStorage
{
    CoapResource res[PROTOCORE_COAP_MAX_RESOURCES]; ///< the routing table, written before begin and read after
    embed_word res_count;                           ///< rows in use
    embed_u16 next_mid; ///< the Message ID of the next message that the server starts (RFC 7252 sec 4.4)

    char path[PROTOCORE_COAP_MAX_PATH];       ///< the Uri-Path of the request in flight, rejoined
    char query[PROTOCORE_COAP_MAX_QUERY];     ///< its Uri-Query, rejoined
    embed_u8 pl[PROTOCORE_COAP_MAX_PAYLOAD];  ///< the body a handler writes
    embed_u8 tx[PROTOCORE_COAP_MSG_BUF_SIZE]; ///< the outbound datagram; the inbound one is the transport's

#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
    CoapDedupEntry dedup[PROTOCORE_COAP_DEDUP_ENTRIES]; ///< the deduplication cache (RFC 7252 sec 4.5)
#endif

#if PROTOCORE_ENABLE_COAP_OBSERVE
    embed_u16 port;                                 ///< the bound port a notification leaves from
    CoapObserver obs[PROTOCORE_COAP_MAX_OBSERVERS]; ///< the list of observers (RFC 7641 sec 4.1)
    embed_i32 last_observe;                         ///< the Observe value of the request in flight, -1 when absent
    embed_u8 last_code;                             ///< its Code byte
    embed_u8 last_token[COAP_MAX_TOKEN];            ///< its Token
    embed_u8 last_tkl;                              ///< that Token's length
    CoapContentFormat last_accept;                  ///< its Accept, or COAP_CF_NONE
#endif

#if PROTOCORE_ENABLE_COAP_BLOCK
    embed_u8 b1[PROTOCORE_COAP_BLOCK1_MAX];  ///< the one Block1 body that the server assembles (RFC 7959 sec 2.5)
    embed_word b1_len;                       ///< octets reassembled, which is also the next expected offset
    embed_u8 b1_szx;                         ///< the block-size exponent this transfer fixed
    embed_u8 b1_code;                        ///< the method of the transfer
    embed_bool b1_secure;                    ///< the transfer came over DTLS
    embed_u16 b1_port;                       ///< the port of its client
    char b1_ip[COAP_ENDPOINT_TEXT];          ///< the address of its client
    char b1_path[PROTOCORE_COAP_MAX_PATH];   ///< its Uri-Path
    char b1_query[PROTOCORE_COAP_MAX_QUERY]; ///< its Uri-Query
#endif
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define COAP_OFF_CTX 0u
EMBED_STATIC_ASSERT(COAP_OFF_CTX + EMBED_SIZEOF(struct CoapStorage) <= PROTOCORE_COAP_BORROW,
                    "PROTOCORE_COAP_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define COAP_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct CoapStorage *)(const void *)((w) + COAP_OFF_CTX),                              \
        default: (struct CoapStorage *)(void *)((w) + COAP_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_COAP_BORROW persistent bytes
} CoapOwnCtx;
static CoapOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(coap_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_COAP_BORROW));
LocusCarcerum(coap_span_site, MMGR_MINIMUM_SECURITY(coap_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_coap_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&coap_span_site.coap_span_cells, PROTOCORE_COAP_BORROW);
    }
    return s_own.span;
}

// ---------------------------------------------------------------------------
// Pure helpers: they read their arguments and hold nothing
// ---------------------------------------------------------------------------

// Two NUL-terminated runs are the same string within nul_cap bytes. The measured length bounds the compare. Thus the
// compare reads neither side past its own terminator.
static embed_bool text_eq(const char *a, const char *b, embed_word nul_cap)
{
    embed_word la = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = a, .cap = nul_cap);
    return la == EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = b, .cap = nul_cap) &&
           EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = a, .other = b, .cap = la + 1u, .ci = EMBED_FALSE);
}

// An option value as a big-endian unsigned (RFC 7252 sec 3.2, the 'uint' option format).
static embed_u32 opt_uint(const embed_u8 *v, embed_word n)
{
    embed_u32 r = 0;
    for (embed_word i = 0; i < n; i++)
    {
        r = (r << 8) | v[i];
    }
    return r;
}

// The Message ID of a message that the server starts. The counter gives each one once in 65536 messages (sec 4.4).
static embed_u16 mid_next(embed_u8 *work)
{
    const embed_u16 mid = COAP_CTX(work)->next_mid;
    COAP_CTX(work)->next_mid = (embed_u16)(mid + 1u); // Explicit cast: the counter goes from 65535 to 0
    return mid;
}

// RFC 7252 sec 5.10.4: the client takes one Content-Format only. A 2.xx body in another one becomes a 4.06.
static void accept_check(CoapContentFormat accept, CoapResponse *cresp)
{
    if (accept != COAP_CF_NONE && (cresp->code >> 5) == 2u && cresp->content_format != COAP_CF_NONE &&
        cresp->content_format != accept)
    {
        cresp->code = (embed_u8)COAP_RSP_NOT_ACCEPTABLE;
        cresp->content_format = COAP_CF_NONE;
        cresp->payload_len = 0;
    }
}

#if PROTOCORE_ENABLE_COAP_BLOCK
// The address of the client of the request in flight, or an empty text where the caller of process() gave none.
static const char *client_ip(void)
{
    return CoapV.exchange.src_ip != EMBED_NULL ? CoapV.exchange.src_ip : "";
}

// Start a transfer: the first block names its client, its method and its resource (RFC 7959 sec 2.5).
static void transfer_begin(embed_u8 *work, embed_u8 code, embed_u8 szx)
{
    struct CoapStorage *const st = COAP_CTX(work);
    st->b1_len = 0;
    st->b1_szx = szx;
    st->b1_code = code;
    st->b1_secure = CoapV.exchange.secure;
    st->b1_port = CoapV.exchange.src_port;
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = st->b1_ip, .src = client_ip(),
                     .cap = EMBED_SIZEOF(st->b1_ip));
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = st->b1_path, .src = st->path,
                     .cap = EMBED_SIZEOF(st->b1_path));
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = st->b1_query, .src = st->query,
                     .cap = EMBED_SIZEOF(st->b1_query));
}

// The block belongs to the transfer that the server assembles. A block of another client never goes into its body.
static embed_bool transfer_own(const embed_u8 *work, embed_u8 code)
{
    const struct CoapStorage *const st = COAP_CTX(work);
    return (embed_bool)(st->b1_code == code && st->b1_secure == CoapV.exchange.secure &&
                        st->b1_port == CoapV.exchange.src_port &&
                        text_eq(st->b1_ip, client_ip(), EMBED_SIZEOF(st->b1_ip)) &&
                        text_eq(st->b1_path, st->path, EMBED_SIZEOF(st->b1_path)) &&
                        text_eq(st->b1_query, st->query, EMBED_SIZEOF(st->b1_query)));
}
#endif

// Extends one Option Delta or Option Length field (RFC 7252 sec 3.1): 13 adds one byte, and 14 adds two. It steps the
// cursor past the bytes it reads. False when the message ends before them.
static embed_bool option_field_extend(const embed_u8 **cursor, const embed_u8 *end, embed_u32 *field)
{
    const embed_u8 *at = *cursor;
    if (*field == 13)
    {
        if (at >= end)
        {
            return EMBED_FALSE;
        }
        *field = (embed_u32)at[0] + 13;
        at++;
    }
    else if (*field == 14)
    {
        if (at + 2 > end)
        {
            return EMBED_FALSE;
        }
        *field = (embed_u32)((at[0] << 8) | at[1]) + 269;
        at += 2;
    }
    *cursor = at;
    return EMBED_TRUE;
}

// Reads the header of one option (RFC 7252 sec 3.1) and steps the cursor to its value. False on a message format
// error. That is a field of 15, which belongs to the Payload Marker, or an option past the end of the message.
static embed_bool option_header_read(const embed_u8 **cursor, const embed_u8 *end, embed_u32 *delta, embed_u32 *length)
{
    const embed_u8 first = **cursor;
    *cursor += 1;
    *delta = (embed_u32)(first >> 4);
    *length = (embed_u32)(first & 0x0Fu);
    return *delta != 15 && *length != 15 && option_field_extend(cursor, end, delta) &&
           option_field_extend(cursor, end, length) && *cursor + *length <= end;
}

// Append one Uri-Path or Uri-Query segment behind sep ('\0' for none), and keep the terminator of the buffer. False
// when the segment does not fit.
static embed_bool seg_append(char *buf, embed_word cap, embed_word *len, char sep, const embed_u8 *seg,
                             embed_word seglen)
{
    embed_word need = (sep ? 1u : 0u) + seglen + 1u; // separator, segment, terminator
    if (*len + need > cap)
    {
        return EMBED_FALSE;
    }
    if (sep)
    {
        buf[(*len)++] = sep;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + *len, .src = seg, .bytes = seglen);
    *len += seglen;
    buf[*len] = '\0';
    return EMBED_TRUE;
}

// Write only the 4-byte header and the Token (RFC 7252 sec 3). Returns the length, or 0 when the buffer cannot hold
// that much.
static embed_word emit_header(embed_u8 *out, embed_word cap, CoapType type, embed_u8 code, embed_u16 mid,
                              const embed_u8 *token, embed_u8 tkl)
{
    if (cap < (embed_word)(COAP_HDR_LEN + tkl))
    {
        return 0;
    }
    out[0] = (embed_u8)((1 << 6) | ((embed_u8)type << 4) | tkl); // Ver = 1
    out[1] = code;
    out[2] = (embed_u8)(mid >> 8);
    out[3] = (embed_u8)(mid & 0xFF);
    if (tkl)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + COAP_HDR_LEN, .src = token, .bytes = tkl);
    }
    return (embed_word)(COAP_HDR_LEN + tkl);
}

// Encode an unsigned into 0..3 big-endian bytes with the leading zeros dropped (RFC 7252 sec 3.2).
// Returns the byte count, 0 when v is 0.
static embed_u8 enc_uint_minimal(embed_u32 v, embed_u8 out[3])
{
    embed_u8 k = 0;
    if (v & 0xFF0000)
    {
        out[k++] = (embed_u8)(v >> 16);
    }
    if (v & 0xFFFF00)
    {
        out[k++] = (embed_u8)(v >> 8);
    }
    if (v)
    {
        out[k++] = (embed_u8)v;
    }
    return k;
}

// Append one option of number opt_num (at or above *last_opt) with vlen bytes. It is the Option Delta / Option Length
// pair of RFC 7252 sec 3.1, with one extension byte when the delta gets to 13. Every value that this server writes is
// shorter than 13 bytes. Thus the call writes no extended length. Writes nothing when it does not fit. Returns the new
// length.
static embed_word append_opt(embed_u8 *resp, embed_word cap, embed_word n, embed_u32 *last_opt, embed_u32 opt_num,
                             const embed_u8 *val, embed_u8 vlen)
{
    embed_u32 delta = opt_num - *last_opt;
    embed_u8 dn = (embed_u8)(delta < 13 ? delta : 13);
    embed_bool ext = delta >= 13;
    if (n + 1u + (ext ? 1u : 0u) + vlen > cap)
    {
        return n;
    }
    resp[n++] = (embed_u8)((dn << 4) | vlen);
    if (ext)
    {
        resp[n++] = (embed_u8)(delta - 13);
    }
    for (embed_u8 i = 0; i < vlen; i++)
    {
        resp[n++] = val[i];
    }
    *last_opt = opt_num;
    return n;
}

// Append the options in ascending Option Number order (Observe, Content-Format, Block2, Block1), then the Payload
// Marker and the payload. The message already holds n header and Token bytes.
//
// An observe_seq below 0 omits Observe. The call also omits Observe if code is not a 2.xx (RFC 7641 sec 4.2). A
// block2_val / block1_val below 0 omits its option. Its value is the (NUM<<4)|(M<<3)|SZX of RFC 7959 sec 2.2. Stops
// with what fits, and does not go past cap. Returns the new length.
static embed_word emit_options_payload(embed_u8 *resp, embed_word cap, embed_word n, embed_u8 code,
                                       embed_i32 observe_seq, CoapContentFormat content_format, embed_i32 block2_val,
                                       embed_i32 block1_val, const embed_u8 *payload, embed_word payload_len)
{
    embed_u32 last_opt = 0;
    embed_u8 v[3];

    if (observe_seq >= 0 && (code >> 5) == 2)
    {
        n = append_opt(resp, cap, n, &last_opt, COAP_OPT_OBSERVE, v,
                       enc_uint_minimal((embed_u32)observe_seq & 0xFFFFFF, v));
    }

    if (content_format != COAP_CF_NONE)
    {
        n = append_opt(resp, cap, n, &last_opt, COAP_OPT_CONTENT_FORMAT, v,
                       enc_uint_minimal((embed_u16)content_format, v));
    }

#if PROTOCORE_ENABLE_COAP_BLOCK
    if (block2_val >= 0)
    {
        n = append_opt(resp, cap, n, &last_opt, COAP_OPT_BLOCK2, v, enc_uint_minimal((embed_u32)block2_val, v));
    }
    if (block1_val >= 0)
    {
        n = append_opt(resp, cap, n, &last_opt, COAP_OPT_BLOCK1, v, enc_uint_minimal((embed_u32)block1_val, v));
    }
#else
    (void)block2_val;
    (void)block1_val;
#endif

    if (payload_len)
    {
        if (n + 1 + payload_len > cap)
        {
            return n;
        }
        resp[n++] = COAP_PAYLOAD_MARKER;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = resp + n, .src = payload, .bytes = payload_len);
        n += payload_len;
    }
    return n;
}

// The row whose path is @p path, or -1. The table is small and scanned end to end.
static embed_i32 find_resource_index(const embed_u8 *work, const char *path)
{
    for (embed_word i = 0; i < COAP_CTX(work)->res_count; i++)
    {
        if (text_eq(COAP_CTX(work)->res[i].path, path, PROTOCORE_COAP_MAX_PATH))
        {
            return (embed_i32)i;
        }
    }
    return -1;
}

// ---------------------------------------------------------------------------
// The resource table
// ---------------------------------------------------------------------------

// Empty the table and every cache.
void protocore_coap_reset(embed_u8 *work)
{
    COAP_CTX(work)->res_count = 0;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = COAP_CTX(work)->res, .val = 0, .bytes = EMBED_SIZEOF(COAP_CTX(work)->res));
#if PROTOCORE_ENABLE_COAP_BLOCK
    COAP_CTX(work)->b1_len = 0;
    COAP_CTX(work)->b1_szx = 0;
#endif
#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
    for (embed_word i = 0; i < PROTOCORE_COAP_DEDUP_ENTRIES; i++)
    {
        COAP_CTX(work)->dedup[i].valid = EMBED_FALSE;
    }
#endif
    CoapV.ok = EMBED_TRUE;
}

// Take one more row of the table for ns->resource.
void protocore_coap_add_resource(embed_u8 *work)
{
    if (COAP_CTX(work)->res_count >= PROTOCORE_COAP_MAX_RESOURCES || !CoapV.resource.path || !CoapV.resource.handler)
    {
        CoapV.ok = EMBED_FALSE;
        return;
    }
    COAP_CTX(work)->res[COAP_CTX(work)->res_count].path = CoapV.resource.path;
    COAP_CTX(work)->res[COAP_CTX(work)->res_count].methods = CoapV.resource.methods;
    COAP_CTX(work)->res[COAP_CTX(work)->res_count].handler = CoapV.resource.handler;
    COAP_CTX(work)->res_count++;
    CoapV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// The codec: one request datagram in, one response datagram out
// ---------------------------------------------------------------------------

// Answer ns->msg.req into ns->msg.resp, reporting the response length in ns->n. A 2.xx response
// carries the Observe option when ns->observe.seq is at or above 0 (RFC 7641 sec 4.2).
void protocore_coap_process_observe(embed_u8 *work)
{
    const embed_u8 *req = CoapV.msg.req;
    const embed_word req_len = CoapV.msg.req_len;
    embed_u8 *resp = CoapV.msg.resp;
    const embed_word resp_cap = CoapV.msg.resp_cap;
    const embed_i32 observe_seq = CoapV.observe.seq;

    CoapV.n = 0;
#if PROTOCORE_ENABLE_COAP_OBSERVE
    // Cleared before each early return. Thus a request that never gets to the option walk cannot keep the Code, Token
    // and Observe value of the previous request.
    COAP_CTX(work)->last_observe = -1;
    COAP_CTX(work)->last_code = 0;
    COAP_CTX(work)->last_tkl = 0;
    COAP_CTX(work)->last_accept = COAP_CF_NONE;
#endif
    if (!req || !resp || req_len < COAP_HDR_LEN)
    {
        return; // shorter than the header
    }

    embed_u8 ver = (req[0] >> 6) & 0x03;
    CoapType type = (CoapType)((req[0] >> 4) & 0x03);
    embed_u8 tkl = req[0] & 0x0F;
    embed_u8 code = req[1];
    embed_u16 mid = (embed_u16)((req[2] << 8) | req[3]); // Explicit cast: two octets

    // A Confirmable request takes a piggybacked Acknowledgement, a Non-confirmable one a
    // Non-confirmable response (RFC 7252 sec 5.2.1, sec 5.2.3). An Acknowledgement or Reset we
    // receive is not a request.
    if (type != COAP_TYPE_CON && type != COAP_TYPE_NON)
    {
        return;
    }
    CoapType rsp_type = (type == COAP_TYPE_CON) ? COAP_TYPE_ACK : COAP_TYPE_NON;

    // The server ignores an unknown version with no report, and a reserved TKL is a message format error (RFC 7252 sec
    // 3). The rejection of a Confirmable message is a matching Reset, which is Empty (sec 4.2). The server drops a
    // Non-confirmable one.
    if (ver != 1 || tkl > COAP_MAX_TOKEN)
    {
        if (type == COAP_TYPE_CON)
        {
            CoapV.n = emit_header(resp, resp_cap, COAP_TYPE_RST, 0, mid, EMBED_NULL, 0);
        }
        return;
    }

    const embed_u8 *p = req + COAP_HDR_LEN;
    const embed_u8 *end = req + req_len;
    if (p + tkl > end)
    {
        if (type == COAP_TYPE_CON)
        {
            CoapV.n = emit_header(resp, resp_cap, COAP_TYPE_RST, 0, mid, EMBED_NULL, 0);
        }
        return;
    }
    const embed_u8 *token = p;
    p += tkl;

    // Code 0.00 is an Empty message (RFC 7252 sec 3). Confirmable, it elicits a Reset (sec 4.2).
    if (code == 0)
    {
        if (type == COAP_TYPE_CON)
        {
            CoapV.n = emit_header(resp, resp_cap, COAP_TYPE_RST, 0, mid, EMBED_NULL, 0);
        }
        return;
    }

#if PROTOCORE_ENABLE_COAP_OBSERVE
    COAP_CTX(work)->last_code = code;
    COAP_CTX(work)->last_tkl = tkl;
    if (tkl)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = COAP_CTX(work)->last_token, .src = token, .bytes = tkl);
    }
#endif

    // An Acknowledgement carries the Message ID of its request. A Non-confirmable response is a message of the server
    // and has its own (sec 5.2.3).
    if (type == COAP_TYPE_NON)
    {
        mid = mid_next(work);
    }

    // Walk the options. Join Uri-Path and Uri-Query again, and read Content-Format and Accept.
    embed_word path_len = 0;
    embed_word query_len = 0;
    COAP_CTX(work)->path[0] = '\0';
    COAP_CTX(work)->query[0] = '\0';
    CoapContentFormat req_cf = COAP_CF_NONE;
    CoapContentFormat req_accept = COAP_CF_NONE;
    embed_bool proxy = EMBED_FALSE; // the request is for a forward proxy (sec 5.10.2)
    const embed_u8 *payload = EMBED_NULL;
    embed_word payload_len = 0;
    embed_u32 opt_num = 0;
    embed_bool format_error = EMBED_FALSE;     // RFC 7252 sec 3.1: a message format error
    embed_bool unknown_critical = EMBED_FALSE; // an unrecognized option of class critical (sec 5.4.1)
#if PROTOCORE_ENABLE_COAP_BLOCK
    embed_i32 req_block1 = -1; // the request's Block1 value (RFC 7959 sec 2.2), or -1 when absent
    embed_i32 req_block2 = -1; // its Block2 value, or -1 when absent
#endif

    // The walk stops at the Payload Marker, at the end of the message, or at a format error.
    while (p < end && *p != COAP_PAYLOAD_MARKER && !format_error)
    {
        embed_u32 delta = 0;
        embed_u32 olen = 0;
        if (!option_header_read(&p, end, &delta, &olen))
        {
            format_error = EMBED_TRUE;
            break;
        }
        opt_num += delta;
        const embed_u8 *val = p;
        p += olen;

        switch (opt_num)
        {
        case COAP_OPT_URI_PATH:
            if (!seg_append(COAP_CTX(work)->path, EMBED_SIZEOF(COAP_CTX(work)->path), &path_len, '/', val, olen))
            {
                format_error = EMBED_TRUE;
            }
            break;
        case COAP_OPT_URI_QUERY:
            if (!seg_append(COAP_CTX(work)->query, EMBED_SIZEOF(COAP_CTX(work)->query), &query_len,
                            query_len ? '&' : '\0', val, olen))
            {
                format_error = EMBED_TRUE;
            }
            break;
        case COAP_OPT_CONTENT_FORMAT:
            // Sec 5.4.3: a length outside of the definition makes an option unknown. An unknown elective option has
            // no effect, and an unknown critical one refuses the request.
            if (olen <= COAP_FORMAT_LEN_MAX)
            {
                req_cf = (CoapContentFormat)opt_uint(val, olen); // Explicit cast: two octets fit the type
            }
            break;
        case COAP_OPT_ACCEPT:
            if (olen <= COAP_FORMAT_LEN_MAX)
            {
                req_accept = (CoapContentFormat)opt_uint(val, olen); // Explicit cast: two octets fit the type
            }
            else
            {
                unknown_critical = EMBED_TRUE;
            }
            break;
        case COAP_OPT_URI_HOST:
            // Sec 5.10.1: the server has one host. Thus the name and the port of the request select nothing.
            if (olen == 0 || olen > COAP_HOST_LEN_MAX)
            {
                unknown_critical = EMBED_TRUE;
            }
            break;
        case COAP_OPT_URI_PORT:
            if (olen > COAP_FORMAT_LEN_MAX)
            {
                unknown_critical = EMBED_TRUE;
            }
            break;
        case COAP_OPT_PROXY_URI:
        case COAP_OPT_PROXY_SCHEME:
            proxy = EMBED_TRUE;
            break;
#if PROTOCORE_ENABLE_COAP_OBSERVE
        case COAP_OPT_OBSERVE:
            if (olen <= COAP_OBSERVE_LEN_MAX)
            {
                COAP_CTX(work)->last_observe = (embed_i32)opt_uint(val, olen); // Explicit cast: 24 bits
            }
            break;
#endif
#if PROTOCORE_ENABLE_COAP_BLOCK
        case COAP_OPT_BLOCK1:
            if (olen > 3) // RFC 7959 sec 2.2: the value is a 0..3 byte uint
            {
                format_error = EMBED_TRUE;
            }
            else
            {
                req_block1 = (embed_i32)opt_uint(val, olen);
            }
            break;
        case COAP_OPT_BLOCK2:
            if (olen > 3)
            {
                format_error = EMBED_TRUE;
            }
            else
            {
                req_block2 = (embed_i32)opt_uint(val, olen);
            }
            break;
#endif
        default:
            // RFC 7252 sec 5.4.1: an unrecognized option of class critical, which is an odd Option
            // Number, answers 4.02 Bad Option; an elective one is silently ignored. Block1 and Block2
            // are critical. Thus a build without them rejects them here.
            if (opt_num & 1)
            {
                unknown_critical = EMBED_TRUE;
            }
            break;
        }
    }
    if (!format_error && p < end) // the Payload Marker, and the payload behind it
    {
        payload = p + 1;
        payload_len = (embed_word)(end - payload);
    }

    if (format_error)
    {
        CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_BAD_REQUEST, mid, token, tkl);
        return;
    }
    if (unknown_critical)
    {
        CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_BAD_OPTION, mid, token, tkl);
        return;
    }
    if (proxy)
    {
        CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_PROXYING_NOT_SUPPORTED, mid, token, tkl);
        return;
    }
#if PROTOCORE_ENABLE_COAP_OBSERVE
    COAP_CTX(work)->last_accept = req_accept;
#endif

    if (path_len == 0)
    {
        COAP_CTX(work)->path[0] = '/';
        COAP_CTX(work)->path[1] = '\0';
    }

    // RFC 7252 sec 5.8: "A request with an unrecognized or unsupported Method Code MUST generate a
    // 4.05 (Method Not Allowed) piggybacked response."
    if (code > (embed_u8)COAP_DELETE) // Code 0.00 had its answer above
    {
        CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_METHOD_NOT_ALLOWED, mid, token, tkl);
        return;
    }

    // What the emit path below serializes, filled either by the discovery listing or by a handler.
    CoapResponse cresp;
    cresp.code = (embed_u8)COAP_RSP_CONTENT;
    cresp.content_format = COAP_CF_NONE;
    cresp.payload = COAP_CTX(work)->pl;
    cresp.payload_cap = EMBED_SIZEOF(COAP_CTX(work)->pl);
    cresp.payload_len = 0;
    embed_i32 block1_echo = -1; // the Block1 option the final block's response echoes

    // RFC 6690 sec 4: a GET on "/.well-known/core" returns the registered resources in the CoRE Link
    // Format of sec 2, `link-value-list` of `"<" URI-Reference ">"` separated by commas.
    if (text_eq(COAP_CTX(work)->path, COAP_WELL_KNOWN_CORE, PROTOCORE_COAP_MAX_PATH))
    {
        if (code != (embed_u8)COAP_GET)
        {
            CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_METHOD_NOT_ALLOWED, mid, token, tkl);
            return;
        }
        embed_word pl = 0;
        for (embed_word i = 0; i < COAP_CTX(work)->res_count; i++)
        {
            const char *rpath = COAP_CTX(work)->res[i].path;
            embed_word plen =
                EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = rpath, .cap = EMBED_SIZEOF(COAP_CTX(work)->pl));
            embed_word need = (pl ? 1u : 0u) + 2u + plen; // ',' then '<' then the path then '>'
            if (pl + need > EMBED_SIZEOF(COAP_CTX(work)->pl))
            {
                break; // the listing outgrew the body buffer; it ends on a whole link-value
            }
            if (pl)
            {
                COAP_CTX(work)->pl[pl++] = ',';
            }
            COAP_CTX(work)->pl[pl++] = '<';
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = COAP_CTX(work)->pl + pl, .src = rpath, .bytes = plen);
            pl += plen;
            COAP_CTX(work)->pl[pl++] = '>';
        }
        cresp.content_format = COAP_CF_LINK;
        cresp.payload_len = pl;
    }
    else
    {
        embed_i32 ridx = find_resource_index(work, COAP_CTX(work)->path);
        if (ridx < 0)
        {
            CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_NOT_FOUND, mid, token, tkl);
            return;
        }
        const CoapResource *r = &COAP_CTX(work)->res[ridx];
        if (!(r->methods & (1u << code)))
        {
            CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_METHOD_NOT_ALLOWED, mid, token, tkl);
            return;
        }

        const embed_u8 *eff_payload = payload;
        embed_word eff_payload_len = payload_len;

#if PROTOCORE_ENABLE_COAP_BLOCK
        // Block1 (RFC 7959 sec 2.5): reassemble a chunked POST or PUT body.
        if (req_block1 >= 0 && (code == (embed_u8)COAP_POST || code == (embed_u8)COAP_PUT))
        {
            embed_u32 b = (embed_u32)req_block1;
            embed_u32 num = b >> 4;                   // NUM, the block number
            embed_u8 more = (embed_u8)((b >> 3) & 1); // M, the more flag
            embed_u8 szx = (embed_u8)(b & 7);         // SZX, the size exponent
            if (szx == COAP_SZX_RESERVED)
            {
                // RFC 7959 sec 2.2: a sender MUST NOT send SZX 7. When it arrives in a request, it MUST cause a 4.00
                // Bad Request response code.
                CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_BAD_REQUEST, mid, token, tkl);
                return;
            }
            embed_u32 bsize = 1u << (szx + 4); // block size = 2**(SZX + 4)
            if (num == 0)                      // block number 0 starts a fresh body
            {
                transfer_begin(work, code, szx);
            }
            if (!transfer_own(work, code))
            {
                // The body in the buffer is of another transfer, and it stays
                CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_REQUEST_ENTITY_INCOMPLETE, mid,
                                      token, tkl);
                return;
            }
            // The size does not change in one transfer, and each block starts at NUM << (SZX + 4). A gap means that a
            // block did not arrive, or came out of order. Sec 2.5 answers that with 4.08.
            if (szx != COAP_CTX(work)->b1_szx || (embed_word)num * bsize != COAP_CTX(work)->b1_len)
            {
                COAP_CTX(work)->b1_len = 0;
                CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_REQUEST_ENTITY_INCOMPLETE, mid,
                                      token, tkl);
                return;
            }
            if (COAP_CTX(work)->b1_len + payload_len > EMBED_SIZEOF(COAP_CTX(work)->b1))
            {
                COAP_CTX(work)->b1_len = 0;
                CoapV.n =
                    emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_REQUEST_ENTITY_TOO_LARGE, mid, token, tkl);
                return;
            }
            if (payload_len)
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = COAP_CTX(work)->b1 + COAP_CTX(work)->b1_len, .src = payload,
                           .bytes = payload_len);
            }
            COAP_CTX(work)->b1_len += payload_len;

            if (more)
            {
                // RFC 7959 sec 2.5: every success response to a non-final block is 2.31 Continue, and echoes Block1.
                // The handler runs only on the final block.
                // A header that does not fit leaves the reply empty.
                const embed_word cn =
                    emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_CONTINUE, mid, token, tkl);
                CoapV.n = cn ? emit_options_payload(resp, resp_cap, cn, (embed_u8)COAP_RSP_CONTINUE, -1, COAP_CF_NONE,
                                                    -1, (embed_i32)((num << 4) | (1u << 3) | szx), EMBED_NULL, 0)
                             : 0;
                return;
            }
            // The final block: the whole reassembled body goes to the handler.
            eff_payload = COAP_CTX(work)->b1;
            eff_payload_len = COAP_CTX(work)->b1_len;
            block1_echo = (embed_i32)((num << 4) | szx); // M unset
        }
#endif

        CoapRequest creq;
        creq.method = (CoapMethod)code;
        creq.path = COAP_CTX(work)->path;
        creq.query = COAP_CTX(work)->query;
        creq.payload = eff_payload;
        creq.payload_len = eff_payload_len;
        creq.content_format = req_cf;
        creq.accept = req_accept;

        r->handler(&creq, &cresp);
        if (cresp.payload_len > EMBED_SIZEOF(COAP_CTX(work)->pl))
        {
            cresp.payload_len = EMBED_SIZEOF(COAP_CTX(work)->pl); // a handler that overstated what it wrote
        }
    }
    // The effect of a POST, a PUT or a DELETE stands. Thus only the answer to a GET can become a 4.06.
    if (code == (embed_u8)COAP_GET)
    {
        accept_check(req_accept, &cresp);
    }

    embed_i32 block2_echo = -1;

#if PROTOCORE_ENABLE_COAP_BLOCK
    if (block1_echo >= 0)
    {
        COAP_CTX(work)->b1_len = 0; // the reassembled body reached the handler
    }

    // Block2 (RFC 7959 sec 2.4): serve a representation one block at a time. The client asked with a Block2 option, or
    // the body is larger than one block. Success bodies only.
    if ((cresp.code >> 5) == 2)
    {
        embed_u8 szx = PROTOCORE_COAP_BLOCK_SZX_MAX;
        embed_u32 num = 0;
        embed_bool block_wise = EMBED_FALSE;
        if (req_block2 >= 0)
        {
            embed_u32 b = (embed_u32)req_block2;
            num = b >> 4;
            szx = (embed_u8)(b & 7);
            if (szx == COAP_SZX_RESERVED)
            {
                // RFC 7959 sec 2.2: the reserved SZX leads to 4.00 Bad Request.
                CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_BAD_REQUEST, mid, token, tkl);
                return;
            }
            if (szx > PROTOCORE_COAP_BLOCK_SZX_MAX)
            {
                szx = PROTOCORE_COAP_BLOCK_SZX_MAX; // sec 2.4: the size asked for, or a smaller one
            }
            block_wise = EMBED_TRUE;
        }
        else if (cresp.payload_len > (embed_word)(1u << (szx + 4)))
        {
            block_wise = EMBED_TRUE; // too large for one block. Thus start at block number 0
        }
        if (block_wise)
        {
            embed_u32 bsize = 1u << (szx + 4);
            embed_word off = (embed_word)num * bsize;
            // A block number past the end of the representation names nothing.
            if (off > cresp.payload_len || (off == cresp.payload_len && num > 0))
            {
                CoapV.n = emit_header(resp, resp_cap, rsp_type, (embed_u8)COAP_RSP_BAD_REQUEST, mid, token, tkl);
                return;
            }
            embed_word this_len = cresp.payload_len - off;
            embed_u8 more = 0;
            if (this_len > bsize)
            {
                this_len = bsize;
                more = 1;
            }
            block2_echo = (embed_i32)((num << 4) | ((embed_u32)more << 3) | szx);
            cresp.payload += off;
            cresp.payload_len = this_len;
        }
    }
#endif

    // The response: header, Token, the options in ascending order, the Payload Marker and the body.
    embed_word n = emit_header(resp, resp_cap, rsp_type, cresp.code, mid, token, tkl);
    if (n == 0)
    {
        return;
    }
    CoapV.n = emit_options_payload(resp, resp_cap, n, cresp.code, observe_seq, cresp.content_format, block2_echo,
                                   block1_echo, cresp.payload, cresp.payload_len);
}

// Answer ns->msg.req with no Observe option in the response.
void protocore_coap_process(embed_u8 *work)
{
    CoapV.observe.seq = -1;
    protocore_coap_process_observe(work);
}

#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
// ---------------------------------------------------------------------------
// Message deduplication (RFC 7252 sec 4.5)
// ---------------------------------------------------------------------------

// The response already sent for ns->exchange, when its row is still fresh.
void protocore_coap_dedup_lookup(embed_u8 *work)
{
    CoapV.ok = EMBED_FALSE;
    CoapV.bytes = EMBED_NULL;
    CoapV.n = 0;
    if (!CoapV.exchange.src_ip)
    {
        return;
    }
    const embed_u32 now = Clock.ms;
    for (embed_word i = 0; i < PROTOCORE_COAP_DEDUP_ENTRIES; i++)
    {
        const CoapDedupEntry *e = &COAP_CTX(work)->dedup[i];
        if (e->valid && e->mid == CoapV.exchange.mid && e->port == CoapV.exchange.src_port &&
            (now - e->stamp_ms) < PROTOCORE_COAP_DEDUP_LIFETIME_MS &&
            text_eq(e->ip, CoapV.exchange.src_ip, EMBED_SIZEOF(e->ip)))
        {
            CoapV.bytes = e->resp;
            CoapV.n = e->len;
            CoapV.ok = EMBED_TRUE;
            return;
        }
    }
}

// Keep the response sent for ns->exchange. Thus the server answers its repeat without the handler.
void protocore_coap_dedup_store(embed_u8 *work)
{
    CoapV.ok = EMBED_FALSE;
    if (!CoapV.exchange.src_ip || !CoapV.exchange.resp || CoapV.exchange.resp_len == 0 ||
        CoapV.exchange.resp_len > PROTOCORE_COAP_DEDUP_RESP_MAX)
    {
        return; // The cache does not keep a response that is too long. Thus the server processes its repeat again.
    }
    const embed_u32 now = Clock.ms;
    // The row already holding this key, then a free or expired one, then the oldest.
    embed_word victim = 0;
    embed_u32 oldest = 0;
    for (embed_word i = 0; i < PROTOCORE_COAP_DEDUP_ENTRIES; i++)
    {
        const CoapDedupEntry *e = &COAP_CTX(work)->dedup[i];
        const embed_bool same_key = e->valid && e->mid == CoapV.exchange.mid && e->port == CoapV.exchange.src_port &&
                                    text_eq(e->ip, CoapV.exchange.src_ip, EMBED_SIZEOF(e->ip));
        const embed_bool reusable = !e->valid || (now - e->stamp_ms) >= PROTOCORE_COAP_DEDUP_LIFETIME_MS;
        if (same_key || reusable)
        {
            victim = i;
            break;
        }
        embed_u32 age = now - e->stamp_ms;
        if (age >= oldest)
        {
            oldest = age;
            victim = i;
        }
    }
    CoapDedupEntry *e = &COAP_CTX(work)->dedup[victim];
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = e->ip, .src = CoapV.exchange.src_ip,
                     .cap = EMBED_SIZEOF(e->ip));
    e->port = CoapV.exchange.src_port;
    e->mid = CoapV.exchange.mid;
    e->stamp_ms = now;
    e->len = (embed_u16)CoapV.exchange.resp_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->resp, .src = CoapV.exchange.resp, .bytes = CoapV.exchange.resp_len);
    e->valid = EMBED_TRUE;
    CoapV.ok = EMBED_TRUE;
}
#endif // PROTOCORE_COAP_DEDUP_ENTRIES > 0

// ---------------------------------------------------------------------------
// The UDP binding
// ---------------------------------------------------------------------------

// Send len octets back to the peer of the handler.
static void peer_reply(const struct protocore_udp_peer *peer, const embed_u8 *data, embed_word len)
{
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.send_args.data = data;
    UdpListenerV.send_args.len = len;
    UdpListener.reply(protocore_udp_listener_span());
}

// The address and the port of the sender. The listener names the peer of each datagram, and the text has the room of
// each address.
static void peer_text(const struct protocore_udp_peer *peer, char *ip, embed_word cap, embed_u16 *port)
{
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.peer_args.ip_out = ip;
    UdpListenerV.peer_args.ip_cap = cap;
    UdpListenerV.peer_args.port_out = port;
    UdpListener.peer_addr(protocore_udp_listener_span());
}

// The Type field of a datagram (RFC 7252 sec 3). The datagram must hold at least its first byte.
static CoapType dgram_type(const embed_u8 *data)
{
    return (CoapType)((data[0] >> 4) & 0x03);
}

#if PROTOCORE_ENABLE_COAP_OBSERVE || PROTOCORE_COAP_DEDUP_ENTRIES > 0
// The Message ID of a datagram (RFC 7252 sec 3). The datagram must hold the whole header.
static embed_u16 dgram_mid(const embed_u8 *data)
{
    return (embed_u16)((data[2] << 8) | data[3]);
}
#endif

#if PROTOCORE_ENABLE_COAP_OBSERVE
// ---------------------------------------------------------------------------
// The list of observers and its notifications (RFC 7641)
// ---------------------------------------------------------------------------

// The Token of the entry is the Token of the request in flight (RFC 7641 sec 4.1).
static embed_bool same_token(const embed_u8 *work, const CoapObserver *o)
{
    return o->tkl == COAP_CTX(work)->last_tkl &&
           (o->tkl == 0 || EMBED_CALL(memor.cmp, MemoriaCfg, .src = o->token, .other = COAP_CTX(work)->last_token,
                                      .bytes = o->tkl) == 0);
}

// The entry belongs to this endpoint (RFC 7641 sec 4.1: the key of the list is client endpoint and Token).
static embed_bool same_endpoint(const embed_u8 *work, const CoapObserver *o)
{
    return o->port == CoapV.exchange.src_port && text_eq(o->ip, CoapV.exchange.src_ip, EMBED_SIZEOF(o->ip));
}

// Add the request in flight to the list of observers of resource @p res_idx, or refresh the entry that is already
// there. Sec 4.1: a matching endpoint/token pair updates, and does not add. Returns the entry index, or -1 when the
// list is full. The GET answer then has no Observe option.
static embed_i32 obs_register(embed_u8 *work, embed_i32 res_idx)
{
    embed_i32 at = -1;
    for (embed_i32 i = 0; i < PROTOCORE_COAP_MAX_OBSERVERS; i++)
    {
        const CoapObserver *o = &COAP_CTX(work)->obs[i];
        if (o->active && o->res_idx == res_idx && same_endpoint(work, o) && same_token(work, o))
        {
            at = i;
            break;
        }
        if (!o->active && at < 0)
        {
            at = i;
        }
    }
    if (at < 0)
    {
        return -1;
    }
    CoapObserver *const o = &COAP_CTX(work)->obs[at];
    if (!o->active)
    {
        o->active = EMBED_TRUE;
        (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = o->ip, .src = CoapV.exchange.src_ip,
                         .cap = EMBED_SIZEOF(o->ip));
        o->port = CoapV.exchange.src_port;
        o->tkl = COAP_CTX(work)->last_tkl;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = o->token, .src = COAP_CTX(work)->last_token, .bytes = o->tkl);
        o->res_idx = res_idx;
        o->seq = 1;
        o->mid = 0;
        o->notified = EMBED_FALSE;
    }
    // The last request names the representation that the client wants
    o->accept = COAP_CTX(work)->last_accept;
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = o->query, .src = COAP_CTX(work)->query,
                     .cap = EMBED_SIZEOF(o->query));
    return at;
}

// Remove the entry of the endpoint with the Token of the request (sec 4.1, a deregister GET).
static void obs_drop_token(embed_u8 *work)
{
    for (embed_i32 i = 0; i < PROTOCORE_COAP_MAX_OBSERVERS; i++)
    {
        CoapObserver *o = &COAP_CTX(work)->obs[i];
        if (o->active && same_endpoint(work, o) && same_token(work, o))
        {
            o->active = EMBED_FALSE;
        }
    }
}

// Remove the entry of the endpoint whose last notification has Message ID @p mid. A Reset with that number rejects it
// (sec 3.6), and the other observations of the client go on.
static void obs_drop_rejected(embed_u8 *work, embed_u16 mid)
{
    for (embed_i32 i = 0; i < PROTOCORE_COAP_MAX_OBSERVERS; i++)
    {
        CoapObserver *o = &COAP_CTX(work)->obs[i];
        if (o->active && o->notified && o->mid == mid && same_endpoint(work, o))
        {
            o->active = EMBED_FALSE;
        }
    }
}

// Send the current representation of ns->observe.path to every observer of it (RFC 7641 sec 4.2).
void protocore_coap_notify(embed_u8 *work)
{
    CoapV.ok = EMBED_FALSE;
    const embed_i32 ridx = CoapV.observe.path != EMBED_NULL ? find_resource_index(work, CoapV.observe.path) : -1;
    if (ridx < 0)
    {
        return;
    }
    for (embed_i32 i = 0; i < PROTOCORE_COAP_MAX_OBSERVERS; i++)
    {
        CoapObserver *o = &COAP_CTX(work)->obs[i];
        if (!o->active || o->res_idx != ridx)
        {
            continue;
        }
        // Re-render the resource through its GET handler.
        CoapRequest creq;
        creq.method = COAP_GET;
        creq.path = COAP_CTX(work)->res[ridx].path;
        creq.query = o->query;
        creq.payload = EMBED_NULL;
        creq.payload_len = 0;
        creq.content_format = COAP_CF_NONE;
        creq.accept = o->accept;
        CoapResponse cresp;
        cresp.code = (embed_u8)COAP_RSP_CONTENT;
        cresp.content_format = COAP_CF_NONE;
        cresp.payload = COAP_CTX(work)->pl;
        cresp.payload_cap = EMBED_SIZEOF(COAP_CTX(work)->pl);
        cresp.payload_len = 0;
        COAP_CTX(work)->res[ridx].handler(&creq, &cresp);
        if (cresp.payload_len > EMBED_SIZEOF(COAP_CTX(work)->pl))
        {
            cresp.payload_len = EMBED_SIZEOF(COAP_CTX(work)->pl);
        }

        accept_check(o->accept, &cresp);

        // A Non-confirmable notification: header, Token, Observe, then the body. Sec 4.4 puts the
        // sequence number in the low 24 bits and requires it to rise for a given token and resource.
        o->mid = mid_next(work);
        o->notified = EMBED_TRUE;
        o->seq = (o->seq + 1) & 0xFFFFFF;
        embed_word n = emit_header(COAP_CTX(work)->tx, EMBED_SIZEOF(COAP_CTX(work)->tx), COAP_TYPE_NON, cresp.code,
                                   o->mid, o->token, o->tkl); // the buffer has the room of a header and a Token
        n = emit_options_payload(COAP_CTX(work)->tx, EMBED_SIZEOF(COAP_CTX(work)->tx), n, cresp.code, (embed_i32)o->seq,
                                 cresp.content_format, -1, -1, cresp.payload, cresp.payload_len);
        protocore_ip dst = {PROTOCORE_IP_NONE, {0}};
        IpV.args.text = o->ip;
        IpV.args.out = &dst;
        Ip.parse(work); // the listener wrote this text
        UdpListenerV.port = COAP_CTX(work)->port;
        UdpListenerV.send_args.dst = &dst;
        UdpListenerV.send_args.dst_port = o->port;
        UdpListenerV.send_args.data = COAP_CTX(work)->tx;
        UdpListenerV.send_args.len = n;
        UdpListener.sendto(protocore_udp_listener_span());
        // Sec 4.2: a notification that is no 2.xx is the last one. The same applies to a client that nothing reaches.
        if (!UdpListenerV.ok || (cresp.code >> 5) != 2u)
        {
            o->active = EMBED_FALSE;
        }
    }
    CoapV.ok = EMBED_TRUE;
}

// After the answer to a GET with Observe: 0 registers the client, and 1 deregisters it (sec 4.1). Returns the length of
// the answer in the tx buffer.
static embed_word observe_answer(embed_u8 *work, embed_word answered)
{
    const embed_bool good = (embed_bool)((COAP_CTX(work)->tx[1] >> 5) == 2u); // the Code of the answer
    if (COAP_CTX(work)->last_code != (embed_u8)COAP_GET || COAP_CTX(work)->last_observe < 0)
    {
        return answered;
    }
    if (COAP_CTX(work)->last_observe != 0 || !good)
    {
        // Sec 4.2: no entry stays for a resource that answers with an error
        if (COAP_CTX(work)->last_observe <= 1)
        {
            obs_drop_token(work);
        }
        return answered;
    }
    const embed_i32 ridx = find_resource_index(work, COAP_CTX(work)->path);
    const embed_i32 entry = ridx >= 0 ? obs_register(work, ridx) : -1;
    if (entry < 0)
    {
        return answered;
    }
    // Encode the same response again with the Observe option. That option tells the client that the server
    // added the entry (sec 3.1).
    CoapV.observe.seq = (embed_i32)COAP_CTX(work)->obs[entry].seq; // Explicit cast: 24 bits
    protocore_coap_process_observe(work);
    return CoapV.n;
}
#endif // PROTOCORE_ENABLE_COAP_OBSERVE

// Answer the datagram of the client in ns->exchange.
static void datagram_answer(embed_u8 *work, const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer)
{
    if (len < COAP_HDR_LEN)
    {
        return; // shorter than the header (sec 3)
    }
    const CoapType type = dgram_type(data);
    if (type == COAP_TYPE_RST)
    {
#if PROTOCORE_ENABLE_COAP_OBSERVE
        obs_drop_rejected(work, dgram_mid(data));
#endif
        return;
    }
#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
    // Sec 4.5: the server processes a message once. A repeated Confirmable one gets the same answer again, and a
    // repeated Non-confirmable one gets none.
    CoapV.exchange.mid = dgram_mid(data);
    protocore_coap_dedup_lookup(work);
    if (CoapV.ok)
    {
        if (type == COAP_TYPE_CON)
        {
            peer_reply(peer, CoapV.bytes, CoapV.n);
        }
        return;
    }
#endif
    CoapV.msg.req = data;
    CoapV.msg.req_len = len;
    CoapV.msg.resp = COAP_CTX(work)->tx;
    CoapV.msg.resp_cap = EMBED_SIZEOF(COAP_CTX(work)->tx);
    protocore_coap_process(work);
    embed_word answered = CoapV.n;
    if (answered == 0)
    {
        return;
    }
#if PROTOCORE_ENABLE_COAP_OBSERVE
    answered = observe_answer(work, answered);
#endif
#if PROTOCORE_COAP_DEDUP_ENTRIES > 0
    CoapV.exchange.resp = COAP_CTX(work)->tx;
    CoapV.exchange.resp_len = answered;
    protocore_coap_dedup_store(work);
#endif
    peer_reply(peer, COAP_CTX(work)->tx, answered);
}

static void coap_udp_handler(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *user)
{
    (void)user;
    char ip[COAP_ENDPOINT_TEXT] = {0};
    embed_u16 port = 0;
    peer_text(peer, ip, EMBED_SIZEOF(ip), &port);
    CoapV.exchange.src_ip = ip;
    CoapV.exchange.src_port = port;
    datagram_answer(protocore_coap_span(), data, len, peer);
    CoapV.exchange.src_ip = EMBED_NULL; // the text ends with this call
}

// Bind ns->bind.port, and send its datagrams into the server. The list of observers starts empty, and the Message IDs
// start at a number that nobody can know (RFC 7252 sec 4.4).
void protocore_coap_begin(embed_u8 *work)
{
#if PROTOCORE_ENABLE_COAP_OBSERVE
    COAP_CTX(work)->port = CoapV.bind.port;
    for (embed_i32 i = 0; i < PROTOCORE_COAP_MAX_OBSERVERS; i++)
    {
        COAP_CTX(work)->obs[i].active = EMBED_FALSE;
    }
#endif
    // Explicit cast: the octets of the counter. Their order has no effect on a random number.
    RngV.fill_args.out = (embed_u8 *)&COAP_CTX(work)->next_mid;
    RngV.fill_args.len = EMBED_SIZEOF(COAP_CTX(work)->next_mid);
    Rng.fill(protocore_rng_span());
    UdpListenerV.port = CoapV.bind.port;
    UdpListenerV.bind.handler = coap_udp_handler;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());
    CoapV.ok = UdpListenerV.ok;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
CoapVars CoapV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_COAP
