// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ws_client.c
 * @brief The WebSocket Protocol (RFC 6455), client end: the opening handshake codec (sec 4), the
 *        base framing protocol (sec 5), and the one connection they run over.
 *
 * The codec halves hold nothing and work in the caller's buffer. The transport half owns one
 * connection: the outbound TCP client under it, the shared persistent client TLS session when
 * /secure/ is set, a receive ring, and the frame buffers. All of it static; no heap.
 */

#include "services/net/ws_client/ws_client.h"
#include "shared/log/log.h" // PROTOCORE_LOGD: the debug lines

#if PROTOCORE_ENABLE_WS_CLIENT

#include "cellularum_laboro/cellularum_laboro.h"              // cellul.len / cellul.starts
#include "config/mmgr_config.h"                               // MMGR_CARCER_MAX: the read bound of a set of octets
#include "crypto/rng/rng.h"                                   // Rng: the key and the Masking-key
#include "memoria_operor/memoria_operor.h"                    // memor.cpy / memor.cmp / memor.chr
#include "network_drivers/presentation/codec/base64/base64.h" // Base64.encode (RFC 4648)
#include "network_drivers/presentation/http/http_tokens/http_tokens.h" // The unfold of a header section.
#include "server/clock/clock.h"                                        // protocore_millis, pcdelay
#include "server/core/worker/worker.h"                                 // the pool the digest borrow comes from
#include "shared/utf8/utf8.h"                                          // Utf8.valid (RFC 3629)
#include "spatium/spatium.h"                                           // mmgr_span, spat.ok
#include "src/sha1.h"                                                  // sha1: the digest of the accept value
#include "verba_scribo/verba_scribo.h" // verba_scribo: the request-line and its field lines

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/transport/tcp/client/client.h" // TcpClient: the outbound transport (L4)
#endif
#ifdef PROTOCORE_WS_CLIENT_DEBUG
#endif

// ---------------------------------------------------------------------------
// Literals
// ---------------------------------------------------------------------------

// RFC 6455 sec 1.3: the GUID concatenated with |Sec-WebSocket-Key| before the SHA-1.
static const char WS_ACCEPT_GUID[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#define WSC_CONCAT_CAP 64    // |Sec-WebSocket-Key| plus the GUID, hashed in one buffer
#define WSC_FRAME_HDR_MAX 14 // 2 + an 8-octet extended length + a 4-octet Masking-key (RFC 6455 sec 5.2)
#define WSC_LEN16 126        // Payload len 126: the next 2 octets carry the length (RFC 6455 sec 5.2)
#define WSC_LEN64 127        // Payload len 127: the next 8 octets carry it (RFC 6455 sec 5.2)
#define WSC_STATUS_MIN 12    // "HTTP/1.1 101" is the shortest status-line worth reading (RFC 9112 sec 4)
#define WSC_RESP_CAP 512     // the server's opening handshake, up to the empty line ending it
#define WSC_CONNECT_TIMEOUT_MS 8000u
#define WSC_POLL_MS 5
#define WSC_PUMP_CHUNK 256
#define WSC_FIELD_NAME_CAP 32 // longer than each field name that the answer has
#define WSC_CONTROL_MAX 125u  // the payload of a control frame (RFC 6455 sec 5.5)
#define WSC_PORT_PLAIN 80u    // the default port of ws (RFC 6455 sec 3)
#define WSC_PORT_TLS 443u     // the default port of wss (RFC 6455 sec 3)

// The codes of a Close frame (RFC 6455 sec 7.4.1).
#define WSC_CLOSE_PROTOCOL 1002u
#define WSC_CLOSE_NOT_UTF8 1007u
#define WSC_CLOSE_TOO_BIG 1009u

static const mmgr_field WSC_LOG_OPEN[] = {
    {MMGR_FK_LIT, 0, EMBED_SIZEOF("[wsc] open failed (") - 1, "[wsc] open failed ("},
    MMGR_I64,
    {MMGR_FK_LIT, 0, EMBED_SIZEOF(")") - 1, ")"},
    MMGR_END};
static const mmgr_field WSC_LOG_DOWN[] = {
    {MMGR_FK_LIT, 0, EMBED_SIZEOF("[wsc] transport never came up") - 1, "[wsc] transport never came up"}, MMGR_END};
static const mmgr_field WSC_LOG_HANDSHAKE[] = {
    {MMGR_FK_LIT, 0, EMBED_SIZEOF("[wsc] handshake fail done=") - 1, "[wsc] handshake fail done="},
    MMGR_U32,
    {MMGR_FK_LIT, 0, EMBED_SIZEOF(" rlen=") - 1, " rlen="},
    MMGR_U32,
    MMGR_END};

// ---------------------------------------------------------------------------
// Typedefs
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_NET_STACK

#define WSC_RING_SIZE ((embed_word)PROTOCORE_WS_CLIENT_BUF_SIZE)
#define WSC_RING_MASK (WSC_RING_SIZE - 1u)

_Static_assert((PROTOCORE_WS_CLIENT_BUF_SIZE & (PROTOCORE_WS_CLIENT_BUF_SIZE - 1)) == 0,
               "PROTOCORE_WS_CLIENT_BUF_SIZE must be a power of two: the receive ring wraps by mask");

/**
 * @brief The one connection's compile-time storage: its transport slot, its ring and its buffers.
 *
 * All of it BSS. Thus a connection costs no heap and nothing lands on a task stack.
 */
struct WsClientStorage
{
    WsClientMessageCb on_message; ///< where a reassembled Text or Binary message is delivered
    int cid;                      ///< the outbound transport slot, or < 0 when there is none
    volatile embed_bool closed;   ///< the peer closed or the transport failed
    embed_bool established;       ///< the opening handshake completed (RFC 6455 sec 4.1)

    embed_u8 rx[WSC_RING_SIZE];  ///< inbound plaintext ring, filled by the pump
    volatile embed_word rx_head; ///< where the pump writes
    volatile embed_word rx_tail; ///< where the frame reader reads
    embed_u8 pkt[WSC_RING_SIZE]; ///< one frame copied out of the ring to parse
    embed_u8 tx[WSC_RING_SIZE];  ///< the handshake or the frame being sent

    embed_u8 msg[WSC_RING_SIZE]; ///< fragments joined into one message (RFC 6455 sec 5.4)
    embed_word msg_len;          ///< how much of it is filled
    embed_u8 msg_op;             ///< the opcode the first fragment carried
    embed_bool fragmented;       ///< a message has its first fragment and not its last one
    embed_bool ended;            ///< no frame of the server counts any more
    embed_bool closing;          ///< a Close frame went out, and this end waits for the end of the server
    embed_u32 closing_ms;        ///< when that wait began
};

#endif // PROTOCORE_HAS_NET_STACK

#if PROTOCORE_HAS_NET_STACK
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define WS_CLIENT_OFF_CTX 0u
EMBED_STATIC_ASSERT(WS_CLIENT_OFF_CTX + EMBED_SIZEOF(struct WsClientStorage) <= PROTOCORE_WS_CLIENT_BORROW,
                    "PROTOCORE_WS_CLIENT_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define WS_CLIENT_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct WsClientStorage *)(const void *)((w) + WS_CLIENT_OFF_CTX),                     \
        default: (struct WsClientStorage *)(void *)((w) + WS_CLIENT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_WS_CLIENT_BORROW persistent bytes
} WsClientOwnCtx;
static WsClientOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ws_client_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_WS_CLIENT_BORROW));
LocusCarcerum(ws_client_span_site, MMGR_MAXIMUM_SECURITY(ws_client_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ws_client_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&ws_client_span_site.ws_client_span_cells,
                                                                 PROTOCORE_WS_CLIENT_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        WS_CLIENT_CTX(s_own.borrow)->cid = -1;
    }
    return s_own.borrow;
}
#else
// No storage member: without a network stack there is no connection to own, and the codec below
// works entirely in the caller's buffers.
#endif

// ---------------------------------------------------------------------------
// The opening handshake (RFC 6455 sec 4), host-testable
// ---------------------------------------------------------------------------

// accept = base64(SHA-1(key || GUID)), the value the server's |Sec-WebSocket-Accept| must carry
// (RFC 6455 sec 1.3, sec 4.2.2 step 5).
void protocore_ws_client_accept_for_key(const embed_u8 *work)
{
    (void)work;
    char *accept = WsClientV.handshake.accept;
    const embed_word cap = WsClientV.handshake.accept_cap;
    const char *key = WsClientV.handshake.key;
    if (!accept || cap == 0)
    {
        return;
    }
    accept[0] = '\0';
    if (!key)
    {
        return;
    }
    char concat[WSC_CONCAT_CAP];
    const embed_word klen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = EMBED_SIZEOF(concat));
    const embed_word glen = EMBED_SIZEOF(WS_ACCEPT_GUID) - 1;
    if (klen + glen >= EMBED_SIZEOF(concat) || cap < PROTOCORE_WS_ACCEPT_CAP)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = concat, .src = key, .bytes = klen);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = concat + klen, .src = WS_ACCEPT_GUID, .bytes = glen);
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg,
                             .buf = (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_SHA1_WORK_BYTES,
                                                                                              protocore_secure_owner()),
                             .cap = IDEMIP_SHA1_WORK_BYTES);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return;
    }
    sha1.begin(w.buf);
    sha1.take(w.buf, (const embed_u8 *)concat, klen + glen); // the octets of the text
    Base64V.encode_args.src = sha1.finish(w.buf);
    Base64V.encode_args.src_len = IDEMIP_SHA1_LEN;
    Base64V.encode_args.dst = accept;
    Base64.encode(work);
    protocore_secure_guard()->buf_release(w.buf, protocore_secure_owner());
}

// The octets that each part of the request can have. RFC 6455 sec 3 takes the path and the query of RFC 3986, and an
// octet outside these sets would end the line or the field. A '#' in the path must be %23.
#define WSC_LETTERS "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
static const char WSC_HOST_SET[] = WSC_LETTERS "-._~%!$&'()*+,;=:[]";
static const char WSC_PATH_SET[] = WSC_LETTERS "-._~%!$&'()*+,;=:@/?";
static const char WSC_TOKEN_SET[] = WSC_LETTERS "!#$%&'*+-.^_`|~";

// Whether a text has this set of octets alone, and one of them at least.
static embed_bool has_only(const char *text, embed_word length, const char *set)
{
    return (embed_bool)(length != 0u && EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = text, .cap = length,
                                                   .other = set, .other_cap = MMGR_CARCER_MAX) >= length);
}

// Whether two texts of these lengths are the same.
static embed_bool same_text(const char *one, embed_word one_length, const char *other, embed_word other_length,
                            embed_bool ci)
{
    return (embed_bool)(one_length == other_length && one_length != 0u &&
                        EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = one, .other = other, .cap = one_length,
                                   .ci = ci) >= one_length);
}

// Whether a list with commas has this element (RFC 9110 sec 5.6.1).
static embed_bool list_has(const char *list, embed_word length, const char *element, embed_word element_length,
                           embed_bool ci)
{
    embed_word at = 0u;
    while (at < length)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = list + at, .cap = length - at, .other = " \t,",
                         .other_cap = 4u);
        const embed_word whole = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = list + at, .cap = length - at,
                                            .other = ",", .other_cap = 2u);
        const embed_word tail = EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = list + at, .cap = whole,
                                           .other = " \t", .other_cap = 3u);
        if (same_text(list + at, whole - tail, element, element_length, ci))
        {
            return EMBED_TRUE;
        }
        at += whole + 1u;
    }
    return EMBED_FALSE;
}

// Whether the subprotocols that the application offers make a good list. RFC 6455 sec 4.1: "The elements that comprise
// this value MUST be non-empty strings with characters in the range U+0021 to U+007E not including separator characters
// as defined in [RFC2616] and MUST all be unique strings."
static embed_bool offer_is_good(const char *offer, embed_word whole)
{
    embed_word at = 0u;
    while (at <= whole)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = offer + at, .cap = whole - at, .other = " \t",
                         .other_cap = 3u);
        const embed_word length = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = offer + at, .cap = whole - at,
                                             .other = ",", .other_cap = 2u);
        const embed_word name = length - EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = offer + at, .cap = length,
                                                    .other = " \t", .other_cap = 3u);
        const embed_word behind = at + length + 1u;
        if (!has_only(offer + at, name, WSC_TOKEN_SET) ||
            (behind < whole && list_has(offer + behind, whole - behind, offer + at, name, EMBED_FALSE)))
        {
            return EMBED_FALSE;
        }
        at = behind;
    }
    return EMBED_TRUE;
}

// Whether each part of the request can stand in it. RFC 6455 sec 4.1: "The components of the WebSocket URI passed into
// this algorithm (/host/, /port/, /resource name/, and /secure/ flag) MUST be valid according to the specification of
// WebSocket URIs specified in Section 3."
//
// RFC 6455 sec 3: "Fragment identifiers are meaningless in the context of WebSocket URIs and MUST NOT be used on these
// URIs."
static embed_bool request_is_good(void)
{
    const char *const host = WsClientV.handshake.host;
    const char *const path = WsClientV.handshake.resource_name;
    const char *const offer = WsClientV.handshake.subprotocol;
    if (!host || !path)
    {
        return EMBED_FALSE;
    }
    const embed_word host_length =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = host, .cap = PROTOCORE_WS_CLIENT_BUF_SIZE);
    const embed_word path_length =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PROTOCORE_WS_CLIENT_BUF_SIZE);
    const embed_word offer_length =
        offer ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = offer, .cap = PROTOCORE_WS_CLIENT_BUF_SIZE) : 0u;
    return (embed_bool)(has_only(host, host_length, WSC_HOST_SET) && path[0] == '/' &&
                        has_only(path, path_length, WSC_PATH_SET) &&
                        (offer_length == 0u || offer_is_good(offer, offer_length)));
}

// The client's opening handshake: a GET request-line (RFC 9112 sec 3) and the field lines RFC 6455
// sec 4.1 requires. A |Sec-WebSocket-Protocol| offer is emitted only when a subprotocol is named,
// and the server echoes the one it selected. Null or empty omits the field line.
//
// RFC 6455 sec 4.1: "The method of the request MUST be GET, and the HTTP version MUST be at least 1.1."
//
// RFC 6455 sec 4.1: "The request MUST contain an |Upgrade| header field whose value MUST include the"
//
// RFC 6455 sec 4.1: "The request MUST contain a |Connection| header field whose value MUST include the"
//
// RFC 6455 sec 4.1: "The request MUST include a header field with the name |Sec-WebSocket-Key|."
//
// RFC 6455 sec 4.1: "The value of this header field MUST be 13."
//
// RFC 6455 sec 4.1: "The handshake MUST be a valid HTTP request as specified by [RFC2616]."
//
// RFC 6455 sec 4.1: "part of the request MUST match the /resource name/ defined in Section 3 (a relative URI)"
//
// RFC 6455 sec 4.1: "The request MUST include a header field with the name |Sec-WebSocket-Version|."
void protocore_ws_client_build_opening_handshake(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = WsClientV.buf.out;
    const embed_word cap = WsClientV.buf.cap;
    const char *host = WsClientV.handshake.host;
    const char *resource_name = WsClientV.handshake.resource_name;
    const char *key = WsClientV.handshake.key;
    const char *subprotocol = WsClientV.handshake.subprotocol;
    WsClientV.n = 0;
    if (!out || !key || !request_is_good())
    {
        return;
    }
    char *const sb_out = (char *)out;
    embed_word sb = 0;
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb, .text = "GET ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb, .text = resource_name);
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb,
                    .text = " HTTP/1.1\r\nHost: ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb, .text = host);
    // RFC 6455 sec 4.1: "The request MUST contain a |Host| header field whose value contains /host/ plus optionally
    // ':' followed by /port/ (when not using the default port)".
    const embed_u16 port = WsClientV.handshake.port;
    if (port != 0u && port != (WsClientV.handshake.secure ? WSC_PORT_TLS : WSC_PORT_PLAIN))
    {
        sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb, .text = ":");
        sb = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = sb_out, .cap = cap, .at = sb, .val = port);
    }
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb,
                    .text = "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb, .text = key);
    if (subprotocol && subprotocol[0])
    {
        sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb,
                        .text = "\r\nSec-WebSocket-Protocol: ");
        sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb, .text = subprotocol);
    }
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb,
                    .text = "\r\nSec-WebSocket-Version: 13\r\n\r\n");
    const embed_word n = EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_out, .cap = cap, .at = sb);
    if (EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = sb_out, .cap = cap, .at = sb))
    {
        WsClientV.n = n;
    }
}

// The value of the first field line at or behind @p from with the name @p name, and its length with no space around it.
// EMBED_NULL when no line has the name. A field line is "field-name ':' OWS field-value OWS" (RFC 9112 sec 5), and the
// case of a field name does not count (RFC 9110 sec 5.1).
static const char *field_value(const char *from, const char *end, const char *name, embed_word *length)
{
    const embed_word name_length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = WSC_FIELD_NAME_CAP);
    embed_word step = 1u;
    const char *line = from;
    while (line < end && step != 0u)
    {
        const embed_word left = (embed_word)(end - line);
        const embed_word whole =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = line, .cap = left, .other = "\r\n", .other_cap = 3u);
        if (whole > name_length && line[name_length] == ':' &&
            EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = line, .other = name, .cap = name_length + 1u,
                       .ci = EMBED_TRUE))
        {
            const char *const value = line + name_length + 1u;
            const embed_word room = whole - name_length - 1u;
            const embed_word lead =
                EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = value, .cap = room, .other = " \t", .other_cap = 3u);
            const embed_word tail = EMBED_CALL(cellul.span_last, CatenaFinitaCfg, .src = value + lead,
                                               .cap = room - lead, .other = " \t", .other_cap = 3u);
            *length = room - lead - tail;
            return value + lead;
        }
        step = whole + EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = line + whole, .cap = left - whole,
                                  .other = "\r\n", .other_cap = 3u);
        line += step;
    }
    *length = 0u;
    return EMBED_NULL;
}

// The one value of a field that stands in the answer one time at most. False when it is there two times.
//
// RFC 6455 sec 11.3.2: "the |Sec-WebSocket-Extensions| header field MUST NOT appear more than once in an HTTP
// response."
//
// RFC 6455 sec 11.3.3: "The |Sec-WebSocket-Accept| header MUST NOT appear more than once in an HTTP response."
//
// RFC 6455 sec 11.3.4: "the |Sec-WebSocket-Protocol| header field MUST NOT appear more than once in an HTTP
// response."
static embed_bool one_field(const char *from, const char *end, const char *name, const char **value, embed_word *length)
{
    *value = field_value(from, end, name, length);
    embed_word second = 0u;
    return (embed_bool)(*value == EMBED_NULL || field_value(*value + *length, end, name, &second) == EMBED_NULL);
}

// Whether the server took nothing that the client did not offer. RFC 6455 sec 4.1: "If the response includes a
// |Sec-WebSocket-Extensions| header field and this header field indicates the use of an extension that was not present
// in the client's handshake (the server has indicated an extension not requested by the client), the client MUST _Fail
// the WebSocket Connection_." This client offers no extension. The same section has the rule for a subprotocol: "If the
// response includes a |Sec-WebSocket-Protocol| header field and this header field indicates the use of a subprotocol
// that was not present in the client's handshake (the server has indicated a subprotocol not requested by the client),
// the client MUST _Fail the WebSocket Connection_."
static embed_bool server_took_the_offer(const char *from, const char *end)
{
    const char *value = EMBED_NULL;
    embed_word length = 0u;
    if (!one_field(from, end, "Sec-WebSocket-Extensions", &value, &length) || length != 0u)
    {
        return EMBED_FALSE;
    }
    if (!one_field(from, end, "Sec-WebSocket-Protocol", &value, &length))
    {
        return EMBED_FALSE;
    }
    const char *const offer = WsClientV.handshake.subprotocol;
    const embed_word offer_length =
        offer ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = offer, .cap = PROTOCORE_WS_CLIENT_BUF_SIZE) : 0u;
    return (embed_bool)(value == EMBED_NULL || list_has(offer, offer_length, value, length, EMBED_FALSE));
}

// The server's opening handshake. RFC 6455 sec 4.1: "If the response lacks an |Upgrade| header field or the |Upgrade|
// header field contains a value that is not an ASCII case- insensitive match for the value 'websocket', the client MUST
// _Fail the WebSocket Connection_." And: "If the response lacks a |Connection| header field or the |Connection| header
// field doesn't contain a token that is an ASCII case-insensitive match for the value 'Upgrade', the client MUST _Fail
// the WebSocket Connection_." The status is 101 (RFC 9110 sec 15.2.2), and the accept value is that of the key.
//
// RFC 6455 sec 4.1: "The client MUST validate the server's response as follows"
//
// RFC 6455 sec 4.1: "If the server's response does not conform to the requirements for the server's handshake as
// defined in this section and in Section 4.2.2, the client MUST _Fail the WebSocket Connection_."
void protocore_ws_client_check_server_handshake(const embed_u8 *work)
{
    (void)work;
    const char *const text = (const char *)WsClientV.buf.in;
    const embed_word whole = WsClientV.buf.avail;
    const char *const accept = WsClientV.handshake.accept;
    WsClientV.ok = EMBED_FALSE;
    if (!text || whole <= WSC_STATUS_MIN || !accept ||
        !EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = text, .other = "HTTP/1.1 101", .cap = whole) ||
        (text[WSC_STATUS_MIN] != ' ' && text[WSC_STATUS_MIN] != '\r'))
    {
        return;
    }
    const char *const end = text + whole;
    const char *const from = EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = text, .cap = whole, .byte = '\n');
    if (!from)
    {
        return;
    }
    const char *value = EMBED_NULL;
    embed_word length = 0u;
    if (!one_field(from, end, "Upgrade", &value, &length) ||
        !same_text(value, length, "websocket", EMBED_SIZEOF("websocket") - 1u, EMBED_TRUE))
    {
        return;
    }
    embed_bool upgrade = EMBED_FALSE;
    value = field_value(from, end, "Connection", &length);
    while (value && !upgrade)
    {
        upgrade = list_has(value, length, "Upgrade", EMBED_SIZEOF("Upgrade") - 1u, EMBED_TRUE);
        value = field_value(value + length, end, "Connection", &length);
    }
    if (!upgrade || !server_took_the_offer(from, end))
    {
        return;
    }
    const embed_word accept_length =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = accept, .cap = PROTOCORE_WS_ACCEPT_CAP);
    WsClientV.ok = (embed_bool)(one_field(from, end, "Sec-WebSocket-Accept", &value, &length) &&
                                same_text(value, length, accept, accept_length, EMBED_FALSE));
}

// ---------------------------------------------------------------------------
// The base framing protocol (RFC 6455 sec 5), host-testable
// ---------------------------------------------------------------------------

// One FIN frame: FIN and the 4-bit opcode, the Payload len in its short, 16-bit or 64-bit form, the
// 4-octet Masking-key, then Payload data XORed with octet i modulo 4 of that key (sec 5.2, sec 5.3).
//
// RFC 6455 sec 5.3: "A masked frame MUST have the field frame-masked set to 1, as defined in Section 5.2."
//
// RFC 6455 sec 5.2: "Note that in all cases, the minimal number of bytes MUST be used to encode the length"
//
// RFC 6455 sec 5.1: "a client MUST mask all frames that it sends to the server"
//
// RFC 6455 sec 6.1: "An endpoint MUST encapsulate the /data/ in a WebSocket frame as defined in Section 5.2."
//
// RFC 6455 sec 6.1: "The opcode (frame-opcode) of the first frame containing the data MUST be set to the appropriate
// value from Section 5.2 for data that is to be interpreted by the recipient as text or binary data."
void protocore_ws_client_build_frame(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = WsClientV.buf.out;
    const embed_word cap = WsClientV.buf.cap;
    const embed_u8 opcode = WsClientV.frame.opcode;
    const embed_u8 *payload = WsClientV.frame.payload;
    const embed_word len = WsClientV.frame.payload_len;
    const embed_u8 *masking_key = WsClientV.frame.masking_key;
    WsClientV.n = 0;
    if (!out || !masking_key)
    {
        return;
    }
    embed_word hdr = 2 + 4; // the two fixed octets and the Masking-key
    if (len >= WSC_LEN16 && len < 65536)
    {
        hdr += 2;
    }
    else if (len >= 65536)
    {
        hdr += 8;
    }
    if (hdr + len > cap)
    {
        return;
    }

    embed_word i = 0;
    out[i++] = (embed_u8)(0x80u | (opcode & 0x0Fu));
    if (len < WSC_LEN16)
    {
        out[i++] = (embed_u8)(0x80u | len);
    }
    else if (len < 65536)
    {
        out[i++] = (embed_u8)(0x80u | WSC_LEN16);
        out[i++] = (embed_u8)(len >> 8);
        out[i++] = (embed_u8)(len & 0xFFu);
    }
    else
    {
        out[i++] = (embed_u8)(0x80u | WSC_LEN64);
        for (int s = 56; s >= 0; s -= 8)
        {
            out[i++] = (embed_u8)((embed_u64)len >> s);
        }
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + i, .src = masking_key, .bytes = 4);
    i += 4;
    for (embed_word j = 0; j < len; j++)
    {
        out[i + j] = (embed_u8)(payload[j] ^ masking_key[j & 3]);
    }
    WsClientV.n = i + len;
}

// One inbound frame's header, read back into the frame members (RFC 6455 sec 5.2). It fills them as soon as the header
// is whole. It gives false while fewer octets than the whole frame are present.
void protocore_ws_client_parse_frame(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = WsClientV.buf.in;
    const embed_word avail = WsClientV.buf.avail;
    WsClientV.ok = EMBED_FALSE;
    WsClientV.frame.consumed = 0u;
    if (!buf || avail < 2)
    {
        return;
    }
    const embed_u8 b0 = buf[0];
    const embed_u8 b1 = buf[1];
    const embed_bool masked = (b1 & 0x80) != 0;
    embed_u64 len = b1 & 0x7F;
    embed_word off = 2;
    if (len == WSC_LEN16)
    {
        if (avail < off + 2)
        {
            return;
        }
        len = ((embed_u64)buf[off] << 8) | buf[off + 1];
        off += 2;
    }
    else if (len == WSC_LEN64)
    {
        if (avail < off + 8)
        {
            return;
        }
        embed_u64 v = 0;
        for (embed_word s = 0u; s < 8u; s++)
        {
            v = (v << 8) | buf[off + s];
        }
        len = v;
        off += 8;
    }
    if (masked)
    {
        off += 4; // The key is a part of the header, and the reader of the connection refuses the frame.
    }
    WsClientV.frame.opcode = (embed_u8)(b0 & 0x0F);
    WsClientV.frame.fin = (b0 & 0x80) != 0;
    WsClientV.frame.rsv = (embed_u8)(b0 & 0x70u);
    WsClientV.frame.masked = masked;
    WsClientV.frame.payload_off = off;
    // A length above 32 bits does not fit an embed_word of the boards, and no buffer holds it. PROTOCORE_WORD_MAX
    // stands for it.
    const embed_bool counts = (embed_bool)(len <= 0xFFFFFFFFu - WSC_FRAME_HDR_MAX);
    WsClientV.frame.payload_len = counts ? (embed_word)len : PROTOCORE_WORD_MAX;
    WsClientV.frame.consumed = counts ? off + (embed_word)len : PROTOCORE_WORD_MAX;
    WsClientV.ok = (embed_bool)(counts && avail >= WsClientV.frame.consumed);
}

// ---------------------------------------------------------------------------
// The connection: the outbound transport, and wss:// over the persistent client TLS session
// ---------------------------------------------------------------------------
#if PROTOCORE_HAS_NET_STACK

// The time now. Clock.ms alone is the time of the last reading.
static embed_u32 now_ms(void)
{
    Clock.millis(Clock.internal);
    return Clock.ms;
}

static embed_word ring_avail(embed_u8 *work)
{
    return (WS_CLIENT_CTX(work)->rx_head + WSC_RING_SIZE - WS_CLIENT_CTX(work)->rx_tail) & WSC_RING_MASK;
}

static embed_u8 ring_peek(embed_u8 *work, embed_word i)
{
    return WS_CLIENT_CTX(work)->rx[(WS_CLIENT_CTX(work)->rx_tail + i) & WSC_RING_MASK];
}

static void ring_advance(embed_u8 *work, embed_word n)
{
    WS_CLIENT_CTX(work)->rx_tail = (WS_CLIENT_CTX(work)->rx_tail + n) & WSC_RING_MASK;
}

static void ring_copy(embed_u8 *work, embed_u8 *dst, embed_word n)
{
    for (embed_word i = 0; i < n; i++)
    {
        dst[i] = WS_CLIENT_CTX(work)->rx[(WS_CLIENT_CTX(work)->rx_tail + i) & WSC_RING_MASK];
    }
}

static void ring_write(embed_u8 *work, const embed_u8 *src, embed_word n)
{
    for (embed_word i = 0; i < n; i++)
    {
        WS_CLIENT_CTX(work)->rx[WS_CLIENT_CTX(work)->rx_head] = src[i];
        WS_CLIENT_CTX(work)->rx_head = (WS_CLIENT_CTX(work)->rx_head + 1) & WSC_RING_MASK;
    }
}

static embed_bool ws_tx_plain(embed_u8 *work, const embed_u8 *data, embed_word len)
{
    TcpClientV.cid = WS_CLIENT_CTX(work)->cid;
    TcpClientV.io.data = data;
    TcpClientV.io.len = len;
    TcpClient.send(protocore_tcp_client_span());
    return TcpClientV.ok;
}

// Drain plaintext octets from the transport slot into the receive ring.
static void ws_pump_plain(embed_u8 *work)
{
    embed_u8 tmp[WSC_PUMP_CHUNK];
    embed_word room = (WSC_RING_SIZE - 1) - ring_avail(work);
    while (room != 0u)
    {
        TcpClientV.cid = WS_CLIENT_CTX(work)->cid;
        TcpClientV.io.buf = tmp;
        TcpClientV.io.cap = room < EMBED_SIZEOF(tmp) ? room : EMBED_SIZEOF(tmp);
        TcpClient.read(protocore_tcp_client_span());
        const embed_word n = TcpClientV.n;
        if (n == 0)
        {
            TcpClientV.cid = WS_CLIENT_CTX(work)->cid;
            TcpClient.is_closed(protocore_tcp_client_span());
            if (TcpClientV.ok)
            {
                WS_CLIENT_CTX(work)->closed = EMBED_TRUE;
            }
            break;
        }
        ring_write(work, tmp, n);
        room = (WSC_RING_SIZE - 1) - ring_avail(work);
    }
}

static void ws_pump(embed_u8 *work)
{
    ws_pump_plain(work);
}

// Send framed octets. The TCP client seals them when /secure/ is set.
static embed_bool ws_tx(embed_u8 *work, const embed_u8 *data, embed_word len)
{
    return ws_tx_plain(work, data, len);
}

// Frame and send with a Masking-key drawn fresh per frame from the CSPRNG (RFC 6455 sec 5.3,
// sec 10.3).
//
// RFC 6455 sec 6.1: "If the data is being sent by the client, the frame(s) MUST be masked as defined in Section 5.3."
//
// RFC 6455 sec 6.1: "The endpoint MUST ensure the WebSocket connection is in the OPEN state"
//
// RFC 6455 sec 5.3: "When preparing a masked frame, the client MUST pick a fresh masking key from the set of allowed
// 32-bit values."
//
// RFC 6455 sec 10.3: "Clients MUST choose a new masking key for each frame, using an algorithm that cannot be predicted
// by end applications that provide data."
//
// RFC 6455 sec 5.3: "the masking key MUST be derived from a strong source of entropy"
static embed_bool ws_emit_frame(embed_u8 *work, embed_u8 opcode, const embed_u8 *payload, embed_word len)
{
    if (!WS_CLIENT_CTX(work)->established)
    {
        return EMBED_FALSE;
    }
    embed_u32 frame_mask = 0u;                    // a masking key has four octets
    RngV.fill_args.out = (embed_u8 *)&frame_mask; // explicit cast: the word as its octets
    RngV.fill_args.len = EMBED_SIZEOF(frame_mask);
    Rng.fill(protocore_rng_span());
    WsClientV.frame.opcode = opcode;
    WsClientV.frame.payload = payload;
    WsClientV.frame.payload_len = len;
    WsClientV.frame.masking_key = (const embed_u8 *)&frame_mask; // explicit cast: the word as its octets
    WsClientV.buf.out = WS_CLIENT_CTX(work)->tx;
    WsClientV.buf.cap = EMBED_SIZEOF(WS_CLIENT_CTX(work)->tx);
    protocore_ws_client_build_frame(work);
    const embed_word n = WsClientV.n;
    return n != 0 && ws_tx(work, WS_CLIENT_CTX(work)->tx, n);
}

// Close the transport, and the TLS session with it.
//
// RFC 6455 sec 5.5.1: "After both sending and receiving a Close message, an endpoint considers the WebSocket connection
// closed and MUST close the underlying TCP connection."
//
// RFC 6455 sec 7.1.1: "An endpoint SHOULD use a method that cleanly closes the TCP connection, as well as the TLS
// session, if applicable, discarding any trailing bytes that may have been received."
static void ws_close_transport(embed_u8 *work)
{
    if (WS_CLIENT_CTX(work)->cid >= 0)
    {
        TcpClientV.cid = WS_CLIENT_CTX(work)->cid;
        TcpClient.close(protocore_tcp_client_span());
    }
    WS_CLIENT_CTX(work)->cid = -1;
    WS_CLIENT_CTX(work)->established = EMBED_FALSE;
    WS_CLIENT_CTX(work)->closing = EMBED_FALSE;
}

// Sends a Close frame, and starts the wait for the server. The application sends nothing behind it.
//
// RFC 6455 sec 5.5.1: "the client SHOULD wait for the server to close the connection but MAY close the connection
// at any time after sending and receiving a Close message"
static void ws_send_close(embed_u8 *work, const embed_u8 *body, embed_word length)
{
    ws_emit_frame(work, (embed_u8)WSC_OP_CLOSE, body, length);
    WS_CLIENT_CTX(work)->established = EMBED_FALSE;
    WS_CLIENT_CTX(work)->closing = EMBED_TRUE;
    WS_CLIENT_CTX(work)->closing_ms = now_ms();
}

// Sends a Close frame, and takes no more frames.
static void ws_end(embed_u8 *work, const embed_u8 *body, embed_word length)
{
    WS_CLIENT_CTX(work)->ended = EMBED_TRUE;
    if (!WS_CLIENT_CTX(work)->closing)
    {
        ws_send_close(work, body, length);
    }
}

// RFC 6455 sec 7.1.7: "An endpoint MUST NOT continue to attempt to process data (including a responding Close frame)
// from the remote endpoint after being instructed to _Fail the WebSocket Connection_."
//
// RFC 6455 sec 7.1.7: "the endpoint SHOULD send a Close frame with an appropriate status code (Section 7.4) before
// proceeding to _Close the WebSocket Connection_."
//
// RFC 6455 sec 10.7: "If the invalid data was received after a successful WebSocket handshake, the endpoint SHOULD send
// a Close frame with an appropriate status code (Section 7.4) before proceeding to _Close the WebSocket Connection_."
//
// RFC 6455 sec 7.1.7: "the client MUST _Close the WebSocket Connection_, and MAY report the problem to the user"
static void ws_fail(embed_u8 *work, embed_u16 code)
{
    embed_u8 *const body = WS_CLIENT_CTX(work)->pkt; // The frame in it does not count any more.
    body[0] = (embed_u8)(code >> 8);
    body[1] = (embed_u8)code; // The low 8 bits of the code.
    ws_end(work, body, 2u);
}

static embed_bool is_utf8(const embed_u8 *work, const embed_u8 *text, embed_word length)
{
    Utf8V.args.s = text;
    Utf8V.args.n = length;
    Utf8.valid(work);
    return Utf8V.ok;
}

// Gives a whole message to the application. RFC 6455 sec 8.1: "When an endpoint is to interpret a byte stream as UTF-8
// but finds that the byte stream is not, in fact, a valid UTF-8 stream, that endpoint MUST _Fail the WebSocket
// Connection_."
//
// RFC 6455 sec 5.6: "the whole message MUST contain valid UTF-8."
static void ws_deliver(embed_u8 *work, embed_u8 opcode, const embed_u8 *payload, embed_word length)
{
    if (opcode == (embed_u8)WSC_OP_TEXT && !is_utf8(work, payload, length))
    {
        ws_fail(work, WSC_CLOSE_NOT_UTF8);
        return;
    }
    if (WS_CLIENT_CTX(work)->on_message)
    {
        WS_CLIENT_CTX(work)->on_message(opcode, payload, length);
    }
}

static embed_bool is_control(embed_u8 opcode)
{
    return (embed_bool)((opcode & 0x08u) != 0u);
}

// What the header alone says against a frame: the code of the Close frame, or 0.
//
// RFC 6455 sec 5.1: "A client MUST close a connection if it detects a masked frame."
// RFC 6455 sec 5.2: "If a nonzero value is received and none of the negotiated extensions defines the meaning of such a
// nonzero value, the receiving endpoint MUST _Fail the WebSocket Connection_."
// RFC 6455 sec 5.2: "If an unknown opcode is received, the receiving endpoint MUST _Fail the WebSocket Connection_."
// RFC 6455 sec 5.4: "The fragments of one message MUST NOT be interleaved between the fragments of another message
// unless an extension has been negotiated that can interpret the interleaving." RFC 6455 sec 5.5: "All control frames
// MUST have a payload length of 125 bytes or less and MUST NOT be fragmented." RFC 6455 sec 10.4: "Implementations that
// have implementation- and/or platform-specific limitations regarding the frame size or total message size after
// reassembly from multiple frames MUST protect themselves against exceeding those limits."
//
// RFC 6455 sec 5.2: "MUST be 0 unless an extension is negotiated that defines meanings for non-zero values."
//
// RFC 6455 sec 5.4: "Control frames themselves MUST NOT be fragmented."
//
// RFC 6455 sec 10.7: "Incoming data MUST always be validated by both clients and servers."
static embed_u16 ws_header_error(embed_u8 *work)
{
    const embed_u8 opcode = WsClientV.frame.opcode;
    const embed_bool fragmented = WS_CLIENT_CTX(work)->fragmented;
    if (WsClientV.frame.masked || WsClientV.frame.rsv != 0u)
    {
        return WSC_CLOSE_PROTOCOL;
    }
    if (is_control(opcode))
    {
        const embed_bool known = (embed_bool)(opcode <= (embed_u8)WSC_OP_PONG);
        const embed_bool one_short_frame =
            (embed_bool)(WsClientV.frame.fin && WsClientV.frame.payload_len <= WSC_CONTROL_MAX);
        return known && one_short_frame ? 0u : WSC_CLOSE_PROTOCOL;
    }
    if (opcode > (embed_u8)WSC_OP_BINARY || (opcode == (embed_u8)WSC_OP_CONT) != (fragmented != 0))
    {
        return WSC_CLOSE_PROTOCOL;
    }
    // The ring holds one octet less than its size, and the fragments of a message go into one buffer of that size.
    const embed_word before = fragmented ? WS_CLIENT_CTX(work)->msg_len : 0u;
    const embed_bool fits =
        (embed_bool)(WsClientV.frame.consumed < WSC_RING_SIZE &&
                     before + WsClientV.frame.payload_len <= EMBED_SIZEOF(WS_CLIENT_CTX(work)->msg));
    return fits ? 0u : WSC_CLOSE_TOO_BIG;
}

// Whether a Close frame can carry this code. RFC 6455 sec 7.4.1 reserves 1004, 1005, 1006 and 1015. Sec 7.4.2 gives
// 3000 to 4999 to libraries and applications. The registry of sec 11.7 goes up to 1014.
static embed_bool is_close_code(embed_u16 code)
{
    return (embed_bool)((code >= 1000u && code <= 1003u) || (code >= 1007u && code <= 1014u) ||
                        (code >= 3000u && code <= 4999u));
}

// RFC 6455 sec 5.5.1: "If an endpoint receives a Close frame and did not previously send a Close frame, the endpoint
// MUST send a Close frame in response." The response has the code of the server. And: "If there is a body, the first
// two bytes of the body MUST be a 2-byte unsigned integer (in network byte order) representing a status code with value
// /code/ defined in Section 7.4."
//
// RFC 6455 sec 7.4.1: "1005 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
//
// RFC 6455 sec 7.4.1: "1006 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
//
// RFC 6455 sec 7.4.1: "1015 is a reserved value and MUST NOT be set as a status code in a Close control frame by an
// endpoint."
static void ws_take_close(embed_u8 *work, const embed_u8 *body, embed_word length)
{
    if (length == 0u)
    {
        ws_end(work, EMBED_NULL, 0u);
        return;
    }
    if (length == 1u || !is_close_code((embed_u16)((embed_u16)(body[0] << 8) | body[1])))
    {
        ws_fail(work, WSC_CLOSE_PROTOCOL);
        return;
    }
    if (!is_utf8(work, body + 2, length - 2u))
    {
        ws_fail(work, WSC_CLOSE_NOT_UTF8);
        return;
    }
    ws_end(work, body, 2u);
}

// One frame whose header has no error: join fragments (sec 5.4), and answer Ping with Pong that carries the same
// Application data (sec 5.5.2, sec 5.5.3).
//
// RFC 6455 sec 5.4: "An endpoint MUST be capable of handling control frames in the middle of a fragmented message."
//
// RFC 6455 sec 5.4: "Clients and servers MUST support receiving both fragmented and unfragmented messages."
//
// RFC 6455 sec 5.5.2: "Upon receipt of a Ping frame, an endpoint MUST send a Pong frame in response, unless it already
// received a Close frame."
//
// RFC 6455 sec 5.4: "Message fragments MUST be delivered to the recipient in the order sent by the sender."
//
// RFC 6455 sec 6.2: "If a control frame (Section 5.5) is received, the frame MUST be handled as defined by Section
// 5.5."
//
// RFC 6455 sec 6.2: "Upon receiving a data frame (Section 5.6), the endpoint MUST note the /type/ of the data as
// defined by the opcode (frame-opcode) from Section 5.2."
//
// RFC 6455 sec 6.2: "Subsequent data frames MUST be interpreted as belonging to a new WebSocket message."
static void ws_handle_frame(embed_u8 *work, embed_u8 opcode, embed_bool fin, const embed_u8 *payload, embed_word length)
{
    if (opcode == (embed_u8)WSC_OP_CLOSE)
    {
        ws_take_close(work, payload, length);
        return;
    }
    if (opcode == (embed_u8)WSC_OP_PING)
    {
        ws_emit_frame(work, (embed_u8)WSC_OP_PONG, payload, length); // it sends nothing behind a Close frame
        return;
    }
    if (is_control(opcode))
    {
        return; // Pong
    }
    if (opcode != (embed_u8)WSC_OP_CONT)
    {
        if (fin)
        {
            ws_deliver(work, opcode, payload, length); // an unfragmented message is one frame
            return;
        }
        WS_CLIENT_CTX(work)->msg_op = opcode; // the first fragment
        WS_CLIENT_CTX(work)->msg_len = 0u;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = WS_CLIENT_CTX(work)->msg + WS_CLIENT_CTX(work)->msg_len, .src = payload,
               .bytes = length);
    WS_CLIENT_CTX(work)->msg_len += length;
    WS_CLIENT_CTX(work)->fragmented = (embed_bool)!fin;
    if (fin)
    {
        ws_deliver(work, WS_CLIENT_CTX(work)->msg_op, WS_CLIENT_CTX(work)->msg, WS_CLIENT_CTX(work)->msg_len);
    }
}

// RFC 6455 sec 6.2: read what arrived and process each complete frame in it. A message sink can start another
// connection, and the frames behind that message then go. When the sink only closes, they still arrive.
//
// RFC 6455 sec 6.2: "Incoming data MUST be parsed as WebSocket frames as defined in Section 5.2."
static void ws_process_rx(embed_u8 *work)
{
    ws_pump(work);
    while (WS_CLIENT_CTX(work)->cid >= 0 && !WS_CLIENT_CTX(work)->ended)
    {
        const embed_word avail = ring_avail(work);
        // A frame header is at most WSC_FRAME_HDR_MAX octets. Thus peeking that many is enough to
        // parse one; the parse is handed the ring's real count to test the frame's completeness.
        embed_u8 hdr[WSC_FRAME_HDR_MAX];
        const embed_word hn = avail < EMBED_SIZEOF(hdr) ? avail : EMBED_SIZEOF(hdr);
        for (embed_word i = 0; i < hn; i++)
        {
            hdr[i] = ring_peek(work, i);
        }
        WsClientV.buf.in = hdr;
        WsClientV.buf.avail = avail;
        protocore_ws_client_parse_frame(work);
        WsClientV.buf.in = EMBED_NULL; // the header array ends with this turn
        const embed_word consumed = WsClientV.frame.consumed;
        if (consumed == 0u)
        {
            return; // the header has not fully arrived
        }
        const embed_u16 error = ws_header_error(work);
        if (error != 0u)
        {
            ws_fail(work, error);
            return;
        }
        if (!WsClientV.ok)
        {
            return; // the frame has not fully arrived
        }
        const embed_u8 opcode = WsClientV.frame.opcode;
        const embed_bool fin = WsClientV.frame.fin;
        const embed_word off = WsClientV.frame.payload_off;
        const embed_word plen = WsClientV.frame.payload_len;
        ring_copy(work, WS_CLIENT_CTX(work)->pkt, consumed);
        ring_advance(work, consumed);
        ws_handle_frame(work, opcode, fin, WS_CLIENT_CTX(work)->pkt + off, plen);
    }
}

void protocore_ws_client_on_message(embed_u8 *work)
{
    WS_CLIENT_CTX(work)->on_message = WsClientV.msg.on_message;
}

// RFC 6455 sec 4.1: dial /host/ and /port/, raise TLS when /secure/ is set, send the client's
// opening handshake and verify the server's. The connection is established when that verifies.
//
// RFC 6455 sec 4.1: "If any of the components are invalid, the client MUST _Fail the WebSocket Connection_ and abort
// these steps."
//
// RFC 6455 sec 4.1: "There MUST be no more than one connection in a CONNECTING state."
//
// RFC 6455 sec 4.1: "If the connection could not be opened, either because a direct connection failed or because any
// proxy used returned an error, then the client MUST _Fail the WebSocket Connection_ and abort the connection attempt."
//
// RFC 6455 sec 4.1: "Once a connection to the server has been established (including a connection via a proxy or over a
// TLS-encrypted tunnel), the client MUST send an opening handshake to the server."
//
// RFC 6455 sec 4.1: "If /secure/ is true, the client MUST perform a TLS handshake over the connection after opening the
// connection and before sending the handshake data"
//
// RFC 6455 sec 4.1: "If this fails (e.g., the server's certificate could not be verified), then the client MUST _Fail
// the WebSocket Connection_ and abort the connection."
//
// RFC 6455 sec 4.1: "all further communication on this channel MUST run through the encrypted tunnel"
//
// RFC 6455 sec 4.1: "Clients MUST use the Server Name Indication extension in the TLS handshake"
//
// RFC 6455 sec 10.6: "WebSocket implementations MUST support TLS"
//
// RFC 6455 sec 4.1: "The value of this header field MUST be a nonce consisting of a randomly selected 16-byte value
// that has been base64-encoded"
//
// RFC 6455 sec 4.1: "The nonce MUST be selected randomly for each connection."
//
// RFC 6455 sec 4.1: "the client MUST wait until that connection has been established or for that connection to have
// failed."
//
// RFC 6455 sec 4.1: "the client MUST serialize them so that there is no more than one connection at a time running
// through the following steps."
//
// RFC 6455 sec 4.1: "the client MUST wait for a response from the server before sending any further data."
void protocore_ws_client_connect(embed_u8 *work)
{
    const char *host = WsClientV.handshake.host;
    const embed_u16 port = WsClientV.handshake.port;
    const embed_bool secure = WsClientV.handshake.secure;
    WsClientV.ok = EMBED_FALSE;
    if (!request_is_good())
    {
        return;
    }
    // One connection at a time. A new one ends the connection that is open, with no wait for its server.
    if (WS_CLIENT_CTX(work)->established)
    {
        ws_send_close(work, EMBED_NULL, 0u);
    }
    ws_close_transport(work);
    WsClientV.ok = EMBED_FALSE;
    WS_CLIENT_CTX(work)->rx_head = 0;
    WS_CLIENT_CTX(work)->rx_tail = 0;
    WS_CLIENT_CTX(work)->closed = EMBED_FALSE;
    WS_CLIENT_CTX(work)->established = EMBED_FALSE;
    WS_CLIENT_CTX(work)->msg_len = 0;
    WS_CLIENT_CTX(work)->fragmented = EMBED_FALSE;
    WS_CLIENT_CTX(work)->ended = EMBED_FALSE;
    WS_CLIENT_CTX(work)->closing = EMBED_FALSE;

    const embed_u32 began = now_ms();

    // The name of the server resolves first, a step at a time, inside the same deadline. Then the dial opens the
    // connection to the address.
    for (;;)
    {
        DialV.dial.host = host;
        DialV.dial.port = port;
        DialV.dial.timeout_ms = WSC_CONNECT_TIMEOUT_MS;
        DialV.dial.secure = secure;
        Dial.open(protocore_tcp_client_span());
        if (DialV.state != PROTOCORE_DNS_BUSY || now_ms() - began >= WSC_CONNECT_TIMEOUT_MS)
        {
            break;
        }
        pcdelay(WSC_POLL_MS);
    }
    WS_CLIENT_CTX(work)->cid = (DialV.state == PROTOCORE_DNS_BUSY) ? -1 : DialV.i32;
    if (WS_CLIENT_CTX(work)->cid < 0)
    {
        PROTOCORE_LOGD(WSC_LOG_OPEN, ((const mmgr_fval[]){MMGR_VI64(WS_CLIENT_CTX(work)->cid)}), 1);
        return;
    }

    // The open returns before the connection exists: step it until the slot reports the handshake
    // complete, reports itself closed, or the deadline passes.
    embed_bool up = EMBED_FALSE;
    embed_bool closed = EMBED_FALSE;
    while (!closed && now_ms() - began < WSC_CONNECT_TIMEOUT_MS)
    {
        TcpClientV.cid = WS_CLIENT_CTX(work)->cid;
        TcpClient.connected(protocore_tcp_client_span());
        up = TcpClientV.ok;
        if (up)
        {
            break;
        }
        TcpClientV.cid = WS_CLIENT_CTX(work)->cid;
        TcpClient.is_closed(protocore_tcp_client_span());
        closed = TcpClientV.ok;
        if (!closed)
        {
            pcdelay(WSC_POLL_MS);
        }
    }
    if (!up)
    {
        PROTOCORE_LOGD(WSC_LOG_DOWN, EMBED_NULL, 0);
        ws_close_transport(work);
        return;
    }

    // |Sec-WebSocket-Key| is 16 fresh random octets, base64-encoded (RFC 6455 sec 4.1); the accept
    // it implies is computed now and compared against the field the server sends back.
    embed_u8 key_raw[16];
    RngV.fill_args.out = key_raw;
    RngV.fill_args.len = EMBED_SIZEOF(key_raw);
    Rng.fill(protocore_rng_span());
    char key_b64[PROTOCORE_WS_KEY_CAP];
    Base64V.encode_args.src = key_raw;
    Base64V.encode_args.src_len = EMBED_SIZEOF(key_raw);
    Base64V.encode_args.dst = key_b64;
    Base64.encode(work);
    char accept[PROTOCORE_WS_ACCEPT_CAP];
    WsClientV.handshake.key = key_b64;
    WsClientV.handshake.accept = accept;
    WsClientV.handshake.accept_cap = EMBED_SIZEOF(accept);
    protocore_ws_client_accept_for_key(work);

    WsClientV.buf.out = WS_CLIENT_CTX(work)->tx;
    WsClientV.buf.cap = EMBED_SIZEOF(WS_CLIENT_CTX(work)->tx);
    protocore_ws_client_build_opening_handshake(work);
    const embed_word n = WsClientV.n;
    if (n == 0 || !ws_tx(work, WS_CLIENT_CTX(work)->tx, n))
    {
        ws_close_transport(work);
        return;
    }

    // The server's opening handshake ends at the empty line that closes its field section
    // (RFC 9112 sec 2.1).
    embed_u8 resp[WSC_RESP_CAP];
    embed_word rlen = 0;
    embed_bool done = EMBED_FALSE;
    // An answer that fills the buffer with no end is no answer. Thus it ends the wait.
    while (!done && rlen < EMBED_SIZEOF(resp) && !WS_CLIENT_CTX(work)->closed &&
           now_ms() - began < WSC_CONNECT_TIMEOUT_MS)
    {
        ws_pump(work);
        while (ring_avail(work) > 0 && rlen < EMBED_SIZEOF(resp))
        {
            resp[rlen++] = ring_peek(work, 0);
            ring_advance(work, 1);
            if (rlen >= 4 && resp[rlen - 4] == '\r' && resp[rlen - 3] == '\n' && resp[rlen - 2] == '\r' &&
                resp[rlen - 1] == '\n')
            {
                done = EMBED_TRUE;
                break;
            }
        }
        if (!done)
        {
            pcdelay(WSC_POLL_MS);
        }
    }
    WsClientV.ok = EMBED_FALSE;
    if (done)
    {
        WsClientV.buf.in = resp;
        WsClientV.buf.avail = rlen;
        protocore_http_normalize(resp, rlen);
        protocore_ws_client_check_server_handshake(work);
    }
    if (!WsClientV.ok)
    {
        // Explicit cast narrows the length, which the response buffer holds below 2^32
        PROTOCORE_LOGD(WSC_LOG_HANDSHAKE, ((const mmgr_fval[]){MMGR_VU32(done ? 1u : 0u), MMGR_VU32((embed_u32)rlen)}),
                       2);
        ws_close_transport(work);
        return;
    }
    WS_CLIENT_CTX(work)->established = EMBED_TRUE;
    WsClientV.ok = EMBED_TRUE;
}

void protocore_ws_client_send_text(embed_u8 *work)
{
    const char *text = WsClientV.msg.text;
    const embed_word len =
        text ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = PROTOCORE_WS_CLIENT_BUF_SIZE) : 0;
    WsClientV.ok = ws_emit_frame(work, (embed_u8)WSC_OP_TEXT, (const embed_u8 *)text, len);
}

void protocore_ws_client_send_binary(embed_u8 *work)
{
    WsClientV.ok = ws_emit_frame(work, (embed_u8)WSC_OP_BINARY, WsClientV.msg.data, WsClientV.msg.len);
}

// RFC 6455 sec 7.2.1: "If at any point the underlying transport layer connection is unexpectedly lost, the client
// MUST _Fail the WebSocket Connection_."
void protocore_ws_client_loop(embed_u8 *work)
{
    WsClientV.ok = EMBED_FALSE;
    if (WS_CLIENT_CTX(work)->cid < 0)
    {
        return;
    }
    ws_process_rx(work);
    if (WS_CLIENT_CTX(work)->ended)
    {
        ring_advance(work, ring_avail(work)); // The octets behind the last frame have no use.
    }
    const embed_bool too_long =
        (embed_bool)(WS_CLIENT_CTX(work)->closing &&
                     now_ms() - WS_CLIENT_CTX(work)->closing_ms >= PROTOCORE_WS_CLIENT_CLOSE_MS);
    if (WS_CLIENT_CTX(work)->closed || too_long)
    {
        ws_close_transport(work);
    }
    WsClientV.ok = WS_CLIENT_CTX(work)->established;
}

void protocore_ws_client_connected(embed_u8 *work)
{
    WsClientV.ok = WS_CLIENT_CTX(work)->established;
}

// RFC 6455 sec 7.1.2: "To _Start the WebSocket Closing Handshake_ with a status code (Section 7.4) /code/ and an
// optional close reason (Section 7.1.6) /reason/, an endpoint MUST send a Close control frame".
//
// RFC 6455 sec 7.1.1: "when a client is instructed to do the same, it SHOULD wait for a TCP Close from the server." The
// loop does that wait, and PROTOCORE_WS_CLIENT_CLOSE_MS is its limit.
void protocore_ws_client_close(embed_u8 *work)
{
    if (WS_CLIENT_CTX(work)->established)
    {
        ws_send_close(work, EMBED_NULL, 0u);
        return;
    }
    if (!WS_CLIENT_CTX(work)->closing)
    {
        ws_close_transport(work);
    }
}

#else // no network stack: the codec stands alone and the connection calls answer no

void protocore_ws_client_on_message(embed_u8 *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
}

void protocore_ws_client_connect(embed_u8 *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
    WsClientV.ok = EMBED_FALSE;
}

void protocore_ws_client_send_text(embed_u8 *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
    WsClientV.ok = EMBED_FALSE;
}

void protocore_ws_client_send_binary(embed_u8 *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
    WsClientV.ok = EMBED_FALSE;
}

void protocore_ws_client_loop(embed_u8 *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
    WsClientV.ok = EMBED_FALSE;
}

void protocore_ws_client_connected(embed_u8 *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
    WsClientV.ok = EMBED_FALSE;
}

void protocore_ws_client_close(embed_u8 *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
}

#endif // PROTOCORE_HAS_NET_STACK

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
WsClientVars WsClientV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WS_CLIENT
