// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include "crypto/rng/rng.h"                                   // Rng: the key and the Masking-key
#include "memoria_operor/memoria_operor.h"                    // memor.cpy / memor.cmp / memor.chr
#include "network_drivers/presentation/codec/base64/base64.h" // Base64.encode (RFC 4648)
#include "server/clock/clock.h"                               // protocore_millis, pcdelay
#include "server/core/worker/worker.h"                        // the pool the digest borrow comes from
#include "spatium/spatium.h"                                  // mmgr_span, spat.ok
#include "src/sha1.h"                                         // sha1: the digest of the accept value
#include "verba_scribo/verba_scribo.h"                        // verba_scribo: the request-line and its field lines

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
#define WSC_CONNECT_TIMEOUT_MS 8000
#define WSC_POLL_MS 5
#define WSC_PUMP_CHUNK 256

static const mmgr_field WSC_LOG_OPEN[] = {{MMGR_FK_LIT, 0, sizeof("[wsc] open failed (") - 1, "[wsc] open failed ("},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0, sizeof(")") - 1, ")"},
                                          MMGR_END};
static const mmgr_field WSC_LOG_DOWN[] = {
    {MMGR_FK_LIT, 0, sizeof("[wsc] transport never came up") - 1, "[wsc] transport never came up"}, MMGR_END};
static const mmgr_field WSC_LOG_HANDSHAKE[] = {
    {MMGR_FK_LIT, 0, sizeof("[wsc] handshake fail done=") - 1, "[wsc] handshake fail done="},
    MMGR_U32,
    {MMGR_FK_LIT, 0, sizeof(" rlen=") - 1, " rlen="},
    MMGR_U32,
    MMGR_END};

// ---------------------------------------------------------------------------
// Typedefs
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_NET_STACK

#define WSC_RING_SIZE ((size_t)PROTOCORE_WS_CLIENT_BUF_SIZE)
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
    embed_bool secure;            ///< /secure/: the frames ride a TLS session (RFC 6455 sec 3)

    uint8_t rx[WSC_RING_SIZE];  ///< inbound plaintext ring, filled by the pump
    volatile size_t rx_head;    ///< where the pump writes
    volatile size_t rx_tail;    ///< where the frame reader reads
    uint8_t pkt[WSC_RING_SIZE]; ///< one frame copied out of the ring to parse
    uint8_t tx[WSC_RING_SIZE];  ///< the handshake or the frame being sent

    uint8_t msg[WSC_RING_SIZE]; ///< fragments joined into one message (RFC 6455 sec 5.4)
    size_t msg_len;             ///< how much of it is filled
    uint8_t msg_op;             ///< the opcode the first fragment carried
};

#endif // PROTOCORE_HAS_NET_STACK

#if PROTOCORE_HAS_NET_STACK
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define WS_CLIENT_OFF_CTX 0u
EMBED_STATIC_ASSERT(WS_CLIENT_OFF_CTX + sizeof(struct WsClientStorage) <= PROTOCORE_WS_CLIENT_BORROW,
                    "PROTOCORE_WS_CLIENT_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define WS_CLIENT_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const struct WsClientStorage *)(const void *)((w) + WS_CLIENT_OFF_CTX),                      \
        default: (struct WsClientStorage *)(void *)((w) + WS_CLIENT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_WS_CLIENT_BORROW persistent bytes
} WsClientOwnCtx;
static WsClientOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ws_client_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_WS_CLIENT_BORROW));
LocusCarcerum(ws_client_span_site, MMGR_MAXIMUM_SECURITY(ws_client_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_ws_client_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_secure_persist_from(&ws_client_span_site.ws_client_span_cells,
                                                              PROTOCORE_WS_CLIENT_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        WS_CLIENT_CTX(s_own.span)->cid = -1;
    }
    return s_own.span;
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
void protocore_ws_client_accept_for_key(const uint8_t *work)
{
    (void)work;
    char *accept = WsClientV.handshake.accept;
    const size_t cap = WsClientV.handshake.accept_cap;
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
    const size_t klen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = sizeof(concat));
    const size_t glen = sizeof(WS_ACCEPT_GUID) - 1;
    if (klen + glen >= sizeof(concat) || cap < PROTOCORE_WS_ACCEPT_CAP)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = concat, .src = key, .bytes = klen);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = concat + klen, .src = WS_ACCEPT_GUID, .bytes = glen);
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg,
                             .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_SHA1_WORK_BYTES,
                                                                                             protocore_secure_owner()),
                             .cap = IDEMIP_SHA1_WORK_BYTES);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return;
    }
    sha1.begin(w.buf);
    sha1.take(w.buf, (const uint8_t *)concat, klen + glen); // the octets of the text
    Base64V.encode_args.src = sha1.finish(w.buf);
    Base64V.encode_args.src_len = IDEMIP_SHA1_LEN;
    Base64V.encode_args.dst = accept;
    Base64.encode(work);
    protocore_secure_guard()->buf_release(w.buf, protocore_secure_owner());
}

// The client's opening handshake: a GET request-line (RFC 9112 sec 3) and the field lines RFC 6455
// sec 4.1 requires. A |Sec-WebSocket-Protocol| offer is emitted only when a subprotocol is named,
// and the server echoes the one it selected. Null or empty omits the field line.
void protocore_ws_client_build_opening_handshake(const uint8_t *work)
{
    (void)work;
    uint8_t *out = WsClientV.buf.out;
    const size_t cap = WsClientV.buf.cap;
    const char *host = WsClientV.handshake.host;
    const char *resource_name = WsClientV.handshake.resource_name;
    const char *key = WsClientV.handshake.key;
    const char *subprotocol = WsClientV.handshake.subprotocol;
    WsClientV.n = 0;
    if (!out || !host || !resource_name || !key)
    {
        return;
    }
    char *const sb_out = (char *)out;
    size_t sb = 0;
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb, .text = "GET ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb, .text = resource_name);
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb,
                    .text = " HTTP/1.1\r\nHost: ");
    sb = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_out, .cap = cap, .at = sb, .text = host);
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
    const size_t n = EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_out, .cap = cap, .at = sb);
    if (EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = sb_out, .cap = cap, .at = sb))
    {
        WsClientV.n = n;
    }
}

// The value of the field line named @p name within [buf, buf+len): past the colon and any optional
// whitespace, its length in *vlen, or NULL when no line names it. Field lines are
// "field-name ':' OWS field-value OWS" (RFC 9112 sec 5) and field names are case-insensitive
// (RFC 9110 sec 5.1).
static const char *field_value(const uint8_t *buf, size_t len, const char *name, size_t *vlen)
{
    const size_t nlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = len + 1);
    const uint8_t *p = buf;
    const uint8_t *end = buf + len;
    while (p + nlen + 1 < end)
    {
        if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = (const char *)p, .other = name, .cap = nlen + 1u,
                       .ci = EMBED_TRUE) &&
            p[nlen] == ':')
        {
            const uint8_t *v = p + nlen + 1;
            while (v < end && (*v == ' ' || *v == '\t'))
            {
                v++;
            }
            const uint8_t *e = v;
            while (e < end && *e != '\r' && *e != '\n')
            {
                e++;
            }
            *vlen = (size_t)(e - v);
            return (const char *)v;
        }
        while (p < end && *p != '\n')
        {
            p++;
        }
        if (p < end)
        {
            p++;
        }
    }
    return NULL;
}

// The server's opening handshake: a 101 Switching Protocols status-line (RFC 9110 sec 15.2.2)
// carrying a |Sec-WebSocket-Accept| equal to the value the accept computation produced
// (RFC 6455 sec 4.1).
void protocore_ws_client_check_server_handshake(const uint8_t *work)
{
    (void)work;
    const uint8_t *buf = WsClientV.buf.in;
    const size_t len = WsClientV.buf.avail;
    const char *accept = WsClientV.handshake.accept;
    WsClientV.ok = EMBED_FALSE;
    if (!buf || len < WSC_STATUS_MIN || !accept)
    {
        return;
    }
    const uint8_t *eol = (const uint8_t *)EMBED_CALL(memor.chr, MemoriaCfg, .src = buf, .bytes = len, .val = '\n');
    if (!eol)
    {
        return;
    }
    embed_bool is_101 = EMBED_FALSE;
    for (const uint8_t *q = buf; q + 3 < eol; q++)
    {
        if (q[0] == '1' && q[1] == '0' && q[2] == '1')
        {
            is_101 = EMBED_TRUE;
            break;
        }
    }
    if (!is_101)
    {
        return;
    }
    size_t vlen = 0;
    const char *got = field_value(buf, len, "Sec-WebSocket-Accept", &vlen);
    if (!got)
    {
        return;
    }
    WsClientV.ok = (vlen == EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = accept, .cap = vlen + 1)) &&
                   EMBED_CALL(memor.cmp, MemoriaCfg, .src = got, .other = accept, .bytes = vlen) == 0;
}

// ---------------------------------------------------------------------------
// The base framing protocol (RFC 6455 sec 5), host-testable
// ---------------------------------------------------------------------------

// One FIN frame: FIN and the 4-bit opcode, the Payload len in its short, 16-bit or 64-bit form, the
// 4-octet Masking-key, then Payload data XORed with octet i modulo 4 of that key (sec 5.2, sec 5.3).
void protocore_ws_client_build_frame(const uint8_t *work)
{
    (void)work;
    uint8_t *out = WsClientV.buf.out;
    const size_t cap = WsClientV.buf.cap;
    const uint8_t opcode = WsClientV.frame.opcode;
    const uint8_t *payload = WsClientV.frame.payload;
    const size_t len = WsClientV.frame.payload_len;
    const uint8_t *masking_key = WsClientV.frame.masking_key;
    WsClientV.n = 0;
    if (!out || !masking_key)
    {
        return;
    }
    size_t hdr = 2 + 4; // the two fixed octets and the Masking-key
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

    size_t i = 0;
    out[i++] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (len < WSC_LEN16)
    {
        out[i++] = (uint8_t)(0x80u | len);
    }
    else if (len < 65536)
    {
        out[i++] = (uint8_t)(0x80u | WSC_LEN16);
        out[i++] = (uint8_t)(len >> 8);
        out[i++] = (uint8_t)(len & 0xFFu);
    }
    else
    {
        out[i++] = (uint8_t)(0x80u | WSC_LEN64);
        for (int s = 56; s >= 0; s -= 8)
        {
            out[i++] = (uint8_t)((uint64_t)len >> s);
        }
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + i, .src = masking_key, .bytes = 4);
    i += 4;
    for (size_t j = 0; j < len; j++)
    {
        out[i + j] = (uint8_t)(payload[j] ^ masking_key[j & 3]);
    }
    WsClientV.n = i + len;
}

// One inbound frame's header, read back into the frame members. False while fewer octets than the
// whole frame are present (RFC 6455 sec 5.2).
void protocore_ws_client_parse_frame(const uint8_t *work)
{
    (void)work;
    const uint8_t *buf = WsClientV.buf.in;
    const size_t avail = WsClientV.buf.avail;
    WsClientV.ok = EMBED_FALSE;
    if (!buf || avail < 2)
    {
        return;
    }
    const uint8_t b0 = buf[0];
    const uint8_t b1 = buf[1];
    const embed_bool masked = (b1 & 0x80) != 0;
    uint64_t len = b1 & 0x7F;
    size_t off = 2;
    if (len == WSC_LEN16)
    {
        if (avail < off + 2)
        {
            return;
        }
        len = ((uint64_t)buf[off] << 8) | buf[off + 1];
        off += 2;
    }
    else if (len == WSC_LEN64)
    {
        if (avail < off + 8)
        {
            return;
        }
        uint64_t v = 0;
        for (int s = 0; s < 8; s++)
        {
            v = (v << 8) | buf[off + s];
        }
        if (v > 0xFFFFFFFFu) // a Payload len no buffer on a constrained part can hold
        {
            return;
        }
        len = v;
        off += 8;
    }
    if (masked)
    {
        off += 4; // a server frame carries no Masking-key (sec 5.3), but stay aligned if one does
    }
    if (avail < off + (size_t)len)
    {
        return;
    }
    WsClientV.frame.opcode = (uint8_t)(b0 & 0x0F);
    WsClientV.frame.fin = (b0 & 0x80) != 0;
    WsClientV.frame.payload_off = off;
    WsClientV.frame.payload_len = (size_t)len;
    WsClientV.frame.consumed = off + (size_t)len;
    WsClientV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// The connection: the outbound transport, and wss:// over the persistent client TLS session
// ---------------------------------------------------------------------------
#if PROTOCORE_HAS_NET_STACK

static size_t ring_avail(uint8_t *work)
{
    return (WS_CLIENT_CTX(work)->rx_head + WSC_RING_SIZE - WS_CLIENT_CTX(work)->rx_tail) & WSC_RING_MASK;
}

static uint8_t ring_peek(uint8_t *work, size_t i)
{
    return WS_CLIENT_CTX(work)->rx[(WS_CLIENT_CTX(work)->rx_tail + i) & WSC_RING_MASK];
}

static void ring_advance(uint8_t *work, size_t n)
{
    WS_CLIENT_CTX(work)->rx_tail = (WS_CLIENT_CTX(work)->rx_tail + n) & WSC_RING_MASK;
}

static void ring_copy(uint8_t *work, uint8_t *dst, size_t n)
{
    for (size_t i = 0; i < n; i++)
    {
        dst[i] = WS_CLIENT_CTX(work)->rx[(WS_CLIENT_CTX(work)->rx_tail + i) & WSC_RING_MASK];
    }
}

static void ring_write(uint8_t *work, const uint8_t *src, size_t n)
{
    for (size_t i = 0; i < n; i++)
    {
        WS_CLIENT_CTX(work)->rx[WS_CLIENT_CTX(work)->rx_head] = src[i];
        WS_CLIENT_CTX(work)->rx_head = (WS_CLIENT_CTX(work)->rx_head + 1) & WSC_RING_MASK;
    }
}

static embed_bool ws_tx_plain(uint8_t *work, const uint8_t *data, size_t len)
{
    TcpClientV.cid = WS_CLIENT_CTX(work)->cid;
    TcpClientV.io.data = data;
    TcpClientV.io.len = len;
    TcpClient.send(protocore_tcp_client_span());
    return TcpClientV.ok;
}

// Drain plaintext octets from the transport slot into the receive ring.
static void ws_pump_plain(uint8_t *work)
{
    uint8_t tmp[WSC_PUMP_CHUNK];
    for (;;)
    {
        const size_t room = (WSC_RING_SIZE - 1) - ring_avail(work);
        if (room == 0)
        {
            break;
        }
        TcpClientV.cid = WS_CLIENT_CTX(work)->cid;
        TcpClientV.io.buf = tmp;
        TcpClientV.io.cap = room < sizeof(tmp) ? room : sizeof(tmp);
        TcpClient.read(protocore_tcp_client_span());
        const size_t n = TcpClientV.n;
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
    }
}

static void ws_pump(uint8_t *work)
{
    ws_pump_plain(work);
}

// Send framed octets, through the TLS session when /secure/ is set.
static embed_bool ws_tx(uint8_t *work, const uint8_t *data, size_t len)
{
    return ws_tx_plain(work, data, len);
}

// Frame and send with a Masking-key drawn fresh per frame from the CSPRNG (RFC 6455 sec 5.3,
// sec 10.3).
static embed_bool ws_emit_frame(uint8_t *work, uint8_t opcode, const uint8_t *payload, size_t len)
{
    if (!WS_CLIENT_CTX(work)->established)
    {
        return EMBED_FALSE;
    }
    uint8_t mask[4];
    RngV.fill_args.out = mask;
    RngV.fill_args.len = sizeof(mask);
    Rng.fill(protocore_rng_span());
    WsClientV.frame.opcode = opcode;
    WsClientV.frame.payload = payload;
    WsClientV.frame.payload_len = len;
    WsClientV.frame.masking_key = mask;
    WsClientV.buf.out = WS_CLIENT_CTX(work)->tx;
    WsClientV.buf.cap = sizeof(WS_CLIENT_CTX(work)->tx);
    protocore_ws_client_build_frame(work);
    const size_t n = WsClientV.n;
    return n != 0 && ws_tx(work, WS_CLIENT_CTX(work)->tx, n);
}

// RFC 6455 sec 7.1.1: close the WebSocket connection - end the TLS session, then the transport slot.
static void ws_close_transport(uint8_t *work)
{
    if (WS_CLIENT_CTX(work)->cid >= 0)
    {
        TcpClientV.cid = WS_CLIENT_CTX(work)->cid;
        TcpClient.close(protocore_tcp_client_span());
    }
    WS_CLIENT_CTX(work)->cid = -1;
    WS_CLIENT_CTX(work)->established = EMBED_FALSE;
}

static void ws_deliver(uint8_t *work, uint8_t opcode, const uint8_t *payload, size_t len)
{
    if (WS_CLIENT_CTX(work)->on_message && (opcode == (uint8_t)WSC_OP_TEXT || opcode == (uint8_t)WSC_OP_BINARY))
    {
        WS_CLIENT_CTX(work)->on_message(opcode, payload, len);
    }
}

// One parsed frame: join fragments (sec 5.4), answer Ping with Pong carrying the same Application
// data (sec 5.5.2, sec 5.5.3), and echo a Close (sec 5.5.1).
static void ws_handle_frame(uint8_t *work, uint8_t opcode, embed_bool fin, const uint8_t *payload, size_t len)
{
    switch ((WsClientOpcode)opcode)
    {
    case WSC_OP_TEXT:
    case WSC_OP_BINARY:
        if (fin)
        {
            ws_deliver(work, opcode, payload, len); // an unfragmented message is one frame
        }
        else
        {
            WS_CLIENT_CTX(work)->msg_op = opcode; // the first fragment
            WS_CLIENT_CTX(work)->msg_len =
                len < sizeof(WS_CLIENT_CTX(work)->msg) ? len : sizeof(WS_CLIENT_CTX(work)->msg);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = WS_CLIENT_CTX(work)->msg, .src = payload,
                       .bytes = WS_CLIENT_CTX(work)->msg_len);
        }
        break;
    case WSC_OP_CONT:
        if (WS_CLIENT_CTX(work)->msg_len + len <= sizeof(WS_CLIENT_CTX(work)->msg))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = WS_CLIENT_CTX(work)->msg + WS_CLIENT_CTX(work)->msg_len,
                       .src = payload, .bytes = len);
            WS_CLIENT_CTX(work)->msg_len += len;
        }
        if (fin)
        {
            ws_deliver(work, WS_CLIENT_CTX(work)->msg_op, WS_CLIENT_CTX(work)->msg, WS_CLIENT_CTX(work)->msg_len);
            WS_CLIENT_CTX(work)->msg_len = 0;
        }
        break;
    case WSC_OP_PING:
        ws_emit_frame(work, (uint8_t)WSC_OP_PONG, payload, len);
        break;
    case WSC_OP_CLOSE:
        ws_emit_frame(work, (uint8_t)WSC_OP_CLOSE, NULL, 0);
        WS_CLIENT_CTX(work)->closed = EMBED_TRUE;
        break;
    case WSC_OP_PONG:
    default:
        break;
    }
}

// RFC 6455 sec 6.2: read what arrived and process each complete frame in it.
static void ws_process_rx(uint8_t *work)
{
    ws_pump(work);
    for (;;)
    {
        const size_t avail = ring_avail(work);
        if (avail < 2)
        {
            return;
        }
        // A frame header is at most WSC_FRAME_HDR_MAX octets. Thus peeking that many is enough to
        // parse one; the parse is handed the ring's real count to test the frame's completeness.
        uint8_t hdr[WSC_FRAME_HDR_MAX];
        const size_t hn = avail < sizeof(hdr) ? avail : sizeof(hdr);
        for (size_t i = 0; i < hn; i++)
        {
            hdr[i] = ring_peek(work, i);
        }
        WsClientV.buf.in = hdr;
        WsClientV.buf.avail = avail;
        protocore_ws_client_parse_frame(work);
        if (!WsClientV.ok)
        {
            return; // the header or the frame it names has not fully arrived
        }
        const uint8_t opcode = WsClientV.frame.opcode;
        const embed_bool fin = WsClientV.frame.fin;
        const size_t off = WsClientV.frame.payload_off;
        const size_t plen = WsClientV.frame.payload_len;
        const size_t consumed = WsClientV.frame.consumed;
        if (consumed > sizeof(WS_CLIENT_CTX(work)->pkt))
        {
            ring_advance(work, consumed); // a frame no buffer holds: drop it
            continue;
        }
        ring_copy(work, WS_CLIENT_CTX(work)->pkt, consumed);
        ring_advance(work, consumed);
        ws_handle_frame(work, opcode, fin, WS_CLIENT_CTX(work)->pkt + off, plen);
    }
}

void protocore_ws_client_on_message(uint8_t *work)
{
    WS_CLIENT_CTX(work)->on_message = WsClientV.msg.on_message;
}

// RFC 6455 sec 4.1: dial /host/ and /port/, raise TLS when /secure/ is set, send the client's
// opening handshake and verify the server's. The connection is established when that verifies.
void protocore_ws_client_connect(uint8_t *work)
{
    const char *host = WsClientV.handshake.host;
    const char *resource_name = WsClientV.handshake.resource_name;
    const uint16_t port = WsClientV.handshake.port;
    const embed_bool secure = WsClientV.handshake.secure;
    WsClientV.ok = EMBED_FALSE;
    if (!host || !resource_name)
    {
        return;
    }
    if (secure)
    {
        return;
    }
    WS_CLIENT_CTX(work)->rx_head = 0;
    WS_CLIENT_CTX(work)->rx_tail = 0;
    WS_CLIENT_CTX(work)->closed = EMBED_FALSE;
    WS_CLIENT_CTX(work)->established = EMBED_FALSE;
    WS_CLIENT_CTX(work)->msg_len = 0;
    WS_CLIENT_CTX(work)->secure = secure;

    Clock.millis(Clock.internal);
    const uint32_t deadline = Clock.ms + WSC_CONNECT_TIMEOUT_MS;

    // The name of the server resolves first, a step at a time, inside the same deadline. Then the dial opens the
    // connection to the address.
    for (;;)
    {
        DialV.dial.host = host;
        DialV.dial.port = port;
        DialV.dial.timeout_ms = WSC_CONNECT_TIMEOUT_MS;
        Dial.open(protocore_tcp_client_span());
        if (DialV.state != PROTOCORE_DNS_BUSY || (int32_t)(deadline - Clock.ms) <= 0)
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
    while ((int32_t)(deadline - Clock.ms) > 0)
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
        if (TcpClientV.ok)
        {
            break;
        }
        pcdelay(WSC_POLL_MS);
    }
    if (!up)
    {
        PROTOCORE_LOGD(WSC_LOG_DOWN, NULL, 0);
        ws_close_transport(work);
        return;
    }

    // |Sec-WebSocket-Key| is 16 fresh random octets, base64-encoded (RFC 6455 sec 4.1); the accept
    // it implies is computed now and compared against the field the server sends back.
    uint8_t key_raw[16];
    RngV.fill_args.out = key_raw;
    RngV.fill_args.len = sizeof(key_raw);
    Rng.fill(protocore_rng_span());
    char key_b64[PROTOCORE_WS_KEY_CAP];
    Base64V.encode_args.src = key_raw;
    Base64V.encode_args.src_len = sizeof(key_raw);
    Base64V.encode_args.dst = key_b64;
    Base64.encode(work);
    char accept[PROTOCORE_WS_ACCEPT_CAP];
    WsClientV.handshake.key = key_b64;
    WsClientV.handshake.accept = accept;
    WsClientV.handshake.accept_cap = sizeof(accept);
    protocore_ws_client_accept_for_key(work);

    WsClientV.buf.out = WS_CLIENT_CTX(work)->tx;
    WsClientV.buf.cap = sizeof(WS_CLIENT_CTX(work)->tx);
    protocore_ws_client_build_opening_handshake(work);
    const size_t n = WsClientV.n;
    if (n == 0 || !ws_tx(work, WS_CLIENT_CTX(work)->tx, n))
    {
        ws_close_transport(work);
        return;
    }

    // The server's opening handshake ends at the empty line that closes its field section
    // (RFC 9112 sec 2.1).
    uint8_t resp[WSC_RESP_CAP];
    size_t rlen = 0;
    embed_bool done = EMBED_FALSE;
    while (!done && !WS_CLIENT_CTX(work)->closed && (int32_t)(deadline - Clock.ms) > 0)
    {
        ws_pump(work);
        while (ring_avail(work) > 0 && rlen < sizeof(resp))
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
        protocore_ws_client_check_server_handshake(work);
    }
    if (!WsClientV.ok)
    {
        // Explicit cast narrows the length, which the response buffer holds below 2^32
        PROTOCORE_LOGD(WSC_LOG_HANDSHAKE, ((const mmgr_fval[]){MMGR_VU32(done ? 1u : 0u), MMGR_VU32((uint32_t)rlen)}),
                       2);
        ws_close_transport(work);
        return;
    }
    WS_CLIENT_CTX(work)->established = EMBED_TRUE;
    WsClientV.ok = EMBED_TRUE;
}

void protocore_ws_client_send_text(uint8_t *work)
{
    const char *text = WsClientV.msg.text;
    const size_t len =
        text ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = PROTOCORE_WS_CLIENT_BUF_SIZE) : 0;
    WsClientV.ok = ws_emit_frame(work, (uint8_t)WSC_OP_TEXT, (const uint8_t *)text, len);
}

void protocore_ws_client_send_binary(uint8_t *work)
{
    WsClientV.ok = ws_emit_frame(work, (uint8_t)WSC_OP_BINARY, WsClientV.msg.data, WsClientV.msg.len);
}

void protocore_ws_client_loop(uint8_t *work)
{
    WsClientV.ok = EMBED_FALSE;
    if (!WS_CLIENT_CTX(work)->established)
    {
        return;
    }
    ws_process_rx(work);
    if (WS_CLIENT_CTX(work)->closed)
    {
        ws_close_transport(work);
        return;
    }
    WsClientV.ok = EMBED_TRUE;
}

void protocore_ws_client_connected(uint8_t *work)
{
    WsClientV.ok = WS_CLIENT_CTX(work)->established;
}

// RFC 6455 sec 5.5.1 then sec 7.1.1: send a Close frame, then close the WebSocket connection.
void protocore_ws_client_close(uint8_t *work)
{
    if (WS_CLIENT_CTX(work)->established)
    {
        ws_emit_frame(work, (uint8_t)WSC_OP_CLOSE, NULL, 0);
    }
    ws_close_transport(work);
}

#else // no network stack: the codec stands alone and the connection calls answer no

void protocore_ws_client_on_message(uint8_t *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
}

void protocore_ws_client_connect(uint8_t *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
    WsClientV.ok = EMBED_FALSE;
}

void protocore_ws_client_send_text(uint8_t *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
    WsClientV.ok = EMBED_FALSE;
}

void protocore_ws_client_send_binary(uint8_t *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
    WsClientV.ok = EMBED_FALSE;
}

void protocore_ws_client_loop(uint8_t *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
    WsClientV.ok = EMBED_FALSE;
}

void protocore_ws_client_connected(uint8_t *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
    WsClientV.ok = EMBED_FALSE;
}

void protocore_ws_client_close(uint8_t *work) // NOSONAR(c:S995): the network arm writes through it
{
    (void)work;
}

#endif // PROTOCORE_HAS_NET_STACK

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
WsClientVars WsClientV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WS_CLIENT
