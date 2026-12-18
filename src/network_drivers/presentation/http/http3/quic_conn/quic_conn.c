// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protocore_quic_conn.c
 * @brief Stateful QUIC v1 server connection engine (see protocore_quic_conn.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

#if PROTOCORE_ENABLE_HTTP3

#include "crypto/aead/aes128gcm/aes128gcm.h" // PROTOCORE_AES128GCM_TAG_LEN
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_conn/quic_conn.h"
#include "network_drivers/presentation/http/http3/quic_crypto/quic_crypto.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h"
#include "network_drivers/presentation/http/http3/quic_tls/quic_tls.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"
#include "server/core/worker/worker.h" // the context span is key material

static uint8_t quic_tls_work[16];    // the borrow an entry takes; QuicTlsServer never reads it
static uint8_t quic_crypto_work[16]; // the borrow an entry takes; QuicCrypto never reads it

static uint8_t quic_packet_work[16]; // the borrow an entry takes; QuicPacket never reads it

static uint8_t quic_frame_work[16];  // the borrow an entry takes; QuicFrame never reads it
static uint8_t quic_varint_work[16]; // the borrow an entry takes; QuicVarint never reads it

EMBED_BEGIN_DECLS

// Per-connection stream state. The bytes that it sends are in the plaintext span at a fixed offset. Thus only the state
// that the code cannot derive is here.
typedef struct
{
    uint64_t id;            ///< stream id (UINT64_MAX = free entry)
    uint64_t rx_off;        ///< next in-order byte offset expected
    uint64_t tx_off;        ///< next send offset
    embed_bool rx_fin;      ///< a FIN arrived (final size known)
    embed_bool tx_fin;      ///< a FIN goes out after the buffered tx bytes
    embed_bool tx_fin_sent; ///< the FIN went out
    uint8_t *tx;            ///< PROTOCORE_QUIC_STREAM_TX bytes of the connection's plaintext span
    size_t tx_have;         ///< bytes buffered to send
    size_t tx_sent;         ///< bytes of tx already put on the wire
} QuicStream;

// One packet-number space (Initial / Handshake / Application).
typedef struct
{
    uint64_t next_pn;            ///< next packet number to send in this space
    int64_t largest_acked;       ///< largest of our PNs the peer acknowledged (-1 = none)
    int64_t last_ae_pn;          ///< PN of the last packet that elicits an ACK, that we sent here (-1 = none)
    uint64_t largest_rx;         ///< largest PN received in this space
    embed_bool have_rx;          ///< at least one packet received
    embed_bool ack_eliciting_rx; ///< a packet that elicits an ACK has no ACK yet (we owe an ACK)
    embed_bool discarded;        ///< this space has no keys now
    uint64_t crypto_rx_off;      ///< in-order CRYPTO bytes already delivered to the TLS handshake
    uint8_t *crypto_rx;          ///< PROTOCORE_QUIC_CRYPTO_RX bytes of the connection's plaintext span
    size_t crypto_rx_have;       ///< contiguous CRYPTO bytes buffered at crypto_rx_off
    uint64_t crypto_tx_off;      ///< CRYPTO flight bytes already sent from this level
} QuicPnSpace;

// The one definition, private to this TU. It sits at QUIC_OFF_CTX in the caller's secure span. Thus
// its size never leaves this file and no consumer can name it.
typedef struct
{
    uint8_t *b; ///< the plaintext span of the connection, bound one time and kept for its life

    uint8_t scid[QUIC_MAX_CID_LEN]; ///< our connection ID (peer's DCID toward us)
    uint8_t scid_len;
    uint8_t dcid[QUIC_MAX_CID_LEN]; ///< peer's connection ID (our DCID toward the peer)
    uint8_t dcid_len;
    uint8_t odcid[QUIC_MAX_CID_LEN]; ///< client's original DCID (Initial keys + transport param)
    uint8_t odcid_len;

    QuicInitialSecrets initial; ///< Initial keys derived from odcid
    QuicTls tls;                ///< the TLS 1.3 handshake

    QuicPnSpace space[3]; ///< indexed by QUIC_ENC_*

    QuicStream streams[PROTOCORE_QUIC_MAX_STREAMS];

    QuicConnCallbacks cb;

    embed_bool handshake_done_queued; ///< a HANDSHAKE_DONE frame still needs a send
    embed_bool handshake_done_sent;
    embed_bool closed;            ///< a CONNECTION_CLOSE went out or arrived
    embed_bool draining;          ///< peer closed; we only drain
    uint64_t recv_bytes;          ///< total bytes received (anti-amplification budget)
    uint64_t sent_bytes;          ///< total bytes sent before address validation
    embed_bool address_validated; ///< handshake-complete or received enough to lift the 3x limit

    embed_bool pto_armed;     ///< a Probe Timeout runs for the handshake flight in flight
    uint8_t pto_count;        ///< consecutive PTO expirations (exponential backoff exponent)
    uint32_t pto_deadline_ms; ///< when the PTO fires (caller's monotonic ms; valid when pto_armed)

    embed_bool close_queued;   ///< we owe the peer a CONNECTION_CLOSE (fatal error hit)
    embed_bool close_is_app;   ///< send the application variant (0x1d)
    embed_bool close_sent;     ///< the CONNECTION_CLOSE is on the wire
    uint64_t close_error;      ///< error code to report
    uint64_t close_frame_type; ///< frame type that triggered it (0 when not frame-specific)
    uint8_t close_level;       ///< encryption level to send the close at
} QuicConnCtx;

// The two spans of the caller, split. The context takes the whole secure span, and the plaintext span has groups by
// field. Thus the stride of each region is a power of two, and stream i gets to its bytes with a shift, and not a
// multiply.
#define QUIC_OFF_CTX 0u
#define QUIC_OFF_TX 0u
#define QUIC_OFF_CRYPTO (QUIC_OFF_TX + (size_t)PROTOCORE_QUIC_MAX_STREAMS * PROTOCORE_QUIC_STREAM_TX)
static_assert(sizeof(QuicConnCtx) <= PROTOCORE_QUIC_CONN_CTX_BORROW,
              "PROTOCORE_QUIC_CONN_CTX_BORROW is short of the connection context - raise it in "
              "protocore_config.h, which derives PROTOCORE_SECURE_ARENA_SIZE from it");
static_assert(QUIC_OFF_CRYPTO + 3u * (size_t)PROTOCORE_QUIC_CRYPTO_RX <= PROTOCORE_QUIC_CONN_BORROW,
              "PROTOCORE_QUIC_CONN_BORROW is short of one outbound buffer per stream and one CRYPTO window "
              "per packet-number space - raise it in protocore_config.h, which derives "
              "PROTOCORE_PLAINTEXT_ARENA_SIZE from it");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(QUIC_OFF_CTX % _Alignof(QuicConnCtx) == 0,
              "QUIC_OFF_CTX is not a multiple of alignof(QuicConnCtx) - QUIC_CTX() would return a misaligned "
              "pointer; pad the region ahead of it");

// The handle a caller sets a call's members on, and the connection the bound span holds.
// The regions, at their offsets in the caller's spans.
#define QUIC_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const QuicConnCtx *)(const void *)((w) + QUIC_OFF_CTX),                                      \
        default: (QuicConnCtx *)(void *)((w) + QUIC_OFF_CTX))
// QUIC_OFF_CTX is 0. Thus a callback gets back the span of its bind.
#define QUIC_SPAN(c) _Generic((c), const uint8_t *: (const uint8_t *)(const void *)(c), default: (uint8_t *)(void *)(c))
#define QUIC_TX(b, i) ((b) + QUIC_OFF_TX + (size_t)(i) * PROTOCORE_QUIC_STREAM_TX)
#define QUIC_CRYPTO(b, i) ((b) + QUIC_OFF_CRYPTO + (size_t)(i) * PROTOCORE_QUIC_CRYPTO_RX)

// The payload of a single STREAM frame cannot be larger than one datagram. Thus it can never overflow the reassembly
// buffer of a stream, and the clamp in handle_stream carries a coverage exclusion. Both sizes are macros that a build
// can override (quic_conn.h). Thus pin the relation here. A jumbo PROTOCORE_QUIC_MAX_DATAGRAM, or a small
// PROTOCORE_QUIC_STREAM_RX, must not make the excluded path reachable with no error.
static_assert(
    PROTOCORE_QUIC_MAX_DATAGRAM < PROTOCORE_QUIC_STREAM_RX,
    "PROTOCORE_QUIC_STREAM_RX must exceed PROTOCORE_QUIC_MAX_DATAGRAM: one STREAM frame's payload is bounded by the "
    "datagram, and handle_stream relies on that to deliver it without clamping");

// The frame payload that build_frames fills is one datagram. Every builder that it calls (ACK, CRYPTO header,
// HANDSHAKE_DONE, STREAM header) must fit with room to spare. Thus their failure guards carry coverage exclusions. RFC
// 9000 sec 14.1 already requires at least 1200 octets for Initial packets. Thus pin that floor, because a smaller
// datagram makes those guards reachable.
static_assert(
    PROTOCORE_QUIC_MAX_DATAGRAM >= 1200,
    "PROTOCORE_QUIC_MAX_DATAGRAM must be at least the RFC 9000 sec 14.1 minimum of 1200 octets, which is also "
    "what lets build_frames assume every frame builder has room");

// The open (decrypt) keys for an encryption level: Initial keys come from the DCID, Handshake and
// 1-RTT keys from the TLS handshake. Returns NULL if that level's keys are not available yet.
static QuicPacketKeys *open_keys(QuicConnCtx *qc, int level)
{
    if (level == QUIC_ENC_INITIAL)
    {
        return &qc->initial.client;
    }
    QuicTlsServerV.keys_args.qt = &qc->tls;
    QuicTlsServerV.keys_args.level = level;
    QuicTlsServerV.keys_args.is_server = /*is_server=*/EMBED_FALSE;
    QuicTlsServer.keys(quic_tls_work);
    return QuicTlsServerV.pkt_keys;
}
static QuicPacketKeys *seal_keys(QuicConnCtx *qc, int level)
{
    if (level == QUIC_ENC_INITIAL)
    {
        return &qc->initial.server;
    }
    QuicTlsServerV.keys_args.qt = &qc->tls;
    QuicTlsServerV.keys_args.level = level;
    QuicTlsServerV.keys_args.is_server = /*is_server=*/EMBED_TRUE;
    QuicTlsServer.keys(quic_tls_work);
    return QuicTlsServerV.pkt_keys;
}

// The engine is one translation unit. Their definitions are below, in dependency order.
static void quic_conn_close_transport(QuicConnCtx *qc, uint64_t error_code);
static void quic_conn_close_application(QuicConnCtx *qc, uint64_t error_code);
static size_t quic_conn_stream_put(QuicConnCtx *qc, uint64_t stream_id, const uint8_t *data, size_t len,
                                   embed_bool fin);
static embed_bool quic_conn_done(const QuicConnCtx *qc);
static embed_bool quic_conn_gone(const QuicConnCtx *qc);

// The connection's plaintext bytes, split by offset over its streams and packet-number spaces.
static embed_bool quic_conn_slot_storage(QuicConnCtx *qc)
{
    if (qc->b == NULL)
    {
        return EMBED_FALSE;
    }
    for (size_t i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        qc->streams[i].tx = QUIC_TX(qc->b, i);
    }
    for (size_t i = 0; i < 3; i++)
    {
        qc->space[i].crypto_rx = QUIC_CRYPTO(qc->b, i);
    }
    return EMBED_TRUE;
}

// Find a stream entry by id, or allocate one. NULL if the table is full.

static QuicStream *stream_get(QuicConnCtx *qc, uint64_t id, embed_bool create)
{
    if (!quic_conn_slot_storage(qc))
    {
        return NULL; // the connection has no bytes; it holds no streams either
    }
    QuicStream *free_slot = NULL;
    for (size_t i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        if (qc->streams[i].id == id && qc->streams[i].id != UINT64_MAX)
        {
            return &qc->streams[i];
        }
        if (!free_slot && qc->streams[i].id == UINT64_MAX)
        {
            free_slot = &qc->streams[i];
        }
    }
    if (!create || !free_slot)
    {
        return NULL; // QuicConnNs::stream_send). Thus the lookup-only arm is never taken
    }
    // The bytes belong to the connection, and last longer than the stream that last used them.
    uint8_t *tx = free_slot->tx;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = free_slot, .val = 0, .bytes = sizeof(*free_slot));
    free_slot->tx = tx;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = tx, .val = 0, .bytes = PROTOCORE_QUIC_STREAM_TX);
    free_slot->id = id;
    return free_slot;
}

static void quic_conn_open(const uint8_t *work, QuicConnCtx *qc, const QuicTlsConfig *cfg, const uint8_t *odcid,
                           uint8_t odcid_len, const uint8_t *peer_scid, uint8_t peer_scid_len, const uint8_t *our_scid,
                           uint8_t our_scid_len, const QuicConnCallbacks *cb)
{
    uint8_t *b = qc->b; // the plaintext span is the connection's, bound before this call
    EMBED_CALL(memor.set, MemoriaCfg, .dst = qc, .val = 0, .bytes = sizeof(*qc));
    qc->b = b;
    if (!quic_conn_slot_storage(qc))
    {
        qc->closed = EMBED_TRUE; // no bytes to run out of; the connection answers nothing
        return;
    }
    // The span carries the previous connection's stream and handshake bytes.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = qc->b, .val = 0, .bytes = PROTOCORE_QUIC_CONN_BORROW);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc->odcid, .src = odcid, .bytes = odcid_len);
    qc->odcid_len = odcid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc->dcid, .src = peer_scid, .bytes = peer_scid_len);
    qc->dcid_len = peer_scid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc->scid, .src = our_scid, .bytes = our_scid_len);
    qc->scid_len = our_scid_len;
    if (cb)
    {
        qc->cb = *cb;
    }

    QuicCrypto.derive_initial_secrets(work, qc->tls.keys_work, odcid, odcid_len, &qc->initial);

    for (int i = 0; i < 3; i++)
    {
        qc->space[i].largest_acked = -1;
        qc->space[i].last_ae_pn = -1;
    }
    for (size_t i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        qc->streams[i].id = UINT64_MAX;
    }

    // The server's transport parameters carry the connection IDs the handshake must echo.
    QuicTlsConfig c = *cfg;
    c.params.has_original_dcid = EMBED_TRUE;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c.params.original_dcid, .src = odcid, .bytes = odcid_len);
    c.params.original_dcid_len = odcid_len;
    c.params.has_initial_scid = EMBED_TRUE;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c.params.initial_scid, .src = our_scid, .bytes = our_scid_len);
    c.params.initial_scid_len = our_scid_len;
    QuicTlsServerV.server_init_args.qt = &qc->tls;
    QuicTlsServerV.server_init_args.cfg = &c;
    QuicTlsServer.server_init(work);
}

// --- Frame handling --------------------------------------------------------------------------

// Queue a transport CONNECTION_CLOSE for a fatal error at @p level. The first error wins (RFC 9000
// sec 10.2.3). A send at the level of the error makes sure that the peer holds keys to read it.
static void queue_close(QuicConnCtx *qc, uint64_t error_code, uint64_t frame_type, int level, embed_bool app)
{
    if (qc->close_queued || qc->closed)
    {
        return;
    }
    qc->close_queued = EMBED_TRUE;
    qc->close_is_app = app;
    qc->close_error = error_code;
    qc->close_frame_type = frame_type;
    qc->close_level = (uint8_t)level;
}

static void handle_crypto(QuicConnCtx *qc, int level, const QuicFrameHeader *f)
{
    QuicPnSpace *s = &qc->space[level];
    uint64_t want = s->crypto_rx_off;
    if (f->crypto.offset > want)
    {
        return; // out-of-order beyond our window; the peer will retransmit
    }
    if (f->crypto.offset + f->crypto.length <= want)
    {
        return; // wholly duplicate
    }
    size_t skip = (size_t)(want - f->crypto.offset);
    const uint8_t *nd = f->crypto.data + skip;
    size_t nl = (size_t)(f->crypto.length - skip);
    if (s->crypto_rx_have + nl > PROTOCORE_QUIC_CRYPTO_RX)
    {
        nl = PROTOCORE_QUIC_CRYPTO_RX - s->crypto_rx_have; // clamp to the reassembly window
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->crypto_rx + s->crypto_rx_have, .src = nd, .bytes = nl);
    s->crypto_rx_have += nl;
    s->crypto_rx_off += nl;

    QuicTlsServerV.recv_crypto_args.qt = &qc->tls;
    QuicTlsServerV.recv_crypto_args.level = level;
    QuicTlsServerV.recv_crypto_args.data = s->crypto_rx;
    QuicTlsServerV.recv_crypto_args.len = s->crypto_rx_have;
    QuicTlsServer.recv_crypto(quic_tls_work);
    size_t used = QuicTlsServerV.n;
    if (used)
    {
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->crypto_rx, .src = s->crypto_rx + used,
                   .bytes = s->crypto_rx_have - used);
        s->crypto_rx_have -= used;
    }
    // A fatal TLS error (bad Finished, unsupported handshake) becomes a QUIC CRYPTO_ERROR. Report it to the client with
    // the TLS alert in the low byte (RFC 9001 sec 4.8), and do not stall.
    if (qc->tls.state == QTLS_FAILED)
    {
        queue_close(qc, QUIC_ERR_CRYPTO_BASE + qc->tls.alert, QUIC_FT_CRYPTO, level, EMBED_FALSE);
        return;
    }
    // The end of the handshake opens 1-RTT, and lets us send HANDSHAKE_DONE. We keep the Handshake space live. Thus the
    // same outbound datagram still ACKs the Finished of the client. HANDSHAKE_DONE (at 1-RTT) tells the client that the
    // handshake has its confirmation (RFC 9001 sec 4.1.2).
    if (qc->tls.state == QTLS_DONE && !qc->handshake_done_sent && !qc->handshake_done_queued)
    {
        qc->handshake_done_queued = EMBED_TRUE;
        qc->address_validated = EMBED_TRUE;
        if (qc->cb.on_handshake_done)
        {
            qc->cb.on_handshake_done(qc->cb.app, QUIC_SPAN(qc));
        }
    }
}

static void handle_stream(QuicConnCtx *qc, const QuicFrameHeader *f)
{
    QuicStream *st = stream_get(qc, f->stream.id, EMBED_TRUE);
    if (!st)
    {
        return;
    }
    uint64_t want = st->rx_off;
    if (f->stream.offset > want)
    {
        return; // out-of-order beyond window
    }
    if (f->stream.offset + f->stream.length > want)
    {
        size_t skip = (size_t)(want - f->stream.offset);
        const uint8_t *nd = f->stream.data + skip;
        size_t nl = (size_t)(f->stream.length - skip);
        if (nl > PROTOCORE_QUIC_STREAM_RX)
        {
            nl = PROTOCORE_QUIC_STREAM_RX;
        }
        // Deliver in place (we hand the callback the contiguous new bytes directly).
        st->rx_off += nl;
        if (f->stream.fin)
        {
            st->rx_fin = EMBED_TRUE;
        }
        if (qc->cb.on_stream_data)
        {
            qc->cb.on_stream_data(qc->cb.app, QUIC_SPAN(qc), st->id, nd, nl, st->rx_fin);
        }
        return;
    }
    if (f->stream.fin && f->stream.offset + f->stream.length == want && !st->rx_fin)
    {
        st->rx_fin = EMBED_TRUE;
        if (qc->cb.on_stream_data)
        {
            qc->cb.on_stream_data(qc->cb.app, QUIC_SPAN(qc), st->id, NULL, 0, EMBED_TRUE);
        }
    }
}

// Process the frames in one decrypted packet. Returns false on a fatal connection error.
static embed_bool process_frames(QuicConnCtx *qc, int level, const uint8_t *p, size_t len, embed_bool *ack_eliciting)
{
    size_t off = 0;
    while (off < len)
    {
        if (p[off] == QUIC_FT_PADDING)
        {
            off++;
            continue;
        }
        QuicFrameHeader f;
        size_t quic_frame_n = QuicFrame.parse(quic_frame_work, p + off, len - off, &f);
        size_t n = quic_frame_n;
        if (!n)
        {
            // Undecodable frame: a transport FRAME_ENCODING_ERROR (RFC 9000 sec 20.1). Report it.
            queue_close(qc, QUIC_ERR_FRAME_ENCODING, 0, level, EMBED_FALSE);
            return EMBED_FALSE;
        }
        off += n;

        if (f.type != QUIC_FT_ACK && f.type != QUIC_FT_ACK_ECN && f.type != QUIC_FT_CONNECTION_CLOSE &&
            f.type != QUIC_FT_CONNECTION_CLOSE_APP)
        {
            *ack_eliciting = EMBED_TRUE;
        }

        switch (f.type)
        {
        case QUIC_FT_CRYPTO:
            handle_crypto(qc, level, &f);
            break;
        case QUIC_FT_ACK:
        case QUIC_FT_ACK_ECN:
            if ((int64_t)f.ack.largest > qc->space[level].largest_acked)
            {
                qc->space[level].largest_acked = (int64_t)f.ack.largest;
                // Forward progress: reset the PTO backoff and re-evaluate the timer (RFC 9002 sec 6.2).
                qc->pto_count = 0;
                qc->pto_armed = EMBED_FALSE;
            }
            break;
        case QUIC_FT_CONNECTION_CLOSE:
        case QUIC_FT_CONNECTION_CLOSE_APP:
            qc->draining = EMBED_TRUE;
            qc->closed = EMBED_TRUE;
            break;
        case QUIC_FT_HANDSHAKE_DONE:
            break; // server-only frame; ignore if a peer sends it
        case QUIC_FT_MAX_DATA:
        case QUIC_FT_PING:
            break; // no per-frame state to keep for a minimal server
        default:
            if (f.type >= QUIC_FT_STREAM && f.type <= QUIC_FT_STREAM + 7)
            {
                handle_stream(qc, &f);
            }
            break;
        }
    }
    return EMBED_TRUE;
}

// Skip the Token field of an Initial packet (RFC 9000 sec 17.2.2), and move *off forward. False if malformed.
static embed_bool skip_initial_token(const uint8_t *dg, size_t len, size_t *off)
{
    uint64_t tok_len = 0;
    size_t c = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, dg + *off, len - *off, &tok_len, &c);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE;
    }
    *off += c + (size_t)tok_len;
    return *off <= len;
}

// Parse the header (long or short) of one packet. Fill the fields that the code needs to find and unprotect it. Returns
// false on a malformed header, or an unsupported type/version (drop the packet).
static embed_bool parse_packet_header(const QuicConnCtx *qc, const uint8_t *dg, size_t len, embed_bool is_long,
                                      int *level, size_t *pn_offset, size_t *pkt_len, uint64_t *payload_length)
{
    if (!is_long)
    {
        // Short header: DCID length is our locally chosen scid_len; the packet runs to datagram end.
        *level = QUIC_ENC_APP;
        *pn_offset = 1 + qc->scid_len;
        if (*pn_offset >= len)
        {
            return EMBED_FALSE;
        }
        *payload_length = len - *pn_offset;
        *pkt_len = len;
        return EMBED_TRUE;
    }

    QuicLongHeader h;
    embed_bool quic_packet_ok = QuicPacket.parse_long_header(quic_packet_work, dg, len, &h);
    if (!quic_packet_ok)
    {
        return EMBED_FALSE;
    }
    if (h.version == 0 || h.version != QUIC_VERSION_1)
    {
        return EMBED_FALSE; // Version Negotiation is a client concern; drop unknown versions
    }
    if (h.type == QUIC_LP_INITIAL)
    {
        *level = QUIC_ENC_INITIAL;
    }
    else if (h.type == QUIC_LP_HANDSHAKE)
    {
        *level = QUIC_ENC_HANDSHAKE;
    }
    else
    {
        return EMBED_FALSE; // 0-RTT / Retry not supported
    }

    size_t off = h.hdr_len;
    if (*level == QUIC_ENC_INITIAL && !skip_initial_token(dg, len, &off))
    {
        return EMBED_FALSE;
    }
    size_t c = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, dg + off, len - off, payload_length, &c);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE;
    }
    off += c;
    *pn_offset = off;
    *pkt_len = *pn_offset + (size_t)*payload_length;
    return *pkt_len <= len;
}

// Decrypt and process one packet at datagram offset; returns bytes consumed (0 to stop the datagram).
static size_t recv_packet(QuicConnCtx *qc, const uint8_t *dg, size_t len)
{
    if (len < 1)
    {
        return 0;
    }
    embed_bool quic_packet_ok = QuicPacket.is_long_header(quic_packet_work, dg[0]);
    embed_bool is_long = quic_packet_ok;

    int level = 0;
    size_t pn_offset = 0;
    size_t pkt_len = 0; // total on-wire bytes of this packet
    uint64_t payload_length = 0;
    if (!parse_packet_header(qc, dg, len, is_long, &level, &pn_offset, &pkt_len, &payload_length))
    {
        return 0;
    }

    QuicPacketKeys *const keys = open_keys(qc, level);
    if (!keys)
    {
        return 0; // keys for this level are not available yet
    }

    // Unprotect on a copy. Thus a failed decrypt does not corrupt the coalesced packets after it. The engine runs
    // sequentially on one task. Thus the scratch is a shared static (not reentrant).
    static uint8_t work[PROTOCORE_QUIC_MAX_DATAGRAM];
    static uint8_t plain[PROTOCORE_QUIC_MAX_DATAGRAM];
    if (pkt_len > sizeof(work))
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = work, .src = dg, .bytes = pkt_len);
    uint64_t pn = 0;
    size_t quic_crypto_n = QuicCrypto.packet_unprotect(quic_crypto_work, work, pn_offset, (size_t)payload_length,
                                                       qc->space[level].largest_rx, keys, is_long, plain, &pn);
    size_t pt = quic_crypto_n;
    if (pt == (size_t)-1)
    {
        return is_long ? pkt_len : 0; // drop this packet, keep parsing later coalesced ones
    }

    // RFC 9000 sec 17.2 / 17.3.1: the Reserved Bits are zero. work[0] is the unprotected first byte, and the AEAD check
    // of the packet passed before this point. Thus the peer set a non-zero value, and it is not a bit flipped in
    // flight. Long headers reserve 0x0c, short headers 0x18.
    uint8_t reserved_mask = 0x18;
    if (is_long)
    {
        reserved_mask = 0x0c;
    }
    if (work[0] & reserved_mask)
    {
        quic_conn_close_transport(qc, QUIC_ERR_PROTOCOL_VIOLATION);
        return 0;
    }

    if (!qc->space[level].have_rx || pn > qc->space[level].largest_rx)
    {
        qc->space[level].largest_rx = pn;
    }
    qc->space[level].have_rx = EMBED_TRUE;

    // A received Handshake packet validates the address of the client (lifts anti-amplification).
    if (level == QUIC_ENC_HANDSHAKE)
    {
        qc->address_validated = EMBED_TRUE;
        qc->space[QUIC_ENC_INITIAL].discarded = EMBED_TRUE;
    }

    embed_bool ack_eliciting = EMBED_FALSE;
    process_frames(qc, level, plain, pt, &ack_eliciting);
    if (ack_eliciting)
    {
        qc->space[level].ack_eliciting_rx = EMBED_TRUE;
    }

    return pkt_len;
}

static embed_bool quic_conn_take(QuicConnCtx *qc, const uint8_t *datagram, size_t len)
{
    if (qc->closed)
    {
        return EMBED_FALSE;
    }
    qc->recv_bytes += len;
    size_t off = 0;
    embed_bool any = EMBED_FALSE;
    while (off < len)
    {
        size_t n = recv_packet(qc, datagram + off, len - off);
        if (!n)
        {
            break;
        }
        any = EMBED_TRUE;
        off += n;
    }
    return any;
}

// --- Send path -------------------------------------------------------------------------------

// Append the owed ACK frame for space @p s (RFC 9000 sec 13.2); returns bytes written.
static size_t build_ack_frame(const uint8_t *work, QuicPnSpace *s, uint8_t *buf, size_t cap)
{
    if (!s->ack_eliciting_rx || !s->have_rx)
    {
        return 0;
    }
    size_t quic_frame_n = QuicFrame.build_ack(work, buf, cap, s->largest_rx, 0, s->largest_rx);
    size_t n = quic_frame_n;
    if (n)
    {
        s->ack_eliciting_rx =
            EMBED_FALSE; // static_assert above), and one ACK frame is at most ~20 bytes: it always fits
    }
    return n;
}

// Append the CRYPTO flight for INITIAL/HANDSHAKE (ServerHello / EE..Finished). Returns the bytes written. Sets *ae when
// it writes a CRYPTO frame that elicits an ACK.
static size_t build_crypto_frame(const uint8_t *work, const QuicConnCtx *qc, int level, QuicPnSpace *s, uint8_t *buf,
                                 size_t cap, embed_bool *ae)
{
    if (level != QUIC_ENC_INITIAL && level != QUIC_ENC_HANDSHAKE)
    {
        return 0;
    }
    size_t flen = 0;
    QuicTlsServerV.flight_args.qt = &qc->tls;
    QuicTlsServerV.flight_args.level = level;
    QuicTlsServerV.flight_args.len = &flen;
    QuicTlsServer.flight(work);
    const uint8_t *flight = QuicTlsServerV.bytes;
    if (!flight || s->crypto_tx_off >= flen)
    {
        return 0; // other than INITIAL/HANDSHAKE, which the guard above already excluded
    }
    size_t remain = flen - (size_t)s->crypto_tx_off;
    // Leave room for the CRYPTO frame header (type + offset + length varints, <= 1+8+8).
    size_t room = (cap > 20) ? (cap - 20) : 0;
    size_t take = remain < room ? remain : room;
    if (!take)
    {
        return 0;
    }
    size_t quic_frame_n = QuicFrame.build_crypto(work, buf, cap, s->crypto_tx_off, flight + s->crypto_tx_off, take);
    size_t n = quic_frame_n;
    if (n)
    {
        s->crypto_tx_off += take;
        *ae = EMBED_TRUE;
    }
    return n;
}

// Append 1-RTT extras (HANDSHAKE_DONE + stream data) at APP level; returns bytes written, sets *ae.
static size_t build_app_frames(const uint8_t *work, QuicConnCtx *qc, int level, uint8_t *buf, size_t cap,
                               embed_bool *ae)
{
    if (level != QUIC_ENC_APP)
    {
        return 0;
    }
    size_t p = 0;
    if (qc->handshake_done_queued)
    {
        size_t quic_frame_n = QuicFrame.build_handshake_done(work, buf + p, cap - p);
        size_t n = quic_frame_n;
        if (n)
        { // ACK/CRYPTO. Thus the datagram-sized scratch always has room for it

            p += n;
            qc->handshake_done_queued = EMBED_FALSE;
            qc->handshake_done_sent = EMBED_TRUE;
            *ae = EMBED_TRUE;
        }
    }
    for (size_t i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        QuicStream *st = &qc->streams[i];
        if (st->id == UINT64_MAX)
        {
            continue;
        }
        embed_bool more = st->tx_sent < st->tx_have;
        embed_bool fin_due = st->tx_fin && !st->tx_fin_sent && st->tx_sent == st->tx_have;
        if (!more && !fin_due)
        {
            continue;
        }
        size_t room = (cap - p > 24) ? (cap - p - 24) : 0;
        size_t remain = st->tx_have - st->tx_sent;
        size_t take = remain < room ? remain : room;
        embed_bool fin = st->tx_fin && (st->tx_sent + take == st->tx_have);
        size_t quic_frame_n =
            QuicFrame.build_stream(work, buf + p, cap - p, st->id, st->tx_off, st->tx + st->tx_sent, take, fin);
        size_t n = quic_frame_n;
        if (n)
        {
            p += n;
            st->tx_off += take;
            st->tx_sent += take;
            st->tx_fin_sent = st->tx_fin_sent || fin;
            *ae = EMBED_TRUE;
        }
    }
    return p;
}

// Build the frame payload for one encryption level into buf. Returns its length (0 = nothing to send). Sets @p ae true
// if the payload carries a frame that elicits an ACK (CRYPTO / STREAM / HANDSHAKE_DONE). That arms loss recovery for
// this space.
static size_t build_frames(const uint8_t *work, QuicConnCtx *qc, int level, uint8_t *buf, size_t cap, embed_bool *ae)
{
    QuicPnSpace *s = &qc->space[level];
    size_t p = 0;
    *ae = EMBED_FALSE;

    // During the close, the only frame that we send is the transport CONNECTION_CLOSE (RFC 9000 sec 10.2.3). It does
    // not elicit an ACK (*ae stays false). Thus no PTO arms for it. QuicConnNs::send calls this for a single level when
    // a close waits in the queue. Thus it goes out exactly one time.
    if (qc->close_queued && !qc->close_sent)
    {
        size_t quic_frame_n = QuicFrame.build_connection_close(work, buf, cap, qc->close_is_app, qc->close_error,
                                                               qc->close_frame_type, NULL, 0);
        return quic_frame_n;
    }

    p += build_ack_frame(work, s, buf + p, cap - p); // ACK first, if we owe one
    p += build_crypto_frame(work, qc, level, s, buf + p, cap - p, ae);
    p += build_app_frames(work, qc, level, buf + p, cap - p, ae);
    return p;
}

// Long-header packet type for an encryption level.
static uint8_t level_lp_type(int level)
{
    return level == QUIC_ENC_INITIAL ? QUIC_LP_INITIAL : QUIC_LP_HANDSHAKE;
}

// Bytes a protected packet needs on top of its payload: AEAD tag + packet number, plus the header.
static size_t packet_overhead(const QuicConnCtx *qc, embed_bool is_long, uint8_t pn_len)
{
    size_t overhead = (size_t)PROTOCORE_AES128GCM_TAG_LEN + pn_len;
    if (is_long)
    {
        // type(1) + version(4) + dcid_len(1) + dcid + scid_len(1) + scid, then the Initial token
        // varint and the Length varint (bounded generously - both are far smaller in practice).
        overhead += 7u + qc->dcid_len + qc->scid_len + 1u + 4u;
    }
    else
    {
        overhead += 1u + qc->dcid_len; // short header: first byte + DCID, no length on the wire
    }
    return overhead;
}

// Build one protected packet for a level into out; returns its length (0 = nothing to send).
static size_t build_packet(const uint8_t *work, QuicConnCtx *qc, int level, uint8_t *out, size_t cap)
{
    QuicPnSpace *s = &qc->space[level];
    if (s->discarded)
    {
        return 0;
    }
    QuicPacketKeys *const keys = seal_keys(qc, level);
    if (!keys)
    {
        return 0;
    }

    uint64_t pn = s->next_pn;
    uint8_t quic_packet_u8 = QuicPacket.pn_length(work, pn, s->largest_acked);
    uint8_t pn_len = quic_packet_u8;
    embed_bool is_long = (level != QUIC_ENC_APP);

    // Reserve the frame room BEFORE the payload fills. As it writes, build_frames() moves the send offsets of the
    // connection forward. These are crypto_tx_off, and the tx_off / tx_sent of each stream. The header, packet number
    // and AEAD tag come after. The code cannot then reject a payload that does not fit. The offsets already count those
    // bytes as sent, and they never go out.
    //
    // That is silent data loss. The packet needs header + pn + 16-byte tag on top of the payload. Thus build_frames
    // must not get the whole PROTOCORE_QUIC_MAX_DATAGRAM scratch. If it does, a stream with ~1326+ bytes pending, or a
    // Handshake CRYPTO flight with a large certificate, gives a payload that does not fit. Bound the payload.
    size_t overhead = packet_overhead(qc, is_long, pn_len);
    if (cap <= overhead)
    {
        return 0;
    }
    size_t budget = cap - overhead;

    uint8_t frames[PROTOCORE_QUIC_MAX_DATAGRAM];
    // Dead with every current caller - quic_server's datagram buffer is itself
    // PROTOCORE_QUIC_MAX_DATAGRAM. Thus `cap - overhead` is always below `frames` - but kept as the bound
    // on the memcpy target if a caller ever hands us a larger buffer.
    if (budget > sizeof(frames))
    {
        budget = sizeof(frames);
    }
    // Leave room for the PADDING the header-protection minimum may need (RFC 9001 sec 5.4.2).
    if (budget < 4)
    {
        return 0;
    }
    budget -= 4;
    embed_bool ae = EMBED_FALSE;
    size_t frame_len = build_frames(work, qc, level, frames, budget, &ae);
    if (frame_len == 0)
    {
        return 0;
    }

    // Header protection samples 16 bytes at (packet number + 4). Thus the packet number and payload
    // together must be at least 4 bytes (RFC 9001 sec 5.4.2). Pad tiny packets (e.g. a lone
    // HANDSHAKE_DONE or ACK) with PADDING frames (zero bytes) to reach that minimum.
    if ((size_t)pn_len + frame_len < 4)
    {
        size_t pad = 4 - pn_len - frame_len;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = frames + frame_len, .val = 0, .bytes = pad);
        frame_len += pad;
    }

    size_t p = 0;
    if (is_long)
    {
        // Invariant header fields, then the type-specific token (Initial only) + Length + PN.
        size_t quic_packet_n = QuicPacket.build_long_header(work, out, cap, level_lp_type(level), QUIC_VERSION_1,
                                                            qc->dcid, qc->dcid_len, qc->scid, qc->scid_len, pn_len);
        size_t hn = quic_packet_n;
        if (!hn)
        {
            return 0;
        }
        p = hn;
        if (level == QUIC_ENC_INITIAL)
        {
            size_t quic_varint_n = QuicVarint.encode(work, out + p, cap - p, 0);
            size_t n = quic_varint_n; // empty token
            if (!n)
            {
                return 0;
            }
            p += n;
        }
        uint64_t length = (uint64_t)pn_len + frame_len + PROTOCORE_AES128GCM_TAG_LEN;
        size_t quic_varint_n = QuicVarint.encode(work, out + p, cap - p, length);
        size_t n = quic_varint_n;
        if (!n)
        {
            return 0;
        }
        p += n;
    }
    else
    {
        // Short header: 0x40 fixed bit | pn_len-1; then the peer's DCID (no length on the wire).
        if (1 + qc->dcid_len > cap)
        {
            return 0;
        }
        out[0] = (uint8_t)(0x40 | (pn_len - 1));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 1, .src = qc->dcid, .bytes = qc->dcid_len);
        p = 1 + qc->dcid_len;
    }

    size_t pn_offset = p;
    // Bound the whole packet first (p <= cap here). The header builders checked their own writes, but not the packet
    // number + payload + tag that follow. Thus verify that the remainder fits before the write. That prevents a size_t
    // addition wrap in the bounds check (cpp:S3519).
    //
    // The payload budget against `overhead` at the start makes this redundant. That budget makes the offsets from
    // build_frames() safe to keep. This check stays as defense in depth.
    if (cap - p < (size_t)pn_len + frame_len + PROTOCORE_AES128GCM_TAG_LEN)
    {
        return 0;
    }
    // Write the (unprotected) truncated packet number.
    for (uint8_t i = 0; i < pn_len; i++)
    {
        out[pn_offset + i] = (uint8_t)(pn >> (8 * (pn_len - 1 - i)));
    }
    p += pn_len;

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = frames, .bytes = frame_len);

    size_t quic_crypto_n = QuicCrypto.packet_protect(work, out, cap, pn_offset, pn_len, pn, frame_len, keys, is_long);
    size_t total = quic_crypto_n;
    if (!total)
    {
        return 0;
    }
    if (ae)
    {
        s->last_ae_pn = (int64_t)pn; // this space now has data in flight that needs an ACK
    }
    s->next_pn++;
    return total;
}

// The highest encryption level (INITIAL..APP) whose seal keys we still hold. At that level, the peer can still decrypt
// a CONNECTION_CLOSE. Falls back to INITIAL.
static int protocore_quic_highest_sealed_level(QuicConnCtx *qc)
{
    for (int l = QUIC_ENC_APP; l >= QUIC_ENC_INITIAL; l--)
    {
        if (!qc->space[l].discarded && seal_keys(qc, l))
        {
            return l;
        }
    }
    return QUIC_ENC_INITIAL;
}

static size_t quic_conn_build(const uint8_t *work, QuicConnCtx *qc, uint8_t *out, size_t cap)
{
    if (qc->closed && !qc->draining)
    {
        return 0;
    }
    // Anti-amplification (RFC 9000 sec 8.1): before the address of the client is valid, send nothing after we put 3x
    // the received bytes on the wire. Check this BEFORE the packet build. Thus a blocked send never moves the
    // packet-number / CRYPTO / stream state forward. A build and then a discard puts the flight out of sync. An error
    // of at most one datagram is acceptable here.
    if (!qc->address_validated && qc->sent_bytes >= 3 * qc->recv_bytes)
    {
        return 0;
    }
    if (cap > PROTOCORE_QUIC_MAX_DATAGRAM)
    {
        cap = PROTOCORE_QUIC_MAX_DATAGRAM;
    }

    // A queued transport CONNECTION_CLOSE goes out one time, at the highest encryption level whose keys we still hold.
    // Thus the peer can decrypt it. Then the connection closes. It replaces the normal frame build, because an endpoint
    // in a close sends no other frame. The amplification limit above bounds it.
    if (qc->close_queued && !qc->close_sent)
    {
        // Send at the level of the error, because the peer holds those keys. If the code discarded that space after the
        // error, fall back to the highest level whose keys we still hold.
        int level = qc->close_level;
        if (level < QUIC_ENC_INITIAL || level > QUIC_ENC_APP || qc->space[level].discarded || !seal_keys(qc, level))
        {
            level = protocore_quic_highest_sealed_level(qc);
        }
        size_t n = build_packet(work, qc, level, out, cap);
        if (n)
        {
            qc->close_sent = EMBED_TRUE;
            qc->closed = EMBED_TRUE;
            qc->sent_bytes += n;
        }
        return n;
    }

    size_t dg = 0;
    // Coalesce Initial, then Handshake, then 1-RTT into one datagram.
    for (int level = QUIC_ENC_INITIAL; level <= QUIC_ENC_APP; level++)
    {
        size_t n = build_packet(work, qc, level, out + dg, cap - dg);
        dg += n;
    }
    if (dg == 0)
    {
        return 0;
    }
    qc->sent_bytes += dg;
    return dg;
}

// PTO period with exponential backoff, capped so the shift cannot overflow (RFC 9002 sec 6.2.1).
static uint32_t pto_period(uint8_t count)
{
    uint32_t p = PROTOCORE_QUIC_PTO_MS;
    uint8_t i = 0;
    while (i < count && p < (1u << 30))
    {
        p <<= 1;
        i++;
    }
    return p;
}
// A space has data in flight that needs an ACK. It sent a packet that elicits an ACK, the peer did not acknowledge it
// yet, and its keys are still live.
static embed_bool space_outstanding(const QuicPnSpace *s)
{
    return !s->discarded && s->last_ae_pn >= 0 && s->largest_acked < s->last_ae_pn;
}

static void quic_conn_timeout(QuicConnCtx *qc, uint32_t now_ms)
{
    if (qc->closed)
    {
        return;
    }
    // Loss recovery (RFC 9002): a Probe Timeout drives the retransmission, because the peer does not trigger a lost
    // server packet again. A duplicate ClientHello delivers no CRYPTO again, and the peer never asks again for a lost
    // 1-RTT response. All data in a live space that the peer did not acknowledge is in flight. That is the handshake
    // CRYPTO flight, HANDSHAKE_DONE, or the 1-RTT response.
    embed_bool outstanding = space_outstanding(&qc->space[QUIC_ENC_INITIAL]) ||
                             space_outstanding(&qc->space[QUIC_ENC_HANDSHAKE]) ||
                             space_outstanding(&qc->space[QUIC_ENC_APP]);
    if (!outstanding)
    {
        qc->pto_armed = EMBED_FALSE; // everything acknowledged: nothing to retransmit
        qc->pto_count = 0;
        return;
    }
    if (!qc->pto_armed)
    {
        qc->pto_armed = EMBED_TRUE;
        qc->pto_deadline_ms = now_ms + pto_period(qc->pto_count);
        return;
    }
    if ((int32_t)(now_ms - qc->pto_deadline_ms) < 0)
    {
        return; // not yet (wrap-safe compare)
    }

    // PTO fired: mark the unacknowledged data in each space with data in flight for retransmission. Thus the next
    // QuicConnNs::send sends it again. Then back the timer off.
    for (int level = QUIC_ENC_INITIAL; level <= QUIC_ENC_HANDSHAKE; level++)
    {
        if (space_outstanding(&qc->space[level]))
        {
            qc->space[level].crypto_tx_off = 0; // re-send the CRYPTO flight for this level
        }
    }
    if (space_outstanding(&qc->space[QUIC_ENC_APP]))
    {
        // Send 1-RTT data again. The peer removes duplicate STREAM data by offset. Thus a reset of each stream to 0
        // recovers a lost response, and is a no-op for data that the peer already has.
        if (qc->handshake_done_sent)
        {
            qc->handshake_done_queued = EMBED_TRUE;
            qc->handshake_done_sent = EMBED_FALSE;
        }
        for (size_t i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
        {
            QuicStream *st = &qc->streams[i];
            if (st->id == UINT64_MAX)
            {
                continue;
            }
            st->tx_off = 0;
            st->tx_sent = 0;
            st->tx_fin_sent = EMBED_FALSE;
        }
    }
    if (qc->pto_count < 8)
    {
        qc->pto_count++;
    }
    qc->pto_deadline_ms = now_ms + pto_period(qc->pto_count);
}

static size_t quic_conn_stream_put(QuicConnCtx *qc, uint64_t stream_id, const uint8_t *data, size_t len, embed_bool fin)
{
    QuicStream *st = stream_get(qc, stream_id, EMBED_TRUE);
    if (!st)
    {
        return 0;
    }
    size_t room = PROTOCORE_QUIC_STREAM_TX - st->tx_have;
    size_t take = len < room ? len : room;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = st->tx + st->tx_have, .src = data, .bytes = take);
    st->tx_have += take;
    if (fin && take == len)
    {
        st->tx_fin = EMBED_TRUE;
    }
    return take;
}

static void quic_conn_close_transport(QuicConnCtx *qc, uint64_t error_code)
{
    // Application-initiated close: send at the highest level we still hold keys for.
    int level = protocore_quic_highest_sealed_level(qc);
    queue_close(qc, error_code, 0, level, EMBED_FALSE);
}

static void quic_conn_close_application(QuicConnCtx *qc, uint64_t error_code)
{
    // RFC 9000 sec 19.19 / 10.2.3: the application variant travels only in 1-RTT packets. Before those keys exist, the
    // same intent goes as a transport close with APPLICATION_ERROR, and its error code belongs to the transport. Thus
    // the code drops @p error_code, and does not read it as a different code.
    int level = protocore_quic_highest_sealed_level(qc);
    if (level != QUIC_ENC_APP)
    {
        queue_close(qc, QUIC_ERR_APPLICATION, 0, level, EMBED_FALSE);
        return;
    }
    queue_close(qc, error_code, 0, level, EMBED_TRUE);
}

static embed_bool quic_conn_done(const QuicConnCtx *qc)
{
    return qc->tls.state == QTLS_DONE;
}

static embed_bool quic_conn_gone(const QuicConnCtx *qc)
{
    return qc->closed || qc->draining;
}

// --- the entries -----------------------------------------------------------

// The bound context span, as the connection of this file. Every entry starts here. Thus no entry reads the bind two
// times, and no entry carries the span as a parameter.
static QuicConnCtx *qc_bound(uint8_t *work)
{
    return work ? QUIC_CTX(work) : NULL;
}

void protocore_quic_conn_init(uint8_t *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc || !QuicConnV.bind.b || !QuicConnV.init_args.cfg)
    {
        return;
    }
    qc->b = QuicConnV.bind.b; // survives the wipe inside quic_conn_open
    quic_conn_open(work, qc, QuicConnV.init_args.cfg, QuicConnV.init_args.odcid, QuicConnV.init_args.odcid_len,
                   QuicConnV.init_args.peer_scid, QuicConnV.init_args.peer_scid_len, QuicConnV.init_args.our_scid,
                   QuicConnV.init_args.our_scid_len, &QuicConnV.cb);
    QuicConnV.ok = !qc->closed;
}

void protocore_quic_conn_callbacks(uint8_t *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc)
    {
        return;
    }
    qc->cb = QuicConnV.cb;
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_recv(uint8_t *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc || !QuicConnV.recv_args.datagram)
    {
        return;
    }
    QuicConnV.ok = quic_conn_take(qc, QuicConnV.recv_args.datagram, QuicConnV.recv_args.len);
}

void protocore_quic_conn_send(uint8_t *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    QuicConnV.n = 0;
    if (!qc || !QuicConnV.send_args.out)
    {
        return;
    }
    QuicConnV.n = quic_conn_build(work, qc, QuicConnV.send_args.out, QuicConnV.send_args.cap);
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_on_timeout(uint8_t *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc)
    {
        return;
    }
    quic_conn_timeout(qc, QuicConnV.timeout_args.now_ms);
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_stream_send(uint8_t *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    QuicConnV.n = 0;
    if (!qc)
    {
        return;
    }
    QuicConnV.n = quic_conn_stream_put(qc, QuicConnV.stream_send_args.stream_id, QuicConnV.stream_send_args.data,
                                       QuicConnV.stream_send_args.len, QuicConnV.stream_send_args.fin);
    QuicConnV.ok = EMBED_TRUE;
}

// A datagram names its connection by DCID. A long header carries the id that we chose (scid), or the one that the
// client first used (odcid). A short header carries only the first one. The ids belong to the context. Thus this file
// asks for the match, and does not read the ids.
void protocore_quic_conn_owns(uint8_t *work)
{
    const QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    const uint8_t *dcid = QuicConnV.owns_args.dcid;
    const uint8_t len = QuicConnV.owns_args.dcid_len;
    if (!qc || !dcid)
    {
        return;
    }
    if (len == qc->scid_len && EMBED_CALL(memor.cmp, MemoriaCfg, .src = dcid, .other = qc->scid, .bytes = len) == 0)
    {
        QuicConnV.ok = EMBED_TRUE;
        return;
    }
    if (len == qc->odcid_len && EMBED_CALL(memor.cmp, MemoriaCfg, .src = dcid, .other = qc->odcid, .bytes = len) == 0)
    {
        QuicConnV.ok = EMBED_TRUE;
    }
}

void protocore_quic_conn_close(uint8_t *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc)
    {
        return;
    }
    quic_conn_close_transport(qc, QuicConnV.close_args.error_code);
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_close_app(uint8_t *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc)
    {
        return;
    }
    quic_conn_close_application(qc, QuicConnV.close_args.error_code);
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_is_established(uint8_t *work)
{
    const QuicConnCtx *qc = qc_bound(work);
    QuicConnV.established = EMBED_FALSE;
    QuicConnV.ok = (qc != NULL);
    if (qc)
    {
        QuicConnV.established = quic_conn_done(qc);
    }
}

void protocore_quic_conn_is_closed(uint8_t *work)
{
    const QuicConnCtx *qc = qc_bound(work);
    QuicConnV.closed = EMBED_TRUE; // an unbound connection answers nothing, as a closed one does
    QuicConnV.ok = (qc != NULL);
    if (qc)
    {
        QuicConnV.closed = quic_conn_gone(qc);
    }
}

/** @brief The operands and the outcome. */
QuicConnVars QuicConnV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_ENABLE_HTTP3
