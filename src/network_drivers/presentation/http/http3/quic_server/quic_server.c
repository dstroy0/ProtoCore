// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_server.c
 * @brief HTTP/3 server glue - implementation. See quic_server.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_HTTP3

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_server/quic_server.h"
#include "shared/octets/octets.h"

#include "crypto/rng/rng.h" // protocore_rng_octets

#include "memoria_anularis/memoria_anularis.h" // protocore_atomic
#include "network_drivers/presentation/http/http3/quic_crypto/quic_crypto.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h"
#include "network_drivers/presentation/http/http3/quic_tls/quic_tls.h" // QuicTlsConfig
#include "network_drivers/presentation/http/http3/quic_tp/quic_tp.h"
#include "server/core/worker/worker.h" // the two engines' byte spans

#include "network_drivers/transport/udp/server/server.h" // UdpListener: the bound port datagrams arrive on
#include "shared/ip/ip.h"                                // PROTOCORE_IP_STR_MAX: the text of an IPv6 peer

EMBED_BEGIN_DECLS

// The pool of the engines and the ingest ring are large. Thus a board with PSRAM can put them there, as it can the
// HTTP/2 pool. The default is the internal DRAM. A build that is too large for it sets
// PROTOCORE_QUIC_SERVER_IN_PSRAM=1. The core then needs CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY.
#ifndef PROTOCORE_QUIC_SERVER_IN_PSRAM
#define PROTOCORE_QUIC_SERVER_IN_PSRAM PROTOCORE_POOLS_IN_PSRAM
#endif
#ifndef PROTOCORE_QUIC_SERVER_ACK_DRAM
#define PROTOCORE_QUIC_SERVER_ACK_DRAM 0 ///< consciously accept the pool in internal DRAM (roomy S3 / P4)
#endif
// The QuicConn + H3Conn pool plus the ingest ring are tens of KB; on a device that is a deliberate
// footprint choice. Fail fast (like PROTOCORE_ENABLE_SSH_ZLIB / PROTOCORE_ENABLE_HTTP2) so it is not an
// accidental DRAM overflow: move the pool to PSRAM, or acknowledge the internal-DRAM cost.
#if PROTOCORE_HAS_BOUNDED_DRAM && !PROTOCORE_QUIC_SERVER_IN_PSRAM && !PROTOCORE_QUIC_SERVER_ACK_DRAM
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_ENABLE_HTTP3 - the protocore_quic_server QuicConn+H3Conn pool + ingest ring are tens of KB. Set PROTOCORE_QUIC_SERVER_IN_PSRAM=1 on a PSRAM board (S3 / P4 / WROVER built with CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y, tools/psram/README.md), OR set PROTOCORE_QUIC_SERVER_ACK_DRAM=1 to accept the internal-DRAM cost (fits a small pool on a roomy chip)."
#endif
// One buffered inbound datagram (payload + the peer it arrived from).
typedef struct
{
    embed_u8 data[PROTOCORE_QUIC_MAX_DATAGRAM];
    embed_u16 len;
    QuicPeer peer;
} QuicIngest;

// One pool entry: a QUIC connection and its HTTP/3 engine. The connection has the addresses of its client.
typedef struct
{
    embed_bool used;
    embed_u32 id;     ///< stable handle for protocore_quic_server_h3()
    embed_u8 *qc;     ///< PROTOCORE_QUIC_CONN_CTX_BORROW secure bytes: the QUIC connection
    embed_u8 *qcb;    ///< PROTOCORE_QUIC_CONN_BORROW plaintext bytes it owes its streams
    embed_u8 *h3;     ///< PROTOCORE_H3_CONN_BORROW plaintext bytes: the HTTP/3 connection
    embed_bool ended; ///< the connection closed, and the entry waits for the late packets of it
    embed_u32 end_ms; ///< when it closed
} QuicSlot;

/**
 * @brief The server's control state: what the ingest ring, the config and the identity counter need.
 *
 * @var QuicServerCtx::ring_head   producer (udp / ingest) advances
 * @var QuicServerCtx::ring_tail   consumer (poll) advances
 * @var QuicServerCtx::cfg         the installed certificate, key and randomness source
 * @var QuicServerCtx::on_field    what each field of a request goes to
 * @var QuicServerCtx::on_request  the function that takes a whole request
 * @var QuicServerCtx::ready       whether the application takes a request now
 * @var QuicServerCtx::app         the opaque pointer that each callback gets
 * @var QuicServerCtx::port        the bound UDP port
 * @var QuicServerCtx::running     the server is up
 * @var QuicServerCtx::next_id     set to 1 by begin; never handed out as 0
 * @var QuicServerCtx::refusal_keys the Initial keys of the client that the server refuses now
 * @var QuicServerCtx::refusal_work the expansion of those keys
 * @var QuicServerCtx::out         the datagram that goes out now
 */
typedef struct
{
    embed_atomic_usize ring_head;
    embed_atomic_usize ring_tail;
    QuicServerConfig cfg;
    QuicServerFieldFn on_field;
    QuicServerRequestFn on_request;
    QuicServerReadyFn ready;
    void *app;
    embed_u16 port;
    embed_bool running;
    embed_u32 next_id;
    QuicInitialSecrets refusal_keys;
    embed_u8 refusal_work[PROTOCORE_QUIC_KEYS_BORROW];
    embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
} QuicServerCtx;

// The caller's borrow, split: the control state, then the connection pool, then the ingest ring.
// One pointer arrives and every region is that pointer plus a compile-time offset. Thus the assert
// below proves the span covers them before anything runs.
#define QSRV_OFF_CTX 0u
#define QSRV_OFF_POOL (QSRV_OFF_CTX + EMBED_SIZEOF(QuicServerCtx))
#define QSRV_OFF_RING (QSRV_OFF_POOL + (embed_word)PROTOCORE_QUIC_MAX_CONNS * EMBED_SIZEOF(QuicSlot))
EMBED_STATIC_ASSERT(QSRV_OFF_RING + (embed_word)PROTOCORE_QUIC_INGEST_RING * EMBED_SIZEOF(QuicIngest) <=
                        PROTOCORE_QUIC_SERVER_BORROW,
                    "PROTOCORE_QUIC_SERVER_BORROW is short of the server - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(QSRV_OFF_CTX % EMBED_ALIGNOF(QuicServerCtx) == 0,
                    "QSRV_OFF_CTX is not a multiple of alignof(QuicServerCtx) - QSRV_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");
EMBED_STATIC_ASSERT(QSRV_OFF_POOL % EMBED_ALIGNOF(QuicSlot) == 0,
                    "QSRV_OFF_POOL is not a multiple of alignof(QuicSlot) - QSRV_POOL() would return a misaligned "
                    "pointer; pad the region ahead of it");
EMBED_STATIC_ASSERT(QSRV_OFF_RING % EMBED_ALIGNOF(QuicIngest) == 0,
                    "QSRV_OFF_RING is not a multiple of alignof(QuicIngest) - QSRV_RING() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define QSRV_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const QuicServerCtx *)(const void *)((w) + QSRV_OFF_CTX),                                   \
        default: (QuicServerCtx *)(void *)((w) + QSRV_OFF_CTX))
#define QSRV_POOL(w)                                                                                                   \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const QuicSlot *)(const void *)((w) + QSRV_OFF_POOL),                                       \
        default: (QuicSlot *)(void *)((w) + QSRV_OFF_POOL))
#define QSRV_RING(w)                                                                                                   \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const QuicIngest *)(const void *)((w) + QSRV_OFF_RING),                                     \
        default: (QuicIngest *)(void *)((w) + QSRV_OFF_RING))

// The one owned instance, private to this TU: the pointer to the bytes this server took for
// itself. The two callbacks below carry the transport's signature and reach it through here.
static embed_u8 *s_span;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE_AT(PROTOCORE_QUIC_SERVER_IN_PSRAM, quic_server_span_cells,
                          PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_QUIC_SERVER_BORROW));
LocusCarcerum(quic_server_span_site, MMGR_MINIMUM_SECURITY(quic_server_span_cells));

// The cellblocks of the connections: the QUIC contexts, which are key material, and the plaintext bytes of the two
// engines. Each entry of the pool takes its three cells one time.
PROTOCORE_POOL_STORAGE_AT(PROTOCORE_QUIC_SERVER_IN_PSRAM, quic_context_cells,
                          (embed_word)
                              PROTOCORE_QUIC_MAX_CONNS *PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_QUIC_CONN_CTX_BORROW));
PROTOCORE_POOL_STORAGE_AT(PROTOCORE_QUIC_SERVER_IN_PSRAM, quic_stream_cells,
                          (embed_word)PROTOCORE_QUIC_MAX_CONNS *(PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_QUIC_CONN_BORROW) +
                                                                 PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_H3_CONN_BORROW)));
LocusCarcerum(quic_conn_site, MMGR_MAXIMUM_SECURITY(quic_context_cells), MMGR_MINIMUM_SECURITY(quic_stream_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_quic_server_span(void)
{
    if (s_span == EMBED_NULL)
    {
        s_span = (embed_u8 *)protocore_plain_persist_from(&quic_server_span_site.quic_server_span_cells,
                                                          PROTOCORE_QUIC_SERVER_BORROW);
    }
    return s_span;
}

// Copy @p src into @p dst up to its NUL, or up to one octet less than @p cap, and write a NUL.
static void copy_str(char *dst, embed_word cap, const char *src)
{
    embed_word n = 0;
    while (src[n] && n + 1 < cap)
    {
        dst[n] = src[n];
        n++;
    }
    dst[n] = 0;
}

static void server_send(embed_u8 *work, const QuicPeer *peer, const embed_u8 *data, embed_word len)
{
    protocore_ip dst = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = peer->ip;
    IpV.args.out = &dst;
    Ip.parse(work);
    if (IpV.ok)
    {
        UdpListenerV.port = QSRV_CTX(work)->port;
        UdpListenerV.send_args.dst = &dst;
        UdpListenerV.send_args.dst_port = peer->port;
        UdpListenerV.send_args.data = data;
        UdpListenerV.send_args.len = len;
        UdpListener.sendto(protocore_udp_listener_span());
    }
}

// --- ingest ring (SPSC: one producer fills, protocore_quic_server_poll consumes) ------------------------
// Each cursor counts over two turns of the ring. Thus equal cursors are an empty ring, and cursors one turn apart are a
// full one. No entry stays empty to tell the two apart.
#define QUIC_RING_TURNS (2u * PROTOCORE_QUIC_INGEST_RING)

static embed_bool ring_push(embed_u8 *work, const embed_u8 *dg, embed_word len, const char *ip, embed_u16 port)
{
    if (len == 0 || len > PROTOCORE_QUIC_MAX_DATAGRAM)
    {
        return EMBED_FALSE;
    }
    const embed_word head = (embed_word)EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg,
                                                   .word = &QSRV_CTX(work)->ring_head);
    const embed_word tail = (embed_word)EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg,
                                                   .word = &QSRV_CTX(work)->ring_tail);
    if ((head + QUIC_RING_TURNS - tail) % QUIC_RING_TURNS == PROTOCORE_QUIC_INGEST_RING)
    {
        return EMBED_FALSE; // ring full: drop (QUIC recovers via retransmission)
    }
    QuicIngest *e = &QSRV_RING(work)[head % PROTOCORE_QUIC_INGEST_RING];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->data, .src = dg, .bytes = len);
    e->len = (embed_u16)len;
    copy_str(e->peer.ip, EMBED_SIZEOF(e->peer.ip), ip);
    e->peer.port = port;
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &QSRV_CTX(work)->ring_head,
               .value = (head + 1u) % QUIC_RING_TURNS); // publish after the record is fully written
    return EMBED_TRUE;
}

// The oldest queued datagram, in its place in the ring, or EMBED_NULL. The receive path does not write that entry until
// ring_done() gives it back. Thus no copy of the datagram goes on the stack.
static const QuicIngest *ring_first(const embed_u8 *work)
{
    const embed_word tail = (embed_word)EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg,
                                                   .word = &QSRV_CTX(work)->ring_tail);
    if (tail == (embed_word)EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg,
                                       .word = &QSRV_CTX(work)->ring_head))
    {
        return EMBED_NULL;
    }
    // The borrow has the whole ring. The assert of its size proves this, and the analyzer does not read it.
    return &QSRV_RING(work)[tail % PROTOCORE_QUIC_INGEST_RING]; // NOSONAR(c:S3519): see above
}

// Give the entry of @p done back to the receive path. A handler can stop the server, and the ring is then empty.
static void ring_done(embed_u8 *work, const QuicIngest *done)
{
    if (ring_first(work) == done)
    {
        const embed_word tail = (embed_word)EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg,
                                                       .word = &QSRV_CTX(work)->ring_tail);
        EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &QSRV_CTX(work)->ring_tail,
                   .value = (tail + 1u) % QUIC_RING_TURNS);
    }
}

// --- slot pool --------------------------------------------------------------------------------
static QuicSlot *slot_by_id(embed_u8 *work, embed_u32 id)
{
    for (embed_u8 i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        if (QSRV_POOL(work)[i].used && QSRV_POOL(work)[i].id == id)
        {
            return &QSRV_POOL(work)[i]; // NOSONAR(c:S3519): a static_assert on QSRV_OFF_RING bounds the pool
        }
    }
    return EMBED_NULL;
}

static QuicSlot *alloc_slot(embed_u8 *work)
{
    // Where each entry is in use, a new client takes the first one whose connection closed.
    embed_bool full = EMBED_TRUE;
    for (embed_u8 i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        full = (embed_bool)(full && QSRV_POOL(work)[i].used);
    }
    for (embed_u8 i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        if (!QSRV_POOL(work)[i].used || (full && QSRV_POOL(work)[i].ended))
        {
            QuicSlot *s = &QSRV_POOL(work)[i];
            // The borrows of the two engines belong to the entry, and not to its connection. The persistent end takes
            // nothing back. Thus the zero keeps the borrows, and each init wipes their bytes.
            embed_u8 *qc_ctx = s->qc;
            embed_u8 *qc_bytes = s->qcb;
            embed_u8 *h3_bytes = s->h3;
            EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = EMBED_SIZEOF(*s));
            s->qc = qc_ctx;
            s->qcb = qc_bytes;
            s->h3 = h3_bytes;
            s->used = EMBED_TRUE;
            s->id = QSRV_CTX(work)->next_id++;
            if (QSRV_CTX(work)->next_id == 0)
            // true branch (wrap) is unreachable - it needs 2^32 allocations in
            // one process lifetime (next_id is never reset except by begin()),
            // which no host test can drive
            {
                QSRV_CTX(work)->next_id = 1;
            }
            return s; // NOSONAR(c:S3519): a static_assert on QSRV_OFF_RING bounds the pool
        }
    }
    return EMBED_NULL;
}

// The HTTP/3 engine gives each field of a request here. Forward it to the application by conn id.
static void protocore_h3_on_field(void *app, embed_u8 *h3, // NOSONAR(c:S995): the type of the hook has it
                                  embed_u64 stream_id, const char *name, embed_word name_len, const char *value,
                                  embed_word value_len)
{
    (void)h3;
    embed_u8 *work = protocore_quic_server_span();
    const QuicSlot *s = (QuicSlot *)app;
    if (QSRV_CTX(work)->on_field)
    {
        QSRV_CTX(work)->on_field(QSRV_CTX(work)->app, s->id, stream_id, name, name_len, value, value_len);
    }
}

// The HTTP/3 engine surfaces a completed request here. Forward it to the application by conn id.
static embed_bool protocore_h3_ready(void *app)
{
    (void)app; // the application answers for the whole server, and not for one connection
    const QuicServerReadyFn ready = QSRV_CTX(protocore_quic_server_span())->ready;
    return (embed_bool)(ready == EMBED_NULL || ready());
}

static void protocore_h3_on_request(void *app, embed_u8 *h3, // NOSONAR(c:S995): the type of the hook has it
                                    embed_u64 stream_id, const embed_u8 *body, embed_word body_len)
{
    (void)h3;
    embed_u8 *work = protocore_quic_server_span();
    const QuicSlot *s = (QuicSlot *)app;
    if (QSRV_CTX(work)->on_request)
    {
        QSRV_CTX(work)->on_request(QSRV_CTX(work)->app, s->id, stream_id, body, body_len);
    }
}

// Draw the data of a path test from the generator of the server.
static embed_bool path_draw(embed_u8 *out, embed_word len)
{
    QSRV_CTX(protocore_quic_server_span())->cfg.rng(out, len);
    return EMBED_TRUE;
}

// Open a connection for a client's first Initial packet.
static QuicSlot *open_conn(embed_u8 *work, const QuicLongHeader *lh, const QuicPeer *peer)
{
    QuicSlot *s = alloc_slot(work);
    if (!s)
    {
        return EMBED_NULL;
    }

    QuicTlsConfig tc;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &tc, .val = 0, .bytes = EMBED_SIZEOF(tc));
    tc.cert_der = QSRV_CTX(work)->cfg.cert_der;
    tc.cert_len = QSRV_CTX(work)->cfg.cert_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tc.ed25519_seed, .src = QSRV_CTX(work)->cfg.ed25519_seed,
               .bytes = EMBED_SIZEOF(tc.ed25519_seed));
    QuicTp.defaults(work, &tc.params);
    // The defaults of RFC 9000 sec 18.2 are all zero, and a zero stops each stream of the client. Thus the server
    // advertises room for the request, control and QPACK streams.
    tc.params.initial_max_data = 1048576;
    tc.params.initial_max_sd_bidi_remote = 262144;       // client-initiated request streams
    tc.params.initial_max_sd_uni = 262144;               // client control / QPACK encoder+decoder streams
    tc.params.max_idle_timeout = PROTOCORE_QUIC_IDLE_MS; // both ends reclaim the connection after this idle
    QSRV_CTX(work)->cfg.rng(tc.ephemeral_priv, EMBED_SIZEOF(tc.ephemeral_priv));
    QSRV_CTX(work)->cfg.rng(tc.random, EMBED_SIZEOF(tc.random));
#if PROTOCORE_ENABLE_PQC_KEX
    tc.draw = protocore_rng_octets;
#endif

    embed_u8 our_scid[PROTOCORE_QUIC_SCID_LEN];
    QSRV_CTX(work)->cfg.rng(our_scid, EMBED_SIZEOF(our_scid));

    // The slot's spans, taken once from the cellblocks of the connections and reused by every connection
    // this slot carries. The context span is secure because the TLS handshake in it is key material.
    if (s->qc == EMBED_NULL)
    {
        mmgr_span c = EMBED_CALL(spat.from, SpatiumCfg,
                                 .buf = (embed_u8 *)protocore_secure_persist_from(&quic_conn_site.quic_context_cells,
                                                                                  PROTOCORE_QUIC_CONN_CTX_BORROW),
                                 .cap = PROTOCORE_QUIC_CONN_CTX_BORROW);
        mmgr_span b = EMBED_CALL(spat.from, SpatiumCfg,
                                 .buf = (embed_u8 *)protocore_plain_persist_from(&quic_conn_site.quic_stream_cells,
                                                                                 PROTOCORE_QUIC_CONN_BORROW),
                                 .cap = PROTOCORE_QUIC_CONN_BORROW);
        mmgr_span h = EMBED_CALL(spat.from, SpatiumCfg,
                                 .buf = (embed_u8 *)protocore_plain_persist_from(&quic_conn_site.quic_stream_cells,
                                                                                 PROTOCORE_H3_CONN_BORROW),
                                 .cap = PROTOCORE_H3_CONN_BORROW);
        if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = c) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = b) ||
            !EMBED_CALL(spat.ok, SpatiumCfg, .span = h))
        {
            return EMBED_NULL; // no bytes to run out of; the slot opens no connection
        }
        s->qc = c.buf;
        s->qcb = b.buf;
        s->h3 = h.buf;
    }

    QuicConnCallbacks cb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &cb, .val = 0,
               .bytes = EMBED_SIZEOF(cb)); // H3Conn.init installs the real callbacks
    QuicConnV.bind.b = s->qcb;
    QuicConnV.cb = cb;
    QuicConnV.init_args.cfg = &tc;
    QuicConnV.init_args.odcid = lh->dcid;
    QuicConnV.init_args.odcid_len = lh->dcid_len;
    QuicConnV.init_args.peer_scid = lh->scid;
    QuicConnV.init_args.peer_scid_len = lh->scid_len;
    QuicConnV.init_args.our_scid = our_scid;
    QuicConnV.init_args.our_scid_len = PROTOCORE_QUIC_SCID_LEN;
    QuicConnV.init_args.peer = peer;
    QuicConnV.init_args.draw = path_draw;
    QuicConn.init(s->qc);

    H3ConnV.bind.qc = s->qc;
    H3ConnV.app_args.on_field = protocore_h3_on_field;
    H3ConnV.app_args.on_request = protocore_h3_on_request;
    H3ConnV.app_args.ready = protocore_h3_ready;
    H3ConnV.app_args.app = s;
    H3Conn.init(s->h3);

    return s;
}

// Find the connection of a datagram by its Destination Connection ID. An Initial that no connection owns sets
// *is_initial, and its long header goes out. The caller then opens a new connection.
static QuicSlot *route(embed_u8 *work, const embed_u8 *dg, embed_word len, embed_bool *is_initial,
                       QuicLongHeader *lh_out)
{
    *is_initial = EMBED_FALSE;
    if (len < 1)
    {
        // Only the poll calls this, with datagrams of the ring, and the ring takes no empty datagram
        return EMBED_NULL;
    }
    embed_bool quic_packet_ok = QuicPacket.is_long_header(work, dg[0]);
    if (quic_packet_ok)
    {
        const embed_bool quic_long_ok = QuicPacket.parse_long_header(work, dg, len, lh_out);
        if (!quic_long_ok)
        {
            return EMBED_NULL;
        }
        for (embed_u8 i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
        {
            QuicSlot *s = &QSRV_POOL(work)[i];
            if (!s->used)
            {
                continue;
            }
            QuicConnV.owns_args.dcid = lh_out->dcid;
            QuicConnV.owns_args.dcid_len = lh_out->dcid_len;
            QuicConn.owns(s->qc);
            if (QuicConnV.ok)
            {
                return s; // NOSONAR(c:S3519): a static_assert on QSRV_OFF_RING bounds the pool
            }
        }
        // Sec 7.2: the first ID that a client sends to has eight octets at least
        if (lh_out->version == QUIC_VERSION_1 && lh_out->type == QUIC_LP_INITIAL && lh_out->dcid_len >= 8u)
        {
            *is_initial = EMBED_TRUE;
        }
        return EMBED_NULL;
    }
    // Short header (1-RTT): the DCID is our chosen SCID, whose length only we know.
    if (len < (embed_word)1 + PROTOCORE_QUIC_SCID_LEN)
    {
        return EMBED_NULL;
    }
    for (embed_u8 i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        QuicSlot *s = &QSRV_POOL(work)[i];
        if (!s->used)
        {
            continue;
        }
        // A short header has no length for its id. Thus the read uses the one length that this server gives.
        QuicConnV.owns_args.dcid = dg + 1;
        QuicConnV.owns_args.dcid_len = PROTOCORE_QUIC_SCID_LEN;
        QuicConn.owns(s->qc);
        if (QuicConnV.ok)
        {
            return s; // NOSONAR(c:S3519): a static_assert on QSRV_OFF_RING bounds the pool
        }
    }
    return EMBED_NULL;
}

// Sec 6.1: tell a client with another version which one this server has. A Version Negotiation packet has the version
// 0, and it gets no such answer. The fields are the ones that each version has (RFC 9000 sec 17.2.1), and an ID has up
// to 255 octets there. The datagram has 1200 octets or more. Thus the two IDs are in it, and the answer is smaller.
static void version_answer(embed_u8 *work, const QuicIngest *ig)
{
    static const embed_u32 VERSION = QUIC_VERSION_1;
    const embed_u8 *const dg = ig->data;
    const embed_u32 version = ((embed_u32)dg[1] << 24) | ((embed_u32)dg[2] << 16) | ((embed_u32)dg[3] << 8) | dg[4];
    if ((dg[0] & 0x80u) == 0u || version == 0u || version == QUIC_VERSION_1)
    {
        return;
    }
    const embed_u8 dcid_len = dg[5];
    const embed_u8 *const dcid = dg + 6;
    const embed_u8 scid_len = dcid[dcid_len];
    const embed_u8 *const scid = dcid + dcid_len + 1u;
    embed_u8 *const out = QSRV_CTX(work)->out;
    const embed_word len = QuicPacket.build_version_negotiation(work, out, PROTOCORE_QUIC_MAX_DATAGRAM, scid, scid_len,
                                                                dcid, dcid_len, &VERSION, 1u);
    server_send(work, &ig->peer, out, len);
}

// Sec 5.2.2: tell a client that the server has no entry for it. The packet has the keys of the first ID of the client,
// and the server keeps nothing of it.
static void refuse(embed_u8 *work, const QuicLongHeader *lh, const QuicPeer *peer)
{
    QuicServerCtx *const ctx = QSRV_CTX(work);
    embed_u8 *const out = ctx->out;
    // This end gives the ID that the client sent to. No later packet of it finds an entry.
    const embed_word token_at =
        QuicPacket.build_long_header(work, out, PROTOCORE_QUIC_MAX_DATAGRAM, QUIC_LP_INITIAL, QUIC_VERSION_1, lh->scid,
                                     lh->scid_len, lh->dcid, lh->dcid_len, 1u);
    const embed_word number_at = token_at + 2u; // the token length and the Length field have one octet each
    const embed_word frame_len =
        QuicFrame.build_connection_close(work, out + number_at + 1u, PROTOCORE_QUIC_MAX_DATAGRAM - number_at - 1u,
                                         EMBED_FALSE, PROTOCORE_QUIC_ERR_REFUSED, 0u, EMBED_NULL, 0u);
    out[token_at] = 0u;
    // Explicit cast: the packet number, the frame and the tag have 21 octets
    out[token_at + 1u] = (embed_u8)(1u + frame_len + IDEMIP_AEAD_TAG_LEN);
    out[number_at] = 0u;
    QuicCrypto.derive_initial_secrets(work, ctx->refusal_work, lh->dcid, lh->dcid_len, &ctx->refusal_keys);
    const embed_word len = QuicCrypto.packet_protect(work, out, PROTOCORE_QUIC_MAX_DATAGRAM, number_at, 1u, 0u,
                                                     frame_len, &ctx->refusal_keys.server, EMBED_TRUE);
    server_send(work, peer, out, len);
}

static void flush_and_reap(embed_u8 *work, embed_u32 now_ms)
{
    embed_u8 *const out = QSRV_CTX(work)->out;
    for (embed_u8 i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        QuicSlot *s = &QSRV_POOL(work)[i];
        if (!s->used)
        {
            continue;
        }
        QuicConnV.bind.b = s->qcb;
        QuicConnV.timeout_args.now_ms = now_ms;
        QuicConn.on_timeout(s->qc); // retransmit a lost handshake flight (PTO)
        const embed_bool idle = QuicConnV.idle;
        const embed_u32 pto_ms = QuicConnV.pto_ms;
        // Send until the engine has no datagram left
        for (;;)
        {
            QuicConnV.send_args.out = out;
            QuicConnV.send_args.cap = PROTOCORE_QUIC_MAX_DATAGRAM;
            QuicConn.send(s->qc);
            if (QuicConnV.n == 0)
            {
                break;
            }
            server_send(work, QuicConnV.peer, out, QuicConnV.n);
        }
        // A closed connection gives its entry back, and so does one that is idle past the timeout. Thus a client that
        // does not close cannot fill the pool. The unsigned difference is right across a wrap of the clock.
        QuicConn.is_closed(s->qc);
        if (QuicConnV.closed && !s->ended)
        {
            s->ended = EMBED_TRUE;
            s->end_ms = now_ms;
        }
        // Sec 10.2: the state of a closed connection stays for three Probe Timeouts. A late copy of its first packet
        // then opens no second connection.
        if (idle || (s->ended && (now_ms - s->end_ms) >= 3u * pto_ms))
        {
            s->used = EMBED_FALSE;
        }
    }
}

static void udp_ingest_cb(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *ctx)
{
    (void)ctx;
    char ip[PROTOCORE_IP_STR_MAX];
    embed_u16 port = 0;
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.peer_args.ip_out = ip;
    UdpListenerV.peer_args.ip_cap = EMBED_SIZEOF(ip);
    UdpListenerV.peer_args.port_out = &port;
    UdpListener.peer_addr(protocore_udp_listener_span());
    if (!UdpListenerV.ok)
    {
        return;
    }
    (void)ring_push(protocore_quic_server_span(), data, len, ip, port);
}

static void begin(embed_u8 *work)
{
    const QuicServerConfig *cfg = QuicServer.begin_args.cfg;
    QuicServer.ok = EMBED_FALSE;
    if (!cfg || !cfg->rng)
    {
        return;
    }
    QSRV_CTX(work)->cfg = *cfg;
    QSRV_CTX(work)->on_field = QuicServer.begin_args.on_field;
    QSRV_CTX(work)->on_request = QuicServer.begin_args.on_request;
    QSRV_CTX(work)->ready = QuicServer.begin_args.ready;
    QSRV_CTX(work)->app = QuicServer.begin_args.app;
    QSRV_CTX(work)->port = QuicServer.begin_args.port ? QuicServer.begin_args.port : PROTOCORE_HTTP3_PORT;
    for (embed_u8 i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        QSRV_POOL(work)[i].used = EMBED_FALSE;
    }
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &QSRV_CTX(work)->ring_head,
               .value = 0);
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &QSRV_CTX(work)->ring_tail,
               .value = 0);
    QSRV_CTX(work)->next_id = 1;
    QSRV_CTX(work)->running = EMBED_TRUE;
    UdpListenerV.port = QSRV_CTX(work)->port;
    UdpListenerV.bind.handler = udp_ingest_cb;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());
    QuicServer.ok = UdpListenerV.ok;
}

static void poll(embed_u8 *work)
{
    const embed_u32 now_ms = QuicServer.now_ms;
    QuicConnV.timeout_args.now_ms = now_ms; // the time of each datagram of this poll
    if (!QSRV_CTX(work)->running)
    {
        return;
    }
    for (const QuicIngest *ig = ring_first(work); ig != EMBED_NULL; ig = ring_first(work))
    {
        embed_bool is_initial = EMBED_FALSE;
        QuicLongHeader lh = {0};
        QuicSlot *s = route(work, ig->data, ig->len, &is_initial, &lh);
        // Sec 14.1 and sec 6.1: a small datagram opens no connection, and it gets no answer.
        const embed_bool large = (embed_bool)(ig->len >= PROTOCORE_QUIC_INITIAL_MIN);
        if (!s && is_initial && large)
        {
            s = open_conn(work, &lh, &ig->peer);
            if (!s)
            {
                refuse(work, &lh, &ig->peer);
            }
        }
        else if (!s && large)
        {
            version_answer(work, ig);
        }
        if (s)
        {
            QuicConnV.bind.b = s->qcb;
            QuicConnV.recv_args.datagram = ig->data;
            QuicConnV.recv_args.len = ig->len;
            QuicConnV.recv_args.peer = &ig->peer;
            QuicConn.recv(s->qc);
        }
        ring_done(work, ig);
    }
    for (embed_u8 i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        if (QSRV_POOL(work)[i].used)
        {
            H3Conn.resume(QSRV_POOL(work)[i].h3); // a request can have its turn now
        }
    }
    flush_and_reap(work, now_ms);
}

static void active_conns(embed_u8 *work)
{
    embed_u8 n = 0;
    for (embed_u8 i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        if (QSRV_POOL(work)[i].used)
        {
            n++;
        }
    }
    QuicServer.u8 = n;
}

static void stop(embed_u8 *work)
{
    UdpListenerV.port = QSRV_CTX(work)->port;
    UdpListener.close(protocore_udp_listener_span()); // the bind goes first, and no datagram then comes into the ring
    QSRV_CTX(work)->running = EMBED_FALSE;
    for (embed_u8 i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        QSRV_POOL(work)[i].used = EMBED_FALSE;
    }
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &QSRV_CTX(work)->ring_head,
               .value = 0);
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &QSRV_CTX(work)->ring_tail,
               .value = 0);
}

embed_u8 *protocore_quic_server_h3(embed_u32 conn_id)
{
    QuicSlot *const s = slot_by_id(protocore_quic_server_span(), conn_id);
    if (!s)
    {
        return EMBED_NULL;
    }
    H3ConnV.bind.qc = s->qc;
    return s->h3;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
QuicServerNs QuicServer = {.begin = begin, .poll = poll, .active_conns = active_conns, .stop = stop};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3
