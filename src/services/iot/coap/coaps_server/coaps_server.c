// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file coaps_server.c
 * @brief The CoAP-over-DTLS server: the pool, the ingest ring, and the poll. See coaps_server.h.
 */

#include "services/iot/coap/coaps_server/coaps_server.h"
#include "server/core/worker/worker.h" // The persistent end that holds the key material of this module.

#if PROTOCORE_ENABLE_DTLS && PROTOCORE_ENABLE_COAP

#include "cellularum_laboro/cellularum_laboro.h" // The calls cellul.copy and cellul.eq: the peer address text.
#include "memoria_anularis/memoria_anularis.h"   // The atomics of the cursors of the single-producer ingest ring.
#include "memoria_operor/memoria_operor.h" // The calls memor.cpy, memor.set and memor.cmp: the spans that an entry and the ring move.
#include "network_drivers/presentation/security/dtls/dtls_conn/dtls_conn.h"
#include "ports/board_profiles/dram2_pools.h" // protocore_dram2_start: the zero of the cellblock of the ring
#include "server/clock/clock.h"               // The call Clock.millis: the reclaim clock.
#include "services/iot/coap/coap/coap.h"      // CoapV.exchange: the client of a request.
#include "services/iot/coap/coaps/coaps.h"    // Coaps.process: the handshake and the CoAP exchange.
#include "shared/ip/ip.h" // Ip.parse: a reply's destination, and PROTOCORE_IP_STR_MAX: the text of a peer
#include "shared/octets/octets.h"

#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/transport/udp/server/server.h" // UdpListener: the bound port
#endif

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_COAPS_SERVER_BORROW persistent bytes
} CoapsServerOwnCtx;
static CoapsServerOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(coaps_server_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_COAPS_SERVER_BORROW));
LocusCarcerum(coaps_server_span_site, MMGR_MAXIMUM_SECURITY(coaps_server_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_coaps_server_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_secure_persist_from(&coaps_server_span_site.coaps_server_span_cells,
                                                               PROTOCORE_COAPS_SERVER_BORROW);
    }
    return s_own.span;
}

EMBED_BEGIN_DECLS

// The largest inbound datagram buffered: a ClientHello, a client Finished, or one CoAP application
// record (a CoAP message fits one datagram, RFC 7252 sec 4.6). An outbound flight is larger but goes
// straight out and is never buffered here.
#ifndef PROTOCORE_COAPS_MAX_DATAGRAM
#define PROTOCORE_COAPS_MAX_DATAGRAM 1500
#endif
// Scratch for one poll's outbound datagram: a whole server flight (ServerHello through Finished) or a
// sealed CoAP response. The certificate-dominated flight is the largest thing written into it.
#define PROTOCORE_COAPS_OUT_CAP 2048
EMBED_STATIC_ASSERT(PROTOCORE_COAPS_OUT_CAP + PROTOCORE_CELL_COST <= PROTOCORE_PLAIN_WORK_COAPS,
                    "PROTOCORE_PLAIN_WORK_COAPS must cover the outbound datagram of a poll");
// The HelloRetryRequest cookie holds the address and the port of the peer (RFC 9147 sec 5.1).
#define COAPS_V4_OCTETS 4u   ///< an IPv4 address
#define COAPS_V6_OCTETS 16u  ///< an IPv6 address
#define COAPS_PORT_OCTETS 2u ///< a port
EMBED_STATIC_ASSERT(COAPS_V6_OCTETS + COAPS_PORT_OCTETS <= PROTOCORE_DTLS_PEER_ADDR_MAX,
                    "PROTOCORE_DTLS_PEER_ADDR_MAX must hold an IPv6 address and a port");
// RFC 9147 sec 4 Figure 3, the DTLSCiphertext unified header's first byte.
#define COAPS_UHDR_FIXED_MASK 0xE0u          ///< the three high bits
#define COAPS_UHDR_FIXED 0x20u               ///< which must be 001
#define COAPS_UHDR_CID 0x10u                 ///< the C bit: a Connection ID follows
#define COAPS_PEER_TEXT PROTOCORE_IP_STR_MAX ///< bytes the address text of a peer occupies, an IPv6 one included

/** @brief One buffered inbound datagram: its octets and the peer it arrived from. */
typedef struct
{
    embed_u8 data[PROTOCORE_COAPS_MAX_DATAGRAM];
    embed_u16 len;
    char ip[COAPS_PEER_TEXT];
    embed_u16 port;
} CoapsIngest;

// The cellblock of the ingest ring. A datagram from the network is no key material. Thus the ring is apart from the
// connections, and the linker can place it alone.
#define COAPS_RING_BYTES ((embed_word)PROTOCORE_COAPS_INGEST_RING * EMBED_SIZEOF(CoapsIngest))
PROTOCORE_POOL_STORAGE_LARGE(coaps_ring_cells, PROTOCORE_CELLBLOCK_BYTES(COAPS_RING_BYTES));
LocusCarcerum(coaps_ring_site, MMGR_MINIMUM_SECURITY(coaps_ring_cells));

/**
 * @brief One pool entry: a DTLS connection, the key material its configuration points at, and the peer.
 *
 * The configuration's pointers reference the buffers beside it. Thus they outlive the connection.
 */
typedef struct
{
    embed_bool used;
    DtlsConn conn;
    DtlsServerConfig cfg; ///< the configuration of this entry
    embed_u8 eph[32];     ///< the X25519 ephemeral private key of this handshake
    embed_u8 srand[32];   ///< the ServerHello random of this handshake
    char peer_ip[COAPS_PEER_TEXT];
    embed_u16 peer_port;
    embed_u32 last_ms; ///< the clock at the last inbound datagram, which the reclaim measures
} CoapsSlot;

/**
 * @brief The server's compile-time storage: the connection pool, the cursors of the ingest ring, and the identity.
 *
 * All of it BSS. Thus a connection costs no heap.
 */
struct CoapsServerStorage
{
    CoapsSlot pool[PROTOCORE_COAPS_MAX_CONNS]; ///< the connections
    CoapsIngest *ring;                         ///< the datagrams that wait for a poll, from the first begin on

    embed_atomic_usize ring_head; ///< the receive path advances it
    embed_atomic_usize ring_tail; ///< the poll advances it

    const embed_u8 *cert_der;                   ///< the leaf certificate, referenced
    embed_word cert_len;                        ///< its length
    embed_u8 ed25519_seed[32];                  ///< the signing seed, copied in
    embed_u8 cookie_key[32];                    ///< the cookie secret, copied in (RFC 9147 sec 5.1)
    void (*rng)(embed_u8 *out, embed_word len); ///< the CSPRNG each handshake draws from
    embed_u16 port;                             ///< the bound port
    embed_bool running;                         ///< a begin succeeded and a stop has not run
#if !PROTOCORE_HAS_NET_STACK
    CoapsServerOutFn out_sink; ///< where an outbound datagram goes
    void *out_ctx;             ///< the context that the sink gets back
#endif
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define COAPS_SERVER_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    COAPS_SERVER_OFF_CTX + EMBED_SIZEOF(struct CoapsServerStorage) <= PROTOCORE_COAPS_SERVER_BORROW,
    "PROTOCORE_COAPS_SERVER_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define COAPS_SERVER_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct CoapsServerStorage *)(const void *)((w) + COAPS_SERVER_OFF_CTX),               \
        default: (struct CoapsServerStorage *)(void *)((w) + COAPS_SERVER_OFF_CTX))

// ---------------------------------------------------------------------------
// Pure helpers: they read only their arguments, and keep nothing
// ---------------------------------------------------------------------------

// Write the address and the port of a peer into out: 4 or 16 octets, then 2. The HelloRetryRequest cookie holds them.
// Thus a cookie for one peer has no value for another (RFC 9147 sec 5.1). Returns the count, or 0 when the text is no
// address.
static embed_word serialize_peer(const embed_u8 *work, const char *ip, embed_u16 port,
                                 embed_u8 out[PROTOCORE_DTLS_PEER_ADDR_MAX])
{
    protocore_ip addr = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = ip;
    IpV.args.out = &addr;
    Ip.parse(work);
    if (!IpV.ok)
    {
        return 0;
    }
    const embed_word octets = addr.family == PROTOCORE_IP_V6 ? COAPS_V6_OCTETS : COAPS_V4_OCTETS;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = addr.bytes, .bytes = octets);
    out[octets] = (embed_u8)(port >> 8);        // Explicit cast: the high octet
    out[octets + 1u] = (embed_u8)(port & 0xFF); // Explicit cast: the low octet
    return octets + COAPS_PORT_OCTETS;
}

// ---------------------------------------------------------------------------
// The ingest ring: one producer fills it, the poll drains it
// ---------------------------------------------------------------------------

// Each cursor counts over two turns of the ring. Thus equal cursors are an empty ring, and cursors one turn apart are a
// full one. No entry stays empty to tell the two apart.
#define COAPS_RING_TURNS (2u * PROTOCORE_COAPS_INGEST_RING)

// Take a copy of one datagram and its peer. False before a begin, and when it does not fit or the ring is full. A
// dropped datagram is what the DTLS retransmission timer recovers from.
static embed_bool ring_push(embed_u8 *work, const embed_u8 *dg, embed_word len, const char *ip, embed_u16 port)
{
    if (!COAPS_SERVER_CTX(work)->ring || !dg || !ip || len == 0 || len > PROTOCORE_COAPS_MAX_DATAGRAM)
    {
        return EMBED_FALSE;
    }
    const embed_word head = (embed_word)EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg,
                                                   .word = &COAPS_SERVER_CTX(work)->ring_head);
    const embed_word tail = (embed_word)EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg,
                                                   .word = &COAPS_SERVER_CTX(work)->ring_tail);
    if ((head + COAPS_RING_TURNS - tail) % COAPS_RING_TURNS == PROTOCORE_COAPS_INGEST_RING)
    {
        return EMBED_FALSE;
    }
    CoapsIngest *e = &COAPS_SERVER_CTX(work)->ring[head % PROTOCORE_COAPS_INGEST_RING];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e->data, .src = dg, .bytes = len);
    e->len = (embed_u16)len;
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = e->ip, .src = ip, .cap = EMBED_SIZEOF(e->ip));
    e->port = port;
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &COAPS_SERVER_CTX(work)->ring_head,
               .value = (head + 1u) % COAPS_RING_TURNS); // published only once the entry is whole
    return EMBED_TRUE;
}

// The oldest queued datagram, in its place in the ring, or EMBED_NULL. The receive path does not write that entry until
// ring_done() gives it back. Thus no copy of the datagram goes on the stack.
static const CoapsIngest *ring_first(const embed_u8 *work)
{
    const embed_word tail = (embed_word)EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg,
                                                   .word = &COAPS_SERVER_CTX(work)->ring_tail);
    if (tail == (embed_word)EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg,
                                       .word = &COAPS_SERVER_CTX(work)->ring_head))
    {
        return EMBED_NULL;
    }
    return &COAPS_SERVER_CTX(work)->ring[tail % PROTOCORE_COAPS_INGEST_RING];
}

// Give the entry of @p done back to the receive path. A handler can stop the server, and the ring is then empty.
static void ring_done(embed_u8 *work, const CoapsIngest *done)
{
    if (ring_first(work) == done)
    {
        const embed_word tail = (embed_word)EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg,
                                                       .word = &COAPS_SERVER_CTX(work)->ring_tail);
        EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &COAPS_SERVER_CTX(work)->ring_tail,
                   .value = (tail + 1u) % COAPS_RING_TURNS);
    }
}

// ---------------------------------------------------------------------------
// The pool: keyed by peer address, or by Connection ID after the peers negotiate one
// ---------------------------------------------------------------------------

// The entry whose peer is ip:port, or EMBED_NULL.
static CoapsSlot *slot_by_peer(embed_u8 *work, const char *ip, embed_u16 port)
{
    for (embed_u8 i = 0; i < PROTOCORE_COAPS_MAX_CONNS; i++)
    {
        CoapsSlot *s = &COAPS_SERVER_CTX(work)->pool[i];
        if (s->used && s->peer_port == port &&
            EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = s->peer_ip, .other = ip, .cap = EMBED_SIZEOF(s->peer_ip),
                       .ci = EMBED_FALSE))
        {
            return s;
        }
    }
    return EMBED_NULL;
}

// The entry whose Connection ID (RFC 9146, RFC 9147 sec 9) the record carries. Thus a peer that moved to a new address
// still reaches its connection. The pointer @p cid points just past the first byte of the unified header, and @p avail
// is the count that is readable there.
static CoapsSlot *slot_by_cid(embed_u8 *work, const embed_u8 *cid, embed_word avail)
{
    embed_u8 sc[PROTOCORE_DTLS_CID_MAX];
    for (embed_u8 i = 0; i < PROTOCORE_COAPS_MAX_CONNS; i++)
    {
        CoapsSlot *s = &COAPS_SERVER_CTX(work)->pool[i];
        if (!s->used)
        {
            continue;
        }
        DtlsServerV.local_cid_args.c = &s->conn;
        DtlsServerV.local_cid_args.out = sc;
        DtlsServer.local_cid(work);
        embed_word sl = (embed_word)DtlsServerV.n;
        if (sl && sl <= avail && protocore_octets_eq(cid, sc, sl))
        {
            return s;
        }
    }
    return EMBED_NULL;
}

// The first free entry, cleared and claimed, or EMBED_NULL when the pool is full.
static CoapsSlot *alloc_slot(embed_u8 *work)
{
    for (embed_u8 i = 0; i < PROTOCORE_COAPS_MAX_CONNS; i++)
    {
        if (!COAPS_SERVER_CTX(work)->pool[i].used)
        {
            CoapsSlot *s = &COAPS_SERVER_CTX(work)->pool[i];
            EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = EMBED_SIZEOF(*s));
            s->used = EMBED_TRUE;
            return s;
        }
    }
    return EMBED_NULL;
}

// Open a connection for a peer that has no entry. Draw the ephemeral and random of this handshake. A peer with no
// address gets no connection, because its cookie would name nobody.
static CoapsSlot *open_conn(embed_u8 *work, const char *ip, embed_u16 port)
{
    embed_u8 paddr[PROTOCORE_DTLS_PEER_ADDR_MAX];
    const embed_word paddr_len = serialize_peer(work, ip, port, paddr);
    CoapsSlot *const s = paddr_len != 0u ? alloc_slot(work) : EMBED_NULL;
    if (!s)
    {
        return EMBED_NULL;
    }
    COAPS_SERVER_CTX(work)->rng(s->eph, EMBED_SIZEOF(s->eph));     // the X25519 ephemeral private key
    COAPS_SERVER_CTX(work)->rng(s->srand, EMBED_SIZEOF(s->srand)); // the ServerHello random
    s->cfg.cert_der = COAPS_SERVER_CTX(work)->cert_der;
    s->cfg.cert_len = COAPS_SERVER_CTX(work)->cert_len;
    s->cfg.ed25519_seed = COAPS_SERVER_CTX(work)->ed25519_seed;
    s->cfg.ephemeral_priv = s->eph;
    s->cfg.server_random = s->srand;
    s->cfg.cookie_key = COAPS_SERVER_CTX(work)->cookie_key;
    DtlsServerV.init_args.c = &s->conn;
    DtlsServerV.init_args.cfg = &s->cfg;
    DtlsServerV.init_args.peer_addr = paddr;
    DtlsServerV.init_args.peer_addr_len = paddr_len;
    DtlsServer.init(work);
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s->peer_ip, .src = ip, .cap = EMBED_SIZEOF(s->peer_ip));
    s->peer_port = port;
    return s;
}

// ---------------------------------------------------------------------------
// The send, and the two halves of one poll
// ---------------------------------------------------------------------------

// Put len octets on the wire to ip:port, from the bound port where there is one.
static void server_send(embed_u8 *work, const char *ip, embed_u16 port, const embed_u8 *data, embed_word len)
{
#if PROTOCORE_HAS_NET_STACK
    protocore_ip dst = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = ip;
    IpV.args.out = &dst;
    Ip.parse(work); // the text is that of the address which open_conn read
    UdpListenerV.port = COAPS_SERVER_CTX(work)->port;
    UdpListenerV.send_args.dst = &dst;
    UdpListenerV.send_args.dst_port = port;
    UdpListenerV.send_args.data = data;
    UdpListenerV.send_args.len = len;
    UdpListener.sendto(protocore_udp_listener_span());
#else
    if (COAPS_SERVER_CTX(work)->out_sink)
    {
        COAPS_SERVER_CTX(work)->out_sink(COAPS_SERVER_CTX(work)->out_ctx, data, len, ip, port);
    }
#endif
}

// Route one queued datagram to its connection, opening one for a new peer's ClientHello, and drive
// the handshake or the CoAP exchange through the bridge.
static void route_datagram(embed_u8 *work, const CoapsIngest *ig, embed_u32 now, embed_u8 *out, embed_word out_cap)
{
    // A record with a Connection ID (RFC 9147 sec 4 Figure 3, the C bit) routes by that id. Thus a peer that moved to a
    // new address still reaches its connection (RFC 9146, RFC 9147 sec 9). Everything else routes by source address,
    // and a new peer's plaintext ClientHello opens an entry. The ring takes no empty datagram.
    embed_bool cid_rec = (ig->data[0] & COAPS_UHDR_FIXED_MASK) == COAPS_UHDR_FIXED && (ig->data[0] & COAPS_UHDR_CID);
    CoapsSlot *s = cid_rec ? slot_by_cid(work, ig->data + 1, ig->len - 1) : EMBED_NULL;
    if (!s)
    {
        s = slot_by_peer(work, ig->ip, ig->port);
    }
    if (!s && !cid_rec)
    {
        s = open_conn(work, ig->ip, ig->port);
    }
    if (!s)
    {
        return; // an unknown Connection ID, or a full pool: the peer's retransmission recovers it
    }
    // A valid record from a new address moves where the replies go.
    if (cid_rec &&
        (s->peer_port != ig->port || !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = s->peer_ip, .other = ig->ip,
                                                 .cap = EMBED_SIZEOF(s->peer_ip), .ci = EMBED_FALSE)))
    {
        (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s->peer_ip, .src = ig->ip,
                         .cap = EMBED_SIZEOF(s->peer_ip));
        s->peer_port = ig->port;
    }
    s->last_ms = now;
    CoapsV.conn = &s->conn;
    CoapsV.dgram.data = ig->data;
    CoapsV.dgram.len = ig->len;
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = out_cap;
    CoapV.exchange.src_ip = s->peer_ip; // the client of a block-wise transfer
    CoapV.exchange.src_port = s->peer_port;
    CoapV.exchange.secure = EMBED_TRUE;
    Coaps.process(work);
    CoapV.exchange.src_ip = EMBED_NULL;
    CoapV.exchange.secure = EMBED_FALSE;
    if (CoapsV.i32 > 0)
    {
        server_send(work, s->peer_ip, s->peer_port, out, (embed_word)CoapsV.i32);
    }
    if (CoapsV.i32 < 0 || s->conn.state == DTLS_CONN_STATE_FAILED)
    {
        s->used = EMBED_FALSE; // the handshake failed, or the client closed. Thus the entry goes back
    }
}

// Fire the retransmission timer for the open flight of an entry (RFC 9147 sec 5.8). Then reclaim the entry if the
// handshake gave up, or the connection is quiet.
static void service_slot(embed_u8 *work, CoapsSlot *s, embed_u32 now, embed_u8 *out, embed_word out_cap)
{
    if (!s->used)
    {
        return;
    }
    DtlsServerV.timeout_ms_args.c = &s->conn;
    DtlsServer.timeout_ms(work);
    if (DtlsServerV.n == 0) // 0 is due now, -1 is no timer, above 0 is still pending
    {
        DtlsServerV.on_timeout_args.c = &s->conn;
        DtlsServerV.on_timeout_args.out = out;
        DtlsServerV.on_timeout_args.out_cap = out_cap;
        DtlsServer.on_timeout(work);
        int n = DtlsServerV.n;
        if (n > 0)
        {
            server_send(work, s->peer_ip, s->peer_port, out, (embed_word)n);
        }
        else
        {
            s->used = EMBED_FALSE; // the retransmissions reached their ceiling
            return;
        }
    }
    if (now - s->last_ms >= PROTOCORE_COAPS_IDLE_MS) // unsigned. Thus the clock's wrap is safe
    {
        s->used = EMBED_FALSE;
    }
}

#if PROTOCORE_HAS_NET_STACK
static void udp_ingest_cb(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *user)
{
    (void)user;
    char ip[COAPS_PEER_TEXT] = {0};
    embed_u16 port = 0;
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.peer_args.ip_out = ip;
    UdpListenerV.peer_args.ip_cap = EMBED_SIZEOF(ip);
    UdpListenerV.peer_args.port_out = &port;
    UdpListener.peer_addr(protocore_udp_listener_span());
    (void)ring_push(protocore_coaps_server_span(), data, len, ip, port);
}
#endif

// ---------------------------------------------------------------------------
// The bodies behind the table
// ---------------------------------------------------------------------------

// Install ns->identity, bind ns->bind.port, and route its datagrams into the pool.
void protocore_coaps_server_begin(embed_u8 *work)
{
    CoapsServerV.ok = EMBED_FALSE;
    if (!CoapsServerV.identity.rng || !CoapsServerV.identity.cert_der || CoapsServerV.identity.cert_len == 0)
    {
        return;
    }
    if (!COAPS_SERVER_CTX(work)->ring)
    {
        protocore_dram2_start();
        COAPS_SERVER_CTX(work)->ring =
            (CoapsIngest *)protocore_plain_persist_from(&coaps_ring_site.coaps_ring_cells, COAPS_RING_BYTES);
        if (!COAPS_SERVER_CTX(work)->ring)
        {
            return; // a different borrow has the ring
        }
    }
    COAPS_SERVER_CTX(work)->cert_der = CoapsServerV.identity.cert_der;
    COAPS_SERVER_CTX(work)->cert_len = CoapsServerV.identity.cert_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = COAPS_SERVER_CTX(work)->ed25519_seed,
               .src = CoapsServerV.identity.ed25519_seed, .bytes = EMBED_SIZEOF(COAPS_SERVER_CTX(work)->ed25519_seed));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = COAPS_SERVER_CTX(work)->cookie_key,
               .src = CoapsServerV.identity.cookie_key, .bytes = EMBED_SIZEOF(COAPS_SERVER_CTX(work)->cookie_key));
    COAPS_SERVER_CTX(work)->rng = CoapsServerV.identity.rng;
    COAPS_SERVER_CTX(work)->port = CoapsServerV.bind.port ? CoapsServerV.bind.port : PROTOCORE_COAPS_PORT;
    for (embed_u8 i = 0; i < PROTOCORE_COAPS_MAX_CONNS; i++)
    {
        COAPS_SERVER_CTX(work)->pool[i].used = EMBED_FALSE;
    }
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &COAPS_SERVER_CTX(work)->ring_head,
               .value = 0);
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &COAPS_SERVER_CTX(work)->ring_tail,
               .value = 0);
    COAPS_SERVER_CTX(work)->running = EMBED_TRUE;
#if PROTOCORE_HAS_NET_STACK
    UdpListenerV.port = COAPS_SERVER_CTX(work)->port;
    UdpListenerV.bind.handler = udp_ingest_cb;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());
    CoapsServerV.ok = UdpListenerV.ok;
#else
    CoapsServerV.ok = EMBED_TRUE; // fed through ingest instead
#endif
}

// Drain the queued datagrams, then service every entry.
void protocore_coaps_server_poll(embed_u8 *work)
{
    CoapsServerV.ok = EMBED_FALSE;
    if (!COAPS_SERVER_CTX(work)->running)
    {
        return;
    }
    const embed_u32 now = Clock.ms;
    // The outbound datagram is in a temporary cell. With no room for it, the datagrams stay in the ring for the next
    // poll.
    embed_u8 *const out =
        (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_COAPS_OUT_CAP, protocore_plain_owner());
    if (!out)
    {
        return;
    }

    for (const CoapsIngest *ig = ring_first(work); ig != EMBED_NULL; ig = ring_first(work))
    {
        route_datagram(work, ig, now, out, PROTOCORE_COAPS_OUT_CAP);
        ring_done(work, ig);
    }

    for (embed_u8 i = 0; i < PROTOCORE_COAPS_MAX_CONNS; i++)
    {
        service_slot(work, &COAPS_SERVER_CTX(work)->pool[i], now, out, PROTOCORE_COAPS_OUT_CAP);
    }
    protocore_plain_guard()->buf_release(out, protocore_plain_owner());
    CoapsServerV.ok = EMBED_TRUE;
}

// The pool entries in use.
void protocore_coaps_server_active_conns(embed_u8 *work)
{
    embed_u8 n = 0;
    for (embed_u8 i = 0; i < PROTOCORE_COAPS_MAX_CONNS; i++)
    {
        if (COAPS_SERVER_CTX(work)->pool[i].used)
        {
            n++;
        }
    }
    CoapsServerV.u8 = n;
    CoapsServerV.ok = EMBED_TRUE;
}

// Stop the poll, release every entry, and empty the ingest ring. The port stays bound.
void protocore_coaps_server_stop(embed_u8 *work)
{
    COAPS_SERVER_CTX(work)->running = EMBED_FALSE;
    for (embed_u8 i = 0; i < PROTOCORE_COAPS_MAX_CONNS; i++)
    {
        COAPS_SERVER_CTX(work)->pool[i].used = EMBED_FALSE;
    }
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &COAPS_SERVER_CTX(work)->ring_head,
               .value = 0);
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &COAPS_SERVER_CTX(work)->ring_tail,
               .value = 0);
    CoapsServerV.ok = EMBED_TRUE;
}

#if !PROTOCORE_HAS_NET_STACK
// Install ns->sink as where every outbound datagram goes.
void protocore_coaps_server_set_out_sink(embed_u8 *work)
{
    COAPS_SERVER_CTX(work)->out_sink = CoapsServerV.sink.fn;
    COAPS_SERVER_CTX(work)->out_ctx = CoapsServerV.sink.ctx;
    CoapsServerV.ok = EMBED_TRUE;
}

// Queue ns->dgram as if it came in from the network, for the next poll to route.
void protocore_coaps_server_ingest(embed_u8 *work)
{
    CoapsServerV.ok = ring_push(work, CoapsServerV.dgram.data, CoapsServerV.dgram.len, CoapsServerV.dgram.ip,
                                CoapsServerV.dgram.port);
}
#endif

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
CoapsServerVars CoapsServerV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DTLS && PROTOCORE_ENABLE_COAP
