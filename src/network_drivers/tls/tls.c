// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tls.c
 * @brief The TLS connection of each transport entry, and the indexed surface over them. See tls.h.
 *
 * handshake/ drives one ::TlsConn, and record/ frames for it. Neither knows the connection index.
 * This file is the table that joins the two. Thus a caller with a connection index gets to the TLS
 * connection on it.
 *
 * The join is a BIO over the transport. The BIO reads ciphertext
 * out of the receive ring of the connection. The bytes that the handshake owes go back through the
 * context-safe raw write of the transport. The begin of the connection keeps the pcb, because a
 * response sender sets TcpConn::pcb to null before it writes.
 */

#include "locus_carcerum/locus_carcerum.h"
#include "memoria_operor/memoria_operor.h"
#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "proximus_operor/proximus_operor.h"
#include "shared/octets/octets.h"

#if PROTOCORE_ENABLE_TLS

#include "network_drivers/tls/tls.h"

#include "crypto/rng/rng.h" // Rng.fill: the ephemeral and the random of a handshake.
#if PROTOCORE_ENABLE_X509
#include "crypto/x509/x509/x509.h" // X509.parse: the certificate that this end presents
#include "shared/der/der.h"        // Der.read: the end of each certificate
#include "src/crypto/asymmetric/ed25519.h"
#endif
#include "network_drivers/tls/record/record.h"               // PROTOCORE_TLS_PLAINTEXT_HDR_LEN: the frame this reads.
#include "network_drivers/tls/tls13_msg/tls13_msg.h"         // TLS_ALERT_RECORD_OVERFLOW
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the ring and the raw write.
#include "server/core/worker/worker.h"                       // The persistent end that holds the state of this module.
#if PROTOCORE_ENABLE_TLS_RESUMPTION
#include "server/clock/clock.h"      // Clock.millis: the ticket lifetime and the key period
#include "src/crypto/aead/aes_gcm.h" // aes_gcm: the AEAD of the records
#endif

EMBED_BEGIN_DECLS

/**
 * @brief The compile-time storage of the layer: one TLS connection for each transport entry, and
 *        what a handshake needs.
 *
 * A TlsConn carries its traffic keys inline, and the signing credential of this end sits here too.
 * Thus these bytes are key material, and take the end whose release wipes.
 */
struct TlsStorage
{
    TlsConn conn[MAX_CONNS];
    TlsConnConfig cfg[MAX_CONNS];  ///< per connection: the shared credential plus its own randomness
    protocore_pcb *pcb[MAX_CONNS]; ///< captured at begin; a response sender nulls TcpConn::pcb
    embed_bool begun[MAX_CONNS];   ///< the connection has its handshake state, from begin until free
    embed_u8 eph[MAX_CONNS][32];   ///< X25519 ephemeral private key, fresh per handshake (RFC 8446 sec 4.2.8)
    embed_u8 rnd[MAX_CONNS][32];   ///< Hello random, fresh per handshake (sec 4.1.2)
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 out[PROTOCORE_TLS_SEAM_OUT_CAP]; ///< what one pump owes the wire, built then sent
    embed_u8 ed_seed[32];                     ///< the Ed25519 signing seed this end presents (RFC 7250)
    embed_u8 ed_pub[32];                      ///< the raw public key that matches it
    const embed_u8 *cert_der; ///< the caller's DER certificate of that key, or EMBED_NULL for the raw key
    embed_word cert_len;      ///< its length
    embed_bool ready;         ///< true when this end has a credential
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 ticket_key[2][IDEMIP_AES_GCM_WORK_BYTES]; ///< the AES-256-GCM contexts of the two ticket keys
    embed_u8 ticket_key_seed[IDEMIP_AES256_KEY_LEN];   ///< the fresh key that keys a context, then zero
    embed_u8 ticket_random[MAX_CONNS][PROTOCORE_TLS_TICKET_RANDOM_LEN]; ///< per connection: for its ticket
    embed_u32 ticket_period;          ///< the period of the current key, in key lifetimes
    embed_u8 ticket_current;          ///< the index of the current key, 0 or 1
    embed_bool ticket_current_ready;  ///< the current key has its context
    embed_bool ticket_previous_ready; ///< the key before it has its context
#endif
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every region is
// that pointer plus a compile-time offset. Thus the assert below proves the span covers them before
// anything runs.
#define TLS_OFF_CTX 0u
EMBED_STATIC_ASSERT(TLS_OFF_CTX + EMBED_SIZEOF(struct TlsStorage) <= PROTOCORE_TLS_BORROW,
                    "PROTOCORE_TLS_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define TLS_CTX(w)                                                                                                     \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct TlsStorage *)(const void *)((w) + TLS_OFF_CTX),                                \
        default: (struct TlsStorage *)(void *)((w) + TLS_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_TLS_BORROW persistent bytes
} TlsOwnCtx;
static TlsOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(tls_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_TLS_BORROW));
LocusCarcerum(tls_span_site, MMGR_MAXIMUM_SECURITY(tls_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_tls_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&tls_span_site.tls_span_cells, PROTOCORE_TLS_BORROW);
    }
    return s_own.borrow; // the cellblock has the room of this one borrow
}

TlsConn *protocore_tls_conn_at(embed_u8 slot)
{
    embed_u8 *work = protocore_tls_span();
    return (slot < MAX_CONNS) ? &TLS_CTX(work)->conn[slot] : EMBED_NULL;
}

const char *protocore_tls_alpn(embed_u8 slot)
{
    const TlsConn *c = protocore_tls_conn_at(slot);
    return c ? c->alpn : EMBED_NULL;
}

// ---------------------------------------------------------------------------
// The BIO: ciphertext out of the ring of the connection, and back through the raw write
// ---------------------------------------------------------------------------

// One TLS record out of the receive ring into the RX region of the connection. The first part is its header, and the
// second part is its fragment. The ring opens its window for each part. The result is the length of the record, or 0
// when it is not whole or the connection failed.
static embed_word frame_one(const embed_u8 *work, embed_u8 slot, TlsConn *c)
{
    embed_word got = 0u;
    for (embed_u8 part = 0u;; part++)
    {
        TlsConnectionV.conn = c;
        TlsConnectionV.io.rx_len = got;
        TlsConnection.record_fill(work);
        if (TlsConnectionV.ok)
        {
            return TlsConnectionV.n;
        }
        if (part == 2u || TlsConnectionV.n == 0u)
        {
            return 0u;
        }
        ConnPoolV.slot = slot;
        ConnPoolV.io.buf = c->rx + c->rx_held + c->rx_got;
        ConnPoolV.io.cap = TlsConnectionV.n;
        ConnPool.read(protocore_conn_pool_span());
        got = ConnPoolV.n;
    }
}

// The bytes that the handshake owes, through the context-safe raw write of the transport. The pump
// runs on a worker, and the stack thread is a different task. Thus this is the only write that it can make.
static embed_bool emit(embed_u8 *work, embed_u8 slot, embed_word len)
{
    if (len == 0)
    {
        return EMBED_TRUE;
    }
    protocore_pcb *pcb = TLS_CTX(work)->pcb[slot];
    if (pcb == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    ConnPoolV.pcb = pcb;
    ConnPoolV.io.data = TLS_CTX(work)->out;
    ConnPoolV.io.len = (embed_u16)len;
    ConnPool.raw_send(protocore_conn_pool_span());
    return ConnPoolV.ok;
}

EMBED_STATIC_ASSERT(PROTOCORE_TLS_RECORD_TEXT <= PROTOCORE_TLS_MAX_PLAINTEXT,
                    "PROTOCORE_TLS_SEAM_OUT_CAP is larger than the largest record of RFC 8446 sec 5.1");

embed_word protocore_tls_room(embed_word wire)
{
    if (wire <= PROTOCORE_TLS_KEY_UPDATE_REC)
    {
        return 0u;
    }
    const embed_word data = wire - PROTOCORE_TLS_KEY_UPDATE_REC;
    const embed_word last = data % PROTOCORE_TLS_SEAM_OUT_CAP;
    return data / PROTOCORE_TLS_SEAM_OUT_CAP * PROTOCORE_TLS_RECORD_TEXT +
           (last > PROTOCORE_TLS_RECORD_ADDS ? last - PROTOCORE_TLS_RECORD_ADDS : 0u);
}

// ---------------------------------------------------------------------------
// The indexed surface
// ---------------------------------------------------------------------------
//
// The calls that the transport makes on a connection with tls set. protocore_tls_global_init puts them in.
static const TcpSecureLayer s_tcp_secure_layer = {
    .write = protocore_tls_write,
    .room = protocore_tls_room,
    .conn_end = protocore_tls_conn_end,
    .conn_free = protocore_tls_conn_free,
};

#if PROTOCORE_ENABLE_X509
// The flight buffer holds no flight before the install. Thus the derive of the public key of the seed works in it.
EMBED_STATIC_ASSERT(PROTOCORE_TLS_SEAM_OUT_CAP >= IDEMIP_ED25519_WORK_BYTES,
                    "PROTOCORE_TLS_SEAM_OUT_CAP must hold the work of the Ed25519 key derive");

// The octets of the flight around the Certificate message: ServerHello, EncryptedExtensions, CertificateVerify and
// Finished, with the header and the tag of each record. The hybrid adds its ciphertext.
#if PROTOCORE_ENABLE_PQC_KEX
#define TLS_FLIGHT_REST (512u + 1088u)
#else
#define TLS_FLIGHT_REST 512u
#endif
EMBED_STATIC_ASSERT(PROTOCORE_TLS_SEAM_OUT_CAP > TLS_FLIGHT_REST, "PROTOCORE_TLS_SEAM_OUT_CAP is short of a flight");

// The octets of a Certificate message before its first entry, and of an entry around its certificate (RFC 8446 sec
// 4.4.2).
#define TLS_CERTIFICATE_HEAD 8u
#define TLS_CERTIFICATE_ENTRY 5u

// The most octets of a Certificate message: the smaller of the two buffers that it goes through.
#if PROTOCORE_TLS_CONN_MSG_CAP < (PROTOCORE_TLS_SEAM_OUT_CAP - TLS_FLIGHT_REST)
#define TLS_CERTIFICATE_MOST PROTOCORE_TLS_CONN_MSG_CAP
#else
#define TLS_CERTIFICATE_MOST (PROTOCORE_TLS_SEAM_OUT_CAP - TLS_FLIGHT_REST)
#endif

// Each name is a whole element of the DER. Thus it has its header at least.
static embed_bool same_name(const X509Bytes *name, const X509Bytes *other)
{
    return (embed_bool)(name->len == other->len && protocore_octets_eq(name->p, other->p, name->len));
}

// The certificates at @p cert, one behind the other: each one parses, and the name of its issuer is that of the next
// one. The message with them all fits the two buffers that it goes through. A list that breaks a rule fails here, and
// not at each handshake.
//
// RFC 8446 sec 4.4.2: "Each following certificate SHOULD directly certify the one immediately preceding it."
static embed_bool tls_chain_is_good(const embed_u8 *work, const embed_u8 *cert, embed_word cert_len)
{
    X509Bytes issuer = {0};
    embed_word message = TLS_CERTIFICATE_HEAD;
    embed_word at = 0u;
    while (at < cert_len)
    {
        DerV.read_args.buf = cert;
        DerV.read_args.len = cert_len;
        DerV.read_args.pos = at;
        Der.read(work);
        if (!DerV.ok)
        {
            return EMBED_FALSE;
        }
        const embed_word next = DerV.tlv.next;
        X509V.parse_args.der = cert + at;
        X509V.parse_args.len = next - at;
        X509.parse(work);
        if (!X509V.ok || (at != 0u && !same_name(&issuer, &X509V.cert.subject)))
        {
            return EMBED_FALSE;
        }
        issuer = X509V.cert.issuer;
        message += TLS_CERTIFICATE_ENTRY + (next - at);
        at = next;
    }
    return (embed_bool)(message <= TLS_CERTIFICATE_MOST);
}

// The first certificate at @p cert speaks for the key of the seed @p key. Its key is Ed25519 (RFC 8410 sec 4), and that
// key is the public key of the seed. The public key goes to ed_pub. tls_chain_is_good parsed each certificate already.
static embed_bool tls_cert_of_seed(embed_u8 *work, const embed_u8 *cert, embed_word cert_len, const embed_u8 *key)
{
    struct TlsStorage *const storage = TLS_CTX(work);
    X509V.parse_args.der = cert;
    X509V.parse_args.len = cert_len;
    X509.parse(work);
    if (X509V.cert.key_alg != PROTOCORE_X509_KEY_ED25519 || X509V.cert.key.len != 32u)
    {
        return EMBED_FALSE;
    }
    // The work of the derive holds the hash of the seed. Thus the wipe follows the derive.
    ed25519.public_key(storage->out, key, storage->ed_pub);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = storage->out, .val = 0u, .bytes = EMBED_SIZEOF(storage->out));
    return protocore_octets_eq(storage->ed_pub, X509V.cert.key.p, 32u);
}
#endif

embed_bool protocore_tls_global_init(const embed_u8 *cert, embed_word cert_len, const embed_u8 *key, embed_word key_len)
{
    embed_u8 *work = protocore_tls_span();
    // The key of this engine is Ed25519: the 32-byte signing seed. A 32-byte cert is its public key, which this end
    // presents as an RFC 7250 raw public key. A longer cert is the DER of an X.509 certificate of that key.
    if (cert == EMBED_NULL || key == EMBED_NULL || cert_len < 32u || key_len != 32u)
    {
        return EMBED_FALSE;
    }
    struct TlsStorage *const storage = TLS_CTX(work);
    storage->cert_der = EMBED_NULL;
    storage->cert_len = 0u;
    if (cert_len == 32u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = storage->ed_pub, .at = cert, .size = 32u);
    }
    else
    {
#if PROTOCORE_ENABLE_X509
        if (!tls_chain_is_good(work, cert, cert_len) || !tls_cert_of_seed(work, cert, cert_len, key))
        {
            return EMBED_FALSE;
        }
        storage->cert_der = cert;
        storage->cert_len = cert_len;
#else
        return EMBED_FALSE;
#endif
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = storage->ed_seed, .at = key, .size = 32u);
    storage->ready = EMBED_TRUE;
    // The transport starts no handshake before this install. Thus it calls TLS only after the key is in.
    ConnPoolV.secure = &s_tcp_secure_layer;
    ConnPool.secure_install(protocore_conn_pool_span());
    return EMBED_TRUE;
}

embed_bool protocore_tls_ready(void)
{
    const embed_u8 *const work = protocore_tls_span();
    return TLS_CTX(work)->ready;
}

#if PROTOCORE_ENABLE_TLS_RESUMPTION
// RFC 8446 sec 4.6.1 leaves the ticket key to the server. One key seals the tickets of one period of
// PROTOCORE_TLS_TICKET_LIFETIME_S. The next key then seals, and the old key opens tickets for one more
// period. A period that jumps by two or more, or back, keeps no old key. Clock.ms wraps at 2^32
// milliseconds, and the period then goes back. Thus a wrap of the clock gives a new key and no old key.
static void ticket_keys_rotate(embed_u8 *work, embed_u32 now_seconds)
{
    struct TlsStorage *const storage = TLS_CTX(work);
    const embed_u32 period = now_seconds / PROTOCORE_TLS_TICKET_LIFETIME_S;
    if (storage->ticket_current_ready && period == storage->ticket_period)
    {
        return;
    }
    const embed_u8 next = (storage->ticket_current == 0u) ? 1u : 0u;
    const embed_bool previous_kept = storage->ticket_current_ready && period == storage->ticket_period + 1u;
    if (storage->ticket_previous_ready)
    {
        mmgr_buf_zero(storage->ticket_key[next], IDEMIP_AES_GCM_WORK_BYTES);
    }
    if (storage->ticket_current_ready && !previous_kept)
    {
        mmgr_buf_zero(storage->ticket_key[storage->ticket_current], IDEMIP_AES_GCM_WORK_BYTES);
    }
    storage->ticket_previous_ready = previous_kept;
    RngV.fill_args.out = storage->ticket_key_seed;
    RngV.fill_args.len = EMBED_SIZEOF(storage->ticket_key_seed);
    Rng.fill(protocore_rng_span());
    // The key length is right, thus the call has no refusal.
    (void)aes_gcm.key(storage->ticket_key[next], storage->ticket_key_seed, IDEMIP_AES256_KEY_LEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = storage->ticket_key_seed, .val = 0u,
               .bytes = EMBED_SIZEOF(storage->ticket_key_seed));
    storage->ticket_current = next;
    storage->ticket_period = period;
    storage->ticket_current_ready = EMBED_TRUE;
}
#endif

embed_bool protocore_tls_conn_begin(embed_u8 slot)
{
    embed_u8 *work = protocore_tls_span();
    if (slot >= MAX_CONNS || !TLS_CTX(work)->ready)
    {
        return EMBED_FALSE;
    }

    // Fresh per handshake, from the one generator: the X25519 ephemeral private key (sec 4.2.8) and
    // the Hello random (sec 4.1.2). A repeat of either across connections would be a key reuse.
    RngV.fill_args.out = TLS_CTX(work)->eph[slot];
    RngV.fill_args.len = 32u;
    Rng.fill(protocore_rng_span());
    RngV.fill_args.out = TLS_CTX(work)->rnd[slot];
    RngV.fill_args.len = 32u;
    Rng.fill(protocore_rng_span());

    TlsConnConfig *cfg = &TLS_CTX(work)->cfg[slot];
    cfg->ed25519_seed = TLS_CTX(work)->ed_seed;
    cfg->ed25519_pub = TLS_CTX(work)->ed_pub;
    cfg->peer_pub = EMBED_NULL; // a server verifies a client only under mTLS, which sets it
    cfg->cert_der = TLS_CTX(work)->cert_der;
    cfg->cert_len = TLS_CTX(work)->cert_len;
    cfg->ephemeral_priv = TLS_CTX(work)->eph[slot];
    cfg->random = TLS_CTX(work)->rnd[slot];
#if PROTOCORE_ENABLE_PQC_KEX
    cfg->draw = protocore_rng_octets;
#endif
    cfg->hostname = EMBED_NULL; // server: the SNI is the client's to offer

    ConnPoolV.slot = slot;
    ConnPool.pcb_of(protocore_conn_pool_span());
    TLS_CTX(work)->pcb[slot] = ConnPoolV.pcb;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // The ticket keys of this period, and the fresh bytes of the one ticket that this connection gets.
    struct TlsStorage *const storage = TLS_CTX(work);
    Clock.millis(Clock.internal);
    const embed_u32 now_seconds = Clock.ms / 1000u;
    ticket_keys_rotate(work, now_seconds);
    RngV.fill_args.out = storage->ticket_random[slot];
    RngV.fill_args.len = EMBED_SIZEOF(storage->ticket_random[slot]);
    Rng.fill(protocore_rng_span());
    const embed_u8 previous = (storage->ticket_current == 0u) ? 1u : 0u;
    cfg->now_seconds = now_seconds;
    cfg->ticket_key = storage->ticket_key[storage->ticket_current];
    cfg->ticket_key_previous = storage->ticket_previous_ready ? storage->ticket_key[previous] : EMBED_NULL;
    cfg->ticket_random = storage->ticket_random[slot];
#endif

    TlsConnectionV.conn = &TLS_CTX(work)->conn[slot];
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = cfg;
    TlsConnection.init(protocore_tls_span());
    TLS_CTX(work)->begun[slot] = TlsConnectionV.ok;
    return TlsConnectionV.ok;
}

int protocore_tls_handshake(embed_u8 slot)
{
    embed_u8 *work = protocore_tls_span();
    if (slot >= MAX_CONNS)
    {
        return -1;
    }
    // The worker runs the handshake, and the begin of the connection runs here with it. The begin writes the operands
    // of ConnPool, Rng and TlsConnection, and the worker writes them for its own calls. Thus the begin never runs in
    // the accept, which the stack task runs.
    if (!TLS_CTX(work)->begun[slot] && !protocore_tls_conn_begin(slot))
    {
        return -1;
    }
    TlsConn *c = &TLS_CTX(work)->conn[slot];

    // One record per turn of this loop: the ring may hold a whole flight, and the handshake wants
    // them one at a time.
    for (;;)
    {
        embed_word rec = frame_one(work, slot, c);
        if (c->state == TLS_CONN_FAILED)
        {
            return -1;
        }
        if (rec == 0)
        {
            break; // nothing whole to feed; ask again when more ciphertext lands
        }

        TlsConnectionV.conn = c;
        TlsConnectionV.io.rx_len = rec;
        TlsConnectionV.out_args.out = TLS_CTX(work)->out;
        TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(TLS_CTX(work)->out);
        TlsConnection.process(protocore_tls_span());
        const int wrote = TlsConnectionV.i32;
        if (wrote < 0)
        {
            return -1; // the driver failed the connection and recorded its alert in TlsConn::alert
        }
        if (!emit(work, slot, (embed_word)wrote))
        {
            return -1;
        }
        // RFC 8446 sec 2: the client can send application data right after its Finished, in the same flight. That data
        // is under the application keys, and protocore_tls_read opens it. Thus the loop stops at the end of the
        // handshake, and the next records stay in the ring.
        TlsConnectionV.conn = c;
        TlsConnection.established(protocore_tls_span());
        if (TlsConnectionV.ok)
        {
            return 1;
        }
    }

    TlsConnectionV.conn = c;
    TlsConnection.established(protocore_tls_span());
    return TlsConnectionV.ok ? 1 : 0;
}

embed_bool protocore_tls_established(embed_u8 slot)
{
    embed_u8 *work = protocore_tls_span();
    if (slot >= MAX_CONNS)
    {
        return EMBED_FALSE;
    }
    TlsConnectionV.conn = &TLS_CTX(work)->conn[slot];
    TlsConnection.established(protocore_tls_span());
    return TlsConnectionV.ok;
}

// Open the next application record of the ring, in place in RX. The result is 1 with a record open, 0 with no whole
// record in the ring, and -1 on a failure.
static int app_record_open(const embed_u8 *work, embed_u8 slot, TlsConn *c)
{
    const embed_word rec = frame_one(work, slot, c);
    if (c->state == TLS_CONN_FAILED)
    {
        return -1;
    }
    if (rec == 0u)
    {
        return 0;
    }
    embed_word out_len = 0u;
    TlsConnectionV.conn = c;
    TlsConnectionV.io.rec = c->rx;
    TlsConnectionV.io.rec_len = rec;
    TlsConnectionV.out_args.out = c->rx + PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    TlsConnectionV.out_args.out_cap = PROTOCORE_TLS_CONN_REC_CAP - PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    TlsConnectionV.out_args.out_len = &out_len;
    TlsConnection.open_app(protocore_tls_span());
    if (!TlsConnectionV.ok)
    {
        return -1; // an AEAD failure ends the connection (RFC 8446 sec 5.2)
    }
    c->app_at = PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    c->app_left = out_len;
    return 1;
}

// The peer chooses the size of a record, and the caller chooses the size of its buffer. Thus the plaintext of a record
// stays in RX until the caller took it all. A record can be empty (RFC 8446 sec 5.4), and the read goes to the next
// one.
int protocore_tls_read(embed_u8 slot, embed_u8 *buf, embed_word len)
{
    embed_u8 *work = protocore_tls_span();
    if (slot >= MAX_CONNS || buf == EMBED_NULL)
    {
        return -1;
    }
    TlsConn *const c = &TLS_CTX(work)->conn[slot];
    while (c->app_left == 0u)
    {
        // RFC 8446 sec 6.1: this end ignores the data behind the close_notify of the peer.
        if (c->read_closed)
        {
            return 0;
        }
        const int opened = app_record_open(work, slot, c);
        if (opened <= 0)
        {
            return opened;
        }
    }
    const embed_word take = (len < c->app_left) ? len : c->app_left;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = c->rx + c->app_at, .bytes = take);
    c->app_at += take;
    c->app_left -= take;
    // One record bounds the count, and PROTOCORE_TLS_CONN_REC_CAP is far below 2147483647. Thus the int holds it.
    return (int)take;
}

void protocore_tls_unread(embed_u8 slot, embed_word count)
{
    embed_u8 *work = protocore_tls_span();
    // The plaintext starts behind the header of its record. The count never goes back past that.
    if (slot >= MAX_CONNS || TLS_CTX(work)->conn[slot].app_at < PROTOCORE_TLS_PLAINTEXT_HDR_LEN + count)
    {
        return;
    }
    TlsConn *const c = &TLS_CTX(work)->conn[slot];
    c->app_at -= count;
    c->app_left += count;
}

int protocore_tls_write(embed_u8 slot, const void *data, embed_word len)
{
    embed_u8 *work = protocore_tls_span();
    // The length of a send of the transport has 16 bits. Thus the int holds it.
    if (slot >= MAX_CONNS || data == EMBED_NULL || len > 0xFFFFu)
    {
        return -1;
    }
    struct TlsStorage *const storage = TLS_CTX(work);
    TlsConn *const connection = &storage->conn[slot];
    // Each record takes the next number of its key (RFC 8446 sec 5.3). A sealed record that does not go out puts the
    // two ends out of step. Thus the test of the room comes before the first seal.
    if (!connection->ap_keys_ready || storage->pcb[slot] == EMBED_NULL ||
        len > protocore_tls_room(protocore_net_sndbuf(storage->pcb[slot])))
    {
        return -1;
    }
    TlsConnectionV.conn = connection;
    TlsConnectionV.out_args.out = storage->out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(storage->out);
    TlsConnection.key_update(work);
    if (!emit(work, slot, TlsConnectionV.n))
    {
        connection->state = TLS_CONN_FAILED; // the write keys moved on, and the peer never learns of it
        return -1;
    }
    const embed_u8 *const text = (const embed_u8 *)data;
    embed_word done = 0u;
    while (done < len)
    {
        const embed_word left = len - done;
        const embed_word part = left < PROTOCORE_TLS_RECORD_TEXT ? left : PROTOCORE_TLS_RECORD_TEXT;
        TlsConnectionV.conn = connection;
        TlsConnectionV.io.data = text + done;
        TlsConnectionV.io.len = part;
        TlsConnectionV.out_args.out = storage->out;
        TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(storage->out);
        TlsConnection.seal_app(work);
        if (!emit(work, slot, TlsConnectionV.n))
        {
            connection->state = TLS_CONN_FAILED; // the record has a number, and the peer never gets it
            return -1;
        }
        done += part;
    }
    return (int)len; // explicit cast: 16 bits bound the length
}

// The last record of a connection goes out, when the connection has one.
static void end_alert_send(embed_u8 *work, embed_u8 slot)
{
    if (!TLS_CTX(work)->begun[slot])
    {
        return;
    }
    TlsConnectionV.conn = &TLS_CTX(work)->conn[slot];
    TlsConnectionV.out_args.out = TLS_CTX(work)->out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(TLS_CTX(work)->out);
    TlsConnection.closing(work);
    (void)emit(work, slot, TlsConnectionV.n);
}

void protocore_tls_conn_end(embed_u8 slot)
{
    embed_u8 *const work = protocore_tls_span();
    if (slot >= MAX_CONNS)
    {
        return;
    }
    end_alert_send(work, slot);
    protocore_tls_conn_free(slot);
}

void protocore_tls_conn_free(embed_u8 slot)
{
    embed_u8 *work = protocore_tls_span();
    if (slot >= MAX_CONNS)
    {
        return;
    }
    TlsConn *c = &TLS_CTX(work)->conn[slot];

    // The borrow goes back with the connection, and not with the index. Its cellblock has MAX_TLS_CONNS borrows, and
    // each live connection on any index takes one of them.
    TlsConnectionV.conn = c;
    TlsConnection.release(protocore_tls_span());

    // The four key generations of this connection. The storage belongs to this module, and the next
    // connection on the entry uses it again. Thus the code wipes it, and does not only forget it.
    TlsRecordV.key.keys = &c->hs_tx;
    TlsRecord.keys_wipe(protocore_tls_span());
    TlsRecordV.key.keys = &c->hs_rx;
    TlsRecord.keys_wipe(protocore_tls_span());
    TlsRecordV.key.keys = &c->ap_tx;
    TlsRecord.keys_wipe(protocore_tls_span());
    TlsRecordV.key.keys = &c->ap_rx;
    TlsRecord.keys_wipe(protocore_tls_span());

    EMBED_CALL(memor.set, MemoriaCfg, .dst = &TLS_CTX(work)->cfg[slot], .val = 0,
               .bytes = EMBED_SIZEOF(TLS_CTX(work)->cfg[slot]));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = TLS_CTX(work)->eph[slot], .val = 0, .bytes = 32u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = TLS_CTX(work)->rnd[slot], .val = 0, .bytes = 32u);
    TLS_CTX(work)->pcb[slot] = EMBED_NULL;
    TLS_CTX(work)->begun[slot] = EMBED_FALSE;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    EMBED_CALL(memor.set, MemoriaCfg, .dst = TLS_CTX(work)->ticket_random[slot], .val = 0u,
               .bytes = EMBED_SIZEOF(TLS_CTX(work)->ticket_random[slot]));
#endif
}

embed_word protocore_tls_arena_peak(void)
{
    return mmgr_owner_high_water(protocore_secure_owner());
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TLS
