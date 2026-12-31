// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tls_client.c
 * @brief TLS 1.3 for the connections that this device opens. See tls_client.h.
 *
 * The TCP client calls this layer through TcpClientSecureLayer, with the index of a connection. The layer reads the
 * records out of the wire ring of that connection, and the engine in handshake/ takes them. What the engine owes goes
 * out through the wire send of the same connection.
 */

#include "locus_carcerum/locus_carcerum.h"
#include "memoria_operor/memoria_operor.h"
#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TLS_CLIENT && PROTOCORE_ENABLE_TCP_CLIENT

#include "crypto/rng/rng.h"
#include "network_drivers/tls/record/record.h"
#include "network_drivers/tls/tls.h" // TlsConnection: the engine.
#include "network_drivers/tls/tls_client/tls_client.h"
#include "network_drivers/transport/tcp/client/client.h" // The wire of a connection.
#include "server/core/worker/worker.h"                   // The persistent end that holds the state of this module.
#include "shared/ip/ip.h"                                // Ip.parse: a dial to an address.

EMBED_BEGIN_DECLS

#define TLS_CLIENT_KEY_BYTES 32u // X25519 (RFC 7748 sec 5), and the Random of a ClientHello (RFC 8446 sec 4.1.2)

/** @brief One TLS connection that this device opened. */
typedef struct
{
    int cid;                                  ///< its index in the TCP client
    embed_bool used;                          ///< the row has a connection
    embed_bool started;                       ///< its ClientHello went out
    TlsConn conn;                             ///< the engine state
    TlsConnConfig cfg;                        ///< what the engine reads for this connection
    protocore_ip address;                     ///< the server, when the dial states an address and no name
    embed_u8 ephemeral[TLS_CLIENT_KEY_BYTES]; ///< the X25519 key of this handshake alone (RFC 8446 sec 4.2.8)
    embed_u8 random[TLS_CLIENT_KEY_BYTES];    ///< the Random of this handshake alone
} TlsClientSession;

/** @brief The compile-time storage of the layer. It has traffic keys. Thus it takes the end whose release wipes. */
struct TlsClientStorage
{
    TlsTrustArgs trust; ///< which servers this device trusts
    embed_u8 alert;     ///< the alert that this end sent on the last connection, or 0
    TlsClientSession session[PROTOCORE_TLS_CLIENT_SESSIONS]; ///< the connections
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 out[PROTOCORE_TLS_SEAM_OUT_CAP]; ///< one flight or one record, built then sent
};

#define TLS_CLIENT_OFF_CTX 0u
EMBED_STATIC_ASSERT(TLS_CLIENT_OFF_CTX + EMBED_SIZEOF(struct TlsClientStorage) <= PROTOCORE_TLS_CLIENT_BORROW,
                    "PROTOCORE_TLS_CLIENT_BORROW is short of the module context: raise it in feature_en_error.h");

// The region, at its offset in the borrow of the caller.
#define TLS_CLIENT_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct TlsClientStorage *)(const void *)((w) + TLS_CLIENT_OFF_CTX),                   \
        default: (struct TlsClientStorage *)(void *)((w) + TLS_CLIENT_OFF_CTX))

// The one owned instance, private to this file: the pointer to the bytes that this module took for itself.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_TLS_CLIENT_BORROW persistent bytes
} TlsClientOwnCtx;
static TlsClientOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(tls_client_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_TLS_CLIENT_BORROW));
LocusCarcerum(tls_client_site, MMGR_MAXIMUM_SECURITY(tls_client_cells));

embed_u8 *protocore_tls_client_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_secure_persist_from(&tls_client_site.tls_client_cells, PROTOCORE_TLS_CLIENT_BORROW);
    }
    return s_own.borrow;
}

// The row of a connection, or EMBED_NULL. The transport calls the layer only for a connection that a begin took.
static TlsClientSession *session_of(int cid)
{
    struct TlsClientStorage *const storage = TLS_CLIENT_CTX(protocore_tls_client_span());
    for (embed_word row = 0u; row < PROTOCORE_TLS_CLIENT_SESSIONS; row++)
    {
        if (storage->session[row].used && storage->session[row].cid == cid)
        {
            return &storage->session[row];
        }
    }
    return EMBED_NULL;
}

static TlsClientSession *session_free(struct TlsClientStorage *storage)
{
    for (embed_word row = 0u; row < PROTOCORE_TLS_CLIENT_SESSIONS; row++)
    {
        if (!storage->session[row].used)
        {
            return &storage->session[row];
        }
    }
    return EMBED_NULL;
}

// RFC 9110 sec 4.2.2: "A client MUST ensure that its HTTP requests for an "https" resource are secured". Thus a trust
// that cannot prove a server opens no connection.
static embed_bool trust_is_whole(const TlsTrustArgs *trust)
{
    if (trust->ca_der != EMBED_NULL)
    {
        return (embed_bool)(trust->ca_len != 0u && trust->unix_time != EMBED_NULL);
    }
    return (embed_bool)(trust->peer_pub != EMBED_NULL);
}

static void random_fill(embed_u8 *out)
{
    RngV.fill_args.out = out;
    RngV.fill_args.len = TLS_CLIENT_KEY_BYTES;
    Rng.fill(protocore_rng_span());
}

// The octets of an address when the dial states one, or 0 for a name. RFC 9110 sec 4.3.5: "An IP version 4 address is 4
// octets, and an IP version 6 address is 16 octets."
static embed_word address_length(const embed_u8 *work, const char *name, protocore_ip *out)
{
    IpV.args.text = name;
    IpV.args.out = out;
    Ip.parse(work);
    if (!IpV.ok)
    {
        return 0u;
    }
    return out->family == PROTOCORE_IP_V4 ? 4u : 16u;
}

static embed_bool layer_begin(int cid, const char *name)
{
    embed_u8 *const work = protocore_tls_client_span();
    struct TlsClientStorage *const storage = TLS_CLIENT_CTX(work);
    TlsClientSession *const session = session_free(storage);
    storage->alert = 0u; // a connection that ends before its handshake has no alert
    if (session == EMBED_NULL || !trust_is_whole(&storage->trust))
    {
        return EMBED_FALSE;
    }
    const embed_word address_len = address_length(work, name, &session->address);
    random_fill(session->ephemeral);
    random_fill(session->random);
    session->cfg = (TlsConnConfig){
        .peer_pub = storage->trust.peer_pub,
        .ephemeral_priv = session->ephemeral,
        .random = session->random,
        .hostname = name,
        .address = address_len != 0u ? session->address.bytes : EMBED_NULL,
        .address_len = address_len,
        .ca_der = storage->trust.ca_der,
        .ca_len = storage->trust.ca_len,
        .now = (storage->trust.ca_der != EMBED_NULL) ? storage->trust.unix_time() : 0u,
    };
    TlsConnectionV.conn = &session->conn;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = &session->cfg;
    TlsConnection.init(work);
    session->cid = cid;
    session->started = EMBED_FALSE;
    session->used = TlsConnectionV.ok;
    if (!session->used)
    {
        mmgr_buf_zero(session, EMBED_SIZEOF(*session)); // each connection of the engine is in use
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Send what the engine wrote into the flight buffer. A record that does not go out puts the two ends out of step
// (RFC 8446 sec 5.3). Thus it ends the connection.
static embed_bool flight_send(TlsClientSession *session, embed_word length)
{
    const struct TlsClientStorage *const storage = TLS_CLIENT_CTX(protocore_tls_client_span());
    if (length == 0u || protocore_tcp_client_wire_send(session->cid, storage->out, length))
    {
        return EMBED_TRUE;
    }
    session->conn.state = TLS_CONN_FAILED;
    return EMBED_FALSE;
}

static void out_bind(void)
{
    struct TlsClientStorage *const storage = TLS_CLIENT_CTX(protocore_tls_client_span());
    TlsConnectionV.out_args.out = storage->out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(storage->out);
}

// Give the engine the @p got octets behind its RX region. True when the record is whole.
static embed_bool record_filled(TlsConn *conn, embed_word got)
{
    TlsConnectionV.conn = conn;
    TlsConnectionV.io.rx_len = got;
    TlsConnection.record_fill(EMBED_NULL);
    return TlsConnectionV.ok;
}

// One record out of the wire ring into the RX region of the engine: its header, then its fragment. The result is the
// length of the record, or 0 when it is not whole or the connection failed.
static embed_word record_next(TlsClientSession *session)
{
    TlsConn *const conn = &session->conn;
    embed_bool whole = record_filled(conn, 0u);
    for (embed_u8 part = 0u; part < 2u && !whole; part++)
    {
        if (TlsConnectionV.n == 0u)
        {
            return 0u;
        }
        whole = record_filled(conn, protocore_tcp_client_wire_read(
                                        session->cid, conn->rx + conn->rx_held + conn->rx_got, TlsConnectionV.n));
    }
    return whole ? TlsConnectionV.n : 0u;
}

// Take each whole record of the handshake, and send what this end owes for it. The loop stops at the end of the
// handshake: the next record is under the application keys, and a read opens it.
static int handshake_step(TlsClientSession *session, const embed_u8 *work)
{
    TlsConn *const conn = &session->conn;
    while (conn->state != TLS_CONN_DONE && conn->state != TLS_CONN_FAILED)
    {
        const embed_word record = record_next(session);
        if (record == 0u)
        {
            break;
        }
        TlsConnectionV.conn = conn;
        TlsConnectionV.io.rx_len = record;
        out_bind();
        TlsConnection.process(work);
        if (TlsConnectionV.i32 > 0)
        {
            (void)flight_send(session, (embed_word)TlsConnectionV.i32); // above zero, thus the word holds it
        }
    }
    if (conn->state == TLS_CONN_FAILED)
    {
        return -1;
    }
    return conn->state == TLS_CONN_DONE ? 1 : 0;
}

static int layer_step(int cid)
{
    embed_u8 *const work = protocore_tls_client_span();
    TlsClientSession *const session = session_of(cid);
    if (session == EMBED_NULL)
    {
        return -1;
    }
    if (!session->started)
    {
        session->started = EMBED_TRUE;
        TlsConnectionV.conn = &session->conn;
        out_bind();
        TlsConnection.start(work);
        (void)flight_send(session, TlsConnectionV.n);
    }
    return handshake_step(session, work);
}

static embed_bool layer_failed(int cid)
{
    const TlsClientSession *const session = session_of(cid);
    return (embed_bool)(session == EMBED_NULL || session->conn.state == TLS_CONN_FAILED);
}

// RFC 8446 sec 6.1: the close_notify tells this end that the peer sends no more data on the connection.
static embed_bool layer_ended(int cid)
{
    const TlsClientSession *const session = session_of(cid);
    return (embed_bool)(session != EMBED_NULL && session->conn.read_closed);
}

// Open the next record in place in RX. The plaintext stays there until the caller took it all. False with no whole
// record, and on a failure.
static embed_bool data_open(TlsClientSession *session)
{
    TlsConn *const conn = &session->conn;
    const embed_word record = record_next(session);
    if (record == 0u)
    {
        return EMBED_FALSE;
    }
    embed_word length = 0u;
    TlsConnectionV.conn = conn;
    TlsConnectionV.io.rec = conn->rx;
    TlsConnectionV.io.rec_len = record;
    TlsConnectionV.out_args.out = conn->rx + PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    TlsConnectionV.out_args.out_cap = PROTOCORE_TLS_CONN_REC_CAP - PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    TlsConnectionV.out_args.out_len = &length;
    TlsConnection.open_app(protocore_tls_client_span());
    if (!TlsConnectionV.ok)
    {
        return EMBED_FALSE; // the engine failed the connection (RFC 8446 sec 5.2)
    }
    conn->app_at = PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    conn->app_left = length;
    return EMBED_TRUE;
}

// The octets of plaintext that RX has now. A record can be empty (RFC 8446 sec 5.4), and a session ticket has no data.
// Then the next record counts. This end ignores what comes behind the close_notify (sec 6.1).
static embed_word data_ready(TlsClientSession *session)
{
    const TlsConn *const conn = &session->conn;
    while (conn->app_left == 0u && conn->state == TLS_CONN_DONE && !conn->read_closed && data_open(session))
    {
        // Each open takes one record, and the test sees what it left
    }
    return conn->app_left;
}

static embed_word layer_available(int cid)
{
    TlsClientSession *const session = session_of(cid);
    return session != EMBED_NULL ? data_ready(session) : 0u;
}

static embed_word layer_read(int cid, embed_u8 *buf, embed_word cap)
{
    TlsClientSession *const session = session_of(cid);
    if (session == EMBED_NULL)
    {
        return 0u;
    }
    TlsConn *const conn = &session->conn;
    embed_word given = 0u;
    while (given < cap && data_ready(session) != 0u)
    {
        const embed_word left = cap - given;
        const embed_word part = conn->app_left < left ? conn->app_left : left;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + given, .src = conn->rx + conn->app_at, .bytes = part);
        conn->app_at += part;
        conn->app_left -= part;
        given += part;
    }
    return given;
}

// Each record takes the next number of its key (RFC 8446 sec 5.3). Thus the test of the room comes before the first
// seal, and a send gives all of its octets to the wire or none.
static embed_bool layer_send(int cid, const embed_u8 *data, embed_word len)
{
    TlsClientSession *const session = session_of(cid);
    if (session == EMBED_NULL || session->conn.state != TLS_CONN_DONE ||
        len > protocore_tls_room(protocore_tcp_client_wire_room(cid)))
    {
        return EMBED_FALSE;
    }
    TlsConnectionV.conn = &session->conn;
    out_bind();
    TlsConnection.key_update(protocore_tls_client_span());
    if (!flight_send(session, TlsConnectionV.n))
    {
        return EMBED_FALSE;
    }
    embed_word done = 0u;
    while (done < len)
    {
        const embed_word left = len - done;
        const embed_word part = left < PROTOCORE_TLS_RECORD_TEXT ? left : PROTOCORE_TLS_RECORD_TEXT;
        TlsConnectionV.conn = &session->conn;
        TlsConnectionV.io.data = data + done;
        TlsConnectionV.io.len = part;
        out_bind();
        TlsConnection.seal_app(protocore_tls_client_span());
        if (!flight_send(session, TlsConnectionV.n))
        {
            return EMBED_FALSE;
        }
        done += part;
    }
    return EMBED_TRUE;
}

static void keys_wipe(TlsRecordKeys *keys)
{
    TlsRecordV.key.keys = keys;
    TlsRecord.keys_wipe(protocore_tls_client_span());
}

// RFC 9112 sec 9.8: "Clients MUST send a closure alert before closing the connection."
static void layer_end(int cid)
{
    embed_u8 *const work = protocore_tls_client_span();
    TlsClientSession *const session = session_of(cid);
    if (session == EMBED_NULL)
    {
        return;
    }
    TlsConn *const conn = &session->conn;
    if (conn->state == TLS_CONN_FAILED)
    {
        TLS_CLIENT_CTX(work)->alert = conn->alert;
    }
    if (session->started)
    {
        TlsConnectionV.conn = conn;
        out_bind();
        TlsConnection.closing(work);
        (void)flight_send(session, TlsConnectionV.n);
    }
    TlsConnectionV.conn = conn;
    TlsConnection.release(work);
    keys_wipe(&conn->hs_tx);
    keys_wipe(&conn->hs_rx);
    keys_wipe(&conn->ap_tx);
    keys_wipe(&conn->ap_rx);
    mmgr_buf_zero(session, EMBED_SIZEOF(*session));
}

static const TcpClientSecureLayer s_layer = {
    .begin = layer_begin,
    .step = layer_step,
    .failed = layer_failed,
    .ended = layer_ended,
    .send = layer_send,
    .room = protocore_tls_room,
    .available = layer_available,
    .read = layer_read,
    .end = layer_end,
};

void protocore_tls_client_trust(embed_u8 *work)
{
    TlsClientV.ok = EMBED_FALSE;
    if (work == EMBED_NULL)
    {
        return; // the pool was short. No dial gets TLS
    }
    TLS_CLIENT_CTX(work)->trust = TlsClientV.trust;
    TlsClientV.ok = trust_is_whole(&TlsClientV.trust);
    protocore_tcp_client_layer = &s_layer;
}

void protocore_tls_client_alert(const embed_u8 *work)
{
    TlsClientV.alert = work != EMBED_NULL ? TLS_CLIENT_CTX(work)->alert : 0u;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
TlsClientVars TlsClientV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TLS_CLIENT && PROTOCORE_ENABLE_TCP_CLIENT
