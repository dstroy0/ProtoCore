// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tls.h
 * @brief The TLS connection resource (RFC 8446), and the no-op surface a build without TLS sees.
 *
 * This file owns the connection: ::TlsConn, its configuration and its handshake phase. The layers
 * that act on it are beside it - handshake/ drives the handshake (RFC 8446 sec 4), record/ frames
 * for it (sec 5), key_schedule/ derives its secrets (sec 7.1).
 *
 * The portable TLS 1.3 arm (PROTOCORE_ENABLE_TLS) is the implementation. A caller gets to it through ::TlsConnection.
 * The index-based protocore_tls_* calls below are no-ops. Thus an old call site still compiles, and needs no extra
 * guards.
 */

#ifndef PROTOCORE_TLS_H
#define PROTOCORE_TLS_H
#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TLS

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// The connection resource (RFC 8446): what a handshake and a record layer act on
// ---------------------------------------------------------------------------

// This file owns the connection; handshake/ drives it and record/ frames for it.

#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/record/record.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"

/** @brief Handshake progress. A client and a server walk the same phases from opposite ends. */
EMBED_ENUM_BYTE(TlsConnState,
                TLS_CONN_START,         ///< server: waits for ClientHello; client: nothing sent yet
                TLS_CONN_WAIT_SH,       ///< client only: ClientHello sent, waits for ServerHello
                TLS_CONN_WAIT_FLIGHT,   ///< client only: waits for the encrypted server flight
                TLS_CONN_WAIT_FINISHED, ///< server only: flight sent, waits for the client Finished
                TLS_CONN_DONE,          ///< handshake complete; application keys installed
                TLS_CONN_FAILED         ///< fatal (see @ref TlsConnNs::alert)
);

/** @brief Which end of the handshake this connection drives. */
EMBED_ENUM_BYTE(TlsRole, TLS_ROLE_SERVER = 0, TLS_ROLE_CLIENT);

#if PROTOCORE_ENABLE_TLS_RESUMPTION
/** @brief The fresh bytes of one server ticket: the 12-byte GCM nonce, then the 4-byte ticket_age_add. */
#define PROTOCORE_TLS_TICKET_RANDOM_LEN 16u

/**
 * @brief One session ticket that a client keeps, and the PSK that resumes it (RFC 8446 sec 4.6.1).
 *
 * The client writes it when a NewSessionTicket arrives, and offers it on a later connection. The PSK
 * is key material. Thus the caller keeps the ticket in memory that the secure pool wipes, or it wipes
 * the ticket itself. A @c ticket_length of 0 means that no ticket arrived.
 */
typedef struct
{
    embed_u8 ticket[PROTOCORE_TLS_TICKET_MAX]; ///< the opaque ticket of the server
    embed_word ticket_length;                  ///< its length, or 0 when no ticket arrived
    embed_u8 psk[PROTOCORE_TLS13_SECRET_MAX];  ///< the resumption PSK, the Hash.length of @c cipher
    TlsCipher cipher;                          ///< the suite of the connection that got the ticket
    embed_u32 age_add;                         ///< the ticket_age_add of the ticket
    embed_u32 lifetime_seconds;                ///< the ticket_lifetime of the ticket
    embed_u32 received_seconds;                ///< the TlsConnConfig::now_seconds when the ticket arrived
} TlsTicket;
#endif

/**
 * @brief The long-lived credential plus this handshake's fresh randomness.
 *
 * @c ed25519_seed is the signing key of this end, and @c ed25519_pub the raw public key that it presents (RFC 7250). A
 * client that only verifies leaves both null. @c peer_pub is the raw public key that the peer must present. On the
 * portable arm, that is all of the peer authentication. Thus a client with no @c peer_pub is encrypt-only, with no
 * authentication. A CSPRNG must make a new @c ephemeral_priv and @c random for each connection.
 */
typedef struct
{
    const embed_u8 *ed25519_seed; ///< 32-byte Ed25519 signing seed, or EMBED_NULL when this end does not sign
    const embed_u8 *ed25519_pub;  ///< 32-byte raw public key this end presents (matches @c ed25519_seed)
    const embed_u8 *peer_pub;     ///< 32-byte raw public key the peer must present, or EMBED_NULL to skip verification
    const embed_u8 *ephemeral_priv; ///< 32-byte X25519 ephemeral private key (fresh per handshake)
    const embed_u8 *random;         ///< 32-byte Hello random (fresh per handshake)
#if PROTOCORE_ENABLE_PQC_KEX
    RandomOctets draw; ///< Server: the generator that ML-KEM-768 Encaps takes its message from (FIPS 203 sec 7.2)
#endif
    const char *hostname; ///< Client: the SNI to offer, and the name that a certificate must speak for.
    // Client: the octets of @c hostname when it is an IP address, or EMBED_NULL when it is a name. An address goes with
    // no SNI (RFC 6066 sec 3), and the certificate must have that address in it (RFC 9110 sec 4.3.5).
    const embed_u8 *address;
    embed_word address_len; ///< 4 for IPv4, and 16 for IPv6

    // Client: the trust anchor for the validation of a presented X.509 chain (RFC 5280 sec 6.1). When it is not null,
    // the client authenticates the peer by certificate. That is the chain to this anchor, and a match of @c hostname by
    // RFC 9525. The client then does not read @c peer_pub. When it is null, the client authenticates the peer by raw
    // public key against @c peer_pub. That is the default of this arm.
    const embed_u8 *ca_der; ///< one DER trust anchor, or EMBED_NULL. A path of CAs can go down from it
    embed_word ca_len;      ///< its length
    embed_u64 now;          ///< Seconds since the POSIX epoch, for the validity window (sec 6.1.3 (a)(2)).
    // Server: the DER certificate to present instead of a raw public key. @c ed25519_seed still
    // signs the CertificateVerify. Thus it must be the key this certificate carries.
    const embed_u8 *cert_der; ///< the DER certificate and those of the CAs behind it, or EMBED_NULL for the raw key
    embed_word cert_len;      ///< the length of them all
    // Server: the protocols this listener answers, in descending preference (RFC 7301 sec 3.1). A
    // null list leaves ALPN unanswered; a client that offered it then gets no extension back.
    const char *const *alpn; ///< NUL-terminated protocol names, or EMBED_NULL
    embed_u8 alpn_count;     ///< The count.
    // The suite of this end. A client offers it, and a server answers with it. It sets the AEAD, the hash of the key
    // schedule, and the Transcript-Hash together (RFC 8446 sec 7.1). A zero config gives TLS_CIPHER_AES_128_GCM_SHA256,
    // the sec 9.1 mandatory-to-implement suite.
    TlsCipher cipher;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // Server: the AES-256-GCM contexts of the ticket keys (RFC 8446 sec 4.6.1). The current key seals
    // each new ticket. A ticket opens under the current key or under the key before it. A EMBED_NULL
    // @c ticket_key issues no ticket and accepts none.
    embed_u8 *ticket_key;          ///< the AES-256-GCM context of the current ticket key, or EMBED_NULL
    embed_u8 *ticket_key_previous; ///< the AES-256-GCM context of the key before it, or EMBED_NULL
    // Server: PROTOCORE_TLS_TICKET_RANDOM_LEN fresh bytes for each ticket. The hello random is public,
    // and thus it cannot give the ticket_age_add. A EMBED_NULL @c ticket_random issues no ticket.
    const embed_u8 *ticket_random; ///< the fresh bytes: the ticket nonce, then the ticket_age_add
    // Both ends: the time on the clock of this end. The server checks the lifetime of a ticket with
    // it, and the client computes the age of a ticket with it.
    embed_u32 now_seconds; ///< seconds on the clock of this end
    // Client: the ticket that the ClientHello offers, and where a ticket that arrives goes.
    const TlsTicket *resume_ticket; ///< the ticket to offer, or EMBED_NULL for a full handshake
    TlsTicket *ticket_store;        ///< where this end keeps a NewSessionTicket, or EMBED_NULL to drop it
#endif
} TlsConnConfig;

/**
 * @brief One TLS 1.3 handshake: the session state, and the three regions of one secure-pool borrow.
 *
 * @ref TlsConnNs::init takes the borrow from the persistent end of the pool, and @ref TlsConnNs::release gives it back.
 * The init splits the borrow by offset: TX at 0, RX at PROTOCORE_TLS_CONN_MSG_CAP, and TERMS after it. This header
 * declares no storage.
 *
 * The code builds a message in TX, and gives it to the record layer. The worker puts a record in RX as it arrives, and
 * the code opens it there. The four handshake terms, with a stride of TLS13_SECRET_MAX, are in TERMS. No heap.
 */
typedef struct
{
    const TlsConnConfig *cfg; ///< the caller's, borrowed for the life of the connection
    TlsConnState state;
    TlsRole role;
    embed_u8 alert;         ///< RFC 8446 sec 6 alert code of a failure at this end, 0 for each other end
    embed_bool read_closed; ///< the peer sent its close_notify, and this end ignores the data behind it (sec 6.1)

    embed_u8 *transcript;      ///< running Transcript-Hash over the handshake messages
    Tls13KeySchedule ks;       ///< TLS 1.3 key schedule
    TlsRecordKeys hs_tx;       ///< handshake traffic keys, this end writing
    TlsRecordKeys hs_rx;       ///< handshake traffic keys, this end reading
    TlsRecordKeys ap_tx;       ///< application traffic keys, this end writing
    TlsRecordKeys ap_rx;       ///< application traffic keys, this end reading
    embed_bool hrr_sent;       ///< this connection answered a HelloRetryRequest (sec 4.1.4)
    embed_bool hs_keys_ready;  ///< the handshake traffic keys are in use
    embed_bool ap_keys_ready;  ///< the application traffic keys are in use
    embed_bool key_update_due; ///< this end owes a KeyUpdate ahead of its next application data (sec 4.6.3)
    embed_bool peer_verified;  ///< client: the CertificateVerify of the server verified (sec 4.4.3)
    embed_u8 flight_last;      ///< client: the last handshake type of the flight of the server, 0 ahead of the first
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    embed_bool psk_offered;             ///< client: the ClientHello offers the PSK of TlsConnConfig::resume_ticket
    embed_bool psk_resumed;             ///< the handshake runs from a PSK, with no certificate (sec 2.2)
    embed_bool resumption_master_ready; ///< the resumption_master_secret is in the terms (sec 7.1)
#endif

    embed_word rx_held;  ///< the octets of a message that is not whole, in the clear at the start of rx
    embed_word rx_got;   ///< the octets behind them of a record that is not whole
    embed_word app_at;   ///< the place in rx of the application data that the caller did not take yet
    embed_word app_left; ///< its count

    embed_u8 *tx; ///< PROTOCORE_TLS_CONN_MSG_CAP: a message built to send
    embed_u8 *rx; ///< PROTOCORE_TLS_CONN_REC_CAP: the record the worker filled
    embed_u8
        *terms; ///< PROTOCORE_TLS_CONN_TERMS_CAP: the five terms, one TLS13_SECRET_MAX part each, at TLS_TERM_* offsets
    embed_u8 *hash_work;     ///< PROTOCORE_TLS13_TRANSCRIPT_BORROW: the bytes @ref transcript works out of
    embed_u8 *sign_work;     ///< the wider of the Ed25519 and X25519 borrows: the signature and each key share
    embed_u8 *ks_work;       ///< PROTOCORE_TLS13_KS_BORROW: the bytes the key schedule works out of
    Tls13ClientHello *hello; ///< the peer's parsed ClientHello
    const char *alpn;        ///< the protocol of TlsConnConfig::alpn that the server selected, or EMBED_NULL for none
} TlsConn;

// The handle that drives one connection (network_drivers/tls/handshake). Declared here because
// this file owns ::TlsConn: the driver acts on the resource. Thus the resource publishes the seam
// and the driver defines it. A separate header would have to include this one, and this one
// would have to reach back for the handle.
/** @brief RFC 8446 sec 4: which end this connection drives, and what it presents. */
typedef struct
{
    TlsRole role;             ///< which end of the handshake this connection drives
    const TlsConnConfig *cfg; ///< the credential and this handshake's randomness
} TlsInitArgs;

/** @brief The bytes one call moves: a received record in, application data out. */
typedef struct
{
    embed_word rx_len;    ///< the length of the record that the worker put at TlsConn::rx + TlsConn::rx_held
    const embed_u8 *data; ///< application bytes a seal takes
    embed_word len;       ///< The count.
    const embed_u8 *rec;  ///< the received application record an open takes
    embed_word rec_len;   ///< The count. bytes of it there are
} TlsConnIoArgs;

/** @brief Where a call writes, and what it wrote. */
typedef struct
{
    embed_u8 *out;       ///< the destination of the records that this end owes
    embed_word out_cap;  ///< how much room it has
    embed_word *out_len; ///< where an open reports the plaintext length, or EMBED_NULL
} TlsConnOut;

/**
 * @brief One TLS 1.3 handshake over a stream. ::TlsConn is the resource; this drives it.
 *
 * A caller sets the members a call takes, invokes it through ::TlsConnection, and reads the outcome
 * off the same handle. The connection itself is the caller's, named in @ref TlsConnectionVars::conn.
 *
 * @var TlsConnectionVars::conn
 *                              the connection every call acts on
 * @var TlsConnectionVars::init_args
 *                              which end this connection drives, and what it presents
 * @var TlsConnectionVars::io
 *                              the bytes one call moves
 * @var TlsConnectionVars::out_args
 *                              where a call writes, and what it wrote
 * @var TlsConnectionVars::ok
 *                              a call's true/false outcome
 * @var TlsConnectionVars::n
 *                              bytes written to @c out_args.out
 * @var TlsConnectionVars::i32
 *                              bytes written, or a negative failure that carries the alert
 * @var TlsConnectionVars::u8
 *                              the alert that a lookup reports, or that a fail takes
 * @var TlsConnNs::init
 *                              bind a connection to its role and configuration. It takes the borrow
 *                              when the connection holds none, and keeps it until the release. Thus a
 *                              second init of a connection uses the bytes that it already holds
 * @var TlsConnNs::release
 *                              give the borrow of the connection back to the secure pool, wiped, and
 *                              clear each pointer into it. The handshake is at its start again, and the
 *                              next init takes a borrow again
 * @var TlsConnNs::fail
 *                              end the connection with the alert in @c u8. The caller found a record that
 *                              it cannot give to process
 * @var TlsConnNs::start
 *                              client only: write the ClientHello; bytes written, or 0
 * @var TlsConnNs::process
 *                              the worker put one record of @c io.rx_len bytes at @ref TlsConn::rx +
 *                              @ref TlsConn::rx_held. Consume it, and write the bytes that this end owes
 *                              into @c out_args.out. A record can hold several messages, or a part of one
 * @var TlsConnNs::record_fill
 *                              the worker put @c io.rx_len octets of a record in RX. @c ok is true when the
 *                              record is whole, and @c n is then its length. If not,
 *                              @c n is the count of the octets that the record needs next, at @ref TlsConn::rx +
 *                              @ref TlsConn::rx_held + @ref TlsConn::rx_got. A record past the bound of RFC 8446
 *                              sec 5.1 or 5.2 fails the connection, and @c n is then 0
 * @var TlsConnNs::closing
 *                              write the last record of this end into @c out_args.out. It is the close_notify,
 *                              or the fatal alert of a failure at this end. @c n is its length, or 0 for none
 * @var TlsConnNs::established
 *                              whether the handshake completed
 * @var TlsConnNs::alert
 *                              the alert that ended the connection, or 0
 * @var TlsConnNs::key_update
 *                              write the KeyUpdate that this end owes into @c out_args.out. Then move the
 *                              write keys to the next generation. @c n is its length, or 0 for none. A
 *                              caller calls it ahead of the first seal_app of a send
 * @var TlsConnNs::seal_app
 *                              seal application data into one record; bytes written, or 0
 * @var TlsConnNs::open_app
 *                              open one received application record; false on an AEAD failure
 *
 * No storage member: one secure-pool borrow per connection lives in ::TlsConn, taken by
 * @ref TlsConnNs::init and split by offset.
 */
typedef struct
{
    TlsConn *conn;
    TlsInitArgs init_args;
    TlsConnIoArgs io;
    TlsConnOut out_args;
    embed_bool ok;
    embed_word n;
    int i32;
    embed_u8 u8;
} TlsConnectionVars;

/** @brief The operands and the outcome. */
extern TlsConnectionVars TlsConnectionV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(const embed_u8 *work);
    void (*const release)(const embed_u8 *work);
    void (*const fail)(const embed_u8 *work);
    void (*const start)(embed_u8 *work);
    void (*const process)(const embed_u8 *work);
    void (*const record_fill)(const embed_u8 *work);
    void (*const closing)(const embed_u8 *work);
    void (*const established)(const embed_u8 *work);
    void (*const alert)(const embed_u8 *work);
    void (*const key_update)(const embed_u8 *work);
    void (*const seal_app)(const embed_u8 *work);
    void (*const open_app)(const embed_u8 *work);
} TlsConnNs;

// What the table binds, defined one time in the .c, with one parameter each. All other data of an entry is an operand
// in TlsConnectionV, or a region of the borrow at a fixed offset.
void protocore_tls_connection_init(const embed_u8 *work);
void protocore_tls_connection_release(const embed_u8 *work);
void protocore_tls_connection_fail(const embed_u8 *work);
void protocore_tls_connection_start(embed_u8 *work);
void protocore_tls_connection_process(const embed_u8 *work);
void protocore_tls_connection_record_fill(const embed_u8 *work);
void protocore_tls_connection_closing(const embed_u8 *work);
void protocore_tls_connection_established(const embed_u8 *work);
void protocore_tls_connection_alert(const embed_u8 *work);
void protocore_tls_connection_key_update(const embed_u8 *work);
void protocore_tls_connection_seal_app(const embed_u8 *work);
void protocore_tls_connection_open_app(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `TlsConnection.init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const TlsConnNs TlsConnection __attribute__((unused)) = {
    .init = protocore_tls_connection_init,
    .release = protocore_tls_connection_release,
    .fail = protocore_tls_connection_fail,
    .start = protocore_tls_connection_start,
    .process = protocore_tls_connection_process,
    .record_fill = protocore_tls_connection_record_fill,
    .closing = protocore_tls_connection_closing,
    .established = protocore_tls_connection_established,
    .alert = protocore_tls_connection_alert,
    .key_update = protocore_tls_connection_key_update,
    .seal_app = protocore_tls_connection_seal_app,
    .open_app = protocore_tls_connection_open_app,
};

/** @brief The octets that one record adds to its plaintext: the header, the type and the tag (RFC 8446 sec 5.2). */
#define PROTOCORE_TLS_RECORD_ADDS (PROTOCORE_TLS_PLAINTEXT_HDR_LEN + 1u + PROTOCORE_TLS_TAG_LEN)

/** @brief The octets of a record with one KeyUpdate: a message header and its one octet (RFC 8446 sec 4.6.3). */
#define PROTOCORE_TLS_KEY_UPDATE_REC (PROTOCORE_TLS_RECORD_ADDS + 5u)

/** @brief The plaintext of the largest record that a flight buffer holds. */
#define PROTOCORE_TLS_RECORD_TEXT (PROTOCORE_TLS_SEAM_OUT_CAP - PROTOCORE_TLS_RECORD_ADDS)

/**
 * @brief The octets of plaintext that @p wire octets hold, in full records and a last one that is shorter.
 *
 * The result leaves room for one KeyUpdate, which can go out ahead of the data.
 */
embed_word protocore_tls_room(embed_word wire);

/** @brief The connection on @p slot, or EMBED_NULL when the index is out of range. */
TlsConn *protocore_tls_conn_at(embed_u8 slot);

/**
 * @brief The protocol that ALPN selected on @p slot, or EMBED_NULL when the negotiation selected none.
 *
 * Points into the listener's ::TlsConnConfig::alpn list, which outlives the connection.
 */
const char *protocore_tls_alpn(embed_u8 slot);

/** @brief Where a stepped TLS exchange stands. */
EMBED_ENUM_BYTE(protocore_tls_state,
                PROTOCORE_TLS_READY = 0, ///< the move landed
                PROTOCORE_TLS_BUSY,      ///< the peer's bytes are still in flight; ask again on the next tick
                PROTOCORE_TLS_FAILED,    ///< the session did not start, or it closed / is fatal
);

/**
 * @brief Install the credential this end presents, before any connection begins.
 *
 * The parameter @p key is the 32-byte Ed25519 signing seed. A @p cert of 32 bytes is its public key, and this end
 * presents it as an RFC 7250 raw public key. A longer @p cert is the DER of one X.509 certificate whose key is the key
 * of the seed (RFC 8410), and this end presents it. That needs PROTOCORE_ENABLE_X509. This end keeps a pointer to the
 * DER, and does not copy it. This end asks the peer for no credential.
 *
 * @return true once a connection may begin. False for a DER that does not parse, or whose key is not the key of the
 *         seed.
 */
embed_bool protocore_tls_global_init(const embed_u8 *cert, embed_word cert_len, const embed_u8 *key,
                                     embed_word key_len);

/** @brief True after the install of a credential, when a connection can begin. */
embed_bool protocore_tls_ready(void);

/** @brief Start a TLS connection on @p slot. It takes the pcb that it writes through. */
embed_bool protocore_tls_conn_begin(embed_u8 slot);

/**
 * @brief Pump the handshake on @p slot with whatever ciphertext arrived.
 *
 * @return < 0 the connection failed, and the caller must abort it; 0 the handshake continues, ask again when more
 *         ciphertext arrives; > 0 the handshake completed.
 */
int protocore_tls_handshake(embed_u8 slot);

/** @brief Whether the handshake on @p slot completed. */
embed_bool protocore_tls_established(embed_u8 slot);

/**
 * @brief Open one received application record on @p slot into @p buf.
 *
 * @return the plaintext length, 0 when no whole record arrived, or < 0 on an AEAD failure,
 *         which RFC 8446 sec 5.2 makes fatal to the connection.
 */
int protocore_tls_read(embed_u8 slot, embed_u8 *buf, embed_word len);

/**
 * @brief Give back the last @p count octets of the last read on @p slot. The next read returns them again.
 *
 * A record can hold the end of one message and the start of the next one. A caller that stops at the end of the first
 * message gives the rest back. @p count is the result of that read or less.
 */
void protocore_tls_unread(embed_u8 slot, embed_word count);

/**
 * @brief Seal @p len bytes into application records on @p slot and put them on the wire.
 *
 * All the bytes go out, or none of them. A send with too little room seals nothing, and the caller can send the same
 * bytes later.
 *
 * @return @p len after the records go into the queue, or < 0 when the connection has no keys, or the send storage has
 *         too little room.
 */
int protocore_tls_write(embed_u8 slot, const void *data, embed_word len);

/** @brief End the connection on @p slot and wipe every key generation it installed. */
void protocore_tls_conn_end(embed_u8 slot);

/** @brief Release @p slot's connection without ending it: the transport is already gone. */
void protocore_tls_conn_free(embed_u8 slot);

/** @brief The high-water mark of the pool of the connections of this engine. */
embed_word protocore_tls_arena_peak(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TLS

#endif // PROTOCORE_TLS_H
