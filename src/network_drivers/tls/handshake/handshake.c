// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file handshake.c
 * @brief TLS 1.3 handshake driver over the stream record layer. See tls.h.
 */

#include "locus_carcerum/locus_carcerum.h"
#include "protocore_config.h" // the entry point: the enable gate below, and the widths
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_TLS

#include "network_drivers/tls/tls.h"

#include "crypto/x509/x509_types/x509_types.h"   // X509Cert, protocore_x509_sig_alg: both credentials
#include "crypto/x509/x509_verify/x509_verify.h" // X509Verify: CertificateVerify, and the path to an anchor
#include "src/common.h"                          // span.eq: the compare in constant time
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/x25519.h"
#if PROTOCORE_ENABLE_X509
#include "crypto/x509/x509/x509.h" // X509: the peer's certificate and the name it speaks for
#endif
#include "cellularum_laboro/cellularum_laboro.h"     // The call cellul.len: the ALPN name lengths.
#include "memoria_operor/memoria_operor.h"           // The call memor.cpy: the key of the peer.
#include "network_drivers/tls/tls13_rpk/tls13_rpk.h" // The RFC 7250 RawPublicKey credential.
#include "proximus_operor/proximus_operor.h"         // The call proxim.read.
#include "server/core/worker/worker.h"               // The borrow of this driver, and mmgr_buf_zero.
#include "shared/octets/octets.h"
#if PROTOCORE_ENABLE_TLS_RESUMPTION
#include "src/crypto/aead/aes_gcm.h" // aes_gcm: the AEAD of the records
#endif
#if PROTOCORE_ENABLE_PQC_KEX
#include "src/crypto/pqc/ml_kem.h"
#endif

// The bytes of one live TLS connection. The init takes them, and the release wipes them and gives them back.
#define PROTOCORE_TLS_CONN_BORROW                                                                                      \
    ((embed_word)PROTOCORE_TLS_CONN_MSG_CAP + PROTOCORE_TLS_CONN_REC_CAP + PROTOCORE_TLS_CONN_TERMS_CAP +              \
     PROTOCORE_TLS_CONN_STATE_CAP + PROTOCORE_TLS_CONN_PEERKEY_CAP + PROTOCORE_TLS_CONN_KEM_CAP)

// The cellblock of the connections, apart from the secure arena: MAX_TLS_CONNS cells. PROTOCORE_TLS_ARENA_IN_PSRAM
// places it.
PROTOCORE_POOL_STORAGE_AT(PROTOCORE_TLS_ARENA_IN_PSRAM, tls_conn_cells,
                          (embed_word)MAX_TLS_CONNS *PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_TLS_CONN_BORROW));
LocusCarcerum(tls_conn_site, MMGR_MAXIMUM_SECURITY(tls_conn_cells));

EMBED_STATIC_ASSERT(
    PROTOCORE_TLS13_TRANSCRIPT_BORROW + EMBED_SIZEOF(Tls13ClientHello) + PROTOCORE_TLS13_KS_BORROW +
            PROTOCORE_TLS_SIGN_BORROW <=
        PROTOCORE_TLS_CONN_STATE_CAP,
    "PROTOCORE_TLS_CONN_STATE_CAP must cover the transcript's working bytes, the parsed ClientHello, the "
    "key schedule and the work bytes of Ed25519 and X25519: raise it in protocore_config.h");

// Offsets into the one borrow.
#define TLS_OFF_TX 0
#define TLS_OFF_RX ((embed_word)PROTOCORE_TLS_CONN_MSG_CAP)
#define TLS_OFF_TERMS (TLS_OFF_RX + PROTOCORE_TLS_CONN_REC_CAP)
#define TLS_OFF_HASH (TLS_OFF_TERMS + PROTOCORE_TLS_CONN_TERMS_CAP)
#define TLS_OFF_HELLO (TLS_OFF_HASH + PROTOCORE_TLS13_TRANSCRIPT_BORROW)
#define TLS_OFF_KS (TLS_OFF_HELLO + EMBED_SIZEOF(Tls13ClientHello))
#define TLS_OFF_SIGN (TLS_OFF_KS + PROTOCORE_TLS13_KS_BORROW)
#define TLS_OFF_PEERKEY (TLS_OFF_SIGN + PROTOCORE_TLS_SIGN_BORROW)
#define TLS_OFF_KEM (TLS_OFF_PEERKEY + PROTOCORE_TLS_CONN_PEERKEY_CAP)

#if PROTOCORE_ENABLE_PQC_KEX
// The KEM region (draft-ietf-tls-ecdhe-mlkem sec 4.2). The share of the server is the ML-KEM-768 ciphertext, then the
// X25519 key of this end. The secret is the ML-KEM secret, then the X25519 secret.
#define TLS_KEM_SHARE 0u
#define TLS_KEM_SHARE_LEN ((embed_word)IDEMIP_ML_KEM_CIPHER_LEN + TLS_X25519_SHARE_LEN)
#define TLS_KEM_SECRET TLS_KEM_SHARE_LEN
#define TLS_KEM_SECRET_LEN ((embed_word)IDEMIP_ML_KEM_SHARED_LEN + TLS_X25519_SHARE_LEN)
EMBED_STATIC_ASSERT(TLS_KEM_SECRET + TLS_KEM_SECRET_LEN <= PROTOCORE_TLS_CONN_KEM_CAP,
                    "PROTOCORE_TLS_CONN_KEM_CAP must hold the share and the secret of X25519MLKEM768");
EMBED_STATIC_ASSERT(PROTOCORE_TLS_SIGN_BORROW >= (embed_word)IDEMIP_ML_KEM_WORK_BYTES,
                    "the sign work of a connection must hold the work of ML-KEM-768 Encaps");
#define TLS_SERVER_SHARE_MAX TLS_KEM_SHARE_LEN
#else
#define TLS_SERVER_SHARE_MAX ((embed_word)TLS_X25519_SHARE_LEN)
#endif

// RFC 8446 sec 4.1.3: the largest ServerHello of this end. It has 76 octets of fixed fields with a session id of 32
// octets, then pre_shared_key (6), key_share (8 and the share) and supported_versions (6). A HelloRetryRequest with no
// cookie has 88 octets, and a message_hash has 52 (sec 4.4.1). Thus TX holds each of the three.
#define TLS_SERVER_HELLO_MAX (96u + TLS_SERVER_SHARE_MAX)
EMBED_STATIC_ASSERT(PROTOCORE_TLS_CONN_MSG_CAP >= TLS_SERVER_HELLO_MAX,
                    "PROTOCORE_TLS_CONN_MSG_CAP must hold the largest ServerHello of this end");

// The subjectPublicKey of the peer, which lives longer than the message buffer of its Certificate: the algorithm of the
// key, its length, then the octets.
#define TLS_PEERKEY_ALG(w) ((w)[TLS_OFF_PEERKEY])
#define TLS_PEERKEY_LEN(w) ((embed_word)(((w)[TLS_OFF_PEERKEY + 1] << 8) | (w)[TLS_OFF_PEERKEY + 2]))
#define TLS_PEERKEY_P(w) ((w) + TLS_OFF_PEERKEY + 4)
#define TLS_PEERKEY_MAX ((embed_word)PROTOCORE_TLS_CONN_PEERKEY_CAP - 4u)

// The profile in tls.h: the portable arm authenticates by RFC 7250 raw public key. Thus the
// Certificate message it builds is the RPK one.
EMBED_STATIC_ASSERT(PROTOCORE_ENABLE_TLS_RPK,
                    "PROTOCORE_ENABLE_TLS authenticates by RFC 7250 raw public key: set PROTOCORE_ENABLE_TLS_RPK");

/** @brief Handshake message header: msg_type(1) + 24-bit length. */
#define TLS_HS_HDR_LEN 4

// Offsets into TlsConn::terms. Each term is one TLS13_SECRET_MAX field. The three hash-length terms hold 32 or 48
// octets, as the suite of the connection sets. The two X25519 terms hold 32 for each suite. Thus the stride is the
// widest of them, and a term never moves.

#define TLS_TERM_SHARE 0                       // The X25519 public key_share of this end.
#define TLS_TERM_SECRET TLS13_SECRET_MAX       // The X25519 shared secret.
#define TLS_TERM_HASH (2 * TLS13_SECRET_MAX)   // The transcript hash that the current step needs.
#define TLS_TERM_MAC (3 * TLS13_SECRET_MAX)    // The Finished MAC that this end built, or the one it expects.
#define TLS_TERM_HS_FIN (4 * TLS13_SECRET_MAX) // Transcript-Hash(CH..server Finished).

#if PROTOCORE_ENABLE_TLS_RESUMPTION
#define TLS_TERM_BINDER_KEY (5u * TLS13_SECRET_MAX)        // Derive-Secret(early, "res binder", "") (RFC 8446 sec 7.1)
#define TLS_TERM_RESUMPTION_MASTER (6u * TLS13_SECRET_MAX) // resumption_master_secret (RFC 8446 sec 7.1)
EMBED_STATIC_ASSERT(PROTOCORE_TLS_CONN_TERMS_CAP >= TLS_TERM_RESUMPTION_MASTER + TLS13_SECRET_MAX,
                    "PROTOCORE_TLS_CONN_TERMS must cover the binder key and the resumption_master_secret: set it to 7");

// A ticket of this server. RFC 8446 sec 4.6.1 leaves its format to the server. The ticket is the GCM
// nonce, the AES-256-GCM ciphertext, and the tag. The plaintext holds the five fields below, in order.

#define TLS_TICKET_AT_SUITE 0u       // The IANA code of the suite, high byte first.
#define TLS_TICKET_AT_ISSUED 2u      // The TlsConnConfig::now_seconds of the seal.
#define TLS_TICKET_AT_AGE_ADD 6u     // The ticket_age_add of the NewSessionTicket.
#define TLS_TICKET_AT_PSK_LENGTH 10u // The Hash.length of the suite.
#define TLS_TICKET_PLAIN_HEAD 11u    // The PSK starts here.
#define TLS_TICKET_SEALED_MIN                                                                                          \
    (IDEMIP_AEAD_NONCE_LEN + TLS_TICKET_PLAIN_HEAD + TLS13_SECRET_SHA256 + IDEMIP_AEAD_TAG_LEN)
#define TLS_TICKET_SEALED_MAX (IDEMIP_AEAD_NONCE_LEN + TLS_TICKET_PLAIN_HEAD + TLS13_SECRET_MAX + IDEMIP_AEAD_TAG_LEN)
EMBED_STATIC_ASSERT(TLS_TICKET_SEALED_MAX <= PROTOCORE_TLS_TICKET_MAX,
                    "PROTOCORE_TLS_TICKET_MAX must hold a ticket of this server");
EMBED_STATIC_ASSERT(TLS_TICKET_SEALED_MAX <= PROTOCORE_TLS_CONN_REC_CAP,
                    "PROTOCORE_TLS_CONN_REC_CAP must hold the ticket that the server seals in RX");
// The NewSessionTicket has 18 octets around a ticket with a nonce of 1 octet and no extension (sec 4.6.1).
EMBED_STATIC_ASSERT(18u + TLS_TICKET_SEALED_MAX <= PROTOCORE_TLS_CONN_MSG_CAP,
                    "PROTOCORE_TLS_CONN_MSG_CAP must hold the NewSessionTicket of this server");
EMBED_STATIC_ASSERT(PROTOCORE_TLS_TICKET_RANDOM_LEN == IDEMIP_AEAD_NONCE_LEN + 4u,
                    "PROTOCORE_TLS_TICKET_RANDOM_LEN must be the GCM nonce of a ticket plus its 4-byte ticket_age_add");

// RFC 8446 sec 4.6.1: no ticket_lifetime is above 604800 seconds, and no client keeps a ticket longer.
#define TLS_TICKET_LIFETIME_LIMIT 604800u

// The ticket_nonce of the one ticket that a connection gets. It is unique on the connection, and that
// is all that sec 4.6.1 asks of it.
static const embed_u8 s_ticket_nonce[1] = {0u};
#endif

// Fail the connection with an alert and report it as a driver error.
static void fail(embed_u8 alert)
{
    TlsConnectionV.conn->state = TLS_CONN_FAILED;
    TlsConnectionV.conn->alert = alert;
    TlsConnectionV.i32 = -1;
}

void protocore_tls_connection_fail(const embed_u8 *work)
{
    (void)work;
    fail(TlsConnectionV.u8);
}

// One alert of the peer (RFC 8446 sec 6): a level and a description. Sec 6.1: a close_notify closes the write side of
// the peer, and a user_canceled asks for nothing. Sec 6.2: each other one is fatal, whatever its level is. This end
// then closes, and sends no alert. The result is FALSE when the connection failed.
static embed_bool alert_take(const embed_u8 *alert, embed_word len)
{
    TlsConn *const conn = TlsConnectionV.conn;
    if (len != 2u)
    {
        fail(TLS_ALERT_DECODE_ERROR);
        return EMBED_FALSE;
    }
    if (alert[1] == TLS_ALERT_USER_CANCELED)
    {
        return EMBED_TRUE;
    }
    if (alert[1] == TLS_ALERT_CLOSE_NOTIFY && conn->state == TLS_CONN_DONE)
    {
        conn->read_closed = EMBED_TRUE;
        return EMBED_TRUE;
    }
    fail(0u);
    return EMBED_FALSE;
}

// Start the Transcript-Hash, under whichever hash the connection's suite binds.
static void transcript_start(void)
{
    Tls13KsV.bind.ks = &TlsConnectionV.conn->ks;
    Tls13Ks.transcript_init(TlsConnectionV.conn->transcript);
}

// Fold a whole handshake message (header included) into the running Transcript-Hash.
static void transcript_add(const embed_u8 *msg, embed_word len)
{
    Tls13KsV.bind.ks = &TlsConnectionV.conn->ks;
    Tls13KsV.transcript_args.data = msg;
    Tls13KsV.transcript_args.len = len;
    Tls13Ks.transcript_update(TlsConnectionV.conn->transcript);
}

// The Transcript-Hash up to now, into terms[off]. The final step compresses the padded blocks into a copy of the state.
// Thus the live context does not change, and continues to take messages.
static void transcript_peek(embed_word off)
{
    Tls13KsV.bind.ks = &TlsConnectionV.conn->ks;
    Tls13KsV.transcript_args.out = TlsConnectionV.conn->terms + off;
    Tls13Ks.transcript_peek(TlsConnectionV.conn->transcript);
}

// The body length a handshake message header declares.
static embed_word hs_body_len(const embed_u8 *msg)
{
    return ((embed_word)msg[1] << 16) | ((embed_word)msg[2] << 8) | (embed_word)msg[3];
}

// Derive one direction's record keys from a traffic secret.
static void keys_derive(const embed_u8 *work, TlsRecordKeys *keys, const embed_u8 *secret)
{
    TlsRecordV.key.keys = keys;
    TlsRecordV.key.cipher = TlsConnectionV.conn->cfg->cipher;
    TlsRecordV.key.secret = secret;
    TlsRecord.keys_derive(work);
}

// Seal one record under keys; bytes written to out, or 0.
static embed_word record_seal(const embed_u8 *work, TlsRecordKeys *keys, embed_u8 content_type, const embed_u8 *pt,
                              embed_word pt_len, embed_u8 *out, embed_word out_cap)
{
    TlsRecordV.key.keys = keys;
    TlsRecordV.content_type = content_type;
    TlsRecordV.sealed.pt = pt;
    TlsRecordV.sealed.pt_len = pt_len;
    TlsRecordV.out_args.out = out;
    TlsRecordV.out_args.out_cap = out_cap;
    TlsRecord.protect(work);
    return TlsRecordV.n;
}

// Open one received record under keys into out; false on an AEAD failure.
static embed_bool record_open(const embed_u8 *work, TlsRecordKeys *keys, const embed_u8 *rec, embed_word rec_len,
                              embed_u8 *out, embed_word out_cap, TlsCiphertext *info)
{
    TlsRecordV.key.keys = keys;
    TlsRecordV.sealed.rec = rec;
    TlsRecordV.sealed.rec_len = rec_len;
    TlsRecordV.sealed.info = info;
    TlsRecordV.out_args.out = out;
    TlsRecordV.out_args.out_cap = out_cap;
    TlsRecord.unprotect(work);
    return TlsRecordV.ok;
}

// The Finished verify_data over base_secret and the transcript hash at off, into terms[TLS_TERM_MAC].
static void finished_mac(const embed_u8 *work, const embed_u8 *base_secret, embed_word off)
{
    Tls13KsV.bind.ks = &TlsConnectionV.conn->ks;
    Tls13KsV.finished_args.base_secret = base_secret;
    Tls13KsV.finished_args.transcript_hash = TlsConnectionV.conn->terms + off;
    Tls13KsV.finished_args.out = TlsConnectionV.conn->terms + TLS_TERM_MAC;
    Tls13Ks.finished_mac(work);
}

// Fold the message in TX into the transcript, and seal it under the handshake write keys. Bytes written to out, or 0.
static embed_word emit_encrypted(const embed_u8 *work, embed_word msg_len, embed_u8 *out, embed_word out_cap)
{
    if (msg_len == 0)
    {
        return 0;
    }
    transcript_add(TlsConnectionV.conn->tx, msg_len);
    return record_seal(work, &TlsConnectionV.conn->hs_tx, PROTOCORE_TLS_CT_HANDSHAKE, TlsConnectionV.conn->tx, msg_len,
                       out, out_cap);
}

// Bind the schedule of this connection and run its early step (RFC 8446 sec 7.1). The suite that the
// config states fixes the hash (sec 4.4.1, 7.1).
static void early_bind(const embed_u8 *work)
{
    TlsConn *const conn = TlsConnectionV.conn;
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &conn->ks;
    Tls13KsV.bind.s = conn->ks_work;
    Tls13KsV.bind.is384 = protocore_tls_cipher_is384(conn->cfg->cipher);
    Tls13Ks.early(work);
}

#if PROTOCORE_ENABLE_TLS_RESUMPTION
// One Derive-Secret of Hash.length bytes under the schedule of this connection (RFC 8446 sec 7.1). A
// EMBED_NULL p_context_length takes a context of Hash.length bytes.
static void secret_derive(const embed_u8 *work, const embed_u8 *secret, const char *label, const embed_u8 *context,
                          const embed_word *p_context_length, embed_u8 *out)
{
    TlsConn *const conn = TlsConnectionV.conn;
    Tls13KsV.bind.kdf = conn->ks.kdf;
    Tls13KsV.bind.ks = &conn->ks;
    Tls13KsV.bind.s = conn->ks.s;
    Tls13KsV.bind.is384 = conn->ks.is384;
    Tls13KsV.derive_args.work = conn->ks.s + TLS13_KS_WORK;
    Tls13KsV.derive_args.secret = secret;
    Tls13KsV.derive_args.label = label;
    Tls13KsV.derive_args.transcript_hash = context;
    Tls13KsV.derive_args.p_context_length = p_context_length;
    Tls13KsV.derive_args.out = out;
    Tls13Ks.derive_secret(work);
}

// The early secret from a PSK, then binder_key = Derive-Secret(early, "res binder", "") (RFC 8446 sec
// 4.2.11.2, 7.1).
static void binder_key_derive(const embed_u8 *work, const embed_u8 *psk)
{
    TlsConn *const conn = TlsConnectionV.conn;
    Tls13KsV.psk = psk;
    early_bind(work);
    secret_derive(work, conn->ks.s + TLS13_KS_EARLY, "res binder", conn->ks.s + TLS13_KS_EMPTY_HASH, EMBED_NULL,
                  conn->terms + TLS_TERM_BINDER_KEY);
}

// resumption_master_secret = Derive-Secret(master, "res master", CH..client Finished) (RFC 8446 sec
// 7.1). The transcript ends at the client Finished when this step runs.
static void resumption_master_derive(const embed_u8 *work)
{
    TlsConn *const conn = TlsConnectionV.conn;
    transcript_peek(TLS_TERM_HASH);
    secret_derive(work, conn->ks.s + TLS13_KS_MASTER, "res master", conn->terms + TLS_TERM_HASH, EMBED_NULL,
                  conn->terms + TLS_TERM_RESUMPTION_MASTER);
    conn->resumption_master_ready = EMBED_TRUE;
}

// The PSK of a ticket = HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce,
// Hash.length) (RFC 8446 sec 4.6.1).
static void ticket_psk_derive(const embed_u8 *work, const embed_u8 *nonce, embed_word nonce_length, embed_u8 *out)
{
    secret_derive(work, TlsConnectionV.conn->terms + TLS_TERM_RESUMPTION_MASTER, "resumption", nonce, &nonce_length,
                  out);
}

// A 32-bit field of a ticket, in network byte order.
static embed_u32 uint32_big_endian_read(const embed_u8 *at)
{
    // Each byte widens to 32 bits before the shift.
    return ((embed_u32)at[0] << 24u) | ((embed_u32)at[1] << 16u) | ((embed_u32)at[2] << 8u) | (embed_u32)at[3];
}

static void uint32_big_endian_write(embed_u8 *at, embed_u32 value)
{
    // Each shift leaves the byte that the cast keeps.
    at[0] = (embed_u8)(value >> 24u);
    at[1] = (embed_u8)(value >> 16u);
    at[2] = (embed_u8)(value >> 8u);
    at[3] = (embed_u8)value;
}
#endif

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// The key share of the server, and the secret that the key schedule takes (RFC 8446 sec 4.2.8, 7.1).
typedef struct
{
    const embed_u8 *share; ///< the key_exchange of the ServerHello
    embed_word share_len;  ///< its length
    embed_u8 *secret;      ///< the (EC)DHE input of the key schedule
    embed_word secret_len; ///< its length
    embed_u16 group;       ///< the NamedGroup of the share
} TlsServerShare;

#if PROTOCORE_ENABLE_PQC_KEX
// The server takes X25519MLKEM768 when the client offers that group. A hello with no share for it gets a
// HelloRetryRequest, and it never comes here.
static embed_bool server_hybrid_selected(const Tls13ClientHello *hello)
{
    return hello->offers_x25519mlkem768;
}
#endif

// The key share of this end, and the shared secret with the share of the client. The result is FALSE after a fail.
static embed_bool server_share_make(TlsServerShare *made)
{
    TlsConn *const conn = TlsConnectionV.conn;
    const embed_u8 *client_x25519 = conn->hello->client_x25519;
    made->share = conn->terms + TLS_TERM_SHARE;
    made->share_len = TLS_X25519_SHARE_LEN;
    made->secret = conn->terms + TLS_TERM_SECRET;
    made->secret_len = TLS_X25519_SHARE_LEN;
    made->group = TLS_GROUP_X25519;
    embed_u8 *x25519_share = conn->terms + TLS_TERM_SHARE;
    embed_u8 *x25519_secret = conn->terms + TLS_TERM_SECRET;
#if PROTOCORE_ENABLE_PQC_KEX
    if (server_hybrid_selected(conn->hello))
    {
        // TX is at offset 0 of the borrow. Thus the KEM region is at TLS_OFF_KEM from TX.
        embed_u8 *const kem = conn->tx + TLS_OFF_KEM;
        // draft-ietf-tls-ecdhe-mlkem sec 4.2: an encapsulation key that fails the check of FIPS 203 sec 7.2 is an
        // illegal_parameter.
        const embed_bool sealed = ml_kem.encaps(conn->sign_work, conn->cfg->draw, conn->hello->client_mlkem_ek,
                                                IDEMIP_ML_KEM_PUBLIC_LEN, kem + TLS_KEM_SHARE, kem + TLS_KEM_SECRET);
        mmgr_buf_zero(conn->sign_work, PROTOCORE_TLS_SIGN_BORROW);
        if (!sealed)
        {
            fail(TLS_ALERT_ILLEGAL_PARAMETER);
            return EMBED_FALSE;
        }
        client_x25519 = conn->hello->client_hybrid_x25519;
        made->share = kem + TLS_KEM_SHARE;
        made->share_len = TLS_KEM_SHARE_LEN;
        made->secret = kem + TLS_KEM_SECRET;
        made->secret_len = TLS_KEM_SECRET_LEN;
        made->group = TLS_GROUP_X25519MLKEM768;
        x25519_share = kem + TLS_KEM_SHARE + IDEMIP_ML_KEM_CIPHER_LEN;
        x25519_secret = kem + TLS_KEM_SECRET + IDEMIP_ML_KEM_SHARED_LEN;
    }
#endif
    x25519.public_key(conn->sign_work, conn->cfg->ephemeral_priv, x25519_share);
    const embed_bool agreed = x25519.shared(conn->sign_work, conn->cfg->ephemeral_priv, client_x25519, x25519_secret);
    // The region lives as long as the connection. Thus the terms of the private key go out here.
    mmgr_buf_zero(conn->sign_work, PROTOCORE_TLS_SIGN_BORROW);
    if (!agreed)
    {
        // RFC 8446 sec 7.4.2: the shared secret came out all-zero. Thus the client's key share was a
        // point of small order and the secret is a constant it chose. Abort (RFC 7748 sec 6.1).
        fail(TLS_ALERT_ILLEGAL_PARAMETER);
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// The whole server answer to a ClientHello: ServerHello in the clear, then the encrypted flight. Bytes written to out,
// or a negative failure that carries an alert, in ns->i32.
static void server_flight(const embed_u8 *work)
{
    TlsConn *const conn = TlsConnectionV.conn;
    embed_u8 *const out = TlsConnectionV.out_args.out;
    const embed_word out_cap = TlsConnectionV.out_args.out_cap;

    TlsServerShare made;
    if (!server_share_make(&made))
    {
        return;
    }

    embed_word offset = 0u;

    // ServerHello travels as TLSPlaintext: the keys it establishes do not protect it.
    Tls13MsgV.build_server_hello_args.out = conn->tx;
    Tls13MsgV.build_server_hello_args.cap = PROTOCORE_TLS_CONN_MSG_CAP;
    Tls13MsgV.build_server_hello_args.random = conn->cfg->random;
    Tls13MsgV.build_server_hello_args.session_id = conn->hello->session_id;
    Tls13MsgV.build_server_hello_args.session_id_len = conn->hello->session_id_len;
    Tls13MsgV.build_server_hello_args.share = made.share;
    Tls13MsgV.build_server_hello_args.share_len = made.share_len;
    Tls13MsgV.build_server_hello_args.group = made.group;
    Tls13MsgV.build_server_hello_args.suite = protocore_tls_cipher_code(conn->cfg->cipher);
    Tls13MsgV.build_server_hello_args.dtls = EMBED_FALSE;
    Tls13MsgV.build_server_hello_args.conn_id = EMBED_NULL;
    Tls13MsgV.build_server_hello_args.conn_id_len = 0u;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // sec 4.2.11: the server accepts the first identity, and only that one.
    Tls13MsgV.build_server_hello_args.psk_selected = conn->psk_resumed;
    Tls13MsgV.build_server_hello_args.psk_selected_identity = 0u;
    // sec 2.2: a handshake from a PSK authenticates with the PSK, and thus it sends no certificate.
    const embed_bool certificate_sent = !conn->psk_resumed;
#else
    const embed_bool certificate_sent = EMBED_TRUE;
#endif
    // TLS_SERVER_HELLO_MAX bounds the message, and TX holds that bound. Thus the build does not fail.
    Tls13Msg.build_server_hello(work);
    embed_word message_length = Tls13MsgV.n;
    transcript_add(conn->tx, message_length);
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.plain.fragment = conn->tx;
    TlsRecordV.plain.frag_len = message_length;
    TlsRecordV.out_args.out = out + offset;
    TlsRecordV.out_args.out_cap = out_cap - offset;
    TlsRecord.plaintext_build(work);
    embed_word record_length = TlsRecordV.n;
    if (record_length == 0u)
    {
        fail(TLS_ALERT_INTERNAL_ERROR);
        return;
    }
    offset += record_length;

    // The handshake traffic keys, from CH..SH, protect all data from here.
    transcript_peek(TLS_TERM_HASH);
    Tls13KsV.bind.ks = &conn->ks;
    Tls13KsV.step.ecdhe = made.secret;
    Tls13KsV.step.ecdhe_len = made.secret_len;
    Tls13KsV.step.ch_sh_hash = conn->terms + TLS_TERM_HASH;
    Tls13Ks.handshake(work);
    // The handshake secret holds the shared secret now. Thus the shared secret has no other use.
    mmgr_buf_zero(made.secret, made.secret_len);
    keys_derive(work, &conn->hs_tx, conn->ks.s + TLS13_KS_SERVER_HS);
    keys_derive(work, &conn->hs_rx, conn->ks.s + TLS13_KS_CLIENT_HS);
    conn->hs_keys_ready = EMBED_TRUE;

    // This end presents a configured certificate as itself. Without one, the credential of this end is the RFC 7250 raw
    // public key. The negotiated server_certificate_type tells which.
    const embed_bool rpk = (conn->cfg->cert_der == EMBED_NULL);
    Tls13MsgV.build_encrypted_extensions_empty_args.out = conn->tx;
    Tls13MsgV.build_encrypted_extensions_empty_args.cap = PROTOCORE_TLS_CONN_MSG_CAP;
    Tls13MsgV.build_encrypted_extensions_empty_args.rpk_server_cert = rpk && certificate_sent;
    Tls13MsgV.build_encrypted_extensions_empty_args.alpn = conn->alpn;
    Tls13Msg.build_encrypted_extensions_empty(work);
    message_length = Tls13MsgV.n;
    record_length = emit_encrypted(work, message_length, out + offset, out_cap - offset);
    if (record_length == 0u)
    {
        fail(TLS_ALERT_INTERNAL_ERROR);
        return;
    }
    offset += record_length;

    if (certificate_sent)
    {
        if (rpk)
        {
            message_length =
                Tls13Rpk.build_certificate(work, conn->tx, PROTOCORE_TLS_CONN_MSG_CAP, conn->cfg->ed25519_pub);
        }
        else
        {
            Tls13MsgV.build_certificate_args.out = conn->tx;
            Tls13MsgV.build_certificate_args.cap = PROTOCORE_TLS_CONN_MSG_CAP;
            Tls13MsgV.build_certificate_args.cert_der = conn->cfg->cert_der;
            Tls13MsgV.build_certificate_args.cert_len = conn->cfg->cert_len;
            Tls13Msg.build_certificate(work);
            message_length = Tls13MsgV.n;
        }
        record_length = emit_encrypted(work, message_length, out + offset, out_cap - offset);
        if (record_length == 0u)
        {
            fail(TLS_ALERT_INTERNAL_ERROR);
            return;
        }
        offset += record_length;

        // CertificateVerify signs the transcript through the Certificate message.
        transcript_peek(TLS_TERM_HASH);
        Tls13MsgV.build_cert_verify_args.sign_work = conn->sign_work;
        Tls13MsgV.build_cert_verify_args.out = conn->tx;
        Tls13MsgV.build_cert_verify_args.cap = PROTOCORE_TLS_CONN_MSG_CAP;
        Tls13MsgV.build_cert_verify_args.transcript_hash = conn->terms + TLS_TERM_HASH;
        Tls13MsgV.build_cert_verify_args.hash_len = conn->ks.len;
        Tls13MsgV.build_cert_verify_args.seed = conn->cfg->ed25519_seed;
        Tls13Msg.build_cert_verify(work);
        message_length = Tls13MsgV.n;
        record_length = emit_encrypted(work, message_length, out + offset, out_cap - offset);
        if (record_length == 0u)
        {
            fail(TLS_ALERT_INTERNAL_ERROR);
            return;
        }
        offset += record_length;
    }

    // Finished covers the transcript through CertificateVerify.
    transcript_peek(TLS_TERM_HASH);
    finished_mac(work, conn->ks.s + TLS13_KS_SERVER_HS, TLS_TERM_HASH);
    Tls13MsgV.build_finished_args.out = conn->tx;
    Tls13MsgV.build_finished_args.cap = PROTOCORE_TLS_CONN_MSG_CAP;
    Tls13MsgV.build_finished_args.verify_data = conn->terms + TLS_TERM_MAC;
    Tls13MsgV.build_finished_args.verify_len = conn->ks.len;
    Tls13Msg.build_finished(work);
    message_length = Tls13MsgV.n;
    record_length = emit_encrypted(work, message_length, out + offset, out_cap - offset);
    if (record_length == 0u)
    {
        fail(TLS_ALERT_INTERNAL_ERROR);
        return;
    }
    offset += record_length;

    // The application keys come from CH..server Finished. That is the transcript at this point.
    transcript_peek(TLS_TERM_HS_FIN);
    Tls13KsV.bind.ks = &conn->ks;
    Tls13KsV.step.ch_sfin_hash = conn->terms + TLS_TERM_HS_FIN;
    Tls13Ks.master(work);
    keys_derive(work, &conn->ap_tx, conn->ks.s + TLS13_KS_SERVER_AP);
    keys_derive(work, &conn->ap_rx, conn->ks.s + TLS13_KS_CLIENT_AP);
    conn->ap_keys_ready = EMBED_TRUE;

    conn->state = TLS_CONN_WAIT_FINISHED;
    // The flight fits out_cap, and the seam sizes out_cap far below 2147483647. Thus the int holds it.
    TlsConnectionV.i32 = (int)offset;
}

// The first configured protocol that also appears in the ProtocolNameList of the client, or EMBED_NULL. The list is
// name(1) then that many bytes, after a 2-byte total length (RFC 7301 sec 3.1). Server preference decides. Thus the
// walk goes through the configured order first. The parse of the hello gives no list, or a list with one whole name or
// more.
static const char *alpn_select(const TlsConnConfig *cfg, const embed_u8 *list, embed_word list_len)
{
    if (!cfg->alpn || !list)
    {
        return EMBED_NULL;
    }
    for (embed_u8 k = 0; k < cfg->alpn_count; k++)
    {
        const char *want = cfg->alpn[k];
        // A ProtocolName has 255 octets at most. Thus a longer name of this end matches none.
        const embed_word want_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = 256);
        embed_word i = 2;
        while (i < list_len)
        {
            const embed_word nl = list[i++];
            if (i + nl > list_len)
            {
                return EMBED_NULL; // malformed list: nothing selectable
            }
            if (nl == want_len && protocore_octets_eq(list + i, want, nl))
            {
                return want;
            }
            i += nl;
        }
    }
    return EMBED_NULL;
}

// RFC 8446 sec 4.1.4: the parameters are acceptable, but the ClientHello does not carry enough to continue. Thus the
// answer is a HelloRetryRequest that names the group of the share that this end wants. Sec 4.4.1: ClientHello1 leaves
// the transcript as a synthetic message_hash. Thus the live hash starts again over that substitute. Then this end folds
// in the HelloRetryRequest. @p group is the group of the share that this end wants.
static void server_hello_retry(const embed_u8 *work, const embed_u8 *msg, embed_word len, embed_u16 group)
{
    TlsConn *c = TlsConnectionV.conn;

    transcript_add(msg, len);
    transcript_peek(TLS_TERM_HASH);
    transcript_start();
    Tls13MsgV.build_message_hash_args.out = c->tx;
    Tls13MsgV.build_message_hash_args.cap = PROTOCORE_TLS_CONN_MSG_CAP;
    Tls13MsgV.build_message_hash_args.ch1_hash = c->terms + TLS_TERM_HASH;
    // TX holds the message_hash and the HelloRetryRequest. Thus neither build fails (see TLS_SERVER_HELLO_MAX).
    Tls13Msg.build_message_hash(work);
    embed_word n = Tls13MsgV.n;
    transcript_add(c->tx, n);

    // No cookie: the stream side has a connection to bind the retry to. Thus there is nothing to
    // carry the return-routability check a datagram transport needs.
    Tls13MsgV.build_hello_retry_request_args.out = c->tx;
    Tls13MsgV.build_hello_retry_request_args.cap = PROTOCORE_TLS_CONN_MSG_CAP;
    Tls13MsgV.build_hello_retry_request_args.session_id = c->hello->session_id;
    Tls13MsgV.build_hello_retry_request_args.session_id_len = c->hello->session_id_len;
    Tls13MsgV.build_hello_retry_request_args.selected_group = group;
    Tls13MsgV.build_hello_retry_request_args.suite = protocore_tls_cipher_code(c->cfg->cipher);
    Tls13MsgV.build_hello_retry_request_args.cookie = EMBED_NULL;
    Tls13MsgV.build_hello_retry_request_args.cookie_len = 0;
    Tls13MsgV.build_hello_retry_request_args.dtls = EMBED_FALSE;
    Tls13Msg.build_hello_retry_request(work);
    n = Tls13MsgV.n;
    transcript_add(c->tx, n);

    // A HelloRetryRequest travels as TLSPlaintext, like the ServerHello it shares its format with.
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.plain.fragment = c->tx;
    TlsRecordV.plain.frag_len = n;
    TlsRecordV.out_args.out = TlsConnectionV.out_args.out;
    TlsRecordV.out_args.out_cap = TlsConnectionV.out_args.out_cap;
    TlsRecord.plaintext_build(work);
    if (TlsRecordV.n == 0)
    {
        fail(TLS_ALERT_INTERNAL_ERROR);
        return;
    }
    c->hrr_sent = EMBED_TRUE;
    TlsConnectionV.i32 = (int)TlsRecordV.n;
}

#if PROTOCORE_ENABLE_TLS_RESUMPTION
// Open a ticket of this server into TX, under the current key or under the key before it. The PSK of
// the ticket then stands at TX + TLS_TICKET_PLAIN_HEAD. TX holds no message here, because the driver
// reads a ClientHello where it lies in RX. A ticket that does not open, that another suite issued, or
// whose lifetime ended gives no PSK, and TX then keeps no plaintext (RFC 8446 sec 4.2.11).
static embed_bool ticket_open(const embed_u8 *ticket, embed_word ticket_length)
{
    TlsConn *const conn = TlsConnectionV.conn;
    const TlsConnConfig *const cfg = conn->cfg;
    if (ticket_length < TLS_TICKET_SEALED_MIN || ticket_length > TLS_TICKET_SEALED_MAX)
    {
        return EMBED_FALSE;
    }
    const embed_word plain_length = ticket_length - IDEMIP_AEAD_NONCE_LEN - IDEMIP_AEAD_TAG_LEN;
    embed_u8 *const ticket_keys[2] = {cfg->ticket_key, cfg->ticket_key_previous};
    embed_bool opened = EMBED_FALSE;
    for (embed_word key_index = 0u; key_index < 2u; key_index++)
    {
        if (opened || ticket_keys[key_index] == EMBED_NULL)
        {
            continue;
        }
        opened = aes_gcm.open(ticket_keys[key_index],
                              &(AeadRecord){.nonce = ticket,
                                            .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                            .aad = EMBED_NULL,
                                            .aad_len = 0u,
                                            .in = ticket + IDEMIP_AEAD_NONCE_LEN,
                                            .len = plain_length,
                                            .out = conn->tx},
                              ticket + IDEMIP_AEAD_NONCE_LEN + plain_length);
    }
    if (!opened)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *const plain = conn->tx;
    const embed_u16 suite_code = protocore_tls_cipher_code(cfg->cipher);
    // The age is modulo 2^32. A clock that went back wraps the difference past the lifetime, and the
    // server then refuses the ticket.
    const embed_u32 age_seconds = cfg->now_seconds - uint32_big_endian_read(plain + TLS_TICKET_AT_ISSUED);
    // Explicit cast: the two octets make a value of 16 bits.
    const embed_u16 ticket_suite = (embed_u16)((plain[TLS_TICKET_AT_SUITE] << 8) | plain[TLS_TICKET_AT_SUITE + 1u]);
    const embed_bool usable = ticket_suite == suite_code && plain[TLS_TICKET_AT_PSK_LENGTH] == conn->ks.len &&
                              plain_length == TLS_TICKET_PLAIN_HEAD + conn->ks.len &&
                              age_seconds <= PROTOCORE_TLS_TICKET_LIFETIME_S;
    if (!usable)
    {
        mmgr_buf_zero(conn->tx, plain_length);
    }
    return usable;
}

// Fold the ClientHello into the transcript, and accept its PSK when its binder verifies (RFC 8446 sec
// 4.2.11). The server takes psk_dhe_ke only. Thus the hello must list that mode. A ticket that does not
// open leaves a full handshake. A binder that does not verify ends the handshake with decrypt_error
// (sec 6.2). The result is FALSE when the connection failed.
static embed_bool server_psk_accept(const embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    TlsConn *const conn = TlsConnectionV.conn;
    const Tls13ClientHello *const hello = conn->hello;
    conn->psk_resumed = EMBED_FALSE;
    if (hello->psk_identity == EMBED_NULL || !hello->offers_psk_dhe_ke ||
        !ticket_open(hello->psk_identity, hello->psk_identity_length))
    {
        transcript_add(msg, len);
        return EMBED_TRUE;
    }
    binder_key_derive(work, conn->tx + TLS_TICKET_PLAIN_HEAD);
    mmgr_buf_zero(conn->tx, TLS_TICKET_PLAIN_HEAD + conn->ks.len);
    // sec 4.2.11.2: the binder covers the hello up to its binders list, after any earlier messages.
    transcript_add(msg, hello->psk_binders_offset);
    transcript_peek(TLS_TERM_HASH);
    transcript_add(msg + hello->psk_binders_offset, len - hello->psk_binders_offset);
    finished_mac(work, conn->terms + TLS_TERM_BINDER_KEY, TLS_TERM_HASH);
    const embed_bool binder_verified = hello->psk_binder_length == conn->ks.len &&
                                       span.eq(conn->terms + TLS_TERM_MAC, hello->psk_binder, conn->ks.len);
    mmgr_buf_zero(conn->terms + TLS_TERM_BINDER_KEY, TLS13_SECRET_MAX);
    if (!binder_verified)
    {
        fail(TLS_ALERT_DECRYPT_ERROR);
        return EMBED_FALSE;
    }
    conn->psk_resumed = EMBED_TRUE;
    return EMBED_TRUE;
}
#endif

// The client takes the credential of this end (RFC 7250 sec 4.2). A client with no server_certificate_type takes a
// certificate chain. A client with one takes only the types of its list.
static embed_bool server_credential_taken(const TlsConnConfig *cfg, const Tls13ClientHello *hello)
{
    if (cfg->cert_der == EMBED_NULL)
    {
        return hello->offers_rpk_server_cert;
    }
    return (embed_bool)(!hello->has_server_cert_type || hello->offers_x509_server_cert);
}

// A ClientHello arrived whole. Check it against the profile and answer it.
static void server_on_client_hello(const embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    TlsConn *const conn = TlsConnectionV.conn;
    Tls13MsgV.parse_client_hello_args.msg = msg;
    Tls13MsgV.parse_client_hello_args.len = len;
    Tls13MsgV.parse_client_hello_args.out = conn->hello;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(work);
    if (!Tls13MsgV.ok)
    {
        fail(Tls13MsgV.alert);
        return;
    }
    // One profile: TLS 1.3, X25519, Ed25519, and the configured suite of this listener. Sec 4.1.1: no overlap in the
    // parameters themselves is a handshake_failure. Sec 4.1.3 makes the selection one of the suites that the client
    // listed. Thus this end refuses a client that did not offer it, and does not answer with it.
    const embed_bool offered = protocore_tls_cipher_is384(conn->cfg->cipher) ? conn->hello->offers_aes256gcm_sha384
                                                                             : conn->hello->offers_aes128gcm_sha256;
    // The group this end wants, and whether the client sent a share for it. X25519 is the group of each build.
    embed_bool group_offered = conn->hello->offers_x25519;
    embed_u16 group_wanted = TLS_GROUP_X25519;
    embed_bool share_present = conn->hello->has_key_share;
#if PROTOCORE_ENABLE_PQC_KEX
    // draft-ietf-tls-ecdhe-mlkem: this end prefers X25519MLKEM768 to X25519. A client that offers the hybrid gets it.
    // A client that offers it with no share for it gets a HelloRetryRequest for it.
    if (conn->hello->offers_x25519mlkem768)
    {
        group_offered = EMBED_TRUE;
        group_wanted = TLS_GROUP_X25519MLKEM768;
        share_present = conn->hello->has_hybrid_share;
    }
#endif
    // Sec 4.2.1 and appendix D.2: a client with no TLS 1.3 gets a protocol_version alert.
    if (!conn->hello->offers_tls13)
    {
        fail(TLS_ALERT_PROTOCOL_VERSION);
        return;
    }
    // RFC 9001 sec 8.2: the parameters of QUIC have no place in a connection over TCP
    if (conn->hello->quic_tp != EMBED_NULL)
    {
        fail(TLS_ALERT_UNSUPPORTED_EXTENSION);
        return;
    }
    if (!group_offered || !conn->hello->offers_ed25519 || !offered)
    {
        fail(TLS_ALERT_HANDSHAKE_FAILURE);
        return;
    }
    // Sec 4.1.1: the group is acceptable and the share is absent. That is the HelloRetryRequest case, and not a
    // failure. Sec 4.1.4: a second one on the same connection never occurs.
    if (!share_present)
    {
        if (conn->hrr_sent)
        {
            fail(TLS_ALERT_UNEXPECTED_MESSAGE);
            return;
        }
        server_hello_retry(work, msg, len, group_wanted);
        return;
    }
    // ALPN (RFC 7301 sec 3.2): take the first configured protocol that the client also offers. If the client offered
    // the extension and shares no protocol with this end, the handshake ends here.
    conn->alpn = alpn_select(conn->cfg, conn->hello->alpn_list, conn->hello->alpn_list_len);
    if (conn->hello->alpn_list && conn->cfg->alpn && !conn->alpn)
    {
        fail(TLS_ALERT_NO_APPLICATION_PROTOCOL);
        return;
    }
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    if (!server_psk_accept(work, msg, len))
    {
        return;
    }
    // Sec 2.2: a handshake from a PSK sends no certificate, and thus it needs no type.
    const embed_bool credential_sent = (embed_bool)!conn->psk_resumed;
#else
    transcript_add(msg, len);
    const embed_bool credential_sent = EMBED_TRUE;
#endif
    if (credential_sent && !server_credential_taken(conn->cfg, conn->hello))
    {
        fail(TLS_ALERT_UNSUPPORTED_CERTIFICATE);
        return;
    }
    server_flight(EMBED_NULL);
}

#if PROTOCORE_ENABLE_TLS_RESUMPTION
// The one NewSessionTicket of this connection, after the client Finished and under the application
// write keys (RFC 8446 sec 4.6.1). It does not join the transcript. The client Finished opened out of
// RX into TX, and the transcript holds it now. Thus RX takes the sealed ticket and TX takes the
// message. The result is the bytes written to out, or 0 when the ticket did not build.
static embed_word server_ticket_issue(const embed_u8 *work)
{
    TlsConn *const conn = TlsConnectionV.conn;
    const TlsConnConfig *const cfg = conn->cfg;
    resumption_master_derive(work);
    embed_u8 *const sealed = conn->rx;
    embed_u8 *const plain = sealed + IDEMIP_AEAD_NONCE_LEN;
    const embed_word plain_length = TLS_TICKET_PLAIN_HEAD + conn->ks.len;
    const embed_u16 suite_code = protocore_tls_cipher_code(cfg->cipher);
    const embed_u32 age_add = uint32_big_endian_read(cfg->ticket_random + IDEMIP_AEAD_NONCE_LEN);
    // Each cast keeps one byte of the 16-bit suite code, and the Hash.length is 32 or 48.
    plain[TLS_TICKET_AT_SUITE] = (embed_u8)(suite_code >> 8u);
    plain[TLS_TICKET_AT_SUITE + 1u] = (embed_u8)(suite_code & 0xFFu);
    uint32_big_endian_write(plain + TLS_TICKET_AT_ISSUED, cfg->now_seconds);
    uint32_big_endian_write(plain + TLS_TICKET_AT_AGE_ADD, age_add);
    plain[TLS_TICKET_AT_PSK_LENGTH] = (embed_u8)conn->ks.len;
    ticket_psk_derive(work, s_ticket_nonce, EMBED_SIZEOF(s_ticket_nonce), plain + TLS_TICKET_PLAIN_HEAD);
    mmgr_buf_zero(conn->terms + TLS_TERM_RESUMPTION_MASTER, TLS13_SECRET_MAX);
    conn->resumption_master_ready = EMBED_FALSE;
    // The seal writes the ciphertext over the plaintext. Thus the PSK does not stay in RX.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sealed, .src = cfg->ticket_random, .bytes = IDEMIP_AEAD_NONCE_LEN);
    if (!aes_gcm.seal(cfg->ticket_key,
                      &(AeadRecord){.nonce = sealed,
                                    .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                    .aad = EMBED_NULL,
                                    .aad_len = 0u,
                                    .in = plain,
                                    .len = plain_length,
                                    .out = plain},
                      plain + plain_length))
    {
        mmgr_buf_zero(plain, plain_length);
        return 0u;
    }
    Tls13MsgV.build_new_session_ticket_args.out = conn->tx;
    Tls13MsgV.build_new_session_ticket_args.cap = PROTOCORE_TLS_CONN_MSG_CAP;
    Tls13MsgV.build_new_session_ticket_args.lifetime_seconds = PROTOCORE_TLS_TICKET_LIFETIME_S;
    Tls13MsgV.build_new_session_ticket_args.age_add = age_add;
    Tls13MsgV.build_new_session_ticket_args.nonce = s_ticket_nonce;
    Tls13MsgV.build_new_session_ticket_args.nonce_length = EMBED_SIZEOF(s_ticket_nonce);
    Tls13MsgV.build_new_session_ticket_args.ticket = sealed;
    Tls13MsgV.build_new_session_ticket_args.ticket_length = IDEMIP_AEAD_NONCE_LEN + plain_length + IDEMIP_AEAD_TAG_LEN;
    Tls13Msg.build_new_session_ticket(work);
    return record_seal(work, &conn->ap_tx, PROTOCORE_TLS_CT_HANDSHAKE, conn->tx, Tls13MsgV.n,
                       TlsConnectionV.out_args.out, TlsConnectionV.out_args.out_cap);
}
#endif

// The client Finished closes the handshake: its MAC covers the transcript through server Finished.
static void server_on_finished(const embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    TlsConn *const conn = TlsConnectionV.conn;
    // Sec 4.4.4: verify_data is Hash.length octets. Thus the suite sets its width, and it is not a constant. The
    // caller gives one whole message, and the length in its header is its length.
    if (msg[0] != TLS_HS_FINISHED || hs_body_len(msg) != conn->ks.len)
    {
        fail(TLS_ALERT_DECODE_ERROR);
        return;
    }
    finished_mac(work, conn->ks.s + TLS13_KS_CLIENT_HS, TLS_TERM_HS_FIN);
    if (!span.eq(conn->terms + TLS_TERM_MAC, msg + TLS_HS_HDR_LEN, conn->ks.len))
    {
        fail(TLS_ALERT_DECRYPT_ERROR);
        return;
    }
    transcript_add(msg, len);
    conn->state = TLS_CONN_DONE;
    TlsConnectionV.i32 = 0;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // A ticket that does not build leaves the connection without one. The handshake is still complete.
    if (conn->cfg->ticket_key != EMBED_NULL && conn->cfg->ticket_random != EMBED_NULL)
    {
        const embed_word record_length = server_ticket_issue(work);
        // The record fits out_cap, and the seam sizes out_cap far below 2147483647. Thus the int holds it.
        TlsConnectionV.i32 = (int)record_length;
    }
#endif
}

// ---------------------------------------------------------------------------
// The Ns
// ---------------------------------------------------------------------------

// The persistent storage of the connection, split by offset. One borrow from the cellblock of the connections on first
// use, which stays for the life of the connection. Thus a second init of a connection uses again the bytes that it
// already has.
static embed_bool slot_storage(const embed_u8 *work)
{
    (void)work;
    TlsConn *c = TlsConnectionV.conn;
    if (c->tx != EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    mmgr_span b = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (embed_u8 *)protocore_secure_persist_from(&tls_conn_site.tls_conn_cells, PROTOCORE_TLS_CONN_BORROW),
        .cap = PROTOCORE_TLS_CONN_BORROW);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = b))
    {
        return EMBED_FALSE;
    }
    c->tx = b.buf + TLS_OFF_TX;
    c->rx = b.buf + TLS_OFF_RX;
    c->terms = b.buf + TLS_OFF_TERMS;
    c->hash_work = b.buf + TLS_OFF_HASH;
    c->sign_work = b.buf + TLS_OFF_SIGN;
    c->ks_work = b.buf + TLS_OFF_KS;
    c->hello = (Tls13ClientHello *)(void *)(b.buf + TLS_OFF_HELLO); // the offset keeps the alignment of the cell
    return EMBED_TRUE;
}

void protocore_tls_connection_release(const embed_u8 *work)
{
    (void)work;
    TlsConn *const conn = TlsConnectionV.conn;
    // The release of a secure cellblock wipes the bytes before it gives them back. A connection that has no borrow
    // gives a EMBED_NULL, and the release changes nothing.
    tls_conn_site.tls_conn_cells.buf_release(conn->tx, protocore_secure_owner());
    conn->tx = EMBED_NULL;
    conn->rx = EMBED_NULL;
    conn->terms = EMBED_NULL;
    conn->hash_work = EMBED_NULL;
    conn->sign_work = EMBED_NULL;
    conn->ks_work = EMBED_NULL;
    conn->hello = EMBED_NULL;
    conn->transcript = EMBED_NULL;
    mmgr_buf_zero(&conn->ks, EMBED_SIZEOF(conn->ks));
    conn->state = TLS_CONN_START;
    conn->hs_keys_ready = EMBED_FALSE;
    conn->ap_keys_ready = EMBED_FALSE;
}

void protocore_tls_connection_init(const embed_u8 *work)
{
    TlsConn *const conn = TlsConnectionV.conn;
#if !PROTOCORE_ENABLE_TLS_CLIENT
    // A build without the client role refuses a client before it takes the borrow.
    if (TlsConnectionV.init_args.role == TLS_ROLE_CLIENT)
    {
        TlsConnectionV.ok = EMBED_FALSE;
        return;
    }
#endif
    if (!slot_storage(work))
    {
        TlsConnectionV.ok = EMBED_FALSE;
        return;
    }
    // The bytes carry the previous tenant's key material. The pointers to them stay, or the next
    // init would ask the persistent end for a second borrow it never gives back.
    mmgr_buf_zero(conn->tx, PROTOCORE_TLS_CONN_BORROW);
    mmgr_buf_zero(&conn->ks, EMBED_SIZEOF(conn->ks));
    mmgr_buf_zero(&conn->hs_tx, EMBED_SIZEOF(conn->hs_tx));
    mmgr_buf_zero(&conn->hs_rx, EMBED_SIZEOF(conn->hs_rx));
    mmgr_buf_zero(&conn->ap_tx, EMBED_SIZEOF(conn->ap_tx));
    mmgr_buf_zero(&conn->ap_rx, EMBED_SIZEOF(conn->ap_rx));
    // Each flag of the previous tenant goes back to its start. A HelloRetryRequest of an earlier
    // connection in this TlsConn does not refuse the one that the next connection needs.
    conn->hrr_sent = EMBED_FALSE;
    conn->hs_keys_ready = EMBED_FALSE;
    conn->ap_keys_ready = EMBED_FALSE;
    conn->key_update_due = EMBED_FALSE;
    conn->peer_verified = EMBED_FALSE;
    conn->flight_last = 0u;
    conn->rx_held = 0u;
    conn->rx_got = 0u;
    conn->app_at = 0u;
    conn->read_closed = EMBED_FALSE;
    conn->app_left = 0u;
    conn->alpn = EMBED_NULL;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    conn->psk_offered = EMBED_FALSE;
    conn->psk_resumed = EMBED_FALSE;
    conn->resumption_master_ready = EMBED_FALSE;
#endif
    conn->alert = 0u;
    conn->cfg = TlsConnectionV.init_args.cfg;
    conn->role = TlsConnectionV.init_args.role;
    conn->state = TLS_CONN_START;
    conn->transcript = conn->hash_work;

    // The suite the caller stated fixes the schedule's hash, and with it the Transcript-Hash the
    // messages fold into (RFC 8446 sec 4.4.1, 7.1). Bound before the transcript starts, because the
    // first message hashed has to go into the right one.
    early_bind(work);
    transcript_start();
    TlsConnectionV.ok = Tls13KsV.ok;
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------
#if PROTOCORE_ENABLE_TLS_CLIENT

// The ServerHello answers the offer: it fixes the group. Thus the ECDHE secret and the handshake
// traffic keys both fall out here. This end writes with the client secret and reads with the
// server's - the mirror of what server_flight derives.
#if PROTOCORE_ENABLE_TLS_RESUMPTION
// sec 4.2.11: a server that selects a PSK selects one that this end offered. A server that selects
// none gives a full handshake, and the early secret goes back to the one with no PSK (sec 7.1). The
// result is FALSE when the connection failed.
static embed_bool client_psk_settle(const embed_u8 *work, const Tls13ServerHello *server_hello)
{
    TlsConn *const conn = TlsConnectionV.conn;
    if (server_hello->has_psk)
    {
        if (!conn->psk_offered || server_hello->psk_selected_identity != 0u)
        {
            fail(TLS_ALERT_ILLEGAL_PARAMETER);
            return EMBED_FALSE;
        }
        conn->psk_resumed = EMBED_TRUE;
        return EMBED_TRUE;
    }
    if (conn->psk_offered)
    {
        early_bind(work);
    }
    return EMBED_TRUE;
}
#endif

static void client_on_server_hello(const embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    TlsConn *const conn = TlsConnectionV.conn;
    Tls13ServerHello server_hello;
    Tls13MsgV.parse_server_hello_args.msg = msg;
    Tls13MsgV.parse_server_hello_args.len = len;
    Tls13MsgV.parse_server_hello_args.out = &server_hello;
    Tls13MsgV.parse_server_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_server_hello(work);
    if (!Tls13MsgV.ok)
    {
        fail(Tls13MsgV.alert);
        return;
    }
    if (server_hello.is_hrr)
    {
        // A HelloRetryRequest asks for a group other than the one offered, and this arm offers the
        // only one it has (sec 4.1.4).
        fail(TLS_ALERT_HANDSHAKE_FAILURE);
        return;
    }
    // sec 4.1.3: the selected suite must be the one this end offered; anything else is a parameter
    // it never proposed.
    if (!server_hello.selected_tls13 || server_hello.cipher_suite != protocore_tls_cipher_code(conn->cfg->cipher) ||
        !server_hello.has_key_share || server_hello.group != TLS_GROUP_X25519 ||
        server_hello.share_len != TLS_X25519_SHARE_LEN)
    {
        fail(TLS_ALERT_ILLEGAL_PARAMETER);
        return;
    }
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    if (!client_psk_settle(work, &server_hello))
    {
        return;
    }
#endif

    const embed_bool agreed =
        x25519.shared(conn->sign_work, conn->cfg->ephemeral_priv, server_hello.share, conn->terms + TLS_TERM_SECRET);
    // The region lives as long as the connection. Thus the terms of the private key go out here.
    mmgr_buf_zero(conn->sign_work, PROTOCORE_TLS_SIGN_BORROW);
    if (!agreed)
    {
        // sec 7.4.2 / RFC 7748 sec 6.1: an all-zero secret means a small-order share.
        fail(TLS_ALERT_ILLEGAL_PARAMETER);
        return;
    }

    transcript_add(msg, len);
    transcript_peek(TLS_TERM_HASH);
    Tls13KsV.bind.ks = &conn->ks;
    Tls13KsV.step.ecdhe = conn->terms + TLS_TERM_SECRET;
    Tls13KsV.step.ecdhe_len = TLS_X25519_SHARE_LEN;
    Tls13KsV.step.ch_sh_hash = conn->terms + TLS_TERM_HASH;
    Tls13Ks.handshake(work);
    keys_derive(work, &conn->hs_tx, conn->ks.s + TLS13_KS_CLIENT_HS);
    keys_derive(work, &conn->hs_rx, conn->ks.s + TLS13_KS_SERVER_HS);
    conn->hs_keys_ready = EMBED_TRUE;

    conn->state = TLS_CONN_WAIT_FLIGHT;
    TlsConnectionV.i32 = 0;
}

// The one protocol that a client offers (RFC 7301 sec 3.1): the first of its configuration, or EMBED_NULL.
static const char *client_alpn(const TlsConnConfig *cfg)
{
    return (cfg->alpn != EMBED_NULL && cfg->alpn_count != 0u) ? cfg->alpn[0] : EMBED_NULL;
}

// Keep the peer's subjectPublicKey past the message it arrived in. c->tx is the borrow's base. Thus
// the region is far beyond the buffer the next handshake message overwrites.
static embed_bool peer_key_keep(protocore_x509_key_alg alg, const embed_u8 *key, embed_word key_len)
{
    embed_u8 *w = TlsConnectionV.conn->tx;
    if (key_len > TLS_PEERKEY_MAX)
    {
        return EMBED_FALSE;
    }
    w[TLS_OFF_PEERKEY] = (embed_u8)alg;
    w[TLS_OFF_PEERKEY + 1] = (embed_u8)(key_len >> 8);
    w[TLS_OFF_PEERKEY + 2] = (embed_u8)key_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = TLS_PEERKEY_P(w), .src = key, .bytes = key_len);
    return EMBED_TRUE;
}

#if PROTOCORE_ENABLE_X509
// The alert for a certificate that has no path to the anchor.
//
// RFC 8446 sec 4.4.2.2: "If the client cannot construct an acceptable chain using the provided certificates and decides
// to abort the handshake, then it MUST abort the handshake with an appropriate certificate-related alert (by default,
// "unsupported_certificate"; see Section 6.2 for more information)."
static embed_u8 path_alert(protocore_x509_status why)
{
    switch (why)
    {
    case PROTOCORE_X509_ERR_ISSUER_NAME:
        return TLS_ALERT_UNKNOWN_CA;
    case PROTOCORE_X509_ERR_NOT_YET_VALID:
    case PROTOCORE_X509_ERR_EXPIRED:
        return TLS_ALERT_CERTIFICATE_EXPIRED;
    case PROTOCORE_X509_ERR_BAD_SIGNATURE:
    case PROTOCORE_X509_ERR_SIG_MALFORMED:
        return TLS_ALERT_BAD_CERTIFICATE;
    default:
        return TLS_ALERT_UNSUPPORTED_CERTIFICATE;
    }
}
#endif

// The Certificate of the peer, by the credential that the configuration of this connection accepts. That is an X.509
// chain to cfg->ca_der (RFC 5280 sec 6.1) plus the RFC 9525 name match, or the RFC 7250 raw public key. In both cases
// this end keeps the key that it carries, because the CertificateVerify check uses it.
static void client_on_certificate(const embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    const TlsConn *c = TlsConnectionV.conn;
    const embed_u8 *entry = EMBED_NULL;
    embed_word entry_len = 0;
    Tls13MsgV.parse_certificate_args.msg = msg;
    Tls13MsgV.parse_certificate_args.len = len;
    Tls13MsgV.parse_certificate_args.cert = &entry;
    Tls13MsgV.parse_certificate_args.cert_len = &entry_len;
    Tls13Msg.parse_certificate(work);
    if (!Tls13MsgV.ok)
    {
        fail(TLS_ALERT_DECODE_ERROR);
        return;
    }

#if PROTOCORE_ENABLE_X509
    if (c->cfg->ca_der)
    {
        X509V.parse_args.der = entry;
        X509V.parse_args.len = entry_len;
        X509.parse(work);
        if (!X509V.ok)
        {
            fail(TLS_ALERT_DECODE_ERROR);
            return;
        }
        const X509Cert leaf = X509V.cert;

        X509V.parse_args.der = c->cfg->ca_der;
        X509V.parse_args.len = c->cfg->ca_len;
        X509.parse(work);
        if (!X509V.ok)
        {
            fail(TLS_ALERT_INTERNAL_ERROR); // The configured anchor does not parse.
            return;
        }
        const X509Cert anchor = X509V.cert;

        // sec 6.1: a path to the anchor, through the other certificates of the message.
        X509VerifyV.path_args = (X509PathArgs){.cert = &leaf,
                                               .anchor = &anchor,
                                               .list = Tls13MsgV.parse_certificate_args.rest,
                                               .list_len = Tls13MsgV.parse_certificate_args.rest_len,
                                               .now = c->cfg->now};
        X509Verify.path(protocore_x509_verify_span());
        if (!X509VerifyV.ok)
        {
            fail(path_alert(X509VerifyV.status));
            return;
        }
        // The CA gave the certificate to a server, and not to a client or a signer of code.
        X509VerifyV.link_args.cert = &leaf;
        X509Verify.tls_server(work);
        if (!X509VerifyV.ok)
        {
            fail(TLS_ALERT_UNSUPPORTED_CERTIFICATE);
            return;
        }
        // RFC 9525 sec 6: the certificate must speak for the name that this end asked for.
        //
        // RFC 9110 sec 4.3.4: "To establish a secured connection to dereference a URI, a client MUST verify that the
        // service's identity is an acceptable match for the URI's origin server."
        //
        // RFC 9110 sec 4.3.4: "if the host is a literal IP address (Section 4.3.5), the reference identity is an IP-ID,
        // otherwise the host is a name and the reference identity is a DNS-ID."
        if (c->cfg->hostname)
        {
            X509V.match_args.cert = &leaf;
            X509V.match_args.host = c->cfg->hostname;
            X509V.match_args.host_len = 0;
            X509V.match_args.address = c->cfg->address;
            X509V.match_args.address_len = c->cfg->address_len;
            X509.name_match(work);
            if (!X509V.ok)
            {
                fail(TLS_ALERT_CERTIFICATE_UNKNOWN);
                return;
            }
        }
        if (!peer_key_keep(leaf.key_alg, leaf.key.p, leaf.key.len))
        {
            fail(TLS_ALERT_UNSUPPORTED_CERTIFICATE);
            return;
        }
        transcript_add(msg, len);
        TlsConnectionV.i32 = 0;
        return;
    }
#else
    // This end refuses a configured anchor that this build cannot read, and does not ignore it. A fall through
    // authenticates the peer by its raw public key on a connection that asked for a chain.
    if (c->cfg->ca_der)
    {
        fail(TLS_ALERT_INTERNAL_ERROR);
        return;
    }
#endif

    // RFC 8446 sec 4.4.2: "If the RawPublicKey certificate type was negotiated, then the certificate_list MUST contain
    // no more than one CertificateEntry".
    if (Tls13MsgV.parse_certificate_args.rest_len != 0u)
    {
        fail(TLS_ALERT_ILLEGAL_PARAMETER);
        return;
    }
    const embed_u8 *pub = EMBED_NULL;
    embed_bool tls13_rpk_ok = Tls13Rpk.ed25519_from_spki(work, entry, entry_len, &pub);
    if (!tls13_rpk_ok)
    {
        fail(TLS_ALERT_DECODE_ERROR);
        return;
    }
    // Sec 4.4.2: the credential must be the one that the configuration of this connection accepts. A connection with no
    // configured key does not authenticate the peer, by its own choice (see TlsConnConfig).
    if (c->cfg->peer_pub && !span.eq(c->cfg->peer_pub, pub, IDEMIP_ED25519_KEY_LEN))
    {
        fail(TLS_ALERT_CERTIFICATE_UNKNOWN);
        return;
    }
    EMBED_STATIC_ASSERT(IDEMIP_ED25519_KEY_LEN <= TLS_PEERKEY_MAX,
                        "PROTOCORE_TLS_CONN_PEERKEY_CAP must hold a raw public key");
    (void)peer_key_keep(PROTOCORE_X509_KEY_ED25519, pub, IDEMIP_ED25519_KEY_LEN);
    transcript_add(msg, len);
    TlsConnectionV.i32 = 0;
}

// The scheme that a CertificateVerify names, as the algorithm of the verifier. This end refuses a value with no map.
// Sec 4.2.3 excludes the RSASSA-PKCS1-v1_5 code points from signed handshake messages. Each other value is a scheme
// that this build does not verify.
static protocore_x509_sig_alg sig_alg_of(embed_u16 scheme)
{
    switch (scheme)
    {
    case TLS_SIG_ED25519:
        return PROTOCORE_X509_SIG_ED25519;
    case TLS_SIG_ECDSA_SECP256R1_SHA256:
        return PROTOCORE_X509_SIG_ECDSA_SHA256;
    case TLS_SIG_RSA_PSS_RSAE_SHA256:
        return PROTOCORE_X509_SIG_RSA_PSS;
    default:
        return PROTOCORE_X509_SIG_UNKNOWN;
    }
}

// CertificateVerify signs the transcript through the Certificate. Thus this end takes the hash before this message
// joins it (sec 4.4.3).
static void client_on_cert_verify(const embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    TlsConn *const conn = TlsConnectionV.conn;
    embed_u16 scheme = 0u;
    const embed_u8 *signature = EMBED_NULL;
    embed_word signature_length = 0u;
    Tls13MsgV.parse_cert_verify_args.msg = msg;
    Tls13MsgV.parse_cert_verify_args.len = len;
    Tls13MsgV.parse_cert_verify_args.scheme = &scheme;
    Tls13MsgV.parse_cert_verify_args.sig = &signature;
    Tls13MsgV.parse_cert_verify_args.sig_len = &signature_length;
    Tls13Msg.parse_cert_verify(work);
    if (!Tls13MsgV.ok)
    {
        fail(TLS_ALERT_DECODE_ERROR);
        return;
    }
    const protocore_x509_sig_alg signature_algorithm = sig_alg_of(scheme);
    if (signature_algorithm == PROTOCORE_X509_SIG_UNKNOWN)
    {
        fail(TLS_ALERT_ILLEGAL_PARAMETER);
        return;
    }
    transcript_peek(TLS_TERM_HASH);
    // sec 4.4.3: 64 spaces, the 33-byte context string, a zero byte, then the transcript hash.
    embed_u8 content[64u + 33u + 1u + TLS13_SECRET_MAX];
    Tls13MsgV.cert_verify_content_args.out = content;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(content);
    Tls13MsgV.cert_verify_content_args.transcript_hash = conn->terms + TLS_TERM_HASH;
    Tls13MsgV.cert_verify_content_args.hash_len = conn->ks.len;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_TRUE;
    Tls13Msg.cert_verify_content(work);
    // The array above holds the content for each hash, thus the builder always gives a length.
    const embed_word content_length = Tls13MsgV.n;
    // The key the Certificate carried, as much of a certificate as a signature check reads.
    X509Cert signer;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &signer, .val = 0u, .bytes = EMBED_SIZEOF(signer));
    // peer_key_keep stores the algorithm as one byte. The cast widens that byte to the same value.
    signer.key_alg = (protocore_x509_key_alg)TLS_PEERKEY_ALG(conn->tx);
    signer.key.p = TLS_PEERKEY_P(conn->tx);
    signer.key.len = TLS_PEERKEY_LEN(conn->tx);

    X509VerifyV.message_args.signer = &signer;
    X509VerifyV.message_args.alg = signature_algorithm;
    X509VerifyV.message_args.msg = content;
    X509VerifyV.message_args.msg_len = content_length;
    X509VerifyV.message_args.sig = signature;
    X509VerifyV.message_args.sig_len = signature_length;
    X509Verify.message(protocore_x509_verify_span());
    if (!X509VerifyV.ok)
    {
        fail(TLS_ALERT_DECRYPT_ERROR);
        return;
    }
    transcript_add(msg, len);
    // sec 4.4.3: the server proved the key of its Certificate. The Finished of the server needs it.
    conn->peer_verified = EMBED_TRUE;
    TlsConnectionV.i32 = 0;
}

// The server Finished closes its flight. Its check fixes the transcript for the application keys. This end then answers
// with its own Finished under the handshake write keys.
static void client_on_server_finished(const embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    TlsConn *const conn = TlsConnectionV.conn;
    const embed_u8 *verify_data = EMBED_NULL;
    Tls13MsgV.parse_finished_args.msg = msg;
    Tls13MsgV.parse_finished_args.len = len;
    Tls13MsgV.parse_finished_args.vd = &verify_data;
    Tls13MsgV.parse_finished_args.verify_len = conn->ks.len;
    Tls13Msg.parse_finished(work);
    if (!Tls13MsgV.ok)
    {
        fail(TLS_ALERT_DECODE_ERROR);
        return;
    }
    transcript_peek(TLS_TERM_HASH);
    finished_mac(work, conn->ks.s + TLS13_KS_SERVER_HS, TLS_TERM_HASH);
    if (!span.eq(conn->terms + TLS_TERM_MAC, verify_data, conn->ks.len))
    {
        fail(TLS_ALERT_DECRYPT_ERROR);
        return;
    }
    transcript_add(msg, len);

    // The application keys come from CH..server Finished. That is the transcript at this point.
    transcript_peek(TLS_TERM_HS_FIN);
    Tls13KsV.bind.ks = &conn->ks;
    Tls13KsV.step.ch_sfin_hash = conn->terms + TLS_TERM_HS_FIN;
    Tls13Ks.master(work);
    keys_derive(work, &conn->ap_tx, conn->ks.s + TLS13_KS_CLIENT_AP);
    keys_derive(work, &conn->ap_rx, conn->ks.s + TLS13_KS_SERVER_AP);
    conn->ap_keys_ready = EMBED_TRUE;

    // This end's Finished covers the same transcript, under the client handshake secret.
    finished_mac(work, conn->ks.s + TLS13_KS_CLIENT_HS, TLS_TERM_HS_FIN);
    Tls13MsgV.build_finished_args.out = conn->tx;
    Tls13MsgV.build_finished_args.cap = PROTOCORE_TLS_CONN_MSG_CAP;
    Tls13MsgV.build_finished_args.verify_data = conn->terms + TLS_TERM_MAC;
    Tls13MsgV.build_finished_args.verify_len = conn->ks.len;
    Tls13Msg.build_finished(work);
    const embed_word message_length = Tls13MsgV.n;
    const embed_word record_length =
        emit_encrypted(work, message_length, TlsConnectionV.out_args.out, TlsConnectionV.out_args.out_cap);
    if (record_length == 0u)
    {
        fail(TLS_ALERT_INTERNAL_ERROR);
        return;
    }
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // The transcript now ends at this Finished, and a ticket of the server derives its PSK from it.
    if (conn->cfg->ticket_store != EMBED_NULL)
    {
        resumption_master_derive(work);
    }
#endif
    conn->state = TLS_CONN_DONE;
    // The record fits out_cap, and the caller sizes out_cap far below 2147483647. Thus the int holds it.
    TlsConnectionV.i32 = (int)record_length;
}

// EncryptedExtensions (sec 4.3.1). The client offers one protocol, and the server selects that one or none.
static void client_on_encrypted_extensions(const embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    TlsConn *const conn = TlsConnectionV.conn;
    Tls13EncryptedExtensions extensions;
    Tls13MsgV.parse_encrypted_extensions_args.msg = msg;
    Tls13MsgV.parse_encrypted_extensions_args.len = len;
    Tls13MsgV.parse_encrypted_extensions_args.out = &extensions;
    Tls13Msg.parse_encrypted_extensions(work);
    if (!Tls13MsgV.ok)
    {
        fail(Tls13MsgV.alert);
        return;
    }
    // A client with an anchor wants a certificate chain, and does not offer RawPublicKey.
    if (extensions.raw_public_key && conn->cfg->ca_der != EMBED_NULL)
    {
        fail(TLS_ALERT_UNSUPPORTED_EXTENSION);
        return;
    }
    if (extensions.alpn != EMBED_NULL)
    {
        const char *const offered = client_alpn(conn->cfg);
        if (offered == EMBED_NULL)
        {
            fail(TLS_ALERT_UNSUPPORTED_EXTENSION);
            return;
        }
        if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = offered, .cap = 255u) != extensions.alpn_len ||
            !protocore_octets_eq(extensions.alpn, offered, extensions.alpn_len))
        {
            fail(TLS_ALERT_ILLEGAL_PARAMETER);
            return;
        }
        conn->alpn = offered;
    }
    transcript_add(msg, len);
    TlsConnectionV.i32 = 0;
}

// The handshake type that comes behind @p last in the flight of the server, and 0 stands for the ServerHello. Sec 4 has
// one order: EncryptedExtensions, Certificate, CertificateVerify, Finished. A handshake from a PSK has no Certificate
// and no CertificateVerify (sec 2.2).
static embed_u8 flight_next(embed_u8 last, embed_bool certificate_expected)
{
    switch (last)
    {
    case 0u:
        return TLS_HS_ENCRYPTED_EXTENSIONS;
    case TLS_HS_ENCRYPTED_EXTENSIONS:
        return certificate_expected ? TLS_HS_CERTIFICATE : TLS_HS_FINISHED;
    case TLS_HS_CERTIFICATE:
        return TLS_HS_CERTIFICATE_VERIFY;
    default:
        return TLS_HS_FINISHED;
    }
}

// One message of the encrypted flight of the server. A message that does not verify ends the connection. Thus the
// Finished of a handshake with a certificate comes only behind a CertificateVerify that verified (sec 4.4.3).
static void client_on_flight(const embed_u8 *work, const embed_u8 *msg, embed_word len)
{
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    const embed_bool certificate_expected = !TlsConnectionV.conn->psk_resumed;
#else
    const embed_bool certificate_expected = EMBED_TRUE;
#endif
    if (msg[0] != flight_next(TlsConnectionV.conn->flight_last, certificate_expected))
    {
        fail(TLS_ALERT_UNEXPECTED_MESSAGE);
        return;
    }
    TlsConnectionV.conn->flight_last = msg[0];
    switch (msg[0])
    {
    case TLS_HS_ENCRYPTED_EXTENSIONS:
        client_on_encrypted_extensions(work, msg, len);
        return;
    case TLS_HS_CERTIFICATE:
        client_on_certificate(work, msg, len);
        return;
    case TLS_HS_CERTIFICATE_VERIFY:
        client_on_cert_verify(work, msg, len);
        return;
    default:
        client_on_server_finished(work, msg, len);
        return;
    }
}

#if PROTOCORE_ENABLE_TLS_RESUMPTION
// Offer TlsConnConfig::resume_ticket when its suite is the suite of this connection and its lifetime
// has not ended (RFC 8446 sec 4.2.11, 4.6.1). The obfuscated_ticket_age is the age in milliseconds plus
// the ticket_age_add, modulo 2^32 (sec 4.2.11.1).
static void client_ticket_offer(const embed_u8 *work)
{
    TlsConn *const conn = TlsConnectionV.conn;
    const TlsTicket *const ticket = conn->cfg->resume_ticket;
    conn->psk_offered = EMBED_FALSE;
    if (ticket == EMBED_NULL || ticket->ticket_length == 0u || ticket->cipher != conn->cfg->cipher)
    {
        return;
    }
    // A clock that went back wraps the difference past the lifetime, and the client then offers nothing.
    const embed_u32 age_seconds = conn->cfg->now_seconds - ticket->received_seconds;
    if (age_seconds > ticket->lifetime_seconds)
    {
        return;
    }
    conn->psk_offered = EMBED_TRUE;
    binder_key_derive(work, ticket->psk);
    // sec 4.2.11.1 adds the two modulo 2^32, and the embed_u32 arithmetic wraps the same way.
    const embed_u32 age_milliseconds = age_seconds * 1000u;
    Tls13MsgV.build_client_hello_args.psk_identity = ticket->ticket;
    Tls13MsgV.build_client_hello_args.psk_identity_length = ticket->ticket_length;
    Tls13MsgV.build_client_hello_args.psk_obfuscated_age = age_milliseconds + ticket->age_add;
    Tls13MsgV.build_client_hello_args.psk_binder_length = conn->ks.len;
}

// Fold the ClientHello in TX into the transcript. A hello that offers a PSK ends with binders<2>: one
// binder of a 1-byte length and Hash.length zero bytes. The binder is a Finished MAC over the
// transcript up to that list, under the binder key (RFC 8446 sec 4.2.11.2). The step writes the binder
// over the zero bytes, then folds the rest of the hello in.
static void client_hello_transcript_add(const embed_u8 *work, embed_word hello_length)
{
    TlsConn *const conn = TlsConnectionV.conn;
    if (!conn->psk_offered)
    {
        transcript_add(conn->tx, hello_length);
        return;
    }
    const embed_word binder_at = hello_length - conn->ks.len;
    // The 2-byte length of the binders list, then the 1-byte length of the one binder.
    const embed_word binders_at = binder_at - 3u;
    transcript_add(conn->tx, binders_at);
    transcript_peek(TLS_TERM_HASH);
    finished_mac(work, conn->terms + TLS_TERM_BINDER_KEY, TLS_TERM_HASH);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = conn->tx + binder_at, .src = conn->terms + TLS_TERM_MAC,
               .bytes = conn->ks.len);
    mmgr_buf_zero(conn->terms + TLS_TERM_BINDER_KEY, TLS13_SECRET_MAX);
    transcript_add(conn->tx + binders_at, hello_length - binders_at);
}
#endif

// The ClientHello opens the handshake: this end's key_share, the one suite and group it offers, and
// the SNI and first ALPN name its configuration names. It travels as TLSPlaintext.
void protocore_tls_connection_start(embed_u8 *work) // NOSONAR(c:S995): the TlsConnNs table fixes it
{
    TlsConn *const conn = TlsConnectionV.conn;
    TlsConnectionV.n = 0u;
    if (conn->role != TLS_ROLE_CLIENT || conn->state != TLS_CONN_START)
    {
        fail(TLS_ALERT_INTERNAL_ERROR);
        return;
    }

    x25519.public_key(conn->sign_work, conn->cfg->ephemeral_priv, conn->terms + TLS_TERM_SHARE);
    mmgr_buf_zero(conn->sign_work, PROTOCORE_TLS_SIGN_BORROW);

    Tls13MsgV.build_client_hello_args.out = conn->tx;
    Tls13MsgV.build_client_hello_args.cap = PROTOCORE_TLS_CONN_MSG_CAP;
    Tls13MsgV.build_client_hello_args.random = conn->cfg->random;
    Tls13MsgV.build_client_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.session_id_len = 0u;
    Tls13MsgV.build_client_hello_args.share = conn->terms + TLS_TERM_SHARE;
    Tls13MsgV.build_client_hello_args.share_len = TLS_X25519_SHARE_LEN;
    Tls13MsgV.build_client_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_client_hello_args.suite = protocore_tls_cipher_code(conn->cfg->cipher);
    // RFC 6066 sec 3: "Literal IPv4 and IPv6 addresses are not permitted in "HostName"." Thus an address goes with no
    // server_name.
    Tls13MsgV.build_client_hello_args.sni = conn->cfg->address != EMBED_NULL ? EMBED_NULL : conn->cfg->hostname;
    Tls13MsgV.build_client_hello_args.alpn = client_alpn(conn->cfg);
    Tls13MsgV.build_client_hello_args.cookie = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.cookie_len = 0u;
    // RFC 7250 sec 4.1: the client lists the types that it can take, and a client with no list takes a certificate
    // chain. An anchor takes a certificate chain only. Thus such a client sends no list.
    Tls13MsgV.build_client_hello_args.rpk_server_cert = (embed_bool)(conn->cfg->ca_der == EMBED_NULL);
    Tls13MsgV.build_client_hello_args.x509_server_cert = (embed_bool)(conn->cfg->ca_der != EMBED_NULL);
    Tls13MsgV.build_client_hello_args.dtls = EMBED_FALSE;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    client_ticket_offer(work);
#endif
    Tls13Msg.build_client_hello(work);
    const embed_word hello_length = Tls13MsgV.n;
    if (hello_length == 0u)
    {
        fail(TLS_ALERT_INTERNAL_ERROR);
        return;
    }
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    client_hello_transcript_add(work, hello_length);
#else
    transcript_add(conn->tx, hello_length);
#endif

    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.plain.fragment = conn->tx;
    TlsRecordV.plain.frag_len = hello_length;
    TlsRecordV.out_args.out = TlsConnectionV.out_args.out;
    TlsRecordV.out_args.out_cap = TlsConnectionV.out_args.out_cap;
    TlsRecord.plaintext_build(work);
    if (TlsRecordV.n == 0u)
    {
        fail(TLS_ALERT_INTERNAL_ERROR);
        return;
    }
    conn->state = TLS_CONN_WAIT_SH;
    TlsConnectionV.n = TlsRecordV.n;
}
#else
// A build without the client role writes no ClientHello.
void protocore_tls_connection_start(embed_u8 *work) // NOSONAR(c:S995): the TlsConnNs table fixes it
{
    (void)work;
    TlsConnectionV.n = 0u;
}
#endif // PROTOCORE_ENABLE_TLS_CLIENT

// One whole handshake message, header and body. Sec 4: a message out of its order is an unexpected_message.
static void message_take(const embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    const TlsConn *const c = TlsConnectionV.conn;
#if PROTOCORE_ENABLE_TLS_CLIENT
    if (c->role == TLS_ROLE_CLIENT)
    {
        if (c->state == TLS_CONN_WAIT_SH && msg[0] == TLS_HS_SERVER_HELLO)
        {
            client_on_server_hello(work, msg, len);
            return;
        }
        if (c->state == TLS_CONN_WAIT_FLIGHT)
        {
            client_on_flight(work, msg, len);
            return;
        }
        fail(TLS_ALERT_UNEXPECTED_MESSAGE);
        return;
    }
#endif
    if (c->state == TLS_CONN_START && msg[0] == TLS_HS_CLIENT_HELLO)
    {
        server_on_client_hello(work, msg, len);
        return;
    }
    if (c->state == TLS_CONN_WAIT_FINISHED)
    {
        server_on_finished(work, msg, len);
        return;
    }
    // sec 4: a handshake message received in an unexpected order is unexpected_message.
    fail(TLS_ALERT_UNEXPECTED_MESSAGE);
}

// The longest message that this end takes. RX holds it with the header of its last record.
#define TLS_MESSAGE_MAX (PROTOCORE_TLS_CONN_REC_CAP - PROTOCORE_TLS_PLAINTEXT_HDR_LEN)

// Take each whole message of the @p have octets at @p base. The result is the count of the octets of the last message
// that is not whole yet, which go to @p base. Sec 5.1: a record can hold several messages, and a message can span
// records. The @p room at @p base bounds a message.
//
// Sec 5.1: a message ahead of a change of keys ends its record. The two hellos and the Finished change the keys.
static embed_word messages_take(const embed_u8 *work, embed_u8 *base, embed_word have, embed_word room)
{
    const TlsConn *const conn = TlsConnectionV.conn;
    embed_word at = 0u;
    TlsConnectionV.i32 = 0;
    while (have - at >= TLS_HS_HDR_LEN)
    {
        const embed_u8 *const msg = base + at;
        const embed_word length = TLS_HS_HDR_LEN + hs_body_len(msg);
        if (length > room)
        {
            fail(TLS_ALERT_INTERNAL_ERROR);
            return 0u;
        }
        if (length > have - at)
        {
            break;
        }
        const embed_bool keys_change =
            (embed_bool)(msg[0] == TLS_HS_CLIENT_HELLO || msg[0] == TLS_HS_SERVER_HELLO || msg[0] == TLS_HS_FINISHED);
        if (keys_change && length != have - at)
        {
            fail(TLS_ALERT_UNEXPECTED_MESSAGE);
            return 0u;
        }
        message_take(work, msg, length);
        if (conn->state == TLS_CONN_FAILED)
        {
            return 0u;
        }
        at += length;
    }
    const embed_word held = have - at;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = base, .src = base + at, .bytes = held);
    return held;
}

// Sec 5: this end drops an unencrypted change_cipher_spec of the one octet 0x01, which middleboxes want to see. It can
// come behind the first ClientHello only, and sec 5.1 lets no record come between the records of one message.
static embed_bool change_cipher_spec_dropped(const TlsConn *conn, const TlsPlaintext *record)
{
    const embed_bool hello_seen = (embed_bool)(conn->state != TLS_CONN_START || conn->hrr_sent);
    return (embed_bool)(hello_seen && conn->rx_held == 0u && record->frag_len == 1u && record->fragment[0] == 0x01u);
}

// The worker put one record in RX, behind the octets that RX holds of a message. Ahead of the handshake keys, the
// messages are in the clear. Behind them, each record opens in its own place in RX. This end reads each message in RX,
// and it builds each answer in TX.
void protocore_tls_connection_process(const embed_u8 *work)
{
    TlsConn *const c = TlsConnectionV.conn;
    if (c->state == TLS_CONN_FAILED)
    {
        TlsConnectionV.i32 = -1;
        return;
    }
    embed_u8 *const rec = c->rx + c->rx_held;
    TlsPlaintext pt = {0};
    TlsRecordV.sealed.rec = rec;
    TlsRecordV.sealed.rec_len = TlsConnectionV.io.rx_len;
    TlsRecordV.plain.view = &pt;
    TlsRecord.plaintext_parse(work);
    if (TlsRecordV.n == 0u)
    {
        fail(TLS_ALERT_DECODE_ERROR);
        return;
    }
    if (pt.content_type == PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC && change_cipher_spec_dropped(c, &pt))
    {
        TlsConnectionV.i32 = 0;
        return;
    }
    // Sec 5.1 lets no handshake record be empty. Sec 6.2: early application data, and each other type of record, is an
    // unexpected_message.
    if (!c->hs_keys_ready)
    {
        if (pt.content_type == PROTOCORE_TLS_CT_ALERT)
        {
            TlsConnectionV.i32 = 0;
            (void)alert_take(pt.fragment, pt.frag_len);
            return;
        }
        if (pt.content_type != PROTOCORE_TLS_CT_HANDSHAKE || pt.frag_len == 0u)
        {
            fail(TLS_ALERT_UNEXPECTED_MESSAGE);
            return;
        }
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = rec, .src = pt.fragment, .bytes = pt.frag_len);
        c->rx_held = messages_take(work, c->rx, c->rx_held + pt.frag_len, TLS_MESSAGE_MAX);
        return;
    }
    // Sec 2: the handshake keys protect each message behind the ServerHello. Its outer type is application_data
    // (sec 5.2).
    if (pt.content_type != PROTOCORE_TLS_CT_APPLICATION_DATA)
    {
        fail(TLS_ALERT_UNEXPECTED_MESSAGE);
        return;
    }
    TlsCiphertext info = {0};
    embed_u8 *const inner = rec + PROTOCORE_TLS_PLAINTEXT_HDR_LEN;
    if (!record_open(work, &c->hs_rx, rec, TlsConnectionV.io.rx_len, inner, pt.frag_len, &info))
    {
        fail(TlsRecordV.alert);
        return;
    }
    if (info.content_type == PROTOCORE_TLS_CT_ALERT)
    {
        TlsConnectionV.i32 = 0;
        (void)alert_take(inner, info.pt_len);
        return;
    }
    // The open refuses an empty handshake record (sec 5.4).
    if (info.content_type != PROTOCORE_TLS_CT_HANDSHAKE)
    {
        fail(TLS_ALERT_UNEXPECTED_MESSAGE);
        return;
    }
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = rec, .src = inner, .bytes = info.pt_len);
    c->rx_held = messages_take(work, c->rx, c->rx_held + info.pt_len, TLS_MESSAGE_MAX);
}

// RFC 8446 sec 5.2: the longest fragment of a protected record. The data is in it with its type octet and the tag.
#define TLS_CIPHERTEXT_MAX (PROTOCORE_TLS_MAX_PLAINTEXT + 1u + PROTOCORE_TLS_TAG_LEN)

// The header has the length of the fragment (RFC 8446 sec 5.1). A record can be larger than the ring of its transport.
// Thus each part of it goes to RX as it arrives, behind the octets that RX has of a message. A record past the bound of
// sec 5.1 or 5.2, and one that RX has no room for, fail the connection.
void protocore_tls_connection_record_fill(const embed_u8 *work)
{
    (void)work;
    TlsConn *const conn = TlsConnectionV.conn;
    conn->rx_got += TlsConnectionV.io.rx_len;
    TlsConnectionV.ok = EMBED_FALSE;
    if (conn->rx_got < PROTOCORE_TLS_PLAINTEXT_HDR_LEN)
    {
        TlsConnectionV.n = PROTOCORE_TLS_PLAINTEXT_HDR_LEN - conn->rx_got;
        return;
    }
    const embed_u8 *const header = conn->rx + conn->rx_held;
    const embed_word fragment = ((embed_word)header[3] << 8) | (embed_word)header[4];
    const embed_word total = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + fragment;
    const embed_word longest = conn->hs_keys_ready ? TLS_CIPHERTEXT_MAX : PROTOCORE_TLS_MAX_PLAINTEXT;
    if (fragment > longest || total > PROTOCORE_TLS_CONN_REC_CAP - conn->rx_held)
    {
        fail(TLS_ALERT_RECORD_OVERFLOW);
        TlsConnectionV.n = 0u;
        return;
    }
    if (conn->rx_got < total)
    {
        TlsConnectionV.n = total - conn->rx_got;
        return;
    }
    conn->rx_got = 0u;
    TlsConnectionV.n = total;
    TlsConnectionV.ok = EMBED_TRUE;
}

// The last record of a connection. RFC 8446 sec 6.1: each party MUST send a close_notify alert before it closes its
// write side, unless it sent an error alert before. Sec 6.2: a connection that this end failed ends with its fatal
// alert. One that an alert of the peer ended sends nothing. The alert goes under the write keys that the connection
// has (sec 5.2). A connection with no write keys sends it in a TLSPlaintext record (sec 5.1).
void protocore_tls_connection_closing(const embed_u8 *work)
{
    TlsConn *const conn = TlsConnectionV.conn;
    const embed_bool failed = (embed_bool)(conn->state == TLS_CONN_FAILED);
    TlsConnectionV.n = 0u;
    if (failed && conn->alert == 0u)
    {
        return;
    }
    // Sec 6 Alert: the level, warning(1) or fatal(2), then the description. A close_notify is the description 0.
    embed_u8 *const alert = conn->rx;
    alert[0] = failed ? 2u : 1u;
    alert[1] = failed ? conn->alert : (embed_u8)TLS_ALERT_CLOSE_NOTIFY;
    TlsRecordV.content_type = PROTOCORE_TLS_CT_ALERT;
    TlsRecordV.out_args.out = TlsConnectionV.out_args.out;
    TlsRecordV.out_args.out_cap = TlsConnectionV.out_args.out_cap;
    if (conn->ap_keys_ready || conn->hs_keys_ready)
    {
        TlsRecordV.key.keys = conn->ap_keys_ready ? &conn->ap_tx : &conn->hs_tx;
        TlsRecordV.sealed.pt = alert;
        TlsRecordV.sealed.pt_len = 2u;
        TlsRecord.protect(work);
    }
    else
    {
        TlsRecordV.plain.fragment = alert;
        TlsRecordV.plain.frag_len = 2u;
        TlsRecord.plaintext_build(work);
    }
    TlsConnectionV.n = TlsRecordV.n;
}

void protocore_tls_connection_established(const embed_u8 *work)
{
    (void)work;
    TlsConnectionV.ok = (TlsConnectionV.conn->state == TLS_CONN_DONE);
}

void protocore_tls_connection_alert(const embed_u8 *work)
{
    (void)work;
    TlsConnectionV.u8 = TlsConnectionV.conn->alert;
}

// Move the traffic secret at @p secret_at of the key schedule to its next generation, and derive @p keys from it. RFC
// 8446 sec 7.2: application_traffic_secret_N+1 = HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "",
// Hash.length). The new secret takes the place of the old one.
static void keys_next(const embed_u8 *work, TlsRecordKeys *keys, embed_word secret_at)
{
    const TlsConn *const conn = TlsConnectionV.conn;
    embed_u8 *const secret = conn->ks.s + secret_at;
    embed_u8 *const next = conn->terms + TLS_TERM_SECRET; // The X25519 secret left this term in the handshake.
    Tls13KsV.bind.kdf = conn->ks.kdf;
    Tls13KsV.bind.is384 = conn->ks.is384;
    Tls13KsV.derive_args.work = conn->ks.s + TLS13_KS_WORK;
    Tls13KsV.derive_args.secret = secret;
    Tls13KsV.derive_args.label = "traffic upd";
    Tls13KsV.derive_args.out = next;
    Tls13KsV.derive_args.out_len = conn->ks.len;
    Tls13Ks.expand_label(work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = secret, .src = next, .bytes = conn->ks.len);
    mmgr_buf_zero(next, TLS13_SECRET_MAX);
    keys_derive(work, keys, secret);
}

// The records that one key seals before this end takes the next key. RFC 8446 sec 5.5 permits 2^24.5 of them for
// AES-GCM.
#define TLS_KEY_RECORDS_MAX 0x1000000u

// RFC 8446 sec 4.6.3: a KeyUpdate goes out under the old key, and each record behind it has the new one. The value 0
// asks the peer for nothing.
void protocore_tls_connection_key_update(const embed_u8 *work)
{
    static const embed_u8 MESSAGE[TLS_HS_HDR_LEN + 1u] = {PROTOCORE_TLS_HS_KEY_UPDATE, 0u, 0u, 1u, 0u};
    TlsConn *const conn = TlsConnectionV.conn;
    TlsConnectionV.n = 0u;
    if (!conn->ap_keys_ready || (!conn->key_update_due && conn->ap_tx.seq < TLS_KEY_RECORDS_MAX))
    {
        return;
    }
    TlsConnectionV.n = record_seal(work, &conn->ap_tx, PROTOCORE_TLS_CT_HANDSHAKE, MESSAGE, EMBED_SIZEOF(MESSAGE),
                                   TlsConnectionV.out_args.out, TlsConnectionV.out_args.out_cap);
    if (TlsConnectionV.n == 0u)
    {
        return; // the KeyUpdate stays due, and the keys stay in step with those of the peer
    }
    conn->key_update_due = EMBED_FALSE;
    keys_next(work, &conn->ap_tx, conn->role == TLS_ROLE_SERVER ? TLS13_KS_SERVER_AP : TLS13_KS_CLIENT_AP);
}

void protocore_tls_connection_seal_app(const embed_u8 *work)
{
    TlsConnectionV.n = 0;
    if (!TlsConnectionV.conn->ap_keys_ready)
    {
        return;
    }
    TlsConnectionV.n =
        record_seal(work, &TlsConnectionV.conn->ap_tx, PROTOCORE_TLS_CT_APPLICATION_DATA, TlsConnectionV.io.data,
                    TlsConnectionV.io.len, TlsConnectionV.out_args.out, TlsConnectionV.out_args.out_cap);
}

#if PROTOCORE_ENABLE_TLS_RESUMPTION
// Keep one NewSessionTicket in TlsConnConfig::ticket_store, with the PSK that resumes it (RFC 8446
// sec 4.6.1). A ticket past PROTOCORE_TLS_TICKET_MAX or with a lifetime of 0 stays out of the store.
// The store keeps a lifetime past TLS_TICKET_LIFETIME_LIMIT as that limit. The result is FALSE when
// the message does not parse.
static embed_bool client_ticket_keep(const embed_u8 *work, const embed_u8 *message, embed_word message_length)
{
    const TlsConn *const conn = TlsConnectionV.conn;
    Tls13NewSessionTicket new_ticket;
    Tls13MsgV.parse_new_session_ticket_args.msg = message;
    Tls13MsgV.parse_new_session_ticket_args.len = message_length;
    Tls13MsgV.parse_new_session_ticket_args.out = &new_ticket;
    Tls13Msg.parse_new_session_ticket(work);
    if (!Tls13MsgV.ok)
    {
        return EMBED_FALSE;
    }
    TlsTicket *const store = conn->cfg->ticket_store;
    if (store == EMBED_NULL || !conn->resumption_master_ready || new_ticket.ticket_length > PROTOCORE_TLS_TICKET_MAX ||
        new_ticket.lifetime_seconds == 0u)
    {
        return EMBED_TRUE;
    }
    ticket_psk_derive(work, new_ticket.nonce, new_ticket.nonce_length, store->psk);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = store->ticket, .src = new_ticket.ticket,
               .bytes = new_ticket.ticket_length);
    store->ticket_length = new_ticket.ticket_length;
    store->cipher = conn->cfg->cipher;
    store->age_add = new_ticket.age_add;
    store->lifetime_seconds = new_ticket.lifetime_seconds < TLS_TICKET_LIFETIME_LIMIT ? new_ticket.lifetime_seconds
                                                                                      : TLS_TICKET_LIFETIME_LIMIT;
    store->received_seconds = conn->cfg->now_seconds;
    return EMBED_TRUE;
}
#endif

// Take one KeyUpdate of the peer, and move the read keys to the next generation (RFC 8446 sec 4.6.3). A request makes a
// KeyUpdate of this end due ahead of its next application data. More requests before that data get the same one answer.
// The result is the alert for a malformed message, or 0.
static embed_u8 key_update_take(const embed_u8 *work, const embed_u8 *message, embed_word message_length)
{
    TlsConn *const conn = TlsConnectionV.conn;
    if (message_length != TLS_HS_HDR_LEN + 1u)
    {
        return TLS_ALERT_DECODE_ERROR;
    }
    const embed_u8 request = message[TLS_HS_HDR_LEN];
    if (request > 1u)
    {
        return TLS_ALERT_ILLEGAL_PARAMETER;
    }
    conn->key_update_due = (embed_bool)(conn->key_update_due || request == 1u);
    keys_next(work, &conn->ap_rx, conn->role == TLS_ROLE_SERVER ? TLS13_KS_CLIENT_AP : TLS13_KS_SERVER_AP);
    return 0u;
}

// Read the messages of one record behind the handshake (RFC 8446 sec 4.6). A client takes each NewSessionTicket, and
// each end takes a KeyUpdate. A KeyUpdate changes the key, and thus it is the last message of its record (sec 5.1).
// This end supports no other message. The result is the alert that ends the connection, or 0.
static embed_u8 messages_read(const embed_u8 *work, const embed_u8 *plain, embed_word plain_length)
{
    const TlsConn *const conn = TlsConnectionV.conn;
    embed_word message_at = 0u;
    if (conn->state != TLS_CONN_DONE)
    {
        return TLS_ALERT_UNEXPECTED_MESSAGE;
    }
    while (message_at < plain_length)
    {
        const embed_word remaining = plain_length - message_at;
        if (remaining < TLS_HS_HDR_LEN)
        {
            return TLS_ALERT_UNEXPECTED_MESSAGE;
        }
        const embed_u8 *const message = plain + message_at;
        const embed_word message_length = TLS_HS_HDR_LEN + hs_body_len(message);
        if (message_length > remaining)
        {
            return TLS_ALERT_UNEXPECTED_MESSAGE;
        }
        if (message[0] == PROTOCORE_TLS_HS_KEY_UPDATE && message_length == remaining)
        {
            return key_update_take(work, message, message_length);
        }
        if (message[0] != PROTOCORE_TLS_HS_NEW_TICKET || conn->role != TLS_ROLE_CLIENT)
        {
            return TLS_ALERT_UNEXPECTED_MESSAGE;
        }
#if PROTOCORE_ENABLE_TLS_RESUMPTION
        if (!client_ticket_keep(work, message, message_length))
        {
            return TLS_ALERT_UNEXPECTED_MESSAGE;
        }
#endif
        message_at += message_length;
    }
    return 0u;
}

void protocore_tls_connection_open_app(const embed_u8 *work)
{
    TlsConn *const conn = TlsConnectionV.conn;
    TlsConnectionV.ok = EMBED_FALSE;
    if (!conn->ap_keys_ready)
    {
        return;
    }
    TlsCiphertext info = {0};
    if (!record_open(work, &conn->ap_rx, TlsConnectionV.io.rec, TlsConnectionV.io.rec_len, TlsConnectionV.out_args.out,
                     TlsConnectionV.out_args.out_cap, &info))
    {
        fail(TlsRecordV.alert);
        return;
    }
    if (info.content_type == PROTOCORE_TLS_CT_ALERT)
    {
        if (TlsConnectionV.out_args.out_len)
        {
            *TlsConnectionV.out_args.out_len = 0u;
        }
        TlsConnectionV.ok = alert_take(TlsConnectionV.out_args.out, info.pt_len);
        return;
    }
    // A message behind the handshake has no application data.
    if (info.content_type == PROTOCORE_TLS_CT_HANDSHAKE)
    {
        if (TlsConnectionV.out_args.out_len)
        {
            *TlsConnectionV.out_args.out_len = 0u;
        }
        const embed_u8 alert = messages_read(work, TlsConnectionV.out_args.out, info.pt_len);
        TlsConnectionV.ok = (embed_bool)(alert == 0u);
        if (alert != 0u)
        {
            fail(alert);
        }
        return;
    }
    if (TlsConnectionV.out_args.out_len)
    {
        *TlsConnectionV.out_args.out_len = info.pt_len;
    }
    TlsConnectionV.ok = (info.content_type == PROTOCORE_TLS_CT_APPLICATION_DATA);
    if (!TlsConnectionV.ok)
    {
        fail(TLS_ALERT_UNEXPECTED_MESSAGE);
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
TlsConnectionVars TlsConnectionV;

#endif // PROTOCORE_ENABLE_TLS
