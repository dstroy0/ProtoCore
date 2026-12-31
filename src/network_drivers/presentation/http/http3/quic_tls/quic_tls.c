// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_tls.c
 * @brief TLS 1.3 server handshake state machine for QUIC (see quic_tls.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_PQC_KEX
#include "src/crypto/pqc/ml_kem.h"
#endif
#include "locus_carcerum/locus_carcerum.h" // mmgr_buf_zero
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_tls/quic_tls.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "shared/octets/octets.h"
#include "src/common.h" // span.eq: the compare in constant time
#include "src/crypto/asymmetric/x25519.h"

/// Capacity of the buffer of encoded transport parameters that goes to the EncryptedExtensions build.
#define PROTOCORE_QUIC_TLS_TP_ENC_CAP 512

/// Largest EncryptedExtensions this module can emit: handshake header (4) + extensions length (2)
/// + the ALPN "h3" extension (9) + the transport-parameters extension header (4) + the parameters.
#define PROTOCORE_QUIC_TLS_EE_MAX (4 + 2 + 9 + 4 + PROTOCORE_QUIC_TLS_TP_ENC_CAP)

// EncryptedExtensions is the FIRST message in flight_hs, and the code sets flight_hs_len to 0 just before it. A build
// can override PROTOCORE_H3_CRYPTO_BUF (protocore_config.h). Thus the assert below keeps the room for that message.
EMBED_STATIC_ASSERT(PROTOCORE_H3_CRYPTO_BUF >= PROTOCORE_QUIC_TLS_EE_MAX,
                    "PROTOCORE_H3_CRYPTO_BUF (QuicTls.flight_hs) must hold a whole EncryptedExtensions: the fixed "
                    "512-byte transport-parameter buffer plus the ALPN and extension framing");

/// The octets of a ServerHello without its key share. They are the handshake header (4), legacy_version (2), the
/// random (32), the session id with its length (33) and the suite (2). Then come the compression (1), the extensions
/// length (2), the head of key_share (8) and supported_versions (6).
#define PROTOCORE_QUIC_TLS_SH_FIXED (4 + 2 + 32 + 33 + 2 + 1 + 2 + 8 + 6)

/// The octets of a HelloRetryRequest with no cookie. Its key_share names a group (6) and has no key.
#define PROTOCORE_QUIC_TLS_HRR_MAX (PROTOCORE_QUIC_TLS_SH_FIXED - 2)

/// The octets of the largest key share of the server.
#if PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_QUIC_TLS_SHARE_MAX (IDEMIP_ML_KEM_CIPHER_LEN + 32)
#else
#define PROTOCORE_QUIC_TLS_SHARE_MAX 32
#endif

EMBED_STATIC_ASSERT(EMBED_SIZEOF(((QuicTls *)0)->flight_initial) >=
                        PROTOCORE_QUIC_TLS_HRR_MAX + PROTOCORE_QUIC_TLS_SH_FIXED + PROTOCORE_QUIC_TLS_SHARE_MAX,
                    "QuicTls.flight_initial must hold a HelloRetryRequest and a ServerHello with the largest share");

static void fail(QuicTls *qt, embed_u8 alert)
{
    qt->state = QTLS_FAILED;
    qt->alert = alert;
}

// Point the handle of the key schedule at the schedule of this connection and its bytes. Each step below reads
// them from the handle. Thus each call sets the binding first.
static void ks_bind(QuicTls *qt)
{
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &qt->ks;
    Tls13KsV.bind.s = qt->ks_store;
    // RFC 9001 sec 5.1: this handshake offers TLS_AES_128_GCM_SHA256 only. Thus the hash of the schedule is
    // SHA-256. The code sets it, because the schedule binds either hash.
    Tls13KsV.bind.is384 = EMBED_FALSE;
}

// verify_data over @p transcript_hash under @p base_secret (RFC 8446 sec 4.4.4).
static void ks_finished(const embed_u8 *work, QuicTls *qt, const embed_u8 *base_secret, const embed_u8 *transcript_hash,
                        embed_u8 *out)
{
    ks_bind(qt);
    Tls13KsV.finished_args.base_secret = base_secret;
    Tls13KsV.finished_args.transcript_hash = transcript_hash;
    Tls13KsV.finished_args.out = out;
    Tls13Ks.finished_mac(work);
}

// The Transcript-Hash runs under the suite's hash (RFC 8446 sec 4.4.1). Thus it goes through the key
// schedule that bound it and not naming one here.

// Start a Transcript-Hash in @p ctx.
static void transcript_start(QuicTls *qt, embed_u8 *ctx)
{
    Tls13KsV.bind.ks = &qt->ks;
    Tls13Ks.transcript_init(ctx);
}

// Fold @p len bytes of @p data into the transcript in @p ctx.
static void transcript_add(QuicTls *qt, embed_u8 *ctx, const embed_u8 *data, embed_word len)
{
    Tls13KsV.bind.ks = &qt->ks;
    Tls13KsV.transcript_args.data = data;
    Tls13KsV.transcript_args.len = len;
    Tls13Ks.transcript_update(ctx);
}

// The current Transcript-Hash. The final step compresses the padded blocks into a copy of the state. Thus the
// context does not change, and it continues to accept messages.
static void snapshot_hash(QuicTls *qt, embed_u8 *ctx, embed_u8 *out)
{
    Tls13KsV.bind.ks = &qt->ks;
    Tls13KsV.transcript_args.out = out;
    Tls13Ks.transcript_peek(ctx);
}

// Take the @p written octets that a build put behind the first @p plen of the @p flight into the flight and into the
// transcript.
static void take_message(QuicTls *qt, const embed_u8 *flight, embed_word *plen, embed_word written)
{
    transcript_add(qt, qt->transcript, flight + *plen, written);
    *plen += written;
}

// The same for a message of the Handshake flight whose room depends on the certificate of the caller. A build that has
// no room gives 0, and the handshake fails.
static embed_bool take_or_fail(QuicTls *qt, embed_word written)
{
    if (written == 0u)
    {
        fail(qt, TLS_ALERT_INTERNAL_ERROR);
        return EMBED_FALSE;
    }
    take_message(qt, qt->flight_hs, &qt->flight_hs_len, written);
    return EMBED_TRUE;
}

// The group that the server takes from the offer of the client: the hybrid first, then X25519. 0 is no group.
static embed_u16 group_wanted(const Tls13ClientHello *ch)
{
#if PROTOCORE_ENABLE_PQC_KEX
    if (ch->offers_x25519mlkem768)
    {
        return TLS_GROUP_X25519MLKEM768;
    }
#endif
    return ch->offers_x25519 ? TLS_GROUP_X25519 : 0u;
}

// If the client sent a share for the group @p wanted.
static embed_bool share_there(const Tls13ClientHello *ch, embed_u16 wanted)
{
#if PROTOCORE_ENABLE_PQC_KEX
    if (wanted == TLS_GROUP_X25519MLKEM768)
    {
        return ch->has_hybrid_share;
    }
#else
    (void)wanted; // the build has one group
#endif
    return ch->has_key_share;
}

// Emit a HelloRetryRequest (RFC 8446 sec 4.1.4) that tells the client to retry with a key_share for @p wanted.
// Then restart the transcript as sec 4.4.1 gives it: message_hash(Hash(ClientHello1)) || HRR. Thus the transcript
// becomes message_hash || HRR || ClientHello2 || ServerHello || ... QUIC has its own return-routability (Retry
// tokens). Thus the HRR carries no cookie. @p msg is ClientHello1.
static void send_hello_retry(const embed_u8 *work, QuicTls *qt, const embed_u8 *msg, embed_word msg_len,
                             const Tls13ClientHello *ch, embed_u16 wanted)
{
    embed_u8 ch1_hash[TLS13_SECRET_MAX];
    {
        embed_u8 *t;
        t = qt->hash_work2;
        transcript_start(qt, t);
        transcript_add(qt, t, msg, msg_len);
        snapshot_hash(qt, t, ch1_hash);
    }
    qt->transcript = qt->hash_work;
    transcript_start(qt, qt->transcript);
    embed_u8 mh[40];
    Tls13MsgV.build_message_hash_args.out = mh;
    Tls13MsgV.build_message_hash_args.cap = EMBED_SIZEOF(mh);
    Tls13MsgV.build_message_hash_args.ch1_hash = ch1_hash;
    Tls13Msg.build_message_hash(work);
    transcript_add(qt, qt->transcript, mh, Tls13MsgV.n); // message_hash is transcript-only, never sent

    qt->flight_initial_len = 0;
    Tls13MsgV.build_hello_retry_request_args.out = qt->flight_initial;
    Tls13MsgV.build_hello_retry_request_args.cap = EMBED_SIZEOF(qt->flight_initial);
    Tls13MsgV.build_hello_retry_request_args.session_id = ch->session_id;
    Tls13MsgV.build_hello_retry_request_args.session_id_len = ch->session_id_len;
    Tls13MsgV.build_hello_retry_request_args.selected_group = wanted;
    Tls13MsgV.build_hello_retry_request_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_hello_retry_request_args.cookie = EMBED_NULL;
    Tls13MsgV.build_hello_retry_request_args.cookie_len = 0;
    Tls13MsgV.build_hello_retry_request_args.dtls = /*dtls=*/EMBED_FALSE;
    Tls13Msg.build_hello_retry_request(work);
    take_message(qt, qt->flight_initial, &qt->flight_initial_len, Tls13MsgV.n);
    qt->hrr_group = wanted; // the state stays QTLS_START, and ClientHello2 comes at the Initial level
}

// RFC 9000 sec 18.2: a client sends none of the parameters of a server. Sec 7.3: its initial_source_connection_id is
// there, and it is the Source Connection ID of its Initial packets. Thus nobody between the two can change that ID.
static embed_bool client_params_ok(const QuicTls *qt)
{
    const QuicTransportParams *const peer = &qt->peer;
    return !peer->server_only && peer->has_initial_scid && peer->initial_scid_len == qt->cfg.peer_scid_len &&
           protocore_octets_eq(peer->initial_scid, qt->cfg.peer_scid, peer->initial_scid_len);
}

// RFC 9001 sec 6.3: an endpoint keeps the current keys and the next keys for the packets that it receives. The schedule
// has the secret of the client for the next set.
static void client_keys_next(const embed_u8 *work, QuicTls *qt)
{
    QuicCrypto.keys_next(work, qt->keys_work, qt->ks.s + TLS13_KS_CLIENT_AP, &qt->ap_client[qt->key_phase],
                         &qt->ap_client[qt->key_phase ^ 1u]);
}

static embed_bool process_client_hello(const embed_u8 *work, QuicTls *qt, const embed_u8 *msg, embed_word msg_len)
{
    Tls13ClientHello ch;
    Tls13MsgV.parse_client_hello_args.msg = msg;
    Tls13MsgV.parse_client_hello_args.len = msg_len;
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = /*dtls=*/EMBED_FALSE;
    Tls13Msg.parse_client_hello(work);
    if (!Tls13MsgV.ok)
    {
        fail(qt, Tls13MsgV.alert);
        return EMBED_FALSE;
    }
    if (ch.session_id_len != 0u)
    {
        // RFC 9001 sec 8.4: the compatibility mode of TLS has no use in QUIC
        qt->transport_error = QUIC_ERR_PROTOCOL_VIOLATION;
        fail(qt, TLS_ALERT_ILLEGAL_PARAMETER);
        return EMBED_FALSE;
    }
    if (!ch.offers_tls13)
    {
        fail(qt, TLS_ALERT_PROTOCOL_VERSION);
        return EMBED_FALSE;
    }
    // RFC 8446 sec 4.1.3: the ServerHello names a suite that the client offered. This stack answers with one suite.
    // Thus the stack has no answer to a ClientHello that does not offer it.
    if (!ch.offers_aes128gcm_sha256)
    {
        fail(qt, TLS_ALERT_HANDSHAKE_FAILURE);
        return EMBED_FALSE;
    }
    // RFC 8446 sec 4.1.1: "If the server selects an (EC)DHE group and the client did not offer a compatible "key_share"
    // extension in the initial ClientHello, the server MUST respond with a HelloRetryRequest". Sec 4.1.4: there is one
    // such request, and the second ClientHello has the share of its group. Thus a client cannot loop this end.
    const embed_u16 wanted = group_wanted(&ch);
    const embed_bool ready = share_there(&ch, wanted);
    const embed_bool strays = (embed_bool)(qt->hrr_group != 0u && (wanted != qt->hrr_group || !ready));
    if (!ch.offers_ed25519 || wanted == 0u || strays)
    {
        fail(qt, TLS_ALERT_HANDSHAKE_FAILURE);
        return EMBED_FALSE;
    }
    if (!ready)
    {
        send_hello_retry(work, qt, msg, msg_len, &ch, wanted);
        return EMBED_TRUE;
    }
    if (!ch.offers_h3_alpn)
    {
        fail(qt, TLS_ALERT_NO_APPLICATION_PROTOCOL);
        return EMBED_FALSE;
    }
    if (!ch.quic_tp)
    {
        fail(qt, TLS_ALERT_MISSING_EXTENSION);
        return EMBED_FALSE;
    }
    if (!QuicTp.parse(work, ch.quic_tp, ch.quic_tp_len, &qt->peer) || !client_params_ok(qt))
    {
        qt->transport_error = PROTOCORE_QUIC_ERR_PARAMETER;
        fail(qt, TLS_ALERT_ILLEGAL_PARAMETER);
        return EMBED_FALSE;
    }
    qt->have_peer = EMBED_TRUE;

    // (EC)DHE shared secret + the server's key_share, per negotiated group. The hybrid secret is the
    // 64-byte ML-KEM_secret || X25519_secret (ML-KEM first, per draft-ietf-tls-ecdhe-mlkem).
    embed_u8 ecdhe[64];
    embed_word ecdhe_len;
    embed_u16 group;
    embed_word share_len;
#if PROTOCORE_ENABLE_PQC_KEX
    embed_u8 server_share[IDEMIP_ML_KEM_CIPHER_LEN + 32]; // S_CT2(1088) || Q_S(32) for the hybrid
    if (wanted == TLS_GROUP_X25519MLKEM768)
    {
        embed_u8 ml_ss[32];
        const embed_bool sealed = ml_kem.encaps(qt->sign_work, qt->cfg.draw, ch.client_mlkem_ek,
                                                IDEMIP_ML_KEM_PUBLIC_LEN, server_share, ml_ss);
        // The region lives as long as the connection. Thus the terms of the private key go out here.
        mmgr_buf_zero(qt->sign_work, EMBED_SIZEOF(qt->sign_work));
        if (!sealed)
        {
            // draft-ietf-tls-ecdhe-mlkem sec 4.2: a key that fails the check of FIPS 203 sec 7.2
            fail(qt, TLS_ALERT_ILLEGAL_PARAMETER);
            return EMBED_FALSE;
        }
        embed_u8 x_ss[32];
        embed_u8 server_pub[32];
        const embed_bool agreed = x25519.shared(qt->sign_work, qt->cfg.ephemeral_priv, ch.client_hybrid_x25519, x_ss);
        mmgr_buf_zero(qt->sign_work, EMBED_SIZEOF(qt->sign_work));
        if (!agreed)
        {
            // RFC 8446 sec 7.4.2: the shared secret came out all-zero. Thus the client's key share was
            // a point of small order and the secret is a constant it chose. Abort (RFC 7748 sec 6.1).
            fail(qt, TLS_ALERT_ILLEGAL_PARAMETER);
            return EMBED_FALSE;
        }
        x25519.public_key(qt->sign_work, qt->cfg.ephemeral_priv, server_pub);
        mmgr_buf_zero(qt->sign_work, EMBED_SIZEOF(qt->sign_work));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = server_share + IDEMIP_ML_KEM_CIPHER_LEN, .src = server_pub,
                   .bytes = 32);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ecdhe, .src = ml_ss, .bytes = 32);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ecdhe + 32, .src = x_ss, .bytes = 32);
        mmgr_buf_zero(ml_ss, EMBED_SIZEOF(ml_ss));
        mmgr_buf_zero(x_ss, EMBED_SIZEOF(x_ss));
        ecdhe_len = 64;
        share_len = IDEMIP_ML_KEM_CIPHER_LEN + 32;
        group = TLS_GROUP_X25519MLKEM768;
    }
    else
#else
    embed_u8 server_share[32];
#endif
    {
        const embed_bool agreed = x25519.shared(qt->sign_work, qt->cfg.ephemeral_priv, ch.client_x25519, ecdhe);
        // The region lives as long as the connection. Thus the terms of the private key go out here.
        mmgr_buf_zero(qt->sign_work, EMBED_SIZEOF(qt->sign_work));
        if (!agreed)
        {
            // RFC 8446 sec 7.4.2: the shared secret came out all-zero. Thus the client's key share was
            // a point of small order and the secret is a constant it chose. Abort (RFC 7748 sec 6.1).
            fail(qt, TLS_ALERT_ILLEGAL_PARAMETER);
            return EMBED_FALSE;
        }
        x25519.public_key(qt->sign_work, qt->cfg.ephemeral_priv, server_share);
        mmgr_buf_zero(qt->sign_work, EMBED_SIZEOF(qt->sign_work));
        ecdhe_len = 32;
        share_len = 32;
        group = TLS_GROUP_X25519;
    }

    // Fold the ClientHello into the transcript. On the happy path it is the first message; after a
    // HelloRetryRequest the transcript already holds message_hash || HRR. Thus this is ClientHello2.
    transcript_add(qt, qt->transcript, msg, msg_len);

    // ServerHello (Initial-level flight). The Initial CRYPTO is one contiguous byte stream. Thus after a
    // HelloRetryRequest, the ServerHello goes after the HRR in flight_initial. Build at the current offset, and do
    // not reset the length. The offset is 0 on the usual path, and the end of the HRR on a retry.
    Tls13MsgV.build_server_hello_args.out = qt->flight_initial + qt->flight_initial_len;
    Tls13MsgV.build_server_hello_args.cap = EMBED_SIZEOF(qt->flight_initial) - qt->flight_initial_len;
    Tls13MsgV.build_server_hello_args.random = qt->cfg.random;
    Tls13MsgV.build_server_hello_args.session_id = ch.session_id;
    Tls13MsgV.build_server_hello_args.session_id_len = ch.session_id_len;
    Tls13MsgV.build_server_hello_args.share = server_share;
    Tls13MsgV.build_server_hello_args.share_len = share_len;
    Tls13MsgV.build_server_hello_args.group = group;
    Tls13MsgV.build_server_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_server_hello_args.dtls = /*dtls=*/EMBED_FALSE;
    Tls13MsgV.build_server_hello_args.conn_id = /*conn_id=*/EMBED_NULL;
    Tls13MsgV.build_server_hello_args.conn_id_len = /*conn_id_len=*/0;
    Tls13Msg.build_server_hello(work);
    take_message(qt, qt->flight_initial, &qt->flight_initial_len, Tls13MsgV.n);

    // Handshake keys from Transcript-Hash(ClientHello..ServerHello).
    embed_u8 hash[TLS13_SECRET_MAX];
    snapshot_hash(qt, qt->transcript, hash);
    ks_bind(qt);
    Tls13Ks.early(work);
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = ecdhe_len;
    Tls13KsV.step.ch_sh_hash = hash;
    Tls13Ks.handshake(work);
    QuicCrypto.keys_from_secret(work, qt->keys_work, qt->ks.s + TLS13_KS_CLIENT_HS, &qt->hs_client);
    QuicCrypto.keys_from_secret(work, qt->keys_work, qt->ks.s + TLS13_KS_SERVER_HS, &qt->hs_server);
    qt->hs_keys_ready = EMBED_TRUE;

    // Handshake-level flight: EncryptedExtensions, Certificate, CertificateVerify, Finished.
    qt->flight_hs_len = 0;
    embed_u8 tp_enc[PROTOCORE_QUIC_TLS_TP_ENC_CAP];
    const embed_word tp_len = QuicTp.encode(work, &qt->cfg.params, tp_enc, EMBED_SIZEOF(tp_enc));
    if (tp_len == 0u)
    {
        fail(qt, TLS_ALERT_INTERNAL_ERROR); // the configuration has a limit past 62 bits
        return EMBED_FALSE;
    }

    Tls13MsgV.build_encrypted_extensions_args.out = qt->flight_hs + qt->flight_hs_len;
    Tls13MsgV.build_encrypted_extensions_args.cap = EMBED_SIZEOF(qt->flight_hs) - qt->flight_hs_len;
    Tls13MsgV.build_encrypted_extensions_args.quic_tp = tp_enc;
    Tls13MsgV.build_encrypted_extensions_args.quic_tp_len = tp_len;
    Tls13MsgV.build_encrypted_extensions_args.rpk_server_cert = /*rpk_server_cert=*/EMBED_FALSE;
    Tls13Msg.build_encrypted_extensions(work);
    take_message(qt, qt->flight_hs, &qt->flight_hs_len, Tls13MsgV.n);

    Tls13MsgV.build_certificate_args.out = qt->flight_hs + qt->flight_hs_len;
    Tls13MsgV.build_certificate_args.cap = EMBED_SIZEOF(qt->flight_hs) - qt->flight_hs_len;
    Tls13MsgV.build_certificate_args.cert_der = qt->cfg.cert_der;
    Tls13MsgV.build_certificate_args.cert_len = qt->cfg.cert_len;
    Tls13Msg.build_certificate(work);
    if (!take_or_fail(qt, Tls13MsgV.n))
    {
        return EMBED_FALSE;
    }

    // CertificateVerify signs Transcript-Hash(ClientHello..Certificate).
    snapshot_hash(qt, qt->transcript, hash);
    Tls13MsgV.build_cert_verify_args.sign_work = qt->sign_work;
    Tls13MsgV.build_cert_verify_args.out = qt->flight_hs + qt->flight_hs_len;
    Tls13MsgV.build_cert_verify_args.cap = EMBED_SIZEOF(qt->flight_hs) - qt->flight_hs_len;
    Tls13MsgV.build_cert_verify_args.transcript_hash = hash;
    Tls13MsgV.build_cert_verify_args.hash_len = qt->ks.len;
    Tls13MsgV.build_cert_verify_args.seed = qt->cfg.ed25519_seed;
    Tls13Msg.build_cert_verify(work);
    if (!take_or_fail(qt, Tls13MsgV.n))
    {
        return EMBED_FALSE;
    }

    // Server Finished over Transcript-Hash(ClientHello..CertificateVerify).
    snapshot_hash(qt, qt->transcript, hash);
    embed_u8 verify[TLS13_SECRET_MAX];
    ks_finished(work, qt, qt->ks.s + TLS13_KS_SERVER_HS, hash, verify);
    Tls13MsgV.build_finished_args.out = qt->flight_hs + qt->flight_hs_len;
    Tls13MsgV.build_finished_args.cap = EMBED_SIZEOF(qt->flight_hs) - qt->flight_hs_len;
    Tls13MsgV.build_finished_args.verify_data = verify;
    Tls13MsgV.build_finished_args.verify_len = qt->ks.len;
    Tls13Msg.build_finished(work);
    if (!take_or_fail(qt, Tls13MsgV.n))
    {
        return EMBED_FALSE;
    }

    // 1-RTT keys from Transcript-Hash(ClientHello..server Finished); also the hash we verify the
    // client Finished against.
    snapshot_hash(qt, qt->transcript, qt->hs_finished_hash);
    ks_bind(qt);
    Tls13KsV.step.ch_sfin_hash = qt->hs_finished_hash;
    Tls13Ks.master(work);
    QuicCrypto.keys_from_secret(work, qt->keys_work, qt->ks.s + TLS13_KS_CLIENT_AP, &qt->ap_client[0]);
    client_keys_next(work, qt);
    QuicCrypto.keys_from_secret(work, qt->keys_work, qt->ks.s + TLS13_KS_SERVER_AP, &qt->ap_server);
    qt->ap_keys_ready = EMBED_TRUE;

    qt->state = QTLS_WAIT_FINISHED;
    return EMBED_TRUE;
}

static embed_bool process_client_finished(const embed_u8 *work, QuicTls *qt, const embed_u8 *msg, embed_word msg_len)
{
    if (msg_len != 4 + 32)
    {
        fail(qt, TLS_ALERT_DECODE_ERROR);
        return EMBED_FALSE;
    }
    ks_finished(work, qt, qt->ks.s + TLS13_KS_CLIENT_HS, qt->hs_finished_hash, qt->ks.s + TLS13_KS_VERIFY);
    if (!span.eq(qt->ks.s + TLS13_KS_VERIFY, msg + 4, qt->ks.len))
    {
        fail(qt, TLS_ALERT_DECRYPT_ERROR);
        return EMBED_FALSE;
    }
    transcript_add(qt, qt->transcript, msg, msg_len);
    qt->complete = EMBED_TRUE;
    qt->state = QTLS_DONE;
    return EMBED_TRUE;
}

static embed_bool process_message(const embed_u8 *work, QuicTls *qt, int level, const embed_u8 *msg, embed_word msg_len)
{
    if (level == QUIC_ENC_INITIAL && qt->state == QTLS_START && msg[0] == TLS_HS_CLIENT_HELLO)
    {
        return process_client_hello(work, qt, msg, msg_len);
    }
    if (level == QUIC_ENC_HANDSHAKE && qt->state == QTLS_WAIT_FINISHED && msg[0] == TLS_HS_FINISHED)
    {
        return process_client_finished(work, qt, msg, msg_len);
    }
    fail(qt, TLS_ALERT_UNEXPECTED_MESSAGE);
    return EMBED_FALSE;
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_quic_tls_server_server_init(const embed_u8 *work)
{
    (void)work;
    QuicTls *qt = QuicTlsServerV.server_init_args.qt;
    const QuicTlsConfig *cfg = QuicTlsServerV.server_init_args.cfg;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = qt, .bytes = EMBED_SIZEOF(*qt), .val = 0);
    qt->cfg = *cfg;
    qt->transcript = qt->hash_work;
    transcript_start(qt, qt->transcript);
    qt->state = QTLS_START;
}

void protocore_quic_tls_server_recv_crypto(const embed_u8 *work)
{
    (void)work;
    QuicTls *qt = QuicTlsServerV.recv_crypto_args.qt;
    int level = QuicTlsServerV.recv_crypto_args.level;
    const embed_u8 *data = QuicTlsServerV.recv_crypto_args.data;
    embed_word len = QuicTlsServerV.recv_crypto_args.len;

    if (qt->state == QTLS_FAILED)
    {
        QuicTlsServerV.n = len; // drain; the connection is closing
        return;
    }
    embed_word off = 0;
    // A message can end the use of its level. The octets behind it are then for the caller to refuse (RFC 9001
    // sec 4.1.3).
    const QtlsState before = qt->state;
    while (off + 4 <= len && qt->state == before)
    {
        embed_u32 mlen = (embed_u32)((data[off + 1] << 16) | (data[off + 2] << 8) | data[off + 3]);
        embed_word total = 4 + mlen;
        if (off + total > len)
        {
            break; // the last message is incomplete; wait for more bytes
        }
        if (!process_message(work, qt, level, data + off, total))
        {
            QuicTlsServerV.n = off + total; // the count runs through the message that failed
            return;
        }
        off += total;
    }
    QuicTlsServerV.n = off;
}

void protocore_quic_tls_server_flight(const embed_u8 *work)
{
    (void)work;
    const QuicTls *qt = QuicTlsServerV.flight_args.qt;
    int level = QuicTlsServerV.flight_args.level;
    embed_word *len = QuicTlsServerV.flight_args.len;

    if (level == QUIC_ENC_INITIAL)
    {
        *len = qt->flight_initial_len;
        QuicTlsServerV.bytes = qt->flight_initial;
        return;
    }
    if (level == QUIC_ENC_HANDSHAKE)
    {
        *len = qt->flight_hs_len;
        QuicTlsServerV.bytes = qt->flight_hs;
        return;
    }
    *len = 0;
    QuicTlsServerV.bytes = EMBED_NULL;
}

void protocore_quic_tls_server_keys(const embed_u8 *work)
{
    (void)work;
    QuicTls *qt = QuicTlsServerV.keys_args.qt;
    int level = QuicTlsServerV.keys_args.level;
    embed_bool is_server = QuicTlsServerV.keys_args.is_server;

    if (level == QUIC_ENC_HANDSHAKE && qt->hs_keys_ready)
    {
        QuicTlsServerV.pkt_keys = is_server ? &qt->hs_server : &qt->hs_client;
        return;
    }
    if (level == QUIC_ENC_APP && qt->ap_keys_ready)
    {
        QuicTlsServerV.pkt_keys = is_server ? &qt->ap_server : &qt->ap_client[qt->key_phase];
        return;
    }
    QuicTlsServerV.pkt_keys = EMBED_NULL;
}

// The write secret and the write keys take the next generation. The keys of the client for that phase are in place.
void protocore_quic_tls_server_key_update(const embed_u8 *work)
{
    QuicTls *const qt = QuicTlsServerV.keys_args.qt;
    QuicCrypto.keys_next(work, qt->keys_work, qt->ks.s + TLS13_KS_SERVER_AP, &qt->ap_server, &qt->ap_server);
    qt->key_phase ^= 1u;
}

void protocore_quic_tls_server_key_next(const embed_u8 *work)
{
    client_keys_next(work, QuicTlsServerV.keys_args.qt);
}

void protocore_quic_tls_server_peer_params(const embed_u8 *work)
{
    (void)work;
    const QuicTls *qt = QuicTlsServerV.peer_params_args.qt;

    QuicTlsServerV.peer = qt->have_peer ? &qt->peer : EMBED_NULL;
}

/** @brief The operands and the outcome. */
QuicTlsServerVars QuicTlsServerV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3
