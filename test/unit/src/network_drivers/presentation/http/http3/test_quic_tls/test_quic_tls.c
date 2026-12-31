// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the TLS 1.3 server handshake state machine QUIC runs
// (network_drivers/presentation/http/http3/quic_tls.h, RFC 9001 / RFC 8446).
//
// No published trace exists for a handshake with the ephemeral key of this server. Thus the anchor is a
// property of the specification: the two ends get the same secrets from the same transcript.
// The case test_handshake_interop_round_trip runs the CLIENT half in the test, with its own X25519, transcript hash and
// RFC 8446 sec 7.1 key schedule. It requires the packet keys of the two ends to agree octet for octet.
// Then the server must accept a client Finished that the test computes. A server with the wrong messages in
// its hash, the wrong secret or a wrong flight order cannot pass it.
//
// The flight order is RFC 8446 sec 4.4 and sec 2 Figure 1. Each failure case below cites its sentence.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_tls/quic_tls.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "shared/octets/octets.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/sha256.h"
#if PROTOCORE_ENABLE_PQC_KEX
#include "src/crypto/pqc/ml_kem.h"
#endif

#include <unity.h>

static embed_u8 quic_tls_work[16]; // the borrow an entry takes; QuicTlsServer never reads it

static embed_u8 quic_crypto_work[16]; // the borrow an entry takes; QuicCrypto never reads it

static embed_u8 quic_tp_work[16]; // the borrow an entry takes; QuicTp never reads it

static embed_u8 tw[4096]; // the borrow every namespace call in this suite runs out of

// The octets that ML-KEM draws in this suite. Each call gives the same ones, thus a run repeats.
static embed_bool fixed_octets(embed_u8 *out, embed_word len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0x3Cu, .bytes = len);
    return EMBED_TRUE;
}

void setUp(void)
{
}
void tearDown(void)
{
}

// A self-signed DER blob stands in for the leaf certificate: this module only length-prefixes it.
static const embed_u8 CERT_DER[8] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};

static embed_u8 g_ch[2048];
static embed_word g_ch_len;
static embed_u8 g_client_priv[32];
static embed_u8 g_client_pub[32];

static QuicTls g_qt;
static QuicTlsConfig g_cfg;

// --- a hand-built ClientHello ------------------------------------------------------------------

typedef struct
{
    embed_u8 *buf;
    embed_word pos;
} W;

static void w8(W *w, embed_u8 v)
{
    w->buf[w->pos++] = v;
}
static void w16(W *w, embed_u16 v)
{
    w8(w, (embed_u8)(v >> 8));
    w8(w, (embed_u8)v);
}
static void wn(W *w, const embed_u8 *b, embed_word n)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (w->buf + w->pos), .src = (b), .bytes = (n));
    w->pos += n;
}

// The Source Connection ID of the client.
static const embed_u8 SCID[4] = {0xC1, 0xC2, 0xC3, 0xC4};

// Options that make an otherwise valid ClientHello miss one thing the server requires.
typedef struct
{
    embed_bool tls13;        ///< supported_versions carries 0x0304
    embed_bool suite;        ///< cipher_suites carries TLS_AES_128_GCM_SHA256
    embed_bool group;        ///< supported_groups carries x25519
    embed_bool share;        ///< key_share carries an x25519 entry
    embed_bool ed25519;      ///< signature_algorithms carries ed25519
    embed_bool alpn_h3;      ///< ALPN carries "h3"
    embed_bool quic_tp;      ///< the quic_transport_parameters extension is present
    embed_bool no_scid;      ///< the parameters have no initial_source_connection_id
    embed_bool short_scid;   ///< the initial_source_connection_id has one octet less
    embed_bool other_scid;   ///< the initial_source_connection_id has another first octet
    embed_bool server_param; ///< the parameters have a retry_source_connection_id, which only a server sends
    embed_bool empty_share;  ///< key_share is there, and its list has no entry
#if PROTOCORE_ENABLE_PQC_KEX
    embed_bool pqc_group;    ///< supported_groups carries X25519MLKEM768 before x25519
    embed_bool pqc_share;    ///< key_share carries an X25519MLKEM768 entry before the x25519 one
    embed_bool x25519_other; ///< the x25519 entry carries a key that is not the X25519 key of the hybrid
#endif
} ChOpts;

#if PROTOCORE_ENABLE_PQC_KEX
// The ML-KEM-768 pair of the client, from fixed seeds. Thus a run is reproducible (FIPS 203 sec 7.1).
static embed_u8 g_mlkem_ek[IDEMIP_ML_KEM_PUBLIC_LEN];
static embed_u8 g_mlkem_dk[IDEMIP_ML_KEM_SECRET_LEN];
static embed_u8 g_mlkem_work[IDEMIP_ML_KEM_WORK_BYTES];

static void pqc_client_keys(void)
{
    embed_u8 d[32];
    embed_u8 z[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = d, .val = 0x11u, .bytes = EMBED_SIZEOF(d));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = z, .val = 0x22u, .bytes = EMBED_SIZEOF(z));
    TEST_ASSERT_TRUE(ml_kem.generate(g_mlkem_work, fixed_octets, g_mlkem_ek, g_mlkem_dk));
}
#endif

static const ChOpts CH_FULL = {EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE};

// RFC 8446 sec 4.1.2 ClientHello, with the extensions this server reads.
static embed_word build_client_hello(embed_u8 *out, const ChOpts *o)
{
    embed_u8 tp[256];
    QuicTransportParams params;
    QuicTp.defaults(quic_tp_work, &params);
    params.initial_max_data = 1048576;
    params.initial_max_streams_bidi = 8;
    params.has_initial_scid = !o->no_scid;
    params.initial_scid_len = o->short_scid ? (embed_u8)(EMBED_SIZEOF(SCID) - 1u) : (embed_u8)EMBED_SIZEOF(SCID);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = params.initial_scid, .src = SCID, .bytes = EMBED_SIZEOF(SCID));
    params.initial_scid[0] ^= o->other_scid ? 1u : 0u;
    params.has_retry_scid = o->server_param;
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &params, tp, EMBED_SIZEOF(tp));
    embed_word tp_len = quic_tp_n;

    W w = {out, 0};
    w8(&w, TLS_HS_CLIENT_HELLO);
    embed_word hs_at = w.pos;
    w8(&w, 0);
    w8(&w, 0);
    w8(&w, 0);

    w16(&w, 0x0303); // legacy_version
    for (int i = 0; i < 32; i++)
    {
        w8(&w, (embed_u8)i); // random
    }
    w8(&w, 0);                                                           // legacy_session_id: empty
    w16(&w, 2);                                                          // cipher_suites length
    w16(&w, o->suite ? PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256 : 0x1305); // TLS_AES_128_CCM_8_SHA256
    w8(&w, 1);                                                           // legacy_compression_methods
    w8(&w, 0);

    embed_word ext_at = w.pos;
    w16(&w, 0);

    w16(&w, 0x002b); // supported_versions
    w16(&w, 3);
    w8(&w, 2);
    w16(&w, o->tls13 ? 0x0304 : 0x0303);

    embed_bool pqc_group = EMBED_FALSE;
    embed_bool pqc_share = EMBED_FALSE;
#if PROTOCORE_ENABLE_PQC_KEX
    pqc_group = o->pqc_group;
    pqc_share = o->pqc_share;
#endif
    w16(&w, 0x000a); // supported_groups
    w16(&w, pqc_group ? 6 : 4);
    w16(&w, pqc_group ? 4 : 2);
    if (pqc_group)
    {
        w16(&w, TLS_GROUP_X25519MLKEM768);
    }
    w16(&w, o->group ? TLS_GROUP_X25519 : 0x0017); // secp256r1

    w16(&w, 0x000d); // signature_algorithms
    w16(&w, 4);
    w16(&w, 2);
    w16(&w, o->ed25519 ? TLS_SIG_ED25519 : 0x0403); // ecdsa_secp256r1_sha256

    // draft-ietf-tls-ecdhe-mlkem sec 4.1: the X25519MLKEM768 share of the client is the ML-KEM-768 encapsulation key,
    // then the X25519 public key.
    const embed_u16 pqc_entry = pqc_share ? (embed_u16)(4u + 1184u + 32u) : 0u;
    if (o->share || pqc_share || o->empty_share)
    {
        const embed_u16 x_entry = o->share ? 36u : 0u;
        w16(&w, 0x0033); // key_share
        w16(&w, (embed_u16)(2u + pqc_entry + x_entry));
        w16(&w, (embed_u16)(pqc_entry + x_entry));
    }
#if PROTOCORE_ENABLE_PQC_KEX
    if (pqc_share)
    {
        pqc_client_keys();
        w16(&w, TLS_GROUP_X25519MLKEM768);
        w16(&w, IDEMIP_ML_KEM_PUBLIC_LEN + 32u);
        wn(&w, g_mlkem_ek, IDEMIP_ML_KEM_PUBLIC_LEN);
        wn(&w, g_client_pub, 32);
    }
#endif
    if (o->share)
    {
        const embed_u8 *x25519_pub = g_client_pub;
#if PROTOCORE_ENABLE_PQC_KEX
        // The key of the classical share, from the scalar 0x44 repeated. It is not the key of the hybrid share.
        static embed_u8 other_pub[32];
        if (o->x25519_other)
        {
            embed_u8 other_priv[32];
            EMBED_CALL(memor.set, MemoriaCfg, .dst = other_priv, .val = 0x44u, .bytes = EMBED_SIZEOF(other_priv));
            x25519.public_key(tw, other_priv, other_pub);
            x25519_pub = other_pub;
        }
#endif
        w16(&w, TLS_GROUP_X25519);
        w16(&w, 32);
        wn(&w, x25519_pub, 32);
    }

    w16(&w, 0x0010); // application_layer_protocol_negotiation (RFC 7301)
    w16(&w, 5);
    w16(&w, 3);
    w8(&w, 2);
    w8(&w, o->alpn_h3 ? 'h' : 'x');
    w8(&w, o->alpn_h3 ? '3' : 'y');

    if (o->quic_tp)
    {
        w16(&w, TLS_EXT_QUIC_TRANSPORT_PARAMS);
        w16(&w, (embed_u16)tp_len);
        wn(&w, tp, tp_len);
    }

    embed_word ext_len = w.pos - ext_at - 2;
    out[ext_at] = (embed_u8)(ext_len >> 8);
    out[ext_at + 1] = (embed_u8)ext_len;
    embed_word hs_len = w.pos - hs_at - 3;
    out[hs_at] = (embed_u8)(hs_len >> 16);
    out[hs_at + 1] = (embed_u8)(hs_len >> 8);
    out[hs_at + 2] = (embed_u8)hs_len;
    return w.pos;
}

// A server configured with fixed ephemeral inputs. Thus a run is reproducible.
static void server_start(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_cfg)));
    g_cfg.cert_der = CERT_DER;
#if PROTOCORE_ENABLE_PQC_KEX
    g_cfg.draw = fixed_octets;
#endif
    g_cfg.cert_len = EMBED_SIZEOF(CERT_DER);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_cfg.ed25519_seed), .val = (embed_u8)(0x42),
               .bytes = (EMBED_SIZEOF(g_cfg.ed25519_seed)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_cfg.ephemeral_priv), .val = (embed_u8)(0x77),
               .bytes = (EMBED_SIZEOF(g_cfg.ephemeral_priv)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_cfg.random), .val = (embed_u8)(0x5A),
               .bytes = (EMBED_SIZEOF(g_cfg.random)));
    QuicTp.defaults(quic_tp_work, &g_cfg.params);
    g_cfg.params.initial_max_data = 65536;
    g_cfg.peer_scid = SCID;
    g_cfg.peer_scid_len = EMBED_SIZEOF(SCID);
    QuicTlsServerV.server_init_args.qt = &g_qt;
    QuicTlsServerV.server_init_args.cfg = &g_cfg;
    QuicTlsServer.server_init(quic_tls_work);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_client_priv), .val = (embed_u8)(0x33),
               .bytes = (EMBED_SIZEOF(g_client_priv)));
    x25519.public_key(tw, g_client_priv, g_client_pub);
}

// Give the ClientHello in g_ch to the server.
static embed_word feed_built(void)
{
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = g_ch;
    QuicTlsServerV.recv_crypto_args.len = g_ch_len;
    QuicTlsServer.recv_crypto(quic_tls_work);
    return QuicTlsServerV.n;
}

static embed_word feed_client_hello(const ChOpts *o)
{
    server_start();
    g_ch_len = build_client_hello(g_ch, o);
    return feed_built();
}

// Gives the ClientHello of @p o to the server, which takes each octet of it. The build sets the length. Thus the check
// reads it after the call, because C gives the arguments of one call no order.
static void feed_whole_client_hello(const ChOpts *o)
{
    const embed_word took = feed_client_hello(o);
    TEST_ASSERT_EQUAL_UINT(g_ch_len, took);
}

// The length of the handshake message at @p p (4-octet header + 24-bit body length).
static embed_word msg_len(const embed_u8 *p)
{
    return 4u + (((embed_word)p[1] << 16) | ((embed_word)p[2] << 8) | p[3]);
}

// RFC 8446 sec 4.4 fixes the server's flight order after the ServerHello: EncryptedExtensions,
// [CertificateRequest], Certificate, CertificateVerify, Finished. RFC 9001 sec 4.1 puts the
// ServerHello at the Initial encryption level and the rest at Handshake.
void test_rfc8446_server_flight_order(void)
{
    feed_whole_client_hello(&CH_FULL);
    TEST_ASSERT_EQUAL_INT(QTLS_WAIT_FINISHED, g_qt.state);

    embed_word n = 0;
    QuicTlsServerV.flight_args.qt = &g_qt;
    QuicTlsServerV.flight_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.flight_args.len = &n;
    QuicTlsServer.flight(quic_tls_work);
    const embed_u8 *initial = QuicTlsServerV.bytes;
    TEST_ASSERT_TRUE(n > 4);
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_SERVER_HELLO, initial[0]);
    TEST_ASSERT_EQUAL_UINT(n, msg_len(initial)); // exactly one message at this level

    QuicTlsServerV.flight_args.qt = &g_qt;
    QuicTlsServerV.flight_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.flight_args.len = &n;
    QuicTlsServer.flight(quic_tls_work);
    const embed_u8 *hs = QuicTlsServerV.bytes;
    static const embed_u8 ORDER[4] = {TLS_HS_ENCRYPTED_EXTENSIONS, TLS_HS_CERTIFICATE, TLS_HS_CERTIFICATE_VERIFY,
                                      TLS_HS_FINISHED};
    embed_word off = 0;
    for (embed_word i = 0; i < 4; i++)
    {
        TEST_ASSERT_TRUE(off + 4 <= n);
        TEST_ASSERT_EQUAL_HEX8(ORDER[i], hs[off]);
        off += msg_len(hs + off);
        TEST_ASSERT_TRUE(off <= n);
    }
    TEST_ASSERT_EQUAL_UINT(n, off); // and nothing after the Finished

    // sec 4.4.4: verify_data is Hash.length octets, 32 for SHA-256
    TEST_ASSERT_EQUAL_UINT(4u + 32u, msg_len(hs + off - 36));

    // RFC 9001 sec 4.1: this state machine gives no Initial keys. It gives Handshake and 1-RTT keys, both ways.
    QuicTlsServerV.keys_args.qt = &g_qt;
    QuicTlsServerV.keys_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.keys_args.is_server = EMBED_TRUE;
    QuicTlsServer.keys(quic_tls_work);
    TEST_ASSERT_NULL(QuicTlsServerV.pkt_keys);
    QuicTlsServerV.keys_args.qt = &g_qt;
    QuicTlsServerV.keys_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.keys_args.is_server = EMBED_TRUE;
    QuicTlsServer.keys(quic_tls_work);
    TEST_ASSERT_NOT_NULL(QuicTlsServerV.pkt_keys);
    QuicTlsServerV.keys_args.qt = &g_qt;
    QuicTlsServerV.keys_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.keys_args.is_server = EMBED_FALSE;
    QuicTlsServer.keys(quic_tls_work);
    TEST_ASSERT_NOT_NULL(QuicTlsServerV.pkt_keys);
    QuicTlsServerV.keys_args.qt = &g_qt;
    QuicTlsServerV.keys_args.level = QUIC_ENC_APP;
    QuicTlsServerV.keys_args.is_server = EMBED_TRUE;
    QuicTlsServer.keys(quic_tls_work);
    TEST_ASSERT_NOT_NULL(QuicTlsServerV.pkt_keys);
    QuicTlsServerV.keys_args.qt = &g_qt;
    QuicTlsServerV.keys_args.level = QUIC_ENC_APP;
    QuicTlsServerV.keys_args.is_server = EMBED_FALSE;
    QuicTlsServer.keys(quic_tls_work);
    TEST_ASSERT_NOT_NULL(QuicTlsServerV.pkt_keys);
}

// RFC 8446 sec 4.1.3: the ServerHello names the suite and the key_share group the server selected,
// and supported_versions carries 0x0304. The server's X25519 share sits at a fixed offset once the
// echoed session id is empty: 4 header + 2 legacy_version + 32 random + 1 session id length
// + 2 cipher suite + 1 compression + 2 extensions length + 8 key_share extension header = 52.
#define SH_SHARE_OFFSET 52

void test_rfc8446_server_hello_fields(void)
{
    feed_whole_client_hello(&CH_FULL);
    embed_word n = 0;
    QuicTlsServerV.flight_args.qt = &g_qt;
    QuicTlsServerV.flight_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.flight_args.len = &n;
    QuicTlsServer.flight(quic_tls_work);
    const embed_u8 *sh = QuicTlsServerV.bytes;
    TEST_ASSERT_EQUAL_UINT(90u, n);
    TEST_ASSERT_EQUAL_HEX8(0x03, sh[4]); // legacy_version 0x0303
    TEST_ASSERT_EQUAL_HEX8(0x03, sh[5]);
    TEST_ASSERT_EQUAL_MEMORY(g_cfg.random, sh + 6, 32);
    TEST_ASSERT_EQUAL_HEX8(0x00, sh[38]); // legacy_session_id_echo: the client sent none
    TEST_ASSERT_EQUAL_HEX8(0x13, sh[39]); // TLS_AES_128_GCM_SHA256
    TEST_ASSERT_EQUAL_HEX8(0x01, sh[40]);
    TEST_ASSERT_EQUAL_HEX8(0x00, sh[41]); // legacy_compression_method
    static const embed_u8 KS_HDR[8] = {0x00, 0x33, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20};
    TEST_ASSERT_EQUAL_MEMORY(KS_HDR, sh + 44, 8);
    static const embed_u8 SV[6] = {0x00, 0x2B, 0x00, 0x02, 0x03, 0x04};
    TEST_ASSERT_EQUAL_MEMORY(SV, sh + SH_SHARE_OFFSET + 32, 6);

    // the share is the public half of the configured ephemeral private key
    embed_u8 want_pub[32];
    x25519.public_key(tw, g_cfg.ephemeral_priv, want_pub);
    TEST_ASSERT_EQUAL_MEMORY(want_pub, sh + SH_SHARE_OFFSET, 32);
}

// The whole handshake, with the client half computed here.
//
// RFC 8446 sec 7.1: the Handshake Secret is HKDF-Extract over the (EC)DHE shared secret. Each traffic secret is
// Derive-Secret of it over a Transcript-Hash, and each end computes that hash alone. RFC 9001 sec 5.1 makes the
// packet keys a pure function of the traffic secret. Thus the packet keys of the two ends agree only when the
// server hashes the same messages in order, with the same shared secret. A compare of the nonce bases
// is a compare of the secrets.
void test_handshake_interop_round_trip(void)
{
    static embed_u8 ks_store[PROTOCORE_TLS13_KS_BORROW];
    static embed_u8 hash_work[IDEMIP_SHA256_STREAM_BYTES];
    static embed_u8 keys_work[PROTOCORE_QUIC_KEYS_BORROW];
    Tls13KeySchedule ks;
    embed_u8 *tr;
    embed_u8 hash[32];

    feed_whole_client_hello(&CH_FULL);
    TEST_ASSERT_EQUAL_INT(QTLS_WAIT_FINISHED, g_qt.state);

    embed_word sh_len = 0;
    QuicTlsServerV.flight_args.qt = &g_qt;
    QuicTlsServerV.flight_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.flight_args.len = &sh_len;
    QuicTlsServer.flight(quic_tls_work);
    const embed_u8 *sh = QuicTlsServerV.bytes;
    embed_word hs_len = 0;
    QuicTlsServerV.flight_args.qt = &g_qt;
    QuicTlsServerV.flight_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.flight_args.len = &hs_len;
    QuicTlsServer.flight(quic_tls_work);
    const embed_u8 *hs = QuicTlsServerV.bytes;

    // the client's (EC)DHE secret, from its own private key and the server's share
    embed_u8 ecdhe[32];
    (void)x25519.shared(tw, g_client_priv, sh + SH_SHARE_OFFSET, ecdhe);

    // Transcript-Hash(ClientHello .. ServerHello)
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (ks_store), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(ks_store)));
    tr = hash_work;
    sha256.begin(tr);
    sha256.take(tr, g_ch, g_ch_len);
    sha256.take(tr, sh, sh_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = hash, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);

    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &ks;
    Tls13KsV.bind.s = ks_store;
    Tls13Ks.early(EMBED_NULL);
    TEST_ASSERT_TRUE(Tls13KsV.ok);
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = hash;
    Tls13Ks.handshake(EMBED_NULL);

    // the Handshake-level packet keys both ends derive from those secrets must agree
    QuicPacketKeys mine;
    QuicCrypto.keys_from_secret(quic_crypto_work, keys_work, ks.s + TLS13_KS_CLIENT_HS, &mine);
    QuicTlsServerV.keys_args.qt = &g_qt;
    QuicTlsServerV.keys_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.keys_args.is_server = EMBED_FALSE;
    QuicTlsServer.keys(quic_tls_work);
    TEST_ASSERT_EQUAL_MEMORY(QuicTlsServerV.pkt_keys->iv, mine.iv, 12);
    QuicCrypto.keys_from_secret(quic_crypto_work, keys_work, ks.s + TLS13_KS_SERVER_HS, &mine);
    QuicTlsServerV.keys_args.qt = &g_qt;
    QuicTlsServerV.keys_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.keys_args.is_server = EMBED_TRUE;
    QuicTlsServer.keys(quic_tls_work);
    TEST_ASSERT_EQUAL_MEMORY(QuicTlsServerV.pkt_keys->iv, mine.iv, 12);

    // the server's Finished, checked against a verify_data computed here over
    // Transcript-Hash(ClientHello .. CertificateVerify) - RFC 8446 sec 4.4.4
    embed_word fin_at = 0;
    for (embed_word i = 0; i < 3; i++)
    {
        sha256.take(tr, hs + fin_at, msg_len(hs + fin_at));
        fin_at += msg_len(hs + fin_at);
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = hash, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);
    embed_u8 verify[32];
    Tls13KsV.bind.ks = &ks;
    Tls13KsV.bind.s = ks_store;
    Tls13KsV.finished_args.base_secret = ks.s + TLS13_KS_SERVER_HS;
    Tls13KsV.finished_args.transcript_hash = hash;
    Tls13KsV.finished_args.out = verify;
    Tls13Ks.finished_mac(EMBED_NULL);
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_FINISHED, hs[fin_at]);
    TEST_ASSERT_EQUAL_UINT(4u + 32u, msg_len(hs + fin_at));
    TEST_ASSERT_EQUAL_MEMORY(verify, hs + fin_at + 4, 32);

    // Transcript-Hash(ClientHello .. server Finished) keys the application secrets
    sha256.take(tr, hs + fin_at, msg_len(hs + fin_at));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = hash, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &ks;
    Tls13KsV.bind.s = ks_store;
    Tls13KsV.step.ch_sfin_hash = hash;
    Tls13Ks.master(EMBED_NULL);
    QuicCrypto.keys_from_secret(quic_crypto_work, keys_work, ks.s + TLS13_KS_CLIENT_AP, &mine);
    QuicTlsServerV.keys_args.qt = &g_qt;
    QuicTlsServerV.keys_args.level = QUIC_ENC_APP;
    QuicTlsServerV.keys_args.is_server = EMBED_FALSE;
    QuicTlsServer.keys(quic_tls_work);
    TEST_ASSERT_EQUAL_MEMORY(QuicTlsServerV.pkt_keys->iv, mine.iv, 12);
    QuicCrypto.keys_from_secret(quic_crypto_work, keys_work, ks.s + TLS13_KS_SERVER_AP, &mine);
    QuicTlsServerV.keys_args.qt = &g_qt;
    QuicTlsServerV.keys_args.level = QUIC_ENC_APP;
    QuicTlsServerV.keys_args.is_server = EMBED_TRUE;
    QuicTlsServer.keys(quic_tls_work);
    TEST_ASSERT_EQUAL_MEMORY(QuicTlsServerV.pkt_keys->iv, mine.iv, 12);

    // the client Finished covers the same transcript, under the handshake secret of the client
    embed_u8 cfin[36 + 4]; // with the head of a message after it
    Tls13KsV.bind.ks = &ks;
    Tls13KsV.bind.s = ks_store;
    Tls13KsV.finished_args.base_secret = ks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = hash;
    Tls13KsV.finished_args.out = cfin + 4;
    Tls13Ks.finished_mac(EMBED_NULL);
    cfin[0] = TLS_HS_FINISHED;
    cfin[1] = 0;
    cfin[2] = 0;
    cfin[3] = 32;
    cfin[36] = TLS_HS_FINISHED; // the server takes no octet after the Finished
    cfin[37] = 0;
    cfin[38] = 0;
    cfin[39] = 0;
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.recv_crypto_args.data = cfin;
    QuicTlsServerV.recv_crypto_args.len = EMBED_SIZEOF(cfin);
    QuicTlsServer.recv_crypto(quic_tls_work);
    TEST_ASSERT_EQUAL_UINT(36u, QuicTlsServerV.n);
    TEST_ASSERT_EQUAL_INT(QTLS_DONE, g_qt.state);
    TEST_ASSERT_TRUE(g_qt.complete);

    // one changed octet in it gives decrypt_error, and the handshake does not complete
    server_start();
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = g_ch;
    QuicTlsServerV.recv_crypto_args.len = g_ch_len;
    QuicTlsServer.recv_crypto(quic_tls_work);
    (void)QuicTlsServerV.n;
    cfin[4] ^= 0x01;
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.recv_crypto_args.data = cfin;
    QuicTlsServerV.recv_crypto_args.len = EMBED_SIZEOF(cfin);
    QuicTlsServer.recv_crypto(quic_tls_work);
    (void)QuicTlsServerV.n;
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(51, g_qt.alert); // decrypt_error, RFC 8446 sec 6.2
}

// The client's transport parameters ride in the RFC 9001 sec 8.2 extension and reach the caller.
void test_rfc9001_peer_transport_parameters(void)
{
    feed_whole_client_hello(&CH_FULL);
    QuicTlsServerV.peer_params_args.qt = &g_qt;
    QuicTlsServer.peer_params(quic_tls_work);
    const QuicTransportParams *p = QuicTlsServerV.peer;
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_EQUAL_UINT64(1048576u, p->initial_max_data);
    TEST_ASSERT_EQUAL_UINT64(8u, p->initial_max_streams_bidi);
    // RFC 9000 sec 18.2 defaults for what the client did not send
    TEST_ASSERT_EQUAL_UINT64(3u, p->ack_delay_exponent);
    TEST_ASSERT_EQUAL_UINT64(25u, p->max_ack_delay);
    TEST_ASSERT_EQUAL_UINT64(2u, p->active_connection_id_limit);
}

// Each capability the profile requires, removed one at a time, with the alert RFC 8446 sec 6.2 (and
// RFC 7301 sec 3.2 for ALPN) assigns to that failure.
void test_negotiation_failures(void)
{
    struct
    {
        ChOpts o;
        embed_u8 alert;
    } CASES[6];
    static const char *const WHY[6] = {"no TLS 1.3",      "no AES-128-GCM-SHA256", "no ed25519",
                                       "no x25519 group", "no key_share",          "no h3 ALPN"};
    for (embed_word i = 0; i < 6; i++)
    {
        CASES[i].o = CH_FULL;
    }
    CASES[0].o.tls13 = EMBED_FALSE;
    CASES[0].alert = 70; // protocol_version
    CASES[1].o.suite = EMBED_FALSE;
    CASES[1].alert = 40; // handshake_failure
    CASES[2].o.ed25519 = EMBED_FALSE;
    CASES[2].alert = 40;
    CASES[3].o.group = EMBED_FALSE;
    CASES[3].alert = 40;
    CASES[4].o.share = EMBED_FALSE;
    CASES[4].alert = 109; // missing_extension, RFC 8446 sec 9.2
    CASES[5].o.alpn_h3 = EMBED_FALSE;
    CASES[5].alert = 120; // no_application_protocol, RFC 7301 sec 3.2

    for (embed_word i = 0; i < 6; i++)
    {
        (void)feed_client_hello(&CASES[i].o);
        TEST_ASSERT_EQUAL_INT_MESSAGE(QTLS_FAILED, g_qt.state, WHY[i]);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(CASES[i].alert, g_qt.alert, WHY[i]);
        embed_word n = 1;
        QuicTlsServerV.flight_args.qt = &g_qt;
        QuicTlsServerV.flight_args.level = QUIC_ENC_HANDSHAKE;
        QuicTlsServerV.flight_args.len = &n;
        QuicTlsServer.flight(quic_tls_work);
        (void)QuicTlsServerV.bytes;
        TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, n, WHY[i]); // the server sends nothing after a failure
    }
}

// RFC 9001 sec 8.2: "endpoints that receive ClientHello or EncryptedExtensions messages without the
// quic_transport_parameters extension MUST close the connection with an error of type 0x016d
// (equivalent to a fatal TLS missing_extension alert)".
void test_rfc9001_missing_transport_parameters(void)
{
    ChOpts o = CH_FULL;
    o.quic_tp = EMBED_FALSE;
    (void)feed_client_hello(&o);
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(109, g_qt.alert); // missing_extension
}

// The CRYPTO stream is a byte stream. Thus the server keeps a run that stops inside a handshake message for the
// next call. It does not parse the bytes after that run in memory.
void test_partial_crypto_is_not_consumed(void)
{
    server_start();
    g_ch_len = build_client_hello(g_ch, &CH_FULL);
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = g_ch;
    QuicTlsServerV.recv_crypto_args.len = 3;
    QuicTlsServer.recv_crypto(quic_tls_work);
    TEST_ASSERT_EQUAL_UINT(0u, QuicTlsServerV.n);
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = g_ch;
    QuicTlsServerV.recv_crypto_args.len = g_ch_len - 1;
    QuicTlsServer.recv_crypto(quic_tls_work);
    TEST_ASSERT_EQUAL_UINT(0u, QuicTlsServerV.n);
    TEST_ASSERT_EQUAL_INT(QTLS_START, g_qt.state);
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = g_ch;
    QuicTlsServerV.recv_crypto_args.len = g_ch_len;
    QuicTlsServer.recv_crypto(quic_tls_work);
    TEST_ASSERT_EQUAL_UINT(g_ch_len, QuicTlsServerV.n);
    TEST_ASSERT_EQUAL_INT(QTLS_WAIT_FINISHED, g_qt.state);
}

// RFC 9001 sec 4.1.3 pairs each handshake message with the encryption level it belongs at. Thus a
// ClientHello at the Handshake level, or a second one after the flight went out, is an
// unexpected_message.
void test_message_at_the_wrong_level_or_state(void)
{
    server_start();
    g_ch_len = build_client_hello(g_ch, &CH_FULL);
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.recv_crypto_args.data = g_ch;
    QuicTlsServerV.recv_crypto_args.len = g_ch_len;
    QuicTlsServer.recv_crypto(quic_tls_work);
    (void)QuicTlsServerV.n;
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(10, g_qt.alert); // unexpected_message

    feed_whole_client_hello(&CH_FULL);
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = g_ch;
    QuicTlsServerV.recv_crypto_args.len = g_ch_len;
    QuicTlsServer.recv_crypto(quic_tls_work);
    (void)QuicTlsServerV.n;
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(10, g_qt.alert);
}

// A message that is not a ClientHello gives decode_error. The server applies no part of it.
void test_malformed_client_hello(void)
{
    static const embed_u8 TRUNCATED[8] = {TLS_HS_CLIENT_HELLO, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00};
    server_start();
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = TRUNCATED;
    QuicTlsServerV.recv_crypto_args.len = EMBED_SIZEOF(TRUNCATED);
    QuicTlsServer.recv_crypto(quic_tls_work);
    TEST_ASSERT_EQUAL_UINT(8u, QuicTlsServerV.n);
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(50, g_qt.alert); // decode_error

    // after the failure, the server takes later bytes and does not parse them
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = TRUNCATED;
    QuicTlsServerV.recv_crypto_args.len = 4;
    QuicTlsServer.recv_crypto(quic_tls_work);
    TEST_ASSERT_EQUAL_UINT(4u, QuicTlsServerV.n);
}

static embed_u8 tls13_msg_work[16]; // the borrow an entry takes; Tls13Msg never reads it

// The bytes that the server owes at @p level, and their count in @p len.
static const embed_u8 *server_flight(int level, embed_word *len)
{
    *len = 0u;
    QuicTlsServerV.flight_args.qt = &g_qt;
    QuicTlsServerV.flight_args.level = level;
    QuicTlsServerV.flight_args.len = len;
    QuicTlsServer.flight(quic_tls_work);
    return QuicTlsServerV.bytes;
}

// Parse the ServerHello or HelloRetryRequest of @p len octets at @p sh into @p out.
static void parse_server_hello(const embed_u8 *sh, embed_word len, Tls13ServerHello *out)
{
    Tls13MsgV.parse_server_hello_args.msg = sh;
    Tls13MsgV.parse_server_hello_args.len = len;
    Tls13MsgV.parse_server_hello_args.out = out;
    Tls13MsgV.parse_server_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_server_hello(tls13_msg_work);
    TEST_ASSERT_TRUE_MESSAGE(Tls13MsgV.ok, "the server sent a ServerHello that does not parse");
}

#if PROTOCORE_ENABLE_PQC_KEX
// The client side of the X25519MLKEM768 share in @p sh: decapsulate the ciphertext, and run X25519 on the public
// key after it (draft-ietf-tls-ecdhe-mlkem sec 4.2). The shared secret is the ML-KEM secret, then the X25519 one.
// Then check that the client and the server derive the same Handshake keys from the transcript hash @p hash.
static void hybrid_keys_agree(const Tls13ServerHello *sh, const embed_u8 *hash)
{
    static embed_u8 ks_store[PROTOCORE_TLS13_KS_BORROW];
    static embed_u8 keys_work[PROTOCORE_QUIC_KEYS_BORROW];
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519MLKEM768, sh->group);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ML_KEM_CIPHER_LEN + 32u, sh->share_len);
    embed_u8 ecdhe[64];
    TEST_ASSERT_TRUE(
        ml_kem.decaps(g_mlkem_work, g_mlkem_dk, IDEMIP_ML_KEM_SECRET_LEN, sh->share, IDEMIP_ML_KEM_CIPHER_LEN, ecdhe));
    TEST_ASSERT_TRUE(x25519.shared(tw, g_client_priv, sh->share + IDEMIP_ML_KEM_CIPHER_LEN, ecdhe + 32));

    Tls13KeySchedule ks;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ks_store, .val = 0u, .bytes = EMBED_SIZEOF(ks_store));
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &ks;
    Tls13KsV.bind.s = ks_store;
    Tls13Ks.early(EMBED_NULL);
    TEST_ASSERT_TRUE(Tls13KsV.ok);
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = hash;
    Tls13Ks.handshake(EMBED_NULL);

    QuicPacketKeys mine;
    QuicCrypto.keys_from_secret(quic_crypto_work, keys_work, ks.s + TLS13_KS_SERVER_HS, &mine);
    QuicTlsServerV.keys_args.qt = &g_qt;
    QuicTlsServerV.keys_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.keys_args.is_server = EMBED_TRUE;
    QuicTlsServer.keys(quic_tls_work);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(mine.iv, QuicTlsServerV.pkt_keys->iv, 12, "the two ends hold other keys");
}
#endif

// Each env of this suite registers the cases below. A build with no X25519MLKEM768 ignores them.

// draft-ietf-tls-ecdhe-mlkem sec 4: a client that sends an X25519MLKEM768 share gets the hybrid group. The server
// share is the ML-KEM-768 ciphertext, then its X25519 key, and both ends derive the same Handshake keys.
void test_pqc_the_hybrid_share_gives_the_same_keys_on_both_ends(void)
{
#if PROTOCORE_ENABLE_PQC_KEX
    ChOpts o = CH_FULL;
    o.pqc_group = EMBED_TRUE;
    o.pqc_share = EMBED_TRUE;
    feed_whole_client_hello(&o);
    TEST_ASSERT_EQUAL_INT(QTLS_WAIT_FINISHED, g_qt.state);
    embed_word sh_len = 0u;
    const embed_u8 *sh = server_flight(QUIC_ENC_INITIAL, &sh_len);
    Tls13ServerHello parsed;
    parse_server_hello(sh, sh_len, &parsed);
    TEST_ASSERT_FALSE(parsed.is_hrr);

    static embed_u8 hash_work[IDEMIP_SHA256_STREAM_BYTES];
    embed_u8 hash[32];
    sha256.begin(hash_work);
    sha256.take(hash_work, g_ch, g_ch_len);
    sha256.take(hash_work, sh, sh_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = hash, .at = sha256.finish(hash_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    hybrid_keys_agree(&parsed, hash);
#else
    TEST_IGNORE_MESSAGE("the build has no X25519MLKEM768");
#endif
}

// A client can send an x25519 share beside the hybrid share, with a key of its own. OpenSSL 3.5 does. The server must
// take the X25519 key inside the hybrid share, or the two ends derive other keys.
void test_pqc_the_hybrid_takes_its_own_x25519_key(void)
{
#if PROTOCORE_ENABLE_PQC_KEX
    ChOpts o = CH_FULL;
    o.pqc_group = EMBED_TRUE;
    o.pqc_share = EMBED_TRUE;
    o.x25519_other = EMBED_TRUE;
    feed_whole_client_hello(&o);
    TEST_ASSERT_EQUAL_INT(QTLS_WAIT_FINISHED, g_qt.state);
    embed_word sh_len = 0u;
    const embed_u8 *sh = server_flight(QUIC_ENC_INITIAL, &sh_len);
    Tls13ServerHello parsed;
    parse_server_hello(sh, sh_len, &parsed);
    TEST_ASSERT_FALSE(parsed.is_hrr);

    static embed_u8 hash_work[IDEMIP_SHA256_STREAM_BYTES];
    embed_u8 hash[32];
    sha256.begin(hash_work);
    sha256.take(hash_work, g_ch, g_ch_len);
    sha256.take(hash_work, sh, sh_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = hash, .at = sha256.finish(hash_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    hybrid_keys_agree(&parsed, hash);
#else
    TEST_IGNORE_MESSAGE("the build has no X25519MLKEM768");
#endif
}

// RFC 8446 sec 4.1.4: a client that offers X25519MLKEM768 with no share for it gets one HelloRetryRequest. The
// request names that group. Sec 4.4.1: the transcript then starts with message_hash, the hash of ClientHello1. A
// second ClientHello with the hybrid share completes, and both ends derive the same keys from that transcript.
// RFC 9001 sec 4.1.3: the Initial CRYPTO stream is one byte stream. Thus the ServerHello follows the HelloRetryRequest
// in it.
void test_pqc_a_hello_retry_request_asks_for_the_hybrid_share(void)
{
#if PROTOCORE_ENABLE_PQC_KEX
    ChOpts o = CH_FULL;
    o.pqc_group = EMBED_TRUE;
    static embed_u8 ch1[2048];
    const embed_word ch1_len = feed_client_hello(&o);
    TEST_ASSERT_EQUAL_UINT(g_ch_len, ch1_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ch1, .src = g_ch, .bytes = ch1_len);
    TEST_ASSERT_EQUAL_INT(QTLS_START, g_qt.state);
    embed_word hrr_len = 0u;
    const embed_u8 *hrr_at = server_flight(QUIC_ENC_INITIAL, &hrr_len);
    static embed_u8 hrr[512];
    TEST_ASSERT_TRUE(hrr_len > 0u && hrr_len <= EMBED_SIZEOF(hrr));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hrr, .src = hrr_at, .bytes = hrr_len);
    Tls13ServerHello parsed;
    parse_server_hello(hrr, hrr_len, &parsed);
    TEST_ASSERT_TRUE(parsed.is_hrr);
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519MLKEM768, parsed.group);

    o.pqc_share = EMBED_TRUE;
    g_ch_len = build_client_hello(g_ch, &o);
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = g_ch;
    QuicTlsServerV.recv_crypto_args.len = g_ch_len;
    QuicTlsServer.recv_crypto(quic_tls_work);
    TEST_ASSERT_EQUAL_UINT(g_ch_len, QuicTlsServerV.n);
    TEST_ASSERT_EQUAL_INT(QTLS_WAIT_FINISHED, g_qt.state);
    embed_word stream_len = 0u;
    const embed_u8 *stream = server_flight(QUIC_ENC_INITIAL, &stream_len);
    TEST_ASSERT_TRUE(stream_len > hrr_len);
    TEST_ASSERT_EQUAL_MEMORY(hrr, stream, hrr_len);
    const embed_u8 *const sh = stream + hrr_len;
    const embed_word sh_len = stream_len - hrr_len;
    parse_server_hello(sh, sh_len, &parsed);
    TEST_ASSERT_FALSE(parsed.is_hrr);

    // message_hash (sec 4.4.1): handshake type 254, a length of Hash.length, then Hash(ClientHello1).
    static embed_u8 hash_work[IDEMIP_SHA256_STREAM_BYTES];
    embed_u8 mh[4u + 32u] = {254u, 0u, 0u, 32u};
    sha256.begin(hash_work);
    sha256.take(hash_work, ch1, ch1_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = mh + 4, .at = sha256.finish(hash_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    embed_u8 hash[32];
    sha256.begin(hash_work);
    sha256.take(hash_work, mh, EMBED_SIZEOF(mh));
    sha256.take(hash_work, hrr, hrr_len);
    sha256.take(hash_work, g_ch, g_ch_len);
    sha256.take(hash_work, sh, sh_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = hash, .at = sha256.finish(hash_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    hybrid_keys_agree(&parsed, hash);
#else
    TEST_IGNORE_MESSAGE("the build has no X25519MLKEM768");
#endif
}

// RFC 8446 sec 4.1.4: the server sends one HelloRetryRequest. A second ClientHello that still has no hybrid share is
// a handshake_failure. Thus a client cannot hold the server in a loop.
void test_pqc_a_second_hello_with_no_hybrid_share_fails(void)
{
#if PROTOCORE_ENABLE_PQC_KEX
    ChOpts o = CH_FULL;
    o.pqc_group = EMBED_TRUE;
    (void)feed_client_hello(&o);
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519MLKEM768, g_qt.hrr_group);
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = g_ch;
    QuicTlsServerV.recv_crypto_args.len = g_ch_len;
    QuicTlsServer.recv_crypto(quic_tls_work);
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(40, g_qt.alert); // handshake_failure
#else
    TEST_IGNORE_MESSAGE("the build has no X25519MLKEM768");
#endif
}

// Give the server one more ClientHello with the options @p o, after a HelloRetryRequest.
static void second_client_hello(const ChOpts *o)
{
    g_ch_len = build_client_hello(g_ch, o);
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = g_ch;
    QuicTlsServerV.recv_crypto_args.len = g_ch_len;
    QuicTlsServer.recv_crypto(quic_tls_work);
}

// RFC 8446 sec 4.1.1: "If the server selects an (EC)DHE group and the client did not offer a compatible "key_share"
// extension in the initial ClientHello, the server MUST respond with a HelloRetryRequest". Sec 4.4.1: the transcript
// then starts with message_hash, the hash of the first ClientHello.
void test_rfc8446_s4_1_1_a_hello_with_no_share_gets_a_retry_request(void)
{
    static embed_u8 hash_work[IDEMIP_SHA256_STREAM_BYTES];
    embed_u8 mh[4u + 32u] = {254u, 0u, 0u, 32u}; // message_hash (sec 4.4.1), and the length of a hash
    embed_u8 hrr[128];
    embed_u8 hash[32];
    embed_word hrr_len = 0u;
    embed_word stream_len = 0u;
    embed_word hs_len = 0u;
    Tls13ServerHello parsed;
    ChOpts o = CH_FULL;
    o.share = EMBED_FALSE;
    o.empty_share = EMBED_TRUE;
    (void)feed_client_hello(&o);
    TEST_ASSERT_EQUAL_INT(QTLS_START, g_qt.state);
    sha256.begin(hash_work);
    sha256.take(hash_work, g_ch, g_ch_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = mh + 4, .at = sha256.finish(hash_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    const embed_u8 *const first = server_flight(QUIC_ENC_INITIAL, &hrr_len);
    TEST_ASSERT_TRUE(hrr_len > 0u && hrr_len <= EMBED_SIZEOF(hrr));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hrr, .src = first, .bytes = hrr_len);
    parse_server_hello(hrr, hrr_len, &parsed);
    TEST_ASSERT_TRUE(parsed.is_hrr);
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519, parsed.group);

    second_client_hello(&CH_FULL);
    TEST_ASSERT_EQUAL_INT(QTLS_WAIT_FINISHED, g_qt.state);
    const embed_u8 *const stream = server_flight(QUIC_ENC_INITIAL, &stream_len);
    TEST_ASSERT_TRUE(stream_len > hrr_len);
    TEST_ASSERT_EQUAL_MEMORY(hrr, stream, hrr_len);
    parse_server_hello(stream + hrr_len, stream_len - hrr_len, &parsed);
    TEST_ASSERT_FALSE(parsed.is_hrr);
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519, parsed.group);
    sha256.begin(hash_work);
    sha256.take(hash_work, mh, EMBED_SIZEOF(mh));
    sha256.take(hash_work, hrr, hrr_len);
    sha256.take(hash_work, g_ch, g_ch_len);
    sha256.take(hash_work, stream + hrr_len, stream_len - hrr_len);
    const embed_u8 *const handshake = server_flight(QUIC_ENC_HANDSHAKE, &hs_len);
    sha256.take(hash_work, handshake, hs_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = hash, .at = sha256.finish(hash_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(hash, g_qt.hs_finished_hash, EMBED_SIZEOF(hash));
}

// RFC 8446 sec 4.1.4: a client answers the one HelloRetryRequest with a share for its group. A second ClientHello that
// has no such share, or that has another group, ends the handshake.
void test_rfc8446_s4_1_4_a_client_that_strays_from_the_retry_request_fails(void)
{
    ChOpts o = CH_FULL;
    o.share = EMBED_FALSE;
    o.empty_share = EMBED_TRUE;
    (void)feed_client_hello(&o);
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519, g_qt.hrr_group);
    second_client_hello(&o);
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(40, g_qt.alert); // handshake_failure
#if PROTOCORE_ENABLE_PQC_KEX
    o = CH_FULL;
    o.pqc_group = EMBED_TRUE;
    (void)feed_client_hello(&o);
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519MLKEM768, g_qt.hrr_group);
    second_client_hello(&CH_FULL);
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(40, g_qt.alert);
#endif
}

// RFC 9001 sec 8.2 and RFC 9000 sec 7.4: transport parameters that do not decode end the handshake.
void test_transport_parameters_that_do_not_decode_are_refused(void)
{
    static const embed_u8 HEAD[2] = {TLS_EXT_QUIC_TRANSPORT_PARAMS >> 8, TLS_EXT_QUIC_TRANSPORT_PARAMS & 0xFF};
    server_start();
    g_ch_len = build_client_hello(g_ch, &CH_FULL);
    embed_word at = g_ch_len;
    do
    {
        at--; // the extension is the last one
        TEST_ASSERT_TRUE(at > 0u);
    } while (!protocore_octets_eq(g_ch + at, HEAD, EMBED_SIZEOF(HEAD)));
    g_ch[at + 5] = 0x3Fu; // the length of the first parameter is past the end
    for (embed_word i = at + 6u; i < g_ch_len; i++)
    {
        g_ch[i] = 0xFFu;
    }
    (void)feed_built();
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(47, g_qt.alert); // illegal_parameter
    QuicTlsServerV.peer_params_args.qt = &g_qt;
    QuicTlsServer.peer_params(quic_tls_work);
    TEST_ASSERT_NULL(QuicTlsServerV.peer);
}

// Write zero over each copy of the client's X25519 key in g_ch. The point of 32 zero octets has a small order.
static void zero_the_x25519_key(void)
{
    embed_word found = 0u;
    for (embed_word at = 0u; at + EMBED_SIZEOF(g_client_pub) <= g_ch_len; at++)
    {
        if (protocore_octets_eq(g_ch + at, g_client_pub, 32u))
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = g_ch + at, .val = 0u, .bytes = 32u);
            found++;
        }
    }
    TEST_ASSERT_TRUE(found > 0u);
}

// RFC 8446 sec 7.4.2: a shared secret of zero octets comes from a key of small order, and it ends the handshake.
void test_a_key_share_of_small_order_is_refused(void)
{
    server_start();
    g_ch_len = build_client_hello(g_ch, &CH_FULL);
    zero_the_x25519_key();
    (void)feed_built();
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(47, g_qt.alert); // illegal_parameter
#if PROTOCORE_ENABLE_PQC_KEX
    ChOpts o = CH_FULL;
    o.pqc_group = EMBED_TRUE;
    o.pqc_share = EMBED_TRUE;
    server_start();
    g_ch_len = build_client_hello(g_ch, &o);
    zero_the_x25519_key();
    (void)feed_built();
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(47, g_qt.alert);
#endif
}

// FIPS 203 sec 7.2: an encapsulation key with a coefficient past the modulus is no key. A hybrid share for a group that
// the client does not offer is no offer of the hybrid.
void test_pqc_a_wrong_hybrid_share(void)
{
#if PROTOCORE_ENABLE_PQC_KEX
    ChOpts o = CH_FULL;
    o.pqc_group = EMBED_TRUE;
    o.pqc_share = EMBED_TRUE;
    server_start();
    g_ch_len = build_client_hello(g_ch, &o);
    embed_word at = 0u;
    while (!protocore_octets_eq(g_ch + at, g_mlkem_ek, 32u))
    {
        at++;
        TEST_ASSERT_TRUE(at + 32u < g_ch_len);
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_ch + at, .val = 0xFFu, .bytes = 3u);
    (void)feed_built();
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(47, g_qt.alert); // illegal_parameter

    o.pqc_group = EMBED_FALSE;
    (void)feed_client_hello(&o);
    TEST_ASSERT_EQUAL_INT(QTLS_WAIT_FINISHED, g_qt.state); // X25519 alone
#else
    TEST_IGNORE_MESSAGE("the build has no X25519MLKEM768");
#endif
}

// The Handshake flight has a buffer of PROTOCORE_H3_CRYPTO_BUF octets. A certificate that leaves no room for itself,
// for the CertificateVerify or for the Finished ends the handshake. The largest one that fits gives the whole flight.
void test_a_certificate_that_does_not_fit_ends_the_handshake(void)
{
    static embed_u8 cert[PROTOCORE_H3_CRYPTO_BUF + 1];
    (void)feed_client_hello(&CH_FULL);
    const embed_word others =
        g_qt.flight_hs_len - EMBED_SIZEOF(CERT_DER); // each octet of the flight that is no certificate
    const embed_word room = PROTOCORE_H3_CRYPTO_BUF - others;
    const embed_word size[5] = {room, room + 1u, room + 36u, room + 36u + 68u, EMBED_SIZEOF(cert)};
    for (embed_word i = 0u; i < 5u; i++)
    {
        server_start();
        g_qt.cfg.cert_der = cert;
        g_qt.cfg.cert_len = size[i];
        g_ch_len = build_client_hello(g_ch, &CH_FULL);
        (void)feed_built();
        TEST_ASSERT_EQUAL_INT(i == 0u ? QTLS_WAIT_FINISHED : QTLS_FAILED, g_qt.state);
        if (i == 0u)
        {
            TEST_ASSERT_EQUAL_UINT(PROTOCORE_H3_CRYPTO_BUF, g_qt.flight_hs_len);
        }
        else
        {
            TEST_ASSERT_EQUAL_UINT8(80, g_qt.alert); // internal_error
        }
    }
}

// A Finished of another length gives decode_error. Another message in its place gives unexpected_message.
void test_a_finished_of_a_wrong_length_is_refused(void)
{
    static const embed_u8 SHORT_FINISHED[5] = {TLS_HS_FINISHED, 0, 0, 1, 0};
    static const embed_u8 OTHER[5] = {TLS_HS_CERTIFICATE, 0, 0, 1, 0};
    const embed_u8 *const EACH[2] = {SHORT_FINISHED, OTHER};
    static const embed_u8 ALERT[2] = {50, 10}; // decode_error, unexpected_message
    for (embed_word i = 0u; i < 2u; i++)
    {
        (void)feed_client_hello(&CH_FULL);
        QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_HANDSHAKE;
        QuicTlsServerV.recv_crypto_args.data = EACH[i];
        QuicTlsServerV.recv_crypto_args.len = 5u;
        QuicTlsServer.recv_crypto(quic_tls_work);
        TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
        TEST_ASSERT_EQUAL_UINT8(ALERT[i], g_qt.alert);
    }
    // At the Initial level the first message is a ClientHello.
    server_start();
    QuicTlsServerV.recv_crypto_args.qt = &g_qt;
    QuicTlsServerV.recv_crypto_args.level = QUIC_ENC_INITIAL;
    QuicTlsServerV.recv_crypto_args.data = OTHER;
    QuicTlsServer.recv_crypto(quic_tls_work);
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
}

// No flight has the level of the application, and no key is there before its step of the handshake.
void test_a_level_with_no_flight_and_no_key(void)
{
    embed_word n = 1u;
    server_start();
    QuicTlsServerV.flight_args.qt = &g_qt;
    QuicTlsServerV.flight_args.level = QUIC_ENC_APP;
    QuicTlsServerV.flight_args.len = &n;
    QuicTlsServer.flight(quic_tls_work);
    TEST_ASSERT_EQUAL_UINT(0u, n);
    TEST_ASSERT_NULL(QuicTlsServerV.bytes);
    static const int LEVEL[3] = {QUIC_ENC_INITIAL, QUIC_ENC_HANDSHAKE, QUIC_ENC_APP};
    for (embed_word i = 0u; i < 3u; i++)
    {
        QuicTlsServerV.keys_args.qt = &g_qt;
        QuicTlsServerV.keys_args.level = LEVEL[i];
        QuicTlsServerV.keys_args.is_server = EMBED_TRUE;
        QuicTlsServer.keys(quic_tls_work);
        TEST_ASSERT_NULL(QuicTlsServerV.pkt_keys);
    }
}

// RFC 9000 sec 7.3: a client sends its Source Connection ID as initial_source_connection_id. Sec 18.2: it sends no
// parameter of a server. Each of these faults is TRANSPORT_PARAMETER_ERROR.
void test_the_parameters_of_the_client_must_match(void)
{
    ChOpts each[4] = {CH_FULL, CH_FULL, CH_FULL, CH_FULL};
    each[0].no_scid = EMBED_TRUE;
    each[1].short_scid = EMBED_TRUE;
    each[2].other_scid = EMBED_TRUE;
    each[3].server_param = EMBED_TRUE;
    for (embed_word i = 0u; i < 4u; i++)
    {
        (void)feed_client_hello(&each[i]);
        TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
        TEST_ASSERT_EQUAL_HEX8(PROTOCORE_QUIC_ERR_PARAMETER, g_qt.transport_error);
    }
    ChOpts o = CH_FULL;
    o.tls13 = EMBED_FALSE;
    (void)feed_client_hello(&o);
    TEST_ASSERT_EQUAL_HEX8(0u, g_qt.transport_error);
}

// A limit of the server past 62 bits has no varint (RFC 9000 sec 16). The handshake then fails.
void test_a_limit_of_the_server_past_62_bits_fails(void)
{
    server_start();
    g_qt.cfg.params.initial_max_data = 0xFFFFFFFFFFFFFFFFull;
    g_ch_len = build_client_hello(g_ch, &CH_FULL);
    (void)feed_built();
    TEST_ASSERT_EQUAL_INT(QTLS_FAILED, g_qt.state);
    TEST_ASSERT_EQUAL_UINT8(80, g_qt.alert); // internal_error
}
