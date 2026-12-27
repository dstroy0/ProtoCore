// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the X25519MLKEM768 group of the TLS 1.3 stream handshake driver (network_drivers/tls/tls.h).
//
// draft-ietf-tls-ecdhe-mlkem sec 4 gives the group. The share of the client is the ML-KEM-768 encapsulation key, then
// an X25519 key. The share of the server is the ML-KEM-768 ciphertext, then an X25519 key. The secret is the ML-KEM
// secret, then the X25519 secret.
//
// The client of each case is the test itself. It holds a real ML-KEM-768 pair from fixed seeds (FIPS 203 sec 7.1),
// decapsulates the ciphertext of the server, and runs its own key schedule. A record of the server that opens under the
// keys of the client proves that the two ends hold the same secret.
//
// The client also sends an X25519 share of its own, with a key that is not the X25519 key of the hybrid. The
// ClientHello of OpenSSL 3.5 does the same. A server that takes the wrong X25519 key derives other keys, and the case
// fails.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/record/record.h"
#include "network_drivers/tls/tls.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/crypto/pqc/ml_kem.h"
#include "src/sha256.h"

#include <unity.h>

static embed_u8 tls13_msg_work[16]; // the borrow an entry takes; Tls13Msg never reads it

// RFC 8032 sec 7.1 TEST 1: SECRET KEY and the PUBLIC KEY it produces.
static const embed_u8 SERVER_ED_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                            0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                            0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
static const embed_u8 SERVER_ED_PUB[32] = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
                                           0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
                                           0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};

// RFC 8446 sec 4.1.3: the Random of a HelloRetryRequest is SHA-256("HelloRetryRequest").
static const embed_u8 HRR_RANDOM[32] = {0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                        0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                        0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};

// RFC 8446 sec 6.2 AlertDescription code points.
#define ALERT_UNEXPECTED_MESSAGE 10
#define ALERT_ILLEGAL_PARAMETER 47

// The ClientHello extensions of sec 4.2 that a case puts in.
//
// CH_HYBRID_GROUP: supported_groups lists X25519MLKEM768 first.
// CH_HYBRID_SHARE: key_share holds an X25519MLKEM768 entry.
// CH_X25519_SHARE: key_share holds an x25519 entry, with a key of its own.
// CH_BAD_EK: the ML-KEM-768 key fails the modulus check of FIPS 203 sec 7.2.
#define CH_HYBRID_GROUP 1u
#define CH_HYBRID_SHARE 2u
#define CH_X25519_SHARE 4u
#define CH_BAD_EK 8u

static TlsConn g_conn;
static TlsConnConfig g_cfg;
static embed_u8 g_server_priv[32];
static embed_u8 g_server_random[32];
static embed_u8 g_srv_out[PROTOCORE_TLS_SEAM_OUT_CAP];

// The client: the ML-KEM-768 pair, the X25519 key of the hybrid, and the X25519 key of the classical share.
static embed_u8 g_mlkem_ek[IDEMIP_ML_KEM_PUBLIC_LEN];
static embed_u8 g_mlkem_dk[IDEMIP_ML_KEM_SECRET_LEN];
static embed_u8 g_mlkem_work[IDEMIP_ML_KEM_WORK_BYTES];
static embed_u8 g_hybrid_priv[32];
static embed_u8 g_hybrid_pub[32];
static embed_u8 g_classical_priv[32];
static embed_u8 g_classical_pub[32];
static embed_u8 g_curve_work[IDEMIP_X25519_WORK_BYTES];

static embed_u8 g_cli_ks_bytes[PROTOCORE_TLS13_KS_BORROW] __attribute__((aligned(8)));
static embed_u8 g_cli_hash_work[IDEMIP_SHA256_STREAM_BYTES] __attribute__((aligned(4)));
static Tls13KeySchedule g_cli_ks;
static TlsRecordKeys g_cli_hs_rx;
static TlsRecordKeys g_cli_hs_tx;

static embed_u8 g_ch[2048];
static embed_u8 g_rec[2048];
static embed_u8 g_pt[2048];

// The octets that ML-KEM draws in this suite. Each call gives the same ones, thus a run repeats.
static embed_bool fixed_octets(embed_u8 *out, embed_size len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0x3Cu, .bytes = len);
    return EMBED_TRUE;
}

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_cfg, .val = 0u, .bytes = EMBED_SIZEOF(g_cfg));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_cli_ks, .val = 0u, .bytes = EMBED_SIZEOF(g_cli_ks));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_cli_ks_bytes, .val = 0u, .bytes = EMBED_SIZEOF(g_cli_ks_bytes));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_cli_hs_rx, .val = 0u, .bytes = EMBED_SIZEOF(g_cli_hs_rx));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_cli_hs_tx, .val = 0u, .bytes = EMBED_SIZEOF(g_cli_hs_tx));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_server_priv, .val = 0x77u, .bytes = EMBED_SIZEOF(g_server_priv));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_server_random, .val = 0x5Au, .bytes = EMBED_SIZEOF(g_server_random));
    g_cfg.ed25519_seed = SERVER_ED_SEED;
    g_cfg.ed25519_pub = SERVER_ED_PUB;
    g_cfg.ephemeral_priv = g_server_priv;
    g_cfg.random = g_server_random;
#if PROTOCORE_ENABLE_PQC_KEX
    g_cfg.draw = fixed_octets;

    embed_u8 d[32];
    embed_u8 z[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = d, .val = 0x11u, .bytes = EMBED_SIZEOF(d));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = z, .val = 0x22u, .bytes = EMBED_SIZEOF(z));
    TEST_ASSERT_TRUE(ml_kem.generate(g_mlkem_work, fixed_octets, g_mlkem_ek, g_mlkem_dk));
#endif
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_hybrid_priv, .val = 0x33u, .bytes = EMBED_SIZEOF(g_hybrid_priv));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_classical_priv, .val = 0x44u, .bytes = EMBED_SIZEOF(g_classical_priv));
    x25519.public_key(g_curve_work, g_hybrid_priv, g_hybrid_pub);
    x25519.public_key(g_curve_work, g_classical_priv, g_classical_pub);
}

void tearDown(void)
{
}

static void put16(embed_u8 *out, embed_word *at, embed_u16 value)
{
    out[*at] = (embed_u8)(value >> 8);
    out[*at + 1u] = (embed_u8)value;
    *at += 2u;
}

static void put_bytes(embed_u8 *out, embed_word *at, const embed_u8 *bytes, embed_word len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + *at, .src = bytes, .bytes = len);
    *at += len;
}

static embed_u16 be16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | (embed_u16)p[1]);
}

// A ClientHello of RFC 8446 sec 4.1.2, with the parts that @p parts names. Each hello offers x25519 and ed25519, and
// TLS_AES_128_GCM_SHA256.
static embed_word build_client_hello(embed_u8 *out, unsigned parts)
{
    embed_word at = 0u;
    out[at++] = TLS_HS_CLIENT_HELLO;
    const embed_word body_at = at;
    at += 3u;
    put16(out, &at, 0x0303u);
    for (embed_word k = 0u; k < 32u; k++)
    {
        out[at++] = (embed_u8)(0xA0u + k);
    }
    out[at++] = 0u;
    put16(out, &at, 2u);
    put16(out, &at, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    out[at++] = 1u;
    out[at++] = 0u;
    const embed_word ext_at = at;
    at += 2u;

    put16(out, &at, 0x002Bu); // supported_versions (sec 4.2.1)
    put16(out, &at, 3u);
    out[at++] = 2u;
    put16(out, &at, TLS_VERSION_1_3);

    const embed_bool hybrid_group = (parts & CH_HYBRID_GROUP) != 0u;
    put16(out, &at, 0x000Au); // supported_groups (sec 4.2.7)
    put16(out, &at, hybrid_group ? 6u : 4u);
    put16(out, &at, hybrid_group ? 4u : 2u);
    if (hybrid_group)
    {
        put16(out, &at, TLS_GROUP_X25519MLKEM768);
    }
    put16(out, &at, TLS_GROUP_X25519);

    put16(out, &at, 0x000Du); // signature_algorithms (sec 4.2.3)
    put16(out, &at, 4u);
    put16(out, &at, 2u);
    put16(out, &at, TLS_SIG_ED25519);

    put16(out, &at, 0x0014u); // server_certificate_type (RFC 7250 sec 3): RawPublicKey
    put16(out, &at, 2u);
    put16(out, &at, 0x0102u);

    const embed_word hybrid_entry = ((parts & CH_HYBRID_SHARE) != 0u) ? 4u + IDEMIP_ML_KEM_PUBLIC_LEN + 32u : 0u;
    const embed_word classical_entry = ((parts & CH_X25519_SHARE) != 0u) ? 4u + 32u : 0u;
    if (hybrid_entry + classical_entry > 0u)
    {
        put16(out, &at, 0x0033u); // key_share (sec 4.2.8)
        put16(out, &at, (embed_u16)(2u + hybrid_entry + classical_entry));
        put16(out, &at, (embed_u16)(hybrid_entry + classical_entry));
    }
    if (hybrid_entry > 0u)
    {
        put16(out, &at, TLS_GROUP_X25519MLKEM768);
        put16(out, &at, (embed_u16)(IDEMIP_ML_KEM_PUBLIC_LEN + 32u));
        const embed_word ek_at = at;
        put_bytes(out, &at, g_mlkem_ek, IDEMIP_ML_KEM_PUBLIC_LEN);
        if ((parts & CH_BAD_EK) != 0u)
        {
            // FIPS 203 sec 7.2: the first 12 bits decode to 4095, past q - 1 = 3328.
            out[ek_at] = 0xFFu;
            out[ek_at + 1u] = 0xFFu;
        }
        put_bytes(out, &at, g_hybrid_pub, 32u);
    }
    if (classical_entry > 0u)
    {
        put16(out, &at, TLS_GROUP_X25519);
        put16(out, &at, 32u);
        put_bytes(out, &at, g_classical_pub, 32u);
    }

    const embed_word ext_len = at - ext_at - 2u;
    out[ext_at] = (embed_u8)(ext_len >> 8);
    out[ext_at + 1u] = (embed_u8)ext_len;
    const embed_word body_len = at - body_at - 3u;
    out[body_at] = (embed_u8)(body_len >> 16);
    out[body_at + 1u] = (embed_u8)(body_len >> 8);
    out[body_at + 2u] = (embed_u8)body_len;
    return at;
}

static void init_server(void)
{
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = &g_cfg;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
}

// Wraps @p msg in a TLSPlaintext record (sec 5.1), and gives the record to the server. The result is the count of
// octets that the server wrote to g_srv_out, 0, or -1 for a failure.
static int feed_handshake(const embed_u8 *msg, embed_word len)
{
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.plain.fragment = msg;
    TlsRecordV.plain.frag_len = len;
    TlsRecordV.out_args.out = g_rec;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_rec);
    TlsRecord.plaintext_build(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsRecordV.n > 0u);
    TEST_ASSERT_TRUE(TlsRecordV.n <= PROTOCORE_TLS_CONN_REC_CAP);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_conn.rx, .src = g_rec, .bytes = TlsRecordV.n);
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.io.rx_len = TlsRecordV.n;
    TlsConnectionV.out_args.out = g_srv_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_srv_out);
    TlsConnection.process(EMBED_NULL);
    return TlsConnectionV.i32;
}

static embed_u8 server_alert(void)
{
    TlsConnectionV.conn = &g_conn;
    TlsConnection.alert(EMBED_NULL);
    return TlsConnectionV.u8;
}

// The first record of g_srv_out, in the clear: its fragment and the length of the whole record.
static const embed_u8 *first_plaintext(embed_word *frag_len, embed_word *rec_len)
{
    static TlsPlaintext view;
    TlsRecordV.sealed.rec = g_srv_out;
    TlsRecordV.sealed.rec_len = EMBED_SIZEOF(g_srv_out);
    TlsRecordV.plain.view = &view;
    TlsRecord.plaintext_parse(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsRecordV.n > 0u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_HANDSHAKE, view.content_type);
    *frag_len = view.frag_len;
    *rec_len = TlsRecordV.n;
    return view.fragment;
}

static void parse_server_hello(const embed_u8 *msg, embed_word len, Tls13ServerHello *out)
{
    Tls13MsgV.parse_server_hello_args.msg = msg;
    Tls13MsgV.parse_server_hello_args.len = len;
    Tls13MsgV.parse_server_hello_args.out = out;
    Tls13MsgV.parse_server_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_server_hello(tls13_msg_work);
    TEST_ASSERT_TRUE_MESSAGE(Tls13MsgV.ok, "the server sent a ServerHello that does not parse");
}

static void cli_keys(TlsRecordKeys *keys, const embed_u8 *secret)
{
    TlsRecordV.key.keys = keys;
    TlsRecordV.key.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
    TlsRecordV.key.secret = secret;
    TlsRecord.keys_derive(EMBED_NULL);
}

#if PROTOCORE_ENABLE_PQC_KEX
// The client half of the hybrid. It decapsulates the ciphertext of @p sh and runs X25519 on the key after it
// (draft-ietf-tls-ecdhe-mlkem sec 4.2). Then it runs the key schedule over the transcript in g_cli_hash_work, and
// opens each record of the server flight after the ServerHello at @p off. The flight is EncryptedExtensions,
// Certificate, CertificateVerify, Finished (RFC 8446 sec 4.4.1).
static void client_opens_the_flight(const Tls13ServerHello *sh, embed_word off, embed_word wrote)
{
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519MLKEM768, sh->group);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ML_KEM_CIPHER_LEN + 32u, sh->share_len);
    embed_u8 ecdhe[IDEMIP_ML_KEM_SHARED_LEN + 32u];
    TEST_ASSERT_TRUE(
        ml_kem.decaps(g_mlkem_work, g_mlkem_dk, IDEMIP_ML_KEM_SECRET_LEN, sh->share, IDEMIP_ML_KEM_CIPHER_LEN, ecdhe));
    TEST_ASSERT_TRUE(x25519.shared(g_curve_work, g_hybrid_priv, sh->share + IDEMIP_ML_KEM_CIPHER_LEN,
                                   ecdhe + IDEMIP_ML_KEM_SHARED_LEN));

    embed_u8 ch_sh_hash[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ch_sh_hash, .at = sha256.finish(g_cli_hash_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &g_cli_ks;
    Tls13KsV.bind.s = g_cli_ks_bytes;
    Tls13Ks.early(EMBED_NULL);
    TEST_ASSERT_TRUE(Tls13KsV.ok);
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = ch_sh_hash;
    Tls13Ks.handshake(EMBED_NULL);
    cli_keys(&g_cli_hs_rx, g_cli_ks.s + TLS13_KS_SERVER_HS);

    static const embed_u8 FLIGHT[4] = {TLS_HS_ENCRYPTED_EXTENSIONS, TLS_HS_CERTIFICATE, TLS_HS_CERTIFICATE_VERIFY,
                                       TLS_HS_FINISHED};
    embed_word seen = 0u;
    while (off < wrote)
    {
        const embed_word whole = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + (embed_word)be16(g_srv_out + off + 3u);
        TEST_ASSERT_TRUE(off + whole <= wrote);
        TlsCiphertext info;
        TlsRecordV.key.keys = &g_cli_hs_rx;
        TlsRecordV.sealed.rec = g_srv_out + off;
        TlsRecordV.sealed.rec_len = whole;
        TlsRecordV.sealed.info = &info;
        TlsRecordV.out_args.out = g_pt;
        TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_pt);
        TlsRecord.unprotect(EMBED_NULL);
        TEST_ASSERT_TRUE_MESSAGE(TlsRecordV.ok, "the two ends hold other handshake keys");
        TEST_ASSERT_TRUE(seen < EMBED_SIZEOF(FLIGHT));
        TEST_ASSERT_EQUAL_HEX8(FLIGHT[seen], g_pt[0]);
        off += whole;
        seen++;
    }
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(FLIGHT), seen);
}
#endif

// draft-ietf-tls-ecdhe-mlkem sec 4: a client that offers X25519MLKEM768 and sends a share for it gets the hybrid. The
// share of the server is 1120 octets, and the client opens the whole flight under the keys of its own schedule. The
// client also sends an x25519 share with another key. The server must take the X25519 key inside the hybrid share.
void test_a_hybrid_share_gives_the_same_keys_on_both_ends(void)
{
#if PROTOCORE_ENABLE_PQC_KEX
    init_server();
    const embed_word ch_len = build_client_hello(g_ch, CH_HYBRID_GROUP | CH_HYBRID_SHARE | CH_X25519_SHARE);
    const int wrote = feed_handshake(g_ch, ch_len);
    TEST_ASSERT_TRUE_MESSAGE(wrote > 0, "the server owed a flight");

    embed_word sh_len = 0u;
    embed_word rec_len = 0u;
    const embed_u8 *const sh_msg = first_plaintext(&sh_len, &rec_len);
    Tls13ServerHello sh;
    parse_server_hello(sh_msg, sh_len, &sh);
    TEST_ASSERT_FALSE(sh.is_hrr);

    sha256.begin(g_cli_hash_work);
    sha256.take(g_cli_hash_work, g_ch, ch_len);
    sha256.take(g_cli_hash_work, sh_msg, sh_len);
    client_opens_the_flight(&sh, rec_len, (embed_word)wrote);
#else
    TEST_IGNORE_MESSAGE("the build has no X25519MLKEM768");
#endif
}

// RFC 8446 sec 4.1.4: a client that offers X25519MLKEM768 with no share for it gets one HelloRetryRequest, and the
// request names that group. Sec 4.4.1: the transcript then starts with message_hash, the hash of ClientHello1. The
// second ClientHello has the hybrid share, and both ends derive the same keys from that transcript.
void test_a_hybrid_offer_with_no_hybrid_share_gets_a_retry_for_it(void)
{
#if PROTOCORE_ENABLE_PQC_KEX
    init_server();
    static embed_u8 ch1[2048];
    const embed_word ch1_len = build_client_hello(ch1, CH_HYBRID_GROUP | CH_X25519_SHARE);
    const int hrr_wrote = feed_handshake(ch1, ch1_len);
    TEST_ASSERT_TRUE_MESSAGE(hrr_wrote > 0, "the server owed a HelloRetryRequest");
    embed_word hrr_len = 0u;
    embed_word hrr_rec_len = 0u;
    const embed_u8 *const hrr_msg = first_plaintext(&hrr_len, &hrr_rec_len);
    TEST_ASSERT_EQUAL_UINT((embed_word)hrr_wrote, hrr_rec_len);
    static embed_u8 hrr[512];
    TEST_ASSERT_TRUE(hrr_len <= EMBED_SIZEOF(hrr));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hrr, .src = hrr_msg, .bytes = hrr_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(HRR_RANDOM, hrr + 6, 32);
    Tls13ServerHello parsed;
    parse_server_hello(hrr, hrr_len, &parsed);
    TEST_ASSERT_TRUE(parsed.is_hrr);
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519MLKEM768, parsed.group);

    const embed_word ch2_len = build_client_hello(g_ch, CH_HYBRID_GROUP | CH_HYBRID_SHARE);
    const int wrote = feed_handshake(g_ch, ch2_len);
    TEST_ASSERT_TRUE_MESSAGE(wrote > 0, "the server owed a flight after the retry");
    embed_word sh_len = 0u;
    embed_word rec_len = 0u;
    const embed_u8 *const sh_msg = first_plaintext(&sh_len, &rec_len);
    Tls13ServerHello sh;
    parse_server_hello(sh_msg, sh_len, &sh);
    TEST_ASSERT_FALSE(sh.is_hrr);

    // message_hash (sec 4.4.1): handshake type 254, a length of Hash.length, then Hash(ClientHello1).
    embed_u8 message_hash[4u + 32u] = {254u, 0u, 0u, 32u};
    sha256.begin(g_cli_hash_work);
    sha256.take(g_cli_hash_work, ch1, ch1_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = message_hash + 4, .at = sha256.finish(g_cli_hash_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    sha256.begin(g_cli_hash_work);
    sha256.take(g_cli_hash_work, message_hash, EMBED_SIZEOF(message_hash));
    sha256.take(g_cli_hash_work, hrr, hrr_len);
    sha256.take(g_cli_hash_work, g_ch, ch2_len);
    sha256.take(g_cli_hash_work, sh_msg, sh_len);
    client_opens_the_flight(&sh, rec_len, (embed_word)wrote);
#else
    TEST_IGNORE_MESSAGE("the build has no X25519MLKEM768");
#endif
}

// RFC 8446 sec 4.1.4: the server sends one HelloRetryRequest. A second ClientHello that still has no hybrid share ends
// the handshake. Thus a client cannot hold the server in a loop.
void test_a_second_hello_with_no_hybrid_share_is_refused(void)
{
#if PROTOCORE_ENABLE_PQC_KEX
    init_server();
    const embed_word ch_len = build_client_hello(g_ch, CH_HYBRID_GROUP | CH_X25519_SHARE);
    TEST_ASSERT_TRUE(feed_handshake(g_ch, ch_len) > 0);
    TEST_ASSERT_TRUE(feed_handshake(g_ch, ch_len) < 0);
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNEXPECTED_MESSAGE, server_alert());
#else
    TEST_IGNORE_MESSAGE("the build has no X25519MLKEM768");
#endif
}

// draft-ietf-tls-ecdhe-mlkem sec 4.2: an encapsulation key that fails the modulus check of FIPS 203 sec 7.2 ends the
// handshake with illegal_parameter, and the server writes no ServerHello.
void test_a_bad_encapsulation_key_is_an_illegal_parameter(void)
{
#if PROTOCORE_ENABLE_PQC_KEX
    init_server();
    const embed_word ch_len = build_client_hello(g_ch, CH_HYBRID_GROUP | CH_HYBRID_SHARE | CH_BAD_EK);
    TEST_ASSERT_TRUE(feed_handshake(g_ch, ch_len) < 0);
    TEST_ASSERT_EQUAL_UINT8(ALERT_ILLEGAL_PARAMETER, server_alert());
#else
    TEST_IGNORE_MESSAGE("the build has no X25519MLKEM768");
#endif
}

// A client that offers only x25519 still gets x25519 from a server with the hybrid. The share of the server is its
// 32-octet X25519 key, and the X25519 secret of the client opens the flight.
void test_a_classical_client_gets_x25519(void)
{
    init_server();
    const embed_word ch_len = build_client_hello(g_ch, CH_X25519_SHARE);
    const int wrote = feed_handshake(g_ch, ch_len);
    TEST_ASSERT_TRUE_MESSAGE(wrote > 0, "the server owed a flight");
    embed_word sh_len = 0u;
    embed_word rec_len = 0u;
    const embed_u8 *const sh_msg = first_plaintext(&sh_len, &rec_len);
    Tls13ServerHello sh;
    parse_server_hello(sh_msg, sh_len, &sh);
    TEST_ASSERT_FALSE(sh.is_hrr);
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519, sh.group);
    TEST_ASSERT_EQUAL_UINT(32u, sh.share_len);

    embed_u8 ecdhe[32];
    TEST_ASSERT_TRUE(x25519.shared(g_curve_work, g_classical_priv, sh.share, ecdhe));
    embed_u8 ch_sh_hash[32];
    sha256.begin(g_cli_hash_work);
    sha256.take(g_cli_hash_work, g_ch, ch_len);
    sha256.take(g_cli_hash_work, sh_msg, sh_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ch_sh_hash, .at = sha256.finish(g_cli_hash_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &g_cli_ks;
    Tls13KsV.bind.s = g_cli_ks_bytes;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = ch_sh_hash;
    Tls13Ks.handshake(EMBED_NULL);
    cli_keys(&g_cli_hs_rx, g_cli_ks.s + TLS13_KS_SERVER_HS);

    TlsCiphertext info;
    const embed_word whole = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + (embed_word)be16(g_srv_out + rec_len + 3u);
    TlsRecordV.key.keys = &g_cli_hs_rx;
    TlsRecordV.sealed.rec = g_srv_out + rec_len;
    TlsRecordV.sealed.rec_len = whole;
    TlsRecordV.sealed.info = &info;
    TlsRecordV.out_args.out = g_pt;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_pt);
    TlsRecord.unprotect(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(TlsRecordV.ok, "the two ends hold other handshake keys");
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_ENCRYPTED_EXTENSIONS, g_pt[0]);
}
