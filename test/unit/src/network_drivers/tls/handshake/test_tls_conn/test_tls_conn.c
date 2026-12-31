// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the TLS 1.3 stream handshake driver (network_drivers/tls/tls.h).
//
// The main case is test_full_handshake_on_rfc8448_key_material. Every key of this server is a
// published octet string. RFC 8448 sec 3 (Simple 1-RTT Handshake) prints the X25519 pairs, the
// ServerHello Random and the ECDHE shared secret. The Ed25519 credential is RFC 8032 sec 7.1 TEST 1.
// Thus the test compares the key_share of the server, and the secret that the test client recovers,
// with numbers that the documents publish. It does not compare them with a second run of the same
// code.
//
// The message field offsets come from RFC 8446 sec 4.1.3 / 4.2.8 / 4.4.2 / 4.4.3 / 4.4.4. The test
// also checks them against the 90-octet ServerHello dump in RFC 8448 sec 3. The 44-octet
// RawPublicKey credential is DER from RFC 8410 sec 3 and sec 4, in the comment that carries it.
//
// The alert cases rest on RFC 8446 sec 6 and sec 6.2, which name the alert for each fault class:
//
// - sec 6: a length past the message boundary (decode_error).
// - sec 4: a handshake message out of order (unexpected_message).
// - sec 4.4.4: a Finished whose contents do not verify (decrypt_error).
// - sec 4.1.1: parameters that do not overlap (handshake_failure or insufficient_security). The RFC
//   permits either. Thus the case accepts either.
//
// RFC 8446 sec 4.1.1 makes a HelloRetryRequest a MUST when the server selects a group that the client offered with no
// matching key_share. test_a_missing_key_share_owes_a_hello_retry_request asserts that requirement.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/record/record.h"
#include "network_drivers/tls/tls.h"
#include "network_drivers/tls/tls13_rpk/tls13_rpk.h"
#include "shared/octets/octets.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/crypto/hash/sha512.h"
#include "src/sha256.h"
#include "x509_build.h"
#include "x509_fixture.h"

#include <unity.h>

static embed_u8 tls13_msg_work[16]; // the borrow an entry takes; Tls13Msg never reads it

// RFC 8448 sec 3, "{client} create an ephemeral x25519 key pair": the private key and the public key
// the ClientHello of that trace carries in its key_share.
static const embed_u8 CLIENT_X25519_PRIV[32] = {0x49, 0xaf, 0x42, 0xba, 0x7f, 0x79, 0x94, 0x85, 0x2d, 0x71, 0x3e,
                                                0xf2, 0x78, 0x4b, 0xcb, 0xca, 0xa7, 0x91, 0x1d, 0xe2, 0x6a, 0xdc,
                                                0x56, 0x42, 0xcb, 0x63, 0x45, 0x40, 0xe7, 0xea, 0x50, 0x05};
static const embed_u8 CLIENT_X25519_PUB[32] = {0x99, 0x38, 0x1d, 0xe5, 0x60, 0xe4, 0xbd, 0x43, 0xd2, 0x3d, 0x8e,
                                               0x43, 0x5a, 0x7d, 0xba, 0xfe, 0xb3, 0xc0, 0x6e, 0x51, 0xc1, 0x3c,
                                               0xae, 0x4d, 0x54, 0x13, 0x69, 0x1e, 0x52, 0x9a, 0xaf, 0x2c};

// RFC 8448 sec 3, "{server} create an ephemeral x25519 key pair": the pair whose public half the
// ServerHello of that trace carries.
static const embed_u8 SERVER_X25519_PRIV[32] = {0xb1, 0x58, 0x0e, 0xea, 0xdf, 0x6d, 0xd5, 0x89, 0xb8, 0xef, 0x4f,
                                                0x2d, 0x56, 0x52, 0x57, 0x8c, 0xc8, 0x10, 0xe9, 0x98, 0x01, 0x91,
                                                0xec, 0x8d, 0x05, 0x83, 0x08, 0xce, 0xa2, 0x16, 0xa2, 0x1e};
static const embed_u8 SERVER_X25519_PUB[32] = {0xc9, 0x82, 0x88, 0x76, 0x11, 0x20, 0x95, 0xfe, 0x66, 0x76, 0x2b,
                                               0xdb, 0xf7, 0xc6, 0x72, 0xe1, 0x56, 0xd6, 0xcc, 0x25, 0x3b, 0x83,
                                               0x3d, 0xf1, 0xdd, 0x69, 0xb1, 0xb0, 0x4e, 0x75, 0x1f, 0x0f};

// RFC 8448 sec 3, "{server} extract secret \"handshake\"", IKM: X25519(client priv, server pub).
static const embed_u8 RFC8448_ECDHE[32] = {0x8b, 0xd4, 0x05, 0x4f, 0xb5, 0x5b, 0x9d, 0x63, 0xfd, 0xfb, 0xac,
                                           0xf9, 0xf0, 0x4b, 0x9f, 0x0d, 0x35, 0xe6, 0xd6, 0x3f, 0x53, 0x75,
                                           0x63, 0xef, 0xd4, 0x62, 0x72, 0x90, 0x0f, 0x89, 0x49, 0x2d};

// RFC 8032 sec 7.1 TEST 1: SECRET KEY and the PUBLIC KEY it produces.
static const embed_u8 SERVER_ED_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                            0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                            0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
static const embed_u8 SERVER_ED_PUB[32] = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
                                           0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
                                           0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};

// RFC 8448 sec 3, the ServerHello Random of that trace.
static const embed_u8 SERVER_RANDOM[32] = {0xa6, 0xaf, 0x06, 0xa4, 0x12, 0x18, 0x60, 0xdc, 0x5e, 0x6e, 0x60,
                                           0x24, 0x9c, 0xd3, 0x4c, 0x95, 0x93, 0x0c, 0x8a, 0xc5, 0xcb, 0x14,
                                           0x34, 0xda, 0xc1, 0x55, 0x77, 0x2e, 0xd3, 0xe2, 0x69, 0x28};

// RFC 8446 sec 4.1.3: the HelloRetryRequest message has the same structure as the ServerHello. Its
// Random is the special value SHA-256("HelloRetryRequest"), which the section prints:
//
// ```
// CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91 C2 A2 11 16 7A BB 8C 5E 07 9E 09 E2 C8 A8 33 9C
// ```
static const embed_u8 HRR_RANDOM[32] = {0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                        0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                        0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};

// RFC 8446 sec 6.2 AlertDescription code points.
#define ALERT_UNEXPECTED_MESSAGE 10
#define ALERT_HANDSHAKE_FAILURE 40
#define ALERT_UNSUPPORTED_CERTIFICATE 43
#define ALERT_CERTIFICATE_EXPIRED 45
#define ALERT_CERTIFICATE_UNKNOWN 46
#define ALERT_UNKNOWN_CA 48
#define ALERT_DECODE_ERROR 50
#define ALERT_DECRYPT_ERROR 51
#define ALERT_INSUFFICIENT_SECURITY 71
#define ALERT_INTERNAL_ERROR 80

static TlsConn g_conn;
static TlsConnConfig g_cfg;
static embed_u8 g_srv_out[2048];

static embed_u8 g_cli_ks_bytes[PROTOCORE_TLS13_KS_BORROW] __attribute__((aligned(8)));
static embed_u8 g_cli_hash_work[IDEMIP_SHA256_STREAM_BYTES] __attribute__((aligned(4)));
// Curve25519, Ed25519 and SHA-512 get it in turn. Thus its size fits the widest of them: IDEMIP_ED25519_WORK_BYTES is
// 768 + IDEMIP_SHA512_WORK_BYTES, above IDEMIP_X25519_WORK_BYTES.
static embed_u8 g_sign_work[IDEMIP_ED25519_WORK_BYTES > IDEMIP_X25519_WORK_BYTES ? IDEMIP_ED25519_WORK_BYTES
                                                                                 : IDEMIP_X25519_WORK_BYTES]
    __attribute__((aligned(8)));
static Tls13KeySchedule g_cli_ks;
static embed_u8 *g_cli_transcript;
static TlsRecordKeys g_cli_hs_rx;
static TlsRecordKeys g_cli_hs_tx;
static TlsRecordKeys g_cli_ap_rx;
static TlsRecordKeys g_cli_ap_tx;

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_cfg)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_cli_ks_bytes), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_cli_ks_bytes)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cli_ks), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_cli_ks)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cli_hs_rx), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_cli_hs_rx)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cli_hs_tx), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_cli_hs_tx)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cli_ap_rx), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_cli_ap_rx)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cli_ap_tx), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_cli_ap_tx)));

    g_cfg.ed25519_seed = SERVER_ED_SEED;
    g_cfg.ed25519_pub = SERVER_ED_PUB;
    g_cfg.ephemeral_priv = SERVER_X25519_PRIV;
    g_cfg.random = SERVER_RANDOM;
}
void tearDown(void)
{
}

static embed_u16 be16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | (embed_u16)p[1]);
}

static embed_word be24(const embed_u8 *p)
{
    return ((embed_word)p[0] << 16) | ((embed_word)p[1] << 8) | (embed_word)p[2];
}

// Walk an extension block of RFC 8446 sec 4.2 Extension records: extension_type(2), extension_data<0..2^16-1>. Report
// if @p type appears with exactly @p body.
static embed_bool ext_carries(const embed_u8 *ext, embed_word ext_len, embed_u16 type, const embed_u8 *body,
                              embed_word body_len)
{
    embed_word i = 0;
    while (i + 4 <= ext_len)
    {
        const embed_u16 t = be16(ext + i);
        const embed_word n = be16(ext + i + 2);
        if (i + 4 + n > ext_len)
        {
            return EMBED_FALSE;
        }
        if (t == type)
        {
            return (embed_bool)(n == body_len && ((int)protocore_octets_eq(ext + i + 4, body, body_len)));
        }
        i += 4 + n;
    }
    return EMBED_FALSE;
}

// The server_certificate_type list of the next hello (RFC 7250 sec 3), and its count. A count of 0 leaves the
// extension out.
static const embed_u8 BOTH_TYPES[2] = {0x02u, 0x00u}; // RawPublicKey, X.509
static embed_word g_type_count = 2u;

// Build a ClientHello per RFC 8446 sec 4.1.2: legacy_version 0x0303, Random(32),
// legacy_session_id<0..32>, cipher_suites<2..2^16-2>, legacy_compression_methods<1..2^8-1>,
// extensions<8..2^16-1>. The extension code points are the sec 4.2 table:
// supported_groups(10), signature_algorithms(13), supported_versions(43), key_share(51).
static embed_word build_client_hello(embed_u8 *out, embed_bool with_x25519_group, embed_bool with_share,
                                     embed_bool with_ed25519, embed_u16 suite)
{
    embed_word i = 0;
    out[i++] = TLS_HS_CLIENT_HELLO;
    embed_word body_at = i;
    i += 3;

    out[i++] = 0x03;
    out[i++] = 0x03;
    for (embed_word k = 0; k < 32; k++)
    {
        out[i++] = (embed_u8)(0xcb + k);
    }
    out[i++] = 0;

    out[i++] = 0x00;
    out[i++] = 0x02;
    out[i++] = (embed_u8)(suite >> 8);
    out[i++] = (embed_u8)suite;

    out[i++] = 0x01;
    out[i++] = 0x00;

    embed_word ext_at = i;
    i += 2;

    // supported_versions, ClientHello form (sec 4.2.1): ProtocolVersion versions<2..254>.
    out[i++] = 0x00;
    out[i++] = 0x2b;
    out[i++] = 0x00;
    out[i++] = 0x03;
    out[i++] = 0x02;
    out[i++] = 0x03;
    out[i++] = 0x04;

    // Sec 9.2: each hello has the two extensions. A hello with no x25519 or no ed25519 has another value in them.
    // supported_groups (sec 4.2.7): NamedGroup named_group_list<2..2^16-2>, x25519 = 0x001D, secp256r1 = 0x0017.
    const embed_u8 groups[8] = {0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, with_x25519_group ? 0x1du : 0x17u};
    // signature_algorithms (sec 4.2.3): SignatureScheme list, ed25519 = 0x0807, ecdsa_secp256r1_sha256 = 0x0403.
    const embed_u8 schemes[8] = {
        0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, with_ed25519 ? 0x08u : 0x04u, with_ed25519 ? 0x07u : 0x03u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + i), .src = groups, .bytes = EMBED_SIZEOF(groups));
    i += EMBED_SIZEOF(groups);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + i), .src = schemes, .bytes = EMBED_SIZEOF(schemes));
    i += EMBED_SIZEOF(schemes);
    if (g_type_count != 0u)
    {
        out[i++] = 0x00;
        out[i++] = 0x14;
        out[i++] = 0x00;
        // Explicit casts narrow a count of at most 2
        out[i++] = (embed_u8)(g_type_count + 1u);
        out[i++] = (embed_u8)g_type_count;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + i), .src = BOTH_TYPES, .bytes = g_type_count);
        i += g_type_count;
    }
    if (!with_share)
    {
        static const embed_u8 NO_SHARE[6] = {0x00, 0x33, 0x00, 0x02, 0x00, 0x00};
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + i), .src = NO_SHARE, .bytes = EMBED_SIZEOF(NO_SHARE));
        i += EMBED_SIZEOF(NO_SHARE);
    }
    else
    {
        // key_share (sec 4.2.8): KeyShareEntry client_shares<0..2^16-1>, entry = group(2) +
        // key_exchange<1..2^16-1>. 2 + 2 + 32 = 36 = 0x24 of list, 38 = 0x26 of extension_data.
        out[i++] = 0x00;
        out[i++] = 0x33;
        out[i++] = 0x00;
        out[i++] = 0x26;
        out[i++] = 0x00;
        out[i++] = 0x24;
        out[i++] = 0x00;
        out[i++] = 0x1d;
        out[i++] = 0x00;
        out[i++] = 0x20;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + i), .src = (CLIENT_X25519_PUB), .bytes = (32));
        i += 32;
    }

    const embed_word ext_len = i - ext_at - 2;
    out[ext_at] = (embed_u8)(ext_len >> 8);
    out[ext_at + 1] = (embed_u8)ext_len;
    const embed_word body_len = i - body_at - 3;
    out[body_at] = (embed_u8)(body_len >> 16);
    out[body_at + 1] = (embed_u8)(body_len >> 8);
    out[body_at + 2] = (embed_u8)body_len;
    return i;
}

static void init_server(void)
{
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = &g_cfg;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
}

static int feed(const embed_u8 *rec, embed_word rec_len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_conn.rx), .src = (rec), .bytes = (rec_len));
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.io.rx_len = rec_len;
    TlsConnectionV.out_args.out = g_srv_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_srv_out);
    TlsConnection.process(EMBED_NULL);
    return TlsConnectionV.i32;
}

// Wrap @p frag in a TLSPlaintext record (sec 5.1) and hand it to the server.
static int feed_plaintext(embed_u8 content_type, const embed_u8 *frag, embed_word frag_len, embed_u8 *rec,
                          embed_word rec_cap)
{
    TlsRecordV.content_type = content_type;
    TlsRecordV.plain.fragment = frag;
    TlsRecordV.plain.frag_len = frag_len;
    TlsRecordV.out_args.out = rec;
    TlsRecordV.out_args.out_cap = rec_cap;
    TlsRecord.plaintext_build(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsRecordV.n > 0);
    return feed(rec, TlsRecordV.n);
}

static embed_u8 server_alert(void)
{
    TlsConnectionV.conn = &g_conn;
    TlsConnection.alert(EMBED_NULL);
    return TlsConnectionV.u8;
}

static embed_bool server_established(void)
{
    TlsConnectionV.conn = &g_conn;
    TlsConnection.established(EMBED_NULL);
    return TlsConnectionV.ok;
}

static void cli_keys(TlsRecordKeys *keys, const embed_u8 *secret)
{
    TlsRecordV.key.keys = keys;
    TlsRecordV.key.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
    TlsRecordV.key.secret = secret;
    TlsRecord.keys_derive(EMBED_NULL);
}

// RFC 8446 sec 4.4.3 prints the signed content of a server CertificateVerify, for a transcript
// hash of 32 octets of 0x01:
//
// ```
//   64 octets of 0x20, then
//   544c5320312e332c20736572766572204365727469666963617465566572696679  ("TLS 1.3, server
//                                                                        CertificateVerify", 33)
//   00                                                                 (the separator)
//   32 octets of 0x01                                                  (the hash)
// ```
//
// 64 + 33 + 1 + 32 = 130 octets.
void test_rfc8446_cert_verify_content_worked_example(void)
{
    static const char SERVER_CTX[] = "TLS 1.3, server CertificateVerify";
    static const char CLIENT_CTX[] = "TLS 1.3, client CertificateVerify";
    embed_u8 want[130];
    embed_u8 hash[32];
    embed_u8 out[160];

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (hash), .val = (embed_u8)(0x01), .bytes = (EMBED_SIZEOF(hash)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (want), .val = (embed_u8)(0x20), .bytes = (64));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (want + 64), .src = (SERVER_CTX), .bytes = (33));
    want[97] = 0x00;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (want + 98), .val = (embed_u8)(0x01), .bytes = (32));

    Tls13MsgV.cert_verify_content_args.out = out;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.cert_verify_content_args.transcript_hash = hash;
    Tls13MsgV.cert_verify_content_args.hash_len = 32;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_TRUE;
    Tls13Msg.cert_verify_content(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(130u, Tls13MsgV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, out, 130);

    // Same section: the context string of the client differs by one word. Thus the two contents must not be equal. That
    // separation is the purpose of the string.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (want + 64), .src = (CLIENT_CTX), .bytes = (33));
    Tls13MsgV.cert_verify_content_args.out = out;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.cert_verify_content_args.transcript_hash = hash;
    Tls13MsgV.cert_verify_content_args.hash_len = 32;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_FALSE;
    Tls13Msg.cert_verify_content(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(130u, Tls13MsgV.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, out, 130);
}

// One whole handshake, driven by a test client with the RFC 8448 sec 3 client key pair. The server has the server key
// pair of that trace, and the RFC 8032 TEST 1 Ed25519 credential.
void test_full_handshake_on_rfc8448_key_material(void)
{
    embed_u8 ch[512];
    embed_u8 rec[1024];
    embed_u8 pt[2048];
    embed_u8 scratch[32];

    // The two published pairs: base(priv) is the public half each document prints.
    x25519.public_key(g_sign_work, CLIENT_X25519_PRIV, scratch);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(CLIENT_X25519_PUB, scratch, 32);
    x25519.public_key(g_sign_work, SERVER_X25519_PRIV, scratch);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SERVER_X25519_PUB, scratch, 32);
    ed25519.public_key(g_sign_work, SERVER_ED_SEED, scratch);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SERVER_ED_PUB, scratch, 32);

    init_server();
    g_cli_transcript = g_cli_hash_work;
    sha256.begin(g_cli_transcript);

    embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    sha256.take(g_cli_transcript, ch, ch_len);

    int wrote = feed_plaintext(PROTOCORE_TLS_CT_HANDSHAKE, ch, ch_len, rec, EMBED_SIZEOF(rec));
    TEST_ASSERT_TRUE_MESSAGE(wrote > 0, "the server owed a flight");

    // sec 5.1: TLSPlaintext is type(1) + legacy_record_version(2) + length(2). A TLS 1.3
    // implementation MUST write legacy_record_version 0x0303 on all records, except an initial
    // ClientHello. The own record of the trace reads 16 03 03 00 5a.
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_TLS_CT_HANDSHAKE, g_srv_out[0]);
    TEST_ASSERT_EQUAL_HEX16(0x0303, be16(g_srv_out + 1));

    TlsPlaintext view;
    TlsRecordV.sealed.rec = g_srv_out;
    TlsRecordV.sealed.rec_len = (embed_word)wrote;
    TlsRecordV.plain.view = &view;
    TlsRecord.plaintext_parse(EMBED_NULL);
    embed_word off = TlsRecordV.n;
    TEST_ASSERT_TRUE(off > 0);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_HANDSHAKE, view.content_type);
    sha256.take(g_cli_transcript, view.fragment, view.frag_len);

    // ServerHello, sec 4.1.3: msg_type(1) legacy_version(2) random(32) legacy_session_id_echo<0..32>
    // cipher_suite(2) legacy_compression_method(1) extensions<6..2^16-1>. With an empty session id
    // the offsets are those of the 90-octet ServerHello printed in RFC 8448 sec 3:
    //
    // ```
    //   02 00 00 56 | 03 03 | a6 af .. 69 28 | 00 | 13 01 | 00 | 00 2e | 00 33 00 24 00 1d 00 20 ..
    // ```
    const embed_u8 *sh = view.fragment;
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_SERVER_HELLO, sh[0]);
    TEST_ASSERT_EQUAL_UINT(view.frag_len, 4u + be24(sh + 1));
    TEST_ASSERT_EQUAL_HEX16(0x0303, be16(sh + 4));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SERVER_RANDOM, sh + 6, 32);
    TEST_ASSERT_EQUAL_UINT8(0u, sh[38]);
    TEST_ASSERT_EQUAL_HEX16(PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256, be16(sh + 39));
    TEST_ASSERT_EQUAL_UINT8(0u, sh[41]);

    // sec 4.2.1: a server that negotiates TLS 1.3 MUST send a 'supported_versions' extension with the selected version
    // value (0x0304). The extension order can change. Thus the test walks the block, and does not index it.
    static const embed_u8 TLS13[2] = {0x03, 0x04};
    const embed_u8 *sh_ext = sh + 44;
    const embed_word sh_ext_len = be16(sh + 42);
    TEST_ASSERT_EQUAL_UINT(view.frag_len, 44u + sh_ext_len);
    TEST_ASSERT_TRUE(ext_carries(sh_ext, sh_ext_len, 0x002b, TLS13, EMBED_SIZEOF(TLS13)));

    // sec 4.2.8 KeyShareServerHello: a single KeyShareEntry - group(2) + key_exchange<1..2^16-1>.
    TEST_ASSERT_EQUAL_HEX16(0x0033, be16(sh_ext));
    TEST_ASSERT_EQUAL_UINT(36u, (embed_word)be16(sh_ext + 2));
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519, be16(sh_ext + 4));
    TEST_ASSERT_EQUAL_UINT(32u, (embed_word)be16(sh_ext + 6));
    const embed_u8 *server_share = sh_ext + 8;
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SERVER_X25519_PUB, server_share, 32);

    // The shared secret RFC 8448 sec 3 feeds into HKDF-Extract as the "handshake" IKM.
    embed_u8 ecdhe[32];
    (void)x25519.shared(g_sign_work, CLIENT_X25519_PRIV, server_share, ecdhe);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_ECDHE, ecdhe, 32);

    embed_u8 ch_sh_hash[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ch_sh_hash, .at = sha256.finish(g_cli_transcript),
               .size = (embed_word)IDEMIP_SHA256_LEN);

    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &g_cli_ks;
    Tls13KsV.bind.s = g_cli_ks_bytes;
    Tls13Ks.early(EMBED_NULL);
    TEST_ASSERT_TRUE(Tls13KsV.ok);
    Tls13KsV.bind.ks = &g_cli_ks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = ch_sh_hash;
    Tls13Ks.handshake(EMBED_NULL);

    cli_keys(&g_cli_hs_rx, g_cli_ks.s + TLS13_KS_SERVER_HS);
    cli_keys(&g_cli_hs_tx, g_cli_ks.s + TLS13_KS_CLIENT_HS);

    // sec 2 figure 1 and sec 4.4.1: the server's encrypted flight is EncryptedExtensions,
    // Certificate, CertificateVerify, Finished, in that order, and sec 4 makes the order a MUST.
    static const embed_u8 FLIGHT[4] = {TLS_HS_ENCRYPTED_EXTENSIONS, TLS_HS_CERTIFICATE, TLS_HS_CERTIFICATE_VERIFY,
                                       TLS_HS_FINISHED};
    embed_u8 cert_verify_hash[32];
    embed_u8 peer_pub[32];
    embed_u8 cv_sig[IDEMIP_ED25519_SIG_LEN];
    embed_word seen = 0;

    while (off < (embed_word)wrote)
    {
        TlsCiphertext info;
        embed_word body = (embed_word)be16(g_srv_out + off + 3);
        embed_word whole = PROTOCORE_TLS_PLAINTEXT_HDR_LEN + body;
        TEST_ASSERT_TRUE(off + whole <= (embed_word)wrote);
        // sec 5.2: TLSCiphertext.opaque_type has the value 23 (application_data).
        TEST_ASSERT_EQUAL_HEX8(PROTOCORE_TLS_CT_APPLICATION_DATA, g_srv_out[off]);
        TEST_ASSERT_EQUAL_HEX16(0x0303, be16(g_srv_out + off + 1));

        TlsRecordV.key.keys = &g_cli_hs_rx;
        TlsRecordV.sealed.rec = g_srv_out + off;
        TlsRecordV.sealed.rec_len = whole;
        TlsRecordV.sealed.info = &info;
        TlsRecordV.out_args.out = pt;
        TlsRecordV.out_args.out_cap = EMBED_SIZEOF(pt);
        TlsRecord.unprotect(EMBED_NULL);
        TEST_ASSERT_TRUE_MESSAGE(TlsRecordV.ok, "the client could not open a server handshake record");
        TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_HANDSHAKE, info.content_type);
        off += whole;

        const embed_u8 *msg = pt;
        embed_word body_len = be24(msg + 1);
        TEST_ASSERT_EQUAL_UINT(info.pt_len, 4u + body_len);
        TEST_ASSERT_TRUE(seen < EMBED_SIZEOF(FLIGHT));
        TEST_ASSERT_EQUAL_HEX8(FLIGHT[seen], msg[0]);

        if (msg[0] == TLS_HS_CERTIFICATE)
        {
            // sec 4.4.2: certificate_request_context<0..2^8-1>, then certificate_list<0..2^24-1> of CertificateEntry:
            // cert_data<1..2^24-1>, then extensions<0..2^16-1>. One entry here. Thus msg[4]=0, msg[5..7]=list length,
            // msg[8..10]=cert_data length, msg[11..]=cert_data.
            TEST_ASSERT_EQUAL_UINT8(0u, msg[4]);
            TEST_ASSERT_EQUAL_UINT((embed_word)PROTOCORE_TLS13_ED25519_SPKI_LEN, be24(msg + 8));
            // RFC 7250 sec 3 RawPublicKey: cert_data is a DER SubjectPublicKeyInfo. RFC 8410 sec 4
            // gives `SPKI = SEQUENCE { AlgorithmIdentifier, BIT STRING }`. Its sec 3 gives
            // `id-Ed25519 = { 1 3 101 112 }`. The DER value octets are 40*1+3 = 0x2B, 101 = 0x65,
            // and 112 = 0x70:
            //
            // ```
            //   06 03 2B 65 70              OID, 3 value octets
            //   30 05 <that>                AlgorithmIdentifier, PARAMS absent, 5 content octets
            //   03 21 00 <32 key octets>    BIT STRING, 33 content octets, 0 unused bits
            //   30 2A <the two above>       SPKI, 7 + 35 = 42 = 0x2A content octets -> 44 total
            // ```
            static const embed_u8 SPKI_PREFIX[12] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03,
                                                     0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
            TEST_ASSERT_EQUAL_UINT8_ARRAY(SPKI_PREFIX, msg + 11, EMBED_SIZEOF(SPKI_PREFIX));
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (peer_pub), .src = (msg + 11 + EMBED_SIZEOF(SPKI_PREFIX)),
                       .bytes = (32));
            TEST_ASSERT_EQUAL_UINT8_ARRAY(SERVER_ED_PUB, peer_pub, 32);
        }
        if (msg[0] == TLS_HS_CERTIFICATE_VERIFY)
        {
            // sec 4.4.3: algorithm(2) then signature<0..2^16-1>, over
            // Transcript-Hash(Handshake Context, Certificate). ed25519 = 0x0807 (sec 4.2.3) and
            // RFC 8032 sec 5.1.6 makes an Ed25519 signature 64 octets.
            EMBED_CALL(proxim.read, ProximusCfg, .dst = cert_verify_hash, .at = sha256.finish(g_cli_transcript),
                       .size = (embed_word)IDEMIP_SHA256_LEN);
            TEST_ASSERT_EQUAL_HEX16(TLS_SIG_ED25519, be16(msg + 4));
            TEST_ASSERT_EQUAL_UINT(64u, (embed_word)be16(msg + 6));
            TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ED25519_SIG_LEN, (embed_word)be16(msg + 6));
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cv_sig), .src = (msg + 8), .bytes = (IDEMIP_ED25519_SIG_LEN));
        }
        if (msg[0] == TLS_HS_FINISHED)
        {
            // sec 4.4.4: "struct { opaque verify_data[Hash.length]; } Finished", Hash = SHA-256.
            embed_u8 hash[32];
            embed_u8 expect[32];
            EMBED_CALL(proxim.read, ProximusCfg, .dst = hash, .at = sha256.finish(g_cli_transcript),
                       .size = (embed_word)IDEMIP_SHA256_LEN);
            Tls13KsV.bind.ks = &g_cli_ks;
            Tls13KsV.finished_args.base_secret = g_cli_ks.s + TLS13_KS_SERVER_HS;
            Tls13KsV.finished_args.transcript_hash = hash;
            Tls13KsV.finished_args.out = expect;
            Tls13Ks.finished_mac(EMBED_NULL);
            TEST_ASSERT_EQUAL_UINT(32u, body_len);
            TEST_ASSERT_EQUAL_UINT8_ARRAY(expect, msg + 4, 32);
        }
        sha256.take(g_cli_transcript, msg, info.pt_len);
        seen++;
    }
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(FLIGHT), seen);

    embed_u8 content[160];
    Tls13MsgV.cert_verify_content_args.out = content;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(content);
    Tls13MsgV.cert_verify_content_args.transcript_hash = cert_verify_hash;
    Tls13MsgV.cert_verify_content_args.hash_len = 32;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_TRUE;
    Tls13Msg.cert_verify_content(tls13_msg_work);
    embed_word clen = Tls13MsgV.n;
    TEST_ASSERT_EQUAL_UINT(130u, clen);
    embed_bool ed25519_ok = ed25519.verify(g_sign_work, peer_pub, content, clen, cv_sig);
    TEST_ASSERT_TRUE_MESSAGE(ed25519_ok, "the server's CertificateVerify did not verify under the key it presented");

    embed_u8 ch_sfin_hash[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ch_sfin_hash, .at = sha256.finish(g_cli_transcript),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &g_cli_ks;
    Tls13KsV.step.ch_sfin_hash = ch_sfin_hash;
    Tls13Ks.master(EMBED_NULL);
    cli_keys(&g_cli_ap_rx, g_cli_ks.s + TLS13_KS_SERVER_AP);
    cli_keys(&g_cli_ap_tx, g_cli_ks.s + TLS13_KS_CLIENT_AP);

    embed_u8 verify[32];
    Tls13KsV.bind.ks = &g_cli_ks;
    Tls13KsV.finished_args.base_secret = g_cli_ks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = ch_sfin_hash;
    Tls13KsV.finished_args.out = verify;
    Tls13Ks.finished_mac(EMBED_NULL);

    embed_u8 fin_msg[4 + 32];
    fin_msg[0] = TLS_HS_FINISHED;
    fin_msg[1] = 0;
    fin_msg[2] = 0;
    fin_msg[3] = 32;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (fin_msg + 4), .src = (verify), .bytes = (32));

    TlsRecordV.key.keys = &g_cli_hs_tx;
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.sealed.pt = fin_msg;
    TlsRecordV.sealed.pt_len = EMBED_SIZEOF(fin_msg);
    TlsRecordV.out_args.out = rec;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(rec);
    TlsRecord.protect(EMBED_NULL);
    embed_word rec_len = TlsRecordV.n;
    TEST_ASSERT_TRUE(rec_len > 0);

    TEST_ASSERT_EQUAL_INT(0, feed(rec, rec_len));
    TEST_ASSERT_TRUE_MESSAGE(server_established(), "the handshake did not complete");
    TEST_ASSERT_EQUAL_UINT8(0u, server_alert());

    // Application data both ways under the keys each end derived independently: what the two ends
    // installed must open what the other sealed.
    static const embed_u8 SERVER_MSG[13] = "hello, client";
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.io.data = SERVER_MSG;
    TlsConnectionV.io.len = EMBED_SIZEOF(SERVER_MSG);
    TlsConnectionV.out_args.out = g_srv_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_srv_out);
    TlsConnection.seal_app(EMBED_NULL);
    embed_word app_len = TlsConnectionV.n;
    TEST_ASSERT_TRUE(app_len > 0);

    TlsCiphertext info;
    TlsRecordV.key.keys = &g_cli_ap_rx;
    TlsRecordV.sealed.rec = g_srv_out;
    TlsRecordV.sealed.rec_len = app_len;
    TlsRecordV.sealed.info = &info;
    TlsRecordV.out_args.out = pt;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(pt);
    TlsRecord.unprotect(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(TlsRecordV.ok, "the client could not open the server's application record");
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(SERVER_MSG), info.pt_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SERVER_MSG, pt, EMBED_SIZEOF(SERVER_MSG));

    static const embed_u8 CLIENT_MSG[13] = "hello, server";
    TlsRecordV.key.keys = &g_cli_ap_tx;
    TlsRecordV.content_type = PROTOCORE_TLS_CT_APPLICATION_DATA;
    TlsRecordV.sealed.pt = CLIENT_MSG;
    TlsRecordV.sealed.pt_len = EMBED_SIZEOF(CLIENT_MSG);
    TlsRecordV.out_args.out = rec;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(rec);
    TlsRecord.protect(EMBED_NULL);
    rec_len = TlsRecordV.n;
    TEST_ASSERT_TRUE(rec_len > 0);

    embed_word got = 0;
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.io.rec = rec;
    TlsConnectionV.io.rec_len = rec_len;
    TlsConnectionV.out_args.out = pt;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(pt);
    TlsConnectionV.out_args.out_len = &got;
    TlsConnection.open_app(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(TlsConnectionV.ok, "the server could not open the client's application record");
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(CLIENT_MSG), got);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(CLIENT_MSG, pt, EMBED_SIZEOF(CLIENT_MSG));
}

// RFC 8446 sec 4.1.1: when the client and server parameters do not overlap, the server MUST abort
// the handshake. It sends a 'handshake_failure' or an 'insufficient_security' fatal alert. The RFC
// permits either. Thus the case accepts either. 40 and 71 are the sec 6.2 code points.
void test_no_overlapping_parameters_is_a_handshake_failure(void)
{
    embed_u8 ch[512];
    embed_u8 rec[1024];

    struct
    {
        embed_bool group;
        embed_bool ed;
        embed_u16 suite;
        const char *why;
    } static const CASES[] = {
        {EMBED_FALSE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256, "no x25519 in supported_groups"},
        {EMBED_TRUE, EMBED_FALSE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256, "no ed25519 in signature_algorithms"},
        {EMBED_TRUE, EMBED_TRUE, 0x1302, "a cipher suite this stack does not implement"},
    };

    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        setUp();
        init_server();
        embed_word ch_len = build_client_hello(ch, CASES[i].group, EMBED_TRUE, CASES[i].ed, CASES[i].suite);
        TEST_ASSERT_EQUAL_INT_MESSAGE(
            -1, feed_plaintext(PROTOCORE_TLS_CT_HANDSHAKE, ch, ch_len, rec, EMBED_SIZEOF(rec)), CASES[i].why);
        const embed_u8 a = server_alert();
        TEST_ASSERT_TRUE_MESSAGE(a == ALERT_HANDSHAKE_FAILURE || a == ALERT_INSUFFICIENT_SECURITY, CASES[i].why);
        TEST_ASSERT_FALSE(server_established());
    }
}

// RFC 8446 sec 4.1.1: the server can select an (EC)DHE group for which the initial ClientHello has no compatible
// 'key_share' extension. The server MUST then answer with a HelloRetryRequest (Section 4.1.4). This ClientHello lists
// x25519 in supported_groups, and its key_share is empty. Thus the sec 4.1.1 no-overlap abort does not apply.
//
// The HelloRetryRequest is a ServerHello (sec 4.1.3) whose Random is the published SHA-256 of "HelloRetryRequest".
void test_a_missing_key_share_owes_a_hello_retry_request(void)
{
    embed_u8 ch[512];
    embed_u8 rec[1024];

    init_server();
    embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_FALSE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    int wrote = feed_plaintext(PROTOCORE_TLS_CT_HANDSHAKE, ch, ch_len, rec, EMBED_SIZEOF(rec));
    TEST_ASSERT_TRUE_MESSAGE(wrote > 0, "RFC 8446 sec 4.1.1 MUST: a missing key_share owes a HelloRetryRequest");

    TlsPlaintext view;
    TlsRecordV.sealed.rec = g_srv_out;
    TlsRecordV.sealed.rec_len = (embed_word)wrote;
    TlsRecordV.plain.view = &view;
    TlsRecord.plaintext_parse(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsRecordV.n > 0);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TLS_CT_HANDSHAKE, view.content_type);
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_SERVER_HELLO, view.fragment[0]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(HRR_RANDOM, view.fragment + 6, 32);
}

// RFC 8446 sec 6: a peer that cannot parse a message by its syntax MUST terminate the connection
// with a 'decode_error' alert. Examples are a length past the message boundary, or an out-of-range
// length. Both faults here are of that kind. The first is a ClientHello whose extensions length names
// four octets more than the body has. The second is a record shorter than the five-octet
// TLSPlaintext header of sec 5.1.
void test_a_length_past_the_message_boundary_is_a_decode_error(void)
{
    embed_u8 ch[512];
    embed_u8 rec[1024];

    init_server();
    embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    // The header is 4 octets, and the body has 41 octets ahead of the length of the extensions
    ch[46] = (embed_u8)(ch[46] + 4);
    TEST_ASSERT_EQUAL_INT(-1, feed_plaintext(PROTOCORE_TLS_CT_HANDSHAKE, ch, ch_len, rec, EMBED_SIZEOF(rec)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, server_alert());

    setUp();
    init_server();
    static const embed_u8 SHORT_RECORD[3] = {0x16, 0x03, 0x03};
    TEST_ASSERT_EQUAL_INT(-1, feed(SHORT_RECORD, EMBED_SIZEOF(SHORT_RECORD)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, server_alert());
}

// RFC 8446 sec 4: a peer MUST send protocol messages in the order of Section 4.4.1, as the diagrams
// in Section 2 show. A peer that gets a handshake message out of order MUST abort the handshake with
// an 'unexpected_message' alert. A Finished before a ClientHello is that case. RFC 8446 sec 6.2
// names the same alert for premature Application Data, and that is the second half.
void test_a_message_in_the_wrong_order_is_unexpected_message(void)
{
    embed_u8 rec[1024];

    init_server();
    embed_u8 fin[4 + 32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (fin), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(fin)));
    fin[0] = TLS_HS_FINISHED;
    fin[3] = 32;
    TEST_ASSERT_EQUAL_INT(-1,
                          feed_plaintext(PROTOCORE_TLS_CT_HANDSHAKE, fin, EMBED_SIZEOF(fin), rec, EMBED_SIZEOF(rec)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNEXPECTED_MESSAGE, server_alert());

    setUp();
    init_server();
    static const embed_u8 EARLY_APP[4] = {1, 2, 3, 4};
    TEST_ASSERT_EQUAL_INT(-1, feed_plaintext(PROTOCORE_TLS_CT_APPLICATION_DATA, EARLY_APP, EMBED_SIZEOF(EARLY_APP), rec,
                                             EMBED_SIZEOF(rec)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNEXPECTED_MESSAGE, server_alert());
}

// RFC 8446 sec 5: an unencrypted change_cipher_spec record of the single byte value 0x01 can arrive
// after the first ClientHello, and before the Finished of the peer. The receiver MUST drop it, with
// no more work. The drop means that the connection does not change. It sends no alert and no bytes,
// and it does not fail.
void test_a_middlebox_change_cipher_spec_is_dropped(void)
{
    embed_u8 ch[512];
    embed_u8 rec[1024];
    static const embed_u8 CCS[1] = {0x01};

    init_server();
    embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    TEST_ASSERT_TRUE(feed_plaintext(PROTOCORE_TLS_CT_HANDSHAKE, ch, ch_len, rec, EMBED_SIZEOF(rec)) > 0);

    TEST_ASSERT_EQUAL_INT(
        0, feed_plaintext(PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, CCS, EMBED_SIZEOF(CCS), rec, EMBED_SIZEOF(rec)));
    TEST_ASSERT_EQUAL_UINT8(0u, server_alert());
    TEST_ASSERT_FALSE(server_established());
}

// RFC 8446 sec 4.4.4: the recipient of a Finished message MUST verify its contents. If they are not
// correct, it MUST terminate the connection with a 'decrypt_error' alert. The record here opens
// under the right key. Thus the record layer passes, and only verify_data is wrong.
void test_a_wrong_client_finished_is_decrypt_error(void)
{
    embed_u8 ch[512];
    embed_u8 rec[1024];

    init_server();
    g_cli_transcript = g_cli_hash_work;
    sha256.begin(g_cli_transcript);
    embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    sha256.take(g_cli_transcript, ch, ch_len);
    int wrote = feed_plaintext(PROTOCORE_TLS_CT_HANDSHAKE, ch, ch_len, rec, EMBED_SIZEOF(rec));
    TEST_ASSERT_TRUE(wrote > 0);

    TlsPlaintext view;
    TlsRecordV.sealed.rec = g_srv_out;
    TlsRecordV.sealed.rec_len = (embed_word)wrote;
    TlsRecordV.plain.view = &view;
    TlsRecord.plaintext_parse(EMBED_NULL);
    sha256.take(g_cli_transcript, view.fragment, view.frag_len);
    const embed_u8 *server_share = view.fragment + 52;
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SERVER_X25519_PUB, server_share, 32);

    embed_u8 ecdhe[32];
    embed_u8 ch_sh_hash[32];
    (void)x25519.shared(g_sign_work, CLIENT_X25519_PRIV, server_share, ecdhe);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ch_sh_hash, .at = sha256.finish(g_cli_transcript),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &g_cli_ks;
    Tls13KsV.bind.s = g_cli_ks_bytes;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &g_cli_ks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = ch_sh_hash;
    Tls13Ks.handshake(EMBED_NULL);
    cli_keys(&g_cli_hs_tx, g_cli_ks.s + TLS13_KS_CLIENT_HS);

    embed_u8 fin_msg[4 + 32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (fin_msg), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(fin_msg)));
    fin_msg[0] = TLS_HS_FINISHED;
    fin_msg[1] = 0;
    fin_msg[2] = 0;
    fin_msg[3] = 32;

    TlsRecordV.key.keys = &g_cli_hs_tx;
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.sealed.pt = fin_msg;
    TlsRecordV.sealed.pt_len = EMBED_SIZEOF(fin_msg);
    TlsRecordV.out_args.out = rec;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(rec);
    TlsRecord.protect(EMBED_NULL);

    TEST_ASSERT_EQUAL_INT(-1, feed(rec, TlsRecordV.n));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECRYPT_ERROR, server_alert());
    TEST_ASSERT_FALSE(server_established());
}

// Application traffic keys exist only after the handshake completes. RFC 8446 sec 7.1 derives the
// application traffic secrets from the Master Secret and Transcript-Hash(ClientHello.. server
// Finished). Before that, there is nothing to seal or open with, for each request of the caller.
void test_application_data_needs_the_handshake(void)
{
    embed_u8 buf[256];
    embed_word got = 0;
    static const embed_u8 MSG[4] = {1, 2, 3, 4};

    init_server();
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.io.data = MSG;
    TlsConnectionV.io.len = EMBED_SIZEOF(MSG);
    TlsConnectionV.out_args.out = buf;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(buf);
    TlsConnection.seal_app(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(0u, TlsConnectionV.n);

    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.io.rec = buf;
    TlsConnectionV.io.rec_len = EMBED_SIZEOF(buf);
    TlsConnectionV.out_args.out = buf;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(buf);
    TlsConnectionV.out_args.out_len = &got;
    TlsConnection.open_app(EMBED_NULL);
    TEST_ASSERT_FALSE(TlsConnectionV.ok);
    TEST_ASSERT_FALSE(server_established());
}

// RFC 8446 sec 6: after a fatal alert message goes out or arrives, both parties MUST close the
// connection immediately. They must not send or receive more data. Thus a failed connection
// continues to refuse, and its last alert does not change.
void test_a_failed_connection_stays_failed(void)
{
    static const embed_u8 SHORT_RECORD[3] = {0x16, 0x03, 0x03};

    init_server();
    TEST_ASSERT_EQUAL_INT(-1, feed(SHORT_RECORD, EMBED_SIZEOF(SHORT_RECORD)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, server_alert());
    TEST_ASSERT_EQUAL_INT(-1, feed(SHORT_RECORD, EMBED_SIZEOF(SHORT_RECORD)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, server_alert());
    TEST_ASSERT_FALSE(server_established());
}

// The client half drives the same driver from the other end. Thus the test runs the two against each other in one
// process. Every record that one writes goes to the other, and both must reach DONE. The key material is the same
// published RFC 8448 sec 3 / RFC 8032 sec 7.1 TEST 1 octets as in the server cases. Thus a handshake that completes
// here completes on numbers that the documents print.
static TlsConn g_cli_conn;
static TlsConnConfig g_cli_cfg;
static embed_u8 g_cli_out[2048];

// A TLS record is content_type(1) legacy_record_version(2) length(2), then that many bytes (RFC 8446 sec 5.1). Thus the
// code walks a flight of them, with no knowledge of their contents.
static embed_word record_len(const embed_u8 *rec, embed_word avail)
{
    if (avail < 5)
    {
        return 0;
    }
    const embed_word n = 5u + be16(rec + 3);
    return n <= avail ? n : 0;
}

// Feed every record in [buf, buf+len) to the connection now bound, and return what it wrote back.
static embed_word feed_records(TlsConn *into, const embed_u8 *buf, embed_word len, embed_u8 *out, embed_word out_cap)
{
    embed_word written = 0;
    for (embed_word off = 0; off < len;)
    {
        const embed_word rn = record_len(buf + off, len - off);
        TEST_ASSERT_NOT_EQUAL_MESSAGE(0u, rn, "a record ran past the flight");
        TlsConnectionV.conn = into;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (into->rx), .src = (buf + off), .bytes = (rn));
        TlsConnectionV.io.rx_len = rn;
        TlsConnectionV.out_args.out = out + written;
        TlsConnectionV.out_args.out_cap = out_cap - written;
        TlsConnection.process(EMBED_NULL);
        TEST_ASSERT_GREATER_OR_EQUAL_MESSAGE(0, TlsConnectionV.i32, "a record was refused");
        written += (embed_word)TlsConnectionV.i32;
        off += rn;
    }
    return written;
}

// Both ends of one handshake under @p cipher, through to application data in both directions.
static void drive_full_handshake(TlsCipher cipher)
{
    // The client offers its own ephemeral pair and requires the server's raw public key.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cli_cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_cli_cfg)));
    g_cli_cfg.ephemeral_priv = CLIENT_X25519_PRIV;
    g_cli_cfg.random = SERVER_RANDOM; // any 32 fresh bytes; the trace's are as good as another's
    g_cli_cfg.peer_pub = SERVER_ED_PUB;
    g_cli_cfg.hostname = "example.com";
    g_cli_cfg.cipher = cipher;
    g_cfg.cipher = cipher;

    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = &g_cli_cfg;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);

    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = &g_cfg;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);

    // ClientHello.
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.out_args.out = g_cli_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_cli_out);
    TlsConnection.start(EMBED_NULL);
    const embed_word ch = TlsConnectionV.n;
    TEST_ASSERT_NOT_EQUAL_MESSAGE(0u, ch, "the client wrote no ClientHello");

    // The server answers with ServerHello + its encrypted flight.
    const embed_word flight = feed_records(&g_conn, g_cli_out, ch, g_srv_out, EMBED_SIZEOF(g_srv_out));
    TEST_ASSERT_NOT_EQUAL_MESSAGE(0u, flight, "the server wrote no flight");

    // The client consumes that flight and answers with its Finished.
    const embed_word fin = feed_records(&g_cli_conn, g_srv_out, flight, g_cli_out, EMBED_SIZEOF(g_cli_out));
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.established(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(TlsConnectionV.ok, "the client did not complete");
    TlsConnection.alert(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(0u, TlsConnectionV.u8);
    TEST_ASSERT_NOT_EQUAL_MESSAGE(0u, fin, "the client wrote no Finished");

    // The server accepts it, and also finishes.
    (void)feed_records(&g_conn, g_cli_out, fin, g_srv_out, EMBED_SIZEOF(g_srv_out));
    TEST_ASSERT_TRUE_MESSAGE(server_established(), "the server did not complete");
    TEST_ASSERT_EQUAL_UINT8(0u, server_alert());

    // Application data travels both ways under the keys the handshake installed.
    static const embed_u8 PING[11] = "hello world";
    embed_u8 rec[256];
    embed_u8 got[256];
    embed_word got_len = 0;

    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.io.data = PING;
    TlsConnectionV.io.len = EMBED_SIZEOF(PING);
    TlsConnectionV.out_args.out = rec;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(rec);
    TlsConnection.seal_app(EMBED_NULL);
    const embed_word sealed = TlsConnectionV.n;
    TEST_ASSERT_NOT_EQUAL(0u, sealed);

    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.io.rec = rec;
    TlsConnectionV.io.rec_len = sealed;
    TlsConnectionV.out_args.out = got;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(got);
    TlsConnectionV.out_args.out_len = &got_len;
    TlsConnection.open_app(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(TlsConnectionV.ok, "the server could not open the client's record");
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PING), got_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(PING, got, EMBED_SIZEOF(PING));

    // And the other direction, which uses the opposite pair of traffic keys.
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.io.data = PING;
    TlsConnectionV.io.len = EMBED_SIZEOF(PING);
    TlsConnectionV.out_args.out = rec;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(rec);
    TlsConnection.seal_app(EMBED_NULL);
    const embed_word sealed2 = TlsConnectionV.n;
    TEST_ASSERT_NOT_EQUAL(0u, sealed2);

    got_len = 0;
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.io.rec = rec;
    TlsConnectionV.io.rec_len = sealed2;
    TlsConnectionV.out_args.out = got;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(got);
    TlsConnectionV.out_args.out_len = &got_len;
    TlsConnection.open_app(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(TlsConnectionV.ok, "the client could not open the server's record");
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PING), got_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(PING, got, EMBED_SIZEOF(PING));
}

void test_client_and_server_complete_a_handshake(void)
{
    drive_full_handshake(TLS_CIPHER_AES_128_GCM_SHA256);
    TEST_ASSERT_EQUAL_UINT(32u, g_cli_conn.ks.len);
    TEST_ASSERT_EQUAL_UINT(32u, g_conn.ks.len);
}

// RFC 8446 sec 7.1 keys the schedule off the hash of the suite, and sec 4.4.1 runs the Transcript-Hash under the same
// one. Thus TLS_AES_256_GCM_SHA384 moves the transcript, every secret and the record AEAD together. The same state
// machine drives it. The suite binding changes, and the code path does not. Both ends get to application data, and that
// proves it.
void test_the_sha384_suite_completes_a_handshake(void)
{
    drive_full_handshake(TLS_CIPHER_AES_256_GCM_SHA384);
    TEST_ASSERT_EQUAL_UINT(48u, g_cli_conn.ks.len);
    TEST_ASSERT_EQUAL_UINT(48u, g_conn.ks.len);
    TEST_ASSERT_EQUAL_UINT8(TLS_CIPHER_AES_256_GCM_SHA384, g_cli_conn.ap_tx.cipher);
    TEST_ASSERT_EQUAL_UINT8(TLS_CIPHER_AES_256_GCM_SHA384, g_conn.ap_rx.cipher);
}

// sec 4.1.3: the server selects from the list in ClientHello.cipher_suites. A client that offers only 0x1301 to a
// listener configured for 0x1302 shares no suite. The result is a handshake_failure. It is not a ServerHello with a
// suite that the client never offered.
void test_a_client_that_did_not_offer_the_listeners_suite_is_refused(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cli_cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_cli_cfg)));
    g_cli_cfg.ephemeral_priv = CLIENT_X25519_PRIV;
    g_cli_cfg.random = SERVER_RANDOM;
    g_cli_cfg.peer_pub = SERVER_ED_PUB;
    g_cli_cfg.hostname = "example.com";
    g_cli_cfg.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
    g_cfg.cipher = TLS_CIPHER_AES_256_GCM_SHA384;

    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = &g_cli_cfg;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);

    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = &g_cfg;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);

    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.out_args.out = g_cli_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_cli_out);
    TlsConnection.start(EMBED_NULL);
    const embed_word ch = TlsConnectionV.n;
    TEST_ASSERT_NOT_EQUAL(0u, ch);

    TlsConnectionV.conn = &g_conn;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_conn.rx), .src = (g_cli_out), .bytes = (ch));
    TlsConnectionV.io.rx_len = ch;
    TlsConnectionV.out_args.out = g_srv_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_srv_out);
    TlsConnection.process(EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, TlsConnectionV.i32);
    TEST_ASSERT_EQUAL_UINT8(ALERT_HANDSHAKE_FAILURE, server_alert());
}

// peer_pub is all of the peer authentication on this arm. Thus a client configured with the wrong one must refuse the
// Certificate of the server, and not complete (sec 4.4.2).
void test_a_client_refuses_the_wrong_peer_key(void)
{
    static embed_u8 WRONG[32];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (WRONG), .src = (SERVER_ED_PUB), .bytes = (EMBED_SIZEOF(WRONG)));
    WRONG[0] ^= 0x01;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cli_cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_cli_cfg)));
    g_cli_cfg.ephemeral_priv = CLIENT_X25519_PRIV;
    g_cli_cfg.random = SERVER_RANDOM;
    g_cli_cfg.peer_pub = WRONG;

    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = &g_cli_cfg;
    TlsConnection.init(EMBED_NULL);
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = &g_cfg;
    TlsConnection.init(EMBED_NULL);

    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.out_args.out = g_cli_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_cli_out);
    TlsConnection.start(EMBED_NULL);
    const embed_word ch = TlsConnectionV.n;
    const embed_word flight = feed_records(&g_conn, g_cli_out, ch, g_srv_out, EMBED_SIZEOF(g_srv_out));

    // The test feeds the flight record by record until the client refuses one. The Certificate is that one.
    embed_bool refused = EMBED_FALSE;
    for (embed_word off = 0; off < flight;)
    {
        const embed_word rn = record_len(g_srv_out + off, flight - off);
        TEST_ASSERT_NOT_EQUAL(0u, rn);
        TlsConnectionV.conn = &g_cli_conn;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_cli_conn.rx), .src = (g_srv_out + off), .bytes = (rn));
        TlsConnectionV.io.rx_len = rn;
        TlsConnectionV.out_args.out = g_cli_out;
        TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_cli_out);
        TlsConnection.process(EMBED_NULL);
        if (TlsConnectionV.i32 < 0)
        {
            refused = EMBED_TRUE;
            break;
        }
        off += rn;
    }
    TEST_ASSERT_TRUE_MESSAGE(refused, "the client accepted a key it was not configured for");
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.established(EMBED_NULL);
    TEST_ASSERT_FALSE(TlsConnectionV.ok);
    TlsConnection.alert(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(ALERT_CERTIFICATE_UNKNOWN, TlsConnectionV.u8);
}

// ---------------------------------------------------------------------------
// The certificate path. The server presents a real X.509 leaf. The client
// validates it to the anchor, matches the name, and checks the
// CertificateVerify under the key of that certificate. The certificates
// are the OpenSSL-made fixture that the crypto/x509 suites parse. Thus no
// certificate here comes from an encoder in this codebase.
// ---------------------------------------------------------------------------

// Drive one full handshake with the two configurations given. Returns the client's state.
static embed_bool run_handshake(TlsConnConfig *cli_cfg, TlsConnConfig *srv_cfg)
{
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = cli_cfg;
    TlsConnection.init(EMBED_NULL);
    if (!TlsConnectionV.ok)
    {
        return EMBED_FALSE;
    }
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = srv_cfg;
    TlsConnection.init(EMBED_NULL);
    if (!TlsConnectionV.ok)
    {
        return EMBED_FALSE;
    }

    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.out_args.out = g_cli_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_cli_out);
    TlsConnection.start(EMBED_NULL);
    const embed_word ch = TlsConnectionV.n;
    if (ch == 0)
    {
        return EMBED_FALSE;
    }

    const embed_word flight = feed_records(&g_conn, g_cli_out, ch, g_srv_out, EMBED_SIZEOF(g_srv_out));
    if (flight == 0)
    {
        return EMBED_FALSE;
    }

    // Fed record by record. Thus a refusal stops here, and does not trip the assertion of feed_records.
    embed_word back = 0;
    for (embed_word off = 0; off < flight;)
    {
        const embed_word rn = record_len(g_srv_out + off, flight - off);
        if (rn == 0)
        {
            return EMBED_FALSE;
        }
        TlsConnectionV.conn = &g_cli_conn;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_cli_conn.rx), .src = (g_srv_out + off), .bytes = (rn));
        TlsConnectionV.io.rx_len = rn;
        TlsConnectionV.out_args.out = g_cli_out + back;
        TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_cli_out) - back;
        TlsConnection.process(EMBED_NULL);
        if (TlsConnectionV.i32 < 0)
        {
            return EMBED_FALSE;
        }
        back += (embed_word)TlsConnectionV.i32; // the Finished of the client, after the end of the flight
        off += rn;
    }
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.established(EMBED_NULL);
    if (!TlsConnectionV.ok)
    {
        return EMBED_FALSE;
    }
    // The server has to accept that Finished for the handshake to be complete at both ends.
    (void)feed_records(&g_conn, g_cli_out, back, g_srv_out, EMBED_SIZEOF(g_srv_out));
    return EMBED_TRUE;
}

// The certificate of the Ed25519 leaf of the fixture, presented and validated for real.
static void x509_configs(TlsConnConfig *cli, TlsConnConfig *srv, const char *host)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (cli), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*cli)));
    cli->ephemeral_priv = CLIENT_X25519_PRIV;
    cli->random = SERVER_RANDOM;
    cli->ca_der = X509_CA_ED25519_DER;
    cli->ca_len = EMBED_SIZEOF(X509_CA_ED25519_DER);
    cli->hostname = host;
    cli->now = X509_ED25519_NOT_BEFORE + 60u;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (srv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*srv)));
    srv->ed25519_seed = X509_ED25519_LEAF_SEED;
    srv->ed25519_pub = EMBED_NULL; // the certificate carries the key, not a raw public key
    srv->ephemeral_priv = SERVER_X25519_PRIV;
    srv->random = SERVER_RANDOM;
    srv->cert_der = X509_ED25519_DER;
    srv->cert_len = EMBED_SIZEOF(X509_ED25519_DER);
}

void test_a_certificate_chain_authenticates_the_server(void)
{
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, "leaf.example.com");
    TEST_ASSERT_TRUE_MESSAGE(run_handshake(&cli, &srv), "the certificate handshake did not complete");
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.alert(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(0u, TlsConnectionV.u8);
    TEST_ASSERT_TRUE_MESSAGE(server_established(), "the server did not complete");
}

// RFC 6125 sec 6.4: the certificate must speak for the requested name. The same chain, with a name that it does not
// carry, must not complete.
void test_a_certificate_for_another_name_is_refused(void)
{
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, "wrong.example.com");
    TEST_ASSERT_FALSE_MESSAGE(run_handshake(&cli, &srv), "a certificate for another name was accepted");
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.alert(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(ALERT_CERTIFICATE_UNKNOWN, TlsConnectionV.u8);
}

// RFC 8446 sec 4.4.2.2: the client "MUST abort the handshake with an appropriate certificate-related alert".
//
// RFC 5280 sec 6.1: the chain must get to the anchor of the client configuration. The certificate of a different CA is
// a good certificate, signed by the wrong key.
void test_a_chain_to_another_anchor_is_refused(void)
{
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, "leaf.example.com");
    cli.ca_der = X509_CA_P256_DER; // a real CA, and not the one that signed this leaf
    cli.ca_len = EMBED_SIZEOF(X509_CA_P256_DER);
    TEST_ASSERT_FALSE_MESSAGE(run_handshake(&cli, &srv), "a chain to the wrong anchor was accepted");
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.alert(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNSUPPORTED_CERTIFICATE, TlsConnectionV.u8);
    // The certificate of a CA with another name matches no link at all
    x509_configs(&cli, &srv, "leaf.example.com");
    cli.ca_der = X509_ED25519_DER;
    cli.ca_len = EMBED_SIZEOF(X509_ED25519_DER);
    TEST_ASSERT_FALSE(run_handshake(&cli, &srv));
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.alert(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNKNOWN_CA, TlsConnectionV.u8);
}

// sec 6.1.3 (a)(2): the client refuses a certificate outside its validity window, at both ends of the window.
void test_a_certificate_outside_its_validity_is_refused(void)
{
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, "leaf.example.com");
    cli.now = X509_ED25519_NOT_BEFORE - 60u;
    TEST_ASSERT_FALSE_MESSAGE(run_handshake(&cli, &srv), "a not-yet-valid certificate was accepted");
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.alert(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(ALERT_CERTIFICATE_EXPIRED, TlsConnectionV.u8);

    x509_configs(&cli, &srv, "leaf.example.com");
    cli.now = X509_ED25519_NOT_AFTER + 60u;
    TEST_ASSERT_FALSE_MESSAGE(run_handshake(&cli, &srv), "an expired certificate was accepted");
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.alert(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(ALERT_CERTIFICATE_EXPIRED, TlsConnectionV.u8);
}

// The client checks the CertificateVerify under the key of the certificate. Thus a server that presents this leaf, and
// signs with another key, must fail.
void test_a_certificate_signed_by_the_wrong_key_is_refused(void)
{
    static embed_u8 other_seed[32];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (other_seed), .src = (X509_ED25519_LEAF_SEED),
               .bytes = (EMBED_SIZEOF(other_seed)));
    other_seed[0] ^= 0x01;

    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, "leaf.example.com");
    srv.ed25519_seed = other_seed;
    TEST_ASSERT_FALSE_MESSAGE(run_handshake(&cli, &srv), "a CertificateVerify under the wrong key was accepted");
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.alert(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECRYPT_ERROR, TlsConnectionV.u8);
}

// RFC 7301 sec 3.2: the server selects one protocol that the client offers. This server lists "http/1.1" first, and
// the client offers only "h2". Thus the server selects "h2".
void test_the_server_selects_a_protocol_that_the_client_offers(void)
{
    static const char *const CLIENT_ALPN[] = {"h2"};
    static const char *const SERVER_ALPN[] = {"http/1.1", "h2"};
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, "leaf.example.com");
    cli.alpn = CLIENT_ALPN;
    cli.alpn_count = 1;
    srv.alpn = SERVER_ALPN;
    srv.alpn_count = 2;
    TEST_ASSERT_TRUE_MESSAGE(run_handshake(&cli, &srv), "the handshake with ALPN did not complete");
    TEST_ASSERT_TRUE(server_established());
    TEST_ASSERT_EQUAL_PTR(SERVER_ALPN[1], g_conn.alpn);
}

// RFC 7301 sec 3.2: a server that supports none of the protocols of the client sends the fatal
// "no_application_protocol" alert (120).
void test_no_shared_protocol_is_no_application_protocol(void)
{
    static const char *const CLIENT_ALPN[] = {"h2"};
    static const char *const SERVER_ALPN[] = {"http/1.1", "mqtt"};
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, "leaf.example.com");
    cli.alpn = CLIENT_ALPN;
    cli.alpn_count = 1;
    srv.alpn = SERVER_ALPN;
    srv.alpn_count = 2;
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = &cli;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = &srv;
    TlsConnection.init(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.out_args.out = g_cli_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_cli_out);
    TlsConnection.start(EMBED_NULL);
    const embed_word ch = TlsConnectionV.n;
    TEST_ASSERT_NOT_EQUAL(0u, ch);

    // The ClientHello is one record. The server refuses it.
    TlsConnectionV.conn = &g_conn;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_conn.rx, .src = g_cli_out, .bytes = ch);
    TlsConnectionV.io.rx_len = ch;
    TlsConnectionV.out_args.out = g_srv_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_srv_out);
    TlsConnection.process(EMBED_NULL);
    TEST_ASSERT_LESS_THAN_INT(0, TlsConnectionV.i32);
    TEST_ASSERT_EQUAL_UINT8(120u, server_alert());
    TEST_ASSERT_FALSE(server_established());
    TEST_ASSERT_NULL(g_conn.alpn);
}

// RFC 7301 sec 3.1: a server with no ALPN list ignores the extension of the client, and the handshake completes with
// no protocol selected.
void test_a_server_without_alpn_ignores_the_offer(void)
{
    static const char *const CLIENT_ALPN[] = {"h2"};
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, "leaf.example.com");
    cli.alpn = CLIENT_ALPN;
    cli.alpn_count = 1;
    TEST_ASSERT_TRUE_MESSAGE(run_handshake(&cli, &srv), "the handshake did not complete");
    TEST_ASSERT_TRUE(server_established());
    TEST_ASSERT_NULL(g_conn.alpn);
}

// ---------------------------------------------------------------------------
// A man in the middle of the encrypted flight of the server. The handshake
// keys come from the key schedule of the client. Thus the middle opens each
// record of the server, changes one message, and seals it again under the
// same keys. The client then judges the message, and not a record that
// fails its tag.
// ---------------------------------------------------------------------------

#define ALERT_ILLEGAL_PARAMETER 47

// The change that the middle makes to one handshake message. It gets the message and its length, and gives the new
// length. A result of 0 drops the message.
typedef embed_word (*FlightEdit)(embed_u8 *msg, embed_word len);

static embed_u8 g_edit_type; // the handshake type of the message that the edit changes

static embed_word g_client_room = EMBED_SIZEOF(g_cli_out); // the room that the client gets for its answer

static const char *const *g_client_alpn; // the one protocol that the client offers, or EMBED_NULL

static embed_bool g_client_anchor; // the client has an anchor for a certificate chain

// Run a handshake, and pass the flight of the server through @p edit on its way to the client. The result is the
// result of the client on the last record that it took: -1 when it refused one.
static int run_edited_flight(FlightEdit edit)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_cli_cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_cli_cfg)));
    g_cli_cfg.ephemeral_priv = CLIENT_X25519_PRIV;
    g_cli_cfg.random = SERVER_RANDOM;
    g_cli_cfg.peer_pub = SERVER_ED_PUB;
    g_cli_cfg.hostname = "example.com";
    g_cli_cfg.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
    if (g_client_anchor)
    {
        g_cli_cfg.ca_der = X509_CA_ED25519_DER;
        g_cli_cfg.ca_len = EMBED_SIZEOF(X509_CA_ED25519_DER);
    }
    g_cli_cfg.alpn = g_client_alpn;
    g_cli_cfg.alpn_count = (g_client_alpn != EMBED_NULL) ? 1u : 0u;
    g_cfg.cipher = TLS_CIPHER_AES_128_GCM_SHA256;
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = &g_cli_cfg;
    TlsConnection.init(EMBED_NULL);
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_SERVER;
    TlsConnectionV.init_args.cfg = &g_cfg;
    TlsConnection.init(EMBED_NULL);
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.out_args.out = g_cli_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_cli_out);
    TlsConnection.start(EMBED_NULL);
    const embed_word flight = feed_records(&g_conn, g_cli_out, TlsConnectionV.n, g_srv_out, EMBED_SIZEOF(g_srv_out));
    TEST_ASSERT_NOT_EQUAL(0u, flight);

    static TlsRecordKeys open_keys;
    static TlsRecordKeys seal_keys;
    embed_bool keyed = EMBED_FALSE;
    int result = 0;
    for (embed_word off = 0; off < flight && result >= 0;)
    {
        const embed_word rn = record_len(g_srv_out + off, flight - off);
        TEST_ASSERT_NOT_EQUAL(0u, rn);
        embed_u8 rec[1024];
        embed_word rec_n = rn;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rec, .src = g_srv_out + off, .bytes = rn);
        off += rn;
        if (rec[0] == PROTOCORE_TLS_CT_APPLICATION_DATA)
        {
            // The client took the ServerHello. Thus its schedule holds the handshake secret of the server.
            if (!keyed)
            {
                cli_keys(&open_keys, g_cli_conn.ks.s + TLS13_KS_SERVER_HS);
                cli_keys(&seal_keys, g_cli_conn.ks.s + TLS13_KS_SERVER_HS);
                keyed = EMBED_TRUE;
            }
            embed_u8 pt[1024];
            TlsCiphertext info;
            TlsRecordV.key.keys = &open_keys;
            TlsRecordV.sealed.rec = rec;
            TlsRecordV.sealed.rec_len = rn;
            TlsRecordV.sealed.info = &info;
            TlsRecordV.out_args.out = pt;
            TlsRecordV.out_args.out_cap = EMBED_SIZEOF(pt);
            TlsRecord.unprotect(EMBED_NULL);
            TEST_ASSERT_TRUE_MESSAGE(TlsRecordV.ok, "the middle could not open a record of the server");
            embed_word pt_len = info.pt_len;
            if (pt[0] == g_edit_type)
            {
                pt_len = edit(pt, pt_len);
            }
            if (pt_len == 0u)
            {
                continue;
            }
            TlsRecordV.key.keys = &seal_keys;
            TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
            TlsRecordV.sealed.pt = pt;
            TlsRecordV.sealed.pt_len = pt_len;
            TlsRecordV.out_args.out = rec;
            TlsRecordV.out_args.out_cap = EMBED_SIZEOF(rec);
            TlsRecord.protect(EMBED_NULL);
            rec_n = TlsRecordV.n;
            TEST_ASSERT_NOT_EQUAL(0u, rec_n);
        }
        else if (rec[5] == g_edit_type)
        {
            // The ServerHello goes in the clear, behind the 5 octets of its record header
            const embed_word hello_len = edit(rec + 5u, rn - 5u);
            // Explicit casts keep each octet of the 16-bit length of the record
            rec[3] = (embed_u8)(hello_len >> 8);
            rec[4] = (embed_u8)hello_len;
            rec_n = hello_len + 5u;
        }
        TlsConnectionV.conn = &g_cli_conn;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_cli_conn.rx, .src = rec, .bytes = rec_n);
        TlsConnectionV.io.rx_len = rec_n;
        TlsConnectionV.out_args.out = g_cli_out;
        TlsConnectionV.out_args.out_cap = g_client_room;
        TlsConnection.process(EMBED_NULL);
        result = TlsConnectionV.i32;
    }
    return result;
}

// The alert of the client after a refusal.
static embed_u8 client_alert(void)
{
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.alert(EMBED_NULL);
    return TlsConnectionV.u8;
}

static embed_word edit_none(embed_u8 *msg, embed_word len)
{
    (void)msg;
    return len;
}

static embed_word edit_drop(embed_u8 *msg, embed_word len)
{
    (void)msg;
    (void)len;
    return 0u;
}

// CertificateVerify (sec 4.4.3): algorithm(2), then signature<0..2^16-1>. A signature length past the message.
static embed_word edit_cv_cut(embed_u8 *msg, embed_word len)
{
    msg[6] = 0xFFu;
    return len;
}

static embed_u16 g_scheme; // the algorithm that the scheme edit writes

static embed_word edit_cv_scheme(embed_u8 *msg, embed_word len)
{
    msg[4] = (embed_u8)(g_scheme >> 8);
    msg[5] = (embed_u8)g_scheme;
    return len;
}

// Finished (sec 4.4.4): verify_data of Hash.length octets. A changed octet, or one octet less.
static embed_word edit_fin_flip(embed_u8 *msg, embed_word len)
{
    msg[len - 1u] ^= 0x01u;
    return len;
}

static embed_word edit_fin_short(embed_u8 *msg, embed_word len)
{
    msg[3] = (embed_u8)(msg[3] - 1u);
    return len - 1u;
}

// A handshake type that has no place in the flight of a server (sec 4).
static embed_word edit_type(embed_u8 *msg, embed_word len)
{
    msg[0] = TLS_HS_CLIENT_HELLO;
    return len;
}

// The middle that changes nothing leaves a handshake that completes. Thus each refusal below comes from the edit.
void test_rfc8446_s4_an_unchanged_flight_through_the_middle_completes(void)
{
    g_edit_type = TLS_HS_FINISHED;
    TEST_ASSERT_TRUE(run_edited_flight(edit_none) > 0);
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.established(EMBED_NULL);
    TEST_ASSERT_TRUE(TlsConnectionV.ok);
}

// RFC 8446 sec 4.4.3: a CertificateVerify that does not parse is a decode_error. An algorithm that the client did not
// offer is an illegal_parameter. An algorithm that the client knows, under a key of another type, fails the signature
// with a decrypt_error.
void test_rfc8446_s4_4_3_a_bad_certificate_verify_is_refused(void)
{
    g_edit_type = TLS_HS_CERTIFICATE_VERIFY;
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_cv_cut));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, client_alert());
    g_scheme = 0x0401u; // rsa_pkcs1_sha256, which sec 4.4.3 bars from a CertificateVerify
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_cv_scheme));
    TEST_ASSERT_EQUAL_UINT8(ALERT_ILLEGAL_PARAMETER, client_alert());
    static const embed_u16 OTHER_KEY[2] = {TLS_SIG_ECDSA_SECP256R1_SHA256, TLS_SIG_RSA_PSS_RSAE_SHA256};
    for (embed_word k = 0u; k < 2u; k++)
    {
        g_scheme = OTHER_KEY[k];
        TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_cv_scheme));
        TEST_ASSERT_EQUAL_UINT8(ALERT_DECRYPT_ERROR, client_alert());
    }
}

// RFC 8446 sec 4.4.4: a Finished whose verify_data is not the MAC of the transcript is a decrypt_error. A Finished of
// the wrong length is a decode_error. Sec 4.4.3: a Finished with no CertificateVerify before it is an
// unexpected_message. Sec 4: a message of a type that has no place in the flight is an unexpected_message.
void test_rfc8446_s4_4_4_a_bad_finished_or_order_is_refused(void)
{
    g_edit_type = TLS_HS_FINISHED;
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_fin_flip));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECRYPT_ERROR, client_alert());
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_fin_short));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, client_alert());
    g_edit_type = TLS_HS_CERTIFICATE_VERIFY;
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_drop));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNEXPECTED_MESSAGE, client_alert());
    g_edit_type = TLS_HS_ENCRYPTED_EXTENSIONS;
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_type));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNEXPECTED_MESSAGE, client_alert());
}

// The record of @p ch through a server under g_cfg, with room for @p out_cap octets of answer.
static int answer_hello(const embed_u8 *ch, embed_word ch_len, embed_word out_cap)
{
    embed_u8 rec[1024];
    init_server();
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.plain.fragment = ch;
    TlsRecordV.plain.frag_len = ch_len;
    TlsRecordV.out_args.out = rec;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(rec);
    TlsRecord.plaintext_build(EMBED_NULL);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_conn.rx, .src = rec, .bytes = TlsRecordV.n);
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.io.rx_len = TlsRecordV.n;
    TlsConnectionV.out_args.out = g_srv_out;
    TlsConnectionV.out_args.out_cap = out_cap;
    TlsConnection.process(EMBED_NULL);
    return TlsConnectionV.i32;
}

// The answer of the server under g_cfg cut one octet short of the end of each of its records.
static void cut_each_record_of_the_flight(void)
{
    embed_u8 ch[512];
    const embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    const int full = answer_hello(ch, ch_len, EMBED_SIZEOF(g_srv_out));
    TEST_ASSERT_GREATER_THAN_INT(0, full);
    embed_word ends[8];
    embed_word count = 0u;
    for (embed_word off = 0u; off < (embed_word)full;)
    {
        off += record_len(g_srv_out + off, (embed_word)full - off);
        TEST_ASSERT_LESS_THAN_size_t(8u, count);
        ends[count] = off;
        count++;
    }
    for (embed_word k = 0u; k < count; k++)
    {
        TEST_ASSERT_EQUAL_INT(-1, answer_hello(ch, ch_len, ends[k] - 1u));
        TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, server_alert());
    }
}

// RFC 8446 sec 6.2: a server that cannot write its flight into the room it has ends with internal_error. This holds
// for each record of a flight under a raw public key and under a certificate, and for a HelloRetryRequest.
void test_a_flight_past_the_output_is_an_internal_error(void)
{
    cut_each_record_of_the_flight();
    TlsConnConfig cli;
    x509_configs(&cli, &g_cfg, "leaf.example.com");
    cut_each_record_of_the_flight();

    setUp();
    embed_u8 ch[512];
    const embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_FALSE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    TEST_ASSERT_GREATER_THAN_INT(0, answer_hello(ch, ch_len, EMBED_SIZEOF(g_srv_out)));
    TEST_ASSERT_EQUAL_INT(-1, answer_hello(ch, ch_len, 0u));
    TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, server_alert());
}

// RFC 8446 sec 4.4.2: a certificate that does not fit one Certificate message of this end ends with internal_error.
void test_a_certificate_past_the_message_is_an_internal_error(void)
{
    static embed_u8 big[PROTOCORE_TLS_CONN_MSG_CAP];
    TlsConnConfig cli;
    x509_configs(&cli, &g_cfg, "leaf.example.com");
    g_cfg.cert_der = big;
    g_cfg.cert_len = EMBED_SIZEOF(big);
    embed_u8 ch[512];
    const embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    TEST_ASSERT_EQUAL_INT(-1, answer_hello(ch, ch_len, EMBED_SIZEOF(g_srv_out)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, server_alert());
}

// The octets of a ServerHello with an empty session id (sec 4.1.3): the suite, and the first extension.
#define HELLO_RANDOM_AT 6u
#define HELLO_SUITE_AT 39u
#define HELLO_EXTENSIONS_AT 44u

// The place of the body of extension @p type in the ServerHello @p msg of @p len octets.
static embed_word hello_extension(const embed_u8 *msg, embed_word len, embed_u16 type)
{
    embed_word at = HELLO_EXTENSIONS_AT;
    while (at + 4u <= len && be16(msg + at) != type)
    {
        at += 4u + be16(msg + at + 2u);
    }
    TEST_ASSERT_TRUE_MESSAGE(at + 4u <= len, "the ServerHello has no such extension");
    return at + 4u;
}

static embed_word hello_cut(embed_u8 *msg, embed_word len)
{
    msg[HELLO_EXTENSIONS_AT - 1u] ^= 0xFFu;
    return len;
}

// The ServerHello with no key_share. The extension has a header of 4 octets, a group, a length and 32 octets of share.
static embed_word hello_no_share(embed_u8 *msg, embed_word len)
{
    const embed_word at = hello_extension(msg, len, 0x0033u) - 4u;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = msg + at, .src = msg + at + 40u, .bytes = len - at - 40u);
    // Explicit casts: the message is below 256 octets, and thus the low octet of each length holds it
    msg[3] = (embed_u8)(msg[3] - 40u);
    msg[HELLO_EXTENSIONS_AT - 1u] = (embed_u8)(msg[HELLO_EXTENSIONS_AT - 1u] - 40u);
    return len - 40u;
}

// A HelloRetryRequest with no key_share of its own.
static embed_word hello_retry(embed_u8 *msg, embed_word len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + HELLO_RANDOM_AT, .src = HRR_RANDOM,
               .bytes = EMBED_SIZEOF(HRR_RANDOM));
    return hello_no_share(msg, len);
}

static embed_u16 g_type; // the type that the next edit gives to the key_share

static embed_word hello_other_type(embed_u8 *msg, embed_word len)
{
    const embed_word at = hello_extension(msg, len, 0x0033u) - 4u;
    // Explicit casts keep each octet of the 16-bit type
    msg[at] = (embed_u8)(g_type >> 8);
    msg[at + 1u] = (embed_u8)g_type;
    return len;
}

static embed_word hello_version(embed_u8 *msg, embed_word len)
{
    msg[hello_extension(msg, len, 0x002Bu) + 1u] = 0x03u;
    return len;
}

static embed_word hello_suite(embed_u8 *msg, embed_word len)
{
    msg[HELLO_SUITE_AT + 1u] = 0x02u;
    return len;
}

static embed_word hello_group(embed_u8 *msg, embed_word len)
{
    msg[hello_extension(msg, len, 0x0033u) + 1u] = 0x17u;
    return len;
}

// A share of 31 octets. Each length above the share goes down by one.
static embed_word hello_short_share(embed_u8 *msg, embed_word len)
{
    const embed_word at = hello_extension(msg, len, 0x0033u);
    msg[3]--;
    msg[HELLO_EXTENSIONS_AT - 1u]--;
    msg[at - 1u]--;
    msg[at + 3u]--;
    const embed_word end = at + 4u + 32u;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = msg + end - 1u, .src = msg + end, .bytes = len - end);
    return len - 1u;
}

// A share of zeros, which is a point of small order (RFC 7748 sec 6.1).
static embed_word hello_zero_share(embed_u8 *msg, embed_word len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg + hello_extension(msg, len, 0x0033u) + 4u, .val = 0, .bytes = 32u);
    return len;
}

// RFC 8446 sec 4.1.3 and sec 4.1.4: the client refuses a ServerHello with a parameter that it did not offer. It has one
// group, and thus a HelloRetryRequest ends the handshake. Each refusal comes before the client takes a key.
void test_rfc8446_s4_1_3_a_bad_server_hello_is_refused(void)
{
    static const struct
    {
        FlightEdit edit;
        embed_u8 alert;
    } HELLOS[] = {{hello_cut, ALERT_DECODE_ERROR},
                  {hello_retry, ALERT_HANDSHAKE_FAILURE},
                  {hello_version, ALERT_ILLEGAL_PARAMETER},
                  {hello_suite, ALERT_ILLEGAL_PARAMETER},
                  {hello_no_share, ALERT_ILLEGAL_PARAMETER},
                  {hello_group, ALERT_ILLEGAL_PARAMETER},
                  {hello_short_share, ALERT_ILLEGAL_PARAMETER},
                  {hello_zero_share, ALERT_ILLEGAL_PARAMETER},
                  {edit_type, ALERT_UNEXPECTED_MESSAGE}};
    g_edit_type = TLS_HS_SERVER_HELLO;
    for (embed_word k = 0u; k < EMBED_SIZEOF(HELLOS) / EMBED_SIZEOF(HELLOS[0]); k++)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, run_edited_flight(HELLOS[k].edit), "the client took the ServerHello");
        TEST_ASSERT_EQUAL_UINT8(HELLOS[k].alert, client_alert());
        TEST_ASSERT_FALSE(g_cli_conn.hs_keys_ready);
    }
    // Sec 4.2: a type that the client did not offer, then two that the client knows and that a ServerHello does not
    // have
    static const embed_u16 TYPES[3] = {0xFA33u, 0x0010u, 0x002Cu};
    static const embed_u8 ALERTS[3] = {110u, ALERT_ILLEGAL_PARAMETER, ALERT_ILLEGAL_PARAMETER};
    for (embed_word k = 0u; k < 3u; k++)
    {
        g_type = TYPES[k];
        TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(hello_other_type));
        TEST_ASSERT_EQUAL_UINT8(ALERTS[k], client_alert());
    }
}

// Certificate (sec 4.4.2): an empty context, certificate_list<0..2^24-1>, then cert_data<1..2^24-1>. A list that runs
// past the message, and a key that is not an Ed25519 SubjectPublicKeyInfo (RFC 7250).
static embed_word edit_cert_cut(embed_u8 *msg, embed_word len)
{
    msg[5] = 0xFFu;
    return len;
}

static embed_word edit_cert_key(embed_u8 *msg, embed_word len)
{
    msg[11] ^= 0x01u;
    return len;
}

void test_rfc8446_s4_4_2_a_bad_certificate_is_refused(void)
{
    g_edit_type = TLS_HS_CERTIFICATE;
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_cert_cut));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, client_alert());
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_cert_key));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, client_alert());
}

// The client ends the handshake where the certificate of the server or its own anchor does not parse. A configuration
// with no name takes a certificate for each name.
void test_a_certificate_that_does_not_parse_is_refused(void)
{
    static const embed_u8 NO_CERTIFICATE[4] = {0x30u, 0x02u, 0x05u, 0x00u};
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, "leaf.example.com");
    srv.cert_der = NO_CERTIFICATE;
    srv.cert_len = EMBED_SIZEOF(NO_CERTIFICATE);
    TEST_ASSERT_FALSE(run_handshake(&cli, &srv));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, client_alert());

    x509_configs(&cli, &srv, "leaf.example.com");
    cli.ca_der = NO_CERTIFICATE;
    cli.ca_len = EMBED_SIZEOF(NO_CERTIFICATE);
    TEST_ASSERT_FALSE(run_handshake(&cli, &srv));
    TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, client_alert());

    x509_configs(&cli, &srv, EMBED_NULL);
    TEST_ASSERT_TRUE(run_handshake(&cli, &srv));
}

// Give the client one record of @p len octets at @p rec, and return its result.
static int client_takes(const embed_u8 *rec, embed_word len)
{
    TlsConnectionV.conn = &g_cli_conn;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_cli_conn.rx, .src = rec, .bytes = len);
    TlsConnectionV.io.rx_len = len;
    TlsConnectionV.out_args.out = g_cli_out;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_cli_out);
    TlsConnection.process(EMBED_NULL);
    return TlsConnectionV.i32;
}

// RFC 8446 sec 5.2: a record that does not open is a bad_record_mac. Sec 2 and sec 4: an unprotected handshake message
// to a client that completed is an unexpected_message, with a whole header and with a part of one.
void test_a_client_that_completed_refuses_each_bad_record(void)
{
    static const embed_u8 SEALED[25] = {PROTOCORE_TLS_CT_APPLICATION_DATA, 3u, 3u, 0u, 20u};
    static const embed_u8 SHORT[8] = {PROTOCORE_TLS_CT_HANDSHAKE, 3u, 3u, 0u, 3u, TLS_HS_FINISHED, 0u, 0u};
    static const embed_u8 EMPTY[9] = {PROTOCORE_TLS_CT_HANDSHAKE, 3u, 3u, 0u, 4u, TLS_HS_FINISHED, 0u, 0u, 0u};
    g_edit_type = TLS_HS_FINISHED;
    TEST_ASSERT_TRUE(run_edited_flight(edit_none) > 0);
    TEST_ASSERT_EQUAL_INT(-1, client_takes(SEALED, EMBED_SIZEOF(SEALED)));
    TEST_ASSERT_EQUAL_UINT8(20u, client_alert()); // bad_record_mac
    TEST_ASSERT_TRUE(run_edited_flight(edit_none) > 0);
    TEST_ASSERT_EQUAL_INT(-1, client_takes(SHORT, EMBED_SIZEOF(SHORT)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNEXPECTED_MESSAGE, client_alert());
    TEST_ASSERT_TRUE(run_edited_flight(edit_none) > 0);
    TEST_ASSERT_EQUAL_INT(-1, client_takes(EMPTY, EMBED_SIZEOF(EMPTY)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNEXPECTED_MESSAGE, client_alert());
}

// RFC 8446 sec 6.2: a client that has no room for its Finished ends with internal_error.
void test_a_client_finished_past_the_output_is_an_internal_error(void)
{
    g_edit_type = TLS_HS_FINISHED;
    g_client_room = 8u;
    const int result = run_edited_flight(edit_none);
    g_client_room = EMBED_SIZEOF(g_cli_out);
    TEST_ASSERT_EQUAL_INT(-1, result);
    TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, client_alert());
}

// Pass the Finished of the client through @p edit on its way to the server, and return the result of the server.
static int server_takes_finished(FlightEdit edit)
{
    static TlsRecordKeys open_keys;
    static TlsRecordKeys seal_keys;
    g_edit_type = TLS_HS_FINISHED;
    const int finished = run_edited_flight(edit_none);
    TEST_ASSERT_TRUE(finished > 0);
    cli_keys(&open_keys, g_cli_conn.ks.s + TLS13_KS_CLIENT_HS);
    cli_keys(&seal_keys, g_cli_conn.ks.s + TLS13_KS_CLIENT_HS);
    embed_u8 plain[256];
    TlsCiphertext info;
    TlsRecordV.key.keys = &open_keys;
    TlsRecordV.sealed.rec = g_cli_out;
    TlsRecordV.sealed.rec_len = (embed_word)finished;
    TlsRecordV.sealed.info = &info;
    TlsRecordV.out_args.out = plain;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(plain);
    TlsRecord.unprotect(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(TlsRecordV.ok, "the middle could not open the Finished of the client");
    const embed_word plain_len = edit(plain, info.pt_len);
    embed_u8 rec[256];
    TlsRecordV.key.keys = &seal_keys;
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.sealed.pt = plain;
    TlsRecordV.sealed.pt_len = plain_len;
    TlsRecordV.out_args.out = rec;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(rec);
    TlsRecord.protect(EMBED_NULL);
    TEST_ASSERT_NOT_EQUAL(0u, TlsRecordV.n);
    return feed(rec, TlsRecordV.n);
}

// RFC 8446 sec 4.4.4: the server takes only a Finished of Hash.length octets from the client.
void test_rfc8446_s4_4_4_the_server_refuses_a_malformed_finished(void)
{
    TEST_ASSERT_EQUAL_INT(0, server_takes_finished(edit_none));
    TEST_ASSERT_TRUE(server_established());
    TEST_ASSERT_EQUAL_INT(-1, server_takes_finished(edit_fin_short));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, server_alert());
    TEST_ASSERT_EQUAL_INT(-1, server_takes_finished(edit_type));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, server_alert());
}

// RFC 8446 sec 7.4.2 and RFC 7748 sec 6.1: a client share of small order gives an all-zero secret, and the server ends
// with illegal_parameter. The share is the last extension of the hello.
void test_a_small_order_client_share_is_an_illegal_parameter(void)
{
    embed_u8 ch[512];
    const embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ch + ch_len - 32u, .val = 0, .bytes = 32u);
    TEST_ASSERT_EQUAL_INT(-1, answer_hello(ch, ch_len, EMBED_SIZEOF(g_srv_out)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_ILLEGAL_PARAMETER, server_alert());
}

// Start the client with @p room octets of output, and return the length of its ClientHello.
static embed_word client_starts(embed_word room)
{
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.init_args.role = TLS_ROLE_CLIENT;
    TlsConnectionV.init_args.cfg = &g_cli_cfg;
    TlsConnection.init(EMBED_NULL);
    TlsConnectionV.out_args.out = g_cli_out;
    TlsConnectionV.out_args.out_cap = room;
    TlsConnection.start(EMBED_NULL);
    return TlsConnectionV.n;
}

// A ClientHello comes from a client at its start, and from no other end. A hello that does not fit ends with
// internal_error, and no part of it goes out.
void test_a_client_hello_that_cannot_go_is_an_internal_error(void)
{
    static const char *const PROTOCOLS[1] = {"h2"};
    g_edit_type = TLS_HS_FINISHED;
    TEST_ASSERT_TRUE(run_edited_flight(edit_none) > 0);
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnection.start(EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0u, TlsConnectionV.n);
    TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, client_alert());

    init_server();
    TlsConnection.start(EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0u, TlsConnectionV.n);
    TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, server_alert());

    TEST_ASSERT_EQUAL_size_t(0u, client_starts(16u));
    TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, client_alert());

    // A configuration that names a list of no protocols offers none
    g_cli_cfg.alpn = PROTOCOLS;
    g_cli_cfg.alpn_count = 0u;
    const embed_word without = client_starts(EMBED_SIZEOF(g_cli_out));
    g_cli_cfg.alpn_count = 1u;
    const embed_word with = client_starts(EMBED_SIZEOF(g_cli_out));
    TEST_ASSERT_NOT_EQUAL(0u, without);
    TEST_ASSERT_GREATER_THAN_size_t(without, with);
}

// Seal @p len octets at @p plain as a handshake record of the server that completed, and open it at the client.
static embed_bool client_opens_handshake(const embed_u8 *plain, embed_word len, embed_word *out_len)
{
    static embed_u8 rec[256];
    static embed_u8 opened[256];
    TlsRecordV.key.keys = &g_conn.ap_tx;
    TlsRecordV.content_type = PROTOCORE_TLS_CT_HANDSHAKE;
    TlsRecordV.sealed.pt = plain;
    TlsRecordV.sealed.pt_len = len;
    TlsRecordV.out_args.out = rec;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(rec);
    TlsRecord.protect(EMBED_NULL);
    const embed_word rec_len = TlsRecordV.n;
    TEST_ASSERT_NOT_EQUAL(0u, rec_len);
    TlsConnectionV.conn = &g_cli_conn;
    TlsConnectionV.io.rec = rec;
    TlsConnectionV.io.rec_len = rec_len;
    TlsConnectionV.out_args.out = opened;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(opened);
    TlsConnectionV.out_args.out_len = out_len;
    TlsConnection.open_app(EMBED_NULL);
    return TlsConnectionV.ok;
}

// RFC 8446 sec 4.6.1: the client reads each NewSessionTicket after the handshake, also two in one record, and gives no
// application data for them. It refuses each other handshake message, and a ticket that the record cuts.
void test_rfc8446_s4_6_1_the_client_reads_only_tickets_after_the_handshake(void)
{
    static const embed_u8 TICKETS[10] = {PROTOCORE_TLS_HS_NEW_TICKET, 0u, 0u, 1u, 0u,
                                         PROTOCORE_TLS_HS_NEW_TICKET, 0u, 0u, 1u, 0u};
    static const embed_u8 CUT_HEADER[7] = {PROTOCORE_TLS_HS_NEW_TICKET, 0u, 0u, 1u, 0u,
                                           PROTOCORE_TLS_HS_NEW_TICKET, 0u};
    static const embed_u8 CUT_BODY[5] = {PROTOCORE_TLS_HS_NEW_TICKET, 0u, 0u, 9u, 0u};
    static const embed_u8 OTHER[4] = {TLS_HS_FINISHED, 0u, 0u, 0u};
    embed_word len = 99u;
    TEST_ASSERT_EQUAL_INT(0, server_takes_finished(edit_none));
    TEST_ASSERT_TRUE(client_opens_handshake(TICKETS, EMBED_SIZEOF(TICKETS), &len));
    TEST_ASSERT_EQUAL_size_t(0u, len);
    TEST_ASSERT_TRUE(client_opens_handshake(TICKETS, EMBED_SIZEOF(TICKETS), EMBED_NULL));
    TEST_ASSERT_FALSE(client_opens_handshake(CUT_HEADER, EMBED_SIZEOF(CUT_HEADER), &len));
    TEST_ASSERT_FALSE(client_opens_handshake(CUT_BODY, EMBED_SIZEOF(CUT_BODY), &len));
    TEST_ASSERT_FALSE(client_opens_handshake(OTHER, EMBED_SIZEOF(OTHER), &len));
}

// A CA and one leaf. The seed of the leaf of the fixture signs both.
static embed_u8 g_made_ca[X509_BUILD_MAX];
static embed_u8 g_made_leaf[X509_BUILD_MAX];
static embed_u8 g_sign_work[IDEMIP_ED25519_WORK_BYTES] __attribute__((aligned(16)));

// The SubjectPublicKeyInfo that the next certificate has, or none for the Ed25519 key of the leaf.
static X509Bytes g_made_spki;

// The one-letter names of the next certificate: its subject, and its issuer.
static char g_made_subject = 'A';
static char g_made_issuer = 'A';

// Write the certificate with the @p len octets of extensions at @p extensions. The count of its octets.
static embed_word made_cert(embed_u8 *out, const embed_u8 *extensions, embed_word len)
{
    static embed_u8 tail[X509_BUILD_MAX];
    static embed_u8 body[X509_BUILD_MAX];
    embed_u8 spki[EMBED_SIZEOF(X509_BUILD_SPKI)];
    embed_u8 sig[3u + 64u] = {0x03, 0x41, 0x00};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spki, .src = X509_BUILD_SPKI, .bytes = EMBED_SIZEOF(spki));
    ed25519.public_key(g_sign_work, X509_ED25519_LEAF_SEED, spki + 12u);
    X509Parts parts = x509_parts();
    embed_u8 subject[EMBED_SIZEOF(X509_BUILD_NAME)];
    embed_u8 issuer[EMBED_SIZEOF(X509_BUILD_NAME)];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = subject, .src = X509_BUILD_NAME, .bytes = EMBED_SIZEOF(subject));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = issuer, .src = X509_BUILD_NAME, .bytes = EMBED_SIZEOF(issuer));
    subject[EMBED_SIZEOF(subject) - 1u] = (embed_u8)g_made_subject;
    issuer[EMBED_SIZEOF(issuer) - 1u] = (embed_u8)g_made_issuer;
    parts.part[X509_PART_SUBJECT] = X509_BYTES(subject);
    parts.part[X509_PART_ISSUER] = X509_BYTES(issuer);
    parts.part[X509_PART_SPKI] = X509_BYTES(spki);
    if (g_made_spki.p != EMBED_NULL)
    {
        parts.part[X509_PART_SPKI] = g_made_spki;
    }
    parts.part[X509_PART_TAIL].p = tail;
    parts.part[X509_PART_TAIL].len = x509_extensions(tail, extensions, len);
    ed25519.sign(g_sign_work, X509_ED25519_LEAF_SEED, body, x509_tbs(body, &parts), sig + 3u);
    parts.part[X509_PART_SIG] = X509_BYTES(sig);
    return x509_build(out, &parts);
}

// The alert of a client whose anchor and whose server certificate have these extensions, or 0 where the handshake
// completes.
static embed_u8 made_chain_alert(const embed_u8 *ca_ext, embed_word ca_len, const embed_u8 *leaf_ext,
                                 embed_word leaf_len)
{
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, EMBED_NULL);
    cli.ca_len = made_cert(g_made_ca, ca_ext, ca_len);
    cli.ca_der = g_made_ca;
    srv.cert_len = made_cert(g_made_leaf, leaf_ext, leaf_len);
    srv.cert_der = g_made_leaf;
    return run_handshake(&cli, &srv) ? 0u : client_alert();
}

// The CA between the server and the root has its certificate in the message of the server. A client that trusts the
// root alone takes that server, and it refuses the same server with no such certificate.
void test_a_server_presents_the_certificate_of_its_ca(void)
{
    static const embed_u8 CA[] = {0x30, 0x03, 0x01, 0x01, 0xFF};
    static embed_u8 chain[2u * X509_BUILD_MAX];
    embed_u8 ca_ext[64];
    const embed_word ca_ext_len = x509_extension(ca_ext, 19u, EMBED_TRUE, CA, EMBED_SIZEOF(CA));
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, EMBED_NULL);
    cli.ca_len = made_cert(g_made_ca, ca_ext, ca_ext_len);
    cli.ca_der = g_made_ca;
    g_made_subject = 'L';
    g_made_issuer = 'B';
    const embed_word leaf_len = made_cert(chain, EMBED_NULL, 0u);
    g_made_subject = 'B';
    g_made_issuer = 'A';
    const embed_word whole = leaf_len + made_cert(chain + leaf_len, ca_ext, ca_ext_len);
    g_made_subject = 'A';
    srv.cert_der = chain;
    srv.cert_len = whole;
    TEST_ASSERT_TRUE(run_handshake(&cli, &srv));
    TEST_ASSERT_TRUE(server_established());
    srv.cert_len = leaf_len;
    TEST_ASSERT_FALSE(run_handshake(&cli, &srv));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNKNOWN_CA, client_alert());
}

// RFC 5280 sec 4.2.1.12 and RFC 8446 sec 4.4.2.2: the certificate of a server is for serverAuth, and its key signs. A
// certificate that the CA gave to a client proves no server.
void test_a_certificate_for_another_purpose_does_not_authenticate_a_server(void)
{
    static const embed_u8 CA[] = {0x30, 0x03, 0x01, 0x01, 0xFF};
    static const embed_u8 SERVER[] = {0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};
    static const embed_u8 CLIENT[] = {0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};
    static const embed_u8 ENCIPHER[] = {0x03, 0x02, 0x05, 0x20};
    static const embed_u8 LIMITS[] = {0x30, 0x00};
    embed_u8 ca_ext[64];
    embed_u8 leaf_ext[64];
    embed_word ca_len = x509_extension(ca_ext, 19u, EMBED_TRUE, CA, EMBED_SIZEOF(CA));
    embed_word leaf_len = x509_extension(leaf_ext, 37u, EMBED_TRUE, SERVER, EMBED_SIZEOF(SERVER));
    TEST_ASSERT_EQUAL_UINT8(0u, made_chain_alert(ca_ext, ca_len, leaf_ext, leaf_len));
    leaf_len = x509_extension(leaf_ext, 37u, EMBED_TRUE, CLIENT, EMBED_SIZEOF(CLIENT));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNSUPPORTED_CERTIFICATE, made_chain_alert(ca_ext, ca_len, leaf_ext, leaf_len));
    leaf_len = x509_extension(leaf_ext, 15u, EMBED_TRUE, ENCIPHER, EMBED_SIZEOF(ENCIPHER));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNSUPPORTED_CERTIFICATE, made_chain_alert(ca_ext, ca_len, leaf_ext, leaf_len));

    // sec 4.2: critical name constraints, which this end does not know, end the use of the leaf and of the anchor
    leaf_len = x509_extension(leaf_ext, 30u, EMBED_TRUE, LIMITS, EMBED_SIZEOF(LIMITS));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, made_chain_alert(ca_ext, ca_len, leaf_ext, leaf_len));
    leaf_len = x509_extension(leaf_ext, 37u, EMBED_TRUE, SERVER, EMBED_SIZEOF(SERVER));
    ca_len += x509_extension(ca_ext + ca_len, 30u, EMBED_TRUE, LIMITS, EMBED_SIZEOF(LIMITS));
    TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, made_chain_alert(ca_ext, ca_len, leaf_ext, leaf_len));
}

// ---------------------------------------------------------------------------
// The order of the flight, and EncryptedExtensions
// ---------------------------------------------------------------------------

#define ALERT_UNSUPPORTED_EXTENSION 110

static embed_word edit_to_extensions(embed_u8 *msg, embed_word len)
{
    msg[0] = TLS_HS_ENCRYPTED_EXTENSIONS;
    return len;
}

// RFC 8446 sec 4 has one order: EncryptedExtensions, Certificate, CertificateVerify, Finished. Each other one is an
// unexpected_message.
void test_rfc8446_s4_a_flight_in_another_order_is_refused(void)
{
    static const embed_u8 DROPPED[3] = {TLS_HS_ENCRYPTED_EXTENSIONS, TLS_HS_CERTIFICATE, TLS_HS_CERTIFICATE_VERIFY};
    for (embed_word k = 0u; k < 3u; k++)
    {
        g_edit_type = DROPPED[k];
        TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_drop));
        TEST_ASSERT_EQUAL_UINT8(ALERT_UNEXPECTED_MESSAGE, client_alert());
    }
    g_edit_type = TLS_HS_CERTIFICATE;
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_to_extensions));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNEXPECTED_MESSAGE, client_alert());
}

/** @brief One block of EncryptedExtensions, and the alert of the client. */
typedef struct
{
    embed_u8 len;
    embed_u8 octets[16];
    embed_u8 alert;
    const char *what;
} BlockCase;

static const BlockCase *g_block;

// Put the block of the case in the place of the one that the server sent. The length of the block is right.
static embed_word edit_block(embed_u8 *msg, embed_word len)
{
    (void)len;
    msg[3] = (embed_u8)(2u + g_block->len);
    msg[4] = 0u;
    msg[5] = g_block->len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + 6u, .src = g_block->octets, .bytes = EMBED_SIZEOF(g_block->octets));
    return 6u + g_block->len;
}

// A block that ends one octet ahead of the message.
static embed_word edit_block_short(embed_u8 *msg, embed_word len)
{
    const embed_word whole = edit_block(msg, len);
    msg[5]--;
    return whole;
}

// Sec 4.2: no type comes twice, and the client offered each type of the block. RFC 7301 sec 3.2: the server selects one
// protocol of the offer. A block that is good leaves the CertificateVerify with another transcript, which is a
// decrypt_error here.
void test_rfc8446_s4_3_1_encrypted_extensions_hold_only_what_the_client_offers(void)
{
    static const char *const OFFER[1] = {"h2"};
    static const BlockCase CASES[] = {
        {0u, {0u}, ALERT_DECRYPT_ERROR, "no extension"},
        {4u, {0x00, 0x00, 0x00, 0x00}, ALERT_DECRYPT_ERROR, "server_name"},
        {5u, {0x00, 0x00, 0x00, 0x01, 0x00}, ALERT_DECODE_ERROR, "server_name with a body"},
        {8u, {0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D}, ALERT_DECRYPT_ERROR, "supported_groups"},
        {9u, {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2'}, ALERT_DECRYPT_ERROR, "ALPN of the offer"},
        {9u, {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3'}, ALERT_ILLEGAL_PARAMETER, "another ALPN"},
        {8u, {0x00, 0x10, 0x00, 0x04, 0x00, 0x02, 0x01, 'h'}, ALERT_ILLEGAL_PARAMETER, "ALPN of another length"},
        {11u, {0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x02, 'h', '2', 0x01, 'h'}, ALERT_DECODE_ERROR, "two names"},
        {7u, {0x00, 0x10, 0x00, 0x03, 0x00, 0x01, 0x00}, ALERT_DECODE_ERROR, "an empty name"},
        {6u, {0x00, 0x10, 0x00, 0x02, 0x00, 0x00}, ALERT_DECODE_ERROR, "no name"},
        {9u, {0x00, 0x10, 0x00, 0x05, 0x00, 0x02, 0x02, 'h', '2'}, ALERT_DECODE_ERROR, "a list of another length"},
        {9u, {0x00, 0x14, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00}, ALERT_DECRYPT_ERROR, "RawPublicKey"},
        {5u, {0x00, 0x14, 0x00, 0x01, 0x00}, ALERT_ILLEGAL_PARAMETER, "a certificate type with no offer"},
        {6u, {0x00, 0x14, 0x00, 0x02, 0x02, 0x00}, ALERT_DECODE_ERROR, "two certificate types"},
        {4u, {0x00, 0x2A, 0x00, 0x00}, ALERT_UNSUPPORTED_EXTENSION, "early_data"},
        {4u, {0xFA, 0x33, 0x00, 0x00}, ALERT_UNSUPPORTED_EXTENSION, "a type that this end does not know"},
        {4u, {0x00, 0x33, 0x00, 0x00}, ALERT_ILLEGAL_PARAMETER, "key_share"},
        {8u, {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, ALERT_DECODE_ERROR, "server_name twice"},
        {3u, {0x00, 0x00, 0x00}, ALERT_DECODE_ERROR, "a cut header"},
    };
    g_edit_type = TLS_HS_ENCRYPTED_EXTENSIONS;
    g_client_alpn = OFFER;
    for (embed_word k = 0u; k < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); k++)
    {
        g_block = &CASES[k];
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, run_edited_flight(edit_block), CASES[k].what);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(CASES[k].alert, client_alert(), CASES[k].what);
    }
    g_block = &CASES[1];
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_block_short));
    TEST_ASSERT_EQUAL_UINT8(ALERT_DECODE_ERROR, client_alert());

    // A client with no offer
    g_client_alpn = EMBED_NULL;
    g_block = &CASES[4];
    TEST_ASSERT_EQUAL_INT(-1, run_edited_flight(edit_block));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNSUPPORTED_EXTENSION, client_alert());
}

// RFC 7250 sec 4.2: a server whose one credential is a raw public key has nothing for a client that did not list
// RawPublicKey. A server with a certificate has nothing for a client that listed RawPublicKey only.
void test_rfc7250_a_server_presents_only_a_type_that_the_client_takes(void)
{
    embed_u8 ch[512];
    g_type_count = 0u;
    embed_word len = build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    const int raw_unlisted = answer_hello(ch, len, EMBED_SIZEOF(g_srv_out));
    const embed_u8 raw_alert = server_alert();
    TlsConnConfig cli;
    x509_configs(&cli, &g_cfg, "leaf.example.com");
    const int chain_default = answer_hello(ch, len, EMBED_SIZEOF(g_srv_out));
    g_type_count = 1u;
    len = build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    const int chain_unlisted = answer_hello(ch, len, EMBED_SIZEOF(g_srv_out));
    const embed_u8 chain_alert = server_alert();
    g_type_count = 2u;
    TEST_ASSERT_EQUAL_INT(-1, raw_unlisted);
    TEST_ASSERT_EQUAL_UINT8(43u, raw_alert); // unsupported_certificate
    TEST_ASSERT_GREATER_THAN_INT(0, chain_default);
    TEST_ASSERT_EQUAL_INT(-1, chain_unlisted);
    TEST_ASSERT_EQUAL_UINT8(43u, chain_alert);
}

// RFC 7250 sec 4.1: a client with an anchor takes a certificate chain only. Thus its hello has no
// server_certificate_type, and it refuses a server that selects RawPublicKey.
void test_rfc7250_a_client_with_an_anchor_offers_no_raw_public_key(void)
{
    TlsConnConfig cli;
    TlsConnConfig srv;
    x509_configs(&cli, &srv, "leaf.example.com");
    TEST_ASSERT_TRUE(run_handshake(&cli, &srv));
    TEST_ASSERT_FALSE(g_conn.hello->offers_rpk_server_cert);

    static const BlockCase RAW = {5u, {0x00, 0x14, 0x00, 0x01, 0x02}, ALERT_UNSUPPORTED_EXTENSION, "RawPublicKey"};
    g_cfg = srv;
    g_client_anchor = EMBED_TRUE;
    g_edit_type = TLS_HS_ENCRYPTED_EXTENSIONS;
    g_block = &RAW;
    const int result = run_edited_flight(edit_block);
    g_client_anchor = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(-1, result);
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNSUPPORTED_EXTENSION, client_alert());
}

// RFC 7301 sec 3.2: the client reads the protocol of the connection from EncryptedExtensions.
void test_the_client_knows_the_protocol_that_the_server_selected(void)
{
    static const char *const CLIENT_ALPN[] = {"h2"};
    static const char *const SERVER_ALPN[] = {"http/1.1", "h2"};
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, "leaf.example.com");
    cli.alpn = CLIENT_ALPN;
    cli.alpn_count = 1;
    srv.alpn = SERVER_ALPN;
    srv.alpn_count = 2;
    TEST_ASSERT_TRUE(run_handshake(&cli, &srv));
    TEST_ASSERT_EQUAL_PTR(CLIENT_ALPN[0], g_cli_conn.alpn);
    // The next connection in the same place starts with no protocol
    srv.alpn = EMBED_NULL;
    srv.alpn_count = 0;
    TEST_ASSERT_TRUE(run_handshake(&cli, &srv));
    TEST_ASSERT_NULL(g_cli_conn.alpn);
}

// ---------------------------------------------------------------------------
// The parameters of a hello that build_client_hello does not write
// ---------------------------------------------------------------------------

#define ALERT_PROTOCOL_VERSION 70
#define ALERT_NO_APPLICATION_PROTOCOL 120

// The header of 4 octets, and the 41 octets of the body ahead of the length of the extensions.
#define HELLO_LENGTH_AT 45u

// Put @p ext at the end of the hello at @p ch, and correct its two lengths. The result is the new length.
static embed_word hello_append(embed_u8 *ch, embed_word ch_len, const embed_u8 *ext, embed_word ext_len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ch + ch_len, .src = ext, .bytes = ext_len);
    const embed_word whole = ch_len + ext_len;
    const embed_word extensions = whole - HELLO_LENGTH_AT - 2u;
    // Explicit casts keep each octet of a length below 65536
    ch[HELLO_LENGTH_AT] = (embed_u8)(extensions >> 8);
    ch[HELLO_LENGTH_AT + 1u] = (embed_u8)extensions;
    ch[2] = (embed_u8)((whole - 4u) >> 8);
    ch[3] = (embed_u8)(whole - 4u);
    return whole;
}

// RFC 8446 sec 4.2.1 and appendix D.2: a client that does not offer TLS 1.3 gets a protocol_version alert.
void test_rfc8446_d2_a_client_with_no_tls_13_gets_protocol_version(void)
{
    embed_u8 ch[512];
    embed_u8 rec[1024];
    init_server();
    const embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    // The first extension is supported_versions, and the one version of its list becomes TLS 1.2
    TEST_ASSERT_EQUAL_HEX8(0x04, ch[HELLO_LENGTH_AT + 2u + 6u]);
    ch[HELLO_LENGTH_AT + 2u + 6u] = 0x03;
    TEST_ASSERT_EQUAL_INT(-1, feed_plaintext(PROTOCORE_TLS_CT_HANDSHAKE, ch, ch_len, rec, EMBED_SIZEOF(rec)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_PROTOCOL_VERSION, server_alert());
}

// RFC 9001 sec 8.2: "A fatal unsupported_extension alert MUST be sent by an implementation that supports this extension
// if the extension is received when the transport is not QUIC."
void test_rfc9001_s8_2_the_parameters_of_quic_end_a_tls_handshake(void)
{
    // max_idle_timeout (RFC 9000 sec 18.2), with a value of 10
    static const embed_u8 QUIC_PARAMETERS[] = {0x00, 0x39, 0x00, 0x03, 0x01, 0x01, 0x0A};
    embed_u8 ch[512];
    embed_u8 rec[1024];
    init_server();
    embed_word ch_len =
        build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
    ch_len = hello_append(ch, ch_len, QUIC_PARAMETERS, EMBED_SIZEOF(QUIC_PARAMETERS));
    TEST_ASSERT_EQUAL_INT(-1, feed_plaintext(PROTOCORE_TLS_CT_HANDSHAKE, ch, ch_len, rec, EMBED_SIZEOF(rec)));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNSUPPORTED_EXTENSION, server_alert());
}

// RFC 7301 sec 3.1 and sec 3.2: the server compares whole names, and it reads no name past the end of the list. A
// client with no ALPN gets no protocol, and its handshake goes on.
void test_rfc7301_s3_2_the_server_reads_each_name_of_the_offer(void)
{
    static const char *const SERVER_ALPN[2] = {"h2", "http/1.1"};
    static const embed_u8 OTHER[] = {0x00, 0x10, 0x00, 0x08, 0x00, 0x06, 0x02, 'h', '3', 0x02, 'z', 'z'};
    static const embed_u8 SECOND[] = {0x00, 0x10, 0x00, 0x08, 0x00, 0x06, 0x02, 'h', '3', 0x02, 'h', '2'};
    static const embed_u8 CUT[] = {0x00, 0x10, 0x00, 0x08, 0x00, 0x06, 0x02, 'h', '3', 0x09, 'h', '2'};
    static const struct
    {
        const embed_u8 *extension;
        embed_word length;
        embed_bool taken;
        const char *protocol;
    } ROWS[4] = {
        {EMBED_NULL, 0u, EMBED_TRUE, EMBED_NULL},
        {OTHER, EMBED_SIZEOF(OTHER), EMBED_FALSE, EMBED_NULL},
        {SECOND, EMBED_SIZEOF(SECOND), EMBED_TRUE, "h2"},
        {CUT, EMBED_SIZEOF(CUT), EMBED_FALSE, EMBED_NULL},
    };
    embed_u8 ch[512];
    embed_u8 rec[1024];
    for (embed_word row = 0u; row < 4u; row++)
    {
        setUp();
        g_cfg.alpn = SERVER_ALPN;
        g_cfg.alpn_count = 2u;
        init_server();
        embed_word ch_len =
            build_client_hello(ch, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE, PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256);
        if (ROWS[row].extension != EMBED_NULL)
        {
            ch_len = hello_append(ch, ch_len, ROWS[row].extension, ROWS[row].length);
        }
        const int wrote = feed_plaintext(PROTOCORE_TLS_CT_HANDSHAKE, ch, ch_len, rec, EMBED_SIZEOF(rec));
        if (ROWS[row].taken)
        {
            TEST_ASSERT_GREATER_THAN_INT(0, wrote);
        }
        else
        {
            TEST_ASSERT_EQUAL_INT(-1, wrote);
            TEST_ASSERT_EQUAL_UINT8(ROWS[row].extension == CUT ? ALERT_DECODE_ERROR : ALERT_NO_APPLICATION_PROTOCOL,
                                    server_alert());
        }
        if (ROWS[row].protocol != EMBED_NULL)
        {
            TEST_ASSERT_EQUAL_STRING(ROWS[row].protocol, g_conn.alpn);
        }
        else
        {
            TEST_ASSERT_NULL(g_conn.alpn);
        }
    }
    g_cfg.alpn = EMBED_NULL;
    g_cfg.alpn_count = 0u;
}

// RFC 6066 sec 3 and RFC 7301 sec 3.1: the hello holds the name of the server and of the protocol whole. A name of 255
// octets fits. A longer name and an empty name end the client before it sends, because a cut name is another name.
void test_a_name_that_the_hello_cannot_hold_is_an_internal_error(void)
{
    static char name[257];
    static const char *const PROTOCOLS[1] = {name};
    g_edit_type = TLS_HS_FINISHED;
    TEST_ASSERT_TRUE(run_edited_flight(edit_none) > 0);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = name, .val = 'a', .bytes = EMBED_SIZEOF(name) - 1u);
    for (embed_word field = 0u; field < 2u; field++)
    {
        g_cli_cfg.hostname = (field == 0u) ? name : "example.com";
        g_cli_cfg.alpn = (field == 0u) ? EMBED_NULL : PROTOCOLS;
        g_cli_cfg.alpn_count = (embed_u8)field; // 0 or 1
        name[255] = 'a';
        TEST_ASSERT_EQUAL_size_t(0u, client_starts(EMBED_SIZEOF(g_cli_out)));
        TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, client_alert());
        name[255] = '\0';
        TEST_ASSERT_GREATER_THAN_size_t(255u, client_starts(EMBED_SIZEOF(g_cli_out)));
        name[0] = '\0';
        TEST_ASSERT_EQUAL_size_t(0u, client_starts(EMBED_SIZEOF(g_cli_out)));
        TEST_ASSERT_EQUAL_UINT8(ALERT_INTERNAL_ERROR, client_alert());
        name[0] = 'a';
    }
}

// The connection keeps the key of the peer up to PROTOCORE_TLS_CONN_PEERKEY_CAP. A certificate with an RSA key of 3072
// bits, which the anchor signed, ends the handshake. A cut key would check no signature.
void test_a_key_past_its_room_is_an_unsupported_certificate(void)
{
    static const embed_u8 RSA_ALGORITHM[15] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
                                               0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};
    static const embed_u8 EXPONENT[5] = {0x02, 0x03, 0x01, 0x00, 0x01};
    static const embed_u8 CA[] = {0x30, 0x03, 0x01, 0x01, 0xFF};
    static embed_u8 modulus[385];
    static embed_u8 key[420];
    static embed_u8 spki[460];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = modulus, .val = 0xC5, .bytes = EMBED_SIZEOF(modulus));
    modulus[0] = 0x00;
    // RSAPublicKey (RFC 8017 sec A.1.1), then the BIT STRING around it, then the SubjectPublicKeyInfo
    embed_word used = x509_put(key, 0x02u, modulus, EMBED_SIZEOF(modulus));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = key + used, .src = EXPONENT, .bytes = EMBED_SIZEOF(EXPONENT));
    used = x509_put(key, 0x30u, key, used + EMBED_SIZEOF(EXPONENT));
    EMBED_CALL(memor.move_up, MemoriaCfg, .dst = key + 1u, .src = key, .bytes = used);
    key[0] = 0x00;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spki, .src = RSA_ALGORITHM, .bytes = EMBED_SIZEOF(RSA_ALGORITHM));
    used = EMBED_SIZEOF(RSA_ALGORITHM) + x509_put(spki + EMBED_SIZEOF(RSA_ALGORITHM), 0x03u, key, used + 1u);
    used = x509_put(spki, 0x30u, spki, used);

    embed_u8 ca_ext[64];
    TlsConnConfig cli, srv;
    x509_configs(&cli, &srv, EMBED_NULL);
    cli.ca_len = made_cert(g_made_ca, ca_ext, x509_extension(ca_ext, 19u, EMBED_TRUE, CA, EMBED_SIZEOF(CA)));
    cli.ca_der = g_made_ca;
    g_made_spki = (X509Bytes){.p = spki, .len = used};
    srv.cert_len = made_cert(g_made_leaf, EMBED_NULL, 0u);
    srv.cert_der = g_made_leaf;
    g_made_spki = (X509Bytes){0};
    TEST_ASSERT_FALSE(run_handshake(&cli, &srv));
    TEST_ASSERT_EQUAL_UINT8(ALERT_UNSUPPORTED_CERTIFICATE, client_alert());
}

// ---------------------------------------------------------------------------
// KeyUpdate (RFC 8446 sec 4.6.3)
// ---------------------------------------------------------------------------

static embed_u8 g_record[256];

// Seal @p len octets at @p body as one record of @p type under the write keys of @p from. The result is its length.
static embed_word sealed_by(TlsConn *from, embed_u8 type, const embed_u8 *body, embed_word len)
{
    TlsRecordV.key.keys = &from->ap_tx;
    TlsRecordV.content_type = type;
    TlsRecordV.sealed.pt = body;
    TlsRecordV.sealed.pt_len = len;
    TlsRecordV.out_args.out = g_record;
    TlsRecordV.out_args.out_cap = EMBED_SIZEOF(g_record);
    TlsRecord.protect(EMBED_NULL);
    TEST_ASSERT_NOT_EQUAL(0u, TlsRecordV.n);
    return TlsRecordV.n;
}

// Open the record of @p len octets at @p into. The result is the count of its application data, or -1 when it failed.
static int opened_by(TlsConn *into, embed_word len)
{
    static embed_u8 plain[256];
    embed_word plain_len = 0u;
    TlsConnectionV.conn = into;
    TlsConnectionV.io.rec = g_record;
    TlsConnectionV.io.rec_len = len;
    TlsConnectionV.out_args.out = plain;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(plain);
    TlsConnectionV.out_args.out_len = &plain_len;
    TlsConnection.open_app(EMBED_NULL);
    return TlsConnectionV.ok ? (int)plain_len : -1;
}

// Move the write keys of @p from by the rule of sec 7.2, with HKDF itself and not with the engine.
static void write_keys_move(TlsConn *from, embed_word secret_at)
{
    static embed_u8 work[IDEMIP_HKDF_WORK_BYTES] __attribute__((aligned(8)));
    embed_u8 next[TLS13_SECRET_MAX];
    const HkdfLabel terms = {.secret = from->ks.s + secret_at, .prefix = "tls13 ", .label = "traffic upd"};
    TEST_ASSERT_TRUE(hkdf.expand_label(work, from->ks.len, &terms, next, from->ks.len));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = from->ks.s + secret_at, .src = next, .bytes = from->ks.len);
    TlsRecordV.key.keys = &from->ap_tx;
    TlsRecordV.key.cipher = from->cfg->cipher;
    TlsRecordV.key.secret = next;
    TlsRecord.keys_derive(EMBED_NULL);
}

// The KeyUpdate that @p from owes, into g_record. The result is its length, or 0 for none.
static embed_word update_of(TlsConn *from)
{
    TlsConnectionV.conn = from;
    TlsConnectionV.out_args.out = g_record;
    TlsConnectionV.out_args.out_cap = EMBED_SIZEOF(g_record);
    TlsConnection.key_update(EMBED_NULL);
    return TlsConnectionV.n;
}

static void data_goes(TlsConn *from, TlsConn *into)
{
    static const embed_u8 DATA[5] = "data";
    TEST_ASSERT_EQUAL_INT(5, opened_by(into, sealed_by(from, PROTOCORE_TLS_CT_APPLICATION_DATA, DATA, 5u)));
}

// RFC 8446 sec 4.6.3: "Upon receiving a KeyUpdate, the receiver MUST update its receiving keys." A request gets one
// KeyUpdate back ahead of the next data, and more requests before it get the same one. Each end and each suite does so.
void test_rfc8446_s4_6_3_a_key_update_moves_the_keys(void)
{
    static const embed_u8 QUIET[5] = {24u, 0u, 0u, 1u, 0u};
    static const embed_u8 ASKS[5] = {24u, 0u, 0u, 1u, 1u};
    for (embed_u8 turn = 0u; turn < 4u; turn++)
    {
        drive_full_handshake((turn & 1u) != 0u ? TLS_CIPHER_AES_256_GCM_SHA384 : TLS_CIPHER_AES_128_GCM_SHA256);
        TlsConn *const from = (turn & 2u) != 0u ? &g_conn : &g_cli_conn;
        TlsConn *const into = (turn & 2u) != 0u ? &g_cli_conn : &g_conn;
        const embed_word secret_at = (turn & 2u) != 0u ? TLS13_KS_SERVER_AP : TLS13_KS_CLIENT_AP;
        TEST_ASSERT_EQUAL_INT(0, opened_by(into, sealed_by(from, PROTOCORE_TLS_CT_HANDSHAKE, QUIET, 5u)));
        write_keys_move(from, secret_at);
        data_goes(from, into);
        TEST_ASSERT_EQUAL_size_t(0u, update_of(into));
        for (embed_u8 again = 0u; again < 2u; again++)
        {
            TEST_ASSERT_EQUAL_INT(0, opened_by(into, sealed_by(from, PROTOCORE_TLS_CT_HANDSHAKE, ASKS, 5u)));
            write_keys_move(from, secret_at);
        }
        data_goes(from, into);
        const embed_word answer = update_of(into);
        TEST_ASSERT_EQUAL_size_t(PROTOCORE_TLS_KEY_UPDATE_REC, answer);
        TEST_ASSERT_EQUAL_INT(0, opened_by(from, answer));
        TEST_ASSERT_EQUAL_size_t(0u, update_of(into));
        TEST_ASSERT_EQUAL_size_t(0u, update_of(from)); // The answer asks for nothing.
        data_goes(into, from);
        data_goes(from, into);
    }
}

// RFC 8446 sec 4.6.3: a value past 1 is an illegal_parameter. Sec 5.1: no octet follows a KeyUpdate in its record, and
// no handshake record is empty. Sec 4.6.1: only a server sends a ticket.
void test_rfc8446_s4_6_3_a_malformed_key_update_ends_the_connection(void)
{
    static const struct
    {
        embed_u8 message[8];
        embed_word len;
        embed_u8 alert;
    } BAD[] = {{{24u, 0u, 0u, 1u, 2u}, 5u, TLS_ALERT_ILLEGAL_PARAMETER},
               {{24u, 0u, 0u, 0u}, 4u, TLS_ALERT_DECODE_ERROR},
               {{24u, 0u, 0u, 2u, 0u, 0u}, 6u, TLS_ALERT_DECODE_ERROR},
               {{24u, 0u, 0u, 1u, 0u, 24u}, 6u, TLS_ALERT_UNEXPECTED_MESSAGE},
               {{24u, 0u, 0u, 1u}, 4u, TLS_ALERT_UNEXPECTED_MESSAGE},
               {{24u, 0u, 0u}, 3u, TLS_ALERT_UNEXPECTED_MESSAGE},
               {{4u, 0u, 0u, 0u}, 4u, TLS_ALERT_UNEXPECTED_MESSAGE}};
    for (embed_word at = 0u; at < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); at++)
    {
        drive_full_handshake(TLS_CIPHER_AES_128_GCM_SHA256);
        const embed_word len = sealed_by(&g_cli_conn, PROTOCORE_TLS_CT_HANDSHAKE, BAD[at].message, BAD[at].len);
        TEST_ASSERT_EQUAL_INT(-1, opened_by(&g_conn, len));
        TEST_ASSERT_EQUAL_UINT8(BAD[at].alert, server_alert());
    }
}

// RFC 8446 sec 5.1 permits no empty handshake record. The type 0 behind the octet 22 is padding (sec 5.4). Thus the
// receiver finds the type 22 and no content.
void test_rfc8446_s5_1_an_empty_record_behind_the_handshake_is_refused(void)
{
    static const embed_u8 TYPE[1] = {PROTOCORE_TLS_CT_HANDSHAKE};
    drive_full_handshake(TLS_CIPHER_AES_128_GCM_SHA256);
    TEST_ASSERT_EQUAL_INT(-1, opened_by(&g_conn, sealed_by(&g_cli_conn, 0u, TYPE, 1u)));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, server_alert());
}

// RFC 8446 sec 4.6.3: a KeyUpdate ahead of the Finished of its sender is an unexpected_message.
void test_rfc8446_s4_6_3_a_key_update_before_the_finished_is_refused(void)
{
    static const embed_u8 QUIET[5] = {24u, 0u, 0u, 1u, 0u};
    drive_full_handshake(TLS_CIPHER_AES_128_GCM_SHA256);
    g_conn.state = TLS_CONN_WAIT_FINISHED;
    TEST_ASSERT_EQUAL_INT(-1, opened_by(&g_conn, sealed_by(&g_cli_conn, PROTOCORE_TLS_CT_HANDSHAKE, QUIET, 5u)));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, server_alert());
}

// RFC 8446 sec 5.5: an end takes a new key before the limit of AES-GCM. A KeyUpdate that has no room stays due, and one
// with no keys does not go out.
void test_rfc8446_s5_5_a_key_ends_before_its_limit(void)
{
    drive_full_handshake(TLS_CIPHER_AES_128_GCM_SHA256);
    g_conn.ap_tx.seq = 0xFFFFFFu;
    g_cli_conn.ap_rx.seq = 0xFFFFFFu;
    TEST_ASSERT_EQUAL_size_t(0u, update_of(&g_conn));
    data_goes(&g_conn, &g_cli_conn);
    TlsConnectionV.conn = &g_conn;
    TlsConnectionV.out_args.out_cap = PROTOCORE_TLS_KEY_UPDATE_REC - 1u;
    TlsConnectionV.out_args.out = g_record;
    TlsConnection.key_update(EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0u, TlsConnectionV.n);
    TEST_ASSERT_EQUAL_INT(0, opened_by(&g_cli_conn, update_of(&g_conn)));
    TEST_ASSERT_EQUAL_UINT64(0u, g_conn.ap_tx.seq);
    data_goes(&g_conn, &g_cli_conn);
    g_conn.ap_keys_ready = EMBED_FALSE;
    g_conn.key_update_due = EMBED_TRUE;
    TEST_ASSERT_EQUAL_size_t(0u, update_of(&g_conn));
}

// RFC 8446 sec 5: a record type that has no use here is an unexpected_message, also under the application keys.
void test_rfc8446_s5_an_unknown_record_type_ends_the_connection(void)
{
    static const embed_u8 ONE[1] = {1u};
    drive_full_handshake(TLS_CIPHER_AES_128_GCM_SHA256);
    TEST_ASSERT_EQUAL_INT(-1, opened_by(&g_conn, sealed_by(&g_cli_conn, PROTOCORE_TLS_CT_CHANGE_CIPHER_SPEC, ONE, 1u)));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_UNEXPECTED_MESSAGE, server_alert());
}
