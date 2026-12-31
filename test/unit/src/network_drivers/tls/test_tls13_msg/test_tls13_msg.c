// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the TLS 1.3 handshake message codec
// (network_drivers/tls/tls13_msg/tls13_msg.h).
//
// Two published byte strings carry this file. RFC 8448 sec 3 prints a complete TLS 1.3 exchange. Thus
// test_rfc8448_server_hello_bytes builds its 90-octet ServerHello again, octet for octet, from the same random, key
// share and empty session id. The case test_rfc8448_client_hello_parse gives its 196-octet ClientHello to the parser,
// and reads back the fields that the RFC's own hex shows.
//
// RFC 8446 sec 4.4.3 prints the signed content for a 32-byte-0x01 transcript hash. That pins the 64-space pad, the
// exact context string and the 0x00 separator, with no trust in the assembler of this module.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "network_drivers/tls/tls13_rpk/tls13_rpk.h"
#include "shared/octets/octets.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/hash/sha512.h"

#include <unity.h>

static embed_u8 tls13_rpk_work[16]; // the borrow an entry takes; Tls13Rpk never reads it

static embed_u8 tls13_msg_work[16]; // the borrow an entry takes; Tls13Msg never reads it

// ed25519.sign, .verify and .public_key are what this suite calls, directly and through
// protocore_tls13_build_cert_verify. Thus the span is theirs. IDEMIP_ED25519_WORK_BYTES already
// carries the SHA-512 context they hash with.
static embed_u8 g_work[IDEMIP_ED25519_WORK_BYTES] __attribute__((aligned(8)));

void setUp(void)
{
}
void tearDown(void)
{
}

// RFC 8448 sec 3, "{server} create an ephemeral x25519 key pair": the server's public key.
static const embed_u8 RFC8448_SERVER_SHARE[32] = {0xc9, 0x82, 0x88, 0x76, 0x11, 0x20, 0x95, 0xfe, 0x66, 0x76, 0x2b,
                                                  0xdb, 0xf7, 0xc6, 0x72, 0xe1, 0x56, 0xd6, 0xcc, 0x25, 0x3b, 0x83,
                                                  0x3d, 0xf1, 0xdd, 0x69, 0xb1, 0xb0, 0x4e, 0x75, 0x1f, 0x0f};

// The 32-byte Random of the same trace's ServerHello.
static const embed_u8 RFC8448_SERVER_RANDOM[32] = {0xa6, 0xaf, 0x06, 0xa4, 0x12, 0x18, 0x60, 0xdc, 0x5e, 0x6e, 0x60,
                                                   0x24, 0x9c, 0xd3, 0x4c, 0x95, 0x93, 0x0c, 0x8a, 0xc5, 0xcb, 0x14,
                                                   0x34, 0xda, 0xc1, 0x55, 0x77, 0x2e, 0xd3, 0xe2, 0x69, 0x28};

// RFC 8448 sec 3: "ServerHello (90 octets)", copied from the trace verbatim.
static const embed_u8 RFC8448_SERVER_HELLO[90] = {
    0x02, 0x00, 0x00, 0x56,                                                                         // ServerHello, 86
    0x03, 0x03,                                                                                     // legacy_version
    0xa6, 0xaf, 0x06, 0xa4, 0x12, 0x18, 0x60, 0xdc, 0x5e, 0x6e, 0x60, 0x24, 0x9c, 0xd3, 0x4c, 0x95, // Random
    0x93, 0x0c, 0x8a, 0xc5, 0xcb, 0x14, 0x34, 0xda, 0xc1, 0x55, 0x77, 0x2e, 0xd3, 0xe2, 0x69, 0x28,
    0x00,                                           // session_id echo
    0x13, 0x01,                                     // AES_128_GCM
    0x00,                                           // compression
    0x00, 0x2e,                                     // extensions
    0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, // key_share x25519
    0xc9, 0x82, 0x88, 0x76, 0x11, 0x20, 0x95, 0xfe, 0x66, 0x76, 0x2b, 0xdb, 0xf7, 0xc6, 0x72, 0xe1,
    0x56, 0xd6, 0xcc, 0x25, 0x3b, 0x83, 0x3d, 0xf1, 0xdd, 0x69, 0xb1, 0xb0, 0x4e, 0x75, 0x1f, 0x0f,
    0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions = TLS 1.3
};

// RFC 8448 sec 3: "ClientHello (196 octets)", copied from the trace verbatim.
static const embed_u8 RFC8448_CLIENT_HELLO[196] = {
    0x01, 0x00, 0x00, 0xc0, 0x03, 0x03, 0xcb, 0x34, 0xec, 0xb1, 0xe7, 0x81, 0x63, 0xba, 0x1c, 0x38, 0xc6, 0xda,
    0xcb, 0x19, 0x6a, 0x6d, 0xff, 0xa2, 0x1a, 0x8d, 0x99, 0x12, 0xec, 0x18, 0xa2, 0xef, 0x62, 0x83, 0x02, 0x4d,
    0xec, 0xe7, 0x00, 0x00, 0x06, 0x13, 0x01, 0x13, 0x03, 0x13, 0x02, 0x01, 0x00, 0x00, 0x91, 0x00, 0x00, 0x00,
    0x0b, 0x00, 0x09, 0x00, 0x00, 0x06, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x0a, 0x00, 0x14, 0x00, 0x12, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x01, 0x00, 0x01, 0x01, 0x01,
    0x02, 0x01, 0x03, 0x01, 0x04, 0x00, 0x23, 0x00, 0x00, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00,
    0x20, 0x99, 0x38, 0x1d, 0xe5, 0x60, 0xe4, 0xbd, 0x43, 0xd2, 0x3d, 0x8e, 0x43, 0x5a, 0x7d, 0xba, 0xfe, 0xb3,
    0xc0, 0x6e, 0x51, 0xc1, 0x3c, 0xae, 0x4d, 0x54, 0x13, 0x69, 0x1e, 0x52, 0x9a, 0xaf, 0x2c, 0x00, 0x2b, 0x00,
    0x03, 0x02, 0x03, 0x04, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03,
    0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x01, 0x04, 0x02, 0x05, 0x02,
    0x06, 0x02, 0x02, 0x02, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01,
};

// RFC 8448 sec 3: the same trace's client x25519 key_share, inside the ClientHello above.
static const embed_u8 RFC8448_CLIENT_SHARE[32] = {0x99, 0x38, 0x1d, 0xe5, 0x60, 0xe4, 0xbd, 0x43, 0xd2, 0x3d, 0x8e,
                                                  0x43, 0x5a, 0x7d, 0xba, 0xfe, 0xb3, 0xc0, 0x6e, 0x51, 0xc1, 0x3c,
                                                  0xae, 0x4d, 0x54, 0x13, 0x69, 0x1e, 0x52, 0x9a, 0xaf, 0x2c};

// A new build of RFC 8448's ServerHello from its inputs must reproduce its octets: same random, same 32-byte X25519
// share, empty legacy_session_id_echo, TLS_AES_128_GCM_SHA256, TLS 1.3.
void test_rfc8448_server_hello_bytes(void)
{
    embed_u8 out[128];
    Tls13MsgV.build_server_hello_args.out = out;
    Tls13MsgV.build_server_hello_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_server_hello_args.random = RFC8448_SERVER_RANDOM;
    Tls13MsgV.build_server_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_server_hello_args.session_id_len = 0;
    Tls13MsgV.build_server_hello_args.share = RFC8448_SERVER_SHARE;
    Tls13MsgV.build_server_hello_args.share_len = EMBED_SIZEOF(RFC8448_SERVER_SHARE);
    Tls13MsgV.build_server_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_server_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_server_hello_args.dtls = EMBED_FALSE;
    Tls13MsgV.build_server_hello_args.conn_id = EMBED_NULL;
    Tls13MsgV.build_server_hello_args.conn_id_len = 0;
    Tls13Msg.build_server_hello(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RFC8448_SERVER_HELLO), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_SERVER_HELLO, out, EMBED_SIZEOF(RFC8448_SERVER_HELLO));
}

// RFC 8446 sec 4.1.3: legacy_session_id_echo is the contents of the client's legacy_session_id field, as a verbatim
// echo. The 24-bit handshake length grows by exactly the length of the echo.
void test_server_hello_echoes_the_session_id(void)
{
    static const embed_u8 SID[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
                                     0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                                     0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    embed_u8 out[160];
    Tls13MsgV.build_server_hello_args.out = out;
    Tls13MsgV.build_server_hello_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_server_hello_args.random = RFC8448_SERVER_RANDOM;
    Tls13MsgV.build_server_hello_args.session_id = SID;
    Tls13MsgV.build_server_hello_args.session_id_len = EMBED_SIZEOF(SID);
    Tls13MsgV.build_server_hello_args.share = RFC8448_SERVER_SHARE;
    Tls13MsgV.build_server_hello_args.share_len = 32;
    Tls13MsgV.build_server_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_server_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_server_hello_args.dtls = EMBED_FALSE;
    Tls13MsgV.build_server_hello_args.conn_id = EMBED_NULL;
    Tls13MsgV.build_server_hello_args.conn_id_len = 0;
    Tls13Msg.build_server_hello(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(RFC8448_SERVER_HELLO) + EMBED_SIZEOF(SID), n);

    // Handshake header: msg_type then a 24-bit length of everything after it.
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_SERVER_HELLO, out[0]);
    embed_u32 hs_len = ((embed_u32)out[1] << 16) | ((embed_u32)out[2] << 8) | out[3];
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(n - 4), hs_len);

    TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(SID), out[4 + 2 + 32]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SID, out + 4 + 2 + 32 + 1, EMBED_SIZEOF(SID));
}

// The RFC's own ClientHello, read back field by field from the hex above:
//   - legacy_session_id is length 0.
//   - cipher_suites is 13 01 13 03 13 02, which contains 0x1301.
//   - supported_groups lists 001d (x25519), and supported_versions lists 0304.
//   - key_share carries an x25519 entry with the 32-byte share, and server_name carries "server".
//   - signature_algorithms lists fifteen schemes, and 0807 (ed25519) is not one of them.
//   - There is no ALPN and no transport params.
void test_rfc8448_client_hello_parse(void)
{
    Tls13ClientHello ch;
    Tls13MsgV.parse_client_hello_args.msg = RFC8448_CLIENT_HELLO;
    Tls13MsgV.parse_client_hello_args.len = EMBED_SIZEOF(RFC8448_CLIENT_HELLO);
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);

    TEST_ASSERT_EQUAL_UINT8(0u, ch.session_id_len);
    TEST_ASSERT_TRUE(ch.offers_aes128gcm_sha256);
    TEST_ASSERT_TRUE(ch.offers_tls13);
    TEST_ASSERT_TRUE(ch.offers_x25519);
    TEST_ASSERT_TRUE(ch.has_key_share);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_CLIENT_SHARE, ch.client_x25519, 32);

    TEST_ASSERT_FALSE(ch.offers_ed25519); // 0x0807 is absent from this trace's list
    TEST_ASSERT_FALSE(ch.offers_h3_alpn);
    TEST_ASSERT_NULL(ch.quic_tp);
    TEST_ASSERT_FALSE(ch.has_server_cert_type);
    TEST_ASSERT_FALSE(ch.has_conn_id);

    TEST_ASSERT_NOT_NULL(ch.sni);
    TEST_ASSERT_EQUAL_UINT(6u, ch.sni_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("server", ch.sni, 6);
}

// RFC 8446 sec 4.1.2: "legacy_compression_methods: ... this vector MUST contain exactly one byte,
// set to zero"; sec 4.1.3 fixes legacy_session_id at 0..32 octets. And a truncated or mistyped
// message is not a ClientHello at all.
void test_malformed_client_hello_is_refused(void)
{
    embed_u8 buf[EMBED_SIZEOF(RFC8448_CLIENT_HELLO)];
    Tls13ClientHello ch;

    // The parser accepts the message as it is. Thus each refusal below comes from its change.
    Tls13MsgV.parse_client_hello_args = (Tls13MsgParseClientHelloArgs){
        .msg = RFC8448_CLIENT_HELLO, .len = EMBED_SIZEOF(RFC8448_CLIENT_HELLO), .out = &ch, .dtls = EMBED_FALSE};
    Tls13MsgV.ok = EMBED_FALSE; // the call must write its own result
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);

    // Wrong handshake type.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (RFC8448_CLIENT_HELLO), .bytes = (EMBED_SIZEOF(buf)));
    buf[0] = TLS_HS_SERVER_HELLO;
    Tls13MsgV.parse_client_hello_args.msg = buf;
    Tls13MsgV.parse_client_hello_args.len = EMBED_SIZEOF(buf);
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);

    // The 24-bit length claims more body than the buffer holds.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (RFC8448_CLIENT_HELLO), .bytes = (EMBED_SIZEOF(buf)));
    buf[3] = 0xff;
    Tls13MsgV.parse_client_hello_args.msg = buf;
    Tls13MsgV.parse_client_hello_args.len = EMBED_SIZEOF(buf);
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);

    // legacy_compression_methods with a non-zero method.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (RFC8448_CLIENT_HELLO), .bytes = (EMBED_SIZEOF(buf)));
    buf[4 + 2 + 32 + 1 + 2 + 6 + 1] = 0x01; // the single compression method octet
    Tls13MsgV.parse_client_hello_args.msg = buf;
    Tls13MsgV.parse_client_hello_args.len = EMBED_SIZEOF(buf);
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);

    // A session id longer than the 32 the struct permits.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (RFC8448_CLIENT_HELLO), .bytes = (EMBED_SIZEOF(buf)));
    buf[4 + 2 + 32] = 33;
    Tls13MsgV.parse_client_hello_args.msg = buf;
    Tls13MsgV.parse_client_hello_args.len = EMBED_SIZEOF(buf);
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);

    // Nothing at all, and just a header.
    Tls13MsgV.parse_client_hello_args.msg = RFC8448_CLIENT_HELLO;
    Tls13MsgV.parse_client_hello_args.len = 0;
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);
    Tls13MsgV.parse_client_hello_args.msg = RFC8448_CLIENT_HELLO;
    Tls13MsgV.parse_client_hello_args.len = 4;
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);

    // An odd cipher_suites length: sec 4.1.2 makes it a vector of 2-byte CipherSuites.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (RFC8448_CLIENT_HELLO), .bytes = (EMBED_SIZEOF(buf)));
    buf[4 + 2 + 32 + 1 + 1] = 0x07;
    Tls13MsgV.parse_client_hello_args.msg = buf;
    Tls13MsgV.parse_client_hello_args.len = EMBED_SIZEOF(buf);
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);
}

// RFC 8446 sec 4.4.3 prints the content that a server CertificateVerify signature covers, for a
// transcript hash of 32 bytes of 01:
//
// ```
//   64 octets of 0x20, then 544c5320312e332c20736572766572204365727469666963617465566572696679
//   ("TLS 1.3, server CertificateVerify"), then 00, then the 32 hash octets.
// ```
void test_rfc8446_4_4_3_signed_content(void)
{
    static const embed_u8 HASH[32] = {0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                                      0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                                      0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01};
    static const embed_u8 WANT[130] = {
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x54, 0x4c, 0x53, 0x20,
        0x31, 0x2e, 0x33, 0x2c, 0x20, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0x20, 0x43, 0x65, 0x72, 0x74, 0x69,
        0x66, 0x69, 0x63, 0x61, 0x74, 0x65, 0x56, 0x65, 0x72, 0x69, 0x66, 0x79, 0x00, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    };
    embed_u8 out[160];
    Tls13MsgV.cert_verify_content_args.out = out;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.cert_verify_content_args.transcript_hash = HASH;
    Tls13MsgV.cert_verify_content_args.hash_len = 32;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_TRUE;
    Tls13Msg.cert_verify_content(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    // sec 4.4.3: "The context string for a client signature is 'TLS 1.3, client CertificateVerify'". Thus the two
    // contexts differ in exactly one word and never produce the same signed content.
    embed_u8 cli[160];
    Tls13MsgV.cert_verify_content_args.out = cli;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(cli);
    Tls13MsgV.cert_verify_content_args.transcript_hash = HASH;
    Tls13MsgV.cert_verify_content_args.hash_len = 32;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_FALSE;
    Tls13Msg.cert_verify_content(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), Tls13MsgV.n);
    TEST_ASSERT_NOT_EQUAL(0, ((int)(protocore_octets_eq(cli, out, EMBED_SIZEOF(WANT)) ? 0 : 1)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, cli, 64);             // the pad is the same
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT + 97, cli + 97, 33);   // separator + hash are the same
    TEST_ASSERT_EQUAL_UINT8_ARRAY("client", cli + 64 + 9, 6); // only the role word differs

    // A destination too small writes nothing and not a partial content.
    Tls13MsgV.cert_verify_content_args.out = out;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(WANT) - 1;
    Tls13MsgV.cert_verify_content_args.transcript_hash = HASH;
    Tls13MsgV.cert_verify_content_args.hash_len = 32;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_TRUE;
    Tls13Msg.cert_verify_content(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);
}

// RFC 8446 sec 4.4.3: the message has the signature algorithm, then the signature. It carries algorithm = ed25519
// (0x0807) and a 64-byte RFC 8032 signature. That signature must verify against the sec 4.4.3 content, under the public
// key of the same seed.
void test_cert_verify_signature_round_trip(void)
{
    static const embed_u8 SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                      0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                      0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
    static const embed_u8 HASH[32] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                      0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x23,
                                      0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x0f, 0x1e, 0x2d, 0x3c};
    embed_u8 msg[128];
    Tls13MsgV.build_cert_verify_args.sign_work = g_work;
    Tls13MsgV.build_cert_verify_args.out = msg;
    Tls13MsgV.build_cert_verify_args.cap = EMBED_SIZEOF(msg);
    Tls13MsgV.build_cert_verify_args.transcript_hash = HASH;
    Tls13MsgV.build_cert_verify_args.hash_len = 32;
    Tls13MsgV.build_cert_verify_args.seed = SEED;
    Tls13Msg.build_cert_verify(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_EQUAL_UINT(4u + 2u + 2u + (embed_word)IDEMIP_ED25519_SIG_LEN, n);

    TEST_ASSERT_EQUAL_HEX8(TLS_HS_CERTIFICATE_VERIFY, msg[0]);
    embed_u32 hs_len = ((embed_u32)msg[1] << 16) | ((embed_u32)msg[2] << 8) | msg[3];
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(n - 4), hs_len);
    TEST_ASSERT_EQUAL_HEX16(TLS_SIG_ED25519, (embed_u16)((msg[4] << 8) | msg[5]));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ED25519_SIG_LEN, (embed_u16)((msg[6] << 8) | msg[7]));

    embed_u8 content[160];
    Tls13MsgV.cert_verify_content_args.out = content;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(content);
    Tls13MsgV.cert_verify_content_args.transcript_hash = HASH;
    Tls13MsgV.cert_verify_content_args.hash_len = 32;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_TRUE;
    Tls13Msg.cert_verify_content(tls13_msg_work);
    embed_word clen = Tls13MsgV.n;
    embed_u8 pub[IDEMIP_ED25519_KEY_LEN];
    ed25519.public_key(g_work, SEED, pub);
    embed_bool ed25519_ok = ed25519.verify(g_work, pub, content, clen, msg + 8);
    TEST_ASSERT_TRUE(ed25519_ok);

    // The signature covers only that content: a different transcript hash does not verify under the same signature.
    embed_u8 other[32];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (other), .src = (HASH), .bytes = (32));
    other[0] ^= 0x01;
    Tls13MsgV.cert_verify_content_args.out = content;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(content);
    Tls13MsgV.cert_verify_content_args.transcript_hash = other;
    Tls13MsgV.cert_verify_content_args.hash_len = 32;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_TRUE;
    Tls13Msg.cert_verify_content(tls13_msg_work);
    embed_word olen = Tls13MsgV.n;
    ed25519_ok = ed25519.verify(g_work, pub, content, olen, msg + 8);
    TEST_ASSERT_FALSE(ed25519_ok);
}

// RFC 8446 sec 4.4.2: "Certificate { opaque certificate_request_context<0..2^8-1>; CertificateEntry
// certificate_list<0..2^24-1>; }". Each entry is cert_data<1..2^24-1>, then extensions<0..2^16-1>. One DER certificate,
// empty context, no entry extensions.
void test_rfc8446_4_4_2_certificate_layout(void)
{
    static const embed_u8 DER[5] = {0x30, 0x03, 0x02, 0x01, 0x00};
    embed_u8 out[64];
    Tls13MsgV.build_certificate_args.out = out;
    Tls13MsgV.build_certificate_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_certificate_args.cert_der = DER;
    Tls13MsgV.build_certificate_args.cert_len = EMBED_SIZEOF(DER);
    Tls13Msg.build_certificate(tls13_msg_work);
    embed_word n = Tls13MsgV.n;

    // 4 header + 1 context + 3 list length + 3 cert length + 5 cert + 2 extensions.
    TEST_ASSERT_EQUAL_UINT(4u + 1u + 3u + 3u + EMBED_SIZEOF(DER) + 2u, n);
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_CERTIFICATE, out[0]);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(n - 4), ((embed_u32)out[1] << 16) | ((embed_u32)out[2] << 8) | out[3]);
    TEST_ASSERT_EQUAL_UINT8(0u, out[4]); // empty certificate_request_context
    embed_u32 list_len = ((embed_u32)out[5] << 16) | ((embed_u32)out[6] << 8) | out[7];
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(3 + EMBED_SIZEOF(DER) + 2), list_len);
    embed_u32 cert_len = ((embed_u32)out[8] << 16) | ((embed_u32)out[9] << 8) | out[10];
    TEST_ASSERT_EQUAL_UINT32((embed_u32)EMBED_SIZEOF(DER), cert_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(DER, out + 11, EMBED_SIZEOF(DER));
    TEST_ASSERT_EQUAL_HEX16(0, (embed_u16)((out[11 + EMBED_SIZEOF(DER)] << 8) | out[12 + EMBED_SIZEOF(DER)]));
}

// RFC 8446 sec 4.4.4: "Finished { opaque verify_data[Hash.length]; }". For SHA-256 that is 32 octets. The message is
// only those octets, behind the 4-byte handshake header.
void test_rfc8446_4_4_4_finished(void)
{
    static const embed_u8 VD[32] = {0xa8, 0xec, 0x43, 0x6d, 0x67, 0x76, 0x34, 0xae, 0x52, 0x5a, 0xc1,
                                    0xfc, 0xeb, 0xe1, 0x1a, 0x03, 0x9e, 0xc1, 0x76, 0x94, 0xfa, 0xc6,
                                    0xe9, 0x85, 0x27, 0xb6, 0x42, 0xf2, 0xed, 0xd5, 0xce, 0x61};
    embed_u8 out[64];
    Tls13MsgV.build_finished_args.out = out;
    Tls13MsgV.build_finished_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_finished_args.verify_data = VD;
    Tls13MsgV.build_finished_args.verify_len = 32;
    Tls13Msg.build_finished(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_EQUAL_UINT(4u + 32u, n);
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_FINISHED, out[0]);
    TEST_ASSERT_EQUAL_UINT32(32u, ((embed_u32)out[1] << 16) | ((embed_u32)out[2] << 8) | out[3]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(VD, out + 4, 32);
}

// RFC 8446 sec 4.4.1: after a HelloRetryRequest, the transcript has "message_hash || 00 00 Hash.length ||
// Hash(ClientHello1)" in place of ClientHello1. The value of message_hash is 254.
void test_rfc8446_4_4_1_message_hash(void)
{
    static const embed_u8 CH1[32] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                     0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                     0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00};
    embed_u8 out[48];
    Tls13MsgV.build_message_hash_args.out = out;
    Tls13MsgV.build_message_hash_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_message_hash_args.ch1_hash = CH1;
    Tls13Msg.build_message_hash(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_EQUAL_UINT(36u, n);
    TEST_ASSERT_EQUAL_HEX8(254, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[2]);
    TEST_ASSERT_EQUAL_HEX8(32, out[3]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(CH1, out + 4, 32);
}

// RFC 8446 sec 4.1.3: the HelloRetryRequest message uses the same structure as the ServerHello. Its
// Random has the special value of the SHA-256 of "HelloRetryRequest":
//
// ```
//   CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91
//   C2 A2 11 16 7A BB 8C 5E 07 9E 09 E2 C8 A8 33 9C
// ```
void test_rfc8446_4_1_3_hello_retry_request(void)
{
    static const embed_u8 HRR_RANDOM[32] = {0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                            0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                            0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(HRR_RANDOM, protocore_tls13_hrr_random, 32);

    static const embed_u8 COOKIE[8] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7};
    embed_u8 out[128];
    Tls13MsgV.build_hello_retry_request_args.out = out;
    Tls13MsgV.build_hello_retry_request_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_hello_retry_request_args.session_id = EMBED_NULL;
    Tls13MsgV.build_hello_retry_request_args.session_id_len = 0;
    Tls13MsgV.build_hello_retry_request_args.selected_group = TLS_GROUP_X25519;
    Tls13MsgV.build_hello_retry_request_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_hello_retry_request_args.cookie = COOKIE;
    Tls13MsgV.build_hello_retry_request_args.cookie_len = EMBED_SIZEOF(COOKIE);
    Tls13MsgV.build_hello_retry_request_args.dtls = EMBED_FALSE;
    Tls13Msg.build_hello_retry_request(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_SERVER_HELLO, out[0]); // sec 4.1.4: it IS a ServerHello on the wire
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(n - 4), ((embed_u32)out[1] << 16) | ((embed_u32)out[2] << 8) | out[3]);
    TEST_ASSERT_EQUAL_HEX16(0x0303, (embed_u16)((out[4] << 8) | out[5]));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(HRR_RANDOM, out + 6, 32);
    TEST_ASSERT_EQUAL_UINT8(0u, out[38]); // legacy_session_id_echo
    TEST_ASSERT_EQUAL_HEX16(PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256, (embed_u16)((out[39] << 8) | out[40]));
    TEST_ASSERT_EQUAL_UINT8(0u, out[41]); // legacy_compression_method

    // The builder refuses a cookie wider than a 16-bit extension body can name, and does not truncate it.
    Tls13MsgV.build_hello_retry_request_args.out = out;
    Tls13MsgV.build_hello_retry_request_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_hello_retry_request_args.session_id = EMBED_NULL;
    Tls13MsgV.build_hello_retry_request_args.session_id_len = 0;
    Tls13MsgV.build_hello_retry_request_args.selected_group = TLS_GROUP_X25519;
    Tls13MsgV.build_hello_retry_request_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_hello_retry_request_args.cookie = COOKIE;
    Tls13MsgV.build_hello_retry_request_args.cookie_len = 0xFFFE;
    Tls13MsgV.build_hello_retry_request_args.dtls = EMBED_FALSE;
    Tls13Msg.build_hello_retry_request(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);
}

// RFC 9001 sec 8.2 gives the transport parameters extension codepoint 0x0039, and RFC 7301 defines ALPN.
// EncryptedExtensions carries both. A round trip through the ClientHello parser proves that the extension bodies are
// well formed, because the parser reads the same extension vector.
void test_encrypted_extensions_carries_alpn_and_transport_params(void)
{
    static const embed_u8 TP[6] = {0x0b, 0x01, 0x0a, 0x0e, 0x01, 0x02};
    embed_u8 out[128];
    Tls13MsgV.build_encrypted_extensions_args.out = out;
    Tls13MsgV.build_encrypted_extensions_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_encrypted_extensions_args.quic_tp = TP;
    Tls13MsgV.build_encrypted_extensions_args.quic_tp_len = EMBED_SIZEOF(TP);
    Tls13MsgV.build_encrypted_extensions_args.rpk_server_cert = EMBED_FALSE;
    Tls13Msg.build_encrypted_extensions(tls13_msg_work);
    embed_word n = Tls13MsgV.n;

    // 4 header + 2 extensions length + (4 + 5) ALPN + (4 + 6) transport params.
    TEST_ASSERT_EQUAL_UINT(4u + 2u + 9u + 4u + EMBED_SIZEOF(TP), n);
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_ENCRYPTED_EXTENSIONS, out[0]);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(n - 4), ((embed_u32)out[1] << 16) | ((embed_u32)out[2] << 8) | out[3]);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)(n - 6), (embed_u16)((out[4] << 8) | out[5]));

    // ALPN (0x0010) with a ProtocolNameList holding one 2-octet name, "h3".
    TEST_ASSERT_EQUAL_HEX16(0x0010, (embed_u16)((out[6] << 8) | out[7]));
    TEST_ASSERT_EQUAL_HEX16(5, (embed_u16)((out[8] << 8) | out[9]));
    TEST_ASSERT_EQUAL_HEX16(3, (embed_u16)((out[10] << 8) | out[11]));
    TEST_ASSERT_EQUAL_UINT8(2u, out[12]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("h3", out + 13, 2);

    // quic_transport_parameters (RFC 9001 sec 8.2, codepoint 0x39) with the bytes from the caller.
    TEST_ASSERT_EQUAL_HEX16(TLS_EXT_QUIC_TRANSPORT_PARAMS, (embed_u16)((out[15] << 8) | out[16]));
    TEST_ASSERT_EQUAL_HEX16((embed_u16)EMBED_SIZEOF(TP), (embed_u16)((out[17] << 8) | out[18]));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(TP, out + 19, EMBED_SIZEOF(TP));

    // The DTLS profile of the same message carries no extensions at all.
    Tls13MsgV.build_encrypted_extensions_empty_args.out = out;
    Tls13MsgV.build_encrypted_extensions_empty_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_encrypted_extensions_empty_args.rpk_server_cert = EMBED_FALSE;
    Tls13MsgV.build_encrypted_extensions_empty_args.alpn = EMBED_NULL;
    Tls13Msg.build_encrypted_extensions_empty(tls13_msg_work);
    embed_word m = Tls13MsgV.n;
    TEST_ASSERT_EQUAL_UINT(6u, m);
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_ENCRYPTED_EXTENSIONS, out[0]);
    TEST_ASSERT_EQUAL_UINT32(2u, ((embed_u32)out[1] << 16) | ((embed_u32)out[2] << 8) | out[3]);
    TEST_ASSERT_EQUAL_HEX16(0, (embed_u16)((out[4] << 8) | out[5]));
}

// A ClientHello with the extensions that a QUIC/HTTP3 server needs. The parser must surface ALPN "h3" (RFC 7301), and
// the quic_transport_parameters body (RFC 9001 sec 8.2). It must also surface ed25519 in signature_algorithms (RFC 8446
// sec 4.2.3, scheme 0x0807).
void test_quic_client_hello_extensions(void)
{
    static const embed_u8 CH[] = {
        0x01, 0x00, 0x00, 0x60,                         // ClientHello, body 96 octets
        0x03, 0x03,                                     // legacy_version
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, // Random
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x00,                                                            // legacy_session_id: empty
        0x00, 0x02, 0x13, 0x01,                                          // cipher_suites: TLS_AES_128_GCM_SHA256
        0x01, 0x00,                                                      // legacy_compression_methods: { 0 }
        0x00, 0x35,                                                      // extensions, 53 octets
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04,                        // supported_versions: TLS 1.3
        0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d,                  // supported_groups: x25519
        0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07,                  // signature_algorithms: ed25519
        0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x02, 'h',  '3',  0x01, 'x', // ALPN: "h3", "x"
        0x00, 0x39, 0x00, 0x03, 0x0b, 0x01, 0x0a,                        // quic_transport_parameters
        0x00, 0x14, 0x00, 0x02, 0x01, 0x00,                              // server_certificate_type: X509
        0x00, 0x33, 0x00, 0x02, 0x00, 0x00,                              // key_share: no share
    };
    Tls13ClientHello ch;
    Tls13MsgV.parse_client_hello_args.msg = CH;
    Tls13MsgV.parse_client_hello_args.len = EMBED_SIZEOF(CH);
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_TRUE(ch.offers_tls13);
    TEST_ASSERT_TRUE(ch.offers_aes128gcm_sha256);
    TEST_ASSERT_TRUE(ch.offers_x25519);
    TEST_ASSERT_TRUE(ch.offers_ed25519);
    TEST_ASSERT_TRUE(ch.offers_h3_alpn);
    TEST_ASSERT_TRUE(ch.has_server_cert_type);
    TEST_ASSERT_TRUE(ch.offers_x509_server_cert);
    TEST_ASSERT_NOT_NULL(ch.quic_tp);
    TEST_ASSERT_EQUAL_UINT(3u, ch.quic_tp_len);
    TEST_ASSERT_EQUAL_HEX8(0x0b, ch.quic_tp[0]);

    // An offer of the x25519 group is not the same as a share for it: the key_share of this message is empty. Thus the
    // parser reports the group but no share.
    TEST_ASSERT_FALSE(ch.has_key_share);
}

// Every builder reports 0, and does not write a truncated handshake message. Half a message would go to the transcript
// hash and to the peer as if it were whole.
void test_builders_refuse_a_short_buffer(void)
{
    embed_u8 small[8];
    embed_u8 vd[32];
    embed_u8 der[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (vd), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(vd)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (der), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(der)));

    Tls13MsgV.build_server_hello_args.out = small;
    Tls13MsgV.build_server_hello_args.cap = EMBED_SIZEOF(small);
    Tls13MsgV.build_server_hello_args.random = RFC8448_SERVER_RANDOM;
    Tls13MsgV.build_server_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_server_hello_args.session_id_len = 0;
    Tls13MsgV.build_server_hello_args.share = RFC8448_SERVER_SHARE;
    Tls13MsgV.build_server_hello_args.share_len = 32;
    Tls13MsgV.build_server_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_server_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_server_hello_args.dtls = EMBED_FALSE;
    Tls13MsgV.build_server_hello_args.conn_id = EMBED_NULL;
    Tls13MsgV.build_server_hello_args.conn_id_len = 0;
    Tls13Msg.build_server_hello(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);
    Tls13MsgV.build_finished_args.out = small;
    Tls13MsgV.build_finished_args.cap = EMBED_SIZEOF(small);
    Tls13MsgV.build_finished_args.verify_data = vd;
    Tls13MsgV.build_finished_args.verify_len = 32;
    Tls13Msg.build_finished(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);
    Tls13MsgV.build_certificate_args.out = small;
    Tls13MsgV.build_certificate_args.cap = EMBED_SIZEOF(small);
    Tls13MsgV.build_certificate_args.cert_der = der;
    Tls13MsgV.build_certificate_args.cert_len = EMBED_SIZEOF(der);
    Tls13Msg.build_certificate(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);
    Tls13MsgV.build_message_hash_args.out = small;
    Tls13MsgV.build_message_hash_args.cap = EMBED_SIZEOF(small);
    Tls13MsgV.build_message_hash_args.ch1_hash = vd;
    Tls13Msg.build_message_hash(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);
    Tls13MsgV.build_encrypted_extensions_args.out = small;
    Tls13MsgV.build_encrypted_extensions_args.cap = EMBED_SIZEOF(small);
    Tls13MsgV.build_encrypted_extensions_args.quic_tp = der;
    Tls13MsgV.build_encrypted_extensions_args.quic_tp_len = EMBED_SIZEOF(der);
    Tls13MsgV.build_encrypted_extensions_args.rpk_server_cert = EMBED_FALSE;
    Tls13Msg.build_encrypted_extensions(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);
    Tls13MsgV.build_cert_verify_args.sign_work = g_work;
    Tls13MsgV.build_cert_verify_args.out = small;
    Tls13MsgV.build_cert_verify_args.cap = EMBED_SIZEOF(small);
    Tls13MsgV.build_cert_verify_args.transcript_hash = vd;
    Tls13MsgV.build_cert_verify_args.hash_len = 32;
    Tls13MsgV.build_cert_verify_args.seed = vd;
    Tls13Msg.build_cert_verify(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);
    Tls13MsgV.build_hello_retry_request_args.out = small;
    Tls13MsgV.build_hello_retry_request_args.cap = EMBED_SIZEOF(small);
    Tls13MsgV.build_hello_retry_request_args.session_id = EMBED_NULL;
    Tls13MsgV.build_hello_retry_request_args.session_id_len = 0;
    Tls13MsgV.build_hello_retry_request_args.selected_group = TLS_GROUP_X25519;
    Tls13MsgV.build_hello_retry_request_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_hello_retry_request_args.cookie = EMBED_NULL;
    Tls13MsgV.build_hello_retry_request_args.cookie_len = 0;
    Tls13MsgV.build_hello_retry_request_args.dtls = EMBED_FALSE;
    Tls13Msg.build_hello_retry_request(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);

    // Exactly the message's own length is enough.
    embed_u8 exact[40];
    Tls13MsgV.build_finished_args.out = exact;
    Tls13MsgV.build_finished_args.cap = 36;
    Tls13MsgV.build_finished_args.verify_data = vd;
    Tls13MsgV.build_finished_args.verify_len = 32;
    Tls13Msg.build_finished(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(36u, Tls13MsgV.n);
    Tls13MsgV.build_finished_args.out = exact;
    Tls13MsgV.build_finished_args.cap = 35;
    Tls13MsgV.build_finished_args.verify_data = vd;
    Tls13MsgV.build_finished_args.verify_len = 32;
    Tls13Msg.build_finished(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);
}

// ---------------------------------------------------------------------------
// The client half: a ClientHello builder and a ServerHello parser (RFC 8446
// sec 4.1.2 / 4.1.3). The check of the parser uses the own ServerHello octets of
// the RFC 8448 sec 3 trace. The check of the builder gives what it wrote to the
// server-side parser, which the rest of this file already pins to that trace.
// ---------------------------------------------------------------------------

void test_rfc8448_server_hello_parse(void)
{
    Tls13ServerHello sh;
    Tls13MsgV.parse_server_hello_args.msg = RFC8448_SERVER_HELLO;
    Tls13MsgV.parse_server_hello_args.len = EMBED_SIZEOF(RFC8448_SERVER_HELLO);
    Tls13MsgV.parse_server_hello_args.out = &sh;
    Tls13MsgV.parse_server_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_server_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_FALSE(sh.is_hrr);
    TEST_ASSERT_TRUE(sh.selected_tls13);
    TEST_ASSERT_EQUAL_HEX16(PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256, sh.cipher_suite);
    TEST_ASSERT_EQUAL_UINT8(0u, sh.session_id_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_SERVER_RANDOM, sh.random, 32);
    TEST_ASSERT_TRUE(sh.has_key_share);
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519, sh.group);
    TEST_ASSERT_EQUAL_UINT(32u, sh.share_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RFC8448_SERVER_SHARE, sh.share, 32);
}

// The parser refuses a truncated ServerHello, and does not read past it.
void test_server_hello_parse_refuses_truncation(void)
{
    Tls13ServerHello sh;
    for (embed_word n = 0; n < EMBED_SIZEOF(RFC8448_SERVER_HELLO); n++)
    {
        Tls13MsgV.parse_server_hello_args.msg = RFC8448_SERVER_HELLO;
        Tls13MsgV.parse_server_hello_args.len = n;
        Tls13MsgV.parse_server_hello_args.out = &sh;
        Tls13MsgV.parse_server_hello_args.dtls = EMBED_FALSE;
        Tls13Msg.parse_server_hello(tls13_msg_work);
        TEST_ASSERT_FALSE(Tls13MsgV.ok);
    }
}

// The bytes of the RFC 8448 ServerHello up to its extensions: the header, legacy_version, random, an empty
// legacy_session_id, cipher_suite and legacy_compression_method.
#define SH_HEAD_LEN 42u

static embed_u8 g_sh[160];

// Put a ServerHello in g_sh: the RFC 8448 head with @p random, then the extensions in @p exts. The lengths of the
// header and of the extension block agree with what follows. The function gives the length of the message.
static embed_word server_hello_with(const embed_u8 *random, const embed_u8 *exts, embed_word exts_len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_sh, .src = RFC8448_SERVER_HELLO, .bytes = SH_HEAD_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_sh + 6, .src = random, .bytes = 32);
    g_sh[SH_HEAD_LEN] = (embed_u8)(exts_len >> 8);
    g_sh[SH_HEAD_LEN + 1u] = (embed_u8)exts_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_sh + SH_HEAD_LEN + 2u, .src = exts, .bytes = exts_len);
    const embed_word body = SH_HEAD_LEN + 2u + exts_len - 4u;
    g_sh[1] = (embed_u8)(body >> 16);
    g_sh[2] = (embed_u8)(body >> 8);
    g_sh[3] = (embed_u8)body;
    return 4u + body;
}

static embed_bool g_dtls; // the ServerHello is one of DTLS

static embed_bool server_hello_parses(const embed_u8 *msg, embed_word len)
{
    Tls13ServerHello sh;
    Tls13MsgV.parse_server_hello_args.msg = msg;
    Tls13MsgV.parse_server_hello_args.len = len;
    Tls13MsgV.parse_server_hello_args.out = &sh;
    Tls13MsgV.parse_server_hello_args.dtls = g_dtls;
    Tls13Msg.parse_server_hello(tls13_msg_work);
    return Tls13MsgV.ok;
}

// The parser refuses a body that ends inside a field, also when the header gives the shorter length. Thus each field
// check of the parser sees the end of the body, and the check of the header length does not hide it.
void test_server_hello_parse_refuses_a_body_that_ends_in_a_field(void)
{
    for (embed_word n = 4; n < EMBED_SIZEOF(RFC8448_SERVER_HELLO); n++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_sh, .src = RFC8448_SERVER_HELLO, .bytes = n);
        g_sh[1] = 0;
        g_sh[2] = (embed_u8)((n - 4u) >> 8);
        g_sh[3] = (embed_u8)(n - 4u);
        TEST_ASSERT_FALSE(server_hello_parses(g_sh, n));
    }
}

// RFC 8446 sec 4.1.3: legacy_session_id_echo is 0 to 32 octets, and legacy_compression_method MUST be 0.
void test_server_hello_parse_refuses_bad_legacy_fields(void)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_sh, .src = RFC8448_SERVER_HELLO,
               .bytes = EMBED_SIZEOF(RFC8448_SERVER_HELLO));
    TEST_ASSERT_TRUE(server_hello_parses(g_sh, EMBED_SIZEOF(RFC8448_SERVER_HELLO)));
    g_sh[38] = 33; // legacy_session_id_echo: one octet past 32
    TEST_ASSERT_FALSE(server_hello_parses(g_sh, EMBED_SIZEOF(RFC8448_SERVER_HELLO)));
    g_sh[38] = 0;
    g_sh[41] = 1; // legacy_compression_method
    TEST_ASSERT_FALSE(server_hello_parses(g_sh, EMBED_SIZEOF(RFC8448_SERVER_HELLO)));
}

// RFC 8446 sec 4.2: the parser refuses an extension that claims more octets than its block holds.
void test_server_hello_parse_refuses_an_extension_past_its_block(void)
{
    static const embed_u8 EXTS[] = {0x00, 0x2b, 0x00, 0x03, 0x03, 0x04}; // supported_versions, 3 claimed, 2 there
    TEST_ASSERT_FALSE(server_hello_parses(g_sh, server_hello_with(RFC8448_SERVER_RANDOM, EXTS, EMBED_SIZEOF(EXTS))));
}

// RFC 8446 sec 4.2.8: a KeyShareServerHello is a KeyShareEntry, and the key_exchange length fills the extension. A
// KeyShareHelloRetryRequest is the selected_group alone.
void test_server_hello_parse_refuses_a_bad_key_share(void)
{
    static const embed_u8 SHORT[] = {0x00, 0x33, 0x00, 0x03, 0x00, 0x1d, 0x00}; // three octets: no key_exchange length
    TEST_ASSERT_FALSE(server_hello_parses(g_sh, server_hello_with(RFC8448_SERVER_RANDOM, SHORT, EMBED_SIZEOF(SHORT))));
    static const embed_u8 LONGER[] = {0x00, 0x33, 0x00, 0x05, 0x00, 0x1d, 0x00, 0x02, 0xaa}; // 2 claimed, 1 there
    TEST_ASSERT_FALSE(
        server_hello_parses(g_sh, server_hello_with(RFC8448_SERVER_RANDOM, LONGER, EMBED_SIZEOF(LONGER))));
    static const embed_u8 HRR_SHARE[] = {0x00, 0x33, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x00}; // a group and a length
    TEST_ASSERT_FALSE(
        server_hello_parses(g_sh, server_hello_with(protocore_tls13_hrr_random, HRR_SHARE, EMBED_SIZEOF(HRR_SHARE))));
}

// RFC 8446 sec 4.2.2: a Cookie is a vector of 1 to 2^16-1 octets with a 2-octet length that fills the extension.
void test_server_hello_parse_refuses_a_bad_cookie(void)
{
    static const embed_u8 NO_LENGTH[] = {0x00, 0x2c, 0x00, 0x01, 0x00};
    TEST_ASSERT_FALSE(
        server_hello_parses(g_sh, server_hello_with(protocore_tls13_hrr_random, NO_LENGTH, EMBED_SIZEOF(NO_LENGTH))));
    static const embed_u8 SHORT[] = {0x00, 0x2c, 0x00, 0x03, 0x00, 0x02, 0xaa}; // 2 claimed, 1 there
    TEST_ASSERT_FALSE(
        server_hello_parses(g_sh, server_hello_with(protocore_tls13_hrr_random, SHORT, EMBED_SIZEOF(SHORT))));
}

// RFC 9146 sec 3: the connection_id extension holds cid<0..2^8-1>, and its 1-octet length fills the extension. An
// empty cid is legal. RFC 9147 sec 9: the extension is for DTLS, and a HelloRetryRequest does not have it.
void test_server_hello_parse_reads_the_connection_id(void)
{
    static const embed_u8 CID[] = {0x00, 0x36, 0x00, 0x03, 0x02, 0xc1, 0xd2};
    Tls13ServerHello sh;
    Tls13MsgV.parse_server_hello_args.msg = g_sh;
    Tls13MsgV.parse_server_hello_args.len = server_hello_with(RFC8448_SERVER_RANDOM, CID, EMBED_SIZEOF(CID));
    Tls13MsgV.parse_server_hello_args.out = &sh;
    Tls13MsgV.parse_server_hello_args.dtls = EMBED_TRUE;
    Tls13Msg.parse_server_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_TRUE(sh.has_conn_id);
    TEST_ASSERT_EQUAL_UINT(2u, sh.conn_id_len);
    TEST_ASSERT_EQUAL_HEX8(0xc1, sh.conn_id[0]);
    TEST_ASSERT_EQUAL_HEX8(0xd2, sh.conn_id[1]);

    static const embed_u8 EMPTY[] = {0x00, 0x36, 0x00, 0x01, 0x00};
    TEST_ASSERT_FALSE(server_hello_parses(g_sh, server_hello_with(RFC8448_SERVER_RANDOM, EMPTY, EMBED_SIZEOF(EMPTY))));
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_ILLEGAL_PARAMETER, Tls13MsgV.alert);
    g_dtls = EMBED_TRUE;
    TEST_ASSERT_FALSE(
        server_hello_parses(g_sh, server_hello_with(protocore_tls13_hrr_random, EMPTY, EMBED_SIZEOF(EMPTY))));
    TEST_ASSERT_TRUE(server_hello_parses(g_sh, server_hello_with(RFC8448_SERVER_RANDOM, EMPTY, EMBED_SIZEOF(EMPTY))));
    static const embed_u8 NO_LENGTH[] = {0x00, 0x36, 0x00, 0x00};
    TEST_ASSERT_FALSE(
        server_hello_parses(g_sh, server_hello_with(RFC8448_SERVER_RANDOM, NO_LENGTH, EMBED_SIZEOF(NO_LENGTH))));
    static const embed_u8 SHORT[] = {0x00, 0x36, 0x00, 0x02, 0x02, 0xc1}; // 2 claimed, 1 there
    TEST_ASSERT_FALSE(server_hello_parses(g_sh, server_hello_with(RFC8448_SERVER_RANDOM, SHORT, EMBED_SIZEOF(SHORT))));
    g_dtls = EMBED_FALSE;
}

// Write @p value as a 24-bit big-endian length at @p at.
static void put_u24(embed_u8 *at, embed_word value)
{
    at[0] = (embed_u8)(value >> 16);
    at[1] = (embed_u8)(value >> 8);
    at[2] = (embed_u8)value;
}

// The offset of the extensions length in RFC8448_CLIENT_HELLO, after the header, legacy_version, random, the empty
// legacy_session_id, three suites and legacy_compression_methods.
#define CH_EXTS_LEN_AT 49u

// The parser refuses a ClientHello body that ends inside a field. The header and the extensions length give the cut
// length. Thus the check of each field sees the end. A cut at the end of an extension leaves whole fields, and the case
// steps over it.
void test_client_hello_parse_refuses_a_body_that_ends_in_a_field(void)
{
    static embed_u8 buf[EMBED_SIZEOF(RFC8448_CLIENT_HELLO)];
    static embed_bool whole[EMBED_SIZEOF(RFC8448_CLIENT_HELLO) + 1u];
    whole[CH_EXTS_LEN_AT] = EMBED_TRUE; // sec 4.1.2: a hello of an older version can have no extensions
    for (embed_word at = CH_EXTS_LEN_AT + 2u; at <= EMBED_SIZEOF(RFC8448_CLIENT_HELLO);)
    {
        whole[at] = EMBED_TRUE;
        if (at + 4u > EMBED_SIZEOF(RFC8448_CLIENT_HELLO))
        {
            break;
        }
        at += 4u + (embed_word)((RFC8448_CLIENT_HELLO[at + 2u] << 8) | RFC8448_CLIENT_HELLO[at + 3u]);
    }
    Tls13ClientHello ch;
    for (embed_word n = 4; n < EMBED_SIZEOF(RFC8448_CLIENT_HELLO); n++)
    {
        if (whole[n])
        {
            continue;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = RFC8448_CLIENT_HELLO, .bytes = n);
        put_u24(buf + 1, n - 4u);
        if (n >= CH_EXTS_LEN_AT + 2u)
        {
            const embed_word exts = n - CH_EXTS_LEN_AT - 2u;
            buf[CH_EXTS_LEN_AT] = (embed_u8)(exts >> 8);
            buf[CH_EXTS_LEN_AT + 1u] = (embed_u8)exts;
        }
        Tls13MsgV.parse_client_hello_args.msg = buf;
        Tls13MsgV.parse_client_hello_args.len = n;
        Tls13MsgV.parse_client_hello_args.out = &ch;
        Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
        Tls13Msg.parse_client_hello(tls13_msg_work);
        TEST_ASSERT_FALSE_MESSAGE(Tls13MsgV.ok, "a ClientHello cut inside a field was accepted");
    }
}

// RFC 8446 sec 4.1.2: the extensions are the last field of a ClientHello, and their length gives the end of the body.
// A block shorter than the body leaves octets that no field holds. A longer block runs past the body. A session ID
// that runs past the body also fails.
void test_client_hello_parse_refuses_extensions_that_do_not_end_the_body(void)
{
    static embed_u8 buf[EMBED_SIZEOF(RFC8448_CLIENT_HELLO)];
    Tls13ClientHello ch;
    Tls13MsgV.parse_client_hello_args.msg = buf;
    Tls13MsgV.parse_client_hello_args.len = EMBED_SIZEOF(buf);
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;

    const embed_word exts = EMBED_SIZEOF(RFC8448_CLIENT_HELLO) - CH_EXTS_LEN_AT - 2u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = RFC8448_CLIENT_HELLO, .bytes = EMBED_SIZEOF(buf));
    buf[CH_EXTS_LEN_AT] = (embed_u8)((exts - 1u) >> 8);
    buf[CH_EXTS_LEN_AT + 1u] = (embed_u8)(exts - 1u);
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE_MESSAGE(Tls13MsgV.ok, "the last extension ran past the extensions block");

    buf[CH_EXTS_LEN_AT] = (embed_u8)((exts + 1u) >> 8);
    buf[CH_EXTS_LEN_AT + 1u] = (embed_u8)(exts + 1u);
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE_MESSAGE(Tls13MsgV.ok, "the extensions block ran past the body");

    // legacy_session_id of 32 octets, in a body that ends 10 octets into it.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = RFC8448_CLIENT_HELLO, .bytes = EMBED_SIZEOF(buf));
    buf[38] = 32;
    put_u24(buf + 1, 39u + 10u - 4u);
    Tls13MsgV.parse_client_hello_args.len = 39u + 10u;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE_MESSAGE(Tls13MsgV.ok, "a session ID past the body was accepted");
}

// RFC 8446 sec 4.1.2: a TLS 1.3 hello has one compression method, the null method. A second one ends the handshake with
// illegal_parameter, and that one is a null method too.
void test_client_hello_parse_refuses_a_second_compression_method(void)
{
    embed_u8 buf[EMBED_SIZEOF(RFC8448_CLIENT_HELLO) + 1u];
    const embed_word methods_at = CH_EXTS_LEN_AT - 2u; // the count, and one method behind it
    Tls13ClientHello ch;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = RFC8448_CLIENT_HELLO, .bytes = methods_at);
    buf[methods_at] = 2u;
    buf[methods_at + 1u] = 0u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + methods_at + 2u, .src = RFC8448_CLIENT_HELLO + methods_at + 1u,
               .bytes = EMBED_SIZEOF(RFC8448_CLIENT_HELLO) - methods_at - 1u);
    put_u24(buf + 1, EMBED_SIZEOF(buf) - 4u);
    Tls13MsgV.parse_client_hello_args.msg = buf;
    Tls13MsgV.parse_client_hello_args.len = EMBED_SIZEOF(buf);
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);
    TEST_ASSERT_EQUAL_UINT8(TLS_ALERT_ILLEGAL_PARAMETER, Tls13MsgV.alert);
}

// The field of Tls13ClientHello that one extension sets.
typedef enum
{
    CH_FIELD_TLS13,
    CH_FIELD_X25519,
    CH_FIELD_ED25519,
    CH_FIELD_KEY_SHARE,
    CH_FIELD_ALPN,
    CH_FIELD_SNI,
    CH_FIELD_CERT_TYPE,
    CH_FIELD_COOKIE,
    CH_FIELD_CONN_ID,
} ChField;

static embed_bool ch_field_set(const Tls13ClientHello *ch, ChField field)
{
    switch (field)
    {
    case CH_FIELD_TLS13:
        return ch->offers_tls13;
    case CH_FIELD_X25519:
        return ch->offers_x25519;
    case CH_FIELD_ED25519:
        return ch->offers_ed25519;
    case CH_FIELD_KEY_SHARE:
        return ch->has_key_share;
    case CH_FIELD_ALPN:
        return ch->alpn_list != EMBED_NULL || ch->offers_h3_alpn;
    case CH_FIELD_SNI:
        return ch->sni != EMBED_NULL;
    case CH_FIELD_CERT_TYPE:
        return ch->has_server_cert_type;
    case CH_FIELD_COOKIE:
        return ch->cookie != EMBED_NULL;
    default:
        return ch->has_conn_id;
    }
}

// One extension with a body that does not hold together, and the field that it must not set.
typedef struct
{
    embed_u16 type;
    embed_u8 body[12];
    embed_u8 len;
    ChField field;
    const char *what;
} BadExtension;

// IANA TLS ExtensionType values: server_name 0, supported_groups 10, signature_algorithms 13, ALPN 16,
// server_certificate_type 20, supported_versions 43, cookie 44, key_share 51, connection_id 54.
static const BadExtension BAD_EXTENSIONS[] = {
    {43u, {0}, 0u, CH_FIELD_TLS13, "supported_versions with no list length"},
    {10u, {0}, 1u, CH_FIELD_X25519, "supported_groups with a cut list length"},
    {13u, {0}, 1u, CH_FIELD_ED25519, "signature_algorithms with a cut list length"},
    {51u, {0}, 1u, CH_FIELD_KEY_SHARE, "key_share with a cut list length"},
    {51u, {0x00, 0x10, 0x00, 0x1d}, 4u, CH_FIELD_KEY_SHARE, "key_share with a list past the body"},
    {51u, {0x00, 0x06, 0x00, 0x1d, 0x00, 0x20, 0xAA, 0xBB}, 8u, CH_FIELD_KEY_SHARE, "key_share entry past the list"},
    {51u, {0x00, 0x05, 0x00, 0x1d, 0x00, 0x01, 0xAA}, 7u, CH_FIELD_KEY_SHARE, "x25519 key_share of one octet"},
    {51u, {0x00, 0x06, 0x00, 0x1d, 0x00, 0x00, 0xAA, 0xBB}, 8u, CH_FIELD_KEY_SHARE, "key_share of no octets"},
    {16u, {0}, 1u, CH_FIELD_ALPN, "ALPN with a cut list length"},
    {16u, {0x00, 0x09, 0x02, 'h', '3'}, 5u, CH_FIELD_ALPN, "ALPN with a list past the body"},
    {16u, {0x00, 0x03, 0x05, 'h', '3'}, 5u, CH_FIELD_ALPN, "ALPN name past the list"},
    {0u, {0}, 1u, CH_FIELD_SNI, "server_name with a cut list length"},
    {0u, {0x00, 0x09, 0x00, 0x00, 0x01}, 5u, CH_FIELD_SNI, "server_name with a list past the body"},
    {0u, {0x00, 0x02, 0x00, 0x00}, 4u, CH_FIELD_SNI, "server_name entry cut in its length"},
    {0u, {0x00, 0x05, 0x00, 0x00, 0x09, 'a', 'b'}, 7u, CH_FIELD_SNI, "server_name host past the list"},
    {20u, {0}, 0u, CH_FIELD_CERT_TYPE, "server_certificate_type with no list length"},
    {20u, {0x05, 0x02}, 2u, CH_FIELD_CERT_TYPE, "server_certificate_type list past the body"},
    {44u, {0}, 1u, CH_FIELD_COOKIE, "cookie with a cut length"},
    {44u, {0x00, 0x09, 0xAA}, 3u, CH_FIELD_COOKIE, "cookie past the body"},
    {54u, {0}, 0u, CH_FIELD_CONN_ID, "connection_id with no length"},
    {54u, {0x05, 0xAA}, 2u, CH_FIELD_CONN_ID, "connection_id past the body"},
};

// RFC 8446 sec 6: an extension with a body that does not parse ends the handshake with decode_error. A share with the
// wrong length for its group is an illegal_parameter. The field of the extension stays unset.
void test_client_hello_parse_refuses_an_extension_with_a_bad_body(void)
{
    static embed_u8 buf[CH_EXTS_LEN_AT + 2u + 4u + 12u];
    Tls13ClientHello ch;
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD_EXTENSIONS) / EMBED_SIZEOF(BAD_EXTENSIONS[0]); k++)
    {
        const BadExtension *const bad = &BAD_EXTENSIONS[k];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = RFC8448_CLIENT_HELLO, .bytes = CH_EXTS_LEN_AT);
        const embed_word exts = 4u + bad->len;
        buf[CH_EXTS_LEN_AT] = (embed_u8)(exts >> 8);
        buf[CH_EXTS_LEN_AT + 1u] = (embed_u8)exts;
        embed_u8 *const ext = buf + CH_EXTS_LEN_AT + 2u;
        ext[0] = (embed_u8)(bad->type >> 8);
        ext[1] = (embed_u8)bad->type;
        ext[2] = 0u;
        ext[3] = bad->len;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ext + 4, .src = bad->body, .bytes = bad->len);
        const embed_word n = CH_EXTS_LEN_AT + 2u + exts;
        put_u24(buf + 1, n - 4u);
        Tls13MsgV.parse_client_hello_args.msg = buf;
        Tls13MsgV.parse_client_hello_args.len = n;
        Tls13MsgV.parse_client_hello_args.out = &ch;
        Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
        Tls13Msg.parse_client_hello(tls13_msg_work);
        const embed_bool wrong_length = (embed_bool)(bad->type == 51u && bad->len == 7u);
        TEST_ASSERT_FALSE_MESSAGE(Tls13MsgV.ok, bad->what);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(wrong_length ? TLS_ALERT_ILLEGAL_PARAMETER : TLS_ALERT_DECODE_ERROR,
                                        Tls13MsgV.alert, bad->what);
        TEST_ASSERT_FALSE_MESSAGE(ch_field_set(&ch, bad->field), bad->what);
    }
}

// RFC 8446 sec 4.4.2: the parser refuses a Certificate body that ends inside a field. The header and the
// certificate_list length give the cut length. Thus the check of each field sees the end.
void test_certificate_parse_refuses_a_body_that_ends_in_a_field(void)
{
    static const embed_u8 DER[5] = {0x30, 0x03, 0x02, 0x01, 0x00};
    embed_u8 whole[64];
    Tls13MsgV.build_certificate_args.out = whole;
    Tls13MsgV.build_certificate_args.cap = EMBED_SIZEOF(whole);
    Tls13MsgV.build_certificate_args.cert_der = DER;
    Tls13MsgV.build_certificate_args.cert_len = EMBED_SIZEOF(DER);
    Tls13Msg.build_certificate(tls13_msg_work);
    const embed_word len = Tls13MsgV.n;
    TEST_ASSERT_NOT_EQUAL(0u, len);

    embed_u8 buf[64];
    const embed_u8 *cert = EMBED_NULL;
    embed_word cert_len = 0;
    for (embed_word n = 4; n < len; n++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = whole, .bytes = n);
        put_u24(buf + 1, n - 4u);
        if (n >= 8u)
        {
            put_u24(buf + 5, n - 8u); // certificate_list after a context of length 0
        }
        Tls13MsgV.parse_certificate_args.msg = buf;
        Tls13MsgV.parse_certificate_args.len = n;
        Tls13MsgV.parse_certificate_args.cert = &cert;
        Tls13MsgV.parse_certificate_args.cert_len = &cert_len;
        Tls13Msg.parse_certificate(tls13_msg_work);
        TEST_ASSERT_FALSE_MESSAGE(Tls13MsgV.ok, "a Certificate cut inside a field was accepted");
    }

    // A certificate_request_context longer than the body, and a first CertificateEntry of length 0.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = whole, .bytes = len);
    buf[4] = 0xff;
    Tls13MsgV.parse_certificate_args.msg = buf;
    Tls13MsgV.parse_certificate_args.len = len;
    Tls13Msg.parse_certificate(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = whole, .bytes = len);
    put_u24(buf + 8, 0);
    Tls13Msg.parse_certificate(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);
}

// RFC 8446 sec 4.4.3: the parser refuses a CertificateVerify that ends inside its signature, and one with octets
// after it.
void test_cert_verify_parse_refuses_a_bad_signature_length(void)
{
    // SignatureScheme ed25519 (0x0807), and a signature of 3 octets.
    static const embed_u8 WHOLE[] = {
        TLS_HS_CERTIFICATE_VERIFY, 0x00, 0x00, 0x07, 0x08, 0x07, 0x00, 0x03, 0xa1, 0xa2, 0xa3};
    embed_u8 buf[EMBED_SIZEOF(WHOLE) + 1u];
    embed_u16 scheme = 0;
    const embed_u8 *sig = EMBED_NULL;
    embed_word sig_len = 0;
    Tls13MsgV.parse_cert_verify_args.scheme = &scheme;
    Tls13MsgV.parse_cert_verify_args.sig = &sig;
    Tls13MsgV.parse_cert_verify_args.sig_len = &sig_len;

    Tls13MsgV.parse_cert_verify_args.msg = WHOLE;
    Tls13MsgV.parse_cert_verify_args.len = EMBED_SIZEOF(WHOLE);
    Tls13Msg.parse_cert_verify(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_EQUAL_HEX16(0x0807, scheme);
    TEST_ASSERT_EQUAL_UINT(3u, sig_len);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = WHOLE, .bytes = EMBED_SIZEOF(WHOLE));
    buf[7] = 0x04; // 4 claimed, 3 there
    Tls13MsgV.parse_cert_verify_args.msg = buf;
    Tls13MsgV.parse_cert_verify_args.len = EMBED_SIZEOF(WHOLE);
    Tls13Msg.parse_cert_verify(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = WHOLE, .bytes = EMBED_SIZEOF(WHOLE));
    buf[3] = 0x08; // one more octet after the signature
    buf[EMBED_SIZEOF(WHOLE)] = 0xa4;
    Tls13MsgV.parse_cert_verify_args.len = EMBED_SIZEOF(buf);
    Tls13Msg.parse_cert_verify(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);
}

// A HelloRetryRequest is a ServerHello with the fixed Random. Thus it comes back through the same parser with is_hrr
// set, the selected_group in place of a share, and the cookie to echo.
void test_hello_retry_request_parses_as_a_server_hello(void)
{
    static const embed_u8 COOKIE[19] = {0xc0, 0x01, 0xc0, 0x02, 0xc0, 0x03, 0xc0, 0x04, 0xc0, 0x05,
                                        0xc0, 0x06, 0xc0, 0x07, 0xc0, 0x08, 0xc0, 0x09, 0xc0};
    embed_u8 out[160];
    Tls13MsgV.build_hello_retry_request_args.out = out;
    Tls13MsgV.build_hello_retry_request_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_hello_retry_request_args.session_id = EMBED_NULL;
    Tls13MsgV.build_hello_retry_request_args.session_id_len = 0;
    Tls13MsgV.build_hello_retry_request_args.selected_group = TLS_GROUP_X25519;
    Tls13MsgV.build_hello_retry_request_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_hello_retry_request_args.cookie = COOKIE;
    Tls13MsgV.build_hello_retry_request_args.cookie_len = EMBED_SIZEOF(COOKIE);
    Tls13MsgV.build_hello_retry_request_args.dtls = EMBED_FALSE;
    Tls13Msg.build_hello_retry_request(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_NOT_EQUAL(0u, n);

    Tls13ServerHello sh;
    Tls13MsgV.parse_server_hello_args.msg = out;
    Tls13MsgV.parse_server_hello_args.len = n;
    Tls13MsgV.parse_server_hello_args.out = &sh;
    Tls13MsgV.parse_server_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_server_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_TRUE(sh.is_hrr);
    TEST_ASSERT_TRUE(sh.selected_tls13);
    TEST_ASSERT_TRUE(sh.has_key_share);
    TEST_ASSERT_EQUAL_HEX16(TLS_GROUP_X25519, sh.group);
    TEST_ASSERT_NULL(sh.share); // the HRR form carries selected_group only
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(COOKIE), sh.cookie_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(COOKIE, sh.cookie, EMBED_SIZEOF(COOKIE));
}

// The server-side parser reads what the builder writes: the two are mirrors. Thus the round trip pins the wire layout,
// and this file does not state it a second time.
void test_client_hello_round_trips_through_the_server_parser(void)
{
    static const embed_u8 CLIENT_RANDOM[32] = {0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
                                               0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
                                               0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0};
    static const embed_u8 SHARE[32] = {0x99, 0x38, 0x1d, 0xe5, 0x60, 0xe4, 0xbd, 0x43, 0xd2, 0x3d, 0x8e,
                                       0x43, 0x5a, 0x7d, 0xba, 0xfe, 0xb3, 0xc0, 0x6e, 0x51, 0xc1, 0x3c,
                                       0xae, 0x4d, 0x54, 0x13, 0x69, 0x1e, 0x52, 0x9a, 0xaf, 0x2c};
    embed_u8 out[512];
    Tls13MsgV.build_client_hello_args.out = out;
    Tls13MsgV.build_client_hello_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_client_hello_args.random = CLIENT_RANDOM;
    Tls13MsgV.build_client_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.session_id_len = 0;
    Tls13MsgV.build_client_hello_args.share = SHARE;
    Tls13MsgV.build_client_hello_args.share_len = EMBED_SIZEOF(SHARE);
    Tls13MsgV.build_client_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_client_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_client_hello_args.sni = "example.com";
    Tls13MsgV.build_client_hello_args.alpn = "h2";
    Tls13MsgV.build_client_hello_args.cookie = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.cookie_len = 0;
    Tls13MsgV.build_client_hello_args.rpk_server_cert = EMBED_TRUE;
    Tls13MsgV.build_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.build_client_hello(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_NOT_EQUAL(0u, n);

    // Handshake header: msg_type then a 24-bit length of everything after it.
    TEST_ASSERT_EQUAL_HEX8(TLS_HS_CLIENT_HELLO, out[0]);
    embed_u32 hs_len = ((embed_u32)out[1] << 16) | ((embed_u32)out[2] << 8) | out[3];
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(n - 4), hs_len);

    Tls13ClientHello ch;
    Tls13MsgV.parse_client_hello_args.msg = out;
    Tls13MsgV.parse_client_hello_args.len = n;
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_TRUE(ch.offers_tls13);
    TEST_ASSERT_TRUE(ch.offers_aes128gcm_sha256);
    TEST_ASSERT_TRUE(ch.offers_x25519);
    TEST_ASSERT_TRUE(ch.offers_ed25519);
    TEST_ASSERT_TRUE(ch.has_key_share);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SHARE, ch.client_x25519, 32);
    TEST_ASSERT_TRUE(ch.offers_h3_alpn == EMBED_FALSE); // the offer was "h2", not "h3"
    TEST_ASSERT_EQUAL_UINT(11u, ch.sni_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("example.com", ch.sni, 11);
    TEST_ASSERT_TRUE(ch.has_server_cert_type);
}

// RFC 8446 sec 4.1.2: "For every TLS 1.3 ClientHello, this vector MUST contain exactly one byte, set to zero, which
// corresponds to the "null" compression method in prior versions of TLS."
//
// Here a header of 4 octets, the version, the Random, an empty session ID and one suite are in front of that vector.
void test_a_built_client_hello_has_one_compression_method(void)
{
    static const embed_u8 RANDOM[32] = {0x31};
    static const embed_u8 SHARE[32] = {0x32};
    static const embed_u8 WANT[7] = {0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00};
    embed_u8 out[512];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0xEEu, .bytes = EMBED_SIZEOF(out));
    Tls13MsgV.build_client_hello_args = (Tls13MsgBuildClientHelloArgs){.out = out,
                                                                       .cap = EMBED_SIZEOF(out),
                                                                       .random = RANDOM,
                                                                       .share = SHARE,
                                                                       .share_len = EMBED_SIZEOF(SHARE),
                                                                       .group = TLS_GROUP_X25519,
                                                                       .suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256};
    Tls13Msg.build_client_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.n > 4u + 2u + 32u + EMBED_SIZEOF(WANT));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out + 4u + 2u + 32u, EMBED_SIZEOF(WANT));
}

// The server reads back the ALPN that the builder writes.
void test_client_hello_offers_the_alpn_it_was_given(void)
{
    static const embed_u8 R[32] = {0};
    static const embed_u8 SHARE[32] = {0};
    embed_u8 out[512];
    Tls13MsgV.build_client_hello_args.out = out;
    Tls13MsgV.build_client_hello_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_client_hello_args.random = R;
    Tls13MsgV.build_client_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.session_id_len = 0;
    Tls13MsgV.build_client_hello_args.share = SHARE;
    Tls13MsgV.build_client_hello_args.share_len = EMBED_SIZEOF(SHARE);
    Tls13MsgV.build_client_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_client_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_client_hello_args.sni = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.alpn = "h3";
    Tls13MsgV.build_client_hello_args.cookie = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.cookie_len = 0;
    Tls13MsgV.build_client_hello_args.rpk_server_cert = EMBED_FALSE;
    Tls13MsgV.build_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.build_client_hello(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_NOT_EQUAL(0u, n);

    Tls13ClientHello ch;
    Tls13MsgV.parse_client_hello_args.msg = out;
    Tls13MsgV.parse_client_hello_args.len = n;
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_TRUE(ch.offers_h3_alpn);
    TEST_ASSERT_EQUAL_UINT(0u, ch.sni_len);
    TEST_ASSERT_FALSE(ch.has_server_cert_type);
}

// A cookie from a HelloRetryRequest rides the retried ClientHello (sec 4.1.2).
void test_client_hello_echoes_a_cookie(void)
{
    static const embed_u8 R[32] = {0};
    static const embed_u8 SHARE[32] = {0};
    static const embed_u8 COOKIE[7] = {0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03};
    embed_u8 out[512];
    Tls13MsgV.build_client_hello_args.out = out;
    Tls13MsgV.build_client_hello_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_client_hello_args.random = R;
    Tls13MsgV.build_client_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.session_id_len = 0;
    Tls13MsgV.build_client_hello_args.share = SHARE;
    Tls13MsgV.build_client_hello_args.share_len = EMBED_SIZEOF(SHARE);
    Tls13MsgV.build_client_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_client_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_client_hello_args.sni = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.alpn = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.cookie = COOKIE;
    Tls13MsgV.build_client_hello_args.cookie_len = EMBED_SIZEOF(COOKIE);
    Tls13MsgV.build_client_hello_args.rpk_server_cert = EMBED_FALSE;
    Tls13MsgV.build_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.build_client_hello(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_NOT_EQUAL(0u, n);

    Tls13ClientHello ch;
    Tls13MsgV.parse_client_hello_args.msg = out;
    Tls13MsgV.parse_client_hello_args.len = n;
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(COOKIE), ch.cookie_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(COOKIE, ch.cookie, EMBED_SIZEOF(COOKIE));
}

// A buffer one byte short of the message writes nothing and not a truncated one.
void test_client_hello_refuses_a_short_buffer(void)
{
    static const embed_u8 R[32] = {0};
    static const embed_u8 SHARE[32] = {0};
    embed_u8 out[512];
    Tls13MsgV.build_client_hello_args.out = out;
    Tls13MsgV.build_client_hello_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_client_hello_args.random = R;
    Tls13MsgV.build_client_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.session_id_len = 0;
    Tls13MsgV.build_client_hello_args.share = SHARE;
    Tls13MsgV.build_client_hello_args.share_len = EMBED_SIZEOF(SHARE);
    Tls13MsgV.build_client_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_client_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_client_hello_args.sni = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.alpn = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.cookie = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.cookie_len = 0;
    Tls13MsgV.build_client_hello_args.rpk_server_cert = EMBED_FALSE;
    Tls13MsgV.build_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.build_client_hello(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_NOT_EQUAL(0u, n);
    embed_u8 small[512];
    Tls13MsgV.build_client_hello_args.out = small;
    Tls13MsgV.build_client_hello_args.cap = n - 1;
    Tls13MsgV.build_client_hello_args.random = R;
    Tls13MsgV.build_client_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.session_id_len = 0;
    Tls13MsgV.build_client_hello_args.share = SHARE;
    Tls13MsgV.build_client_hello_args.share_len = EMBED_SIZEOF(SHARE);
    Tls13MsgV.build_client_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_client_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_client_hello_args.sni = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.alpn = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.cookie = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.cookie_len = 0;
    Tls13MsgV.build_client_hello_args.rpk_server_cert = EMBED_FALSE;
    Tls13MsgV.build_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.build_client_hello(tls13_msg_work);
    TEST_ASSERT_EQUAL_UINT(0u, Tls13MsgV.n);
}

// The DTLS ClientHello carries the extra zero-length legacy_cookie (RFC 9147 sec 5.3), which the
// DTLS-mode parser expects and the TLS-mode one does not.
void test_dtls_client_hello_carries_the_legacy_cookie(void)
{
    static const embed_u8 R[32] = {0};
    static const embed_u8 SHARE[32] = {0};
    embed_u8 out[512];
    Tls13MsgV.build_client_hello_args.out = out;
    Tls13MsgV.build_client_hello_args.cap = EMBED_SIZEOF(out);
    Tls13MsgV.build_client_hello_args.random = R;
    Tls13MsgV.build_client_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.session_id_len = 0;
    Tls13MsgV.build_client_hello_args.share = SHARE;
    Tls13MsgV.build_client_hello_args.share_len = EMBED_SIZEOF(SHARE);
    Tls13MsgV.build_client_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_client_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_client_hello_args.sni = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.alpn = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.cookie = EMBED_NULL;
    Tls13MsgV.build_client_hello_args.cookie_len = 0;
    Tls13MsgV.build_client_hello_args.rpk_server_cert = EMBED_FALSE;
    Tls13MsgV.build_client_hello_args.dtls = EMBED_TRUE;
    Tls13Msg.build_client_hello(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_NOT_EQUAL(0u, n);

    Tls13ClientHello ch;
    Tls13MsgV.parse_client_hello_args.msg = out;
    Tls13MsgV.parse_client_hello_args.len = n;
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_TRUE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_TRUE(ch.offers_x25519);
    // The same bytes read as TLS are one field out of step. Thus the parse must not succeed.
    Tls13ClientHello as_tls;
    Tls13MsgV.parse_client_hello_args.msg = out;
    Tls13MsgV.parse_client_hello_args.len = n;
    Tls13MsgV.parse_client_hello_args.out = &as_tls;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_FALSE;
    Tls13Msg.parse_client_hello(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);
}

// ---------------------------------------------------------------------------
// The flight parsers the client reads the server's answer with. Each is the
// inverse of a builder this file already pins. Thus the round trip is the check.
// ---------------------------------------------------------------------------

// RFC 8032 sec 7.1 TEST 1 secret key, the same seed the CertificateVerify test signs with.
static const embed_u8 RFC8032_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                          0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                          0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};

void test_cert_verify_round_trip(void)
{
    static const embed_u8 HASH[32] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                      0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                      0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00};
    embed_u8 msg[128];
    Tls13MsgV.build_cert_verify_args.sign_work = g_work;
    Tls13MsgV.build_cert_verify_args.out = msg;
    Tls13MsgV.build_cert_verify_args.cap = EMBED_SIZEOF(msg);
    Tls13MsgV.build_cert_verify_args.transcript_hash = HASH;
    Tls13MsgV.build_cert_verify_args.hash_len = 32;
    Tls13MsgV.build_cert_verify_args.seed = RFC8032_SEED;
    Tls13Msg.build_cert_verify(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_NOT_EQUAL(0u, n);

    embed_u16 scheme = 0;
    const embed_u8 *sig = EMBED_NULL;
    embed_word sig_len = 0;
    Tls13MsgV.parse_cert_verify_args.msg = msg;
    Tls13MsgV.parse_cert_verify_args.len = n;
    Tls13MsgV.parse_cert_verify_args.scheme = &scheme;
    Tls13MsgV.parse_cert_verify_args.sig = &sig;
    Tls13MsgV.parse_cert_verify_args.sig_len = &sig_len;
    Tls13Msg.parse_cert_verify(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_EQUAL_HEX16(TLS_SIG_ED25519, scheme);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ED25519_SIG_LEN, sig_len);

    // What the parser handed back verifies over the sec 4.4.3 content. Thus it is the real signature
    // and not a view of the wrong bytes.
    embed_u8 pub[IDEMIP_ED25519_KEY_LEN];
    ed25519.public_key(g_work, RFC8032_SEED, pub);
    embed_u8 content[160];
    Tls13MsgV.cert_verify_content_args.out = content;
    Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(content);
    Tls13MsgV.cert_verify_content_args.transcript_hash = HASH;
    Tls13MsgV.cert_verify_content_args.hash_len = 32;
    Tls13MsgV.cert_verify_content_args.is_server = EMBED_TRUE;
    Tls13Msg.cert_verify_content(tls13_msg_work);
    embed_word clen = Tls13MsgV.n;
    embed_bool ed25519_ok = ed25519.verify(g_work, pub, content, clen, sig);
    TEST_ASSERT_TRUE(ed25519_ok);
}

void test_finished_round_trip(void)
{
    static const embed_u8 VD[32] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa,
                                    0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5,
                                    0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf};
    embed_u8 msg[64];
    Tls13MsgV.build_finished_args.out = msg;
    Tls13MsgV.build_finished_args.cap = EMBED_SIZEOF(msg);
    Tls13MsgV.build_finished_args.verify_data = VD;
    Tls13MsgV.build_finished_args.verify_len = 32;
    Tls13Msg.build_finished(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_EQUAL_UINT(36u, n);

    const embed_u8 *vd = EMBED_NULL;
    Tls13MsgV.parse_finished_args.msg = msg;
    Tls13MsgV.parse_finished_args.len = n;
    Tls13MsgV.parse_finished_args.vd = &vd;
    Tls13MsgV.parse_finished_args.verify_len = 32;
    Tls13Msg.parse_finished(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(VD, vd, 32);

    // The parser refuses a body that is not exactly Hash.length, and the wrong msg_type too.
    Tls13MsgV.parse_finished_args.msg = msg;
    Tls13MsgV.parse_finished_args.len = n - 1;
    Tls13MsgV.parse_finished_args.vd = &vd;
    Tls13MsgV.parse_finished_args.verify_len = 32;
    Tls13Msg.parse_finished(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);
    msg[0] = TLS_HS_CERTIFICATE;
    Tls13MsgV.parse_finished_args.msg = msg;
    Tls13MsgV.parse_finished_args.len = n;
    Tls13MsgV.parse_finished_args.vd = &vd;
    Tls13MsgV.parse_finished_args.verify_len = 32;
    Tls13Msg.parse_finished(tls13_msg_work);
    TEST_ASSERT_FALSE(Tls13MsgV.ok);
}

// Every flight parser refuses each truncation and not reading past its own buffer.
void test_flight_parsers_refuse_truncation(void)
{
    embed_u8 pub[IDEMIP_ED25519_KEY_LEN];
    ed25519.public_key(g_work, RFC8032_SEED, pub);

    embed_u8 cert_msg[128];
    embed_word tls13_rpk_n = Tls13Rpk.build_certificate(tls13_rpk_work, cert_msg, EMBED_SIZEOF(cert_msg), pub);
    embed_word cn = tls13_rpk_n;
    static const embed_u8 HASH[32] = {0};
    embed_u8 cv_msg[128];
    Tls13MsgV.build_cert_verify_args.sign_work = g_work;
    Tls13MsgV.build_cert_verify_args.out = cv_msg;
    Tls13MsgV.build_cert_verify_args.cap = EMBED_SIZEOF(cv_msg);
    Tls13MsgV.build_cert_verify_args.transcript_hash = HASH;
    Tls13MsgV.build_cert_verify_args.hash_len = 32;
    Tls13MsgV.build_cert_verify_args.seed = RFC8032_SEED;
    Tls13Msg.build_cert_verify(tls13_msg_work);
    embed_word vn = Tls13MsgV.n;

    const embed_u8 *p = EMBED_NULL;
    embed_word plen = 0;
    embed_u16 scheme = 0;
    for (embed_word k = 0; k < cn; k++)
    {
        Tls13MsgV.parse_certificate_args.msg = cert_msg;
        Tls13MsgV.parse_certificate_args.len = k;
        Tls13MsgV.parse_certificate_args.cert = &p;
        Tls13MsgV.parse_certificate_args.cert_len = &plen;
        Tls13Msg.parse_certificate(tls13_msg_work);
        TEST_ASSERT_FALSE(Tls13MsgV.ok);
    }
    for (embed_word k = 0; k < vn; k++)
    {
        Tls13MsgV.parse_cert_verify_args.msg = cv_msg;
        Tls13MsgV.parse_cert_verify_args.len = k;
        Tls13MsgV.parse_cert_verify_args.scheme = &scheme;
        Tls13MsgV.parse_cert_verify_args.sig = &p;
        Tls13MsgV.parse_cert_verify_args.sig_len = &plen;
        Tls13Msg.parse_cert_verify(tls13_msg_work);
        TEST_ASSERT_FALSE(Tls13MsgV.ok);
    }
}
