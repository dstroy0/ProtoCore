// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the RFC 7250 RawPublicKey credential
// (network_drivers/tls/tls13_rpk/tls13_rpk.h).
//
// RFC 8410 sec 10.1 prints an Ed25519 public key as a base64 SubjectPublicKeyInfo. Thus
// test_rfc8410_ed25519_spki rebuilds those 44 octets from the bare key and compares them octet for
// octet. The rest drive the credential through the Certificate message it rides in: build one, parse
// it back with Tls13Msg, and read the key out again.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "network_drivers/tls/tls13_rpk/tls13_rpk.h"
#include "src/crypto/asymmetric/ed25519.h"

#include <unity.h>

static embed_u8 tls13_rpk_work[16]; // the borrow an entry takes; Tls13Rpk never reads it

static embed_u8 tls13_msg_work[16]; // the borrow an entry takes; Tls13Msg never reads it

// ed25519.public_key is what this suite calls. Thus the span is its.
static embed_u8 g_work[IDEMIP_ED25519_WORK_BYTES] __attribute__((aligned(8)));

static embed_u8 g_out[128];

void setUp(void)
{
}
void tearDown(void)
{
}

// RFC 8032 sec 7.1 TEST 1 secret key.
static const embed_u8 RFC8032_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a,
                                          0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32,
                                          0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};

// RFC 8410 sec 10.1 prints an example Ed25519 public key as a base64 SubjectPublicKeyInfo,
// "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=", which decodes to the 44 octets
// below: the fixed 12-octet DER header of sec 4 (SEQUENCE, AlgorithmIdentifier with OID 1.3.101.112,
// BIT STRING of 33 octets with 0 unused bits) followed by the 32-octet key.
void test_rfc8410_ed25519_spki(void)
{
    static const embed_u8 RFC8410_SPKI[44] = {0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21,
                                              0x00, 0x19, 0xBF, 0x44, 0x09, 0x69, 0x84, 0xCD, 0xFE, 0x85, 0x41,
                                              0xBA, 0xC1, 0x67, 0xDC, 0x3B, 0x96, 0xC8, 0x50, 0x86, 0xAA, 0x30,
                                              0xB6, 0xB6, 0xCB, 0x0C, 0x5C, 0x38, 0xAD, 0x70, 0x31, 0x66, 0xE1};
    TEST_ASSERT_EQUAL_UINT(44u, (unsigned)PROTOCORE_TLS13_ED25519_SPKI_LEN);
    embed_word tls13_rpk_n = Tls13Rpk.ed25519_spki(tls13_rpk_work, g_out, EMBED_SIZEOF(g_out), RFC8410_SPKI + 12);
    TEST_ASSERT_EQUAL_UINT(44u, tls13_rpk_n);
    TEST_ASSERT_EQUAL_MEMORY(RFC8410_SPKI, g_out, 44);

    tls13_rpk_n = Tls13Rpk.ed25519_spki(tls13_rpk_work, g_out, 43, RFC8410_SPKI + 12);
    TEST_ASSERT_EQUAL_UINT(0u, tls13_rpk_n);
}

// RFC 7250 Figure 1: for certificate_type RawPublicKey the Certificate payload carries the
// SubjectPublicKeyInfo where the X.509 chain would go. Thus a build and a parse round trip back to the
// same 32 octets.
void test_rpk_certificate_round_trip(void)
{
    embed_u8 pub[IDEMIP_ED25519_KEY_LEN];
    ed25519.public_key(g_work, RFC8032_SEED, pub);

    embed_u8 msg[128];
    embed_word tls13_rpk_n = Tls13Rpk.build_certificate(tls13_rpk_work, msg, EMBED_SIZEOF(msg), pub);
    embed_word n = tls13_rpk_n;
    TEST_ASSERT_NOT_EQUAL(0u, n);

    const embed_u8 *cert = EMBED_NULL;
    embed_word cert_len = 0;
    Tls13MsgV.parse_certificate_args.msg = msg;
    Tls13MsgV.parse_certificate_args.len = n;
    Tls13MsgV.parse_certificate_args.cert = &cert;
    Tls13MsgV.parse_certificate_args.cert_len = &cert_len;
    Tls13Msg.parse_certificate(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_TLS13_ED25519_SPKI_LEN, cert_len);

    const embed_u8 *got = EMBED_NULL;
    embed_bool tls13_rpk_ok = Tls13Rpk.ed25519_from_spki(tls13_rpk_work, cert, cert_len, &got);
    TEST_ASSERT_TRUE(tls13_rpk_ok);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(pub, got, 32);
}

// An X.509 Certificate parses as a Certificate. Only the SubjectPublicKeyInfo reader refuses it,
// because a DER chain is not the RFC 8410 encoding an RPK credential has.
void test_x509_certificate_is_not_read_as_a_raw_public_key(void)
{
    static const embed_u8 DER[40] = {0x30, 0x26, 0x02, 0x01, 0x02, 0x30, 0x0d, 0x06, 0x09, 0x2a};
    embed_u8 msg[128];
    Tls13MsgV.build_certificate_args.out = msg;
    Tls13MsgV.build_certificate_args.cap = EMBED_SIZEOF(msg);
    Tls13MsgV.build_certificate_args.cert_der = DER;
    Tls13MsgV.build_certificate_args.cert_len = EMBED_SIZEOF(DER);
    Tls13Msg.build_certificate(tls13_msg_work);
    embed_word n = Tls13MsgV.n;
    TEST_ASSERT_NOT_EQUAL(0u, n);

    const embed_u8 *cert = EMBED_NULL;
    embed_word cert_len = 0;
    Tls13MsgV.parse_certificate_args.msg = msg;
    Tls13MsgV.parse_certificate_args.len = n;
    Tls13MsgV.parse_certificate_args.cert = &cert;
    Tls13MsgV.parse_certificate_args.cert_len = &cert_len;
    Tls13Msg.parse_certificate(tls13_msg_work);
    TEST_ASSERT_TRUE(Tls13MsgV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(DER), cert_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(DER, cert, EMBED_SIZEOF(DER));

    const embed_u8 *got = EMBED_NULL;
    embed_bool tls13_rpk_ok = Tls13Rpk.ed25519_from_spki(tls13_rpk_work, cert, cert_len, &got);
    TEST_ASSERT_FALSE(tls13_rpk_ok);
}

// A SubjectPublicKeyInfo whose prefix is not id-Ed25519 is refused and not read past.
void test_spki_reader_refuses_a_wrong_prefix(void)
{
    embed_u8 spki[PROTOCORE_TLS13_ED25519_SPKI_LEN];
    embed_u8 pub[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pub), .val = (embed_u8)(0x5a), .bytes = (EMBED_SIZEOF(pub)));
    embed_word tls13_rpk_n = Tls13Rpk.ed25519_spki(tls13_rpk_work, spki, EMBED_SIZEOF(spki), pub);
    TEST_ASSERT_NOT_EQUAL(0u, tls13_rpk_n);

    const embed_u8 *got = EMBED_NULL;
    embed_bool tls13_rpk_ok = Tls13Rpk.ed25519_from_spki(tls13_rpk_work, spki, EMBED_SIZEOF(spki), &got);
    TEST_ASSERT_TRUE(tls13_rpk_ok);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(pub, got, 32);

    spki[6] ^= 0x01; // the OID body
    tls13_rpk_ok = Tls13Rpk.ed25519_from_spki(tls13_rpk_work, spki, EMBED_SIZEOF(spki), &got);
    TEST_ASSERT_FALSE(tls13_rpk_ok);
    spki[6] ^= 0x01;
    tls13_rpk_ok = Tls13Rpk.ed25519_from_spki(tls13_rpk_work, spki, EMBED_SIZEOF(spki) - 1, &got);
    TEST_ASSERT_FALSE(tls13_rpk_ok);
}
