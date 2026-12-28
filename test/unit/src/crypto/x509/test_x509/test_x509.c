// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for src/crypto/x509/x509.h - RFC 5280 certificates, and RFC 9525 name matching.
//
// The certificates are real: made by OpenSSL, dumped into x509_fixture.h with the values OpenSSL
// itself reports for them. A parser checked only against DER its own author assembled proves the
// author's idea of the encoding twice over, which is how a parser and its suite agree on a bug.
//
// The cases of the name match decide whether a connection goes to the right server. RFC 9525 sec 6.3 has one form of
// a wildcard: the whole left-most label. Each other form gets a case, and none of them matches.
//
// x509_build.h builds a certificate from its parts. With it, a case can break one field or one extension.

#include "crypto/x509/x509/x509.h"
#include "memoria_operor/memoria_operor.h"
#include "x509_build.h"
#include "x509_fixture.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_bool parse(const embed_u8 *der, embed_word len)
{
    X509V.parse_args.der = der;
    X509V.parse_args.len = len;
    X509.parse(EMBED_NULL);
    return X509V.ok;
}

static embed_bool matches(const char *host)
{
    X509V.match_args.cert = &X509V.cert;
    X509V.match_args.host = host;
    X509V.match_args.host_len = 0;
    X509.name_match(EMBED_NULL);
    return X509V.ok;
}

// ---------------------------------------------------------------------------
// RFC 5280 sec 4.1: the fields
// ---------------------------------------------------------------------------

// The whole of a leaf, against what OpenSSL says it holds.
void test_an_ed25519_leaf_reads_as_openssl_wrote_it(void)
{
    TEST_ASSERT_TRUE(parse(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));

    TEST_ASSERT_EQUAL_UINT8(2, X509V.cert.version); // v3
    TEST_ASSERT_EQUAL(PROTOCORE_X509_SIG_ED25519, X509V.cert.sig_alg);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_KEY_ED25519, X509V.cert.key_alg);

    // -set_serial 4919 == 0x1337, and sec 4.1.2.2 keeps it as it was encoded.
    TEST_ASSERT_EQUAL_UINT(2, X509V.cert.serial.len);
    TEST_ASSERT_EQUAL_HEX8(0x13, X509V.cert.serial.p[0]);
    TEST_ASSERT_EQUAL_HEX8(0x37, X509V.cert.serial.p[1]);

    TEST_ASSERT_EQUAL_UINT64(X509_ED25519_NOT_BEFORE, X509V.cert.not_before);
    TEST_ASSERT_EQUAL_UINT64(X509_ED25519_NOT_AFTER, X509V.cert.not_after);

    // RFC 8410 sec 4: the Ed25519 subjectPublicKey is the 32 raw octets.
    TEST_ASSERT_EQUAL_UINT(32, X509V.cert.key.len);
    // sec 5.1: an Ed25519 signature is 64 octets.
    TEST_ASSERT_EQUAL_UINT(64, X509V.cert.sig.len);

    // The TBS is handed back whole, because that is what the signature covers (sec 4.1.1.2). It
    // begins at the second value of the Certificate SEQUENCE and is itself a SEQUENCE.
    TEST_ASSERT_NOT_NULL(X509V.cert.tbs.p);
    TEST_ASSERT_EQUAL_HEX8(0x30, X509V.cert.tbs.p[0]);
    TEST_ASSERT_TRUE(X509V.cert.tbs.len < EMBED_SIZEOF(X509_ED25519_DER));
}

// An EC leaf: the curve is named in the algorithm parameters, and a key on a curve this build does
// not implement must not read as one it does (RFC 5480 sec 2.1.1).
void test_a_p256_leaf_reports_its_curve(void)
{
    TEST_ASSERT_TRUE(parse(X509_P256_DER, EMBED_SIZEOF(X509_P256_DER)));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_KEY_EC_P256, X509V.cert.key_alg);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_SIG_ECDSA_SHA256, X509V.cert.sig_alg); // signed BY the P-256 CA
    // RFC 5480 sec 2.2: an uncompressed P-256 point is 0x04 then two 32-octet coordinates.
    TEST_ASSERT_EQUAL_UINT(65, X509V.cert.key.len);
    TEST_ASSERT_EQUAL_HEX8(0x04, X509V.cert.key.p[0]);
}

void test_an_rsa_leaf_reads_its_key(void)
{
    TEST_ASSERT_TRUE(parse(X509_RSA_DER, EMBED_SIZEOF(X509_RSA_DER)));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_KEY_RSA, X509V.cert.key_alg);
    // A 2048-bit RSAPublicKey SEQUENCE is a little over 256 octets once the modulus and exponent are wrapped; the test
    // checks that it is the bytes of the key, and not empty.
    TEST_ASSERT_TRUE(X509V.cert.key.len > 256);
    TEST_ASSERT_EQUAL_HEX8(0x30, X509V.cert.key.p[0]); // RFC 8017 A.1.1: RSAPublicKey ::= SEQUENCE
}

// sec 4.2.1.9 and sec 4.2.1.3 on the CA the leaves were signed by.
void test_a_ca_reports_its_constraints_and_usage(void)
{
    TEST_ASSERT_TRUE(parse(X509_CA_DER, EMBED_SIZEOF(X509_CA_DER)));
    TEST_ASSERT_TRUE(X509V.cert.has_bc);
    TEST_ASSERT_TRUE(X509V.cert.is_ca);
    TEST_ASSERT_TRUE(X509V.cert.has_path_len);
    TEST_ASSERT_EQUAL_UINT32(1, X509V.cert.path_len); // pathlen:1

    TEST_ASSERT_TRUE(X509V.cert.has_ku);
    TEST_ASSERT_TRUE((X509V.cert.key_usage & PROTOCORE_X509_KU_KEY_CERT_SIGN) != 0);
    TEST_ASSERT_TRUE((X509V.cert.key_usage & PROTOCORE_X509_KU_CRL_SIGN) != 0);
    // It was not given digitalSignature. Thus it must not report one.
    TEST_ASSERT_FALSE((X509V.cert.key_usage & PROTOCORE_X509_KU_DIGITAL_SIGNATURE) != 0);
}

// A leaf is not a CA. basicConstraints is absent on these leaves, and an absent extension must not
// read as cA TRUE - that confusion is what lets a leaf sign other certificates.
void test_a_leaf_is_not_a_ca(void)
{
    TEST_ASSERT_TRUE(parse(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_FALSE(X509V.cert.is_ca);
}

// The issuer of a leaf is the subject of the CA, byte for byte. That equality is what a chain walk
// is built on, which is why the Name is kept encoded and not decoded and re-compared.
void test_the_leaf_issuer_is_the_ca_subject_byte_for_byte(void)
{
    TEST_ASSERT_TRUE(parse(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    static embed_u8 issuer[256];
    const embed_word issuer_len = X509V.cert.issuer.len;
    TEST_ASSERT_TRUE(issuer_len <= EMBED_SIZEOF(issuer));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (issuer), .src = (X509V.cert.issuer.p), .bytes = (issuer_len));

    TEST_ASSERT_TRUE(parse(X509_CA_DER, EMBED_SIZEOF(X509_CA_DER)));
    TEST_ASSERT_EQUAL_UINT(issuer_len, X509V.cert.subject.len);
    TEST_ASSERT_EQUAL_INT(0, ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (issuer), .other = (X509V.cert.subject.p),
                                              .bytes = (issuer_len))));
}

// ---------------------------------------------------------------------------
// What a parse refuses
// ---------------------------------------------------------------------------

void test_nothing_and_rubbish_are_refused(void)
{
    TEST_ASSERT_FALSE(parse(EMBED_NULL, 10));
    TEST_ASSERT_FALSE(parse(X509_ED25519_DER, 0));

    const embed_u8 junk[] = {0x01, 0x02, 0x03, 0x04};
    TEST_ASSERT_FALSE(parse(junk, EMBED_SIZEOF(junk)));
}

// A truncated certificate is refused at whatever field runs off the end, not read as far as it goes
// and then reported as a certificate.
void test_a_truncated_certificate_is_refused(void)
{
    for (embed_word cut = 1; cut < EMBED_SIZEOF(X509_ED25519_DER); cut += 17)
    {
        TEST_ASSERT_FALSE_MESSAGE(parse(X509_ED25519_DER, cut), "a truncated certificate parsed");
    }
}

// A single flipped bit anywhere in the encoding either changes a field or breaks the structure. The
// point of this case is that it never yields a certificate whose length fields disagree with the
// buffer - the parser is walked over every byte position and not the happy path only.
void test_a_flipped_length_octet_does_not_run_off_the_buffer(void)
{
    static embed_u8 buf[EMBED_SIZEOF(X509_ED25519_DER)];
    for (embed_word i = 0; i < EMBED_SIZEOF(buf); i += 7)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (X509_ED25519_DER), .bytes = (EMBED_SIZEOF(buf)));
        buf[i] ^= 0x80u; // set the high bit: on a length octet this means "long form"
        (void)parse(buf, EMBED_SIZEOF(buf));
        // No assertion on the verdict: a parse may legitimately still succeed. What must hold is
        // that every reported field stays inside the buffer.
        if (X509V.ok)
        {
            TEST_ASSERT_TRUE(X509V.cert.tbs.p >= buf);
            TEST_ASSERT_TRUE(X509V.cert.tbs.p + X509V.cert.tbs.len <= buf + EMBED_SIZEOF(buf));
            TEST_ASSERT_TRUE(X509V.cert.key.p + X509V.cert.key.len <= buf + EMBED_SIZEOF(buf));
            TEST_ASSERT_TRUE(X509V.cert.sig.p + X509V.cert.sig.len <= buf + EMBED_SIZEOF(buf));
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 9525 sec 6: name matching
// ---------------------------------------------------------------------------

// The fixture's SAN is DNS:leaf.example.com, DNS:*.wild.example.com, DNS:other.example.net.
void test_an_exact_dns_name_matches(void)
{
    TEST_ASSERT_TRUE(parse(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_TRUE(matches("leaf.example.com"));
    TEST_ASSERT_TRUE(matches("other.example.net")); // any entry in the list, not just the first
}

// sec 6.3: the comparison ignores the case, and a dot at the end names the same host.
void test_a_name_matches_regardless_of_case_or_a_trailing_dot(void)
{
    TEST_ASSERT_TRUE(parse(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_TRUE(matches("LEAF.Example.COM"));
    TEST_ASSERT_TRUE(matches("leaf.example.com."));
}

void test_a_name_that_is_not_in_the_list_does_not_match(void)
{
    TEST_ASSERT_TRUE(parse(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_FALSE(matches("evil.example.com"));
    TEST_ASSERT_FALSE(matches("example.com"));
    TEST_ASSERT_FALSE(matches(""));
}

// sec 6.3: the wildcard label matches exactly one label.
void test_a_wildcard_matches_one_label(void)
{
    TEST_ASSERT_TRUE(parse(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_TRUE(matches("a.wild.example.com"));
    TEST_ASSERT_TRUE(matches("anything.wild.example.com"));
}

// The same rule, the other way: it does not span a dot, and it does not match the bare domain.
// "*.wild.example.com" matching "a.b.wild.example.com" is the classic wildcard over-reach.
void test_a_wildcard_does_not_span_a_dot_or_match_the_bare_domain(void)
{
    TEST_ASSERT_TRUE(parse(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_FALSE(matches("a.b.wild.example.com"));
    TEST_ASSERT_FALSE(matches("wild.example.com"));
}

// A certificate with no subjectAltName speaks for no name. RFC 9525 sec 2 does not use the common name of the
// subject.
void test_a_certificate_without_a_san_matches_nothing(void)
{
    TEST_ASSERT_TRUE(parse(X509_CA_DER, EMBED_SIZEOF(X509_CA_DER))); // CN=Test Root CA, no SAN
    TEST_ASSERT_FALSE(matches("Test Root CA"));
    TEST_ASSERT_FALSE(matches("test.root.ca"));
}

void test_a_match_needs_both_a_certificate_and_a_name(void)
{
    TEST_ASSERT_TRUE(parse(X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));

    X509V.match_args.cert = EMBED_NULL;
    X509V.match_args.host = "leaf.example.com";
    X509V.match_args.host_len = 0;
    X509.name_match(EMBED_NULL);
    TEST_ASSERT_FALSE(X509V.ok);

    X509V.match_args.cert = &X509V.cert;
    X509V.match_args.host = EMBED_NULL;
    X509.name_match(EMBED_NULL);
    TEST_ASSERT_FALSE(X509V.ok);
}

// ---------------------------------------------------------------------------
// One part at a time, over the builder of x509_build.h
// ---------------------------------------------------------------------------

static embed_u8 g_der[X509_BUILD_MAX];
static embed_u8 g_tail[X509_BUILD_MAX];
static embed_u8 g_list[X509_BUILD_MAX];

static embed_bool parse_parts(const X509Parts *parts)
{
    return parse(g_der, x509_build(g_der, parts));
}

// A certificate with the @p len octets at g_list as its extensions.
static embed_bool parse_list(embed_word len)
{
    X509Parts parts = x509_parts();
    parts.part[X509_PART_TAIL].p = g_tail;
    parts.part[X509_PART_TAIL].len = x509_extensions(g_tail, g_list, len);
    return parse_parts(&parts);
}

// A certificate with one extension.
static embed_bool parse_extension(embed_u8 leaf, embed_bool critical, const embed_u8 *value, embed_word len)
{
    return parse_list(x509_extension(g_list, leaf, critical, value, len));
}

/** @brief One part, and whether the certificate with it parses. */
typedef struct
{
    embed_word part;
    embed_u8 len;
    embed_u8 octets[24];
} PartCase;

void test_a_certificate_of_good_parts_parses(void)
{
    static const embed_u8 ISSUER_ID[] = {0x81, 0x02, 0x00, 0x01};
    X509Parts parts = x509_parts();
    TEST_ASSERT_TRUE(parse_parts(&parts));
    TEST_ASSERT_EQUAL_UINT8(2u, X509V.cert.version);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_SIG_ED25519, X509V.cert.sig_alg);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_KEY_ED25519, X509V.cert.key_alg);
    TEST_ASSERT_EQUAL_UINT(32u, X509V.cert.key.len);
    // sec 4.1.2.1: a version that is not there is v1. sec 4.1.2.8: a unique identifier can follow the key.
    parts.part[X509_PART_VERSION].len = 0u;
    parts.part[X509_PART_TAIL] = X509_BYTES(ISSUER_ID);
    TEST_ASSERT_TRUE(parse_parts(&parts));
    TEST_ASSERT_EQUAL_UINT8(0u, X509V.cert.version);
}

// sec 4.1: each field has its type, and a field that has another type or no whole value ends the parse.
void test_a_part_that_is_malformed_is_refused(void)
{
    static const PartCase BAD[] = {
        {X509_PART_VERSION, 4u, {0xA0, 0x02, 0x05, 0x00}},
        {X509_PART_VERSION, 5u, {0xA0, 0x03, 0x02, 0x01, 0x03}},
        {X509_PART_VERSION, 8u, {0xA0, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x02}},
        {X509_PART_SERIAL, 2u, {0x05, 0x00}},
        {X509_PART_TBS_ALG, 2u, {0x05, 0x00}},
        {X509_PART_ISSUER, 2u, {0x05, 0x00}},
        {X509_PART_VALIDITY, 2u, {0x05, 0x00}},
        {X509_PART_VALIDITY, 4u, {0x30, 0x02, 0x05, 0x00}},
        {X509_PART_VALIDITY,
         19u,
         {0x30, 0x11, 0x17, 0x0D, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z', 0x05, 0x00}},
        {X509_PART_SUBJECT, 2u, {0x05, 0x00}},
        {X509_PART_SPKI, 2u, {0x05, 0x00}},
        {X509_PART_SPKI, 4u, {0x30, 0x02, 0x30, 0xFF}},
        {X509_PART_SPKI, 4u, {0x30, 0x02, 0x05, 0x00}},
        {X509_PART_SPKI, 4u, {0x30, 0x02, 0x30, 0x00}},
        {X509_PART_SPKI, 11u, {0x30, 0x09, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x05, 0x00}},
        {X509_PART_SPKI,
         15u,
         {0x30, 0x0D, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x02, 0x00, 0x11, 0x05, 0x00}},
        {X509_PART_TAIL, 4u, {0xA3, 0x02, 0x05, 0x00}},
        {X509_PART_TAIL, 4u, {0xA3, 0x02, 0x30, 0xFF}},
        {X509_PART_TAIL, 6u, {0xA3, 0x04, 0x30, 0x00, 0x05, 0x00}},
        {X509_PART_TAIL, 6u, {0xA3, 0x04, 0x30, 0x02, 0x30, 0xFF}},
        {X509_PART_ALG, 2u, {0x05, 0x00}},
        {X509_PART_SIG, 0u, {0u}},
        {X509_PART_SIG, 2u, {0x05, 0x00}},
        {X509_PART_SIG, 6u, {0x03, 0x02, 0x00, 0xAA, 0x05, 0x00}},
    };
    static const embed_u8 CUT[] = {0x30, 0xFF};
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        X509Parts parts = x509_parts();
        parts.part[BAD[k].part].p = BAD[k].octets;
        parts.part[BAD[k].part].len = BAD[k].len;
        TEST_ASSERT_FALSE_MESSAGE(parse_parts(&parts), "a part of the wrong form parsed");
    }
    for (embed_word k = 0u; k < X509_PARTS; k++)
    {
        X509Parts parts = x509_parts();
        parts.part[k] = X509_BYTES(CUT);
        TEST_ASSERT_FALSE_MESSAGE(parse_parts(&parts), "a part with no whole value parsed");
    }
    // The TBSCertificate has another type, or the certificate holds nothing
    static const embed_u8 NO_TBS[] = {0x30, 0x02, 0x05, 0x00};
    static const embed_u8 NOTHING[] = {0x30, 0x00};
    static const embed_u8 EMPTY_TBS[] = {0x30, 0x02, 0x30, 0x00};
    TEST_ASSERT_FALSE(parse(NO_TBS, EMBED_SIZEOF(NO_TBS)));
    TEST_ASSERT_FALSE(parse(NOTHING, EMBED_SIZEOF(NOTHING)));
    TEST_ASSERT_FALSE(parse(EMPTY_TBS, EMBED_SIZEOF(EMPTY_TBS)));
}

// A value ends inside the value that holds it. Here the key follows the SubjectPublicKeyInfo, and does not lie in it.
void test_a_key_outside_its_structure_is_refused(void)
{
    static const embed_u8 OUTSIDE[] = {0x30, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x02, 0x00, 0x11};
    X509Parts parts = x509_parts();
    parts.part[X509_PART_SPKI] = X509_BYTES(OUTSIDE);
    TEST_ASSERT_FALSE(parse_parts(&parts));
}

/** @brief One AlgorithmIdentifier, and what the parse reads from it. */
typedef struct
{
    embed_u8 len;
    embed_u8 octets[24];
    embed_u8 want;
} AlgorithmCase;

// sec 4.1.1.2: the two algorithm fields MUST be the same. The octets are those of the two that no profile here names,
// so that a comparison of the read algorithm alone passes them.
void test_each_signature_algorithm_and_its_two_copies(void)
{
    static const AlgorithmCase ALG[] = {
        {13u,
         {0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B},
         PROTOCORE_X509_SIG_RSA_SHA256},
        {13u,
         {0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C},
         PROTOCORE_X509_SIG_RSA_SHA384},
        {13u,
         {0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D},
         PROTOCORE_X509_SIG_RSA_SHA512},
        {13u,
         {0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A},
         PROTOCORE_X509_SIG_RSA_PSS},
        {12u,
         {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02},
         PROTOCORE_X509_SIG_ECDSA_SHA256},
        {12u,
         {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03},
         PROTOCORE_X509_SIG_ECDSA_SHA384},
        {7u, {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70}, PROTOCORE_X509_SIG_ED25519},
        {7u, {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71}, PROTOCORE_X509_SIG_UNKNOWN},
        {7u, {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x72}, PROTOCORE_X509_SIG_UNKNOWN},
        {2u, {0x30, 0x00}, PROTOCORE_X509_SIG_UNKNOWN},
    };
    const embed_word count = EMBED_SIZEOF(ALG) / EMBED_SIZEOF(ALG[0]);
    for (embed_word inner = 0u; inner < count; inner++)
    {
        for (embed_word outer = 0u; outer < count; outer++)
        {
            X509Parts parts = x509_parts();
            parts.part[X509_PART_TBS_ALG].p = ALG[inner].octets;
            parts.part[X509_PART_TBS_ALG].len = ALG[inner].len;
            parts.part[X509_PART_ALG].p = ALG[outer].octets;
            parts.part[X509_PART_ALG].len = ALG[outer].len;
            TEST_ASSERT_EQUAL_MESSAGE(inner == outer, parse_parts(&parts), "the two algorithm fields");
        }
    }
    for (embed_word k = 0u; k < count; k++)
    {
        X509Parts parts = x509_parts();
        parts.part[X509_PART_TBS_ALG].p = ALG[k].octets;
        parts.part[X509_PART_TBS_ALG].len = ALG[k].len;
        parts.part[X509_PART_ALG] = parts.part[X509_PART_TBS_ALG];
        TEST_ASSERT_TRUE(parse_parts(&parts));
        TEST_ASSERT_EQUAL_UINT8(ALG[k].want, X509V.cert.sig_alg);
    }
}

// RFC 5480 sec 2.1.1: the parameters of an EC key name its curve. A key with another curve or no curve is of no use.
void test_each_key_algorithm(void)
{
    static const AlgorithmCase ALG[] = {
        {13u, {0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01}, PROTOCORE_X509_KEY_RSA},
        {21u,
         {0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
          0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07},
         PROTOCORE_X509_KEY_EC_P256},
        {18u,
         {0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22},
         PROTOCORE_X509_KEY_UNKNOWN},
        {11u, {0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}, PROTOCORE_X509_KEY_UNKNOWN},
        {7u, {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71}, PROTOCORE_X509_KEY_UNKNOWN},
    };
    static const embed_u8 KEY[] = {0x03, 0x02, 0x00, 0x11};
    embed_u8 spki[32];
    for (embed_word k = 0u; k < EMBED_SIZEOF(ALG) / EMBED_SIZEOF(ALG[0]); k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spki, .src = ALG[k].octets, .bytes = ALG[k].len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spki + ALG[k].len, .src = KEY, .bytes = EMBED_SIZEOF(KEY));
        X509Parts parts = x509_parts();
        parts.part[X509_PART_SPKI].p = spki;
        parts.part[X509_PART_SPKI].len = x509_put(spki, 0x30u, spki, ALG[k].len + EMBED_SIZEOF(KEY));
        TEST_ASSERT_TRUE(parse_parts(&parts));
        TEST_ASSERT_EQUAL_UINT8(ALG[k].want, X509V.cert.key_alg);
    }
}

// ---------------------------------------------------------------------------
// RFC 5280 sec 4.2: the extensions
// ---------------------------------------------------------------------------

/** @brief The last number of the OID of each extension that a case uses (id-ce, 2.5.29). */
#define LEAF_KEY_USAGE 15u
#define LEAF_SUBJECT_ALT_NAME 17u
#define LEAF_BASIC_CONSTRAINTS 19u
#define LEAF_NAME_CONSTRAINTS 30u
#define LEAF_POLICY_CONSTRAINTS 36u
#define LEAF_EXT_KEY_USAGE 37u

// sec 4.2: a system MUST reject a certificate with a critical extension that it does not recognize. The policy
// constraints of a CA are such an extension here.
void test_rfc5280_an_unknown_critical_extension_is_refused(void)
{
    static const embed_u8 VALUE[] = {0x30, 0x00};
    TEST_ASSERT_FALSE(parse_extension(LEAF_POLICY_CONSTRAINTS, EMBED_TRUE, VALUE, EMBED_SIZEOF(VALUE)));
    TEST_ASSERT_TRUE(parse_extension(LEAF_POLICY_CONSTRAINTS, EMBED_FALSE, VALUE, EMBED_SIZEOF(VALUE)));
    // critical has the default FALSE. An encoder that writes it says no more than one that does not.
    static const embed_u8 WRITTEN[] = {0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x24,
                                       0x01, 0x01, 0x00, 0x04, 0x02, 0x30, 0x00};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_list, .src = WRITTEN, .bytes = EMBED_SIZEOF(WRITTEN));
    TEST_ASSERT_TRUE(parse_list(EMBED_SIZEOF(WRITTEN)));
}

// sec 4.2.1.10: a parse that steps over the name constraints of a CA gives that CA each name. This profile refuses the
// certificate, and a CA that did not mark them critical changes nothing.
void test_rfc5280_a_certificate_with_name_constraints_is_refused(void)
{
    static const embed_u8 VALUE[] = {0x30, 0x00};
    TEST_ASSERT_FALSE(parse_extension(LEAF_NAME_CONSTRAINTS, EMBED_TRUE, VALUE, EMBED_SIZEOF(VALUE)));
    TEST_ASSERT_FALSE(parse_extension(LEAF_NAME_CONSTRAINTS, EMBED_FALSE, VALUE, EMBED_SIZEOF(VALUE)));
}

// sec 4.2: a certificate MUST NOT include more than one instance of a particular extension.
void test_rfc5280_a_repeated_extension_is_refused(void)
{
    static const embed_u8 CONSTRAINTS[] = {0x30, 0x03, 0x01, 0x01, 0xFF};
    static const embed_u8 USAGE[] = {0x03, 0x02, 0x07, 0x80};
    static const embed_u8 NAMES[] = {0x30, 0x03, 0x82, 0x01, 'a'};
    static const embed_u8 PURPOSE[] = {0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x25, 0x00};
    static const X509Bytes VALUE[4] = {{CONSTRAINTS, EMBED_SIZEOF(CONSTRAINTS)},
                                       {USAGE, EMBED_SIZEOF(USAGE)},
                                       {NAMES, EMBED_SIZEOF(NAMES)},
                                       {PURPOSE, EMBED_SIZEOF(PURPOSE)}};
    static const embed_u8 LEAF[4] = {LEAF_BASIC_CONSTRAINTS, LEAF_KEY_USAGE, LEAF_SUBJECT_ALT_NAME, LEAF_EXT_KEY_USAGE};
    for (embed_word k = 0u; k < 4u; k++)
    {
        embed_word used = x509_extension(g_list, LEAF[k], EMBED_TRUE, VALUE[k].p, VALUE[k].len);
        TEST_ASSERT_TRUE(parse_list(used));
        used += x509_extension(g_list + used, LEAF[k], EMBED_TRUE, VALUE[k].p, VALUE[k].len);
        TEST_ASSERT_FALSE(parse_list(used));
    }
}

/** @brief One value of an extension. */
typedef struct
{
    embed_u8 leaf;
    embed_u8 len;
    embed_u8 octets[16];
} ValueCase;

void test_an_extension_value_that_is_malformed_is_refused(void)
{
    static const ValueCase BAD[] = {
        {LEAF_BASIC_CONSTRAINTS, 2u, {0x05, 0x00}},
        {LEAF_BASIC_CONSTRAINTS, 2u, {0x30, 0xFF}},
        {LEAF_BASIC_CONSTRAINTS, 4u, {0x30, 0x00, 0x05, 0x00}},
        {LEAF_BASIC_CONSTRAINTS, 5u, {0x30, 0x03, 0x01, 0x01, 0x01}},
        {LEAF_BASIC_CONSTRAINTS, 6u, {0x30, 0x04, 0x01, 0x02, 0xFF, 0xFF}},
        {LEAF_BASIC_CONSTRAINTS, 7u, {0x30, 0x05, 0x01, 0x01, 0xFF, 0x05, 0x00}},
        {LEAF_BASIC_CONSTRAINTS, 12u, {0x30, 0x0A, 0x01, 0x01, 0xFF, 0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00}},
        {LEAF_BASIC_CONSTRAINTS, 11u, {0x30, 0x09, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}},
        {LEAF_KEY_USAGE, 2u, {0x05, 0x00}},
        {LEAF_KEY_USAGE, 2u, {0x03, 0xFF}},
        {LEAF_KEY_USAGE, 3u, {0x03, 0x01, 0x00}},
        {LEAF_KEY_USAGE, 4u, {0x03, 0x02, 0x08, 0x80}},
        {LEAF_KEY_USAGE, 6u, {0x03, 0x02, 0x07, 0x80, 0x05, 0x00}},
        {LEAF_EXT_KEY_USAGE, 2u, {0x05, 0x00}},
        {LEAF_EXT_KEY_USAGE, 2u, {0x30, 0xFF}},
        {LEAF_EXT_KEY_USAGE, 2u, {0x30, 0x00}},
        {LEAF_EXT_KEY_USAGE, 4u, {0x30, 0x02, 0x05, 0x00}},
        {LEAF_EXT_KEY_USAGE, 4u, {0x30, 0x02, 0x06, 0xFF}},
        {LEAF_EXT_KEY_USAGE, 10u, {0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x25, 0x00, 0x05, 0x00}},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        TEST_ASSERT_FALSE_MESSAGE(parse_extension(BAD[k].leaf, EMBED_FALSE, BAD[k].octets, BAD[k].len),
                                  "a malformed extension value parsed");
    }
}

// Extension ::= SEQUENCE { extnID, critical, extnValue }. Each of these breaks that form.
void test_an_extension_that_is_malformed_is_refused(void)
{
    static const ValueCase BAD[] = {
        {0u, 2u, {0x30, 0xFF}},
        {0u, 2u, {0x05, 0x00}},
        {0u, 2u, {0x30, 0x00}},
        {0u, 4u, {0x30, 0x02, 0x05, 0x00}},
        {0u, 4u, {0x30, 0x02, 0x06, 0xFF}},
        {0u, 7u, {0x30, 0x05, 0x06, 0x03, 0x55, 0x1D, 0x0E}},
        {0u, 9u, {0x30, 0x07, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x05, 0x00}},
        {0u, 12u, {0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x01, 0x01, 0x01, 0x04, 0x00}},
        {0u, 11u, {0x30, 0x09, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x00, 0x05, 0x00}},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_list, .src = BAD[k].octets, .bytes = BAD[k].len);
        TEST_ASSERT_FALSE_MESSAGE(parse_list(BAD[k].len), "a malformed extension parsed");
    }
}

void test_each_extension_value_reads_as_it_is_written(void)
{
    static const embed_u8 NO_CA[] = {0x30, 0x00};
    static const embed_u8 WRITTEN_NO_CA[] = {0x30, 0x03, 0x01, 0x01, 0x00};
    static const embed_u8 LENGTH_ONLY[] = {0x30, 0x03, 0x02, 0x01, 0x02};
    TEST_ASSERT_TRUE(parse_extension(LEAF_BASIC_CONSTRAINTS, EMBED_TRUE, NO_CA, EMBED_SIZEOF(NO_CA)));
    TEST_ASSERT_TRUE(X509V.cert.has_bc);
    TEST_ASSERT_FALSE(X509V.cert.is_ca);
    TEST_ASSERT_FALSE(X509V.cert.has_path_len);
    TEST_ASSERT_TRUE(parse_extension(LEAF_BASIC_CONSTRAINTS, EMBED_TRUE, WRITTEN_NO_CA, EMBED_SIZEOF(WRITTEN_NO_CA)));
    TEST_ASSERT_FALSE(X509V.cert.is_ca);
    TEST_ASSERT_TRUE(parse_extension(LEAF_BASIC_CONSTRAINTS, EMBED_TRUE, LENGTH_ONLY, EMBED_SIZEOF(LENGTH_ONLY)));
    TEST_ASSERT_EQUAL_UINT32(2u, X509V.cert.path_len);

    // sec 4.2.1.3: bit 8, decipherOnly, is the first bit of the second octet. The bits past it name nothing.
    static const embed_u8 NINE_BITS[] = {0x03, 0x03, 0x07, 0x01, 0x80};
    static const embed_u8 MORE_BITS[] = {0x03, 0x04, 0x00, 0x80, 0x00, 0xFF};
    TEST_ASSERT_TRUE(parse_extension(LEAF_KEY_USAGE, EMBED_TRUE, NINE_BITS, EMBED_SIZEOF(NINE_BITS)));
    TEST_ASSERT_EQUAL_HEX16(0x0180u, X509V.cert.key_usage);
    TEST_ASSERT_TRUE(parse_extension(LEAF_KEY_USAGE, EMBED_TRUE, MORE_BITS, EMBED_SIZEOF(MORE_BITS)));
    TEST_ASSERT_EQUAL_HEX16(PROTOCORE_X509_KU_DIGITAL_SIGNATURE, X509V.cert.key_usage);

    // sec 4.2.1.12: clientAuth, then serverAuth, then anyExtendedKeyUsage
    static const embed_u8 PURPOSE[] = {0x30, 0x1A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07,
                                       0x03, 0x02, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07,
                                       0x03, 0x01, 0x06, 0x04, 0x55, 0x1D, 0x25, 0x00};
    TEST_ASSERT_TRUE(parse_extension(LEAF_EXT_KEY_USAGE, EMBED_TRUE, PURPOSE, EMBED_SIZEOF(PURPOSE)));
    TEST_ASSERT_TRUE(X509V.cert.has_eku);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_X509_EKU_SERVER_AUTH | PROTOCORE_X509_EKU_ANY, X509V.cert.ext_key_usage);
}

// ---------------------------------------------------------------------------
// RFC 9525 sec 6: each form of a name
// ---------------------------------------------------------------------------

/** @brief A name of the certificate, the name that the caller asks for, and whether they match. */
typedef struct
{
    const char *presented;
    embed_word len;
    const char *host;
    embed_bool want;
} NameCase;

// sec 6.3: the wildcard is the whole left-most label, and it stands for one whole label.
void test_rfc9525_a_wildcard_is_the_whole_first_label(void)
{
    static const NameCase CASES[] = {
        {"a.example", 9u, "A.EXAMPLE", EMBED_TRUE},
        {"*.a.example", 11u, "x.a.example", EMBED_TRUE},
        {"*.a.example", 11u, "x.A.Example.", EMBED_TRUE},
        {"*.a.example", 11u, "x.b.example", EMBED_FALSE},
        {"*.a.example", 11u, "x.aa.example", EMBED_FALSE},
        {"*.a.example", 11u, ".a.example", EMBED_FALSE},
        {"*.a.example", 11u, "localhost", EMBED_FALSE},
        {"*.example", 9u, "a.example", EMBED_FALSE},
        {"*", 1u, "a", EMBED_FALSE},
        {"*.", 2u, "a.", EMBED_FALSE},
        {"b*.a.example", 12u, "bx.a.example", EMBED_FALSE},
        {"*b.a.example", 12u, "xb.a.example", EMBED_FALSE},
        {"x.*.example", 11u, "x.a.example", EMBED_FALSE},
        {"*.*.example", 11u, "x.a.example", EMBED_FALSE},
        {"a.example\0.b.example", 20u, "a.example", EMBED_FALSE},
        {"", 0u, ".", EMBED_FALSE},
        {"", 0u, "", EMBED_FALSE},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); k++)
    {
        embed_u8 names[48];
        // Explicit cast reads the text as octets
        embed_word len = x509_put(names, 0x82u, (const embed_u8 *)CASES[k].presented, CASES[k].len);
        len = x509_put(names, 0x30u, names, len);
        TEST_ASSERT_TRUE(parse_extension(LEAF_SUBJECT_ALT_NAME, EMBED_FALSE, names, len));
        TEST_ASSERT_EQUAL_MESSAGE(CASES[k].want, matches(CASES[k].host), CASES[k].host);
    }
}

static embed_bool matches_address(const embed_u8 *address, embed_word length)
{
    X509V.match_args =
        (X509MatchArgs){.cert = &X509V.cert, .host = "192.0.2.2", .address = address, .address_len = length};
    X509.name_match(EMBED_NULL);
    X509V.match_args.address = EMBED_NULL;
    return X509V.ok;
}

// RFC 9110 sec 4.3.5: "A reference identity of type IP-ID matches if the address is identical to an iPAddress value of
// the subjectAltName extension of the certificate." The dNSName "192.0.2.2" is a name, and no address.
void test_an_address_matches_only_the_same_ip_address_of_the_certificate(void)
{
    static const embed_u8 V4[] = {192u, 0u, 2u, 2u};
    static const embed_u8 V6[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u};
    static const embed_u8 NAMES[] = {0x30, 0x1D, 0x82, 0x03, 'a', '.', 'b', 0x87, 0x04, 192, 0, 2, 2, 0x87, 0x10, 0x20,
                                     0x01, 0x0D, 0xB8, 0x00, 0,   0,   0,   0,    0,    0,   0, 0, 0, 0,    0x01};
    static const embed_u8 AS_NAME[] = {0x30, 0x0B, 0x82, 0x09, '1', '9', '2', '.', '0', '.', '2', '.', '2'};
    static const embed_u8 MASKED[] = {0x30, 0x0A, 0x87, 0x08, 192, 0, 2, 2, 255, 255, 255, 255};
    embed_u8 other[4] = {192u, 0u, 2u, 3u};
    TEST_ASSERT_TRUE(parse_extension(LEAF_SUBJECT_ALT_NAME, EMBED_FALSE, NAMES, EMBED_SIZEOF(NAMES)));
    TEST_ASSERT_TRUE(matches_address(V4, EMBED_SIZEOF(V4)));
    TEST_ASSERT_TRUE(matches_address(V6, EMBED_SIZEOF(V6)));
    TEST_ASSERT_FALSE(matches_address(other, EMBED_SIZEOF(other)));
    TEST_ASSERT_TRUE(matches("a.b"));
    TEST_ASSERT_FALSE(matches("192.0.2.2"));
    TEST_ASSERT_TRUE(parse_extension(LEAF_SUBJECT_ALT_NAME, EMBED_FALSE, AS_NAME, EMBED_SIZEOF(AS_NAME)));
    TEST_ASSERT_FALSE(matches_address(V4, EMBED_SIZEOF(V4)));
    TEST_ASSERT_TRUE(parse_extension(LEAF_SUBJECT_ALT_NAME, EMBED_FALSE, MASKED, EMBED_SIZEOF(MASKED)));
    TEST_ASSERT_FALSE(matches_address(V4, EMBED_SIZEOF(V4)));
}

void test_a_name_list_with_another_form_matches_only_its_dns_names(void)
{
    // rfc822Name "a.b", then dNSName "a.b"
    static const embed_u8 MIXED[] = {0x30, 0x0A, 0x81, 0x03, 'a', '.', 'b', 0x82, 0x03, 'a', '.', 'b'};
    static const embed_u8 MAIL[] = {0x30, 0x05, 0x81, 0x03, 'a', '.', 'b'};
    static const embed_u8 CUT[] = {0x30, 0x02, 0x82, 0xFF};
    static const embed_u8 NO_LIST[] = {0x82, 0x03, 'a', '.', 'b'};
    TEST_ASSERT_TRUE(parse_extension(LEAF_SUBJECT_ALT_NAME, EMBED_FALSE, MIXED, EMBED_SIZEOF(MIXED)));
    TEST_ASSERT_TRUE(matches("a.b"));
    // A caller can give the length, and the name then needs no terminator
    X509V.match_args.host = "a.bcd";
    X509V.match_args.host_len = 3u;
    X509.name_match(EMBED_NULL);
    TEST_ASSERT_TRUE(X509V.ok);
    TEST_ASSERT_TRUE(parse_extension(LEAF_SUBJECT_ALT_NAME, EMBED_FALSE, MAIL, EMBED_SIZEOF(MAIL)));
    TEST_ASSERT_FALSE(matches("a.b"));
    TEST_ASSERT_TRUE(parse_extension(LEAF_SUBJECT_ALT_NAME, EMBED_FALSE, CUT, EMBED_SIZEOF(CUT)));
    TEST_ASSERT_FALSE(matches("a.b"));
    TEST_ASSERT_TRUE(parse_extension(LEAF_SUBJECT_ALT_NAME, EMBED_FALSE, NO_LIST, EMBED_SIZEOF(NO_LIST)));
    TEST_ASSERT_FALSE(matches("a.b"));
    TEST_ASSERT_TRUE(parse_extension(LEAF_SUBJECT_ALT_NAME, EMBED_FALSE, NO_LIST, 0u));
    TEST_ASSERT_FALSE(matches("a.b"));
}
