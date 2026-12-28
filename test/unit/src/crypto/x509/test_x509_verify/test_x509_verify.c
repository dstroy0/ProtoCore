// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for src/crypto/x509/x509_verify.h - one link of a certification path.
//
// The certificates are real, and each verification path is reached by a certificate the matching
// algorithm actually signed: there is one CA per algorithm in the fixture, because three leaves
// under one Ed25519 CA would exercise the Ed25519 verifier three times and the ECDSA and RSA
// verifiers never, while the suite looked complete.
//
// Two kinds of case here, and the second kind is the one that matters. Accepting a good chain is
// what an implementation does on its first day; refusing every bad one is the whole job. So each
// condition RFC 5280 sec 6.1.3 and sec 6.1.4 states gets a case that violates exactly it, with
// everything else about the certificate left correct.

#include "crypto/x509/x509/x509.h" // X509.parse: the fixtures are built by parsing real DER
#include "crypto/x509/x509_verify/x509_verify.h"
#include "memoria_operor/memoria_operor.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "x509_build.h"
#include "x509_fixture.h"

#include <unity.h>

// A parsed certificate held across calls: X509.cert is a single handle. Thus a link needs two copies.
static X509Cert g_leaf;
static X509Cert g_ca;

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_leaf), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_leaf)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_ca), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_ca)));
}
void tearDown(void)
{
}

static embed_bool load(X509Cert *out, const embed_u8 *der, embed_word len)
{
    X509V.parse_args.der = der;
    X509V.parse_args.len = len;
    X509.parse(EMBED_NULL);
    if (X509V.ok)
    {
        *out = X509V.cert;
    }
    return X509V.ok;
}

// A time inside every fixture certificate's validity: the leaves are issued now and last a year.
static embed_u64 inside(void)
{
    return X509_ED25519_NOT_BEFORE + 60u;
}

static protocore_x509_status link_of(const X509Cert *cert, const X509Cert *issuer, embed_u64 now)
{
    X509VerifyV.link_args.cert = cert;
    X509VerifyV.link_args.issuer = issuer;
    X509VerifyV.time_args.cert = cert;
    X509VerifyV.time_args.now = now;
    X509VerifyV.issuer_args.issuer = issuer;
    X509VerifyV.issuer_args.depth = 0;
    X509Verify.link(protocore_x509_verify_span());
    return X509VerifyV.status;
}

// ---------------------------------------------------------------------------
// A good link, once per signature algorithm
// ---------------------------------------------------------------------------

void test_an_ed25519_link_verifies(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER)));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_SIG_ED25519, g_leaf.sig_alg);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, link_of(&g_leaf, &g_ca, inside()));
}

void test_an_ecdsa_p256_link_verifies(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_P256_DER, EMBED_SIZEOF(X509_P256_DER)));
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_P256_DER, EMBED_SIZEOF(X509_CA_P256_DER)));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_SIG_ECDSA_SHA256, g_leaf.sig_alg);
    // RFC 3279 sec 2.2.3 encodes the signature as SEQUENCE { r, s }, and the verifier takes r || s
    // as fixed fields - so this case also covers that conversion.
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, link_of(&g_leaf, &g_ca, inside()));
}

void test_an_rsa_link_verifies(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_RSA_DER, EMBED_SIZEOF(X509_RSA_DER)));
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_RSA_DER, EMBED_SIZEOF(X509_CA_RSA_DER)));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_SIG_RSA_SHA256, g_leaf.sig_alg);
    // RFC 8017 A.1.1 encodes the key as SEQUENCE { modulus, publicExponent }, and the verifier
    // takes fixed fields - so this case also covers that split.
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, link_of(&g_leaf, &g_ca, inside()));
}

// ---------------------------------------------------------------------------
// sec 6.1.3 (a)(1): the signature verifies, and only the real one does
// ---------------------------------------------------------------------------

// A single flipped bit in the signature must fail. Anywhere in it, not just the first byte: a
// verifier that checks a prefix passes this at index 0 and fails everywhere else.
void test_a_flipped_signature_bit_fails_wherever_it_is(void)
{
    static embed_u8 der[EMBED_SIZEOF(X509_ED25519_DER)];
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER)));

    for (embed_word bit = 0; bit < 64u * 8u; bit += 37u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (der), .src = (X509_ED25519_DER), .bytes = (EMBED_SIZEOF(der)));
        TEST_ASSERT_TRUE(load(&g_leaf, der, EMBED_SIZEOF(der)));
        // The signature is a view into der. Thus the flip lands in the buffer the check reads.
        embed_u8 *sig = (embed_u8 *)(embed_address)g_leaf.sig.p;
        sig[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
        TEST_ASSERT_EQUAL_MESSAGE(PROTOCORE_X509_ERR_BAD_SIGNATURE, link_of(&g_leaf, &g_ca, inside()),
                                  "a corrupted signature verified");
    }
}

// A flipped bit in the signed body must fail too - that is the half a verifier gets wrong when it
// hashes something other than the TBSCertificate's own octets.
void test_a_flipped_body_bit_fails(void)
{
    static embed_u8 der[EMBED_SIZEOF(X509_ED25519_DER)];
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER)));

    for (embed_word off = 8; off < 64u; off += 11u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (der), .src = (X509_ED25519_DER), .bytes = (EMBED_SIZEOF(der)));
        if (!load(&g_leaf, der, EMBED_SIZEOF(der)))
        {
            continue; // the flip broke the encoding instead, which is its own refusal
        }
        embed_u8 *tbs = (embed_u8 *)(embed_address)g_leaf.tbs.p;
        tbs[off] ^= 0x01u;
        // Re-parse so the view matches the mutated bytes, then check.
        if (!load(&g_leaf, der, EMBED_SIZEOF(der)))
        {
            continue;
        }
        // The signature alone, not the whole link: these offsets fall inside the issuer Name. Thus a
        // link would refuse on the name match (sec 6.1.3 (a)(4)) before reaching the signature, and
        // the half this case is for is the one that hashes the TBSCertificate's own octets.
        X509VerifyV.link_args.cert = &g_leaf;
        X509VerifyV.link_args.issuer = &g_ca;
        X509Verify.signature(protocore_x509_verify_span());
        TEST_ASSERT_EQUAL_MESSAGE(PROTOCORE_X509_ERR_BAD_SIGNATURE, X509VerifyV.status,
                                  "a modified certificate body verified");
    }
}

// The wrong issuer's key must not verify, even though it is a perfectly good key of the same
// algorithm. This is the case that catches a verifier ignoring the key it was handed.
void test_another_cas_key_does_not_verify_the_leaf(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    static X509Cert other;
    TEST_ASSERT_TRUE(load(&other, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER)));

    // A different Ed25519 CA: the p256 and rsa CAs are different keys, but of other algorithms. Thus
    // the one that isolates "wrong key, right algorithm" is the leaf's own key.
    X509Cert leaf_as_issuer = g_leaf;
    X509VerifyV.link_args.cert = &g_leaf;
    X509VerifyV.link_args.issuer = &leaf_as_issuer;
    X509Verify.signature(protocore_x509_verify_span());
    TEST_ASSERT_FALSE(X509VerifyV.ok);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_BAD_SIGNATURE, X509VerifyV.status);
}

// A key of the wrong algorithm entirely is refused before any verification is attempted.
void test_an_issuer_key_of_the_wrong_algorithm_is_refused(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_RSA_DER, EMBED_SIZEOF(X509_CA_RSA_DER))); // RSA key, Ed25519 signature

    X509VerifyV.link_args.cert = &g_leaf;
    X509VerifyV.link_args.issuer = &g_ca;
    X509Verify.signature(protocore_x509_verify_span());
    TEST_ASSERT_FALSE(X509VerifyV.ok);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_KEY_MALFORMED, X509VerifyV.status);
}

// ---------------------------------------------------------------------------
// sec 6.1.3 (a)(2): the validity period includes the current time
// ---------------------------------------------------------------------------

void test_a_certificate_is_valid_inside_its_window_and_at_both_ends(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    X509VerifyV.time_args.cert = &g_leaf;

    // sec 4.1.2.5 makes notBefore and notAfter the first and last instant it is valid. Thus both ends
    // are inside the window and not outside it.
    X509VerifyV.time_args.now = g_leaf.not_before;
    X509Verify.validity(EMBED_NULL);
    TEST_ASSERT_TRUE(X509VerifyV.ok);

    X509VerifyV.time_args.now = g_leaf.not_after;
    X509Verify.validity(EMBED_NULL);
    TEST_ASSERT_TRUE(X509VerifyV.ok);
}

void test_a_certificate_before_its_window_and_after_it_are_told_apart(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    X509VerifyV.time_args.cert = &g_leaf;

    X509VerifyV.time_args.now = g_leaf.not_before - 1u;
    X509Verify.validity(EMBED_NULL);
    TEST_ASSERT_FALSE(X509VerifyV.ok);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_NOT_YET_VALID, X509VerifyV.status);

    X509VerifyV.time_args.now = g_leaf.not_after + 1u;
    X509Verify.validity(EMBED_NULL);
    TEST_ASSERT_FALSE(X509VerifyV.ok);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_EXPIRED, X509VerifyV.status);
}

// An expired certificate is refused by the whole link, not only by the time check on its own - the
// order the link runs its checks in must not let a good signature stand in for a live certificate.
void test_an_expired_certificate_fails_the_whole_link(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER)));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_EXPIRED, link_of(&g_leaf, &g_ca, g_leaf.not_after + 1u));
}

// ---------------------------------------------------------------------------
// sec 6.1.3 (a)(4) and sec 6.1.4 (k), (n), (m): who may sign
// ---------------------------------------------------------------------------

// The issuer name must be the subject above it. A CA that did not issue this certificate is refused
// before its key is ever consulted.
void test_an_issuer_that_did_not_issue_it_is_refused(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    static X509Cert stranger;
    TEST_ASSERT_TRUE(load(&stranger, X509_P256_DER, EMBED_SIZEOF(X509_P256_DER))); // a leaf, CN=leaf.example.com
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ISSUER_NAME, link_of(&g_leaf, &stranger, inside()));
}

// sec 6.1.4 (k): an issuer without basicConstraints cA TRUE may not have signed anything. A leaf
// signing another certificate is the failure this prevents.
void test_a_leaf_may_not_sign(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    X509VerifyV.issuer_args.issuer = &g_leaf;
    X509VerifyV.issuer_args.depth = 0;
    X509Verify.may_sign(EMBED_NULL);
    TEST_ASSERT_FALSE(X509VerifyV.ok);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_NOT_A_CA, X509VerifyV.status);
}

void test_a_ca_may_sign(void)
{
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER)));
    X509VerifyV.issuer_args.issuer = &g_ca;
    X509VerifyV.issuer_args.depth = 0;
    X509Verify.may_sign(EMBED_NULL);
    TEST_ASSERT_TRUE(X509VerifyV.ok);
}

// sec 6.1.4 (m): pathLenConstraint is how many certificates may follow in the path. The fixture CA
// states 1. Thus it reaches one below it and not two.
void test_the_path_length_constraint_bounds_the_depth(void)
{
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER)));
    TEST_ASSERT_TRUE(g_ca.has_path_len);
    TEST_ASSERT_EQUAL_UINT32(1, g_ca.path_len);

    X509VerifyV.issuer_args.issuer = &g_ca;
    X509VerifyV.issuer_args.depth = 1;
    X509Verify.may_sign(EMBED_NULL);
    TEST_ASSERT_TRUE(X509VerifyV.ok);

    X509VerifyV.issuer_args.depth = 2;
    X509Verify.may_sign(EMBED_NULL);
    TEST_ASSERT_FALSE(X509VerifyV.ok);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_PATH_LEN, X509VerifyV.status);
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

void test_a_link_needs_both_certificates(void)
{
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ARGS, link_of(&g_leaf, EMBED_NULL, inside()));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ARGS, link_of(EMBED_NULL, &g_leaf, inside()));
}

// ---------------------------------------------------------------------------
// The purpose of a certificate, and what each check does with a part that is not there
// ---------------------------------------------------------------------------

static embed_u8 g_work[PROTOCORE_X509_VERIFY_BORROW] __attribute__((aligned(16)));

static protocore_x509_status serves(const X509Cert *cert)
{
    X509VerifyV.link_args.cert = cert;
    X509Verify.tls_server(EMBED_NULL);
    return X509VerifyV.status;
}

// RFC 5280 sec 4.2.1.12: a certificate with an extended key usage is only for the purposes in it. RFC 8446 sec 4.4.2.2:
// the key usage of a server certificate MUST have digitalSignature where the extension is there.
void test_a_certificate_serves_only_its_purposes(void)
{
    X509Cert cert = {0};
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, serves(&cert));
    TEST_ASSERT_TRUE(X509VerifyV.ok);
    cert.has_eku = EMBED_TRUE;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_PURPOSE, serves(&cert));
    TEST_ASSERT_FALSE(X509VerifyV.ok);
    cert.ext_key_usage = PROTOCORE_X509_EKU_ANY;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, serves(&cert));
    cert.ext_key_usage = PROTOCORE_X509_EKU_SERVER_AUTH;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, serves(&cert));
    cert.has_ku = EMBED_TRUE;
    cert.key_usage = PROTOCORE_X509_KU_KEY_ENCIPHERMENT;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_NO_DIGITAL_SIGNATURE, serves(&cert));
    cert.key_usage = PROTOCORE_X509_KU_DIGITAL_SIGNATURE;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, serves(&cert));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ARGS, serves(EMBED_NULL));
}

// sec 6.1.4 (k) and (n): an issuer says that it is a CA, and its key usage has keyCertSign where it has one.
void test_an_issuer_with_no_right_to_sign_is_refused(void)
{
    X509Cert issuer = {.has_bc = EMBED_TRUE};
    X509VerifyV.issuer_args.issuer = &issuer;
    X509VerifyV.issuer_args.depth = 0u;
    X509Verify.may_sign(EMBED_NULL);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_NOT_A_CA, X509VerifyV.status);
    issuer.is_ca = EMBED_TRUE;
    X509Verify.may_sign(EMBED_NULL);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, X509VerifyV.status);
    issuer.has_ku = EMBED_TRUE;
    issuer.key_usage = PROTOCORE_X509_KU_CRL_SIGN;
    X509Verify.may_sign(EMBED_NULL);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_NO_CERT_SIGN, X509VerifyV.status);

    // The same right in a whole link: the CA of the fixture without it
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_ED25519_DER, EMBED_SIZEOF(X509_CA_ED25519_DER)));
    g_ca.key_usage = PROTOCORE_X509_KU_CRL_SIGN;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_NO_CERT_SIGN, link_of(&g_leaf, &g_ca, inside()));
    g_leaf.issuer.len = 0u;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ISSUER_NAME, link_of(&g_leaf, &g_ca, inside()));
    TEST_ASSERT_TRUE(load(&g_leaf, X509_ED25519_DER, EMBED_SIZEOF(X509_ED25519_DER)));
    g_leaf.issuer.len--;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ISSUER_NAME, link_of(&g_leaf, &g_ca, inside()));
}

void test_each_check_needs_its_operands(void)
{
    static const embed_u8 OCTET[1] = {0u};
    const X509Bytes one = {OCTET, 1u};
    const X509Cert empty = {0};
    const X509Cert body = {.tbs = one};
    const X509Cert whole = {.tbs = one, .sig = one, .key = one};
    const X509Cert *const pairs[5][2] = {
        {EMBED_NULL, &whole}, {&whole, EMBED_NULL}, {&empty, &whole}, {&body, &whole}, {&whole, &empty}};
    for (embed_word k = 0u; k < 5u; k++)
    {
        X509VerifyV.link_args.cert = pairs[k][0];
        X509VerifyV.link_args.issuer = pairs[k][1];
        X509Verify.signature(g_work);
        TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ARGS, X509VerifyV.status);
    }
    for (embed_word k = 0u; k < 4u; k++)
    {
        const X509Cert *const signer = (k == 1u) ? &empty : &whole;
        X509VerifyV.message_args.signer = (k == 0u) ? EMBED_NULL : signer;
        X509VerifyV.message_args.msg = (k == 2u) ? EMBED_NULL : OCTET;
        X509VerifyV.message_args.sig = (k == 3u) ? EMBED_NULL : OCTET;
        X509Verify.message(g_work);
        TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ARGS, X509VerifyV.status);
    }
    X509VerifyV.time_args.cert = EMBED_NULL;
    X509Verify.validity(EMBED_NULL);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ARGS, X509VerifyV.status);
    X509VerifyV.issuer_args.issuer = EMBED_NULL;
    X509Verify.may_sign(EMBED_NULL);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ARGS, X509VerifyV.status);
}

// The verdict on the @p sig_len octets at @p sig, in the scheme @p alg, under the key @p key.
static protocore_x509_status judged(protocore_x509_sig_alg alg, protocore_x509_key_alg key_alg, const embed_u8 *key,
                                    embed_word key_len, const embed_u8 *sig, embed_word sig_len)
{
    const X509Cert signer = {.key = {key, key_len}, .key_alg = key_alg};
    X509VerifyV.message_args.signer = &signer;
    X509VerifyV.message_args.alg = alg;
    X509VerifyV.message_args.msg = key;
    X509VerifyV.message_args.msg_len = 1u;
    X509VerifyV.message_args.sig = sig;
    X509VerifyV.message_args.sig_len = sig_len;
    X509Verify.message(g_work);
    return X509VerifyV.status;
}

/** @brief One DER text of a key or of a signature, and the verdict on it. */
typedef struct
{
    embed_u8 len;
    embed_u8 octets[48];
} DerCase;

// RFC 3279 sec 2.2.3: SEQUENCE { r INTEGER, s INTEGER }, and each of the two has 32 octets at most.
void test_an_ecdsa_signature_that_is_malformed_is_refused(void)
{
    static const DerCase BAD[] = {
        {2u, {0x30, 0x00}},
        {4u, {0x30, 0x02, 0x05, 0x00}},
        {5u, {0x30, 0x03, 0x02, 0x01, 0x01}},
        {7u, {0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00}},
        {7u, {0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01}},
        {8u, {0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01}},
        {37u, {0x30, 0x23, 0x02, 0x21, 0x01}},
    };
    embed_u8 key[IDEMIP_ECDSA_P256_PUBLIC_LEN] = {0x04};
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_SIG_MALFORMED,
                          judged(PROTOCORE_X509_SIG_ECDSA_SHA256, PROTOCORE_X509_KEY_EC_P256, key, EMBED_SIZEOF(key),
                                 BAD[k].octets, BAD[k].len));
    }
    // A signature of the right form, and a key that is no point of the curve
    static const embed_u8 GOOD[8] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
    TEST_ASSERT_EQUAL(
        PROTOCORE_X509_ERR_BAD_SIGNATURE,
        judged(PROTOCORE_X509_SIG_ECDSA_SHA256, PROTOCORE_X509_KEY_EC_P256, key, EMBED_SIZEOF(key), GOOD, 8u));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_KEY_MALFORMED,
                      judged(PROTOCORE_X509_SIG_ECDSA_SHA256, PROTOCORE_X509_KEY_EC_P256, key, 64u, GOOD, 8u));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_KEY_MALFORMED, judged(PROTOCORE_X509_SIG_ECDSA_SHA256, PROTOCORE_X509_KEY_RSA,
                                                               key, EMBED_SIZEOF(key), GOOD, 8u));
}

// RFC 8017 A.1.1: RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
void test_an_rsa_key_or_signature_that_is_malformed_is_refused(void)
{
    static const DerCase BAD[] = {
        {2u, {0x30, 0x00}},
        {4u, {0x30, 0x02, 0x05, 0x00}},
        {5u, {0x30, 0x03, 0x02, 0x01, 0x07}},
        {7u, {0x30, 0x05, 0x02, 0x01, 0x07, 0x05, 0x00}},
        {7u, {0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x03}},
        {8u, {0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x03}},
        {7u, {0x30, 0x05, 0x02, 0x01, 0x07, 0x02, 0x00}},
        {8u, {0x30, 0x06, 0x02, 0x01, 0x07, 0x02, 0x01, 0x00}},
        {12u, {0x30, 0x0A, 0x02, 0x01, 0x07, 0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x01}},
    };
    static embed_u8 sig[IDEMIP_RSA_LEN_MIN];
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_KEY_MALFORMED,
                          judged(PROTOCORE_X509_SIG_RSA_SHA256, PROTOCORE_X509_KEY_RSA, BAD[k].octets, BAD[k].len, sig,
                                 EMBED_SIZEOF(sig)));
    }
    // A modulus that is one octet wider than the verifier takes
    static embed_u8 wide[IDEMIP_RSA_LEN_MIN + 12u];
    const embed_word modulus = IDEMIP_RSA_LEN_MIN + 1u;
    // Explicit casts take the two lengths one octet at a time
    const embed_u8 head[9] = {0x30, 0x82, (embed_u8)((modulus + 7u) >> 8), (embed_u8)(modulus + 7u),
                              0x02, 0x82, (embed_u8)(modulus >> 8),        (embed_u8)modulus,
                              0x01};
    static const embed_u8 EXPONENT[3] = {0x02, 0x01, 0x03};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = wide, .src = head, .bytes = EMBED_SIZEOF(head));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = wide + 8u + modulus, .src = EXPONENT, .bytes = EMBED_SIZEOF(EXPONENT));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_KEY_MALFORMED, judged(PROTOCORE_X509_SIG_RSA_SHA256, PROTOCORE_X509_KEY_RSA,
                                                               wide, EMBED_SIZEOF(wide), sig, EMBED_SIZEOF(sig)));

    // The key of the fixture, with a signature of another length and with one that does not verify
    TEST_ASSERT_TRUE(load(&g_ca, X509_CA_RSA_DER, EMBED_SIZEOF(X509_CA_RSA_DER)));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_SIG_MALFORMED, judged(PROTOCORE_X509_SIG_RSA_SHA256, PROTOCORE_X509_KEY_RSA,
                                                               g_ca.key.p, g_ca.key.len, sig, EMBED_SIZEOF(sig) - 1u));
    static const protocore_x509_sig_alg SCHEME[4] = {PROTOCORE_X509_SIG_RSA_SHA256, PROTOCORE_X509_SIG_RSA_SHA384,
                                                     PROTOCORE_X509_SIG_RSA_SHA512, PROTOCORE_X509_SIG_RSA_PSS};
    for (embed_word k = 0u; k < 4u; k++)
    {
        TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_BAD_SIGNATURE,
                          judged(SCHEME[k], PROTOCORE_X509_KEY_RSA, g_ca.key.p, g_ca.key.len, sig, EMBED_SIZEOF(sig)));
    }
}

// RFC 8410 sec 6 fixes the two lengths of Ed25519. A scheme that this build does not verify gives no other verdict.
void test_a_key_of_another_length_or_scheme_is_refused(void)
{
    static const embed_u8 OCTETS[64] = {1u};
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_KEY_MALFORMED,
                      judged(PROTOCORE_X509_SIG_ED25519, PROTOCORE_X509_KEY_ED25519, OCTETS, 31u, OCTETS, 64u));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_KEY_MALFORMED,
                      judged(PROTOCORE_X509_SIG_ED25519, PROTOCORE_X509_KEY_ED25519, OCTETS, 32u, OCTETS, 63u));
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ALG_UNSUPPORTED,
                      judged(PROTOCORE_X509_SIG_ECDSA_SHA384, PROTOCORE_X509_KEY_EC_P256, OCTETS, 32u, OCTETS, 64u));
}

// ---------------------------------------------------------------------------
// sec 6.1: the path from a certificate to the anchor
//
// Each certificate here has a one-letter name and a one-letter key. The letter fills the Ed25519 seed. Thus a case
// signs each certificate itself. It can take one thing away: a link, an order, a key, a time or a right to sign.
// ---------------------------------------------------------------------------

#define NOT_A_CA (-2)
#define NO_LIMIT (-1)

/** @brief One certificate of a case. */
typedef struct
{
    char name;     ///< its subject
    char key;      ///< the key that it carries
    char issuer;   ///< the name that signed it
    char signer;   ///< the key that signed it
    int path_len;  ///< its pathLenConstraint, NO_LIMIT or NOT_A_CA
    embed_u8 year; ///< the last digit of the year 203x of its notAfter, or 0 for one that ended in 2020
} Made;

static embed_u8 g_der[2][X509_BUILD_MAX]; // the leaf and the anchor
static embed_u8 g_list[8192];
static embed_word g_list_len;

static void seed_of(char key, embed_u8 seed[32])
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = seed, .val = (embed_u8)key, .bytes = 32u);
}

// Write the certificate of @p made to @p out. The count of its octets.
static embed_word make(embed_u8 *out, const Made *made)
{
    static embed_u8 subject[EMBED_SIZEOF(X509_BUILD_NAME)];
    static embed_u8 issuer[EMBED_SIZEOF(X509_BUILD_NAME)];
    static embed_u8 spki[EMBED_SIZEOF(X509_BUILD_SPKI)];
    static embed_u8 validity[EMBED_SIZEOF(X509_BUILD_VALIDITY)];
    static embed_u8 tail[64];
    static embed_u8 tbs[X509_BUILD_MAX];
    static embed_u8 sig[3u + 64u] = {0x03, 0x41, 0x00};
    embed_u8 seed[32];
    embed_u8 *const work = protocore_x509_verify_span();
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = subject, .src = X509_BUILD_NAME, .bytes = EMBED_SIZEOF(subject));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = issuer, .src = X509_BUILD_NAME, .bytes = EMBED_SIZEOF(issuer));
    subject[EMBED_SIZEOF(subject) - 1u] = (embed_u8)made->name;
    issuer[EMBED_SIZEOF(issuer) - 1u] = (embed_u8)made->issuer;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spki, .src = X509_BUILD_SPKI, .bytes = EMBED_SIZEOF(spki));
    seed_of(made->key, seed);
    ed25519.public_key(work, seed, spki + 12u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = validity, .src = X509_BUILD_VALIDITY, .bytes = EMBED_SIZEOF(validity));
    // The two years are at octets 4 and 19: "260101000000Z", then "360101000000Z"
    validity[4] = (embed_u8)(made->year == 0u ? '1' : '2');
    validity[19] = (embed_u8)(made->year == 0u ? '2' : '3');
    validity[20] = (embed_u8)('0' + made->year);

    embed_word tail_len = 0u;
    if (made->path_len != NOT_A_CA)
    {
        const embed_u8 limit[8] = {0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, (embed_u8)made->path_len};
        const embed_u8 open[5] = {0x30, 0x03, 0x01, 0x01, 0xFF};
        const embed_bool limited = (embed_bool)(made->path_len != NO_LIMIT);
        tail_len = x509_extension(tail, 0x13u, EMBED_TRUE, limited ? limit : open,
                                  limited ? EMBED_SIZEOF(limit) : EMBED_SIZEOF(open));
        tail_len = x509_extensions(tail, tail, tail_len);
    }
    X509Parts parts = x509_parts();
    parts.part[X509_PART_SUBJECT].p = subject;
    parts.part[X509_PART_ISSUER].p = issuer;
    parts.part[X509_PART_SPKI].p = spki;
    parts.part[X509_PART_VALIDITY].p = validity;
    parts.part[X509_PART_TAIL] = (X509Bytes){.p = tail, .len = tail_len};
    parts.part[X509_PART_SIG] = (X509Bytes){.p = sig, .len = EMBED_SIZEOF(sig)};
    const embed_word tbs_len = x509_tbs(tbs, &parts);
    seed_of(made->signer, seed);
    ed25519.sign(work, seed, tbs, tbs_len, sig + 3u);
    return x509_build(out, &parts);
}

// Put one CertificateEntry behind the list (RFC 8446 sec 4.4.2), with an extension of @p extension octets.
static void list_add(const embed_u8 *der, embed_word len, embed_u8 extension)
{
    TEST_ASSERT_LESS_THAN_size_t(EMBED_SIZEOF(g_list), g_list_len + len + 5u + extension);
    // Explicit casts take the length one octet at a time
    g_list[g_list_len] = 0u;
    g_list[g_list_len + 1u] = (embed_u8)(len >> 8);
    g_list[g_list_len + 2u] = (embed_u8)len;
    if (len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_list + g_list_len + 3u, .src = der, .bytes = len);
    }
    g_list[g_list_len + 3u + len] = 0u;
    g_list[g_list_len + 4u + len] = extension;
    g_list_len += 5u + len + extension;
}

static void list_of(const Made *made, embed_word count)
{
    static embed_u8 der[X509_BUILD_MAX];
    g_list_len = 0u;
    for (embed_word k = 0u; k < count; k++)
    {
        list_add(der, make(der, &made[k]), (embed_u8)k);
    }
}

// The verdict on a path from @p leaf to @p anchor through the list.
static protocore_x509_status path_of(const Made *leaf, const Made *anchor)
{
    TEST_ASSERT_TRUE(load(&g_leaf, g_der[0], make(g_der[0], leaf)));
    TEST_ASSERT_TRUE(load(&g_ca, g_der[1], make(g_der[1], anchor)));
    X509VerifyV.path_args =
        (X509PathArgs){.cert = &g_leaf, .anchor = &g_ca, .list = g_list, .list_len = g_list_len, .now = inside()};
    X509Verify.path(protocore_x509_verify_span());
    TEST_ASSERT_EQUAL(X509VerifyV.status == PROTOCORE_X509_OK, X509VerifyV.ok);
    return X509VerifyV.status;
}

static const Made ROOT = {'R', 'R', 'R', 'R', NO_LIMIT, 6u};
static const Made LEAF_OF_B = {'L', 'L', 'B', 'B', NOT_A_CA, 6u};
static const Made B_OF_A = {'B', 'B', 'A', 'A', NO_LIMIT, 6u};
static const Made A_OF_R = {'A', 'A', 'R', 'R', NO_LIMIT, 6u};

void test_a_path_goes_through_the_certificates_between(void)
{
    const Made leaf_of_root = {'L', 'L', 'R', 'R', NOT_A_CA, 6u};
    g_list_len = 0u;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, path_of(&leaf_of_root, &ROOT));
    const Made in_order[] = {B_OF_A, A_OF_R};
    list_of(in_order, 2u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, path_of(&LEAF_OF_B, &ROOT));
    // The CA that this device trusts can be one of the CAs between
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, path_of(&LEAF_OF_B, &B_OF_A));
}

// RFC 8446 sec 4.4.2: "all implementations SHOULD be prepared to handle potentially extraneous certificates and
// arbitrary orderings from any TLS version".
void test_rfc8446_the_order_and_other_certificates_do_not_matter(void)
{
    static const embed_u8 RUBBISH[] = {0x30, 0x01, 0x00};
    static embed_u8 der[X509_BUILD_MAX];
    const Made other = {'X', 'X', 'Y', 'Y', NO_LIMIT, 6u};
    g_list_len = 0u;
    list_add(der, make(der, &other), 3u);
    list_add(der, make(der, &A_OF_R), 0u);
    list_add(RUBBISH, EMBED_SIZEOF(RUBBISH), 0u);
    list_add(der, make(der, &ROOT), 0u);
    list_add(der, make(der, &B_OF_A), 0u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, path_of(&LEAF_OF_B, &ROOT));
}

// Two CAs signed B. The first one leads to no CA that this device trusts.
void test_a_path_that_ends_early_gives_way_to_another_one(void)
{
    const Made both[] = {{'B', 'B', 'Z', 'Z', NO_LIMIT, 6u}, {'Z', 'Z', 'Y', 'Y', NO_LIMIT, 6u}, B_OF_A, A_OF_R};
    list_of(both, 4u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, path_of(&LEAF_OF_B, &ROOT));
}

void test_a_path_with_a_missing_certificate_is_refused(void)
{
    list_of(&B_OF_A, 1u);
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_X509_OK, path_of(&LEAF_OF_B, &ROOT));
    list_of(&A_OF_R, 1u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ISSUER_NAME, path_of(&LEAF_OF_B, &ROOT));
    // An entry that goes past the end of the list ends it
    const Made in_order[] = {B_OF_A, A_OF_R};
    list_of(in_order, 2u);
    g_list_len--;
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_X509_OK, path_of(&LEAF_OF_B, &ROOT));
    g_list_len = 6u;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ISSUER_NAME, path_of(&LEAF_OF_B, &ROOT));
}

// Each link of the path has the rules of sec 6.1.3 and sec 6.1.4, and not the last one alone.
void test_each_link_of_a_path_must_hold(void)
{
    Made list[] = {B_OF_A, A_OF_R};
    list[0].path_len = NOT_A_CA;
    list_of(list, 2u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_NOT_A_CA, path_of(&LEAF_OF_B, &ROOT));
    list[0] = B_OF_A;
    list[0].signer = 'Q';
    list_of(list, 2u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_BAD_SIGNATURE, path_of(&LEAF_OF_B, &ROOT));
    list[0] = B_OF_A;
    list[0].year = 0u;
    list_of(list, 2u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_EXPIRED, path_of(&LEAF_OF_B, &ROOT));
    list[0] = B_OF_A;
    list[1].signer = 'Q';
    list_of(list, 2u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_BAD_SIGNATURE, path_of(&LEAF_OF_B, &ROOT));
}

// RFC 5280 sec 4.2.1.9: "it gives the maximum number of non-self-issued intermediate certificates that may follow this
// certificate in a valid certification path."
void test_rfc5280_a_path_length_counts_the_certificates_below(void)
{
    Made list[] = {B_OF_A, A_OF_R};
    Made root = ROOT;
    list[1].path_len = 0;
    list_of(list, 2u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_PATH_LEN, path_of(&LEAF_OF_B, &ROOT));
    list[1].path_len = 1;
    list_of(list, 2u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, path_of(&LEAF_OF_B, &ROOT));
    root.path_len = 1;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_PATH_LEN, path_of(&LEAF_OF_B, &root));
    root.path_len = 2;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, path_of(&LEAF_OF_B, &root));

    // A has a new key, and its old key signed the certificate for it. The two names of that certificate are the same.
    const Made new_key[] = {{'A', 'a', 'A', 'A', NO_LIMIT, 6u}, {'A', 'A', 'R', 'R', 0, 6u}};
    const Made leaf = {'L', 'L', 'A', 'a', NOT_A_CA, 6u};
    list_of(new_key, 2u);
    root.path_len = 1;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, path_of(&leaf, &root));
    root.path_len = 0;
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_PATH_LEN, path_of(&leaf, &root));
}

void test_a_path_has_a_limit_of_certificates_and_of_checks(void)
{
    // The certificates 'a', 'b' and so on: each one signed the one ahead of it, and the root signed the last
    Made list[PROTOCORE_X509_PATH_MAX + 1u];
    for (embed_word k = 0u; k <= PROTOCORE_X509_PATH_MAX; k++)
    {
        const char name = (char)('a' + (char)k);
        const char above = (char)(name + 1);
        list[k] = (Made){name, name, above, above, NO_LIMIT, 6u};
    }
    const Made leaf = {'L', 'L', 'a', 'a', NOT_A_CA, 6u};
    list_of(list, PROTOCORE_X509_PATH_MAX + 1u);
    const char last = (char)('a' + PROTOCORE_X509_PATH_MAX);
    const Made in_reach = {last, last, last, last, NO_LIMIT, 6u};
    const Made too_far = {(char)(last + 1), (char)(last + 1), 'R', 'R', NO_LIMIT, 6u};
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, path_of(&leaf, &in_reach));
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_X509_OK, path_of(&leaf, &too_far));

    // Many certificates have the right name and a wrong key. The search ends before it comes to the good one.
    Made many[PROTOCORE_X509_PATH_CHECKS + 1u];
    for (embed_word k = 0u; k < PROTOCORE_X509_PATH_CHECKS; k++)
    {
        many[k] = (Made){'A', 'Q', 'R', 'R', NO_LIMIT, 6u};
    }
    many[PROTOCORE_X509_PATH_CHECKS] = A_OF_R;
    const Made leaf_of_a = {'L', 'L', 'A', 'A', NOT_A_CA, 6u};
    list_of(many, PROTOCORE_X509_PATH_CHECKS + 1u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_PATH_CHECKS, path_of(&leaf_of_a, &ROOT));
    list_of(many + 2u, PROTOCORE_X509_PATH_CHECKS - 1u);
    TEST_ASSERT_EQUAL(PROTOCORE_X509_OK, path_of(&leaf_of_a, &ROOT));
}

// Two certificates that signed each other are no way to the anchor, and the search does not go round.
void test_a_ring_of_certificates_ends(void)
{
    const Made ring[] = {B_OF_A, {'A', 'A', 'B', 'B', NO_LIMIT, 6u}};
    list_of(ring, 2u);
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_X509_OK, path_of(&LEAF_OF_B, &ROOT));
}

void test_a_path_needs_both_of_its_ends(void)
{
    X509VerifyV.path_args = (X509PathArgs){.anchor = &g_ca};
    X509Verify.path(protocore_x509_verify_span());
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ARGS, X509VerifyV.status);
    X509VerifyV.path_args = (X509PathArgs){.cert = &g_leaf};
    X509Verify.path(protocore_x509_verify_span());
    TEST_ASSERT_EQUAL(PROTOCORE_X509_ERR_ARGS, X509VerifyV.status);
}
