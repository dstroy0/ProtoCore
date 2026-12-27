// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file test_ssh_rsa.c
 * @brief The RSA host key of SSH: the load from NVS, the "ssh-rsa" blob, and the signature of the host.
 *
 * The key is the RSA-2048 key of test/vectors/openssl_rsa_2048_sign.json. OpenSSL encodes it as PKCS#1 (RFC 8017
 * appendix A.1.2). It also encodes it as PKCS#8 (RFC 5208 sec 5). The tool ssh-keygen gives its "ssh-rsa" blob
 * (RFC 4253 sec 6.6), and openssl gives its signatures (RFC 8332). The script tools/crypto/gen_ssh_rsa_vectors.py
 * writes them into ssh_rsa_data.inc. Thus each expected byte comes from a tool other than the code under test.
 */

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h"
#include "ports/nvs.h"

#include <unity.h>

#include "ssh_rsa_data.inc"

static const embed_u8 TEST_MESSAGE[] = {'T', 'e', 's', 't'};

// Each case starts with no key in NVS. The load then finds no key, and so the module holds no key.
void setUp(void)
{
    (void)protocore_nvs_clear(PROTOCORE_SSH_HOST_KEY_NS);
    SshRsa.load_pubkey(protocore_ssh_rsa_span());
}

void tearDown(void)
{
}

// Puts @p der into NVS as the host key, and loads it. Gives the outcome of the load.
static int load_key(const embed_u8 *der, embed_word len)
{
    TEST_ASSERT_TRUE(protocore_nvs_put_blob(PROTOCORE_SSH_HOST_KEY_NS, PROTOCORE_SSH_HOST_KEY_ITEM, der, len));
    SshRsa.load_pubkey(protocore_ssh_rsa_span());
    return SshRsaV.n;
}

// Signs TEST_MESSAGE with the host key under @p hash into @p sig. Gives the outcome of the signature.
static int sign_test_message(embed_word hash, embed_u8 *sig)
{
    SshRsaV.sign_args.msg = TEST_MESSAGE;
    SshRsaV.sign_args.msg_len = EMBED_SIZEOF(TEST_MESSAGE);
    SshRsaV.sign_args.hash = hash;
    SshRsaV.sign_args.sig = sig;
    SshRsa.sign(protocore_ssh_rsa_span());
    return SshRsaV.n;
}

// Encodes the public key into @p out of @p cap bytes. Gives the outcome, and writes the length to @p out_len.
static int encode_blob(embed_u8 *out, embed_word cap, embed_word *out_len)
{
    SshRsaV.encode_pubkey_args.out = out;
    SshRsaV.encode_pubkey_args.out_len = out_len;
    SshRsaV.encode_pubkey_args.out_cap = cap;
    SshRsa.encode_pubkey(protocore_ssh_rsa_span());
    return SshRsaV.n;
}

// With no key in NVS, the load, the blob and the signature each refuse. The server then offers no RSA host key.
void test_no_key_in_nvs_refuses_each_call(void)
{
    embed_u8 blob[SSH_RSA_PUBKEY_BLOB_MAX];
    embed_word blob_len = 0;
    embed_u8 sig[PROTOCORE_RSA_KEY_BYTES];
    SshRsa.load_pubkey(protocore_ssh_rsa_span());
    TEST_ASSERT_EQUAL_INT(-1, SshRsaV.n);
    TEST_ASSERT_FALSE(ssh_host_pubkey.loaded);
    TEST_ASSERT_EQUAL_INT(-1, encode_blob(blob, EMBED_SIZEOF(blob), &blob_len));
    TEST_ASSERT_EQUAL_INT(-1, sign_test_message(IDEMIP_SHA256_LEN, sig));
}

// RFC 5208 sec 5: a PKCS#8 PrivateKeyInfo holds the RSAPrivateKey in its privateKey OCTET STRING. The load reads the
// modulus and the public exponent out of it.
void test_a_pkcs8_key_gives_the_modulus_and_the_exponent(void)
{
    static const embed_u8 exponent[4] = {0x00, 0x01, 0x00, 0x01};
    TEST_ASSERT_EQUAL_INT(0, load_key(SSH_RSA_PKCS8_DER, EMBED_SIZEOF(SSH_RSA_PKCS8_DER)));
    TEST_ASSERT_TRUE(ssh_host_pubkey.loaded);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SSH_RSA_MODULUS, ssh_host_pubkey.n, PROTOCORE_RSA_KEY_BYTES);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(exponent, ssh_host_pubkey.e_bytes, EMBED_SIZEOF(exponent));
}

// RFC 8017 appendix A.1.2: a bare PKCS#1 RSAPrivateKey gives the same key.
void test_a_pkcs1_key_gives_the_same_key(void)
{
    TEST_ASSERT_EQUAL_INT(0, load_key(SSH_RSA_PKCS1_DER, EMBED_SIZEOF(SSH_RSA_PKCS1_DER)));
    TEST_ASSERT_TRUE(ssh_host_pubkey.loaded);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SSH_RSA_MODULUS, ssh_host_pubkey.n, PROTOCORE_RSA_KEY_BYTES);
}

// RFC 4253 sec 6.6: string "ssh-rsa", mpint e, mpint n. The top bit of n is 1, and so its mpint has a 0x00 octet
// first (RFC 4251 sec 5). The blob is equal to the blob that ssh-keygen gives for the same key.
void test_the_public_key_blob_is_the_blob_of_ssh_keygen(void)
{
    embed_u8 blob[SSH_RSA_PUBKEY_BLOB_MAX];
    embed_word blob_len = 0;
    TEST_ASSERT_EQUAL_INT(0, load_key(SSH_RSA_PKCS8_DER, EMBED_SIZEOF(SSH_RSA_PKCS8_DER)));
    TEST_ASSERT_EQUAL_INT(0, encode_blob(blob, EMBED_SIZEOF(blob), &blob_len));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(SSH_RSA_BLOB), blob_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SSH_RSA_BLOB, blob, EMBED_SIZEOF(SSH_RSA_BLOB));
}

// A buffer that is smaller than the largest blob gets no blob.
void test_the_blob_refuses_a_short_buffer(void)
{
    embed_u8 blob[SSH_RSA_PUBKEY_BLOB_MAX];
    embed_word blob_len = 0;
    TEST_ASSERT_EQUAL_INT(0, load_key(SSH_RSA_PKCS8_DER, EMBED_SIZEOF(SSH_RSA_PKCS8_DER)));
    TEST_ASSERT_EQUAL_INT(-1, encode_blob(blob, SSH_RSA_PUBKEY_BLOB_MAX - 1u, &blob_len));
}

// RFC 8332 sec 3: rsa-sha2-256 is RSASSA-PKCS1-v1_5 with SHA-256. The signature is deterministic, and so it is the
// signature of openssl, octet for octet.
void test_rsa_sha2_256_signs_as_openssl_does(void)
{
    embed_u8 sig[PROTOCORE_RSA_KEY_BYTES];
    TEST_ASSERT_EQUAL_INT(0, load_key(SSH_RSA_PKCS8_DER, EMBED_SIZEOF(SSH_RSA_PKCS8_DER)));
    TEST_ASSERT_EQUAL_INT(0, sign_test_message(IDEMIP_SHA256_LEN, sig));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SSH_RSA_SIG_SHA256_TEST, sig, EMBED_SIZEOF(sig));
}

// RFC 8332 sec 3: rsa-sha2-512 is the same scheme with SHA-512.
void test_rsa_sha2_512_signs_as_openssl_does(void)
{
    embed_u8 sig[PROTOCORE_RSA_KEY_BYTES];
    TEST_ASSERT_EQUAL_INT(0, load_key(SSH_RSA_PKCS1_DER, EMBED_SIZEOF(SSH_RSA_PKCS1_DER)));
    TEST_ASSERT_EQUAL_INT(0, sign_test_message(IDEMIP_SHA512_LEN, sig));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SSH_RSA_SIG_SHA512_TEST, sig, EMBED_SIZEOF(sig));
}

// The signature loads the key from NVS when no load ran before it.
void test_the_signature_loads_the_key_when_no_load_ran(void)
{
    embed_u8 sig[PROTOCORE_RSA_KEY_BYTES];
    TEST_ASSERT_TRUE(protocore_nvs_put_blob(PROTOCORE_SSH_HOST_KEY_NS, PROTOCORE_SSH_HOST_KEY_ITEM, SSH_RSA_PKCS8_DER,
                                            EMBED_SIZEOF(SSH_RSA_PKCS8_DER)));
    TEST_ASSERT_FALSE(ssh_host_pubkey.loaded);
    TEST_ASSERT_EQUAL_INT(0, sign_test_message(IDEMIP_SHA256_LEN, sig));
    TEST_ASSERT_TRUE(ssh_host_pubkey.loaded);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SSH_RSA_SIG_SHA256_TEST, sig, EMBED_SIZEOF(sig));
}

// A key that a load refuses leaves no key. Thus a refused key after a good key takes the good key away.
static void assert_refused(const embed_u8 *der, embed_word len, const char *what)
{
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, load_key(SSH_RSA_PKCS8_DER, EMBED_SIZEOF(SSH_RSA_PKCS8_DER)), what);
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, load_key(der, len), what);
    TEST_ASSERT_FALSE_MESSAGE(ssh_host_pubkey.loaded, what);
}

// X.690 sec 8.1.3: the length octets. The walk refuses each header that does not fit the key.
void test_a_malformed_length_refuses_the_key(void)
{
    static const embed_u8 one_octet[] = {0x30};
    static const embed_u8 no_length_octets[] = {0x30, 0x80, 0x02, 0x01, 0x00};
    static const embed_u8 five_length_octets[] = {0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x05};
    static const embed_u8 length_octets_past_the_end[] = {0x30, 0x82, 0x01};
    static const embed_u8 value_past_the_end[] = {0x30, 0x10, 0x02, 0x01, 0x00};
    assert_refused(one_octet, EMBED_SIZEOF(one_octet), "a header of one octet");
    assert_refused(no_length_octets, EMBED_SIZEOF(no_length_octets), "the long form with no length octets");
    assert_refused(five_length_octets, EMBED_SIZEOF(five_length_octets), "the long form with five length octets");
    assert_refused(length_octets_past_the_end, EMBED_SIZEOF(length_octets_past_the_end), "length octets past the end");
    assert_refused(value_past_the_end, EMBED_SIZEOF(value_past_the_end), "a value past the end");
}

// RFC 5208 sec 5: version, privateKeyAlgorithm, privateKey. The walk refuses each part that is not there.
void test_a_short_private_key_info_refuses_the_key(void)
{
    static const embed_u8 no_version[] = {0x30, 0x00};
    static const embed_u8 algorithm_past_the_end[] = {0x30, 0x04, 0x02, 0x01, 0x00, 0x30};
    static const embed_u8 no_private_key[] = {0x30, 0x05, 0x02, 0x01, 0x00, 0x30, 0x00};
    static const embed_u8 private_key_too_short[] = {0x30, 0x09, 0x02, 0x01, 0x00, 0x30, 0x00, 0x04, 0x02, 0x30, 0x05};
    static const embed_u8 no_inner_version[] = {0x30, 0x09, 0x02, 0x01, 0x00, 0x30, 0x00, 0x04, 0x02, 0x30, 0x00};
    assert_refused(no_version, EMBED_SIZEOF(no_version), "no version");
    assert_refused(algorithm_past_the_end, EMBED_SIZEOF(algorithm_past_the_end), "an algorithm past the end");
    assert_refused(no_private_key, EMBED_SIZEOF(no_private_key), "no privateKey");
    assert_refused(private_key_too_short, EMBED_SIZEOF(private_key_too_short),
                   "an RSAPrivateKey past its OCTET STRING");
    assert_refused(no_inner_version, EMBED_SIZEOF(no_inner_version), "an RSAPrivateKey with no version");
}

// A PKCS#1 key with no modulus, and a modulus of 257 significant octets, are not RSA-2048 keys.
void test_a_modulus_that_is_absent_or_too_wide_refuses_the_key(void)
{
    static const embed_u8 no_modulus[] = {0x30, 0x03, 0x02, 0x01, 0x00};
    static embed_u8 too_wide[4 + 3 + 4 + 257];
    static const embed_u8 head[] = {0x30, 0x82, 0x01, 0x08, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = too_wide, .src = head, .bytes = EMBED_SIZEOF(head));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = too_wide + EMBED_SIZEOF(head), .bytes = 257u, .val = 0xFFu);
    assert_refused(no_modulus, EMBED_SIZEOF(no_modulus), "no modulus");
    assert_refused(too_wide, EMBED_SIZEOF(too_wide), "a modulus of 257 octets");
}

// A modulus with zero octets first is the same number. The load drops the zeros, and the key is the same key.
void test_zero_octets_before_the_modulus_give_the_same_modulus(void)
{
    static embed_u8 padded[EMBED_SIZEOF(SSH_RSA_PKCS1_DER) + 2u];
    // The PKCS#1 key starts 30 82 04 a2, version 02 01 00, then the modulus 02 82 01 01 00 <256 octets>.
    // Two more zero octets before the modulus make its length 0x0103, and the outer length 0x04a4.
    static const embed_u8 head[] = {0x30, 0x82, 0x04, 0xa4, 0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x03, 0x00, 0x00};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = padded, .src = head, .bytes = EMBED_SIZEOF(head));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = padded + EMBED_SIZEOF(head), .src = SSH_RSA_PKCS1_DER + 11u,
               .bytes = EMBED_SIZEOF(SSH_RSA_PKCS1_DER) - 11u);
    TEST_ASSERT_EQUAL_INT(0, load_key(padded, EMBED_SIZEOF(padded)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SSH_RSA_MODULUS, ssh_host_pubkey.n, PROTOCORE_RSA_KEY_BYTES);
}
