// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of four block modes and one KDF against the numbers that NIST and the IETF publish.
//
// - AES-256-CTR: NIST SP 800-38A Appendix F.5.5 and F.5.6.
// - AES-128-CMAC: RFC 4493 sec 4, the same four examples as NIST SP 800-38B Appendix D.1.
// - AES-CCM: NIST SP 800-38C, from the CAVP CCM vectors with a 16-byte tag.
// - The counter-mode KDF: NIST SP 800-108 sec 5.1, from the CAVP KBKDF vectors with the HMAC-SHA256 PRF.
//
// Each expected value comes from the published vector. No value comes from this library.

#include "crypto/aead/aesccm/aesccm.h"
#include "crypto/cipher/aes256ctr/aes256ctr.h"
#include "crypto/kdf/kdf/kdf.h"
#include "crypto/mac/aes_cmac/aes_cmac.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// The borrow of each module. The tests hold them here, and each call takes its own.
static uint8_t g_ctr_work[PROTOCORE_AES256CTR_BORROW] __attribute__((aligned(8)));
static uint8_t g_cmac_work[PROTOCORE_AES_CMAC_BORROW] __attribute__((aligned(8)));
static uint8_t g_ccm_work[PROTOCORE_AESCCM_BORROW] __attribute__((aligned(8)));
static uint8_t g_kdf_work[PROTOCORE_KDF_BORROW] __attribute__((aligned(8)));

// ---------------------------------------------------------------------------
// NIST SP 800-38A Appendix F.5.5 and F.5.6: CTR-AES256
// ---------------------------------------------------------------------------

static const uint8_t CTR_KEY[32] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
                                    0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
                                    0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};
static const uint8_t CTR_IV[16] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
                                   0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff};
// The four plaintext blocks of SP 800-38A Appendix F. The CMAC examples of RFC 4493 use the same 64 bytes.
static const uint8_t SP800_38A_PT[64] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73,
                                         0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7,
                                         0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4,
                                         0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45,
                                         0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10};
static const uint8_t CTR_CT[64] = {0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb,
                                   0xf3, 0xd2, 0x28, 0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84,
                                   0xe9, 0x90, 0xca, 0xca, 0xf5, 0xc5, 0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9,
                                   0x4c, 0xe8, 0x70, 0x17, 0xba, 0x2d, 0x84, 0x98, 0x8d, 0xdf, 0xc9, 0xc5, 0x8d,
                                   0xb6, 0x7a, 0xad, 0xa6, 0x13, 0xc2, 0xdd, 0x08, 0x45, 0x79, 0x41, 0xa6};
// The counter after four blocks: the IV plus 4, with the carry out of the last byte (RFC 4344 sec 4).
static const uint8_t CTR_END[16] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
                                    0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xff, 0x03};

// Runs one CTR call over @p len bytes, and gives its result.
static embed_bool ctr_run(uint8_t *counter, const uint8_t *in, uint8_t *out, size_t len)
{
    Aes256CtrV.crypt_args.key = CTR_KEY;
    Aes256CtrV.crypt_args.counter = counter;
    Aes256CtrV.crypt_args.in = in;
    Aes256CtrV.crypt_args.out = out;
    Aes256CtrV.crypt_args.len = len;
    Aes256Ctr.crypt(g_ctr_work);
    return Aes256CtrV.ok;
}

// F.5.5: the four blocks encrypt to the published ciphertext, and the counter steps once for each block.
void test_sp800_38a_f55_ctr_aes256_encrypt(void)
{
    uint8_t counter[16];
    uint8_t out[64];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = counter, .src = CTR_IV, .bytes = sizeof(counter));
    TEST_ASSERT_TRUE(ctr_run(counter, SP800_38A_PT, out, sizeof(out)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CTR_CT, out, sizeof(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CTR_END, counter, sizeof(counter));
}

// F.5.6: the same call takes the ciphertext back to the plaintext, in place.
void test_sp800_38a_f56_ctr_aes256_decrypt_in_place(void)
{
    uint8_t counter[16];
    uint8_t buf[64];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = counter, .src = CTR_IV, .bytes = sizeof(counter));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = CTR_CT, .bytes = sizeof(buf));
    TEST_ASSERT_TRUE(ctr_run(counter, buf, buf, sizeof(buf)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SP800_38A_PT, buf, sizeof(buf));
}

// The counter carries the stream across calls. Thus two calls of two blocks give the ciphertext of one call.
void test_sp800_38a_ctr_two_calls_continue_the_stream(void)
{
    uint8_t counter[16];
    uint8_t out[64];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = counter, .src = CTR_IV, .bytes = sizeof(counter));
    TEST_ASSERT_TRUE(ctr_run(counter, SP800_38A_PT, out, 32u));
    TEST_ASSERT_TRUE(ctr_run(counter, SP800_38A_PT + 32, out + 32, 32u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CTR_CT, out, sizeof(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CTR_END, counter, sizeof(counter));
}

// The peek decrypts the first four bytes of the first block, and does not move the counter.
void test_sp800_38a_ctr_length_peek_keeps_the_counter(void)
{
    uint8_t counter[16];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = counter, .src = CTR_IV, .bytes = sizeof(counter));
    Aes256CtrV.get_length_args.key = CTR_KEY;
    Aes256CtrV.get_length_args.counter = counter;
    Aes256CtrV.get_length_args.enc4 = CTR_CT;
    Aes256Ctr.get_length(g_ctr_work);
    TEST_ASSERT_TRUE(Aes256CtrV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x6bc1bee2u, Aes256CtrV.length);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CTR_IV, counter, sizeof(counter));
}

// ---------------------------------------------------------------------------
// RFC 4493 sec 4 (NIST SP 800-38B Appendix D.1): AES-128-CMAC
// ---------------------------------------------------------------------------

static const uint8_t CMAC_KEY[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                     0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
static const uint8_t CMAC_EMPTY[16] = {0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                                       0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46};
static const uint8_t CMAC_16[16] = {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
                                    0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c};
static const uint8_t CMAC_40[16] = {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
                                    0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27};
static const uint8_t CMAC_64[16] = {0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92,
                                    0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe};

// Example 1: the empty message. The last block is all pad, and takes the subkey K2.
void test_rfc4493_example1_empty_message(void)
{
    uint8_t mac[PROTOCORE_AES_CMAC_LEN];
    TEST_ASSERT_TRUE(AesCmac.mac(g_cmac_work, CMAC_KEY, NULL, 0u, mac));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CMAC_EMPTY, mac, sizeof(mac));
}

// Example 2: one whole block. The last block takes the subkey K1.
void test_rfc4493_example2_one_block(void)
{
    uint8_t mac[PROTOCORE_AES_CMAC_LEN];
    TEST_ASSERT_TRUE(AesCmac.mac(g_cmac_work, CMAC_KEY, SP800_38A_PT, 16u, mac));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CMAC_16, mac, sizeof(mac));
}

// Example 3: 40 bytes. The last block is partial, and takes the pad and the subkey K2.
void test_rfc4493_example3_partial_last_block(void)
{
    uint8_t mac[PROTOCORE_AES_CMAC_LEN];
    TEST_ASSERT_TRUE(AesCmac.mac(g_cmac_work, CMAC_KEY, SP800_38A_PT, 40u, mac));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CMAC_40, mac, sizeof(mac));
}

// Example 4: four whole blocks. The chain runs over each block, and the last block takes K1.
void test_rfc4493_example4_four_blocks(void)
{
    uint8_t mac[PROTOCORE_AES_CMAC_LEN];
    TEST_ASSERT_TRUE(AesCmac.mac(g_cmac_work, CMAC_KEY, SP800_38A_PT, 64u, mac));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CMAC_64, mac, sizeof(mac));
}

// ---------------------------------------------------------------------------
// NIST SP 800-38C: AES-CCM, CAVP vectors with a 16-byte tag
// ---------------------------------------------------------------------------

// The CAVP DVPT vector for AES-128 with a 7-byte nonce, no associated data and no payload. The tag is the whole output.
static const uint8_t CCM1_KEY[16] = {0x4b, 0xb3, 0xc4, 0xa4, 0xf8, 0x93, 0xad, 0x8c,
                                     0x9b, 0xdc, 0x83, 0x3c, 0x32, 0x5d, 0x62, 0xb3};
static const uint8_t CCM1_NONCE[7] = {0x5a, 0x8a, 0xa4, 0x85, 0xc3, 0x16, 0xe9};
static const uint8_t CCM1_TAG[16] = {0x75, 0xd5, 0x82, 0xdb, 0x43, 0xce, 0x9b, 0x13,
                                     0xab, 0x4b, 0x6f, 0x7f, 0x14, 0x34, 0x13, 0x30};
// The next vector of the same set. CAVP marks its tag as not valid for this nonce. Thus a correct open refuses it.
static const uint8_t CCM1_BAD_NONCE[7] = {0x37, 0x96, 0xcf, 0x51, 0xb8, 0x72, 0x66};
static const uint8_t CCM1_BAD_TAG[16] = {0x3a, 0x65, 0xe0, 0x3a, 0xf3, 0x7b, 0x81, 0xd0,
                                         0x5a, 0xcc, 0x7e, 0xc1, 0xbc, 0x39, 0xde, 0xb0};

// The CAVP VADT vector for AES-128 with a 13-byte nonce, no associated data and 24 bytes of payload.
static const uint8_t CCM2_KEY[16] = {0xd2, 0x4a, 0x3d, 0x3d, 0xde, 0x8c, 0x84, 0x83,
                                     0x02, 0x80, 0xcb, 0x87, 0xab, 0xad, 0x0b, 0xb3};
static const uint8_t CCM2_NONCE[13] = {0xf1, 0x10, 0x00, 0x35, 0xbb, 0x24, 0xa8, 0xd2, 0x60, 0x04, 0xe0, 0xe2, 0x4b};
static const uint8_t CCM2_PT[24] = {0x7c, 0x86, 0x13, 0x5e, 0xd9, 0xc2, 0xa5, 0x15, 0xaa, 0xae, 0x0e, 0x9a,
                                    0x20, 0x81, 0x33, 0x89, 0x72, 0x69, 0x22, 0x0f, 0x30, 0x87, 0x00, 0x06};
static const uint8_t CCM2_CT[24] = {0x1f, 0xae, 0xb0, 0xee, 0x2c, 0xa2, 0xcd, 0x52, 0xf0, 0xaa, 0x39, 0x66,
                                    0x57, 0x83, 0x44, 0xf2, 0x4e, 0x69, 0xb7, 0x42, 0xc4, 0xab, 0x37, 0xab};
static const uint8_t CCM2_TAG[16] = {0x11, 0x23, 0x30, 0x12, 0x19, 0xc7, 0x05, 0x99,
                                     0xb7, 0xc3, 0x73, 0xad, 0x4b, 0x3a, 0xd6, 0x7b};

// The next CAVP VADT vector: one byte of associated data, which the CBC-MAC takes after its 2-byte length.
static const uint8_t CCM3_KEY[16] = {0x08, 0xb0, 0xda, 0x25, 0x5d, 0x20, 0x83, 0x80,
                                     0x8a, 0x1b, 0x4d, 0x36, 0x70, 0x90, 0xba, 0xcc};
static const uint8_t CCM3_NONCE[13] = {0x77, 0x78, 0x28, 0xb1, 0x36, 0x79, 0xa9, 0xe2, 0xca, 0x89, 0x56, 0x82, 0x33};
static const uint8_t CCM3_AAD[1] = {0xdd};
static const uint8_t CCM3_PT[24] = {0x1b, 0x15, 0x6d, 0x7e, 0x2b, 0xf7, 0xc9, 0xa2, 0x5a, 0xd9, 0x1c, 0xff,
                                    0x7b, 0x0b, 0x02, 0x16, 0x1c, 0xb7, 0x8f, 0xf9, 0x16, 0x22, 0x86, 0xb0};
static const uint8_t CCM3_CT[24] = {0xe8, 0xb8, 0x0a, 0xf4, 0x96, 0x0d, 0x54, 0x17, 0xc1, 0x57, 0x26, 0x40,
                                    0x6e, 0x34, 0x5c, 0x5c, 0x46, 0x83, 0x11, 0x92, 0xb0, 0x34, 0x32, 0xee};
static const uint8_t CCM3_TAG[16] = {0xd1, 0x6b, 0x62, 0x82, 0x28, 0x3e, 0x16, 0x60,
                                     0x23, 0x31, 0xbc, 0xca, 0x9d, 0x51, 0xce, 0x76};

// A CAVP vector for AES-256 with a 7-byte nonce and 24 bytes of payload.
static const uint8_t CCM4_KEY[32] = {0xf7, 0x07, 0x9d, 0xfa, 0x3b, 0x5c, 0x7b, 0x05, 0x63, 0x47, 0xd7,
                                     0xe4, 0x37, 0xbc, 0xde, 0xd6, 0x83, 0xab, 0xd6, 0xe2, 0xc9, 0xe0,
                                     0x69, 0xd3, 0x33, 0x28, 0x40, 0x82, 0xcb, 0xb5, 0xd4, 0x53};
static const uint8_t CCM4_NONCE[7] = {0xa5, 0x44, 0x21, 0x8d, 0xad, 0xd3, 0xc1};
static const uint8_t CCM4_PT[24] = {0xd3, 0xd5, 0x42, 0x4e, 0x20, 0xfb, 0xec, 0x43, 0xae, 0x49, 0x53, 0x53,
                                    0xed, 0x83, 0x02, 0x71, 0x51, 0x5a, 0xb1, 0x04, 0xf8, 0x86, 0x0c, 0x98};
static const uint8_t CCM4_CT[24] = {0xbc, 0x51, 0xc3, 0x92, 0x5a, 0x96, 0x0e, 0x77, 0x32, 0x53, 0x3e, 0x4e,
                                    0xf3, 0xa4, 0xf6, 0x9e, 0xe6, 0x82, 0x6d, 0xe9, 0x52, 0xbc, 0xb0, 0xfd};
static const uint8_t CCM4_TAG[16] = {0x37, 0x4f, 0x3b, 0xb6, 0xdb, 0x83, 0x77, 0xeb,
                                     0xfc, 0x79, 0x67, 0x48, 0x58, 0xc4, 0xf3, 0x05};

// One CCM vector: the key, the nonce, the associated data, the payload, and what the seal must give.
typedef struct
{
    const uint8_t *key;
    size_t key_len;
    const uint8_t *nonce;
    size_t nonce_len;
    const uint8_t *aad;
    size_t aad_len;
    const uint8_t *pt;
    const uint8_t *ct;
    size_t len;
    const uint8_t *tag;
} CcmVector;

// Seals the payload and compares the ciphertext and the tag. Then opens the ciphertext and compares the payload.
static void ccm_check(const CcmVector *vector)
{
    uint8_t ct[24] = {0};
    uint8_t tag[PROTOCORE_AESCCM_TAG_LEN] = {0};
    uint8_t pt[24] = {0};
    TEST_ASSERT_TRUE(AesCcm.seal(g_ccm_work, vector->key, vector->key_len, vector->nonce, vector->nonce_len,
                                 vector->aad, vector->aad_len, vector->pt, vector->len, ct, tag));
    if (vector->len > 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(vector->ct, ct, vector->len);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(vector->tag, tag, sizeof(tag));
    TEST_ASSERT_TRUE(AesCcm.open(g_ccm_work, vector->key, vector->key_len, vector->nonce, vector->nonce_len,
                                 vector->aad, vector->aad_len, vector->ct, vector->len, vector->tag, pt));
    if (vector->len > 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(vector->pt, pt, vector->len);
    }
}

void test_sp800_38c_cavp_aes128_tag_only(void)
{
    static const uint8_t none[1] = {0};
    const CcmVector vector = {CCM1_KEY, 16u, CCM1_NONCE, 7u, NULL, 0u, none, none, 0u, CCM1_TAG};
    ccm_check(&vector);
}

void test_sp800_38c_cavp_aes128_13_byte_nonce(void)
{
    const CcmVector vector = {CCM2_KEY, 16u, CCM2_NONCE, 13u, NULL, 0u, CCM2_PT, CCM2_CT, 24u, CCM2_TAG};
    ccm_check(&vector);
}

void test_sp800_38c_cavp_aes128_associated_data(void)
{
    const CcmVector vector = {CCM3_KEY, 16u, CCM3_NONCE, 13u, CCM3_AAD, 1u, CCM3_PT, CCM3_CT, 24u, CCM3_TAG};
    ccm_check(&vector);
}

void test_sp800_38c_cavp_aes256(void)
{
    const CcmVector vector = {CCM4_KEY, 32u, CCM4_NONCE, 7u, NULL, 0u, CCM4_PT, CCM4_CT, 24u, CCM4_TAG};
    ccm_check(&vector);
}

// CAVP marks this tag as not valid for its nonce. The open must refuse it.
void test_sp800_38c_cavp_refuses_the_invalid_tag(void)
{
    static const uint8_t none[1] = {0};
    uint8_t out[1] = {0};
    TEST_ASSERT_FALSE(
        AesCcm.open(g_ccm_work, CCM1_KEY, 16u, CCM1_BAD_NONCE, 7u, NULL, 0u, none, 0u, CCM1_BAD_TAG, out));
}

// A change of one bit in the ciphertext, the associated data or the tag makes the open refuse the record. The open then
// gives back zeros, and no plaintext (SP 800-38C sec 6.2, step 10).
void test_sp800_38c_open_refuses_each_tampered_field(void)
{
    uint8_t ct[24];
    uint8_t tag[16];
    uint8_t aad[1];
    uint8_t out[24];
    static const uint8_t zero[24] = {0};
    for (size_t field = 0u; field < 3u; field++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ct, .src = CCM3_CT, .bytes = sizeof(ct));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tag, .src = CCM3_TAG, .bytes = sizeof(tag));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = aad, .src = CCM3_AAD, .bytes = sizeof(aad));
        uint8_t *const target = field == 0u ? &ct[23] : (field == 1u ? &tag[0] : &aad[0]);
        *target ^= 0x01u;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0xA5, .bytes = sizeof(out));
        TEST_ASSERT_FALSE(AesCcm.open(g_ccm_work, CCM3_KEY, 16u, CCM3_NONCE, 13u, aad, 1u, ct, 24u, tag, out));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(zero, out, sizeof(out));
    }
}

// The nonce of CCM is 7 to 13 bytes: the length field takes the other 15 - n bytes of the block (SP 800-38C A.1).
void test_sp800_38c_refuses_a_nonce_outside_7_to_13(void)
{
    uint8_t ct[24];
    uint8_t tag[16];
    TEST_ASSERT_FALSE(AesCcm.seal(g_ccm_work, CCM2_KEY, 16u, CCM2_NONCE, 6u, NULL, 0u, CCM2_PT, 24u, ct, tag));
    static const uint8_t long_nonce[14] = {0};
    TEST_ASSERT_FALSE(AesCcm.seal(g_ccm_work, CCM2_KEY, 16u, long_nonce, 14u, NULL, 0u, CCM2_PT, 24u, ct, tag));
}

// ---------------------------------------------------------------------------
// NIST SP 800-108 sec 5.1: KDF in counter mode, PRF HMAC-SHA256, 32-bit counter before the fixed input
// ---------------------------------------------------------------------------

static const uint8_t KDF0_KI[32] = {0xdd, 0x1d, 0x91, 0xb7, 0xd9, 0x0b, 0x2b, 0xd3, 0x13, 0x85, 0x33,
                                    0xce, 0x92, 0xb2, 0x72, 0xfb, 0xf8, 0xa3, 0x69, 0x31, 0x6a, 0xef,
                                    0xe2, 0x42, 0xe6, 0x59, 0xcc, 0x0a, 0xe2, 0x38, 0xaf, 0xe0};
static const uint8_t KDF0_FIXED[60] = {0x01, 0x32, 0x2b, 0x96, 0xb3, 0x0a, 0xcd, 0x19, 0x79, 0x79, 0x44, 0x4e,
                                       0x46, 0x8e, 0x1c, 0x5c, 0x68, 0x59, 0xbf, 0x1b, 0x1c, 0xf9, 0x51, 0xb7,
                                       0xe7, 0x25, 0x30, 0x3e, 0x23, 0x7e, 0x46, 0xb8, 0x64, 0xa1, 0x45, 0xfa,
                                       0xb2, 0x5e, 0x51, 0x7b, 0x08, 0xf8, 0x68, 0x3d, 0x03, 0x15, 0xbb, 0x29,
                                       0x11, 0xd8, 0x0a, 0x0e, 0x8a, 0xba, 0x17, 0xf3, 0xb4, 0x13, 0xfa, 0xac};
static const uint8_t KDF0_KO[16] = {0x10, 0x62, 0x13, 0x42, 0xbf, 0xb0, 0xfd, 0x40,
                                    0x04, 0x6c, 0x0e, 0x29, 0xf2, 0xcf, 0xdb, 0xf0};

static const uint8_t KDF1_KI[32] = {0x32, 0xc4, 0x00, 0x38, 0x72, 0xa1, 0x46, 0x19, 0x40, 0x23, 0xea,
                                    0xc1, 0xbd, 0xa7, 0x4d, 0xdf, 0x2b, 0x66, 0x97, 0x7d, 0xad, 0x8a,
                                    0x55, 0x4b, 0x97, 0x4c, 0xa2, 0xa6, 0x2f, 0x7e, 0x4f, 0x43};
static const uint8_t KDF1_FIXED[60] = {0x33, 0xd8, 0xcf, 0x6d, 0x0c, 0x75, 0x9f, 0xb6, 0x22, 0xd8, 0x67, 0xea,
                                       0x8c, 0xf1, 0x28, 0x5d, 0xe4, 0x02, 0x0a, 0xf8, 0x1c, 0xc2, 0x87, 0xad,
                                       0xdf, 0x38, 0xcc, 0x2d, 0xa4, 0x64, 0x3e, 0x6d, 0xb3, 0xb2, 0x15, 0xad,
                                       0x3e, 0x33, 0xbf, 0xc4, 0x78, 0x77, 0xc3, 0x62, 0x0e, 0x33, 0x68, 0x87,
                                       0xc3, 0xc9, 0xad, 0x4a, 0x1c, 0x6c, 0x04, 0x76, 0xb0, 0xf9, 0x0a, 0x33};
static const uint8_t KDF1_KO[16] = {0xf5, 0x93, 0xaf, 0x0e, 0x1a, 0x49, 0x2a, 0x7b,
                                    0x90, 0x4a, 0x26, 0x62, 0x89, 0x7f, 0xa1, 0xc1};

// L = 320 bits: two PRF blocks, and the second one cut to 8 bytes.
static const uint8_t KDF30_KI[32] = {0xc4, 0xbe, 0xdb, 0xdd, 0xb6, 0x64, 0x93, 0xe7, 0xc7, 0x25, 0x9a,
                                     0x3b, 0xbb, 0xc2, 0x5f, 0x8c, 0x7e, 0x0c, 0xa7, 0xfe, 0x28, 0x4d,
                                     0x92, 0xd4, 0x31, 0xd9, 0xcd, 0x99, 0xa0, 0xd2, 0x14, 0xac};
static const uint8_t KDF30_FIXED[60] = {0x1c, 0x69, 0xc5, 0x47, 0x66, 0x79, 0x1e, 0x31, 0x5c, 0x2c, 0xc5, 0xc4,
                                        0x7e, 0xcd, 0x3f, 0xfa, 0xb8, 0x7d, 0x0d, 0x27, 0x3d, 0xd9, 0x20, 0xe7,
                                        0x09, 0x55, 0x81, 0x4c, 0x22, 0x0e, 0xac, 0xac, 0xe6, 0xa5, 0x94, 0x65,
                                        0x42, 0xda, 0x3d, 0xfe, 0x24, 0xff, 0x62, 0x6b, 0x48, 0x97, 0x89, 0x8c,
                                        0xaf, 0xb7, 0xdb, 0x83, 0xbd, 0xff, 0x3c, 0x14, 0xfa, 0x46, 0xfd, 0x4b};
static const uint8_t KDF30_KO[40] = {0x1d, 0xa4, 0x76, 0x38, 0xd6, 0xc9, 0xc4, 0xd0, 0x4d, 0x74, 0xd4, 0x64, 0x0b, 0xbd,
                                     0x42, 0xab, 0x81, 0x4d, 0x9e, 0x8c, 0xc2, 0x2f, 0x43, 0x26, 0x69, 0x52, 0x39, 0xf9,
                                     0x6b, 0x06, 0x93, 0xf1, 0x2d, 0x0d, 0xd1, 0x15, 0x2c, 0xf4, 0x44, 0x30};

// CAVP COUNT 0 and COUNT 1: L = 128 bits, one PRF block cut to 16 bytes.
void test_sp800_108_cavp_one_block(void)
{
    uint8_t ko[16];
    TEST_ASSERT_TRUE(Kdf.ctr_hmac_sha256(g_kdf_work, KDF0_KI, 32u, KDF0_FIXED, 60u, ko, sizeof(ko)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(KDF0_KO, ko, sizeof(ko));
    TEST_ASSERT_TRUE(Kdf.ctr_hmac_sha256(g_kdf_work, KDF1_KI, 32u, KDF1_FIXED, 60u, ko, sizeof(ko)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(KDF1_KO, ko, sizeof(ko));
}

// CAVP COUNT 30: the counter goes to 2, and the output is the first block and 8 bytes of the second.
void test_sp800_108_cavp_two_blocks(void)
{
    uint8_t ko[40];
    TEST_ASSERT_TRUE(Kdf.ctr_hmac_sha256(g_kdf_work, KDF30_KI, 32u, KDF30_FIXED, 60u, ko, sizeof(ko)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(KDF30_KO, ko, sizeof(ko));
}

// A shorter output is a prefix of a longer one: each block depends only on its counter, and not on L.
void test_sp800_108_shorter_output_is_a_prefix(void)
{
    uint8_t ko[20];
    TEST_ASSERT_TRUE(Kdf.ctr_hmac_sha256(g_kdf_work, KDF30_KI, 32u, KDF30_FIXED, 60u, ko, sizeof(ko)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(KDF30_KO, ko, sizeof(ko));
}
