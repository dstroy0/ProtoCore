// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of SHA-1, SHA-224, SHA-512, SHA-512/224 and SHA-512/256 against the vectors of FIPS 180 and RFC 6234 sec
// 8.5.
//
// RFC 6234 tabulates four messages for each hash. TEST1 is "abc", and TEST2 is the two-block message of each hash.
// TEST3 is one million 'a', and TEST4 is "01234567" repeated 80 times. The empty message gives the digest of the pad
// alone. Each expected value comes from the published table or the NIST example values. No value comes from this
// library.
//
// The suite runs in two envs. One selects the software rounds, and one selects the accelerator arm, which the host SHA
// HAL answers. Thus both arms meet the same numbers.

#include "crypto/hash/sha1/sha1.h"
#include "crypto/hash/sha256/sha256.h"
#include "crypto/hash/sha512/sha512.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static uint8_t g_sha1_work[PROTOCORE_SHA1_BORROW] __attribute__((aligned(8)));
static uint8_t g_sha512_work[PROTOCORE_SHA512_BORROW] __attribute__((aligned(8)));

// One million 'a' for TEST3. The first test that needs it fills it.
static uint8_t g_million[1000000];

static const uint8_t *million(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_million, .val = 'a', .bytes = sizeof(g_million));
    return g_million;
}

#define TEST1 "abc"
#define SHA1_TEST2_MSG "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
#define SHA512_TEST2_MSG                                                                                               \
    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"                                                         \
    "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
// RFC 6234 TEST4a and TEST4b together: eight copies of "01234567", 64 bytes.
#define TEST4_PART                                                                                                     \
    "01234567"                                                                                                         \
    "01234567"                                                                                                         \
    "01234567"                                                                                                         \
    "01234567"                                                                                                         \
    "01234567"                                                                                                         \
    "01234567"                                                                                                         \
    "01234567"                                                                                                         \
    "01234567"
_Static_assert(sizeof(TEST4_PART) - 1u == 64u, "TEST4_PART is the 64 bytes of RFC 6234 TEST4a and TEST4b");

// TEST4 is TEST4_PART ten times: 640 bytes.
static uint8_t g_test4[640];

static const uint8_t *test4(void)
{
    for (size_t part = 0u; part < 10u; part++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_test4 + part * 64u, .src = TEST4_PART, .bytes = 64u);
    }
    return g_test4;
}

static const uint8_t SHA1_EMPTY[20] = {
    0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55,
    0xbf, 0xef, 0x95, 0x60, 0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
};
static const uint8_t SHA1_TEST1[20] = {
    0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
    0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
};
static const uint8_t SHA1_TEST2[20] = {
    0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae,
    0x4a, 0xa1, 0xf9, 0x51, 0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1,
};
static const uint8_t SHA1_TEST3[20] = {
    0x34, 0xaa, 0x97, 0x3c, 0xd4, 0xc4, 0xda, 0xa4, 0xf6, 0x1e,
    0xeb, 0x2b, 0xdb, 0xad, 0x27, 0x31, 0x65, 0x34, 0x01, 0x6f,
};
static const uint8_t SHA1_TEST4[20] = {
    0xde, 0xa3, 0x56, 0xa2, 0xcd, 0xdd, 0x90, 0xc7, 0xa7, 0xec,
    0xed, 0xc5, 0xeb, 0xb5, 0x63, 0x93, 0x4f, 0x46, 0x04, 0x52,
};
static const uint8_t SHA512_EMPTY[64] = {
    0xcf, 0x83, 0xe1, 0x35, 0x7e, 0xef, 0xb8, 0xbd, 0xf1, 0x54, 0x28, 0x50, 0xd6, 0x6d, 0x80, 0x07,
    0xd6, 0x20, 0xe4, 0x05, 0x0b, 0x57, 0x15, 0xdc, 0x83, 0xf4, 0xa9, 0x21, 0xd3, 0x6c, 0xe9, 0xce,
    0x47, 0xd0, 0xd1, 0x3c, 0x5d, 0x85, 0xf2, 0xb0, 0xff, 0x83, 0x18, 0xd2, 0x87, 0x7e, 0xec, 0x2f,
    0x63, 0xb9, 0x31, 0xbd, 0x47, 0x41, 0x7a, 0x81, 0xa5, 0x38, 0x32, 0x7a, 0xf9, 0x27, 0xda, 0x3e,
};
static const uint8_t SHA512_TEST1[64] = {
    0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
    0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
    0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
    0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
};
static const uint8_t SHA512_TEST2[64] = {
    0x8e, 0x95, 0x9b, 0x75, 0xda, 0xe3, 0x13, 0xda, 0x8c, 0xf4, 0xf7, 0x28, 0x14, 0xfc, 0x14, 0x3f,
    0x8f, 0x77, 0x79, 0xc6, 0xeb, 0x9f, 0x7f, 0xa1, 0x72, 0x99, 0xae, 0xad, 0xb6, 0x88, 0x90, 0x18,
    0x50, 0x1d, 0x28, 0x9e, 0x49, 0x00, 0xf7, 0xe4, 0x33, 0x1b, 0x99, 0xde, 0xc4, 0xb5, 0x43, 0x3a,
    0xc7, 0xd3, 0x29, 0xee, 0xb6, 0xdd, 0x26, 0x54, 0x5e, 0x96, 0xe5, 0x5b, 0x87, 0x4b, 0xe9, 0x09,
};
static const uint8_t SHA512_TEST3[64] = {
    0xe7, 0x18, 0x48, 0x3d, 0x0c, 0xe7, 0x69, 0x64, 0x4e, 0x2e, 0x42, 0xc7, 0xbc, 0x15, 0xb4, 0x63,
    0x8e, 0x1f, 0x98, 0xb1, 0x3b, 0x20, 0x44, 0x28, 0x56, 0x32, 0xa8, 0x03, 0xaf, 0xa9, 0x73, 0xeb,
    0xde, 0x0f, 0xf2, 0x44, 0x87, 0x7e, 0xa6, 0x0a, 0x4c, 0xb0, 0x43, 0x2c, 0xe5, 0x77, 0xc3, 0x1b,
    0xeb, 0x00, 0x9c, 0x5c, 0x2c, 0x49, 0xaa, 0x2e, 0x4e, 0xad, 0xb2, 0x17, 0xad, 0x8c, 0xc0, 0x9b,
};
static const uint8_t SHA512_TEST4[64] = {
    0x89, 0xd0, 0x5b, 0xa6, 0x32, 0xc6, 0x99, 0xc3, 0x12, 0x31, 0xde, 0xd4, 0xff, 0xc1, 0x27, 0xd5,
    0xa8, 0x94, 0xda, 0xd4, 0x12, 0xc0, 0xe0, 0x24, 0xdb, 0x87, 0x2d, 0x1a, 0xbd, 0x2b, 0xa8, 0x14,
    0x1a, 0x0f, 0x85, 0x07, 0x2a, 0x9b, 0xe1, 0xe2, 0xaa, 0x04, 0xcf, 0x33, 0xc7, 0x65, 0xcb, 0x51,
    0x08, 0x13, 0xa3, 0x9c, 0xd5, 0xa8, 0x4c, 0x4a, 0xca, 0xa6, 0x4d, 0x3f, 0x3f, 0xb7, 0xba, 0xe9,
};
static const uint8_t SHA224_EMPTY[28] = {
    0xd1, 0x4a, 0x02, 0x8c, 0x2a, 0x3a, 0x2b, 0xc9, 0x47, 0x61, 0x02, 0xbb, 0x28, 0x82,
    0x34, 0xc4, 0x15, 0xa2, 0xb0, 0x1f, 0x82, 0x8e, 0xa6, 0x2a, 0xc5, 0xb3, 0xe4, 0x2f,
};
static const uint8_t SHA224_TEST1[28] = {
    0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22, 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2,
    0x55, 0xb3, 0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7, 0xe3, 0x6c, 0x9d, 0xa7,
};
static const uint8_t SHA224_TEST2[28] = {
    0x75, 0x38, 0x8b, 0x16, 0x51, 0x27, 0x76, 0xcc, 0x5d, 0xba, 0x5d, 0xa1, 0xfd, 0x89,
    0x01, 0x50, 0xb0, 0xc6, 0x45, 0x5c, 0xb4, 0xf5, 0x8b, 0x19, 0x52, 0x52, 0x25, 0x25,
};
static const uint8_t SHA224_TEST3[28] = {
    0x20, 0x79, 0x46, 0x55, 0x98, 0x0c, 0x91, 0xd8, 0xbb, 0xb4, 0xc1, 0xea, 0x97, 0x61,
    0x8a, 0x4b, 0xf0, 0x3f, 0x42, 0x58, 0x19, 0x48, 0xb2, 0xee, 0x4e, 0xe7, 0xad, 0x67,
};
static const uint8_t SHA224_TEST4[28] = {
    0x56, 0x7f, 0x69, 0xf1, 0x68, 0xcd, 0x78, 0x44, 0xe6, 0x52, 0x59, 0xce, 0x65, 0x8f,
    0xe7, 0xaa, 0xdf, 0xa2, 0x52, 0x16, 0xe6, 0x8e, 0xca, 0x0e, 0xb7, 0xab, 0x82, 0x62,
};
static const uint8_t SHA512_224_EMPTY[28] = {
    0x6e, 0xd0, 0xdd, 0x02, 0x80, 0x6f, 0xa8, 0x9e, 0x25, 0xde, 0x06, 0x0c, 0x19, 0xd3,
    0xac, 0x86, 0xca, 0xbb, 0x87, 0xd6, 0xa0, 0xdd, 0xd0, 0x5c, 0x33, 0x3b, 0x84, 0xf4,
};
static const uint8_t SHA512_224_TEST1[28] = {
    0x46, 0x34, 0x27, 0x0f, 0x70, 0x7b, 0x6a, 0x54, 0xda, 0xae, 0x75, 0x30, 0x46, 0x08,
    0x42, 0xe2, 0x0e, 0x37, 0xed, 0x26, 0x5c, 0xee, 0xe9, 0xa4, 0x3e, 0x89, 0x24, 0xaa,
};
static const uint8_t SHA512_224_TEST2[28] = {
    0x23, 0xfe, 0xc5, 0xbb, 0x94, 0xd6, 0x0b, 0x23, 0x30, 0x81, 0x92, 0x64, 0x0b, 0x0c,
    0x45, 0x33, 0x35, 0xd6, 0x64, 0x73, 0x4f, 0xe4, 0x0e, 0x72, 0x68, 0x67, 0x4a, 0xf9,
};
static const uint8_t SHA512_224_TEST3[28] = {
    0x37, 0xab, 0x33, 0x1d, 0x76, 0xf0, 0xd3, 0x6d, 0xe4, 0x22, 0xbd, 0x0e, 0xde, 0xb2,
    0x2a, 0x28, 0xac, 0xcd, 0x48, 0x7b, 0x7a, 0x84, 0x53, 0xae, 0x96, 0x5d, 0xd2, 0x87,
};
static const uint8_t SHA512_224_TEST4[28] = {
    0x40, 0x63, 0x38, 0xc1, 0x63, 0xad, 0x81, 0xf5, 0x0d, 0x6b, 0x4c, 0x9b, 0xb4, 0x52,
    0x40, 0xc5, 0xd7, 0x06, 0xb4, 0x98, 0x86, 0x34, 0x04, 0xba, 0xb6, 0xb8, 0x49, 0x38,
};
static const uint8_t SHA512_256_EMPTY[32] = {
    0xc6, 0x72, 0xb8, 0xd1, 0xef, 0x56, 0xed, 0x28, 0xab, 0x87, 0xc3, 0x62, 0x2c, 0x51, 0x14, 0x06,
    0x9b, 0xdd, 0x3a, 0xd7, 0xb8, 0xf9, 0x73, 0x74, 0x98, 0xd0, 0xc0, 0x1e, 0xce, 0xf0, 0x96, 0x7a,
};
static const uint8_t SHA512_256_TEST1[32] = {
    0x53, 0x04, 0x8e, 0x26, 0x81, 0x94, 0x1e, 0xf9, 0x9b, 0x2e, 0x29, 0xb7, 0x6b, 0x4c, 0x7d, 0xab,
    0xe4, 0xc2, 0xd0, 0xc6, 0x34, 0xfc, 0x6d, 0x46, 0xe0, 0xe2, 0xf1, 0x31, 0x07, 0xe7, 0xaf, 0x23,
};
static const uint8_t SHA512_256_TEST2[32] = {
    0x39, 0x28, 0xe1, 0x84, 0xfb, 0x86, 0x90, 0xf8, 0x40, 0xda, 0x39, 0x88, 0x12, 0x1d, 0x31, 0xbe,
    0x65, 0xcb, 0x9d, 0x3e, 0xf8, 0x3e, 0xe6, 0x14, 0x6f, 0xea, 0xc8, 0x61, 0xe1, 0x9b, 0x56, 0x3a,
};
static const uint8_t SHA512_256_TEST3[32] = {
    0x9a, 0x59, 0xa0, 0x52, 0x93, 0x01, 0x87, 0xa9, 0x70, 0x38, 0xca, 0xe6, 0x92, 0xf3, 0x07, 0x08,
    0xaa, 0x64, 0x91, 0x92, 0x3e, 0xf5, 0x19, 0x43, 0x94, 0xdc, 0x68, 0xd5, 0x6c, 0x74, 0xfb, 0x21,
};
static const uint8_t SHA512_256_TEST4[32] = {
    0xcf, 0x78, 0xe4, 0xba, 0x93, 0x5b, 0x4d, 0x9e, 0xb9, 0x10, 0x52, 0xae, 0xdd, 0xf8, 0xe2, 0xd6,
    0x06, 0xc5, 0x90, 0xf7, 0x08, 0x57, 0x36, 0x93, 0xea, 0x94, 0xbe, 0x82, 0x6a, 0x66, 0x6e, 0xe4,
};

// ---------------------------------------------------------------------------
// SHA-1 (FIPS 180-4 sec 6.1, RFC 6234 sec 8.5)
// ---------------------------------------------------------------------------

static void sha1_check(const uint8_t *msg, size_t len, const uint8_t *want)
{
    uint8_t digest[PROTOCORE_SHA1_DIGEST_LEN];
    TEST_ASSERT_TRUE(Sha1.hash(g_sha1_work, msg, len, digest));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, digest, sizeof(digest));
}

void test_sha1_empty_message(void)
{
    static const uint8_t none[1] = {0};
    sha1_check(none, 0u, SHA1_EMPTY);
}

void test_sha1_rfc6234_test1(void)
{
    sha1_check((const uint8_t *)TEST1, sizeof(TEST1) - 1u, SHA1_TEST1);
}

// 56 bytes: the length field does not fit after the pad, and the digest takes a second block.
void test_sha1_rfc6234_test2(void)
{
    sha1_check((const uint8_t *)SHA1_TEST2_MSG, sizeof(SHA1_TEST2_MSG) - 1u, SHA1_TEST2);
}

void test_sha1_rfc6234_test3_one_million_a(void)
{
    sha1_check(million(), sizeof(g_million), SHA1_TEST3);
}

void test_sha1_rfc6234_test4(void)
{
    sha1_check(test4(), sizeof(g_test4), SHA1_TEST4);
}

// ---------------------------------------------------------------------------
// SHA-512 (FIPS 180-4 sec 6.4, RFC 6234 sec 8.5)
// ---------------------------------------------------------------------------

static void sha512_check(const uint8_t *msg, size_t len, const uint8_t *want)
{
    uint8_t digest[64];
    TEST_ASSERT_TRUE(Sha512.hash(g_sha512_work, msg, len, digest));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, digest, sizeof(digest));
}

void test_sha512_empty_message(void)
{
    static const uint8_t none[1] = {0};
    sha512_check(none, 0u, SHA512_EMPTY);
}

void test_sha512_rfc6234_test1(void)
{
    sha512_check((const uint8_t *)TEST1, sizeof(TEST1) - 1u, SHA512_TEST1);
}

// 112 bytes: the length field of 16 bytes does not fit after the pad, and the digest takes a second block.
void test_sha512_rfc6234_test2(void)
{
    sha512_check((const uint8_t *)SHA512_TEST2_MSG, sizeof(SHA512_TEST2_MSG) - 1u, SHA512_TEST2);
}

void test_sha512_rfc6234_test3_one_million_a(void)
{
    sha512_check(million(), sizeof(g_million), SHA512_TEST3);
}

void test_sha512_rfc6234_test4(void)
{
    sha512_check(test4(), sizeof(g_test4), SHA512_TEST4);
}

// RFC 6234 feeds TEST3 and TEST4 as a repeat count of a short part. The stream does the same: one million 'a' in parts
// of 1000 bytes, and TEST4 in ten parts of 64 bytes. A part of 1000 bytes ends inside a block of 128 bytes, and a part
// of 64 bytes ends at the middle or the end of a block.
void test_sha512_rfc6234_streaming_parts(void)
{
    uint8_t digest[64];
    const uint8_t *const as = million();
    TEST_ASSERT_TRUE(Sha512.init(g_sha512_work));
    for (size_t part = 0u; part < 1000u; part++)
    {
        TEST_ASSERT_TRUE(Sha512.update(g_sha512_work, as, 1000u));
    }
    TEST_ASSERT_TRUE(Sha512.final(g_sha512_work, digest));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA512_TEST3, digest, sizeof(digest));

    TEST_ASSERT_TRUE(Sha512.init(g_sha512_work));
    for (size_t part = 0u; part < 10u; part++)
    {
        TEST_ASSERT_TRUE(Sha512.update(g_sha512_work, (const uint8_t *)TEST4_PART, 64u));
    }
    TEST_ASSERT_TRUE(Sha512.final(g_sha512_work, digest));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA512_TEST4, digest, sizeof(digest));
}

// ---------------------------------------------------------------------------
// SHA-224, SHA-512/224 and SHA-512/256 (FIPS 180-4 sec 6.3 and 6.7)
// ---------------------------------------------------------------------------

// One hash at one width: its one-shot entry, its stream entries and its borrow.
typedef struct
{
    embed_bool (*hash)(uint8_t *, const uint8_t *, size_t, uint8_t *);
    embed_bool (*init)(uint8_t *);
    embed_bool (*update)(uint8_t *, const uint8_t *, size_t);
    embed_bool (*final)(uint8_t *, uint8_t *);
    uint8_t *work;
    size_t digest_len;
} VariantHash;

// The five messages of RFC 6234 sec 8.5 against the five expected digests of one hash. TEST2 is the two-block message
// at the block width of the hash.
static void variant_check(const VariantHash *variant, const char *test2, size_t test2_len, const uint8_t *const want[5])
{
    static const uint8_t none[1] = {0};
    const uint8_t *const messages[5] = {none, (const uint8_t *)TEST1, (const uint8_t *)test2, million(), test4()};
    const size_t lengths[5] = {0u, sizeof(TEST1) - 1u, test2_len, sizeof(g_million), sizeof(g_test4)};
    for (size_t row = 0u; row < 5u; row++)
    {
        uint8_t digest[32];
        TEST_ASSERT_TRUE(variant->hash(variant->work, messages[row], lengths[row], digest));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want[row], digest, variant->digest_len, "one-shot row");
    }
}

// TEST3 as one thousand parts of 1000 bytes through the stream entries. The final leaves the running hash alone. Thus
// a second final gives the same digest.
static void variant_stream_check(const VariantHash *variant, const uint8_t *want)
{
    uint8_t digest[32];
    const uint8_t *const as = million();
    TEST_ASSERT_TRUE(variant->init(variant->work));
    for (size_t part = 0u; part < 1000u; part++)
    {
        TEST_ASSERT_TRUE(variant->update(variant->work, as + part * 1000u, 1000u));
    }
    TEST_ASSERT_TRUE(variant->final(variant->work, digest));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, digest, variant->digest_len);
    TEST_ASSERT_TRUE(variant->final(variant->work, digest));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, digest, variant->digest_len);
}

static uint8_t g_sha256_work[PROTOCORE_SHA256_BORROW] __attribute__((aligned(8)));

static const VariantHash SHA224 = {Sha256.sha224_hash,  Sha256.sha224_init, Sha256.update,
                                   Sha256.sha224_final, g_sha256_work,      PROTOCORE_SHA224_DIGEST_LEN};
static const VariantHash SHA512_224 = {Sha512.sha512_224_hash, Sha512.sha512_224_init,
                                       Sha512.update,          Sha512.sha512_224_final,
                                       g_sha512_work,          PROTOCORE_SHA512_224_DIGEST_LEN};
static const VariantHash SHA512_256 = {Sha512.sha512_256_hash, Sha512.sha512_256_init,
                                       Sha512.update,          Sha512.sha512_256_final,
                                       g_sha512_work,          PROTOCORE_SHA512_256_DIGEST_LEN};

void test_sha224_fips180_vectors(void)
{
    const uint8_t *const want[5] = {SHA224_EMPTY, SHA224_TEST1, SHA224_TEST2, SHA224_TEST3, SHA224_TEST4};
    variant_check(&SHA224, SHA1_TEST2_MSG, sizeof(SHA1_TEST2_MSG) - 1u, want);
}

void test_sha224_streaming_parts(void)
{
    variant_stream_check(&SHA224, SHA224_TEST3);
}

void test_sha512_224_fips180_vectors(void)
{
    const uint8_t *const want[5] = {SHA512_224_EMPTY, SHA512_224_TEST1, SHA512_224_TEST2, SHA512_224_TEST3,
                                    SHA512_224_TEST4};
    variant_check(&SHA512_224, SHA512_TEST2_MSG, sizeof(SHA512_TEST2_MSG) - 1u, want);
}

void test_sha512_224_streaming_parts(void)
{
    variant_stream_check(&SHA512_224, SHA512_224_TEST3);
}

void test_sha512_256_fips180_vectors(void)
{
    const uint8_t *const want[5] = {SHA512_256_EMPTY, SHA512_256_TEST1, SHA512_256_TEST2, SHA512_256_TEST3,
                                    SHA512_256_TEST4};
    variant_check(&SHA512_256, SHA512_TEST2_MSG, sizeof(SHA512_TEST2_MSG) - 1u, want);
}

void test_sha512_256_streaming_parts(void)
{
    variant_stream_check(&SHA512_256, SHA512_256_TEST3);
}

// The seeds differ, and a variant that used the SHA-256 or SHA-512 seed would give the leftmost bytes of that digest.
// SHA-512/256 of "abc" is not the first 32 bytes of SHA-512 of "abc", and SHA-224 is not the first 28 of SHA-256.
void test_variant_digests_are_not_truncations(void)
{
    uint8_t full[64];
    TEST_ASSERT_TRUE(Sha512.hash(g_sha512_work, (const uint8_t *)TEST1, 3u, full));
    TEST_ASSERT_NOT_EQUAL(0, EMBED_CALL(memor.cmp, MemoriaCfg, .src = full, .other = SHA512_256_TEST1, .bytes = 32u));
    TEST_ASSERT_TRUE(Sha256.hash(g_sha256_work, (const uint8_t *)TEST1, 3u, full));
    TEST_ASSERT_NOT_EQUAL(0, EMBED_CALL(memor.cmp, MemoriaCfg, .src = full, .other = SHA224_TEST1, .bytes = 28u));
}
