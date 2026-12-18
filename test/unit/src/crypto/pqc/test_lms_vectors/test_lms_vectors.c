// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of the LMS and HSS verifier (crypto/pqc/lms.h) against the published vectors in lms_kat.h.
//
// RFC 8554 Appendix F gives two HSS signatures of two levels with SHA-256. RFC 9858 Appendix A gives four HSS
// signatures with SHA-256/192, SHAKE256/192 and SHAKE256/256. The NIST ACVP sigVer set gives LMS signatures with
// SHA-256/192, and the result that NIST expects for each. The other tests change one field of a valid signature, and
// the verifier must refuse each change.

#include "crypto/pqc/lms/lms.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

#include "lms_kat.h"

void setUp(void)
{
}
void tearDown(void)
{
}

static uint8_t g_work[PROTOCORE_LMS_BORROW] __attribute__((aligned(8)));

// A copy of one signature or key that a test can change. The largest vector signature is 4,956 octets.
static uint8_t g_sig[8192];
static uint8_t g_pub[128];

#define CASES(table_) (sizeof(table_) / sizeof((table_)[0]))

static embed_bool hss(const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                      size_t sig_len)
{
    return Lms.hss_verify(g_work, pub, pub_len, msg, msg_len, sig, sig_len);
}

static void copy_case(const LmsKatCase *kat)
{
    TEST_ASSERT_TRUE(kat->sig_len <= sizeof(g_sig));
    TEST_ASSERT_TRUE(kat->pub_len <= sizeof(g_pub));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_sig, .src = kat->sig, .bytes = kat->sig_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_pub, .src = kat->pub, .bytes = kat->pub_len);
}

// RFC 8554 Test Case 1 and 2, and RFC 9858 A.1 to A.4, each a valid HSS signature.
void test_rfc_hss_test_cases_verify(void)
{
    for (size_t row = 0u; row < CASES(RFC_HSS_CASES); row++)
    {
        const LmsKatCase *const kat = &RFC_HSS_CASES[row];
        TEST_ASSERT_TRUE_MESSAGE(hss(kat->pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len),
                                 kat->name);
    }
}

// Each ACVP case against the result NIST expects: valid, or a changed header, message or signature.
void test_acvp_lms_sigver_cases(void)
{
    for (size_t row = 0u; row < CASES(ACVP_LMS_CASES); row++)
    {
        const LmsKatCase *const kat = &ACVP_LMS_CASES[row];
        const embed_bool got =
            Lms.lms_verify(g_work, kat->pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len);
        TEST_ASSERT_EQUAL_MESSAGE(kat->valid, got, kat->name);
    }
}

// An HSS key of one level is u32str(1) || an LMS key, and its signature is u32str(0) || an LMS signature. Thus the LMS
// entry verifies the inner signature of RFC 9858 A.1 under the inner key.
void test_lms_entry_verifies_the_one_level_hss_case(void)
{
    const LmsKatCase *const kat = &RFC_HSS_CASES[2];
    TEST_ASSERT_TRUE(Lms.lms_verify(g_work, kat->pub + 4u, kat->pub_len - 4u, kat->msg, kat->msg_len, kat->sig + 4u,
                                    kat->sig_len - 4u));
}

// The test changes one bit of each RFC signature at six offsets. These are q, the type, C, the first chain value, the
// last path value and the last octet. Each change must fail.
void test_a_changed_signature_bit_fails(void)
{
    for (size_t row = 0u; row < CASES(RFC_HSS_CASES); row++)
    {
        const LmsKatCase *const kat = &RFC_HSS_CASES[row];
        const size_t offsets[] = {7u, 11u, 12u, 12u + 32u, kat->sig_len - 30u, kat->sig_len - 1u};
        for (size_t at = 0u; at < sizeof(offsets) / sizeof(offsets[0]); at++)
        {
            copy_case(kat);
            g_sig[offsets[at]] ^= 0x01u;
            TEST_ASSERT_FALSE_MESSAGE(hss(kat->pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, kat->sig_len),
                                      kat->name);
        }
    }
}

// A changed message, a changed root and a changed identifier each fail.
void test_a_changed_message_or_key_fails(void)
{
    for (size_t row = 0u; row < CASES(RFC_HSS_CASES); row++)
    {
        const LmsKatCase *const kat = &RFC_HSS_CASES[row];
        uint8_t msg[256];
        TEST_ASSERT_TRUE(kat->msg_len <= sizeof(msg));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg, .src = kat->msg, .bytes = kat->msg_len);
        msg[kat->msg_len - 1u] ^= 0x80u;
        TEST_ASSERT_FALSE_MESSAGE(hss(kat->pub, kat->pub_len, msg, kat->msg_len, kat->sig, kat->sig_len), kat->name);
        TEST_ASSERT_FALSE_MESSAGE(hss(kat->pub, kat->pub_len, kat->msg, kat->msg_len - 1u, kat->sig, kat->sig_len),
                                  kat->name);

        copy_case(kat);
        g_pub[kat->pub_len - 1u] ^= 0x01u;
        TEST_ASSERT_FALSE_MESSAGE(hss(g_pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len), kat->name);
        copy_case(kat);
        g_pub[12u] ^= 0x01u;
        TEST_ASSERT_FALSE_MESSAGE(hss(g_pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len), kat->name);
    }
}

// A signature one octet short or long fails before any hash. A key one octet short and a level count that does not
// agree with Nspk also fail before any hash.
void test_a_wrong_length_or_level_count_fails(void)
{
    const LmsKatCase *const kat = &RFC_HSS_CASES[0];
    copy_case(kat);
    TEST_ASSERT_FALSE(hss(kat->pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, kat->sig_len - 1u));
    g_sig[kat->sig_len] = 0u;
    TEST_ASSERT_FALSE(hss(kat->pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, kat->sig_len + 1u));
    TEST_ASSERT_FALSE(hss(kat->pub, kat->pub_len - 1u, kat->msg, kat->msg_len, g_sig, kat->sig_len));

    static const uint32_t LEVELS[] = {0u, 1u, 3u, 9u};
    for (size_t at = 0u; at < sizeof(LEVELS) / sizeof(LEVELS[0]); at++)
    {
        copy_case(kat);
        g_pub[3] = (uint8_t)LEVELS[at];
        TEST_ASSERT_FALSE(hss(g_pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, kat->sig_len));
    }
    TEST_ASSERT_FALSE(hss(kat->pub, 3u, kat->msg, kat->msg_len, g_sig, kat->sig_len));
    TEST_ASSERT_FALSE(hss(kat->pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, 3u));
}

// The verifier refuses a type code with no row. It also refuses a key whose LMS and LM-OTS types use two hashes or two
// widths.
void test_unknown_or_mixed_type_codes_fail(void)
{
    const LmsKatCase *const kat = &RFC_HSS_CASES[2];
    // pub: u32str(L) || u32str(lms type) || u32str(ots type) || I || T[1].
    static const uint8_t LMS_TYPES[] = {0u, 4u, 25u, 0xFFu, 0x0Fu, 0x05u};
    for (size_t at = 0u; at < sizeof(LMS_TYPES); at++)
    {
        copy_case(kat);
        g_pub[7] = LMS_TYPES[at];
        TEST_ASSERT_FALSE(hss(g_pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len));
    }
    static const uint8_t OTS_TYPES[] = {0u, 17u, 0x0Cu, 0x04u};
    for (size_t at = 0u; at < sizeof(OTS_TYPES); at++)
    {
        copy_case(kat);
        g_pub[11] = OTS_TYPES[at];
        g_sig[11] = OTS_TYPES[at];
        TEST_ASSERT_FALSE(hss(g_pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, kat->sig_len));
    }
}

// q names a leaf of the tree, and the tree of height 5 has 32 leaves. q = 32 and q = 0xFFFFFFFF are out of range.
void test_a_leaf_index_past_the_tree_fails(void)
{
    const LmsKatCase *const kat = &RFC_HSS_CASES[2];
    copy_case(kat);
    g_sig[7] = 32u;
    TEST_ASSERT_FALSE(hss(kat->pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, kat->sig_len));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_sig + 4u, .val = 0xFF, .bytes = 4u);
    TEST_ASSERT_FALSE(hss(kat->pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, kat->sig_len));
}

// The entries refuse a NULL pointer. They refuse a NULL message only where its length is not zero.
void test_missing_pointers_fail(void)
{
    const LmsKatCase *const kat = &RFC_HSS_CASES[2];
    TEST_ASSERT_FALSE(Lms.hss_verify(NULL, kat->pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len));
    TEST_ASSERT_FALSE(hss(NULL, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len));
    TEST_ASSERT_FALSE(hss(kat->pub, kat->pub_len, NULL, kat->msg_len, kat->sig, kat->sig_len));
    TEST_ASSERT_FALSE(hss(kat->pub, kat->pub_len, kat->msg, kat->msg_len, NULL, kat->sig_len));
    TEST_ASSERT_FALSE(Lms.lms_verify(g_work, NULL, 0u, kat->msg, kat->msg_len, kat->sig, kat->sig_len));
}
