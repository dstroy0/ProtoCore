// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of the XMSS and XMSS^MT verifier (crypto/pqc/xmss.h) against the vectors in xmss_kat.h.
//
// The KAT files give XMSS signatures with SHA2 and SHAKE256 at 256 bits and SHA2 at 192 bits, each with the result
// that the file expects. The RFC 8391 reference gives one valid signature for two XMSS sets and four XMSS^MT sets,
// down to 12 layers. The other tests change one field of a valid signature, and the verifier must refuse each change.

#include "crypto/pqc/xmss/xmss.h"
#include "endian/endian.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

#include "xmss_kat.h"

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 g_work[PROTOCORE_XMSS_BORROW] __attribute__((aligned(8)));

// A copy of one signature or key that a test can change. The largest vector signature is 16,160 octets.
static embed_u8 g_sig[16384];
static embed_u8 g_pub[128];

#define CASES(table_) (EMBED_SIZEOF(table_) / EMBED_SIZEOF((table_)[0]))

static embed_bool verify(const XmssKatCase *kat, const embed_u8 *pub, embed_word pub_len, const embed_u8 *msg,
                         embed_word msg_len, const embed_u8 *sig, embed_word sig_len)
{
    return kat->multi ? Xmss.xmssmt_verify(g_work, pub, pub_len, msg, msg_len, sig, sig_len)
                      : Xmss.xmss_verify(g_work, pub, pub_len, msg, msg_len, sig, sig_len);
}

static embed_bool verify_case(const XmssKatCase *kat)
{
    return verify(kat, kat->pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len);
}

static void copy_case(const XmssKatCase *kat)
{
    TEST_ASSERT_TRUE(kat->sig_len <= EMBED_SIZEOF(g_sig));
    TEST_ASSERT_TRUE(kat->pub_len <= EMBED_SIZEOF(g_pub));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_sig, .src = kat->sig, .bytes = kat->sig_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_pub, .src = kat->pub, .bytes = kat->pub_len);
}

// Each KAT case against the result that its file expects: valid, or one nibble changed in the message or signature.
void test_kat_sigver_cases(void)
{
    for (embed_word row = 0u; row < CASES(KAT_XMSS_CASES); row++)
    {
        const XmssKatCase *const kat = &KAT_XMSS_CASES[row];
        TEST_ASSERT_EQUAL_MESSAGE(kat->valid, verify_case(kat), kat->name);
    }
}

// Each signature of the reference verifies, XMSS and XMSS^MT, SHA2 and SHAKE256, 192 and 256 bits.
void test_reference_signatures_verify(void)
{
    for (embed_word row = 0u; row < CASES(REF_XMSS_CASES); row++)
    {
        const XmssKatCase *const kat = &REF_XMSS_CASES[row];
        TEST_ASSERT_TRUE_MESSAGE(verify_case(kat), kat->name);
    }
}

// The XMSS entry refuses an XMSS^MT key, and the XMSS^MT entry refuses an XMSS key. OID 1 is a set of each.
void test_each_entry_refuses_the_other_scheme(void)
{
    for (embed_word row = 0u; row < CASES(REF_XMSS_CASES); row++)
    {
        const XmssKatCase *const kat = &REF_XMSS_CASES[row];
        const embed_bool other =
            kat->multi
                ? Xmss.xmss_verify(g_work, kat->pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len)
                : Xmss.xmssmt_verify(g_work, kat->pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len);
        TEST_ASSERT_FALSE_MESSAGE(other, kat->name);
    }
}

// The index length of a case: 4 octets for XMSS, and ceil(h/8) for XMSS^MT. The total height h is 20, 40 or 60 by the
// position of the OID in its group of 8 (RFC 8391 Table 3).
static embed_word index_len(const XmssKatCase *kat)
{
    if (!kat->multi)
    {
        return 4u;
    }
    const embed_u32 oid =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = kat->pub, .width = MMGR_ENDIAN_32);
    const embed_u32 row = (oid <= 8u) ? oid - 1u : (oid - 0x21u) % 8u;
    return (row < 2u) ? 3u : (row < 5u) ? 5u : 8u;
}

// The test changes one bit of each reference signature at five offsets. These are the last octet of the index, r, the
// first WOTS+ value, the first path value of the bottom layer and the last octet. Each change must fail.
void test_a_changed_signature_bit_fails(void)
{
    for (embed_word row = 0u; row < CASES(REF_XMSS_CASES); row++)
    {
        const XmssKatCase *const kat = &REF_XMSS_CASES[row];
        const embed_word n = (kat->pub_len - 4u) / 2u;
        const embed_word idx_len = index_len(kat);
        const embed_word wots = (2u * n + 3u) * n;
        const embed_word offsets[] = {idx_len - 1u, idx_len, idx_len + n, idx_len + n + wots, kat->sig_len - 1u};
        for (embed_word at = 0u; at < EMBED_SIZEOF(offsets) / EMBED_SIZEOF(offsets[0]); at++)
        {
            copy_case(kat);
            g_sig[offsets[at]] ^= 0x01u;
            TEST_ASSERT_FALSE_MESSAGE(verify(kat, kat->pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, kat->sig_len),
                                      kat->name);
        }
    }
}

// A changed message, a changed root and a changed SEED each fail.
void test_a_changed_message_or_key_fails(void)
{
    for (embed_word row = 0u; row < CASES(REF_XMSS_CASES); row++)
    {
        const XmssKatCase *const kat = &REF_XMSS_CASES[row];
        embed_u8 msg[64];
        TEST_ASSERT_TRUE(kat->msg_len <= EMBED_SIZEOF(msg));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg, .src = kat->msg, .bytes = kat->msg_len);
        msg[0] ^= 0x80u;
        TEST_ASSERT_FALSE_MESSAGE(verify(kat, kat->pub, kat->pub_len, msg, kat->msg_len, kat->sig, kat->sig_len),
                                  kat->name);
        TEST_ASSERT_FALSE_MESSAGE(
            verify(kat, kat->pub, kat->pub_len, kat->msg, kat->msg_len - 1u, kat->sig, kat->sig_len), kat->name);

        copy_case(kat);
        g_pub[4] ^= 0x01u;
        TEST_ASSERT_FALSE_MESSAGE(verify(kat, g_pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len),
                                  kat->name);
        copy_case(kat);
        g_pub[kat->pub_len - 1u] ^= 0x01u;
        TEST_ASSERT_FALSE_MESSAGE(verify(kat, g_pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len),
                                  kat->name);
    }
}

// A signature one octet short or long, and a key one octet short or long, each fail before any hash.
void test_a_wrong_length_fails(void)
{
    for (embed_word row = 0u; row < CASES(REF_XMSS_CASES); row++)
    {
        const XmssKatCase *const kat = &REF_XMSS_CASES[row];
        copy_case(kat);
        TEST_ASSERT_FALSE_MESSAGE(verify(kat, g_pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, kat->sig_len - 1u),
                                  kat->name);
        g_sig[kat->sig_len] = 0u;
        TEST_ASSERT_FALSE_MESSAGE(verify(kat, g_pub, kat->pub_len, kat->msg, kat->msg_len, g_sig, kat->sig_len + 1u),
                                  kat->name);
        TEST_ASSERT_FALSE_MESSAGE(verify(kat, g_pub, kat->pub_len - 1u, kat->msg, kat->msg_len, g_sig, kat->sig_len),
                                  kat->name);
        g_pub[kat->pub_len] = 0u;
        TEST_ASSERT_FALSE_MESSAGE(verify(kat, g_pub, kat->pub_len + 1u, kat->msg, kat->msg_len, g_sig, kat->sig_len),
                                  kat->name);
        TEST_ASSERT_FALSE_MESSAGE(verify(kat, g_pub, 3u, kat->msg, kat->msg_len, g_sig, kat->sig_len), kat->name);
    }
}

// An OID that SP 800-208 does not approve fails: 0, the SHA2_512 and SHAKE128 sets of RFC 8391, and past the last.
void test_an_unapproved_oid_fails(void)
{
    static const embed_u32 XMSS_OIDS[] = {0u, 4u, 7u, 10u, 12u, 22u, 0xFFFFFFFFu};
    static const embed_u32 XMSSMT_OIDS[] = {0u, 9u, 0x11u, 0x19u, 0x20u, 0x39u, 0xFFFFFFFFu};
    const XmssKatCase *const xmss = &REF_XMSS_CASES[1];
    const XmssKatCase *const xmssmt = &REF_XMSS_CASES[2];
    for (embed_word at = 0u; at < EMBED_SIZEOF(XMSS_OIDS) / EMBED_SIZEOF(XMSS_OIDS[0]); at++)
    {
        copy_case(xmss);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_pub, .val = XMSS_OIDS[at], .width = MMGR_ENDIAN_32);
        TEST_ASSERT_FALSE(verify(xmss, g_pub, xmss->pub_len, xmss->msg, xmss->msg_len, xmss->sig, xmss->sig_len));
    }
    for (embed_word at = 0u; at < EMBED_SIZEOF(XMSSMT_OIDS) / EMBED_SIZEOF(XMSSMT_OIDS[0]); at++)
    {
        copy_case(xmssmt);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_pub, .val = XMSSMT_OIDS[at], .width = MMGR_ENDIAN_32);
        TEST_ASSERT_FALSE(
            verify(xmssmt, g_pub, xmssmt->pub_len, xmssmt->msg, xmssmt->msg_len, xmssmt->sig, xmssmt->sig_len));
    }
}

// The index names a leaf of the tree or hypertree. An XMSS index of 2^10 and an XMSS^MT index of 2^20 are out of
// range for a height of 10 and 20.
void test_an_index_past_the_tree_fails(void)
{
    const XmssKatCase *const xmss = &REF_XMSS_CASES[1];
    copy_case(xmss);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_sig, .val = 1024u, .width = MMGR_ENDIAN_32);
    TEST_ASSERT_FALSE(verify(xmss, xmss->pub, xmss->pub_len, xmss->msg, xmss->msg_len, g_sig, xmss->sig_len));

    // XMSS^MT SHA2_20/2_256 has an index of 3 octets.
    const XmssKatCase *const xmssmt = &REF_XMSS_CASES[2];
    copy_case(xmssmt);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_sig, .val = 0xFF, .bytes = 3u);
    TEST_ASSERT_FALSE(
        verify(xmssmt, xmssmt->pub, xmssmt->pub_len, xmssmt->msg, xmssmt->msg_len, g_sig, xmssmt->sig_len));
}

// This build states PROTOCORE_HAS_VENDOR_XMSS_SIGN 0. Thus no module holds a key, and each sign entry refuses.
void test_sign_refuses_without_a_module(void)
{
    const XmssKatCase *const kat = &REF_XMSS_CASES[1];
    embed_word len = 1u;
    embed_bool multi = EMBED_TRUE;
    TEST_ASSERT_FALSE(Xmss.public_key(0u, g_pub, EMBED_SIZEOF(g_pub), &len, &multi));
    TEST_ASSERT_EQUAL_size_t(0u, len);
    len = 1u;
    TEST_ASSERT_FALSE(Xmss.sign(g_work, 0u, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &len));
    TEST_ASSERT_EQUAL_size_t(0u, len);
    TEST_ASSERT_TRUE(Xmss.remaining(0u) == 0u);
}

// The entries refuse a EMBED_NULL pointer. They refuse a EMBED_NULL message only where its length is not zero.
void test_missing_pointers_fail(void)
{
    const XmssKatCase *const kat = &REF_XMSS_CASES[1];
    TEST_ASSERT_FALSE(
        Xmss.xmss_verify(EMBED_NULL, kat->pub, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len));
    TEST_ASSERT_FALSE(verify(kat, EMBED_NULL, kat->pub_len, kat->msg, kat->msg_len, kat->sig, kat->sig_len));
    TEST_ASSERT_FALSE(verify(kat, kat->pub, kat->pub_len, EMBED_NULL, kat->msg_len, kat->sig, kat->sig_len));
    TEST_ASSERT_FALSE(verify(kat, kat->pub, kat->pub_len, kat->msg, kat->msg_len, EMBED_NULL, kat->sig_len));
    TEST_ASSERT_FALSE(Xmss.xmssmt_verify(g_work, EMBED_NULL, 0u, kat->msg, kat->msg_len, kat->sig, kat->sig_len));
}
