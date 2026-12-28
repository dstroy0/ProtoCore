// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of the sign seam of the XMSS module (crypto/pqc/xmss.h). The hardware module is the host model in
// test/core_setup/hal/host/host_xmss_signer.c.
//
// The model makes each key from the seed and the index of the reference vectors in xmss_kat.h. Thus each signature
// must equal the octets of the RFC 8391 reference implementation. The other tests check the state of the module. Each
// signature spends one index, and a key with no index left refuses. The sign entry wipes a signature that a fault
// changed.

#include "crypto/pqc/xmss/xmss.h"
#include "endian/endian.h"
#include "memoria_operor/memoria_operor.h"
#include "shared/octets/octets.h"
#include "test/core_setup/hal/host/host_xmss_signer.h"

#include <unity.h>

#include "../test_xmss_vectors/xmss_kat.h"

void setUp(void)
{
}
void tearDown(void)
{
    protocore_host_xmss_clear(0u);
    protocore_host_xmss_clear(1u);
}

static embed_u8 g_work[PROTOCORE_XMSS_BORROW] __attribute__((aligned(8)));
static embed_u8 g_sig[16384];
static embed_u8 g_pub[128];

#define CASES(table_) (EMBED_SIZEOF(table_) / EMBED_SIZEOF((table_)[0]))

// The reference seed is 0, 1, 2, ... of 3n octets. The reference index is 2^(h - 1) + 5.
static embed_u8 g_seed[96];

static embed_u32 case_oid(const XmssKatCase *kat)
{
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = kat->pub, .width = MMGR_ENDIAN_32);
}

// The total height h of a reference case, from its OID (RFC 8391 Tables 2 and 3).
static embed_u32 case_height(const XmssKatCase *kat)
{
    const embed_u32 oid = case_oid(kat);
    if (!kat->multi)
    {
        const embed_u32 row = (oid <= 3u) ? oid - 1u : (oid - 13u) % 3u;
        return (row == 0u) ? 10u : (row == 1u) ? 16u : 20u;
    }
    const embed_u32 row = (oid <= 8u) ? oid - 1u : (oid - 0x21u) % 8u;
    return (row < 2u) ? 20u : (row < 5u) ? 40u : 60u;
}

static void load_case(embed_u32 key, const XmssKatCase *kat, embed_u64 index)
{
    for (embed_u32 at = 0u; at < EMBED_SIZEOF(g_seed); at++)
    {
        g_seed[at] = (embed_u8)at;
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, protocore_host_xmss_load(key, case_oid(kat), kat->multi ? 1u : 0u, g_seed, index),
                                  kat->name);
}

static embed_u64 reference_index(const XmssKatCase *kat)
{
    return (1ull << (case_height(kat) - 1u)) + 5u;
}

// The XMSS^MT SHA2_20/4_192 case: a tree of height 5 in each layer. Thus a signature is cheap.
static const XmssKatCase *small_case(void)
{
    return &REF_XMSS_CASES[3];
}

// Each key gives the public key of the reference, and its signature equals the octets of the reference.
void test_signatures_equal_the_reference(void)
{
    for (embed_word row = 0u; row < CASES(REF_XMSS_CASES); row++)
    {
        const XmssKatCase *const kat = &REF_XMSS_CASES[row];
        load_case(0u, kat, reference_index(kat));

        embed_word pub_len = 0u;
        embed_bool multi = EMBED_FALSE;
        TEST_ASSERT_TRUE_MESSAGE(Xmss.public_key(0u, g_pub, EMBED_SIZEOF(g_pub), &pub_len, &multi), kat->name);
        TEST_ASSERT_EQUAL_MESSAGE(kat->multi, multi, kat->name);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(kat->pub_len, pub_len, kat->name);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(kat->pub, g_pub, kat->pub_len, kat->name);

        embed_word sig_len = 0u;
        TEST_ASSERT_TRUE_MESSAGE(Xmss.sign(g_work, 0u, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &sig_len),
                                 kat->name);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(kat->sig_len, sig_len, kat->name);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(kat->sig, g_sig, kat->sig_len, kat->name);
        TEST_ASSERT_TRUE_MESSAGE(protocore_host_xmss_index(0u) == reference_index(kat) + 1u, kat->name);
    }
}

// Two signatures spend two indexes. Each one verifies, and the second is not the first.
void test_each_signature_spends_one_index(void)
{
    const XmssKatCase *const kat = small_case();
    load_case(0u, kat, 0u);
    const embed_u64 before = Xmss.remaining(0u);
    TEST_ASSERT_TRUE(before == (1ull << 20));

    static embed_u8 first[16384];
    embed_word first_len = 0u;
    embed_word sig_len = 0u;
    TEST_ASSERT_TRUE(Xmss.sign(g_work, 0u, kat->msg, kat->msg_len, first, EMBED_SIZEOF(first), &first_len));
    TEST_ASSERT_TRUE(Xmss.sign(g_work, 0u, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &sig_len));
    TEST_ASSERT_TRUE(Xmss.remaining(0u) == before - 2u);
    TEST_ASSERT_EQUAL_size_t(first_len, sig_len);
    TEST_ASSERT_NOT_EQUAL(0, (protocore_octets_eq(first, g_sig, sig_len) ? 0 : 1));

    embed_word pub_len = 0u;
    embed_bool multi = EMBED_FALSE;
    TEST_ASSERT_TRUE(Xmss.public_key(0u, g_pub, EMBED_SIZEOF(g_pub), &pub_len, &multi));
    TEST_ASSERT_TRUE(Xmss.xmssmt_verify(g_work, g_pub, pub_len, kat->msg, kat->msg_len, first, first_len));
    TEST_ASSERT_TRUE(Xmss.xmssmt_verify(g_work, g_pub, pub_len, kat->msg, kat->msg_len, g_sig, sig_len));
    // The index of a signature is its first idx_len octets: 0, then 1.
    TEST_ASSERT_EQUAL_HEX8(0x00u, first[2]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, g_sig[2]);
}

// The last index signs once. Then the key refuses, and the index does not move.
void test_an_exhausted_key_refuses(void)
{
    const XmssKatCase *const kat = small_case();
    const embed_u64 last = (1ull << 20) - 1u;
    load_case(0u, kat, last);
    TEST_ASSERT_TRUE(Xmss.remaining(0u) == 1u);

    embed_word sig_len = 0u;
    TEST_ASSERT_TRUE(Xmss.sign(g_work, 0u, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &sig_len));
    TEST_ASSERT_TRUE(Xmss.remaining(0u) == 0u);
    TEST_ASSERT_FALSE(Xmss.sign(g_work, 0u, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &sig_len));
    TEST_ASSERT_EQUAL_size_t(0u, sig_len);
    TEST_ASSERT_TRUE(protocore_host_xmss_index(0u) == last + 1u);
}

// A fault changes one bit of the signature. The sign entry finds it, writes zeros over the signature and refuses. The
// module spends the index all the same.
void test_a_faulty_signature_is_wiped(void)
{
    const XmssKatCase *const kat = small_case();
    load_case(0u, kat, 7u);
    protocore_host_xmss_fault_next(0u);

    embed_word sig_len = 1u;
    TEST_ASSERT_FALSE(Xmss.sign(g_work, 0u, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &sig_len));
    TEST_ASSERT_EQUAL_size_t(0u, sig_len);
    TEST_ASSERT_EQUAL_size_t(kat->sig_len,
                             EMBED_CALL(memor.run, MemoriaCfg, .src = g_sig, .val = 0, .bytes = kat->sig_len));
    TEST_ASSERT_TRUE(protocore_host_xmss_index(0u) == 8u);

    // The next signature has no fault, and the call gives it out.
    TEST_ASSERT_TRUE(Xmss.sign(g_work, 0u, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &sig_len));
    TEST_ASSERT_EQUAL_size_t(kat->sig_len, sig_len);
}

// Each entry refuses a key that the module does not hold. A buffer one octet short refuses, and the index does not
// move.
void test_an_unknown_key_or_short_buffer_refuses(void)
{
    const XmssKatCase *const kat = small_case();
    embed_word len = 1u;
    embed_bool multi = EMBED_TRUE;
    TEST_ASSERT_FALSE(Xmss.public_key(1u, g_pub, EMBED_SIZEOF(g_pub), &len, &multi));
    TEST_ASSERT_FALSE(Xmss.sign(g_work, 1u, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &len));
    TEST_ASSERT_EQUAL_size_t(0u, len);
    TEST_ASSERT_TRUE(Xmss.remaining(1u) == 0u);
    TEST_ASSERT_FALSE(
        Xmss.sign(g_work, PROTOCORE_HOST_XMSS_SLOTS, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &len));

    load_case(1u, kat, 3u);
    TEST_ASSERT_FALSE(Xmss.sign(g_work, 1u, kat->msg, kat->msg_len, g_sig, kat->sig_len - 1u, &len));
    TEST_ASSERT_TRUE(protocore_host_xmss_index(1u) == 3u);
    TEST_ASSERT_FALSE(Xmss.public_key(1u, g_pub, kat->pub_len - 1u, &len, &multi));
}

// The entries refuse a EMBED_NULL pointer. They refuse a EMBED_NULL message only where its length is not zero.
void test_missing_pointers_fail(void)
{
    const XmssKatCase *const kat = small_case();
    load_case(0u, kat, 0u);
    embed_word len = 0u;
    embed_bool multi = EMBED_FALSE;
    TEST_ASSERT_FALSE(Xmss.sign(EMBED_NULL, 0u, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &len));
    TEST_ASSERT_FALSE(Xmss.sign(g_work, 0u, EMBED_NULL, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), &len));
    TEST_ASSERT_FALSE(Xmss.sign(g_work, 0u, kat->msg, kat->msg_len, EMBED_NULL, EMBED_SIZEOF(g_sig), &len));
    TEST_ASSERT_FALSE(Xmss.sign(g_work, 0u, kat->msg, kat->msg_len, g_sig, EMBED_SIZEOF(g_sig), EMBED_NULL));
    TEST_ASSERT_FALSE(Xmss.public_key(0u, EMBED_NULL, EMBED_SIZEOF(g_pub), &len, &multi));
    TEST_ASSERT_FALSE(Xmss.public_key(0u, g_pub, EMBED_SIZEOF(g_pub), EMBED_NULL, &multi));
    TEST_ASSERT_FALSE(Xmss.public_key(0u, g_pub, EMBED_SIZEOF(g_pub), &len, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_host_xmss_index(0u) == 0u);

    // An empty message is a message.
    TEST_ASSERT_TRUE(Xmss.sign(g_work, 0u, EMBED_NULL, 0u, g_sig, EMBED_SIZEOF(g_sig), &len));
}
