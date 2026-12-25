// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The 2048-bit big-integer layer (crypto/asymmetric/bignum.h): the RFC 3526 group-14 constants, the
// big-endian conversions, the ordering entries, and the modular exponentiation the linked backend
// answers.
//
// The prime and the generator are checked against RFC 3526 section 3 as printed, transcribed here and
// nowhere else in this file. The modexp residues come from bignum_kat_data.inc, compiled from
// test/vectors/rfc3526_group14_modexp.json - the RFC publishes no residues. Thus those were computed by
// CPython's pow() over the same transcribed prime, outside this tree.
//
// The same suite runs on both arms of the backend seam: native_bignum_group14 links the portable
// software Montgomery backend, native_bignum_group14_hw links the accelerated one against the HAL's
// host arm of the RSA/MPI MODMULT. bn_expmod_group14 has exactly one definition in a build and the
// vectors are the same either way, which is what makes PROTOCORE_HAS_HW_BIGNUM a capability that runs
// natively and not one only silicon can answer.

#include "crypto/asymmetric/bignum/bignum.h"
#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h"

#include <unity.h>

typedef struct
{
    int tc;
    const char *base;
    const char *exp;
    const char *out;
    const char *comment;
} KatGroup14;

#include "bignum_kat_data.inc"

#define ROWS(a) (sizeof(a) / sizeof((a)[0]))
#define BN_BYTES 256

// RFC 3526 section 3, as printed. The generator is 2.
static const char RFC3526_GROUP14_P[] = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
                                        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
                                        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
                                        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
                                        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
                                        "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
                                        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
                                        "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

static uint8_t g_work[PROTOCORE_BIGNUM_BORROW] __attribute__((aligned(8)));

void setUp(void)
{
}
void tearDown(void)
{
}

static uint8_t nib(char c)
{
    return (uint8_t)(c <= '9' ? c - '0' : ((c | 0x20) - 'a' + 10));
}

static size_t unhex(const char *h, uint8_t *out)
{
    size_t n = 0;
    for (; h[0] && h[1]; h += 2)
    {
        out[n++] = (uint8_t)((nib(h[0]) << 4) | nib(h[1]));
    }
    return n;
}

static void read_bn(protocore_bignum *out, const char *hex)
{
    uint8_t raw[BN_BYTES];
    size_t n = unhex(hex, raw);
    TEST_ASSERT_EQUAL_UINT(BN_BYTES, (unsigned)n);
    BignumV.from_bytes_args.out = out;
    BignumV.from_bytes_args.bytes = raw;
    BignumV.from_bytes_args.len = n;
    Bignum.from_bytes(g_work);
    TEST_ASSERT_TRUE(BignumV.ok);
}

static void write_bn(uint8_t out[BN_BYTES], const protocore_bignum *v)
{
    BignumV.to_bytes_args.bytes = out;
    BignumV.to_bytes_args.in = v;
    Bignum.to_bytes(g_work);
    TEST_ASSERT_TRUE(BignumV.ok);
}

// ---- the group constants ---------------------------------------------------

void test_group14_prime_and_generator_match_rfc3526(void)
{
    uint8_t want[BN_BYTES];
    uint8_t got[BN_BYTES];
    TEST_ASSERT_EQUAL_UINT(BN_BYTES, (unsigned)unhex(RFC3526_GROUP14_P, want));
    write_bn(got, &group14_p);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, got, BN_BYTES);

    write_bn(got, &group14_g);
    for (size_t i = 0; i < BN_BYTES - 1u; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, got[i]);
    }
    TEST_ASSERT_EQUAL_HEX8(0x02, got[BN_BYTES - 1u]);
}

// ---- the conversions -------------------------------------------------------

void test_from_bytes_and_to_bytes_are_inverses(void)
{
    for (size_t i = 0; i < ROWS(KAT_GROUP14); i++)
    {
        uint8_t want[BN_BYTES];
        uint8_t got[BN_BYTES];
        protocore_bignum v;
        unhex(KAT_GROUP14[i].exp, want);
        read_bn(&v, KAT_GROUP14[i].exp);
        write_bn(got, &v);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, BN_BYTES, KAT_GROUP14[i].comment);
    }
}

// A source shorter than the full width lands in the low limbs and zeroes the rest; a source longer
// than the full width keeps its low 256 octets.
void test_from_bytes_handles_a_short_and_a_long_source(void)
{
    protocore_bignum v;
    uint8_t got[BN_BYTES];
    const uint8_t four[4] = {0x01, 0x02, 0x03, 0x04};

    BignumV.from_bytes_args.out = &v;
    BignumV.from_bytes_args.bytes = four;
    BignumV.from_bytes_args.len = sizeof(four);
    Bignum.from_bytes(g_work);
    TEST_ASSERT_TRUE(BignumV.ok);
    write_bn(got, &v);
    for (size_t i = 0; i < BN_BYTES - 4u; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, got[i]);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(four, got + BN_BYTES - 4u, 4);

    uint8_t wide[BN_BYTES + 8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (wide), .val = (uint8_t)(0xAA), .bytes = (sizeof(wide)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (wide + 8), .val = (uint8_t)(0x5A), .bytes = (BN_BYTES));
    BignumV.from_bytes_args.out = &v;
    BignumV.from_bytes_args.bytes = wide;
    BignumV.from_bytes_args.len = sizeof(wide);
    Bignum.from_bytes(g_work);
    TEST_ASSERT_TRUE(BignumV.ok);
    write_bn(got, &v);
    for (size_t i = 0; i < BN_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x5A, got[i]);
    }
}

// ---- ordering and zero -----------------------------------------------------

void test_cmp_orders_two_values_and_cmp_raw_spans_the_stated_limbs(void)
{
    protocore_bignum a;
    protocore_bignum b;
    read_bn(&a, KAT_GROUP14[0].base); // 2
    read_bn(&b, KAT_GROUP14[2].exp);  // p-1

    BignumV.cmp_args.a = &a;
    BignumV.cmp_args.b = &b;
    Bignum.cmp(g_work);
    TEST_ASSERT_TRUE(BignumV.ok);
    TEST_ASSERT_EQUAL_INT(-1, BignumV.sign);

    BignumV.cmp_args.a = &b;
    BignumV.cmp_args.b = &a;
    Bignum.cmp(g_work);
    TEST_ASSERT_EQUAL_INT(1, BignumV.sign);

    BignumV.cmp_args.a = &a;
    BignumV.cmp_args.b = &a;
    Bignum.cmp(g_work);
    TEST_ASSERT_EQUAL_INT(0, BignumV.sign);

    // over one limb the two agree, because they differ only above it
    BignumV.cmp_raw_args.a = a.d;
    BignumV.cmp_raw_args.b = b.d;
    BignumV.cmp_raw_args.n = PROTOCORE_BN_LIMBS;
    Bignum.cmp_raw(g_work);
    TEST_ASSERT_EQUAL_INT(-1, BignumV.sign);
}

void test_is_zero_finds_every_limb_zero(void)
{
    protocore_bignum v;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (v.d), .val = (uint8_t)(0), .bytes = (sizeof(v.d)));
    BignumV.is_zero_args.a = &v;
    Bignum.is_zero(g_work);
    TEST_ASSERT_TRUE(BignumV.ok);
    TEST_ASSERT_TRUE(BignumV.zero);

    // one bit anywhere in the width is enough to make it non-zero
    for (int i = 0; i < PROTOCORE_BN_LIMBS; i++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (v.d), .val = (uint8_t)(0), .bytes = (sizeof(v.d)));
        v.d[i] = 1u;
        Bignum.is_zero(g_work);
        TEST_ASSERT_TRUE(BignumV.ok);
        TEST_ASSERT_FALSE(BignumV.zero);
    }
}

// ---- RFC 4253 section 8 ----------------------------------------------------

void test_dh_validate_accepts_only_values_strictly_between_one_and_p_minus_one(void)
{
    protocore_bignum v;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (v.d), .val = (uint8_t)(0), .bytes = (sizeof(v.d)));
    BignumV.validate_args.v = &v;

    v.d[0] = 0u; // 0
    Bignum.dh_validate(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);

    v.d[0] = 1u; // 1
    Bignum.dh_validate(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);

    v.d[0] = 2u; // the generator
    Bignum.dh_validate(g_work);
    TEST_ASSERT_TRUE(BignumV.ok);

    v = group14_p; // p
    Bignum.dh_validate(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);

    v = group14_p;
    v.d[0]--; // p-1
    Bignum.dh_validate(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);

    v = group14_p;
    v.d[0] -= 2u; // p-2, the largest accepted value
    Bignum.dh_validate(g_work);
    TEST_ASSERT_TRUE(BignumV.ok);
}

// ---- the modexp, on whichever backend the build linked ---------------------

void test_expmod_group14_matches_the_vectors(void)
{
    for (size_t i = 0; i < ROWS(KAT_GROUP14); i++)
    {
        const KatGroup14 *v = &KAT_GROUP14[i];
        protocore_bignum base;
        protocore_bignum exp;
        protocore_bignum out;
        uint8_t want[BN_BYTES];
        uint8_t got[BN_BYTES];
        read_bn(&base, v->base);
        read_bn(&exp, v->exp);
        unhex(v->out, want);

        BignumV.expmod_args.out = &out;
        BignumV.expmod_args.base = &base;
        BignumV.expmod_args.exp = &exp;
        Bignum.expmod_group14(g_work);
        TEST_ASSERT_TRUE_MESSAGE(BignumV.ok, v->comment);

        write_bn(got, &out);
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(want, got, BN_BYTES, v->comment);
    }
}

// The base is R^-1 mod p, with R = 2^2048. The first Montgomery product of the portable backend is then p + 1, with a
// zero guard limb. Only its last subtract gives the canonical value. pow() of Python gives each number.
static const char INVERSE_OF_R[] = "F1D8005FF5B8C4112FFB39750E04F8F47B9F13A8B88BC0D138357328129D2C3F"
                                   "4FB076749F1093DAFCF49F0DC56104D33E5D407469D9AA3C469DD452656C4B8C"
                                   "561AC43E5C47F020451EAF1B6D6B588B8369D0482FD5E6C8281582FF0F06D4E4"
                                   "3F217FC36C8D15AE7AD34029DCCFEDD510771B76E4CD91BB6394E97B82AD74C6"
                                   "2D747F72C59261CD43E22FF42B9C2053713E5FB11C276327A72545B06B5B32CE"
                                   "64EFADEF56A4345A22159875387974238F38AB5DD67C6E91116096A36DDD96A0"
                                   "F2111F35F58B216B80289086B09148F6DC5436EDB441BC5BA41F0256A7F399DA"
                                   "EAE00940B306A2B0ED48A96BBCBC056C804CB001A0DE6E7EF5A04400C911DBC3";
static const char INVERSE_OF_R_CUBED[] = "BD550978D9414BD9D139C9AACE631D353768D7B15E1FAA3F84CC9D8AF4570B92"
                                         "F2971DA4923831E87504CCAC4F0FF2D0A03112DFF3D201A8B991494671181C6E"
                                         "64AA67C08E377C8FA1689DA828DA4A0130CE4102FD73076A46A3484F92422256"
                                         "571EA6C6587D9FC0EC483640C39180F673AF7362AB762F36767794928A6B66EC"
                                         "9BF09996ECC483C4E2C020782183A6DE231BCA64F8A7DB0FC722D7E77FDE3D7C"
                                         "94FE0486AB6F1E526077A1A6990B2ACAEA3D9BB9772D0B1CF83273C329ED568A"
                                         "C461CFEF014B25B2190FFF31867508E15926DBC2D19B4CB21808795259314006"
                                         "CD4BA8EFE70E6A70BEB76D8FCA41740F2F518D0F284ABBAAB2091408312E30F2";

void test_expmod_group14_of_the_inverse_of_r(void)
{
    protocore_bignum base;
    protocore_bignum exp = {0};
    protocore_bignum out;
    uint8_t want[BN_BYTES];
    uint8_t got[BN_BYTES];
    read_bn(&base, INVERSE_OF_R);
    BignumV.expmod_args.out = &out;
    BignumV.expmod_args.base = &base;
    BignumV.expmod_args.exp = &exp;

    exp.d[0] = 1u;
    Bignum.expmod_group14(g_work);
    TEST_ASSERT_TRUE(BignumV.ok);
    unhex(INVERSE_OF_R, want);
    write_bn(got, &out);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, got, BN_BYTES);

    exp.d[0] = 3u;
    Bignum.expmod_group14(g_work);
    TEST_ASSERT_TRUE(BignumV.ok);
    unhex(INVERSE_OF_R_CUBED, want);
    write_bn(got, &out);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, got, BN_BYTES);
}

// The last two rows are the two halves of one exchange. Thus their results must be the same secret.
// A backend that is merely self-consistent still fails this if its ladder drops an exponent bit.
void test_the_two_diffie_hellman_halves_agree(void)
{
    const size_t n = ROWS(KAT_GROUP14);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(2u, (unsigned)n);
    uint8_t a[BN_BYTES];
    uint8_t b[BN_BYTES];
    unhex(KAT_GROUP14[n - 2].out, a);
    unhex(KAT_GROUP14[n - 1].out, b);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(a, b, BN_BYTES);
}

void test_every_entry_refuses_a_null_operand(void)
{
    protocore_bignum v;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (v.d), .val = (uint8_t)(0), .bytes = (sizeof(v.d)));
    uint8_t bytes[BN_BYTES];

    BignumV.from_bytes_args.out = NULL;
    BignumV.from_bytes_args.bytes = bytes;
    BignumV.from_bytes_args.len = BN_BYTES;
    Bignum.from_bytes(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);

    BignumV.to_bytes_args.bytes = NULL;
    BignumV.to_bytes_args.in = &v;
    Bignum.to_bytes(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);

    BignumV.cmp_args.a = NULL;
    BignumV.cmp_args.b = &v;
    Bignum.cmp(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);

    BignumV.cmp_raw_args.a = NULL;
    BignumV.cmp_raw_args.b = v.d;
    BignumV.cmp_raw_args.n = PROTOCORE_BN_LIMBS;
    Bignum.cmp_raw(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);

    BignumV.is_zero_args.a = NULL;
    Bignum.is_zero(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);

    BignumV.expmod_args.out = NULL;
    BignumV.expmod_args.base = &v;
    BignumV.expmod_args.exp = &v;
    Bignum.expmod_group14(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);

    BignumV.validate_args.v = NULL;
    Bignum.dh_validate(g_work);
    TEST_ASSERT_FALSE(BignumV.ok);
}

void test_vector_table_is_populated(void)
{
    TEST_ASSERT_GREATER_THAN_UINT(0u, (unsigned)ROWS(KAT_GROUP14));
}
