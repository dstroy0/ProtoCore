// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file test_fe25519.c
 * @brief The entries of Fe25519: GF(2^255-19) on the MPI accelerator, through the host RSA/MPI HAL.
 *
 * Each case holds an entry to an identity of the field of RFC 8032 sec 5.1. p = 2^255 - 19. The constant d is
 * -121665/121666, and so d * 121666 + 121665 = 0. The square root of -1 is I = 2^((p-1)/4), and so I^2 = -1. The
 * exponent of pow2523 is (p-5)/8 = 2^252 - 3, and so it maps -1 to -1 and I to I. The encodings of d and I are the
 * little-endian octets of RFC 8032.
 */

#include "crypto/asymmetric/fe25519/fe25519.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

// The entries do not read the borrow. Each call gets these bytes all the same.
static uint8_t g_work[8];

// RFC 8032 sec 5.1: d, as 32 little-endian octets.
static const uint8_t D_BYTES[32] = {0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41,
                                    0x41, 0x4d, 0x0a, 0x70, 0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40,
                                    0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52};
// RFC 8032 sec 5.1: the square root of -1, as 32 little-endian octets.
static const uint8_t I_BYTES[32] = {0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f,
                                    0xad, 0x06, 0x18, 0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00,
                                    0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b};
// p = 2^255 - 19, as 32 little-endian octets.
static const uint8_t P_BYTES[32] = {0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};

void setUp(void)
{
    Fe25519.hw_enable(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
}

void tearDown(void)
{
    Fe25519.hw_disable(g_work);
}

// Reads 32 little-endian octets into @p o.
static void from_bytes(fe o, const uint8_t *b)
{
    Fe25519V.frombytes_args.o = o;
    Fe25519V.frombytes_args.b = b;
    Fe25519.frombytes(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
}

// The small element @p v.
static void small(fe o, uint32_t v)
{
    Fe25519V.zero_args.o = o;
    Fe25519.zero(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    o[0] = v;
}

// 0 when @p a and @p b are the same element.
static int neq(const fe a, const fe b)
{
    Fe25519V.neq_args.a = a;
    Fe25519V.neq_args.b = b;
    Fe25519.get_neq(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    return Fe25519V.neq;
}

// -1, as 0 - 1.
static void minus_one(fe o)
{
    fe zero;
    fe one;
    small(zero, 0u);
    Fe25519V.one_args.o = one;
    Fe25519.one(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    Fe25519V.sub_args.o = o;
    Fe25519V.sub_args.x = zero;
    Fe25519V.sub_args.y = one;
    Fe25519.sub(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
}

// RFC 8032 sec 5.1: d = -121665/121666. Thus d * 121666 + 121665 = 0.
void test_d_times_121666_plus_121665_is_zero(void)
{
    fe d;
    fe factor;
    fe term;
    fe product;
    fe zero;
    from_bytes(d, D_BYTES);
    small(factor, 121666u);
    small(term, 121665u);
    small(zero, 0u);
    Fe25519V.mul_args.z = product;
    Fe25519V.mul_args.x = d;
    Fe25519V.mul_args.y = factor;
    Fe25519.mul(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    Fe25519V.add_args.o = product;
    Fe25519V.add_args.x = product;
    Fe25519V.add_args.y = term;
    Fe25519.add(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(0, neq(product, zero));
    TEST_ASSERT_EQUAL_INT(-1, neq(d, zero));
}

// RFC 8032 sec 5.1: I^2 = -1.
void test_the_square_of_the_root_of_minus_one_is_minus_one(void)
{
    fe root;
    fe square;
    fe minus;
    from_bytes(root, I_BYTES);
    minus_one(minus);
    Fe25519V.sq_args.o = square;
    Fe25519V.sq_args.x = root;
    Fe25519.sq(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(0, neq(square, minus));
}

// The inverse of d times d is 1 (Fermat: a^(p-2) = a^-1).
void test_the_inverse_of_d_times_d_is_one(void)
{
    fe d;
    fe inverse;
    fe product;
    fe one;
    from_bytes(d, D_BYTES);
    small(one, 1u);
    Fe25519V.invert_args.o = inverse;
    Fe25519V.invert_args.a = d;
    Fe25519.invert(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    Fe25519V.mul_args.z = product;
    Fe25519V.mul_args.x = inverse;
    Fe25519V.mul_args.y = d;
    Fe25519.mul(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(0, neq(product, one));
}

// RFC 8032 sec 5.1.3: the exponent (p-5)/8 = 2^252 - 3 is odd and is 1 mod 4. Thus -1 goes to -1, and I, of order 4,
// goes to I.
void test_pow2523_keeps_minus_one_and_the_root_of_minus_one(void)
{
    fe minus;
    fe root;
    fe power;
    minus_one(minus);
    from_bytes(root, I_BYTES);
    Fe25519V.pow2523_args.o = power;
    Fe25519V.pow2523_args.a = minus;
    Fe25519.pow2523(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(0, neq(power, minus));
    Fe25519V.pow2523_args.o = power;
    Fe25519V.pow2523_args.a = root;
    Fe25519.pow2523(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(0, neq(power, root));
}

// RFC 7748 sec 5 and RFC 8032 sec 5.1.2: the decode ignores bit 255, and the encode gives the canonical residue. Thus
// p encodes as 0, and 2^255 - 1 = p + 18 encodes as 18.
void test_the_encoding_is_canonical_and_ignores_bit_255(void)
{
    static const uint8_t all_ones[32] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                         0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                         0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    uint8_t want[32] = {0};
    uint8_t out[32];
    fe element;
    from_bytes(element, P_BYTES);
    Fe25519V.tobytes_args.b = out;
    Fe25519V.tobytes_args.a = element;
    Fe25519.tobytes(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, sizeof(out));

    from_bytes(element, all_ones);
    Fe25519.tobytes(g_work);
    want[0] = 18u;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, sizeof(out));

    from_bytes(element, D_BYTES);
    Fe25519.tobytes(g_work);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(D_BYTES, out, sizeof(out));
}

// The parity is the low bit of the canonical encoding (RFC 8032 sec 5.1.2): 1 for d (0xa3), 0 for I (0xb0).
void test_the_parity_is_the_low_bit_of_the_encoding(void)
{
    fe d;
    fe root;
    from_bytes(d, D_BYTES);
    from_bytes(root, I_BYTES);
    Fe25519V.parity_args.a = d;
    Fe25519.get_parity(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(1, Fe25519V.parity);
    Fe25519V.parity_args.a = root;
    Fe25519.get_parity(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(0, Fe25519V.parity);
}

// The swap of RFC 7748 sec 5 exchanges the two elements when swap is 1, and leaves them when it is 0.
void test_the_conditional_swap_exchanges_only_on_one(void)
{
    fe d;
    fe root;
    fe d_copy;
    from_bytes(d, D_BYTES);
    from_bytes(root, I_BYTES);
    Fe25519V.copy_args.o = d_copy;
    Fe25519V.copy_args.a = d;
    Fe25519.copy(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    Fe25519V.cswap_args.x = d;
    Fe25519V.cswap_args.y = root;
    Fe25519V.cswap_args.swap = 0u;
    Fe25519.cswap(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(0, neq(d, d_copy));
    Fe25519V.cswap_args.swap = 1u;
    Fe25519.cswap(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(0, neq(root, d_copy));
}

// A value in [p, 2p) goes into [0, p) with one subtraction of p. Thus p reduces to 0, and p + 5 to 5.
void test_one_reduction_takes_p_away(void)
{
    fe element;
    fe zero;
    fe five;
    small(zero, 0u);
    small(five, 5u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = element, .src = P_BYTES, .bytes = sizeof(P_BYTES));
    Fe25519V.reduce_args.o = element;
    Fe25519.reduce_once(g_work);
    TEST_ASSERT_TRUE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_HEX32_ARRAY(zero, element, 8);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = element, .src = P_BYTES, .bytes = sizeof(P_BYTES));
    element[0] += 5u;
    Fe25519.reduce_once(g_work);
    TEST_ASSERT_EQUAL_HEX32_ARRAY(five, element, 8);
}

// Each entry refuses a null operand, and writes nothing.
void test_each_entry_refuses_a_null_operand(void)
{
    fe element;
    uint8_t out[32];
    small(element, 1u);

    Fe25519V.mul_args = (Fe25519MulArgs){NULL, element, element};
    Fe25519.mul(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.sq_args = (Fe25519SqArgs){NULL, element};
    Fe25519.sq(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.copy_args = (Fe25519CopyArgs){element, NULL};
    Fe25519.copy(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.zero_args = (Fe25519ZeroArgs){NULL};
    Fe25519.zero(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.one_args = (Fe25519OneArgs){NULL};
    Fe25519.one(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.reduce_args = (Fe25519ReduceArgs){NULL};
    Fe25519.reduce_once(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.add_args = (Fe25519AddArgs){element, element, NULL};
    Fe25519.add(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.sub_args = (Fe25519SubArgs){element, NULL, element};
    Fe25519.sub(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.cswap_args = (Fe25519CswapArgs){element, NULL, 1u};
    Fe25519.cswap(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.frombytes_args = (Fe25519FromBytesArgs){element, NULL};
    Fe25519.frombytes(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.tobytes_args = (Fe25519ToBytesArgs){out, NULL};
    Fe25519.tobytes(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.invert_args = (Fe25519InvertArgs){NULL, element};
    Fe25519.invert(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.pow2523_args = (Fe25519Pow2523Args){element, NULL};
    Fe25519.pow2523(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    Fe25519V.parity_args = (Fe25519ParityArgs){NULL};
    Fe25519.get_parity(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(0, Fe25519V.parity);
    Fe25519V.neq_args = (Fe25519NeqArgs){element, NULL};
    Fe25519.get_neq(g_work);
    TEST_ASSERT_FALSE(Fe25519V.ok);
    TEST_ASSERT_EQUAL_INT(-1, Fe25519V.neq);
}
