// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mldsa.c
 * @brief ML-DSA (FIPS 204): key generation, signature and verification. See mldsa.h.
 *
 * One arm. The ring is Z_q[X]/(X^256 + 1) with q = 8380417. The NTT runs in Montgomery form with R = 2^32. The XOFs
 * H = SHAKE256 and G = SHAKE128 run through the Sha3 stream, in the two sponges of the borrow.
 *
 * The module keeps no matrix. It samples each entry of A from rho when a product needs it. A signature keeps w, one
 * polynomial per row, and makes each y again from rho'' when z needs it. A verification keeps four polynomials, and
 * hashes w1' one row at a time. The secret vectors stay packed in sk, and the call unpacks one polynomial at a time.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_MLDSA

#include "crypto/hash/sha3/sha3.h"
#include "crypto/hmac_drbg/hmac_drbg.h"
#include "crypto/pqc/mldsa/mldsa.h"
#include "crypto/pqc/pqc_prehash/pqc_prehash.h"
#include "endian/endian.h"
#include "memoria_operor/memoria_operor.h"

#define MLDSA_N 256u
#define MLDSA_Q 8380417
#define MLDSA_QINV 58728449u
#define MLDSA_INVNTT_F 41978
#define MLDSA_ROUND_23 4194304
#define MLDSA_D_SCALE 8192
#define MLDSA_D_HALF 4096
#define MLDSA_K_MAX 8u
#define MLDSA_KAPPA_MAX 65536u
#define MLDSA_POLY_BYTES (MLDSA_N * 4u)
#define MLDSA_GAMMA2_88 ((MLDSA_Q - 1) / 88)
#define MLDSA_GAMMA2_32 ((MLDSA_Q - 1) / 32)
#define MLDSA_RHO_LEN 32u
#define MLDSA_RHOP_LEN 64u
#define MLDSA_KEY_LEN 32u
#define MLDSA_TR_LEN 64u
#define MLDSA_SK_HEAD (MLDSA_RHO_LEN + MLDSA_KEY_LEN + MLDSA_TR_LEN)
#define MLDSA_T1_BITS 10u
#define MLDSA_T0_BITS 13u
#define MLDSA_T1_BYTES (32u * MLDSA_T1_BITS)
#define MLDSA_T0_BYTES (32u * MLDSA_T0_BITS)

// The caller's borrow. First the sponge that samples A, s, y and c, then the sponge that hashes mu, rho'' and the
// commitment. A verification keeps the second open while the first samples. Then the seeds and digests, and one buffer
// for a squeeze or a packed field. Last, the polynomials.
//
// A packed field is at most 640 octets: z at 20 bits. The buffer has 8 octets more. Thus a read or a write of 4 octets
// at the last coefficient of a field stays in the buffer.
#define MLDSA_OFF_SPONGE 0u
#define MLDSA_OFF_HASH (MLDSA_OFF_SPONGE + PROTOCORE_SHA3_BORROW)
#define MLDSA_OFF_MU (MLDSA_OFF_HASH + PROTOCORE_SHA3_BORROW)
#define MLDSA_OFF_TR (MLDSA_OFF_MU + PROTOCORE_MLDSA_MU_BYTES)
#define MLDSA_OFF_RHOPP (MLDSA_OFF_TR + MLDSA_TR_LEN)
#define MLDSA_OFF_CTILDE (MLDSA_OFF_RHOPP + 64u)
#define MLDSA_OFF_SEEDS (MLDSA_OFF_CTILDE + 64u)
#define MLDSA_OFF_NONCE (MLDSA_OFF_SEEDS + 128u)
#define MLDSA_OFF_PREHASH (MLDSA_OFF_NONCE + 8u)
#define MLDSA_OFF_BYTES (MLDSA_OFF_PREHASH + 80u)
#define MLDSA_FIELD_MAX 640u
#define MLDSA_BYTES_LEN (MLDSA_FIELD_MAX + 8u)
#define MLDSA_OFF_POLY (MLDSA_OFF_BYTES + MLDSA_BYTES_LEN)
EMBED_STATIC_ASSERT(MLDSA_OFF_POLY == 2u * PROTOCORE_SHA3_BORROW + 1120u,
                    "the fixed part of the ML-DSA borrow is not the 1,120 octets that feature_en_error.h states");
EMBED_STATIC_ASSERT(MLDSA_OFF_POLY + 4u * MLDSA_POLY_BYTES <= PROTOCORE_MLDSA_VERIFY_BORROW,
                    "PROTOCORE_MLDSA_VERIFY_BORROW is short of four polynomials - raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(MLDSA_OFF_POLY + (MLDSA_K_MAX + 3u) * MLDSA_POLY_BYTES <= PROTOCORE_MLDSA_BORROW,
                    "PROTOCORE_MLDSA_BORROW is short of k + 3 polynomials - raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(
    PROTOCORE_PQC_PREHASH_BORROW <= 4u * MLDSA_POLY_BYTES,
    "the pre-hash runs in the first four polynomials, and they are short of PROTOCORE_PQC_PREHASH_BORROW");
EMBED_STATIC_ASSERT(PROTOCORE_PQC_PREHASH_MAX <= 80u, "the pre-hash place is short of OID || PH(M)");
EMBED_STATIC_ASSERT(MLDSA_OFF_SPONGE % 8u == 0u && MLDSA_OFF_HASH % 8u == 0u && MLDSA_OFF_POLY % 8u == 0u,
                    "an ML-DSA region is not on an 8-octet boundary - pad the region ahead of it");

#define MLDSA_SPONGE(w) ((w) + MLDSA_OFF_SPONGE)
#define MLDSA_HASH(w) ((w) + MLDSA_OFF_HASH)
#define MLDSA_MU(w) ((w) + MLDSA_OFF_MU)
#define MLDSA_TR(w) ((w) + MLDSA_OFF_TR)
#define MLDSA_RHOPP(w) ((w) + MLDSA_OFF_RHOPP)
#define MLDSA_CTILDE(w) ((w) + MLDSA_OFF_CTILDE)
#define MLDSA_SEEDS(w) ((w) + MLDSA_OFF_SEEDS)
#define MLDSA_NONCE(w) ((w) + MLDSA_OFF_NONCE)
#define MLDSA_PREHASH(w) ((w) + MLDSA_OFF_PREHASH)
#define MLDSA_BYTES(w) ((w) + MLDSA_OFF_BYTES)
#define MLDSA_POLY_AREA(w) ((w) + MLDSA_OFF_POLY)
// The drawn xi of a key generation sits in the place of c~, which a key generation does not use. The drawn rnd of a
// signature sits in the place of the seeds, which a signature does not use.
#define MLDSA_XI(w) MLDSA_CTILDE(w)
#define MLDSA_RND(w) MLDSA_SEEDS(w)
#define MLDSA_POLY(w, index) ((int32_t *)(void *)((w) + MLDSA_OFF_POLY + (size_t)(index) * MLDSA_POLY_BYTES))

// One parameter set of FIPS 204 Table 1, with the bit widths of its encodings.
typedef struct
{
    uint8_t k;
    uint8_t l;
    uint8_t eta;
    uint8_t eta_bits;
    uint8_t tau;
    uint8_t omega;
    uint8_t ctilde_len;
    uint8_t z_bits;
    uint8_t w1_bits;
    int32_t gamma1;
    int32_t gamma2;
    int32_t beta;
    uint16_t pk_len;
    uint16_t sk_len;
    uint16_t sig_len;
} MlDsaParam;

static const MlDsaParam MLDSA_PARAMS[3] = {
    {4u, 4u, 2u, 3u, 39u, 80u, 32u, 18u, 6u, 131072, MLDSA_GAMMA2_88, 78, PROTOCORE_MLDSA44_PK_BYTES,
     PROTOCORE_MLDSA44_SK_BYTES, PROTOCORE_MLDSA44_SIG_BYTES},
    {6u, 5u, 4u, 4u, 49u, 55u, 48u, 20u, 4u, 524288, MLDSA_GAMMA2_32, 196, PROTOCORE_MLDSA65_PK_BYTES,
     PROTOCORE_MLDSA65_SK_BYTES, PROTOCORE_MLDSA65_SIG_BYTES},
    {8u, 7u, 2u, 3u, 60u, 75u, 64u, 20u, 4u, 524288, MLDSA_GAMMA2_32, 120, PROTOCORE_MLDSA87_PK_BYTES,
     PROTOCORE_MLDSA87_SK_BYTES, PROTOCORE_MLDSA87_SIG_BYTES},
};

// zeta^BitRev8(k) * 2^32 mod q, centred, for k = 0..255 (FIPS 204 Appendix B). No code reads entry 0.
static const int32_t MLDSA_ZETAS[MLDSA_N] = {
    0,        25847,    -2608894, -518909,  237124,   -777960,  -876248,  466468,   1826347,  2353451,  -359251,
    -2091905, 3119733,  -2884855, 3111497,  2680103,  2725464,  1024112,  -1079900, 3585928,  -549488,  -1119584,
    2619752,  -2108549, -2118186, -3859737, -1399561, -3277672, 1757237,  -19422,   4010497,  280005,   2706023,
    95776,    3077325,  3530437,  -1661693, -3592148, -2537516, 3915439,  -3861115, -3043716, 3574422,  -2867647,
    3539968,  -300467,  2348700,  -539299,  -1699267, -1643818, 3505694,  -3821735, 3507263,  -2140649, -1600420,
    3699596,  811944,   531354,   954230,   3881043,  3900724,  -2556880, 2071892,  -2797779, -3930395, -1528703,
    -3677745, -3041255, -1452451, 3475950,  2176455,  -1585221, -1257611, 1939314,  -4083598, -1000202, -3190144,
    -3157330, -3632928, 126922,   3412210,  -983419,  2147896,  2715295,  -2967645, -3693493, -411027,  -2477047,
    -671102,  -1228525, -22981,   -1308169, -381987,  1349076,  1852771,  -1430430, -3343383, 264944,   508951,
    3097992,  44288,    -1100098, 904516,   3958618,  -3724342, -8578,    1653064,  -3249728, 2389356,  -210977,
    759969,   -1316856, 189548,   -3553272, 3159746,  -1851402, -2409325, -177440,  1315589,  1341330,  1285669,
    -1584928, -812732,  -1439742, -3019102, -3881060, -3628969, 3839961,  2091667,  3407706,  2316500,  3817976,
    -3342478, 2244091,  -2446433, -3562462, 266997,   2434439,  -1235728, 3513181,  -3520352, -3759364, -1197226,
    -3193378, 900702,   1859098,  909542,   819034,   495491,   -1613174, -43260,   -522500,  -655327,  -3122442,
    2031748,  3207046,  -3556995, -525098,  -768622,  -3595838, 342297,   286988,   -2437823, 4108315,  3437287,
    -3342277, 1735879,  203044,   2842341,  2691481,  -2590150, 1265009,  4055324,  1247620,  2486353,  1595974,
    -3767016, 1250494,  2635921,  -3548272, -2994039, 1869119,  1903435,  -1050970, -1333058, 1237275,  -3318210,
    -1430225, -451100,  1312455,  3306115,  -1962642, -1279661, 1917081,  -2546312, -1374803, 1500165,  777191,
    2235880,  3406031,  -542412,  -2831860, -1671176, -1846953, -2584293, -3724270, 594136,   -3776993, -2013608,
    2432395,  2454455,  -164721,  1957272,  3369112,  185531,   -1207385, -3183426, 162844,   1616392,  3014001,
    810149,   1652634,  -3694233, -1799107, -3038916, 3523897,  3866901,  269760,   2213111,  -975884,  1717735,
    472078,   -426683,  1723600,  -1803090, 1910376,  -1667432, -1104333, -260646,  -3833893, -2939036, -2235985,
    -420899,  -2286327, 183443,   -976891,  1612842,  -3545687, -554416,  3919660,  -48306,   -1362209, 3937738,
    1400424,  -846154,  1976782,
};

// --- the field ----------------------------------------------------------------

// a * 2^-32 mod q, in (-q, q), for |a| < q * 2^31.
static int32_t mldsa_mont(int64_t value)
{
    // The low 32 bits of value * q^-1, read as a signed word.
    const int32_t low = (int32_t)((uint32_t)(uint64_t)value * MLDSA_QINV);
    return (int32_t)((value - (int64_t)low * MLDSA_Q) >> 32);
}

// A representative of a mod q in [-6283009, 6283007], for a below 2^31 - 2^22.
static int32_t mldsa_reduce32(int32_t value)
{
    const int32_t quotient = (value + MLDSA_ROUND_23) >> 23;
    return value - quotient * MLDSA_Q;
}

// a + q for a negative a in (-q, 0).
static int32_t mldsa_caddq(int32_t value)
{
    return value + ((value >> 31) & MLDSA_Q);
}

// The representative of a mod q in [0, q).
static int32_t mldsa_freeze(int32_t value)
{
    return mldsa_caddq(mldsa_reduce32(value));
}

// Algorithm 41: the forward NTT, in place. The coefficients leave in bit-reversed order, with no reduction.
static void mldsa_ntt(int32_t *poly)
{
    uint32_t step = 0u;
    for (uint32_t len = 128u; len > 0u; len >>= 1)
    {
        for (uint32_t start = 0u; start < MLDSA_N; start += 2u * len)
        {
            step++;
            const int32_t zeta = MLDSA_ZETAS[step];
            for (uint32_t at = start; at < start + len; at++)
            {
                const int32_t product = mldsa_mont((int64_t)zeta * poly[at + len]);
                poly[at + len] = poly[at] - product;
                poly[at] = poly[at] + product;
            }
        }
    }
}

// Algorithm 42: the inverse NTT, in place, with the factor 2^32 / 256 in the last multiply. Each input coefficient must
// be in (-q, q).
static void mldsa_invntt(int32_t *poly)
{
    uint32_t step = MLDSA_N;
    for (uint32_t len = 1u; len < MLDSA_N; len <<= 1)
    {
        for (uint32_t start = 0u; start < MLDSA_N; start += 2u * len)
        {
            step--;
            const int32_t zeta = -MLDSA_ZETAS[step];
            for (uint32_t at = start; at < start + len; at++)
            {
                const int32_t low = poly[at];
                poly[at] = low + poly[at + len];
                poly[at + len] = low - poly[at + len];
                poly[at + len] = mldsa_mont((int64_t)zeta * poly[at + len]);
            }
        }
    }
    for (uint32_t at = 0u; at < MLDSA_N; at++)
    {
        poly[at] = mldsa_mont((int64_t)MLDSA_INVNTT_F * poly[at]);
    }
}

// acc += a o b in the NTT domain.
static void mldsa_mul_acc(int32_t *acc, const int32_t *left, const int32_t *right)
{
    for (uint32_t at = 0u; at < MLDSA_N; at++)
    {
        acc[at] += mldsa_mont((int64_t)left[at] * right[at]);
    }
}

// out = a o b in the NTT domain. @p out may be @p left or @p right.
static void mldsa_mul(int32_t *out, const int32_t *left, const int32_t *right)
{
    for (uint32_t at = 0u; at < MLDSA_N; at++)
    {
        out[at] = mldsa_mont((int64_t)left[at] * right[at]);
    }
}

// Reduce each coefficient, then the inverse NTT.
static void mldsa_reduce_invntt(int32_t *poly)
{
    for (uint32_t at = 0u; at < MLDSA_N; at++)
    {
        poly[at] = mldsa_reduce32(poly[at]);
    }
    mldsa_invntt(poly);
}

// EMBED_TRUE when each centred coefficient is below @p bound in magnitude. Each coefficient must be in the range of
// mldsa_reduce32.
static embed_bool mldsa_norm_below(const int32_t *poly, int32_t bound)
{
    for (uint32_t at = 0u; at < MLDSA_N; at++)
    {
        const int32_t sign = poly[at] >> 31;
        const int32_t magnitude = poly[at] - (sign & (poly[at] + poly[at]));
        if (magnitude >= bound)
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// Algorithm 36: (r1, r0) of a in [0, q), with r1 returned and r0 out.
static int32_t mldsa_decompose(const MlDsaParam *param, int32_t value, int32_t *low)
{
    int32_t high = (value + 127) >> 7;
    if (param->gamma2 == MLDSA_GAMMA2_32)
    {
        high = (high * 1025 + 2097152) >> 22;
        high &= 15;
    }
    else
    {
        high = (high * 11275 + 8388608) >> 24;
        high ^= ((43 - high) >> 31) & high;
    }
    int32_t rest = value - high * 2 * param->gamma2;
    rest -= (((MLDSA_Q - 1) / 2 - rest) >> 31) & MLDSA_Q;
    *low = rest;
    return high;
}

// Algorithm 40: UseHint(h, r) for r in [0, q).
static int32_t mldsa_use_hint(const MlDsaParam *param, int32_t value, uint32_t hint)
{
    int32_t low = 0;
    const int32_t high = mldsa_decompose(param, value, &low);
    if (hint == 0u)
    {
        return high;
    }
    if (param->gamma2 == MLDSA_GAMMA2_32)
    {
        if (low > 0)
        {
            return (high + 1) & 15;
        }
        return (high - 1) & 15;
    }
    if (low > 0)
    {
        if (high == 43)
        {
            return 0;
        }
        return high + 1;
    }
    if (high == 0)
    {
        return 43;
    }
    return high - 1;
}

// --- the bit strings ------------------------------------------------------------

// The bit strings of FIPS 204 are little-endian (Algorithms 9 to 13). A coefficient is at most 20 bits at a shift of
// at most 7. Thus one 32-bit little-endian word holds it. The buffer of the borrow has room for the word at the last
// coefficient.

// @p width bits at bit @p bit of the buffer @p bytes.
static uint32_t mldsa_bits_get(const uint8_t *bytes, uint32_t bit, uint32_t width)
{
    const uint32_t word =
        (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = bytes + bit / 8u, .width = MMGR_ENDIAN_32);
    return (word >> (bit % 8u)) & ((1u << width) - 1u);
}

// OR @p value in at bit @p bit of the buffer @p bytes. The bits above it are zero.
static void mldsa_bits_put(uint8_t *bytes, uint32_t bit, uint32_t value)
{
    uint8_t *const at = bytes + bit / 8u;
    const uint32_t word = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = at, .width = MMGR_ENDIAN_32);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = at, .val = word | (value << (bit % 8u)), .width = MMGR_ENDIAN_32);
}

// Clear the buffer for a field of @p width bits a coefficient, and the word past it.
static uint8_t *mldsa_bytes_clear(uint8_t *work, uint32_t width)
{
    uint8_t *const bytes = MLDSA_BYTES(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = bytes, .val = 0, .bytes = 32u * width + 4u);
    return bytes;
}

// Algorithms 16 and 17 into the buffer of the borrow: each coefficient c as base + sign * c in @p width bits.
// SimpleBitPack is base 0 and sign 1, and BitPack is base b and sign -1.
static void mldsa_pack_bytes(uint8_t *work, const int32_t *poly, uint32_t width, int32_t base, int32_t sign)
{
    uint8_t *const bytes = mldsa_bytes_clear(work, width);
    for (uint32_t at = 0u; at < MLDSA_N; at++)
    {
        mldsa_bits_put(bytes, at * width, (uint32_t)(base + sign * poly[at]));
    }
}

// Algorithms 16 and 17 into @p dst.
static void mldsa_pack(uint8_t *work, uint8_t *dst, const int32_t *poly, uint32_t width, int32_t base, int32_t sign)
{
    mldsa_pack_bytes(work, poly, width, base, sign);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = MLDSA_BYTES(work), .bytes = 32u * width);
}

// Algorithms 18 and 19 from the buffer of the borrow.
static void mldsa_unpack_bytes(const uint8_t *bytes, uint32_t width, int32_t base, int32_t sign, int32_t *poly)
{
    for (uint32_t at = 0u; at < MLDSA_N; at++)
    {
        poly[at] = sign * ((int32_t)mldsa_bits_get(bytes, at * width, width) - base);
    }
}

// Algorithms 18 and 19 from @p src. The field goes into the buffer first. Thus no read passes the end of @p src.
static void mldsa_unpack(uint8_t *work, const uint8_t *src, uint32_t width, int32_t base, int32_t sign, int32_t *poly)
{
    uint8_t *const bytes = MLDSA_BYTES(work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bytes, .src = src, .bytes = 32u * width);
    mldsa_unpack_bytes(bytes, width, base, sign, poly);
}

// --- the XOFs ---------------------------------------------------------------------

static void mldsa_begin(uint8_t *sponge, uint32_t rate)
{
    Sha3V.stream_args.rate = rate;
    Sha3V.stream_args.domain = PROTOCORE_KECCAK_DOMAIN_SHAKE;
    Sha3.stream_begin(sponge);
}

static void mldsa_feed(uint8_t *sponge, const uint8_t *in, size_t len)
{
    Sha3V.feed_args.in = in;
    Sha3V.feed_args.inlen = len;
    Sha3.stream_feed(sponge);
}

static void mldsa_squeeze(uint8_t *sponge, uint8_t *out, size_t len)
{
    Sha3V.squeeze_args.out = out;
    Sha3V.squeeze_args.outlen = len;
    Sha3.squeeze(sponge);
}

// Close the stream and squeeze @p len octets.
static void mldsa_end(uint8_t *sponge, uint8_t *out, size_t len)
{
    Sha3.stream_close(sponge);
    mldsa_squeeze(sponge, out, len);
}

// Two octets of @p value, least significant first, in the nonce place.
static uint8_t *mldsa_nonce(uint8_t *work, uint32_t first, uint32_t second)
{
    uint8_t *const nonce = MLDSA_NONCE(work);
    nonce[0] = (uint8_t)first;
    nonce[1] = (uint8_t)second;
    return nonce;
}

// Algorithm 30: RejNTTPoly(rho || column || row), the entry A[row][column] in the NTT domain.
static void mldsa_rej_ntt(uint8_t *work, const uint8_t *rho, uint32_t row, uint32_t column, int32_t *poly)
{
    uint8_t *const sponge = MLDSA_SPONGE(work);
    uint8_t *const block = MLDSA_BYTES(work);
    mldsa_begin(sponge, KECCAK_RATE_SHAKE128);
    mldsa_feed(sponge, rho, MLDSA_RHO_LEN);
    mldsa_feed(sponge, mldsa_nonce(work, column, row), 2u);
    Sha3.stream_close(sponge);
    uint32_t count = 0u;
    while (count < MLDSA_N)
    {
        // 168 octets hold 56 candidates. Thus no candidate crosses a block. Algorithm 14 reads 3 octets, little-endian,
        // with the top bit clear. The word of 4 octets at the last candidate stays in the buffer.
        mldsa_squeeze(sponge, block, KECCAK_RATE_SHAKE128);
        uint32_t at = 0u;
        while (at < KECCAK_RATE_SHAKE128 && count < MLDSA_N)
        {
            const uint32_t value =
                (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = block + at, .width = MMGR_ENDIAN_32) &
                0x7FFFFFu;
            if (value < (uint32_t)MLDSA_Q)
            {
                poly[count] = (int32_t)value;
                count++;
            }
            at += 3u;
        }
    }
}

// Algorithm 15: CoeffFromHalfByte. It puts one coefficient at @p count, or none, and gives the next count.
static uint32_t mldsa_eta_take(const MlDsaParam *param, uint32_t half, int32_t *poly, uint32_t count)
{
    if (param->eta == 2u)
    {
        if (half < 15u)
        {
            // half mod 5, as half - floor(half * 205 / 1024) * 5, for half below 15.
            poly[count] = 2 - (int32_t)(half - ((205u * half) >> 10) * 5u);
            return count + 1u;
        }
        return count;
    }
    if (half < 9u)
    {
        poly[count] = 4 - (int32_t)half;
        return count + 1u;
    }
    return count;
}

// Algorithm 31: RejBoundedPoly(rho' || index), one polynomial of s1 or s2.
static void mldsa_rej_eta(uint8_t *work, const MlDsaParam *param, const uint8_t *rhop, uint32_t index, int32_t *poly)
{
    uint8_t *const sponge = MLDSA_SPONGE(work);
    uint8_t *const block = MLDSA_BYTES(work);
    mldsa_begin(sponge, KECCAK_RATE_SHAKE256);
    mldsa_feed(sponge, rhop, MLDSA_RHOP_LEN);
    mldsa_feed(sponge, mldsa_nonce(work, index & 0xFFu, index >> 8), 2u);
    Sha3.stream_close(sponge);
    uint32_t count = 0u;
    while (count < MLDSA_N)
    {
        mldsa_squeeze(sponge, block, KECCAK_RATE_SHAKE256);
        uint32_t at = 0u;
        while (at < KECCAK_RATE_SHAKE256 && count < MLDSA_N)
        {
            count = mldsa_eta_take(param, block[at] & 0x0Fu, poly, count);
            if (count < MLDSA_N)
            {
                count = mldsa_eta_take(param, (uint32_t)block[at] >> 4, poly, count);
            }
            at++;
        }
    }
}

// Algorithm 34: one polynomial of ExpandMask(rho'', index), from the rho'' in the borrow.
static void mldsa_mask(uint8_t *work, const MlDsaParam *param, uint32_t index, int32_t *poly)
{
    uint8_t *const sponge = MLDSA_SPONGE(work);
    uint8_t *const bytes = MLDSA_BYTES(work);
    mldsa_begin(sponge, KECCAK_RATE_SHAKE256);
    mldsa_feed(sponge, MLDSA_RHOPP(work), 64u);
    mldsa_feed(sponge, mldsa_nonce(work, index & 0xFFu, index >> 8), 2u);
    mldsa_end(sponge, bytes, 32u * param->z_bits);
    mldsa_unpack_bytes(bytes, param->z_bits, param->gamma1, -1, poly);
}

// Algorithm 29: SampleInBall(c~), with tau coefficients of +1 or -1.
static void mldsa_ball(uint8_t *work, const MlDsaParam *param, const uint8_t *ctilde, int32_t *poly)
{
    uint8_t *const sponge = MLDSA_SPONGE(work);
    uint8_t *const bytes = MLDSA_BYTES(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = poly, .val = 0, .bytes = MLDSA_POLY_BYTES);
    mldsa_begin(sponge, KECCAK_RATE_SHAKE256);
    mldsa_feed(sponge, ctilde, param->ctilde_len);
    mldsa_end(sponge, bytes, 8u);
    // The first 8 octets are the signs: h = BytesToBits(s), and bit i of h is bit i of the little-endian word.
    uint64_t signs = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = bytes, .width = MMGR_ENDIAN_64);
    for (uint32_t at = MLDSA_N - param->tau; at < MLDSA_N; at++)
    {
        uint32_t pick = at + 1u;
        while (pick > at)
        {
            mldsa_squeeze(sponge, bytes + 8u, 1u);
            pick = bytes[8];
        }
        poly[at] = poly[pick];
        poly[pick] = 1 - 2 * (int32_t)(signs & 1u);
        signs >>= 1;
    }
}

// Algorithm 28: w1Encode of one row, from w in [0, q), to the buffer of the borrow. Its length is 32 * w1_bits.
static void mldsa_w1_encode(uint8_t *work, const MlDsaParam *param, const int32_t *poly, embed_bool high_bits)
{
    uint8_t *const bytes = mldsa_bytes_clear(work, param->w1_bits);
    for (uint32_t at = 0u; at < MLDSA_N; at++)
    {
        int32_t high = poly[at];
        if (high_bits)
        {
            int32_t low = 0;
            high = mldsa_decompose(param, poly[at], &low);
        }
        mldsa_bits_put(bytes, at * param->w1_bits, (uint32_t)high);
    }
}

// --- the message ----------------------------------------------------------------------

// mu = H(tr || M', 64) (Algorithms 7 and 8, with M' of Algorithms 2 to 5), or the mu of the caller. The pre-hash form
// refuses a hash below lambda bits of strength (FIPS 204 sec 5.4). lambda is 4 * |c~|.
static embed_bool mldsa_mu(uint8_t *work, const MlDsaParam *param, const uint8_t *tr, const MlDsaMessage *message)
{
    if (!message->msg && message->msg_len > 0u)
    {
        return EMBED_FALSE;
    }
    uint8_t *const mu = MLDSA_MU(work);
    if (message->form == PROTOCORE_MLDSA_MU)
    {
        if (message->msg_len != PROTOCORE_MLDSA_MU_BYTES)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mu, .src = message->msg, .bytes = PROTOCORE_MLDSA_MU_BYTES);
        return EMBED_TRUE;
    }
    uint8_t *const head = MLDSA_NONCE(work);
    size_t head_len = 0u;
    size_t ctx_len = 0u;
    const uint8_t *tail = message->msg;
    size_t tail_len = message->msg_len;
    embed_bool hashed = EMBED_TRUE;
    if (message->form == PROTOCORE_MLDSA_PURE || message->form == PROTOCORE_MLDSA_PREHASH)
    {
        if (message->ctx_len > PROTOCORE_MLDSA_CTX_MAX || (!message->ctx && message->ctx_len > 0u))
        {
            return EMBED_FALSE;
        }
        head[0] = (uint8_t)(message->form == PROTOCORE_MLDSA_PREHASH);
        head[1] = (uint8_t)message->ctx_len;
        head_len = 2u;
        ctx_len = message->ctx_len;
        if (message->form == PROTOCORE_MLDSA_PREHASH)
        {
            if (protocore_pqc_prehash_strength(message->hash) < 4u * param->ctilde_len)
            {
                return EMBED_FALSE;
            }
            // The polynomials hold nothing yet. Thus the pre-hash runs in them. A pre-hash that fails gives no mu.
            tail_len = 0u;
            hashed = protocore_pqc_prehash(MLDSA_POLY_AREA(work), message->hash, message->msg, message->msg_len,
                                           MLDSA_PREHASH(work), &tail_len);
            tail = MLDSA_PREHASH(work);
        }
    }
    else if (message->form != PROTOCORE_MLDSA_INTERNAL)
    {
        return EMBED_FALSE;
    }
    uint8_t *const hash = MLDSA_HASH(work);
    mldsa_begin(hash, KECCAK_RATE_SHAKE256);
    mldsa_feed(hash, tr, MLDSA_TR_LEN);
    mldsa_feed(hash, head, head_len);
    mldsa_feed(hash, message->ctx, ctx_len);
    mldsa_feed(hash, tail, tail_len);
    mldsa_end(hash, mu, PROTOCORE_MLDSA_MU_BYTES);
    return hashed;
}

// --- key generation -----------------------------------------------------------------------

// tr = H(pk, 64) into the borrow.
static void mldsa_tr(uint8_t *work, const MlDsaParam *param, const uint8_t *pk)
{
    uint8_t *const hash = MLDSA_HASH(work);
    mldsa_begin(hash, KECCAK_RATE_SHAKE256);
    mldsa_feed(hash, pk, param->pk_len);
    mldsa_end(hash, MLDSA_TR(work), MLDSA_TR_LEN);
}

// Row @p row of t = NTT^-1(A o NTT(s1)) + s2, then (t1, t0) = Power2Round(t) (Algorithms 6 and 35). The first l
// polynomials hold NTT(s1). @p acc gets t0, and @p entry gets t1.
static void mldsa_t_row(uint8_t *work, const MlDsaParam *param, const uint8_t *rho, uint32_t row, int32_t *acc,
                        int32_t *entry, const int32_t *s2)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = acc, .val = 0, .bytes = MLDSA_POLY_BYTES);
    for (uint32_t column = 0u; column < param->l; column++)
    {
        mldsa_rej_ntt(work, rho, row, column, entry);
        mldsa_mul_acc(acc, entry, MLDSA_POLY(work, column));
    }
    mldsa_reduce_invntt(acc);
    for (uint32_t at = 0u; at < MLDSA_N; at++)
    {
        // t1 = (t + 2^12 - 1) >> 13, and t0 = t - t1 * 2^13.
        const int32_t value = mldsa_freeze(acc[at] + s2[at]);
        const int32_t high = (value + MLDSA_D_HALF - 1) >> 13;
        acc[at] = value - high * MLDSA_D_SCALE;
        entry[at] = high;
    }
}

embed_bool protocore_mldsa_keygen_internal(uint8_t *work, uint8_t set, const uint8_t *seed, uint8_t *pk, uint8_t *sk)
{
    if (!work || !seed || !pk || !sk || set > PROTOCORE_MLDSA_87)
    {
        return EMBED_FALSE;
    }
    const MlDsaParam *const param = &MLDSA_PARAMS[set];
    const uint32_t eta_bytes = 32u * param->eta_bits;

    // (rho, rho', K) = H(xi || k || l, 128).
    uint8_t *const seeds = MLDSA_SEEDS(work);
    uint8_t *const hash = MLDSA_HASH(work);
    mldsa_begin(hash, KECCAK_RATE_SHAKE256);
    mldsa_feed(hash, seed, PROTOCORE_MLDSA_SEED_BYTES);
    mldsa_feed(hash, mldsa_nonce(work, param->k, param->l), 2u);
    mldsa_end(hash, seeds, 128u);
    const uint8_t *const rho = seeds;
    const uint8_t *const rhop = seeds + MLDSA_RHO_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pk, .src = rho, .bytes = MLDSA_RHO_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sk, .src = rho, .bytes = MLDSA_RHO_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sk + MLDSA_RHO_LEN, .src = rhop + MLDSA_RHOP_LEN, .bytes = MLDSA_KEY_LEN);

    uint8_t *const packed_s1 = sk + MLDSA_SK_HEAD;
    uint8_t *const packed_s2 = packed_s1 + (size_t)param->l * eta_bytes;
    uint8_t *const packed_t0 = packed_s2 + (size_t)param->k * eta_bytes;
    for (uint32_t column = 0u; column < param->l; column++)
    {
        int32_t *const s1 = MLDSA_POLY(work, column);
        mldsa_rej_eta(work, param, rhop, column, s1);
        mldsa_pack(work, packed_s1 + column * eta_bytes, s1, param->eta_bits, param->eta, -1);
        mldsa_ntt(s1);
    }

    int32_t *const acc = MLDSA_POLY(work, param->l);
    int32_t *const entry = MLDSA_POLY(work, param->l + 1u);
    int32_t *const s2 = MLDSA_POLY(work, param->l + 2u);
    for (uint32_t row = 0u; row < param->k; row++)
    {
        mldsa_rej_eta(work, param, rhop, param->l + row, s2);
        mldsa_pack(work, packed_s2 + row * eta_bytes, s2, param->eta_bits, param->eta, -1);
        mldsa_t_row(work, param, rho, row, acc, entry, s2);
        mldsa_pack(work, pk + MLDSA_RHO_LEN + row * MLDSA_T1_BYTES, entry, MLDSA_T1_BITS, 0, 1);
        mldsa_pack(work, packed_t0 + row * MLDSA_T0_BYTES, acc, MLDSA_T0_BITS, MLDSA_D_HALF, -1);
    }

    // tr = H(pk, 64).
    mldsa_tr(work, param, pk);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sk + MLDSA_RHO_LEN + MLDSA_KEY_LEN, .src = MLDSA_TR(work),
               .bytes = MLDSA_TR_LEN);
    return EMBED_TRUE;
}

embed_bool protocore_mldsa_keygen(uint8_t *work, uint8_t set, uint8_t *pk, uint8_t *sk, uint8_t *seed_out)
{
    if (!work || !pk || !sk || set > PROTOCORE_MLDSA_87)
    {
        return EMBED_FALSE;
    }
    uint8_t *const seed = MLDSA_XI(work);
    if (!HmacDrbg.draw(protocore_hmac_drbg_span(), seed, PROTOCORE_MLDSA_SEED_BYTES))
    {
        return EMBED_FALSE;
    }
    if (seed_out)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed_out, .src = seed, .bytes = PROTOCORE_MLDSA_SEED_BYTES);
    }
    return protocore_mldsa_keygen_internal(work, set, seed, pk, sk);
}

// Unpack one polynomial of s1 or s2 from @p packed. EMBED_FALSE when a coefficient is outside [-eta, eta].
static embed_bool mldsa_unpack_eta(uint8_t *work, const MlDsaParam *param, const uint8_t *packed, int32_t *poly)
{
    mldsa_unpack(work, packed, param->eta_bits, param->eta, -1, poly);
    return mldsa_norm_below(poly, (int32_t)param->eta + 1);
}

embed_bool protocore_mldsa_key_check(uint8_t *work, uint8_t set, const uint8_t *sk, uint8_t *pk)
{
    if (!work || !sk || !pk || set > PROTOCORE_MLDSA_87)
    {
        return EMBED_FALSE;
    }
    const MlDsaParam *const param = &MLDSA_PARAMS[set];
    const uint32_t eta_bytes = 32u * param->eta_bits;
    const uint8_t *const packed_s1 = sk + MLDSA_SK_HEAD;
    const uint8_t *const packed_s2 = packed_s1 + (size_t)param->l * eta_bytes;
    const uint8_t *const packed_t0 = packed_s2 + (size_t)param->k * eta_bytes;
    for (uint32_t column = 0u; column < param->l; column++)
    {
        int32_t *const s1 = MLDSA_POLY(work, column);
        if (!mldsa_unpack_eta(work, param, packed_s1 + column * eta_bytes, s1))
        {
            return EMBED_FALSE;
        }
        mldsa_ntt(s1);
    }

    // t again from rho, s1 and s2. Its low bits must be the t0 of sk, and H(pk) must be the tr of sk.
    int32_t *const acc = MLDSA_POLY(work, param->l);
    int32_t *const entry = MLDSA_POLY(work, param->l + 1u);
    int32_t *const s2 = MLDSA_POLY(work, param->l + 2u);
    embed_bool agree = EMBED_TRUE;
    for (uint32_t row = 0u; row < param->k; row++)
    {
        if (!mldsa_unpack_eta(work, param, packed_s2 + row * eta_bytes, s2))
        {
            return EMBED_FALSE;
        }
        mldsa_t_row(work, param, sk, row, acc, entry, s2);
        mldsa_pack(work, pk + MLDSA_RHO_LEN + row * MLDSA_T1_BYTES, entry, MLDSA_T1_BITS, 0, 1);
        mldsa_pack_bytes(work, acc, MLDSA_T0_BITS, MLDSA_D_HALF, -1);
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = MLDSA_BYTES(work), .other = packed_t0 + row * MLDSA_T0_BYTES,
                       .bytes = MLDSA_T0_BYTES) != 0)
        {
            agree = EMBED_FALSE;
        }
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pk, .src = sk, .bytes = MLDSA_RHO_LEN);
    mldsa_tr(work, param, pk);
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = MLDSA_TR(work), .other = sk + MLDSA_RHO_LEN + MLDSA_KEY_LEN,
                   .bytes = MLDSA_TR_LEN) != 0)
    {
        agree = EMBED_FALSE;
    }
    return agree;
}

// --- signature ----------------------------------------------------------------------------------

// One pass of the loop of Algorithm 7 at kappa. EMBED_FALSE when it rejects.
static embed_bool mldsa_sign_attempt(uint8_t *work, const MlDsaParam *param, const uint8_t *sk, uint32_t kappa,
                                     uint8_t *sig)
{
    const uint32_t eta_bytes = 32u * param->eta_bits;
    const uint32_t z_bytes = 32u * param->z_bits;
    const uint8_t *const packed_s1 = sk + MLDSA_SK_HEAD;
    const uint8_t *const packed_s2 = packed_s1 + (size_t)param->l * eta_bytes;
    const uint8_t *const packed_t0 = packed_s2 + (size_t)param->k * eta_bytes;
    int32_t *const chat = MLDSA_POLY(work, param->k);
    int32_t *const first = MLDSA_POLY(work, param->k + 1u);
    int32_t *const second = MLDSA_POLY(work, param->k + 2u);

    // w = NTT^-1(A o NTT(y)), one column of A at a time into the k rows of w.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = MLDSA_POLY_AREA(work), .val = 0,
               .bytes = (size_t)param->k * MLDSA_POLY_BYTES);
    for (uint32_t column = 0u; column < param->l; column++)
    {
        mldsa_mask(work, param, kappa + column, first);
        mldsa_ntt(first);
        for (uint32_t row = 0u; row < param->k; row++)
        {
            mldsa_rej_ntt(work, sk, row, column, second);
            mldsa_mul_acc(MLDSA_POLY(work, row), second, first);
        }
    }

    // c~ = H(mu || w1Encode(HighBits(w)), lambda/4).
    uint8_t *const hash = MLDSA_HASH(work);
    mldsa_begin(hash, KECCAK_RATE_SHAKE256);
    mldsa_feed(hash, MLDSA_MU(work), PROTOCORE_MLDSA_MU_BYTES);
    for (uint32_t row = 0u; row < param->k; row++)
    {
        int32_t *const w = MLDSA_POLY(work, row);
        mldsa_reduce_invntt(w);
        for (uint32_t at = 0u; at < MLDSA_N; at++)
        {
            w[at] = mldsa_caddq(w[at]);
        }
        mldsa_w1_encode(work, param, w, EMBED_TRUE);
        mldsa_feed(hash, MLDSA_BYTES(work), 32u * param->w1_bits);
    }
    mldsa_end(hash, MLDSA_CTILDE(work), param->ctilde_len);
    mldsa_ball(work, param, MLDSA_CTILDE(work), chat);
    mldsa_ntt(chat);

    // z = y + c s1, one polynomial at a time, packed as it passes.
    uint8_t *const packed_z = sig + param->ctilde_len;
    for (uint32_t column = 0u; column < param->l; column++)
    {
        mldsa_unpack(work, packed_s1 + column * eta_bytes, param->eta_bits, param->eta, -1, second);
        mldsa_ntt(second);
        mldsa_mul(second, chat, second);
        mldsa_invntt(second);
        mldsa_mask(work, param, kappa + column, first);
        for (uint32_t at = 0u; at < MLDSA_N; at++)
        {
            first[at] = mldsa_reduce32(first[at] + second[at]);
        }
        if (!mldsa_norm_below(first, param->gamma1 - param->beta))
        {
            return EMBED_FALSE;
        }
        mldsa_pack(work, packed_z + column * z_bytes, first, param->z_bits, param->gamma1, -1);
    }

    // r = w - c s2, the check of r0, the check of c t0, and the hints, one row at a time (Algorithm 20).
    uint8_t *const hints = packed_z + (size_t)param->l * z_bytes;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = hints, .val = 0, .bytes = (size_t)param->omega + param->k);
    uint32_t count = 0u;
    for (uint32_t row = 0u; row < param->k; row++)
    {
        int32_t *const w = MLDSA_POLY(work, row);
        mldsa_unpack(work, packed_s2 + row * eta_bytes, param->eta_bits, param->eta, -1, second);
        mldsa_ntt(second);
        mldsa_mul(second, chat, second);
        mldsa_invntt(second);
        for (uint32_t at = 0u; at < MLDSA_N; at++)
        {
            w[at] = mldsa_freeze(w[at] - second[at]);
            int32_t low = 0;
            (void)mldsa_decompose(param, w[at], &low);
            const int32_t sign = low >> 31;
            if (low - (sign & (low + low)) >= param->gamma2 - param->beta)
            {
                return EMBED_FALSE;
            }
        }
        mldsa_unpack(work, packed_t0 + row * MLDSA_T0_BYTES, MLDSA_T0_BITS, MLDSA_D_HALF, -1, second);
        mldsa_ntt(second);
        mldsa_mul(second, chat, second);
        mldsa_reduce_invntt(second);
        for (uint32_t at = 0u; at < MLDSA_N; at++)
        {
            second[at] = mldsa_reduce32(second[at]);
        }
        if (!mldsa_norm_below(second, param->gamma2))
        {
            return EMBED_FALSE;
        }
        // MakeHint(-c t0, r + c t0): the high bits of r + c t0 differ from those of r.
        for (uint32_t at = 0u; at < MLDSA_N; at++)
        {
            int32_t low = 0;
            const int32_t high = mldsa_decompose(param, w[at], &low);
            const int32_t moved = mldsa_decompose(param, mldsa_freeze(w[at] + second[at]), &low);
            const embed_bool hinted = (embed_bool)(high != moved);
            if (hinted && count >= param->omega)
            {
                return EMBED_FALSE;
            }
            if (hinted)
            {
                hints[count] = (uint8_t)at;
                count++;
            }
        }
        hints[param->omega + row] = (uint8_t)count;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sig, .src = MLDSA_CTILDE(work), .bytes = param->ctilde_len);
    return EMBED_TRUE;
}

embed_bool protocore_mldsa_sign_internal(uint8_t *work, uint8_t set, const uint8_t *sk, const MlDsaMessage *message,
                                         const uint8_t *rnd, uint8_t *sig)
{
    if (!work || !sk || !message || !sig || set > PROTOCORE_MLDSA_87)
    {
        return EMBED_FALSE;
    }
    const MlDsaParam *const param = &MLDSA_PARAMS[set];
    if (!mldsa_mu(work, param, sk + MLDSA_RHO_LEN + MLDSA_KEY_LEN, message))
    {
        return EMBED_FALSE;
    }
    // rho'' = H(K || rnd || mu, 64). The deterministic variant takes rnd as 32 zero octets.
    uint8_t *const zeros = MLDSA_BYTES(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = zeros, .val = 0, .bytes = PROTOCORE_MLDSA_RND_BYTES);
    const uint8_t *random = zeros;
    if (rnd)
    {
        random = rnd;
    }
    uint8_t *const hash = MLDSA_HASH(work);
    mldsa_begin(hash, KECCAK_RATE_SHAKE256);
    mldsa_feed(hash, sk + MLDSA_RHO_LEN, MLDSA_KEY_LEN);
    mldsa_feed(hash, random, PROTOCORE_MLDSA_RND_BYTES);
    mldsa_feed(hash, MLDSA_MU(work), PROTOCORE_MLDSA_MU_BYTES);
    mldsa_end(hash, MLDSA_RHOPP(work), 64u);

    // The nonce of ExpandMask is 16 bits. Thus kappa stays below 2^16, and the call refuses past it.
    for (uint32_t kappa = 0u; kappa + param->l <= MLDSA_KAPPA_MAX; kappa += param->l)
    {
        if (mldsa_sign_attempt(work, param, sk, kappa, sig))
        {
            return EMBED_TRUE;
        }
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = sig, .val = 0, .bytes = param->sig_len);
    return EMBED_FALSE;
}

embed_bool protocore_mldsa_sign(uint8_t *work, uint8_t set, const uint8_t *sk, const MlDsaMessage *message,
                                uint8_t *sig)
{
    if (!work || !sk || !message || !sig || set > PROTOCORE_MLDSA_87)
    {
        return EMBED_FALSE;
    }
    uint8_t *const rnd = MLDSA_RND(work);
    if (!HmacDrbg.draw(protocore_hmac_drbg_span(), rnd, PROTOCORE_MLDSA_RND_BYTES))
    {
        return EMBED_FALSE;
    }
    return protocore_mldsa_sign_internal(work, set, sk, message, rnd, sig);
}

// --- verification ------------------------------------------------------------------------------------

// Algorithm 21: the checks of HintBitUnpack. The indexes of each row rise, and the octets past the last are zero.
static embed_bool mldsa_hints_valid(const MlDsaParam *param, const uint8_t *hints)
{
    uint32_t index = 0u;
    for (uint32_t row = 0u; row < param->k; row++)
    {
        const uint32_t last = hints[param->omega + row];
        if (last < index || last > param->omega)
        {
            return EMBED_FALSE;
        }
        const uint32_t first = index;
        while (index < last)
        {
            if (index > first && hints[index - 1u] >= hints[index])
            {
                return EMBED_FALSE;
            }
            index++;
        }
    }
    while (index < param->omega)
    {
        if (hints[index] != 0u)
        {
            return EMBED_FALSE;
        }
        index++;
    }
    return EMBED_TRUE;
}

embed_bool protocore_mldsa_mu(uint8_t *work, uint8_t set, const uint8_t *pk, size_t pk_len, const MlDsaMessage *message,
                              uint8_t *mu)
{
    if (!work || !pk || !message || !mu || set > PROTOCORE_MLDSA_87)
    {
        return EMBED_FALSE;
    }
    const MlDsaParam *const param = &MLDSA_PARAMS[set];
    if (pk_len != param->pk_len || (message->form != PROTOCORE_MLDSA_PURE && message->form != PROTOCORE_MLDSA_PREHASH))
    {
        return EMBED_FALSE;
    }
    mldsa_tr(work, param, pk);
    if (!mldsa_mu(work, param, MLDSA_TR(work), message))
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mu, .src = MLDSA_MU(work), .bytes = PROTOCORE_MLDSA_MU_BYTES);
    return EMBED_TRUE;
}

embed_bool protocore_mldsa_verify(uint8_t *work, uint8_t set, const uint8_t *pk, size_t pk_len,
                                  const MlDsaMessage *message, const uint8_t *sig, size_t sig_len)
{
    if (!work || !pk || !message || !sig || set > PROTOCORE_MLDSA_87)
    {
        return EMBED_FALSE;
    }
    const MlDsaParam *const param = &MLDSA_PARAMS[set];
    // FIPS 204 sec 6.3: a pk or a sig of another length is false.
    if (pk_len != param->pk_len || sig_len != param->sig_len)
    {
        return EMBED_FALSE;
    }
    const uint32_t z_bytes = 32u * param->z_bits;
    const uint8_t *const packed_z = sig + param->ctilde_len;
    const uint8_t *const hints = packed_z + (size_t)param->l * z_bytes;
    if (!mldsa_hints_valid(param, hints))
    {
        return EMBED_FALSE;
    }
    int32_t *const acc = MLDSA_POLY(work, 0u);
    int32_t *const entry = MLDSA_POLY(work, 1u);
    int32_t *const z = MLDSA_POLY(work, 2u);
    int32_t *const chat = MLDSA_POLY(work, 3u);
    for (uint32_t column = 0u; column < param->l; column++)
    {
        mldsa_unpack(work, packed_z + column * z_bytes, param->z_bits, param->gamma1, -1, z);
        if (!mldsa_norm_below(z, param->gamma1 - param->beta))
        {
            return EMBED_FALSE;
        }
    }

    // tr = H(pk, 64), then mu.
    mldsa_tr(work, param, pk);
    if (!mldsa_mu(work, param, MLDSA_TR(work), message))
    {
        return EMBED_FALSE;
    }
    uint8_t *const hash = MLDSA_HASH(work);
    mldsa_ball(work, param, sig, chat);
    mldsa_ntt(chat);

    // w' = NTT^-1(A o NTT(z) - NTT(c) o NTT(t1 * 2^d)), one row at a time. UseHint, then hash the row.
    mldsa_begin(hash, KECCAK_RATE_SHAKE256);
    mldsa_feed(hash, MLDSA_MU(work), PROTOCORE_MLDSA_MU_BYTES);
    uint32_t first = 0u;
    for (uint32_t row = 0u; row < param->k; row++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = acc, .val = 0, .bytes = MLDSA_POLY_BYTES);
        for (uint32_t column = 0u; column < param->l; column++)
        {
            mldsa_rej_ntt(work, pk, row, column, entry);
            mldsa_unpack(work, packed_z + column * z_bytes, param->z_bits, param->gamma1, -1, z);
            mldsa_ntt(z);
            mldsa_mul_acc(acc, entry, z);
        }
        mldsa_unpack(work, pk + MLDSA_RHO_LEN + row * MLDSA_T1_BYTES, MLDSA_T1_BITS, 0, 1, entry);
        for (uint32_t at = 0u; at < MLDSA_N; at++)
        {
            entry[at] *= MLDSA_D_SCALE;
        }
        mldsa_ntt(entry);
        mldsa_mul(entry, chat, entry);
        for (uint32_t at = 0u; at < MLDSA_N; at++)
        {
            acc[at] -= entry[at];
        }
        mldsa_reduce_invntt(acc);
        const uint32_t last = hints[param->omega + row];
        uint32_t index = first;
        for (uint32_t at = 0u; at < MLDSA_N; at++)
        {
            uint32_t hint = 0u;
            if (index < last && hints[index] == at)
            {
                hint = 1u;
                index++;
            }
            acc[at] = mldsa_use_hint(param, mldsa_caddq(acc[at]), hint);
        }
        first = last;
        mldsa_w1_encode(work, param, acc, EMBED_FALSE);
        mldsa_feed(hash, MLDSA_BYTES(work), 32u * param->w1_bits);
    }
    mldsa_end(hash, MLDSA_CTILDE(work), param->ctilde_len);
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = MLDSA_CTILDE(work), .other = sig, .bytes = param->ctilde_len) != 0)
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

embed_bool protocore_mldsa_sizes(uint8_t set, size_t *pk_len, size_t *sk_len, size_t *sig_len)
{
    if (set > PROTOCORE_MLDSA_87)
    {
        return EMBED_FALSE;
    }
    const MlDsaParam *const param = &MLDSA_PARAMS[set];
    if (pk_len)
    {
        *pk_len = param->pk_len;
    }
    if (sk_len)
    {
        *sk_len = param->sk_len;
    }
    if (sig_len)
    {
        *sig_len = param->sig_len;
    }
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_MLDSA
