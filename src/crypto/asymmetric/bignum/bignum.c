// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file bignum.c
 * @brief 2048-bit big-integer arithmetic implementation (see bignum.h).
 *
 * The group-14 prime and generator, the big-endian conversions, the limb compare the backends share,
 * the RFC 4253 §8 DH check, and the entry that hands a modular exponentiation to the linked backend.
 *
 * The context is this file's. The module's own borrow is split by offset into the operands an entry
 * stages for its helpers and the p-1 the DH check compares against.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_BIGNUM

#include "crypto/asymmetric/bignum/bignum.h"
#include "memoria_operor/memoria_operor.h"

EMBED_BEGIN_DECLS

// The one definition of BignumCtx - private to this TU. It sits at BIGNUM_OFF_CTX in the caller's
// borrow. Thus its size never leaves this file and no consumer can name it. An entry stages its operands
// here and the helpers below read them. Thus a helper carries one parameter.
//
// Only what is not derivable: p-1 lives at a fixed offset in the caller's borrow. Thus a macro computes
// it from the pointer and not the context storing it.
typedef struct BignumCtx
{
    const uint32_t *a;            ///< left magnitude a compare reads
    const uint32_t *b;            ///< right magnitude a compare reads
    int n;                        ///< limbs the compare spans
    int sign;                     ///< sign of a - b the compare left: -1, 0 or 1
    protocore_bignum *out;        ///< where a modexp result lands
    const protocore_bignum *base; ///< the modexp base
    const protocore_bignum *exp;  ///< the modexp exponent
} BignumCtx;

// The caller's borrow, split: the staged operands, then the p-1 the DH check builds and compares
// against. p-1 is 256 bytes and is built per call. So it lives here and not on the stack.
#define BIGNUM_OFF_CTX 0u
#define BIGNUM_OFF_PM1 (BIGNUM_OFF_CTX + sizeof(struct BignumCtx))
EMBED_STATIC_ASSERT(BIGNUM_OFF_PM1 + sizeof(protocore_bignum) <= PROTOCORE_BIGNUM_BORROW,
                    "PROTOCORE_BIGNUM_BORROW is short of the staged operands and p-1 - raise it in "
                    "protocore_config.h, which sums it into the secure arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    BIGNUM_OFF_PM1 % _Alignof(protocore_bignum) == 0,
    "BIGNUM_OFF_PM1 is not a multiple of alignof(protocore_bignum) - BIGNUM_PM1() would return a misaligned "
    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define BIGNUM_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const struct BignumCtx *)(const void *)((w) + BIGNUM_OFF_CTX),                               \
        default: (struct BignumCtx *)(void *)((w) + BIGNUM_OFF_CTX))
#define BIGNUM_PM1(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const protocore_bignum *)(const void *)((w) + BIGNUM_OFF_PM1),                               \
        default: (protocore_bignum *)(void *)((w) + BIGNUM_OFF_PM1))

// ---------------------------------------------------------------------------
// Group-14 prime and generator (RFC 3526, §3)
// Little-endian 32-bit limbs: d[0] = least significant.
// ---------------------------------------------------------------------------

const protocore_bignum group14_p = {{
    // 2048-bit MODP group-14 prime
    0xFFFFFFFFu, 0xFFFFFFFFu, 0x8AACaa68u, 0x15728E5Au, 0x98FA0510u, 0x15D22618u, 0xEA956AE5u, 0x3995497Cu,
    0x95581718u, 0xDE2BCBF6u, 0x6F4C52C9u, 0xB5C55DF0u, 0xEC07A28Fu, 0x9B2783A2u, 0x180E8603u, 0xE39E772Cu,
    0x2E36CE3Bu, 0x32905E46u, 0xCA18217Cu, 0xF1746C08u, 0x4ABC9804u, 0x670C354Eu, 0x7096966Du, 0x9ED52907u,
    0x208552BBu, 0x1C62F356u, 0xDCA3AD96u, 0x83655D23u, 0xFD24CF5Fu, 0x69163FA8u, 0x1C55D39Au, 0x98DA4836u,
    0xA163BF05u, 0xC2007CB8u, 0xECE45B3Du, 0x49286651u, 0x7C4B1FE6u, 0xAE9F2411u, 0x5A899FA5u, 0xEE386BFBu,
    0xF406B7EDu, 0x0BFF5CB6u, 0xA637ED6Bu, 0xF44C42E9u, 0x625E7EC6u, 0xE485B576u, 0x6D51C245u, 0x4FE1356Du,
    0xF25F1437u, 0x302B0A6Du, 0xCD3A431Bu, 0xEF9519B3u, 0x8E3404DDu, 0x514A0879u, 0x3B139B22u, 0x020BBEa6u,
    0x8A67CC74u, 0x29024E08u, 0x80DC1CD1u, 0xC4C6628Bu, 0x2168C234u, 0xC90FDAA2u, 0xFFFFFFFFu, 0xFFFFFFFFu,
}};

const protocore_bignum group14_g = {{
    2u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
}};

// ---------------------------------------------------------------------------
// Shared with the backends
// ---------------------------------------------------------------------------

int bn_cmp_raw(const uint32_t *a, const uint32_t *b, int n)
{
    for (int i = n - 1; i >= 0; i--)
    {
        if (a[i] < b[i])
        {
            return -1;
        }
        if (a[i] > b[i])
        {
            return 1;
        }
    }
    return 0;
}

uint32_t bn_csub_ct(uint32_t *a, const uint32_t *m, uint32_t top, int n)
{
    // The first pass finds the borrow of a - m and writes nothing.
    uint64_t borrow = 0u;
    for (int i = 0; i < n; i++)
    {
        const uint64_t difference = (uint64_t)a[i] - m[i] - borrow;
        borrow = (difference >> 32) & 1u;
    }
    // The subtract runs where top is nonzero or where a - m leaves no borrow.
    const uint32_t top_set = (top | (0u - top)) >> 31;
    const uint32_t subtract_mask = 0u - (top_set | ((uint32_t)borrow ^ 1u));
    borrow = 0u;
    for (int i = 0; i < n; i++)
    {
        const uint64_t difference = (uint64_t)a[i] - (m[i] & subtract_mask) - borrow;
        a[i] = (uint32_t)difference;
        borrow = (difference >> 32) & 1u;
    }
    return (uint32_t)borrow;
}

void bn_select_ct(uint32_t *dst, const uint32_t *src, uint32_t bit, int n)
{
    const uint32_t select_mask = 0u - (bit & 1u);
    for (int i = 0; i < n; i++)
    {
        dst[i] ^= (dst[i] ^ src[i]) & select_mask;
    }
}

// --- the helpers, over the staged operands ---------------------------------

// Order the staged magnitudes, leaving the sign of a - b in the context.
static void bignum_order(uint8_t *work)
{
    struct BignumCtx *ctx = BIGNUM_CTX(work);
    ctx->sign = bn_cmp_raw(ctx->a, ctx->b, ctx->n);
}

// Hand the staged operands to the backend the vendor linked.
static void bignum_expmod(uint8_t *work)
{
    struct BignumCtx *ctx = BIGNUM_CTX(work);
    bn_expmod_group14(ctx->out, ctx->base, ctx->exp);
}

// --- the entries -----------------------------------------------------------

void protocore_bignum_from_bytes(const uint8_t *work)
{
    (void)work;
    BignumV.ok = EMBED_FALSE;
    if (!BignumV.from_bytes_args.out || !BignumV.from_bytes_args.bytes)
    {
        return;
    }
    protocore_bignum *out = BignumV.from_bytes_args.out;
    const uint8_t *bytes = BignumV.from_bytes_args.bytes;
    const size_t len = BignumV.from_bytes_args.len;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = out->d, .val = 0, .bytes = sizeof(protocore_bignum));
    // bytes are big-endian; map to little-endian limbs.
    size_t blen = len < 256 ? len : 256;
    for (size_t i = 0; i < blen; i++)
    {
        size_t byte_pos = i; // byte i from LSB (bytes[len-1-i] is the i-th byte from the end)
        out->d[byte_pos / 4] |= (uint32_t)bytes[len - 1 - i] << ((byte_pos % 4) * 8);
    }
    BignumV.ok = EMBED_TRUE;
}

void protocore_bignum_to_bytes(const uint8_t *work)
{
    (void)work;
    BignumV.ok = EMBED_FALSE;
    if (!BignumV.to_bytes_args.bytes || !BignumV.to_bytes_args.in)
    {
        return;
    }
    uint8_t *bytes = BignumV.to_bytes_args.bytes;
    const protocore_bignum *in = BignumV.to_bytes_args.in;

    for (int i = 0; i < PROTOCORE_BN_LIMBS; i++)
    {
        uint32_t v = in->d[PROTOCORE_BN_LIMBS - 1 - i];
        bytes[i * 4 + 0] = (uint8_t)(v >> 24);
        bytes[i * 4 + 1] = (uint8_t)(v >> 16);
        bytes[i * 4 + 2] = (uint8_t)(v >> 8);
        bytes[i * 4 + 3] = (uint8_t)(v);
    }
    BignumV.ok = EMBED_TRUE;
}

void protocore_bignum_cmp(uint8_t *work)
{
    BignumV.ok = EMBED_FALSE;
    if (!BignumV.cmp_args.a || !BignumV.cmp_args.b)
    {
        return;
    }
    struct BignumCtx *ctx = BIGNUM_CTX(work);
    ctx->a = BignumV.cmp_args.a->d;
    ctx->b = BignumV.cmp_args.b->d;
    ctx->n = PROTOCORE_BN_LIMBS;
    bignum_order(work);
    BignumV.sign = ctx->sign;
    BignumV.ok = EMBED_TRUE;
}

void protocore_bignum_cmp_raw(uint8_t *work)
{
    BignumV.ok = EMBED_FALSE;
    if (!BignumV.cmp_raw_args.a || !BignumV.cmp_raw_args.b)
    {
        return;
    }
    struct BignumCtx *ctx = BIGNUM_CTX(work);
    ctx->a = BignumV.cmp_raw_args.a;
    ctx->b = BignumV.cmp_raw_args.b;
    ctx->n = BignumV.cmp_raw_args.n;
    bignum_order(work);
    BignumV.sign = ctx->sign;
    BignumV.ok = EMBED_TRUE;
}

void protocore_bignum_is_zero(const uint8_t *work)
{
    (void)work;
    BignumV.ok = EMBED_FALSE;
    BignumV.zero = EMBED_FALSE;
    if (!BignumV.is_zero_args.a)
    {
        return;
    }
    const protocore_bignum *a = BignumV.is_zero_args.a;

    for (int i = 0; i < PROTOCORE_BN_LIMBS; i++)
    {
        if (a->d[i])
        {
            BignumV.ok = EMBED_TRUE;
            return;
        }
    }
    BignumV.zero = EMBED_TRUE;
    BignumV.ok = EMBED_TRUE;
}

void protocore_bignum_expmod_group14(uint8_t *work)
{
    BignumV.ok = EMBED_FALSE;
    if (!BignumV.expmod_args.out || !BignumV.expmod_args.base || !BignumV.expmod_args.exp)
    {
        return;
    }
    struct BignumCtx *ctx = BIGNUM_CTX(work);
    ctx->out = BignumV.expmod_args.out;
    ctx->base = BignumV.expmod_args.base;
    ctx->exp = BignumV.expmod_args.exp;
    bignum_expmod(work);
    BignumV.ok = EMBED_TRUE;
}

// RFC 4253 §8: the received value e (or f) must satisfy 1 < e < p-1.
void protocore_bignum_dh_validate(uint8_t *work)
{
    BignumV.ok = EMBED_FALSE;
    if (!BignumV.validate_args.v)
    {
        return;
    }
    const protocore_bignum *v = BignumV.validate_args.v;
    struct BignumCtx *ctx = BIGNUM_CTX(work);
    protocore_bignum *pm1 = BIGNUM_PM1(work);

    // Must be > 1
    int ok = 0;
    for (int i = 1; i < PROTOCORE_BN_LIMBS; i++)
    {
        if (v->d[i])
        {
            ok = 1;
            break;
        }
    }
    if (!ok && v->d[0] <= 1u)
    {
        return;
    }
    // Must be < p-1
    // p-1: subtract 1 from p
    *pm1 = group14_p;
    pm1->d[0]--;
    ctx->a = v->d;
    ctx->b = pm1->d;
    ctx->n = PROTOCORE_BN_LIMBS;
    bignum_order(work);
    if (ctx->sign >= 0)
    {
        return;
    }
    BignumV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
BignumVars BignumV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_BIGNUM
