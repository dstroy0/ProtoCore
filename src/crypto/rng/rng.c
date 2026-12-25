// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rng.c
 * @brief The generator's seed, and the draw over it - implementation. See rng.h.
 *
 * The context is this file's. The module's own borrow is split by offset into the budget, the seed
 * and its nonce, the ratchet's replacement copy, and the region the nested ChaCha20 runs out of. The
 * seed is key material the caller keeps for the life of the program. Thus those bytes are the span it
 * took once and not storage declared here.
 *
 * A draw takes its keystream under the current seed and replaces the seed from that same keystream
 * before returning. Block 0 supplies the replacement and the caller's bytes start at block 1. Thus no
 * byte is both handed out and kept, and the state that produced a value is gone by the time the
 * value is. Every PROTOCORE_RAND_RESEED_BYTES the seed is redrawn from the platform instead.
 */

#include "protocore_config.h" // the entry point: the enable gate below, the widths, and the platform's entropy source

#if PROTOCORE_ENABLE_RNG

#include "crypto/cipher/chacha20/chacha20.h"
#include "crypto/rng/rng.h"
#include "locus_carcerum/locus_carcerum.h" // mmgr_buf_zero: the wipe the compiler cannot drop
#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.

EMBED_BEGIN_DECLS

// The nonce beside the seed, and the two together as one platform draw.
#define RNG_IV_LEN 8
#define RNG_SEEDED_LEN (PROTOCORE_RAND_SEED_LEN + RNG_IV_LEN)

// The one definition, private to this TU. It sits at RNG_OFF_CTX in the caller's borrow. Thus its size
// never leaves this file and no consumer can name it.
//
// Only what is not derivable: the budget spent since the last platform draw, and whether that draw
// happened. The seed, its nonce and the ratchet copy live at fixed offsets in the borrow. Thus
// macros compute them from the pointer and not the context holding them.
typedef struct
{
    size_t drawn;      ///< bytes handed out since the last platform draw
    embed_bool seeded; ///< whether the seed has been drawn from the platform
} RngCtx;

// The caller's borrow, split: the budget, the seed, its nonce, the ratchet's replacement copy, then
// the region the nested ChaCha20 runs out of. That one is driven through its own namespace. Thus this
// borrow carries a region for it and not naming any term of it.
#define RNG_OFF_CTX 0u
#define RNG_OFF_KEY (RNG_OFF_CTX + sizeof(RngCtx))
#define RNG_OFF_IV (RNG_OFF_KEY + PROTOCORE_RAND_SEED_LEN)
#define RNG_OFF_NEXT (RNG_OFF_IV + RNG_IV_LEN)
#define RNG_OFF_CHACHA (RNG_OFF_NEXT + PROTOCORE_RAND_SEED_LEN)
EMBED_STATIC_ASSERT(RNG_OFF_CHACHA + PROTOCORE_CHACHA20_BORROW <= PROTOCORE_RNG_BORROW,
                    "PROTOCORE_RNG_BORROW is short of the budget, the seed, its nonce, the ratchet copy and "
                    "the nested borrow - raise it in protocore_config.h, which derives "
                    "PROTOCORE_SECURE_ARENA_SIZE from it");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(RNG_OFF_CTX % _Alignof(RngCtx) == 0,
                    "RNG_OFF_CTX is not a multiple of alignof(RngCtx) - RNG_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow. The key and the nonce are adjacent. Thus one
// platform draw of RNG_SEEDED_LEN bytes at RNG_KEY fills both.
#define RNG_CTX(w)                                                                                                     \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const RngCtx *)(const void *)((w) + RNG_OFF_CTX),                                            \
        default: (RngCtx *)(void *)((w) + RNG_OFF_CTX))
#define RNG_KEY(w) ((w) + RNG_OFF_KEY)
#define RNG_IV(w) ((w) + RNG_OFF_IV)
#define RNG_NEXT(w) ((w) + RNG_OFF_NEXT)
#define RNG_CHACHA(w) ((w) + RNG_OFF_CHACHA)

// The one owned instance, private to this TU: the pointer to the bytes this module took for itself.
// A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_RNG_BORROW persistent bytes
} RngOwnCtx;
static RngOwnCtx s_rng;

// One keystream run through the Chacha20 namespace.
static void rng_chacha(uint8_t *work, const uint8_t *key, const uint8_t *iv, uint64_t counter, const uint8_t *in,
                       uint8_t *out, size_t len)
{
    Chacha20.xor_(RNG_CHACHA(work), key, iv, counter, in, out, len);
}

// Redraw the seed and its nonce from the platform, and start the budget over.
static void rng_platform_seed(uint8_t *work)
{
    RngCtx *ctx = RNG_CTX(work);
    protocore_platform_rand_fill(RNG_KEY(work), RNG_SEEDED_LEN);
    ctx->drawn = 0;
    ctx->seeded = EMBED_TRUE;
}

// --- the program's shared generator, beside the namespace not on it ---------

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(rng_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_RNG_BORROW));
LocusCarcerum(rng_span_site, MMGR_MAXIMUM_SECURITY(rng_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow. It is flat, as
// bn_expmod_group14 is flat beside BignumNs. Thus the namespace keeps the one shape every module has
// - args in, ok out, every entry over the caller's bytes - and storage stays off it.
//
// The bytes come from the end of the secure pool, which no mark and no release walks. Thus they last
// the life of the program: the lifetime the seed and the ratchet need. Taken once and handed back on
// every later call. A caller that took its own PROTOCORE_RNG_BORROW span passes that instead and is a
// separate generator.
uint8_t *protocore_rng_span(void)
{
    if (s_rng.span == NULL)
    {
        s_rng.span = (uint8_t *)protocore_secure_persist_from(&rng_span_site.rng_span_cells, PROTOCORE_RNG_BORROW);
    }
    return s_rng.span;
}

// --- the entries -----------------------------------------------------------

void protocore_rng_fill(uint8_t *work)
{
    RngV.ok = EMBED_FALSE;
    if (!RngV.fill_args.out || RngV.fill_args.len == 0)
    {
        return;
    }
    RngCtx *ctx = RNG_CTX(work);
    uint8_t *key = RNG_KEY(work);
    const uint8_t *iv = RNG_IV(work);
    uint8_t *next = RNG_NEXT(work);
    const size_t len = RngV.fill_args.len;
    if (!ctx->seeded || ctx->drawn >= PROTOCORE_RAND_RESEED_BYTES || len >= PROTOCORE_RAND_RESEED_BYTES - ctx->drawn)
    {
        rng_platform_seed(work);
    }
    rng_chacha(work, key, iv, 0, NULL, next, PROTOCORE_RAND_SEED_LEN);
    rng_chacha(work, key, iv, 1, NULL, RngV.fill_args.out, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = key, .src = next, .bytes = PROTOCORE_RAND_SEED_LEN);
    mmgr_buf_zero(next, PROTOCORE_RAND_SEED_LEN);
    ctx->drawn += len;
    RngV.ok = EMBED_TRUE;
}

void protocore_rng_reseed(uint8_t *work)
{
    RngV.ok = EMBED_FALSE;
    rng_platform_seed(work);
    RngV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
RngVars RngV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_RNG
