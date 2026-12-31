// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rng.c
 * @brief The generator's seed, and the draw over it - implementation. See rng.h.
 *
 * The generator is the ChaCha20 generator of idemIP: each draw also gives the next key, and the key that made the
 * octets of the caller is then gone. After PROTOCORE_RAND_RESEED_BYTES octets it takes a new key from the platform.
 * This file gives it the entropy source of the platform, and the bytes of its state.
 */

#include "protocore_config.h" // the entry point: the enable gate below, the widths, and the platform's entropy source

#if PROTOCORE_ENABLE_RNG

#include "crypto/rng/rng.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "src/crypto/random/chacha20_rng.h"

EMBED_BEGIN_DECLS

// The borrow of the caller, split: the state of the generator, then the mark that its begin entry ran. The borrow
// starts with zero bytes, and thus the mark starts as EMBED_FALSE.
#define RNG_OFF_BEGUN IDEMIP_CHACHA20_RNG_WORK_BYTES
EMBED_STATIC_ASSERT(RNG_OFF_BEGUN + 1u <= PROTOCORE_RNG_BORROW,
                    "PROTOCORE_RNG_BORROW is short of the generator and its mark - raise it in protocore_config.h, "
                    "which derives PROTOCORE_SECURE_ARENA_SIZE from it");

EMBED_STATIC_ASSERT(IDEMIP_RNG_RESEED_BYTES == PROTOCORE_RAND_RESEED_BYTES,
                    "a build that sets PROTOCORE_RAND_RESEED_BYTES must set it as a compile definition");

// The one owned instance, private to this TU: the pointer to the bytes this module took for itself.
// A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_RNG_BORROW persistent bytes
} RngOwnCtx;
static RngOwnCtx s_rng;

// The entropy source of the platform, in the form that the generator takes.
static embed_bool rng_platform_seed(embed_u8 *out, embed_word len)
{
    protocore_platform_rand_fill(out, len);
    return EMBED_TRUE;
}

// The generator in @p work, ready for a draw.
static embed_u8 *rng_begun(embed_u8 *work)
{
    if (work[RNG_OFF_BEGUN] == 0u)
    {
        chacha20_rng.begin(work, rng_platform_seed);
        work[RNG_OFF_BEGUN] = 1u;
    }
    return work;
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
embed_u8 *protocore_rng_span(void)
{
    if (s_rng.borrow == EMBED_NULL)
    {
        s_rng.borrow = (embed_u8 *)protocore_secure_persist_from(&rng_span_site.rng_span_cells, PROTOCORE_RNG_BORROW);
    }
    return s_rng.borrow;
}

// --- the entries -----------------------------------------------------------

void protocore_rng_fill(embed_u8 *work)
{
    RngV.ok = EMBED_FALSE;
    if (!RngV.fill_args.out || RngV.fill_args.len == 0)
    {
        return;
    }
    RngV.ok = chacha20_rng.fill(rng_begun(work), RngV.fill_args.out, RngV.fill_args.len);
}

void protocore_rng_reseed(embed_u8 *work)
{
    RngV.ok = chacha20_rng.reseed(rng_begun(work));
}

embed_bool protocore_rng_octets(embed_u8 *out, embed_word len)
{
    RngV.fill_args.out = out;
    RngV.fill_args.len = len;
    protocore_rng_fill(protocore_rng_span());
    return RngV.ok;
}

/** @brief The operands and the outcome. */
RngVars RngV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_RNG
