// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file kdf.c
 * @brief SP800-108 counter-mode KDF with HMAC-SHA256 PRF (see kdf.h).
 *
 * K(i) = HMAC-SHA256(Ki, [i]_32be || fixed) for i = 1, 2, ..., concatenated and truncated to the
 * requested length. The PRF is the @ref HmacSha256Ns entries, which carry the hardware acceleration
 * underneath them. Thus this file is the same on every target.
 *
 * Nothing here owns storage or touches the pool. The caller hands over PROTOCORE_KDF_BORROW bytes and
 * this file splits them by offset: the PRF's own bytes, then the counter and the block it writes.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_KDF

#include "crypto/kdf/kdf/kdf.h"
#include "crypto/mac/hmac_sha256/hmac_sha256.h"
#include "endian/endian.h"
#include "memoria_operor/memoria_operor.h"

// The one definition, private to this TU. Only what is not derivable: the counter and the block K(i)
// lands in. K(i) is derived from Ki. Thus it is key material and never lands on the stack.
typedef struct
{
    uint8_t block[PROTOCORE_HMAC_SHA256_LEN]; ///< K(i)
    uint8_t ctr[4];                           ///< the counter, big-endian
} KdfCtx;

// The caller's borrow, split: the PRF's own bytes first so they land at the alignment its context
// wants, then the counter and the block.
#define KDF_OFF_MAC 0u
#define KDF_OFF_CTX (KDF_OFF_MAC + PROTOCORE_HMAC_SHA256_BORROW)
EMBED_STATIC_ASSERT(KDF_OFF_CTX + sizeof(KdfCtx) <= PROTOCORE_KDF_BORROW,
                    "PROTOCORE_KDF_BORROW is short of the PRF's bytes, the counter and the block - raise it in "
                    "protocore_config.h, which derives PROTOCORE_SECURE_ARENA_SIZE from it");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(KDF_OFF_CTX % _Alignof(KdfCtx) == 0,
                    "KDF_OFF_CTX is not a multiple of alignof(KdfCtx) - KDF_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define KDF_MAC(w) ((w) + KDF_OFF_MAC)
#define KDF_CTX(w)                                                                                                     \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const KdfCtx *)(const void *)((w) + KDF_OFF_CTX),                                            \
        default: (KdfCtx *)(void *)((w) + KDF_OFF_CTX))

// --- the entries -----------------------------------------------------------

embed_bool protocore_kdf_ctr_hmac_sha256(uint8_t *work, const uint8_t *ki, size_t ki_len, const uint8_t *fixed,
                                         size_t fixed_len, uint8_t *out, size_t out_len)
{
    if (!ki || !fixed || !out || out_len == 0)
    {
        return EMBED_FALSE;
    }
    KdfCtx *c = KDF_CTX(work);
    uint8_t *hw = KDF_MAC(work);

    size_t done = 0;
    uint32_t counter = 1;
    while (done < out_len)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->ctr, .val = counter, .width = MMGR_ENDIAN_32);
        HmacSha256.init(hw, ki, ki_len);
        HmacSha256.update(hw, c->ctr, sizeof(c->ctr));
        HmacSha256.update(hw, fixed, fixed_len);
        HmacSha256.final(hw, c->block);
        size_t take = PROTOCORE_HMAC_SHA256_LEN;
        if (out_len - done < PROTOCORE_HMAC_SHA256_LEN)
        {
            take = out_len - done;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + done, .src = c->block, .bytes = take);
        done += take;
        counter++;
    }
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_KDF
