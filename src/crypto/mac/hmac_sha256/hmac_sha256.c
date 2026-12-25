// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hmac_sha256.c
 * @brief HMAC-SHA2-256 implementation (RFC 2104).
 *
 * Implemented in terms of the @ref Sha256Ns entries. Thus which arm compresses the inner hash is not
 * visible here and this file is the same on every target.
 *
 * RFC 2104 construction: HMAC(K, m) = H((K XOR opad) || H((K XOR ipad) || m)), H = SHA-256, ipad = 0x36
 * repeated, opad = 0x5c repeated. Keys > 64 bytes are pre-hashed; keys <= 64 are zero-padded to the
 * 64-byte block. SSH-derived MAC keys are 32 bytes. Thus they are padded, not pre-hashed.
 *
 * Nothing here owns storage or touches the pool. The caller hands over PROTOCORE_HMAC_SHA256_BORROW bytes and
 * this file splits them by offset: the context, the inner hash's own bytes, the outer key block, and
 * the transient set init and final work in. A connection takes those bytes once for its slot and
 * reuses them for every packet. Thus a MAC on the packet path costs no borrow and no wipe.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_HMAC_SHA256

#include "crypto/hash/sha256/sha256.h" // Sha256 - the digest this MAC drives, and its lengths
#include "crypto/mac/hmac_sha256/hmac_sha256.h"
#include "memoria_operor/memoria_operor.h"

// The transient half of the caller's bytes: live inside init and inside final, dead between them. The
// two 64-byte key blocks double as key-padding scratch for build_key_block.
typedef struct
{
    uint8_t opad[64]; ///< one-shot opad block (persists inner->outer); else key-pad scratch
    uint8_t ipad[64]; ///< ipad block; also key-pad scratch once its ipad is consumed
    uint8_t inner_digest[PROTOCORE_SHA256_DIGEST_LEN]; ///< H((K XOR ipad) || m)
} HmacWork;

// The module's own borrow, split by offset: the inner hash's bytes, the outer key block, the transient
// set, and the bytes that set's own hash works out of.
#define HMAC_OFF_INNER 0u
#define HMAC_OFF_OKEY (HMAC_OFF_INNER + PROTOCORE_SHA256_BORROW)
#define HMAC_OFF_WORK (HMAC_OFF_OKEY + PROTOCORE_SHA256_BLOCK_LEN)
#define HMAC_OFF_HASH (HMAC_OFF_WORK + sizeof(HmacWork))
EMBED_STATIC_ASSERT(HMAC_OFF_HASH + PROTOCORE_SHA256_BORROW <= PROTOCORE_HMAC_SHA256_BORROW,
                    "PROTOCORE_HMAC_SHA256_BORROW is short of the split - raise it in protocore_config.h, which "
                    "sums it into the secure arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(HMAC_OFF_WORK % _Alignof(HmacWork) == 0,
                    "HMAC_OFF_WORK is not a multiple of alignof(HmacWork) - HMAC_WORK() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define HMAC_INNER(w) ((w) + HMAC_OFF_INNER)
#define HMAC_OKEY(w) ((w) + HMAC_OFF_OKEY)
#define HMAC_WORK(w)                                                                                                   \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const HmacWork *)(const void *)((w) + HMAC_OFF_WORK),                                        \
        default: (HmacWork *)(void *)((w) + HMAC_OFF_WORK))
#define HMAC_HASH(w) ((w) + HMAC_OFF_HASH)

// Build one 64-byte HMAC key block into @p block (RFC 2104 sec 2), using @p scratch (64 bytes) to hold the
// zero-padded / pre-hashed key. Both @p block and @p scratch are pool-resident, never the stack.
static void build_key_block(const uint8_t *key, size_t key_len, uint8_t block[64], uint8_t pad_byte,
                            uint8_t scratch[64], uint8_t *hash_work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = scratch, .val = 0, .bytes = 64);
    if (key_len > 64)
    {
        // Keys longer than the block become their SHA-256 hash.
        Sha256.hash(hash_work, key, key_len, scratch);
    }
    else
    {
        for (size_t i = 0; i < key_len; i++)
        {
            scratch[i] = key[i];
        }
    }
    for (int i = 0; i < 64; i++)
    {
        block[i] = scratch[i] ^ pad_byte;
    }
}

embed_bool protocore_hmac_sha256_init(uint8_t *work, const uint8_t *key, size_t key_len)
{
    HmacWork *w = HMAC_WORK(work);
    // ipad -> scratch (opad slot holds the padded key), opad -> the slot final reads it back from
    build_key_block(key, key_len, w->ipad, 0x36u, w->opad, HMAC_HASH(work));
    build_key_block(key, key_len, HMAC_OKEY(work), 0x5cu, w->opad, HMAC_HASH(work));

    Sha256.init(HMAC_INNER(work));
    Sha256.update(HMAC_INNER(work), w->ipad, PROTOCORE_SHA256_BLOCK_LEN);
    return EMBED_TRUE;
}

embed_bool protocore_hmac_sha256_update(uint8_t *work, const uint8_t *data, size_t len)
{
    Sha256.update(HMAC_INNER(work), data, len);
    return EMBED_TRUE;
}

embed_bool protocore_hmac_sha256_final(uint8_t *work, uint8_t *out)
{
    if (!out)
    {
        return EMBED_FALSE;
    }
    HmacWork *w = HMAC_WORK(work);
    Sha256.final(HMAC_INNER(work), w->inner_digest);

    // Outer hash: H(okey || inner_digest)
    Sha256.init(HMAC_HASH(work));
    Sha256.update(HMAC_HASH(work), HMAC_OKEY(work), PROTOCORE_SHA256_BLOCK_LEN);
    Sha256.update(HMAC_HASH(work), w->inner_digest, PROTOCORE_SHA256_DIGEST_LEN);
    Sha256.final(HMAC_HASH(work), out);
    return EMBED_TRUE;
}

embed_bool protocore_hmac_sha256_mac(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                                     uint8_t *out)
{
    if (!out)
    {
        return EMBED_FALSE;
    }
    // Self-contained: ipad block first, fold it into the inner hash, then reuse its slot as the opad
    // key-padding scratch - so no key block ever lands on the stack.
    HmacWork *w = HMAC_WORK(work);
    uint8_t *hw = HMAC_HASH(work);
    build_key_block(key, key_len, w->ipad, 0x36u, w->opad, hw); // ipad block (opad slot as key-pad scratch)
    Sha256.init(hw);
    Sha256.update(hw, w->ipad, PROTOCORE_SHA256_BLOCK_LEN);
    Sha256.update(hw, data, len);
    Sha256.final(hw, w->inner_digest); // inner = H((K XOR ipad) || m)

    build_key_block(key, key_len, w->opad, 0x5cu, w->ipad, hw); // opad block (ipad slot now free as scratch)
    Sha256.init(hw);
    Sha256.update(hw, w->opad, PROTOCORE_SHA256_BLOCK_LEN);
    Sha256.update(hw, w->inner_digest, PROTOCORE_SHA256_DIGEST_LEN);
    Sha256.final(hw, out); // HMAC = H((K XOR opad) || inner)
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_HMAC_SHA256
