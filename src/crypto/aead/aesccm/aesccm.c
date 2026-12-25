// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aesccm.c
 * @brief AEAD AES-CCM implementation (NIST SP 800-38C) - see aesccm.h.
 *
 * One record context and one set of entries. Both arms run the same SP 800-38C construction: CBC-MAC over
 * B0 || fmt(AAD) || fmt(PT), CTR encryption from A1, and the tag encrypted with the counter block A0. Only
 * the AES block under it follows the part - the accelerator's single-block encrypt where the part carries
 * one, the shared software AES block where it does not.
 *
 * The context is this file's. The module's own borrow carries it at the base. Thus the key material, the
 * CBC-MAC accumulator, the keystream and the counter/format blocks all live in the caller's secure bytes
 * and none of them touches the stack or BSS.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_AESCCM

#if PROTOCORE_HAS_HW_AES
#endif
#if !PROTOCORE_HAS_HW_AES
#include "crypto/cipher/aes_block/aes_block.h" // native software AES-128/256 key schedule and single-block encrypt
#endif
#include "crypto/aead/aesccm/aesccm.h"
#include "crypto/ct_eq/ct_eq.h" // protocore_ct_eq
#include "memoria_operor/memoria_operor.h"

// ---------------------------------------------------------------------------
// AES single-block encrypt seam - one small wrapper, two platform bodies
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_HW_AES

typedef struct
{
    uint8_t key[32];    ///< reloaded into the accelerator's key bank per block
    unsigned key_bytes; ///< 16 for AES-128, 32 for AES-256
} AesBlk;
static inline void blk_init(AesBlk *b, const uint8_t *key, size_t key_len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = b->key, .src = key, .bytes = key_len);
    b->key_bytes = (unsigned)key_len;
}
static inline void blk_enc(const AesBlk *b, const uint8_t in[16], uint8_t out[16])
{
    protocore_aes_hw_acquire();
    protocore_aes_hw_setkey(b->key, b->key_bytes);
    protocore_aes_hw_block(in, out);
    protocore_aes_hw_release();
}

#endif

#if !PROTOCORE_HAS_HW_AES

typedef struct
{
    uint32_t rk[60]; ///< AES key schedule (44 words for AES-128, 60 for AES-256).
    int nr;          ///< rounds (10 or 14).
} AesBlk;
static inline void blk_init(AesBlk *b, const uint8_t *key, size_t key_len)
{
    if (key_len == 32)
    {
        protocore_aes_key_expand(key, 8, b->rk);
        b->nr = 14;
    }
    else
    {
        protocore_aes_key_expand(key, 4, b->rk);
        b->nr = 10;
    }
}
static inline void blk_enc(const AesBlk *b, const uint8_t in[16], uint8_t out[16])
{
    protocore_aes_encrypt_block(b->rk, b->nr, in, out);
}

#endif // !PROTOCORE_HAS_HW_AES (SW block)

// The one definition of CcmWork - private to this TU. It sits at AESCCM_OFF_CTX in the caller's borrow. Thus
// its size never leaves this file and no consumer can name it. AesBlk is the arm's own block context. Thus
// the context's size follows the arm.
//
// Only what is not derivable: the region lives at a fixed offset in the borrow. Thus a macro computes it from
// the pointer and not anything storing it.
typedef struct
{
    AesBlk aes;      ///< the arm's AES block context
    uint8_t X[16];   ///< CBC-MAC accumulator (holds the raw MAC T when done).
    uint8_t blk[16]; ///< formatting block (B0 / AAD / payload / computed tag).
    uint8_t A[16];   ///< CTR counter block.
    uint8_t S[16];   ///< keystream / ECB output.
} CcmWork;

// The caller's borrow, split: the record context at the base. Nothing else is carried across a call.
#define AESCCM_OFF_CTX 0u
#define AESCCM_OFF_END (AESCCM_OFF_CTX + sizeof(CcmWork))
EMBED_STATIC_ASSERT(AESCCM_OFF_END <= PROTOCORE_AESCCM_BORROW,
                    "PROTOCORE_AESCCM_BORROW is short of the record context - raise it in protocore_config.h, "
                    "which sums it into the secure arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(AESCCM_OFF_CTX % _Alignof(CcmWork) == 0,
                    "AESCCM_OFF_CTX is not a multiple of alignof(CcmWork) - AESCCM_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define AESCCM_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const CcmWork *)(const void *)((w) + AESCCM_OFF_CTX),                                        \
        default: (CcmWork *)(void *)((w) + AESCCM_OFF_CTX))

// --- CBC-MAC and CTR over that block (SP 800-38C), both arms ---------------

static inline void ccm_key_init(CcmWork *w, const uint8_t *key, size_t key_len)
{
    blk_init(&w->aes, key, key_len);
}

static inline void ecb(const CcmWork *w, const uint8_t in[16], uint8_t out[16])
{
    blk_enc(&w->aes, in, out);
}

// Build the counter block A_i = flags(L-1) || nonce || [i]_L (SP 800-38C Appendix A, the CTR formatting).
static inline void ctr_block(uint8_t A[16], const uint8_t *nonce, size_t nonce_len, size_t i)
{
    const size_t L = 15 - nonce_len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = A, .val = 0, .bytes = 16);
    A[0] = (uint8_t)(L - 1);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = A + 1, .src = nonce, .bytes = nonce_len);
    for (size_t j = 0; j < L; j++)
    {
        A[15 - j] = (uint8_t)((i >> (8 * j)) & 0xff);
    }
}

// CBC-MAC of B0 || fmt(aad) || fmt(pt) -> w->X (SP 800-38C §6.1 / Appendix A formatting). Uses w->blk.
static void cbc_mac(CcmWork *w, const uint8_t *nonce, size_t nonce_len, const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt, size_t pt_len)
{
    const size_t L = 15 - nonce_len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w->X, .val = 0, .bytes = 16);

    // B0: flags = 64*Adata + 8*((M-2)/2) + (L-1); then nonce; then Q = pt_len big-endian in L bytes.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w->blk, .val = 0, .bytes = 16);
    w->blk[0] = (uint8_t)((aad_len > 0 ? 0x40 : 0x00) | (((PROTOCORE_AESCCM_TAG_LEN - 2) / 2) << 3) | (L - 1));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->blk + 1, .src = nonce, .bytes = nonce_len);
    for (size_t j = 0; j < L; j++)
    {
        w->blk[15 - j] = (uint8_t)((pt_len >> (8 * j)) & 0xff);
    }
    for (int i = 0; i < 16; i++)
    {
        w->X[i] ^= w->blk[i];
    }
    ecb(w, w->X, w->X);

    // Associated data: a 2-byte big-endian length prefix (for 0 < aad_len < 0xFF00) then the AAD, packed
    // into 16-byte blocks and zero-padded.
    if (aad_len > 0)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = w->blk, .val = 0, .bytes = 16);
        w->blk[0] = (uint8_t)((aad_len >> 8) & 0xff);
        w->blk[1] = (uint8_t)(aad_len & 0xff);
        size_t fill = 2;
        size_t off = 0;
        while (off < aad_len)
        {
            size_t take = 16 - fill;
            if (take > aad_len - off)
            {
                take = aad_len - off;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->blk + fill, .src = aad + off, .bytes = take);
            off += take;
            for (int i = 0; i < 16; i++)
            {
                w->X[i] ^= w->blk[i];
            }
            ecb(w, w->X, w->X);
            EMBED_CALL(memor.set, MemoriaCfg, .dst = w->blk, .val = 0, .bytes = 16);
            fill = 0;
        }
    }

    // Payload blocks, zero-padded to 16.
    size_t off = 0;
    while (off < pt_len)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = w->blk, .val = 0, .bytes = 16);
        size_t take = pt_len - off;
        if (take > 16)
        {
            take = 16;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->blk, .src = pt + off, .bytes = take);
        for (int i = 0; i < 16; i++)
        {
            w->X[i] ^= w->blk[i];
        }
        ecb(w, w->X, w->X);
        off += take;
    }
}

// AES-CTR from counter block index @p i0 (A_{i0}, A_{i0+1}, ...). @p in / @p out may alias. Uses w->A/w->S.
static void ctr_crypt(CcmWork *w, const uint8_t *nonce, size_t nonce_len, size_t i0, const uint8_t *in, size_t len,
                      uint8_t *out)
{
    size_t off = 0;
    size_t i = i0;
    while (off < len)
    {
        ctr_block(w->A, nonce, nonce_len, i);
        ecb(w, w->A, w->S);
        size_t take = len - off;
        if (take > 16)
        {
            take = 16;
        }
        for (size_t j = 0; j < take; j++)
        {
            out[off + j] = in[off + j] ^ w->S[j];
        }
        off += take;
        i++;
    }
}

// Encrypted tag = T XOR AES(A0) (the counter block for i = 0 protects the MAC). Reads the MAC from w->X,
// uses w->A/w->S, writes @p out_tag.
static void tag_encrypt(CcmWork *w, const uint8_t *nonce, size_t nonce_len, uint8_t out_tag[PROTOCORE_AESCCM_TAG_LEN])
{
    ctr_block(w->A, nonce, nonce_len, 0);
    ecb(w, w->A, w->S);
    for (int i = 0; i < PROTOCORE_AESCCM_TAG_LEN; i++)
    {
        out_tag[i] = (uint8_t)(w->X[i] ^ w->S[i]);
    }
}

static embed_bool aesccm_seal_record(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *nonce,
                                     size_t nonce_len, const uint8_t *aad, size_t aad_len, const uint8_t *pt,
                                     size_t pt_len, uint8_t *ct_out, uint8_t *tag_out)
{
    // Reject a nonce outside 7..13: the formatting blocks carry L = 15 - nonce_len as the length field.
    if (nonce_len < 7 || nonce_len > 13)
    {
        return EMBED_FALSE;
    }
    CcmWork *w = AESCCM_CTX(work);
    ccm_key_init(w, key, key_len);
    cbc_mac(w, nonce, nonce_len, aad, aad_len, pt, pt_len); // MAC -> w->X
    ctr_crypt(w, nonce, nonce_len, 1, pt, pt_len, ct_out);  // payload from A1
    tag_encrypt(w, nonce, nonce_len, tag_out);              // MAC protected by A0
    return EMBED_TRUE;
}

static embed_bool aesccm_open_record(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *nonce,
                                     size_t nonce_len, const uint8_t *aad, size_t aad_len, const uint8_t *ct,
                                     size_t ct_len, const uint8_t *tag, uint8_t *out)
{
    // Reject a nonce outside 7..13: the formatting blocks carry L = 15 - nonce_len as the length field.
    if (nonce_len < 7 || nonce_len > 13)
    {
        return EMBED_FALSE;
    }
    CcmWork *w = AESCCM_CTX(work);
    ccm_key_init(w, key, key_len);
    ctr_crypt(w, nonce, nonce_len, 1, ct, ct_len, out);      // recover plaintext into out
    cbc_mac(w, nonce, nonce_len, aad, aad_len, out, ct_len); // MAC over the recovered plaintext -> w->X
    tag_encrypt(w, nonce, nonce_len, w->blk);                // computed tag into w->blk (free after cbc_mac)
    embed_bool ok = protocore_ct_eq(w->blk, tag, PROTOCORE_AESCCM_TAG_LEN);
    if (!ok)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0,
                   .bytes = ct_len); // fail closed: no unauthenticated plaintext escapes
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// --- the entries -----------------------------------------------------------

embed_bool protocore_aes_ccm_seal(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *nonce,
                                  size_t nonce_len, const uint8_t *aad, size_t aad_len, const uint8_t *pt,
                                  size_t pt_len, uint8_t *ct_out, uint8_t *tag_out)
{
    if (!key || !nonce || !ct_out || !tag_out || (key_len != 16 && key_len != 32))
    {
        return EMBED_FALSE;
    }
    return aesccm_seal_record(work, key, key_len, nonce, nonce_len, aad, aad_len, pt, pt_len, ct_out, tag_out);
}

embed_bool protocore_aes_ccm_open(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *nonce,
                                  size_t nonce_len, const uint8_t *aad, size_t aad_len, const uint8_t *ct,
                                  size_t ct_len, const uint8_t *tag, uint8_t *out)
{
    if (!key || !nonce || !ct || !out || !tag || (key_len != 16 && key_len != 32))
    {
        return EMBED_FALSE;
    }
    return aesccm_open_record(work, key, key_len, nonce, nonce_len, aad, aad_len, ct, ct_len, tag, out);
}

#endif // PROTOCORE_ENABLE_AESCCM
