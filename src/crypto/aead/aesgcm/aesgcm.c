// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aesgcm.c
 * @brief AES-256-GCM implementation (RFC 5116, NIST SP 800-38D).
 *
 * One keyed context and one set of entries. The GCM construction - H and the 4-bit GHASH table, J0 and
 * the GCTR counter, the length block and the tag mask - is one body on both arms; only the AES-256
 * block under it changes arm.
 *
 * HW path: the block runs on the part's AES accelerator (src/ports/esp/esp_aes_hal.h).
 * SW path: the table-free software AES-256 of crypto/cipher/aes_block.h.
 *
 * The context is this file's. The module's own borrow carries it at the base. Thus the block context, the
 * GHASH table, the keystream, the accumulator, the tag mask and the counters all live in the caller's
 * secure bytes and none of them touches the stack or BSS.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_AESGCM

#if PROTOCORE_HAS_HW_AESGCM
#endif
#if !PROTOCORE_HAS_HW_AESGCM
#include "crypto/cipher/aes_block/aes_block.h" // software AES-256 key schedule and single-block encrypt
#endif
#include "crypto/aead/aesgcm/aesgcm.h"
#include "crypto/ct_eq/ct_eq.h"     // protocore_ct_eq
#include "crypto/mac/ghash/ghash.h" // the 4-bit-table GF(2^128) hash
#include "memoria_operor/memoria_operor.h"
#include "proximus_operor/proximus_operor.h" // proto_raw_u32 - the aliasing-permitted word load

EMBED_BEGIN_DECLS

// --- the AES-256 block context - one member, two platform shapes -----------

#if PROTOCORE_HAS_HW_AESGCM

typedef struct
{
    uint8_t key[32]; ///< reloaded into the accelerator's key bank per block
} AesBlk;

#endif

#if !PROTOCORE_HAS_HW_AESGCM

typedef struct
{
    uint32_t rk[60]; ///< AES-256 expanded round-key schedule (software).
} AesBlk;

#endif

// The one definition of GcmWork - private to this TU, and the same members on both arms. It sits at
// AESGCM_OFF_CTX in the caller's borrow. Thus its size never leaves this file and no consumer can name it.
// AesBlk is the arm's own block context. Thus the context's size follows the arm.
//
// Only what is not derivable: the region lives at a fixed offset in the borrow. Thus a macro computes it
// from the pointer and not anything storing it.
typedef struct
{
    AesBlk blk;      ///< the arm's AES-256 block context.
    uint8_t h[16];   ///< GHASH subkey H = E(K, 0^128).
    uint8_t ks[16];  ///< GCTR keystream block (also the zero input used to derive H).
    uint8_t acc[16]; ///< GHASH accumulator.
    uint8_t lb[16];  ///< length block (aad_len || cipher_len, in bits).
    uint8_t ej0[16]; ///< E(K, J0), the tag mask.
    uint8_t j0[16];  ///< pre-counter block J0 = nonce || 0^31 || 1.
    uint8_t ctr[16]; ///< running GCTR counter.
} GcmWork;

// The caller's borrow, split: the keyed context at the base, then the region the nested GHASH runs out
// of. GHASH is driven through its own namespace. Thus this borrow carries a region for it and not
// naming any term of its.
#define AESGCM_OFF_CTX 0u
#define AESGCM_OFF_GHASH (AESGCM_OFF_CTX + sizeof(GcmWork))
#define AESGCM_OFF_END (AESGCM_OFF_GHASH + PROTOCORE_GHASH_BORROW)
EMBED_STATIC_ASSERT(AESGCM_OFF_END <= PROTOCORE_AESGCM_BORROW,
                    "PROTOCORE_AESGCM_BORROW is short of the keyed context and the nested GHASH borrow - raise "
                    "it in protocore_config.h, which derives PROTOCORE_SECURE_ARENA_SIZE from it");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(AESGCM_OFF_CTX % _Alignof(GcmWork) == 0,
                    "AESGCM_OFF_CTX is not a multiple of alignof(GcmWork) - AESGCM_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define AESGCM_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const GcmWork *)(const void *)((w) + AESGCM_OFF_CTX),                                        \
        default: (GcmWork *)(void *)((w) + AESGCM_OFF_CTX))
#define AESGCM_GHASH(w) ((w) + AESGCM_OFF_GHASH)

// --- the AES-256 block seam - one wrapper set, two platform bodies ---------

#if PROTOCORE_HAS_HW_AESGCM

// AES-256 single-block primitive (operates on the key held in GcmWork).
static inline void aes256_ecb(GcmWork *w, const uint8_t in[16], uint8_t out[16])
{
    protocore_aes_hw_acquire();
    protocore_aes_hw_setkey(w->blk.key, 32);
    protocore_aes_hw_block(in, out);
    protocore_aes_hw_release();
}
static inline void aes256_load_key(GcmWork *w, const uint8_t key[32])
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->blk.key, .src = key, .bytes = 32);
}
static inline void aes256_free_key(const GcmWork *w)
{
    (void)w; // the key bytes are the caller's borrow, released and wiped with it
}

#endif // PROTOCORE_HAS_HW_AESGCM

#if !PROTOCORE_HAS_HW_AESGCM

// AES-256 single-block primitive (operates on the schedule inside GcmWork).
static inline void aes256_ecb(const GcmWork *w, const uint8_t in[16], uint8_t out[16])
{
    protocore_aes_encrypt_block(w->blk.rk, 14, in, out);
}
static inline void aes256_load_key(GcmWork *w, const uint8_t key[32])
{
    protocore_aes_key_expand(key, 8, w->blk.rk);
}
static inline void aes256_free_key(const GcmWork *w)
{
    (void)w; // software schedule lives in-place in GcmWork; nothing external to release
}

#endif // !PROTOCORE_HAS_HW_AESGCM

// --- the GCM construction, one body on both arms ---------------------------

static inline void xor16(uint8_t *dst, const uint8_t *src)
{
    // One block = four words. The raw accessors carry aligned(1) and may_alias. Thus each step is the
    // machine's own load and store at any alignment, and the fixup sequence only where the die needs it.
    for (int i = 0; i < 16; i += 4)
    {
        EMBED_CALL(proxim.put32, ProximusCfg, .dst = dst + i,
                   .val = EMBED_CALL(proxim.load32, ProximusCfg, .at = dst + i) ^
                          EMBED_CALL(proxim.load32, ProximusCfg, .at = src + i));
    }
}

static inline void put_be64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--)
    {
        p[i] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
}

// Increment the low 32 bits of a 16-byte counter block, big-endian, mod 2^32 (GCM inc32).
static inline void inc32(uint8_t ctr[16])
{
    // A single-byte carry (ctr[15] 0xff -> 0x00 into ctr[14]) is cheap to reach and exercised by
    // test_aesgcm_gctr_counter_byte_carry. The full 2^32 wrap (~64 GiB in one call) is the only branch a
    // host test cannot reach.
    for (int i = 15; i >= 12; i--)
    {
        if (++ctr[i])
        {
            break;
        }
    }
}

// Derive the key-dependent state: H and the GHASH table. Done once per key, not once per record.
static void gcm_key_setup(uint8_t *work)
{
    GcmWork *w = AESGCM_CTX(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w->ks, .bytes = 16,
               .val = 0);       // zero input for H (reuses the keystream slot; overwritten by gctr later)
    aes256_ecb(w, w->ks, w->h); // H = E(K, 0^128)
    GhashV.key_args.h = w->h;
    Ghash.key_init(AESGCM_GHASH(work));
}

// Per-record: J0 = nonce || 0^31 || 1.
static void gcm_set_nonce(GcmWork *w, const uint8_t nonce[12])
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->j0, .src = nonce, .bytes = 12);
    w->j0[12] = 0;
    w->j0[13] = 0;
    w->j0[14] = 0;
    w->j0[15] = 1;
}

// GCTR (NIST SP 800-38D sec 6.5): out = in XOR AES-CTR keystream from @p w->ctr, advanced in place.
static void gctr(GcmWork *w, const uint8_t *in, size_t len, uint8_t *out)
{
    size_t off = 0;
    while (off < len)
    {
        aes256_ecb(w, w->ctr, w->ks);
        inc32(w->ctr);
        size_t take = len - off;
        if (take > 16)
        {
            take = 16;
        }
        for (size_t i = 0; i < take; i++)
        {
            out[off + i] = in[off + i] ^ w->ks[i];
        }
        off += take;
    }
}

// Runs @p len octets at @p data through the GHASH accumulator. A last block that is not full gets zeros.
static void gcm_hash(uint8_t *work, const uint8_t *data, size_t len)
{
    GhashV.update_args.acc = AESGCM_CTX(work)->acc;
    GhashV.update_args.data = data;
    GhashV.update_args.len = len;
    Ghash.update(AESGCM_GHASH(work));
}

// Folds the two lengths into the accumulator, and gives the 16-byte tag (acc XOR E(K, J0)).
static void gcm_tag_end(uint8_t *work, size_t aad_len, size_t cipher_len, uint8_t tag_out[16])
{
    GcmWork *w = AESGCM_CTX(work);
    put_be64(w->lb, (uint64_t)aad_len * 8);
    put_be64(w->lb + 8, (uint64_t)cipher_len * 8);
    xor16(w->acc, w->lb);
    GhashV.mul_args.acc = w->acc;
    Ghash.mul(AESGCM_GHASH(work));
    aes256_ecb(w, w->j0, w->ej0);
    for (int i = 0; i < 16; i++)
    {
        tag_out[i] = w->acc[i] ^ w->ej0[i];
    }
}

// The tag over aad || cipher.
static void gcm_tag(uint8_t *work, const uint8_t *aad, size_t aad_len, const uint8_t *cipher, size_t cipher_len,
                    uint8_t tag_out[16])
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = AESGCM_CTX(work)->acc, .bytes = 16, .val = 0);
    gcm_hash(work, aad, aad_len);
    gcm_hash(work, cipher, cipher_len);
    gcm_tag_end(work, aad_len, cipher_len, tag_out);
}

static embed_bool aesgcm_key_load(uint8_t *work, const uint8_t *key)
{
    GcmWork *w = AESGCM_CTX(work);
    aes256_load_key(w, key);
    gcm_key_setup(work);
    return EMBED_TRUE;
}

static void aesgcm_key_release(uint8_t *work)
{
    const GcmWork *w = AESGCM_CTX(work);
    aes256_free_key(w);
}

static embed_bool aesgcm_seal_record(uint8_t *work, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                                     const uint8_t *pt, size_t pt_len, uint8_t *ct_out, uint8_t *tag_out)
{
    GcmWork *w = AESGCM_CTX(work);
    gcm_set_nonce(w, nonce);
    // Encrypt with the CTR starting at inc32(J0), then GHASH the resulting ciphertext.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->ctr, .src = w->j0, .bytes = 16);
    inc32(w->ctr);
    gctr(w, pt, pt_len, ct_out);
    gcm_tag(work, aad, aad_len, ct_out, pt_len, tag_out);
    return EMBED_TRUE;
}

static embed_bool aesgcm_open_record(uint8_t *work, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                                     const uint8_t *ct, size_t ct_len, const uint8_t *tag, uint8_t *out)
{
    GcmWork *w = AESGCM_CTX(work);
    gcm_set_nonce(w, nonce);
    // Authenticate over the received ciphertext BEFORE producing any plaintext (tag reuses the ej0 slot).
    gcm_tag(work, aad, aad_len, ct, ct_len, w->ej0);
    if (!protocore_ct_eq(w->ej0, tag, PROTOCORE_AESGCM_TAG_LEN))
    {
        return EMBED_FALSE; // tag mismatch: nothing written
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->ctr, .src = w->j0, .bytes = 16);
    inc32(w->ctr);
    gctr(w, ct, ct_len, out);
    return EMBED_TRUE;
}

// --- the entries -----------------------------------------------------------

void protocore_aes_gcm_key_init(uint8_t *work)
{
    AesGcmV.ok = EMBED_FALSE;
    if (!AesGcmV.key_args.key)
    {
        return;
    }
    AesGcmV.ok = aesgcm_key_load(work, AesGcmV.key_args.key);
}

// Release what the context attached. The bytes themselves are the caller's: it releases the borrow and
// the pool wipes it.
void protocore_aes_gcm_key_wipe(uint8_t *work)
{
    AesGcmV.ok = EMBED_FALSE;
    aesgcm_key_release(work);
    AesGcmV.ok = EMBED_TRUE;
}

void protocore_aes_gcm_seal(uint8_t *work)
{
    AesGcmV.ok = EMBED_FALSE;
    if (!AesGcmV.seal_args.nonce || !AesGcmV.seal_args.ct_out || !AesGcmV.seal_args.tag_out)
    {
        return;
    }
    AesGcmV.ok = aesgcm_seal_record(work, AesGcmV.seal_args.nonce, AesGcmV.seal_args.aad, AesGcmV.seal_args.aad_len,
                                    AesGcmV.seal_args.pt, AesGcmV.seal_args.pt_len, AesGcmV.seal_args.ct_out,
                                    AesGcmV.seal_args.tag_out);
}

void protocore_aes_gcm_open(uint8_t *work)
{
    AesGcmV.ok = EMBED_FALSE;
    if (!AesGcmV.open_args.nonce || !AesGcmV.open_args.tag || !AesGcmV.open_args.out)
    {
        return;
    }
    AesGcmV.ok = aesgcm_open_record(work, AesGcmV.open_args.nonce, AesGcmV.open_args.aad, AesGcmV.open_args.aad_len,
                                    AesGcmV.open_args.ct, AesGcmV.open_args.ct_len, AesGcmV.open_args.tag,
                                    AesGcmV.open_args.out);
}

void protocore_aes_gcm_open_begin(uint8_t *work)
{
    GcmWork *const w = AESGCM_CTX(work);
    gcm_set_nonce(w, AesGcmV.part_args.nonce);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->ctr, .src = w->j0, .bytes = 16);
    inc32(w->ctr);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w->acc, .bytes = 16, .val = 0);
    gcm_hash(work, AesGcmV.part_args.aad, AesGcmV.part_args.aad_len);
}

void protocore_aes_gcm_open_part(uint8_t *work)
{
    uint8_t *const data = AesGcmV.part_args.data;
    const size_t len = AesGcmV.part_args.len;
    gcm_hash(work, data, len);
    gctr(AESGCM_CTX(work), data, len, data);
}

void protocore_aes_gcm_open_end(uint8_t *work)
{
    GcmWork *const w = AESGCM_CTX(work);
    gcm_tag_end(work, AesGcmV.part_args.aad_len, AesGcmV.part_args.len, w->ks);
    AesGcmV.ok = protocore_ct_eq(w->ks, AesGcmV.part_args.tag, PROTOCORE_AESGCM_TAG_LEN);
}

// Advance the RFC 5647 invocation counter: the low 8 bytes of the 12-byte nonce, big-endian; the 4-byte
// fixed field never changes. The nonce is the caller's own. Thus the borrow goes unread.
void protocore_aes_gcm_iv_increment(const uint8_t *work)
{
    (void)work;
    AesGcmV.ok = EMBED_FALSE;
    if (!AesGcmV.iv_args.iv)
    {
        return;
    }
    uint8_t *nonce = AesGcmV.iv_args.iv;
    for (int j = PROTOCORE_AESGCM_IV_LEN - 1; j >= 4; j--)
    {
        if (++nonce[j])
        {
            break;
        }
    }
    AesGcmV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
AesGcmVars AesGcmV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_AESGCM
