// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file poly1305.c
 * @brief Poly1305 (RFC 8439) - implementation. See poly1305.h.
 *
 * poly1305-donna 32-bit: the accumulator h and key part r are held as five 26-bit limbs. Each
 * 16-byte block adds the message limb (with the 2^128 high bit), multiplies by r, and reduces
 * modulo 2^130 - 5. The final value is fully reduced, conditionally has p subtracted in constant
 * time, and s is added modulo 2^128.
 *
 * The context is this file's. The module's own borrow is split by offset into the limbs and the
 * buffer the padded final block is composed in.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_POLY1305

#include "crypto/mac/poly1305/poly1305.h"
#include "memoria_operor/memoria_operor.h"

// Poly1305 is a hot, pure-integer MAC (the other half of chacha20-poly1305). Like ChaCha it has no vector
// path on the S3 and runs materially faster than the framework -Os. It is constant-time by structure
// (the final reduction is branchless). Thus a higher level for this TU is side-channel safe. Byte-exact.
// Only what is not derivable: the buffer the padded final block is composed in lives at a fixed offset
// in the caller's borrow. Thus a helper computes it from the pointer and not the context storing it.
typedef struct
{
    uint32_t r[5];  ///< Clamped key part r, five 26-bit limbs.
    uint32_t sr[5]; ///< r times 5, the reduction multipliers.
    uint32_t h[5];  ///< Accumulator, five 26-bit limbs.
    uint32_t kept;  ///< Octets of a block that did not fill, at POLY1305_BUF.
} Poly1305Ctx;

// The caller's borrow, split: the limbs, and the 16 bytes the padded final block is composed in.
#define POLY1305_OFF_CTX 0u
#define POLY1305_OFF_BUF (POLY1305_OFF_CTX + sizeof(Poly1305Ctx))
EMBED_STATIC_ASSERT(POLY1305_OFF_BUF + 16u <= PROTOCORE_POLY1305_BORROW,
                    "PROTOCORE_POLY1305_BORROW is short of the limbs and the padded final block - raise it in "
                    "protocore_config.h, which sums it into the secure arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    POLY1305_OFF_CTX % _Alignof(Poly1305Ctx) == 0,
    "POLY1305_OFF_CTX is not a multiple of alignof(Poly1305Ctx) - POLY1305_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define POLY1305_CTX(w)                                                                                                \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const Poly1305Ctx *)(const void *)((w) + POLY1305_OFF_CTX),                                  \
        default: (Poly1305Ctx *)(void *)((w) + POLY1305_OFF_CTX))
#define POLY1305_BUF(w) ((w) + POLY1305_OFF_BUF)

// ---------------------------------------------------------------------------
// Poly1305 (RFC 8439 Section 2.5).
// ---------------------------------------------------------------------------

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

// Absorb one 16-byte block into h: h = (h + block) * r mod (2^130 - 5). hibit is 2^24 for a full
// block (the implicit high 1 bit at position 128) or 0 for the padded final block.
static void poly_block(uint32_t h[5], const uint32_t r[5], const uint32_t sr[5], const uint8_t blk[16], uint32_t hibit)
{
    uint32_t t0 = rd_le32(blk + 0);
    uint32_t t1 = rd_le32(blk + 4);
    uint32_t t2 = rd_le32(blk + 8);
    uint32_t t3 = rd_le32(blk + 12);
    h[0] += t0 & 0x3ffffff;
    h[1] += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;
    h[2] += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;
    h[3] += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;
    h[4] += (t3 >> 8) | hibit;

    uint64_t d0 = (uint64_t)h[0] * r[0] + (uint64_t)h[1] * sr[4] + (uint64_t)h[2] * sr[3] + (uint64_t)h[3] * sr[2] +
                  (uint64_t)h[4] * sr[1];
    uint64_t d1 = (uint64_t)h[0] * r[1] + (uint64_t)h[1] * r[0] + (uint64_t)h[2] * sr[4] + (uint64_t)h[3] * sr[3] +
                  (uint64_t)h[4] * sr[2];
    uint64_t d2 = (uint64_t)h[0] * r[2] + (uint64_t)h[1] * r[1] + (uint64_t)h[2] * r[0] + (uint64_t)h[3] * sr[4] +
                  (uint64_t)h[4] * sr[3];
    uint64_t d3 = (uint64_t)h[0] * r[3] + (uint64_t)h[1] * r[2] + (uint64_t)h[2] * r[1] + (uint64_t)h[3] * r[0] +
                  (uint64_t)h[4] * sr[4];
    uint64_t d4 = (uint64_t)h[0] * r[4] + (uint64_t)h[1] * r[3] + (uint64_t)h[2] * r[2] + (uint64_t)h[3] * r[1] +
                  (uint64_t)h[4] * r[0];

    uint32_t c;
    c = (uint32_t)(d0 >> 26);
    h[0] = (uint32_t)d0 & 0x3ffffff;
    d1 += c;
    c = (uint32_t)(d1 >> 26);
    h[1] = (uint32_t)d1 & 0x3ffffff;
    d2 += c;
    c = (uint32_t)(d2 >> 26);
    h[2] = (uint32_t)d2 & 0x3ffffff;
    d3 += c;
    c = (uint32_t)(d3 >> 26);
    h[3] = (uint32_t)d3 & 0x3ffffff;
    d4 += c;
    c = (uint32_t)(d4 >> 26);
    h[4] = (uint32_t)d4 & 0x3ffffff;
    h[0] += c * 5;
    c = h[0] >> 26;
    h[0] &= 0x3ffffff;
    h[1] += c;
}

// --- framing ---------------------------------------------------------------

// Split the key into r and s: clamp r into its limbs, derive its *5 form, zero the accumulator.
static void poly1305_state_init(uint8_t *work, const uint8_t *key)
{
    Poly1305Ctx *ctx = POLY1305_CTX(work);
    uint32_t *r = ctx->r;
    uint32_t *sr = ctx->sr;
    uint32_t *h = ctx->h;
    uint32_t t0 = rd_le32(key + 0);
    uint32_t t1 = rd_le32(key + 4);
    uint32_t t2 = rd_le32(key + 8);
    uint32_t t3 = rd_le32(key + 12);
    // Clamp r (RFC 8439 sec 2.5) folded into the limb split.
    r[0] = t0 & 0x3ffffff;
    r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
    r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
    r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
    r[4] = (t3 >> 8) & 0x00fffff;
    sr[0] = 0;
    sr[1] = r[1] * 5;
    sr[2] = r[2] * 5;
    sr[3] = r[3] * 5;
    sr[4] = r[4] * 5;
    h[0] = 0;
    h[1] = 0;
    h[2] = 0;
    h[3] = 0;
    h[4] = 0;
    ctx->kept = 0;
}

// Run @p len octets of the message through the accumulator: full blocks as they stand. The octets of a block that does
// not fill stay in the block buffer of the borrow, for the next part or for the end.
static void poly1305_absorb(uint8_t *work, const uint8_t *msg, size_t len)
{
    Poly1305Ctx *ctx = POLY1305_CTX(work);
    uint8_t *buf = POLY1305_BUF(work);

    if (ctx->kept != 0u)
    {
        const size_t room = 16u - ctx->kept;
        const size_t n = len < room ? len : room;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + ctx->kept, .src = msg, .bytes = n);
        ctx->kept += (uint32_t)n; // Explicit cast narrows a count of 16 or less
        msg += n;
        len -= n;
        if (ctx->kept < 16u)
        {
            return;
        }
        poly_block(ctx->h, ctx->r, ctx->sr, buf, 1u << 24);
        ctx->kept = 0;
    }
    while (len >= 16)
    {
        poly_block(ctx->h, ctx->r, ctx->sr, msg, 1u << 24);
        msg += 16;
        len -= 16;
    }
    if (len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = msg, .bytes = len);
        ctx->kept = (uint32_t)len; // Explicit cast narrows a count below 16
    }
}

// Carry h out, reduce it modulo 2^130 - 5 in constant time, and write (h + s) mod 2^128.
static void poly1305_reduce(uint8_t *work, const uint8_t *key, uint8_t tag[PROTOCORE_POLY1305_TAG_LEN])
{
    Poly1305Ctx *ctx = POLY1305_CTX(work);
    uint32_t *h = ctx->h;

    if (ctx->kept != 0u)
    {
        // RFC 8439 sec 2.5: the last block has a one after its last octet, and zeros after that
        uint8_t *const buf = POLY1305_BUF(work);
        buf[ctx->kept] = 1;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = buf + ctx->kept + 1u, .val = 0, .bytes = 15u - ctx->kept);
        poly_block(h, ctx->r, ctx->sr, buf, 0);
        ctx->kept = 0;
    }

    // Fully carry h.
    uint32_t c;
    c = h[1] >> 26;
    h[1] &= 0x3ffffff;
    h[2] += c;
    c = h[2] >> 26;
    h[2] &= 0x3ffffff;
    h[3] += c;
    c = h[3] >> 26;
    h[3] &= 0x3ffffff;
    h[4] += c;
    c = h[4] >> 26;
    h[4] &= 0x3ffffff;
    h[0] += c * 5;
    c = h[0] >> 26;
    h[0] &= 0x3ffffff;
    h[1] += c;

    // Compute h + -p (i.e. h - (2^130 - 5)).
    uint32_t g0 = h[0] + 5;
    c = g0 >> 26;
    g0 &= 0x3ffffff;
    uint32_t g1 = h[1] + c;
    c = g1 >> 26;
    g1 &= 0x3ffffff;
    uint32_t g2 = h[2] + c;
    c = g2 >> 26;
    g2 &= 0x3ffffff;
    uint32_t g3 = h[3] + c;
    c = g3 >> 26;
    g3 &= 0x3ffffff;
    uint32_t g4 = h[4] + c - (1u << 26);

    // Select h if h < p, else h + -p; branch-free.
    uint32_t select_mask = (g4 >> 31) - 1; // all-ones when g4 has no borrow (h >= p) -> pick g
    g0 &= select_mask;
    g1 &= select_mask;
    g2 &= select_mask;
    g3 &= select_mask;
    g4 &= select_mask;
    select_mask = ~select_mask;
    h[0] = (h[0] & select_mask) | g0;
    h[1] = (h[1] & select_mask) | g1;
    h[2] = (h[2] & select_mask) | g2;
    h[3] = (h[3] & select_mask) | g3;
    h[4] = (h[4] & select_mask) | g4;

    // Reassemble h into four 32-bit words (h mod 2^128).
    uint32_t f0 = (h[0]) | (h[1] << 26);
    uint32_t f1 = (h[1] >> 6) | (h[2] << 20);
    uint32_t f2 = (h[2] >> 12) | (h[3] << 14);
    uint32_t f3 = (h[3] >> 18) | (h[4] << 8);

    // tag = (h + s) mod 2^128, where s = key[16..32].
    uint64_t f = (uint64_t)f0 + rd_le32(key + 16);
    f0 = (uint32_t)f;
    f = (uint64_t)f1 + rd_le32(key + 20) + (f >> 32);
    f1 = (uint32_t)f;
    f = (uint64_t)f2 + rd_le32(key + 24) + (f >> 32);
    f2 = (uint32_t)f;
    f = (uint64_t)f3 + rd_le32(key + 28) + (f >> 32);
    f3 = (uint32_t)f;

    wr_le32(tag + 0, f0);
    wr_le32(tag + 4, f1);
    wr_le32(tag + 8, f2);
    wr_le32(tag + 12, f3);
}

// --- the entries -----------------------------------------------------------

// One-shot over the members already set: split the key, absorb the message, reduce and add s.
embed_bool protocore_poly1305_mac(uint8_t *work, const uint8_t *key, const uint8_t *msg, size_t len, uint8_t *out)
{
    if (!key || !out)
    {
        return EMBED_FALSE;
    }
    poly1305_state_init(work, key);
    poly1305_absorb(work, msg, len);
    poly1305_reduce(work, key, out);
    return EMBED_TRUE;
}

void protocore_poly1305_begin(uint8_t *work, const uint8_t *key)
{
    poly1305_state_init(work, key);
}

void protocore_poly1305_take(uint8_t *work, const uint8_t *msg, size_t len)
{
    poly1305_absorb(work, msg, len);
}

void protocore_poly1305_finish(uint8_t *work, const uint8_t *key, uint8_t *out)
{
    poly1305_reduce(work, key, out);
}

#endif // PROTOCORE_ENABLE_POLY1305
