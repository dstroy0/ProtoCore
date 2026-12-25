// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rsa.c
 * @brief RSA-2048 PKCS#1 v1.5 verify and sign (RFC 8017 sec 8.2, see rsa.h).
 *
 * One context and one set of entries; only the modular multiply has arms. The accelerator's single-shot
 * MODMULT runs it where the part carries one. The Montgomery multiply of the classic ESP32 block runs it
 * there, and the ladder then runs in the Montgomery domain. A software Montgomery multiply runs it on every
 * other part, in the same domain. The square-and-multiply ladder, the PKCS#1 v1.5 encoding, the
 * digest and the constant-time compare sit above the seam and are the same on each arm.
 *
 * The context is this file's. Offsets split the borrow of the module into four regions. The SHA-256,
 * the SHA-512 and the bignum conversions each have one, and the working set of the ladder is the last.
 * Thus the private exponent and the encoded block never touch the stack.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_RSA

#include "crypto/asymmetric/bignum/bignum.h" // protocore_bignum, the byte conversions and the limb compare
#include "crypto/asymmetric/rsa/rsa.h"
#include "crypto/ct_eq/ct_eq.h" // protocore_ct_eq
#include "crypto/hash/sha256/sha256.h"
#include "crypto/hash/sha512/sha512.h"
#include "memoria_operor/memoria_operor.h"

EMBED_BEGIN_DECLS

// The one definition of RsaCtx - private to this TU, and the same members on each arm. The
// accelerator multiplies two residues; it does not raise one to a power, encode a block, or hash a
// message. Those are this file's. Thus the state an operation carries is the same on each arm and only
// the multiply below has arms.
//
// An entry stages a multiply's operands here and the seam reads them. Thus the seam carries one
// parameter. Only what is not derivable: the context lives at a fixed offset in the caller's borrow.
// Thus a macro computes it from the pointer, and nothing stores it.
typedef struct
{
    const uint8_t *msg;                          ///< the message the digest covers
    size_t msg_len;                              ///< its length
    const uint32_t *x;                           ///< left operand of the staged multiply
    const uint32_t *y;                           ///< right operand of the staged multiply
    uint32_t *z;                                 ///< where the staged multiply lands
    uint32_t mprime;                             ///< -n^-1 mod 2^32, the Montgomery constant of each multiply
    protocore_rsa_hash hash;                     ///< which digest, and which DigestInfo goes in front of it
    protocore_bignum n;                          ///< the modulus every multiply reduces against
    protocore_bignum base;                       ///< the value the ladder raises
    protocore_bignum exp;                        ///< the exponent the ladder walks
    protocore_bignum acc;                        ///< the accumulator, and the result
    protocore_bignum product;                    ///< acc * base at each bit, which a mask keeps or drops
    protocore_bignum rr;                         ///< R^2 mod n, the other Montgomery constant
    uint32_t prod[2 * PROTOCORE_BN_LIMBS];       ///< the accumulator of the software Montgomery multiply
    uint8_t digest[PROTOCORE_SHA512_DIGEST_LEN]; ///< the message digest, the selected algorithm's length
    uint8_t em[PROTOCORE_RSA_KEY_BYTES];         ///< the PKCS#1 v1.5 block that holds the encoded digest
    uint8_t recovered[PROTOCORE_RSA_KEY_BYTES];  ///< the block a verify raises the signature to
} RsaCtx;

// The caller's borrow, split. It has a region for each digest that this file drives through its own namespace,
// and a region for the bignum conversions. The working set of the ladder comes last. One split, each arm.
#define RSA_OFF_SHA256 0u
#define RSA_OFF_SHA512 (RSA_OFF_SHA256 + PROTOCORE_SHA256_BORROW)
#define RSA_OFF_BIGNUM (RSA_OFF_SHA512 + PROTOCORE_SHA512_BORROW)
#define RSA_OFF_CTX (RSA_OFF_BIGNUM + PROTOCORE_BIGNUM_BORROW)
EMBED_STATIC_ASSERT(RSA_OFF_CTX + sizeof(RsaCtx) <= PROTOCORE_RSA_BORROW,
                    "PROTOCORE_RSA_BORROW is short of the two digest regions, the bignum region and the ladder's "
                    "working set - raise it in protocore_config.h, which derives PROTOCORE_SECURE_ARENA_SIZE from it");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(RSA_OFF_CTX % _Alignof(RsaCtx) == 0,
                    "RSA_OFF_CTX is not a multiple of alignof(RsaCtx) - RSA_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define RSA_SHA256(w) ((w) + RSA_OFF_SHA256)
#define RSA_SHA512(w) ((w) + RSA_OFF_SHA512)
#define RSA_BIGNUM(w) ((w) + RSA_OFF_BIGNUM)
#define RSA_CTX(w)                                                                                                     \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const RsaCtx *)(const void *)((w) + RSA_OFF_CTX),                                            \
        default: (RsaCtx *)(void *)((w) + RSA_OFF_CTX))

// ---------------------------------------------------------------------------
// DigestInfo for SHA-256 / SHA-512 (PKCS#1 v1.5, RFC 8017 sec 9.2, RFC 5754)
// ---------------------------------------------------------------------------

const uint8_t protocore_pkcs1_sha256_digestinfo[PROTOCORE_PKCS1_DIGESTINFO_LEN] = {
    0x30, 0x31,                                           // SEQUENCE, length 49
    0x30, 0x0d,                                           // SEQUENCE, length 13 (AlgorithmIdentifier)
    0x06, 0x09,                                           // OID, length 9
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, // OID 2.16.840.1.101.3.4.2.1
    0x05, 0x00,                                           // NULL parameters
    0x04, 0x20                                            // OCTET STRING, length 32 (digest follows)
};

const uint8_t protocore_pkcs1_sha512_digestinfo[PROTOCORE_PKCS1_SHA512_DIGESTINFO_LEN] = {
    0x30, 0x51,                                           // SEQUENCE, length 81
    0x30, 0x0d,                                           // SEQUENCE, length 13 (AlgorithmIdentifier)
    0x06, 0x09,                                           // OID, length 9
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, // OID 2.16.840.1.101.3.4.2.3
    0x05, 0x00,                                           // NULL parameters
    0x04, 0x40                                            // OCTET STRING, length 64 (digest follows)
};

// ---------------------------------------------------------------------------
// z = x*y mod n over the staged operands.
//
// The RSA MODMULT is modulus-generic, and each 2048-bit exponentiation costs it. Thus the arms divide
// here, and not around the ladder. The crypto HAL states PROTOCORE_RSA_MODMUL_HW for each die, as
// crypto/asymmetric/ecdsa.c and crypto/asymmetric/fe25519.h do. A host build gets to the same function
// through the host arm of the HAL. Thus a host test compiles and runs the accelerated path.
// PROTOCORE_RSA_CLASSIC states the classic ESP32 block, which the HAL drives by its Montgomery multiply.
// ---------------------------------------------------------------------------

// m' = -n^-1 mod 2^32 by Newton, and R^2 mod n by 4096 conditional doublings from 1. Both are
// functions of the modulus alone. Thus a ladder derives them once and every multiply under it reuses
// them. Newton doubles the correct low bits each round, and an odd seed starts with three. Thus five
// rounds reach ninety-six - past the thirty-two the word holds.
static void rsa_mont(uint8_t *work)
{
    RsaCtx *ctx = RSA_CTX(work);
    const uint32_t n0 = ctx->n.d[0];

    uint32_t inv = n0;
    for (int i = 0; i < 5; i++)
    {
        inv *= 2u - n0 * inv;
    }
    ctx->mprime = 0u - inv;

    uint32_t *t = ctx->rr.d;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = t, .val = 0, .bytes = sizeof(ctx->rr.d));
    t[0] = 1u;
    for (int i = 0; i < 2 * PROTOCORE_BN_LIMBS * 32; i++)
    {
        uint32_t carry = 0;
        for (int k = 0; k < PROTOCORE_BN_LIMBS; k++)
        {
            const uint32_t nc = t[k] >> 31;
            t[k] = (t[k] << 1) | carry;
            carry = nc;
        }
        // t was below n. Thus the double is below 2n and one subtract canonicalizes it. The bit that
        // left the top is the borrow that leaves it.
        if (carry || bn_cmp_raw(t, ctx->n.d, PROTOCORE_BN_LIMBS) >= 0)
        {
            uint64_t borrow = 0;
            for (int k = 0; k < PROTOCORE_BN_LIMBS; k++)
            {
                const uint64_t v = (uint64_t)t[k] - ctx->n.d[k] - borrow;
                t[k] = (uint32_t)v;
                borrow = (v >> 32) & 1u;
            }
        }
    }
}

#if PROTOCORE_RSA_MODMUL_HW
static void rsa_modmul_begin(uint8_t *work)
{
    protocore_rsa_hw_acquire();
    rsa_mont(work);
}

static void rsa_modmul(uint8_t *work)
{
    RsaCtx *ctx = RSA_CTX(work);
    protocore_rsa_modmul(ctx->z, ctx->x, ctx->y, ctx->n.d, ctx->mprime, ctx->rr.d, PROTOCORE_BN_LIMBS);
}

static void rsa_modmul_end(const uint8_t *work)
{
    (void)work;
    protocore_rsa_hw_release();
}
#else
#if defined(PROTOCORE_RSA_CLASSIC)
// z = x*y*R^-1 mod n, R = 2^2048, on the classic block. The block gives a value below 2n. Thus one masked subtract
// canonicalizes it, and its time does not depend on the operands.
static void rsa_modmul(uint8_t *work)
{
    RsaCtx *ctx = RSA_CTX(work);
    protocore_rsa_montmul(ctx->z, ctx->x, ctx->y, ctx->n.d, ctx->mprime, PROTOCORE_BN_LIMBS);
    (void)bn_csub_ct(ctx->z, ctx->n.d, 0u, PROTOCORE_BN_LIMBS);
}
#else
// z = x*y*R^-1 mod n, R = 2^2048, by one Montgomery multiply (CIOS), as the host arm of the accelerator computes it.
// The reduction steps with the product, one limb at a time. Thus a multiply costs O(limbs^2) words. The double-width
// prod holds the accumulator of PROTOCORE_BN_LIMBS + 2 limbs. Thus z can be x or y.
static void rsa_modmul(uint8_t *work)
{
    RsaCtx *ctx = RSA_CTX(work);
    uint32_t *const s = ctx->prod;
    const uint32_t *const m = ctx->n.d;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = (PROTOCORE_BN_LIMBS + 2u) * sizeof(uint32_t));
    for (int i = 0; i < PROTOCORE_BN_LIMBS; i++)
    {
        uint64_t carry = 0u;
        for (int j = 0; j < PROTOCORE_BN_LIMBS; j++)
        {
            const uint64_t v = (uint64_t)s[j] + (uint64_t)ctx->x[j] * ctx->y[i] + carry;
            s[j] = (uint32_t)v;
            carry = v >> 32;
        }
        uint64_t v = (uint64_t)s[PROTOCORE_BN_LIMBS] + carry;
        s[PROTOCORE_BN_LIMBS] = (uint32_t)v;
        s[PROTOCORE_BN_LIMBS + 1] = (uint32_t)(v >> 32);

        // u makes the low limb zero. Thus the accumulator moves down one limb in each round.
        const uint32_t u = s[0] * ctx->mprime;
        v = (uint64_t)s[0] + (uint64_t)u * m[0];
        carry = v >> 32;
        for (int j = 1; j < PROTOCORE_BN_LIMBS; j++)
        {
            v = (uint64_t)s[j] + (uint64_t)u * m[j] + carry;
            s[j - 1] = (uint32_t)v;
            carry = v >> 32;
        }
        v = (uint64_t)s[PROTOCORE_BN_LIMBS] + carry;
        s[PROTOCORE_BN_LIMBS - 1] = (uint32_t)v;
        s[PROTOCORE_BN_LIMBS] = s[PROTOCORE_BN_LIMBS + 1] + (uint32_t)(v >> 32);
    }
    // The accumulator is below 2n. Thus one masked subtract canonicalizes it, and its time does not depend on it.
    (void)bn_csub_ct(s, m, s[PROTOCORE_BN_LIMBS], PROTOCORE_BN_LIMBS);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->z, .src = s, .bytes = PROTOCORE_BN_LIMBS * sizeof(uint32_t));
}
#endif

// The ladder runs in the Montgomery domain. There, base * R is the base, and R mod n is one. The ladder sets the
// accumulator to one before this. Thus a multiply by R^2 moves each of the two in.
static void rsa_modmul_begin(uint8_t *work)
{
    RsaCtx *ctx = RSA_CTX(work);
#if defined(PROTOCORE_RSA_CLASSIC)
    protocore_rsa_hw_acquire();
#endif
    rsa_mont(work);
    ctx->x = ctx->base.d;
    ctx->y = ctx->rr.d;
    ctx->z = ctx->base.d;
    rsa_modmul(work);
    ctx->x = ctx->acc.d;
    ctx->y = ctx->rr.d;
    ctx->z = ctx->acc.d;
    rsa_modmul(work);
}

// A multiply by 1 moves the accumulator out of the Montgomery domain: acc * R * 1 * R^-1 = acc.
static void rsa_modmul_end(uint8_t *work)
{
    RsaCtx *ctx = RSA_CTX(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->product.d, .val = 0, .bytes = sizeof(ctx->product.d));
    ctx->product.d[0] = 1u;
    ctx->x = ctx->acc.d;
    ctx->y = ctx->product.d;
    ctx->z = ctx->acc.d;
    rsa_modmul(work);
#if defined(PROTOCORE_RSA_CLASSIC)
    protocore_rsa_hw_release();
#endif
}
#endif // PROTOCORE_RSA_MODMUL_HW

// --- the ladder and the encoding (one arm, both multiplies) ----------------

// acc = base^exp mod n, square-and-multiply. Each exponent bit costs one square and one multiply, and a mask keeps
// the product where the bit is 1. Thus the work at each bit does not depend on the bit. The ladder walks a secret
// exponent (the d of a sign) over all 2048 bits. A public exponent (the e of a verify) starts at its top set bit, which
// tells nothing that e does not already tell.
static void rsa_modexp(uint8_t *work, embed_bool exp_secret)
{
    RsaCtx *ctx = RSA_CTX(work);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->acc.d, .val = 0, .bytes = sizeof(ctx->acc.d));
    ctx->acc.d[0] = 1u;

    int top_limb = PROTOCORE_BN_LIMBS - 1;
    int top_bit = 31;
    if (!exp_secret)
    {
        while (top_limb >= 0 && ctx->exp.d[top_limb] == 0u)
        {
            top_limb--;
        }
        if (top_limb < 0)
        {
            return; // exp == 0 -> the accumulator is already 1
        }
        // The scan above gives ctx->exp.d[top_limb] != 0. Thus this finds a set bit before top_bit passes 0.
        while (((ctx->exp.d[top_limb] >> top_bit) & 1u) == 0u)
        {
            top_bit--;
        }
    }

    rsa_modmul_begin(work);
    for (int limb = top_limb; limb >= 0; limb--)
    {
        const int start = (limb == top_limb) ? top_bit : 31;
        for (int bit = start; bit >= 0; bit--)
        {
            ctx->x = ctx->acc.d;
            ctx->y = ctx->acc.d;
            ctx->z = ctx->acc.d;
            rsa_modmul(work);
            ctx->x = ctx->acc.d;
            ctx->y = ctx->base.d;
            ctx->z = ctx->product.d;
            rsa_modmul(work);
            bn_select_ct(ctx->acc.d, ctx->product.d, (ctx->exp.d[limb] >> bit) & 1u, PROTOCORE_BN_LIMBS);
        }
    }
    rsa_modmul_end(work);
}

// Digest the staged message and lay it out as the PKCS#1 v1.5 block em (RFC 8017 sec 9.2):
//
// ```
//   0x00 0x01 [0xFF x pad] 0x00 [DigestInfo] [digest]
// ```
static void rsa_encode(uint8_t *work)
{
    RsaCtx *ctx = RSA_CTX(work);
    const uint8_t *di;
    size_t di_len;
    size_t digest_len;

    if (ctx->hash == PROTOCORE_RSA_HASH_SHA512)
    {
        Sha512.hash(RSA_SHA512(work), ctx->msg, ctx->msg_len, ctx->digest);
        digest_len = PROTOCORE_SHA512_DIGEST_LEN;
        di = protocore_pkcs1_sha512_digestinfo;
        di_len = PROTOCORE_PKCS1_SHA512_DIGESTINFO_LEN;
    }
    else
    {
        Sha256.hash(RSA_SHA256(work), ctx->msg, ctx->msg_len, ctx->digest);
        digest_len = PROTOCORE_SHA256_DIGEST_LEN;
        di = protocore_pkcs1_sha256_digestinfo;
        di_len = PROTOCORE_PKCS1_DIGESTINFO_LEN;
    }

    const size_t pad_len = PROTOCORE_RSA_KEY_BYTES - 3u - di_len - digest_len;
    ctx->em[0] = 0x00;
    ctx->em[1] = 0x01;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->em + 2, .val = 0xFF, .bytes = pad_len);
    ctx->em[2 + pad_len] = 0x00;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->em + 3 + pad_len, .src = di, .bytes = di_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->em + 3 + pad_len + di_len, .src = ctx->digest, .bytes = digest_len);
}

// RFC 8017 sec B.2.1: the mask generation function PSS masks its data block with. Hash(seed ||
// counter) blocks, concatenated, truncated to mask_len.
static void mgf1_sha256(uint8_t *work, const uint8_t *seed, size_t seed_len, uint8_t *mgf_mask, size_t mask_len)
{
    uint8_t buf[PROTOCORE_SHA256_DIGEST_LEN + 4u];
    uint8_t block[PROTOCORE_SHA256_DIGEST_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = seed, .bytes = seed_len);
    uint32_t counter = 0;
    size_t off = 0;
    while (off < mask_len)
    {
        buf[seed_len + 0u] = (uint8_t)(counter >> 24);
        buf[seed_len + 1u] = (uint8_t)(counter >> 16);
        buf[seed_len + 2u] = (uint8_t)(counter >> 8);
        buf[seed_len + 3u] = (uint8_t)counter;
        Sha256.hash(RSA_SHA256(work), buf, seed_len + 4u, block);
        const size_t left = mask_len - off;
        const size_t n = left < PROTOCORE_SHA256_DIGEST_LEN ? left : (size_t)PROTOCORE_SHA256_DIGEST_LEN;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mgf_mask + off, .src = block, .bytes = n);
        off += n;
        counter++;
    }
}

// RFC 8017 sec 9.1.2 EMSA-PSS-VERIFY, with SHA-256, MGF1-SHA-256 and a salt as long as the digest.
// That is the scheme of rsa_pss_rsae_sha256 (RFC 8446 sec 4.2.3). emBits is modBits - 1 = 2047. Thus
// emLen is the modulus length and exactly one leading bit must be zero.
static embed_bool rsa_pss_consistent(uint8_t *work)
{
    RsaCtx *ctx = RSA_CTX(work);
    const size_t hlen = PROTOCORE_SHA256_DIGEST_LEN;
    const size_t slen = hlen;
    const size_t emlen = PROTOCORE_RSA_KEY_BYTES;
    const uint8_t *em = ctx->recovered;

    // step 2
    Sha256.hash(RSA_SHA256(work), ctx->msg, ctx->msg_len, ctx->digest);

    // steps 3 and 4
    EMBED_STATIC_ASSERT(PROTOCORE_RSA_KEY_BYTES >= 2u * PROTOCORE_SHA256_DIGEST_LEN + 2u,
                        "the block has the digest and salt");
    if (em[emlen - 1u] != 0xBCu)
    {
        return EMBED_FALSE;
    }
    // steps 5 and 6
    const size_t dblen = emlen - hlen - 1u;
    if ((em[0] & 0x80u) != 0u)
    {
        return EMBED_FALSE;
    }
    const uint8_t *h = em + dblen;

    // steps 7, 8 and 9: this path does not use the PKCS#1 v1.5 block. Thus it is the data block here.
    uint8_t *db = ctx->em;
    mgf1_sha256(work, h, hlen, db, dblen);
    for (size_t i = 0; i < dblen; i++)
    {
        db[i] ^= em[i];
    }
    db[0] &= 0x7Fu;

    // step 10
    const size_t ps = emlen - hlen - slen - 2u;
    for (size_t i = 0; i < ps; i++)
    {
        if (db[i] != 0u)
        {
            return EMBED_FALSE;
        }
    }
    if (db[ps] != 0x01u)
    {
        return EMBED_FALSE;
    }

    // steps 11, 12 and 13: M' is eight zero octets, the message digest, then the recovered salt.
    uint8_t mprime[8u + PROTOCORE_SHA256_DIGEST_LEN + PROTOCORE_SHA256_DIGEST_LEN];
    uint8_t hprime[PROTOCORE_SHA256_DIGEST_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = mprime, .val = 0, .bytes = 8u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mprime + 8u, .src = ctx->digest, .bytes = hlen);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mprime + 8u + hlen, .src = db + ps + 1u, .bytes = slen);
    Sha256.hash(RSA_SHA256(work), mprime, sizeof(mprime), hprime);

    // step 14
    return protocore_ct_eq(h, hprime, hlen);
}

// --- the entries -----------------------------------------------------------

void protocore_rsa_verify(uint8_t *work)
{
    RsaV.ok = EMBED_FALSE;
    if (!RsaV.verify_args.n || !RsaV.verify_args.e || !RsaV.verify_args.sig ||
        RsaV.verify_args.sig_len != PROTOCORE_RSA_KEY_BYTES)
    {
        return;
    }
    RsaCtx *ctx = RSA_CTX(work);

    BignumV.from_bytes_args.out = &ctx->n;
    BignumV.from_bytes_args.bytes = RsaV.verify_args.n;
    BignumV.from_bytes_args.len = PROTOCORE_RSA_KEY_BYTES;
    Bignum.from_bytes(RSA_BIGNUM(work));

    BignumV.from_bytes_args.out = &ctx->base;
    BignumV.from_bytes_args.bytes = RsaV.verify_args.sig;
    BignumV.from_bytes_args.len = PROTOCORE_RSA_KEY_BYTES;
    Bignum.from_bytes(RSA_BIGNUM(work));

    BignumV.from_bytes_args.out = &ctx->exp;
    BignumV.from_bytes_args.bytes = RsaV.verify_args.e;
    BignumV.from_bytes_args.len = 4u;
    Bignum.from_bytes(RSA_BIGNUM(work));

    // RFC 8017 sec 5.2.2: the signature representative is an integer between 0 and n-1.
    BignumV.cmp_args.a = &ctx->base;
    BignumV.cmp_args.b = &ctx->n;
    Bignum.cmp(RSA_BIGNUM(work));
    if (BignumV.sign >= 0)
    {
        return;
    }

    rsa_modexp(work, EMBED_FALSE);

    BignumV.to_bytes_args.bytes = ctx->recovered;
    BignumV.to_bytes_args.in = &ctx->acc;
    Bignum.to_bytes(RSA_BIGNUM(work));

    ctx->msg = RsaV.verify_args.msg;
    ctx->msg_len = RsaV.verify_args.msg_len;
    ctx->hash = RsaV.verify_args.hash;

    // PSS recovers a salt out of the block, and does not build a deterministic block again. Thus there
    // is nothing to compare the block against, and the check is its own.
    if (ctx->hash == PROTOCORE_RSA_HASH_PSS_SHA256)
    {
        RsaV.ok = rsa_pss_consistent(work);
        return;
    }

    rsa_encode(work);
    if (protocore_ct_eq(ctx->recovered, ctx->em, PROTOCORE_RSA_KEY_BYTES))
    {
        RsaV.ok = EMBED_TRUE;
    }
}

void protocore_rsa_sign(uint8_t *work)
{
    RsaV.ok = EMBED_FALSE;
    if (!RsaV.sign_args.n || !RsaV.sign_args.d || !RsaV.sign_args.sig)
    {
        return;
    }
    RsaCtx *ctx = RSA_CTX(work);

    ctx->msg = RsaV.sign_args.msg;
    ctx->msg_len = RsaV.sign_args.msg_len;
    ctx->hash = RsaV.sign_args.hash;
    rsa_encode(work);

    BignumV.from_bytes_args.out = &ctx->n;
    BignumV.from_bytes_args.bytes = RsaV.sign_args.n;
    BignumV.from_bytes_args.len = PROTOCORE_RSA_KEY_BYTES;
    Bignum.from_bytes(RSA_BIGNUM(work));

    BignumV.from_bytes_args.out = &ctx->exp;
    BignumV.from_bytes_args.bytes = RsaV.sign_args.d;
    BignumV.from_bytes_args.len = PROTOCORE_RSA_KEY_BYTES;
    Bignum.from_bytes(RSA_BIGNUM(work));

    BignumV.from_bytes_args.out = &ctx->base;
    BignumV.from_bytes_args.bytes = ctx->em;
    BignumV.from_bytes_args.len = PROTOCORE_RSA_KEY_BYTES;
    Bignum.from_bytes(RSA_BIGNUM(work));

    // RFC 8017 sec 5.2.1: the message representative is an integer between 0 and n-1.
    BignumV.cmp_args.a = &ctx->base;
    BignumV.cmp_args.b = &ctx->n;
    Bignum.cmp(RSA_BIGNUM(work));
    if (BignumV.sign >= 0)
    {
        return;
    }

    rsa_modexp(work, EMBED_TRUE);

    BignumV.to_bytes_args.bytes = RsaV.sign_args.sig;
    BignumV.to_bytes_args.in = &ctx->acc;
    Bignum.to_bytes(RSA_BIGNUM(work));
    RsaV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
RsaVars RsaV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_RSA
