// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha3.c
 * @brief Keccak-f[1600] sponge implementation (see sha3.h). Little-endian octet addressing.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SHA3

#include "crypto/hash/sha3/sha3.h"
#include "memoria_operor/memoria_operor.h"

EMBED_BEGIN_DECLS

// The one definition of KeccakCtx - private to this TU. It sits at SHA3_OFF_CTX in the caller's
// borrow. Thus its size never leaves this file and no consumer can name it.
//
// `in_pos` counts the octets of the current block that a stream absorbs. `out_pos` counts the
// octets of the current block that the squeeze uses. `domain` is the separation byte that the pad
// writes. `absorbed` says that the pad is in the sponge and the sponge can squeeze.
typedef struct KeccakCtx
{
    uint64_t st[25];
    uint32_t rate;
    uint32_t in_pos;
    uint32_t out_pos;
    uint8_t domain;
    uint8_t absorbed;
} KeccakCtx;

// The caller's borrow: one sponge. The borrow IS the sponge. Thus a streaming XOF and a one-shot are
// two borrows and neither disturbs the other.
#define SHA3_OFF_CTX 0u
EMBED_STATIC_ASSERT(SHA3_OFF_CTX + sizeof(struct KeccakCtx) <= PROTOCORE_SHA3_BORROW,
                    "PROTOCORE_SHA3_BORROW is short of the sponge - raise it in protocore_config.h, "
                    "which sums it into the secure arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(SHA3_OFF_CTX % _Alignof(KeccakCtx) == 0,
                    "SHA3_OFF_CTX is not a multiple of alignof(KeccakCtx) - SHA3_SPONGE() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The sponge, at its offset in the caller's borrow.
#define SHA3_SPONGE(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const KeccakCtx *)(const void *)((w) + SHA3_OFF_CTX),                                        \
        default: (KeccakCtx *)(void *)((w) + SHA3_OFF_CTX))

// The iota round constants of Keccak-f[1600] (FIPS 202 sec 3.2.5).
static const uint64_t protocore_keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL, 0x000000000000808bULL,
    0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL, 0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

// A left rotation of a lane by 1 to 63 bits.
#define KECCAK_ROL(lane_, bits_) (((lane_) << (bits_)) | ((lane_) >> (64u - (bits_))))

// One plane of chi (FIPS 202 sec 3.2.4) on the five lanes b_a .. b_u, to the plane plane_ of the state to_.
#define KECCAK_CHI(to_, plane_)                                                                                        \
    to_##plane_##a = b_a ^ ((~b_e) & b_i);                                                                             \
    to_##plane_##e = b_e ^ ((~b_i) & b_o);                                                                             \
    to_##plane_##i = b_i ^ ((~b_o) & b_u);                                                                             \
    to_##plane_##o = b_o ^ ((~b_u) & b_a);                                                                             \
    to_##plane_##u = b_u ^ ((~b_a) & b_e)

// One round of Keccak-f[1600] from the lanes of from_ to the lanes of to_, with the round constant rc_. Theta, rho and
// pi go lane by lane, and chi goes plane by plane. Lane xy is lane x of plane y. The planes are b, g, k, m and s. The
// lanes in a plane are a, e, i, o and u. The rotations are the rho offsets of FIPS 202 Table 2.
#define KECCAK_ROUND(from_, to_, rc_)                                                                                  \
    c_a = from_##ba ^ from_##ga ^ from_##ka ^ from_##ma ^ from_##sa;                                                   \
    c_e = from_##be ^ from_##ge ^ from_##ke ^ from_##me ^ from_##se;                                                   \
    c_i = from_##bi ^ from_##gi ^ from_##ki ^ from_##mi ^ from_##si;                                                   \
    c_o = from_##bo ^ from_##go ^ from_##ko ^ from_##mo ^ from_##so;                                                   \
    c_u = from_##bu ^ from_##gu ^ from_##ku ^ from_##mu ^ from_##su;                                                   \
    d_a = c_u ^ KECCAK_ROL(c_e, 1u);                                                                                   \
    d_e = c_a ^ KECCAK_ROL(c_i, 1u);                                                                                   \
    d_i = c_e ^ KECCAK_ROL(c_o, 1u);                                                                                   \
    d_o = c_i ^ KECCAK_ROL(c_u, 1u);                                                                                   \
    d_u = c_o ^ KECCAK_ROL(c_a, 1u);                                                                                   \
    b_a = from_##ba ^ d_a;                                                                                             \
    b_e = KECCAK_ROL(from_##ge ^ d_e, 44u);                                                                            \
    b_i = KECCAK_ROL(from_##ki ^ d_i, 43u);                                                                            \
    b_o = KECCAK_ROL(from_##mo ^ d_o, 21u);                                                                            \
    b_u = KECCAK_ROL(from_##su ^ d_u, 14u);                                                                            \
    KECCAK_CHI(to_, b);                                                                                                \
    to_##ba ^= (rc_);                                                                                                  \
    b_a = KECCAK_ROL(from_##bo ^ d_o, 28u);                                                                            \
    b_e = KECCAK_ROL(from_##gu ^ d_u, 20u);                                                                            \
    b_i = KECCAK_ROL(from_##ka ^ d_a, 3u);                                                                             \
    b_o = KECCAK_ROL(from_##me ^ d_e, 45u);                                                                            \
    b_u = KECCAK_ROL(from_##si ^ d_i, 61u);                                                                            \
    KECCAK_CHI(to_, g);                                                                                                \
    b_a = KECCAK_ROL(from_##be ^ d_e, 1u);                                                                             \
    b_e = KECCAK_ROL(from_##gi ^ d_i, 6u);                                                                             \
    b_i = KECCAK_ROL(from_##ko ^ d_o, 25u);                                                                            \
    b_o = KECCAK_ROL(from_##mu ^ d_u, 8u);                                                                             \
    b_u = KECCAK_ROL(from_##sa ^ d_a, 18u);                                                                            \
    KECCAK_CHI(to_, k);                                                                                                \
    b_a = KECCAK_ROL(from_##bu ^ d_u, 27u);                                                                            \
    b_e = KECCAK_ROL(from_##ga ^ d_a, 36u);                                                                            \
    b_i = KECCAK_ROL(from_##ke ^ d_e, 10u);                                                                            \
    b_o = KECCAK_ROL(from_##mi ^ d_i, 15u);                                                                            \
    b_u = KECCAK_ROL(from_##so ^ d_o, 56u);                                                                            \
    KECCAK_CHI(to_, m);                                                                                                \
    b_a = KECCAK_ROL(from_##bi ^ d_i, 62u);                                                                            \
    b_e = KECCAK_ROL(from_##go ^ d_o, 55u);                                                                            \
    b_i = KECCAK_ROL(from_##ku ^ d_u, 39u);                                                                            \
    b_o = KECCAK_ROL(from_##ma ^ d_a, 41u);                                                                            \
    b_u = KECCAK_ROL(from_##se ^ d_e, 2u);                                                                             \
    KECCAK_CHI(to_, s)

// The lanes of plane plane_ of the state to_, from the sponge.
#define KECCAK_LOAD(to_, plane_, first_)                                                                               \
    uint64_t to_##plane_##a = st[(first_)];                                                                            \
    uint64_t to_##plane_##e = st[(first_) + 1u];                                                                       \
    uint64_t to_##plane_##i = st[(first_) + 2u];                                                                       \
    uint64_t to_##plane_##o = st[(first_) + 3u];                                                                       \
    uint64_t to_##plane_##u = st[(first_) + 4u]

// The five lanes row_##a .. row_##u, one declaration for each lane.
#define KECCAK_DECLARE(row_)                                                                                           \
    uint64_t row_##a;                                                                                                  \
    uint64_t row_##e;                                                                                                  \
    uint64_t row_##i;                                                                                                  \
    uint64_t row_##o;                                                                                                  \
    uint64_t row_##u

// The lanes of plane plane_ of the state from_, to the sponge.
#define KECCAK_STORE(from_, plane_, first_)                                                                            \
    st[(first_)] = from_##plane_##a;                                                                                   \
    st[(first_) + 1u] = from_##plane_##e;                                                                              \
    st[(first_) + 2u] = from_##plane_##i;                                                                              \
    st[(first_) + 3u] = from_##plane_##o;                                                                              \
    st[(first_) + 4u] = from_##plane_##u

// Keccak-f[1600] (FIPS 202 sec 3.3) on the 25 lanes of @p st. Lane x of plane y is st[x + 5y]. The lanes stay in
// locals for the 24 rounds. Each pass of the loop does two rounds: one from state a to state e, and one back.
static void keccakf(uint64_t st[25])
{
    KECCAK_LOAD(a, b, 0u);
    KECCAK_LOAD(a, g, 5u);
    KECCAK_LOAD(a, k, 10u);
    KECCAK_LOAD(a, m, 15u);
    KECCAK_LOAD(a, s, 20u);
    KECCAK_DECLARE(eb);
    KECCAK_DECLARE(eg);
    KECCAK_DECLARE(ek);
    KECCAK_DECLARE(em);
    KECCAK_DECLARE(es);
    KECCAK_DECLARE(b_);
    KECCAK_DECLARE(c_);
    KECCAK_DECLARE(d_);
    for (uint32_t round = 0u; round < 24u; round += 2u)
    {
        KECCAK_ROUND(a, e, protocore_keccak_rc[round]);
        KECCAK_ROUND(e, a, protocore_keccak_rc[round + 1u]);
    }
    KECCAK_STORE(a, b, 0u);
    KECCAK_STORE(a, g, 5u);
    KECCAK_STORE(a, k, 10u);
    KECCAK_STORE(a, m, 15u);
    KECCAK_STORE(a, s, 20u);
}

// The sponge state is addressed as a little-endian octet string: octet p lives in lane p/8 at byte
// p%8. This makes absorb/squeeze byte order independent of the host's.
static inline void st_xor_byte(uint64_t st[25], size_t p, uint8_t b)
{
    st[p >> 3] ^= (uint64_t)b << (8 * (p & 7));
}

static inline uint8_t st_get_byte(const uint64_t st[25], size_t p)
{
    return (uint8_t)(st[p >> 3] >> (8 * (p & 7)));
}

// Empty the sponge, and set the rate and the domain-separation byte (0x06 SHA3, 0x1F SHAKE) of the pad.
static void protocore_keccak_begin(KeccakCtx *c, uint32_t rate, uint8_t domain)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = c->st, .val = 0, .bytes = sizeof(c->st));
    c->rate = rate;
    c->domain = domain;
    c->in_pos = 0u;
    c->absorbed = 0u;
}

// Absorb a part of the message. A block permutes when it is full. Thus the parts can be of any length.
static void protocore_keccak_feed(KeccakCtx *c, const uint8_t *in, size_t inlen)
{
    while (inlen > 0u)
    {
        uint32_t take = c->rate - c->in_pos;
        if (inlen < take)
        {
            take = (uint32_t)inlen;
        }
        for (uint32_t p = 0u; p < take; p++)
        {
            st_xor_byte(c->st, c->in_pos + p, in[p]);
        }
        c->in_pos += take;
        in += take;
        inlen -= take;
        if (c->in_pos == c->rate)
        {
            keccakf(c->st);
            c->in_pos = 0u;
        }
    }
}

// Pad10*1 with the domain-separation byte, and the high bit of the last rate octet. Then the sponge can squeeze.
static void protocore_keccak_close(KeccakCtx *c)
{
    st_xor_byte(c->st, c->in_pos, c->domain);
    st_xor_byte(c->st, c->rate - 1u, 0x80);
    c->out_pos = c->rate; // force a permutation on the first squeeze
    c->absorbed = 1u;
}

// Absorb the whole message with domain-separation byte @p domain and pad. Then @p c can squeeze.
static void protocore_keccak_absorb(KeccakCtx *c, uint32_t rate, const uint8_t *in, size_t inlen, uint8_t domain)
{
    protocore_keccak_begin(c, rate, domain);
    protocore_keccak_feed(c, in, inlen);
    protocore_keccak_close(c);
}

// Squeeze @p outlen octets, permuting between blocks. May be called repeatedly for XOF use.
static void protocore_keccak_squeeze(KeccakCtx *c, uint8_t *out, size_t outlen)
{
    while (outlen)
    {
        if (c->out_pos == c->rate)
        {
            keccakf(c->st);
            c->out_pos = 0;
        }
        uint32_t n = c->rate - c->out_pos;
        if (n > outlen)
        {
            n = (uint32_t)outlen;
        }
        for (uint32_t k = 0; k < n; k++)
        {
            out[k] = st_get_byte(c->st, c->out_pos + k);
        }
        out += n;
        outlen -= n;
        c->out_pos += n;
    }
}

void protocore_sha3_absorb(uint8_t *work)
{
    protocore_keccak_absorb(SHA3_SPONGE(work), Sha3V.absorb_args.rate, Sha3V.absorb_args.in, Sha3V.absorb_args.inlen,
                            Sha3V.absorb_args.domain);
    Sha3V.ok = EMBED_TRUE;
}

void protocore_sha3_stream_begin(uint8_t *work)
{
    const uint32_t rate = Sha3V.stream_args.rate;
    if (rate == 0u || rate >= sizeof(SHA3_SPONGE(work)->st) || (rate % 8u) != 0u)
    {
        Sha3V.ok = EMBED_FALSE;
        return;
    }
    protocore_keccak_begin(SHA3_SPONGE(work), rate, Sha3V.stream_args.domain);
    Sha3V.ok = EMBED_TRUE;
}

void protocore_sha3_stream_feed(uint8_t *work)
{
    KeccakCtx *const c = SHA3_SPONGE(work);
    if (c->absorbed || (!Sha3V.feed_args.in && Sha3V.feed_args.inlen > 0u))
    {
        Sha3V.ok = EMBED_FALSE;
        return;
    }
    protocore_keccak_feed(c, Sha3V.feed_args.in, Sha3V.feed_args.inlen);
    Sha3V.ok = EMBED_TRUE;
}

void protocore_sha3_stream_close(uint8_t *work)
{
    KeccakCtx *const c = SHA3_SPONGE(work);
    if (c->absorbed)
    {
        Sha3V.ok = EMBED_FALSE;
        return;
    }
    protocore_keccak_close(c);
    Sha3V.ok = EMBED_TRUE;
}

void protocore_sha3_squeeze(uint8_t *work)
{
    if (!SHA3_SPONGE(work)->absorbed || !Sha3V.squeeze_args.out)
    {
        Sha3V.ok = EMBED_FALSE;
        return;
    }
    protocore_keccak_squeeze(SHA3_SPONGE(work), Sha3V.squeeze_args.out, Sha3V.squeeze_args.outlen);
    Sha3V.ok = EMBED_TRUE;
}

// One-shot digest: absorb the message at @p rate with the SHA3 domain byte, squeeze @p outlen octets.
static void sha3_digest(uint8_t *work, uint32_t rate, size_t outlen)
{
    if (!Sha3V.digest_args.out)
    {
        Sha3V.ok = EMBED_FALSE;
        return;
    }
    KeccakCtx *c = SHA3_SPONGE(work);
    protocore_keccak_absorb(c, rate, Sha3V.digest_args.in, Sha3V.digest_args.inlen, 0x06);
    protocore_keccak_squeeze(c, Sha3V.digest_args.out, outlen);
    Sha3V.ok = EMBED_TRUE;
}

void protocore_sha3_sha3_224(uint8_t *work)
{
    sha3_digest(work, PROTOCORE_KECCAK_RATE_SHA3_224, 28);
}

void protocore_sha3_sha3_256(uint8_t *work)
{
    sha3_digest(work, KECCAK_RATE_SHA3_256, 32);
}

void protocore_sha3_sha3_384(uint8_t *work)
{
    sha3_digest(work, PROTOCORE_KECCAK_RATE_SHA3_384, 48);
}

void protocore_sha3_sha3_512(uint8_t *work)
{
    sha3_digest(work, KECCAK_RATE_SHA3_512, 64);
}

// One-shot XOF: absorb the message at @p rate with the SHAKE domain byte, squeeze the requested run.
static void sha3_xof(uint8_t *work, uint32_t rate)
{
    if (!Sha3V.xof_args.out)
    {
        Sha3V.ok = EMBED_FALSE;
        return;
    }
    KeccakCtx *c = SHA3_SPONGE(work);
    protocore_keccak_absorb(c, rate, Sha3V.xof_args.in, Sha3V.xof_args.inlen, 0x1F);
    protocore_keccak_squeeze(c, Sha3V.xof_args.out, Sha3V.xof_args.outlen);
    Sha3V.ok = EMBED_TRUE;
}

void protocore_sha3_shake128(uint8_t *work)
{
    sha3_xof(work, KECCAK_RATE_SHAKE128);
}

void protocore_sha3_shake256(uint8_t *work)
{
    sha3_xof(work, KECCAK_RATE_SHAKE256);
}

void protocore_sha3_shake128_absorb(uint8_t *work)
{
    protocore_keccak_absorb(SHA3_SPONGE(work), KECCAK_RATE_SHAKE128, Sha3V.shake128_absorb_args.in,
                            Sha3V.shake128_absorb_args.inlen, 0x1F);
    Sha3V.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
Sha3Vars Sha3V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SHA3
