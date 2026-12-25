// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file slhdsa.c
 * @brief SLH-DSA (FIPS 205): key generation, signature and verification. See slhdsa.h.
 *
 * The tweakable hashes F, H, T and PRF run in two hash regions of the borrow. Region A holds F, H and PRF. Region B
 * holds T, which takes its inputs one at a time. Thus a WOTS+ public key and the FORS roots go to T as each one
 * appears, and the module keeps no array of them.
 *
 * The SHA2 sets hash PK.seed || toByte(0, 64 - n) or toByte(0, 128 - n) once per call, into two seeded states. Each
 * tweakable hash then starts from a copy of a seeded state. A hash borrow holds no pointer. Thus a copy of a borrow is
 * the same state.
 *
 * One treehash makes the root of each XMSS tree and each FORS tree, and the authentication path of one leaf. Its stack
 * holds one node for each height, at most 15.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SLHDSA

#include "crypto/hash/sha256/sha256.h"
#include "crypto/hash/sha3/sha3.h"
#include "crypto/hash/sha512/sha512.h"
#include "crypto/hmac_drbg/hmac_drbg.h"
#include "crypto/mac/hmac_sha256/hmac_sha256.h"
#include "crypto/mac/hmac_sha512/hmac_sha512.h"
#include "crypto/pqc/pqc_prehash/pqc_prehash.h"
#include "crypto/pqc/slhdsa/slhdsa.h"
#include "endian/endian.h"
#include "memoria_operor/memoria_operor.h"

// The hash families of the parameter sets.
#define SLHDSA_SHA2 1u
#define SLHDSA_SHAKE 2u

// w = 16: each WOTS+ digit has 4 bits, and len2 is 3 for each n of Table 2.
#define SLHDSA_LGW 4u
#define SLHDSA_W_MAX 15u
#define SLHDSA_LEN2 3u
#define SLHDSA_LEN_MAX (2u * PROTOCORE_SLHDSA_N_MAX + SLHDSA_LEN2)
// The highest tree of the sets: a FORS tree with a = 14. An XMSS tree has h' of 9 at most.
#define SLHDSA_TREE_MAX 14u
#define SLHDSA_K_MAX 35u
#define SLHDSA_M_MAX 49u

// The ADRS types of FIPS 205 sec 4.2.
#define SLHDSA_WOTS_HASH 0u
#define SLHDSA_WOTS_PK 1u
#define SLHDSA_TREE 2u
#define SLHDSA_FORS_TREE 3u
#define SLHDSA_FORS_ROOTS 4u
#define SLHDSA_WOTS_PRF 5u
#define SLHDSA_FORS_PRF 6u

// The two kinds of leaf of the treehash.
#define SLHDSA_LEAF_XMSS 0u
#define SLHDSA_LEAF_FORS 1u
// The target of a treehash that makes no authentication path.
#define SLHDSA_NO_TARGET UINT32_MAX

// One parameter set of FIPS 205 Table 2.
typedef struct
{
    uint8_t family;   ///< SLHDSA_SHA2 or SLHDSA_SHAKE
    uint8_t n;        ///< the security parameter in octets
    uint8_t h;        ///< the height of the hypertree
    uint8_t d;        ///< the layers of the hypertree
    uint8_t hp;       ///< h', the height of one XMSS tree
    uint8_t a;        ///< the height of one FORS tree
    uint8_t k;        ///< the FORS trees
    uint8_t m;        ///< the octets of H_msg
    uint16_t sig_len; ///< (1 + k(1 + a) + h + d len) n
} SlhDsaParam;

static const SlhDsaParam SLHDSA_PARAMS[PROTOCORE_SLHDSA_SET_COUNT] = {
    {SLHDSA_SHA2, 16u, 63u, 7u, 9u, 12u, 14u, 30u, 7856u},   {SLHDSA_SHA2, 16u, 66u, 22u, 3u, 6u, 33u, 34u, 17088u},
    {SLHDSA_SHA2, 24u, 63u, 7u, 9u, 14u, 17u, 39u, 16224u},  {SLHDSA_SHA2, 24u, 66u, 22u, 3u, 8u, 33u, 42u, 35664u},
    {SLHDSA_SHA2, 32u, 64u, 8u, 8u, 14u, 22u, 47u, 29792u},  {SLHDSA_SHA2, 32u, 68u, 17u, 4u, 9u, 35u, 49u, 49856u},
    {SLHDSA_SHAKE, 16u, 63u, 7u, 9u, 12u, 14u, 30u, 7856u},  {SLHDSA_SHAKE, 16u, 66u, 22u, 3u, 6u, 33u, 34u, 17088u},
    {SLHDSA_SHAKE, 24u, 63u, 7u, 9u, 14u, 17u, 39u, 16224u}, {SLHDSA_SHAKE, 24u, 66u, 22u, 3u, 8u, 33u, 42u, 35664u},
    {SLHDSA_SHAKE, 32u, 64u, 8u, 8u, 14u, 22u, 47u, 29792u}, {SLHDSA_SHAKE, 32u, 68u, 17u, 4u, 9u, 35u, 49u, 49856u},
};

// The zeros that pad PK.seed to one block of SHA-256 or SHA-512.
static const uint8_t SLHDSA_ZEROS[128] = {0u};

// The borrow of the caller, split: the two seeded states, the regions A and B, the region of the message, then the
// small fields.
#define SLHDSA_OFF_SEED_NARROW 0u
#define SLHDSA_OFF_SEED_WIDE (SLHDSA_OFF_SEED_NARROW + PROTOCORE_SHA256_BORROW)
#define SLHDSA_OFF_REGION_A (SLHDSA_OFF_SEED_WIDE + PROTOCORE_SHA512_BORROW)
#define SLHDSA_OFF_REGION_B (SLHDSA_OFF_REGION_A + PROTOCORE_SLHDSA_HASH_REGION)
#define SLHDSA_OFF_MSG (SLHDSA_OFF_REGION_B + PROTOCORE_SLHDSA_HASH_REGION)
#define SLHDSA_OFF_ADRS (SLHDSA_OFF_MSG + PROTOCORE_SLHDSA_MSG_REGION)
#define SLHDSA_OFF_AUX (SLHDSA_OFF_ADRS + 32u)
#define SLHDSA_OFF_ADRSC (SLHDSA_OFF_AUX + 32u)
#define SLHDSA_OFF_NODE (SLHDSA_OFF_ADRSC + 24u)
#define SLHDSA_OFF_ROOT (SLHDSA_OFF_NODE + PROTOCORE_SLHDSA_N_MAX)
#define SLHDSA_OFF_OPT (SLHDSA_OFF_ROOT + PROTOCORE_SLHDSA_N_MAX)
#define SLHDSA_OFF_STACK (SLHDSA_OFF_OPT + PROTOCORE_SLHDSA_N_MAX)
#define SLHDSA_OFF_HEIGHTS (SLHDSA_OFF_STACK + (SLHDSA_TREE_MAX + 1u) * PROTOCORE_SLHDSA_N_MAX)
#define SLHDSA_OFF_MD (SLHDSA_OFF_HEIGHTS + 16u)
#define SLHDSA_OFF_BLOCK (SLHDSA_OFF_MD + 64u)
#define SLHDSA_OFF_INNER (SLHDSA_OFF_BLOCK + 64u)
#define SLHDSA_OFF_HEAD (SLHDSA_OFF_INNER + 64u)
#define SLHDSA_OFF_PREHASH (SLHDSA_OFF_HEAD + 8u)
#define SLHDSA_OFF_DIGITS (SLHDSA_OFF_PREHASH + 80u)
#define SLHDSA_OFF_END (SLHDSA_OFF_DIGITS + 2u * (SLHDSA_LEN_MAX + 5u))

EMBED_STATIC_ASSERT(SLHDSA_OFF_END - SLHDSA_OFF_ADRS <= 1152u,
                    "the small fields of the SLH-DSA borrow pass the 1,152 octets that feature_en_error.h states");
EMBED_STATIC_ASSERT(SLHDSA_OFF_END <= PROTOCORE_SLHDSA_BORROW,
                    "PROTOCORE_SLHDSA_BORROW is short of the regions and the fields - raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(PROTOCORE_SLHDSA_HASH_STATE >= PROTOCORE_SHA256_BORROW &&
                        PROTOCORE_SLHDSA_HASH_STATE >= PROTOCORE_SHA512_BORROW &&
                        PROTOCORE_SLHDSA_HASH_STATE >= PROTOCORE_SHA3_BORROW,
                    "a hash region of SLH-DSA is short of one hash state");
EMBED_STATIC_ASSERT(PROTOCORE_SLHDSA_MSG_REGION >= PROTOCORE_HMAC_SHA512_BORROW &&
                        PROTOCORE_SLHDSA_MSG_REGION >= PROTOCORE_HMAC_SHA256_BORROW &&
                        PROTOCORE_SLHDSA_MSG_REGION >= PROTOCORE_PQC_PREHASH_BORROW &&
                        PROTOCORE_SLHDSA_MSG_REGION >= PROTOCORE_SLHDSA_HASH_REGION,
                    "the message region of SLH-DSA is short of an HMAC, a pre-hash or a hash");
EMBED_STATIC_ASSERT(SLHDSA_OFF_REGION_A % 8u == 0u && SLHDSA_OFF_REGION_B % 8u == 0u && SLHDSA_OFF_MSG % 8u == 0u &&
                        SLHDSA_OFF_SEED_WIDE % 8u == 0u && SLHDSA_OFF_DIGITS % 8u == 0u,
                    "an SLH-DSA region is not on its boundary - pad the region ahead of it");
EMBED_STATIC_ASSERT(PROTOCORE_PQC_PREHASH_MAX <= 80u, "the pre-hash output passes its field of the SLH-DSA borrow");
EMBED_STATIC_ASSERT(SLHDSA_OFF_INNER == SLHDSA_OFF_BLOCK + 64u && 3u * PROTOCORE_SLHDSA_N_MAX <= 128u,
                    "the three seeds of a key generation pass the block and the inner digest");

#define SLHDSA_REGION_A(w) ((w) + SLHDSA_OFF_REGION_A)
#define SLHDSA_REGION_B(w) ((w) + SLHDSA_OFF_REGION_B)
#define SLHDSA_MSG(w) ((w) + SLHDSA_OFF_MSG)
#define SLHDSA_ADRS(w) ((w) + SLHDSA_OFF_ADRS)
#define SLHDSA_AUX(w) ((w) + SLHDSA_OFF_AUX)
#define SLHDSA_NODE(w) ((w) + SLHDSA_OFF_NODE)
#define SLHDSA_ROOT(w) ((w) + SLHDSA_OFF_ROOT)
#define SLHDSA_OPT(w) ((w) + SLHDSA_OFF_OPT)
#define SLHDSA_STACK(w) ((w) + SLHDSA_OFF_STACK)
#define SLHDSA_HEIGHTS(w) ((w) + SLHDSA_OFF_HEIGHTS)
#define SLHDSA_MD(w) ((w) + SLHDSA_OFF_MD)
#define SLHDSA_BLOCK(w) ((w) + SLHDSA_OFF_BLOCK)
#define SLHDSA_INNER(w) ((w) + SLHDSA_OFF_INNER)
#define SLHDSA_HEAD(w) ((w) + SLHDSA_OFF_HEAD)
#define SLHDSA_PREHASH(w) ((w) + SLHDSA_OFF_PREHASH)
#define SLHDSA_DIGITS(w) ((uint16_t *)(void *)((w) + SLHDSA_OFF_DIGITS))

// One call: the set, the borrow, and the parts of the key that the call reads. sk_seed is NULL in a verification.
typedef struct
{
    const SlhDsaParam *param;
    uint8_t *work;
    const uint8_t *pk_seed;
    const uint8_t *pk_root;
    const uint8_t *sk_seed;
} SlhDsaRun;

// M' of an external form, or M of the internal form, as three parts in order.
typedef struct
{
    const uint8_t *head;
    size_t head_len;
    const uint8_t *ctx;
    size_t ctx_len;
    const uint8_t *tail;
    size_t tail_len;
} SlhDsaPieces;

// len = len1 + len2 = 2n + 3 (sec 5).
static uint32_t slhdsa_len(const SlhDsaParam *param)
{
    return 2u * param->n + SLHDSA_LEN2;
}

// Whether H, T, H_msg and PRF_msg use SHA-512: the SHA2 sets of security categories 3 and 5 (sec 11.2.2).
static embed_bool slhdsa_wide(const SlhDsaParam *param)
{
    return param->family == SLHDSA_SHA2 && param->n > 16u;
}

// --- ADRS (sec 4.3, Table 1) ------------------------------------------------------------

static void slhdsa_put32(uint8_t *adrs, uint32_t at, uint32_t value)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = adrs + at, .val = value, .width = MMGR_ENDIAN_32);
}

static uint32_t slhdsa_get32(const uint8_t *adrs, uint32_t at)
{
    return (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = adrs + at, .width = MMGR_ENDIAN_32);
}

static void slhdsa_set_layer(uint8_t *adrs, uint32_t layer)
{
    slhdsa_put32(adrs, 0u, layer);
}

static void slhdsa_set_tree(uint8_t *adrs, uint64_t tree)
{
    slhdsa_put32(adrs, 4u, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = adrs + 8u, .val = tree, .width = MMGR_ENDIAN_64);
}

static void slhdsa_set_type_and_clear(uint8_t *adrs, uint32_t type)
{
    slhdsa_put32(adrs, 16u, type);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = adrs + 20u, .val = 0, .bytes = 12u);
}

// The key pair address, at the place of the first word after the type.
static void slhdsa_set_keypair(uint8_t *adrs, uint32_t keypair)
{
    slhdsa_put32(adrs, 20u, keypair);
}

// The chain address of WOTS+, or the tree height of a tree.
static void slhdsa_set_chain(uint8_t *adrs, uint32_t chain)
{
    slhdsa_put32(adrs, 24u, chain);
}

// The hash address of WOTS+, or the tree index of a tree.
static void slhdsa_set_hash(uint8_t *adrs, uint32_t hash)
{
    slhdsa_put32(adrs, 28u, hash);
}

// @p aux gets the address of @p adrs with the type @p type and the key pair of @p adrs. The rest is zero.
static void slhdsa_aux(uint8_t *aux, const uint8_t *adrs, uint32_t type)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = aux, .src = adrs, .bytes = 32u);
    slhdsa_set_type_and_clear(aux, type);
    slhdsa_set_keypair(aux, slhdsa_get32(adrs, 20u));
}

// --- the tweakable hashes (sec 11) -------------------------------------------------------

static void slhdsa_feed(const SlhDsaRun *run, uint8_t *region, embed_bool wide, const uint8_t *data, size_t len)
{
    if (len == 0u)
    {
        return;
    }
    if (run->param->family == SLHDSA_SHAKE)
    {
        Sha3V.feed_args.in = data;
        Sha3V.feed_args.inlen = len;
        Sha3.stream_feed(region);
        return;
    }
    if (wide)
    {
        (void)Sha512.update(region, data, len);
        return;
    }
    (void)Sha256.update(region, data, len);
}

// Start a SHAKE256 hash in @p region.
static void slhdsa_shake_begin(uint8_t *region)
{
    Sha3V.stream_args.rate = KECCAK_RATE_SHAKE256;
    Sha3V.stream_args.domain = PROTOCORE_KECCAK_DOMAIN_SHAKE;
    Sha3.stream_begin(region);
}

// Start F, H, T or PRF in @p region: PK.seed, then ADRS. A SHA2 set copies its seeded state, then feeds the compressed
// ADRS of sec 11.2: ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32].
static void slhdsa_begin(const SlhDsaRun *run, uint8_t *region, embed_bool wide, const uint8_t *adrs)
{
    uint8_t *const work = run->work;
    if (run->param->family == SLHDSA_SHAKE)
    {
        slhdsa_shake_begin(region);
        slhdsa_feed(run, region, wide, run->pk_seed, run->param->n);
        slhdsa_feed(run, region, wide, adrs, 32u);
        return;
    }
    uint8_t *const compressed = work + SLHDSA_OFF_ADRSC;
    compressed[0] = adrs[3];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = compressed + 1u, .src = adrs + 8u, .bytes = 8u);
    compressed[9] = adrs[19];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = compressed + 10u, .src = adrs + 20u, .bytes = 12u);
    if (wide)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = region, .src = work + SLHDSA_OFF_SEED_WIDE,
                   .bytes = PROTOCORE_SHA512_BORROW);
    }
    else
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = region, .src = work + SLHDSA_OFF_SEED_NARROW,
                   .bytes = PROTOCORE_SHA256_BORROW);
    }
    slhdsa_feed(run, region, wide, compressed, 22u);
}

// The first @p len octets of the hash in @p region, to @p out.
static void slhdsa_end(const SlhDsaRun *run, uint8_t *region, embed_bool wide, uint8_t *out, size_t len)
{
    if (run->param->family == SLHDSA_SHAKE)
    {
        Sha3.stream_close(region);
        Sha3V.squeeze_args.out = out;
        Sha3V.squeeze_args.outlen = len;
        Sha3.squeeze(region);
        return;
    }
    uint8_t *const digest = region + PROTOCORE_SLHDSA_HASH_STATE;
    if (wide)
    {
        (void)Sha512.final(region, digest);
    }
    else
    {
        (void)Sha256.final(region, digest);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = digest, .bytes = len);
}

// F(PK.seed, ADRS, @p in), in region A. @p out may be @p in.
static void slhdsa_f(const SlhDsaRun *run, const uint8_t *adrs, const uint8_t *in, uint8_t *out)
{
    uint8_t *const region = SLHDSA_REGION_A(run->work);
    slhdsa_begin(run, region, EMBED_FALSE, adrs);
    slhdsa_feed(run, region, EMBED_FALSE, in, run->param->n);
    slhdsa_end(run, region, EMBED_FALSE, out, run->param->n);
}

// H(PK.seed, ADRS, @p left || @p right), in region A. @p out may be @p left or @p right.
static void slhdsa_h(const SlhDsaRun *run, const uint8_t *adrs, const uint8_t *left, const uint8_t *right, uint8_t *out)
{
    uint8_t *const region = SLHDSA_REGION_A(run->work);
    const embed_bool wide = slhdsa_wide(run->param);
    slhdsa_begin(run, region, wide, adrs);
    slhdsa_feed(run, region, wide, left, run->param->n);
    slhdsa_feed(run, region, wide, right, run->param->n);
    slhdsa_end(run, region, wide, out, run->param->n);
}

// PRF(PK.seed, SK.seed, ADRS), in region A.
static void slhdsa_prf(const SlhDsaRun *run, const uint8_t *adrs, uint8_t *out)
{
    uint8_t *const region = SLHDSA_REGION_A(run->work);
    slhdsa_begin(run, region, EMBED_FALSE, adrs);
    slhdsa_feed(run, region, EMBED_FALSE, run->sk_seed, run->param->n);
    slhdsa_end(run, region, EMBED_FALSE, out, run->param->n);
}

// Start T(PK.seed, ADRS, ...) in region B. Each value then goes in with slhdsa_t_feed.
static void slhdsa_t_begin(const SlhDsaRun *run, const uint8_t *adrs)
{
    slhdsa_begin(run, SLHDSA_REGION_B(run->work), slhdsa_wide(run->param), adrs);
}

static void slhdsa_t_feed(const SlhDsaRun *run, const uint8_t *value)
{
    slhdsa_feed(run, SLHDSA_REGION_B(run->work), slhdsa_wide(run->param), value, run->param->n);
}

static void slhdsa_t_end(const SlhDsaRun *run, uint8_t *out)
{
    slhdsa_end(run, SLHDSA_REGION_B(run->work), slhdsa_wide(run->param), out, run->param->n);
}

// The seeded states of a SHA2 set: PK.seed || toByte(0, 64 - n) under SHA-256, and PK.seed || toByte(0, 128 - n)
// under SHA-512 for the wide sets.
static void slhdsa_seed(const SlhDsaRun *run)
{
    const SlhDsaParam *const param = run->param;
    if (param->family != SLHDSA_SHA2)
    {
        return;
    }
    uint8_t *const narrow = run->work + SLHDSA_OFF_SEED_NARROW;
    (void)Sha256.init(narrow);
    (void)Sha256.update(narrow, run->pk_seed, param->n);
    (void)Sha256.update(narrow, SLHDSA_ZEROS, 64u - param->n);
    if (slhdsa_wide(param))
    {
        uint8_t *const wide = run->work + SLHDSA_OFF_SEED_WIDE;
        (void)Sha512.init(wide);
        (void)Sha512.update(wide, run->pk_seed, param->n);
        (void)Sha512.update(wide, SLHDSA_ZEROS, 128u - param->n);
    }
}

// --- WOTS+ (sec 5) -----------------------------------------------------------------------

// base_2b (Algorithm 4): @p count digits of @p bits bits each from @p in. Each octet is a step of the algorithm.
static void slhdsa_base_2b(const uint8_t *in, uint32_t bits, uint32_t count, uint16_t *out)
{
    uint32_t at = 0u;
    uint32_t held = 0u;
    uint32_t total = 0u;
    for (uint32_t digit = 0u; digit < count; digit++)
    {
        while (held < bits)
        {
            total = (total << 8) | in[at];
            at++;
            held += 8u;
        }
        held -= bits;
        out[digit] = (uint16_t)((total >> held) & ((1u << bits) - 1u)); // bits is 14 at most
        total &= (1u << held) - 1u;
    }
}

// The len digits of a WOTS+ signature of @p message: the message digits, then the checksum (Algorithm 7, lines 1-7).
static uint16_t *slhdsa_wots_digits(const SlhDsaRun *run, const uint8_t *message)
{
    const uint32_t len1 = 2u * run->param->n;
    uint16_t *const digits = SLHDSA_DIGITS(run->work);
    slhdsa_base_2b(message, SLHDSA_LGW, len1, digits);
    uint32_t checksum = 0u;
    for (uint32_t at = 0u; at < len1; at++)
    {
        checksum += SLHDSA_W_MAX - digits[at];
    }
    checksum <<= 4u; // (8 - ((len2 * lg_w) mod 8)) mod 8 = 4
    uint8_t *const bytes = SLHDSA_HEAD(run->work) + 4u;
    bytes[0] = (uint8_t)(checksum >> 8);
    bytes[1] = (uint8_t)checksum;
    slhdsa_base_2b(bytes, SLHDSA_LGW, SLHDSA_LEN2, digits + len1);
    return digits;
}

// chain (Algorithm 5): @p steps applications of F to @p value, from the hash address @p start.
static void slhdsa_chain(const SlhDsaRun *run, uint8_t *adrs, uint8_t *value, uint32_t start, uint32_t steps)
{
    for (uint32_t step = start; step < start + steps; step++)
    {
        slhdsa_set_hash(adrs, step);
        slhdsa_f(run, adrs, value, value);
    }
}

// The secret value of chain @p chain under the key pair of @p adrs, to @p out (Algorithm 6, lines 4-5).
static void slhdsa_wots_secret(const SlhDsaRun *run, const uint8_t *adrs, uint32_t chain, uint8_t *out)
{
    uint8_t *const aux = SLHDSA_AUX(run->work);
    slhdsa_aux(aux, adrs, SLHDSA_WOTS_PRF);
    slhdsa_set_chain(aux, chain);
    slhdsa_prf(run, aux, out);
}

// Start T of a WOTS+ public key under the key pair of @p adrs (Algorithm 6, lines 9-11).
static void slhdsa_wots_t_begin(const SlhDsaRun *run, const uint8_t *adrs)
{
    uint8_t *const aux = SLHDSA_AUX(run->work);
    slhdsa_aux(aux, adrs, SLHDSA_WOTS_PK);
    slhdsa_t_begin(run, aux);
}

// wots_pkGen (Algorithm 6), to @p out.
static void slhdsa_wots_pk(const SlhDsaRun *run, uint8_t *adrs, uint8_t *out)
{
    uint8_t *const node = SLHDSA_NODE(run->work);
    slhdsa_wots_t_begin(run, adrs);
    const uint32_t len = slhdsa_len(run->param);
    for (uint32_t chain = 0u; chain < len; chain++)
    {
        slhdsa_wots_secret(run, adrs, chain, node);
        slhdsa_set_chain(adrs, chain);
        slhdsa_chain(run, adrs, node, 0u, SLHDSA_W_MAX);
        slhdsa_t_feed(run, node);
    }
    slhdsa_t_end(run, out);
}

// wots_sign (Algorithm 7), to @p sig: len values of n octets.
static void slhdsa_wots_sign(const SlhDsaRun *run, uint8_t *adrs, const uint8_t *message, uint8_t *sig)
{
    const uint16_t *const digits = slhdsa_wots_digits(run, message);
    const uint32_t len = slhdsa_len(run->param);
    for (uint32_t chain = 0u; chain < len; chain++)
    {
        uint8_t *const value = sig + chain * run->param->n;
        slhdsa_wots_secret(run, adrs, chain, value);
        slhdsa_set_chain(adrs, chain);
        slhdsa_chain(run, adrs, value, 0u, digits[chain]);
    }
}

// wots_pkFromSig (Algorithm 8), to @p out.
static void slhdsa_wots_pk_from_sig(const SlhDsaRun *run, uint8_t *adrs, const uint8_t *sig, const uint8_t *message,
                                    uint8_t *out)
{
    const uint16_t *const digits = slhdsa_wots_digits(run, message);
    uint8_t *const node = SLHDSA_NODE(run->work);
    slhdsa_wots_t_begin(run, adrs);
    const uint32_t len = slhdsa_len(run->param);
    for (uint32_t chain = 0u; chain < len; chain++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = node, .src = sig + chain * run->param->n, .bytes = run->param->n);
        slhdsa_set_chain(adrs, chain);
        slhdsa_chain(run, adrs, node, digits[chain], SLHDSA_W_MAX - digits[chain]);
        slhdsa_t_feed(run, node);
    }
    slhdsa_t_end(run, out);
}

// --- the trees (sec 6 and 8) --------------------------------------------------------------

// The secret value of FORS leaf @p index under the key pair of @p adrs (Algorithm 14), to @p out.
static void slhdsa_fors_secret(const SlhDsaRun *run, const uint8_t *adrs, uint32_t index, uint8_t *out)
{
    uint8_t *const aux = SLHDSA_AUX(run->work);
    slhdsa_aux(aux, adrs, SLHDSA_FORS_PRF);
    slhdsa_set_hash(aux, index);
    slhdsa_prf(run, aux, out);
}

// Leaf @p index of an XMSS tree (Algorithm 9, lines 2-4) or of the FORS trees (Algorithm 15, lines 2-5), to @p out.
static void slhdsa_leaf(const SlhDsaRun *run, uint8_t *adrs, uint8_t kind, uint32_t index, uint8_t *out)
{
    if (kind == SLHDSA_LEAF_XMSS)
    {
        slhdsa_set_type_and_clear(adrs, SLHDSA_WOTS_HASH);
        slhdsa_set_keypair(adrs, index);
        slhdsa_wots_pk(run, adrs, out);
        return;
    }
    slhdsa_fors_secret(run, adrs, index, out);
    slhdsa_set_chain(adrs, 0u);
    slhdsa_set_hash(adrs, index);
    slhdsa_f(run, adrs, out, out);
}

// The address of the node @p index at @p height of an XMSS tree or of the FORS trees.
static void slhdsa_node_address(uint8_t *adrs, uint8_t kind, uint32_t height, uint32_t index)
{
    if (kind == SLHDSA_LEAF_XMSS)
    {
        slhdsa_set_type_and_clear(adrs, SLHDSA_TREE);
    }
    slhdsa_set_chain(adrs, height);
    slhdsa_set_hash(adrs, index);
}

// The root of the tree of height @p height whose first leaf is @p first, to @p root. The authentication path of leaf
// @p target of the tree goes to @p auth, height by height, when @p target is not SLHDSA_NO_TARGET. This one walk is
// xmss_node and fors_node (Algorithms 9 and 15) over each leaf in order.
static void slhdsa_treehash(const SlhDsaRun *run, uint8_t kind, uint32_t first, uint32_t height, uint32_t target,
                            uint8_t *auth, uint8_t *root)
{
    uint8_t *const work = run->work;
    uint8_t *const adrs = SLHDSA_ADRS(work);
    uint8_t *const stack = SLHDSA_STACK(work);
    uint8_t *const heights = SLHDSA_HEIGHTS(work);
    const uint32_t n = run->param->n;
    uint32_t depth = 0u;
    for (uint32_t leaf = 0u; leaf < (1u << height); leaf++)
    {
        uint8_t *const top = stack + depth * n;
        slhdsa_leaf(run, adrs, kind, first + leaf, top);
        heights[depth] = 0u;
        depth++;
        if (target != SLHDSA_NO_TARGET && (leaf ^ 1u) == target)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = auth, .src = top, .bytes = n);
        }
        while (depth >= 2u && heights[depth - 1u] == heights[depth - 2u])
        {
            const uint32_t above = heights[depth - 1u] + 1u;
            uint8_t *const left = stack + (depth - 2u) * n;
            slhdsa_node_address(adrs, kind, above, (first + leaf) >> above);
            slhdsa_h(run, adrs, left, left + n, left);
            heights[depth - 2u] = (uint8_t)above; // above is the height of a node: 14 at most
            depth--;
            if (target != SLHDSA_NO_TARGET && above < height && ((leaf >> above) ^ 1u) == (target >> above))
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = auth + above * n, .src = left, .bytes = n);
            }
        }
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = root, .src = stack, .bytes = n);
}

// The root over @p node from leaf @p leaf and the path @p auth of @p height nodes. This is Algorithm 11, lines 4-15,
// and Algorithm 17, lines 9-19. @p first is the index of the first leaf of the tree. The root replaces @p node.
static void slhdsa_climb(const SlhDsaRun *run, uint8_t kind, uint32_t first, uint32_t leaf, uint32_t height,
                         const uint8_t *auth, uint8_t *node)
{
    uint8_t *const adrs = SLHDSA_ADRS(run->work);
    const uint32_t n = run->param->n;
    for (uint32_t level = 0u; level < height; level++)
    {
        slhdsa_node_address(adrs, kind, level + 1u, (first + leaf) >> (level + 1u));
        if (((leaf >> level) & 1u) == 0u)
        {
            slhdsa_h(run, adrs, node, auth + level * n, node);
        }
        else
        {
            slhdsa_h(run, adrs, auth + level * n, node, node);
        }
    }
}

// --- FORS (sec 8) ------------------------------------------------------------------------

// Start T of the FORS public key under the key pair of the address (Algorithm 17, lines 20-22).
static void slhdsa_fors_t_begin(const SlhDsaRun *run)
{
    uint8_t *const aux = SLHDSA_AUX(run->work);
    slhdsa_aux(aux, SLHDSA_ADRS(run->work), SLHDSA_FORS_ROOTS);
    slhdsa_t_begin(run, aux);
}

// fors_sign (Algorithm 16) to @p sig, and the FORS public key to @p pk.
static void slhdsa_fors_sign(const SlhDsaRun *run, const uint8_t *md, uint8_t *sig, uint8_t *pk)
{
    const SlhDsaParam *const param = run->param;
    uint16_t *const indices = SLHDSA_DIGITS(run->work);
    uint8_t *const node = SLHDSA_NODE(run->work);
    slhdsa_base_2b(md, param->a, param->k, indices);
    slhdsa_fors_t_begin(run);
    for (uint32_t tree = 0u; tree < param->k; tree++)
    {
        uint8_t *const part = sig + tree * (param->a + 1u) * param->n;
        const uint32_t first = tree << param->a;
        slhdsa_fors_secret(run, SLHDSA_ADRS(run->work), first + indices[tree], part);
        slhdsa_treehash(run, SLHDSA_LEAF_FORS, first, param->a, indices[tree], part + param->n, node);
        slhdsa_t_feed(run, node);
    }
    slhdsa_t_end(run, pk);
}

// fors_pkFromSig (Algorithm 17), to @p pk.
static void slhdsa_fors_pk_from_sig(const SlhDsaRun *run, const uint8_t *md, const uint8_t *sig, uint8_t *pk)
{
    const SlhDsaParam *const param = run->param;
    uint16_t *const indices = SLHDSA_DIGITS(run->work);
    uint8_t *const adrs = SLHDSA_ADRS(run->work);
    uint8_t *const node = SLHDSA_NODE(run->work);
    slhdsa_base_2b(md, param->a, param->k, indices);
    slhdsa_fors_t_begin(run);
    for (uint32_t tree = 0u; tree < param->k; tree++)
    {
        const uint8_t *const part = sig + tree * (param->a + 1u) * param->n;
        const uint32_t first = tree << param->a;
        slhdsa_set_chain(adrs, 0u);
        slhdsa_set_hash(adrs, first + indices[tree]);
        slhdsa_f(run, adrs, part, node);
        slhdsa_climb(run, SLHDSA_LEAF_FORS, first, indices[tree], param->a, part + param->n, node);
        slhdsa_t_feed(run, node);
    }
    slhdsa_t_end(run, pk);
}

// --- the hypertree (sec 6 and 7) -----------------------------------------------------------

// ht_sign (Algorithm 12) of the n octets in the root field, to @p sig. Each layer signs the root of the layer below.
static void slhdsa_ht_sign(const SlhDsaRun *run, uint64_t tree, uint32_t leaf, uint8_t *sig)
{
    const SlhDsaParam *const param = run->param;
    uint8_t *const adrs = SLHDSA_ADRS(run->work);
    uint8_t *const root = SLHDSA_ROOT(run->work);
    const uint32_t wots_len = slhdsa_len(param) * param->n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = adrs, .val = 0, .bytes = 32u);
    for (uint32_t layer = 0u; layer < param->d; layer++)
    {
        uint8_t *const part = sig + layer * (wots_len + param->hp * param->n);
        slhdsa_set_layer(adrs, layer);
        slhdsa_set_tree(adrs, tree);
        slhdsa_set_type_and_clear(adrs, SLHDSA_WOTS_HASH);
        slhdsa_set_keypair(adrs, leaf);
        slhdsa_wots_sign(run, adrs, root, part);
        slhdsa_treehash(run, SLHDSA_LEAF_XMSS, 0u, param->hp, leaf, part + wots_len, root);
        leaf = (uint32_t)(tree & ((1u << param->hp) - 1u)); // hp is 9 at most
        tree >>= param->hp;
    }
}

// ht_verify (Algorithm 13) of the n octets in the root field. EMBED_TRUE when the root is PK.root.
static embed_bool slhdsa_ht_verify(const SlhDsaRun *run, uint64_t tree, uint32_t leaf, const uint8_t *sig)
{
    const SlhDsaParam *const param = run->param;
    uint8_t *const adrs = SLHDSA_ADRS(run->work);
    uint8_t *const root = SLHDSA_ROOT(run->work);
    const uint32_t wots_len = slhdsa_len(param) * param->n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = adrs, .val = 0, .bytes = 32u);
    for (uint32_t layer = 0u; layer < param->d; layer++)
    {
        const uint8_t *const part = sig + layer * (wots_len + param->hp * param->n);
        slhdsa_set_layer(adrs, layer);
        slhdsa_set_tree(adrs, tree);
        slhdsa_set_type_and_clear(adrs, SLHDSA_WOTS_HASH);
        slhdsa_set_keypair(adrs, leaf);
        slhdsa_wots_pk_from_sig(run, adrs, part, root, root);
        slhdsa_climb(run, SLHDSA_LEAF_XMSS, 0u, leaf, param->hp, part + wots_len, root);
        leaf = (uint32_t)(tree & ((1u << param->hp) - 1u)); // hp is 9 at most
        tree >>= param->hp;
    }
    return EMBED_CALL(memor.cmp, MemoriaCfg, .src = root, .other = run->pk_root, .bytes = param->n) == 0;
}

// --- the message (sec 10 and 11) -----------------------------------------------------------

// M' of Algorithms 22 to 25, or M of the internal form, as parts. The pre-hash form refuses a hash below 8n bits of
// strength (FIPS 205 sec 10.2.2).
static embed_bool slhdsa_pieces(const SlhDsaRun *run, const SlhDsaMessage *message, SlhDsaPieces *pieces)
{
    if (!message || (!message->msg && message->msg_len > 0u))
    {
        return EMBED_FALSE;
    }
    uint8_t *const work = run->work;
    pieces->head = SLHDSA_HEAD(work);
    pieces->head_len = 0u;
    pieces->ctx = message->ctx;
    pieces->ctx_len = 0u;
    pieces->tail = message->msg;
    pieces->tail_len = message->msg_len;
    if (message->form == PROTOCORE_SLHDSA_INTERNAL)
    {
        return EMBED_TRUE;
    }
    if (message->form != PROTOCORE_SLHDSA_PURE && message->form != PROTOCORE_SLHDSA_PREHASH)
    {
        return EMBED_FALSE;
    }
    if (message->ctx_len > PROTOCORE_SLHDSA_CTX_MAX || (!message->ctx && message->ctx_len > 0u))
    {
        return EMBED_FALSE;
    }
    uint8_t *const head = SLHDSA_HEAD(work);
    head[0] = (uint8_t)(message->form == PROTOCORE_SLHDSA_PREHASH);
    head[1] = (uint8_t)message->ctx_len; // ctx_len is 255 at most here
    pieces->head_len = 2u;
    pieces->ctx_len = message->ctx_len;
    if (message->form == PROTOCORE_SLHDSA_PREHASH)
    {
        if (protocore_pqc_prehash_strength(message->hash) < 8u * run->param->n)
        {
            return EMBED_FALSE;
        }
        if (!protocore_pqc_prehash(SLHDSA_MSG(work), message->hash, message->msg, message->msg_len,
                                   SLHDSA_PREHASH(work), &pieces->tail_len))
        {
            return EMBED_FALSE;
        }
        pieces->tail = SLHDSA_PREHASH(work);
    }
    return EMBED_TRUE;
}

// The parts of M' into the hash in the message region.
static void slhdsa_feed_pieces(const SlhDsaRun *run, embed_bool wide, const SlhDsaPieces *pieces)
{
    uint8_t *const region = SLHDSA_MSG(run->work);
    slhdsa_feed(run, region, wide, pieces->head, pieces->head_len);
    slhdsa_feed(run, region, wide, pieces->ctx, pieces->ctx_len);
    slhdsa_feed(run, region, wide, pieces->tail, pieces->tail_len);
}

// Add @p len octets to the HMAC in @p region. A part of length 0 adds nothing.
static void slhdsa_hmac_feed(uint8_t *region, embed_bool wide, const uint8_t *data, size_t len)
{
    if (len == 0u)
    {
        return;
    }
    if (wide)
    {
        (void)HmacSha512.update(region, data, len);
        return;
    }
    (void)HmacSha256.update(region, data, len);
}

// PRF_msg(SK.prf, opt_rand, M), to @p r: SHAKE256, HMAC-SHA-256 or HMAC-SHA-512 (sec 11).
static void slhdsa_prf_msg(const SlhDsaRun *run, const uint8_t *sk_prf, const uint8_t *opt_rand,
                           const SlhDsaPieces *pieces, uint8_t *r)
{
    const SlhDsaParam *const param = run->param;
    uint8_t *const region = SLHDSA_MSG(run->work);
    if (param->family == SLHDSA_SHAKE)
    {
        slhdsa_shake_begin(region);
        slhdsa_feed(run, region, EMBED_FALSE, sk_prf, param->n);
        slhdsa_feed(run, region, EMBED_FALSE, opt_rand, param->n);
        slhdsa_feed_pieces(run, EMBED_FALSE, pieces);
        slhdsa_end(run, region, EMBED_FALSE, r, param->n);
        return;
    }
    uint8_t *const block = SLHDSA_BLOCK(run->work);
    const embed_bool wide = slhdsa_wide(param);
    if (wide)
    {
        (void)HmacSha512.init(region, sk_prf, param->n);
    }
    else
    {
        (void)HmacSha256.init(region, sk_prf, param->n);
    }
    slhdsa_hmac_feed(region, wide, opt_rand, param->n);
    slhdsa_hmac_feed(region, wide, pieces->head, pieces->head_len);
    slhdsa_hmac_feed(region, wide, pieces->ctx, pieces->ctx_len);
    slhdsa_hmac_feed(region, wide, pieces->tail, pieces->tail_len);
    if (wide)
    {
        (void)HmacSha512.final(region, block);
    }
    else
    {
        (void)HmacSha256.final(region, block);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r, .src = block, .bytes = param->n);
}

// Start SHA-256 or SHA-512 in the message region.
static void slhdsa_sha2_begin(const SlhDsaRun *run, embed_bool wide)
{
    uint8_t *const region = SLHDSA_MSG(run->work);
    if (wide)
    {
        (void)Sha512.init(region);
        return;
    }
    (void)Sha256.init(region);
}

// H_msg(R, PK.seed, PK.root, M), m octets to the digest field (sec 11). The SHA2 sets take MGF1 of RFC 8017 sec
// B.2.1 over R || PK.seed || SHA-x(R || PK.seed || PK.root || M).
static void slhdsa_h_msg(const SlhDsaRun *run, const uint8_t *r, const SlhDsaPieces *pieces)
{
    const SlhDsaParam *const param = run->param;
    uint8_t *const work = run->work;
    uint8_t *const region = SLHDSA_MSG(work);
    uint8_t *const md = SLHDSA_MD(work);
    if (param->family == SLHDSA_SHAKE)
    {
        slhdsa_shake_begin(region);
        slhdsa_feed(run, region, EMBED_FALSE, r, param->n);
        slhdsa_feed(run, region, EMBED_FALSE, run->pk_seed, param->n);
        slhdsa_feed(run, region, EMBED_FALSE, run->pk_root, param->n);
        slhdsa_feed_pieces(run, EMBED_FALSE, pieces);
        slhdsa_end(run, region, EMBED_FALSE, md, param->m);
        return;
    }
    const embed_bool wide = slhdsa_wide(param);
    uint32_t digest_len = PROTOCORE_SHA256_DIGEST_LEN;
    if (wide)
    {
        digest_len = 64u;
    }
    uint8_t *const inner = SLHDSA_INNER(work);
    slhdsa_sha2_begin(run, wide);
    slhdsa_feed(run, region, wide, r, param->n);
    slhdsa_feed(run, region, wide, run->pk_seed, param->n);
    slhdsa_feed(run, region, wide, run->pk_root, param->n);
    slhdsa_feed_pieces(run, wide, pieces);
    slhdsa_end(run, region, wide, inner, digest_len);
    uint8_t *const counter = SLHDSA_HEAD(work) + 4u;
    for (uint32_t done = 0u; done < param->m; done += digest_len)
    {
        slhdsa_put32(counter, 0u, done / digest_len);
        slhdsa_sha2_begin(run, wide);
        slhdsa_feed(run, region, wide, r, param->n);
        slhdsa_feed(run, region, wide, run->pk_seed, param->n);
        slhdsa_feed(run, region, wide, inner, digest_len);
        slhdsa_feed(run, region, wide, counter, 4u);
        uint32_t take = param->m - done;
        if (take > digest_len)
        {
            take = digest_len;
        }
        slhdsa_end(run, region, wide, md + done, take);
    }
}

// toInt (Algorithm 2) of @p len octets. Each octet is a step of the algorithm.
static uint64_t slhdsa_to_int(const uint8_t *in, uint32_t len)
{
    uint64_t value = 0u;
    for (uint32_t at = 0u; at < len; at++)
    {
        value = (value << 8) | in[at];
    }
    return value;
}

// The tree and the leaf of the digest (Algorithm 19, lines 6-9).
static void slhdsa_indices(const SlhDsaParam *param, const uint8_t *md, uint64_t *tree, uint32_t *leaf)
{
    const uint32_t md_len = (param->k * param->a + 7u) / 8u;
    const uint32_t tree_bits = (uint32_t)param->h - param->hp;
    const uint32_t tree_len = (tree_bits + 7u) / 8u;
    const uint32_t leaf_len = (param->hp + 7u) / 8u;
    *tree = slhdsa_to_int(md + md_len, tree_len);
    if (tree_bits < 64u)
    {
        *tree &= (UINT64_C(1) << tree_bits) - 1u;
    }
    *leaf = (uint32_t)slhdsa_to_int(md + md_len + tree_len, leaf_len) & ((1u << param->hp) - 1u); // two octets
}

// The address of the FORS key pair of the digest (Algorithm 19, lines 10-12).
static void slhdsa_fors_address(const SlhDsaRun *run, uint64_t tree, uint32_t leaf)
{
    uint8_t *const adrs = SLHDSA_ADRS(run->work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = adrs, .val = 0, .bytes = 32u);
    slhdsa_set_tree(adrs, tree);
    slhdsa_set_type_and_clear(adrs, SLHDSA_FORS_TREE);
    slhdsa_set_keypair(adrs, leaf);
}

// --- the entries ---------------------------------------------------------------------------

embed_bool protocore_slhdsa_keygen_internal(uint8_t *work, uint8_t set, const uint8_t *sk_seed, const uint8_t *sk_prf,
                                            const uint8_t *pk_seed, uint8_t *pk, uint8_t *sk)
{
    if (!work || !sk_seed || !sk_prf || !pk_seed || !pk || !sk || set >= PROTOCORE_SLHDSA_SET_COUNT)
    {
        return EMBED_FALSE;
    }
    const SlhDsaParam *const param = &SLHDSA_PARAMS[set];
    const SlhDsaRun run = {.param = param, .work = work, .pk_seed = pk_seed, .pk_root = NULL, .sk_seed = sk_seed};
    slhdsa_seed(&run);
    uint8_t *const adrs = SLHDSA_ADRS(work);
    uint8_t *const root = SLHDSA_ROOT(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = adrs, .val = 0, .bytes = 32u);
    slhdsa_set_layer(adrs, param->d - 1u);
    slhdsa_treehash(&run, SLHDSA_LEAF_XMSS, 0u, param->hp, SLHDSA_NO_TARGET, NULL, root);
    const uint32_t n = param->n;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sk, .src = sk_seed, .bytes = n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sk + n, .src = sk_prf, .bytes = n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sk + 2u * n, .src = pk_seed, .bytes = n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sk + 3u * n, .src = root, .bytes = n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pk, .src = pk_seed, .bytes = n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pk + n, .src = root, .bytes = n);
    return EMBED_TRUE;
}

embed_bool protocore_slhdsa_keygen(uint8_t *work, uint8_t set, uint8_t *pk, uint8_t *sk)
{
    if (!work || !pk || !sk || set >= PROTOCORE_SLHDSA_SET_COUNT)
    {
        return EMBED_FALSE;
    }
    const uint32_t n = SLHDSA_PARAMS[set].n;
    // SK.seed, SK.prf and PK.seed in the block and the inner digest, 128 octets. A key generation uses neither.
    uint8_t *const seeds = SLHDSA_BLOCK(work);
    if (!HmacDrbg.draw(protocore_hmac_drbg_span(), seeds, 3u * n))
    {
        return EMBED_FALSE;
    }
    return protocore_slhdsa_keygen_internal(work, set, seeds, seeds + n, seeds + 2u * n, pk, sk);
}

embed_bool protocore_slhdsa_sign_internal(uint8_t *work, uint8_t set, const uint8_t *sk, const SlhDsaMessage *message,
                                          const uint8_t *opt_rand, uint8_t *sig)
{
    if (!work || !sk || !sig || set >= PROTOCORE_SLHDSA_SET_COUNT)
    {
        return EMBED_FALSE;
    }
    const SlhDsaParam *const param = &SLHDSA_PARAMS[set];
    const uint32_t n = param->n;
    const SlhDsaRun run = {.param = param, .work = work, .pk_seed = sk + 2u * n, .pk_root = sk + 3u * n, .sk_seed = sk};
    SlhDsaPieces pieces;
    if (!slhdsa_pieces(&run, message, &pieces))
    {
        return EMBED_FALSE;
    }
    if (!opt_rand)
    {
        opt_rand = run.pk_seed;
    }
    slhdsa_seed(&run);
    slhdsa_prf_msg(&run, sk + n, opt_rand, &pieces, sig);
    slhdsa_h_msg(&run, sig, &pieces);
    uint64_t tree = 0u;
    uint32_t leaf = 0u;
    slhdsa_indices(param, SLHDSA_MD(work), &tree, &leaf);
    slhdsa_fors_address(&run, tree, leaf);
    slhdsa_fors_sign(&run, SLHDSA_MD(work), sig + n, SLHDSA_ROOT(work));
    slhdsa_ht_sign(&run, tree, leaf, sig + n + param->k * (param->a + 1u) * n);
    return EMBED_TRUE;
}

embed_bool protocore_slhdsa_sign(uint8_t *work, uint8_t set, const uint8_t *sk, const SlhDsaMessage *message,
                                 uint8_t *sig)
{
    if (!work || set >= PROTOCORE_SLHDSA_SET_COUNT)
    {
        return EMBED_FALSE;
    }
    uint8_t *const opt_rand = SLHDSA_OPT(work);
    if (!HmacDrbg.draw(protocore_hmac_drbg_span(), opt_rand, SLHDSA_PARAMS[set].n))
    {
        return EMBED_FALSE;
    }
    return protocore_slhdsa_sign_internal(work, set, sk, message, opt_rand, sig);
}

embed_bool protocore_slhdsa_verify(uint8_t *work, uint8_t set, const uint8_t *pk, size_t pk_len,
                                   const SlhDsaMessage *message, const uint8_t *sig, size_t sig_len)
{
    if (!work || !pk || !sig || set >= PROTOCORE_SLHDSA_SET_COUNT)
    {
        return EMBED_FALSE;
    }
    const SlhDsaParam *const param = &SLHDSA_PARAMS[set];
    const uint32_t n = param->n;
    if (pk_len != 2u * n || sig_len != param->sig_len)
    {
        return EMBED_FALSE;
    }
    const SlhDsaRun run = {.param = param, .work = work, .pk_seed = pk, .pk_root = pk + n, .sk_seed = NULL};
    SlhDsaPieces pieces;
    if (!slhdsa_pieces(&run, message, &pieces))
    {
        return EMBED_FALSE;
    }
    slhdsa_seed(&run);
    slhdsa_h_msg(&run, sig, &pieces);
    uint64_t tree = 0u;
    uint32_t leaf = 0u;
    slhdsa_indices(param, SLHDSA_MD(work), &tree, &leaf);
    slhdsa_fors_address(&run, tree, leaf);
    slhdsa_fors_pk_from_sig(&run, SLHDSA_MD(work), sig + n, SLHDSA_ROOT(work));
    return slhdsa_ht_verify(&run, tree, leaf, sig + n + param->k * (param->a + 1u) * n);
}

embed_bool protocore_slhdsa_sizes(uint8_t set, size_t *pk_len, size_t *sk_len, size_t *sig_len)
{
    if (set >= PROTOCORE_SLHDSA_SET_COUNT)
    {
        return EMBED_FALSE;
    }
    const SlhDsaParam *const param = &SLHDSA_PARAMS[set];
    if (pk_len)
    {
        *pk_len = 2u * param->n;
    }
    if (sk_len)
    {
        *sk_len = 4u * param->n;
    }
    if (sig_len)
    {
        *sig_len = param->sig_len;
    }
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_SLHDSA
