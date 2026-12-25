// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file lms.c
 * @brief LMS and HSS signature verification (RFC 8554, RFC 9858). See lms.h.
 *
 * One arm. The hash is SHA-256 or SHAKE256 at a width of 24 or 32 octets, through the @ref Sha256Ns and
 * @ref Sha3Ns entries. A SHA-256 output of 24 octets is the leftmost 24 octets of the digest (RFC 9858 sec 2).
 *
 * The call splits the borrow by offset into two hash regions and the values of one chain. The outer region absorbs the
 * candidate key K of RFC 8554 Algorithm 4b while the inner region runs each step of the chains.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_LMS

#include "crypto/pqc/hbs_hash/hbs_hash.h"
#include "crypto/pqc/lms/lms.h"
#include "endian/endian.h"

// The domain-separation constants of RFC 8554 sec 7.1.
#define LMS_D_PBLC 0x8080u
#define LMS_D_MESG 0x8181u
#define LMS_D_LEAF 0x8282u
#define LMS_D_INTR 0x8383u

// The widest hash output, and the octets that a chain step hashes: I, q, i, j and one value.
#define LMS_CHAIN_IN (PROTOCORE_LMS_I_LEN + 4u + 2u + 1u + PROTOCORE_HBS_MAX_N)

// The caller's borrow, split: the outer and the inner hash region, and the input of one chain step. Then Q with its
// checksum, the candidate key, the node of the tree walk and the hash prefix.
#define LMS_OFF_OUTER 0u
#define LMS_OFF_INNER (LMS_OFF_OUTER + PROTOCORE_HBS_HASH_REGION)
#define LMS_OFF_CHAIN (LMS_OFF_INNER + PROTOCORE_HBS_HASH_REGION)
#define LMS_OFF_QCK (LMS_OFF_CHAIN + LMS_CHAIN_IN)
#define LMS_OFF_KEY (LMS_OFF_QCK + PROTOCORE_HBS_MAX_N + 2u)
#define LMS_OFF_NODE (LMS_OFF_KEY + PROTOCORE_HBS_MAX_N)
#define LMS_OFF_PREFIX (LMS_OFF_NODE + PROTOCORE_HBS_MAX_N)
#define LMS_PREFIX_LEN (PROTOCORE_LMS_I_LEN + 6u)
EMBED_STATIC_ASSERT(LMS_OFF_PREFIX + LMS_PREFIX_LEN <= PROTOCORE_LMS_BORROW,
                    "PROTOCORE_LMS_BORROW is short of the two hash regions and the chain values - raise it in "
                    "feature_en_error.h");
EMBED_STATIC_ASSERT(LMS_OFF_INNER % 8u == 0u,
                    "LMS_OFF_INNER is not a multiple of 8 - the inner hash context is misaligned");

#define LMS_OUTER(w) ((w) + LMS_OFF_OUTER)
#define LMS_INNER(w) ((w) + LMS_OFF_INNER)
#define LMS_CHAIN(w) ((w) + LMS_OFF_CHAIN)
#define LMS_QCK(w) ((w) + LMS_OFF_QCK)
#define LMS_KEY(w) ((w) + LMS_OFF_KEY)
#define LMS_NODE(w) ((w) + LMS_OFF_NODE)
#define LMS_PREFIX(w) ((w) + LMS_OFF_PREFIX)

// An LM-OTS type: the hash, the width n, the Winternitz parameter w, the chain count p and the checksum shift ls.
typedef struct
{
    uint8_t family;
    uint8_t n;
    uint8_t w;
    uint16_t p;
    uint8_t ls;
} LmotsParam;

// An LMS type: the hash, the width m and the tree height h.
typedef struct
{
    uint8_t family;
    uint8_t m;
    uint8_t h;
} LmsParam;

// RFC 8554 Table 1 and RFC 9858 Table 1, by type code. Code 0 is not a type.
static const LmotsParam LMOTS_PARAMS[17] = {
    {0u, 0u, 0u, 0u, 0u},
    {PROTOCORE_HBS_FAMILY_SHA256, 32u, 1u, 265u, 7u},
    {PROTOCORE_HBS_FAMILY_SHA256, 32u, 2u, 133u, 6u},
    {PROTOCORE_HBS_FAMILY_SHA256, 32u, 4u, 67u, 4u},
    {PROTOCORE_HBS_FAMILY_SHA256, 32u, 8u, 34u, 0u},
    {PROTOCORE_HBS_FAMILY_SHA256, 24u, 1u, 200u, 8u},
    {PROTOCORE_HBS_FAMILY_SHA256, 24u, 2u, 101u, 6u},
    {PROTOCORE_HBS_FAMILY_SHA256, 24u, 4u, 51u, 4u},
    {PROTOCORE_HBS_FAMILY_SHA256, 24u, 8u, 26u, 0u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 32u, 1u, 265u, 7u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 32u, 2u, 133u, 6u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 32u, 4u, 67u, 4u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 32u, 8u, 34u, 0u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 24u, 1u, 200u, 8u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 24u, 2u, 101u, 6u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 24u, 4u, 51u, 4u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 24u, 8u, 26u, 0u},
};

// RFC 8554 Table 2 and RFC 9858 Table 2, by type code. Codes 0 to 4 are not types.
static const LmsParam LMS_PARAMS[25] = {
    {0u, 0u, 0u},
    {0u, 0u, 0u},
    {0u, 0u, 0u},
    {0u, 0u, 0u},
    {0u, 0u, 0u},
    {PROTOCORE_HBS_FAMILY_SHA256, 32u, 5u},
    {PROTOCORE_HBS_FAMILY_SHA256, 32u, 10u},
    {PROTOCORE_HBS_FAMILY_SHA256, 32u, 15u},
    {PROTOCORE_HBS_FAMILY_SHA256, 32u, 20u},
    {PROTOCORE_HBS_FAMILY_SHA256, 32u, 25u},
    {PROTOCORE_HBS_FAMILY_SHA256, 24u, 5u},
    {PROTOCORE_HBS_FAMILY_SHA256, 24u, 10u},
    {PROTOCORE_HBS_FAMILY_SHA256, 24u, 15u},
    {PROTOCORE_HBS_FAMILY_SHA256, 24u, 20u},
    {PROTOCORE_HBS_FAMILY_SHA256, 24u, 25u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 32u, 5u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 32u, 10u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 32u, 15u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 32u, 20u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 32u, 25u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 24u, 5u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 24u, 10u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 24u, 15u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 24u, 20u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 24u, 25u},
};

// The LM-OTS type of a code, or NULL for a code that is not a type.
static const LmotsParam *lmots_param(uint32_t type)
{
    if (type == 0u || type >= sizeof(LMOTS_PARAMS) / sizeof(LMOTS_PARAMS[0]))
    {
        return NULL;
    }
    return &LMOTS_PARAMS[type];
}

// The LMS type of a code, or NULL for a code that is not a type.
static const LmsParam *lms_param(uint32_t type)
{
    if (type >= sizeof(LMS_PARAMS) / sizeof(LMS_PARAMS[0]) || LMS_PARAMS[type].family == 0u)
    {
        return NULL;
    }
    return &LMS_PARAMS[type];
}

static uint32_t lms_u32(const uint8_t *src)
{
    return (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = src, .width = MMGR_ENDIAN_32);
}

// The prefix I || u32str(q) || u16str(d) of a hash, as 22 octets.
static void lms_prefix(uint8_t *prefix, const uint8_t *id, uint32_t q, uint16_t domain)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = prefix, .src = id, .bytes = PROTOCORE_LMS_I_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = prefix + PROTOCORE_LMS_I_LEN, .val = q, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = prefix + PROTOCORE_LMS_I_LEN + 4u, .val = domain,
               .width = MMGR_ENDIAN_16);
}

// --- LM-OTS ------------------------------------------------------------------

// coef(S, i, w) of RFC 8554 sec 3.1.3: the i-th digit of w bits of S, from the most significant bit.
static uint32_t lmots_coef(const uint8_t *string, uint32_t index, uint8_t w)
{
    const uint32_t digits_per_octet = 8u / w;
    const uint32_t octet = string[(index * w) / 8u];
    const uint32_t shift = 8u - (w * (index % digits_per_octet) + w);
    return (octet >> shift) & ((1u << w) - 1u);
}

// RFC 8554 sec 4.4: the checksum of Q, shifted left by ls bits, goes after Q as two octets.
static void lmots_checksum(uint8_t *qck, const LmotsParam *ots)
{
    const uint32_t digits = (8u * ots->n) / ots->w;
    const uint32_t top = (1u << ots->w) - 1u;
    uint32_t sum = 0u;
    for (uint32_t index = 0u; index < digits; index++)
    {
        sum += top - lmots_coef(qck, index, ots->w);
    }
    sum <<= ots->ls;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = qck + ots->n, .val = sum & 0xFFFFu, .width = MMGR_ENDIAN_16);
}

// RFC 8554 Algorithm 4b. The candidate public key of an LM-OTS signature goes to LMS_KEY(work). The signature length
// is exact, and its type is @p ots.
static void lmots_candidate(uint8_t *work, const LmotsParam *ots, const uint8_t *id, uint32_t q, const uint8_t *msg,
                            size_t msg_len, const uint8_t *ots_sig)
{
    const uint8_t *const randomizer = ots_sig + 4u;
    const uint8_t *const chains = randomizer + ots->n;
    uint8_t *const prefix = LMS_PREFIX(work);

    // Q = H(I || u32str(q) || u16str(D_MESG) || C || message).
    uint8_t *const qck = LMS_QCK(work);
    lms_prefix(prefix, id, q, (uint16_t)LMS_D_MESG);
    hbs_hash_begin(LMS_INNER(work), ots->family);
    hbs_hash_feed(LMS_INNER(work), ots->family, prefix, LMS_PREFIX_LEN);
    hbs_hash_feed(LMS_INNER(work), ots->family, randomizer, ots->n);
    hbs_hash_feed(LMS_INNER(work), ots->family, msg, msg_len);
    hbs_hash_end(LMS_INNER(work), ots->family, qck, ots->n);
    lmots_checksum(qck, ots);

    // Kc = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1]). The outer region takes each z as it ends.
    lms_prefix(prefix, id, q, (uint16_t)LMS_D_PBLC);
    hbs_hash_begin(LMS_OUTER(work), ots->family);
    hbs_hash_feed(LMS_OUTER(work), ots->family, prefix, LMS_PREFIX_LEN);

    // A chain step hashes I || u32str(q) || u16str(i) || u8str(j) || tmp. The first 20 octets stay the same for the
    // call.
    uint8_t *const step = LMS_CHAIN(work);
    uint8_t *const value = step + PROTOCORE_LMS_I_LEN + 7u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = step, .src = prefix, .bytes = PROTOCORE_LMS_I_LEN + 4u);
    const uint32_t top = (1u << ots->w) - 1u;
    for (uint32_t chain = 0u; chain < ots->p; chain++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = value, .src = chains + (size_t)chain * ots->n, .bytes = ots->n);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = step + PROTOCORE_LMS_I_LEN + 4u, .val = chain,
                   .width = MMGR_ENDIAN_16);
        for (uint32_t link = lmots_coef(qck, chain, ots->w); link < top; link++)
        {
            step[PROTOCORE_LMS_I_LEN + 6u] = (uint8_t)link;
            hbs_hash_once(LMS_INNER(work), ots->family, step, PROTOCORE_LMS_I_LEN + 7u + ots->n, value, ots->n);
        }
        hbs_hash_feed(LMS_OUTER(work), ots->family, value, ots->n);
    }
    hbs_hash_end(LMS_OUTER(work), ots->family, LMS_KEY(work), ots->n);
}

// --- LMS ---------------------------------------------------------------------

// The length of the LMS signature at @p sig, read from its two type codes, or 0 where the octets do not hold one.
static size_t lms_sig_len(const uint8_t *sig, size_t avail)
{
    if (avail < 8u)
    {
        return 0u;
    }
    const LmotsParam *const ots = lmots_param(lms_u32(sig + 4u));
    if (!ots)
    {
        return 0u;
    }
    const size_t ots_len = 4u + (size_t)ots->n * (ots->p + 1u);
    if (avail < 4u + ots_len + 4u)
    {
        return 0u;
    }
    const LmsParam *const tree = lms_param(lms_u32(sig + 4u + ots_len));
    if (!tree)
    {
        return 0u;
    }
    return 4u + ots_len + 4u + (size_t)tree->h * tree->m;
}

// The length of the LMS public key at @p pub, read from its type code, or 0 where the octets do not hold one.
static size_t lms_pub_len(const uint8_t *pub, size_t avail)
{
    if (avail < 4u)
    {
        return 0u;
    }
    const LmsParam *const tree = lms_param(lms_u32(pub));
    if (!tree)
    {
        return 0u;
    }
    return 4u + 4u + PROTOCORE_LMS_I_LEN + tree->m;
}

// RFC 8554 Algorithm 6a. The two lengths are exact.
static embed_bool lms_verify_one(uint8_t *work, const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig, size_t sig_len)
{
    if (pub_len < 8u + PROTOCORE_LMS_I_LEN || sig_len < 8u)
    {
        return EMBED_FALSE;
    }
    const uint32_t tree_type = lms_u32(pub);
    const uint32_t ots_type = lms_u32(pub + 4u);
    const LmsParam *const tree = lms_param(tree_type);
    const LmotsParam *const ots = lmots_param(ots_type);
    if (!tree || !ots || tree->family != ots->family || tree->m != ots->n || pub_len != 24u + tree->m)
    {
        return EMBED_FALSE;
    }

    // The signature: u32str(q) || the LM-OTS signature || u32str(type) || path[0] .. path[h-1].
    const size_t ots_len = 4u + (size_t)ots->n * (ots->p + 1u);
    if (sig_len != 4u + ots_len + 4u + (size_t)tree->h * tree->m || lms_u32(sig + 4u) != ots_type ||
        lms_u32(sig + 4u + ots_len) != tree_type)
    {
        return EMBED_FALSE;
    }
    const uint32_t q = lms_u32(sig);
    if (q >= (1u << tree->h))
    {
        return EMBED_FALSE;
    }
    const uint8_t *const id = pub + 8u;
    const uint8_t *const root = pub + 8u + PROTOCORE_LMS_I_LEN;
    const uint8_t *const path = sig + 4u + ots_len + 4u;

    lmots_candidate(work, ots, id, q, msg, msg_len, sig + 4u);

    // The leaf, then one interior node for each level of the path.
    uint8_t *const prefix = LMS_PREFIX(work);
    uint32_t node = (1u << tree->h) + q;
    uint8_t *const value = LMS_NODE(work);
    lms_prefix(prefix, id, node, (uint16_t)LMS_D_LEAF);
    hbs_hash_begin(LMS_INNER(work), tree->family);
    hbs_hash_feed(LMS_INNER(work), tree->family, prefix, LMS_PREFIX_LEN);
    hbs_hash_feed(LMS_INNER(work), tree->family, LMS_KEY(work), tree->m);
    hbs_hash_end(LMS_INNER(work), tree->family, value, tree->m);
    for (uint32_t level = 0u; level < tree->h; level++)
    {
        const uint8_t *const sibling = path + (size_t)level * tree->m;
        // A right child has its sibling on the left.
        const uint8_t *first = value;
        const uint8_t *second = sibling;
        if ((node & 1u) != 0u)
        {
            first = sibling;
            second = value;
        }
        node >>= 1;
        lms_prefix(prefix, id, node, (uint16_t)LMS_D_INTR);
        hbs_hash_begin(LMS_INNER(work), tree->family);
        hbs_hash_feed(LMS_INNER(work), tree->family, prefix, LMS_PREFIX_LEN);
        hbs_hash_feed(LMS_INNER(work), tree->family, first, tree->m);
        hbs_hash_feed(LMS_INNER(work), tree->family, second, tree->m);
        hbs_hash_end(LMS_INNER(work), tree->family, value, tree->m);
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = value, .other = root, .bytes = tree->m) != 0)
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// --- the entries -------------------------------------------------------------

embed_bool protocore_lms_verify(uint8_t *work, const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig, size_t sig_len)
{
    if (!work || !pub || !sig || (!msg && msg_len > 0u))
    {
        return EMBED_FALSE;
    }
    return lms_verify_one(work, pub, pub_len, msg, msg_len, sig, sig_len);
}

embed_bool protocore_hss_verify(uint8_t *work, const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig, size_t sig_len)
{
    if (!work || !pub || !sig || (!msg && msg_len > 0u) || pub_len < 4u || sig_len < 4u)
    {
        return EMBED_FALSE;
    }
    const uint32_t levels = lms_u32(pub);
    const uint32_t signed_keys = lms_u32(sig);
    if (levels == 0u || levels > PROTOCORE_HSS_MAX_LEVELS || signed_keys + 1u != levels)
    {
        return EMBED_FALSE;
    }

    // Each signed public key is an LMS signature and the public key of the next level. That key is the message of the
    // signature, and verifies the next signature in turn.
    const uint8_t *key = pub + 4u;
    size_t key_len = pub_len - 4u;
    const uint8_t *at = sig + 4u;
    size_t left = sig_len - 4u;
    for (uint32_t level = 0u; level < signed_keys; level++)
    {
        const size_t one_sig = lms_sig_len(at, left);
        if (one_sig == 0u)
        {
            return EMBED_FALSE;
        }
        const size_t next_len = lms_pub_len(at + one_sig, left - one_sig);
        if (next_len == 0u || left - one_sig < next_len)
        {
            return EMBED_FALSE;
        }
        const uint8_t *const next = at + one_sig;
        if (!lms_verify_one(work, key, key_len, next, next_len, at, one_sig))
        {
            return EMBED_FALSE;
        }
        key = next;
        key_len = next_len;
        at = next + next_len;
        left -= one_sig + next_len;
    }
    return lms_verify_one(work, key, key_len, msg, msg_len, at, left);
}

#endif // PROTOCORE_ENABLE_LMS
