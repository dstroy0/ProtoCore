// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file xmss.c
 * @brief XMSS and XMSS^MT signature verification (RFC 8391, NIST SP 800-208). See xmss.h.
 *
 * One arm. The hash is SHA-256 or SHAKE256 at a width of 24 or 32 octets, through hbs_hash.h. The Winternitz
 * parameter is 16 for each approved set. Thus a WOTS+ digit is one nibble, len1 = 2n and len2 = 3.
 *
 * XMSS is XMSS^MT with one layer and an index of 4 octets. Thus one walk verifies both. The call splits the borrow by
 * offset. The parts are one hash region, the address, the inputs of the keyed hashes and the WOTS+ key of one leaf.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_XMSS

#include "crypto/pqc/hbs_hash/hbs_hash.h"
#include "crypto/pqc/xmss/xmss.h"
#include "endian/endian.h"

// The function codes of the padding toByte(X, pad) of RFC 8391 sec 5.1.
#define XMSS_PAD_F 0u
#define XMSS_PAD_H 1u
#define XMSS_PAD_HASH 2u
#define XMSS_PAD_PRF 3u

// The address types of RFC 8391 sec 2.5.
#define XMSS_ADRS_OTS 0u
#define XMSS_ADRS_LTREE 1u
#define XMSS_ADRS_TREE 2u
#define XMSS_ADRS_LEN 32u

// w = 16: each digit is 4 bits, and the checksum of 2n digits fits in 3 digits.
#define XMSS_W 16u
#define XMSS_LEN2 3u
#define XMSS_MAX_LEN (2u * PROTOCORE_HBS_MAX_N + XMSS_LEN2)
#define XMSS_MAX_PAD 32u

// The caller's borrow, split: the hash region, the address, the input of PRF and the input of F or H. Then the bitmask,
// the running node with the checksum, one pair of tree nodes and the WOTS+ public key.
#define XMSS_OFF_HASH 0u
#define XMSS_OFF_ADRS (XMSS_OFF_HASH + PROTOCORE_HBS_HASH_REGION)
#define XMSS_OFF_PRF_IN (XMSS_OFF_ADRS + XMSS_ADRS_LEN)
#define XMSS_OFF_KEYED (XMSS_OFF_PRF_IN + XMSS_MAX_PAD + PROTOCORE_HBS_MAX_N + XMSS_ADRS_LEN)
#define XMSS_OFF_MASK (XMSS_OFF_KEYED + XMSS_MAX_PAD + 3u * PROTOCORE_HBS_MAX_N)
#define XMSS_OFF_NODE (XMSS_OFF_MASK + 2u * PROTOCORE_HBS_MAX_N)
#define XMSS_OFF_PAIR (XMSS_OFF_NODE + PROTOCORE_HBS_MAX_N + 8u)
#define XMSS_OFF_PK (XMSS_OFF_PAIR + 2u * PROTOCORE_HBS_MAX_N)
static_assert(XMSS_OFF_PK + XMSS_MAX_LEN * PROTOCORE_HBS_MAX_N <= PROTOCORE_XMSS_BORROW,
              "PROTOCORE_XMSS_BORROW is short of the hash region and the WOTS+ key - raise it in feature_en_error.h");

#define XMSS_HASH(w) ((w) + XMSS_OFF_HASH)
#define XMSS_ADRS(w) ((w) + XMSS_OFF_ADRS)
#define XMSS_PRF_IN(w) ((w) + XMSS_OFF_PRF_IN)
#define XMSS_KEYED(w) ((w) + XMSS_OFF_KEYED)
#define XMSS_MASK(w) ((w) + XMSS_OFF_MASK)
#define XMSS_NODE(w) ((w) + XMSS_OFF_NODE)
#define XMSS_PAIR(w) ((w) + XMSS_OFF_PAIR)
#define XMSS_PK(w) ((w) + XMSS_OFF_PK)

// One parameter set: the hash, the width n, the pad, the total height and the layers. Then the height of one layer and
// the length of the index in the signature.
typedef struct
{
    uint8_t family;
    uint8_t n;
    uint8_t pad;
    uint8_t height;
    uint8_t layers;
    uint8_t layer_height;
    uint8_t idx_len;
} XmssParam;

// The hash and the width of a group of OIDs that SP 800-208 adds. The first group of each scheme is SHA2 at 32.
typedef struct
{
    uint8_t family;
    uint8_t n;
} XmssGroup;

static const XmssGroup XMSS_GROUPS[3] = {
    {PROTOCORE_HBS_FAMILY_SHA256, 24u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 32u},
    {PROTOCORE_HBS_FAMILY_SHAKE256, 24u},
};

// RFC 8391 Table 2: the heights of XMSS, by OID within a group.
static const uint8_t XMSS_HEIGHTS[3] = {10u, 16u, 20u};

// RFC 8391 Table 3: the total height and the layers of XMSS^MT, by OID within a group.
static const uint8_t XMSSMT_HEIGHTS[8] = {20u, 20u, 40u, 40u, 40u, 60u, 60u, 60u};
static const uint8_t XMSSMT_LAYERS[8] = {2u, 4u, 2u, 4u, 8u, 3u, 6u, 12u};

// The XMSS OIDs: 1 to 3 is SHA2 at 32, and 13 to 21 the three groups of SP 800-208 sec 5.
#define XMSS_OID_GROUPS 13u
// The XMSS^MT OIDs: 1 to 8 is SHA2 at 32, and 0x21 to 0x38 the three groups.
#define XMSSMT_OID_GROUPS 0x21u

static void xmss_param_fill(XmssParam *param, const XmssGroup *group, uint8_t height, uint8_t layers, uint8_t idx_len)
{
    param->family = group->family;
    param->n = group->n;
    param->pad = (group->n == PROTOCORE_HBS_MAX_N) ? (uint8_t)PROTOCORE_HBS_MAX_N : 4u;
    param->height = height;
    param->layers = layers;
    param->layer_height = (uint8_t)(height / layers);
    param->idx_len = idx_len;
}

// The XMSS set of an OID. EMBED_FALSE for an OID that SP 800-208 does not approve.
static embed_bool xmss_param(uint32_t oid, XmssParam *param)
{
    static const XmssGroup SHA2_256 = {PROTOCORE_HBS_FAMILY_SHA256, 32u};
    if (oid >= 1u && oid <= 3u)
    {
        xmss_param_fill(param, &SHA2_256, XMSS_HEIGHTS[oid - 1u], 1u, 4u);
        return EMBED_TRUE;
    }
    if (oid >= XMSS_OID_GROUPS && oid < XMSS_OID_GROUPS + 9u)
    {
        const uint32_t row = oid - XMSS_OID_GROUPS;
        xmss_param_fill(param, &XMSS_GROUPS[row / 3u], XMSS_HEIGHTS[row % 3u], 1u, 4u);
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// The XMSS^MT set of an OID. EMBED_FALSE for an OID that SP 800-208 does not approve.
static embed_bool xmssmt_param(uint32_t oid, XmssParam *param)
{
    static const XmssGroup SHA2_256 = {PROTOCORE_HBS_FAMILY_SHA256, 32u};
    const XmssGroup *group = NULL;
    uint32_t row = 0u;
    if (oid >= 1u && oid <= 8u)
    {
        group = &SHA2_256;
        row = oid - 1u;
    }
    else if (oid >= XMSSMT_OID_GROUPS && oid < XMSSMT_OID_GROUPS + 24u)
    {
        group = &XMSS_GROUPS[(oid - XMSSMT_OID_GROUPS) / 8u];
        row = (oid - XMSSMT_OID_GROUPS) % 8u;
    }
    else
    {
        return EMBED_FALSE;
    }
    const uint8_t height = XMSSMT_HEIGHTS[row];
    xmss_param_fill(param, group, height, XMSSMT_LAYERS[row], (uint8_t)((height + 7u) / 8u));
    return EMBED_TRUE;
}

// --- the address and the keyed hashes ---------------------------------------

static void xmss_word(uint8_t *adrs, uint32_t index, uint32_t value)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = adrs + 4u * index, .val = value, .width = MMGR_ENDIAN_32);
}

// A new address of @p type in the tree @p tree of layer @p layer. Words 4 to 7 are zero.
static void xmss_adrs_begin(uint8_t *adrs, uint32_t layer, uint64_t tree, uint32_t type)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = adrs, .val = 0, .bytes = XMSS_ADRS_LEN);
    xmss_word(adrs, 0u, layer);
    xmss_word(adrs, 1u, (uint32_t)(tree >> 32));
    // The low half of the tree address. The high half is in word 1.
    xmss_word(adrs, 2u, (uint32_t)(tree & 0xFFFFFFFFu));
    xmss_word(adrs, 3u, type);
}

// toByte(code, pad): pad octets, of which only the last is not zero.
static void xmss_pad(uint8_t *dst, const XmssParam *param, uint8_t code)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dst, .val = 0, .bytes = param->pad);
    dst[param->pad - 1u] = code;
}

// PRF(SEED, ADRS) = H(toByte(3, pad) || SEED || ADRS) of RFC 8391 sec 5.1, to @p out.
static void xmss_prf(uint8_t *work, const XmssParam *param, const uint8_t *seed, uint8_t *out)
{
    uint8_t *const in = XMSS_PRF_IN(work);
    xmss_pad(in, param, (uint8_t)XMSS_PAD_PRF);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = in + param->pad, .src = seed, .bytes = param->n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = in + param->pad + param->n, .src = XMSS_ADRS(work),
               .bytes = XMSS_ADRS_LEN);
    hbs_hash_once(XMSS_HASH(work), param->family, in, param->pad + param->n + XMSS_ADRS_LEN, out, param->n);
}

// F of Algorithm 2 for one block, or RAND_HASH of Algorithm 7 for two blocks. The key and each bitmask come from PRF
// under the address, with keyAndMask 0, then 1 and 2. @p out may be @p in.
static void xmss_thash(uint8_t *work, const XmssParam *param, const uint8_t *seed, const uint8_t *in, uint32_t blocks,
                       uint8_t *out)
{
    uint8_t *const keyed = XMSS_KEYED(work);
    uint8_t *const mask = XMSS_MASK(work);
    uint8_t *const adrs = XMSS_ADRS(work);
    const size_t span = (size_t)blocks * param->n;
    xmss_word(adrs, 7u, 0u);
    xmss_prf(work, param, seed, keyed + param->pad);
    for (uint32_t block = 0u; block < blocks; block++)
    {
        xmss_word(adrs, 7u, block + 1u);
        xmss_prf(work, param, seed, mask + (size_t)block * param->n);
    }
    // Each octet of the input meets the octet of its mask. Each octet is one step of the mask.
    uint8_t *const masked = keyed + param->pad + param->n;
    for (size_t at = 0u; at < span; at++)
    {
        masked[at] = (uint8_t)(in[at] ^ mask[at]);
    }
    xmss_pad(keyed, param, (uint8_t)(blocks == 1u ? XMSS_PAD_F : XMSS_PAD_H));
    hbs_hash_once(XMSS_HASH(work), param->family, keyed, param->pad + param->n + span, out, param->n);
}

// --- WOTS+ and the trees ------------------------------------------------------

// The digit @p index of the message and checksum: a nibble of @p node, then a nibble of its checksum at node + n.
static uint32_t xmss_digit(const uint8_t *node, uint32_t index)
{
    const uint32_t octet = node[index / 2u];
    return (index % 2u == 0u) ? (octet >> 4) : (octet & 0x0Fu);
}

// Algorithm 6: the WOTS+ public key of the signature at @p sig over the n octets at XMSS_NODE(work), to XMSS_PK(work).
// The address is an OTS address of the leaf.
static void xmss_wots_key(uint8_t *work, const XmssParam *param, const uint8_t *seed, const uint8_t *sig)
{
    uint8_t *const node = XMSS_NODE(work);
    uint8_t *const adrs = XMSS_ADRS(work);
    const uint32_t len1 = 2u * param->n;

    // The checksum of len1 digits, shifted left by 4 bits, as two octets after the node. Its top 3 nibbles are the
    // digits len1 to len1 + 2.
    uint32_t sum = 0u;
    for (uint32_t index = 0u; index < len1; index++)
    {
        sum += (XMSS_W - 1u) - xmss_digit(node, index);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = node + param->n, .val = (sum << 4) & 0xFFFFu,
               .width = MMGR_ENDIAN_16);

    uint8_t *const key = XMSS_PK(work);
    for (uint32_t chain = 0u; chain < len1 + XMSS_LEN2; chain++)
    {
        uint8_t *const value = key + (size_t)chain * param->n;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = value, .src = sig + (size_t)chain * param->n, .bytes = param->n);
        xmss_word(adrs, 5u, chain);
        for (uint32_t step = xmss_digit(node, chain); step < XMSS_W - 1u; step++)
        {
            xmss_word(adrs, 6u, step);
            xmss_thash(work, param, seed, value, 1u, value);
        }
    }
}

// Algorithm 8: the L-tree of the WOTS+ key at XMSS_PK(work). The leaf is the first n octets of the key. The address is
// an L-tree address of the leaf.
static void xmss_ltree(uint8_t *work, const XmssParam *param, const uint8_t *seed)
{
    uint8_t *const key = XMSS_PK(work);
    uint8_t *const adrs = XMSS_ADRS(work);
    uint32_t nodes = 2u * param->n + XMSS_LEN2;
    for (uint32_t height = 0u; nodes > 1u; height++)
    {
        xmss_word(adrs, 5u, height);
        for (uint32_t pair = 0u; pair < nodes / 2u; pair++)
        {
            xmss_word(adrs, 6u, pair);
            xmss_thash(work, param, seed, key + (size_t)pair * 2u * param->n, 2u, key + (size_t)pair * param->n);
        }
        // An odd node at the end goes up one level as it is.
        if ((nodes & 1u) != 0u)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = key + (size_t)(nodes / 2u) * param->n,
                       .src = key + (size_t)(nodes - 1u) * param->n, .bytes = param->n);
        }
        nodes = (nodes + 1u) / 2u;
    }
}

// Algorithm 13: the root of one tree from the leaf at XMSS_PK(work) and the path at @p path, to XMSS_NODE(work). The
// address is a tree address of the layer.
static void xmss_root(uint8_t *work, const XmssParam *param, const uint8_t *seed, uint32_t leaf, const uint8_t *path)
{
    uint8_t *const node = XMSS_NODE(work);
    uint8_t *const pair = XMSS_PAIR(work);
    uint8_t *const adrs = XMSS_ADRS(work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = node, .src = XMSS_PK(work), .bytes = param->n);
    for (uint32_t height = 0u; height < param->layer_height; height++)
    {
        const uint8_t *const sibling = path + (size_t)height * param->n;
        const embed_bool right = (leaf & 1u) != 0u;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pair, .src = right ? sibling : node, .bytes = param->n);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pair + param->n, .src = right ? node : sibling, .bytes = param->n);
        leaf >>= 1;
        xmss_word(adrs, 5u, height);
        xmss_word(adrs, 6u, leaf);
        xmss_thash(work, param, seed, pair, 2u, node);
    }
}

// H_msg of RFC 8391 sec 5.1: H(toByte(2, pad) || r || root || toByte(idx, n) || M), to XMSS_NODE(work).
static void xmss_message_hash(uint8_t *work, const XmssParam *param, const uint8_t *randomizer, const uint8_t *root,
                              uint64_t idx, const uint8_t *msg, size_t msg_len)
{
    uint8_t *const head = XMSS_KEYED(work);
    xmss_pad(head, param, (uint8_t)XMSS_PAD_HASH);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = head + param->pad, .src = randomizer, .bytes = param->n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = head + param->pad + param->n, .src = root, .bytes = param->n);
    uint8_t *const index = head + param->pad + 2u * param->n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = index, .val = 0, .bytes = param->n - 8u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = index + param->n - 8u, .val = idx, .width = MMGR_ENDIAN_64);
    hbs_hash_begin(XMSS_HASH(work), param->family);
    hbs_hash_feed(XMSS_HASH(work), param->family, head, param->pad + 3u * param->n);
    hbs_hash_feed(XMSS_HASH(work), param->family, msg, msg_len);
    hbs_hash_end(XMSS_HASH(work), param->family, XMSS_NODE(work), param->n);
}

// Algorithm 14 for one layer and Algorithm 17 for more. The key and the signature lengths are exact.
static embed_bool xmss_verify_param(uint8_t *work, const XmssParam *param, const uint8_t *pub, size_t pub_len,
                                    const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len)
{
    const size_t n = param->n;
    const size_t len = 2u * n + XMSS_LEN2;
    const size_t layer_len = (len + param->layer_height) * n;
    if (pub_len != 4u + 2u * n || sig_len != param->idx_len + n + (size_t)param->layers * layer_len)
    {
        return EMBED_FALSE;
    }
    // The index is idx_len octets, big-endian. Each octet is one step of the number.
    uint64_t idx = 0u;
    for (uint32_t at = 0u; at < param->idx_len; at++)
    {
        idx = (idx << 8) | sig[at];
    }
    if ((idx >> param->height) != 0u)
    {
        return EMBED_FALSE;
    }
    const uint8_t *const root = pub + 4u;
    const uint8_t *const seed = root + n;

    xmss_message_hash(work, param, sig + param->idx_len, root, idx, msg, msg_len);
    const uint8_t *layer_sig = sig + param->idx_len + n;
    const uint64_t leaf_mask = (1ull << param->layer_height) - 1u;
    for (uint32_t layer = 0u; layer < param->layers; layer++)
    {
        // The leaf of this layer is the low layer_height bits of the index, and the tree is the rest.
        const uint32_t leaf = (uint32_t)(idx & leaf_mask);
        idx >>= param->layer_height;
        uint8_t *const adrs = XMSS_ADRS(work);

        xmss_adrs_begin(adrs, layer, idx, XMSS_ADRS_OTS);
        xmss_word(adrs, 4u, leaf);
        xmss_wots_key(work, param, seed, layer_sig);

        xmss_adrs_begin(adrs, layer, idx, XMSS_ADRS_LTREE);
        xmss_word(adrs, 4u, leaf);
        xmss_ltree(work, param, seed);

        xmss_adrs_begin(adrs, layer, idx, XMSS_ADRS_TREE);
        xmss_root(work, param, seed, leaf, layer_sig + len * n);
        layer_sig += layer_len;
    }
    return EMBED_CALL(memor.cmp, MemoriaCfg, .src = XMSS_NODE(work), .other = root, .bytes = n) == 0 ? EMBED_TRUE
                                                                                                     : EMBED_FALSE;
}

// --- the entries -------------------------------------------------------------

static embed_bool xmss_verify_scheme(uint8_t *work, const uint8_t *pub, size_t pub_len, const uint8_t *msg,
                                     size_t msg_len, const uint8_t *sig, size_t sig_len, embed_bool multi)
{
    if (!work || !pub || !sig || (!msg && msg_len > 0u) || pub_len < 4u)
    {
        return EMBED_FALSE;
    }
    const uint32_t oid = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = pub, .width = MMGR_ENDIAN_32);
    XmssParam param;
    if (!(multi ? xmssmt_param(oid, &param) : xmss_param(oid, &param)))
    {
        return EMBED_FALSE;
    }
    return xmss_verify_param(work, &param, pub, pub_len, msg, msg_len, sig, sig_len);
}

embed_bool protocore_xmss_verify(uint8_t *work, const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig, size_t sig_len)
{
    return xmss_verify_scheme(work, pub, pub_len, msg, msg_len, sig, sig_len, EMBED_FALSE);
}

embed_bool protocore_xmssmt_verify(uint8_t *work, const uint8_t *pub, size_t pub_len, const uint8_t *msg,
                                   size_t msg_len, const uint8_t *sig, size_t sig_len)
{
    return xmss_verify_scheme(work, pub, pub_len, msg, msg_len, sig, sig_len, EMBED_TRUE);
}

#endif // PROTOCORE_ENABLE_XMSS
