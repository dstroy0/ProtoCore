// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file xmss.c
 * @brief XMSS and XMSS^MT signature verification (RFC 8391, NIST SP 800-208), and the sign seam. See xmss.h.
 *
 * One arm. The hash is SHA-256 or SHAKE256 at a width of 24 or 32 octets, through hbs_hash.h. The Winternitz
 * parameter is 16 for each approved set. Thus a WOTS+ digit is one nibble, len1 = 2n and len2 = 3.
 *
 * XMSS is XMSS^MT with one layer and an index of 4 octets. Thus one walk verifies both. The call splits the borrow by
 * offset, as xmss.h states. The primitives there are not static, because a signer uses them too.
 */

#include "protocore_config.h" // the entry point: the widths and the seams

#if PROTOCORE_ENABLE_XMSS

#include "crypto/pqc/xmss/xmss.h"
#include "endian/endian.h"

#define XMSS_HASH(w) ((w) + PROTOCORE_XMSS_OFF_HASH)
#define XMSS_ADRS(w) PROTOCORE_XMSS_ADRS(w)
#define XMSS_PAD(w) ((w) + PROTOCORE_XMSS_OFF_PAD)
#define XMSS_KEYED(w) ((w) + PROTOCORE_XMSS_OFF_KEYED)
#define XMSS_MASK(w) ((w) + PROTOCORE_XMSS_OFF_MASK)
#define XMSS_PAIR(w) ((w) + PROTOCORE_XMSS_OFF_PAIR)
#define XMSS_PUB(w) ((w) + PROTOCORE_XMSS_OFF_PUB)

// The hash and the width of a group of OIDs that SP 800-208 adds. The first group of each scheme is SHA2 at 32.
typedef struct
{
    uint8_t family;
    uint8_t n;
} XmssGroup;

static const XmssGroup XMSS_SHA2_256 = {PROTOCORE_HBS_FAMILY_SHA256, 32u};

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
    param->pad = 4u;
    if (group->n == PROTOCORE_HBS_MAX_N)
    {
        param->pad = (uint8_t)PROTOCORE_HBS_MAX_N;
    }
    param->height = height;
    param->layers = layers;
    param->layer_height = (uint8_t)(height / layers);
    param->idx_len = idx_len;
}

embed_bool protocore_xmss_param_of(uint32_t oid, embed_bool multi, XmssParam *param)
{
    if (!multi)
    {
        if (oid >= 1u && oid <= 3u)
        {
            xmss_param_fill(param, &XMSS_SHA2_256, XMSS_HEIGHTS[oid - 1u], 1u, 4u);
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
    const XmssGroup *group = NULL;
    uint32_t row = 0u;
    if (oid >= 1u && oid <= 8u)
    {
        group = &XMSS_SHA2_256;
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

embed_word protocore_xmss_sig_len(const XmssParam *param)
{
    const embed_word len = 2u * param->n + PROTOCORE_XMSS_LEN2;
    return param->idx_len + param->n + (embed_word)param->layers * (len + param->layer_height) * param->n;
}

// --- the address and the keyed hashes ---------------------------------------

void protocore_xmss_adrs_set(uint8_t *work, uint32_t index, uint32_t value)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = XMSS_ADRS(work) + 4u * index, .val = value,
               .width = MMGR_ENDIAN_32);
}

void protocore_xmss_adrs_begin(uint8_t *work, uint32_t layer, uint64_t tree, uint32_t type)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = XMSS_ADRS(work), .val = 0, .bytes = PROTOCORE_XMSS_ADRS_LEN);
    protocore_xmss_adrs_set(work, 0u, layer);
    protocore_xmss_adrs_set(work, 1u, (uint32_t)(tree >> 32));
    // The low half of the tree address. The high half is in word 1.
    protocore_xmss_adrs_set(work, 2u, (uint32_t)(tree & 0xFFFFFFFFu));
    protocore_xmss_adrs_set(work, 3u, type);
}

// toByte(code, pad): pad octets, of which only the last is not zero.
static void xmss_pad(uint8_t *dst, const XmssParam *param, uint8_t code)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dst, .val = 0, .bytes = param->pad);
    dst[param->pad - 1u] = code;
}

void protocore_xmss_keyed(uint8_t *work, const XmssParam *param, uint8_t code, const uint8_t *key, const uint8_t *in,
                          embed_word in_len, const uint8_t *tail, embed_word tail_len, uint8_t *out)
{
    uint8_t *const region = XMSS_HASH(work);
    xmss_pad(XMSS_PAD(work), param, code);
    hbs_hash_begin(region, param->family);
    hbs_hash_feed(region, param->family, XMSS_PAD(work), param->pad);
    hbs_hash_feed(region, param->family, key, param->n);
    hbs_hash_feed(region, param->family, in, in_len);
    hbs_hash_feed(region, param->family, tail, tail_len);
    hbs_hash_end(region, param->family, out, param->n);
}

// PRF(SEED, ADRS) = H(toByte(3, pad) || SEED || ADRS) of RFC 8391 sec 5.1, to @p out.
static void xmss_prf(uint8_t *work, const XmssParam *param, const uint8_t *seed, uint8_t *out)
{
    protocore_xmss_keyed(work, param, (uint8_t)PROTOCORE_XMSS_PAD_PRF, seed, XMSS_ADRS(work), PROTOCORE_XMSS_ADRS_LEN,
                         NULL, 0u, out);
}

void protocore_xmss_thash(uint8_t *work, const XmssParam *param, const uint8_t *seed, const uint8_t *in,
                          uint32_t blocks, uint8_t *out)
{
    uint8_t *const keyed = XMSS_KEYED(work);
    uint8_t *const bitmask = XMSS_MASK(work);
    const embed_word span = (embed_word)blocks * param->n;
    protocore_xmss_adrs_set(work, 7u, 0u);
    xmss_prf(work, param, seed, keyed + param->pad);
    for (uint32_t block = 0u; block < blocks; block++)
    {
        protocore_xmss_adrs_set(work, 7u, block + 1u);
        xmss_prf(work, param, seed, bitmask + (embed_word)block * param->n);
    }
    // Each octet of the input meets the octet of its bitmask. Each octet is one step of the mask.
    uint8_t *const masked = keyed + param->pad + param->n;
    for (embed_word at = 0u; at < span; at++)
    {
        masked[at] = (uint8_t)(in[at] ^ bitmask[at]);
    }
    uint8_t function = PROTOCORE_XMSS_PAD_H;
    if (blocks == 1u)
    {
        function = PROTOCORE_XMSS_PAD_F;
    }
    xmss_pad(keyed, param, function);
    hbs_hash_once(XMSS_HASH(work), param->family, keyed, param->pad + param->n + span, out, param->n);
}

// --- WOTS+ and the trees ------------------------------------------------------

uint32_t protocore_xmss_digit(const uint8_t *work, uint32_t index)
{
    const uint32_t octet = PROTOCORE_XMSS_NODE(work)[index / 2u];
    if (index % 2u == 0u)
    {
        return octet >> 4;
    }
    return octet & 0x0Fu;
}

void protocore_xmss_checksum(uint8_t *work, const XmssParam *param)
{
    // The checksum of len1 digits, shifted left by 4 bits, as two octets. Its top 3 nibbles are the digits len1 to
    // len1 + 2.
    const uint32_t len1 = 2u * param->n;
    uint32_t sum = 0u;
    for (uint32_t index = 0u; index < len1; index++)
    {
        sum += (PROTOCORE_XMSS_W - 1u) - protocore_xmss_digit(work, index);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = PROTOCORE_XMSS_NODE(work) + param->n, .val = (sum << 4) & 0xFFFFu,
               .width = MMGR_ENDIAN_16);
}

void protocore_xmss_chain(uint8_t *work, const XmssParam *param, const uint8_t *seed, uint8_t *value, uint32_t start,
                          uint32_t end)
{
    for (uint32_t step = start; step < end; step++)
    {
        protocore_xmss_adrs_set(work, 6u, step);
        protocore_xmss_thash(work, param, seed, value, 1u, value);
    }
}

// Algorithm 6: the WOTS+ public key of the signature at @p sig over the node, to PROTOCORE_XMSS_PK(work). The address
// is an OTS address of the leaf.
static void xmss_wots_key(uint8_t *work, const XmssParam *param, const uint8_t *seed, const uint8_t *sig)
{
    protocore_xmss_checksum(work, param);
    uint8_t *const key = PROTOCORE_XMSS_PK(work);
    for (uint32_t chain = 0u; chain < 2u * param->n + PROTOCORE_XMSS_LEN2; chain++)
    {
        uint8_t *const value = key + (embed_word)chain * param->n;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = value, .src = sig + (embed_word)chain * param->n, .bytes = param->n);
        protocore_xmss_adrs_set(work, 5u, chain);
        protocore_xmss_chain(work, param, seed, value, protocore_xmss_digit(work, chain), PROTOCORE_XMSS_W - 1u);
    }
}

void protocore_xmss_ltree(uint8_t *work, const XmssParam *param, const uint8_t *seed)
{
    uint8_t *const key = PROTOCORE_XMSS_PK(work);
    uint32_t nodes = 2u * param->n + PROTOCORE_XMSS_LEN2;
    uint32_t height = 0u;
    while (nodes > 1u)
    {
        protocore_xmss_adrs_set(work, 5u, height);
        for (uint32_t pair = 0u; pair < nodes / 2u; pair++)
        {
            protocore_xmss_adrs_set(work, 6u, pair);
            protocore_xmss_thash(work, param, seed, key + (embed_word)pair * 2u * param->n, 2u,
                                 key + (embed_word)pair * param->n);
        }
        // An odd node at the end goes up one level as it is.
        if ((nodes & 1u) != 0u)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = key + (embed_word)(nodes / 2u) * param->n,
                       .src = key + (embed_word)(nodes - 1u) * param->n, .bytes = param->n);
        }
        nodes = (nodes + 1u) / 2u;
        height++;
    }
}

// Algorithm 13: the root of one tree from the leaf at PROTOCORE_XMSS_PK(work) and the path at @p path, to the node.
// The address is a tree address of the layer.
static void xmss_root(uint8_t *work, const XmssParam *param, const uint8_t *seed, uint32_t leaf, const uint8_t *path)
{
    uint8_t *const node = PROTOCORE_XMSS_NODE(work);
    uint8_t *const pair = XMSS_PAIR(work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = node, .src = PROTOCORE_XMSS_PK(work), .bytes = param->n);
    for (uint32_t height = 0u; height < param->layer_height; height++)
    {
        const uint8_t *const sibling = path + (embed_word)height * param->n;
        // A right child has its sibling on the left.
        const uint8_t *first = node;
        const uint8_t *second = sibling;
        if ((leaf & 1u) != 0u)
        {
            first = sibling;
            second = node;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pair, .src = first, .bytes = param->n);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pair + param->n, .src = second, .bytes = param->n);
        leaf >>= 1;
        protocore_xmss_adrs_set(work, 5u, height);
        protocore_xmss_adrs_set(work, 6u, leaf);
        protocore_xmss_thash(work, param, seed, pair, 2u, node);
    }
}

void protocore_xmss_message_hash(uint8_t *work, const XmssParam *param, const uint8_t *randomizer, const uint8_t *root,
                                 uint64_t idx, const uint8_t *msg, embed_word msg_len)
{
    // H(toByte(2, pad) || r || root || toByte(idx, n) || M).
    uint8_t *const head = XMSS_KEYED(work);
    xmss_pad(head, param, (uint8_t)PROTOCORE_XMSS_PAD_HASH);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = head + param->pad, .src = randomizer, .bytes = param->n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = head + param->pad + param->n, .src = root, .bytes = param->n);
    uint8_t *const index = head + param->pad + 2u * param->n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = index, .val = 0, .bytes = param->n - 8u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = index + param->n - 8u, .val = idx, .width = MMGR_ENDIAN_64);
    hbs_hash_begin(XMSS_HASH(work), param->family);
    hbs_hash_feed(XMSS_HASH(work), param->family, head, param->pad + 3u * param->n);
    hbs_hash_feed(XMSS_HASH(work), param->family, msg, msg_len);
    hbs_hash_end(XMSS_HASH(work), param->family, PROTOCORE_XMSS_NODE(work), param->n);
}

// Algorithm 14 for one layer and Algorithm 17 for more. The key and the signature lengths are exact.
static embed_bool xmss_verify_param(uint8_t *work, const XmssParam *param, const uint8_t *pub, embed_word pub_len,
                                    const uint8_t *msg, embed_word msg_len, const uint8_t *sig, embed_word sig_len)
{
    const embed_word n = param->n;
    const embed_word len = 2u * n + PROTOCORE_XMSS_LEN2;
    if (pub_len != 4u + 2u * n || sig_len != protocore_xmss_sig_len(param))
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

    protocore_xmss_message_hash(work, param, sig + param->idx_len, root, idx, msg, msg_len);
    const uint8_t *layer_sig = sig + param->idx_len + n;
    const uint64_t leaf_mask = (1ULL << param->layer_height) - 1u;
    for (uint32_t layer = 0u; layer < param->layers; layer++)
    {
        // The leaf of this layer is the low layer_height bits of the index, and the tree is the rest.
        const uint32_t leaf = (uint32_t)(idx & leaf_mask);
        idx >>= param->layer_height;

        protocore_xmss_adrs_begin(work, layer, idx, PROTOCORE_XMSS_ADRS_OTS);
        protocore_xmss_adrs_set(work, 4u, leaf);
        xmss_wots_key(work, param, seed, layer_sig);

        protocore_xmss_adrs_begin(work, layer, idx, PROTOCORE_XMSS_ADRS_LTREE);
        protocore_xmss_adrs_set(work, 4u, leaf);
        protocore_xmss_ltree(work, param, seed);

        protocore_xmss_adrs_begin(work, layer, idx, PROTOCORE_XMSS_ADRS_TREE);
        xmss_root(work, param, seed, leaf, layer_sig + len * n);
        layer_sig += (len + param->layer_height) * n;
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = PROTOCORE_XMSS_NODE(work), .other = root, .bytes = n) != 0)
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// --- the entries -------------------------------------------------------------

static embed_bool xmss_verify_scheme(uint8_t *work, const uint8_t *pub, embed_word pub_len, const uint8_t *msg,
                                     embed_word msg_len, const uint8_t *sig, embed_word sig_len, embed_bool multi)
{
    if (!work || !pub || !sig || (!msg && msg_len > 0u) || pub_len < 4u)
    {
        return EMBED_FALSE;
    }
    const uint32_t oid = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = pub, .width = MMGR_ENDIAN_32);
    XmssParam param;
    if (!protocore_xmss_param_of(oid, multi, &param))
    {
        return EMBED_FALSE;
    }
    return xmss_verify_param(work, &param, pub, pub_len, msg, msg_len, sig, sig_len);
}

embed_bool protocore_xmss_verify(uint8_t *work, const uint8_t *pub, embed_word pub_len, const uint8_t *msg,
                                 embed_word msg_len, const uint8_t *sig, embed_word sig_len)
{
    return xmss_verify_scheme(work, pub, pub_len, msg, msg_len, sig, sig_len, EMBED_FALSE);
}

embed_bool protocore_xmssmt_verify(uint8_t *work, const uint8_t *pub, embed_word pub_len, const uint8_t *msg,
                                   embed_word msg_len, const uint8_t *sig, embed_word sig_len)
{
    return xmss_verify_scheme(work, pub, pub_len, msg, msg_len, sig, sig_len, EMBED_TRUE);
}

#if PROTOCORE_HAS_VENDOR_XMSS_SIGN

embed_bool protocore_xmss_public_key(uint32_t key, uint8_t *pub, embed_word cap, embed_word *pub_len, embed_bool *multi)
{
    if (!pub || !pub_len || !multi)
    {
        return EMBED_FALSE;
    }
    uint8_t scheme = 0u;
    const embed_word len = protocore_platform_xmss_public_key(key, pub, (embed_word)cap, &scheme);
    if (len == 0u || len > cap)
    {
        return EMBED_FALSE;
    }
    *pub_len = len;
    *multi = EMBED_FALSE;
    if (scheme != 0u)
    {
        *multi = EMBED_TRUE;
    }
    return EMBED_TRUE;
}

embed_bool protocore_xmss_sign(uint8_t *work, uint32_t key, const uint8_t *msg, embed_word msg_len, uint8_t *sig,
                               embed_word sig_cap, embed_word *sig_len)
{
    if (!work || !sig || !sig_len || (!msg && msg_len > 0u))
    {
        return EMBED_FALSE;
    }
    *sig_len = 0u;
    uint8_t *const pub = XMSS_PUB(work);
    embed_word pub_len = 0u;
    embed_bool multi = EMBED_FALSE;
    if (!protocore_xmss_public_key(key, pub, PROTOCORE_XMSS_MAX_PUB, &pub_len, &multi))
    {
        return EMBED_FALSE;
    }
    const embed_word len = protocore_platform_xmss_sign(key, msg, (embed_word)msg_len, sig, (embed_word)sig_cap);
    if (len == 0u || len > sig_cap)
    {
        return EMBED_FALSE;
    }
    // A fault in the module can leak the key through a bad signature. Thus the call verifies each signature under the
    // public key of the key, and wipes one that fails.
    if (!xmss_verify_scheme(work, pub, pub_len, msg, msg_len, sig, len, multi))
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = sig, .val = 0, .bytes = len);
        return EMBED_FALSE;
    }
    *sig_len = len;
    return EMBED_TRUE;
}

uint64_t protocore_xmss_remaining(uint32_t key)
{
    return protocore_platform_xmss_remaining(key);
}

#else // PROTOCORE_HAS_VENDOR_XMSS_SIGN

// No module holds a key. Thus each sign entry refuses, and the namespace keeps its layout.

embed_bool protocore_xmss_public_key(uint32_t key, uint8_t *pub, embed_word cap, embed_word *pub_len, embed_bool *multi)
{
    (void)key;
    (void)pub;
    (void)cap;
    (void)multi;
    if (pub_len)
    {
        *pub_len = 0u;
    }
    return EMBED_FALSE;
}

embed_bool protocore_xmss_sign(uint8_t *work, uint32_t key, const uint8_t *msg, embed_word msg_len, uint8_t *sig,
                               embed_word sig_cap, embed_word *sig_len)
{
    (void)work;
    (void)key;
    (void)msg;
    (void)msg_len;
    (void)sig;
    (void)sig_cap;
    if (sig_len)
    {
        *sig_len = 0u;
    }
    return EMBED_FALSE;
}

uint64_t protocore_xmss_remaining(uint32_t key)
{
    (void)key;
    return 0u;
}

#endif // PROTOCORE_HAS_VENDOR_XMSS_SIGN

#endif // PROTOCORE_ENABLE_XMSS
