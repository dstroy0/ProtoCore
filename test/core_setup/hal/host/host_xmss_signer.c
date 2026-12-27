// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_xmss_signer.c
 * @brief The host model of the XMSS hardware module. See host_xmss_signer.h.
 *
 * The signer follows RFC 8391 Algorithms 9, 10, 12 and 16. The secret keys follow SP 800-208 sec 5:
 * sk[i] = PRF_keygen(SK_SEED, PUB_SEED || ADRS), with the chain address i and the hash address 0. The tree walk is the
 * treehash of the reference implementation: one stack of layer_height + 1 nodes, and the path nodes as they appear.
 *
 * The module moves the index forward before it makes a signature. Thus a fault in the middle of a signature never
 * gives one index twice.
 */

#include "protocore_config.h" // the entry point: the widths and the seams

#if PROTOCORE_HAS_VENDOR_XMSS_SIGN && PROTOCORE_ENABLE_XMSS

#include "crypto/pqc/xmss/xmss.h"
#include "endian/endian.h"
#include "memoria_operor/memoria_operor.h"
#include "test/core_setup/hal/host/host_xmss_signer.h"

// The highest single tree of an approved set: XMSS with h = 20.
#define HOST_XMSS_MAX_LAYER_HEIGHT 20u

// One key: the set, the next index, and the three seeds and the root of the top tree.
typedef struct
{
    uint8_t loaded;
    uint8_t multi;
    uint8_t fault_next;
    uint32_t oid;
    XmssParam param;
    uint64_t index;
    uint8_t sk_seed[PROTOCORE_HBS_MAX_N];
    uint8_t sk_prf[PROTOCORE_HBS_MAX_N];
    uint8_t pub_seed[PROTOCORE_HBS_MAX_N];
    uint8_t root[PROTOCORE_HBS_MAX_N];
} HostXmssSlot;

// The module's whole state, owned by one instance (internal linkage).
typedef struct
{
    HostXmssSlot slots[PROTOCORE_HOST_XMSS_SLOTS];
    uint8_t work[PROTOCORE_XMSS_BORROW] __attribute__((aligned(8)));
    uint8_t stack[(HOST_XMSS_MAX_LAYER_HEIGHT + 1u) * PROTOCORE_HBS_MAX_N];
    uint8_t heights[HOST_XMSS_MAX_LAYER_HEIGHT + 1u];
    uint8_t index32[32];
} HostXmssModule;

static HostXmssModule s_xmss;

static HostXmssSlot *host_xmss_slot(uint32_t key)
{
    if (key >= PROTOCORE_HOST_XMSS_SLOTS || !s_xmss.slots[key].loaded)
    {
        return NULL;
    }
    return &s_xmss.slots[key];
}

// The secret value of one chain under the OTS address in the borrow, to @p out. Words 5 to 7 change.
static void host_xmss_secret(const HostXmssSlot *slot, uint32_t chain, uint8_t *out)
{
    uint8_t *const work = s_xmss.work;
    protocore_xmss_adrs_set(work, 5u, chain);
    protocore_xmss_adrs_set(work, 6u, 0u);
    protocore_xmss_adrs_set(work, 7u, 0u);
    protocore_xmss_keyed(work, &slot->param, (uint8_t)PROTOCORE_XMSS_PAD_PRF_KEYGEN, slot->sk_seed, slot->pub_seed,
                         slot->param.n, PROTOCORE_XMSS_ADRS(work), PROTOCORE_XMSS_ADRS_LEN, out);
}

// Algorithms 4 and 8: the leaf @p leaf of tree @p tree in layer @p layer, to @p out.
static void host_xmss_leaf(const HostXmssSlot *slot, uint32_t layer, uint64_t tree, uint32_t leaf, uint8_t *out)
{
    uint8_t *const work = s_xmss.work;
    const XmssParam *const param = &slot->param;
    uint8_t *const key = PROTOCORE_XMSS_PK(work);
    protocore_xmss_adrs_begin(work, layer, tree, PROTOCORE_XMSS_ADRS_OTS);
    protocore_xmss_adrs_set(work, 4u, leaf);
    for (uint32_t chain = 0u; chain < 2u * param->n + PROTOCORE_XMSS_LEN2; chain++)
    {
        uint8_t *const value = key + (embed_word)chain * param->n;
        host_xmss_secret(slot, chain, value);
        protocore_xmss_chain(work, param, slot->pub_seed, value, 0u, PROTOCORE_XMSS_W - 1u);
    }
    protocore_xmss_adrs_begin(work, layer, tree, PROTOCORE_XMSS_ADRS_LTREE);
    protocore_xmss_adrs_set(work, 4u, leaf);
    protocore_xmss_ltree(work, param, slot->pub_seed);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = key, .bytes = param->n);
}

// The root of tree @p tree in layer @p layer to @p root. Where @p path is not NULL, the path of leaf @p target too.
static void host_xmss_treehash(const HostXmssSlot *slot, uint32_t layer, uint64_t tree, uint32_t target, uint8_t *path,
                               uint8_t *root)
{
    uint8_t *const work = s_xmss.work;
    const XmssParam *const param = &slot->param;
    const embed_word n = param->n;
    uint8_t *const stack = s_xmss.stack;
    uint8_t *const heights = s_xmss.heights;
    uint32_t depth = 0u;
    for (uint32_t leaf = 0u; leaf < (1u << param->layer_height); leaf++)
    {
        host_xmss_leaf(slot, layer, tree, leaf, stack + (embed_word)depth * n);
        heights[depth] = 0u;
        depth++;
        if (path && (target ^ 1u) == leaf)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path, .src = stack + (embed_word)(depth - 1u) * n, .bytes = n);
        }
        // Two nodes of one height at the top of the stack join into their parent.
        while (depth >= 2u && heights[depth - 1u] == heights[depth - 2u])
        {
            const uint32_t height = heights[depth - 1u];
            const uint32_t parent = leaf >> (height + 1u);
            protocore_xmss_adrs_begin(work, layer, tree, PROTOCORE_XMSS_ADRS_TREE);
            protocore_xmss_adrs_set(work, 5u, height);
            protocore_xmss_adrs_set(work, 6u, parent);
            uint8_t *const pair = stack + (embed_word)(depth - 2u) * n;
            protocore_xmss_thash(work, param, slot->pub_seed, pair, 2u, pair);
            depth--;
            heights[depth - 1u] = (uint8_t)(height + 1u);
            if (path && ((target >> (height + 1u)) ^ 1u) == parent)
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path + (embed_word)(height + 1u) * n, .src = pair, .bytes = n);
            }
        }
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = root, .src = stack, .bytes = n);
}

int protocore_host_xmss_load(uint32_t key, uint32_t oid, uint8_t multi, const uint8_t *seed, uint64_t index)
{
    if (key >= PROTOCORE_HOST_XMSS_SLOTS || !seed)
    {
        return 0;
    }
    HostXmssSlot *const slot = &s_xmss.slots[key];
    slot->loaded = 0u;
    if (!protocore_xmss_param_of(oid, multi ? EMBED_TRUE : EMBED_FALSE, &slot->param) ||
        slot->param.layer_height > HOST_XMSS_MAX_LAYER_HEIGHT)
    {
        return 0;
    }
    const embed_word n = slot->param.n;
    slot->oid = oid;
    slot->multi = multi ? 1u : 0u;
    slot->fault_next = 0u;
    slot->index = index;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = slot->sk_seed, .src = seed, .bytes = n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = slot->sk_prf, .src = seed + n, .bytes = n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = slot->pub_seed, .src = seed + 2u * n, .bytes = n);
    host_xmss_treehash(slot, slot->param.layers - 1u, 0u, 0u, NULL, slot->root);
    slot->loaded = 1u;
    return 1;
}

void protocore_host_xmss_clear(uint32_t key)
{
    if (key < PROTOCORE_HOST_XMSS_SLOTS)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &s_xmss.slots[key], .val = 0, .bytes = sizeof(HostXmssSlot));
    }
}

void protocore_host_xmss_fault_next(uint32_t key)
{
    HostXmssSlot *const slot = host_xmss_slot(key);
    if (slot)
    {
        slot->fault_next = 1u;
    }
}

uint64_t protocore_host_xmss_index(uint32_t key)
{
    const HostXmssSlot *const slot = host_xmss_slot(key);
    return slot ? slot->index : 0u;
}

// --- the seams -----------------------------------------------------------------

embed_word protocore_platform_xmss_public_key(uint32_t key, uint8_t *pub, embed_word cap, uint8_t *multi)
{
    const HostXmssSlot *const slot = host_xmss_slot(key);
    if (!slot || !pub || !multi)
    {
        return 0u;
    }
    const embed_word n = slot->param.n;
    if (cap < 4u + 2u * n)
    {
        return 0u;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = pub, .val = slot->oid, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pub + 4u, .src = slot->root, .bytes = n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pub + 4u + n, .src = slot->pub_seed, .bytes = n);
    *multi = slot->multi;
    return (embed_word)(4u + 2u * n);
}

uint64_t protocore_platform_xmss_remaining(uint32_t key)
{
    const HostXmssSlot *const slot = host_xmss_slot(key);
    if (!slot)
    {
        return 0u;
    }
    const uint64_t total = 1ull << slot->param.height;
    return (slot->index < total) ? total - slot->index : 0u;
}

embed_word protocore_platform_xmss_sign(uint32_t key, const uint8_t *msg, embed_word msg_len, uint8_t *sig,
                                        embed_word cap)
{
    HostXmssSlot *const slot = host_xmss_slot(key);
    if (!slot || !sig || (!msg && msg_len > 0u))
    {
        return 0u;
    }
    const XmssParam *const param = &slot->param;
    const embed_word n = param->n;
    const embed_word len = protocore_xmss_sig_len(param);
    if (cap < len || protocore_platform_xmss_remaining(key) == 0u)
    {
        return 0u;
    }
    // The index moves forward first. Thus no later failure can give the same index twice.
    uint64_t idx = slot->index;
    slot->index = idx + 1u;

    // u32str or the idx_len octets of the index, big-endian. Each octet is one step of the number.
    for (uint32_t at = 0u; at < param->idx_len; at++)
    {
        sig[at] = (uint8_t)(idx >> (8u * (param->idx_len - 1u - at)));
    }
    // r = PRF(SK_PRF, toByte(idx, 32)).
    uint8_t *const work = s_xmss.work;
    uint8_t *const index32 = s_xmss.index32;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = index32, .val = 0, .bytes = 24u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = index32 + 24u, .val = idx, .width = MMGR_ENDIAN_64);
    uint8_t *const randomizer = sig + param->idx_len;
    protocore_xmss_keyed(work, param, (uint8_t)PROTOCORE_XMSS_PAD_PRF, slot->sk_prf, index32, sizeof(s_xmss.index32),
                         NULL, 0u, randomizer);
    protocore_xmss_message_hash(work, param, randomizer, slot->root, idx, msg, msg_len);

    uint8_t *layer_sig = randomizer + n;
    const uint64_t leaf_mask = (1ull << param->layer_height) - 1u;
    const uint32_t chains = 2u * param->n + PROTOCORE_XMSS_LEN2;
    for (uint32_t layer = 0u; layer < param->layers; layer++)
    {
        const uint32_t leaf = (uint32_t)(idx & leaf_mask);
        idx >>= param->layer_height;
        // Algorithm 5 over the node: the digest of the message, or the root of the layer below.
        protocore_xmss_checksum(work, param);
        protocore_xmss_adrs_begin(work, layer, idx, PROTOCORE_XMSS_ADRS_OTS);
        protocore_xmss_adrs_set(work, 4u, leaf);
        for (uint32_t chain = 0u; chain < chains; chain++)
        {
            uint8_t *const value = layer_sig + (embed_word)chain * n;
            host_xmss_secret(slot, chain, value);
            protocore_xmss_chain(work, param, slot->pub_seed, value, 0u, protocore_xmss_digit(work, chain));
        }
        layer_sig += (embed_word)chains * n;
        host_xmss_treehash(slot, layer, idx, leaf, layer_sig, PROTOCORE_XMSS_NODE(work));
        layer_sig += (embed_word)param->layer_height * n;
    }
    if (slot->fault_next)
    {
        slot->fault_next = 0u;
        sig[len - 1u] ^= 0x01u;
    }
    return (embed_word)len;
}

#endif // PROTOCORE_HAS_VENDOR_XMSS_SIGN && PROTOCORE_ENABLE_XMSS
