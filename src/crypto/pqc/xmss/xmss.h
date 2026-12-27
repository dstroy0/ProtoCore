// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_XMSS_H
#define PROTOCORE_XMSS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#include "crypto/pqc/hbs_hash/hbs_hash.h"

EMBED_BEGIN_DECLS

/**
 * @file xmss.h
 * @brief XMSS and XMSS^MT signature verification (RFC 8391, NIST SP 800-208), and the sign seam.
 *
 * The verifier of the eXtended Merkle Signature Scheme. @ref XmssNs::xmss_verify checks one XMSS tree, and
 * @ref XmssNs::xmssmt_verify checks the multi-tree variant of RFC 8391 sec 4.2.
 *
 * The module knows the parameter sets that SP 800-208 sec 5 approves. Each uses the Winternitz parameter w = 16:
 * - XMSS SHA2_h_256 (OID 1 to 3) and SHA2_h_192 (OID 13 to 15), for h = 10, 16, 20;
 * - XMSS SHAKE256_h_256 (OID 16 to 18) and SHAKE256_h_192 (OID 19 to 21);
 * - XMSS^MT SHA2_h/d_256 (OID 1 to 8) and SHA2_h/d_192 (OID 0x21 to 0x28);
 * - XMSS^MT SHAKE256_h/d_256 (OID 0x29 to 0x30) and SHAKE256_h/d_192 (OID 0x31 to 0x38).
 *
 * The heights h/d of each XMSS^MT group are 20/2, 20/4, 40/2, 40/4, 40/8, 60/3, 60/6 and 60/12.
 *
 * A set of 192 bits uses the leftmost 24 octets of the hash, and a pad of 4 octets (SP 800-208 sec 5).
 *
 * The module makes no keys. SP 800-208 sec 8.1 puts the key generation and the signature of a stateful scheme in a
 * hardware cryptographic module. A platform with that module states PROTOCORE_HAS_VENDOR_XMSS_SIGN 1. The module then
 * signs through the seam of hw_caps_prototypes.h. @ref XmssNs::sign verifies each signature before it gives the
 * signature out. Where the platform states 0, the three sign entries refuse.
 *
 * @c work is PROTOCORE_XMSS_BORROW bytes the CALLER took. The call does not keep it after it returns. All the inputs
 * are public. Thus the borrow need not come from the secure arena.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*xmss_verify)(embed_u8 *, const embed_u8 *, embed_word, const embed_u8 *, embed_word, const embed_u8 *,
                              embed_word);
    embed_bool (*xmssmt_verify)(embed_u8 *, const embed_u8 *, embed_word, const embed_u8 *, embed_word,
                                const embed_u8 *, embed_word);
    embed_bool (*public_key)(embed_u32, embed_u8 *, embed_word, embed_word *, embed_bool *);
    embed_bool (*sign)(embed_u8 *, embed_u32, const embed_u8 *, embed_word, embed_u8 *, embed_word, embed_word *);
    embed_u64 (*remaining)(embed_u32);
} XmssNs;
PROTOCORE_NS_LAYOUT(XmssNs, xmss_verify, xmssmt_verify, public_key, sign, remaining);

/**
 * @brief Verify one XMSS signature (RFC 8391 Algorithm 14).
 * @param work     PROTOCORE_XMSS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param pub      the public key: u32str(OID) || root || SEED
 * @param pub_len  its length, 4 + 2n
 * @param msg      the message
 * @param msg_len  its length
 * @param sig      the signature: u32str(idx) || r || the WOTS+ signature || the authentication path
 * @param sig_len  its length, which must be exact
 * @return EMBED_TRUE when the signature is valid. EMBED_FALSE for a bad signature, a bad length or an unknown OID.
 */
embed_bool protocore_xmss_verify(embed_u8 *work, const embed_u8 *pub, embed_word pub_len, const embed_u8 *msg,
                                 embed_word msg_len, const embed_u8 *sig, embed_word sig_len);

/**
 * @brief Verify one XMSS^MT signature (RFC 8391 Algorithm 17).
 * @param work     PROTOCORE_XMSS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param pub      the public key: u32str(OID) || root || SEED
 * @param pub_len  its length, 4 + 2n
 * @param msg      the message
 * @param msg_len  its length
 * @param sig      the signature: idx in ceil(h/8) octets || r || one reduced XMSS signature for each layer
 * @param sig_len  its length, which must be exact
 * @return EMBED_TRUE when the signature is valid. EMBED_FALSE for a bad signature, a bad length or an unknown OID.
 */
embed_bool protocore_xmssmt_verify(embed_u8 *work, const embed_u8 *pub, embed_word pub_len, const embed_u8 *msg,
                                   embed_word msg_len, const embed_u8 *sig, embed_word sig_len);

/**
 * @brief The public key of key number @p key in the hardware module.
 * @param key      the number of the key in the module
 * @param pub      the public key out: u32str(OID) || root || SEED
 * @param cap      the room at @p pub
 * @param pub_len  its length out
 * @param multi    EMBED_TRUE out for an XMSS^MT key, EMBED_FALSE for an XMSS key
 * @return EMBED_FALSE when the module has no key @p key, @p cap is short, or the platform has no module.
 */
embed_bool protocore_xmss_public_key(embed_u32 key, embed_u8 *pub, embed_word cap, embed_word *pub_len,
                                     embed_bool *multi);

/**
 * @brief Sign @p msg with key number @p key of the hardware module. Then verify the signature before it goes out.
 * @param work     PROTOCORE_XMSS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param key      the number of the key in the module
 * @param msg      the message
 * @param msg_len  its length
 * @param sig      the signature out
 * @param sig_cap  the room at @p sig
 * @param sig_len  its length out, 0 on a refusal
 * @return EMBED_FALSE when the module refuses, has no index left, or gives a signature that does not verify. The call
 *         writes zeros over a signature that does not verify. The module spends its index in each case.
 */
embed_bool protocore_xmss_sign(embed_u8 *work, embed_u32 key, const embed_u8 *msg, embed_word msg_len, embed_u8 *sig,
                               embed_word sig_cap, embed_word *sig_len);

/** @brief The signatures that key @p key can still make. 0 when the module has no such key, or there is no module. */
embed_u64 protocore_xmss_remaining(embed_u32 key);

/** @brief Module namespace. */
PROTOCORE_NS XmssNs Xmss PROTOCORE_UNUSED = {.xmss_verify = protocore_xmss_verify,
                                             .xmssmt_verify = protocore_xmssmt_verify,
                                             .public_key = protocore_xmss_public_key,
                                             .sign = protocore_xmss_sign,
                                             .remaining = protocore_xmss_remaining};

// --- the primitives of a signer --------------------------------------------------
//
// The WOTS+ and tree primitives of xmss.c. A hardware module that signs uses the same chain, the same L-tree and the
// same keyed hashes. The host model of that module in test/core_setup/hal/host calls them. An application calls the
// namespace above, and not these.
//
// Each primitive works in a borrow of PROTOCORE_XMSS_BORROW bytes, split by the offsets below. The address of RFC 8391
// sec 2.5 lives in that borrow. Thus a caller sets it with protocore_xmss_adrs_begin and protocore_xmss_adrs_set first.

/** @brief The address types of RFC 8391 sec 2.5, and the length of an address. */
#define PROTOCORE_XMSS_ADRS_OTS 0u
#define PROTOCORE_XMSS_ADRS_LTREE 1u
#define PROTOCORE_XMSS_ADRS_TREE 2u
#define PROTOCORE_XMSS_ADRS_LEN 32u

/** @brief The function codes of toByte(X, pad), RFC 8391 sec 5.1 and SP 800-208 sec 5. */
#define PROTOCORE_XMSS_PAD_F 0u
#define PROTOCORE_XMSS_PAD_H 1u
#define PROTOCORE_XMSS_PAD_HASH 2u
#define PROTOCORE_XMSS_PAD_PRF 3u
#define PROTOCORE_XMSS_PAD_PRF_KEYGEN 4u

/** @brief w = 16: each digit is 4 bits, and the checksum of 2n digits fits in 3 digits. */
#define PROTOCORE_XMSS_W 16u
#define PROTOCORE_XMSS_LEN2 3u
#define PROTOCORE_XMSS_MAX_LEN (2u * PROTOCORE_HBS_MAX_N + PROTOCORE_XMSS_LEN2)
#define PROTOCORE_XMSS_MAX_PAD 32u
#define PROTOCORE_XMSS_MAX_PUB (4u + 2u * PROTOCORE_HBS_MAX_N)

/**
 * @brief The borrow, split. First the hash region, the address and the pad. Then the input of F or H, the bitmask, the
 * running node with its checksum and one pair of tree nodes. Last, the WOTS+ key and the public key of a sign call.
 */
#define PROTOCORE_XMSS_OFF_HASH 0u
#define PROTOCORE_XMSS_OFF_ADRS (PROTOCORE_XMSS_OFF_HASH + PROTOCORE_HBS_HASH_REGION)
#define PROTOCORE_XMSS_OFF_PAD (PROTOCORE_XMSS_OFF_ADRS + PROTOCORE_XMSS_ADRS_LEN)
#define PROTOCORE_XMSS_OFF_KEYED (PROTOCORE_XMSS_OFF_PAD + PROTOCORE_XMSS_MAX_PAD)
#define PROTOCORE_XMSS_OFF_MASK (PROTOCORE_XMSS_OFF_KEYED + PROTOCORE_XMSS_MAX_PAD + 3u * PROTOCORE_HBS_MAX_N)
#define PROTOCORE_XMSS_OFF_NODE (PROTOCORE_XMSS_OFF_MASK + 2u * PROTOCORE_HBS_MAX_N)
#define PROTOCORE_XMSS_OFF_PAIR (PROTOCORE_XMSS_OFF_NODE + PROTOCORE_HBS_MAX_N + 8u)
#define PROTOCORE_XMSS_OFF_PK (PROTOCORE_XMSS_OFF_PAIR + 2u * PROTOCORE_HBS_MAX_N)
#define PROTOCORE_XMSS_OFF_PUB (PROTOCORE_XMSS_OFF_PK + PROTOCORE_XMSS_MAX_LEN * PROTOCORE_HBS_MAX_N)
#define PROTOCORE_XMSS_OFF_END (PROTOCORE_XMSS_OFF_PUB + PROTOCORE_XMSS_MAX_PUB + 4u)
EMBED_STATIC_ASSERT(
    PROTOCORE_XMSS_OFF_END <= PROTOCORE_XMSS_BORROW,
    "PROTOCORE_XMSS_BORROW is short of the hash region and the WOTS+ key - raise it in feature_en_error.h");

/** @brief The address of RFC 8391 sec 2.5, 32 octets, as the keyed hashes read it. */
#define PROTOCORE_XMSS_ADRS(w) ((w) + PROTOCORE_XMSS_OFF_ADRS)
/** @brief The running node: the message digest of a layer, then its checksum in 2 octets, then the root. */
#define PROTOCORE_XMSS_NODE(w) ((w) + PROTOCORE_XMSS_OFF_NODE)
/** @brief The WOTS+ key of one leaf, len values of n octets. The L-tree leaves the leaf in its first n octets. */
#define PROTOCORE_XMSS_PK(w) ((w) + PROTOCORE_XMSS_OFF_PK)

/** @brief One parameter set: the hash, n, the pad, the total height and the layers, one layer, the index length. */
typedef struct
{
    embed_u8 family;
    embed_u8 n;
    embed_u8 pad;
    embed_u8 height;
    embed_u8 layers;
    embed_u8 layer_height;
    embed_u8 idx_len;
} XmssParam;

/** @brief The set of an XMSS OID, or of an XMSS^MT OID when @p multi. EMBED_FALSE for an OID with no approval. */
embed_bool protocore_xmss_param_of(embed_u32 oid, embed_bool multi, XmssParam *param);

/** @brief The signature length of a set: the index, r, and a WOTS+ signature and a path for each layer. */
embed_word protocore_xmss_sig_len(const XmssParam *param);

/** @brief A new address of @p type in tree @p tree of layer @p layer. Words 4 to 7 are zero. */
void protocore_xmss_adrs_begin(embed_u8 *work, embed_u32 layer, embed_u64 tree, embed_u32 type);

/** @brief Set word @p index of the address to @p value. */
void protocore_xmss_adrs_set(embed_u8 *work, embed_u32 index, embed_u32 value);

/** @brief H(toByte(@p code, pad) || @p key || @p in || @p tail), n octets to @p out. @p key is n octets. */
void protocore_xmss_keyed(embed_u8 *work, const XmssParam *param, embed_u8 code, const embed_u8 *key,
                          const embed_u8 *in, embed_word in_len, const embed_u8 *tail, embed_word tail_len,
                          embed_u8 *out);

/** @brief F (one block) or RAND_HASH (two blocks) of RFC 8391 under the address. @p out may be @p in. */
void protocore_xmss_thash(embed_u8 *work, const XmssParam *param, const embed_u8 *seed, const embed_u8 *in,
                          embed_u32 blocks, embed_u8 *out);

/** @brief Steps @p start to @p end - 1 of one WOTS+ chain on @p value, in place. Word 5 holds the chain. */
void protocore_xmss_chain(embed_u8 *work, const XmssParam *param, const embed_u8 *seed, embed_u8 *value,
                          embed_u32 start, embed_u32 end);

/** @brief Write the checksum of the n octets at PROTOCORE_XMSS_NODE(work) after them, as two octets. */
void protocore_xmss_checksum(embed_u8 *work, const XmssParam *param);

/** @brief Digit @p index of the node and its checksum: a nibble, from the most significant one. */
embed_u32 protocore_xmss_digit(const embed_u8 *work, embed_u32 index);

/** @brief The L-tree of the WOTS+ key at PROTOCORE_XMSS_PK(work), under an L-tree address of the leaf. */
void protocore_xmss_ltree(embed_u8 *work, const XmssParam *param, const embed_u8 *seed);

/** @brief H_msg(r, root, idx, M) of RFC 8391 sec 5.1, to PROTOCORE_XMSS_NODE(work). */
void protocore_xmss_message_hash(embed_u8 *work, const XmssParam *param, const embed_u8 *randomizer,
                                 const embed_u8 *root, embed_u64 idx, const embed_u8 *msg, embed_word msg_len);

EMBED_END_DECLS

#endif // PROTOCORE_XMSS_H
