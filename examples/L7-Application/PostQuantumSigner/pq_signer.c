// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pq_signer.c
 * @brief The signature service of pq_signer.h: two key pairs, and the six routes that use them.
 *
 * The memory copies provisioning_service.c: the signer declares its own site of cellblocks. The secret cellblock wipes
 * each cell on release. It holds the two private keys for the life of the program. A call also takes the work of an
 * algorithm and its fresh randomness from it, and gives them back before it returns. The public cellblock holds the two
 * public keys.
 *
 * A signature is larger than the send storage of a connection: 2,920 octets on an ESP32. Thus send_chunked pages it out
 * across later loops, after the handler returns. The paged reply copies the cursor of edge_cache_proxy.c: one reply for
 * each connection, which the next request on that connection writes again. A reply cellblock holds one signature.
 *
 * A verify body of SLH-DSA is 17,120 octets and more. Thus BODY_BUF_SIZE is 18,432, and RX_BUF_SIZE is 32,768. The
 * library holds both buffers for each connection. An ESP32 with no PSRAM has room for one such connection beside WiFi,
 * and so the signer takes one connection.
 *
 * The key seeds come from the caller. The randomness of each signature comes from the generator of rng.h. Each
 * signature is the hedged variant (FIPS 204 sec 3.4, FIPS 205 sec 10.2).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "pq_signer.h"

#include "crypto/rng/rng.h"                // The randomness of a signature: protocore_rng_octets.
#include "locus_carcerum/locus_carcerum.h" // The site of the signer: LocusCarcerum.
#include "memoria_operor/memoria_operor.h" // The copy of a page of a reply: memor.cpy.
#include "server/core/worker/worker.h"     // The owners of a take, and the zeroed persistent take.
#include "src/crypto/pqc/ml_dsa.h"         // ml_dsa: expand, sign and verify.
#include "src/crypto/pqc/slh_dsa.h"        // slh_dsa: generate, sign and verify.

/** @brief ML-DSA-65: NIST security category 3 (FIPS 204 Table 1). */
#define PQ_SIGNER_MLDSA_SET IDEMIP_ML_DSA_65
#define PQ_SIGNER_MLDSA_PK_BYTES IDEMIP_ML_DSA_65_PUBLIC_LEN
#define PQ_SIGNER_MLDSA_SK_BYTES IDEMIP_ML_DSA_65_SECRET_LEN
#define PQ_SIGNER_MLDSA_SIG_BYTES IDEMIP_ML_DSA_65_SIGNATURE_LEN

/**
 * @brief SLH-DSA-SHA2-128f: NIST security category 1, and the fast set (FIPS 205 Table 2).
 *
 * The small set 128s gives a signature of 7,856 octets, but it signs about 20 times slower. On an ESP32 that is many
 * seconds, and the watchdog of the task ends it.
 */
#define PQ_SIGNER_SLHDSA_SET IDEMIP_SLH_DSA_SHA2_128F
#define PQ_SIGNER_SLHDSA_N 16u
#define PQ_SIGNER_SLHDSA_PK_BYTES (2u * PQ_SIGNER_SLHDSA_N)
#define PQ_SIGNER_SLHDSA_SK_BYTES (4u * PQ_SIGNER_SLHDSA_N)
#define PQ_SIGNER_SLHDSA_SIG_BYTES 17088u

/** @brief The work of one call: the wider of the two borrows. A verification of ML-DSA needs less than a signature. */
#if IDEMIP_ML_DSA_WORK_BYTES > IDEMIP_SLH_DSA_WORK_BYTES
#define PQ_SIGNER_WORK_BYTES IDEMIP_ML_DSA_WORK_BYTES
#else
#define PQ_SIGNER_WORK_BYTES IDEMIP_SLH_DSA_WORK_BYTES
#endif

/** @brief The longest signature of the two sets. */
#define PQ_SIGNER_SIG_MAX PQ_SIGNER_SLHDSA_SIG_BYTES

EMBED_STATIC_ASSERT(PQ_SIGNER_MLDSA_SIG_BYTES <= PQ_SIGNER_SIG_MAX, "the ML-DSA-65 signature must fit a reply cell");
EMBED_STATIC_ASSERT(PQ_SIGNER_SEED_BYTES == IDEMIP_ML_DSA_SEED_LEN + 3u * PQ_SIGNER_SLHDSA_N,
                    "the seeds are xi of ML-DSA, then SK.seed, SK.prf and PK.seed of SLH-DSA");
EMBED_STATIC_ASSERT(BODY_BUF_SIZE >= PQ_SIGNER_SLHDSA_PK_BYTES + PQ_SIGNER_SLHDSA_SIG_BYTES + 256u,
                    "a verify body of SLH-DSA holds the key, the signature and a message: set BODY_BUF_SIZE to 18432");
EMBED_STATIC_ASSERT(MAX_CONNS == 1, "PostQuantumSigner has one reply cellblock for one connection: set MAX_CONNS to 1");

/** @brief The cellblocks of the signer. Each cell costs PROTOCORE_CELL_COST, and PROTOCORE_CELLBLOCK_BYTES adds it. */
#define PQ_SIGNER_SECRET_BYTES                                                                                         \
    (PROTOCORE_CELLBLOCK_BYTES(PQ_SIGNER_MLDSA_SK_BYTES) + PROTOCORE_CELLBLOCK_BYTES(PQ_SIGNER_SLHDSA_SK_BYTES) +      \
     PROTOCORE_CELLBLOCK_BYTES(PQ_SIGNER_WORK_BYTES))
#define PQ_SIGNER_PUBLIC_BYTES                                                                                         \
    (PROTOCORE_CELLBLOCK_BYTES(PQ_SIGNER_MLDSA_PK_BYTES) + PROTOCORE_CELLBLOCK_BYTES(PQ_SIGNER_SLHDSA_PK_BYTES))
#define PQ_SIGNER_REPLY_BYTES PROTOCORE_CELLBLOCK_BYTES(PQ_SIGNER_SIG_MAX)

PROTOCORE_POOL_STORAGE(pq_signer_secret_cells, PQ_SIGNER_SECRET_BYTES);
PROTOCORE_POOL_STORAGE(pq_signer_public_cells, PQ_SIGNER_PUBLIC_BYTES);
PROTOCORE_POOL_STORAGE(pq_signer_reply_cells, PQ_SIGNER_REPLY_BYTES);
LocusCarcerum(pq_signer_site, MMGR_MINIMUM_SECURITY(pq_signer_public_cells),
              MMGR_MINIMUM_SECURITY(pq_signer_reply_cells), MMGR_MAXIMUM_SECURITY(pq_signer_secret_cells));

/** @brief The four keys. pq_signer_begin takes their cells once, and the program keeps them. */
typedef struct
{
    embed_u8 *mldsa_pk;
    embed_u8 *mldsa_sk;
    embed_u8 *slhdsa_pk;
    embed_u8 *slhdsa_sk;
} PqSignerKeys;
static PqSignerKeys s_keys;

/** @brief The signature that one connection pages out, and the cursor of the pages. */
typedef struct
{
    embed_u8 *sig;  ///< PQ_SIGNER_SIG_MAX octets, taken once
    embed_word len; ///< the octets of the signature
    embed_word at;  ///< the octets that went out
} PqSignerReply;
static PqSignerReply s_replies[MAX_CONNS];

// Takes the work of one call from the secret cellblock. EMBED_NULL is a take that the cellblock refused.
static embed_u8 *pq_signer_work_take(void)
{
    return (embed_u8 *)pq_signer_site.pq_signer_secret_cells.temporary_buf_alloc(PQ_SIGNER_WORK_BYTES,
                                                                                 protocore_secure_owner());
}

// Gives the work back. The secret cellblock wipes it.
static void pq_signer_work_give(embed_u8 *work)
{
    if (work != EMBED_NULL)
    {
        pq_signer_site.pq_signer_secret_cells.buf_release(work, protocore_secure_owner());
    }
}

// The seeds of the SLH-DSA key, in the order that its key generation draws them: SK.seed, SK.prf and PK.seed (FIPS 205
// Algorithm 21). The pointer moves with each draw, and it is EMBED_NULL outside pq_signer_begin.
static const embed_u8 *s_slhdsa_seeds;
static embed_bool pq_signer_seed_octets(embed_u8 *out, embed_word len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = s_slhdsa_seeds, .bytes = len);
    s_slhdsa_seeds += len;
    return EMBED_TRUE;
}

// The ChunkSource of a signature: the next page of the reply that @p context points at, at most @p cap octets. The
// result is 0 after the last page.
static embed_word pq_signer_reply_page(embed_u8 *page, embed_word cap, void *context)
{
    PqSignerReply *const reply = (PqSignerReply *)context;
    embed_word count = reply->len - reply->at;
    if (count > cap)
    {
        count = cap;
    }
    if (count > 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = page, .src = reply->sig + reply->at, .bytes = count);
        reply->at += count;
    }
    return count;
}

// Sends the signature in the reply of @p slot, @p len octets, as pages.
static void pq_signer_reply_send(embed_u8 slot, embed_word len)
{
    s_replies[slot].len = len;
    s_replies[slot].at = 0u;
    send_chunked(slot, 200, "application/octet-stream", pq_signer_reply_page, &s_replies[slot]);
}

// GET /mldsa/pk: the 1,952 octets of the ML-DSA-65 public key.
static void pq_signer_mldsa_pk(embed_u8 slot, HttpReq *request)
{
    (void)request;
    send_bin(slot, 200, "application/octet-stream", s_keys.mldsa_pk, PQ_SIGNER_MLDSA_PK_BYTES);
}

// GET /slhdsa/pk: the 32 octets of the SLH-DSA-SHA2-128f public key, PK.seed then PK.root.
static void pq_signer_slhdsa_pk(embed_u8 slot, HttpReq *request)
{
    (void)request;
    send_bin(slot, 200, "application/octet-stream", s_keys.slhdsa_pk, PQ_SIGNER_SLHDSA_PK_BYTES);
}

// POST /mldsa/sign: the ML-DSA-65 signature of the body, with an empty context and a fresh rnd.
static void pq_signer_mldsa_sign(embed_u8 slot, HttpReq *request)
{
    embed_u8 *const work = pq_signer_work_take();
    if (slot >= MAX_CONNS || work == EMBED_NULL)
    {
        pq_signer_work_give(work);
        send_text(slot, 500, "text/plain", "the signer has no room for this request\n");
        return;
    }
    const MlDsaMessage message = {.octets = request->body, .len = request->body_len, .form = IDEMIP_ML_DSA_PURE};
    const embed_bool signed_ok = ml_dsa.sign(work, PQ_SIGNER_MLDSA_SET, protocore_rng_octets, s_keys.mldsa_sk,
                                             PQ_SIGNER_MLDSA_SK_BYTES, &message, s_replies[slot].sig);
    pq_signer_work_give(work);
    if (!signed_ok)
    {
        send_text(slot, 500, "text/plain", "ML-DSA-65 did not sign\n");
        return;
    }
    pq_signer_reply_send(slot, PQ_SIGNER_MLDSA_SIG_BYTES);
}

// POST /slhdsa/sign: the SLH-DSA-SHA2-128f signature of the body, with an empty context and a fresh opt_rand.
static void pq_signer_slhdsa_sign(embed_u8 slot, HttpReq *request)
{
    embed_u8 *const work = pq_signer_work_take();
    if (slot >= MAX_CONNS || work == EMBED_NULL)
    {
        pq_signer_work_give(work);
        send_text(slot, 500, "text/plain", "the signer has no room for this request\n");
        return;
    }
    const SlhDsaMessage message = {.octets = request->body, .len = request->body_len, .form = IDEMIP_SLH_DSA_PURE};
    const embed_bool signed_ok = slh_dsa.sign(work, PQ_SIGNER_SLHDSA_SET, protocore_rng_octets, s_keys.slhdsa_sk,
                                              PQ_SIGNER_SLHDSA_SK_BYTES, &message, s_replies[slot].sig);
    pq_signer_work_give(work);
    if (!signed_ok)
    {
        send_text(slot, 500, "text/plain", "SLH-DSA-SHA2-128f did not sign\n");
        return;
    }
    pq_signer_reply_send(slot, PQ_SIGNER_SLHDSA_SIG_BYTES);
}

// Sends the answer of a verification: 200 when the signature verifies, and 403 when it does not.
static void pq_signer_verdict(embed_u8 slot, embed_bool valid)
{
    if (valid)
    {
        send_text(slot, 200, "text/plain", "the signature verifies\n");
    }
    else
    {
        send_text(slot, 403, "text/plain", "the signature does not verify\n");
    }
}

// POST /mldsa/verify: the body is an ML-DSA-65 public key, a signature, then the message.
static void pq_signer_mldsa_verify(embed_u8 slot, HttpReq *request)
{
    const embed_word head = PQ_SIGNER_MLDSA_PK_BYTES + PQ_SIGNER_MLDSA_SIG_BYTES;
    if (request->body_len < head)
    {
        send_text(slot, 400, "text/plain",
                  "the body is a public key of 1952 octets, a signature of 3309, then the "
                  "message\n");
        return;
    }
    embed_u8 *const work = pq_signer_work_take();
    if (work == EMBED_NULL)
    {
        send_text(slot, 500, "text/plain", "the signer has no room for this request\n");
        return;
    }
    const embed_u8 *const key = request->body;
    const embed_u8 *const sig = request->body + PQ_SIGNER_MLDSA_PK_BYTES;
    const MlDsaMessage message = {
        .octets = request->body + head, .len = request->body_len - head, .form = IDEMIP_ML_DSA_PURE};
    const embed_bool valid = ml_dsa.verify(work, PQ_SIGNER_MLDSA_SET, key, PQ_SIGNER_MLDSA_PK_BYTES, &message, sig,
                                           PQ_SIGNER_MLDSA_SIG_BYTES);
    pq_signer_work_give(work);
    pq_signer_verdict(slot, valid);
}

// POST /slhdsa/verify: the body is an SLH-DSA-SHA2-128f public key, a signature, then the message.
static void pq_signer_slhdsa_verify(embed_u8 slot, HttpReq *request)
{
    const embed_word head = PQ_SIGNER_SLHDSA_PK_BYTES + PQ_SIGNER_SLHDSA_SIG_BYTES;
    if (request->body_len < head)
    {
        send_text(slot, 400, "text/plain",
                  "the body is a public key of 32 octets, a signature of 17088, then the "
                  "message\n");
        return;
    }
    embed_u8 *const work = pq_signer_work_take();
    if (work == EMBED_NULL)
    {
        send_text(slot, 500, "text/plain", "the signer has no room for this request\n");
        return;
    }
    const embed_u8 *const key = request->body;
    const embed_u8 *const sig = request->body + PQ_SIGNER_SLHDSA_PK_BYTES;
    const SlhDsaMessage message = {
        .octets = request->body + head, .len = request->body_len - head, .form = IDEMIP_SLH_DSA_PURE};
    const embed_bool valid = slh_dsa.verify(work, PQ_SIGNER_SLHDSA_SET, key, PQ_SIGNER_SLHDSA_PK_BYTES, &message, sig,
                                            PQ_SIGNER_SLHDSA_SIG_BYTES);
    pq_signer_work_give(work);
    pq_signer_verdict(slot, valid);
}

// Takes the cells of the four keys and of the reply. The program keeps the keys. A reply lives past the handler that
// fills it, until its last page goes out, and a dropped connection never asks for that page. Thus the reply lives as
// long as its connection entry: the life of the program. All five come from the persistent tier, zeroed.
static embed_bool pq_signer_cells_take(void)
{
    s_keys.mldsa_sk =
        (embed_u8 *)protocore_secure_persist_from(&pq_signer_site.pq_signer_secret_cells, PQ_SIGNER_MLDSA_SK_BYTES);
    s_keys.slhdsa_sk =
        (embed_u8 *)protocore_secure_persist_from(&pq_signer_site.pq_signer_secret_cells, PQ_SIGNER_SLHDSA_SK_BYTES);
    s_keys.mldsa_pk =
        (embed_u8 *)protocore_plain_persist_from(&pq_signer_site.pq_signer_public_cells, PQ_SIGNER_MLDSA_PK_BYTES);
    s_keys.slhdsa_pk =
        (embed_u8 *)protocore_plain_persist_from(&pq_signer_site.pq_signer_public_cells, PQ_SIGNER_SLHDSA_PK_BYTES);
    s_replies[0].sig =
        (embed_u8 *)protocore_plain_persist_from(&pq_signer_site.pq_signer_reply_cells, PQ_SIGNER_SIG_MAX);
    return s_keys.mldsa_sk != EMBED_NULL && s_keys.slhdsa_sk != EMBED_NULL && s_keys.mldsa_pk != EMBED_NULL &&
           s_keys.slhdsa_pk != EMBED_NULL && s_replies[0].sig != EMBED_NULL;
}

embed_bool pq_signer_begin(const embed_u8 *seeds)
{
    if (seeds == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_bool cells_held = pq_signer_cells_take();
    embed_u8 *const work = pq_signer_work_take();
    if (!cells_held || work == EMBED_NULL)
    {
        pq_signer_work_give(work);
        return EMBED_FALSE;
    }
    const embed_bool mldsa_made = ml_dsa.expand(work, PQ_SIGNER_MLDSA_SET, seeds, s_keys.mldsa_pk, s_keys.mldsa_sk);
    s_slhdsa_seeds = seeds + IDEMIP_ML_DSA_SEED_LEN;
    const embed_bool slhdsa_made =
        slh_dsa.generate(work, PQ_SIGNER_SLHDSA_SET, pq_signer_seed_octets, s_keys.slhdsa_pk, s_keys.slhdsa_sk);
    s_slhdsa_seeds = EMBED_NULL;
    pq_signer_work_give(work);
    if (!mldsa_made || !slhdsa_made)
    {
        return EMBED_FALSE;
    }
    on_http("/mldsa/pk", HTTP_GET, pq_signer_mldsa_pk);
    on_http("/slhdsa/pk", HTTP_GET, pq_signer_slhdsa_pk);
    on_http("/mldsa/sign", HTTP_POST, pq_signer_mldsa_sign);
    on_http("/slhdsa/sign", HTTP_POST, pq_signer_slhdsa_sign);
    on_http("/mldsa/verify", HTTP_POST, pq_signer_mldsa_verify);
    on_http("/slhdsa/verify", HTTP_POST, pq_signer_slhdsa_verify);
    return EMBED_TRUE;
}
