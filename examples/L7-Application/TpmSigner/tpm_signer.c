// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tpm_signer.c
 * @brief The signature service of tpm_signer.h: one ML-DSA-65 key in a TPM, and the two routes that use it.
 *
 * The memory copies pq_signer.c of PostQuantumSigner: the signer declares its own site of cellblocks. The public
 * cellblock holds the public key. The reply cellblock holds one signature. The private key is in the TPM, and so the
 * signer has no secret cellblock.
 *
 * A signature is larger than the send storage of a connection. Thus send_chunked pages it out across later loops,
 * after the handler returns. The paged reply copies the cursor of pq_signer.c: one reply for each connection.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "tpm_signer.h"

#include "locus_carcerum/locus_carcerum.h" // The site of the signer: LocusCarcerum.
#include "memoria_operor/memoria_operor.h" // The copy of a page of a reply: memor.cpy.
#include "server/core/worker/worker.h"     // The zeroed persistent take.
#include "src/crypto/pqc/ml_dsa.h"         // The sizes of ML-DSA-65.

#if !PROTOCORE_ENABLE_TPM
#error "TpmSigner needs PROTOCORE_ENABLE_TPM"
#endif

/** @brief ML-DSA-65: NIST security category 3 (FIPS 204 Table 1). */
#define TPM_SIGNER_SET PROTOCORE_TPM_MLDSA_65
#define TPM_SIGNER_PK_BYTES IDEMIP_ML_DSA_65_PUBLIC_LEN
#define TPM_SIGNER_SIG_BYTES IDEMIP_ML_DSA_65_SIGNATURE_LEN

EMBED_STATIC_ASSERT(MAX_CONNS == 1, "TpmSigner has one reply cellblock for one connection: set MAX_CONNS to 1");

/** @brief The cellblocks of the signer. Each cell costs PROTOCORE_CELL_COST, and PROTOCORE_CELLBLOCK_BYTES adds it. */
#define TPM_SIGNER_PUBLIC_BYTES PROTOCORE_CELLBLOCK_BYTES(TPM_SIGNER_PK_BYTES)
#define TPM_SIGNER_REPLY_BYTES PROTOCORE_CELLBLOCK_BYTES(TPM_SIGNER_SIG_BYTES)

PROTOCORE_POOL_STORAGE(tpm_signer_public_cells, TPM_SIGNER_PUBLIC_BYTES);
PROTOCORE_POOL_STORAGE(tpm_signer_reply_cells, TPM_SIGNER_REPLY_BYTES);
LocusCarcerum(tpm_signer_site, MMGR_MINIMUM_SECURITY(tpm_signer_public_cells),
              MMGR_MINIMUM_SECURITY(tpm_signer_reply_cells));

/** @brief The key in the TPM: its handle and its public key. tpm_signer_begin sets both once. */
typedef struct
{
    embed_u32 handle;
    embed_u8 *pk;
} TpmSignerKey;
static TpmSignerKey s_key;

/** @brief The signature that one connection pages out, and the cursor of the pages. */
typedef struct
{
    embed_u8 *sig;  ///< TPM_SIGNER_SIG_BYTES octets, taken once
    embed_word len; ///< the octets of the signature
    embed_word at;  ///< the octets that went out
} TpmSignerReply;
static TpmSignerReply s_replies[MAX_CONNS];

// The ChunkSource of a signature: the next page of the reply that @p context points at, at most @p cap octets. The
// result is 0 after the last page.
static embed_word tpm_signer_reply_page(embed_u8 *page, embed_word cap, void *context)
{
    TpmSignerReply *const reply = (TpmSignerReply *)context;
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

// GET /tpm/pk: the 1,952 octets of the ML-DSA-65 public key.
static void tpm_signer_pk(embed_u8 slot, HttpReq *request)
{
    (void)request;
    send_bin(slot, 200, "application/octet-stream", s_key.pk, TPM_SIGNER_PK_BYTES);
}

// Streams @p len octets of @p message to the TPM, and puts the signature in @p sig. The result is the octets of the
// signature, or 0 when the TPM refuses. The call flushes a sequence that the TPM refuses.
static embed_word tpm_signer_sign(const embed_u8 *message, embed_word len, embed_u8 *sig)
{
    embed_u8 *const work = protocore_tpm_span();
    embed_u32 sequence = 0u;
    const embed_bool begun = Tpm.sign_begin(work, s_key.handle, EMBED_NULL, 0u, &sequence);
    if (!begun)
    {
        return 0u;
    }
    embed_bool fed = EMBED_TRUE;
    if (len > 0u)
    {
        fed = Tpm.sign_feed(work, sequence, message, len);
    }
    embed_word sig_len = 0u;
    embed_bool signed_ok = EMBED_FALSE;
    if (fed)
    {
        signed_ok =
            Tpm.mldsa_sign_end(work, sequence, s_key.handle, TPM_SIGNER_SET, sig, TPM_SIGNER_SIG_BYTES, &sig_len);
    }
    if (signed_ok)
    {
        return sig_len;
    }
    (void)Tpm.flush(work, sequence);
    return 0u;
}

// POST /tpm/sign: the ML-DSA-65 signature of the body, with an empty context, from the key in the TPM.
static void tpm_signer_sign_route(embed_u8 slot, HttpReq *request)
{
    if (slot >= MAX_CONNS)
    {
        send_text(slot, 500, "text/plain", "the signer has no room for this request\n");
        return;
    }
    const embed_word len = tpm_signer_sign(request->body, request->body_len, s_replies[slot].sig);
    if (len != TPM_SIGNER_SIG_BYTES)
    {
        send_text(slot, 502, "text/plain", "the TPM did not sign\n");
        return;
    }
    s_replies[slot].len = len;
    s_replies[slot].at = 0u;
    send_chunked(slot, 200, "application/octet-stream", tpm_signer_reply_page, &s_replies[slot]);
}

embed_bool tpm_signer_begin(const TpmLink *link)
{
    if (link == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    // The public key and the reply live as long as the program. Both come from the persistent tier, zeroed.
    s_key.pk = (embed_u8 *)protocore_plain_persist_from(&tpm_signer_site.tpm_signer_public_cells, TPM_SIGNER_PK_BYTES);
    s_replies[0].sig =
        (embed_u8 *)protocore_plain_persist_from(&tpm_signer_site.tpm_signer_reply_cells, TPM_SIGNER_SIG_BYTES);
    if (s_key.pk == EMBED_NULL || s_replies[0].sig == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    embed_u8 *const work = protocore_tpm_span();
    const embed_bool found = Tpm.begin(work, link);
    embed_bool started = EMBED_FALSE;
    if (found)
    {
        started = Tpm.startup(work);
    }
    embed_word pk_len = 0u;
    embed_bool made = EMBED_FALSE;
    if (started)
    {
        made = Tpm.mldsa_primary(work, TPM_SIGNER_SET, &s_key.handle, s_key.pk, TPM_SIGNER_PK_BYTES, &pk_len);
    }
    if (!made || pk_len != TPM_SIGNER_PK_BYTES)
    {
        return EMBED_FALSE;
    }
    on_http("/tpm/pk", HTTP_GET, tpm_signer_pk);
    on_http("/tpm/sign", HTTP_POST, tpm_signer_sign_route);
    return EMBED_TRUE;
}

embed_u32 tpm_signer_vendor(void)
{
    return Tpm.vendor(protocore_tpm_span());
}
