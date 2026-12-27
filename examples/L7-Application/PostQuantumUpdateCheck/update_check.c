// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file update_check.c
 * @brief The check of update_check.h: two fixed keys, and the two routes that use them.
 *
 * The fixed keys come from published vectors. Thus a reader can check each answer of the device by hand. The HSS key
 * is the key of RFC 8554 Appendix F, Test Case 1: two levels of LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8. The XMSS
 * key is the key of the XMSS-SHA2_10_256 set of the KAT files of the reference implementation of RFC 8391. A product
 * pins the public key of its vendor at the same place.
 *
 * The memory copies x509_verify.c: the check declares its own site, with one cellblock of minimum security. All the
 * inputs are public, and lms.h and xmss.h ask for no secure borrow. Each call takes the work of the verifier as a
 * temporary cell, and gives it back before it returns.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "update_check.h"

#include "crypto/pqc/xmss/xmss.h"          // Xmss.xmss_verify.
#include "endian/endian.h"                 // The length of the signature: magna_extremitas.rd.
#include "locus_carcerum/locus_carcerum.h" // The site of the check: LocusCarcerum.
#include "server/core/worker/worker.h"     // The owner of a take: protocore_plain_owner.
#include "src/crypto/pqc/lms.h"            // lms.verify_hss.

#if !PROTOCORE_ENABLE_XMSS
#error "PostQuantumUpdateCheck needs PROTOCORE_ENABLE_XMSS"
#endif

/** @brief The bytes of the length in front of the signature. */
#define UPDATE_CHECK_LENGTH_BYTES 4u

/** @brief The work of one call: the wider of the two borrows. */
#if IDEMIP_LMS_WORK_BYTES > PROTOCORE_XMSS_BORROW
#define UPDATE_CHECK_WORK_BYTES IDEMIP_LMS_WORK_BYTES
#else
#define UPDATE_CHECK_WORK_BYTES PROTOCORE_XMSS_BORROW
#endif

/** @brief The HSS signature of RFC 8554 Test Case 1 is 2,644 bytes, and the XMSS-SHA2_10_256 signature is 2,500. */
EMBED_STATIC_ASSERT(BODY_BUF_SIZE >= UPDATE_CHECK_LENGTH_BYTES + 2644u + 256u,
                    "a body holds the length, an HSS signature and an image: set BODY_BUF_SIZE to 4096");

PROTOCORE_POOL_STORAGE(update_check_cells, PROTOCORE_CELLBLOCK_BYTES(UPDATE_CHECK_WORK_BYTES));
LocusCarcerum(update_check_site, MMGR_MINIMUM_SECURITY(update_check_cells));

/** @brief The HSS key of RFC 8554 Appendix F, Test Case 1: u32str(L) || the LMS key of the top level. */
static const embed_u8 UPDATE_CHECK_HSS_KEY[60] = {
    0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x04, 0x61, 0xa5, 0xd5,
    0x7d, 0x37, 0xf5, 0xe4, 0x6b, 0xfb, 0x75, 0x20, 0x80, 0x6b, 0x07, 0xa1, 0xb8, 0x50, 0x65,
    0x0e, 0x3b, 0x31, 0xfe, 0x4a, 0x77, 0x3e, 0xa2, 0x9a, 0x07, 0xf0, 0x9c, 0xf2, 0xea, 0x30,
    0xe5, 0x79, 0xf0, 0xdf, 0x58, 0xef, 0x8e, 0x29, 0x8d, 0xa0, 0x43, 0x4c, 0xb2, 0xb8, 0x78,
};

/** @brief The XMSS-SHA2_10_256 key of the KAT files: u32str(OID 1) || root || SEED. */
static const embed_u8 UPDATE_CHECK_XMSS_KEY[68] = {
    0x00, 0x00, 0x00, 0x01, 0x22, 0xb1, 0xfd, 0x3b, 0x23, 0xf1, 0x1b, 0x1a, 0x02, 0xf8, 0xe5, 0x2b, 0xeb,
    0x10, 0x65, 0xec, 0xf5, 0xed, 0x23, 0x22, 0x77, 0x28, 0x18, 0x39, 0x57, 0x1e, 0x77, 0x57, 0x37, 0x51,
    0x30, 0x8a, 0xd8, 0x54, 0x8c, 0xb5, 0x64, 0xc5, 0xbe, 0xda, 0x02, 0xf1, 0xe2, 0x38, 0xeb, 0xec, 0x88,
    0x79, 0x89, 0xad, 0xac, 0x48, 0x95, 0x77, 0xa3, 0x00, 0x34, 0x33, 0x35, 0x25, 0xa2, 0x59, 0x8b, 0x1a,
};

/** @brief A verifier of lms.h or xmss.h: work, key, image, then signature, each with its length. */
typedef embed_bool (*UpdateCheckVerify)(embed_u8 *, const embed_u8 *, embed_word, const embed_u8 *, embed_word,
                                        const embed_u8 *, embed_word);

// Checks the body of @p request under @p key with @p verify, and sends the answer.
static void update_check_answer(embed_u8 slot, const HttpReq *request, const embed_u8 *key, embed_word key_len,
                                UpdateCheckVerify verify)
{
    if (request->body_len < UPDATE_CHECK_LENGTH_BYTES)
    {
        send_text(slot, 400, "text/plain", "the body is the length of the signature, the signature, then the image\n");
        return;
    }
    const embed_u64 sig_len = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = request->body, .width = MMGR_ENDIAN_32);
    if (sig_len > request->body_len - UPDATE_CHECK_LENGTH_BYTES)
    {
        send_text(slot, 400, "text/plain", "the body is shorter than the length of its signature\n");
        return;
    }
    const MinimumSecurityGuard *const cells = &update_check_site.update_check_cells;
    embed_u8 *const work = (embed_u8 *)cells->temporary_buf_alloc(UPDATE_CHECK_WORK_BYTES, protocore_plain_owner());
    if (work == EMBED_NULL)
    {
        send_text(slot, 500, "text/plain", "the check has no room for this request\n");
        return;
    }
    const embed_u8 *const sig = request->body + UPDATE_CHECK_LENGTH_BYTES;
    // Explicit cast narrows the length, which the test above holds below the body length
    const embed_word sig_bytes = (embed_word)sig_len;
    const embed_u8 *const image = sig + sig_bytes;
    const embed_word image_len = request->body_len - UPDATE_CHECK_LENGTH_BYTES - sig_bytes;
    const embed_bool valid = verify(work, key, key_len, image, image_len, sig, sig_bytes);
    cells->buf_release(work, protocore_plain_owner());
    if (valid)
    {
        send_text(slot, 200, "text/plain", "the image verifies under the fixed key\n");
    }
    else
    {
        send_text(slot, 403, "text/plain", "the image does not verify under the fixed key\n");
    }
}

// Checks an image with lms.verify_hss, in the form of UpdateCheckVerify.
static embed_bool update_check_hss_verify(embed_u8 *work, const embed_u8 *key, embed_word key_len,
                                          const embed_u8 *image, embed_word image_len, const embed_u8 *signature,
                                          embed_word signature_len)
{
    return lms.verify_hss(work, key, key_len, image, image_len, signature, signature_len);
}

// POST /update/hss: the body under the HSS key of RFC 8554 Test Case 1.
static void update_check_hss(embed_u8 slot, HttpReq *request)
{
    update_check_answer(slot, request, UPDATE_CHECK_HSS_KEY, EMBED_SIZEOF(UPDATE_CHECK_HSS_KEY),
                        update_check_hss_verify);
}

// POST /update/xmss: the body under the XMSS-SHA2_10_256 key of the KAT files.
static void update_check_xmss(embed_u8 slot, HttpReq *request)
{
    update_check_answer(slot, request, UPDATE_CHECK_XMSS_KEY, EMBED_SIZEOF(UPDATE_CHECK_XMSS_KEY), Xmss.xmss_verify);
}

void update_check_begin(void)
{
    on_http("/update/hss", HTTP_POST, update_check_hss);
    on_http("/update/xmss", HTTP_POST, update_check_xmss);
}
