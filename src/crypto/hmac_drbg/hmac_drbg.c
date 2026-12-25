// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hmac_drbg.c
 * @brief HMAC_DRBG with SHA-512 (SP 800-90A Rev. 1 sec 10.1.2). See hmac_drbg.h.
 *
 * The borrow of the caller holds the counters, the flags, K, V, the place of one entropy request, and the region of
 * HMAC-SHA-512. Each HMAC runs through the HmacSha512 namespace in that region. The update function feeds V, the round
 * octet and each part of the provided data to one MAC. Thus the module copies no part into a joined buffer.
 *
 * The draw is the RBG2(P) construction of SP 800-90C sec 5. The entropy source of entropy_source.h seeds it with 384
 * bits and reseeds it with 256 bits. Before it seeds a state, the draw runs the known-answer test of SP 800-90A sec
 * 11.3 in the same borrow.
 */

#include "protocore_config.h" // the entry point: the enable gate below, the widths, and the platform's entropy source

#if PROTOCORE_ENABLE_HMAC_DRBG

#include "crypto/entropy_source/entropy_source.h"
#include "crypto/hmac_drbg/hmac_drbg.h"
#include "crypto/mac/hmac_sha512/hmac_sha512.h"
#include "locus_carcerum/locus_carcerum.h" // mmgr_buf_zero: the wipe the compiler cannot drop
#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The cellblock that holds the span of the program.

EMBED_BEGIN_DECLS

EMBED_STATIC_ASSERT(PROTOCORE_HMAC_DRBG_RESEED_INTERVAL >= 1u &&
                        PROTOCORE_HMAC_DRBG_RESEED_INTERVAL <= (UINT64_C(1) << 48),
                    "PROTOCORE_HMAC_DRBG_RESEED_INTERVAL must be in [1, 2^48] (SP 800-90A sec 10.1 Table 2)");

// The values of the state that are not octet strings. It sits at HMAC_DRBG_OFF_CTX in the borrow.
typedef struct
{
    uint64_t reseed_counter; ///< the requests since the last instantiate or reseed, plus one
    uint64_t octets_out;     ///< the octets of output since the last instantiate or reseed
    uint8_t instantiated;    ///< whether K and V hold a state
    uint8_t error;           ///< the error state of SP 800-90A sec 11.4.2. Only a new program clears it.
} HmacDrbgCtx;

// The borrow of the caller, split: the context, K, V, the place of one entropy request, then the region of
// HMAC-SHA-512.
#define HMAC_DRBG_OFF_CTX 0u
#define HMAC_DRBG_OFF_KEY (HMAC_DRBG_OFF_CTX + sizeof(HmacDrbgCtx))
#define HMAC_DRBG_OFF_VALUE (HMAC_DRBG_OFF_KEY + PROTOCORE_HMAC_DRBG_OUTLEN)
#define HMAC_DRBG_OFF_SEED (HMAC_DRBG_OFF_VALUE + PROTOCORE_HMAC_DRBG_OUTLEN)
#define HMAC_DRBG_OFF_HMAC (HMAC_DRBG_OFF_SEED + PROTOCORE_HMAC_DRBG_SEED_BYTES)
EMBED_STATIC_ASSERT(HMAC_DRBG_OFF_SEED == 152u, "the fixed part of the HMAC_DRBG borrow is not the 152 octets that "
                                                "feature_en_error.h states");
EMBED_STATIC_ASSERT(
    HMAC_DRBG_OFF_HMAC + PROTOCORE_HMAC_SHA512_BORROW <= PROTOCORE_HMAC_DRBG_BORROW,
    "PROTOCORE_HMAC_DRBG_BORROW is short of the state and the HMAC region - raise it in feature_en_error.h");

// The entropy of an instantiate and of a reseed at a strength of s = 256 bits (SP 800-90C sec 5.2.1 and 5.2.3).
#define HMAC_DRBG_SEED_BITS 384u
#define HMAC_DRBG_RESEED_BITS 256u
EMBED_STATIC_ASSERT(PROTOCORE_ENTROPY_SAMPLES(HMAC_DRBG_SEED_BITS) <= PROTOCORE_HMAC_DRBG_SEED_BYTES,
                    "the place of an entropy request is short of the samples of an instantiate");
EMBED_STATIC_ASSERT(PROTOCORE_ENTROPY_SAMPLES(HMAC_DRBG_RESEED_BITS) >= PROTOCORE_HMAC_DRBG_ENTROPY_MIN &&
                        PROTOCORE_ENTROPY_SAMPLES(HMAC_DRBG_SEED_BITS) >=
                            PROTOCORE_HMAC_DRBG_ENTROPY_MIN + PROTOCORE_HMAC_DRBG_NONCE_MIN,
                    "an entropy request is shorter than the entropy input and the nonce of SP 800-90A");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow.
EMBED_STATIC_ASSERT(HMAC_DRBG_OFF_CTX % _Alignof(HmacDrbgCtx) == 0u && HMAC_DRBG_OFF_HMAC % 8u == 0u,
                    "an HMAC_DRBG region is not on its boundary - pad the region ahead of it");

#define HMAC_DRBG_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const HmacDrbgCtx *)(const void *)((w) + HMAC_DRBG_OFF_CTX),                                 \
        default: (HmacDrbgCtx *)(void *)((w) + HMAC_DRBG_OFF_CTX))
#define HMAC_DRBG_KEY(w) ((w) + HMAC_DRBG_OFF_KEY)
#define HMAC_DRBG_VALUE(w) ((w) + HMAC_DRBG_OFF_VALUE)
#define HMAC_DRBG_SEED(w) ((w) + HMAC_DRBG_OFF_SEED)
#define HMAC_DRBG_HMAC(w) ((w) + HMAC_DRBG_OFF_HMAC)

// The output since the last seed that makes the draw reseed: 2^17 bits (SP 800-90C sec 5.3 item 6).
#define HMAC_DRBG_OUTPUT_BUDGET 16384u

// The round octets of the update function: 0x00, then 0x01.
static const uint8_t HMAC_DRBG_ROUND[2] = {0x00u, 0x01u};

// The known-answer test of SP 800-90A sec 11.3 is COUNT 0 of one SHA-512 section of the CAVP file
// drbgvectors_pr_false/HMAC_DRBG.rsp. In that section, the personalization string and each additional input have
// 256 bits. The test
// instantiates, reseeds, generates 256 octets, and generates again. The first 64 octets of the second output are the
// first 64 octets of ReturnedBits. Thus the test covers instantiate, reseed and generate, as sec 11.3.2 to 11.3.4
// require.
static const uint8_t HMAC_DRBG_KAT_ENTROPY[32] = {
    0xDAu, 0x74u, 0x0Cu, 0xBCu, 0x36u, 0x05u, 0x7Au, 0x8Eu, 0x28u, 0x2Au, 0xE7u, 0x17u, 0xFEu, 0x7Du, 0xFBu, 0xB2u,
    0x45u, 0xE9u, 0xE5u, 0xD4u, 0x99u, 0x08u, 0xA0u, 0x11u, 0x9Cu, 0x5Du, 0xBCu, 0xF0u, 0xA1u, 0xF2u, 0xD5u, 0xABu};
static const uint8_t HMAC_DRBG_KAT_NONCE[16] = {0x46u, 0x56u, 0x1Fu, 0xF6u, 0x12u, 0x21u, 0x7Bu, 0xA3u,
                                                0xFFu, 0x91u, 0xBAu, 0xA0u, 0x6Du, 0x4Bu, 0x54u, 0x40u};
static const uint8_t HMAC_DRBG_KAT_PERSONALIZATION[32] = {
    0xFCu, 0x22u, 0x72u, 0x93u, 0x52u, 0x3Eu, 0xCBu, 0x5Bu, 0x1Eu, 0x28u, 0xC8u, 0x78u, 0x63u, 0x62u, 0x66u, 0x27u,
    0xD9u, 0x58u, 0xACu, 0xC5u, 0x58u, 0xA6u, 0x72u, 0xB1u, 0x48u, 0xCEu, 0x19u, 0xE2u, 0xABu, 0xD2u, 0xDDu, 0xE4u};
static const uint8_t HMAC_DRBG_KAT_RESEED_ENTROPY[32] = {
    0x1Du, 0x61u, 0xD4u, 0xD8u, 0xA4u, 0x1Cu, 0x32u, 0x54u, 0xB9u, 0x21u, 0x04u, 0xFDu, 0x55u, 0x5Au, 0xDAu, 0xE0u,
    0x56u, 0x9Du, 0x18u, 0x35u, 0xBBu, 0x52u, 0x65u, 0x7Eu, 0xC7u, 0xFBu, 0xBAu, 0x0Fu, 0xE0u, 0x35u, 0x79u, 0xC5u};
static const uint8_t HMAC_DRBG_KAT_RESEED_ADDITIONAL[32] = {
    0xB9u, 0xEDu, 0x8Eu, 0x35u, 0xADu, 0x01u, 0x8Au, 0x37u, 0x5Bu, 0x61u, 0x18u, 0x9Cu, 0x8Du, 0x36u, 0x5Bu, 0x00u,
    0x50u, 0x7Cu, 0xB1u, 0xB4u, 0x51u, 0x0Du, 0x21u, 0xCAu, 0xC2u, 0x12u, 0x35u, 0x6Bu, 0x5Bu, 0xBAu, 0xA8u, 0xB2u};
static const uint8_t HMAC_DRBG_KAT_FIRST_ADDITIONAL[32] = {
    0xB7u, 0x99u, 0x89u, 0x98u, 0xEAu, 0xF9u, 0xE5u, 0xD3u, 0x4Eu, 0x64u, 0xFFu, 0x7Fu, 0x03u, 0xDEu, 0x76u, 0x5Bu,
    0x31u, 0xF4u, 0x07u, 0x89u, 0x9Du, 0x20u, 0x53u, 0x55u, 0x73u, 0xE6u, 0x70u, 0xC1u, 0xB4u, 0x02u, 0xC2u, 0x6Au};
static const uint8_t HMAC_DRBG_KAT_SECOND_ADDITIONAL[32] = {
    0x20u, 0x89u, 0xD4u, 0x9Du, 0x63u, 0xE0u, 0xC4u, 0xDFu, 0x58u, 0x87u, 0x9Du, 0x0Cu, 0xB1u, 0xBAu, 0x99u, 0x8Eu,
    0x5Bu, 0x3Du, 0x1Au, 0x77u, 0x86u, 0xB7u, 0x85u, 0xE7u, 0xCFu, 0x13u, 0xCAu, 0x5Eu, 0xA5u, 0xE3u, 0x3Cu, 0xFDu};
static const uint8_t HMAC_DRBG_KAT_RETURNED[64] = {
    0x5Bu, 0x70u, 0xF3u, 0xE4u, 0xDAu, 0x95u, 0x26u, 0x42u, 0x33u, 0xEFu, 0xBAu, 0xB1u, 0x55u, 0xB8u, 0x28u, 0xD4u,
    0xE2u, 0x31u, 0xB6u, 0x7Cu, 0xC9u, 0x27u, 0x57u, 0xFEu, 0xCAu, 0x40u, 0x7Cu, 0xC9u, 0x61u, 0x5Au, 0x66u, 0x08u,
    0x71u, 0xCBu, 0x07u, 0xADu, 0x1Au, 0x2Eu, 0x9Au, 0x99u, 0x41u, 0x2Fu, 0xEDu, 0xA8u, 0xEEu, 0x34u, 0xDCu, 0x9Cu,
    0x57u, 0xFAu, 0x08u, 0xD3u, 0xF8u, 0x22u, 0x5Bu, 0x30u, 0xD2u, 0x98u, 0x87u, 0xD2u, 0x09u, 0x07u, 0xD1u, 0x23u};
// The first output of the test: the whole 256 octets of the CAVP request, so that the second output follows it.
#define HMAC_DRBG_KAT_FIRST_LEN 256u
EMBED_STATIC_ASSERT(HMAC_DRBG_KAT_FIRST_LEN <= PROTOCORE_HMAC_DRBG_SEED_BYTES,
                    "the place of an entropy request is short of the first output of the known-answer test");

// The provided data of one update: at most three inputs, in order. An input of length 0 adds nothing.
typedef struct
{
    const uint8_t *first;
    size_t first_len;
    const uint8_t *second;
    size_t second_len;
    const uint8_t *third;
    size_t third_len;
} HmacDrbgProvided;

// EMBED_TRUE when an input is NULL with length 0, or has a pointer and a length in range.
static embed_bool hmac_drbg_input_valid(const uint8_t *input, size_t len)
{
    if (!input && len > 0u)
    {
        return EMBED_FALSE;
    }
    // The cast widens a size_t of 32 or 64 bits to 64 bits, and keeps each value.
    if ((uint64_t)len > PROTOCORE_HMAC_DRBG_INPUT_MAX)
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// One part of the provided data into the running MAC.
static void hmac_drbg_feed(uint8_t *hmac, const uint8_t *input, size_t len)
{
    if (len > 0u)
    {
        HmacSha512.update(hmac, input, len);
    }
}

// The update function (sec 10.1.2.2). K = HMAC(K, V || round || provided), and V = HMAC(K, V). The second round runs
// only when the provided data is not empty.
static void hmac_drbg_update(uint8_t *work, const HmacDrbgProvided *provided)
{
    uint8_t *const key = HMAC_DRBG_KEY(work);
    uint8_t *const value = HMAC_DRBG_VALUE(work);
    uint8_t *const hmac = HMAC_DRBG_HMAC(work);
    const size_t provided_len = provided->first_len + provided->second_len + provided->third_len;
    for (size_t round = 0u; round < 2u; round++)
    {
        HmacSha512.init(hmac, key, PROTOCORE_HMAC_DRBG_OUTLEN);
        HmacSha512.update(hmac, value, PROTOCORE_HMAC_DRBG_OUTLEN);
        HmacSha512.update(hmac, &HMAC_DRBG_ROUND[round], 1u);
        hmac_drbg_feed(hmac, provided->first, provided->first_len);
        hmac_drbg_feed(hmac, provided->second, provided->second_len);
        hmac_drbg_feed(hmac, provided->third, provided->third_len);
        HmacSha512.final(hmac, key);
        HmacSha512.mac(hmac, key, PROTOCORE_HMAC_DRBG_OUTLEN, value, PROTOCORE_HMAC_DRBG_OUTLEN, value);
        if (provided_len == 0u)
        {
            return;
        }
    }
}

// --- the generator of the program, beside the namespace and not on it ---

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(hmac_drbg_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HMAC_DRBG_BORROW));
LocusCarcerum(hmac_drbg_span_site, MMGR_MAXIMUM_SECURITY(hmac_drbg_span_cells));

// The one owned instance, private to this TU: the pointer to the bytes this module took for itself.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_HMAC_DRBG_BORROW persistent bytes
} HmacDrbgOwnCtx;
static HmacDrbgOwnCtx s_hmac_drbg;

uint8_t *protocore_hmac_drbg_span(void)
{
    if (s_hmac_drbg.span == NULL)
    {
        s_hmac_drbg.span = (uint8_t *)protocore_secure_persist_from(&hmac_drbg_span_site.hmac_drbg_span_cells,
                                                                    PROTOCORE_HMAC_DRBG_BORROW);
    }
    return s_hmac_drbg.span;
}

// --- the entries ------------------------------------------------------------

embed_bool protocore_hmac_drbg_instantiate(uint8_t *work, const uint8_t *entropy, size_t entropy_len,
                                           const uint8_t *nonce, size_t nonce_len, const uint8_t *personalization,
                                           size_t personalization_len)
{
    if (!work || !entropy || !nonce || entropy_len < PROTOCORE_HMAC_DRBG_ENTROPY_MIN ||
        nonce_len < PROTOCORE_HMAC_DRBG_NONCE_MIN || !hmac_drbg_input_valid(entropy, entropy_len) ||
        !hmac_drbg_input_valid(nonce, nonce_len) || !hmac_drbg_input_valid(personalization, personalization_len))
    {
        return EMBED_FALSE;
    }
    HmacDrbgCtx *const ctx = HMAC_DRBG_CTX(work);
    if (ctx->error)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = HMAC_DRBG_KEY(work), .val = 0x00, .bytes = PROTOCORE_HMAC_DRBG_OUTLEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = HMAC_DRBG_VALUE(work), .val = 0x01, .bytes = PROTOCORE_HMAC_DRBG_OUTLEN);
    const HmacDrbgProvided provided = {.first = entropy,
                                       .first_len = entropy_len,
                                       .second = nonce,
                                       .second_len = nonce_len,
                                       .third = personalization,
                                       .third_len = personalization_len};
    hmac_drbg_update(work, &provided);
    ctx->reseed_counter = 1u;
    ctx->octets_out = 0u;
    ctx->instantiated = 1u;
    return EMBED_TRUE;
}

embed_bool protocore_hmac_drbg_reseed(uint8_t *work, const uint8_t *entropy, size_t entropy_len,
                                      const uint8_t *additional, size_t additional_len)
{
    if (!work || !entropy || entropy_len < PROTOCORE_HMAC_DRBG_ENTROPY_MIN ||
        !hmac_drbg_input_valid(entropy, entropy_len) || !hmac_drbg_input_valid(additional, additional_len))
    {
        return EMBED_FALSE;
    }
    HmacDrbgCtx *const ctx = HMAC_DRBG_CTX(work);
    if (!ctx->instantiated) // the self-test clears the state before it sets the error
    {
        return EMBED_FALSE;
    }
    const HmacDrbgProvided provided = {
        .first = entropy, .first_len = entropy_len, .second = additional, .second_len = additional_len};
    hmac_drbg_update(work, &provided);
    ctx->reseed_counter = 1u;
    ctx->octets_out = 0u;
    return EMBED_TRUE;
}

embed_bool protocore_hmac_drbg_generate(uint8_t *work, uint8_t *out, size_t len, const uint8_t *additional,
                                        size_t additional_len)
{
    if (!work || !out || len == 0u || len > PROTOCORE_HMAC_DRBG_REQUEST_MAX ||
        !hmac_drbg_input_valid(additional, additional_len))
    {
        return EMBED_FALSE;
    }
    HmacDrbgCtx *const ctx = HMAC_DRBG_CTX(work);
    if (!ctx->instantiated || ctx->reseed_counter > PROTOCORE_HMAC_DRBG_RESEED_INTERVAL)
    {
        return EMBED_FALSE;
    }
    const HmacDrbgProvided provided = {.first = additional, .first_len = additional_len};
    if (additional_len > 0u)
    {
        hmac_drbg_update(work, &provided);
    }
    const uint8_t *const key = HMAC_DRBG_KEY(work);
    uint8_t *const value = HMAC_DRBG_VALUE(work);
    size_t done = 0u;
    while (done < len)
    {
        HmacSha512.mac(HMAC_DRBG_HMAC(work), key, PROTOCORE_HMAC_DRBG_OUTLEN, value, PROTOCORE_HMAC_DRBG_OUTLEN, value);
        size_t take = len - done;
        if (take > PROTOCORE_HMAC_DRBG_OUTLEN)
        {
            take = PROTOCORE_HMAC_DRBG_OUTLEN;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + done, .src = value, .bytes = take);
        done += take;
    }
    hmac_drbg_update(work, &provided);
    ctx->reseed_counter++;
    ctx->octets_out += len;
    return EMBED_TRUE;
}

void protocore_hmac_drbg_uninstantiate(uint8_t *work)
{
    if (work)
    {
        const uint8_t error = HMAC_DRBG_CTX(work)->error;
        mmgr_buf_zero(work, PROTOCORE_HMAC_DRBG_BORROW);
        HMAC_DRBG_CTX(work)->error = error;
    }
}

embed_bool protocore_hmac_drbg_self_test(uint8_t *work)
{
    if (!work || HMAC_DRBG_CTX(work)->error)
    {
        return EMBED_FALSE;
    }
    uint8_t *const out = HMAC_DRBG_SEED(work);
    // The inputs are constants in the range of each call. Thus the compare of the output tests the four calls.
    (void)protocore_hmac_drbg_instantiate(work, HMAC_DRBG_KAT_ENTROPY, sizeof(HMAC_DRBG_KAT_ENTROPY),
                                          HMAC_DRBG_KAT_NONCE, sizeof(HMAC_DRBG_KAT_NONCE),
                                          HMAC_DRBG_KAT_PERSONALIZATION, sizeof(HMAC_DRBG_KAT_PERSONALIZATION));
    (void)protocore_hmac_drbg_reseed(work, HMAC_DRBG_KAT_RESEED_ENTROPY, sizeof(HMAC_DRBG_KAT_RESEED_ENTROPY),
                                     HMAC_DRBG_KAT_RESEED_ADDITIONAL, sizeof(HMAC_DRBG_KAT_RESEED_ADDITIONAL));
    (void)protocore_hmac_drbg_generate(work, out, HMAC_DRBG_KAT_FIRST_LEN, HMAC_DRBG_KAT_FIRST_ADDITIONAL,
                                       sizeof(HMAC_DRBG_KAT_FIRST_ADDITIONAL));
    (void)protocore_hmac_drbg_generate(work, out, sizeof(HMAC_DRBG_KAT_RETURNED), HMAC_DRBG_KAT_SECOND_ADDITIONAL,
                                       sizeof(HMAC_DRBG_KAT_SECOND_ADDITIONAL));
    const embed_bool passed = EMBED_CALL(memor.cmp, MemoriaCfg, .src = out, .other = HMAC_DRBG_KAT_RETURNED,
                                         .bytes = sizeof(HMAC_DRBG_KAT_RETURNED)) == 0;
    mmgr_buf_zero(work, PROTOCORE_HMAC_DRBG_BORROW);
    if (!passed)
    {
        HMAC_DRBG_CTX(work)->error = 1u;
    }
    return passed;
}

embed_bool protocore_hmac_drbg_draw(uint8_t *work, uint8_t *out, size_t len)
{
    if (!work || !out || len == 0u || len > PROTOCORE_HMAC_DRBG_REQUEST_MAX)
    {
        return EMBED_FALSE;
    }
    const HmacDrbgCtx *const ctx = HMAC_DRBG_CTX(work);
    if (ctx->error)
    {
        return EMBED_FALSE;
    }
    uint8_t *const seed = HMAC_DRBG_SEED(work);
    if (!ctx->instantiated)
    {
        // The seed material is the whole bitstring. Its last octets are the nonce (SP 800-90A sec 8.6.7).
        const size_t count = PROTOCORE_ENTROPY_SAMPLES(HMAC_DRBG_SEED_BITS);
        const size_t entropy_len = count - PROTOCORE_HMAC_DRBG_NONCE_MIN;
        if (!protocore_hmac_drbg_self_test(work))
        {
            return EMBED_FALSE;
        }
        if (!EntropySource.get(seed, HMAC_DRBG_SEED_BITS))
        {
            return EMBED_FALSE;
        }
        protocore_hmac_drbg_instantiate(work, seed, entropy_len, seed + entropy_len, PROTOCORE_HMAC_DRBG_NONCE_MIN,
                                        NULL, 0u);
        mmgr_buf_zero(seed, count);
    }
    else if (ctx->reseed_counter > PROTOCORE_HMAC_DRBG_RESEED_INTERVAL || ctx->octets_out >= HMAC_DRBG_OUTPUT_BUDGET)
    {
        const size_t count = PROTOCORE_ENTROPY_SAMPLES(HMAC_DRBG_RESEED_BITS);
        if (!EntropySource.get(seed, HMAC_DRBG_RESEED_BITS))
        {
            return EMBED_FALSE;
        }
        protocore_hmac_drbg_reseed(work, seed, count, NULL, 0u);
        mmgr_buf_zero(seed, count);
    }
    return protocore_hmac_drbg_generate(work, out, len, NULL, 0u);
}

uint8_t protocore_hmac_drbg_state(const uint8_t *work)
{
    if (!work)
    {
        return PROTOCORE_HMAC_DRBG_EMPTY;
    }
    const HmacDrbgCtx *const ctx = HMAC_DRBG_CTX(work);
    if (ctx->error)
    {
        return PROTOCORE_HMAC_DRBG_ERROR;
    }
    if (ctx->instantiated)
    {
        return PROTOCORE_HMAC_DRBG_SEEDED;
    }
    return PROTOCORE_HMAC_DRBG_EMPTY;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HMAC_DRBG
