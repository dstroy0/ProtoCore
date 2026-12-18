// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_HMAC_DRBG_H
#define PROTOCORE_HMAC_DRBG_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

#if PROTOCORE_ENABLE_HMAC_DRBG

EMBED_BEGIN_DECLS

/**
 * @file hmac_drbg.h
 * @brief HMAC_DRBG with SHA-512 (NIST SP 800-90A Rev. 1 sec 10.1.2): the approved generator of the tree.
 *
 * FIPS 204 and FIPS 205 take their key seeds and their signature randomness from an approved random bit generator. An
 * approved generator is a DRBG of SP 800-90A with an entropy source of SP 800-90B. The ChaCha20 keystream of rng.h is
 * not one. This module is one, at a security strength of 256 bits.
 *
 * The four algorithms of sec 10.1.2 are entries, and each takes its inputs from the caller:
 * - @ref HmacDrbgNs::instantiate: sec 10.1.2.3, from the entropy input, the nonce and the personalization string.
 * - @ref HmacDrbgNs::reseed: sec 10.1.2.4, from new entropy input and the additional input.
 * - @ref HmacDrbgNs::generate: sec 10.1.2.5. It refuses when the state needs a reseed.
 * - @ref HmacDrbgNs::uninstantiate: sec 9.4. It writes zeros over the state.
 *
 * A caller that holds an entropy source of its own uses these four. The NIST vectors test them too.
 *
 * @ref HmacDrbgNs::draw is the RBG2(P) construction of SP 800-90C sec 5 for the other callers. Its entropy source is
 * the SP 800-90B source of entropy_source.h:
 * - Before the first output, it runs the known-answer test of SP 800-90A sec 11.3, then instantiates from 384 bits of
 *   min-entropy (SP 800-90C sec 5.2.1).
 * - It reseeds from 256 bits after PROTOCORE_HMAC_DRBG_RESEED_INTERVAL requests.
 * - It also reseeds before a request when its output since the last seed is 2^17 bits or more (SP 800-90C sec 5.3
 *   item 6).
 * - When the entropy source fails, the draw gives no output.
 *
 * @ref HmacDrbgNs::self_test is the known-answer test on demand (SP 800-90A sec 11.3). A failed test puts the borrow in
 * the error state of sec 11.4.2. Then each entry refuses, and uninstantiate keeps the state. Only a new borrow, or a
 * new program, clears it.
 *
 * @c work is PROTOCORE_HMAC_DRBG_BORROW secure bytes the CALLER took. A new borrow must hold zeros. The state of the
 * generator is in those bytes. Thus the borrow is the generator, and two borrows are two generators. A caller that has
 * no reason to hold a generator of its own passes @ref protocore_hmac_drbg_span. The caller releases the borrow, and
 * the pool wipes it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief The output block of HMAC-SHA-512, and the length of K and of V. */
#define PROTOCORE_HMAC_DRBG_OUTLEN 64u
/** @brief The security strength in bits. */
#define PROTOCORE_HMAC_DRBG_STRENGTH 256u
/** @brief The least entropy input: the security strength (sec 10.1 Table 2). */
#define PROTOCORE_HMAC_DRBG_ENTROPY_MIN 32u
/** @brief The least nonce: half the security strength (sec 8.6.7). */
#define PROTOCORE_HMAC_DRBG_NONCE_MIN 16u
/** @brief The most octets of one request: 2^19 bits (sec 10.1 Table 2). */
#define PROTOCORE_HMAC_DRBG_REQUEST_MAX 65536u
/** @brief The most octets of an entropy input, a nonce, a personalization string or an additional input: 2^35 bits. */
#define PROTOCORE_HMAC_DRBG_INPUT_MAX (UINT64_C(1) << 32)

/** @brief The states of a borrow. */
#define PROTOCORE_HMAC_DRBG_EMPTY 0u  ///< no state: a new borrow, or one after uninstantiate or a self-test
#define PROTOCORE_HMAC_DRBG_SEEDED 1u ///< an instantiated state
#define PROTOCORE_HMAC_DRBG_ERROR 2u  ///< the error state of SP 800-90A sec 11.4.2

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*instantiate)(uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t);
    embed_bool (*reseed)(uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t);
    embed_bool (*generate)(uint8_t *, uint8_t *, size_t, const uint8_t *, size_t);
    void (*uninstantiate)(uint8_t *);
    embed_bool (*draw)(uint8_t *, uint8_t *, size_t);
    embed_bool (*self_test)(uint8_t *);
    uint8_t (*state)(const uint8_t *);
} HmacDrbgNs;
PROTOCORE_NS_LAYOUT(HmacDrbgNs, instantiate, reseed, generate, uninstantiate, draw, self_test, state);

/**
 * @brief The instantiate algorithm (sec 10.1.2.3): seed_material = entropy || nonce || personalization.
 * @param work             PROTOCORE_HMAC_DRBG_BORROW bytes the caller took. They hold the state after the call.
 * @param entropy          the entropy input
 * @param entropy_len      its length: PROTOCORE_HMAC_DRBG_ENTROPY_MIN or more
 * @param nonce            the nonce
 * @param nonce_len        its length: PROTOCORE_HMAC_DRBG_NONCE_MIN or more
 * @param personalization  the personalization string, or NULL
 * @param personalization_len its length, 0 with NULL
 * @return EMBED_FALSE for a borrow in the error state, a short entropy input or nonce, a long input, or a NULL pointer.
 *         The borrow does not change then.
 */
embed_bool protocore_hmac_drbg_instantiate(uint8_t *work, const uint8_t *entropy, size_t entropy_len,
                                           const uint8_t *nonce, size_t nonce_len, const uint8_t *personalization,
                                           size_t personalization_len);

/**
 * @brief The reseed algorithm (sec 10.1.2.4): seed_material = entropy || additional.
 * @param work            the borrow of an instantiated generator
 * @param entropy         the entropy input
 * @param entropy_len     its length: PROTOCORE_HMAC_DRBG_ENTROPY_MIN or more
 * @param additional      the additional input, or NULL
 * @param additional_len  its length, 0 with NULL
 * @return EMBED_FALSE for a short entropy input, a long input or a NULL pointer. It is also EMBED_FALSE for a borrow
 *         with no state or in the error state. The state does not change then.
 */
embed_bool protocore_hmac_drbg_reseed(uint8_t *work, const uint8_t *entropy, size_t entropy_len,
                                      const uint8_t *additional, size_t additional_len);

/**
 * @brief The generate algorithm (sec 10.1.2.5).
 * @param work            the borrow of an instantiated generator
 * @param out             the output
 * @param len             its length: 1 to PROTOCORE_HMAC_DRBG_REQUEST_MAX
 * @param additional      the additional input, or NULL
 * @param additional_len  its length, 0 with NULL
 * @return EMBED_FALSE for a bad length, a NULL pointer, or a state that needs a reseed. It is also EMBED_FALSE for a
 *         borrow with no state or in the error state. The state and @p out do not change then.
 */
embed_bool protocore_hmac_drbg_generate(uint8_t *work, uint8_t *out, size_t len, const uint8_t *additional,
                                        size_t additional_len);

/**
 * @brief The uninstantiate function (sec 9.4). It writes zeros over K, V and the counters, and keeps the error state.
 * @param work  the borrow of a generator
 */
void protocore_hmac_drbg_uninstantiate(uint8_t *work);

/**
 * @brief The generate function of the RBG2(P) construction (SP 800-90C sec 5), with no additional input.
 *
 * The first draw over a borrow runs @ref protocore_hmac_drbg_self_test, then instantiates from 384 bits of the
 * entropy source. A draw over a state that needs a reseed reseeds it first from 256 bits.
 * @param work  PROTOCORE_HMAC_DRBG_BORROW bytes the caller took
 * @param out   the output
 * @param len   its length: 1 to PROTOCORE_HMAC_DRBG_REQUEST_MAX
 * @return EMBED_FALSE for a bad length, a NULL pointer, or a borrow in the error state. It is also EMBED_FALSE for a
 *         failed known-answer test, or an entropy source that gives no entropy. @p out does not change then.
 */
embed_bool protocore_hmac_drbg_draw(uint8_t *work, uint8_t *out, size_t len);

/**
 * @brief The known-answer test of SP 800-90A sec 11.3, in @p work. Its output never leaves the borrow.
 *
 * The test instantiates, reseeds and generates twice from a CAVP case, and compares the output. Then it writes zeros
 * over the borrow. Thus the test removes a seeded state, and the next draw seeds again.
 * @param work  PROTOCORE_HMAC_DRBG_BORROW bytes the caller took
 * @return EMBED_TRUE when the output is the known answer. EMBED_FALSE for a NULL pointer, a borrow in the error state,
 *         or a wrong answer. A wrong answer puts the borrow in the error state.
 */
embed_bool protocore_hmac_drbg_self_test(uint8_t *work);

/** @brief PROTOCORE_HMAC_DRBG_EMPTY, _SEEDED or _ERROR. EMPTY for a NULL pointer. */
uint8_t protocore_hmac_drbg_state(const uint8_t *work);

/** @brief Module namespace. */
PROTOCORE_NS HmacDrbgNs HmacDrbg PROTOCORE_UNUSED = {.instantiate = protocore_hmac_drbg_instantiate,
                                                     .reseed = protocore_hmac_drbg_reseed,
                                                     .generate = protocore_hmac_drbg_generate,
                                                     .uninstantiate = protocore_hmac_drbg_uninstantiate,
                                                     .draw = protocore_hmac_drbg_draw,
                                                     .self_test = protocore_hmac_drbg_self_test,
                                                     .state = protocore_hmac_drbg_state};

/**
 * @brief The PROTOCORE_HMAC_DRBG_BORROW bytes of the generator of the whole program.
 *
 * This function is beside the namespace and not on it, as protocore_rng_span is. It takes the bytes once from the
 * persistent end of the secure pool, which no mark and no release walks. Thus the state lasts the life of the program.
 * @return the span.
 */
uint8_t *protocore_hmac_drbg_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HMAC_DRBG

#endif // PROTOCORE_HMAC_DRBG_H
