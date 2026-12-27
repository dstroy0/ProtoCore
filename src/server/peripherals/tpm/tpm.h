// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tpm.h
 * @brief A TPM 2.0 on SPI or I2C through the FIFO interface: ML-DSA keys and signatures (PROTOCORE_ENABLE_TPM).
 *
 * The TCG PC Client Platform TPM Profile (PTP) 1.06 sec 6.5.2 gives the FIFO interface. Sec 7.4 gives its frame on
 * SPI, and sec 8 its frame on I2C. The TPM 2.0 Library v185 gives the commands. This module sends these commands:
 * - TPM2_Startup (Part 3 Table 4).
 * - TPM2_CreatePrimary of an ML-DSA key in the storage hierarchy (Part 3 Table 191). The key does not leave the TPM.
 *   The TPM makes the same key again from the same template, because a primary key comes from the seed of its
 *   hierarchy.
 * - TPM2_ReadPublic (Part 3 Table 24). It gets the public key of a key that the TPM holds.
 * - TPM2_SignSequenceStart, TPM2_SequenceUpdate and TPM2_SignSequenceComplete (Part 3 Tables 87, 91 and 124). A
 *   message of any length goes to the TPM in parts, and the TPM gives one ML-DSA signature on all of it.
 * - TPM2_FlushContext (Part 3 Table 228).
 *
 * The module writes each command into the FIFO as it makes it, and reads each response from the FIFO as it parses
 * it. Thus the borrow holds one block of 64 bytes, and no command or response. A public key or a signature goes
 * directly into the buffer of the caller.
 *
 * Every session is a password session with an empty password: TPM_RS_PW of Part 2 Table 34. Thus the key and the
 * sequence have no authorization value.
 *
 * @c work is PROTOCORE_TPM_BORROW bytes that the caller took. ::protocore_tpm_span gives the bytes of this module.
 * Each entry returns EMBED_FALSE when the bus fails, or when the TPM does not answer in PROTOCORE_TPM_WAIT_MS. It
 * also returns EMBED_FALSE when the response does not parse. ::protocore_tpm_response_code then gives the response
 * code of the TPM.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TPM_H
#define PROTOCORE_TPM_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_TPM

EMBED_BEGIN_DECLS

/** @brief The bus of the TPM. */
#define PROTOCORE_TPM_BUS_SPI 0u
#define PROTOCORE_TPM_BUS_I2C 1u

/** @brief The I2C address of an I2C TPM out of reset (PTP sec 8.1.2). */
#define PROTOCORE_TPM_I2C_ADDR 0x2Eu

/** @brief The ML-DSA parameter sets, with the numbers of ml_dsa of idemIP: 44, 65 and 87. */
#define PROTOCORE_TPM_MLDSA_44 0u
#define PROTOCORE_TPM_MLDSA_65 1u
#define PROTOCORE_TPM_MLDSA_87 2u

/** @brief The longest context of a signature (Part 2 Table 220). */
#define PROTOCORE_TPM_CONTEXT_MAX 255u

/** @brief The response codes that a caller tests (Part 2 Table 18). */
#define PROTOCORE_TPM_RC_SUCCESS 0x000u
#define PROTOCORE_TPM_RC_INITIALIZE 0x100u

/** @brief The response code of a command that got no response header: the bus, the TPM or the parse failed. */
#define PROTOCORE_TPM_RC_NONE 0xFFFFFFFFu

/** @brief Where the TPM is. */
typedef struct
{
    embed_u8 bus;      ///< PROTOCORE_TPM_BUS_SPI or PROTOCORE_TPM_BUS_I2C
    embed_u8 spi_host; ///< the SPI controller of a TPM on SPI
    embed_u8 cs_pin;   ///< the chip select of a TPM on SPI
    embed_u8 i2c_addr; ///< the address of a TPM on I2C. Zero selects PROTOCORE_TPM_I2C_ADDR.
} TpmLink;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below fix the layout. */
typedef struct
{
    embed_bool (*begin)(embed_u8 *, const TpmLink *);
    embed_bool (*startup)(embed_u8 *);
    embed_bool (*mldsa_primary)(embed_u8 *, embed_u8, embed_u32 *, embed_u8 *, embed_word, embed_word *);
    embed_bool (*mldsa_public)(embed_u8 *, embed_u32, embed_u8, embed_u8 *, embed_word, embed_word *);
    embed_bool (*sign_begin)(embed_u8 *, embed_u32, const embed_u8 *, embed_word, embed_u32 *);
    embed_bool (*sign_feed)(embed_u8 *, embed_u32, const embed_u8 *, embed_word);
    embed_bool (*mldsa_sign_end)(embed_u8 *, embed_u32, embed_u32, embed_u8, embed_u8 *, embed_word, embed_word *);
    embed_bool (*flush)(embed_u8 *, embed_u32);
    embed_u32 (*response_code)(const embed_u8 *);
    embed_u32 (*vendor)(const embed_u8 *);
} TpmNs;
PROTOCORE_NS_LAYOUT(TpmNs, begin, startup, mldsa_primary, mldsa_public, sign_begin, sign_feed, mldsa_sign_end, flush,
                    response_code, vendor);

/**
 * @brief Start the bus, take locality 0 and read the vendor and device ID (PTP sec 6.4.1.1).
 * @param work  PROTOCORE_TPM_BORROW bytes that the caller took. The module keeps the link in them.
 * @param link  the bus and the address of the TPM
 * @return EMBED_FALSE when no TPM answers. An ID of all zeros or all ones is no TPM.
 */
embed_bool protocore_tpm_begin(embed_u8 *work, const TpmLink *link);

/**
 * @brief TPM2_Startup(TPM_SU_CLEAR). A TPM that already started gives TPM_RC_INITIALIZE, and this entry accepts it.
 * @param work  the borrow of ::protocore_tpm_begin
 * @return EMBED_TRUE when the TPM is ready for commands.
 */
embed_bool protocore_tpm_startup(embed_u8 *work);

/**
 * @brief Make the primary ML-DSA key of @p set in the storage hierarchy, and get its public key.
 *
 * The template has fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth and sign, SHA-256 as the name
 * algorithm, no policy, and no external mu.
 * @param work    the borrow of ::protocore_tpm_begin
 * @param set     PROTOCORE_TPM_MLDSA_44, _65 or _87
 * @param key     the transient handle of the key out
 * @param pk      the public key out
 * @param cap     the size of @p pk
 * @param pk_len  the length of the public key out
 * @return EMBED_FALSE when the TPM refuses, or when the public key is not of @p set or does not fit in @p cap.
 */
embed_bool protocore_tpm_mldsa_primary(embed_u8 *work, embed_u8 set, embed_u32 *key, embed_u8 *pk, embed_word cap,
                                       embed_word *pk_len);

/**
 * @brief Get the public key of the ML-DSA key at @p key with TPM2_ReadPublic.
 * @param work    the borrow of ::protocore_tpm_begin
 * @param key     the handle of the key
 * @param set     the parameter set that the key must have
 * @param pk      the public key out
 * @param cap     the size of @p pk
 * @param pk_len  the length of the public key out
 * @return EMBED_FALSE when the TPM refuses, or when the key is not an ML-DSA key of @p set.
 */
embed_bool protocore_tpm_mldsa_public(embed_u8 *work, embed_u32 key, embed_u8 set, embed_u8 *pk, embed_word cap,
                                      embed_word *pk_len);

/**
 * @brief Start a sequence that signs with the key at @p key under the context @p ctx (TPM2_SignSequenceStart).
 * @param work     the borrow of ::protocore_tpm_begin
 * @param key      the handle of the signature key
 * @param ctx      the context string of FIPS 204 sec 5.2, or EMBED_NULL when @p ctx_len is zero
 * @param ctx_len  its length, at most PROTOCORE_TPM_CONTEXT_MAX
 * @param seq      the handle of the sequence out
 * @return EMBED_FALSE when the TPM refuses or the context is too long.
 */
embed_bool protocore_tpm_sign_begin(embed_u8 *work, embed_u32 key, const embed_u8 *ctx, embed_word ctx_len,
                                    embed_u32 *seq);

/**
 * @brief Give the next @p len bytes of the message to the sequence (TPM2_SequenceUpdate).
 *
 * The module sends a long part as several commands of PROTOCORE_TPM_BUFFER_MAX bytes or fewer.
 * @param work  the borrow of ::protocore_tpm_begin
 * @param seq   the handle of the sequence
 * @param part  the bytes, or EMBED_NULL when @p len is zero
 * @param len   their length
 * @return EMBED_FALSE when the TPM refuses a part.
 */
embed_bool protocore_tpm_sign_feed(embed_u8 *work, embed_u32 seq, const embed_u8 *part, embed_word len);

/**
 * @brief Close the sequence and get the ML-DSA signature on the whole message (TPM2_SignSequenceComplete).
 *
 * The TPM removes the sequence when it gives the signature. When it refuses, ::protocore_tpm_flush removes it.
 * @param work    the borrow of ::protocore_tpm_begin
 * @param seq      the handle of the sequence
 * @param key      the handle of the key that started the sequence
 * @param set      the parameter set of the key
 * @param sig      the signature out
 * @param cap      the size of @p sig
 * @param sig_len  the length of the signature out
 * @return EMBED_FALSE when the TPM refuses, or when the signature is not of @p set or does not fit in @p cap.
 */
embed_bool protocore_tpm_mldsa_sign_end(embed_u8 *work, embed_u32 seq, embed_u32 key, embed_u8 set, embed_u8 *sig,
                                        embed_word cap, embed_word *sig_len);

/**
 * @brief Remove the transient object or the sequence at @p handle from the TPM (TPM2_FlushContext).
 * @param work    the borrow of ::protocore_tpm_begin
 * @param handle  the handle
 * @return EMBED_FALSE when the TPM refuses.
 */
embed_bool protocore_tpm_flush(embed_u8 *work, embed_u32 handle);

/** @brief The response code of the last command, or PROTOCORE_TPM_RC_NONE when no response header came. */
embed_u32 protocore_tpm_response_code(const embed_u8 *work);

/** @brief The TPM_DID_VID register that ::protocore_tpm_begin read: the vendor in bits 15:0, the device above. */
embed_u32 protocore_tpm_vendor(const embed_u8 *work);

/**
 * @brief The PROTOCORE_TPM_BORROW bytes of this module.
 *
 * The module takes them one time from the persistent end of its own pool. Thus they last for the life of the program.
 * @return the span.
 */
embed_u8 *protocore_tpm_span(void);

/** @brief Module namespace. */
PROTOCORE_NS TpmNs Tpm PROTOCORE_UNUSED = {.begin = protocore_tpm_begin,
                                           .startup = protocore_tpm_startup,
                                           .mldsa_primary = protocore_tpm_mldsa_primary,
                                           .mldsa_public = protocore_tpm_mldsa_public,
                                           .sign_begin = protocore_tpm_sign_begin,
                                           .sign_feed = protocore_tpm_sign_feed,
                                           .mldsa_sign_end = protocore_tpm_mldsa_sign_end,
                                           .flush = protocore_tpm_flush,
                                           .response_code = protocore_tpm_response_code,
                                           .vendor = protocore_tpm_vendor};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TPM

#endif // PROTOCORE_TPM_H
