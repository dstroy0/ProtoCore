// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tpm_signer.h
 * @brief A signature service over HTTP with an ML-DSA-65 key that a TPM 2.0 holds.
 *
 * The sketch TpmSigner.ino and the host program examples/host/TpmSigner both compile tpm_signer.c. Thus the check of
 * the host program runs the code that the board runs. On the board the TPM is a part on SPI or I2C. On the host it is
 * the TPM model of test/core_setup/hal/host/devices/tpm_device.h, on the same bus calls.
 *
 * The private key never leaves the TPM. TPM2_CreatePrimary makes it in the storage hierarchy from the template, and
 * so the same TPM gives the same key at each start. The signer streams each message to the TPM in parts with
 * TPM2_SignSequenceStart, TPM2_SequenceUpdate and TPM2_SignSequenceComplete (TPM 2.0 Library Part 3 v185).
 *
 * The routes:
 * - GET /tpm/pk sends the public key, as the raw octets of FIPS 204 sec 7.2.
 * - POST /tpm/sign signs the body, and sends the signature. The form is pure, and the context is empty (FIPS 204
 *   Algorithm 2). A refusal of the TPM gets 502.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef TPM_SIGNER_H
#define TPM_SIGNER_H

#include "protocore.h"
#include "server/peripherals/tpm/tpm.h"

EMBED_BEGIN_DECLS

/**
 * @brief Starts the TPM on @p link, makes the ML-DSA-65 key, reads its public key, and adds the two routes.
 *
 * @param link  the bus of the TPM
 * @return EMBED_FALSE when no TPM answers on @p link, or when the TPM refuses a command. Also EMBED_FALSE when the
 *         cellblocks of the signer do not hold the key and the reply.
 */
embed_bool tpm_signer_begin(const TpmLink *link);

/** @brief The TPM_DID_VID of the TPM that tpm_signer_begin found. */
embed_u32 tpm_signer_vendor(void);

EMBED_END_DECLS

#endif // TPM_SIGNER_H
