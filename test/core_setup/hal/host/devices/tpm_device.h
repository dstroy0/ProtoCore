// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host device model: a TPM 2.0 with ML-DSA keys, on the FIFO interface of the PTP, on SPI or on I2C.
//
// The model takes three sources. The first is the TCG PC Client Platform TPM Profile (PTP) 1.06 rev 32:
//
// - Table 26: the FIFO registers of locality 0 at xxD4_0000h on SPI.
// - Table 27: TPM_ACCESS, with tpmRegValidSts, activeLocality and requestUse.
// - Table 28: TPM_STS, with burstCount, stsValid, commandReady, tpmGo, dataAvail, Expect and responseRetry.
// - Table 31: the state transitions of the FIFO.
// - Sec 7.4.5: the SPI wait state. Bit 0 of the fourth byte back is 0 while the TPM holds the transfer.
// - Sec 7.4.6: the SPI header, with the direction, the length less one, and the 24-bit address.
// - Table 57: the I2C registers. Sec 8.1.10: the GUARD_TIME of 250 us.
//
// The second is TPM 2.0 Library Part 2 v185: the structures, the constants and the response codes. The third is
// TPM 2.0 Library Part 3 v185. It gives TPM2_Startup, TPM2_CreatePrimary, TPM2_ReadPublic and TPM2_FlushContext. It
// also gives TPM2_SignSequenceStart, TPM2_SequenceUpdate and TPM2_SignSequenceComplete.
//
// The model executes a command at tpmGo and goes directly to Completion. Its ML-DSA key comes from SHAKE256 of its
// primary seed and the template. Thus the same template gives the same key, as a primary key of a TPM does. A
// sequence takes mu = SHAKE256(tr || 0 || |ctx| || ctx || M, 64) of FIPS 204 Algorithm 7 line 6, one part at a
// time. The signature is the deterministic variant of the mu form. Thus a suite can compare it with the pure form
// of the whole message, byte for byte.
//
// A suite reads counts of what the driver did wrong. The model counts bytes past burstCount and bytes that the state
// drops. It also counts SPI transfers with the chip select high, and SPI frames of the wrong length. It also counts
// I2C transfers closer than the guard time.
//
// test/ style: plain host C, like the rest of the host HAL.

#ifndef PROTOCORE_HOST_DEVICE_TPM_H
#define PROTOCORE_HOST_DEVICE_TPM_H

#include "protocore_config.h"
#include "protocore_net_host.h" // protocore_bus_host_attach, protocore_gpio_host_level

#include "crypto/hash/sha256/sha256.h"
#include "crypto/hash/sha3/sha3.h"
#include "crypto/pqc/mldsa/mldsa.h"
#include "endian/endian.h"
#include "memoria_operor/memoria_operor.h"

#include <stdint.h>

// Part 2: the tags, the command codes, the handles, the algorithms and the response codes.
#define PROTOCORE_TPM_DEV_ST_NO_SESSIONS 0x8001u
#define PROTOCORE_TPM_DEV_ST_SESSIONS 0x8002u
#define PROTOCORE_TPM_DEV_ST_CREATION 0x8021u
#define PROTOCORE_TPM_DEV_CC_CREATE_PRIMARY 0x00000131u
#define PROTOCORE_TPM_DEV_CC_STARTUP 0x00000144u
#define PROTOCORE_TPM_DEV_CC_SEQUENCE_UPDATE 0x0000015Cu
#define PROTOCORE_TPM_DEV_CC_FLUSH_CONTEXT 0x00000165u
#define PROTOCORE_TPM_DEV_CC_READ_PUBLIC 0x00000173u
#define PROTOCORE_TPM_DEV_CC_SIGN_SEQUENCE_COMPLETE 0x000001A4u
#define PROTOCORE_TPM_DEV_CC_SIGN_SEQUENCE_START 0x000001AAu
#define PROTOCORE_TPM_DEV_RH_OWNER 0x40000001u
#define PROTOCORE_TPM_DEV_RS_PW 0x40000009u
#define PROTOCORE_TPM_DEV_ALG_SHA256 0x000Bu
#define PROTOCORE_TPM_DEV_ALG_MLDSA 0x00A1u
#define PROTOCORE_TPM_DEV_OBJECT_SIGN 0x00040000u
#define PROTOCORE_TPM_DEV_OBJECT_DECRYPT 0x00020000u
#define PROTOCORE_TPM_DEV_OBJECT_RESTRICTED 0x00010000u

#define PROTOCORE_TPM_DEV_RC_SUCCESS 0x000u
#define PROTOCORE_TPM_DEV_RC_BAD_TAG 0x01Eu
#define PROTOCORE_TPM_DEV_RC_INITIALIZE 0x100u
#define PROTOCORE_TPM_DEV_RC_SEQUENCE 0x103u
#define PROTOCORE_TPM_DEV_RC_AUTH_MISSING 0x125u
#define PROTOCORE_TPM_DEV_RC_COMMAND_SIZE 0x142u
#define PROTOCORE_TPM_DEV_RC_COMMAND_CODE 0x143u
#define PROTOCORE_TPM_DEV_RC_AUTHSIZE 0x144u
#define PROTOCORE_TPM_DEV_RC_ATTRIBUTES 0x082u
#define PROTOCORE_TPM_DEV_RC_HASH 0x083u
#define PROTOCORE_TPM_DEV_RC_VALUE 0x084u
#define PROTOCORE_TPM_DEV_RC_HIERARCHY 0x085u
#define PROTOCORE_TPM_DEV_RC_TYPE 0x08Au
#define PROTOCORE_TPM_DEV_RC_HANDLE 0x08Bu
#define PROTOCORE_TPM_DEV_RC_AUTH_FAIL 0x08Eu
#define PROTOCORE_TPM_DEV_RC_SIZE 0x095u
#define PROTOCORE_TPM_DEV_RC_PARMS 0x0AAu
#define PROTOCORE_TPM_DEV_RC_EXT_MU 0x0ABu
#define PROTOCORE_TPM_DEV_RC_SIGN_CONTEXT_KEY 0x0ADu
#define PROTOCORE_TPM_DEV_RC_OBJECT_MEMORY 0x902u

// PTP Table 27 and Table 28.
#define PROTOCORE_TPM_DEV_ACCESS_VALID 0x80u
#define PROTOCORE_TPM_DEV_ACCESS_ACTIVE 0x20u
#define PROTOCORE_TPM_DEV_ACCESS_REQUEST_USE 0x02u
#define PROTOCORE_TPM_DEV_STS_VALID 0x80u
#define PROTOCORE_TPM_DEV_STS_COMMAND_READY 0x40u
#define PROTOCORE_TPM_DEV_STS_GO 0x20u
#define PROTOCORE_TPM_DEV_STS_DATA_AVAIL 0x10u
#define PROTOCORE_TPM_DEV_STS_EXPECT 0x08u
#define PROTOCORE_TPM_DEV_STS_RESPONSE_RETRY 0x02u
#define PROTOCORE_TPM_DEV_STS_FAMILY_2_0 0x04000000u

// The bounds of the model. A real TPM gives its own as TPM_PT_INPUT_BUFFER and TPM_PT_HR_TRANSIENT_MIN.
#define PROTOCORE_TPM_DEV_COMMAND_MAX 4096u
#define PROTOCORE_TPM_DEV_RESPONSE_MAX 4800u
#define PROTOCORE_TPM_DEV_BUFFER_MAX 1024u
#define PROTOCORE_TPM_DEV_OBJECTS 3u
#define PROTOCORE_TPM_DEV_SEQUENCES 2u
#define PROTOCORE_TPM_DEV_AUTH_MAX 64u
#define PROTOCORE_TPM_DEV_OBJECT_BASE 0x80000000u
#define PROTOCORE_TPM_DEV_SEQUENCE_BASE 0x80000100u
#define PROTOCORE_TPM_DEV_NAME_BYTES 34u

// A test value of TPM_DID_VID that names no vendor.
#define PROTOCORE_TPM_DEV_DID_VID 0x0001FFFEu

// The registers, as the driver numbers them.
#define PROTOCORE_TPM_DEV_REG_ACCESS 0u
#define PROTOCORE_TPM_DEV_REG_STS 1u
#define PROTOCORE_TPM_DEV_REG_DATA_FIFO 2u
#define PROTOCORE_TPM_DEV_REG_DID_VID 3u
#define PROTOCORE_TPM_DEV_REG_LOC_SEL 4u
#define PROTOCORE_TPM_DEV_REG_NONE 0xFFu

// The FIFO states of PTP sec 6.5.2.5.1. Execution is not a state of the model: a command ends at tpmGo.
#define PROTOCORE_TPM_DEV_IDLE 0u
#define PROTOCORE_TPM_DEV_READY 1u
#define PROTOCORE_TPM_DEV_RECEPTION 2u
#define PROTOCORE_TPM_DEV_COMPLETION 3u

// The phases of one SPI transaction.
#define PROTOCORE_TPM_DEV_SPI_HEADER 0u
#define PROTOCORE_TPM_DEV_SPI_WAIT 1u
#define PROTOCORE_TPM_DEV_SPI_DATA 2u

typedef struct
{
    uint8_t used;
    uint8_t set; /**< PROTOCORE_MLDSA_44, _65 or _87 */
    uint32_t attributes;
    uint16_t policy_len;
    uint16_t auth_len;
    uint8_t policy[PROTOCORE_TPM_DEV_AUTH_MAX];
    uint8_t auth[PROTOCORE_TPM_DEV_AUTH_MAX];
    uint8_t name[PROTOCORE_TPM_DEV_NAME_BYTES];
    uint8_t pk[PROTOCORE_MLDSA87_PK_BYTES];
    uint8_t sk[PROTOCORE_MLDSA87_SK_BYTES];
} protocore_tpm_dev_object;

typedef struct
{
    uint8_t used;
    uint32_t key;
    uint16_t auth_len;
    uint8_t auth[PROTOCORE_TPM_DEV_AUTH_MAX];
    uint8_t sponge[PROTOCORE_SHA3_BORROW] __attribute__((aligned(8)));
} protocore_tpm_dev_sequence;

typedef struct
{
    // What a suite sets.
    uint16_t burst;        /**< the burstCount that the part gives. 0 is a part that never takes or gives a byte */
    uint16_t wait_states;  /**< the SPI wait states before each data phase */
    uint8_t cs_pin;        /**< the chip select of the part on SPI */
    uint32_t did_vid;      /**< TPM_DID_VID */
    uint8_t seed[32];      /**< the primary seed of the storage hierarchy */
    uint32_t refuse_code;  /**< a command code that gets refuse_rc, or 0 */
    uint32_t refuse_rc;    /**< the response code of a refusal */
    uint32_t sts_hidden;   /**< TPM_STS bits that the part never sets, as a part that hangs */
    uint8_t access_hidden; /**< TPM_ACCESS bits that the part never sets */
    uint32_t corrupt_at;   /**< the byte of each response that the FIFO gives changed */
    uint8_t corrupt_xor;   /**< the change of that byte. 0 changes nothing */
    uint32_t extra_bytes;  /**< bytes that the FIFO gives after each response, past the size in its header */

    // What a suite reads.
    uint32_t commands;     /**< the commands that the part executed */
    uint32_t last_code;    /**< the command code of the last of them */
    uint32_t past_burst;   /**< FIFO bytes that moved past burstCount */
    uint32_t dropped;      /**< FIFO bytes that the state of the part dropped */
    uint32_t cs_high;      /**< SPI transfers with the chip select high */
    uint32_t bad_frames;   /**< SPI transfers of the wrong length for their phase */
    uint32_t waits_served; /**< SPI wait states that the part gave */
    uint32_t guard_short;  /**< I2C transfers closer than 250 us to the transfer before */
    uint32_t longest_part; /**< the longest buffer of a TPM2_SequenceUpdate */

    // The FIFO.
    uint8_t state;
    uint8_t active;
    uint8_t loc_sel;
    uint8_t i2c_reg;
    uint32_t command_len;
    uint32_t response_len;
    uint32_t response_at;
    uint8_t command[PROTOCORE_TPM_DEV_COMMAND_MAX];
    uint8_t response[PROTOCORE_TPM_DEV_RESPONSE_MAX];

    // One SPI transaction.
    uint8_t spi_phase;
    uint8_t spi_read;
    uint8_t spi_reg;
    uint8_t spi_len;
    uint16_t spi_waits;
    uint32_t last_us;

    // The TPM.
    uint8_t started;
    uint8_t fault; /**< the parse of the command ran past its end */
    uint32_t at;   /**< the parse position in the command */
    protocore_tpm_dev_object objects[PROTOCORE_TPM_DEV_OBJECTS];
    protocore_tpm_dev_sequence sequences[PROTOCORE_TPM_DEV_SEQUENCES];
    uint8_t mldsa_work[PROTOCORE_MLDSA_BORROW] __attribute__((aligned(8)));
    uint8_t sha3_work[PROTOCORE_SHA3_BORROW] __attribute__((aligned(8)));
    uint8_t sha256_work[PROTOCORE_SHA256_BORROW] __attribute__((aligned(8)));
    uint8_t tr[PROTOCORE_MLDSA_MU_BYTES];
    uint8_t mu[PROTOCORE_MLDSA_MU_BYTES];
} protocore_tpm_dev;

// --- the command parse and the response -------------------------------------------------------------------------

static inline uint32_t protocore_tpm_dev_take(protocore_tpm_dev *d, uint32_t width)
{
    if (d->at + width > d->command_len)
    {
        d->fault = 1u;
        return 0u;
    }
    uint32_t value = 0u;
    if (width == 1u)
    {
        value = d->command[d->at];
    }
    else
    {
        value = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = d->command + d->at,
                                     .width = (mmgr_endian_width)width);
    }
    d->at += width;
    return value;
}

// The position of the next len bytes of the command, which the parse then passes.
static inline const uint8_t *protocore_tpm_dev_take_bytes(protocore_tpm_dev *d, uint32_t len)
{
    if (d->at + len > d->command_len)
    {
        d->fault = 1u;
        return d->command;
    }
    const uint8_t *const at = d->command + d->at;
    d->at += len;
    return at;
}

static inline void protocore_tpm_dev_put(protocore_tpm_dev *d, uint32_t value, uint32_t width)
{
    if (d->response_len + width > PROTOCORE_TPM_DEV_RESPONSE_MAX)
    {
        d->fault = 1u;
        return;
    }
    if (width == 1u)
    {
        d->response[d->response_len] = (uint8_t)value;
    }
    else
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = d->response + d->response_len, .val = value,
                   .width = (mmgr_endian_width)width);
    }
    d->response_len += width;
}

static inline void protocore_tpm_dev_put_bytes(protocore_tpm_dev *d, const uint8_t *bytes, uint32_t len)
{
    if (d->response_len + len > PROTOCORE_TPM_DEV_RESPONSE_MAX)
    {
        d->fault = 1u;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = d->response + d->response_len, .src = bytes, .bytes = len);
    d->response_len += len;
}

// The empty acknowledgement of one password session (Part 2 Table 157): an empty nonce, continueSession, an
// empty hmac.
static inline void protocore_tpm_dev_put_ack(protocore_tpm_dev *d)
{
    protocore_tpm_dev_put(d, 0u, 2u);
    protocore_tpm_dev_put(d, 0x01u, 1u);
    protocore_tpm_dev_put(d, 0u, 2u);
}

// The authorization area of a command with count handles that need a password. passwords[i] is the authValue of
// handle i. Each session must be a password session whose password equals it.
static inline uint32_t protocore_tpm_dev_auths(protocore_tpm_dev *d, uint16_t tag, uint32_t count,
                                               const uint8_t *const *passwords, const uint16_t *lens)
{
    if (tag != PROTOCORE_TPM_DEV_ST_SESSIONS)
    {
        return PROTOCORE_TPM_DEV_RC_AUTH_MISSING;
    }
    const uint32_t size = protocore_tpm_dev_take(d, 4u);
    const uint32_t end = d->at + size;
    for (uint32_t i = 0u; i < count; i++)
    {
        const uint32_t handle = protocore_tpm_dev_take(d, 4u);
        (void)protocore_tpm_dev_take_bytes(d, protocore_tpm_dev_take(d, 2u)); // the nonce
        (void)protocore_tpm_dev_take(d, 1u);                                  // the attributes
        const uint16_t len = (uint16_t)protocore_tpm_dev_take(d, 2u);
        const uint8_t *const password = protocore_tpm_dev_take_bytes(d, len);
        if (d->fault != 0u || handle != PROTOCORE_TPM_DEV_RS_PW)
        {
            return PROTOCORE_TPM_DEV_RC_AUTH_MISSING;
        }
        if (len != lens[i] ||
            (len != 0u && EMBED_CALL(memor.cmp, MemoriaCfg, .src = password, .other = passwords[i], .bytes = len) != 0))
        {
            return PROTOCORE_TPM_DEV_RC_AUTH_FAIL;
        }
    }
    if (d->fault != 0u || d->at != end)
    {
        return PROTOCORE_TPM_DEV_RC_AUTHSIZE;
    }
    return PROTOCORE_TPM_DEV_RC_SUCCESS;
}

static inline protocore_tpm_dev_object *protocore_tpm_dev_object_at(protocore_tpm_dev *d, uint32_t handle)
{
    const uint32_t slot = handle - PROTOCORE_TPM_DEV_OBJECT_BASE;
    if (handle < PROTOCORE_TPM_DEV_OBJECT_BASE || slot >= PROTOCORE_TPM_DEV_OBJECTS || !d->objects[slot].used)
    {
        return (protocore_tpm_dev_object *)0;
    }
    return &d->objects[slot];
}

static inline protocore_tpm_dev_sequence *protocore_tpm_dev_sequence_at(protocore_tpm_dev *d, uint32_t handle)
{
    const uint32_t slot = handle - PROTOCORE_TPM_DEV_SEQUENCE_BASE;
    if (handle < PROTOCORE_TPM_DEV_SEQUENCE_BASE || slot >= PROTOCORE_TPM_DEV_SEQUENCES || !d->sequences[slot].used)
    {
        return (protocore_tpm_dev_sequence *)0;
    }
    return &d->sequences[slot];
}

// The TPM2B_PUBLIC of an object (Part 2 Table 236). The TPMT_PUBLIC in it starts at the returned position.
static inline uint32_t protocore_tpm_dev_put_public(protocore_tpm_dev *d, const protocore_tpm_dev_object *object)
{
    size_t pk_len = 0u;
    (void)MlDsa.sizes(object->set, &pk_len, (size_t *)0, (size_t *)0);
    protocore_tpm_dev_put(d, 2u + 2u + 4u + 2u + object->policy_len + 2u + 1u + 2u + (uint32_t)pk_len, 2u);
    const uint32_t start = d->response_len;
    protocore_tpm_dev_put(d, PROTOCORE_TPM_DEV_ALG_MLDSA, 2u);
    protocore_tpm_dev_put(d, PROTOCORE_TPM_DEV_ALG_SHA256, 2u);
    protocore_tpm_dev_put(d, object->attributes, 4u);
    protocore_tpm_dev_put(d, object->policy_len, 2u);
    protocore_tpm_dev_put_bytes(d, object->policy, object->policy_len);
    protocore_tpm_dev_put(d, (uint32_t)object->set + 1u, 2u);
    protocore_tpm_dev_put(d, 0u, 1u);
    protocore_tpm_dev_put(d, (uint32_t)pk_len, 2u);
    protocore_tpm_dev_put_bytes(d, object->pk, (uint32_t)pk_len);
    return start;
}

// A name: nameAlg, then SHA-256 of the bytes (Part 1: the Name of an object).
static inline void protocore_tpm_dev_name(protocore_tpm_dev *d, const uint8_t *bytes, uint32_t len, uint8_t *name)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = name, .val = PROTOCORE_TPM_DEV_ALG_SHA256,
               .width = MMGR_ENDIAN_16);
    (void)protocore_sha256_hash(d->sha256_work, bytes, len, name + 2u);
}

// --- the commands -----------------------------------------------------------------------------------------------

static inline uint32_t protocore_tpm_dev_startup(protocore_tpm_dev *d)
{
    const uint32_t type = protocore_tpm_dev_take(d, 2u);
    if (type > 1u)
    {
        return PROTOCORE_TPM_DEV_RC_VALUE;
    }
    if (d->started)
    {
        return PROTOCORE_TPM_DEV_RC_INITIALIZE;
    }
    d->started = 1u;
    return PROTOCORE_TPM_DEV_RC_SUCCESS;
}

static inline uint32_t protocore_tpm_dev_create_primary(protocore_tpm_dev *d, uint16_t tag)
{
    const uint32_t hierarchy = protocore_tpm_dev_take(d, 4u);
    const uint8_t *const none[1] = {(const uint8_t *)0};
    const uint16_t none_len[1] = {0u};
    const uint32_t auth = protocore_tpm_dev_auths(d, tag, 1u, none, none_len);
    if (auth != PROTOCORE_TPM_DEV_RC_SUCCESS)
    {
        return auth;
    }
    if (hierarchy != PROTOCORE_TPM_DEV_RH_OWNER)
    {
        return PROTOCORE_TPM_DEV_RC_HIERARCHY;
    }
    uint32_t slot = 0u;
    while (slot < PROTOCORE_TPM_DEV_OBJECTS && d->objects[slot].used)
    {
        slot++;
    }
    if (slot == PROTOCORE_TPM_DEV_OBJECTS)
    {
        return PROTOCORE_TPM_DEV_RC_OBJECT_MEMORY;
    }
    protocore_tpm_dev_object *const object = &d->objects[slot];

    // inSensitive: userAuth, and data that a key from the TPM does not have.
    const uint32_t sensitive_size = protocore_tpm_dev_take(d, 2u);
    const uint32_t sensitive_start = d->at;
    object->auth_len = (uint16_t)protocore_tpm_dev_take(d, 2u);
    if (object->auth_len > PROTOCORE_TPM_DEV_AUTH_MAX)
    {
        return PROTOCORE_TPM_DEV_RC_SIZE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = object->auth, .src = protocore_tpm_dev_take_bytes(d, object->auth_len),
               .bytes = object->auth_len);
    const uint32_t data_len = protocore_tpm_dev_take(d, 2u);
    if (d->fault != 0u || data_len != 0u || d->at - sensitive_start != sensitive_size)
    {
        return PROTOCORE_TPM_DEV_RC_SIZE;
    }

    // inPublic: the template.
    const uint32_t public_size = protocore_tpm_dev_take(d, 2u);
    const uint32_t public_start = d->at;
    const uint32_t type = protocore_tpm_dev_take(d, 2u);
    const uint32_t name_alg = protocore_tpm_dev_take(d, 2u);
    object->attributes = protocore_tpm_dev_take(d, 4u);
    object->policy_len = (uint16_t)protocore_tpm_dev_take(d, 2u);
    if (object->policy_len > PROTOCORE_TPM_DEV_AUTH_MAX)
    {
        return PROTOCORE_TPM_DEV_RC_SIZE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = object->policy, .src = protocore_tpm_dev_take_bytes(d, object->policy_len),
               .bytes = object->policy_len);
    const uint32_t parameter_set = protocore_tpm_dev_take(d, 2u);
    const uint32_t external_mu = protocore_tpm_dev_take(d, 1u);
    (void)protocore_tpm_dev_take_bytes(d, protocore_tpm_dev_take(d, 2u)); // unique
    if (d->fault != 0u || d->at - public_start != public_size)
    {
        return PROTOCORE_TPM_DEV_RC_SIZE;
    }
    if (type != PROTOCORE_TPM_DEV_ALG_MLDSA)
    {
        return PROTOCORE_TPM_DEV_RC_TYPE;
    }
    if (name_alg != PROTOCORE_TPM_DEV_ALG_SHA256)
    {
        return PROTOCORE_TPM_DEV_RC_HASH;
    }
    if ((object->attributes & PROTOCORE_TPM_DEV_OBJECT_SIGN) == 0u ||
        (object->attributes & (PROTOCORE_TPM_DEV_OBJECT_DECRYPT | PROTOCORE_TPM_DEV_OBJECT_RESTRICTED)) != 0u)
    {
        return PROTOCORE_TPM_DEV_RC_ATTRIBUTES;
    }
    if (parameter_set < 1u || parameter_set > 3u)
    {
        return PROTOCORE_TPM_DEV_RC_PARMS;
    }
    if (external_mu != 0u)
    {
        return PROTOCORE_TPM_DEV_RC_EXT_MU;
    }
    (void)protocore_tpm_dev_take_bytes(d, protocore_tpm_dev_take(d, 2u)); // outsideInfo
    if (protocore_tpm_dev_take(d, 4u) != 0u)                              // creationPCR: no selection
    {
        return PROTOCORE_TPM_DEV_RC_VALUE;
    }

    // The seed of the key: SHAKE256 of the primary seed and the template.
    uint8_t xi[PROTOCORE_MLDSA_SEED_BYTES];
    Sha3V.stream_args.rate = KECCAK_RATE_SHAKE256;
    Sha3V.stream_args.domain = PROTOCORE_KECCAK_DOMAIN_SHAKE;
    Sha3.stream_begin(d->sha3_work);
    Sha3V.feed_args.in = d->seed;
    Sha3V.feed_args.inlen = sizeof(d->seed);
    Sha3.stream_feed(d->sha3_work);
    Sha3V.feed_args.in = d->command + public_start;
    Sha3V.feed_args.inlen = public_size;
    Sha3.stream_feed(d->sha3_work);
    Sha3.stream_close(d->sha3_work);
    Sha3V.squeeze_args.out = xi;
    Sha3V.squeeze_args.outlen = sizeof(xi);
    Sha3.squeeze(d->sha3_work);
    object->set = (uint8_t)(parameter_set - 1u);
    if (!MlDsa.keygen_internal(d->mldsa_work, object->set, xi, object->pk, object->sk))
    {
        return PROTOCORE_TPM_DEV_RC_PARMS;
    }
    object->used = 1u;

    const uint32_t handle = PROTOCORE_TPM_DEV_OBJECT_BASE + slot;
    protocore_tpm_dev_put(d, handle, 4u);
    const uint32_t parameters = d->response_len;
    protocore_tpm_dev_put(d, 0u, 4u);
    const uint32_t area = protocore_tpm_dev_put_public(d, object);
    protocore_tpm_dev_name(d, d->response + area, d->response_len - area, object->name);
    protocore_tpm_dev_put(d, 0u, 2u); // creationData
    protocore_tpm_dev_put(d, 0u, 2u); // creationHash
    protocore_tpm_dev_put(d, PROTOCORE_TPM_DEV_ST_CREATION, 2u);
    protocore_tpm_dev_put(d, PROTOCORE_TPM_DEV_RH_OWNER, 4u);
    protocore_tpm_dev_put(d, 0u, 2u);
    protocore_tpm_dev_put(d, PROTOCORE_TPM_DEV_NAME_BYTES, 2u);
    protocore_tpm_dev_put_bytes(d, object->name, PROTOCORE_TPM_DEV_NAME_BYTES);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = d->response + parameters,
               .val = d->response_len - parameters - 4u, .width = MMGR_ENDIAN_32);
    protocore_tpm_dev_put_ack(d);
    return PROTOCORE_TPM_DEV_RC_SUCCESS;
}

static inline uint32_t protocore_tpm_dev_read_public(protocore_tpm_dev *d)
{
    const uint32_t handle = protocore_tpm_dev_take(d, 4u);
    if (protocore_tpm_dev_sequence_at(d, handle))
    {
        return PROTOCORE_TPM_DEV_RC_SEQUENCE;
    }
    const protocore_tpm_dev_object *const object = protocore_tpm_dev_object_at(d, handle);
    if (!object)
    {
        return PROTOCORE_TPM_DEV_RC_HANDLE;
    }
    (void)protocore_tpm_dev_put_public(d, object);
    protocore_tpm_dev_put(d, PROTOCORE_TPM_DEV_NAME_BYTES, 2u);
    protocore_tpm_dev_put_bytes(d, object->name, PROTOCORE_TPM_DEV_NAME_BYTES);
    // The qualified name: nameAlg, then SHA-256 of the handle of the hierarchy and the name.
    uint8_t chain[4u + PROTOCORE_TPM_DEV_NAME_BYTES];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = chain, .val = PROTOCORE_TPM_DEV_RH_OWNER,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = chain + 4u, .src = object->name, .bytes = PROTOCORE_TPM_DEV_NAME_BYTES);
    uint8_t qualified[PROTOCORE_TPM_DEV_NAME_BYTES];
    protocore_tpm_dev_name(d, chain, sizeof(chain), qualified);
    protocore_tpm_dev_put(d, PROTOCORE_TPM_DEV_NAME_BYTES, 2u);
    protocore_tpm_dev_put_bytes(d, qualified, PROTOCORE_TPM_DEV_NAME_BYTES);
    return PROTOCORE_TPM_DEV_RC_SUCCESS;
}

static inline void protocore_tpm_dev_feed(protocore_tpm_dev_sequence *sequence, const uint8_t *bytes, uint32_t len)
{
    Sha3V.feed_args.in = bytes;
    Sha3V.feed_args.inlen = len;
    Sha3.stream_feed(sequence->sponge);
}

static inline uint32_t protocore_tpm_dev_sign_start(protocore_tpm_dev *d)
{
    const protocore_tpm_dev_object *const key = protocore_tpm_dev_object_at(d, protocore_tpm_dev_take(d, 4u));
    const uint32_t auth_len = protocore_tpm_dev_take(d, 2u);
    const uint8_t *const auth = protocore_tpm_dev_take_bytes(d, auth_len);
    const uint32_t ctx_len = protocore_tpm_dev_take(d, 2u);
    const uint8_t *const ctx = protocore_tpm_dev_take_bytes(d, ctx_len);
    if (d->fault != 0u || auth_len > PROTOCORE_TPM_DEV_AUTH_MAX || ctx_len > 255u)
    {
        return PROTOCORE_TPM_DEV_RC_SIZE;
    }
    if (!key)
    {
        return PROTOCORE_TPM_DEV_RC_HANDLE;
    }
    uint32_t slot = 0u;
    while (slot < PROTOCORE_TPM_DEV_SEQUENCES && d->sequences[slot].used)
    {
        slot++;
    }
    if (slot == PROTOCORE_TPM_DEV_SEQUENCES)
    {
        return PROTOCORE_TPM_DEV_RC_OBJECT_MEMORY;
    }
    protocore_tpm_dev_sequence *const sequence = &d->sequences[slot];
    sequence->used = 1u;
    sequence->key = PROTOCORE_TPM_DEV_OBJECT_BASE + (uint32_t)(key - d->objects);
    sequence->auth_len = (uint16_t)auth_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sequence->auth, .src = auth, .bytes = auth_len);

    // tr = H(pk, 64), then M' = 0 || |ctx| || ctx in front of the message (FIPS 204 Algorithm 2 and Algorithm 7).
    size_t pk_len = 0u;
    (void)MlDsa.sizes(key->set, &pk_len, (size_t *)0, (size_t *)0);
    Sha3V.xof_args.out = d->tr;
    Sha3V.xof_args.outlen = sizeof(d->tr);
    Sha3V.xof_args.in = key->pk;
    Sha3V.xof_args.inlen = pk_len;
    Sha3.shake256(d->sha3_work);
    Sha3V.stream_args.rate = KECCAK_RATE_SHAKE256;
    Sha3V.stream_args.domain = PROTOCORE_KECCAK_DOMAIN_SHAKE;
    Sha3.stream_begin(sequence->sponge);
    protocore_tpm_dev_feed(sequence, d->tr, sizeof(d->tr));
    const uint8_t prefix[2] = {0u, (uint8_t)ctx_len};
    protocore_tpm_dev_feed(sequence, prefix, sizeof(prefix));
    protocore_tpm_dev_feed(sequence, ctx, ctx_len);

    protocore_tpm_dev_put(d, PROTOCORE_TPM_DEV_SEQUENCE_BASE + slot, 4u);
    return PROTOCORE_TPM_DEV_RC_SUCCESS;
}

// The TPM2B_MAX_BUFFER of a sequence command, into the sequence.
static inline uint32_t protocore_tpm_dev_take_part(protocore_tpm_dev *d, protocore_tpm_dev_sequence *sequence)
{
    const uint32_t len = protocore_tpm_dev_take(d, 2u);
    const uint8_t *const part = protocore_tpm_dev_take_bytes(d, len);
    if (d->fault != 0u || len > PROTOCORE_TPM_DEV_BUFFER_MAX)
    {
        return PROTOCORE_TPM_DEV_RC_SIZE;
    }
    if (len > d->longest_part)
    {
        d->longest_part = len;
    }
    protocore_tpm_dev_feed(sequence, part, len);
    return PROTOCORE_TPM_DEV_RC_SUCCESS;
}

static inline uint32_t protocore_tpm_dev_sequence_update(protocore_tpm_dev *d, uint16_t tag)
{
    protocore_tpm_dev_sequence *const sequence = protocore_tpm_dev_sequence_at(d, protocore_tpm_dev_take(d, 4u));
    if (!sequence)
    {
        return PROTOCORE_TPM_DEV_RC_HANDLE;
    }
    const uint8_t *const passwords[1] = {sequence->auth};
    const uint16_t lens[1] = {sequence->auth_len};
    uint32_t rc = protocore_tpm_dev_auths(d, tag, 1u, passwords, lens);
    if (rc == PROTOCORE_TPM_DEV_RC_SUCCESS)
    {
        rc = protocore_tpm_dev_take_part(d, sequence);
    }
    if (rc != PROTOCORE_TPM_DEV_RC_SUCCESS)
    {
        return rc;
    }
    protocore_tpm_dev_put(d, 0u, 4u);
    protocore_tpm_dev_put_ack(d);
    return PROTOCORE_TPM_DEV_RC_SUCCESS;
}

static inline uint32_t protocore_tpm_dev_sign_complete(protocore_tpm_dev *d, uint16_t tag)
{
    const uint32_t sequence_handle = protocore_tpm_dev_take(d, 4u);
    const uint32_t key_handle = protocore_tpm_dev_take(d, 4u);
    protocore_tpm_dev_sequence *const sequence = protocore_tpm_dev_sequence_at(d, sequence_handle);
    const protocore_tpm_dev_object *const key = protocore_tpm_dev_object_at(d, key_handle);
    if (!sequence || !key)
    {
        return PROTOCORE_TPM_DEV_RC_HANDLE;
    }
    const uint8_t *const passwords[2] = {sequence->auth, key->auth};
    const uint16_t lens[2] = {sequence->auth_len, key->auth_len};
    const uint32_t auth = protocore_tpm_dev_auths(d, tag, 2u, passwords, lens);
    if (auth != PROTOCORE_TPM_DEV_RC_SUCCESS)
    {
        return auth;
    }
    if (sequence->key != key_handle)
    {
        return PROTOCORE_TPM_DEV_RC_SIGN_CONTEXT_KEY;
    }
    const uint32_t part = protocore_tpm_dev_take_part(d, sequence);
    if (part != PROTOCORE_TPM_DEV_RC_SUCCESS)
    {
        return part;
    }
    Sha3.stream_close(sequence->sponge);
    Sha3V.squeeze_args.out = d->mu;
    Sha3V.squeeze_args.outlen = sizeof(d->mu);
    Sha3.squeeze(sequence->sponge);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = sequence, .val = 0, .bytes = sizeof(*sequence));

    size_t sig_len = 0u;
    (void)MlDsa.sizes(key->set, (size_t *)0, (size_t *)0, &sig_len);
    const uint32_t parameters = d->response_len;
    protocore_tpm_dev_put(d, 0u, 4u);
    protocore_tpm_dev_put(d, PROTOCORE_TPM_DEV_ALG_MLDSA, 2u);
    protocore_tpm_dev_put(d, (uint32_t)sig_len, 2u);
    if (d->fault != 0u || d->response_len + sig_len > PROTOCORE_TPM_DEV_RESPONSE_MAX)
    {
        return PROTOCORE_TPM_DEV_RC_SIZE;
    }
    const MlDsaMessage message = {.msg = d->mu, .msg_len = sizeof(d->mu), .form = PROTOCORE_MLDSA_MU};
    if (!MlDsa.sign_internal(d->mldsa_work, key->set, key->sk, &message, (const uint8_t *)0,
                             d->response + d->response_len))
    {
        return PROTOCORE_TPM_DEV_RC_PARMS;
    }
    d->response_len += (uint32_t)sig_len;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = d->response + parameters,
               .val = d->response_len - parameters - 4u, .width = MMGR_ENDIAN_32);
    protocore_tpm_dev_put_ack(d);
    protocore_tpm_dev_put_ack(d);
    return PROTOCORE_TPM_DEV_RC_SUCCESS;
}

static inline uint32_t protocore_tpm_dev_flush_context(protocore_tpm_dev *d)
{
    const uint32_t handle = protocore_tpm_dev_take(d, 4u);
    protocore_tpm_dev_object *const object = protocore_tpm_dev_object_at(d, handle);
    protocore_tpm_dev_sequence *const sequence = protocore_tpm_dev_sequence_at(d, handle);
    if (object)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = object, .val = 0, .bytes = sizeof(*object));
        return PROTOCORE_TPM_DEV_RC_SUCCESS;
    }
    if (sequence)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = sequence, .val = 0, .bytes = sizeof(*sequence));
        return PROTOCORE_TPM_DEV_RC_SUCCESS;
    }
    return PROTOCORE_TPM_DEV_RC_HANDLE;
}

// Execute the command in the FIFO and put its response there (Part 3 sec 5: the command and response structure).
static inline void protocore_tpm_dev_execute(protocore_tpm_dev *d)
{
    d->at = 0u;
    d->fault = 0u;
    d->response_len = 10u;
    d->response_at = 0u;
    const uint16_t tag = (uint16_t)protocore_tpm_dev_take(d, 2u);
    const uint32_t size = protocore_tpm_dev_take(d, 4u);
    const uint32_t code = protocore_tpm_dev_take(d, 4u);
    d->commands++;
    d->last_code = code;
    uint32_t rc = PROTOCORE_TPM_DEV_RC_SUCCESS;
    if (d->fault != 0u || size != d->command_len || size > PROTOCORE_TPM_DEV_COMMAND_MAX)
    {
        rc = PROTOCORE_TPM_DEV_RC_COMMAND_SIZE;
    }
    else if (tag != PROTOCORE_TPM_DEV_ST_NO_SESSIONS && tag != PROTOCORE_TPM_DEV_ST_SESSIONS)
    {
        rc = PROTOCORE_TPM_DEV_RC_BAD_TAG;
    }
    else if (code == d->refuse_code && d->refuse_rc != 0u)
    {
        rc = d->refuse_rc;
    }
    else if (!d->started && code != PROTOCORE_TPM_DEV_CC_STARTUP)
    {
        rc = PROTOCORE_TPM_DEV_RC_INITIALIZE;
    }
    else if (code == PROTOCORE_TPM_DEV_CC_STARTUP)
    {
        rc = protocore_tpm_dev_startup(d);
    }
    else if (code == PROTOCORE_TPM_DEV_CC_CREATE_PRIMARY)
    {
        rc = protocore_tpm_dev_create_primary(d, tag);
    }
    else if (code == PROTOCORE_TPM_DEV_CC_READ_PUBLIC)
    {
        rc = protocore_tpm_dev_read_public(d);
    }
    else if (code == PROTOCORE_TPM_DEV_CC_SIGN_SEQUENCE_START)
    {
        rc = protocore_tpm_dev_sign_start(d);
    }
    else if (code == PROTOCORE_TPM_DEV_CC_SEQUENCE_UPDATE)
    {
        rc = protocore_tpm_dev_sequence_update(d, tag);
    }
    else if (code == PROTOCORE_TPM_DEV_CC_SIGN_SEQUENCE_COMPLETE)
    {
        rc = protocore_tpm_dev_sign_complete(d, tag);
    }
    else if (code == PROTOCORE_TPM_DEV_CC_FLUSH_CONTEXT)
    {
        rc = protocore_tpm_dev_flush_context(d);
    }
    else
    {
        rc = PROTOCORE_TPM_DEV_RC_COMMAND_CODE;
    }
    // Every byte of the command must be part of it.
    if (rc == PROTOCORE_TPM_DEV_RC_SUCCESS && (d->fault != 0u || d->at != d->command_len))
    {
        rc = PROTOCORE_TPM_DEV_RC_SIZE;
    }
    uint32_t response_tag = PROTOCORE_TPM_DEV_ST_NO_SESSIONS;
    if (rc != PROTOCORE_TPM_DEV_RC_SUCCESS)
    {
        d->response_len = 10u;
    }
    else
    {
        response_tag = tag;
    }
    const uint32_t response_len = d->response_len;
    d->response_len = 0u;
    protocore_tpm_dev_put(d, response_tag, 2u);
    protocore_tpm_dev_put(d, response_len, 4u);
    protocore_tpm_dev_put(d, rc, 4u);
    d->response_len = response_len;
}

// --- the FIFO ---------------------------------------------------------------------------------------------------

// The length of the command that the header gives, or 0 before the header has its size.
static inline uint32_t protocore_tpm_dev_expected(const protocore_tpm_dev *d)
{
    if (d->command_len < 6u)
    {
        return 0u;
    }
    return (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = d->command + 2u, .width = MMGR_ENDIAN_32);
}

static inline uint8_t protocore_tpm_dev_expect(const protocore_tpm_dev *d)
{
    if (d->state != PROTOCORE_TPM_DEV_RECEPTION)
    {
        return 0u;
    }
    const uint32_t expected = protocore_tpm_dev_expected(d);
    return (uint8_t)(expected == 0u || (d->command_len < expected && d->command_len < PROTOCORE_TPM_DEV_COMMAND_MAX));
}

// burstCount: what the FIFO takes or gives now without a wait state.
static inline uint32_t protocore_tpm_dev_burst(const protocore_tpm_dev *d)
{
    uint32_t room = 0u;
    if (d->state == PROTOCORE_TPM_DEV_READY)
    {
        room = d->burst;
    }
    else if (d->state == PROTOCORE_TPM_DEV_RECEPTION && protocore_tpm_dev_expect(d))
    {
        room = d->burst;
        const uint32_t expected = protocore_tpm_dev_expected(d);
        if (expected > d->command_len && expected - d->command_len < room)
        {
            room = expected - d->command_len;
        }
    }
    else if (d->state == PROTOCORE_TPM_DEV_COMPLETION)
    {
        room = d->response_len + d->extra_bytes - d->response_at;
        if (room > d->burst)
        {
            room = d->burst;
        }
    }
    return room;
}

static inline uint32_t protocore_tpm_dev_status(const protocore_tpm_dev *d)
{
    uint32_t status = PROTOCORE_TPM_DEV_STS_VALID | PROTOCORE_TPM_DEV_STS_FAMILY_2_0;
    status |= protocore_tpm_dev_burst(d) << 8;
    if (d->state == PROTOCORE_TPM_DEV_READY)
    {
        status |= PROTOCORE_TPM_DEV_STS_COMMAND_READY;
    }
    if (d->state == PROTOCORE_TPM_DEV_COMPLETION && d->response_at < d->response_len + d->extra_bytes)
    {
        status |= PROTOCORE_TPM_DEV_STS_DATA_AVAIL;
    }
    if (protocore_tpm_dev_expect(d))
    {
        status |= PROTOCORE_TPM_DEV_STS_EXPECT;
    }
    return status & ~d->sts_hidden;
}

// A write of byte 0 of TPM_STS (PTP Table 31).
static inline void protocore_tpm_dev_status_write(protocore_tpm_dev *d, uint8_t bits)
{
    if (bits & PROTOCORE_TPM_DEV_STS_COMMAND_READY)
    {
        if (d->state == PROTOCORE_TPM_DEV_IDLE || d->state == PROTOCORE_TPM_DEV_READY)
        {
            d->state = PROTOCORE_TPM_DEV_READY; // rows 3 and 8
        }
        else
        {
            d->state = PROTOCORE_TPM_DEV_IDLE; // rows 13, 19 and 30: the command or the response ends
        }
        d->command_len = 0u;
        return;
    }
    if ((bits & PROTOCORE_TPM_DEV_STS_GO) && d->state == PROTOCORE_TPM_DEV_RECEPTION && !protocore_tpm_dev_expect(d))
    {
        protocore_tpm_dev_execute(d); // rows 18 and 22
        d->state = PROTOCORE_TPM_DEV_COMPLETION;
        return;
    }
    if ((bits & PROTOCORE_TPM_DEV_STS_RESPONSE_RETRY) && d->state == PROTOCORE_TPM_DEV_COMPLETION)
    {
        d->response_at = 0u; // row 28
    }
}

// The bytes of one FIFO write. The model counts the bytes past burstCount, and the bytes that the state does not take.
static inline void protocore_tpm_dev_fifo_write(protocore_tpm_dev *d, const uint8_t *bytes, uint32_t len)
{
    const uint32_t room = protocore_tpm_dev_burst(d);
    if (len > room)
    {
        d->past_burst += len - room;
    }
    for (uint32_t i = 0u; i < len; i++)
    {
        if (d->state == PROTOCORE_TPM_DEV_READY)
        {
            d->state = PROTOCORE_TPM_DEV_RECEPTION; // row 9
            d->command_len = 0u;
        }
        if (!protocore_tpm_dev_expect(d))
        {
            d->dropped += len - i; // rows 4, 20, 26 and 31
            return;
        }
        d->command[d->command_len] = bytes[i];
        d->command_len++;
    }
}

static inline void protocore_tpm_dev_fifo_read(protocore_tpm_dev *d, uint8_t *out, uint32_t len)
{
    const uint32_t room = protocore_tpm_dev_burst(d);
    if (len > room)
    {
        d->past_burst += len - room;
    }
    for (uint32_t i = 0u; i < len; i++)
    {
        out[i] = 0xFFu; // rows 5, 10, 16, 21 and 27
        if (d->state == PROTOCORE_TPM_DEV_COMPLETION && d->response_at < d->response_len)
        {
            out[i] = d->response[d->response_at];
            if (d->response_at == d->corrupt_at)
            {
                out[i] = (uint8_t)(out[i] ^ d->corrupt_xor);
            }
            d->response_at++;
        }
        else if (d->state == PROTOCORE_TPM_DEV_COMPLETION && d->response_at < d->response_len + d->extra_bytes)
        {
            out[i] = 0xEEu; // a byte past the size in the header
            d->response_at++;
        }
    }
}

static inline void protocore_tpm_dev_register_read(protocore_tpm_dev *d, uint8_t reg, uint8_t *out, uint32_t len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0xFF, .bytes = len);
    uint32_t value = 0u;
    uint32_t width = 0u;
    if (reg == PROTOCORE_TPM_DEV_REG_DATA_FIFO && d->active)
    {
        protocore_tpm_dev_fifo_read(d, out, len);
        return;
    }
    if (reg == PROTOCORE_TPM_DEV_REG_ACCESS)
    {
        value = PROTOCORE_TPM_DEV_ACCESS_VALID;
        if (d->active)
        {
            value |= PROTOCORE_TPM_DEV_ACCESS_ACTIVE;
        }
        value &= ~(uint32_t)d->access_hidden;
        width = 1u;
    }
    else if (reg == PROTOCORE_TPM_DEV_REG_STS && d->active)
    {
        value = protocore_tpm_dev_status(d);
        width = 4u;
    }
    else if (reg == PROTOCORE_TPM_DEV_REG_DID_VID)
    {
        value = d->did_vid;
        width = 4u;
    }
    else if (reg == PROTOCORE_TPM_DEV_REG_LOC_SEL)
    {
        value = d->loc_sel;
        width = 1u;
    }
    for (uint32_t i = 0u; i < len && i < width; i++)
    {
        out[i] = (uint8_t)(value >> (8u * i)); // the registers are little-endian (PTP sec 7.5)
    }
}

static inline void protocore_tpm_dev_register_write(protocore_tpm_dev *d, uint8_t reg, const uint8_t *in, uint32_t len)
{
    if (len == 0u)
    {
        return;
    }
    if (reg == PROTOCORE_TPM_DEV_REG_ACCESS)
    {
        if (in[0] & PROTOCORE_TPM_DEV_ACCESS_REQUEST_USE)
        {
            d->active = 1u;
        }
        else if (in[0] & PROTOCORE_TPM_DEV_ACCESS_ACTIVE)
        {
            d->active = 0u; // a write of 1 to activeLocality gives the locality up
        }
        return;
    }
    if (reg == PROTOCORE_TPM_DEV_REG_LOC_SEL)
    {
        d->loc_sel = in[0];
        return;
    }
    if (!d->active)
    {
        d->dropped += len;
        return;
    }
    if (reg == PROTOCORE_TPM_DEV_REG_STS)
    {
        protocore_tpm_dev_status_write(d, in[0]);
    }
    else if (reg == PROTOCORE_TPM_DEV_REG_DATA_FIFO)
    {
        protocore_tpm_dev_fifo_write(d, in, len);
    }
}

// --- SPI --------------------------------------------------------------------------------------------------------

// The register at one SPI address. Locality 0 only.
static inline uint8_t protocore_tpm_dev_spi_register(uint32_t address)
{
    if ((address & 0xFFF000u) != 0xD40000u)
    {
        return PROTOCORE_TPM_DEV_REG_NONE;
    }
    const uint32_t offset = address & 0xFFFu;
    if (offset == 0x000u)
    {
        return PROTOCORE_TPM_DEV_REG_ACCESS;
    }
    if (offset == 0x018u)
    {
        return PROTOCORE_TPM_DEV_REG_STS;
    }
    if (offset >= 0x024u && offset <= 0x027u)
    {
        return PROTOCORE_TPM_DEV_REG_DATA_FIFO;
    }
    if (offset == 0xF00u)
    {
        return PROTOCORE_TPM_DEV_REG_DID_VID;
    }
    return PROTOCORE_TPM_DEV_REG_NONE;
}

// One SPI transfer. A transaction is three phases: the 4-byte header, a 1-byte poll for each wait state, and the
// data. The model holds wait_states wait states before each data phase (PTP sec 7.4.5).
static inline uint32_t protocore_tpm_dev_spi_txn(void *ctx, const uint8_t *w, uint32_t wlen, uint8_t *r, uint32_t rlen)
{
    protocore_tpm_dev *d = (protocore_tpm_dev *)ctx;
    uint32_t len = wlen;
    if (rlen > len)
    {
        len = rlen;
    }
    if (r && rlen)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = r, .val = 0, .bytes = rlen);
    }
    if (protocore_gpio_host_level(d->cs_pin) != 0u)
    {
        d->cs_high++;
        return rlen;
    }
    if (d->spi_phase == PROTOCORE_TPM_DEV_SPI_HEADER)
    {
        if (len != 4u || !w)
        {
            d->bad_frames++;
            return rlen;
        }
        d->spi_read = (uint8_t)(w[0] & 0x80u);
        d->spi_len = (uint8_t)((w[0] & 0x3Fu) + 1u);
        d->spi_reg = protocore_tpm_dev_spi_register(((uint32_t)w[1] << 16) | ((uint32_t)w[2] << 8) | w[3]);
        d->spi_waits = d->wait_states;
        d->spi_phase = PROTOCORE_TPM_DEV_SPI_DATA;
        if (d->spi_waits != 0u)
        {
            d->spi_phase = PROTOCORE_TPM_DEV_SPI_WAIT;
        }
        if (r && rlen == 4u && d->spi_waits == 0u)
        {
            r[3] = 0x01u;
        }
        return rlen;
    }
    if (d->spi_phase == PROTOCORE_TPM_DEV_SPI_WAIT)
    {
        if (len != 1u)
        {
            d->bad_frames++;
            d->spi_phase = PROTOCORE_TPM_DEV_SPI_HEADER;
            return rlen;
        }
        d->spi_waits--;
        d->waits_served++;
        if (d->spi_waits == 0u)
        {
            d->spi_phase = PROTOCORE_TPM_DEV_SPI_DATA;
            if (r && rlen)
            {
                r[0] = 0x01u;
            }
        }
        return rlen;
    }
    d->spi_phase = PROTOCORE_TPM_DEV_SPI_HEADER;
    if (len != d->spi_len)
    {
        d->bad_frames++;
        return rlen;
    }
    if (d->spi_read)
    {
        if (r && rlen)
        {
            protocore_tpm_dev_register_read(d, d->spi_reg, r, rlen);
        }
    }
    else if (w && wlen)
    {
        protocore_tpm_dev_register_write(d, d->spi_reg, w, wlen);
    }
    return rlen;
}

// --- I2C --------------------------------------------------------------------------------------------------------

// The register at one I2C register address (PTP Table 57).
static inline uint8_t protocore_tpm_dev_i2c_register(uint8_t address)
{
    if (address == 0x00u)
    {
        return PROTOCORE_TPM_DEV_REG_LOC_SEL;
    }
    if (address == 0x04u)
    {
        return PROTOCORE_TPM_DEV_REG_ACCESS;
    }
    if (address == 0x18u)
    {
        return PROTOCORE_TPM_DEV_REG_STS;
    }
    if (address == 0x24u)
    {
        return PROTOCORE_TPM_DEV_REG_DATA_FIFO;
    }
    if (address == 0x48u)
    {
        return PROTOCORE_TPM_DEV_REG_DID_VID;
    }
    return PROTOCORE_TPM_DEV_REG_NONE;
}

// One I2C transfer. The first byte written names the register, and the bytes after it go to that register. A read
// comes from the register that the last write named.
static inline uint32_t protocore_tpm_dev_i2c_txn(void *ctx, const uint8_t *w, uint32_t wlen, uint8_t *r, uint32_t rlen)
{
    protocore_tpm_dev *d = (protocore_tpm_dev *)ctx;
    const uint32_t now = protocore_platform_micros();
    if (d->last_us != 0u && now - d->last_us < 250u)
    {
        d->guard_short++;
    }
    d->last_us = now;
    if (w && wlen)
    {
        d->i2c_reg = protocore_tpm_dev_i2c_register(w[0]);
        protocore_tpm_dev_register_write(d, d->i2c_reg, w + 1, wlen - 1u);
    }
    if (r && rlen)
    {
        protocore_tpm_dev_register_read(d, d->i2c_reg, r, rlen);
    }
    return rlen;
}

// --- the suite --------------------------------------------------------------------------------------------------

/** @brief Power-up state: no locality, the FIFO idle, not started, no objects. The seed and the settings stay. */
static inline void protocore_tpm_dev_power_cycle(protocore_tpm_dev *d)
{
    d->state = PROTOCORE_TPM_DEV_IDLE;
    d->active = 0u;
    d->command_len = 0u;
    d->response_len = 0u;
    d->response_at = 0u;
    d->spi_phase = PROTOCORE_TPM_DEV_SPI_HEADER;
    d->started = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = d->objects, .val = 0, .bytes = sizeof(d->objects));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = d->sequences, .val = 0, .bytes = sizeof(d->sequences));
}

/** @brief A new part: a burst of 64, no wait states, the test ID, and a primary seed of 32 bytes 0x5A. */
static inline void protocore_tpm_dev_init(protocore_tpm_dev *d)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = d, .val = 0, .bytes = sizeof(*d));
    d->burst = 64u;
    d->did_vid = PROTOCORE_TPM_DEV_DID_VID;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = d->seed, .val = 0x5A, .bytes = sizeof(d->seed));
    protocore_tpm_dev_power_cycle(d);
}

/** @brief Reset the model and put it on SPI controller @p host behind chip select @p cs_pin. 0 when the table is full.
 */
static inline int protocore_tpm_dev_place_spi(protocore_tpm_dev *d, uint8_t host, uint8_t cs_pin)
{
    protocore_tpm_dev_init(d);
    d->cs_pin = cs_pin;
    return protocore_bus_host_attach(PROTOCORE_BUS_HOST_SPI, host, d, protocore_tpm_dev_spi_txn);
}

/** @brief Reset the model and put it on the I2C bus at @p addr. 0 when the table is full. */
static inline int protocore_tpm_dev_place_i2c(protocore_tpm_dev *d, uint16_t addr)
{
    protocore_tpm_dev_init(d);
    return protocore_bus_host_attach(PROTOCORE_BUS_HOST_I2C, addr, d, protocore_tpm_dev_i2c_txn);
}

#endif // PROTOCORE_HOST_DEVICE_TPM_H
