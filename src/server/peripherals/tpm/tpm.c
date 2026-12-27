// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tpm.c
 * @brief The TPM 2.0 driver on the FIFO interface of the PTP, on SPI or I2C (see tpm.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TPM

#if !PROTOCORE_HAS_BUS
#error "ProtoCore: PROTOCORE_ENABLE_TPM needs a bus master (SPI or I2C). Provide one in ports/<port>, or turn the\
 driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "endian/endian.h"
#include "memoria_operor/memoria_operor.h"
#include "server/clock/clock.h"        // protocore_delay_us: the poll interval and the I2C guard time
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/spi/spi.h"
#include "server/peripherals/tpm/tpm.h"

EMBED_BEGIN_DECLS

// --- TPM 2.0 Library Part 2 -------------------------------------------------------------------------------------

// Table 20: the tags of a command and a response.
#define TPM_ST_NO_SESSIONS 0x8001u
#define TPM_ST_SESSIONS 0x8002u

// Table 12: the command codes.
#define TPM_CC_CREATE_PRIMARY 0x00000131u
#define TPM_CC_STARTUP 0x00000144u
#define TPM_CC_SEQUENCE_UPDATE 0x0000015Cu
#define TPM_CC_FLUSH_CONTEXT 0x00000165u
#define TPM_CC_READ_PUBLIC 0x00000173u
#define TPM_CC_SIGN_SEQUENCE_COMPLETE 0x000001A4u
#define TPM_CC_SIGN_SEQUENCE_START 0x000001AAu

// Table 34: the storage hierarchy, and the handle of a password session.
#define TPM_RH_OWNER 0x40000001u
#define TPM_RS_PW 0x40000009u

// Table 22: TPM2_Startup(TPM_SU_CLEAR).
#define TPM_SU_CLEAR 0x0000u

// The algorithm registry of Part 2: SHA-256 and ML-DSA.
#define TPM_ALG_SHA256 0x000Bu
#define TPM_ALG_MLDSA 0x00A1u

// Table 37: fixedTPM (bit 1), fixedParent (bit 4), sensitiveDataOrigin (bit 5), userWithAuth (bit 6) and sign (bit 18).
#define TPM_OBJECT_SIGN_KEY 0x00040072u

// The header of a command or a response: the tag, the size and the code.
#define TPM_HEADER_BYTES 10u

// Table 156: one TPMS_AUTH_COMMAND of a password session with no password. The handle, an empty nonce, the
// attributes, and an empty password.
#define TPM_PASSWORD_BYTES 9u

// Table 235: the ML-DSA TPMT_PUBLIC of the template. The type, nameAlg, objectAttributes, an empty authPolicy,
// parameterSet, allowExternalMu and an empty unique.
#define TPM_TEMPLATE_BYTES 15u

// The sizes of each command, from the tables of Part 3. A size with a variable part names it.
#define TPM_STARTUP_BYTES (TPM_HEADER_BYTES + 2u)
#define TPM_CREATE_PRIMARY_BYTES                                                                                       \
    (TPM_HEADER_BYTES + 4u + 4u + TPM_PASSWORD_BYTES + 6u + 2u + TPM_TEMPLATE_BYTES + 2u + 4u)
#define TPM_READ_PUBLIC_BYTES (TPM_HEADER_BYTES + 4u)
#define TPM_FLUSH_CONTEXT_BYTES (TPM_HEADER_BYTES + 4u)
#define TPM_SIGN_START_BYTES(ctx_len_) (TPM_HEADER_BYTES + 4u + 2u + 2u + (uint32_t)(ctx_len_))
#define TPM_SEQUENCE_UPDATE_BYTES(len_) (TPM_HEADER_BYTES + 4u + 4u + TPM_PASSWORD_BYTES + 2u + (uint32_t)(len_))
#define TPM_SIGN_COMPLETE_BYTES (TPM_HEADER_BYTES + 8u + 4u + 2u * TPM_PASSWORD_BYTES + 2u)

// Table 208: the ML-DSA parameter sets, with the sizes of the public key and of the signature.
typedef struct
{
    uint16_t id;
    uint16_t public_key;
    uint16_t signature;
} TpmMldsaSet;
static const TpmMldsaSet s_mldsa_sets[3] = {{0x0001u, 1312u, 2420u}, {0x0002u, 1952u, 3309u}, {0x0003u, 2592u, 4627u}};

// --- PTP 1.06 ---------------------------------------------------------------------------------------------------

// The registers of locality 0 that this driver uses. Each register has one SPI address (Table 26, at the base
// xxD4_0000h of sec 6.3) and one I2C address (Table 57).
#define TPM_REG_ACCESS 0u
#define TPM_REG_STS 1u
#define TPM_REG_DATA_FIFO 2u
#define TPM_REG_DID_VID 3u
static const uint32_t s_spi_address[4] = {0xD40000u, 0xD40018u, 0xD40024u, 0xD40F00u};
static const uint8_t s_i2c_address[4] = {0x04u, 0x18u, 0x24u, 0x48u};
#define TPM_I2C_LOC_SEL 0x00u

// Table 27: the bits of TPM_ACCESS.
#define TPM_ACCESS_VALID 0x80u
#define TPM_ACCESS_ACTIVE 0x20u
#define TPM_ACCESS_REQUEST_USE 0x02u

// Table 28: the bits of TPM_STS. burstCount is bits 23:8.
#define TPM_STS_VALID 0x80u
#define TPM_STS_COMMAND_READY 0x40u
#define TPM_STS_GO 0x20u
#define TPM_STS_DATA_AVAIL 0x10u
#define TPM_STS_EXPECT 0x08u

// Sec 7.4.6: one SPI transaction moves 1 to 64 bytes. The I2C transfers of this driver use the same bound.
#define TPM_BLOCK 64u

// Sec 7.4.6: bit 7 of the first byte of the SPI header is the direction, and bits 5:0 are the length less one.
#define TPM_SPI_READ 0x80u
#define TPM_SPI_HEADER 4u

// --- the state of the module ------------------------------------------------------------------------------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for itself. A caller that
// gives its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_TPM_BORROW persistent bytes
} TpmOwnCtx;
static TpmOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(tpm_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_TPM_BORROW));
LocusCarcerum(tpm_span_site, MMGR_MINIMUM_SECURITY(tpm_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_tpm_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&tpm_span_site.tpm_span_cells, PROTOCORE_TPM_BORROW);
    }
    return s_own.span;
}

// The state in the borrow. The block holds the command bytes that the TPM did not get yet. It also holds the
// response bytes that the parse did not take yet. The frame holds the SPI header and the four bytes back with it. On
// I2C, the frame holds the register byte of a write and the data after it.
//
// The register holds the value of one register. The field holds one field of a command or of a response. A field can
// span two blocks, and the send or the refill between them reads TPM_STS. Thus the two must not share bytes.
typedef struct
{
    uint32_t rc;     ///< the response code of the last command
    uint32_t vendor; ///< TPM_DID_VID
    uint32_t left;   ///< the bytes of the response that are still in the FIFO
    uint16_t tag;    ///< the tag of the command, which a good response repeats
    uint16_t burst;  ///< burstCount of the last read of TPM_STS
    uint8_t bus;
    uint8_t spi_host;
    uint8_t cs_pin;
    uint8_t i2c_addr;
    uint8_t fault;                 ///< the bus, the TPM or the parse failed in this command
    uint8_t first;                 ///< the next byte to the FIFO is the first byte of the command
    uint8_t fill;                  ///< the bytes in the block
    uint8_t at;                    ///< the next byte of the block to take
    uint8_t frame[1u + TPM_BLOCK]; ///< at least 2 * TPM_SPI_HEADER
    uint8_t block[TPM_BLOCK];
    uint8_t register_bytes[4];
    uint8_t field[4];
} TpmCtx;

// The caller's borrow, split: the context at its offset. One pointer arrives and every region is that pointer plus a
// compile-time offset. Thus the assert below proves the span covers them before anything runs.
#define TPM_OFF_CTX 0u
EMBED_STATIC_ASSERT(TPM_OFF_CTX + sizeof(TpmCtx) <= PROTOCORE_TPM_BORROW,
                    "PROTOCORE_TPM_BORROW is short of the module context - raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(TPM_OFF_CTX % _Alignof(TpmCtx) == 0,
                    "TPM_OFF_CTX is not a multiple of alignof(TpmCtx) - TPM_CTX() would return a misaligned pointer");

// The region, at its offset in the caller's borrow.
#define TPM_CTX(work_)                                                                                                 \
    _Generic((work_),                                                                                                  \
        const uint8_t *: (const TpmCtx *)(const void *)((work_) + TPM_OFF_CTX),                                        \
        default: (TpmCtx *)(void *)((work_) + TPM_OFF_CTX))

// --- the bus ----------------------------------------------------------------------------------------------------

// One SPI transaction of sec 7.4.6. The header goes out, and the TPM holds the transfer while bit 0 of the fourth
// byte back is 0 (sec 7.4.5). Then the data moves. Exactly one of tx and rx is not NULL. The chip select stays low
// over the whole transaction.
static embed_bool tpm_spi_transaction(TpmCtx *tpm, uint32_t address, const uint8_t *tx, uint8_t *rx, uint8_t len)
{
    uint8_t *const header = tpm->frame;
    uint8_t *const answer = tpm->frame + TPM_SPI_HEADER;
    header[0] = (uint8_t)(len - 1u);
    if (rx != NULL)
    {
        header[0] = (uint8_t)(header[0] | TPM_SPI_READ);
    }
    header[1] = (uint8_t)(address >> 16);
    header[2] = (uint8_t)(address >> 8);
    header[3] = (uint8_t)address;
    protocore_spi_cs_select(tpm->cs_pin);
    embed_bool ok = protocore_spi_txn_on(tpm->spi_host, PROTOCORE_SPI_HZ, PROTOCORE_SPI_MSBFIRST, 0u, header, answer,
                                         TPM_SPI_HEADER);
    uint8_t ready = (uint8_t)(answer[3] & 0x01u);
    uint32_t wait = 0u;
    while (ok && ready == 0u && wait < PROTOCORE_TPM_WAIT_STATES)
    {
        ok = protocore_spi_txn_on(tpm->spi_host, PROTOCORE_SPI_HZ, PROTOCORE_SPI_MSBFIRST, 0u, NULL, &ready, 1u);
        ready = (uint8_t)(ready & 0x01u);
        wait++;
    }
    if (ok && ready != 0u)
    {
        ok = protocore_spi_txn_on(tpm->spi_host, PROTOCORE_SPI_HZ, PROTOCORE_SPI_MSBFIRST, 0u, tx, rx, len);
    }
    else
    {
        ok = EMBED_FALSE;
    }
    protocore_spi_cs_release(tpm->cs_pin);
    return ok;
}

// A read of len bytes from one register.
static embed_bool tpm_register_read(TpmCtx *tpm, uint8_t reg, uint8_t *data, uint8_t len)
{
    if (tpm->bus == PROTOCORE_TPM_BUS_SPI)
    {
        return tpm_spi_transaction(tpm, s_spi_address[reg], NULL, data, len);
    }
    tpm->frame[0] = s_i2c_address[reg];
    protocore_delay_us(PROTOCORE_TPM_I2C_GUARD_US);
    if (!protocore_i2c_write(tpm->i2c_addr, tpm->frame, 1u))
    {
        return EMBED_FALSE;
    }
    protocore_delay_us(PROTOCORE_TPM_I2C_GUARD_US);
    return protocore_i2c_read(tpm->i2c_addr, data, len);
}

// A write of len bytes to one register.
static embed_bool tpm_register_write(TpmCtx *tpm, uint8_t reg, const uint8_t *data, uint8_t len)
{
    if (tpm->bus == PROTOCORE_TPM_BUS_SPI)
    {
        return tpm_spi_transaction(tpm, s_spi_address[reg], data, NULL, len);
    }
    tpm->frame[0] = s_i2c_address[reg];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tpm->frame + 1u, .src = data, .bytes = len);
    protocore_delay_us(PROTOCORE_TPM_I2C_GUARD_US);
    return protocore_i2c_write(tpm->i2c_addr, tpm->frame, (embed_word)len + 1u);
}

// --- TPM_ACCESS and TPM_STS -------------------------------------------------------------------------------------

// Read TPM_STS, and keep its burstCount, at most one block.
static embed_bool tpm_status(TpmCtx *tpm, uint32_t *status)
{
    if (!tpm_register_read(tpm, TPM_REG_STS, tpm->register_bytes, (uint8_t)sizeof(tpm->register_bytes)))
    {
        return EMBED_FALSE;
    }
    *status = (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = tpm->register_bytes, .width = MMGR_ENDIAN_32);
    tpm->burst = (uint16_t)(*status >> 8);
    if (tpm->burst > TPM_BLOCK)
    {
        tpm->burst = TPM_BLOCK;
    }
    return EMBED_TRUE;
}

// Write bits to byte 0 of TPM_STS: commandReady or tpmGo.
static embed_bool tpm_status_write(TpmCtx *tpm, uint8_t bits)
{
    return tpm_register_write(tpm, TPM_REG_STS, &bits, 1u);
}

// Read TPM_STS until the bits under selected_bits equal want, or until PROTOCORE_TPM_WAIT_MS ends.
static embed_bool tpm_status_wait(TpmCtx *tpm, uint32_t selected_bits, uint32_t want)
{
    for (uint32_t ms = 0u; ms <= PROTOCORE_TPM_WAIT_MS; ms++)
    {
        uint32_t status = 0u;
        if (!tpm_status(tpm, &status))
        {
            return EMBED_FALSE;
        }
        if ((status & selected_bits) == want)
        {
            return EMBED_TRUE;
        }
        protocore_delay_us(1000u);
    }
    return EMBED_FALSE;
}

// Read TPM_STS until burstCount is not zero. The bits under selected_bits must equal want at that read.
static embed_bool tpm_burst_wait(TpmCtx *tpm, uint32_t selected_bits, uint32_t want)
{
    for (uint32_t ms = 0u; ms <= PROTOCORE_TPM_WAIT_MS; ms++)
    {
        uint32_t status = 0u;
        if (!tpm_status(tpm, &status) || (status & selected_bits) != want)
        {
            return EMBED_FALSE;
        }
        if (tpm->burst != 0u)
        {
            return EMBED_TRUE;
        }
        protocore_delay_us(1000u);
    }
    return EMBED_FALSE;
}

// Read TPM_ACCESS until the bits under selected_bits equal want, or until PROTOCORE_TPM_WAIT_MS ends.
static embed_bool tpm_access_wait(TpmCtx *tpm, uint8_t selected_bits, uint8_t want)
{
    for (uint32_t ms = 0u; ms <= PROTOCORE_TPM_WAIT_MS; ms++)
    {
        uint8_t access = 0u;
        if (!tpm_register_read(tpm, TPM_REG_ACCESS, &access, 1u))
        {
            return EMBED_FALSE;
        }
        if ((access & selected_bits) == want)
        {
            return EMBED_TRUE;
        }
        protocore_delay_us(1000u);
    }
    return EMBED_FALSE;
}

// --- the command ------------------------------------------------------------------------------------------------

// Send the bytes of the block to the FIFO, in bursts that the TPM accepts (sec 6.5.2.2.1). After the first byte of
// the command, the TPM must expect more. A TPM that expects no more drops what comes after. Each caller calls this
// only while the fault flag is 0, and a fault in the loop returns at once.
static void tpm_block_send(TpmCtx *tpm)
{
    uint8_t sent = 0u;
    while (sent < tpm->fill)
    {
        uint32_t want = TPM_STS_VALID | TPM_STS_EXPECT;
        if (tpm->first != 0u)
        {
            want = 0u;
        }
        if (!tpm_burst_wait(tpm, want, want))
        {
            tpm->fault = 1u;
            return;
        }
        uint8_t run = (uint8_t)(tpm->fill - sent);
        if (run > tpm->burst)
        {
            run = (uint8_t)tpm->burst;
        }
        if (!tpm_register_write(tpm, TPM_REG_DATA_FIFO, tpm->block + sent, run))
        {
            tpm->fault = 1u;
            return;
        }
        sent = (uint8_t)(sent + run);
        tpm->first = 0u;
    }
    tpm->fill = 0u;
}

// Put len bytes of the command. The size constant of each command is the sum of the fields that its entry puts, and
// the suite runs each command at that size.
static void tpm_put(TpmCtx *tpm, const uint8_t *bytes, embed_word len)
{
    embed_word done = 0u;
    while (tpm->fault == 0u && done < len)
    {
        embed_word run = TPM_BLOCK - tpm->fill;
        if (run > len - done)
        {
            run = len - done;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tpm->block + tpm->fill, .src = bytes + done, .bytes = run);
        tpm->fill = (uint8_t)(tpm->fill + run);
        done += run;
        if (tpm->fill == TPM_BLOCK)
        {
            tpm_block_send(tpm);
        }
    }
}

static void tpm_put_u8(TpmCtx *tpm, uint8_t value)
{
    tpm_put(tpm, &value, 1u);
}

static void tpm_put_u16(TpmCtx *tpm, uint16_t value)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = tpm->field, .val = value, .width = MMGR_ENDIAN_16);
    tpm_put(tpm, tpm->field, 2u);
}

static void tpm_put_u32(TpmCtx *tpm, uint32_t value)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = tpm->field, .val = value, .width = MMGR_ENDIAN_32);
    tpm_put(tpm, tpm->field, 4u);
}

// One password session with no password (Part 2 Table 156).
static void tpm_put_password(TpmCtx *tpm)
{
    tpm_put_u32(tpm, TPM_RS_PW);
    tpm_put_u16(tpm, 0u);
    tpm_put_u8(tpm, 0u);
    tpm_put_u16(tpm, 0u);
}

// Start a command: move the TPM to the Ready state (sec 6.5.2.2.1), then put the header.
static void tpm_command(TpmCtx *tpm, uint16_t tag, uint32_t size, uint32_t code)
{
    tpm->fault = 0u;
    tpm->fill = 0u;
    tpm->at = 0u;
    tpm->first = 1u;
    tpm->tag = tag;
    tpm->rc = PROTOCORE_TPM_RC_NONE;
    if (!tpm_status_write(tpm, TPM_STS_COMMAND_READY) ||
        !tpm_status_wait(tpm, TPM_STS_COMMAND_READY, TPM_STS_COMMAND_READY))
    {
        tpm->fault = 1u;
        return;
    }
    tpm_put_u16(tpm, tag);
    tpm_put_u32(tpm, size);
    tpm_put_u32(tpm, code);
}

// --- the response -----------------------------------------------------------------------------------------------

// Take len bytes of the response to dst, or past them when dst is NULL. The block fills from the FIFO in bursts
// that the TPM gives (sec 6.5.2.2.2). A take past the size in the header is a fault.
static void tpm_take(TpmCtx *tpm, uint8_t *dst, embed_word len)
{
    embed_word done = 0u;
    while (tpm->fault == 0u && done < len)
    {
        if (tpm->at == tpm->fill)
        {
            if (tpm->left == 0u ||
                !tpm_burst_wait(tpm, TPM_STS_VALID | TPM_STS_DATA_AVAIL, TPM_STS_VALID | TPM_STS_DATA_AVAIL))
            {
                tpm->fault = 1u;
                return;
            }
            uint8_t run = (uint8_t)tpm->burst;
            if (run > tpm->left)
            {
                run = (uint8_t)tpm->left;
            }
            if (!tpm_register_read(tpm, TPM_REG_DATA_FIFO, tpm->block, run))
            {
                tpm->fault = 1u;
                return;
            }
            tpm->left -= run;
            tpm->fill = run;
            tpm->at = 0u;
        }
        embed_word run = (embed_word)(tpm->fill - tpm->at);
        if (run > len - done)
        {
            run = len - done;
        }
        if (dst != NULL)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst + done, .src = tpm->block + tpm->at, .bytes = run);
        }
        tpm->at = (uint8_t)(tpm->at + run);
        done += run;
    }
}

static uint16_t tpm_take_u16(TpmCtx *tpm)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = tpm->field, .val = 0, .bytes = sizeof(tpm->field));
    tpm_take(tpm, tpm->field, 2u);
    return (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = tpm->field, .width = MMGR_ENDIAN_16);
}

static uint32_t tpm_take_u32(TpmCtx *tpm)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = tpm->field, .val = 0, .bytes = sizeof(tpm->field));
    tpm_take(tpm, tpm->field, 4u);
    return (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = tpm->field, .width = MMGR_ENDIAN_32);
}

// Send the rest of the command and check that the TPM has all of it. Then start it with tpmGo, wait for the
// response, and take its header. A response code that is not TPM_RC_SUCCESS ends the parse.
static void tpm_execute(TpmCtx *tpm)
{
    if (tpm->fault != 0u)
    {
        return;
    }
    tpm_block_send(tpm);
    if (tpm->fault != 0u || !tpm_status_wait(tpm, TPM_STS_VALID | TPM_STS_EXPECT, TPM_STS_VALID) ||
        !tpm_status_write(tpm, TPM_STS_GO) ||
        !tpm_status_wait(tpm, TPM_STS_VALID | TPM_STS_DATA_AVAIL, TPM_STS_VALID | TPM_STS_DATA_AVAIL))
    {
        tpm->fault = 1u;
        return;
    }
    tpm->left = TPM_HEADER_BYTES;
    tpm->fill = 0u;
    tpm->at = 0u;
    const uint16_t tag = tpm_take_u16(tpm);
    const uint32_t size = tpm_take_u32(tpm);
    const uint32_t rc = tpm_take_u32(tpm);
    if (tpm->fault != 0u || size < TPM_HEADER_BYTES)
    {
        tpm->fault = 1u;
        return;
    }
    tpm->rc = rc;
    tpm->left = size - TPM_HEADER_BYTES;
    if (rc != PROTOCORE_TPM_RC_SUCCESS || tag != tpm->tag)
    {
        tpm->fault = 1u;
    }
}

// Take the rest of the response, check that the TPM has no more, and move the TPM to the Idle state with
// commandReady. This also ends a response that the parse refused.
static embed_bool tpm_finish(TpmCtx *tpm)
{
    tpm_take(tpm, NULL, (embed_word)(tpm->fill - tpm->at) + tpm->left);
    if (tpm->fault == 0u && !tpm_status_wait(tpm, TPM_STS_VALID | TPM_STS_DATA_AVAIL, TPM_STS_VALID))
    {
        tpm->fault = 1u;
    }
    if (!tpm_status_write(tpm, TPM_STS_COMMAND_READY))
    {
        tpm->fault = 1u;
    }
    return (embed_bool)(tpm->fault == 0u);
}

// Take a TPM2B_PUBLIC (Part 2 Table 236) that must hold an ML-DSA key of set, and copy the key to pk.
static void tpm_take_mldsa_public(TpmCtx *tpm, uint8_t set, uint8_t *pk, embed_word cap, embed_word *pk_len)
{
    const TpmMldsaSet *const want = &s_mldsa_sets[set];
    const uint16_t size = tpm_take_u16(tpm);
    const uint16_t type = tpm_take_u16(tpm);
    tpm_take(tpm, NULL, 6u); // nameAlg and objectAttributes
    const uint16_t policy = tpm_take_u16(tpm);
    tpm_take(tpm, NULL, policy);
    const uint16_t parameter_set = tpm_take_u16(tpm);
    tpm_take(tpm, NULL, 1u); // allowExternalMu
    const uint16_t key_len = tpm_take_u16(tpm);
    const uint32_t whole = 2u + 2u + 4u + 2u + (uint32_t)policy + 2u + 1u + 2u + (uint32_t)key_len;
    if (tpm->fault != 0u || type != TPM_ALG_MLDSA || parameter_set != want->id || key_len != want->public_key ||
        key_len > cap || size != whole)
    {
        tpm->fault = 1u;
        return;
    }
    tpm_take(tpm, pk, key_len);
    *pk_len = key_len;
}

// --- the entries ------------------------------------------------------------------------------------------------

embed_bool protocore_tpm_begin(uint8_t *work, const TpmLink *link)
{
    if (work == NULL || link == NULL || link->bus > PROTOCORE_TPM_BUS_I2C)
    {
        return EMBED_FALSE;
    }
    TpmCtx *const tpm = TPM_CTX(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = tpm, .val = 0, .bytes = sizeof(TpmCtx));
    tpm->bus = link->bus;
    tpm->spi_host = link->spi_host;
    tpm->cs_pin = link->cs_pin;
    tpm->i2c_addr = link->i2c_addr;
    if (tpm->i2c_addr == 0u)
    {
        tpm->i2c_addr = (uint8_t)PROTOCORE_TPM_I2C_ADDR;
    }
    tpm->rc = PROTOCORE_TPM_RC_NONE;
    if (tpm->bus == PROTOCORE_TPM_BUS_SPI)
    {
        if (!protocore_spi_begin_on(tpm->spi_host, PROTOCORE_SPI_MOSI_PIN, PROTOCORE_SPI_MISO_PIN,
                                    PROTOCORE_SPI_SCLK_PIN, PROTOCORE_SPI_QUADWP_PIN, PROTOCORE_SPI_QUADHD_PIN))
        {
            return EMBED_FALSE;
        }
        protocore_spi_cs_idle(tpm->cs_pin);
    }
    else
    {
        // TPM_LOC_SEL selects locality 0 for the transfers that follow (sec 8.3.5.1).
        tpm->register_bytes[0] = TPM_I2C_LOC_SEL;
        tpm->register_bytes[1] = 0u;
        if (!protocore_i2c_begin() || !protocore_i2c_write(tpm->i2c_addr, tpm->register_bytes, 2u))
        {
            return EMBED_FALSE;
        }
    }
    // Request locality 0, and wait until it is the active locality (sec 6.5.2.3).
    const uint8_t request = TPM_ACCESS_REQUEST_USE;
    if (!tpm_register_write(tpm, TPM_REG_ACCESS, &request, 1u) ||
        !tpm_access_wait(tpm, TPM_ACCESS_VALID | TPM_ACCESS_ACTIVE, TPM_ACCESS_VALID | TPM_ACCESS_ACTIVE))
    {
        return EMBED_FALSE;
    }
    if (!tpm_register_read(tpm, TPM_REG_DID_VID, tpm->register_bytes, (uint8_t)sizeof(tpm->register_bytes)))
    {
        return EMBED_FALSE;
    }
    tpm->vendor =
        (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = tpm->register_bytes, .width = MMGR_ENDIAN_32);
    return (embed_bool)(tpm->vendor != 0u && tpm->vendor != 0xFFFFFFFFu);
}

embed_bool protocore_tpm_startup(uint8_t *work)
{
    TpmCtx *const tpm = TPM_CTX(work);
    tpm_command(tpm, TPM_ST_NO_SESSIONS, TPM_STARTUP_BYTES, TPM_CC_STARTUP);
    tpm_put_u16(tpm, TPM_SU_CLEAR);
    tpm_execute(tpm);
    // TPM_RC_INITIALIZE is the answer of a TPM that already started. It needs no other command.
    if (tpm->rc == PROTOCORE_TPM_RC_INITIALIZE)
    {
        tpm->fault = 0u;
    }
    return tpm_finish(tpm);
}

embed_bool protocore_tpm_mldsa_primary(uint8_t *work, uint8_t set, uint32_t *key, uint8_t *pk, embed_word cap,
                                       embed_word *pk_len)
{
    if (set > PROTOCORE_TPM_MLDSA_87 || key == NULL || pk == NULL || pk_len == NULL)
    {
        return EMBED_FALSE;
    }
    TpmCtx *const tpm = TPM_CTX(work);
    tpm_command(tpm, TPM_ST_SESSIONS, TPM_CREATE_PRIMARY_BYTES, TPM_CC_CREATE_PRIMARY);
    tpm_put_u32(tpm, TPM_RH_OWNER);
    tpm_put_u32(tpm, TPM_PASSWORD_BYTES);
    tpm_put_password(tpm);
    // inSensitive: a TPM2B_SENSITIVE_CREATE with an empty userAuth and empty data.
    tpm_put_u16(tpm, 4u);
    tpm_put_u16(tpm, 0u);
    tpm_put_u16(tpm, 0u);
    // inPublic: the template.
    tpm_put_u16(tpm, TPM_TEMPLATE_BYTES);
    tpm_put_u16(tpm, TPM_ALG_MLDSA);
    tpm_put_u16(tpm, TPM_ALG_SHA256);
    tpm_put_u32(tpm, TPM_OBJECT_SIGN_KEY);
    tpm_put_u16(tpm, 0u);
    tpm_put_u16(tpm, s_mldsa_sets[set].id);
    tpm_put_u8(tpm, 0u);
    tpm_put_u16(tpm, 0u);
    // outsideInfo empty, and creationPCR with no selection.
    tpm_put_u16(tpm, 0u);
    tpm_put_u32(tpm, 0u);
    tpm_execute(tpm);
    const uint32_t handle = tpm_take_u32(tpm);
    tpm_take(tpm, NULL, 4u); // parameterSize
    tpm_take_mldsa_public(tpm, set, pk, cap, pk_len);
    *key = handle;
    return tpm_finish(tpm);
}

embed_bool protocore_tpm_mldsa_public(uint8_t *work, uint32_t key, uint8_t set, uint8_t *pk, embed_word cap,
                                      embed_word *pk_len)
{
    if (set > PROTOCORE_TPM_MLDSA_87 || pk == NULL || pk_len == NULL)
    {
        return EMBED_FALSE;
    }
    TpmCtx *const tpm = TPM_CTX(work);
    tpm_command(tpm, TPM_ST_NO_SESSIONS, TPM_READ_PUBLIC_BYTES, TPM_CC_READ_PUBLIC);
    tpm_put_u32(tpm, key);
    tpm_execute(tpm);
    tpm_take_mldsa_public(tpm, set, pk, cap, pk_len);
    return tpm_finish(tpm);
}

embed_bool protocore_tpm_sign_begin(uint8_t *work, uint32_t key, const uint8_t *ctx, embed_word ctx_len, uint32_t *seq)
{
    if (seq == NULL || ctx_len > PROTOCORE_TPM_CONTEXT_MAX || (ctx == NULL && ctx_len != 0u))
    {
        return EMBED_FALSE;
    }
    TpmCtx *const tpm = TPM_CTX(work);
    tpm_command(tpm, TPM_ST_NO_SESSIONS, TPM_SIGN_START_BYTES(ctx_len), TPM_CC_SIGN_SEQUENCE_START);
    tpm_put_u32(tpm, key);
    tpm_put_u16(tpm, 0u); // auth: the sequence has no authorization value
    tpm_put_u16(tpm, (uint16_t)ctx_len);
    tpm_put(tpm, ctx, ctx_len);
    tpm_execute(tpm);
    *seq = tpm_take_u32(tpm);
    return tpm_finish(tpm);
}

embed_bool protocore_tpm_sign_feed(uint8_t *work, uint32_t seq, const uint8_t *part, embed_word len)
{
    if (part == NULL && len != 0u)
    {
        return EMBED_FALSE;
    }
    TpmCtx *const tpm = TPM_CTX(work);
    for (embed_word done = 0u; done < len;)
    {
        embed_word run = len - done;
        if (run > PROTOCORE_TPM_BUFFER_MAX)
        {
            run = PROTOCORE_TPM_BUFFER_MAX;
        }
        tpm_command(tpm, TPM_ST_SESSIONS, TPM_SEQUENCE_UPDATE_BYTES(run), TPM_CC_SEQUENCE_UPDATE);
        tpm_put_u32(tpm, seq);
        tpm_put_u32(tpm, TPM_PASSWORD_BYTES);
        tpm_put_password(tpm);
        tpm_put_u16(tpm, (uint16_t)run);
        tpm_put(tpm, part + done, run);
        tpm_execute(tpm);
        if (!tpm_finish(tpm))
        {
            return EMBED_FALSE;
        }
        done += run;
    }
    return EMBED_TRUE;
}

embed_bool protocore_tpm_mldsa_sign_end(uint8_t *work, uint32_t seq, uint32_t key, uint8_t set, uint8_t *sig,
                                        embed_word cap, embed_word *sig_len)
{
    if (set > PROTOCORE_TPM_MLDSA_87 || sig == NULL || sig_len == NULL)
    {
        return EMBED_FALSE;
    }
    TpmCtx *const tpm = TPM_CTX(work);
    tpm_command(tpm, TPM_ST_SESSIONS, TPM_SIGN_COMPLETE_BYTES, TPM_CC_SIGN_SEQUENCE_COMPLETE);
    tpm_put_u32(tpm, seq);
    tpm_put_u32(tpm, key);
    tpm_put_u32(tpm, 2u * TPM_PASSWORD_BYTES);
    tpm_put_password(tpm);
    tpm_put_password(tpm);
    tpm_put_u16(tpm, 0u); // buffer: the message is all in the sequence
    tpm_execute(tpm);
    tpm_take(tpm, NULL, 4u); // parameterSize
    // TPMT_SIGNATURE (Part 2 Table 219): sigAlg, then the TPM2B_SIGNATURE_MLDSA of Table 217.
    const uint16_t algorithm = tpm_take_u16(tpm);
    const uint16_t len = tpm_take_u16(tpm);
    if (tpm->fault == 0u && (algorithm != TPM_ALG_MLDSA || len != s_mldsa_sets[set].signature || (embed_word)len > cap))
    {
        tpm->fault = 1u;
    }
    if (tpm->fault == 0u)
    {
        tpm_take(tpm, sig, len);
        *sig_len = len;
    }
    return tpm_finish(tpm);
}

embed_bool protocore_tpm_flush(uint8_t *work, uint32_t handle)
{
    TpmCtx *const tpm = TPM_CTX(work);
    tpm_command(tpm, TPM_ST_NO_SESSIONS, TPM_FLUSH_CONTEXT_BYTES, TPM_CC_FLUSH_CONTEXT);
    tpm_put_u32(tpm, handle);
    tpm_execute(tpm);
    return tpm_finish(tpm);
}

uint32_t protocore_tpm_response_code(const uint8_t *work)
{
    return TPM_CTX(work)->rc;
}

uint32_t protocore_tpm_vendor(const uint8_t *work)
{
    return TPM_CTX(work)->vendor;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TPM
