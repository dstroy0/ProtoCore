// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file sht3x.c
 * @brief Sensirion SHT3x temperature / humidity codec - implementation. See sht3x.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SHT3X

#if !PROTOCORE_HAS_BUS
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_ENABLE_SHT3X needs a bus master (an I2C master). Provide one in test/core_setup/hal/<vendor>, or\
 turn the driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "endian/endian.h"             // magna_extremitas.wr: the commands and words are big-endian
#include "server/clock/clock.h"        // pcdelay
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/sht3x/sht3x.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC8_NRSC5

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_I2C_DEVICE_BORROW persistent bytes
} Sht3xOwnCtx;
static Sht3xOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
ParsMemoriaeInternae(sht3x_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_I2C_DEVICE_BORROW));
LocusCarcerum(sht3x_span_site, MMGR_MINIMUM_SECURITY(sht3x_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_sht3x_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span =
            (uint8_t *)protocore_plain_persist_from(&sht3x_span_site.sht3x_span_cells, PROTOCORE_I2C_DEVICE_BORROW);
    }
    return s_own.span;
}

void protocore_sht3x_crc8(const uint8_t *work);
void protocore_sht3x_parse(const uint8_t *work);
void protocore_sht3x_rh_mpct(const uint8_t *work);
void protocore_sht3x_temp_mc(const uint8_t *work);

void protocore_sht3x_crc8(const uint8_t *work)
{
    (void)work;
    const uint8_t *data = Sht3xV.crc8_args.data;
    size_t len = Sht3xV.crc8_args.len;

    // The Sensirion CRC-8 is the cataloge's CRC-8/NRSC-5 (poly 0x31, init 0xFF, no reflection, no final XOR).
    CrcV.args.params = &PROTOCORE_CRC8_NRSC5;
    CrcV.args.data = data;
    CrcV.args.len = len;
    Crc.compute(work);
    Sht3xV.crc = (uint8_t)CrcV.value;
}

void protocore_sht3x_temp_mc(const uint8_t *work)
{
    (void)work;
    uint16_t raw = Sht3xV.temp_mc_args.raw;

    // T[C] = -45 + 175 * raw / 65535, in milli-degrees (64-bit to avoid overflow).
    Sht3xV.milli = (int32_t)(-45000 + (int64_t)175000 * raw / 65535);
}

void protocore_sht3x_rh_mpct(const uint8_t *work)
{
    (void)work;
    uint16_t raw = Sht3xV.rh_mpct_args.raw;

    int32_t v = (int32_t)((int64_t)100000 * raw / 65535); // RH[%] = 100 * raw / 65535
    Sht3xV.milli = v > 100000 ? 100000 : v;
}

void protocore_sht3x_parse(const uint8_t *work)
{
    (void)work;
    const uint8_t *resp = Sht3xV.parse_args.resp;
    int32_t *temp_mc = Sht3xV.parse_args.temp_mc;
    int32_t *rh_mpct = Sht3xV.parse_args.rh_mpct;

    if (!resp)
    {
        Sht3xV.ok = EMBED_FALSE;
        return;
    }
    // Each checksum is captured before the next runs: both report through the one namespace. Thus
    // testing them in a single expression would test the second one twice.
    Sht3xV.crc8_args.data = resp;
    Sht3xV.crc8_args.len = 2;
    protocore_sht3x_crc8(work);
    const uint8_t crc_t = Sht3xV.crc;
    Sht3xV.crc8_args.data = resp + 3;
    Sht3xV.crc8_args.len = 2;
    protocore_sht3x_crc8(work);
    const uint8_t crc_h = Sht3xV.crc;
    if (crc_t != resp[2] || crc_h != resp[5])
    {
        Sht3xV.ok = EMBED_FALSE;
        return;
    }
    uint16_t traw = (uint16_t)(((uint16_t)resp[0] << 8) | resp[1]);
    uint16_t hraw = (uint16_t)(((uint16_t)resp[3] << 8) | resp[4]);
    if (temp_mc)
    {
        Sht3xV.temp_mc_args.raw = traw;
        protocore_sht3x_temp_mc(work);
        *temp_mc = Sht3xV.milli;
    }
    if (rh_mpct)
    {
        Sht3xV.rh_mpct_args.raw = hraw;
        protocore_sht3x_rh_mpct(work);
        *rh_mpct = Sht3xV.milli;
    }
    Sht3xV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// I2C binding
// ---------------------------------------------------------------------------

// All SHT3x I2C-binding state, owned by one instance (internal linkage): the device address and
// the bus frame. Thus it is one named owner, unreachable from any other translation unit. The frame
// is a member and not a local because a transfer is composed in place: six bytes is the widest
// this part moves, three 16-bit words each followed by its CRC.
typedef struct
{
    uint8_t addr;
    uint8_t frame[6];
} Sht3xCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SHT3X_OFF_CTX 0u
static_assert(SHT3X_OFF_CTX + sizeof(Sht3xCtx) <= PROTOCORE_I2C_DEVICE_BORROW,
              "PROTOCORE_I2C_DEVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(SHT3X_OFF_CTX % _Alignof(Sht3xCtx) == 0,
              "SHT3X_OFF_CTX is not a multiple of alignof(Sht3xCtx) - SHT3X_CTX() would return a misaligned "
              "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SHT3X_CTX(w)                                                                                                   \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const Sht3xCtx *)(const void *)((w) + SHT3X_OFF_CTX),                                        \
        default: (Sht3xCtx *)(void *)((w) + SHT3X_OFF_CTX))

// Zero is "no address set yet", which is the default address - stated here and not on the
// declaration so the context carries no initializer and can live in a borrow that arrives zeroed.
// begin() applies the same default to the address it is handed.
static uint8_t dev_addr(uint8_t *work)
{
    return SHT3X_CTX(work)->addr ? SHT3X_CTX(work)->addr : (uint8_t)PROTOCORE_SHT3X_I2C_ADDR;
}

// A command is a bare 16-bit word, big-endian, with no register byte in front of it.
static embed_bool send_cmd(uint8_t *work, uint16_t cmd)
{
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = SHT3X_CTX(work)->frame, .val = cmd,
                     .width = MMGR_ENDIAN_16);
    return protocore_i2c_write(dev_addr(work), SHT3X_CTX(work)->frame, 2);
}

void protocore_sht3x_begin(uint8_t *work)
{
    uint8_t addr = Sht3xV.begin_args.addr;

    SHT3X_CTX(work)->addr = addr ? addr : (uint8_t)PROTOCORE_SHT3X_I2C_ADDR;
    protocore_i2c_begin();
    embed_bool ok = send_cmd(work, SHT3X_CMD_SOFT_RESET);
    pcdelay(2); // soft reset completes in < 1.5 ms
    Sht3xV.ok = ok;
}

void protocore_sht3x_read(uint8_t *work)
{
    int32_t *temp_mc = Sht3xV.read_args.temp_mc;
    int32_t *rh_mpct = Sht3xV.read_args.rh_mpct;

    if (!send_cmd(work, SHT3X_CMD_SINGLE_HIGH))
    {
        Sht3xV.ok = EMBED_FALSE;
        return;
    }
    pcdelay(20); // a high-repeatability measurement completes in < 15 ms
    if (!protocore_i2c_read(dev_addr(work), SHT3X_CTX(work)->frame, sizeof(SHT3X_CTX(work)->frame)))
    {
        Sht3xV.ok = EMBED_FALSE;
        return;
    }
    Sht3xV.parse_args.resp = SHT3X_CTX(work)->frame;
    Sht3xV.parse_args.temp_mc = temp_mc;
    Sht3xV.parse_args.rh_mpct = rh_mpct;
    protocore_sht3x_parse(work);
}

/** @brief The operands and the outcome. */
Sht3xVars Sht3xV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SHT3X
