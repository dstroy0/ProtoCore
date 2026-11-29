// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file fdc2214.c
 * @brief FDC2114/2214 capacitance-to-digital codec + ESP32 binding (see fdc2214.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FDC2214

#if !PROTOCORE_HAS_BUS
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_ENABLE_FDC2214 needs a bus master (an I2C master). Provide one in test/core_setup/hal/<vendor>, or\
 turn the driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "endian/endian.h"             // magna_extremitas.wr / magna_extremitas.rd: the registers are big-endian
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/fdc2214/fdc2214.h"
#include "server/peripherals/i2c/i2c.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_I2C_DEVICE_BORROW persistent bytes
} Fdc2214OwnCtx;
static Fdc2214OwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
ParsMemoriaeInternae(fdc2214_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_I2C_DEVICE_BORROW));
LocusCarcerum(fdc2214_span_site, MMGR_MINIMUM_SECURITY(fdc2214_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_fdc2214_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span =
            (uint8_t *)protocore_plain_persist_from(&fdc2214_span_site.fdc2214_span_cells, PROTOCORE_I2C_DEVICE_BORROW);
    }
    return s_own.span;
}

void protocore_fdc2214_build_config(const uint8_t *work);
void protocore_fdc2214_data(const uint8_t *work);

void protocore_fdc2214_data(const uint8_t *work)
{
    (void)work;
    uint16_t msb_reg = Fdc2214V.data_args.msb_reg;
    uint16_t lsb_reg = Fdc2214V.data_args.lsb_reg;

    Fdc2214V.value = ((uint32_t)(msb_reg & 0x0FFF) << 16) | lsb_reg;
}

void protocore_fdc2214_error(const uint8_t *work)
{
    (void)work;
    uint16_t msb_reg = Fdc2214V.error_args.msb_reg;

    Fdc2214V.flags = (uint8_t)((msb_reg >> 12) & 0x0F);
}

void protocore_fdc2214_sensor_freq_hz(const uint8_t *work)
{
    (void)work;
    uint32_t data28 = Fdc2214V.sensor_freq_hz_args.data28;
    uint32_t fref_hz = Fdc2214V.sensor_freq_hz_args.fref_hz;

    Fdc2214V.hz = ((uint64_t)data28 * fref_hz) >> 28;
}

void protocore_fdc2214_build_config(const uint8_t *work)
{
    (void)work;
    uint8_t *buf = Fdc2214V.build_config_args.buf;
    size_t cap = Fdc2214V.build_config_args.cap;
    uint16_t rcount = Fdc2214V.build_config_args.rcount;
    uint16_t settlecount = Fdc2214V.build_config_args.settlecount;

    if (!buf || cap < FDC2214_CONFIG_MAX)
    {
        Fdc2214V.n = 0;
        return;
    }
    // (register, value) writes; CONFIG is written last because it starts the conversion.
    const uint16_t seq[][2] = {
        {FDC2214_REG_RCOUNT_CH0, rcount},
        {FDC2214_REG_SETTLECOUNT_CH0, settlecount},
        {FDC2214_REG_CLOCK_DIVIDERS_CH0, 0x1001}, // FIN_SEL=1, FREF_DIVIDER=1
        {FDC2214_REG_DRIVE_CURRENT_CH0, 0x8C40},  // mid drive current
        {FDC2214_REG_ERROR_CONFIG, 0x0000},       // no error reporting on INTB
        {FDC2214_REG_MUX_CONFIG, 0x020D},         // single channel CH0, 10 MHz deglitch
        {FDC2214_REG_CONFIG, 0x1E01},             // active CH0, internal ref, full current, start
    };
    size_t o = 0;
    for (size_t i = 0; i < sizeof(seq) / sizeof(seq[0]); i++)
    {
        buf[o++] = (uint8_t)seq[i][0];
        buf[o++] = (uint8_t)(seq[i][1] >> 8);
        buf[o++] = (uint8_t)seq[i][1];
    }
    Fdc2214V.n = o;
}

// All FDC2214 I2C-binding state, owned by one instance (internal linkage): the device address, the
// register frame, and the bring-up sequence buffer. Thus it is one named owner, unreachable from any
// other translation unit. Both buffers are members and not locals because a transfer is
// composed in place: a write is a register byte and a 16-bit value, and the bring-up sequence is
// the (register, msb, lsb) triples protocore_fdc2214_build_config lays down.
typedef struct
{
    uint8_t addr;
    uint8_t frame[3];
    uint8_t config[FDC2214_CONFIG_MAX];
} Fdc2214Ctx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define FDC2214_OFF_CTX 0u
static_assert(FDC2214_OFF_CTX + sizeof(Fdc2214Ctx) <= PROTOCORE_I2C_DEVICE_BORROW,
              "PROTOCORE_I2C_DEVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(FDC2214_OFF_CTX % _Alignof(Fdc2214Ctx) == 0,
              "FDC2214_OFF_CTX is not a multiple of alignof(Fdc2214Ctx) - FDC2214_CTX() would return a misaligned "
              "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define FDC2214_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const Fdc2214Ctx *)(const void *)((w) + FDC2214_OFF_CTX),                                    \
        default: (Fdc2214Ctx *)(void *)((w) + FDC2214_OFF_CTX))

// Zero is "no address set yet", which is the address the ADDR pin selects when it is low - stated
// here and not on the declaration so the context carries no initializer and can live in a
// borrow that arrives zeroed. begin() applies the same default to the address it is handed.
static uint8_t dev_addr(uint8_t *work)
{
    return FDC2214_CTX(work)->addr ? FDC2214_CTX(work)->addr : (uint8_t)PROTOCORE_FDC2214_I2C_ADDR;
}

static embed_bool read16(uint8_t *work, uint8_t reg, uint16_t *out)
{
    if (!protocore_i2c_write_read(dev_addr(work), &reg, 1, FDC2214_CTX(work)->frame, 2))
    {
        return EMBED_FALSE;
    }
    *out =
        (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = FDC2214_CTX(work)->frame, .width = MMGR_ENDIAN_16);
    return EMBED_TRUE;
}

static embed_bool write16(uint8_t *work, uint8_t reg, uint16_t val)
{
    FDC2214_CTX(work)->frame[0] = reg;
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = &FDC2214_CTX(work)->frame[1], .val = val,
                     .width = MMGR_ENDIAN_16);
    return protocore_i2c_write(dev_addr(work), FDC2214_CTX(work)->frame, sizeof(FDC2214_CTX(work)->frame));
}

void protocore_fdc2214_begin(uint8_t *work)
{
    uint8_t addr = Fdc2214V.begin_args.addr;
    uint16_t rcount = Fdc2214V.begin_args.rcount;
    uint16_t settlecount = Fdc2214V.begin_args.settlecount;

    protocore_i2c_begin();
    FDC2214_CTX(work)->addr = addr ? addr : (uint8_t)PROTOCORE_FDC2214_I2C_ADDR;
    uint16_t id = 0;
    if (!read16(work, FDC2214_REG_DEVICE_ID, &id))
    {
        Fdc2214V.ok = EMBED_FALSE;
        return;
    }
    if (id != FDC2214_DEVICE_ID && id != 0x3054) // 0x3054 = FDC2114 (12-bit sibling)
    {
        Fdc2214V.ok = EMBED_FALSE;
        return;
    }
    Fdc2214V.build_config_args.buf = FDC2214_CTX(work)->config;
    Fdc2214V.build_config_args.cap = sizeof(FDC2214_CTX(work)->config);
    Fdc2214V.build_config_args.rcount = rcount;
    Fdc2214V.build_config_args.settlecount = settlecount;
    protocore_fdc2214_build_config(work);
    size_t n = Fdc2214V.n;
    for (size_t i = 0; i + 3 <= n; i += 3)
    {
        if (!write16(work, FDC2214_CTX(work)->config[i],
                     (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = &FDC2214_CTX(work)->config[i + 1],
                                          .width = MMGR_ENDIAN_16)))
        {
            Fdc2214V.ok = EMBED_FALSE;
            return;
        }
    }
    Fdc2214V.ok = EMBED_TRUE;
}

void protocore_fdc2214_read_ch0(uint8_t *work)
{
    uint32_t *out = Fdc2214V.read_ch0_args.out;

    if (!out)
    {
        Fdc2214V.ok = EMBED_FALSE;
        return;
    }
    uint16_t msb = 0;
    uint16_t lsb = 0;
    if (!read16(work, FDC2214_REG_DATA_CH0_MSB, &msb) || !read16(work, FDC2214_REG_DATA_CH0_LSB, &lsb))
    {
        Fdc2214V.ok = EMBED_FALSE;
        return;
    }
    Fdc2214V.data_args.msb_reg = msb;
    Fdc2214V.data_args.lsb_reg = lsb;
    protocore_fdc2214_data(work);
    *out = Fdc2214V.value;
    Fdc2214V.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
Fdc2214Vars Fdc2214V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FDC2214
