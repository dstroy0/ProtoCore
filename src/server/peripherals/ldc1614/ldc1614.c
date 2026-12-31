// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ldc1614.c
 * @brief LDC1614 inductance-to-digital codec + ESP32 binding (see ldc1614.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_LDC1614

#if !PROTOCORE_HAS_BUS
#error "ProtoCore: PROTOCORE_ENABLE_LDC1614 needs a bus master (an I2C master). Provide one in ports/<port>, or\
 turn the driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "endian/endian.h"             // magna_extremitas.wr / magna_extremitas.rd: the registers are big-endian
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/ldc1614/ldc1614.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_I2C_DEVICE_BORROW persistent bytes
} Ldc1614OwnCtx;
static Ldc1614OwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ldc1614_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_I2C_DEVICE_BORROW));
LocusCarcerum(ldc1614_span_site, MMGR_MINIMUM_SECURITY(ldc1614_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ldc1614_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&ldc1614_span_site.ldc1614_span_cells,
                                                                PROTOCORE_I2C_DEVICE_BORROW);
    }
    return s_own.borrow;
}

void protocore_ldc1614_build_config(const embed_u8 *work);
void protocore_ldc1614_data(const embed_u8 *work);

void protocore_ldc1614_data(const embed_u8 *work)
{
    (void)work;
    embed_u16 msb_reg = Ldc1614V.data_args.msb_reg;
    embed_u16 lsb_reg = Ldc1614V.data_args.lsb_reg;

    Ldc1614V.value = ((embed_u32)(msb_reg & 0x0FFF) << 16) | lsb_reg;
}

void protocore_ldc1614_error(const embed_u8 *work)
{
    (void)work;
    embed_u16 msb_reg = Ldc1614V.error_args.msb_reg;

    Ldc1614V.flags = (embed_u8)((msb_reg >> 12) & 0x0F);
}

void protocore_ldc1614_sensor_freq_hz(const embed_u8 *work)
{
    (void)work;
    embed_u32 data28 = Ldc1614V.sensor_freq_hz_args.data28;
    embed_u32 fref_hz = Ldc1614V.sensor_freq_hz_args.fref_hz;

    Ldc1614V.hz = ((embed_u64)data28 * fref_hz) >> 28;
}

// The bring-up registers after the two counts, in the order they go out. CONFIG is last, because it starts the
// conversion (SNOSCY9A 7.4.1).
static const embed_u16 LDC1614_CONFIG_FIXED[][2] = {
    {LDC1614_REG_CLOCK_DIVIDERS_CH0, 0x1001}, // FIN_SEL=1, FREF_DIVIDER=1
    {LDC1614_REG_DRIVE_CURRENT_CH0, 0x9000},  // sensor drive current
    {LDC1614_REG_ERROR_CONFIG, 0x0000},       // no error reporting on INTB
    {LDC1614_REG_MUX_CONFIG, 0x020D},         // single channel CH0, 10 MHz deglitch
    {LDC1614_REG_CONFIG, 0x1601},             // active CH0, internal ref, full current, start
};

// One (register, msb, lsb) triple at @p at. Gives the offset after it.
static embed_word config_put(embed_u8 *buf, embed_word at, embed_u8 reg, embed_u16 val)
{
    buf[at] = reg;
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = &buf[at + 1u], .val = val, .width = MMGR_ENDIAN_16);
    return at + 3u;
}

void protocore_ldc1614_build_config(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Ldc1614V.build_config_args.buf;
    embed_word cap = Ldc1614V.build_config_args.cap;
    embed_u16 rcount = Ldc1614V.build_config_args.rcount;
    embed_u16 settlecount = Ldc1614V.build_config_args.settlecount;

    if (!buf || cap < LDC1614_CONFIG_MAX)
    {
        Ldc1614V.n = 0;
        return;
    }
    // The two counts of the caller come first, then the fixed registers in LDC1614_CONFIG_FIXED.
    embed_word o = config_put(buf, 0u, LDC1614_REG_RCOUNT_CH0, rcount);
    o = config_put(buf, o, LDC1614_REG_SETTLECOUNT_CH0, settlecount);
    for (embed_word i = 0; i < EMBED_SIZEOF(LDC1614_CONFIG_FIXED) / EMBED_SIZEOF(LDC1614_CONFIG_FIXED[0]); i++)
    {
        o = config_put(buf, o, (embed_u8)LDC1614_CONFIG_FIXED[i][0], LDC1614_CONFIG_FIXED[i][1]);
    }
    Ldc1614V.n = o;
}

// All LDC1614 I2C-binding state, owned by one instance (internal linkage): the device address, the
// register frame, and the bring-up sequence buffer. Thus it is one named owner, unreachable from any
// other translation unit. Both buffers are members and not locals because a transfer is
// composed in place: a write is a register byte and a 16-bit value, and the bring-up sequence is
// the (register, msb, lsb) triples protocore_ldc1614_build_config lays down.
typedef struct
{
    embed_u8 addr;
    embed_u8 frame[3];
    embed_u8 config[LDC1614_CONFIG_MAX];
} Ldc1614Ctx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define LDC1614_OFF_CTX 0u
EMBED_STATIC_ASSERT(LDC1614_OFF_CTX + EMBED_SIZEOF(Ldc1614Ctx) <= PROTOCORE_I2C_DEVICE_BORROW,
                    "PROTOCORE_I2C_DEVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    LDC1614_OFF_CTX % EMBED_ALIGNOF(Ldc1614Ctx) == 0,
    "LDC1614_OFF_CTX is not a multiple of alignof(Ldc1614Ctx) - LDC1614_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define LDC1614_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const Ldc1614Ctx *)(const void *)((w) + LDC1614_OFF_CTX),                                   \
        default: (Ldc1614Ctx *)(void *)((w) + LDC1614_OFF_CTX))

// Zero is "no address set yet", which is the address the ADDR pin selects when it is low - stated
// here and not on the declaration so the context carries no initializer and can live in a
// borrow that arrives zeroed. begin() applies the same default to the address it is handed.
static embed_u8 dev_addr(embed_u8 *work)
{
    embed_u8 addr = (embed_u8)PROTOCORE_LDC1614_I2C_ADDR;
    if (LDC1614_CTX(work)->addr != 0u)
    {
        addr = LDC1614_CTX(work)->addr;
    }
    return addr;
}

static embed_bool read16(embed_u8 *work, embed_u8 reg, embed_u16 *out)
{
    if (!protocore_i2c_write_read(dev_addr(work), &reg, 1, LDC1614_CTX(work)->frame, 2))
    {
        return EMBED_FALSE;
    }
    *out =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = LDC1614_CTX(work)->frame, .width = MMGR_ENDIAN_16);
    return EMBED_TRUE;
}

static embed_bool write16(embed_u8 *work, embed_u8 reg, embed_u16 val)
{
    LDC1614_CTX(work)->frame[0] = reg;
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = &LDC1614_CTX(work)->frame[1], .val = val,
                     .width = MMGR_ENDIAN_16);
    return protocore_i2c_write(dev_addr(work), LDC1614_CTX(work)->frame, EMBED_SIZEOF(LDC1614_CTX(work)->frame));
}

void protocore_ldc1614_begin(embed_u8 *work)
{
    embed_u8 addr = Ldc1614V.begin_args.addr;
    embed_u16 rcount = Ldc1614V.begin_args.rcount;
    embed_u16 settlecount = Ldc1614V.begin_args.settlecount;

    protocore_i2c_begin();
    LDC1614_CTX(work)->addr = addr;
    if (addr == 0u)
    {
        LDC1614_CTX(work)->addr = (embed_u8)PROTOCORE_LDC1614_I2C_ADDR; // the address of ADDR low (SNOSCY9A 7.5.1)
    }
    embed_u16 id = 0;
    if (!read16(work, LDC1614_REG_DEVICE_ID, &id))
    {
        Ldc1614V.ok = EMBED_FALSE;
        return;
    }
    if (id != LDC1614_DEVICE_ID)
    {
        Ldc1614V.ok = EMBED_FALSE;
        return;
    }
    Ldc1614V.build_config_args.buf = LDC1614_CTX(work)->config;
    Ldc1614V.build_config_args.cap = EMBED_SIZEOF(LDC1614_CTX(work)->config);
    Ldc1614V.build_config_args.rcount = rcount;
    Ldc1614V.build_config_args.settlecount = settlecount;
    protocore_ldc1614_build_config(work);
    embed_word n = Ldc1614V.n;
    for (embed_word i = 0; i + 3 <= n; i += 3)
    {
        if (!write16(work, LDC1614_CTX(work)->config[i],
                     (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = &LDC1614_CTX(work)->config[i + 1],
                                           .width = MMGR_ENDIAN_16)))
        {
            Ldc1614V.ok = EMBED_FALSE;
            return;
        }
    }
    Ldc1614V.ok = EMBED_TRUE;
}

void protocore_ldc1614_read_ch0(embed_u8 *work)
{
    embed_u32 *out = Ldc1614V.read_ch0_args.out;

    if (!out)
    {
        Ldc1614V.ok = EMBED_FALSE;
        return;
    }
    embed_u16 msb = 0;
    embed_u16 lsb = 0;
    if (!read16(work, LDC1614_REG_DATA_CH0_MSB, &msb) || !read16(work, LDC1614_REG_DATA_CH0_LSB, &lsb))
    {
        Ldc1614V.ok = EMBED_FALSE;
        return;
    }
    Ldc1614V.data_args.msb_reg = msb;
    Ldc1614V.data_args.lsb_reg = lsb;
    protocore_ldc1614_data(work);
    *out = Ldc1614V.value;
    Ldc1614V.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
Ldc1614Vars Ldc1614V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LDC1614
