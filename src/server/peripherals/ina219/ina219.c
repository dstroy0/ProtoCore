// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ina219.c
 * @brief TI INA219 current / power monitor codec - implementation. See ina219.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_INA219

#if !PROTOCORE_HAS_BUS
#error "ProtoCore: PROTOCORE_ENABLE_INA219 needs a bus master (an I2C master). Provide one in ports/<port>, or\
 turn the driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "endian/endian.h"             // magna_extremitas.wr / magna_extremitas.rd: the registers are big-endian
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/ina219/ina219.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_I2C_DEVICE_BORROW persistent bytes
} Ina219OwnCtx;
static Ina219OwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ina219_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_I2C_DEVICE_BORROW));
LocusCarcerum(ina219_span_site, MMGR_MINIMUM_SECURITY(ina219_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ina219_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&ina219_span_site.ina219_span_cells, PROTOCORE_I2C_DEVICE_BORROW);
    }
    return s_own.borrow;
}

void protocore_ina219_bus_mv(const embed_u8 *work);
void protocore_ina219_calibration(const embed_u8 *work);
void protocore_ina219_current_ua(const embed_u8 *work);
void protocore_ina219_power_uw(const embed_u8 *work);
void protocore_ina219_shunt_uv(const embed_u8 *work);

void protocore_ina219_bus_mv(const embed_u8 *work)
{
    (void)work;
    embed_u16 raw = Ina219V.bus_mv_args.raw;

    Ina219V.value = (embed_i32)((raw >> 3) * 4); // value in bits [15:3], LSB 4 mV
}

void protocore_ina219_shunt_uv(const embed_u8 *work)
{
    (void)work;
    embed_i16 raw = Ina219V.shunt_uv_args.raw;

    Ina219V.value = (embed_i32)raw * 10; // LSB 10 uV, signed
}

void protocore_ina219_calibration(const embed_u8 *work)
{
    (void)work;
    embed_u32 current_lsb_ua = Ina219V.calibration_args.current_lsb_ua;
    embed_u32 shunt_mohm = Ina219V.calibration_args.shunt_mohm;

    embed_u32 denom = current_lsb_ua * shunt_mohm;
    if (denom == 0)
    {
        Ina219V.cal = 0;
        return;
    }
    // 0.04096 / (lsb[A] * R[ohm]) = 40960000 / (lsb_ua * shunt_mohm).
    embed_u32 cal = 40960000u / denom;
    Ina219V.cal = (embed_u16)(cal > 0xFFFF ? 0xFFFF : cal);
}

void protocore_ina219_current_ua(const embed_u8 *work)
{
    (void)work;
    embed_i16 raw = Ina219V.current_ua_args.raw;
    embed_u32 current_lsb_ua = Ina219V.current_ua_args.current_lsb_ua;

    Ina219V.value = (embed_i32)((embed_i64)raw * current_lsb_ua);
}

void protocore_ina219_power_uw(const embed_u8 *work)
{
    (void)work;
    embed_i16 raw = Ina219V.power_uw_args.raw;
    embed_u32 current_lsb_ua = Ina219V.power_uw_args.current_lsb_ua;

    Ina219V.value = (embed_i32)((embed_i64)raw * 20 * current_lsb_ua); // power LSB = 20 * current LSB
}

// ---------------------------------------------------------------------------
// I2C binding
// ---------------------------------------------------------------------------

// All INA219 I2C-binding state, owned by one instance (internal linkage): the device address,
// the current LSB, and the bus frame, grouped so it is one named owner, unreachable from any
// other TU. The frame is a member and not a local because a bus transfer is composed in
// place: three bytes is the widest this part sends (a register byte plus a 16-bit value).
typedef struct
{
    embed_u8 addr;
    embed_u32 lsb_ua;
    embed_u8 frame[3];
} Ina219Ctx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define INA219_OFF_CTX 0u
EMBED_STATIC_ASSERT(INA219_OFF_CTX + EMBED_SIZEOF(Ina219Ctx) <= PROTOCORE_I2C_DEVICE_BORROW,
                    "PROTOCORE_I2C_DEVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(INA219_OFF_CTX % EMBED_ALIGNOF(Ina219Ctx) == 0,
                    "INA219_OFF_CTX is not a multiple of alignof(Ina219Ctx) - INA219_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define INA219_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const Ina219Ctx *)(const void *)((w) + INA219_OFF_CTX),                                     \
        default: (Ina219Ctx *)(void *)((w) + INA219_OFF_CTX))

// Zero is "not set yet", which is the configured default - stated here and not on the
// declaration so the context carries no initializer and can live in a borrow that arrives zeroed.
// begin() applies the same defaults to what it is handed.
static embed_u8 dev_addr(embed_u8 *work)
{
    return INA219_CTX(work)->addr ? INA219_CTX(work)->addr : (embed_u8)PROTOCORE_INA219_I2C_ADDR;
}

// The current LSB in microamps, which every current and power reading is scaled by.
static embed_u32 dev_lsb_ua(embed_u8 *work)
{
    return INA219_CTX(work)->lsb_ua ? INA219_CTX(work)->lsb_ua : (embed_u32)PROTOCORE_INA219_CURRENT_LSB_UA;
}

// One transaction: the register byte then its value, big-endian.
static embed_bool wr16(embed_u8 *work, embed_u8 reg, embed_u16 v)
{
    INA219_CTX(work)->frame[0] = reg;
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = &INA219_CTX(work)->frame[1], .val = v,
                     .width = MMGR_ENDIAN_16);
    return protocore_i2c_write(dev_addr(work), INA219_CTX(work)->frame, EMBED_SIZEOF(INA219_CTX(work)->frame));
}

// Name the register, then turn the bus around without releasing it (repeated start).
static embed_bool rd16(embed_u8 *work, embed_u8 reg, embed_u16 *v)
{
    if (!protocore_i2c_write_read(dev_addr(work), &reg, 1, INA219_CTX(work)->frame, 2))
    {
        return EMBED_FALSE;
    }
    *v = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = INA219_CTX(work)->frame, .width = MMGR_ENDIAN_16);
    return EMBED_TRUE;
}

void protocore_ina219_begin(embed_u8 *work)
{
    embed_u8 addr = Ina219V.begin_args.addr;
    embed_u32 current_lsb_ua = Ina219V.begin_args.current_lsb_ua;
    embed_u32 shunt_mohm = Ina219V.begin_args.shunt_mohm;

    INA219_CTX(work)->addr = addr ? addr : (embed_u8)PROTOCORE_INA219_I2C_ADDR;
    INA219_CTX(work)->lsb_ua = current_lsb_ua ? current_lsb_ua : (embed_u32)PROTOCORE_INA219_CURRENT_LSB_UA;
    protocore_i2c_begin();
    embed_bool ok = EMBED_TRUE;
    Ina219V.calibration_args.current_lsb_ua = dev_lsb_ua(work);
    Ina219V.calibration_args.shunt_mohm = shunt_mohm ? shunt_mohm : (embed_u32)PROTOCORE_INA219_SHUNT_MOHM;
    protocore_ina219_calibration(work);
    ok &= wr16(work, INA219_REG_CALIBRATION, Ina219V.cal);
    ok &= wr16(work, INA219_REG_CONFIG, 0x399F); // 32 V range, /8 gain (320 mV), 12-bit, continuous
    Ina219V.ok = ok;
}

void protocore_ina219_read_bus_mv(embed_u8 *work)
{
    embed_i32 *millivolts = Ina219V.read_bus_mv_args.millivolts;

    embed_u16 v = 0;
    if (!rd16(work, INA219_REG_BUS, &v))
    {
        Ina219V.ok = EMBED_FALSE;
        return;
    }
    if (millivolts)
    {
        Ina219V.bus_mv_args.raw = v;
        protocore_ina219_bus_mv(work);
        *millivolts = Ina219V.value;
    }
    Ina219V.ok = EMBED_TRUE;
}

void protocore_ina219_read_shunt_uv(embed_u8 *work)
{
    embed_i32 *microvolts = Ina219V.read_shunt_uv_args.microvolts;

    embed_u16 v = 0;
    if (!rd16(work, INA219_REG_SHUNT, &v))
    {
        Ina219V.ok = EMBED_FALSE;
        return;
    }
    if (microvolts)
    {
        Ina219V.shunt_uv_args.raw = (embed_i16)v;
        protocore_ina219_shunt_uv(work);
        *microvolts = Ina219V.value;
    }
    Ina219V.ok = EMBED_TRUE;
}

void protocore_ina219_read_current_ua(embed_u8 *work)
{
    embed_i32 *microamps = Ina219V.read_current_ua_args.microamps;

    embed_u16 v = 0;
    if (!rd16(work, INA219_REG_CURRENT, &v))
    {
        Ina219V.ok = EMBED_FALSE;
        return;
    }
    if (microamps)
    {
        Ina219V.current_ua_args.raw = (embed_i16)v;
        Ina219V.current_ua_args.current_lsb_ua = dev_lsb_ua(work);
        protocore_ina219_current_ua(work);
        *microamps = Ina219V.value;
    }
    Ina219V.ok = EMBED_TRUE;
}

void protocore_ina219_read_power_uw(embed_u8 *work)
{
    embed_i32 *microwatts = Ina219V.read_power_uw_args.microwatts;

    embed_u16 v = 0;
    if (!rd16(work, INA219_REG_POWER, &v))
    {
        Ina219V.ok = EMBED_FALSE;
        return;
    }
    if (microwatts)
    {
        Ina219V.power_uw_args.raw = (embed_i16)v;
        Ina219V.power_uw_args.current_lsb_ua = dev_lsb_ua(work);
        protocore_ina219_power_uw(work);
        *microwatts = Ina219V.value;
    }
    Ina219V.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
Ina219Vars Ina219V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_INA219
