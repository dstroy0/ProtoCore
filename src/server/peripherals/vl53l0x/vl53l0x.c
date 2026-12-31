// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file vl53l0x.c
 * @brief VL53L0X time-of-flight ranging codec + ESP32 binding (see vl53l0x.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_VL53L0X

#if !PROTOCORE_HAS_BUS
#error "ProtoCore: PROTOCORE_ENABLE_VL53L0X needs a bus master (an I2C master). Provide one in ports/<port>, or\
 turn the driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/vl53l0x/vl53l0x.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_I2C_DEVICE_BORROW persistent bytes
} Vl53l0xOwnCtx;
static Vl53l0xOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(vl53l0x_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_I2C_DEVICE_BORROW));
LocusCarcerum(vl53l0x_span_site, MMGR_MINIMUM_SECURITY(vl53l0x_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_vl53l0x_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&vl53l0x_span_site.vl53l0x_span_cells,
                                                                PROTOCORE_I2C_DEVICE_BORROW);
    }
    return s_own.borrow;
}

void protocore_vl53l0x_range_mm(const embed_u8 *work);
void protocore_vl53l0x_range_status(const embed_u8 *work);
void protocore_vl53l0x_range_valid(const embed_u8 *work);

void protocore_vl53l0x_range_mm(const embed_u8 *work)
{
    (void)work;
    embed_u8 hi = Vl53l0xV.range_mm_args.hi;
    embed_u8 lo = Vl53l0xV.range_mm_args.lo;

    Vl53l0xV.mm = (embed_u16)((hi << 8) | lo);
}

void protocore_vl53l0x_data_ready(const embed_u8 *work)
{
    (void)work;
    embed_u8 interrupt_status = Vl53l0xV.data_ready_args.interrupt_status;

    Vl53l0xV.ok = (interrupt_status & 0x07) != 0;
}

void protocore_vl53l0x_range_status(const embed_u8 *work)
{
    (void)work;
    embed_u8 range_status_reg = Vl53l0xV.range_status_args.range_status_reg;

    Vl53l0xV.status = (embed_u8)((range_status_reg >> 3) & 0x0F);
}

void protocore_vl53l0x_range_valid(const embed_u8 *work)
{
    embed_u8 range_status_reg = Vl53l0xV.range_valid_args.range_status_reg;

    Vl53l0xV.range_status_args.range_status_reg = range_status_reg;
    protocore_vl53l0x_range_status(work);
    Vl53l0xV.ok = Vl53l0xV.status == VL53L0X_RANGE_VALID;
}

// All VL53L0X I2C-binding state, owned by one instance (internal linkage): the device address, the
// register-pair frame, and the result block. Thus it is one named owner, unreachable from any other
// translation unit. Both buffers are members and not locals because a transfer is composed in
// place: a write is one register byte and its value, and a range read is the twelve result
// registers from RESULT_RANGE_STATUS onward.
typedef struct
{
    embed_u8 addr;
    embed_u8 frame[2];
    embed_u8 result[12];
} Vl53l0xCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define VL53L0X_OFF_CTX 0u
EMBED_STATIC_ASSERT(VL53L0X_OFF_CTX + EMBED_SIZEOF(Vl53l0xCtx) <= PROTOCORE_I2C_DEVICE_BORROW,
                    "PROTOCORE_I2C_DEVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    VL53L0X_OFF_CTX % EMBED_ALIGNOF(Vl53l0xCtx) == 0,
    "VL53L0X_OFF_CTX is not a multiple of alignof(Vl53l0xCtx) - VL53L0X_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define VL53L0X_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const Vl53l0xCtx *)(const void *)((w) + VL53L0X_OFF_CTX),                                   \
        default: (Vl53l0xCtx *)(void *)((w) + VL53L0X_OFF_CTX))

// Zero is "no address set yet", which is the address the part answers to out of reset - stated
// here and not on the declaration so the context carries no initializer and can live in a
// borrow that arrives zeroed. begin() applies the same default to the address it is handed.
static embed_u8 dev_addr(embed_u8 *work)
{
    return VL53L0X_CTX(work)->addr ? VL53L0X_CTX(work)->addr : (embed_u8)PROTOCORE_VL53L0X_I2C_ADDR;
}

static embed_bool w8(embed_u8 *work, embed_u8 reg, embed_u8 val)
{
    VL53L0X_CTX(work)->frame[0] = reg;
    VL53L0X_CTX(work)->frame[1] = val;
    return protocore_i2c_write(dev_addr(work), VL53L0X_CTX(work)->frame, EMBED_SIZEOF(VL53L0X_CTX(work)->frame));
}

static embed_bool r8(embed_u8 *work, embed_u8 reg, embed_u8 *val)
{
    return protocore_i2c_write_read(dev_addr(work), &reg, 1, val, 1);
}

static embed_bool rn(embed_u8 *work, embed_u8 reg, embed_u8 *buf, embed_u8 n)
{
    return protocore_i2c_write_read(dev_addr(work), &reg, 1, buf, n);
}

void protocore_vl53l0x_begin(embed_u8 *work)
{
    embed_u8 addr = Vl53l0xV.begin_args.addr;

    protocore_i2c_begin();
    VL53L0X_CTX(work)->addr = addr ? addr : (embed_u8)PROTOCORE_VL53L0X_I2C_ADDR;
    embed_u8 id = 0;
    if (!r8(work, VL53L0X_REG_IDENTIFICATION_MODEL_ID, &id) || id != VL53L0X_MODEL_ID)
    {
        Vl53l0xV.ok = EMBED_FALSE;
        return;
    }
    Vl53l0xV.ok = w8(work, VL53L0X_REG_SYSRANGE_START, 0x02); // continuous back-to-back ranging
}

void protocore_vl53l0x_read_mm(embed_u8 *work)
{
    embed_u16 *mm = Vl53l0xV.read_mm_args.mm;

    if (!mm)
    {
        Vl53l0xV.ok = EMBED_FALSE;
        return;
    }
    // The read fills irq and the test reads it. Thus the two are separate statements: staged above
    // the transfer, data_ready would run on the byte from before it.
    embed_u8 irq = 0;
    if (!r8(work, VL53L0X_REG_RESULT_INTERRUPT_STATUS, &irq))
    {
        Vl53l0xV.ok = EMBED_FALSE;
        return;
    }
    Vl53l0xV.data_ready_args.interrupt_status = irq;
    protocore_vl53l0x_data_ready(work);
    if (!Vl53l0xV.ok)
    {
        Vl53l0xV.ok = EMBED_FALSE;
        return;
    }
    if (!rn(work, VL53L0X_REG_RESULT_RANGE_STATUS, VL53L0X_CTX(work)->result,
            (embed_u8)EMBED_SIZEOF(VL53L0X_CTX(work)->result)))
    {
        Vl53l0xV.ok = EMBED_FALSE;
        return;
    }
    Vl53l0xV.range_valid_args.range_status_reg = VL53L0X_CTX(work)->result[0];
    protocore_vl53l0x_range_valid(work);
    embed_bool valid = Vl53l0xV.ok;
    Vl53l0xV.range_mm_args.hi = VL53L0X_CTX(work)->result[10];
    Vl53l0xV.range_mm_args.lo = VL53L0X_CTX(work)->result[11];
    protocore_vl53l0x_range_mm(work);
    *mm = Vl53l0xV.mm; // distance at RESULT_RANGE_STATUS + 10/11
    (void)w8(work, VL53L0X_REG_SYSTEM_INTERRUPT_CLEAR, 0x01);
    Vl53l0xV.ok = valid;
}

/** @brief The operands and the outcome. */
Vl53l0xVars Vl53l0xV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_VL53L0X
