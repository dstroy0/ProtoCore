// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ads1115.c
 * @brief TI ADS1115 16-bit ADC codec - implementation. See ads1115.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_ADS1115

#if !PROTOCORE_HAS_BUS
#error "ProtoCore: PROTOCORE_ENABLE_ADS1115 needs a bus master (an I2C master). Provide one in ports/<port>, or\
 turn the driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "endian/endian.h"             // magna_extremitas.wr / magna_extremitas.rd: the registers are big-endian
#include "server/clock/clock.h"        // pcdelay
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/ads1115/ads1115.h"
#include "server/peripherals/i2c/i2c.h"

EMBED_BEGIN_DECLS

// Config-register field values (per the ADS1115 datasheet).
static const embed_u16 OS_SINGLE = 0x8000;   // start a single conversion
static const embed_u16 MUX_SINGLE0 = 0x4000; // single-ended AIN0; AINx = this | (channel << 12)
static const embed_u16 MODE_SINGLE = 0x0100; // single-shot
static const embed_u16 COMP_DISABLE = 0x0003;

// PGA bits and the matching full-scale range in microvolts, indexed by gain code.
static const embed_u16 PGA_BITS[6] = {0x0000, 0x0200, 0x0400, 0x0600, 0x0800, 0x0A00};
static const embed_i32 FSR_UV[6] = {6144000, 4096000, 2048000, 1024000, 512000, 256000};

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_I2C_DEVICE_BORROW persistent bytes
} Ads1115OwnCtx;
static Ads1115OwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ads1115_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_I2C_DEVICE_BORROW));
LocusCarcerum(ads1115_span_site, MMGR_MINIMUM_SECURITY(ads1115_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ads1115_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&ads1115_span_site.ads1115_span_cells,
                                                                PROTOCORE_I2C_DEVICE_BORROW);
    }
    return s_own.borrow;
}

void protocore_ads1115_config_single(const embed_u8 *work);
void protocore_ads1115_raw_to_uv(const embed_u8 *work);
void protocore_ads1115_read_raw(embed_u8 *work);

void protocore_ads1115_config_single(const embed_u8 *work)
{
    (void)work;
    embed_u8 channel = Ads1115V.config_single_args.channel;
    embed_u8 gain = Ads1115V.config_single_args.gain;
    embed_u8 dr = Ads1115V.config_single_args.dr;

    if (channel > 3)
    {
        channel = 0;
    }
    if (gain > ADS1115_GAIN_16)
    {
        gain = (embed_u8)PROTOCORE_ADS1115_GAIN;
    }
    if (dr > ADS1115_DR_860)
    {
        dr = (embed_u8)PROTOCORE_ADS1115_DR;
    }
    embed_u16 cfg = OS_SINGLE;
#if PROTOCORE_ADS1115_DIFFERENTIAL
    cfg |= (embed_u16)((embed_u16)channel << 12); // differential pair: MUX 0=AIN0-1, 1=AIN0-3, 2=AIN1-3, 3=AIN2-3
#else
    cfg |= (embed_u16)(MUX_SINGLE0 | ((embed_u16)channel << 12)); // single-ended AINx
#endif
    cfg |= PGA_BITS[gain];
    cfg |= MODE_SINGLE;
    cfg |= (embed_u16)((embed_u16)dr << 5); // data-rate bits [7:5]
    cfg |= COMP_DISABLE;
    Ads1115V.word = cfg;
}

void protocore_ads1115_raw_to_uv(const embed_u8 *work)
{
    (void)work;
    embed_i16 raw = Ads1115V.raw_to_uv_args.raw;
    embed_u8 gain = Ads1115V.raw_to_uv_args.gain;

    if (gain > ADS1115_GAIN_16)
    {
        gain = (embed_u8)PROTOCORE_ADS1115_GAIN;
    }
    Ads1115V.uv = (embed_i32)((embed_i64)raw * FSR_UV[gain] / 32768);
}

// ---------------------------------------------------------------------------
// I2C binding
// ---------------------------------------------------------------------------

// All ADS1115 I2C-binding state, owned by one instance (internal linkage): the device address and
// the bus frame. Thus it is one named owner, unreachable from any other translation unit. The frame
// is a member and not a local because a transfer is composed in place, and three bytes is the
// widest this part moves, a register byte plus a 16-bit register value.
typedef struct
{
    embed_u8 addr;
    embed_u8 frame[3];
} Ads1115Ctx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define ADS1115_OFF_CTX 0u
EMBED_STATIC_ASSERT(ADS1115_OFF_CTX + EMBED_SIZEOF(Ads1115Ctx) <= PROTOCORE_I2C_DEVICE_BORROW,
                    "PROTOCORE_I2C_DEVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    ADS1115_OFF_CTX % EMBED_ALIGNOF(Ads1115Ctx) == 0,
    "ADS1115_OFF_CTX is not a multiple of alignof(Ads1115Ctx) - ADS1115_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define ADS1115_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const Ads1115Ctx *)(const void *)((w) + ADS1115_OFF_CTX),                                   \
        default: (Ads1115Ctx *)(void *)((w) + ADS1115_OFF_CTX))

// Zero is "no address set yet", which is the default address - stated here and not on the
// declaration so the context carries no initializer and can live in a borrow that arrives zeroed.
// begin() applies the same default to the address it is handed.
static embed_u8 dev_addr(embed_u8 *work)
{
    return ADS1115_CTX(work)->addr ? ADS1115_CTX(work)->addr : (embed_u8)PROTOCORE_ADS1115_I2C_ADDR;
}

static embed_bool wr16(embed_u8 *work, embed_u8 reg, embed_u16 v)
{
    ADS1115_CTX(work)->frame[0] = reg;
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = &ADS1115_CTX(work)->frame[1], .val = v,
                     .width = MMGR_ENDIAN_16);
    return protocore_i2c_write(dev_addr(work), ADS1115_CTX(work)->frame, EMBED_SIZEOF(ADS1115_CTX(work)->frame));
}

static embed_bool rd16(embed_u8 *work, embed_u8 reg, embed_u16 *v)
{
    if (!protocore_i2c_write_read(dev_addr(work), &reg, 1, ADS1115_CTX(work)->frame, 2))
    {
        return EMBED_FALSE;
    }
    *v =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ADS1115_CTX(work)->frame, .width = MMGR_ENDIAN_16);
    return EMBED_TRUE;
}

void protocore_ads1115_begin(embed_u8 *work)
{
    embed_u8 addr = Ads1115V.begin_args.addr;

    ADS1115_CTX(work)->addr = addr ? addr : (embed_u8)PROTOCORE_ADS1115_I2C_ADDR;
    protocore_i2c_begin();
    Ads1115V.ok = EMBED_TRUE;
}

void protocore_ads1115_read_raw(embed_u8 *work)
{
    (void)work;
    embed_u8 channel = Ads1115V.read_raw_args.channel;
    embed_u8 gain = Ads1115V.read_raw_args.gain;
    embed_i16 *raw = Ads1115V.read_raw_args.raw;

    if (!raw)
    {
        Ads1115V.ok = EMBED_FALSE;
        return;
    }
    EMBED_STATIC_ASSERT(PROTOCORE_ADS1115_DR <= ADS1115_DR_860, "PROTOCORE_ADS1115_DR must be a data rate, 0 to 7");
    const embed_u8 dr = PROTOCORE_ADS1115_DR;
    Ads1115V.config_single_args.channel = channel;
    Ads1115V.config_single_args.gain = gain;
    Ads1115V.config_single_args.dr = dr;
    protocore_ads1115_config_single(work);
    if (!wr16(work, ADS1115_REG_CONFIG, Ads1115V.word))
    {
        Ads1115V.ok = EMBED_FALSE;
        return;
    }
    // Single-shot conversion time tracks the data rate (~1000/SPS ms); wait it out plus a 1 ms margin.
    static const embed_u16 protocore_ads1115_sps[8] = {8, 16, 32, 64, 128, 250, 475, 860};
    pcdelay(1000u / protocore_ads1115_sps[dr] + 1);
    embed_u16 v = 0;
    if (!rd16(work, ADS1115_REG_CONVERSION, &v))
    {
        Ads1115V.ok = EMBED_FALSE;
        return;
    }
    *raw = (embed_i16)v;
    Ads1115V.ok = EMBED_TRUE;
}

void protocore_ads1115_read_uv(embed_u8 *work)
{
    (void)work;
    embed_u8 channel = Ads1115V.read_uv_args.channel;
    embed_u8 gain = Ads1115V.read_uv_args.gain;
    embed_i32 *microvolts = Ads1115V.read_uv_args.microvolts;

    embed_i16 raw = 0;
    Ads1115V.read_raw_args.channel = channel;
    Ads1115V.read_raw_args.gain = gain;
    Ads1115V.read_raw_args.raw = &raw;
    protocore_ads1115_read_raw(work);
    if (!Ads1115V.ok)
    {
        Ads1115V.ok = EMBED_FALSE;
        return;
    }
    if (microvolts)
    {
        Ads1115V.raw_to_uv_args.raw = raw;
        Ads1115V.raw_to_uv_args.gain = gain;
        protocore_ads1115_raw_to_uv(work);
        *microvolts = Ads1115V.uv;
    }
    Ads1115V.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
Ads1115Vars Ads1115V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ADS1115
