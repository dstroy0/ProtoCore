// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mpr121.c
 * @brief NXP MPR121 capacitive-touch codec - implementation. See mpr121.h.
 *
 * The bring-up register values are the NXP AN3944 / reference defaults (rising/falling/touched
 * filter constants, CONFIG1 0x10, CONFIG2 0x20), with per-electrode touch/release thresholds
 * and an electrode-config (ECR) that enables the electrodes with baseline tracking.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_MPR121

#if !PROTOCORE_HAS_BUS
#error "ProtoCore: PROTOCORE_ENABLE_MPR121 needs a bus master (an I2C master). Provide one in ports/<port>, or\
 turn the driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "memoria_operor/memoria_operor.h"
#include "server/clock/clock.h"        // pcdelay
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/mpr121/mpr121.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_MPR121_BORROW persistent bytes
} Mpr121OwnCtx;
static Mpr121OwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(mpr121_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MPR121_BORROW));
LocusCarcerum(mpr121_span_site, MMGR_MINIMUM_SECURITY(mpr121_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_mpr121_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&mpr121_span_site.mpr121_span_cells, PROTOCORE_MPR121_BORROW);
    }
    return s_own.borrow;
}

void protocore_mpr121_build_init(const embed_u8 *work);
void protocore_mpr121_touched(const embed_u8 *work);
void protocore_mpr121_word10(const embed_u8 *work);

void protocore_mpr121_touched(const embed_u8 *work)
{
    (void)work;
    embed_u8 status_lo = Mpr121V.touched_args.status_lo;
    embed_u8 status_hi = Mpr121V.touched_args.status_hi;

    Mpr121V.value = (embed_u16)(((embed_u16)status_lo | ((embed_u16)status_hi << 8)) & 0x0FFF);
}

void protocore_mpr121_is_touched(const embed_u8 *work)
{
    (void)work;
    embed_u16 electrode_bits = Mpr121V.is_touched_args.electrode_bits;
    embed_u8 e = Mpr121V.is_touched_args.e;

    Mpr121V.ok = e < MPR121_ELECTRODES && (electrode_bits & (embed_u16)(1u << e)) != 0;
}

void protocore_mpr121_proximity(const embed_u8 *work)
{
    (void)work;
    embed_u8 status_hi = Mpr121V.proximity_args.status_hi;

    Mpr121V.ok = (status_hi & 0x10) != 0; // status bit 12
}

void protocore_mpr121_overcurrent(const embed_u8 *work)
{
    (void)work;
    embed_u8 status_hi = Mpr121V.overcurrent_args.status_hi;

    Mpr121V.ok = (status_hi & 0x80) != 0; // status bit 15
}

void protocore_mpr121_word10(const embed_u8 *work)
{
    (void)work;
    embed_u8 lsb = Mpr121V.word10_args.lsb;
    embed_u8 msb = Mpr121V.word10_args.msb;

    Mpr121V.value = (embed_u16)(((embed_u16)lsb | ((embed_u16)msb << 8)) & 0x03FF);
}

void protocore_mpr121_build_init(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Mpr121V.build_init_args.buf;
    embed_word cap = Mpr121V.build_init_args.cap;
    embed_u8 n = Mpr121V.build_init_args.n_electrodes;
    embed_u8 touch_thr = Mpr121V.build_init_args.touch_thr;
    embed_u8 release_thr = Mpr121V.build_init_args.release_thr;

    if (!buf || n == 0 || n > MPR121_ELECTRODES)
    {
        Mpr121V.n = 0;
        return;
    }
    // Reset, ECR-stop, then the rising / falling / touched baseline-filter defaults.
    static const embed_u8 fixed[] = {
        0x80, 0x63,             // soft reset
        0x5E, 0x00,             // ECR = stop (config only allowed while stopped)
        0x2B, 0x01, 0x2C, 0x01, // MHDR, NHDR
        0x2D, 0x0E, 0x2E, 0x00, // NCLR, FDLR
        0x2F, 0x01, 0x30, 0x05, // MHDF, NHDF
        0x31, 0x01, 0x32, 0x00, // NCLF, FDLF
        0x33, 0x00, 0x34, 0x00, // NHDT, NCLT
        0x35, 0x00,             // FDLT
    };
    EMBED_STATIC_ASSERT(EMBED_SIZEOF(fixed) + (MPR121_ELECTRODES * 4u) + 8u <= MPR121_INIT_MAX,
                        "MPR121_INIT_MAX must cover the setup of each electrode");
    embed_word need = EMBED_SIZEOF(fixed) + (embed_word)n * 4 + 8;
    if (cap < need)
    {
        Mpr121V.n = 0;
        return;
    }
    embed_word i = EMBED_SIZEOF(fixed);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = fixed, .bytes = EMBED_SIZEOF(fixed));
    for (embed_u8 e = 0; e < n; e++)
    {
        buf[i++] = (embed_u8)(0x41 + 2 * e); // touch threshold reg
        buf[i++] = touch_thr;
        buf[i++] = (embed_u8)(0x42 + 2 * e); // release threshold reg
        buf[i++] = release_thr;
    }
    buf[i++] = 0x5B;
    buf[i++] = 0x00; // debounce
    buf[i++] = 0x5C;
    buf[i++] = 0x10; // CONFIG1
    buf[i++] = 0x5D;
    buf[i++] = 0x20; // CONFIG2
    buf[i++] = 0x5E;
    buf[i++] = (embed_u8)(0x80 | n); // ECR: CL=baseline tracking, ELE_EN=n (written last)
    Mpr121V.n = i;
}

// ---------------------------------------------------------------------------
// I2C binding
// ---------------------------------------------------------------------------

// All MPR121 I2C-binding state, owned by one instance (internal linkage): the device address, the
// register-pair frame, and the bring-up sequence buffer. Thus it is one named owner, unreachable
// from any other translation unit. Both buffers are members and not locals because a transfer
// is composed in place: a write is one register byte and its value, and the bring-up sequence is
// the register/value pairs protocore_mpr121_build_init lays down.
typedef struct
{
    embed_u8 addr;
    embed_u8 frame[2];
    embed_u8 init[MPR121_INIT_MAX];
} Mpr121Ctx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define MPR121_OFF_CTX 0u
EMBED_STATIC_ASSERT(MPR121_OFF_CTX + EMBED_SIZEOF(Mpr121Ctx) <= PROTOCORE_MPR121_BORROW,
                    "PROTOCORE_MPR121_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(MPR121_OFF_CTX % EMBED_ALIGNOF(Mpr121Ctx) == 0,
                    "MPR121_OFF_CTX is not a multiple of alignof(Mpr121Ctx) - MPR121_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define MPR121_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const Mpr121Ctx *)(const void *)((w) + MPR121_OFF_CTX),                                     \
        default: (Mpr121Ctx *)(void *)((w) + MPR121_OFF_CTX))

// Zero is "no address set yet", which is the default address - stated here and not on the
// declaration so the context carries no initializer and can live in a borrow that arrives zeroed.
// begin() applies the same default to the address it is handed.
static embed_u8 dev_addr(embed_u8 *work)
{
    return MPR121_CTX(work)->addr ? MPR121_CTX(work)->addr : (embed_u8)PROTOCORE_MPR121_I2C_ADDR;
}

static embed_bool wr(embed_u8 *work, embed_u8 reg, embed_u8 val)
{
    MPR121_CTX(work)->frame[0] = reg;
    MPR121_CTX(work)->frame[1] = val;
    return protocore_i2c_write(dev_addr(work), MPR121_CTX(work)->frame, EMBED_SIZEOF(MPR121_CTX(work)->frame));
}

static embed_bool rd(embed_u8 *work, embed_u8 reg, embed_u8 *out, embed_u8 n)
{
    return protocore_i2c_write_read(dev_addr(work), &reg, 1, out, n);
}

void protocore_mpr121_begin(embed_u8 *work)
{
    embed_u8 addr = Mpr121V.begin_args.addr;

    MPR121_CTX(work)->addr = addr ? addr : (embed_u8)PROTOCORE_MPR121_I2C_ADDR;
    protocore_i2c_begin();
    Mpr121V.build_init_args.buf = MPR121_CTX(work)->init;
    Mpr121V.build_init_args.cap = EMBED_SIZEOF(MPR121_CTX(work)->init);
    Mpr121V.build_init_args.n_electrodes = MPR121_ELECTRODES;
    Mpr121V.build_init_args.touch_thr = PROTOCORE_MPR121_TOUCH_THRESHOLD;
    Mpr121V.build_init_args.release_thr = PROTOCORE_MPR121_RELEASE_THRESHOLD;
    protocore_mpr121_build_init(work);
    const embed_word n = Mpr121V.n; // never 0: the buffer has room for each electrode
    if (!wr(work, MPR121_CTX(work)->init[0], MPR121_CTX(work)->init[1])) // soft reset first; then let the chip settle
    {
        Mpr121V.ok = EMBED_FALSE;
        return;
    }
    pcdelay(1);
    for (embed_word i = 2; i + 1 < n; i += 2)
    {
        if (!wr(work, MPR121_CTX(work)->init[i], MPR121_CTX(work)->init[i + 1]))
        {
            Mpr121V.ok = EMBED_FALSE;
            return;
        }
    }
    Mpr121V.ok = EMBED_TRUE;
}

void protocore_mpr121_read_touched(embed_u8 *work)
{

    if (!rd(work, 0x00, MPR121_CTX(work)->frame, 2))
    {
        Mpr121V.value = 0;
        return;
    }
    Mpr121V.touched_args.status_lo = MPR121_CTX(work)->frame[0];
    Mpr121V.touched_args.status_hi = MPR121_CTX(work)->frame[1];
    protocore_mpr121_touched(work);
}

void protocore_mpr121_read_filtered(embed_u8 *work)
{
    embed_u8 e = Mpr121V.read_filtered_args.e;

    if (e >= MPR121_ELECTRODES)
    {
        Mpr121V.value = 0;
        return;
    }
    if (!rd(work, (embed_u8)(0x04 + 2 * e), MPR121_CTX(work)->frame, 2))
    {
        Mpr121V.value = 0;
        return;
    }
    Mpr121V.word10_args.lsb = MPR121_CTX(work)->frame[0];
    Mpr121V.word10_args.msb = MPR121_CTX(work)->frame[1];
    protocore_mpr121_word10(work);
}

/** @brief The operands and the outcome. */
Mpr121Vars Mpr121V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MPR121
