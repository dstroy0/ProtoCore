// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rtc.c
 * @brief DS1307/DS3231 RTC driver - implementation. See rtc.h.
 *
 * The date math is H. Hinnant's proleptic-Gregorian days<->civil algorithms. Thus it is exact
 * for any date and needs no lookup tables or stdlib time functions.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_RTC

#if !PROTOCORE_HAS_BUS
#error "ProtoCore: PROTOCORE_ENABLE_RTC needs a bus master (an I2C master). Provide one in ports/<port>, or\
 turn the driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/rtc/rtc.h"

static int bcd2int(embed_u8 b)
{
    return (b >> 4) * 10 + (b & 0x0F);
}
static embed_u8 int2bcd(int v)
{
    return (embed_u8)(((v / 10) << 4) | (v % 10));
}

// Days from 1970-01-01 for a civil (y, m, d), and its inverse.
static long days_from_civil(int y, int m, int d)
{
    y -= m <= 2;
    long era = (y >= 0 ? y : y - 399) / 400;
    // feeds year = 2000 + bcd2int(r[6]) (embed_u8. Thus
    // bcd2int >= 0) minus at most 1 for m<=2. Thus y >= 1999
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153u * (unsigned)(m + (m > 2 ? -3 : 9)) + 2u) / 5u + (unsigned)d - 1u;
    unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097L + (long)doe - 719468L;
}
static void civil_from_days(long z, int *y, int *m, int *d)
{
    z += 719468;
    long era = (z >= 0 ? z : z - 146096) / 146097;
    // caller passes days = epoch/86400u, and epoch
    // is embed_u32 so days is always >= 0
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    long yy = (long)yoe + era * 400;
    unsigned doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    unsigned mp = (5u * doy + 2u) / 153u;
    *d = (int)(doy - (153u * mp + 2u) / 5u + 1u);
    *m = (int)(mp < 10 ? mp + 3 : mp - 9);
    *y = (int)(yy + (*m <= 2));
}

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_I2C_DEVICE_BORROW persistent bytes
} RtcOwnCtx;
static RtcOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(rtc_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_I2C_DEVICE_BORROW));
LocusCarcerum(rtc_span_site, MMGR_MINIMUM_SECURITY(rtc_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_rtc_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span =
            (embed_u8 *)protocore_plain_persist_from(&rtc_span_site.rtc_span_cells, PROTOCORE_I2C_DEVICE_BORROW);
    }
    return s_own.span;
}

embed_bool protocore_rtc_regs_to_epoch(const embed_u8 *work, const embed_u8 *regs, embed_u32 *epoch)
{
    (void)work;
    const embed_u8 *r = regs;

    if (!r || !epoch)
    {
        return EMBED_FALSE;
    }
    int sec = bcd2int(r[0] & 0x7F); // mask the DS1307 clock-halt bit
    int min = bcd2int(r[1] & 0x7F);
    int hour;
    if (r[2] & 0x40) // 12-hour mode
    {
        int h12 = bcd2int(r[2] & 0x1F);
        if (h12 < 1 || h12 > 12)
        {
            return EMBED_FALSE;
        }
        embed_bool pm = (r[2] & 0x20) != 0;
        hour = (h12 % 12) + (pm ? 12 : 0);
    }
    else
    {
        hour = bcd2int(r[2] & 0x3F);
    }
    int date = bcd2int(r[4] & 0x3F);
    int month = bcd2int(r[5] & 0x1F); // mask the DS3231 century bit
    int year = 2000 + bcd2int(r[6]);
    if (sec > 59 || min > 59 || hour > 23 || date < 1 || date > 31 || month < 1 || month > 12)
    {
        return EMBED_FALSE;
    }
    // int64: days*86400 exceeds a 32-bit long (Windows host and ESP32 both) past ~2038.
    embed_i64 t = (embed_i64)days_from_civil(year, month, date) * 86400 + hour * 3600 + min * 60 + sec;
    if (t < 0 || t > 0xFFFFFFFFLL)
    // is always >= 2000. Thus days_from_civil (and t) is always positive;
    // t > 0xFFFFFFFF (year rollover past 2106) is real and tested below
    {
        return EMBED_FALSE;
    }
    *epoch = (embed_u32)t;
    return EMBED_TRUE;
}

void protocore_rtc_epoch_to_regs(const embed_u8 *work, embed_u32 epoch, embed_u8 *regs)
{
    (void)work;
    embed_u8 *r = regs;

    long days = (long)(epoch / 86400u);
    int rem = (int)(epoch % 86400u);
    int y = 0;
    int m = 0;
    int d = 0;
    civil_from_days(days, &y, &m, &d);
    r[0] = int2bcd(rem % 60);
    r[1] = int2bcd((rem % 3600) / 60);
    r[2] = int2bcd(rem / 3600);                    // 24-hour mode (bit 6 clear)
    r[3] = (embed_u8)((((days % 7) + 3) % 7) + 1); // 1 = Mon .. 7 = Sun
    r[4] = int2bcd(d);
    r[5] = int2bcd(m);       // century bit clear
    r[6] = int2bcd(y % 100); // the part holds the last two digits of the year
}

// ---------------------------------------------------------------------------
// I2C binding
// ---------------------------------------------------------------------------

// All RTC I2C-binding state, owned by one instance (internal linkage): the bus frame, which is a
// register-pointer byte followed by the seven time registers. It is a member and not a local
// because a transfer is composed in place, and eight bytes is the widest this part moves.
typedef struct
{
    embed_u8 frame[1 + RTC_REG_COUNT];
} RtcCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define RTC_OFF_CTX 0u
EMBED_STATIC_ASSERT(RTC_OFF_CTX + EMBED_SIZEOF(RtcCtx) <= PROTOCORE_I2C_DEVICE_BORROW,
                    "PROTOCORE_I2C_DEVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(RTC_OFF_CTX % EMBED_ALIGNOF(RtcCtx) == 0,
                    "RTC_OFF_CTX is not a multiple of alignof(RtcCtx) - RTC_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define RTC_CTX(w)                                                                                                     \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const RtcCtx *)(const void *)((w) + RTC_OFF_CTX),                                           \
        default: (RtcCtx *)(void *)((w) + RTC_OFF_CTX))

embed_bool protocore_rtc_begin(const embed_u8 *work)
{
    (void)work;

    protocore_i2c_begin();
    return EMBED_TRUE;
}

embed_u32 protocore_rtc_read_epoch(embed_u8 *work)
{
    embed_u8 reg = 0x00; // register 0: seconds
    if (!protocore_i2c_write_read(PROTOCORE_RTC_I2C_ADDR, &reg, 1, RTC_CTX(work)->frame, RTC_REG_COUNT))
    {
        return 0;
    }
    embed_u32 e = 0;
    embed_bool rtc_ok = Rtc.regs_to_epoch(work, RTC_CTX(work)->frame, &e);
    return rtc_ok ? e : 0;
}

embed_bool protocore_rtc_set_epoch(embed_u8 *work, embed_u32 epoch)
{

    RTC_CTX(work)->frame[0] = 0x00; // point at register 0, then the seven registers follow it
    Rtc.epoch_to_regs(work, epoch, &RTC_CTX(work)->frame[1]);
    return protocore_i2c_write(PROTOCORE_RTC_I2C_ADDR, RTC_CTX(work)->frame, EMBED_SIZEOF(RTC_CTX(work)->frame));
}

embed_u32 protocore_rtc_time_source(void)
{
    return Rtc.read_epoch(protocore_rtc_span());
}

#endif // PROTOCORE_ENABLE_RTC
