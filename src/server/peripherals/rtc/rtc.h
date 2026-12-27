// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_RTC_H
#define PROTOCORE_RTC_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file rtc.h
 * @brief I2C real-time-clock driver (DS1307 / DS3231) - a battery-backed time source.
 *
 * A DS1307 or DS3231 keeps the wall-clock time running from a coin cell when the ESP32 is off
 * or offline. This reads it (and can set it) over I2C, and plugs into the time-source chain so
 * `protocore_time_now()` - and the NTP server - can use it: GPS when locked, the RTC when GPS and
 * the internet are gone, upstream NTP otherwise. Both chips expose the same seven BCD time
 * registers at address 0x68. Thus one driver serves both. Zero heap; gated by PROTOCORE_ENABLE_RTC.
 *
 * The BCD <-> Unix-epoch conversion (12/24-hour, leap years, range validation) is pure and
 * host-tested; only the register read/write touches hardware, over the shared I2C bus owner.
 *
 * @c work is PROTOCORE_I2C_DEVICE_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#define RTC_REG_COUNT 7

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*regs_to_epoch)(const embed_u8 *, const embed_u8 *, embed_u32 *);
    void (*epoch_to_regs)(const embed_u8 *, embed_u32, embed_u8 *);
    embed_bool (*begin)(const embed_u8 *);
    embed_u32 (*read_epoch)(embed_u8 *);
    embed_bool (*set_epoch)(embed_u8 *, embed_u32);
} RtcNs;
PROTOCORE_NS_LAYOUT(RtcNs, regs_to_epoch, epoch_to_regs, begin, read_epoch, set_epoch);

/**
 * @brief Convert the 7 raw RTC time registers (BCD: sec, min, hour, dow, date, month, year) to
 * a Unix timestamp. Pure - no I2C. Handles both 24-hour and 12-hour (AM/PM) hour encodings and
 * masks the DS1307 clock-halt / DS3231 century bits.
 * @param work PROTOCORE_RTC_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param regs the 7 register bytes as read from register 0 RTC_REG_COUNT bytes
 * @param epoch out: seconds since 1970-01-01 UTC
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_rtc_regs_to_epoch(const embed_u8 *work, const embed_u8 *regs, embed_u32 *epoch);
/**
 * @brief Convert a Unix timestamp to the 7 RTC time registers (BCD, 24-hour). Pure - no I2C.
 * The call also fills the day-of-week register (1=Mon..7=Sun).
 * @param work PROTOCORE_RTC_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param epoch Epoch
 * @param regs RTC_REG_COUNT bytes
 */
void protocore_rtc_epoch_to_regs(const embed_u8 *work, embed_u32 epoch, embed_u8 *regs);
/**
 * @brief Initialize the I2C bus for the RTC. true; with no bus seam it is a .
 * @param work PROTOCORE_RTC_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_rtc_begin(const embed_u8 *work);
/**
 * @brief Read the current time from the RTC over I2C.
 * @param work PROTOCORE_RTC_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return seconds since 1970-01-01 UTC, or 0 if the RTC is absent / holds an invalid time.
 */
embed_u32 protocore_rtc_read_epoch(embed_u8 *work);
/**
 * @brief Set the RTC to epoch over I2C. true if the write succeeded.
 * @param work PROTOCORE_RTC_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param epoch Epoch
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_rtc_set_epoch(embed_u8 *work, embed_u32 epoch);
/**
 * @brief The RTC as a ::TimeSourceFn: protocore_rtc_read_epoch() over this module's own borrow.
 * @return the RTC's Unix time, or 0 when it cannot be read.
 */
embed_u32 protocore_rtc_time_source(void);

/**
 * @brief The PROTOCORE_I2C_DEVICE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_rtc_span(void);

/** @brief Module namespace. */
PROTOCORE_NS RtcNs Rtc PROTOCORE_UNUSED = {.regs_to_epoch = protocore_rtc_regs_to_epoch,
                                           .epoch_to_regs = protocore_rtc_epoch_to_regs,
                                           .begin = protocore_rtc_begin,
                                           .read_epoch = protocore_rtc_read_epoch,
                                           .set_epoch = protocore_rtc_set_epoch};

EMBED_END_DECLS

#endif // PROTOCORE_RTC_H
