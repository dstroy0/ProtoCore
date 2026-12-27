// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file i2c.h
 * @brief The one owner of the shared I2C bus for the peripheral drivers.
 *
 * The sensor / peripheral drivers (RTC, SHT3x, MPR121, ADS1115, INA219, PCA9685, VL53L0X,
 * LDC1614, FDC2214) share one bus and bring it up through these verbs. The pins come from
 * PROTOCORE_I2C_SDA_PIN / PROTOCORE_I2C_SCL_PIN (default -1 = the platform default GPIO 21 / 22). Re-begin
 * is idempotent. Thus per-driver calls are harmless.
 *
 * This covers the master half of the protocol. The three transfer shapes a driver reaches for are
 * a write, a read, and a register read, which is a write and a read joined by a repeated start.
 * The rest of what the bus can express is here too: a bus scan, an address probe, the general
 * call, 10-bit addressing, a per-transfer clock, and recovery of a bus a device is holding low.
 *
 * Every verb has a plain form on the default bus (PROTOCORE_I2C_BUS) and an `_on` form naming a
 * controller. Thus a board with two I2C controllers drives both through one owner.
 *
 * An address is 7-bit unless it is wrapped in ::PROTOCORE_I2C_ADDR10, which selects the 10-bit form.
 *
 * The bodies compile wherever the platform states a bus.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_I2C_H
#define PROTOCORE_I2C_H

#include "config/platform/platform.h"

#include "protocore_config.h"

/** @brief Bus clock for the shared peripheral bus; 100 kHz standard mode. */
#ifndef PROTOCORE_I2C_HZ
#define PROTOCORE_I2C_HZ 100000u
#endif

/** @brief Per-transfer timeout in milliseconds. */
#ifndef PROTOCORE_I2C_TIMEOUT_MS
#define PROTOCORE_I2C_TIMEOUT_MS 50u
#endif

/** @brief Controller the plain verbs drive. */
#ifndef PROTOCORE_I2C_BUS
#define PROTOCORE_I2C_BUS 0u
#endif

/** @brief Standard-mode, fast-mode and fast-mode-plus bus clocks. */
#define PROTOCORE_I2C_HZ_STANDARD 100000u
#define PROTOCORE_I2C_HZ_FAST 400000u
#define PROTOCORE_I2C_HZ_FAST_PLUS 1000000u

/** @brief Wrap a 10-bit address so a transfer verb puts the two-byte form on the wire. */
#define PROTOCORE_I2C_ADDR10(a) ((embed_u16)(PROTOCORE_I2C_ADDR_10BIT | ((a) & PROTOCORE_I2C_ADDR_MASK)))

/** @brief Lowest and highest 7-bit addresses a scan reports; 0x00 - 0x07 and 0x78 - 0x7F are reserved. */
#define PROTOCORE_I2C_SCAN_FIRST 0x08u
#define PROTOCORE_I2C_SCAN_LAST 0x77u

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_BUS

/** @brief Bring up @p bus on @p sda / @p scl at @p hz (-1 on a pin = the platform default). */
EMBED_INLINE embed_bool protocore_i2c_begin_on(embed_u8 bus, int sda, int scl, embed_u32 hz)
{
    return protocore_platform_i2c_begin(bus, sda, scl, hz) != 0;
}

/** @brief Bring up the shared I2C bus on PROTOCORE_I2C_SDA_PIN / PROTOCORE_I2C_SCL_PIN (-1 = default). */
EMBED_INLINE embed_bool protocore_i2c_begin(void)
{
    return protocore_i2c_begin_on((embed_u8)PROTOCORE_I2C_BUS, PROTOCORE_I2C_SDA_PIN, PROTOCORE_I2C_SCL_PIN,
                                  PROTOCORE_I2C_HZ);
}

/** @brief Write @p len bytes to @p addr on @p bus, closing with a stop. */
EMBED_INLINE embed_bool protocore_i2c_write_on(embed_u8 bus, embed_u16 addr, const embed_u8 *buf, embed_word len)
{
    return protocore_platform_i2c_write(bus, addr, buf, (embed_u32)len, PROTOCORE_I2C_TIMEOUT_MS) != 0;
}

/** @brief Write @p len bytes to @p addr, closing with a stop. */
EMBED_INLINE embed_bool protocore_i2c_write(embed_u16 addr, const embed_u8 *buf, embed_word len)
{
    return protocore_i2c_write_on((embed_u8)PROTOCORE_I2C_BUS, addr, buf, len);
}

/** @brief Read @p len bytes from @p addr on @p bus. */
EMBED_INLINE embed_bool protocore_i2c_read_on(embed_u8 bus, embed_u16 addr, embed_u8 *buf, embed_word len)
{
    return protocore_platform_i2c_read(bus, addr, buf, (embed_u32)len, PROTOCORE_I2C_TIMEOUT_MS) != 0;
}

/** @brief Read @p len bytes from @p addr. */
EMBED_INLINE embed_bool protocore_i2c_read(embed_u16 addr, embed_u8 *buf, embed_word len)
{
    return protocore_i2c_read_on((embed_u8)PROTOCORE_I2C_BUS, addr, buf, len);
}

/** @brief Write @p wlen bytes to @p addr on @p bus, then read @p rlen back through a repeated start. */
EMBED_INLINE embed_bool protocore_i2c_write_read_on(embed_u8 bus, embed_u16 addr, const embed_u8 *w, embed_word wlen,
                                                    embed_u8 *r, embed_word rlen)
{
    return protocore_platform_i2c_write_read(bus, addr, w, (embed_u32)wlen, r, (embed_u32)rlen,
                                             PROTOCORE_I2C_TIMEOUT_MS) != 0;
}

/** @brief Write @p wlen bytes, then read @p rlen back in the same transaction (repeated start). */
EMBED_INLINE embed_bool protocore_i2c_write_read(embed_u16 addr, const embed_u8 *w, embed_word wlen, embed_u8 *r,
                                                 embed_word rlen)
{
    return protocore_i2c_write_read_on((embed_u8)PROTOCORE_I2C_BUS, addr, w, wlen, r, rlen);
}

/** @brief Run @p bus at @p hz from here on. */
EMBED_INLINE embed_bool protocore_i2c_set_clock_on(embed_u8 bus, embed_u32 hz)
{
    return protocore_platform_i2c_set_clock(bus, hz) != 0;
}

/** @brief Run the shared bus at @p hz from here on; a part slower than the bus needs this. */
EMBED_INLINE embed_bool protocore_i2c_set_clock(embed_u32 hz)
{
    return protocore_i2c_set_clock_on((embed_u8)PROTOCORE_I2C_BUS, hz);
}

/** @brief Address @p addr on @p bus and stop. @return true if a device drove ACK. */
EMBED_INLINE embed_bool protocore_i2c_probe_on(embed_u8 bus, embed_u16 addr)
{
    return protocore_platform_i2c_probe(bus, addr, PROTOCORE_I2C_TIMEOUT_MS) != 0;
}

/** @brief Address @p addr and stop. @return true if a device drove ACK. */
EMBED_INLINE embed_bool protocore_i2c_probe(embed_u16 addr)
{
    return protocore_i2c_probe_on((embed_u8)PROTOCORE_I2C_BUS, addr);
}

/**
 * @brief Probe every non-reserved 7-bit address on @p bus, writing those that answered into
 *        @p out (caller-owned, @p cap entries).
 * @return how many answered, which is how many entries of @p out were written.
 */
EMBED_INLINE embed_word protocore_i2c_scan_on(embed_u8 bus, embed_u8 *out, embed_word cap)
{
    embed_word n = 0;
    embed_u16 a = PROTOCORE_I2C_SCAN_FIRST;
    while (a <= PROTOCORE_I2C_SCAN_LAST && n < cap)
    {
        if (protocore_i2c_probe_on(bus, a))
        {
            out[n] = (embed_u8)a;
            n++;
        }
        a++;
    }
    return n;
}

/** @brief Probe every non-reserved 7-bit address on the shared bus into @p out. */
EMBED_INLINE embed_word protocore_i2c_scan(embed_u8 *out, embed_word cap)
{
    return protocore_i2c_scan_on((embed_u8)PROTOCORE_I2C_BUS, out, cap);
}

/** @brief Write @p len bytes to address 0x00 on @p bus, which every device answers. */
EMBED_INLINE embed_bool protocore_i2c_general_call_on(embed_u8 bus, const embed_u8 *buf, embed_word len)
{
    return protocore_i2c_write_on(bus, PROTOCORE_I2C_GENERAL_CALL, buf, len);
}

/** @brief Write @p len bytes to the general call address, which every device on the bus answers. */
EMBED_INLINE embed_bool protocore_i2c_general_call(const embed_u8 *buf, embed_word len)
{
    return protocore_i2c_general_call_on((embed_u8)PROTOCORE_I2C_BUS, buf, len);
}

/** @brief Clock @p bus until the device holding SDA low releases it, then drive a stop. */
EMBED_INLINE embed_bool protocore_i2c_recover_on(embed_u8 bus, int sda, int scl)
{
    return protocore_platform_i2c_recover(bus, sda, scl) != 0;
}

/** @brief Free the shared bus from a device holding SDA low. @return true if SDA came back high. */
EMBED_INLINE embed_bool protocore_i2c_recover(void)
{
    return protocore_i2c_recover_on((embed_u8)PROTOCORE_I2C_BUS, PROTOCORE_I2C_SDA_PIN, PROTOCORE_I2C_SCL_PIN);
}

#else // no bus seam on this build

EMBED_INLINE embed_bool protocore_i2c_begin_on(embed_u8 bus, int sda, int scl, embed_u32 hz)
{
    (void)bus;
    (void)sda;
    (void)scl;
    (void)hz;
    return EMBED_TRUE;
}

EMBED_INLINE embed_bool protocore_i2c_begin(void)
{
    return EMBED_TRUE;
}

EMBED_INLINE embed_bool protocore_i2c_write_on(embed_u8 bus, embed_u16 addr, const embed_u8 *buf, embed_word len)
{
    (void)bus;
    (void)addr;
    (void)buf;
    (void)len;
    return EMBED_FALSE;
}

EMBED_INLINE embed_bool protocore_i2c_write(embed_u16 addr, const embed_u8 *buf, embed_word len)
{
    return protocore_i2c_write_on((embed_u8)PROTOCORE_I2C_BUS, addr, buf, len);
}

EMBED_INLINE embed_bool protocore_i2c_read_on(embed_u8 bus, embed_u16 addr, embed_u8 *buf, embed_word len)
{
    (void)bus;
    (void)addr;
    (void)buf;
    (void)len;
    return EMBED_FALSE;
}

EMBED_INLINE embed_bool protocore_i2c_read(embed_u16 addr, embed_u8 *buf, embed_word len)
{
    return protocore_i2c_read_on((embed_u8)PROTOCORE_I2C_BUS, addr, buf, len);
}

EMBED_INLINE embed_bool protocore_i2c_write_read_on(embed_u8 bus, embed_u16 addr, const embed_u8 *w, embed_word wlen,
                                                    embed_u8 *r, embed_word rlen)
{
    (void)bus;
    (void)addr;
    (void)w;
    (void)wlen;
    (void)r;
    (void)rlen;
    return EMBED_FALSE;
}

EMBED_INLINE embed_bool protocore_i2c_write_read(embed_u16 addr, const embed_u8 *w, embed_word wlen, embed_u8 *r,
                                                 embed_word rlen)
{
    return protocore_i2c_write_read_on((embed_u8)PROTOCORE_I2C_BUS, addr, w, wlen, r, rlen);
}

EMBED_INLINE embed_bool protocore_i2c_set_clock_on(embed_u8 bus, embed_u32 hz)
{
    (void)bus;
    (void)hz;
    return EMBED_TRUE;
}

EMBED_INLINE embed_bool protocore_i2c_set_clock(embed_u32 hz)
{
    (void)hz;
    return EMBED_TRUE;
}

EMBED_INLINE embed_bool protocore_i2c_probe_on(embed_u8 bus, embed_u16 addr)
{
    (void)bus;
    (void)addr;
    return EMBED_FALSE;
}

EMBED_INLINE embed_bool protocore_i2c_probe(embed_u16 addr)
{
    return protocore_i2c_probe_on((embed_u8)PROTOCORE_I2C_BUS, addr);
}

EMBED_INLINE embed_word protocore_i2c_scan_on(embed_u8 bus, embed_u8 *out, embed_word cap)
{
    embed_word n = 0;
    for (embed_u16 a = PROTOCORE_I2C_SCAN_FIRST; a <= PROTOCORE_I2C_SCAN_LAST && n < cap; a++)
    {
        if (protocore_i2c_probe_on(bus, a))
        {
            out[n] = (embed_u8)a;
            n++;
        }
    }
    return n;
}

EMBED_INLINE embed_word protocore_i2c_scan(embed_u8 *out, embed_word cap)
{
    return protocore_i2c_scan_on((embed_u8)PROTOCORE_I2C_BUS, out, cap);
}

EMBED_INLINE embed_bool protocore_i2c_general_call_on(embed_u8 bus, const embed_u8 *buf, embed_word len)
{
    return protocore_i2c_write_on(bus, PROTOCORE_I2C_GENERAL_CALL, buf, len);
}

EMBED_INLINE embed_bool protocore_i2c_general_call(const embed_u8 *buf, embed_word len)
{
    return protocore_i2c_general_call_on((embed_u8)PROTOCORE_I2C_BUS, buf, len);
}

EMBED_INLINE embed_bool protocore_i2c_recover_on(embed_u8 bus, int sda, int scl)
{
    (void)bus;
    (void)sda;
    (void)scl;
    return EMBED_FALSE;
}

EMBED_INLINE embed_bool protocore_i2c_recover(void)
{
    return EMBED_FALSE;
}

#endif // PROTOCORE_HAS_BUS

EMBED_END_DECLS

#endif // PROTOCORE_I2C_H
