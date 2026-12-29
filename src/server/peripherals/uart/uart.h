// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file uart.h
 * @brief The one owner of the UART units for the peripheral drivers.
 *
 * The third sibling of i2c.h and spi.h, for the parts that speak a serial stream and not a
 * bus: the mmWave presence radars (LD2410, HMMD) and the interface bridge's UART targets. A unit
 * is a controller index, 0 upward. Which pins it runs on is a board fact. Thus the caller names
 * them and -1 leaves a pin at the unit's default.
 *
 * A driver reads what has arrived and not blocking on a byte count: ::protocore_uart_available
 * reports the depth of the driver's receive ring, and ::protocore_uart_read takes what is there up to
 * its timeout. Nothing here waits without a bound (SRC_LAW rule 5).
 *
 * The bodies compile wherever the platform states a bus.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_UART_H
#define PROTOCORE_UART_H

#include "config/platform/platform.h"

#include "protocore_config.h"

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_BUS

/** @brief Read timeout in milliseconds, for a driver that takes whatever arrived. */
#ifndef PROTOCORE_UART_TIMEOUT_MS
#define PROTOCORE_UART_TIMEOUT_MS 20u
#endif

/** @brief Bring up @p unit at @p baud, 8N1, on @p rx_pin / @p tx_pin (-1 = the unit's default). */
EMBED_INLINE embed_bool protocore_uart_begin(embed_u8 unit, embed_u32 baud, int rx_pin, int tx_pin)
{
    return protocore_platform_uart_begin(unit, baud, rx_pin, tx_pin) != 0;
}

/** @brief Write @p len bytes to @p unit. @return true if the driver took all of them. */
EMBED_INLINE embed_bool protocore_uart_write(embed_u8 unit, const embed_u8 *buf, embed_word len)
{
    return protocore_platform_uart_write(unit, buf, (embed_u32)len) == (int)len;
}

/**
 * @brief Take up to @p len bytes from @p unit's receive ring. The wait for them is @p wait_ms at most.
 * @return how many bytes were written into @p buf.
 */
EMBED_INLINE embed_word protocore_uart_read(embed_u8 unit, embed_u8 *buf, embed_word len, embed_u32 wait_ms)
{
    int n = protocore_platform_uart_read(unit, buf, (embed_u32)len, wait_ms);
    return n > 0 ? (embed_word)n : 0u;
}

/** @brief Bytes sitting in @p unit's receive ring. */
EMBED_INLINE embed_word protocore_uart_available(embed_u8 unit)
{
    return (embed_word)protocore_platform_uart_available(unit);
}

/** @brief Take one byte from @p unit. @return true if one was there. */
EMBED_INLINE embed_bool protocore_uart_read_byte(embed_u8 unit, embed_u8 *out)
{
    return protocore_uart_read(unit, out, 1, PROTOCORE_UART_TIMEOUT_MS) == 1u;
}

#else // no bus seam on this build

EMBED_INLINE embed_bool protocore_uart_begin(embed_u8 unit, embed_u32 baud, int rx_pin, int tx_pin)
{
    (void)unit;
    (void)baud;
    (void)rx_pin;
    (void)tx_pin;
    return EMBED_TRUE;
}

EMBED_INLINE embed_bool protocore_uart_write(embed_u8 unit, const embed_u8 *buf, embed_word len)
{
    (void)unit;
    (void)buf;
    (void)len;
    return EMBED_FALSE;
}

EMBED_INLINE embed_word protocore_uart_read(embed_u8 unit, embed_u8 *buf, embed_word len, embed_u32 wait_ms)
{
    (void)unit;
    (void)buf;
    (void)len;
    (void)wait_ms;
    return 0u;
}

EMBED_INLINE embed_word protocore_uart_available(embed_u8 unit)
{
    (void)unit;
    return 0u;
}

EMBED_INLINE embed_bool protocore_uart_read_byte(embed_u8 unit, embed_u8 *out)
{
    return protocore_uart_read(unit, out, 1, PROTOCORE_UART_TIMEOUT_MS) == 1u;
}

#endif // PROTOCORE_HAS_BUS

EMBED_END_DECLS

#endif // PROTOCORE_UART_H
