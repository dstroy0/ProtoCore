// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file spi.h
 * @brief The one owner of the shared SPI bus for the peripheral drivers.
 *
 * The sibling of i2c.h, for the drivers whose part is on SPI and not I2C (the interface
 * bridge, the W5500 Ethernet, the radio modules). They share one bus and bring it up through
 * these verbs. The pins come from PROTOCORE_SPI_MOSI_PIN / PROTOCORE_SPI_MISO_PIN / PROTOCORE_SPI_SCLK_PIN (default
 * -1 = the platform's default host pins). Re-begin is idempotent. Thus per-driver calls are
 * harmless.
 *
 * SPI is symmetric: every clock shifts a bit out and a bit in. Thus one transfer verb covers the
 * three shapes a driver needs. Pass a null @p rx to discard what comes back (a write), a null
 * @p tx to clock zeros out (a read), or both to exchange.
 *
 * ::protocore_spi_txn runs at the configured clock, bit order and mode; ::protocore_spi_txn_at names its own,
 * which is what a bus carrying parts with different timing needs.
 *
 * ::protocore_spi_txn_ext adds the framing a flash, a display controller or an ADC front end expects: a
 * command, an address, dummy clocks, and a data phase one, two or four bits wide. The controller
 * drives each phase. Thus the data buffer holds data alone.
 *
 * Chip select is the caller's: which pin selects a part is a board fact, and a driver often holds
 * it across several transfers. ::protocore_spi_cs_idle / ::protocore_spi_cs_select / ::protocore_spi_cs_release drive
 * it through the GPIO seam.
 *
 * The bodies compile wherever the platform states a bus.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SPI_H
#define PROTOCORE_SPI_H

#include "config/platform/platform.h"

#include "protocore_config.h"

/** @brief Bus clock for the shared peripheral bus; 1 MHz is safe on every part on it. */
#ifndef PROTOCORE_SPI_HZ
#define PROTOCORE_SPI_HZ 1000000u
#endif

/** @brief Clock polarity and phase, as SPI mode 0..3. Mode 0 is what these parts use. */
#ifndef PROTOCORE_SPI_MODE
#define PROTOCORE_SPI_MODE 0u
#endif

/** @brief Controller the plain verbs drive. */
#ifndef PROTOCORE_SPI_HOST
#define PROTOCORE_SPI_HOST 0u
#endif

/** @brief Third and fourth data lines, for a quad-width bus; -1 leaves the bus single or dual. */
#ifndef PROTOCORE_SPI_QUADWP_PIN
#define PROTOCORE_SPI_QUADWP_PIN (-1)
#endif
#ifndef PROTOCORE_SPI_QUADHD_PIN
#define PROTOCORE_SPI_QUADHD_PIN (-1)
#endif

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_BUS

/** @brief Bring up @p host on the given pins; -1 on quadwp / quadhd leaves the bus single or dual. */
EMBED_INLINE embed_bool protocore_spi_begin_on(embed_u8 host, int mosi, int miso, int sclk, int quadwp, int quadhd)
{
    return protocore_platform_spi_begin(host, mosi, miso, sclk, quadwp, quadhd) != 0;
}

/** @brief Bring up the shared SPI bus on the PROTOCORE_SPI_*_PIN pins (-1 = default). */
EMBED_INLINE embed_bool protocore_spi_begin(void)
{
    return protocore_spi_begin_on((embed_u8)PROTOCORE_SPI_HOST, PROTOCORE_SPI_MOSI_PIN, PROTOCORE_SPI_MISO_PIN,
                                  PROTOCORE_SPI_SCLK_PIN, PROTOCORE_SPI_QUADWP_PIN, PROTOCORE_SPI_QUADHD_PIN);
}

/**
 * @brief Clock @p len bytes on @p host at @p hz, @p bit_order and @p mode, shifting @p tx out and
 *        @p rx in. A null @p rx discards the inbound bits; a null @p tx clocks zeros out.
 */
EMBED_INLINE embed_bool protocore_spi_txn_on(embed_u8 host, embed_u32 hz, embed_u8 bit_order, embed_u8 mode,
                                             const embed_u8 *tx, embed_u8 *rx, embed_word len)
{
    return protocore_platform_spi_txn(host, hz, bit_order, mode, tx, rx, (embed_u32)len) != 0;
}

/** @brief Clock @p len bytes on the shared bus at @p hz, @p bit_order and @p mode. */
EMBED_INLINE embed_bool protocore_spi_txn_at(embed_u32 hz, embed_u8 bit_order, embed_u8 mode, const embed_u8 *tx,
                                             embed_u8 *rx, embed_word len)
{
    return protocore_spi_txn_on((embed_u8)PROTOCORE_SPI_HOST, hz, bit_order, mode, tx, rx, len);
}

/**
 * @brief Clock @p len bytes, shifting @p tx out and @p rx in.
 *
 * A null @p rx discards the inbound bits; a null @p tx clocks zeros out.
 */
EMBED_INLINE embed_bool protocore_spi_txn(const embed_u8 *tx, embed_u8 *rx, embed_word len)
{
    return protocore_spi_txn_at(PROTOCORE_SPI_HZ, PROTOCORE_SPI_MSBFIRST, (embed_u8)PROTOCORE_SPI_MODE, tx, rx, len);
}

/** @brief Clock @p len bytes out, discarding what shifts back. */
EMBED_INLINE embed_bool protocore_spi_write(const embed_u8 *tx, embed_word len)
{
    return protocore_spi_txn(tx, EMBED_NULL, len);
}

/** @brief Clock @p len zero bytes out, keeping what shifts back. */
EMBED_INLINE embed_bool protocore_spi_read(embed_u8 *rx, embed_word len)
{
    return protocore_spi_txn(EMBED_NULL, rx, len);
}

/**
 * @brief A framed transfer on @p host: a @p cmd_bits command, an @p addr_bits address,
 *        @p dummy_bits idle clocks, then @p len data bytes at @p lanes bits per clock.
 *
 * A zero bit count omits that phase. @p lanes is PROTOCORE_SPI_LANES_1, _2 or _4.
 */
EMBED_INLINE embed_bool protocore_spi_txn_ext_on(embed_u8 host, embed_u32 hz, embed_u8 bit_order, embed_u8 mode,
                                                 embed_u16 cmd, embed_u8 cmd_bits, embed_u32 addr, embed_u8 addr_bits,
                                                 embed_u8 dummy_bits, embed_u8 lanes, const embed_u8 *tx, embed_u8 *rx,
                                                 embed_word len)
{
    return protocore_platform_spi_txn_ext(host, hz, bit_order, mode, cmd, cmd_bits, addr, addr_bits, dummy_bits, lanes,
                                          tx, rx, (embed_u32)len) != 0;
}

/** @brief A framed transfer on the shared bus at the configured clock, bit order and mode. */
EMBED_INLINE embed_bool protocore_spi_txn_ext(embed_u16 cmd, embed_u8 cmd_bits, embed_u32 addr, embed_u8 addr_bits,
                                              embed_u8 dummy_bits, embed_u8 lanes, const embed_u8 *tx, embed_u8 *rx,
                                              embed_word len)
{
    return protocore_spi_txn_ext_on((embed_u8)PROTOCORE_SPI_HOST, PROTOCORE_SPI_HZ, PROTOCORE_SPI_MSBFIRST,
                                    (embed_u8)PROTOCORE_SPI_MODE, cmd, cmd_bits, addr, addr_bits, dummy_bits, lanes, tx,
                                    rx, len);
}

/** @brief Drive @p pin as an output at the deselected level, which is how a part is left idle. */
EMBED_INLINE void protocore_spi_cs_idle(embed_u8 pin)
{
    protocore_platform_gpio_mode(pin, PROTOCORE_GPIO_OUT);
    protocore_platform_gpio_write(pin, PROTOCORE_GPIO_HIGH);
}

/** @brief Pull @p pin low, selecting the part for the transfers that follow. */
EMBED_INLINE void protocore_spi_cs_select(embed_u8 pin)
{
    protocore_platform_gpio_write(pin, PROTOCORE_GPIO_LOW);
}

/** @brief Let @p pin back high, deselecting the part. */
EMBED_INLINE void protocore_spi_cs_release(embed_u8 pin)
{
    protocore_platform_gpio_write(pin, PROTOCORE_GPIO_HIGH);
}

#else // no bus seam

EMBED_INLINE embed_bool protocore_spi_begin_on(embed_u8 host, int mosi, int miso, int sclk, int quadwp, int quadhd)
{
    (void)host;
    (void)mosi;
    (void)miso;
    (void)sclk;
    (void)quadwp;
    (void)quadhd;
    return EMBED_TRUE;
}

EMBED_INLINE embed_bool protocore_spi_begin(void)
{
    return EMBED_TRUE;
}

EMBED_INLINE embed_bool protocore_spi_txn_on(embed_u8 host, embed_u32 hz, embed_u8 bit_order, embed_u8 mode,
                                             const embed_u8 *tx, embed_u8 *rx, embed_word len)
{
    (void)host;
    (void)hz;
    (void)bit_order;
    (void)mode;
    (void)tx;
    (void)rx;
    (void)len;
    return EMBED_FALSE;
}

EMBED_INLINE embed_bool protocore_spi_txn_at(embed_u32 hz, embed_u8 bit_order, embed_u8 mode, const embed_u8 *tx,
                                             embed_u8 *rx, embed_word len)
{
    return protocore_spi_txn_on((embed_u8)PROTOCORE_SPI_HOST, hz, bit_order, mode, tx, rx, len);
}

EMBED_INLINE embed_bool protocore_spi_txn(const embed_u8 *tx, embed_u8 *rx, embed_word len)
{
    return protocore_spi_txn_at(PROTOCORE_SPI_HZ, PROTOCORE_SPI_MSBFIRST, (embed_u8)PROTOCORE_SPI_MODE, tx, rx, len);
}

EMBED_INLINE embed_bool protocore_spi_write(const embed_u8 *tx, embed_word len)
{
    return protocore_spi_txn(tx, EMBED_NULL, len);
}

EMBED_INLINE embed_bool protocore_spi_read(embed_u8 *rx, embed_word len)
{
    return protocore_spi_txn(EMBED_NULL, rx, len);
}

EMBED_INLINE embed_bool protocore_spi_txn_ext_on(embed_u8 host, embed_u32 hz, embed_u8 bit_order, embed_u8 mode,
                                                 embed_u16 cmd, embed_u8 cmd_bits, embed_u32 addr, embed_u8 addr_bits,
                                                 embed_u8 dummy_bits, embed_u8 lanes, const embed_u8 *tx, embed_u8 *rx,
                                                 embed_word len)
{
    (void)host;
    (void)hz;
    (void)bit_order;
    (void)mode;
    (void)cmd;
    (void)cmd_bits;
    (void)addr;
    (void)addr_bits;
    (void)dummy_bits;
    (void)lanes;
    (void)tx;
    (void)rx;
    (void)len;
    return EMBED_FALSE;
}

EMBED_INLINE embed_bool protocore_spi_txn_ext(embed_u16 cmd, embed_u8 cmd_bits, embed_u32 addr, embed_u8 addr_bits,
                                              embed_u8 dummy_bits, embed_u8 lanes, const embed_u8 *tx, embed_u8 *rx,
                                              embed_word len)
{
    (void)cmd;
    (void)cmd_bits;
    (void)addr;
    (void)addr_bits;
    (void)dummy_bits;
    (void)lanes;
    (void)tx;
    (void)rx;
    (void)len;
    return EMBED_FALSE;
}

EMBED_INLINE void protocore_spi_cs_idle(embed_u8 pin)
{
    (void)pin;
}

EMBED_INLINE void protocore_spi_cs_select(embed_u8 pin)
{
    (void)pin;
}

EMBED_INLINE void protocore_spi_cs_release(embed_u8 pin)
{
    (void)pin;
}

#endif // PROTOCORE_HAS_BUS

EMBED_END_DECLS

#endif // PROTOCORE_SPI_H
