// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file cc1101.c
 * @brief CC1101 sub-GHz radio driver (see cc1101.h).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_CC1101

#include "services/radio/cc1101/cc1101.h"

// SPI header bits.
static const embed_u8 READ = 0x80;
static const embed_u8 BURST = 0x40;

// Register / strobe / FIFO addresses.
static const embed_u8 REG_CHANNR = 0x0A;
static const embed_u8 STROBE_SRES = 0x30; ///< reset chip.
static const embed_u8 STROBE_SRX = 0x34;  ///< enable RX.
static const embed_u8 STROBE_STX = 0x35;  ///< enable TX.
static const embed_u8 STROBE_SIDLE = 0x36;
static const embed_u8 STROBE_SFRX = 0x3A; ///< flush RX FIFO.
static const embed_u8 STROBE_SFTX = 0x3B; ///< flush TX FIFO.
static const embed_u8 STAT_VERSION = 0x31;
static const embed_u8 STAT_RXBYTES = 0x3B;
static const embed_u8 FIFO = 0x3F;

// The chip status byte's state field (bits 6-4).
static const embed_u8 STATE_IDLE = 0;

static void write_reg(const protocore_cc1101_bus *b, embed_u8 addr, embed_u8 val)
{
    embed_u8 tx[2] = {addr, val}; // header = address (write, single), then value
    embed_u8 rx[2] = {0, 0};
    b->spi(tx, rx, 2, b->ctx);
}

static embed_u8 read_reg(const protocore_cc1101_bus *b, embed_u8 addr, embed_bool status)
{
    // Status registers (0x30-0x3D) require the burst bit to distinguish them from strobes.
    embed_u8 hdr = (embed_u8)(addr | READ | (status ? BURST : 0));
    embed_u8 tx[2] = {hdr, 0};
    embed_u8 rx[2] = {0, 0};
    b->spi(tx, rx, 2, b->ctx);
    return rx[1];
}

static void strobe(const protocore_cc1101_bus *b, embed_u8 cmd)
{
    embed_u8 tx[1] = {cmd};
    embed_u8 rx[1] = {0};
    b->spi(tx, rx, 1, b->ctx);
}

static embed_u8 status_byte(const protocore_cc1101_bus *b)
{
    embed_u8 tx[1] = {(embed_u8)(0x3D | READ | BURST)}; // SNOP as a read returns the status byte
    embed_u8 rx[1] = {0};
    b->spi(tx, rx, 1, b->ctx);
    return rx[0];
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_i16 protocore_cc1101_rssi_dbm(const embed_u8 *work, embed_u8 raw)
{
    (void)work;

    // TI CC1101 datasheet: dBm = (raw >= 128 ? (raw - 256) : raw) / 2 - 74.
    embed_i16 r = raw >= 128 ? (embed_i16)raw - 256 : (embed_i16)raw;
    return (embed_i16)(r / 2 - 74);
}

embed_bool protocore_cc1101_init(const embed_u8 *work, const protocore_cc1101_bus *bus,
                                 const protocore_cc1101_config *cfg)
{
    embed_bool ok = EMBED_FALSE;
    (void)work;

    if (!bus || !bus->spi || !cfg)
    {
        return EMBED_FALSE;
    }
    strobe(bus, STROBE_SRES);
    for (embed_word i = 0; i < cfg->nregs && cfg->regs; i++)
    {
        write_reg(bus, cfg->regs[i].addr, cfg->regs[i].value);
    }
    write_reg(bus, REG_CHANNR, cfg->channel);
    embed_u8 ver = read_reg(bus, STAT_VERSION, EMBED_TRUE);
    ok = ver != 0x00 && ver != 0xFF; // a floating bus reads all-0 or all-1
    return ok;
}

embed_bool protocore_cc1101_send(const embed_u8 *work, const protocore_cc1101_bus *bus, const embed_u8 *data,
                                 embed_u8 len)
{
    (void)work;

    if (!bus || !bus->spi || !data || len == 0 || len > 63)
    {
        return EMBED_FALSE;
    }
    strobe(bus, STROBE_SIDLE);
    strobe(bus, STROBE_SFTX);
    // Burst-write the FIFO: header, length byte, payload.
    embed_u8 tx[65];
    embed_u8 rx[65];
    tx[0] = (embed_u8)(FIFO | BURST);
    tx[1] = len;
    for (embed_u8 i = 0; i < len; i++)
    {
        tx[2 + i] = data[i];
    }
    bus->spi(tx, rx, (embed_u8)(2 + len), bus->ctx);
    strobe(bus, STROBE_STX);
    return EMBED_TRUE;
}

embed_bool protocore_cc1101_tx_done(const embed_u8 *work, const protocore_cc1101_bus *bus)
{
    (void)work;

    if (!bus || !bus->spi)
    {
        return EMBED_FALSE;
    }
    embed_u8 st = (embed_u8)((status_byte(bus) >> 4) & 0x07);
    return st == STATE_IDLE;
}

void protocore_cc1101_set_rx(const embed_u8 *work, const protocore_cc1101_bus *bus)
{
    (void)work;

    if (!bus || !bus->spi)
    {
        return;
    }
    strobe(bus, STROBE_SIDLE);
    strobe(bus, STROBE_SFRX);
    strobe(bus, STROBE_SRX);
}

int protocore_cc1101_recv(const embed_u8 *work, const protocore_cc1101_bus *bus, embed_u8 *buf, embed_u8 cap,
                          embed_i16 *rssi_dbm)
{
    if (!bus || !bus->spi || !buf)
    {
        return -1;
    }
    embed_u8 rxbytes = (embed_u8)(read_reg(bus, STAT_RXBYTES, EMBED_TRUE) & 0x7F); // low 7 bits = count
    if (rxbytes == 0)
    {
        return -1;
    }
    embed_u8 len = read_reg(bus, FIFO, EMBED_FALSE); // variable-length: leading length byte
    if (len == 0 || len > 63)
    {
        strobe(bus, STROBE_SFRX); // corrupt length: flush and bail
        return -1;
    }
    // Burst-read payload + 2 appended status bytes (RSSI, LQI/CRC).
    embed_u8 tx[66];
    embed_u8 rx[66];
    embed_u8 n = (embed_u8)(len + 2);
    tx[0] = (embed_u8)(FIFO | READ | BURST);
    for (embed_u8 i = 0; i < n; i++)
    {
        tx[1 + i] = 0;
    }
    bus->spi(tx, rx, (embed_u8)(1 + n), bus->ctx);
    if (rssi_dbm)
    {
        embed_i16 cc1101_value = Cc1101.rssi_dbm(work, rx[1 + len]);
        *rssi_dbm = cc1101_value; // first appended status byte is raw RSSI
    }
    embed_u8 out = len < cap ? len : cap;
    for (embed_u8 i = 0; i < out; i++)
    {
        buf[i] = rx[1 + i];
    }
    return out;
}

#endif // PROTOCORE_ENABLE_CC1101
