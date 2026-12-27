// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nrf24.c
 * @brief nRF24L01+ driver - implementation.
 *
 * The nRF24L01+ command protocol (Nordic datasheet): every SPI transaction is a command
 * byte followed by data, and the STATUS register is shifted out on the first byte. Register
 * access is R_REGISTER (0x00 | reg) / W_REGISTER (0x20 | reg); payloads use R_RX_PAYLOAD /
 * W_TX_PAYLOAD. Host-testable with a mock; the RF link needs the module.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_NRF24

#include "services/radio/nrf24/nrf24.h"

// Commands.
#define CMD_R_REGISTER 0x00
#define CMD_W_REGISTER 0x20
#define CMD_R_RX_PAYLOAD 0x61
#define CMD_W_TX_PAYLOAD 0xA0
#define CMD_FLUSH_TX 0xE1
#define CMD_FLUSH_RX 0xE2
#define CMD_NOP 0xFF

// Registers.
#define REG_CONFIG 0x00
#define REG_EN_AA 0x01
#define REG_EN_RXADDR 0x02
#define REG_SETUP_AW 0x03
#define REG_SETUP_RETR 0x04
#define REG_RF_CH 0x05
#define REG_RF_SETUP 0x06
#define REG_STATUS 0x07
#define REG_RX_ADDR_P0 0x0A
#define REG_TX_ADDR 0x10
#define REG_RX_PW_P0 0x11

// CONFIG bits.
#define CFG_EN_CRC 0x08
#define CFG_CRCO 0x04
#define CFG_PWR_UP 0x02
#define CFG_PRIM_RX 0x01

// STATUS bits.
#define ST_RX_DR 0x40
#define ST_TX_DS 0x20
#define ST_RX_P_NO 0x0E // bits 3:1 = pipe of the payload at the RX FIFO head

static void reg_write(const nrf_bus *b, embed_u8 reg, embed_u8 val)
{
    embed_u8 tx[2] = {(embed_u8)(CMD_W_REGISTER | reg), val};
    embed_u8 rx[2];
    b->spi(tx, rx, 2, b->ctx);
}

static embed_u8 reg_read(const nrf_bus *b, embed_u8 reg)
{
    embed_u8 tx[2] = {(embed_u8)(CMD_R_REGISTER | reg), 0xFF};
    embed_u8 rx[2];
    b->spi(tx, rx, 2, b->ctx);
    return rx[1];
}

static void reg_write_buf(const nrf_bus *b, embed_u8 reg, const embed_u8 *buf, embed_u8 n)
{
    embed_u8 tx[6];
    embed_u8 rx[6];
    tx[0] = (embed_u8)(CMD_W_REGISTER | reg);
    for (embed_u8 i = 0; i < n; i++)
    {
        tx[1 + i] = buf[i];
    }
    b->spi(tx, rx, (embed_u8)(n + 1), b->ctx);
}

static embed_u8 status(const nrf_bus *b)
{
    embed_u8 tx[1] = {CMD_NOP};
    embed_u8 rx[1];
    b->spi(tx, rx, 1, b->ctx);
    return rx[0];
}

static void cmd(const nrf_bus *b, embed_u8 c)
{
    embed_u8 tx[1] = {c};
    embed_u8 rx[1];
    b->spi(tx, rx, 1, b->ctx);
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_bool protocore_nrf24_init(const embed_u8 *work, const nrf_bus *bus, const nrf_config *cfg)
{
    embed_bool ok = EMBED_FALSE;
    (void)work;

    if (!bus || !bus->spi || !bus->ce || !cfg || !cfg->address)
    {
        return EMBED_FALSE;
    }
    bus->ce(EMBED_FALSE, bus->ctx);

    reg_write(bus, REG_CONFIG, CFG_EN_CRC | CFG_CRCO); // power down, 16-bit CRC
    reg_write(bus, REG_RF_CH, cfg->channel);
    if (reg_read(bus, REG_RF_CH) != cfg->channel)
    {
        ok = EMBED_FALSE; // written value did not read back -> no chip on the bus
        return ok;
    }

    reg_write(bus, REG_SETUP_AW, 0x03);   // 5-byte addresses
    reg_write(bus, REG_EN_RXADDR, 0x01);  // enable pipe 0
    reg_write(bus, REG_EN_AA, 0x00);      // raw mode (no auto-ack)
    reg_write(bus, REG_SETUP_RETR, 0x00); // no auto-retransmit
    embed_u8 dr = 0x00;                   // 1 Mbps
    if (cfg->data_rate == 1)
    {
        dr = 0x08; // 2 Mbps
    }
    else if (cfg->data_rate == 2)
    {
        dr = 0x20; // 250 kbps
    }
    reg_write(bus, REG_RF_SETUP, (embed_u8)(dr | ((cfg->tx_power & 0x03) << 1)));
    reg_write(bus, REG_RX_PW_P0, PROTOCORE_NRF24_PAYLOAD);
    reg_write_buf(bus, REG_RX_ADDR_P0, cfg->address, 5);
    reg_write_buf(bus, REG_TX_ADDR, cfg->address, 5);

    cmd(bus, CMD_FLUSH_RX);
    cmd(bus, CMD_FLUSH_TX);
    reg_write(bus, REG_STATUS, ST_RX_DR | ST_TX_DS | 0x10); // clear all flags

    reg_write(bus, REG_CONFIG,
              CFG_EN_CRC | CFG_CRCO | CFG_PWR_UP); // power up (standby)
    return EMBED_TRUE;
}

embed_bool protocore_nrf24_send(const embed_u8 *work, const nrf_bus *bus, const embed_u8 *data, embed_u8 len)
{
    (void)work;

    if (!bus || !data || len == 0 || len > PROTOCORE_NRF24_PAYLOAD)
    {
        return EMBED_FALSE;
    }
    bus->ce(EMBED_FALSE, bus->ctx);
    reg_write(bus, REG_CONFIG,
              CFG_EN_CRC | CFG_CRCO | CFG_PWR_UP); // PRIM_RX = 0 -> PTX

    embed_u8 tx[1 + PROTOCORE_NRF24_PAYLOAD];
    embed_u8 rx[1 + PROTOCORE_NRF24_PAYLOAD];
    tx[0] = CMD_W_TX_PAYLOAD;
    for (embed_u8 i = 0; i < PROTOCORE_NRF24_PAYLOAD; i++)
    {
        tx[1 + i] = (i < len) ? data[i] : 0x00; // zero-pad to the static width
    }
    bus->spi(tx, rx, (embed_u8)(PROTOCORE_NRF24_PAYLOAD + 1), bus->ctx);

    bus->ce(EMBED_TRUE, bus->ctx); // key the transmit
    return EMBED_TRUE;
}

embed_bool protocore_nrf24_tx_done(const embed_u8 *work, const nrf_bus *bus)
{
    (void)work;

    if (!bus)
    {
        return EMBED_FALSE;
    }
    if (status(bus) & ST_TX_DS)
    {
        reg_write(bus, REG_STATUS, ST_TX_DS); // write-1-to-clear
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

void protocore_nrf24_set_rx(const embed_u8 *work, const nrf_bus *bus)
{
    (void)work;

    if (!bus)
    {
        return;
    }
    reg_write(bus, REG_CONFIG,
              CFG_EN_CRC | CFG_CRCO | CFG_PWR_UP | CFG_PRIM_RX); // PRX
    bus->ce(EMBED_TRUE, bus->ctx);
}

int protocore_nrf24_recv(const embed_u8 *work, const nrf_bus *bus, embed_u8 *buf, embed_u8 cap, embed_u8 *pipe)
{
    int n_result = 0;
    (void)work;

    if (!bus || !buf)
    {
        return -1;
    }
    embed_u8 st = status(bus);
    if (!(st & ST_RX_DR))
    {
        n_result = -1; // nothing received
        return n_result;
    }
    embed_u8 p = (embed_u8)((st & ST_RX_P_NO) >> 1);
    if (p > 5) // 0x07 = RX FIFO empty
    {
        reg_write(bus, REG_STATUS, ST_RX_DR);
        return -1;
    }
    embed_u8 tx[1 + PROTOCORE_NRF24_PAYLOAD];
    embed_u8 rx[1 + PROTOCORE_NRF24_PAYLOAD];
    tx[0] = CMD_R_RX_PAYLOAD;
    for (embed_u8 i = 0; i < PROTOCORE_NRF24_PAYLOAD; i++)
    {
        tx[1 + i] = 0xFF;
    }
    bus->spi(tx, rx, (embed_u8)(PROTOCORE_NRF24_PAYLOAD + 1), bus->ctx);

    embed_u8 n = (PROTOCORE_NRF24_PAYLOAD < cap) ? PROTOCORE_NRF24_PAYLOAD : cap;
    for (embed_u8 i = 0; i < n; i++)
    {
        buf[i] = rx[1 + i];
    }
    if (pipe)
    {
        *pipe = p;
    }
    reg_write(bus, REG_STATUS, ST_RX_DR); // clear
    return (int)n;
}

#endif // PROTOCORE_ENABLE_NRF24
