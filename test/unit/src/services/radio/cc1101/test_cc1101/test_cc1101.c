// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "services/radio/cc1101/cc1101.h"

#include <unity.h>

static embed_u8 cc1101_work[16]; // the borrow an entry takes; Cc1101 never reads it

typedef struct
{
    embed_u8 reg[0x30];
    embed_u8 version;
    embed_u8 rssi_raw;
    embed_u8 state;
    embed_u8 txfifo[66];
    embed_u8 txlen;
    embed_u8 rxfifo[70];
    embed_u8 rxcount;
    embed_u8 rxread;
    embed_u8 last_strobe;
} MockCC;
static MockCC g;

static void mock_spi(const embed_u8 *tx, embed_u8 *rx, embed_u8 len, void *)
{
    embed_u8 hdr = tx[0];
    embed_bool read = (hdr & 0x80) != 0;
    embed_bool burst = (hdr & 0x40) != 0;
    embed_u8 addr = hdr & 0x3F;
    rx[0] = (embed_u8)((g.state << 4) | (g.rxcount & 0x0F));

    if (addr <= 0x2E)
    {
        if (read)
        {
            for (embed_u8 i = 1; i < len; i++)
            {
                rx[i] = g.reg[(addr + (burst ? i - 1 : 0)) & 0x2F];
            }
        }
        else
        {
            for (embed_u8 i = 1; i < len; i++)
            {
                g.reg[(addr + (burst ? i - 1 : 0)) & 0x2F] = tx[i];
            }
        }
    }
    else if (addr >= 0x30 && addr <= 0x3D)
    {
        if (read && burst)
        {
            embed_u8 v = 0;
            if (addr == 0x31)
            {
                v = g.version;
            }
            else if (addr == 0x34)
            {
                v = g.rssi_raw;
            }
            else if (addr == 0x3B)
            {
                v = g.rxcount;
            }
            if (len > 1)
            {
                rx[1] = v;
            }
        }
        else
        {
            g.last_strobe = addr;
            if (addr == 0x34)
            {
                g.state = 1;
            }
            else if (addr == 0x35)
            {
                g.state = 2;
            }
            else if (addr == 0x36)
            {
                g.state = 0;
            }
            else if (addr == 0x3A)
            {
                g.rxcount = 0;
            }
            else if (addr == 0x3B)
            {
                g.txlen = 0;
            }
        }
    }
    else if (addr == 0x3F)
    {
        if (read)
        {
            for (embed_u8 i = 1; i < len; i++)
            {
                rx[i] = g.rxfifo[g.rxread++];
            }
        }
        else
        {
            g.txlen = (embed_u8)(len - 1);
            for (embed_u8 i = 1; i < len; i++)
            {
                g.txfifo[i - 1] = tx[i];
            }
        }
    }
}

static protocore_cc1101_bus g_bus = {mock_spi, EMBED_NULL};
static protocore_cc1101_bus g_bus_no_spi = {EMBED_NULL, EMBED_NULL};

static const protocore_cc1101_reg REGS[] = {{0x00, 0x29}, {0x08, 0x05}};

static protocore_cc1101_config default_cfg()
{
    protocore_cc1101_config c = {0};
    c.regs = REGS;
    c.nregs = 2;
    c.channel = 20;
    return c;
}

void setUp()
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g)));
    g.version = 0x14;
}
void tearDown()
{
}

void test_init_configures_and_detects(void)
{
    protocore_cc1101_config c = default_cfg();
    embed_bool cc1101_ok = Cc1101.init(cc1101_work, &g_bus, &c);
    TEST_ASSERT_TRUE(cc1101_ok);
    TEST_ASSERT_EQUAL_HEX8(0x30, g.last_strobe);
    TEST_ASSERT_EQUAL_HEX8(0x29, g.reg[0x00]);
    TEST_ASSERT_EQUAL_HEX8(0x05, g.reg[0x08]);
    TEST_ASSERT_EQUAL_UINT8(20, g.reg[0x0A]);
}

void test_init_fails_when_absent(void)
{
    g.version = 0x00;
    protocore_cc1101_config c = default_cfg();
    embed_bool cc1101_ok = Cc1101.init(cc1101_work, &g_bus, &c);
    TEST_ASSERT_FALSE(cc1101_ok);
    g.version = 0xFF;
    cc1101_ok = Cc1101.init(cc1101_work, &g_bus, &c);
    TEST_ASSERT_FALSE(cc1101_ok);
}

void test_send_writes_fifo_and_strobes_tx(void)
{
    const embed_u8 data[3] = {0xAA, 0xBB, 0xCC};
    embed_bool cc1101_ok = Cc1101.send(cc1101_work, &g_bus, data, 3);
    TEST_ASSERT_TRUE(cc1101_ok);
    TEST_ASSERT_EQUAL_UINT8(4, g.txlen);
    TEST_ASSERT_EQUAL_UINT8(3, g.txfifo[0]);
    TEST_ASSERT_EQUAL_MEMORY(data, g.txfifo + 1, 3);
    TEST_ASSERT_EQUAL_HEX8(0x35, g.last_strobe);
    TEST_ASSERT_EQUAL_UINT8(2, g.state);
}

void test_send_rejects_bad_len(void)
{
    const embed_u8 d[1] = {0};
    embed_bool cc1101_ok = Cc1101.send(cc1101_work, &g_bus, d, 0);
    TEST_ASSERT_FALSE(cc1101_ok);
    embed_u8 big[64] = {0};
    cc1101_ok = Cc1101.send(cc1101_work, &g_bus, big, 64);
    TEST_ASSERT_FALSE(cc1101_ok);
}

void test_tx_done(void)
{
    g.state = 2;
    embed_bool cc1101_ok = Cc1101.tx_done(cc1101_work, &g_bus);
    TEST_ASSERT_FALSE(cc1101_ok);
    g.state = 0;
    cc1101_ok = Cc1101.tx_done(cc1101_work, &g_bus);
    TEST_ASSERT_TRUE(cc1101_ok);
}

void test_set_rx(void)
{
    Cc1101.set_rx(cc1101_work, &g_bus);
    TEST_ASSERT_EQUAL_HEX8(0x34, g.last_strobe);
    TEST_ASSERT_EQUAL_UINT8(1, g.state);
}

void test_recv_reads_packet_and_rssi(void)
{

    embed_u8 payload[3] = {0x11, 0x22, 0x33};
    g.rxfifo[0] = 3;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g.rxfifo + 1), .src = (payload), .bytes = (3));
    g.rxfifo[4] = 0x50;
    g.rxfifo[5] = 0x80;
    g.rxcount = 6;
    g.rxread = 0;
    embed_u8 buf[16];
    embed_i16 rssi = 0;
    int cc1101_n = Cc1101.recv(cc1101_work, &g_bus, buf, EMBED_SIZEOF(buf), &rssi);
    int n = cc1101_n;
    TEST_ASSERT_EQUAL_INT(3, n);
    TEST_ASSERT_EQUAL_MEMORY(payload, buf, 3);
    TEST_ASSERT_EQUAL_INT16(-34, rssi);
}

void test_recv_empty(void)
{
    g.rxcount = 0;
    embed_u8 buf[16];
    int cc1101_n = Cc1101.recv(cc1101_work, &g_bus, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, cc1101_n);
}

void test_recv_truncates(void)
{
    g.rxfifo[0] = 4;
    for (int i = 0; i < 4; i++)
    {
        g.rxfifo[1 + i] = (embed_u8)(0x60 + i);
    }
    g.rxfifo[5] = 0x40;
    g.rxfifo[6] = 0x80;
    g.rxcount = 7;
    g.rxread = 0;
    embed_u8 buf[2];
    int cc1101_n = Cc1101.recv(cc1101_work, &g_bus, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    int n = cc1101_n;
    TEST_ASSERT_EQUAL_INT(2, n);
    TEST_ASSERT_EQUAL_HEX8(0x60, buf[0]);
    TEST_ASSERT_EQUAL_HEX8(0x61, buf[1]);
}

void test_rssi_decode(void)
{

    embed_i16 cc1101_value = Cc1101.rssi_dbm(cc1101_work, 0x50);
    TEST_ASSERT_EQUAL_INT16(-34, cc1101_value);
    cc1101_value = Cc1101.rssi_dbm(cc1101_work, 0x00);
    TEST_ASSERT_EQUAL_INT16(-74, cc1101_value);
    cc1101_value = Cc1101.rssi_dbm(cc1101_work, 0x80);
    TEST_ASSERT_EQUAL_INT16(-138, cc1101_value);
}

void test_send_guard_subconditions()
{
    embed_u8 data[8] = {0};
    embed_bool cc1101_ok = Cc1101.send(cc1101_work, EMBED_NULL, data, 8);
    TEST_ASSERT_FALSE(cc1101_ok);
    cc1101_ok = Cc1101.send(cc1101_work, &g_bus, EMBED_NULL, 8);
    TEST_ASSERT_FALSE(cc1101_ok);
    cc1101_ok = Cc1101.send(cc1101_work, &g_bus, data, 0);
    TEST_ASSERT_FALSE(cc1101_ok);
    cc1101_ok = Cc1101.send(cc1101_work, &g_bus, data, 64);
    TEST_ASSERT_FALSE(cc1101_ok);
    cc1101_ok = Cc1101.send(cc1101_work, &g_bus, data, 8);
    TEST_ASSERT_TRUE(cc1101_ok);
}

void test_init_null_args(void)
{
    protocore_cc1101_config c = default_cfg();
    embed_bool cc1101_ok = Cc1101.init(cc1101_work, EMBED_NULL, &c);
    TEST_ASSERT_FALSE(cc1101_ok);
    cc1101_ok = Cc1101.init(cc1101_work, &g_bus_no_spi, &c);
    TEST_ASSERT_FALSE(cc1101_ok);
    cc1101_ok = Cc1101.init(cc1101_work, &g_bus, EMBED_NULL);
    TEST_ASSERT_FALSE(cc1101_ok);
}

void test_init_no_regs(void)
{
    protocore_cc1101_config c = {0};
    c.regs = EMBED_NULL;
    c.nregs = 2;
    c.channel = 7;
    embed_bool cc1101_ok = Cc1101.init(cc1101_work, &g_bus, &c);
    TEST_ASSERT_TRUE(cc1101_ok);
    TEST_ASSERT_EQUAL_UINT8(7, g.reg[0x0A]);
}

void test_tx_done_null_args(void)
{
    embed_bool cc1101_ok = Cc1101.tx_done(cc1101_work, EMBED_NULL);
    TEST_ASSERT_FALSE(cc1101_ok);
    cc1101_ok = Cc1101.tx_done(cc1101_work, &g_bus_no_spi);
    TEST_ASSERT_FALSE(cc1101_ok);
}

void test_set_rx_null_args(void)
{
    g.last_strobe = 0xEE;
    Cc1101.set_rx(cc1101_work, EMBED_NULL);
    Cc1101.set_rx(cc1101_work, &g_bus_no_spi);
    TEST_ASSERT_EQUAL_HEX8(0xEE, g.last_strobe);
}

void test_recv_null_args(void)
{
    embed_u8 buf[16];
    embed_i16 rssi = 0;
    int cc1101_n = Cc1101.recv(cc1101_work, EMBED_NULL, buf, EMBED_SIZEOF(buf), &rssi);
    TEST_ASSERT_EQUAL_INT(-1, cc1101_n);
    cc1101_n = Cc1101.recv(cc1101_work, &g_bus_no_spi, buf, EMBED_SIZEOF(buf), &rssi);
    TEST_ASSERT_EQUAL_INT(-1, cc1101_n);
    cc1101_n = Cc1101.recv(cc1101_work, &g_bus, EMBED_NULL, EMBED_SIZEOF(buf), &rssi);
    TEST_ASSERT_EQUAL_INT(-1, cc1101_n);
}

void test_recv_bad_length(void)
{
    embed_u8 buf[16];

    g.rxfifo[0] = 0;
    g.rxcount = 1;
    g.rxread = 0;
    g.last_strobe = 0;
    int cc1101_n = Cc1101.recv(cc1101_work, &g_bus, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, cc1101_n);
    TEST_ASSERT_EQUAL_HEX8(0x3A, g.last_strobe);

    g.rxfifo[0] = 64;
    g.rxcount = 5;
    g.rxread = 0;
    g.last_strobe = 0;
    cc1101_n = Cc1101.recv(cc1101_work, &g_bus, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, cc1101_n);
    TEST_ASSERT_EQUAL_HEX8(0x3A, g.last_strobe);
}

void test_send_null_spi(void)
{
    const embed_u8 data[8] = {0};
    embed_bool cc1101_ok = Cc1101.send(cc1101_work, &g_bus_no_spi, data, 8);
    TEST_ASSERT_FALSE(cc1101_ok);
}
