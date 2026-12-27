// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "services/radio/nrf24/nrf24.h"

#include <unity.h>

static embed_u8 nrf24_work[16]; // the borrow an entry takes; Nrf24 never reads it

typedef struct
{
    embed_u8 reg[32];
    embed_u8 rx_addr_p0[5];
    embed_u8 tx_addr[5];
    embed_u8 rx_payload[32];
    embed_u8 tx_payload[32];
    embed_u8 tx_len;
    embed_bool ce;
    embed_bool present;
} MockNrf;
static MockNrf g;

static void mock_spi(const embed_u8 *tx, embed_u8 *rx, embed_u8 len, void *)
{
    embed_u8 c = tx[0];
    rx[0] = g.reg[0x07];
    if (c <= 0x1F)
    {
        embed_u8 reg = c & 0x1F;
        for (embed_u8 i = 1; i < len; i++)
        {
            rx[i] = g.present ? g.reg[(reg + i - 1) & 0x1F] : 0x00;
        }
    }
    else if ((c & 0xE0) == 0x20)
    {
        embed_u8 reg = c & 0x1F;
        embed_u8 n = (embed_u8)(len - 1);
        if (reg == 0x0A && n == 5)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g.rx_addr_p0), .src = (tx + 1), .bytes = (5));
        }
        else if (reg == 0x10 && n == 5)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g.tx_addr), .src = (tx + 1), .bytes = (5));
        }
        else if (reg == 0x07)
        {
            g.reg[0x07] &= (embed_u8)~tx[1];
        }
        else
        {
            for (embed_u8 i = 1; i < len; i++)
            {
                g.reg[(reg + i - 1) & 0x1F] = tx[i];
            }
        }
    }
    else if (c == 0xA0)
    {
        g.tx_len = (embed_u8)(len - 1);
        for (embed_u8 i = 1; i < len; i++)
        {
            g.tx_payload[i - 1] = tx[i];
        }
    }
    else if (c == 0x61)
    {
        for (embed_u8 i = 1; i < len; i++)
        {
            rx[i] = g.rx_payload[i - 1];
        }
    }
}
static void mock_ce(embed_bool level, void *)
{
    g.ce = level;
}
static nrf_bus g_bus = {mock_spi, mock_ce, EMBED_NULL};

static const embed_u8 ADDR[5] = {0xE7, 0xE7, 0xE7, 0xE7, 0xE7};

static nrf_config default_cfg()
{
    nrf_config c = {0};
    c.address = ADDR;
    c.channel = 76;
    c.data_rate = 0;
    c.tx_power = 3;
    return c;
}

void setUp()
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g)));
    g.present = EMBED_TRUE;
}
void tearDown()
{
}

void test_init_configures_and_powers_up()
{
    nrf_config c = default_cfg();
    embed_bool nrf24_ok = Nrf24.init(nrf24_work, &g_bus, &c);
    TEST_ASSERT_TRUE(nrf24_ok);
    TEST_ASSERT_EQUAL_HEX8(0x0E, g.reg[0x00]);
    TEST_ASSERT_EQUAL_UINT8(76, g.reg[0x05]);
    TEST_ASSERT_EQUAL_HEX8(0x03, g.reg[0x03]);
    TEST_ASSERT_EQUAL_UINT8(8, g.reg[0x11]);
    TEST_ASSERT_EQUAL_MEMORY(ADDR, g.rx_addr_p0, 5);
    TEST_ASSERT_EQUAL_MEMORY(ADDR, g.tx_addr, 5);
    TEST_ASSERT_FALSE(g.ce);
}

void test_init_fails_when_absent()
{
    g.present = EMBED_FALSE;
    nrf_config c = default_cfg();
    embed_bool nrf24_ok = Nrf24.init(nrf24_work, &g_bus, &c);
    TEST_ASSERT_FALSE(nrf24_ok);
}

void test_send_pads_to_width_and_keys_tx()
{
    nrf_config c = default_cfg();
    Nrf24.init(nrf24_work, &g_bus, &c);
    const embed_u8 data[3] = {0xAB, 0xCD, 0xEF};
    embed_bool nrf24_ok = Nrf24.send(nrf24_work, &g_bus, data, 3);
    TEST_ASSERT_TRUE(nrf24_ok);
    TEST_ASSERT_EQUAL_UINT8(8, g.tx_len);
    TEST_ASSERT_EQUAL_MEMORY(data, g.tx_payload, 3);
    TEST_ASSERT_EQUAL_UINT8(0, g.tx_payload[3]);
    TEST_ASSERT_EQUAL_HEX8(0x0E, g.reg[0x00]);
    TEST_ASSERT_TRUE(g.ce);
}

void test_send_rejects_oversize()
{
    const embed_u8 big[9] = {0};
    embed_bool nrf24_ok = Nrf24.send(nrf24_work, &g_bus, big, 9);
    TEST_ASSERT_FALSE(nrf24_ok);
}

void test_tx_done_flag()
{
    embed_bool nrf24_ok = Nrf24.tx_done(nrf24_work, &g_bus);
    TEST_ASSERT_FALSE(nrf24_ok);
    g.reg[0x07] = 0x20;
    nrf24_ok = Nrf24.tx_done(nrf24_work, &g_bus);
    TEST_ASSERT_TRUE(nrf24_ok);
    nrf24_ok = Nrf24.tx_done(nrf24_work, &g_bus);
    TEST_ASSERT_FALSE(nrf24_ok);
}

void test_set_rx_enters_prx()
{
    Nrf24.set_rx(nrf24_work, &g_bus);
    TEST_ASSERT_EQUAL_HEX8(0x0F, g.reg[0x00]);
    TEST_ASSERT_TRUE(g.ce);
}

void test_recv_reads_payload_and_pipe()
{
    for (int i = 0; i < 8; i++)
    {
        g.rx_payload[i] = (embed_u8)(0x20 + i);
    }
    g.reg[0x07] = 0x40 | (2 << 1);
    embed_u8 buf[16], pipe = 0xFF;
    int nrf24_n = Nrf24.recv(nrf24_work, &g_bus, buf, EMBED_SIZEOF(buf), &pipe);
    int n = nrf24_n;
    TEST_ASSERT_EQUAL_INT(8, n);
    TEST_ASSERT_EQUAL_UINT8(2, pipe);
    TEST_ASSERT_EQUAL_MEMORY(g.rx_payload, buf, 8);
    TEST_ASSERT_EQUAL_HEX8(0x00, g.reg[0x07] & 0x40);
}

void test_recv_no_packet()
{
    embed_u8 buf[16];
    int nrf24_n = Nrf24.recv(nrf24_work, &g_bus, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, nrf24_n);
}

void test_recv_fifo_empty_pipe()
{
    g.reg[0x07] = 0x40 | (7 << 1);
    embed_u8 buf[16];
    int nrf24_n = Nrf24.recv(nrf24_work, &g_bus, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, nrf24_n);
    TEST_ASSERT_EQUAL_HEX8(0x00, g.reg[0x07] & 0x40);
}

void test_recv_truncates_to_cap()
{
    for (int i = 0; i < 8; i++)
    {
        g.rx_payload[i] = (embed_u8)(0x50 + i);
    }
    g.reg[0x07] = 0x40;
    embed_u8 buf[4], pipe = 0xFF;
    int nrf24_n = Nrf24.recv(nrf24_work, &g_bus, buf, EMBED_SIZEOF(buf), &pipe);
    int n = nrf24_n;
    TEST_ASSERT_EQUAL_INT(4, n);
    TEST_ASSERT_EQUAL_UINT8(0, pipe);
    TEST_ASSERT_EQUAL_MEMORY(g.rx_payload, buf, 4);
}

void test_data_rate_variants()
{
    nrf_config c = default_cfg();
    c.data_rate = 1;
    embed_bool nrf24_ok = Nrf24.init(nrf24_work, &g_bus, &c);
    TEST_ASSERT_TRUE(nrf24_ok);
    nrf_config c2 = default_cfg();
    c2.data_rate = 2;
    nrf24_ok = Nrf24.init(nrf24_work, &g_bus, &c2);
    TEST_ASSERT_TRUE(nrf24_ok);
}

void test_init_rejects_null_args()
{
    nrf_config c = default_cfg();
    embed_bool nrf24_ok = Nrf24.init(nrf24_work, EMBED_NULL, &c);
    TEST_ASSERT_FALSE(nrf24_ok);

    nrf_bus no_spi = {EMBED_NULL, mock_ce, EMBED_NULL};
    nrf24_ok = Nrf24.init(nrf24_work, &no_spi, &c);
    TEST_ASSERT_FALSE(nrf24_ok);

    nrf_bus no_ce = {mock_spi, EMBED_NULL, EMBED_NULL};
    nrf24_ok = Nrf24.init(nrf24_work, &no_ce, &c);
    TEST_ASSERT_FALSE(nrf24_ok);

    nrf24_ok = Nrf24.init(nrf24_work, &g_bus, EMBED_NULL);
    TEST_ASSERT_FALSE(nrf24_ok);

    nrf_config no_addr = default_cfg();
    no_addr.address = EMBED_NULL;
    nrf24_ok = Nrf24.init(nrf24_work, &g_bus, &no_addr);
    TEST_ASSERT_FALSE(nrf24_ok);
}

void test_send_rejects_null_args_and_zero_len()
{
    const embed_u8 data[3] = {0x01, 0x02, 0x03};
    embed_bool nrf24_ok = Nrf24.send(nrf24_work, EMBED_NULL, data, 3);
    TEST_ASSERT_FALSE(nrf24_ok);
    nrf24_ok = Nrf24.send(nrf24_work, &g_bus, EMBED_NULL, 3);
    TEST_ASSERT_FALSE(nrf24_ok);
    nrf24_ok = Nrf24.send(nrf24_work, &g_bus, data, 0);
    TEST_ASSERT_FALSE(nrf24_ok);
}

void test_tx_done_null_bus()
{
    embed_bool nrf24_ok = Nrf24.tx_done(nrf24_work, EMBED_NULL);
    TEST_ASSERT_FALSE(nrf24_ok);
}

void test_set_rx_null_bus_is_noop()
{
    Nrf24.set_rx(nrf24_work, EMBED_NULL);
}

void test_recv_rejects_null_args()
{
    embed_u8 buf[16];
    int nrf24_n = Nrf24.recv(nrf24_work, EMBED_NULL, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, nrf24_n);
    nrf24_n = Nrf24.recv(nrf24_work, &g_bus, EMBED_NULL, EMBED_SIZEOF(buf), EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, nrf24_n);
}

void test_recv_with_null_pipe_out_ok()
{
    for (int i = 0; i < 8; i++)
    {
        g.rx_payload[i] = (embed_u8)(0x60 + i);
    }
    g.reg[0x07] = 0x40 | (3 << 1);
    embed_u8 buf[16];
    int nrf24_n = Nrf24.recv(nrf24_work, &g_bus, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    int n = nrf24_n;
    TEST_ASSERT_EQUAL_INT(8, n);
    TEST_ASSERT_EQUAL_MEMORY(g.rx_payload, buf, 8);
    TEST_ASSERT_EQUAL_HEX8(0x00, g.reg[0x07] & 0x40);
}
