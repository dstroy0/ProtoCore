// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "services/radio/lora/lora.h"

#include <unity.h>

static embed_u8 lora_work[16]; // the borrow an entry takes; Lora never reads it

typedef struct
{
    embed_u8 reg[128];
    embed_u8 fifo[256];
    embed_u16 fifo_ptr;
} MockChip;
static MockChip g_chip;

static embed_u8 mock_read(embed_u8 reg, void *ctx)
{
    MockChip *c = (MockChip *)ctx;
    if (reg == 0x00)
    {
        return c->fifo[c->fifo_ptr++ & 0xFF];
    }
    return c->reg[reg & 0x7F];
}
static void mock_write(embed_u8 reg, embed_u8 val, void *ctx)
{
    MockChip *c = (MockChip *)ctx;
    if (reg == 0x0D)
    {
        c->fifo_ptr = val;
        c->reg[0x0D] = val;
        return;
    }
    if (reg == 0x00)
    {
        c->fifo[c->fifo_ptr++ & 0xFF] = val;
        return;
    }
    c->reg[reg & 0x7F] = val;
}

static protocore_lora_bus g_bus = {mock_read, mock_write, &g_chip};

static protocore_lora_config default_cfg()
{
    protocore_lora_config c = {0};
    c.freq_hz = 915000000UL;
    c.spreading = 7;
    c.bandwidth = 7;
    c.coding_rate = 1;
    c.sync_word = 0x12;
    c.tx_power = 17;
    return c;
}

void setUp()
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_chip), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_chip)));
    g_chip.reg[0x42] = 0x12;
}
void tearDown()
{
}

void test_frame_build_then_parse()
{
    protocore_lora_header h = {0xAA, 0x02, 0x03, 0x00};
    const embed_u8 pay[3] = {'h', 'i', '!'};
    embed_u8 frame[16];
    embed_u16 lora_value = Lora.frame_build(lora_work, &h, pay, 3, frame, EMBED_SIZEOF(frame));
    embed_u16 n = lora_value;
    TEST_ASSERT_EQUAL_UINT16(7, n);

    protocore_lora_header out = {0};
    const embed_u8 *p = EMBED_NULL;
    embed_u16 pl = 0;
    embed_bool lora_ok = Lora.frame_parse(lora_work, frame, n, &out, &p, &pl);
    TEST_ASSERT_TRUE(lora_ok);
    TEST_ASSERT_EQUAL_UINT8(0xAA, out.to);
    TEST_ASSERT_EQUAL_UINT8(0x02, out.from);
    TEST_ASSERT_EQUAL_UINT8(0x03, out.id);
    TEST_ASSERT_EQUAL_UINT16(3, pl);
    TEST_ASSERT_EQUAL_MEMORY(pay, p, 3);
}

void test_frame_parse_rejects_short()
{
    protocore_lora_header h = {0};
    const embed_u8 raw[3] = {1, 2, 3};
    embed_bool lora_ok = Lora.frame_parse(lora_work, raw, 3, &h, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_FALSE(lora_ok);
}

void test_frame_build_bounds()
{
    protocore_lora_header h = {0};
    embed_u8 pay[8] = {0};
    embed_u8 small[5];
    embed_u16 lora_value = Lora.frame_build(lora_work, &h, pay, 8, small, EMBED_SIZEOF(small));
    TEST_ASSERT_EQUAL_UINT16(0, lora_value);
}

void test_init_verifies_chip_and_lands_in_standby()
{
    protocore_lora_config c = default_cfg();
    embed_bool lora_ok = Lora.init(lora_work, &g_bus, &c);
    TEST_ASSERT_TRUE(lora_ok);
    TEST_ASSERT_EQUAL_HEX8(0x81, g_chip.reg[0x01]);
    TEST_ASSERT_EQUAL_HEX8(0x12, g_chip.reg[0x39]);
}

void test_init_fails_on_wrong_version()
{
    g_chip.reg[0x42] = 0x00;
    protocore_lora_config c = default_cfg();
    embed_bool lora_ok = Lora.init(lora_work, &g_bus, &c);
    TEST_ASSERT_FALSE(lora_ok);
}

void test_init_programs_frequency()
{
    protocore_lora_config c = default_cfg();
    Lora.init(lora_work, &g_bus, &c);
    embed_u32 frf = ((embed_u32)g_chip.reg[0x06] << 16) | ((embed_u32)g_chip.reg[0x07] << 8) | g_chip.reg[0x08];

    embed_u32 freq = (embed_u32)(((embed_u64)frf * 32000000UL) >> 19);
    TEST_ASSERT_UINT32_WITHIN(100, 915000000UL, freq);
}

void test_send_loads_fifo_and_starts_tx()
{
    protocore_lora_config c = default_cfg();
    Lora.init(lora_work, &g_bus, &c);
    const embed_u8 frame[6] = {0x01, 0x02, 0x03, 0x00, 0xDE, 0xAD};
    embed_bool lora_ok = Lora.send(lora_work, &g_bus, frame, 6);
    TEST_ASSERT_TRUE(lora_ok);
    TEST_ASSERT_EQUAL_HEX8(0x83, g_chip.reg[0x01]);
    TEST_ASSERT_EQUAL_UINT8(6, g_chip.reg[0x22]);
    TEST_ASSERT_EQUAL_MEMORY(frame, g_chip.fifo, 6);
}

void test_tx_done_flag()
{
    embed_bool lora_ok = Lora.tx_done(lora_work, &g_bus);
    TEST_ASSERT_FALSE(lora_ok);
    g_chip.reg[0x12] = 0x08;
    lora_ok = Lora.tx_done(lora_work, &g_bus);
    TEST_ASSERT_TRUE(lora_ok);
    TEST_ASSERT_EQUAL_HEX8(0xFF, g_chip.reg[0x12]);
}

void test_set_rx_enters_continuous()
{
    Lora.set_rx(lora_work, &g_bus);
    TEST_ASSERT_EQUAL_HEX8(0x85, g_chip.reg[0x01]);
}

void test_recv_reads_frame_and_rssi()
{
    const embed_u8 frame[5] = {0x02, 0x01, 0x07, 0x00, 0x5A};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_chip.fifo), .src = (frame), .bytes = (5));
    g_chip.reg[0x12] = 0x40;
    g_chip.reg[0x13] = 5;
    g_chip.reg[0x10] = 0;
    g_chip.reg[0x1A] = 120;

    embed_u8 buf[16];
    embed_i16 rssi = 0;
    int lora_n = Lora.recv(lora_work, &g_bus, buf, EMBED_SIZEOF(buf), &rssi);
    int n = lora_n;
    TEST_ASSERT_EQUAL_INT(5, n);
    TEST_ASSERT_EQUAL_MEMORY(frame, buf, 5);
    TEST_ASSERT_EQUAL_INT16(-37, rssi);
    TEST_ASSERT_EQUAL_HEX8(0xFF, g_chip.reg[0x12]);
}

void test_recv_no_packet()
{
    embed_u8 buf[16];
    int lora_n = Lora.recv(lora_work, &g_bus, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, lora_n);
}

void test_recv_crc_error_dropped()
{
    g_chip.reg[0x12] = 0x40 | 0x20;
    g_chip.reg[0x13] = 4;
    embed_u8 buf[16];
    int lora_n = Lora.recv(lora_work, &g_bus, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, lora_n);
    TEST_ASSERT_EQUAL_HEX8(0xFF, g_chip.reg[0x12]);
}

void test_recv_truncates_to_cap()
{
    embed_u8 frame[10];
    for (int i = 0; i < 10; i++)
    {
        frame[i] = (embed_u8)(0x10 + i);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_chip.fifo), .src = (frame), .bytes = (10));
    g_chip.reg[0x12] = 0x40;
    g_chip.reg[0x13] = 10;
    g_chip.reg[0x10] = 0;
    embed_u8 buf[4];
    int lora_n = Lora.recv(lora_work, &g_bus, buf, EMBED_SIZEOF(buf), EMBED_NULL);
    int n = lora_n;
    TEST_ASSERT_EQUAL_INT(4, n);
    TEST_ASSERT_EQUAL_MEMORY(frame, buf, 4);
}

void test_frame_parse_build_guards()
{
    protocore_lora_header hdr = {0};
    const embed_u8 *payload = EMBED_NULL;
    embed_u16 payload_len = 0;
    embed_u8 too_short[1] = {0};
    embed_bool lora_ok = Lora.frame_parse(lora_work, too_short, EMBED_SIZEOF(too_short), &hdr, &payload, &payload_len);
    TEST_ASSERT_FALSE(lora_ok);
    embed_u8 out[4];
    embed_u8 pay[8] = {0};
    embed_u16 lora_value = Lora.frame_build(lora_work, &hdr, pay, EMBED_SIZEOF(pay), out, 2);
    TEST_ASSERT_EQUAL_UINT16(0, lora_value);
}

void test_frame_parse_null_guards_and_optional_outs()
{
    protocore_lora_header h = {0};
    const embed_u8 raw[6] = {0x11, 0x22, 0x33, 0x44, 0xAB, 0xCD};
    const embed_u8 *p = EMBED_NULL;
    embed_u16 pl = 0;

    embed_bool lora_ok = Lora.frame_parse(lora_work, EMBED_NULL, EMBED_SIZEOF(raw), &h, &p, &pl);
    TEST_ASSERT_FALSE(lora_ok);
    lora_ok = Lora.frame_parse(lora_work, raw, EMBED_SIZEOF(raw), EMBED_NULL, &p, &pl);
    TEST_ASSERT_FALSE(lora_ok);

    lora_ok = Lora.frame_parse(lora_work, raw, EMBED_SIZEOF(raw), &h, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_TRUE(lora_ok);
    TEST_ASSERT_EQUAL_UINT8(0x11, h.to);
    TEST_ASSERT_EQUAL_UINT8(0x44, h.flags);
    TEST_ASSERT_NULL(p);
    TEST_ASSERT_EQUAL_UINT16(0, pl);
}

void test_frame_build_null_and_size_guards()
{
    protocore_lora_header h = {0};
    embed_u8 pay[8] = {0};
    embed_u8 out[PROTOCORE_LORA_MAX_PAYLOAD + 4];

    embed_u16 lora_value = Lora.frame_build(lora_work, EMBED_NULL, pay, 4, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, lora_value);
    lora_value = Lora.frame_build(lora_work, &h, pay, 4, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, lora_value);
    lora_value = Lora.frame_build(lora_work, &h, pay, PROTOCORE_LORA_MAX_PAYLOAD + 1, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT16(0, lora_value);
}

void test_init_rejects_incomplete_bus()
{
    protocore_lora_config cfg = default_cfg();
    protocore_lora_bus no_read = {EMBED_NULL, mock_write, &g_chip};
    protocore_lora_bus no_write = {mock_read, EMBED_NULL, &g_chip};

    embed_bool lora_ok = Lora.init(lora_work, EMBED_NULL, &cfg);
    TEST_ASSERT_FALSE(lora_ok);
    lora_ok = Lora.init(lora_work, &no_read, &cfg);
    TEST_ASSERT_FALSE(lora_ok);
    lora_ok = Lora.init(lora_work, &no_write, &cfg);
    TEST_ASSERT_FALSE(lora_ok);
    lora_ok = Lora.init(lora_work, &g_bus, EMBED_NULL);
    TEST_ASSERT_FALSE(lora_ok);
    TEST_ASSERT_EQUAL_UINT8(0, g_chip.reg[0x01]);
}

void test_init_sets_low_data_rate_optimize_at_high_sf()
{
    protocore_lora_config cfg = default_cfg();
    cfg.spreading = 12;
    embed_bool lora_ok = Lora.init(lora_work, &g_bus, &cfg);
    TEST_ASSERT_TRUE(lora_ok);
    TEST_ASSERT_EQUAL_HEX8(0x0C, g_chip.reg[0x26]);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_chip), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_chip)));
    g_chip.reg[0x42] = 0x12;
    cfg.spreading = 7;
    lora_ok = Lora.init(lora_work, &g_bus, &cfg);
    TEST_ASSERT_TRUE(lora_ok);
    TEST_ASSERT_EQUAL_HEX8(0x04, g_chip.reg[0x26]);
}

// A frame has a header of 4 octets. The longest frame goes out, and a frame with one more octet gets a refusal. With
// the limit of 251, the length has no such value.
void test_send_refuses_a_frame_past_the_limit()
{
    static const embed_u8 FRAME[256] = {0};
    TEST_ASSERT_TRUE(Lora.send(lora_work, &g_bus, FRAME, PROTOCORE_LORA_MAX_PAYLOAD + 4u));
#if PROTOCORE_LORA_MAX_PAYLOAD < 251
    TEST_ASSERT_FALSE(Lora.send(lora_work, &g_bus, FRAME, PROTOCORE_LORA_MAX_PAYLOAD + 5u));
#endif
}

void test_driver_entry_points_reject_null_bus()
{
    embed_u8 frame[8] = {0};
    embed_u8 buf[8];
    embed_i16 rssi = 0;

    embed_bool lora_ok = Lora.send(lora_work, EMBED_NULL, frame, EMBED_SIZEOF(frame));
    TEST_ASSERT_FALSE(lora_ok);
    lora_ok = Lora.send(lora_work, &g_bus, EMBED_NULL, EMBED_SIZEOF(frame));
    TEST_ASSERT_FALSE(lora_ok);
    lora_ok = Lora.send(lora_work, &g_bus, frame, 0);
    TEST_ASSERT_FALSE(lora_ok);
    lora_ok = Lora.tx_done(lora_work, EMBED_NULL);
    TEST_ASSERT_FALSE(lora_ok);
    Lora.set_rx(lora_work, EMBED_NULL);
    int lora_n = Lora.recv(lora_work, EMBED_NULL, buf, EMBED_SIZEOF(buf), &rssi);
    TEST_ASSERT_EQUAL_INT(-1, lora_n);
    lora_n = Lora.recv(lora_work, &g_bus, EMBED_NULL, EMBED_SIZEOF(buf), &rssi);
    TEST_ASSERT_EQUAL_INT(-1, lora_n);
    TEST_ASSERT_EQUAL_UINT8(0, g_chip.reg[0x01]);
}
