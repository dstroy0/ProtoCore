// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "server/clock/clock.h"
#include "server/net/gateway/gateway.h"

#include <unity.h>

typedef struct
{
    embed_u8 payload[512];
    embed_word payload_len;
    embed_u32 seq;
    embed_u16 src_addr;
    embed_u16 len;
    embed_i16 rssi;
    embed_u8 port_id;
    protocore_gateway_kind kind;
} UpMsg;
static UpMsg g_up[64];
static embed_word g_up_n;
static embed_bool g_up_accept = EMBED_TRUE;

static embed_bool cap_uplink(const protocore_gateway_msg *m, void *)
{
    if (!g_up_accept)
    {
        return EMBED_FALSE;
    }
    UpMsg u;
    u.payload_len = (embed_word)(m->len) < 512 ? (embed_word)(m->len) : 512;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (u.payload), .src = (m->payload), .bytes = (u.payload_len));
    u.seq = m->seq;
    u.src_addr = m->src_addr;
    u.len = m->len;
    u.rssi = m->rssi;
    u.port_id = m->port_id;
    u.kind = m->kind;
    if (g_up_n < 64)
    {
        g_up[g_up_n++] = u;
    }
    return EMBED_TRUE;
}

typedef struct
{
    embed_u8 payload[512];
    embed_word payload_len;
    embed_u16 dst;
    embed_u8 port_id;
} DownMsg;
static DownMsg g_down[64];
static embed_word g_down_n;
static embed_bool g_tx_accept = EMBED_TRUE;

static embed_bool cap_tx(embed_u8 port, embed_u16 dst, const embed_u8 *d, embed_u16 n, void *)
{
    if (!g_tx_accept)
    {
        return EMBED_FALSE;
    }
    DownMsg x;
    x.payload_len = (embed_word)(n) < 512 ? (embed_word)(n) : 512;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (x.payload), .src = (d), .bytes = (x.payload_len));
    x.dst = dst;
    x.port_id = port;
    if (g_down_n < 64)
    {
        g_down[g_down_n++] = x;
    }
    return EMBED_TRUE;
}

static embed_bool add_port(embed_u8 id, protocore_gateway_kind kind, embed_u16 rate, embed_bool withtx)
{
    protocore_gateway_port_config c = {0};
    c.port_id = id;
    c.kind = kind;
    c.tx = withtx ? cap_tx : EMBED_NULL;
    c.rate_cap = rate;
    embed_bool gateway_ok = Gateway.add_port(protocore_gateway_span(), &c);
    return gateway_ok;
}

static protocore_gateway_stats stats()
{
    protocore_gateway_stats st;
    Gateway.get_stats(protocore_gateway_span(), &st);
    return st;
}

static embed_u32 g_now_ms;
static embed_u32 test_clock(void)
{
    return g_now_ms;
}
static void set_now(embed_u32 ms)
{
    g_now_ms = ms;
}

void setUp()
{
    g_up_n = 0;
    g_down_n = 0;
    g_up_accept = EMBED_TRUE;
    g_tx_accept = EMBED_TRUE;
    Gateway.reset(protocore_gateway_span());
    Clock.src.fn = test_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    set_now(0);
}
void tearDown()
{
    Gateway.reset(protocore_gateway_span());
}

void test_uplink_envelopes_and_publishes()
{
    TEST_ASSERT_TRUE(add_port(0, PROTOCORE_GW_LORA, 0, EMBED_FALSE));
    Gateway.set_uplink_cb(protocore_gateway_span(), cap_uplink, EMBED_NULL);
    const embed_u8 hi[2] = {'h', 'i'};
    embed_bool gateway_ok = Gateway.uplink(protocore_gateway_span(), 0, 0x42, hi, 2, -50);
    TEST_ASSERT_TRUE(gateway_ok);
    TEST_ASSERT_EQUAL_size_t(1, g_up_n);
    TEST_ASSERT_EQUAL_UINT16(0x42, g_up[0].src_addr);
    TEST_ASSERT_EQUAL_UINT8(0, g_up[0].port_id);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_GW_LORA, g_up[0].kind);
    TEST_ASSERT_EQUAL_INT16(-50, g_up[0].rssi);
    TEST_ASSERT_EQUAL_UINT32(0, g_up[0].seq);
    TEST_ASSERT_EQUAL_MEMORY(hi, g_up[0].payload, 2);
    TEST_ASSERT_EQUAL_UINT32(1, stats().up_published);
}

void test_uplink_no_sink_drops()
{
    add_port(0, PROTOCORE_GW_LORA, 0, EMBED_FALSE);
    const embed_u8 x[1] = {1};
    embed_bool gateway_ok = Gateway.uplink(protocore_gateway_span(), 0, 1, x, 1, 0);
    TEST_ASSERT_FALSE(gateway_ok);
    TEST_ASSERT_EQUAL_UINT32(1, stats().up_dropped);
    TEST_ASSERT_EQUAL_UINT32(0, stats().up_published);
}

void test_uplink_unknown_port_drops()
{
    Gateway.set_uplink_cb(protocore_gateway_span(), cap_uplink, EMBED_NULL);
    const embed_u8 x[1] = {1};
    embed_bool gateway_ok = Gateway.uplink(protocore_gateway_span(), 9, 1, x, 1, 0);
    TEST_ASSERT_FALSE(gateway_ok);
    TEST_ASSERT_EQUAL_UINT32(1, stats().up_dropped);
    TEST_ASSERT_EQUAL_size_t(0, g_up_n);
}

void test_uplink_rate_cap()
{
    add_port(0, PROTOCORE_GW_NRF24, 2, EMBED_FALSE);
    Gateway.set_uplink_cb(protocore_gateway_span(), cap_uplink, EMBED_NULL);
    const embed_u8 x[1] = {7};
    embed_bool gateway_ok = Gateway.uplink(protocore_gateway_span(), 0, 1, x, 1, 0);
    TEST_ASSERT_TRUE(gateway_ok);
    gateway_ok = Gateway.uplink(protocore_gateway_span(), 0, 1, x, 1, 0);
    TEST_ASSERT_TRUE(gateway_ok);
    gateway_ok = Gateway.uplink(protocore_gateway_span(), 0, 1, x, 1, 0);
    TEST_ASSERT_FALSE(gateway_ok);
    TEST_ASSERT_EQUAL_size_t(2, g_up_n);
    TEST_ASSERT_EQUAL_UINT32(1, stats().up_dropped);
    set_now(1000);
    gateway_ok = Gateway.uplink(protocore_gateway_span(), 0, 1, x, 1, 0);
    TEST_ASSERT_TRUE(gateway_ok);
    TEST_ASSERT_EQUAL_size_t(3, g_up_n);
}

void test_uplink_sink_refusal_counted()
{
    add_port(0, PROTOCORE_GW_LORA, 0, EMBED_FALSE);
    Gateway.set_uplink_cb(protocore_gateway_span(), cap_uplink, EMBED_NULL);
    g_up_accept = EMBED_FALSE;
    const embed_u8 x[1] = {1};
    embed_bool gateway_ok = Gateway.uplink(protocore_gateway_span(), 0, 1, x, 1, 0);
    TEST_ASSERT_FALSE(gateway_ok);
    TEST_ASSERT_EQUAL_UINT32(1, stats().up_dropped);
    TEST_ASSERT_EQUAL_UINT32(0, stats().up_published);
}

void test_downlink_transmits()
{
    add_port(0, PROTOCORE_GW_LORA, 0, EMBED_TRUE);
    const embed_u8 cmd[3] = {'c', 'm', 'd'};
    embed_bool gateway_ok = Gateway.downlink(protocore_gateway_span(), 0, 0x10, cmd, 3);
    TEST_ASSERT_TRUE(gateway_ok);
    TEST_ASSERT_EQUAL_size_t(1, g_down_n);
    TEST_ASSERT_EQUAL_UINT8(0, g_down[0].port_id);
    TEST_ASSERT_EQUAL_UINT16(0x10, g_down[0].dst);
    TEST_ASSERT_EQUAL_MEMORY(cmd, g_down[0].payload, 3);
    TEST_ASSERT_EQUAL_UINT32(1, stats().down_sent);
}

void test_downlink_no_tx_or_unknown_port_drops()
{
    add_port(0, PROTOCORE_GW_LORA, 0, EMBED_FALSE);
    const embed_u8 x[1] = {1};
    embed_bool gateway_ok = Gateway.downlink(protocore_gateway_span(), 0, 1, x, 1);
    TEST_ASSERT_FALSE(gateway_ok);
    gateway_ok = Gateway.downlink(protocore_gateway_span(), 9, 1, x, 1);
    TEST_ASSERT_FALSE(gateway_ok);
    TEST_ASSERT_EQUAL_UINT32(2, stats().down_dropped);
}

void test_downlink_tx_refusal_counted()
{
    add_port(0, PROTOCORE_GW_LORA, 0, EMBED_TRUE);
    g_tx_accept = EMBED_FALSE;
    const embed_u8 x[1] = {1};
    embed_bool gateway_ok = Gateway.downlink(protocore_gateway_span(), 0, 1, x, 1);
    TEST_ASSERT_FALSE(gateway_ok);
    TEST_ASSERT_EQUAL_UINT32(1, stats().down_dropped);
    TEST_ASSERT_EQUAL_UINT32(0, stats().down_sent);
}

// A context in a zeroed borrow has no prefix before its first reset. The topic then takes the default prefix.
void test_topic_of_a_zeroed_context_takes_the_default_prefix()
{
    static _Alignas(16) embed_u8 zeroed[PROTOCORE_GATEWAY_BORROW];
    protocore_gateway_msg m = {0};
    m.port_id = 2;
    m.src_addr = 0x42;
    char buf[32];
    TEST_ASSERT_EQUAL_UINT16(7, Gateway.topic(zeroed, &m, buf, EMBED_SIZEOF(buf)));
    TEST_ASSERT_EQUAL_STRING("gw/2/66", buf);
}

void test_topic_format()
{
    protocore_gateway_msg m = {0};
    m.port_id = 2;
    m.src_addr = 0x42;
    char buf[32];
    embed_u16 gateway_n = Gateway.topic(protocore_gateway_span(), &m, buf, EMBED_SIZEOF(buf));
    embed_u16 n = gateway_n;
    TEST_ASSERT_EQUAL_STRING("gw/2/66", buf);
    TEST_ASSERT_EQUAL_UINT16(7, n);

    Gateway.set_topic_prefix(protocore_gateway_span(), "lora");
    gateway_n = Gateway.topic(protocore_gateway_span(), &m, buf, EMBED_SIZEOF(buf));
    n = gateway_n;
    TEST_ASSERT_EQUAL_STRING("lora/2/66", buf);

    Gateway.set_topic_prefix(protocore_gateway_span(), EMBED_NULL);
    gateway_n = Gateway.topic(protocore_gateway_span(), &m, buf, EMBED_SIZEOF(buf));
    n = gateway_n;
    TEST_ASSERT_EQUAL_STRING("gw/2/66", buf);

    char tiny[4];
    gateway_n = Gateway.topic(protocore_gateway_span(), &m, tiny, EMBED_SIZEOF(tiny));
    TEST_ASSERT_EQUAL_UINT16(0, gateway_n);
    gateway_n = Gateway.topic(protocore_gateway_span(), &m, EMBED_NULL, EMBED_SIZEOF(buf));
    TEST_ASSERT_EQUAL_UINT16(0, gateway_n);
}

void test_add_port_validation_and_table_full()
{
    embed_bool gateway_ok = Gateway.add_port(protocore_gateway_span(), EMBED_NULL);
    TEST_ASSERT_FALSE(gateway_ok);
    TEST_ASSERT_TRUE(add_port(0, PROTOCORE_GW_LORA, 0, EMBED_FALSE));
    TEST_ASSERT_FALSE(add_port(0, PROTOCORE_GW_LORA, 0, EMBED_FALSE));
    TEST_ASSERT_TRUE(add_port(1, PROTOCORE_GW_NRF24, 0, EMBED_FALSE));
    TEST_ASSERT_TRUE(add_port(2, PROTOCORE_GW_ZIGBEE, 0, EMBED_FALSE));
    TEST_ASSERT_TRUE(add_port(3, PROTOCORE_GW_BLE, 0, EMBED_FALSE));
    TEST_ASSERT_FALSE(add_port(4, PROTOCORE_GW_LORA, 0, EMBED_FALSE));
}

void test_seq_increments_per_uplink()
{
    add_port(0, PROTOCORE_GW_LORA, 0, EMBED_FALSE);
    Gateway.set_uplink_cb(protocore_gateway_span(), cap_uplink, EMBED_NULL);
    const embed_u8 x[1] = {1};
    Gateway.uplink(protocore_gateway_span(), 0, 1, x, 1, 0);
    Gateway.uplink(protocore_gateway_span(), 0, 2, x, 1, 0);
    TEST_ASSERT_EQUAL_size_t(2, g_up_n);
    TEST_ASSERT_EQUAL_UINT32(0, g_up[0].seq);
    TEST_ASSERT_EQUAL_UINT32(1, g_up[1].seq);
}

void test_topic_zero_and_overflow_steps()
{
    Gateway.reset(protocore_gateway_span());
    Gateway.set_topic_prefix(protocore_gateway_span(), "gw");
    char buf[64];
    protocore_gateway_msg m = {0};
    m.port_id = 0;
    m.src_addr = 0;
    embed_u16 gateway_n = Gateway.topic(protocore_gateway_span(), &m, buf, EMBED_SIZEOF(buf));
    TEST_ASSERT_TRUE(gateway_n > 0);
    gateway_n = Gateway.topic(protocore_gateway_span(), EMBED_NULL, buf, EMBED_SIZEOF(buf));
    TEST_ASSERT_EQUAL_UINT16(0, gateway_n);
    gateway_n = Gateway.topic(protocore_gateway_span(), &m, buf, 0);
    TEST_ASSERT_EQUAL_UINT16(0, gateway_n);
    for (embed_u16 cap = 1; cap <= 6; cap++)
    {
        embed_u16 gateway_n = Gateway.topic(protocore_gateway_span(), &m, buf, cap);
        TEST_ASSERT_EQUAL_UINT16(0, gateway_n);
    }
}

void test_get_stats_null_out_is_noop()
{
    add_port(0, PROTOCORE_GW_LORA, 0, EMBED_FALSE);
    Gateway.set_uplink_cb(protocore_gateway_span(), cap_uplink, EMBED_NULL);
    const embed_u8 x[1] = {1};
    Gateway.uplink(protocore_gateway_span(), 0, 1, x, 1, 0);
    Gateway.get_stats(protocore_gateway_span(), EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT32(1, stats().up_published);
}
