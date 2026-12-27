// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_anularis/memoria_anularis.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "rx_feed.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static void feed(embed_u8 s, const embed_u8 *src, embed_word n)
{
    for (embed_word k = 0; k < n; k++)
    {
        rx_put(&conn_pool[s], src[k]);
    }
}

static void reset_slot(embed_u8 s)
{
    rx_reset(&conn_pool[s]);
    conn_pool[s].id = s;
}

static void test_sec3_8_6_2_quiescent_connection_has_no_user_data(void)
{
    reset_slot(0);
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)protocore_conn_available(0));
}

static void test_sec3_8_6_2_received_octets_are_rcv_user(void)
{
    reset_slot(0);
    feed(0, (const embed_u8 *)"abcdef", 6);

    TEST_ASSERT_EQUAL_UINT32(6u, (embed_u32)protocore_conn_available(0));
}

static void test_sec3_8_6_2_consuming_reduces_rcv_user(void)
{
    reset_slot(0);
    feed(0, (const embed_u8 *)"abcdef", 6);

    protocore_conn_consume(0, 2u);
    TEST_ASSERT_EQUAL_UINT32(4u, (embed_u32)protocore_conn_available(0));

    protocore_conn_consume(0, 4u);
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)protocore_conn_available(0));
}

static void test_stream_is_delivered_in_order(void)
{
    reset_slot(0);
    feed(0, (const embed_u8 *)"stream", 6);

    embed_u8 got[8] = {0};
    embed_word n = protocore_conn_read(0, got, EMBED_SIZEOF(got));

    TEST_ASSERT_EQUAL_UINT32(6u, (embed_u32)n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("stream", got, 6);
    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)protocore_conn_available(0));
}

static void test_short_read_leaves_the_remainder_queued(void)
{
    reset_slot(0);
    feed(0, (const embed_u8 *)"abcdefgh", 8);

    embed_u8 got[3] = {0};
    embed_word n = protocore_conn_read(0, got, EMBED_SIZEOF(got));
    TEST_ASSERT_EQUAL_UINT32(3u, (embed_u32)n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("abc", got, 3);
    TEST_ASSERT_EQUAL_UINT32(5u, (embed_u32)protocore_conn_available(0));

    embed_u8 rest[8] = {0};
    n = protocore_conn_read(0, rest, EMBED_SIZEOF(rest));
    TEST_ASSERT_EQUAL_UINT32(5u, (embed_u32)n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("defgh", rest, 5);
}

static void test_read_of_an_empty_buffer_yields_nothing(void)
{
    reset_slot(0);
    embed_u8 got[4] = {0xEE, 0xEE, 0xEE, 0xEE};

    TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)protocore_conn_read(0, got, EMBED_SIZEOF(got)));
    TEST_ASSERT_EQUAL_UINT8(0xEEu, got[0]);
}

static void test_read_byte_walks_the_stream(void)
{
    reset_slot(0);
    feed(0, (const embed_u8 *)"xy", 2);

    embed_u8 b = 0;
    TEST_ASSERT_TRUE(protocore_conn_read_byte(0, &b));
    TEST_ASSERT_EQUAL_UINT8('x', b);
    TEST_ASSERT_TRUE(protocore_conn_read_byte(0, &b));
    TEST_ASSERT_EQUAL_UINT8('y', b);
    TEST_ASSERT_FALSE(protocore_conn_read_byte(0, &b));
}

static void test_peek_does_not_consume(void)
{
    reset_slot(0);
    feed(0, (const embed_u8 *)"HEADERBODY", 10);

    embed_u8 hdr[6] = {0};
    protocore_conn_peek(0, 0, hdr, 6);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("HEADER", hdr, 6);
    TEST_ASSERT_EQUAL_UINT32(10u, (embed_u32)protocore_conn_available(0));

    embed_u8 all[16] = {0};
    TEST_ASSERT_EQUAL_UINT32(10u, (embed_u32)protocore_conn_read(0, all, EMBED_SIZEOF(all)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY("HEADERBODY", all, 10);
}

static void test_peek_honours_its_offset(void)
{
    reset_slot(0);
    feed(0, (const embed_u8 *)"HEADERBODY", 10);

    embed_u8 body[4] = {0};
    protocore_conn_peek(0, 6, body, 4);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("BODY", body, 4);
}

static void test_stream_wraps_around_the_ring(void)
{
    reset_slot(0);

    rx_advance(&conn_pool[0], RX_BUF_SIZE - 4u);
    feed(0, (const embed_u8 *)"WRAPPED!", 8);

    TEST_ASSERT_EQUAL_UINT32(8u, (embed_u32)protocore_conn_available(0));
    embed_u8 got[8] = {0};
    TEST_ASSERT_EQUAL_UINT32(8u, (embed_u32)protocore_conn_read(0, got, EMBED_SIZEOF(got)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY("WRAPPED!", got, 8);
}

static void test_peek_across_the_ring_seam(void)
{
    reset_slot(0);
    rx_advance(&conn_pool[0], RX_BUF_SIZE - 3u);
    feed(0, (const embed_u8 *)"SEAMTEST", 8);

    embed_u8 got[8] = {0};
    protocore_conn_peek(0, 0, got, 8);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("SEAMTEST", got, 8);
}

static void test_receive_buffer_holds_its_capacity_less_one(void)
{
    reset_slot(0);
    embed_u8 big[RX_BUF_SIZE];
    for (embed_word k = 0; k < RX_BUF_SIZE; k++)
    {
        big[k] = (embed_u8)(k & 0xFFu);
    }
    feed(0, big, RX_BUF_SIZE - 1u);

    TEST_ASSERT_EQUAL_UINT32((embed_u32)(RX_BUF_SIZE - 1u), (embed_u32)protocore_conn_available(0));

    embed_u8 out[RX_BUF_SIZE];
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(RX_BUF_SIZE - 1u), (embed_u32)protocore_conn_read(0, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(big, out, RX_BUF_SIZE - 1u);
}

static void test_offered_space_never_reaches_the_ambiguous_point(void)
{
    reset_slot(0);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(RX_BUF_SIZE - 1u), (embed_u32)rx_vacant(&conn_pool[0]));

    feed(0, (const embed_u8 *)"abcd", 4);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(RX_BUF_SIZE - 1u - 4u), (embed_u32)rx_vacant(&conn_pool[0]));

    protocore_conn_consume(0, 4u);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(RX_BUF_SIZE - 1u), (embed_u32)rx_vacant(&conn_pool[0]));
}

static void test_peek_then_consume_drops_exactly_what_was_peeked(void)
{
    reset_slot(0);
    feed(0, (const embed_u8 *)"HEADERBODY", 10);

    embed_u8 hdr[6] = {0};
    protocore_conn_peek(0, 0, hdr, 6);
    protocore_conn_consume(0, 6u);

    TEST_ASSERT_EQUAL_UINT32(4u, (embed_u32)protocore_conn_available(0));
    embed_u8 body[4] = {0};
    TEST_ASSERT_EQUAL_UINT32(4u, (embed_u32)protocore_conn_read(0, body, EMBED_SIZEOF(body)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY("BODY", body, 4);
}

static void test_slot_states_are_distinct_and_one_byte(void)
{
    TEST_ASSERT_EQUAL_UINT32(1u, (embed_u32)EMBED_SIZEOF(ConnState));
    TEST_ASSERT_NOT_EQUAL(CONN_FREE, CONN_ACTIVE);
    TEST_ASSERT_NOT_EQUAL(CONN_ACTIVE, CONN_CLOSING);
    TEST_ASSERT_NOT_EQUAL(CONN_FREE, CONN_CLOSING);
}

static void test_only_an_active_slot_with_a_pcb_is_reported_active(void)
{
    protocore_pcb *saved = conn_pool[0].pcb;
    protocore_pcb stub;
    conn_pool[0].pcb = &stub;

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    TEST_ASSERT_FALSE(protocore_conn_active(0));

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state,
               .value = CONN_CLOSING);
    TEST_ASSERT_FALSE(protocore_conn_active(0));

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    TEST_ASSERT_TRUE(protocore_conn_active(0));

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    conn_pool[0].pcb = saved;
}

static void test_a_detached_slot_is_never_sendable(void)
{
    protocore_pcb *saved = conn_pool[0].pcb;
    conn_pool[0].pcb = EMBED_NULL;

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    TEST_ASSERT_FALSE(protocore_conn_active(0));

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    conn_pool[0].pcb = saved;
}

#if PROTOCORE_ENABLE_OBSERVABILITY

static void test_transition_reasons_stay_one_byte(void)
{
    TEST_ASSERT_EQUAL_UINT32(1u, (embed_u32)EMBED_SIZEOF(protocore_conn_reason));
}

static void test_graceful_close_and_error_are_distinct_reasons(void)
{
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_CONN_R_CLOSE_REMOTE, PROTOCORE_CONN_R_ERROR);
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_CONN_R_CLOSE_LOCAL, PROTOCORE_CONN_R_ERROR);
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_CONN_R_CLOSE_REMOTE, PROTOCORE_CONN_R_CLOSE_LOCAL);
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_CONN_R_ABORT, PROTOCORE_CONN_R_DRAINED);
}
#endif

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_sec3_8_6_2_quiescent_connection_has_no_user_data);
    RUN_TEST(test_sec3_8_6_2_received_octets_are_rcv_user);
    RUN_TEST(test_sec3_8_6_2_consuming_reduces_rcv_user);
    RUN_TEST(test_stream_is_delivered_in_order);
    RUN_TEST(test_short_read_leaves_the_remainder_queued);
    RUN_TEST(test_read_of_an_empty_buffer_yields_nothing);
    RUN_TEST(test_read_byte_walks_the_stream);
    RUN_TEST(test_peek_does_not_consume);
    RUN_TEST(test_peek_honours_its_offset);
    RUN_TEST(test_stream_wraps_around_the_ring);
    RUN_TEST(test_peek_across_the_ring_seam);
    RUN_TEST(test_receive_buffer_holds_its_capacity_less_one);
    RUN_TEST(test_offered_space_never_reaches_the_ambiguous_point);
    RUN_TEST(test_peek_then_consume_drops_exactly_what_was_peeked);
    RUN_TEST(test_slot_states_are_distinct_and_one_byte);
    RUN_TEST(test_only_an_active_slot_with_a_pcb_is_reported_active);
    RUN_TEST(test_a_detached_slot_is_never_sendable);
#if PROTOCORE_ENABLE_OBSERVABILITY
    RUN_TEST(test_transition_reasons_stay_one_byte);
    RUN_TEST(test_graceful_close_and_error_are_distinct_reasons);
#endif
    return UNITY_END();
}
