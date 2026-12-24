// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the packets of one QUIC number space (network_drivers/presentation/http/http3/quic_pn).
//
// RFC 9000 sec 13.1 and 19.3 give the ACK side: an endpoint acknowledges the packets that it processed, and no other.
// RFC 9002 sec 6.1.1 gives the loss side: three later packets make an earlier one lost.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_pn/quic_pn.h"

#include <unity.h>

static uint8_t work[16]; // the borrow an entry takes; no entry reads it

static QuicPnRx g_rx;
static QuicPnTx g_tx;

void setUp(void)
{
    g_rx = (QuicPnRx){.largest = 0u};
    g_tx = (QuicPnTx){.sent = {{.pn = 0u}}};
}
void tearDown(void)
{
}

static QuicPnContent stream(uint32_t bit)
{
    return (QuicPnContent){.streams = 1u << bit};
}

void test_first_packet_is_new(void)
{
    TEST_ASSERT_FALSE(QuicPn.duplicate(work, &g_rx, 0u));
    QuicPn.came(work, &g_rx, 0u);
    TEST_ASSERT_TRUE(QuicPn.duplicate(work, &g_rx, 0u));
    TEST_ASSERT_FALSE(QuicPn.duplicate(work, &g_rx, 1u));
}

// The first packet that came can have any number. The module does not know the numbers before it, and they are new.
void test_first_packet_with_a_high_number(void)
{
    QuicPn.came(work, &g_rx, 1000u);
    TEST_ASSERT_EQUAL_UINT64(1000u, g_rx.largest);
    TEST_ASSERT_EQUAL_HEX64(1u, g_rx.seen);
    TEST_ASSERT_FALSE(QuicPn.duplicate(work, &g_rx, 999u));
    TEST_ASSERT_TRUE(QuicPn.duplicate(work, &g_rx, 1000u));
}

void test_packets_out_of_order(void)
{
    QuicPn.came(work, &g_rx, 5u);
    QuicPn.came(work, &g_rx, 3u);
    QuicPn.came(work, &g_rx, 6u);
    TEST_ASSERT_EQUAL_UINT64(6u, g_rx.largest);
    TEST_ASSERT_EQUAL_HEX64(0xBu, g_rx.seen); // 6, 5 and 3
    TEST_ASSERT_FALSE(QuicPn.duplicate(work, &g_rx, 4u));
    TEST_ASSERT_TRUE(QuicPn.duplicate(work, &g_rx, 3u));
}

// Sec 12.3: an endpoint can drop a packet that is too old to know if it came before.
void test_window_edges(void)
{
    QuicPn.came(work, &g_rx, 0u);
    QuicPn.came(work, &g_rx, 63u);
    TEST_ASSERT_EQUAL_HEX64(0x8000000000000001u, g_rx.seen);
    TEST_ASSERT_FALSE(QuicPn.duplicate(work, &g_rx, 1u));
    QuicPn.came(work, &g_rx, 64u);
    TEST_ASSERT_EQUAL_HEX64(3u, g_rx.seen);
    TEST_ASSERT_TRUE(QuicPn.duplicate(work, &g_rx, 0u));
    TEST_ASSERT_FALSE(QuicPn.duplicate(work, &g_rx, 1u));

    // A step of the full window leaves only the new packet.
    QuicPn.came(work, &g_rx, 128u);
    TEST_ASSERT_EQUAL_HEX64(1u, g_rx.seen);
    QuicPn.came(work, &g_rx, 64u); // outside of the window
    TEST_ASSERT_EQUAL_HEX64(1u, g_rx.seen);
}

void test_table_has_room_until_it_is_full(void)
{
    for (uint64_t pn = 0u; pn < PROTOCORE_QUIC_INFLIGHT; pn++)
    {
        TEST_ASSERT_TRUE(QuicPn.room(work, &g_tx));
        QuicPn.sent(work, &g_tx, pn, stream(0u));
    }
    TEST_ASSERT_FALSE(QuicPn.room(work, &g_tx));
    QuicPn.sent(work, &g_tx, 99u, stream(7u)); // a full table does not change
    TEST_ASSERT_EQUAL_HEX32(1u, QuicPn.waiting(work, &g_tx).streams);
}

void test_ack_removes_only_what_it_has(void)
{
    QuicPn.sent(work, &g_tx, 0u, stream(0u));
    QuicPn.sent(work, &g_tx, 1u, stream(1u));
    QuicPn.sent(work, &g_tx, 2u, (QuicPnContent){.control = 4u});
    const QuicAckFrame ack = {.largest = 1u};
    const QuicPnVerdict verdict = QuicPn.acked(work, &g_tx, &ack);
    TEST_ASSERT_TRUE(verdict.progress);
    TEST_ASSERT_EQUAL_HEX32(0u, verdict.lost.streams);
    TEST_ASSERT_EQUAL_HEX32(1u, QuicPn.waiting(work, &g_tx).streams);
    TEST_ASSERT_EQUAL_HEX32(4u, QuicPn.waiting(work, &g_tx).control);

    // The same ACK again removes nothing.
    TEST_ASSERT_FALSE(QuicPn.acked(work, &g_tx, &ack).progress);
}

// Sec 19.3.1: the next range ends at smallest - gap - 2.
void test_ack_ranges(void)
{
    for (uint64_t pn = 0u; pn < 9u; pn++)
    {
        QuicPn.sent(work, &g_tx, pn, stream((uint32_t)pn)); // Explicit cast: nine bits of the mask
    }
    // 8 and 7, then 4, then 2 and 1. The packets 6, 5, 3 and 0 are not in a range.
    static const uint8_t RANGES[4] = {1u, 0u, 0u, 1u};
    const QuicAckFrame ack = {
        .largest = 8u, .range_count = 2u, .first_range = 1u, .ranges = RANGES, .ranges_len = sizeof(RANGES)};
    const QuicPnVerdict verdict = QuicPn.acked(work, &g_tx, &ack);
    TEST_ASSERT_TRUE(verdict.progress);
    TEST_ASSERT_EQUAL_HEX32((1u << 5) | (1u << 3) | (1u << 0), verdict.lost.streams); // three or more before 8
    TEST_ASSERT_EQUAL_HEX32(1u << 6, QuicPn.waiting(work, &g_tx).streams);
}

// What the module writes in an ACK frame, the module reads again as the same packets.
void test_ranges_round_trip(void)
{
    static const uint64_t CAME[6] = {3u, 4u, 7u, 9u, 10u, 11u};
    for (size_t i = 0u; i < 6u; i++)
    {
        QuicPn.came(work, &g_rx, CAME[i]);
    }
    uint8_t frame[64];
    const size_t n = QuicFrame.build_ack_ranges(work, frame, sizeof(frame), g_rx.largest, g_rx.seen);
    TEST_ASSERT_TRUE(n > 0u);
    QuicFrameHeader f;
    TEST_ASSERT_EQUAL_UINT(n, QuicFrame.parse(work, frame, n, &f));
    TEST_ASSERT_EQUAL_UINT64(2u, f.ack.range_count);
    for (uint64_t pn = 0u; pn < 13u; pn++)
    {
        setUp();
        QuicPn.sent(work, &g_tx, pn, stream(0u));
        embed_bool came = EMBED_FALSE;
        for (size_t i = 0u; i < 6u; i++)
        {
            came = (embed_bool)(came || CAME[i] == pn);
        }
        TEST_ASSERT_EQUAL(came, QuicPn.acked(work, &g_tx, &f.ack).progress);
    }
}

void test_loss_needs_three_later_packets(void)
{
    QuicPn.sent(work, &g_tx, 0u, stream(0u));
    QuicAckFrame ack = {.largest = 2u};
    TEST_ASSERT_EQUAL_HEX32(0u, QuicPn.acked(work, &g_tx, &ack).lost.streams);
    TEST_ASSERT_EQUAL_HEX32(1u, QuicPn.waiting(work, &g_tx).streams);
    ack.largest = 3u;
    TEST_ASSERT_EQUAL_HEX32(1u, QuicPn.acked(work, &g_tx, &ack).lost.streams);
    TEST_ASSERT_EQUAL_HEX32(0u, QuicPn.waiting(work, &g_tx).streams);
}

void test_lose_and_forget(void)
{
    QuicPn.sent(work, &g_tx, 0u, (QuicPnContent){.streams = 3u, .control = 1u});
    QuicPn.sent(work, &g_tx, 1u, (QuicPnContent){.streams = 1u});
    QuicPn.forget(work, &g_tx, (QuicPnContent){.streams = 1u});
    const QuicPnContent left = QuicPn.lose(work, &g_tx);
    TEST_ASSERT_EQUAL_HEX32(2u, left.streams);
    TEST_ASSERT_EQUAL_HEX32(1u, left.control);
    TEST_ASSERT_EQUAL_HEX32(0u, QuicPn.waiting(work, &g_tx).streams | QuicPn.waiting(work, &g_tx).control);
}
