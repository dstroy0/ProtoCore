// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the bucket of the server state (server/signaling/signaling.h).
//
// Every entry of the bucket is a store, a copy, or one call of the transport. Thus the cases check the tally that a
// deposit goes to. RFC 9110 sec 15 gives the rule: "The first digit of the status code defines the class of response".
// The valid codes go from 100 to 599.
//
// This file defines ConnPool, and the build links no transport. Thus a case sees each call of kill with no stack.

#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "server/signaling/signaling/signaling.h"

#include <unity.h>

static int g_close_calls;
static embed_u8 g_close_slot;

// The double of the entry in protocol.c. Every entry takes the borrow, and this one never reads it.
void protocore_conn_pool_hang_up(const embed_u8 *work)
{
    (void)work;
    g_close_calls++;
    g_close_slot = ConnPoolV.slot;
}

// The header owns the table as static const. Thus this file supplies the symbol of the entry and the operands, and the
// linker resolves them.
ConnPoolVars ConnPoolV;

// The pool publishes the bytes of its state, and signaling.c passes them to every call. The double has no state, and
// the entry above never reads these bytes.
static embed_u8 g_conn_pool_work[16];
embed_u8 *protocore_conn_pool_span(void)
{
    return g_conn_pool_work;
}

static void put_response(int code)
{
    SignalV.put.code = code;
    Signal.put_response(protocore_signaling_span());
}

static void put_tick(embed_u32 uptime_ms, embed_u32 conns, embed_u32 listeners)
{
    SignalV.put.uptime_ms = uptime_ms;
    SignalV.put.conns_active = conns;
    SignalV.put.listeners_up = listeners;
    Signal.put_tick(protocore_signaling_span());
}

static protocore_signal_snapshot know(void)
{
    protocore_signal_snapshot s;
    SignalV.out = &s;
    Signal.know(protocore_signaling_span());
    return s;
}

static void kill_slot(embed_u8 slot)
{
    SignalV.slot = slot;
    Signal.kill(protocore_signaling_span());
}

void setUp(void)
{
    g_close_calls = 0;
    g_close_slot = 0xFF;
    Signal.reset(protocore_signaling_span());
}
void tearDown(void)
{
}

// RFC 9110 sec 15: the first digit is the class. The total counts every code one time. The tally of the class counts it
// too. The classes 1xx and 3xx have no tally.
void test_rfc9110_first_digit_selects_the_class(void)
{
    put_response(100);
    put_response(200);
    put_response(201);
    put_response(301);
    put_response(404);
    put_response(451);
    put_response(500);
    put_response(599);

    protocore_signal_snapshot s = know();
    TEST_ASSERT_EQUAL_UINT32(8u, s.requests_total);
    TEST_ASSERT_EQUAL_UINT32(2u, s.responses_2xx);
    TEST_ASSERT_EQUAL_UINT32(2u, s.responses_4xx);
    TEST_ASSERT_EQUAL_UINT32(2u, s.responses_5xx);
}

// Each class has a hundred codes. The code below the first one and the code above the last one belong to other classes.
// RFC 9110 sec 15 also gives the outer bounds. A number below 100 or above 599 is not a status code, and has no class.
void test_class_ranges_are_a_hundred_wide(void)
{
    put_response(199);
    put_response(200);
    put_response(299);
    put_response(300);
    protocore_signal_snapshot s = know();
    TEST_ASSERT_EQUAL_UINT32(2u, s.responses_2xx);

    Signal.reset(protocore_signaling_span());
    put_response(399);
    put_response(400);
    put_response(499);
    put_response(500);
    s = know();
    TEST_ASSERT_EQUAL_UINT32(2u, s.responses_4xx);
    TEST_ASSERT_EQUAL_UINT32(1u, s.responses_5xx);

    Signal.reset(protocore_signaling_span());
    put_response(99);
    put_response(600);
    s = know();
    TEST_ASSERT_EQUAL_UINT32(2u, s.requests_total);
    TEST_ASSERT_EQUAL_UINT32(0u, s.responses_2xx);
    TEST_ASSERT_EQUAL_UINT32(0u, s.responses_4xx);
    TEST_ASSERT_EQUAL_UINT32(0u, s.responses_5xx);
}

// The fields of a tick are stores, and not tallies. Thus a second deposit replaces the first one.
void test_put_tick_replaces_rather_than_accumulates(void)
{
    put_tick(1234u, 0x0Bu, 0x05u);
    protocore_signal_snapshot s = know();
    TEST_ASSERT_EQUAL_UINT32(1234u, s.uptime_ms);
    TEST_ASSERT_EQUAL_UINT32(0x0Bu, s.conns_active);
    TEST_ASSERT_EQUAL_UINT32(0x05u, s.listeners_up);

    put_tick(9999u, 0u, 0u);
    s = know();
    TEST_ASSERT_EQUAL_UINT32(9999u, s.uptime_ms);
    TEST_ASSERT_EQUAL_UINT32(0u, s.conns_active);
    TEST_ASSERT_EQUAL_UINT32(0u, s.listeners_up);
}

// Each field is a mask. The count of its bits is the tally, and the place of a bit names the connection. 0x93 has the
// bits 0, 1, 4 and 7, and 0x05 has the bits 0 and 2.
void test_masks_carry_identity_as_well_as_count(void)
{
    put_tick(0u, 0x93u, 0x05u);
    protocore_signal_snapshot s = know();

    TEST_ASSERT_EQUAL_INT(4, __builtin_popcount(s.conns_active));
    TEST_ASSERT_EQUAL_INT(2, __builtin_popcount(s.listeners_up));

    TEST_ASSERT_TRUE((s.conns_active & (1u << 0)) != 0u);
    TEST_ASSERT_TRUE((s.conns_active & (1u << 1)) != 0u);
    TEST_ASSERT_FALSE((s.conns_active & (1u << 2)) != 0u);
    TEST_ASSERT_TRUE((s.conns_active & (1u << 4)) != 0u);
    TEST_ASSERT_TRUE((s.conns_active & (1u << 7)) != 0u);

    TEST_ASSERT_TRUE((s.listeners_up & (1u << 0)) != 0u);
    TEST_ASSERT_FALSE((s.listeners_up & (1u << 1)) != 0u);
    TEST_ASSERT_TRUE((s.listeners_up & (1u << 2)) != 0u);

    // Every connection position and every listener at once, at the bound of the static_asserts of the header.
    put_tick(0u, 0xFFFFFFFFu, 0xFFFFFFFFu);
    s = know();
    TEST_ASSERT_EQUAL_INT(32, __builtin_popcount(s.conns_active));
    TEST_ASSERT_EQUAL_INT(32, __builtin_popcount(s.listeners_up));
}

// know gives a copy. A later deposit does not change a snapshot. Thus one report cannot mix two server states.
void test_know_hands_back_a_copy_not_a_window(void)
{
    put_tick(7u, 1u, 1u);
    protocore_signal_snapshot taken = know();

    put_tick(8888u, 0xFFu, 0x7u);
    put_response(200);

    TEST_ASSERT_EQUAL_UINT32(7u, taken.uptime_ms);
    TEST_ASSERT_EQUAL_UINT32(1u, taken.conns_active);
    TEST_ASSERT_EQUAL_UINT32(1u, taken.listeners_up);
    TEST_ASSERT_EQUAL_UINT32(0u, taken.requests_total);
}

// reset returns the bucket to the state it starts a run in: every field zero.
void test_reset_empties_every_field(void)
{
    put_tick(4242u, 0xFFu, 0x3u);
    put_response(200);
    put_response(404);
    put_response(500);

    Signal.reset(protocore_signaling_span());
    protocore_signal_snapshot s = know();
    TEST_ASSERT_EQUAL_UINT32(0u, s.uptime_ms);
    TEST_ASSERT_EQUAL_UINT32(0u, s.requests_total);
    TEST_ASSERT_EQUAL_UINT32(0u, s.responses_2xx);
    TEST_ASSERT_EQUAL_UINT32(0u, s.responses_4xx);
    TEST_ASSERT_EQUAL_UINT32(0u, s.responses_5xx);
    TEST_ASSERT_EQUAL_UINT32(0u, s.conns_active);
    TEST_ASSERT_EQUAL_UINT32(0u, s.listeners_up);
}

// A read with nowhere to copy to writes nothing and does not follow the null.
void test_a_read_with_no_destination_is_refused(void)
{
    put_tick(5u, 1u, 1u);
    SignalV.out = EMBED_NULL;
    Signal.know(protocore_signaling_span());

    protocore_signal_snapshot s = know();
    TEST_ASSERT_EQUAL_UINT32(5u, s.uptime_ms);
}

// kill hangs the connection up one time, and it does not change the number of the entry. It has no liveness test. Thus
// the transport also gets a number that it rejects.
void test_kill_forwards_the_slot_unfiltered(void)
{
    kill_slot(3);
    TEST_ASSERT_EQUAL_INT(1, g_close_calls);
    TEST_ASSERT_EQUAL_UINT8(3, g_close_slot);

    kill_slot(0);
    TEST_ASSERT_EQUAL_INT(2, g_close_calls);
    TEST_ASSERT_EQUAL_UINT8(0, g_close_slot);

    kill_slot(200);
    TEST_ASSERT_EQUAL_INT(3, g_close_calls);
    TEST_ASSERT_EQUAL_UINT8(200, g_close_slot);
}

// A kill deposits nothing: the bucket is what the loop wrote, and the transport call is not a fact
// about the server's state.
void test_kill_deposits_nothing(void)
{
    put_tick(11u, 0x1u, 0x1u);
    protocore_signal_snapshot before = know();
    kill_slot(1);
    protocore_signal_snapshot after = know();

    TEST_ASSERT_EQUAL_UINT32(before.uptime_ms, after.uptime_ms);
    TEST_ASSERT_EQUAL_UINT32(before.requests_total, after.requests_total);
    TEST_ASSERT_EQUAL_UINT32(before.conns_active, after.conns_active);
}
