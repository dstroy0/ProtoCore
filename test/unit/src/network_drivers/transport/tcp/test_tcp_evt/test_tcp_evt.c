// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for src/network_drivers/transport/tcp/evt.h - the event type and record that every
// layer above the transport reads.
//
// The session and presentation layers see only this header of a connection. A listener sizes its queue storage on
// ::TcpEvt. Thus the cases check the shape. The enum stays one byte, and the four kinds stay distinct. A record
// survives a copy through a real platform queue, with every field intact. The queue storage that a listener reserves is
// big enough for the depth it claims.
//
// This file does not assert the header's own note that a record is "small enough (<=12 bytes on 32-bit)". It is a
// statement about a 32-bit target. On this host embed_word is eight bytes. Thus the record is larger, and the claim
// says nothing checkable. The invariant below holds on every target. The reserved storage has to hold EVT_QUEUE_DEPTH
// records of the record size on that target.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/tcp/common/common.h" // listener_pool: the rows whose queue storage this file sizes
#include "network_drivers/transport/tcp/evt/evt.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"

#include <unity.h>

static embed_u8 g_storage[EVT_QUEUE_DEPTH * EMBED_SIZEOF(TcpEvt)];
static protocore_platform_queue_ctrl g_ctrl;
static protocore_platform_queue g_queue;

void setUp(void)
{
    queue_stage_reset();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_storage), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_storage)));
    g_queue = protocore_platform_queue_create(EVT_QUEUE_DEPTH, EMBED_SIZEOF(TcpEvt), g_storage, &g_ctrl);
}

void tearDown(void)
{
    protocore_platform_queue_delete(g_queue);
}

// ---------------------------------------------------------------------------
// The event type
// ---------------------------------------------------------------------------

// Every listener sizes its queue storage on a record with this enum. Thus the one-byte width of the enum is a
// storage-layout fact, and not a style preference. The header asserts it at compile time. This case says the same thing
// where a failure names itself.
void test_the_event_type_is_one_byte(void)
{
    TEST_ASSERT_EQUAL_UINT(1, EMBED_SIZEOF(EvtType));
}

// The four kinds are what the session layer switches on. Thus no two may collide.
void test_the_four_event_kinds_are_distinct(void)
{
    const EvtType all[] = {EVT_CONNECT, EVT_DATA, EVT_DISCONNECT, EVT_ERROR};
    const int n = (int)(EMBED_SIZEOF(all) / EMBED_SIZEOF(all[0]));
    for (int i = 0; i < n; i++)
    {
        for (int j = i + 1; j < n; j++)
        {
            TEST_ASSERT_NOT_EQUAL(all[i], all[j]);
        }
    }
}

// Every kind fits the byte of the enum.
void test_every_event_kind_fits_one_byte(void)
{
    TEST_ASSERT_TRUE((unsigned)EVT_CONNECT <= 0xFFu);
    TEST_ASSERT_TRUE((unsigned)EVT_DATA <= 0xFFu);
    TEST_ASSERT_TRUE((unsigned)EVT_DISCONNECT <= 0xFFu);
    TEST_ASSERT_TRUE((unsigned)EVT_ERROR <= 0xFFu);
}

// A normal close and an abort are different kinds. RFC 9293 sec 3.6 MUST-12 requires that the layer above knows which
// of the two happened. This pair tells it.
void test_a_normal_close_and_an_abort_are_different_kinds(void)
{
    TEST_ASSERT_NOT_EQUAL(EVT_DISCONNECT, EVT_ERROR);
}

// ---------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------

// The connection id is a byte. Thus it has to name every entry in the pool, and the reserved internal entries too,
// because those also post through this record.
void test_the_slot_field_can_name_every_pool_slot(void)
{
    TEST_ASSERT_TRUE(CONN_POOL_SLOTS <= 0x100);

    TcpEvt e;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&e), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(e)));
    e.slot_id = (embed_u8)(CONN_POOL_SLOTS - 1);
    TEST_ASSERT_EQUAL_UINT8(CONN_POOL_SLOTS - 1, e.slot_id);
}

// The length field carries the bytes of a whole ring, the most that one delivery can report.
void test_the_length_field_holds_a_full_ring(void)
{
    TcpEvt e;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&e), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(e)));
    e.data_len = RX_BUF_SIZE;
    TEST_ASSERT_EQUAL_UINT(RX_BUF_SIZE, e.data_len);
}

// The three fields are independent: writing one does not disturb the others.
void test_the_fields_are_independent(void)
{
    TcpEvt e;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&e), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(e)));
    e.type = EVT_DATA;
    e.slot_id = 5;
    e.data_len = 1234;

    TEST_ASSERT_EQUAL(EVT_DATA, e.type);
    TEST_ASSERT_EQUAL_UINT8(5, e.slot_id);
    TEST_ASSERT_EQUAL_UINT(1234, e.data_len);
}

// ---------------------------------------------------------------------------
// Queue storage
// ---------------------------------------------------------------------------

// A listener embeds its queue storage, sized EVT_QUEUE_DEPTH records. If the record grew past that reserve, a queue
// would write past its own store.
void test_a_listener_reserves_storage_for_the_depth_it_claims(void)
{
    TEST_ASSERT_EQUAL_UINT(EVT_QUEUE_DEPTH * EMBED_SIZEOF(TcpEvt), EMBED_SIZEOF(listener_pool[0]._queue_storage));
    TEST_ASSERT_TRUE(EMBED_SIZEOF(listener_pool[0]._queue_storage) >= EVT_QUEUE_DEPTH * EMBED_SIZEOF(TcpEvt));
}

// The depth absorbs a burst from every connection, and does not block the stack's thread. The configuration sizes it
// for that purpose.
void test_the_queue_depth_covers_a_burst_from_every_slot(void)
{
    TEST_ASSERT_TRUE(EVT_QUEUE_DEPTH >= MAX_CONNS * 4);
}

// The queue copies a record by value. Thus nothing in it can be a pointer into an entry whose life ends before the
// queue drains the record. A round trip has to return every field unchanged.
void test_a_record_survives_a_round_trip_through_a_queue(void)
{
    TcpEvt sent = {EVT_DATA, 3, 4096};
    TEST_ASSERT_EQUAL(PROTOCORE_PLATFORM_OK, protocore_platform_queue_send(g_queue, &sent, 0));

    TcpEvt got;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&got), .val = (embed_u8)(0xFF), .bytes = (EMBED_SIZEOF(got)));
    TEST_ASSERT_EQUAL(PROTOCORE_PLATFORM_OK, protocore_platform_queue_recv(g_queue, &got, 0));

    TEST_ASSERT_EQUAL(EVT_DATA, got.type);
    TEST_ASSERT_EQUAL_UINT8(3, got.slot_id);
    TEST_ASSERT_EQUAL_UINT(4096, got.data_len);
}

// Records come back in the order they went in. Thus a connect is never drained after the data that
// followed it.
void test_records_are_drained_in_the_order_they_were_posted(void)
{
    const TcpEvt in[] = {{EVT_CONNECT, 1, 0}, {EVT_DATA, 1, 10}, {EVT_DATA, 1, 20}, {EVT_DISCONNECT, 1, 0}};
    const int n = (int)(EMBED_SIZEOF(in) / EMBED_SIZEOF(in[0]));
    for (int i = 0; i < n; i++)
    {
        TEST_ASSERT_EQUAL(PROTOCORE_PLATFORM_OK, protocore_platform_queue_send(g_queue, &in[i], 0));
    }

    for (int i = 0; i < n; i++)
    {
        TcpEvt got;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (&got), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(got)));
        TEST_ASSERT_EQUAL(PROTOCORE_PLATFORM_OK, protocore_platform_queue_recv(g_queue, &got, 0));
        TEST_ASSERT_EQUAL(in[i].type, got.type);
        TEST_ASSERT_EQUAL_UINT8(in[i].slot_id, got.slot_id);
        TEST_ASSERT_EQUAL_UINT(in[i].data_len, got.data_len);
    }
}

// Each of the four kinds survives the copy. The queue's item size does not fold one into another.
void test_every_event_kind_survives_the_queue(void)
{
    const EvtType kinds[] = {EVT_CONNECT, EVT_DATA, EVT_DISCONNECT, EVT_ERROR};
    for (int i = 0; i < 4; i++)
    {
        TcpEvt sent = {kinds[i], (embed_u8)i, (embed_word)i * 100};
        TEST_ASSERT_EQUAL(PROTOCORE_PLATFORM_OK, protocore_platform_queue_send(g_queue, &sent, 0));

        TcpEvt got;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (&got), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(got)));
        TEST_ASSERT_EQUAL(PROTOCORE_PLATFORM_OK, protocore_platform_queue_recv(g_queue, &got, 0));
        TEST_ASSERT_EQUAL(kinds[i], got.type);
        TEST_ASSERT_EQUAL_UINT8((embed_u8)i, got.slot_id);
        TEST_ASSERT_EQUAL_UINT((embed_word)i * 100, got.data_len);
    }
}

// An empty queue reports nothing, and does not hand back a stale record.
void test_an_empty_queue_yields_nothing(void)
{
    TcpEvt got;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&got), .val = (embed_u8)(0xAB), .bytes = (EMBED_SIZEOF(got)));
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_PLATFORM_OK, protocore_platform_queue_recv(g_queue, &got, 0));
    TEST_ASSERT_EQUAL_UINT8(0xAB, got.slot_id); // untouched
}

// A script makes the runner. Unity's auto/generate_test_runner.rb scans this file for void test_*(void). It emits
// main() with every case, and each case has the line of its test. Refer to test/gen_test_runners.py.
