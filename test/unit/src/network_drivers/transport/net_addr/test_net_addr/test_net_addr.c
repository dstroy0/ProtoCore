// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for src/network_drivers/transport/net_addr/net_addr.h - the address of the stack as the library's
// protocore_ip.
//
// The address of the stack is a protocore_ip, the form of idemIP. Thus each call copies it and checks the family.
// The cases assert on the bytes, against a literal in each direction.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/net_addr/net_addr.h"
#include "shared/ip/ip.h"

#include <unity.h>

static protocore_net_ip g_stack;
static protocore_ip g_lib;

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_stack), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_stack)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_lib), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_lib)));
    NetAddr.ok = EMBED_FALSE;
}

void tearDown(void)
{
}

static const embed_u8 V6_DOC[16] = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
                                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};

// ---------------------------------------------------------------------------
// Inbound: the address of the stack, read into the library's
// ---------------------------------------------------------------------------

// The four octets land in the first four bytes, in the order they are written in.
void test_v4_reads_into_the_library_address_in_network_order(void)
{
    protocore_net_ip4_set(&g_stack, 192, 0, 2, 13);

    protocore_net_addr_to_ip(&g_stack, &g_lib);

    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_IP_V4, g_lib.family);
    TEST_ASSERT_EQUAL_UINT8(192, g_lib.bytes[0]);
    TEST_ASSERT_EQUAL_UINT8(0, g_lib.bytes[1]);
    TEST_ASSERT_EQUAL_UINT8(2, g_lib.bytes[2]);
    TEST_ASSERT_EQUAL_UINT8(13, g_lib.bytes[3]);
}

// The sixteen bytes cross unchanged.
void test_v6_reads_into_the_library_address_unchanged(void)
{
    protocore_net_ip6_mark(&g_stack);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (protocore_net_ip6_wbytes(&g_stack)), .src = (V6_DOC), .bytes = (16));

    protocore_net_addr_to_ip(&g_stack, &g_lib);

    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_IP_V6, g_lib.family);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(V6_DOC, g_lib.bytes, 16);
}

// A family that names neither version reads as nothing, and not as a wrong v4.
void test_an_unknown_family_reads_as_none(void)
{
    g_lib = protocore_ip_from_v4_octets(10, 0, 0, 1); // something to overwrite
    g_stack.family = PROTOCORE_IP_NONE;
    g_stack.bytes[0] = 192;

    protocore_net_addr_to_ip(&g_stack, &g_lib);

    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_IP_NONE, g_lib.family);
    TEST_ASSERT_EQUAL_UINT8(0, g_lib.bytes[0]);
}

// A null source empties the destination, and does not leave what was there.
void test_a_null_source_empties_the_destination(void)
{
    g_lib = protocore_ip_from_v4_octets(10, 0, 0, 1);

    protocore_net_addr_to_ip(EMBED_NULL, &g_lib);

    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_IP_NONE, g_lib.family);
    TEST_ASSERT_EQUAL_UINT8(0, g_lib.bytes[0]);
}

// A null destination is nowhere to write, so nothing is written.
void test_a_null_destination_reads_nothing(void)
{
    protocore_net_ip4_set(&g_stack, 192, 0, 2, 13);

    protocore_net_addr_to_ip(&g_stack, EMBED_NULL);
}

// ---------------------------------------------------------------------------
// Outbound: the library's address, written into the address of the stack
// ---------------------------------------------------------------------------

// The four octets go first, the twelve after them are zero, and the family is v4.
void test_v4_writes_into_the_stack_address(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_stack), .val = (embed_u8)(0xEE),
               .bytes = (EMBED_SIZEOF(g_stack))); // something to overwrite
    g_lib = protocore_ip_from_v4_octets(198, 51, 100, 7);

    TEST_ASSERT_TRUE(protocore_net_addr_from_ip(&g_lib, &g_stack));

    static const embed_u8 want[16] = {198, 51, 100, 7};
    TEST_ASSERT_TRUE(protocore_net_ip_is_v4(&g_stack));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, g_stack.bytes, 16);
}

// The sixteen bytes cross unchanged, and the family is v6.
void test_v6_writes_into_the_stack_address(void)
{
    g_lib = protocore_ip_from_v6_bytes(V6_DOC);

    TEST_ASSERT_TRUE(protocore_net_addr_from_ip(&g_lib, &g_stack));

    TEST_ASSERT_TRUE(protocore_net_ip_is_v6(&g_stack));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(V6_DOC, protocore_net_ip6_bytes(&g_stack), 16);
}

// An empty address names no family, and the write reports so.
void test_an_empty_address_cannot_be_written(void)
{
    g_lib.family = PROTOCORE_IP_NONE;

    TEST_ASSERT_FALSE(protocore_net_addr_from_ip(&g_lib, &g_stack));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_IP_NONE, g_stack.family);
}

// A null source leaves the destination empty.
void test_a_null_source_cannot_be_written(void)
{
    TEST_ASSERT_FALSE(protocore_net_addr_from_ip(EMBED_NULL, &g_stack));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_IP_NONE, g_stack.family);
}

// A null destination is nowhere to write, and reports false.
void test_a_null_destination_cannot_be_written(void)
{
    g_lib = protocore_ip_from_v4_octets(198, 51, 100, 7);

    TEST_ASSERT_FALSE(protocore_net_addr_from_ip(&g_lib, EMBED_NULL));
}

// ---------------------------------------------------------------------------
// The namespace
// ---------------------------------------------------------------------------

// to_ip carries the operands off the handle and produces what the flat call produces.
void test_the_entry_reads_the_operands_off_the_handle(void)
{
    protocore_net_ip4_set(&g_stack, 203, 0, 113, 42);
    NetAddr.in.addr = &g_stack;
    NetAddr.in.out_ip = &g_lib;

    NetAddr.to_ip(EMBED_NULL);

    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_IP_V4, g_lib.family);
    TEST_ASSERT_EQUAL_UINT8(203, g_lib.bytes[0]);
    TEST_ASSERT_EQUAL_UINT8(0, g_lib.bytes[1]);
    TEST_ASSERT_EQUAL_UINT8(113, g_lib.bytes[2]);
    TEST_ASSERT_EQUAL_UINT8(42, g_lib.bytes[3]);
}

// from_ip reports on the handle, so a caller reads the outcome where it set the operands.
void test_the_entry_reports_the_outcome_on_the_handle(void)
{
    g_lib = protocore_ip_from_v4_octets(203, 0, 113, 42);
    NetAddr.out.ip = &g_lib;
    NetAddr.out.out_addr = &g_stack;

    NetAddr.from_ip(EMBED_NULL);

    TEST_ASSERT_TRUE(NetAddr.ok);
    TEST_ASSERT_TRUE(protocore_net_ip_is_v4(&g_stack));
}

// The false the flat call reports reaches the handle too, and is not dropped on the way.
void test_the_entry_reports_a_refusal_on_the_handle(void)
{
    g_lib.family = PROTOCORE_IP_NONE;
    NetAddr.out.ip = &g_lib;
    NetAddr.out.out_addr = &g_stack;
    NetAddr.ok = EMBED_TRUE;

    NetAddr.from_ip(EMBED_NULL);

    TEST_ASSERT_FALSE(NetAddr.ok);
}

// A table of same-typed function pointers initialized by position binds to whatever order the
// struct declares, so a member inserted into the header shifts every binding after it and still
// compiles. Each entry is called for behavior only that entry produces.
void test_each_entry_reaches_the_call_its_name_promises(void)
{
    protocore_net_ip4_set(&g_stack, 192, 0, 2, 13);
    NetAddr.in.addr = &g_stack;
    NetAddr.in.out_ip = &g_lib;
    NetAddr.ok = EMBED_TRUE;

    NetAddr.to_ip(EMBED_NULL); // reads; leaves ok alone

    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_IP_V4, g_lib.family);
    TEST_ASSERT_TRUE(NetAddr.ok);

    protocore_net_ip other;
    NetAddr.out.ip = &g_lib;
    NetAddr.out.out_addr = &other;

    NetAddr.from_ip(EMBED_NULL); // writes; reports

    TEST_ASSERT_TRUE(NetAddr.ok);
    TEST_ASSERT_TRUE(protocore_net_ip_is_v4(&other));
}

// A round trip through both directions is the address it started as, byte for byte.
void test_a_v4_round_trip_is_the_address_it_started_as(void)
{
    protocore_net_ip4_set(&g_stack, 192, 0, 2, 13);
    protocore_net_ip back;

    protocore_net_addr_to_ip(&g_stack, &g_lib);
    TEST_ASSERT_TRUE(protocore_net_addr_from_ip(&g_lib, &back));

    TEST_ASSERT_EQUAL_UINT8(g_stack.family, back.family);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_stack.bytes, back.bytes, 16);
}

// The same, for the sixteen-byte address.
void test_a_v6_round_trip_is_the_address_it_started_as(void)
{
    protocore_net_ip6_mark(&g_stack);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (protocore_net_ip6_wbytes(&g_stack)), .src = (V6_DOC), .bytes = (16));
    protocore_net_ip back;

    protocore_net_addr_to_ip(&g_stack, &g_lib);
    TEST_ASSERT_TRUE(protocore_net_addr_from_ip(&g_lib, &back));

    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_IP_V6, back.family);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(V6_DOC, back.bytes, 16);
}
