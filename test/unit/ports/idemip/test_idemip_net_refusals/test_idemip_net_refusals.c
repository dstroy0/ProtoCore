// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the refusals of the idemIP adapter (src/ports/idemip/idemip_net.c). Each public call fails closed: a
// call that cannot do its work changes no state. The cases call the adapter before the stack starts, with a EMBED_NULL
// argument, on a block of another kind, and with a full table. The first case runs before anything starts the stack.
// Thus it must stay first in this file.

#include "ports/idemip/idemip_net.h"
#include "protocore_net_host.h"

#include <unity.h>

#define REFUSAL_PORT 5410u

/** @brief More blocks than any table of the adapter holds. */
#define REFUSAL_BLOCKS 32u

static embed_bool s_begun;

void setUp(void)
{
    if (s_begun)
    {
        host_peer_begin();
    }
}

void tearDown(void)
{
    s_begun = EMBED_TRUE; // each case after the first one has the stack
}

static protocore_net_ip ip4(embed_u8 first, embed_u8 second, embed_u8 third, embed_u8 fourth)
{
    protocore_net_ip address;
    protocore_net_ip4_set(&address, first, second, third, fourth);
    return address;
}

static protocore_net_ip ip6(embed_u8 first, embed_u8 second, embed_u8 last)
{
    protocore_net_ip address = {PROTOCORE_NET_TYPE_V6, {0}};
    address.bytes[0] = first;
    address.bytes[1] = second;
    address.bytes[15] = last;
    return address;
}

void test_each_call_refuses_before_the_stack_starts(void)
{
    protocore_pcb block = {0};
    protocore_udp_pcb datagrams = {0};
    protocore_pbuf buffer = {0};
    const protocore_net_ip host = ip4(192u, 0u, 2u, 1u);
    const protocore_net_ip group4 = ip4(239u, 1u, 2u, 3u);
    const protocore_net_ip group6 = ip6(0xFFu, 0x05u, 0x42u);
    embed_u32 word = 0u;
    TEST_ASSERT_FALSE(protocore_net_reset());
    TEST_ASSERT_EQUAL_UINT32(10u, protocore_net_pass_wait()); // the longest wait, because nothing is due
    protocore_net_pass();
    TEST_ASSERT_FALSE(protocore_net_set_addr4(1u, 1u, 1u));
    TEST_ASSERT_FALSE(protocore_net_get_addr4(&word, &word, &word));
    TEST_ASSERT_FALSE(protocore_net_get_addr6(0u, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_bind(&block, &host, REFUSAL_PORT));
    TEST_ASSERT_NULL(protocore_net_listen(&block, 1u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_connect(&block, &host, REFUSAL_PORT, EMBED_NULL));
    protocore_net_close(&block);
    protocore_net_abort(&block);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_write(&block, "x", 1u, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_output(&block));
    protocore_net_recved(&block, 1u);
    protocore_net_nagle_disable(&block);
    protocore_net_opt_set(&block, PROTOCORE_NET_OPT_REUSEADDR);
    TEST_ASSERT_EQUAL_UINT16(0u, protocore_net_sndbuf(&block));
    TEST_ASSERT_NULL(protocore_net_tcp_find(1u, 1u));
    TEST_ASSERT_NULL(protocore_net_udp_find(1u));
    TEST_ASSERT_NULL(protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM));
    protocore_net_pbuf_free(&buffer);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_udp_bind(&datagrams, EMBED_NULL, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_udp_sendto(&datagrams, &buffer, &host, 9u));
    protocore_net_udp_remove(&datagrams);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_igmp_join(EMBED_NULL, &group4));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_igmp_leave(EMBED_NULL, &group4));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_mld6_join(EMBED_NULL, &group6));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_mld6_leave(EMBED_NULL, &group6));
    TEST_ASSERT_EQUAL_UINT32(0u, block.so_options);
}

void test_each_tcp_call_refuses_a_missing_block_and_a_block_of_another_kind(void)
{
    const protocore_net_ip host = ip4(192u, 0u, 2u, 1u);
    const protocore_net_ip none = {PROTOCORE_IP_NONE, {0}};
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_bind(EMBED_NULL, &host, REFUSAL_PORT));
    TEST_ASSERT_NULL(protocore_net_listen(EMBED_NULL, 1u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_connect(EMBED_NULL, &host, REFUSAL_PORT, EMBED_NULL));
    protocore_net_close(EMBED_NULL);
    protocore_net_abort(EMBED_NULL);
    protocore_net_arg(EMBED_NULL, EMBED_NULL);
    protocore_net_on_recv(EMBED_NULL, EMBED_NULL);
    protocore_net_on_sent(EMBED_NULL, EMBED_NULL);
    protocore_net_on_accept(EMBED_NULL, EMBED_NULL);
    protocore_net_on_err(EMBED_NULL, EMBED_NULL);
    protocore_net_recved(EMBED_NULL, 1u);
    protocore_net_nagle_disable(EMBED_NULL);
    protocore_net_opt_set(EMBED_NULL, PROTOCORE_NET_OPT_REUSEADDR);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_write(EMBED_NULL, "x", 1u, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_output(EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT16(0u, protocore_net_sndbuf(EMBED_NULL));

    // A new block has no connection: nothing goes out on it
    protocore_pcb *block = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    TEST_ASSERT_NOT_NULL(block);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_connect(block, EMBED_NULL, REFUSAL_PORT, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_connect(block, &none, REFUSAL_PORT, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_write(block, "x", 1u, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_write(block, EMBED_NULL, 1u, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_output(block));
    TEST_ASSERT_EQUAL_UINT16(0u, protocore_net_sndbuf(block));
    protocore_net_recved(block, 1u);
    protocore_net_nagle_disable(block);

    // A listener has its port and its kind already
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(block, EMBED_NULL, REFUSAL_PORT));
    block = protocore_net_listen(block, 0u);
    TEST_ASSERT_NOT_NULL(block);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_bind(block, EMBED_NULL, REFUSAL_PORT + 1u));
    TEST_ASSERT_NULL(protocore_net_listen(block, 1u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_connect(block, &host, REFUSAL_PORT, EMBED_NULL));
    protocore_net_abort(block); // the abort of a listener is its close

    // A block that is free already closes with no work
    protocore_net_close(block);
}

// RFC 9293 sec 3.9.1.1: an OPEN on a port that a local socket holds is an error. Two addresses that no segment can
// share do not conflict.
void test_a_bind_refuses_only_an_address_that_overlaps(void)
{
    const protocore_net_ip first = ip4(192u, 0u, 2u, 1u);
    const protocore_net_ip second = ip4(192u, 0u, 2u, 2u);
    const protocore_net_ip six = ip6(0x20u, 0x01u, 1u);
    const protocore_net_ip other_six = ip6(0x20u, 0x01u, 2u);
    const protocore_net_ip zero = ip4(0u, 0u, 0u, 0u);
    protocore_pcb *const held = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    protocore_pcb *const block = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    TEST_ASSERT_NOT_NULL(held);
    TEST_ASSERT_NOT_NULL(block);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(held, &first, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_USE, protocore_net_bind(block, &first, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_USE, protocore_net_bind(block, &zero, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_USE, protocore_net_bind(block, EMBED_NULL, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(block, &second, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(block, &six, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(held, &six, REFUSAL_PORT + 1u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_USE, protocore_net_bind(held, &six, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(held, &other_six, REFUSAL_PORT));

    // The option counts only where both blocks have it
    protocore_net_opt_set(held, PROTOCORE_NET_OPT_REUSEADDR);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_USE, protocore_net_bind(held, &six, REFUSAL_PORT));
    protocore_net_opt_set(block, PROTOCORE_NET_OPT_REUSEADDR);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(held, &six, REFUSAL_PORT));

    // Port 0 asks for no port, and thus holds none
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(held, &first, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(block, &first, 0u));
    protocore_net_close(held);
    protocore_net_close(block);
}

// A listener on an address of one version takes a listener of that version alone. The adapter refuses a second listener
// on the same socket, and the block of the caller stays as it was.
void test_a_listener_of_one_version_and_a_second_listener(void)
{
    const protocore_net_ip addresses[2] = {ip4(192u, 0u, 2u, 1u), ip6(0x20u, 0x01u, 1u)};
    for (embed_word i = 0u; i < 2u; i++)
    {
        protocore_pcb *first = protocore_net_new(PROTOCORE_NET_TYPE_V4);
        TEST_ASSERT_NOT_NULL(first);
        protocore_net_opt_set(first, PROTOCORE_NET_OPT_REUSEADDR);
        TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(first, &addresses[i], REFUSAL_PORT));
        first = protocore_net_listen(first, 1u);
        TEST_ASSERT_NOT_NULL(first);
        protocore_pcb *const second = protocore_net_new(PROTOCORE_NET_TYPE_V4);
        TEST_ASSERT_NOT_NULL(second);
        protocore_net_opt_set(second, PROTOCORE_NET_OPT_REUSEADDR);
        TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(second, &addresses[i], REFUSAL_PORT));
        TEST_ASSERT_NULL(protocore_net_listen(second, 1u));
        TEST_ASSERT_EQUAL_UINT16(REFUSAL_PORT, second->local_port);
        protocore_net_close(second);
        protocore_net_close(first);
    }
}

// The table of control blocks and the table of bindings each refuse one entry more than they hold. Each entry comes
// back with its close.
void test_a_full_table_refuses_and_a_close_gives_the_entry_back(void)
{
    protocore_pcb *blocks[REFUSAL_BLOCKS] = {EMBED_NULL};
    protocore_udp_pcb *bindings[REFUSAL_BLOCKS] = {EMBED_NULL};
    for (unsigned round = 0u; round < 2u; round++)
    {
        embed_word taken = 0u;
        while (taken < REFUSAL_BLOCKS && (blocks[taken] = protocore_net_new(PROTOCORE_NET_TYPE_V4)) != EMBED_NULL)
        {
            taken++;
        }
        TEST_ASSERT_GREATER_THAN_size_t(0u, taken);
        TEST_ASSERT_LESS_THAN_size_t(REFUSAL_BLOCKS, taken);
        for (embed_word i = 0u; i < taken; i++)
        {
            protocore_net_close(blocks[i]);
        }
        taken = 0u;
        while (taken < REFUSAL_BLOCKS && (bindings[taken] = protocore_net_udp_new()) != EMBED_NULL)
        {
            taken++;
        }
        TEST_ASSERT_GREATER_THAN_size_t(0u, taken);
        TEST_ASSERT_LESS_THAN_size_t(REFUSAL_BLOCKS, taken);
        for (embed_word i = 0u; i < taken; i++)
        {
            protocore_net_udp_remove(bindings[i]);
        }
    }
}

void test_the_packet_buffers_refuse_a_length_and_a_buffer_past_the_pool(void)
{
    TEST_ASSERT_NULL(protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 0xFFFFu, PROTOCORE_NET_PBUF_RAM));
    protocore_pbuf *held[PROTOCORE_NET_PBUFS] = {EMBED_NULL};
    for (embed_word i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        held[i] = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM);
        TEST_ASSERT_NOT_NULL(held[i]);
    }
    TEST_ASSERT_NULL(protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = held[0]->payload, .src = "abcd", .bytes = 4u);
    char out[4] = {0};
    TEST_ASSERT_EQUAL_UINT16(0u, protocore_net_pbuf_copy(EMBED_NULL, out, 4u, 0u));
    TEST_ASSERT_EQUAL_UINT16(0u, protocore_net_pbuf_copy(held[0], EMBED_NULL, 4u, 0u));
    TEST_ASSERT_EQUAL_UINT16(0u, protocore_net_pbuf_copy(held[0], out, 4u, 4u));
    TEST_ASSERT_EQUAL_UINT16(1u, protocore_net_pbuf_copy(held[0], out, 4u, 3u));
    TEST_ASSERT_EQUAL_CHAR('d', out[0]);
    TEST_ASSERT_EQUAL_UINT16(2u, protocore_net_pbuf_copy(held[0], out, 2u, 0u));
    TEST_ASSERT_EQUAL_CHAR('a', out[0]);
    protocore_pbuf foreign = {0};
    protocore_net_pbuf_free(EMBED_NULL);
    protocore_net_pbuf_free(&foreign); // a buffer that the pool does not hold frees none
    TEST_ASSERT_NULL(protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM));
    for (embed_word i = 0u; i < PROTOCORE_NET_PBUFS; i++)
    {
        protocore_net_pbuf_free(held[i]);
    }
    held[0] = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM);
    TEST_ASSERT_NOT_NULL(held[0]);
    protocore_net_pbuf_free(held[0]);
}

void test_each_udp_call_refuses_a_missing_argument(void)
{
    const protocore_net_ip host = ip4(192u, 0u, 2u, 1u);
    const protocore_net_ip none = {PROTOCORE_IP_NONE, {0}};
    protocore_udp_pcb empty = {0};
    protocore_udp_pcb *const pcb = protocore_net_udp_new();
    protocore_pbuf *const b = protocore_net_pbuf_alloc(PROTOCORE_NET_PBUF_TRANSPORT, 4u, PROTOCORE_NET_PBUF_RAM);
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_NOT_NULL(b);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_udp_bind(EMBED_NULL, EMBED_NULL, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_udp_bind(&empty, EMBED_NULL, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_udp_sendto(EMBED_NULL, b, &host, 9u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_udp_sendto(pcb, EMBED_NULL, &host, 9u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_udp_sendto(pcb, b, EMBED_NULL, 9u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_udp_sendto(&empty, b, &host, 9u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_udp_sendto(pcb, b, &none, 9u));
    protocore_net_udp_recv(EMBED_NULL, EMBED_NULL, EMBED_NULL);
    protocore_net_udp_remove(EMBED_NULL);
    protocore_net_udp_remove(&empty);
    protocore_net_opt_set(&empty, PROTOCORE_NET_OPT_REUSEADDR); // no block of the adapter
    TEST_ASSERT_EQUAL_UINT32(0u, empty.so_options);
    protocore_net_pbuf_free(b);
    protocore_net_udp_remove(pcb);
}

// Two bindings share one port only where both have the option. The entry stays with the last one.
void test_a_shared_udp_port_stays_until_its_last_binding(void)
{
    protocore_udp_pcb *const first = protocore_net_udp_new();
    protocore_udp_pcb *const second = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(first);
    TEST_ASSERT_NOT_NULL(second);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(first, EMBED_NULL, REFUSAL_PORT));
    protocore_net_opt_set(second, PROTOCORE_NET_OPT_REUSEADDR);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_USE, protocore_net_udp_bind(second, EMBED_NULL, REFUSAL_PORT));
    protocore_net_opt_set(first, PROTOCORE_NET_OPT_REUSEADDR);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(second, EMBED_NULL, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_PTR(first, protocore_net_udp_find(REFUSAL_PORT));
    protocore_net_udp_remove(first);
    TEST_ASSERT_EQUAL_PTR(second, protocore_net_udp_find(REFUSAL_PORT));
    TEST_ASSERT_TRUE(host_peer_udp_bound(REFUSAL_PORT));
    protocore_net_udp_remove(second);
    TEST_ASSERT_NULL(protocore_net_udp_find(REFUSAL_PORT));
}

// A bind to the address of any takes the port of both IP versions, or of neither one. Here another binding holds the
// port of IPv6 alone. After the refusal, a datagram over IPv4 to the port finds no binding.
void test_a_refused_udp_bind_holds_no_port(void)
{
    const protocore_net_ip any6 = ip6(0u, 0u, 0u);
    protocore_udp_pcb *const six = protocore_net_udp_new();
    protocore_udp_pcb *const both = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(six);
    TEST_ASSERT_NOT_NULL(both);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(six, &any6, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_USE, protocore_net_udp_bind(both, &any6, REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_USE, protocore_net_udp_bind(both, EMBED_NULL, REFUSAL_PORT));
    TEST_ASSERT_FALSE(host_peer_udp_bound(REFUSAL_PORT));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(both, EMBED_NULL, REFUSAL_PORT + 1u));
    TEST_ASSERT_TRUE(host_peer_udp_bound(REFUSAL_PORT + 1u));
    protocore_net_udp_remove(both);
    protocore_net_udp_remove(six);
}

void test_each_group_call_refuses_an_address_that_is_no_group(void)
{
    const protocore_net_ip host4 = ip4(192u, 0u, 2u, 1u);
    const protocore_net_ip host6 = ip6(0x20u, 0x01u, 1u);
    const protocore_net_ip group4 = ip4(239u, 1u, 2u, 3u);
    const protocore_net_ip group6 = ip6(0xFFu, 0x05u, 0x42u);
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_igmp_join(EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_igmp_join(EMBED_NULL, &host6));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_VAL, protocore_net_igmp_join(EMBED_NULL, &host4));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_igmp_leave(EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_igmp_leave(EMBED_NULL, &host6));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_VAL, protocore_net_igmp_leave(EMBED_NULL, &group4)); // no member
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_mld6_join(EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_mld6_join(EMBED_NULL, &host4));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_mld6_join(EMBED_NULL, &host6));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_mld6_leave(EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_mld6_leave(EMBED_NULL, &host4));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_mld6_leave(EMBED_NULL, &host6));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_VAL, protocore_net_mld6_leave(EMBED_NULL, &group6)); // no member
}

// RFC 1112 sec 4 and RFC 4291 sec 2.8: the membership of the all-hosts group and of the all-nodes group is permanent.
void test_the_group_of_each_host_has_no_join_and_no_leave(void)
{
    const protocore_net_ip hosts = ip4(224u, 0u, 0u, 1u);
    const protocore_net_ip nodes = ip6(0xFFu, 0x02u, 1u);
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    const unsigned leaves = host_peer_mld_leaves();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_igmp_join(EMBED_NULL, &hosts));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_igmp_leave(EMBED_NULL, &hosts));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_mld6_join(EMBED_NULL, &nodes));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_mld6_leave(EMBED_NULL, &nodes));
    TEST_ASSERT_EQUAL_UINT(leaves, host_peer_mld_leaves());
}

void test_the_server_calls_refuse_an_address_of_no_version(void)
{
    const protocore_net_ip none = {PROTOCORE_IP_NONE, {0}};
    const protocore_net_ip server = ip4(192u, 0u, 2u, 53u);
    protocore_net_ip held = none;
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_dns_server_set(EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_dns_server_set(&none));
    TEST_ASSERT_FALSE(protocore_net_dns_server_get(EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_net_ntp_server_get(EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_net_dns_server_get(&held));
    TEST_ASSERT_FALSE(protocore_net_ntp_server_get(&held));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_dns_server_set(&server));
    TEST_ASSERT_TRUE(protocore_net_dns_server_get(&held));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(server.bytes, held.bytes, 4u);
}

void test_the_address_calls_take_no_place_and_refuse_an_index_past_the_table(void)
{
    embed_u32 address = 0u;
    TEST_ASSERT_TRUE(protocore_net_get_addr4(EMBED_NULL, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_net_get_addr4(&address, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX32(HOST_PEER_STACK_IP, address);
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_net_get_addr6(0u, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_net_get_addr6(0xFFu, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_net_set_addr4(0u, 0u, 0u));
    TEST_ASSERT_FALSE(protocore_net_get_addr4(&address, EMBED_NULL, EMBED_NULL));
}

// RFC 1122 sec 3.2.1.3 and RFC 6724 sec 4: a connect needs a source address of the version of its destination.
void test_a_connect_with_no_source_address_is_refused(void)
{
    TEST_ASSERT_TRUE(protocore_net_reset()); // the interface has no address of either version
    const protocore_net_ip four = ip4(192u, 0u, 2u, 1u);
    const protocore_net_ip six = ip6(0x20u, 0x01u, 1u);
    protocore_pcb *const block = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    TEST_ASSERT_NOT_NULL(block);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_CONN, protocore_net_connect(block, &six, REFUSAL_PORT, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_CONN, protocore_net_connect(block, &four, REFUSAL_PORT, EMBED_NULL));
    protocore_net_close(block);
}

static protocore_net_err refuse_connection(void *arg, protocore_pcb *pcb, protocore_net_err err)
{
    (void)arg;
    (void)pcb;
    (void)err;
    return PROTOCORE_NET_ERR_MEM;
}

// RFC 9293 sec 3.10.5: a listener with no accept callback takes no connection, and a callback can refuse one. The peer
// then gets a reset, and the control block is free again.
void test_a_connection_that_no_user_takes_draws_a_reset(void)
{
    protocore_pcb *listener = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    TEST_ASSERT_NOT_NULL(listener);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(listener, PROTOCORE_NET_ADDR_ANY, REFUSAL_PORT));
    listener = protocore_net_listen(listener, 2u);
    TEST_ASSERT_NOT_NULL(listener);
    for (unsigned round = 0u; round < 2u; round++)
    {
        const int resets = mock_abort_call_count();
        const int conn = host_peer_connect(REFUSAL_PORT);
        host_peer_pump();
        TEST_ASSERT_EQUAL_INT(resets + 1, mock_abort_call_count());
        TEST_ASSERT_TRUE(conn < 0 || host_peer_stack_pcb(conn) == EMBED_NULL);
        protocore_net_on_accept(listener, refuse_connection);
    }
    protocore_net_close(listener);
}

// The transport waits for an ACK while the queue of a connection has data. A write of no octets gets no ACK. Thus it
// leaves an empty queue empty, and it does not clear a queue that has data.
void test_a_write_of_no_octets_adds_nothing_to_the_queue(void)
{
    protocore_pcb *const block = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(block);
    host_peer_stall(host_peer_conn_of(block), EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(block, "x", 0u, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, block->snd_queuelen);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(block, "x", 1u, 0u));
    TEST_ASSERT_EQUAL_UINT(1u, block->snd_queuelen);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(block, "x", 0u, 0u));
    TEST_ASSERT_EQUAL_UINT(1u, block->snd_queuelen);
    protocore_net_abort(block);
}

// RFC 9293 sec 3.6.1 SHLD-3: the user closed both directions, and nobody reads the data that comes after. A reset tells
// the peer of the loss.
void test_data_after_a_close_draws_a_reset(void)
{
    protocore_pcb *const block = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(block);
    const int conn = host_peer_conn_of(block);
    // The window of the peer is zero. Thus the FIN stays behind the octet, and the peer does not close its side.
    host_peer_stall(conn, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(block, "x", 1u, 0u));
    protocore_net_close(block);
    const int resets = mock_abort_call_count();
    (void)host_peer_send(conn, "late", 4u);
    host_peer_pump();
    TEST_ASSERT_EQUAL_INT(resets + 1, mock_abort_call_count());
}

// RFC 9293 sec 3.10.2 and sec 3.10.4: the stack has one queue for the writes of each connection. Where another
// connection has each entry of it, a write and a close still succeed. The octets and the FIN go out when an entry is
// free.
void test_a_write_and_a_close_with_no_queue_entry_go_out_later(void)
{
    protocore_pcb *const first = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(first);
    const int first_conn = host_peer_conn_of(first);
    protocore_pcb *const second = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(second);
    const int second_conn = host_peer_conn_of(second);
    host_peer_hold(first_conn, EMBED_TRUE);
    for (unsigned entry = 0u; entry < IDEMIP_TCP_SEGS; entry++)
    {
        TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(first, "f", 1u, 0u));
        TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(first));
    }
    const embed_u32 before = host_peer_rcv_nxt(second_conn);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(second, "second", 6u, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(second));
    protocore_net_close(second);
    host_peer_pump();
    TEST_ASSERT_EQUAL_UINT32(before, host_peer_rcv_nxt(second_conn));
    TEST_ASSERT_FALSE(host_peer_fin_seen(second_conn));

    host_peer_hold(first_conn, EMBED_FALSE);
    host_peer_advance(IDEMIP_TCP_DELACK_MS);
    TEST_ASSERT_TRUE(host_peer_fin_seen(second_conn));
    // The FIN has a sequence number too
    TEST_ASSERT_EQUAL_UINT32(before + 7u, host_peer_rcv_nxt(second_conn));
}

// A connection with no receive callback takes the octets and drops them, and its window opens for them.
void test_a_block_with_no_receive_callback_keeps_its_window_open(void)
{
    static const embed_u8 text[1000] = {0};
    protocore_pcb *const block = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(block);
    const int conn = host_peer_conn_of(block);
    for (unsigned part = 0u; part < 8u; part++)
    {
        TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(text), host_peer_send(conn, text, EMBED_SIZEOF(text)));
    }
    TEST_ASSERT_TRUE(host_peer_window(conn) != 0u);
}

void test_the_address_text_refuses_a_missing_argument(void)
{
    const protocore_net_ip host = ip4(192u, 0u, 2u, 1u);
    protocore_net_ip parsed;
    char text[16] = "x";
    TEST_ASSERT_EQUAL_INT(0, protocore_net_ip_parse(EMBED_NULL, &parsed));
    TEST_ASSERT_EQUAL_INT(0, protocore_net_ip_parse("192.0.2.1", EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(0, protocore_net_ip_parse("192.0.2", &parsed));
    TEST_ASSERT_EQUAL_INT(1, protocore_net_ip_parse("192.0.2.1", &parsed));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(host.bytes, parsed.bytes, 4u);
    TEST_ASSERT_NULL(protocore_net_ip_print(&host, EMBED_NULL, 16));
    TEST_ASSERT_EQUAL_PTR(text, protocore_net_ip_print(&host, text, 0));
    TEST_ASSERT_EQUAL_STRING("x", text);
    TEST_ASSERT_EQUAL_STRING("", protocore_net_ip_print(EMBED_NULL, text, (int)EMBED_SIZEOF(text)));
    TEST_ASSERT_EQUAL_STRING("192.0.2.1", protocore_net_ip_print(&host, text, (int)EMBED_SIZEOF(text)));
}

void test_a_marshaled_call_needs_a_function_and_a_record(void)
{
    protocore_net_call call = {0};
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_ARG, protocore_net_call_marshal(EMBED_NULL, &call));
    TEST_ASSERT_TRUE(protocore_net_start()); // a second start finds the stack
}

static unsigned s_heard;

static void hear(void *arg, protocore_udp_pcb *pcb, protocore_pbuf *p, const protocore_net_ip *addr, embed_u16 port)
{
    (void)arg;
    (void)pcb;
    (void)addr;
    (void)port;
    s_heard++;
    protocore_net_pbuf_free(p);
}

// RFC 8504 sec 5.3: a host can limit the options of a packet that it takes. A header with one PadN option arrives. A
// header with nine options that are no padding, and one with 14 Pad1 options in a row, go to no socket. The host sends
// no answer to them.
void test_an_ipv6_packet_with_too_many_options_goes_to_no_socket(void)
{
    static const embed_u8 PADDED[6] = {1u, 4u};
    static const embed_u8 PAD1_RUN[14] = {0u};
    // Nine options of two octets with the type 0x1E, which a host that does not know it steps over, then a PadN
    static const embed_u8 MANY[22] = {0x1Eu, 0u,    0x1Eu, 0u,    0x1Eu, 0u,    0x1Eu, 0u, 0x1Eu, 0u, 0x1Eu,
                                      0u,    0x1Eu, 0u,    0x1Eu, 0u,    0x1Eu, 0u,    1u, 2u,    0u, 0u};
    protocore_net_ip own;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&own));
    protocore_udp_pcb *const pcb = protocore_net_udp_new();
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_udp_bind(pcb, PROTOCORE_NET_ADDR_ANY, REFUSAL_PORT));
    protocore_net_udp_recv(pcb, hear, EMBED_NULL);
    s_heard = 0u;
    host_peer_ip6_options_send(own.bytes, REFUSAL_PORT, PADDED, EMBED_SIZEOF(PADDED));
    const unsigned padded = s_heard;
    host_peer_ip6_options_send(own.bytes, REFUSAL_PORT, PAD1_RUN, EMBED_SIZEOF(PAD1_RUN));
    host_peer_ip6_options_send(own.bytes, REFUSAL_PORT, MANY, EMBED_SIZEOF(MANY));
    protocore_net_udp_remove(pcb);
    TEST_ASSERT_EQUAL_UINT(1u, padded);
    TEST_ASSERT_EQUAL_UINT(1u, s_heard);
}
