// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the ICMP errors of a TCP connection in the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the gateway. It drops each segment to one port and answers with a Destination
// Unreachable.
//
// RFC 9293 sec 3.9.2.2: a hard error ends the connection that it quotes, and a soft error does not. RFC 5927 sec 5.2:
// a connection in a synchronized state takes a hard error as a soft one. RFC 5927 sec 4.1: an error that quotes no
// sequence number in flight changes nothing.

#include "ports/idemip/idemip_net.h" // protocore_net_connect, protocore_net_write
#include "protocore_net_host.h"
#include "src/idemip.h" // IDEMIP_ICMP_DU_PORT, IDEMIP_TCP_PCBS

#include <unity.h>

/** @brief The port of the peer that each case connects to. */
#define ICMP_PEER_PORT 7001u

/** @brief RFC 792: the code of a host that the gateway cannot reach, a soft error. */
#define ICMP_CODE_HOST 1u

static const char s_text[] = "the text of the connection";

static unsigned s_connects;         ///< the connect callbacks since the start of the case
static unsigned s_errors;           ///< the error callbacks since the start of the case
static protocore_net_err s_err_got; ///< the error of the last one

void setUp(void)
{
    host_peer_begin();
    s_connects = 0u;
    s_errors = 0u;
    s_err_got = PROTOCORE_NET_OK;
}

void tearDown(void)
{
    host_peer_unreachable(0u, 0u);
    host_peer_path_mtu(0u, 0u);
}

static protocore_net_err on_connect(void *arg, protocore_pcb *pcb, protocore_net_err err)
{
    (void)arg;
    (void)pcb;
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, err);
    s_connects++;
    return PROTOCORE_NET_OK;
}

static void on_err(void *arg, protocore_net_err err)
{
    (void)arg;
    s_errors++;
    s_err_got = err;
}

// Starts a connection to ICMP_PEER_PORT of the peer.
static protocore_pcb *connect_begin(void)
{
    protocore_pcb *const pcb = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    TEST_ASSERT_NOT_NULL(pcb);
    protocore_net_on_err(pcb, on_err);
    protocore_net_ip to;
    // Explicit casts take one octet each out of the word
    protocore_net_ip4_set(&to, (embed_u8)(HOST_PEER_IP >> 24), (embed_u8)(HOST_PEER_IP >> 16),
                          (embed_u8)(HOST_PEER_IP >> 8), (embed_u8)HOST_PEER_IP);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_connect(pcb, &to, (embed_u16)ICMP_PEER_PORT, on_connect));
    host_peer_pump();
    return pcb;
}

// RFC 9293 SHLD-26: a Port Unreachable for the SYN ends the connect, as a reset does. Each connect gives its TCB back.
// Thus more connects than the stack has TCBs all get the same answer.
void test_a_port_unreachable_refuses_the_connect(void)
{
    host_peer_unreachable((embed_u16)ICMP_PEER_PORT, (embed_u8)IDEMIP_ICMP_DU_PORT);
    for (unsigned tries = 1u; tries <= IDEMIP_TCP_PCBS + 1u; tries++)
    {
        (void)connect_begin();
        TEST_ASSERT_EQUAL_UINT(tries, host_peer_gateway_refusals());
        TEST_ASSERT_EQUAL_UINT(tries, s_errors);
        TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_ERR_RST, s_err_got);
    }
    TEST_ASSERT_EQUAL_UINT(0u, s_connects);
}

// RFC 9293 MUST-56: a soft error does not end the connect. The SYN goes again, and the peer answers it.
void test_a_host_unreachable_leaves_the_connect(void)
{
    host_peer_unreachable((embed_u16)ICMP_PEER_PORT, (embed_u8)ICMP_CODE_HOST);
    protocore_pcb *const pcb = connect_begin();
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_gateway_refusals());
    TEST_ASSERT_EQUAL_UINT(0u, s_errors);
    TEST_ASSERT_EQUAL_UINT(0u, s_connects);
    host_peer_unreachable(0u, 0u);
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(0u, s_errors);
    TEST_ASSERT_EQUAL_UINT(1u, s_connects);
    protocore_net_abort(pcb);
}

// RFC 5927 sec 4.1: a Port Unreachable that quotes another sequence number is a forged one. The connect goes on.
void test_a_forged_port_unreachable_leaves_the_connect(void)
{
    host_peer_path_mtu(0u, 0x40000000u);
    host_peer_unreachable((embed_u16)ICMP_PEER_PORT, (embed_u8)IDEMIP_ICMP_DU_PORT);
    protocore_pcb *const pcb = connect_begin();
    TEST_ASSERT_EQUAL_UINT(1u, host_peer_gateway_refusals());
    TEST_ASSERT_EQUAL_UINT(0u, s_errors);
    host_peer_unreachable(0u, 0u);
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(1u, s_connects);
    protocore_net_abort(pcb);
}

// RFC 5927 sec 5.2: a Port Unreachable does not end an open connection. The text goes again, and it reaches the peer.
void test_a_port_unreachable_leaves_an_open_connection(void)
{
    protocore_pcb *const pcb = connect_begin();
    TEST_ASSERT_EQUAL_UINT(1u, s_connects);
    host_peer_unreachable((embed_u16)ICMP_PEER_PORT, (embed_u8)IDEMIP_ICMP_DU_PORT);
    tcp_capture_reset();
    // Explicit cast narrows the length of the text above
    const embed_u16 len = (embed_u16)(EMBED_SIZEOF(s_text) - 1u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(pcb, s_text, len, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(pcb));
    host_peer_pump();
    TEST_ASSERT_TRUE(host_peer_gateway_refusals() >= 1u);
    TEST_ASSERT_EQUAL_UINT(0u, s_errors);
    TEST_ASSERT_EQUAL_UINT(0u, tcp_captured_len());
    host_peer_unreachable(0u, 0u);
    host_peer_advance(5000u);
    TEST_ASSERT_EQUAL_UINT(0u, s_errors);
    TEST_ASSERT_EQUAL_UINT(len, tcp_captured_len());
    TEST_ASSERT_EQUAL_STRING(s_text, tcp_captured());
    protocore_net_abort(pcb);
}
