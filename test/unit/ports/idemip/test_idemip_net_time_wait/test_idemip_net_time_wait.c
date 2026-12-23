// ProtoCore v2.0.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for a connection that a SYN opens from TIME-WAIT, in the idemIP adapter (src/ports/idemip/idemip_net.c).
// The peer of test/core_setup/hal/host is a client that uses the port of its closed connection again.
//
// RFC 9293 sec 3.6.1 and RFC 6191 sec 2: a SYN past the last sequence number of the old connection opens a new one. An
// older SYN does not. Where the peer resets the new connection, the old one goes back to TIME-WAIT.

#include "ports/idemip/idemip_net.h" // protocore_net_listen, protocore_net_close
#include "protocore_net_host.h"
#include "src/idemip.h" // IDEMIP_TCP_PCBS

#include <unity.h>

/** @brief The port of the stack that this suite listens on. */
#define WAIT_PORT 7003u

/** @brief How far a new SYN is past the last sequence number of the old connection. */
#define WAIT_AHEAD 1000u

/** @brief The same distance behind it, modulo 2^32. */
#define WAIT_BEHIND (0u - 1000u)

static const char s_text[] = "a request";

static protocore_pcb *s_listener;
static protocore_pcb *s_accepted; ///< the block of the last connection
static unsigned s_accepts;        ///< the connections since the start of the case
static unsigned s_errors;         ///< the error callbacks since the start of the case
static size_t s_received;         ///< the octets of text since the start of the case

static void on_err(void *arg, protocore_net_err err)
{
    (void)arg;
    (void)err;
    s_errors++;
}

static protocore_net_err on_recv(void *arg, protocore_pcb *pcb, protocore_pbuf *b, protocore_net_err err)
{
    (void)arg;
    (void)pcb;
    (void)err;
    if (b != NULL)
    {
        s_received += b->tot_len;
        protocore_net_recved(pcb, b->tot_len);
    }
    return PROTOCORE_NET_OK;
}

static protocore_net_err on_accept(void *arg, protocore_pcb *pcb, protocore_net_err err)
{
    (void)arg;
    (void)err;
    s_accepted = pcb;
    s_accepts++;
    protocore_net_on_recv(pcb, on_recv);
    protocore_net_on_err(pcb, on_err);
    return PROTOCORE_NET_OK;
}

void setUp(void)
{
    host_peer_begin();
    s_accepted = NULL;
    s_accepts = 0u;
    s_errors = 0u;
    s_received = 0u;
    protocore_pcb *const pcb = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    TEST_ASSERT_NOT_NULL(pcb);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_bind(pcb, PROTOCORE_NET_ADDR_ANY, (uint16_t)WAIT_PORT));
    s_listener = protocore_net_listen(pcb, 4u);
    TEST_ASSERT_NOT_NULL(s_listener);
    protocore_net_on_accept(s_listener, on_accept);
}

void tearDown(void)
{
    (void)protocore_net_close(s_listener);
}

// The stack closes its connection first, and the peer closes after it. The TCB is then in TIME-WAIT.
static void close_from_stack(void)
{
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_close(s_accepted));
    s_accepted = NULL;
    host_peer_pump();
}

// The text of the peer on @p conn reaches the callback of the last block, and the text of the stack reaches the peer.
static void both_ways(int conn)
{
    const size_t len = sizeof(s_text) - 1u;
    s_received = 0u;
    TEST_ASSERT_EQUAL_UINT(len, host_peer_send(conn, s_text, len));
    TEST_ASSERT_EQUAL_UINT(len, s_received);
    tcp_capture_reset();
    // Explicit cast narrows the length of the text above
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(s_accepted, s_text, (uint16_t)len, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(s_accepted));
    host_peer_pump();
    TEST_ASSERT_EQUAL_UINT(len, tcp_captured_len());
}

// RFC 6191 sec 2: a newer SYN opens a new connection, and the listener gives it to its user. More rounds than the stack
// has TCBs all work. Thus each round gives the TCB of the old connection back.
void test_a_newer_syn_opens_a_new_connection(void)
{
    int conn = host_peer_connect((uint16_t)WAIT_PORT);
    for (unsigned round = 1u; round <= IDEMIP_TCP_PCBS + 2u; round++)
    {
        TEST_ASSERT_TRUE(conn >= 0);
        TEST_ASSERT_EQUAL_UINT(round, s_accepts);
        both_ways(conn);
        close_from_stack();
        conn = host_peer_connect_again(conn, WAIT_AHEAD, EMBED_FALSE);
    }
    TEST_ASSERT_TRUE(conn >= 0);
    TEST_ASSERT_EQUAL_UINT(0u, s_errors);
    protocore_net_abort(s_accepted);
}

// RFC 6191 sec 2: an older SYN opens nothing, and the listener hears of none.
void test_an_older_syn_opens_nothing(void)
{
    const int conn = host_peer_connect((uint16_t)WAIT_PORT);
    TEST_ASSERT_TRUE(conn >= 0);
    close_from_stack();
    TEST_ASSERT_EQUAL_INT(-1, host_peer_connect_again(conn, WAIT_BEHIND, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT(1u, s_accepts);
}

// RFC 9293 sec 3.6.1 (2): the peer resets the new connection, and the old one goes back to TIME-WAIT. The listener
// hears of none. A later SYN still opens a connection there.
void test_a_reset_goes_back_to_time_wait(void)
{
    int conn = host_peer_connect((uint16_t)WAIT_PORT);
    TEST_ASSERT_TRUE(conn >= 0);
    close_from_stack();
    TEST_ASSERT_EQUAL_INT(-1, host_peer_connect_again(conn, WAIT_AHEAD, EMBED_TRUE));
    TEST_ASSERT_EQUAL_UINT(1u, s_accepts);
    TEST_ASSERT_EQUAL_UINT(0u, s_errors);
    conn = host_peer_connect_again(conn, WAIT_AHEAD, EMBED_FALSE);
    TEST_ASSERT_TRUE(conn >= 0);
    TEST_ASSERT_EQUAL_UINT(2u, s_accepts);
    both_ways(conn);
    protocore_net_abort(s_accepted);
}
