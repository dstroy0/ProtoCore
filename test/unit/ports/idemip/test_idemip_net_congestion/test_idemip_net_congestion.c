// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the congestion control of TCP in the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host holds its ACKs back. Thus each ACK of the peer ends one round trip of the data of the stack.
//
// RFC 9438 sec 4.6: a retransmission timeout cuts ssthresh to 0.7 of FlightSize. Sec 4.2 lets cwnd grow only on an
// ACK that is not application limited. On such an ACK, FlightSize plus one SMSS is above cwnd.

#include "ports/idemip/idemip_net.h" // protocore_net_write
#include "protocore_net_host.h"

#include <unity.h>

/** @brief The octets of one write: one segment of IPv4 on the link. */
#define CONGESTION_WRITE 1460u

/** @brief The round trips after the timeout. CUBIC passes its last window within them, and the storage bounds it. */
#define CONGESTION_ROUNDS 40u

/** @brief The time of one round trip. The RTO of RFC 6298 sec 2.4 stays above it. */
#define CONGESTION_ROUND_MS 200u

/** @brief The time to the first retransmission timeout, and not to the second. RFC 6298 sec 2.1 gives 1 s. */
#define CONGESTION_TIMEOUT_MS 1500u

/** @brief The rounds that open cwnd past the send storage. Each one at least doubles cwnd in slow start. */
#define CONGESTION_WARM_ROUNDS 5u

/** @brief The segments that the send storage holds. */
#define CONGESTION_STORAGE_SEGMENTS (PROTOCORE_NET_SND_BYTES / CONGESTION_WRITE)

static const uint8_t s_text[CONGESTION_WRITE];

void setUp(void)
{
    host_peer_begin();
}

void tearDown(void)
{
}

// Fills the send storage of @p pcb with writes, then sends what the window lets go.
static void fill(protocore_pcb *pcb)
{
    embed_bool written = EMBED_TRUE;
    while (written && protocore_net_sndbuf(pcb) >= CONGESTION_WRITE)
    {
        written = (embed_bool)(protocore_net_write(pcb, s_text, (uint16_t)CONGESTION_WRITE, 0u) == PROTOCORE_NET_OK);
    }
    (void)protocore_net_output(pcb);
}

// The peer sends one ACK for each segment of the stack that it holds, on connection @p conn.
static void ack_each_segment(int conn)
{
    const uint32_t held = host_peer_held(conn);
    for (uint32_t acked = 0u; acked < held; acked += CONGESTION_WRITE)
    {
        host_peer_ack(conn, CONGESTION_WRITE);
    }
}

// RFC 9438 sec 4.2 reads FlightSize of the connection at each ACK. With FlightSize of the timeout in its place, each
// ACK past that FlightSize plus one SMSS is application limited, and cwnd stops there. The window must grow past it
// while the storage holds data.
void test_the_window_grows_past_the_flight_of_a_timeout(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    const int conn = host_peer_conn_of(pcb);
    host_peer_hold(conn, EMBED_TRUE);
    fill(pcb);
    const uint32_t initial = host_peer_held(conn);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, initial);
    host_peer_advance(CONGESTION_TIMEOUT_MS);
    uint32_t most = 0u;
    for (uint32_t round = 0u; round < CONGESTION_ROUNDS; round++)
    {
        host_peer_ack(conn, host_peer_held(conn));
        fill(pcb);
        host_peer_advance(CONGESTION_ROUND_MS);
        const uint32_t held = host_peer_held(conn);
        most = (held > most) ? held : most;
    }
    TEST_ASSERT_GREATER_THAN_UINT32(initial + (2u * CONGESTION_WRITE), most);
}

// RFC 9438 sec 4.6 cuts ssthresh at the timeout to 0.7 of FlightSize of that connection, and slow start runs up to it.
// The last ACK of a round carries a FlightSize of one segment. With that FlightSize in its place, ssthresh is 2 SMSS. A
// round after the timeout must then send 0.7 of the flight that the timeout found.
void test_slow_start_after_a_timeout_runs_to_0_7_of_its_flight(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    const int conn = host_peer_conn_of(pcb);
    for (uint32_t round = 0u; round < CONGESTION_WARM_ROUNDS; round++)
    {
        fill(pcb);
        host_peer_advance(CONGESTION_ROUND_MS);
    }
    host_peer_hold(conn, EMBED_TRUE);
    fill(pcb);
    TEST_ASSERT_EQUAL_UINT32(CONGESTION_STORAGE_SEGMENTS * CONGESTION_WRITE, host_peer_held(conn));
    host_peer_advance(CONGESTION_TIMEOUT_MS);
    ack_each_segment(conn);
    fill(pcb);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(((7u * CONGESTION_STORAGE_SEGMENTS) / 10u) * CONGESTION_WRITE,
                                        host_peer_held(conn));
}

// Opens a connection that carried data, and stalls its peer. One write then waits in the stack.
static protocore_pcb *stalled_with_a_write(int *conn)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    *conn = host_peer_conn_of(pcb);
    host_peer_stall(*conn, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(pcb, s_text, (uint16_t)CONGESTION_WRITE, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(pcb));
    host_peer_pump();
    return pcb;
}

// Moves the clock by @p seconds in steps of 100 ms, so that each timer of the stack runs at its time.
static void seconds_pass(uint32_t seconds)
{
    for (uint32_t step = 0u; step < seconds * 10u; step++)
    {
        host_peer_advance(100u);
    }
}

// RFC 9293 sec 3.8.6.1 MUST-36: the update that opens a zero window is an ACK with no data, and no one sends a lost ACK
// again. The probe of the stack finds the open window, and each octet of the write arrives.
void test_a_probe_finds_a_window_whose_update_is_lost(void)
{
    int conn = -1;
    protocore_pcb *const pcb = stalled_with_a_write(&conn);
    TEST_ASSERT_EQUAL_UINT(0u, host_peer_probes());
    host_peer_stall_ends_unseen(conn);
    seconds_pass(5u);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_NET_SND_BYTES, protocore_net_sndbuf(pcb));
}

// RFC 9293 sec 3.8.6.1 MUST-37 and SHLD-30: the connection stays open while the peer answers its probes. The interval
// between two probes grows. After the window opens, each octet of the write arrives.
void test_a_peer_that_answers_its_probes_keeps_the_connection(void)
{
    int conn = -1;
    protocore_pcb *const pcb = stalled_with_a_write(&conn);
    seconds_pass(600u);
    const unsigned probes = host_peer_probes();
    TEST_ASSERT_GREATER_THAN_UINT(5u, probes);
    TEST_ASSERT_LESS_THAN_UINT(60u, probes);
    TEST_ASSERT_EQUAL_PTR(pcb, host_peer_stack_pcb(conn));
    host_peer_stall(conn, EMBED_FALSE);
    seconds_pass(130u);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_NET_SND_BYTES, protocore_net_sndbuf(pcb));
}

// RFC 9293 sec 3.8.3 (c): the stack closes the connection to a peer that answers none of R2 probes.
void test_a_peer_that_answers_no_probe_loses_the_connection(void)
{
    int conn = -1;
    (void)stalled_with_a_write(&conn);
    host_peer_mute(conn, EMBED_TRUE);
    seconds_pass(1800u);
    TEST_ASSERT_NULL(host_peer_stack_pcb(conn));
}

// RFC 9293 sec 3.8.6.2.1 rule (4): a window that stays below one segment does not stop the data. After the override
// timeout, the stack sends what the window takes, and no segment is longer than the window.
void test_a_window_below_one_segment_does_not_stop_the_data(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    const int conn = host_peer_conn_of(pcb);
    host_peer_narrow(conn, 500u);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(pcb, s_text, (uint16_t)CONGESTION_WRITE, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(pcb));
    seconds_pass(3u);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_NET_SND_BYTES, protocore_net_sndbuf(pcb));
}

// RFC 9293 sec 3.8.3: a part of a segment that the network loses goes again. The peer holds its ACK back for longer
// than the retransmission timeout, and the rest of the write follows the ACK.
void test_a_part_of_a_segment_goes_again(void)
{
    protocore_pcb *const pcb = host_peer_test_open();
    TEST_ASSERT_NOT_NULL(pcb);
    const int conn = host_peer_conn_of(pcb);
    host_peer_narrow(conn, 500u);
    host_peer_mute(conn, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_write(pcb, s_text, (uint16_t)CONGESTION_WRITE, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NET_OK, protocore_net_output(pcb));
    host_peer_advance(300u);
    host_peer_mute(conn, EMBED_FALSE);
    seconds_pass(5u);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_NET_SND_BYTES, protocore_net_sndbuf(pcb));
}
