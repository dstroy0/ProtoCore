// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

static const embed_u8 s_text[CONGESTION_WRITE];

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
        written = (embed_bool)(protocore_net_write(pcb, s_text, (embed_u16)CONGESTION_WRITE, 0u) == PROTOCORE_NET_OK);
    }
    (void)protocore_net_output(pcb);
}

// The peer sends one ACK for each segment of the stack that it holds, on connection @p conn.
static void ack_each_segment(int conn)
{
    const embed_u32 held = host_peer_held(conn);
    for (embed_u32 acked = 0u; acked < held; acked += CONGESTION_WRITE)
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
    const embed_u32 initial = host_peer_held(conn);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, initial);
    host_peer_advance(CONGESTION_TIMEOUT_MS);
    embed_u32 most = 0u;
    for (embed_u32 round = 0u; round < CONGESTION_ROUNDS; round++)
    {
        host_peer_ack(conn, host_peer_held(conn));
        fill(pcb);
        host_peer_advance(CONGESTION_ROUND_MS);
        const embed_u32 held = host_peer_held(conn);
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
    for (embed_u32 round = 0u; round < CONGESTION_WARM_ROUNDS; round++)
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
