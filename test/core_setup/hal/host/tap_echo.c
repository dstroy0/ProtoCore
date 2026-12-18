// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tap_echo.c
 * @brief The stack on a TAP device of Linux or Windows, with the RFC 862 Echo service on TCP port 7, as a host program.
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24. Each loop moves the clock of the stack to the monotonic clock of the host, and runs one
 * pass. The service uses the TCP calls of the stack directly.
 *
 * A Linux host side for a test, as root:
 * @code
 *     ip tuntap add dev pctap0 mode tap user "$USER"
 *     ip addr add 10.77.0.1/24 dev pctap0
 *     ip link set pctap0 up
 *     ./host_tap_echo pctap0 &
 *     ping -c 3 10.77.0.2
 *     printf 'hello\n' | nc -q 1 10.77.0.2 7
 * @endcode
 *
 * A Windows host side for a test, as an administrator, with the driver of src/ports/host/win_tap in place:
 * @code
 *     pwsh src/ports/host/win_tap/install_win_tap.ps1
 *     host_tap_echo.exe pctap0
 *     ping -n 3 10.77.0.2
 * @endcode
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#if defined(__linux__)
#include <time.h> // clock_gettime and nanosleep: the monotonic clock and the sleep of POSIX
#endif

#include <Arduino.h> // set_millis: the clock of the stack on the host

#include "memoria_anularis/memoria_anularis.h" // anularis: the octets of a connection on their way back
#include "ports/host/host_os.h"                // the console of the program
#include "ports/idemip/idemip_net.h"           // the start, the address and the pass of the stack

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define TAP_ECHO_ADDRESS 0x0A4D0002u
#define TAP_ECHO_MASK 0xFFFFFF00u

/** @brief The port of the Echo service (RFC 862). */
#define TAP_ECHO_PORT 7u

/** @brief The octets that one write gives back, the most that one segment carries. */
#define TAP_ECHO_CHUNK 1460u

/** @brief The connections that the service holds at one time: the backlog of its listener. */
#define TAP_ECHO_CONNS 4u

/**
 * @brief One connection of the service, and the octets that it took and did not write back yet.
 *
 * @note The window of a connection is RX_BUF_SIZE - 1 octets, and the service opens it again only for the octets that
 *       it wrote. A ring of RX_BUF_SIZE octets keeps one octet back, and so it holds each octet that the peer can send.
 */
typedef struct
{
    protocore_pcb *pcb; ///< the control block, NULL while the entry is free
    embed_bool fin;     ///< the peer sent its FIN, and the service closes when the ring is empty
    mmgr_ring ring;     ///< the octets on their way back
    uint8_t octets[RX_BUF_SIZE];
} TapEchoConn;

// The connections. The program runs for its whole life, and so nothing else holds them.
static TapEchoConn s_echo[TAP_ECHO_CONNS];

// The octets of one write. The pass runs one callback at a time, and so one copy serves each connection.
static uint8_t s_echo_chunk[TAP_ECHO_CHUNK];

// Writes @p text to the output of the program.
static void tap_echo_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t tap_echo_now_ms(void)
{
#if defined(_WIN32)
    // Explicit cast keeps the low 32 bits of the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)GetTickCount64();
#else
    struct timespec now = {0};
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    // Explicit casts keep the low 32 bits of the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)((uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u);
#endif
}

// Waits about one millisecond, the gap between two passes.
static void tap_echo_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

// Closes connection @p c, and frees its entry. A close that finds no room to queue its FIN reports ERR_MEM and changes
// nothing. The next sent callback then tries again, when the peer acknowledged a segment
// and its entry is free. Each other refusal aborts the connection.
static void tap_echo_close(TapEchoConn *c)
{
    const protocore_net_err closed = protocore_net_close(c->pcb);
    if (closed == PROTOCORE_NET_ERR_MEM)
    {
        return;
    }
    if (closed != PROTOCORE_NET_OK)
    {
        protocore_net_arg(c->pcb, NULL);
        protocore_net_abort(c->pcb);
    }
    // A close that took the FIN gave the block its callbacks back. Thus the entry is free.
    c->pcb = NULL;
}

// Writes the octets of the ring that the send storage takes, and opens the window by each octet that it wrote. After
// the FIN of the peer, the service closes when it wrote the last octet.
static void tap_echo_flush(TapEchoConn *c)
{
    for (;;)
    {
        size_t take = EMBED_CALL(anularis.available, AnularisCfg, .ring = &c->ring);
        const uint16_t room = protocore_net_sndbuf(c->pcb);
        if (take > room)
        {
            take = room;
        }
        if (take > TAP_ECHO_CHUNK)
        {
            take = TAP_ECHO_CHUNK;
        }
        if (take == 0u)
        {
            break;
        }
        EMBED_CALL(anularis.peek, AnularisCfg, .ring = &c->ring, .dst = s_echo_chunk, .bytes = take);
        // Explicit cast narrows the count, which TAP_ECHO_CHUNK holds below 65536
        if (protocore_net_write(c->pcb, s_echo_chunk, (uint16_t)take, PROTOCORE_NET_WRITE_COPY) != PROTOCORE_NET_OK)
        {
            break;
        }
        EMBED_CALL(anularis.consume, AnularisCfg, .ring = &c->ring, .bytes = take);
        // Explicit cast narrows the count, which TAP_ECHO_CHUNK holds below 65536
        protocore_net_recved(c->pcb, (uint16_t)take);
    }
    (void)protocore_net_output(c->pcb);
    if (c->fin && EMBED_CALL(anularis.available, AnularisCfg, .ring = &c->ring) == 0u)
    {
        tap_echo_close(c);
    }
}

// RFC 862: "Once a connection is established any data received is sent back." The octets go on the ring of the
// connection, and the window opens again only as they go back. A null buffer is the FIN of the peer.
static protocore_net_err tap_echo_recv(void *arg, protocore_pcb *pcb, protocore_pbuf *p, protocore_net_err err)
{
    (void)pcb;
    (void)err;
    TapEchoConn *const c = (TapEchoConn *)arg;
    if (p == NULL)
    {
        c->fin = EMBED_TRUE;
        tap_echo_flush(c);
        return PROTOCORE_NET_OK;
    }
    for (const protocore_pbuf *q = p; q != NULL; q = q->next)
    {
        // The window holds the octets in flight to what the ring takes. Thus each put fits.
        (void)EMBED_CALL(anularis.put, AnularisCfg, .ring = &c->ring, .src = (const uint8_t *)q->payload,
                         .bytes = q->len);
    }
    protocore_net_pbuf_free(p);
    tap_echo_flush(c);
    return PROTOCORE_NET_OK;
}

// The peer acknowledged octets. Thus the send storage has room for more of the ring.
static protocore_net_err tap_echo_sent(void *arg, protocore_pcb *pcb, uint16_t len)
{
    (void)pcb;
    (void)len;
    TapEchoConn *const c = (TapEchoConn *)arg;
    if (c != NULL && c->pcb != NULL)
    {
        tap_echo_flush(c);
    }
    return PROTOCORE_NET_OK;
}

// The connection went away. Its block no longer exists. Thus the entry is free.
static void tap_echo_err(void *arg, protocore_net_err err)
{
    (void)err;
    TapEchoConn *const c = (TapEchoConn *)arg;
    if (c != NULL)
    {
        c->pcb = NULL;
    }
}

// A connection takes a free entry. With none free, the refusal makes the stack abort the connection.
static protocore_net_err tap_echo_accept(void *arg, protocore_pcb *pcb, protocore_net_err err)
{
    (void)arg;
    (void)err;
    for (uint32_t i = 0u; i < TAP_ECHO_CONNS; i++)
    {
        TapEchoConn *const c = &s_echo[i];
        if (c->pcb == NULL)
        {
            c->pcb = pcb;
            c->fin = EMBED_FALSE;
            (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &c->ring, .buf = c->octets,
                             .capacity = sizeof(c->octets), .segment_count = 1u);
            protocore_net_arg(pcb, c);
            protocore_net_on_recv(pcb, tap_echo_recv);
            protocore_net_on_sent(pcb, tap_echo_sent);
            protocore_net_on_err(pcb, tap_echo_err);
            tap_echo_say("tap_echo: accepted a connection\n");
            return PROTOCORE_NET_OK;
        }
    }
    return PROTOCORE_NET_ERR_MEM;
}

int main(int argc, char **argv)
{
    const char *const name = argc > 1 ? argv[1] : "pctap0";
    set_millis(tap_echo_now_ms());
    if (!protocore_tap_link_open(name))
    {
        tap_echo_say("tap_echo: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(TAP_ECHO_ADDRESS, TAP_ECHO_MASK, 0u);
    protocore_pcb *const listen = protocore_net_new(PROTOCORE_NET_TYPE_V4);
    protocore_pcb *const listener =
        (listen != NULL && protocore_net_bind(listen, PROTOCORE_NET_ADDR_ANY, TAP_ECHO_PORT) == PROTOCORE_NET_OK)
            ? protocore_net_listen(listen, 4u)
            : NULL;
    if (listener == NULL)
    {
        tap_echo_say("tap_echo: the listener did not open\n");
        return 1;
    }
    protocore_net_on_accept(listener, tap_echo_accept);
    tap_echo_say("tap_echo: 10.77.0.2 serves Echo on TCP port 7\n");
    // One pass each millisecond. The pass reads the frames that wait, and runs the timers of the stack.
    for (;;)
    {
        set_millis(tap_echo_now_ms());
        protocore_net_pass();
        tap_echo_gap();
    }
}

#endif // __linux__ || _WIN32
