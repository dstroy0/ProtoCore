// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief A web server with one route, as a program of the host on a TAP device: the twin of examples/esp-idf/minimal.
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24. GET / on TCP port 80 answers with one line of text. Each loop moves the clock of the stack
 * to the monotonic clock of the host. Then it runs one pass of the stack, and then the server.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#if defined(__linux__)
#include <time.h> // The monotonic clock and the sleep of POSIX: clock_gettime and nanosleep.
#endif

#include <Arduino.h> // The clock of the stack on the host: set_millis.

#include "cellularum_laboro/cellularum_laboro.h" // The length of a line of the console: cellul.len.
#include "ports/host/host_os.h"                  // The console of the program.
#include "ports/idemip/idemip_net.h"             // The address and the pass of the stack.
#include "protocore.h"                           // The server: on_http, begin_http, handle and send_text.

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define MINIMAL_ADDRESS 0x0A4D0002u
#define MINIMAL_MASK 0xFFFFFF00u

// Writes @p text to the output of the program.
static void minimal_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t minimal_now_ms(void)
{
#if defined(_WIN32)
    // Explicit cast keeps the low 32 bits of the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)GetTickCount64();
#else
    struct timespec now = {0};
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    // Explicit casts keep the low 32 bits. Unsigned arithmetic is modulo 2^32, and so the sum has the low 32 bits of
    // the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)now.tv_sec * 1000u + (uint32_t)(now.tv_nsec / 1000000L);
#endif
}

// Waits about one millisecond, the gap between two loops.
static void minimal_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

// GET /: one line of text.
static void handle_root(uint8_t slot, HttpReq *request)
{
    (void)request;
    send_text(slot, 200, "text/plain", "Hello from the host + ProtoCore\n");
}

int main(int argc, char **argv)
{
    const char *const name = argc > 1 ? argv[1] : "pctap0";
    set_millis(minimal_now_ms());
    if (!protocore_tap_link_open(name))
    {
        minimal_say("minimal: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(MINIMAL_ADDRESS, MINIMAL_MASK, 0u);

    on_http("/", HTTP_GET, handle_root);
    if (begin_http(80, NULL) < 0)
    {
        minimal_say("minimal: the server did not start\n");
        return 1;
    }
    minimal_say("minimal: server ready on 10.77.0.2:80\n");
    for (;;)
    {
        set_millis(minimal_now_ms());
        protocore_net_pass();
        handle();
        minimal_gap();
    }
}

#endif // __linux__ || _WIN32
