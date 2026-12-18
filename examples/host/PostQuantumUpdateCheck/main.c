// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief The check of an update image with HSS and XMSS, as a program of the host on a TAP device.
 *
 * This program is the twin of examples/L7-Application/PostQuantumUpdateCheck, and it compiles the update_check.c of
 * that sketch. The routes are those of update_check.h, on TCP port 80.
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24.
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
#include "protocore.h"                           // The server: begin_http and handle.

#include "update_check.h" // The check of an image: update_check_begin.

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define UPDATE_CHECK_ADDRESS 0x0A4D0002u
#define UPDATE_CHECK_MASK 0xFFFFFF00u

// Writes @p text to the output of the program.
static void update_check_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t update_check_now_ms(void)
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
static void update_check_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

int main(int argc, char **argv)
{
    const char *const name = argc > 1 ? argv[1] : "pctap0";
    set_millis(update_check_now_ms());
    if (!protocore_tap_link_open(name))
    {
        update_check_say("update-check: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(UPDATE_CHECK_ADDRESS, UPDATE_CHECK_MASK, 0u);

    update_check_begin();
    if (begin_http(80, NULL) < 0)
    {
        update_check_say("update-check: the server did not start\n");
        return 1;
    }
    update_check_say("update-check: HSS and XMSS keys fixed, ready on 10.77.0.2:80\n");

    for (;;)
    {
        set_millis(update_check_now_ms());
        protocore_net_pass();
        handle();
        update_check_gap();
    }
}

#endif // __linux__ || _WIN32
