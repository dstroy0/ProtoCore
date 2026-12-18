// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief A signature service with ML-DSA-65 and SLH-DSA-SHA2-128f, as a program of the host on a TAP device.
 *
 * This program is the twin of examples/L7-Application/PostQuantumSigner, and it compiles the pq_signer.c of that
 * sketch. The routes are those of pq_signer.h, on TCP port 80.
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24. It draws the seeds of the two keys from the generator of the library at each start.
 *
 *     curl -s http://10.77.0.2/mldsa/pk -o mldsa.pk
 *     curl -s --data-binary @message.bin http://10.77.0.2/mldsa/sign -o mldsa.sig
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
#include "crypto/rng/rng.h"                      // The seeds of the keys: Rng.fill.
#include "ports/host/host_os.h"                  // The console of the program.
#include "ports/idemip/idemip_net.h"             // The address and the pass of the stack.
#include "protocore.h"                           // The server: begin_http and handle.

#include "pq_signer.h"                 // The signature service: pq_signer_begin.
#include "server/core/worker/worker.h" // The cell of the seeds: protocore_secure_guard.

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define PQ_SIGNER_ADDRESS 0x0A4D0002u
#define PQ_SIGNER_MASK 0xFFFFFF00u

// Writes @p text to the output of the program.
static void pq_signer_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t pq_signer_now_ms(void)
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
static void pq_signer_gap(void)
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
    set_millis(pq_signer_now_ms());
    if (!protocore_tap_link_open(name))
    {
        pq_signer_say("pq-signer: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(PQ_SIGNER_ADDRESS, PQ_SIGNER_MASK, 0u);

    // The seeds live in a key-material cell for one call. The signer keeps the keys, and the release wipes the seeds.
    const MaxSecurityGuard *const guard = protocore_secure_guard();
    uint8_t *const seeds = (uint8_t *)guard->temporary_buf_alloc(PQ_SIGNER_SEED_BYTES, protocore_secure_owner());
    if (seeds == NULL)
    {
        pq_signer_say("pq-signer: the secure cellblock has no room for the seeds\n");
        return 1;
    }
    RngV.fill_args.out = seeds;
    RngV.fill_args.len = PQ_SIGNER_SEED_BYTES;
    Rng.fill(protocore_rng_span());
    const embed_bool keys_made = pq_signer_begin(seeds);
    guard->buf_release(seeds, protocore_secure_owner());
    if (!keys_made)
    {
        pq_signer_say("pq-signer: the keys were not made\n");
        return 1;
    }
    if (begin_http(80, NULL) < 0)
    {
        pq_signer_say("pq-signer: the server did not start\n");
        return 1;
    }
    pq_signer_say("pq-signer: ML-DSA-65 and SLH-DSA-SHA2-128f ready on 10.77.0.2:80\n");

    for (;;)
    {
        set_millis(pq_signer_now_ms());
        protocore_net_pass();
        handle();
        pq_signer_gap();
    }
}

#endif // __linux__ || _WIN32
