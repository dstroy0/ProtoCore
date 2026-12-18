// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief A caching reverse proxy in front of an HTTP origin on the host, as a program of the host on a TAP device.
 *
 * This program is the twin of examples/L7-Application/EdgeCache, without the SD tier.
 *
 * The program takes 10.77.0.2/24 on the TAP device that its first argument names. A GET or a HEAD under /cdn/ goes to
 * the origin at 10.77.0.1:8080, the host side of the device, one time. The program keeps the response in RAM, and
 * serves the next requests from there. It follows Cache-Control, ETag and Last-Modified (RFC 9111), and asks the origin
 * again with a conditional request when an entry is stale. The X-Cache header of each response names its source:
 * MISS, HIT, REVALIDATED, or STALE. STALE is the last good copy, when the origin fails.
 *
 *     curl -i http://10.77.0.2/cdn/<path>
 *
 * GET /cache/stats gives the counters of the cache, one per line. POST /cache/purge removes each entry under /cdn/.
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
#include "numeros_scribo/numeros_scribo.h"       // The text of the counters: numer.build.

#include "ports/host/host_os.h"                          // The console of the program.
#include "ports/idemip/idemip_net.h"                     // The address and the pass of the stack.
#include "protocore.h"                                   // The server: on_http, begin_http, handle and send_text.
#include "server/web/edge_cache/edge_cache/edge_cache.h" // EdgeCacheStats: the counters.
#include "server/web/edge_cache/edge_cache_proxy/edge_cache_proxy.h" // EdgeProxy: the map, the cache and the purge.

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define EDGE_HOST_ADDRESS 0x0A4D0002u
#define EDGE_HOST_MASK 0xFFFFFF00u
/** @brief The origin: an HTTP server on the host side of the TAP device. */
#define EDGE_ORIGIN "http://10.77.0.1:8080"
/** @brief The path prefix that the program caches. */
#define EDGE_PREFIX "/cdn/"

// Writes @p text to the output of the program.
static void edge_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t edge_now_ms(void)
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
static void edge_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

// The text of the stats route, and the text of the purge route.
static char edge_stats_text[256];
static char edge_purge_text[32];

// GET /cache/stats: one counter on each line, as "name value". The route is outside /cdn/, and so the cache does not
// keep it.
static void handle_stats(uint8_t slot, HttpReq *request)
{
    (void)request;
    EdgeCacheStats stats;
    EdgeProxy.stats(protocore_edge_cache_proxy_span(), &stats);
    static const mmgr_field spec[] = {
        {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("hits ") - 1u), "hits "},
        MMGR_U64,
        {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\nmisses ") - 1u), "\nmisses "},
        MMGR_U64,
        {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\nrevalidations ") - 1u), "\nrevalidations "},
        MMGR_U64,
        {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\nreplaces ") - 1u), "\nreplaces "},
        MMGR_U64,
        {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\nstores ") - 1u), "\nstores "},
        MMGR_U64,
        {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\npurges ") - 1u), "\npurges "},
        MMGR_U64,
        {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"},
        MMGR_END};
    const mmgr_fval values[] = {MMGR_VU64((uint64_t)stats.hits),
                                MMGR_VU64((uint64_t)stats.misses),
                                MMGR_VU64((uint64_t)stats.revalidations_304),
                                MMGR_VU64((uint64_t)stats.replaces_200),
                                MMGR_VU64((uint64_t)stats.stores),
                                MMGR_VU64((uint64_t)stats.purges)};
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = edge_stats_text, .cap = sizeof(edge_stats_text), .spec = spec,
                     .vals = values, .nvals = 6u);
    send_text(slot, 200, "text/plain", edge_stats_text);
}

// POST /cache/purge: removes each entry under /cdn/, and gives the count.
static void handle_purge(uint8_t slot, HttpReq *request)
{
    (void)request;
    const uint32_t purged = EdgeProxy.purge_prefix(protocore_edge_cache_proxy_span(), EDGE_PREFIX);
    static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("purged ") - 1u), "purged "},
                                      MMGR_U64,
                                      {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("\n") - 1u), "\n"},
                                      MMGR_END};
    const mmgr_fval values[] = {MMGR_VU64((uint64_t)purged)};
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = edge_purge_text, .cap = sizeof(edge_purge_text), .spec = spec,
                     .vals = values, .nvals = 1u);
    send_text(slot, 200, "text/plain", edge_purge_text);
}

int main(int argc, char **argv)
{
    const char *name = "pctap0";
    if (argc > 1)
    {
        name = argv[1];
    }
    set_millis(edge_now_ms());
    if (!protocore_tap_link_open(name))
    {
        edge_say("edge cache: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(EDGE_HOST_ADDRESS, EDGE_HOST_MASK, 0u);

    if (!EdgeProxy.map(protocore_edge_cache_proxy_span(), EDGE_PREFIX, EDGE_ORIGIN))
    {
        edge_say("edge cache: the map of " EDGE_PREFIX " did not take\n");
        return 1;
    }
    EdgeProxy.enable(protocore_edge_cache_proxy_span());
    on_http("/cache/stats", HTTP_GET, handle_stats);
    on_http("/cache/purge", HTTP_POST, handle_purge);
    if (begin_http(80, NULL) < 0)
    {
        edge_say("edge cache: the server did not start\n");
        return 1;
    }
    edge_say("edge cache: " EDGE_PREFIX " on 10.77.0.2:80 caches " EDGE_ORIGIN "\n");
    for (;;)
    {
        set_millis(edge_now_ms());
        protocore_net_pass();
        handle();
        edge_gap();
    }
}

#endif // __linux__ || _WIN32
