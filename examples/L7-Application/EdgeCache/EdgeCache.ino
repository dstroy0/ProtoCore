// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file EdgeCache.ino
 * @brief Cache an upstream origin at the edge (PROTOCORE_ENABLE_EDGE_CACHE).
 *
 * The board acts as a caching reverse-proxy: a GET/HEAD under a mapped prefix is fetched from the
 * upstream origin once, cached in RAM, and subsequent hits are served from the board - honoring
 * Cache-Control / ETag / Last-Modified, revalidating stale entries with a conditional request, and
 * never stalling the server (the origin fetch runs asynchronously while the client request is
 * suspended). A /cache/stats route reports the counters and /cache/purge invalidates by prefix.
 *
 * Wiring is two calls: EdgeProxy.map binds a path prefix to an origin, EdgeProxy.enable
 * installs the cache on the server. Edit the "CHANGE ME" lines, flash, open Serial @ 115200, then
 * request GET /cdn/<path> and watch the X-Cache header flip from MISS to HIT.
 *
 * NOTE (PlatformIO): the cache is compiled into the *library*. Thus the flags must reach the whole build:
 * build_flags = -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_DBM=1 -DPROTOCORE_ENABLE_WAL=1 -DPROTOCORE_ENABLE_EDGE_CACHE=1 -DPROTOCORE_ENABLE_HTTP_CACHE=1 -DPROTOCORE_ENABLE_HTTP_CLIENT=1.
 * In the Arduino IDE they are set for you in build_opt.h.
 */

#define PROTOCORE_ENABLE_EDGE_CACHE 1
#define PROTOCORE_ENABLE_HTTP_CACHE 1
#define PROTOCORE_ENABLE_HTTP_CLIENT 1
#define PROTOCORE_ENABLE_WAL 1
#define PROTOCORE_ENABLE_DBM 1
#define PROTOCORE_ENABLE_MNT 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/web/edge_cache/edge_cache_proxy/edge_cache_proxy.h"

// --- Optional L2 (SD) persistence tier: set PROTOCORE_ENABLE_DBM=1 (with an SD card) to keep the cached set
// across a reboot. Evicted L1 entries spill to a dbm store on the WAL; a reboot replays the log and the
// first request for a persisted URL revalidates it with a cheap conditional GET instead of re-downloading.
#if PROTOCORE_ENABLE_DBM
#include "services/storage/dbm/dbm.h"
#include "services/storage/wal/wal_fs/wal_fs.h"
#include "services/storage/wal/wal_store/wal_store.h"
#include "ports/esp/esp_mnt_fs.h"
#include <SD.h>
#endif

// --- CHANGE ME: your WiFi ---
static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// --- CHANGE ME: the upstream origin the board caches in front of (plaintext http:// only in v1) ---
static const char *ORIGIN = "http://192.168.1.60:8000";


#if PROTOCORE_ENABLE_DBM
// L2 persistence: a dbm store on a WAL file on the SD card. The file stays open for the store's lifetime.
static constexpr embed_u64 L2_WAL_BYTES = 512 * 1024; // backing file size (holds the persisted cache set)
static protocore_wal_fs_ctx g_wal_fs;
static WalStore g_wal;
static protocore_dbm g_l2;

// Mount (or format) the WAL file on SD, open the dbm over it, and bind it as the cache's L2 tier.
static bool setup_l2()
{
    if (!SD.begin())
    {
        return false;
    }
    const protocore_mnt_backend *store = protocore_mnt_fs(&SD);
    if (!protocore_wal_fs_prealloc(store, "/edgecache.wal", L2_WAL_BYTES))
    {
        return false;
    }
    WalDev dev;
    if (!protocore_wal_fs_open(&g_wal_fs, &dev, store, "/edgecache.wal", L2_WAL_BYTES))
    {
        return false;
    }
    if (!protocore_wal_store_mount(&g_wal, &dev) && !protocore_wal_store_format(&g_wal, &dev)) // recover, else initialize
    {
        return false;
    }
    if (!protocore_dbm_open(&g_l2, &g_wal)) // rebuild the index by replaying the log (this is reboot recovery)
    {
        return false;
    }
    EdgeProxy.bind_sd(protocore_edge_cache_proxy_span(), &g_l2);
    return true;
}
#endif

// GET /cache/stats - the cache counters as JSON (not itself cached: it is outside the /cdn/ prefix).
static void handle_stats(embed_u8 slot, HttpReq *req)
{
    (void)req;
    EdgeCacheStats st;
    EdgeProxy.stats(protocore_edge_cache_proxy_span(), &st);
    char body[288];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"hits\":") - 1u), "{\"hits\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"misses\":") - 1u), ",\"misses\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"revalidations\":") - 1u), ",\"revalidations\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"replaces\":") - 1u), ",\"replaces\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"stores\":") - 1u), ",\"stores\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"evictions\":") - 1u), ",\"evictions\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"purges\":") - 1u), ",\"purges\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"l2_spills\":") - 1u), ",\"l2_spills\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"l2_promotes\":") - 1u), ",\"l2_promotes\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)st.hits)), MMGR_VU64((embed_u64)((unsigned)st.misses)), MMGR_VU64((embed_u64)((unsigned)st.revalidations_304)), MMGR_VU64((embed_u64)((unsigned)st.replaces_200)), MMGR_VU64((embed_u64)((unsigned)st.stores)), MMGR_VU64((embed_u64)((unsigned)st.evictions)), MMGR_VU64((embed_u64)((unsigned)st.purges)), MMGR_VU64((embed_u64)((unsigned)st.l2_spills)), MMGR_VU64((embed_u64)((unsigned)st.l2_promotes))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 9u); }());
    send_text(slot, 200, "application/json", body);
}

// POST /cache/purge - invalidate everything cached under the mapped prefix.
static void handle_purge(embed_u8 slot, HttpReq *req)
{
    (void)req;
    embed_u32 n = EdgeProxy.purge_prefix(protocore_edge_cache_proxy_span(), "/cdn/");
    char body[48];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"purged\":") - 1u), "{\"purged\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)n))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 1u); }());
    send_text(slot, 200, "application/json", body);
}

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    // Cache everything under /cdn/ from the origin, then enable the cache on the server.
    EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", ORIGIN);
    EdgeProxy.enable(protocore_edge_cache_proxy_span());
#if PROTOCORE_ENABLE_DBM
    Serial.println(setup_l2() ? "L2 SD tier: mounted (cache survives reboot)" : "L2 SD tier: unavailable (no SD?)");
#endif
    on_http("/cache/stats", HTTP_GET, handle_stats);
    on_http("/cache/purge", HTTP_POST, handle_purge);
    begin_http(80, EMBED_NULL); // serve HTTP on port 80 (begin() with no port opens no listener)

    Serial.printf("edge cache in front of %s\n", ORIGIN);
    Serial.printf("GET http://%u.%u.%u.%u/cdn/<path> - X-Cache: MISS then HIT\n", PhysicalV.ip[0], PhysicalV.ip[1],
                  PhysicalV.ip[2], PhysicalV.ip[3]);
    Serial.println("GET /cache/stats for counters; POST /cache/purge to invalidate /cdn/");
}

void loop()
{
    handle(); // the server poll loop drives the async origin fetch + the cached send
#if PROTOCORE_ENABLE_DBM
    // Make L2 spills durable on a cadence (batched appends are checkpointed in bulk, per the WAL design).
    static embed_u32 last_sync = 0;
    if (millis() - last_sync > 5000)
    {
        last_sync = millis();
        protocore_dbm_sync(&g_l2);
    }
#endif
}
