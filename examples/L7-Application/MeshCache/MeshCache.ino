// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file MeshCache.ino
 * @brief Share a warm edge cache across a fleet (PROTOCORE_ENABLE_EDGE_MESH).
 *
 * Two (or more) edge nodes form a sibling cache: on a cold local miss a node asks its configured peers
 * over a plaintext ProtoConn::PROTO_MESH link before hitting the origin, and pulls a fresh copy from
 * whichever peer already has it - so the origin is fetched once per fleet, not once per node. The pull
 * carries the object's freshness/age. Thus a sibling-fresh object is served for its remaining lifetime with
 * zero origin contact. A serving node answers only from its LOCAL cache (one hop - it never re-queries its
 * own origin or peers. Thus the fleet cannot loop). Pull only: no push, no invalidation.
 *
 * This is the edge-cache example (79) plus three calls: listen(MESH_PORT, PROTO_MESH) opens the
 * sibling port, EdgeProxy.mesh_serve answers peers from the local cache, and EdgeProxy.add_peer
 * lists a sibling to query on a miss. Flash the SAME sketch to both boards, giving each the OTHER's IP as
 * PEER_IP. Warm node A (request GET /cdn/<path> from A), then request the same URL from node B: B reports
 * X-Cache: MESH and the origin never sees B.
 *
 * NOTE (PlatformIO): the cache is compiled into the *library*. Thus the flags must reach the whole build:
 * build_flags = -DPROTOCORE_ENABLE_EDGE_CACHE=1 -DPROTOCORE_ENABLE_HTTP_CACHE=1 -DPROTOCORE_ENABLE_HTTP_CLIENT=1
 * -DPROTOCORE_ENABLE_EDGE_MESH=1. In the Arduino IDE they are set for you in build_opt.h.
 *
 * SIZING: build_opt.h dials the cache down (PROTOCORE_EDGE_CACHE_SLOTS=2, PROTOCORE_EDGE_FETCH_SLOTS=1,
 * PROTOCORE_MESH_MAX_PEERS=1) so the sketch's static BSS fits the classic ESP32's smaller DRAM. On a PSRAM
 * board bump the slots/fetch/peer counts back up (the defaults are 4/2/4) for a warmer, larger cache.
 */

#define PROTOCORE_ENABLE_EDGE_CACHE 1
#define PROTOCORE_ENABLE_HTTP_CACHE 1
#define PROTOCORE_ENABLE_HTTP_CLIENT 1
#define PROTOCORE_ENABLE_EDGE_MESH 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/web/edge_cache/edge_cache_proxy/edge_cache_proxy.h"

// --- CHANGE ME: your WiFi ---
static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// --- CHANGE ME: the upstream origin both nodes cache in front of ---
static const char *ORIGIN = "http://192.168.1.60:8000";

// --- CHANGE ME: the OTHER node's IP (node A -> B's IP; node B -> A's IP) and the shared mesh port ---
static const char *PEER_IP = "192.168.1.51";
static const embed_u16 MESH_PORT = 7645;


// GET /cache/stats - the cache counters as JSON (mesh_hits/mesh_misses show the sibling sharing at work).
static void handle_stats(embed_u8 slot, HttpReq *req)
{
    (void)req;
    EdgeCacheStats st;
    EdgeProxy.stats(protocore_edge_cache_proxy_span(), &st);
    char body[320];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"hits\":") - 1u), "{\"hits\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"misses\":") - 1u), ",\"misses\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"mesh_hits\":") - 1u), ",\"mesh_hits\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"mesh_misses\":") - 1u), ",\"mesh_misses\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"revalidations\":") - 1u), ",\"revalidations\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"stores\":") - 1u), ",\"stores\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"evictions\":") - 1u), ",\"evictions\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"purges\":") - 1u), ",\"purges\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)st.hits)), MMGR_VU64((embed_u64)((unsigned)st.misses)), MMGR_VU64((embed_u64)((unsigned)st.mesh_hits)), MMGR_VU64((embed_u64)((unsigned)st.mesh_misses)), MMGR_VU64((embed_u64)((unsigned)st.revalidations_304)), MMGR_VU64((embed_u64)((unsigned)st.stores)), MMGR_VU64((embed_u64)((unsigned)st.evictions)), MMGR_VU64((embed_u64)((unsigned)st.purges))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 8u); }());
    send_text(slot, 200, "application/json", body);
}

// POST /cache/purge - invalidate everything cached under the mapped prefix (local only).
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

    // Mesh: open the sibling port, answer peers from the local cache, and list the other node as a peer.
    embed_i32 li = listen(MESH_PORT, PROTO_MESH);
    if (li < 0)
    {
        Serial.println("mesh: could not open the sibling listener");
    }
    EdgeProxy.mesh_serve(protocore_edge_cache_proxy_span());
    EdgeProxy.add_peer(protocore_edge_cache_proxy_span(), PEER_IP, MESH_PORT);

    on_http("/cache/stats", HTTP_GET, handle_stats);
    on_http("/cache/purge", HTTP_POST, handle_purge);
    begin_http(80, EMBED_NULL); // serve HTTP on port 80

    Serial.printf("mesh edge cache in front of %s (peer %s:%u)\n", ORIGIN, PEER_IP, MESH_PORT);
    Serial.printf("GET http://%u.%u.%u.%u/cdn/<path> - a cold miss pulls from the peer (X-Cache: MESH) before the "
                  "origin\n",
                  PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);
    Serial.println("GET /cache/stats for counters (watch mesh_hits); POST /cache/purge to invalidate /cdn/");
}

void loop()
{
    handle(); // the poll loop drives the sibling query, the origin fetch, and the cached send
}
