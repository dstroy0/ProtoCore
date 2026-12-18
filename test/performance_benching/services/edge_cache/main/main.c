// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the CDN edge-cache pure engine (server/web/edge_cache):
// response header-field access, HTTP-date parsing (IMF-fixdate), RFC 9111 cache-key canonicalization
// + SHA-256 digest + Vary secondary-key serialization, and the L1 RAM store's O(slots) lookup - all
// pure (no sockets, no heap, no PC). Worked example for performance_benching/device/<service>/: a pure protocol
// codec with no hardware involved (contrast with performance_benching/device/ads1115, a peripheral driver where the
// bus transaction itself is stubbed). Deliberately out of scope: edge_cache_proxy (the socket glue),
// edge_cache_sd (the L2 SD tier), and edge_mesh (sibling replication) - none of those are pure, and
// this rig has no network/SD peripherals attached.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/edge_cache -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "device_bench.h"
#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "shared/http_date/http_date.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t edge_cache_work[16]; // the borrow an entry takes; EdgeCache never reads it

static uint8_t tw[4096]; // test-side working bytes for the crypto entry points

// Response head fixture (verbatim from test/test_edge_cache/test_edge_cache.cpp's RESP_HEAD).
static const char *RESP_HEAD = "HTTP/1.1 200 OK\r\n"
                               "ETag: \"abc123\"\r\n"
                               "Cache-Control:   max-age=60  \r\n"
                               "Last-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
                               "Content-Type: text/html\r\n"
                               "\r\n";

// RFC 9110 sec 5.6.7 worked example date (also used verbatim in the host tests).
static const char *IMF_DATE = "Sun, 06 Nov 1994 08:49:37 GMT";

// Request-header lookup for edge_vary_serialize(), mirroring test_edge_cache.cpp's mock_lookup: a
// tiny fixed name->value table standing in for the real request-header accessor the socket glue
// (edge_cache_proxy) would supply.
static const char *vary_lookup(void *ctx, const char *name)
{
    (void)ctx;
    static const struct
    {
        const char *name;
        const char *value;
    } req_hdrs[] = {
        {"accept-encoding", "gzip"},
        {"accept-language", "en-US"},
    };
    for (size_t i = 0; i < sizeof(req_hdrs) / sizeof(req_hdrs[0]); i++)
    {
        if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (req_hdrs[i].name), .other = (name), .cap = MMGR_CARCER_MAX,
                         .ci = EMBED_TRUE)) == 0)
        {
            return req_hdrs[i].value;
        }
    }
    return NULL;
}

void dbench_run(void)
{
    static char hdr_out[64];
    static char key_out[128];
    static char vary_out[128];
    static uint8_t digest[32];

    // Canonical key built once; edge_key_digest is benched over its real length below.
    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "Example.COM";
    EdgeCacheV.key_canon_args.path = "/a/b";
    EdgeCacheV.key_canon_args.query = "x=1";
    EdgeCacheV.key_canon_args.include_query = /*include_query=*/true;
    EdgeCacheV.key_canon_args.out = key_out;
    EdgeCacheV.key_canon_args.out_cap = sizeof(key_out);
    EdgeCache.key_canon(edge_cache_work);
    size_t key_len = EdgeCacheV.n;

    // L1 store primed with one entry so edge_store_lookup exercises a real hit, not a full-table miss scan.
    static EdgeCacheStore store;
    EdgeCacheV.store_init_args.s = &store;
    EdgeCache.store_init(edge_cache_work);
    EdgeCacheV.store_alloc_args.s = &store;
    EdgeCacheV.store_alloc_args.canon = "GET\nh\n/a";
    EdgeCacheV.store_alloc_args.vary_key = "";
    EdgeCache.store_alloc(edge_cache_work);

    for (;;)
    {
        DBENCH_BANNER("edge_cache");
        volatile bool sinkb = false;
        volatile int64_t sink64 = 0;
        volatile size_t sinksz = 0;
        volatile void *sinkp = NULL;

        DBENCH_OP("edge_header_value (ETag)", 100000,
                  sinkb = edge_header_value(
                      RESP_HEAD, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RESP_HEAD), .cap = MMGR_CARCER_MAX),
                      "ETag", hdr_out, sizeof(hdr_out)));
        DBENCH_OP("edge_parse_http_date (IMF)", 100000,
                  sink64 += edge_parse_http_date(
                      IMF_DATE, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (IMF_DATE), .cap = MMGR_CARCER_MAX)));
        DBENCH_OP("edge_key_canon", 100000,
                  sinksz = edge_key_canon("GET", "Example.COM", "/a/b", "x=1", true, key_out, sizeof(key_out)));
        EdgeCacheV.key_digest_args.digest_work = tw;
        EdgeCacheV.key_digest_args.canon = key_out;
        EdgeCacheV.key_digest_args.len = key_len;
        EdgeCacheV.key_digest_args.digest = digest;
        DBENCH_BULK("edge_key_digest (tw,SHA-256)", 2000, key_len,
                    (EdgeCache.key_digest(edge_cache_work), EdgeCacheV.ok));
        DBENCH_OP("edge_vary_serialize", 50000,
                  sinkb = edge_vary_serialize("Accept-Encoding, Accept-Language", vary_lookup, NULL, vary_out,
                                              sizeof(vary_out)));
        DBENCH_OP("edge_store_lookup (L1 hit)", 50000, sinkp = edge_store_lookup(&store, "GET\nh\n/a", "", 100));

        (void)sinkb;
        (void)sink64;
        (void)sinksz;
        (void)sinkp;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("edge_cache")
