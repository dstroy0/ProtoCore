// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

static embed_u8 edge_cache_work[16]; // the borrow an entry takes; EdgeCache never reads it

static embed_u8 tw[4096]; // test-side working bytes for the crypto entry points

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
    for (embed_word i = 0; i < EMBED_SIZEOF(req_hdrs) / EMBED_SIZEOF(req_hdrs[0]); i++)
    {
        if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (req_hdrs[i].name), .other = (name), .cap = MMGR_CARCER_MAX,
                         .ci = EMBED_TRUE)) == 0)
        {
            return req_hdrs[i].value;
        }
    }
    return EMBED_NULL;
}

void dbench_run(void)
{
    static char hdr_out[64];
    static char key_out[128];
    static char vary_out[128];
    static embed_u8 digest[32];

    // Canonical key built once; edge_key_digest is benched over its real length below.
    EdgeCacheV.key_canon_args.method = "GET";
    EdgeCacheV.key_canon_args.host = "Example.COM";
    EdgeCacheV.key_canon_args.path = "/a/b";
    EdgeCacheV.key_canon_args.query = "x=1";
    EdgeCacheV.key_canon_args.include_query = /*include_query=*/EMBED_TRUE;
    EdgeCacheV.key_canon_args.out = key_out;
    EdgeCacheV.key_canon_args.out_cap = EMBED_SIZEOF(key_out);
    EdgeCache.key_canon(edge_cache_work);
    embed_word key_len = EdgeCacheV.n;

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
        volatile embed_bool sinkb = EMBED_FALSE;
        volatile embed_i64 sink64 = 0;
        volatile embed_word sinksz = 0;
        volatile void *sinkp = EMBED_NULL;

        EdgeCacheV.header_value_args.hdrs = RESP_HEAD;
        EdgeCacheV.header_value_args.len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (RESP_HEAD), .cap = MMGR_CARCER_MAX);
        EdgeCacheV.header_value_args.name = "ETag";
        EdgeCacheV.header_value_args.out = hdr_out;
        EdgeCacheV.header_value_args.out_cap = EMBED_SIZEOF(hdr_out);
        DBENCH_OP("EdgeCache.header_value (ETag)", 100000,
                  (EdgeCache.header_value(edge_cache_work), sinkb = EdgeCacheV.ok));
        HttpDateV.parse_args.text = IMF_DATE;
        HttpDateV.parse_args.text_len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (IMF_DATE), .cap = MMGR_CARCER_MAX);
        DBENCH_OP("HttpDate.parse (IMF)", 100000, (HttpDate.parse(edge_cache_work), sink64 += HttpDateV.epoch));
        EdgeCacheV.key_canon_args.method = "GET";
        EdgeCacheV.key_canon_args.host = "Example.COM";
        EdgeCacheV.key_canon_args.path = "/a/b";
        EdgeCacheV.key_canon_args.query = "x=1";
        EdgeCacheV.key_canon_args.include_query = EMBED_TRUE;
        EdgeCacheV.key_canon_args.out = key_out;
        EdgeCacheV.key_canon_args.out_cap = EMBED_SIZEOF(key_out);
        DBENCH_OP("EdgeCache.key_canon", 100000, (EdgeCache.key_canon(edge_cache_work), sinksz = EdgeCacheV.n));
        EdgeCacheV.key_digest_args.digest_work = tw;
        EdgeCacheV.key_digest_args.canon = key_out;
        EdgeCacheV.key_digest_args.len = key_len;
        EdgeCacheV.key_digest_args.digest = digest;
        DBENCH_BULK("edge_key_digest (tw,SHA-256)", 2000, key_len, EdgeCache.key_digest(edge_cache_work));
        EdgeCacheV.vary_serialize_args.vary_header = "Accept-Encoding, Accept-Language";
        EdgeCacheV.vary_serialize_args.lookup = vary_lookup;
        EdgeCacheV.vary_serialize_args.ctx = EMBED_NULL;
        EdgeCacheV.vary_serialize_args.out = vary_out;
        EdgeCacheV.vary_serialize_args.out_cap = EMBED_SIZEOF(vary_out);
        DBENCH_OP("EdgeCache.vary_serialize", 50000,
                  (EdgeCache.vary_serialize(edge_cache_work), sinkb = EdgeCacheV.ok));
        EdgeCacheV.store_lookup_args.s = &store;
        EdgeCacheV.store_lookup_args.canon = "GET\nh\n/a";
        EdgeCacheV.store_lookup_args.vary_key = "";
        EdgeCacheV.store_lookup_args.now_ms = 100;
        DBENCH_OP("EdgeCache.store_lookup (L1 hit)", 50000,
                  (EdgeCache.store_lookup(edge_cache_work), sinkp = EdgeCacheV.entry));

        (void)sinkb;
        (void)sink64;
        (void)sinksz;
        (void)sinkp;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("edge_cache")
