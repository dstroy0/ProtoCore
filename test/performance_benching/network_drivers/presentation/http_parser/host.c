// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmarks for the request path (docs/FEATURE_PERFORMANCE.md section 3):
// the standalone HTTP/1.1 request parser and the zero-heap JSON writer/reader. A deterministic
// host ns/op + MB/s baseline that complements the on-device ESP32-S3 numbers. The host figure is
// a relative baseline (a fast RPi core), not the device cost. Build + run (same include roots as
// the native test env):
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENFORCE_HOST_HEADER=0
//   test/performance_benching/network_drivers/presentation/http_parser/host.c
//   src/network_drivers/presentation/http/http_parser/http_parser.c
//   src/network_drivers/presentation/codec/json/json.c src/shared/ip/ip.c
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
//   src/memoria_operor/memoria_operor.h.c src/cellularum_laboro/cellularum_laboro.h.c -o /tmp/br && /tmp/br
// ```

#include "network_drivers/presentation/codec/json/json.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h"

#include "host_bench.h"

static embed_u8 json_work[16]; // the borrow an entry takes; Json never reads it

// A realistic browser GET (request line + 6 headers, no body).
static const char *GET_REQ = "GET /api/v1/status?verbose=1 HTTP/1.1\r\n"
                             "Host: device.local\r\n"
                             "User-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\n"
                             "Accept: application/json,text/html\r\n"
                             "Accept-Encoding: gzip, deflate\r\n"
                             "Connection: keep-alive\r\n"
                             "Cache-Control: no-cache\r\n"
                             "\r\n";

// A JSON POST (request line + 3 headers + a small body), the classic IoT command shape.
static const char *POST_REQ = "POST /api/v1/config HTTP/1.1\r\n"
                              "Host: device.local\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: 50\r\n"
                              "\r\n"
                              "{\"ssid\":\"lab-net\",\"port\":8080,\"tls\":true,\"chan\":6}";

// Feed a whole request string byte-by-byte through the parser (its real per-byte state machine).
static ParseState parse_all(HttpReq *req, const char *s, embed_word n)
{
    HttpParser.reset(protocore_http_parser_span(), req);
    for (embed_word i = 0; i < n; i++)
    {
        HttpParser.feed(protocore_http_parser_span(), req, (embed_u8)s[i]);
    }
    return req->parse_state;
}

int main(void)
{
    hbench_header();

    static HttpReq req; // large struct - keep off the stack, mirrors the device's static pool

    // --- HTTP parse: GET (headers only) ---
    {
        const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (GET_REQ), .cap = MMGR_CARCER_MAX);
        volatile int sink = 0;
        double ns = 0.0;
        HBENCH_NS(200000, sink += (int)parse_all(&req, GET_REQ, n), ns);
        hbench_row("http_parse", "GET (6 headers)", ns, (double)n);
        (void)sink;
    }

    // --- HTTP parse: POST + JSON body ---
    {
        const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (POST_REQ), .cap = MMGR_CARCER_MAX);
        volatile int sink = 0;
        double ns = 0.0;
        HBENCH_NS(200000, sink += (int)parse_all(&req, POST_REQ, n), ns);
        hbench_row("http_parse", "POST + JSON body", ns, (double)n);
        (void)sink;
    }

    // --- JSON encode: a typical telemetry response object ---
    {
        char buf[256];
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            500000,
            {
                protocore_json_writer w;
                JsonV.init_args.w = &w;
                JsonV.init_args.buf = buf;
                JsonV.init_args.cap = EMBED_SIZEOF(buf);
                Json.init(json_work);
                JsonV.begin_object_args.w = &w;
                Json.begin_object(json_work);
                JsonV.kv_str_args.w = &w;
                JsonV.kv_str_args.k = "status";
                JsonV.kv_str_args.v = "ok";
                Json.kv_str(json_work);
                JsonV.kv_int_args.w = &w;
                JsonV.kv_int_args.k = "uptime";
                JsonV.kv_int_args.v = 123456;
                Json.kv_int(json_work);
                JsonV.kv_int_args.w = &w;
                JsonV.kv_int_args.k = "heap";
                JsonV.kv_int_args.v = 204800;
                Json.kv_int(json_work);
                JsonV.kv_bool_args.w = &w;
                JsonV.kv_bool_args.k = "wifi";
                JsonV.kv_bool_args.v = EMBED_TRUE;
                Json.kv_bool(json_work);
                JsonV.kv_str_args.w = &w;
                JsonV.kv_str_args.k = "ip";
                JsonV.kv_str_args.v = "192.168.1.42";
                Json.kv_str(json_work);
                JsonV.key_args.w = &w;
                JsonV.key_args.k = "temps";
                Json.key(json_work);
                JsonV.begin_array_args.w = &w;
                Json.begin_array(json_work);
                JsonV.put_int_args.w = &w;
                JsonV.put_int_args.v = 21;
                Json.put_int(json_work);
                JsonV.put_int_args.w = &w;
                JsonV.put_int_args.v = 22;
                Json.put_int(json_work);
                JsonV.put_int_args.w = &w;
                JsonV.put_int_args.v = 23;
                Json.put_int(json_work);
                JsonV.end_array_args.w = &w;
                Json.end_array(json_work);
                JsonV.end_object_args.w = &w;
                Json.end_object(json_work);
                sink += protocore_json_length(&w);
            },
            ns);
        hbench_row("json", "encode (8 fields)", ns, (double)sink / 500000.0);
        (void)sink;
    }

    // --- JSON decode: top-level field reads over a body ---
    {
        const char *body = "{\"ssid\":\"lab-net\",\"port\":8080,\"tls\":true,\"chan\":6}";
        const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX);
        char ssid[33];
        long port = 0;
        long chan = 0;
        embed_bool tls = EMBED_FALSE;
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            500000,
            {
                JsonV.get_str_args.json = body;
                JsonV.get_str_args.key = "ssid";
                JsonV.get_str_args.out = ssid;
                JsonV.get_str_args.out_cap = EMBED_SIZEOF(ssid);
                Json.get_str(json_work);
                JsonV.get_int_args.json = body;
                JsonV.get_int_args.key = "port";
                JsonV.get_int_args.out = &port;
                Json.get_int(json_work);
                JsonV.get_bool_args.json = body;
                JsonV.get_bool_args.key = "tls";
                JsonV.get_bool_args.out = &tls;
                Json.get_bool(json_work);
                JsonV.get_int_args.json = body;
                JsonV.get_int_args.key = "chan";
                JsonV.get_int_args.out = &chan;
                Json.get_int(json_work);
                sink += (embed_word)ssid[0] + (embed_word)port + (embed_word)tls + (embed_word)chan;
            },
            ns);
        hbench_row("json", "decode (4 fields)", ns, (double)n);
        (void)sink;
    }

    return 0;
}
