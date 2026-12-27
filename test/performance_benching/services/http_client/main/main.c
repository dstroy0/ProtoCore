// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the outbound HTTP client's pure core (services/net/http_client):
//   - http_client_parse_url()      : split "http[s]://host[:port][/path]" into scheme/host/port/path
//   - http_client_build_request()  : format the HTTP/1.1 request line + headers (+ optional body)
//   - http_client_parse_response() : locate the status code and body, bounded by Content-Length /
//                                    connection-close, or decoded from chunked transfer-encoding.
// These are pure string functions (no sockets, no heap) - the same code the host suite unit-tests in
// test/test_http_client. The TCP/TLS transport (http_get/http_post, TcpClient, the TLS seam)
// is ESP32-only and deliberately OUT OF SCOPE: this rig has no network up. Thus no real DNS/TCP/TLS
// transaction is ever issued - only the CPU-side codec is timed. (Enabling PROTOCORE_ENABLE_HTTP_CLIENT
// still compiles + links that transport TU via the Library Dependency Finder. We simply never call
// into it, exactly as bench_modbus/bench_coap keep the wire half stubbed/untouched.)
//
// The chunked-decode parse rewrites its input buffer in place, so that block refreshes a scratch
// copy from a const template each iteration (the memcpy is part of the measured op and noted below);
// the Content-Length parse does not mutate its input. Thus it reuses one buffer directly.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/http_client -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "services/net/http_client/http_client.h"

// Known-good, spec-conformant sample data lifted straight out of test/test_http_client.cpp.
static const char *const URL_HTTP = "http://example.com/api/v1"; // scheme + host + path
static const char *const URL_HTTPS = "https://10.0.0.5:8443";    // scheme + host + non-default port
static const char POST_BODY[] = "{\"k\":1}";
// Content-Length framed response (parse does not mutate the buffer).
static const char RESP_CL[] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
// Chunked response: two chunks "Wiki"(4) + "pedia"(5) -> "Wikipedia" (in-place decode, needs a reset).
static const char RESP_CHUNKED[] =
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";

static embed_u8 http_client_work[16]; // the borrow an entry takes; HttpClient never reads it

void dbench_run(void)
{
    // Scratch buffers.
    static char reqbuf[768];     // request-builder output
    static embed_u8 clbuf[128];  // Content-Length response (parsed in place, but unmutated)
    static embed_u8 chkbuf[128]; // chunked response working copy (rewritten in place each parse)
    const embed_word cl_len = EMBED_SIZEOF(RESP_CL) - 1;
    const embed_word chk_len = EMBED_SIZEOF(RESP_CHUNKED) - 1;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (clbuf), .src = (RESP_CL), .bytes = (cl_len));

    for (;;)
    {
        DBENCH_BANNER("http_client");

        volatile int sinkb = 0;        // parse_url bool
        volatile embed_word sinkn = 0; // build_request byte count
        volatile int sinks = 0;        // parse_response status

        embed_bool is_https;
        char host[80], path[160];
        embed_u16 port;
        embed_word body_off, body_len;

        // 1) URL parse: http:// with an explicit path.
        HttpClientV.target.host = host;
        HttpClientV.target.host_cap = EMBED_SIZEOF(host);
        HttpClientV.target.path = path;
        HttpClientV.target.path_cap = EMBED_SIZEOF(path);
        HttpClientV.target.url = URL_HTTP;
        DBENCH_OP("parse_url http+path", 100000,
                  (HttpClient.parse_target_uri(http_client_work), sinkb += HttpClientV.ok));
        // 2) URL parse: https:// with a non-default port, default path.
        HttpClientV.target.url = URL_HTTPS;
        DBENCH_OP("parse_url https+port", 100000,
                  (HttpClient.parse_target_uri(http_client_work), sinkb += HttpClientV.ok));
        // 3) Request build: GET, no body.
        HttpClientV.target.url = "http://example.com/path";
        HttpClient.parse_target_uri(http_client_work);
        HttpClientV.request.method = "GET";
        HttpClientV.request.content_type = EMBED_NULL;
        HttpClientV.request.body = EMBED_NULL;
        HttpClientV.request.body_len = 0;
        HttpClientV.request.out = reqbuf;
        HttpClientV.request.cap = EMBED_SIZEOF(reqbuf);
        DBENCH_OP("build_request GET", 50000, (HttpClient.build_request(http_client_work), sinkn += HttpClientV.n));
        // 4) Request build: POST with a JSON body + non-default port (Host carries the port).
        HttpClientV.target.url = "http://host:8080/ingest";
        HttpClient.parse_target_uri(http_client_work);
        HttpClientV.request.method = "POST";
        HttpClientV.request.content_type = "application/json";
        HttpClientV.request.body = (const embed_u8 *)POST_BODY;
        HttpClientV.request.body_len = EMBED_SIZEOF(POST_BODY) - 1;
        DBENCH_OP("build_request POST+body", 50000,
                  (HttpClient.build_request(http_client_work), sinkn += HttpClientV.n));
        // 5) Response parse: Content-Length framed (buffer is not mutated -> reuse directly).
        HttpClientV.message.buf = (embed_u8 *)clbuf;
        HttpClientV.message.len = cl_len;
        DBENCH_OP("parse_response ContentLength", 100000,
                  (HttpClient.parse_response(http_client_work), sinks += HttpClientV.status));
        HttpClientV.message.buf = (embed_u8 *)chkbuf;
        HttpClientV.message.len = chk_len;
        // 6) Response parse: chunked transfer-decode. The decode rewrites the body in place. Thus a
        //    fresh copy is staged each iteration. The small memcpy is part of the measured op.
        DBENCH_OP("parse_response chunked(+copy)", 50000,
                  (EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (chkbuf), .src = (RESP_CHUNKED), .bytes = (chk_len)),
                   HttpClient.parse_response(http_client_work), sinks += HttpClientV.status));

        (void)sinkb;
        (void)sinkn;
        (void)sinks;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("http_client")
