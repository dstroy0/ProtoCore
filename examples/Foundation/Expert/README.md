# Expert - introspection, rate limiting, and profiling

**Layer:** Foundation (lesson) · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

This example shows the internal parts. It reads the Layer-4 connection pool to report the live TCP state.
It adds a token bucket rate limiter with no heap, and measures the handler execution in microseconds. It
checks the free stack, and does content negotiation in the 404 handler. Nothing here allocates memory.

**Inspect the L4 connection pool.** The transport layer holds each connection in a fixed BSS array
`conn_pool[MAX_CONNS]`. With `tcp.h`, the sketch reads it directly. It monitors the TCP state, the idle
time, and the number of bytes that wait in the RX ring of each connection:

```cpp
#include "network_drivers/transport/tcp/common/common.h" // conn_pool, TcpConn, ConnState
...
TcpConn *conn = &conn_pool[i];
switch (conn->state) { case ConnState::CONN_FREE: ...; case ConnState::CONN_ACTIVE: ...; case ConnState::CONN_CLOSING: ...; }
// unread bytes = ring fill (head minus tail, wrapping at RX_BUF_SIZE)
embed_word rx_unread = (conn->rx_head >= conn->rx_tail) ? (conn->rx_head - conn->rx_tail)
                                                    : (RX_BUF_SIZE - (conn->rx_tail - conn->rx_head));
```

`loop()` writes this snapshot each 5 seconds. That is a good way to watch the keep-alive connections, the idle
timeouts and the backpressure in real time.

**A token bucket rate limit (429).** A classic rate limiter with no allocation and no timer. It is only a
float "bucket". The time that goes by fills it again, and each request takes one token from it. When it is
empty, the handler returns `429 Too Many Requests`:

```cpp
bucket_tokens += (elapsed_ms / 1000.0f) * refill_rate_per_sec; // refill by time
if (bucket_tokens > bucket_capacity) bucket_tokens = bucket_capacity;
if (bucket_tokens >= 1.0f) { bucket_tokens -= 1.0f; return true; } // allowed
return false;                                                      // rate-limited
```

The library also has a rate limiter in the middleware pipeline. See
[Middleware](../../L7-Application/Middleware). This one, written by hand, shows the mechanism.

**Time in microseconds, and the stack minimum.** Each handler calls `micros()` before and after its work,
and logs the duration. The diagnostics route reports the stack high water mark of the FreeRTOS task. Thus
you can check the free stack:

```cpp
unsigned long start_us = micros();
...
UBaseType_t stack_high_water = uxTaskGetStackHighWaterMark(EMBED_NULL); // words of stack never used
...
Serial.printf("[Profile] GET %s handled in %lu us\n", req->path, micros() - start_us);
```

**Content negotiation in the 404.** The fallback handler reads the `Accept`
header, and returns JSON or plaintext to match it. A real API does the same, when it gives different
representations:

```cpp
const char *accept_header = HttpParser.get_header(protocore_http_parser_span(), req, "Accept");
bool wants_json = (accept_header && strstr(accept_header, "application/json") != nullptr);
```

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/Foundation/Expert/Expert.ino
```

Flash, open the serial monitor (115200) to watch the pool snapshots, then:

```sh
curl http://<ip>/api/diagnostics            # telemetry; hammer it to trigger 429
curl http://<ip>/api/compute
curl -H "Accept: application/json" http://<ip>/nope   # JSON 404
curl http://<ip>/nope                                  # plaintext 404
```

## Annotated source

The complete sketch ([`Expert.ino`](Expert.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Expert.ino
 * @brief Expert example: connection-pool inspection, request profiling,
 *        rate-limiting, and memory-safe stack templating.
 *
 * Demonstrates:
 *   1. A per-slot query of the Layer 4 connection pool through the ConnPool handle
 *      to monitor TCP states, activity timestamps, and ring-buffer fill levels.
 *   2. Token-bucket rate limiting: zero-allocation, time-based threshold checks
 *      returning "429 Too Many Requests".
 *   3. Execution profiling: measuring route handler times in microseconds.
 *   4. Dynamic stack-allocated response templating: JSON vs. plaintext error
 *      pages in the 404 handler based on the Accept header.
 *   5. Real-time stack watermarking (uxTaskGetStackHighWaterMark) to audit headroom.
 *
 * To run this example:
 *   - Configure SSID/PASSWORD, and upload to an ESP32.
 *   - Trigger high-frequency requests to see the rate limiter (429) in action.
 *   - Watch the connection-pool diagnostics printed on Serial every 5 s.
 */

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/tcp/tcp.h" // ConnPool: the per-slot readers

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static unsigned long total_routed_requests = 0;
static unsigned long total_rate_limited = 0;

// --- Token-bucket rate limiter state ---
static float bucket_tokens = 5.0f; // current tokens (starts full)
static const float bucket_capacity = 5.0f;
static const float refill_rate_per_sec = 2.0f;
static unsigned long last_refill_time_ms = 0;

/**
 * @brief Zero-heap token-bucket rate limiter.
 * Refills based on elapsed time and consumes one token per request.
 * @return true if allowed, false if rate-limited (bucket empty).
 */
bool acquire_rate_limit_token()
{
    unsigned long now = millis();
    unsigned long elapsed_ms = now - last_refill_time_ms;
    last_refill_time_ms = now;

    bucket_tokens += (elapsed_ms / 1000.0f) * refill_rate_per_sec;
    if (bucket_tokens > bucket_capacity)
    {
        bucket_tokens = bucket_capacity;
    }

    if (bucket_tokens >= 1.0f)
    {
        bucket_tokens -= 1.0f;
        return true;
    }
    return false;
}

// --- Connection-pool monitoring ---

/** @brief Log current TCP connection-pool statistics to Serial. */
void print_connection_pool_stats()
{
    Serial.println("\n--- Connection Pool Snapshot ---");
    for (int i = 0; i < MAX_CONNS; i++)
    {
        ConnPoolV.slot = (embed_u8)i;
        ConnPool.active(protocore_conn_pool_span());
        const bool active = ConnPoolV.ok;
        embed_word rx_unread = 0;
        if (active)
        {
            ConnPool.available(protocore_conn_pool_span());
            rx_unread = ConnPoolV.n;
        }
        Serial.printf("Slot [%d]: State=%-7s | UnreadBytes=%4zu\n", i, active ? "ACTIVE" : "IDLE", rx_unread);
    }
    Serial.println("---------------------------------");
}

// --- HttpRoute handlers with microsecond profiling ---

/**
 * @brief GET /api/diagnostics
 * Returns detailed telemetry; the profiler measures how fast the handler runs.
 */
void handle_diagnostics(embed_u8 slot_id, HttpReq *req)
{
    unsigned long start_us = micros();
    total_routed_requests++;

    if (!acquire_rate_limit_token())
    {
        total_rate_limited++;
        send_text(slot_id, 429, "application/json", "{\"error\":\"Too Many Requests. Rate limit exceeded.\"}");
        return;
    }

    UBaseType_t stack_high_water = uxTaskGetStackHighWaterMark(EMBED_NULL);

    char response_buf[384];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"uptime_ms\":") - 1u), "{\"uptime_ms\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"routed_requests\":") - 1u), ",\"routed_requests\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"rate_limited_count\":") - 1u), ",\"rate_limited_count\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"free_heap_bytes\":") - 1u), ",\"free_heap_bytes\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"task_stack_headroom_words\":") - 1u), ",\"task_stack_headroom_words\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"bucket_tokens_left\":") - 1u), ",\"bucket_tokens_left\":"}, {MMGR_FK_FIX, 2u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(millis())), MMGR_VU64((embed_u64)(total_routed_requests)), MMGR_VU64((embed_u64)(total_rate_limited)), MMGR_VU64((embed_u64)(ESP.getFreeHeap())), MMGR_VU64((embed_u64)((unsigned int)stack_high_water)), MMGR_VFIX((double)(bucket_tokens))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(response_buf), .cap = (embed_word)(EMBED_SIZEOF(response_buf)), .spec = spec, .vals = values, .nvals = 6u); }());

    unsigned long duration_us = micros() - start_us;
    send_text(slot_id, 200, "application/json", response_buf);
    Serial.printf("[Profile] GET %s handled in %lu us\n", req->path, duration_us);
}

/**
 * @brief GET /api/compute
 * A heavier compute-bound route with timing checks.
 */
void handle_compute(embed_u8 slot_id, HttpReq *req)
{
    unsigned long start_us = micros();
    total_routed_requests++;

    if (!acquire_rate_limit_token())
    {
        total_rate_limited++;
        send_text(slot_id, 429, "application/json", "{\"error\":\"Too Many Requests\"}");
        return;
    }

    volatile embed_u32 val = 12345;
    for (int i = 0; i < 500; i++)
    {
        val = (val ^ 37821) * 31;
    }

    char response_buf[64];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"result\":") - 1u), "{\"result\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(val))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(response_buf), .cap = (embed_word)(EMBED_SIZEOF(response_buf)), .spec = spec, .vals = values, .nvals = 1u); }());
    send_text(slot_id, 200, "application/json", response_buf);

    unsigned long duration_us = micros() - start_us;
    Serial.printf("[Profile] GET %s (heavy compute) handled in %lu us\n", req->path, duration_us);
}

/**
 * @brief Dynamic-template 404 handler.
 * Chooses JSON or plaintext based on the Accept header.
 */
void handle_expert_not_found(embed_u8 slot_id, HttpReq *req)
{
    unsigned long start_us = micros();
    total_routed_requests++;

    const char *accept_header = HttpParser.get_header(protocore_http_parser_span(), req, "Accept");
    bool wants_json = (accept_header && ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (accept_header), .cap = MMGR_CARCER_MAX, .other = ("application/json"), .other_cap = MMGR_CARCER_MAX)) != nullptr);

    char error_buf[256];
    if (wants_json)
    {
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"error\":\"not_found\",\"requested_path\":\"") - 1u), "{\"error\":\"not_found\",\"requested_path\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"uptime\":") - 1u), "\",\"uptime\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(req->path)), MMGR_VU64((embed_u64)(millis()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(error_buf), .cap = (embed_word)(EMBED_SIZEOF(error_buf)), .spec = spec, .vals = values, .nvals = 2u); }());
        send_text(slot_id, 404, "application/json", error_buf);
    }
    else
    {
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("--- Error 404 ---\nPath: ") - 1u), "--- Error 404 ---\nPath: "}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\nUptime: ") - 1u), "\nUptime: "}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" ms\nESP32 node") - 1u), " ms\nESP32 node"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(req->path)), MMGR_VU64((embed_u64)(millis()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(error_buf), .cap = (embed_word)(EMBED_SIZEOF(error_buf)), .spec = spec, .vals = values, .nvals = 2u); }());
        send_text(slot_id, 404, "text/plain", error_buf);
    }

    unsigned long duration_us = micros() - start_us;
    Serial.printf("[Profile] Fallback 404 matched in %lu us (JSON: %d)\n", duration_us, wants_json);
}

void setup()
{
    Serial.begin(115200);
    delay(1000);
    Serial.println("\n--- PC Expert Performance Example ---");

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(500);
        Serial.print(".");
    }
    Serial.println("\nWiFi online!");
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("Local IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    last_refill_time_ms = millis();

    on_http("/api/diagnostics", HTTP_GET, handle_diagnostics);
    on_http("/api/compute", HTTP_GET, handle_compute);
    on_not_found(handle_expert_not_found);

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("Telemetry server started on port 80");
}

void loop()
{
    handle();

    // Display active pool diagnostics every 5 seconds.
    static unsigned long last_snapshot = 0;
    if (millis() - last_snapshot >= 5000)
    {
        last_snapshot = millis();
        print_connection_pool_stats();
    }
}
```
