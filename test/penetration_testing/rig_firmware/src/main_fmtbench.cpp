// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the formatting path: snprintf (what SRCBANNED ban 20 bans)
// vs a hand-written protocore_sb append sequence vs protocore_frame_build over a static protocore_field spec.
//
// Ban 20 asserts a format string costs roughly 3x an equivalent frame build because it re-parses at
// runtime what the code already knew at compile time. That is a hypothesis until it meets a cycle
// counter on the target - the ratio depends on this die's divide cost, flash/PSRAM fetch, and
// whether newlib's float formatter is linked at all. This bench is what settles it.
//
// snprintf is used here deliberately: ban 20 constrains src/, and the banned construct is the
// baseline being measured. This file is not part of the library.
//
// Build/flash (S3 over its USB-Serial/JTAG port):
//
// ```
//   pio run -e rig_s3_fmtbench -t upload --upload-port COM4
// ```
//
// then capture the "CB " lines.
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"
#include <Arduino.h>

// Both moved under mmgr/ when the memory-management layer was separated out, and strbuf became
// membuild. This bench is built from the tree. Thus it follows the tree.
#include "device_bench.h" // DBENCH_CYCLES
#include "mmgr/membuild/membuild.h"
#include "mmgr/protoframe/protoframe.h"

static double g_mhz = 240.0;

// The optimizer will happily delete a formatting call whose result nobody reads, which would make
// every variant look free. Every result is folded into this volatile sink.
static volatile embed_u32 g_sink = 0;

#define BENCH(label, N, expr)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        double _cy = 0.0;                                                                                              \
        DBENCH_CYCLES(N, expr, _cy);                                                                                   \
        Serial.printf("CB %-34s cyc=%-9.0f ns=%.0f\n", label, _cy, _cy * 1000.0 / g_mhz);                              \
        vTaskDelay(1);                                                                                                 \
    } while (0)

static char buf[256];

// ---------------------------------------------------------------------------
// Frame A: the HTTP response status line + headers. The hottest formatting path in the library.
// ---------------------------------------------------------------------------
static const protocore_field FRAME_RESP[] = {{PROTOCORE_FK_LIT, 0, 9, "HTTP/1.1 "},
                                             PROTOCORE_U32,
                                             {PROTOCORE_FK_LIT, 0, 1, " "},
                                             PROTOCORE_STR,
                                             {PROTOCORE_FK_LIT, 0, 16, "\r\nContent-Type: "},
                                             PROTOCORE_STR,
                                             {PROTOCORE_FK_LIT, 0, 18, "\r\nContent-Length: "},
                                             PROTOCORE_U32,
                                             {PROTOCORE_FK_LIT, 0, 2, "\r\n"},
                                             PROTOCORE_END};

static void resp_snprintf()
{
    int n = ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("HTTP/1.1 ") - 1u), "HTTP/1.1 "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" ") - 1u), " "},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\r\nContent-Type: ") - 1u), "\r\nContent-Type: "},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\r\nContent-Length: ") - 1u), "\r\nContent-Length: "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\r\n") - 1u), "\r\n"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)(200u)), MMGR_VSTR((const char *)("OK")),
                                    MMGR_VSTR((const char *)("text/plain")), MMGR_VU64((embed_u64)(21u))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(sizeof(buf)),
                               .spec = spec, .vals = values, .nvals = 4u);
    }());
    g_sink += (embed_u32)n;
}

static void resp_sb()
{
    protocore_sb b = {buf, sizeof(buf), 0, true};
    protocore_sb_lit(&b, "HTTP/1.1 ");
    protocore_sb_u32(&b, 200u);
    protocore_sb_lit(&b, " ");
    protocore_sb_put(&b, "OK");
    protocore_sb_lit(&b, "\r\nContent-Type: ");
    protocore_sb_put(&b, "text/plain");
    protocore_sb_lit(&b, "\r\nContent-Length: ");
    protocore_sb_u32(&b, 21u);
    protocore_sb_lit(&b, "\r\n");
    g_sink += (embed_u32)protocore_sb_finish(&b);
}

static void resp_frame()
{
    g_sink += (embed_u32)frame.build(buf, sizeof(buf), FRAME_RESP,
                                     (const protocore_fval[]){PROTOCORE_VU32(200u), PROTOCORE_VSTR("OK"),
                                                              PROTOCORE_VSTR("text/plain"), PROTOCORE_VU32(21u)},
                                     4);
}

// ---------------------------------------------------------------------------
// Frame B: a JSON metrics object - literals plus several numbers.
// ---------------------------------------------------------------------------
static const protocore_field FRAME_JSON[] = {
    {PROTOCORE_FK_LIT, 0, 11, "{\"cpu_mhz\":"}, PROTOCORE_U32, {PROTOCORE_FK_LIT, 0, 8, ",\"heap\":"}, PROTOCORE_U32,
    {PROTOCORE_FK_LIT, 0, 10, ",\"uptime\":"},  PROTOCORE_U32, {PROTOCORE_FK_LIT, 0, 8, ",\"reqs\":"}, PROTOCORE_U32,
    {PROTOCORE_FK_LIT, 0, 10, ",\"temp_c\":"},  PROTOCORE_I64, {PROTOCORE_FK_LIT, 0, 1, "}"},          PROTOCORE_END};

static void json_snprintf()
{
    int n = ([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("{\"cpu_mhz\":") - 1u), "{\"cpu_mhz\":"},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(",\"heap\":") - 1u), ",\"heap\":"},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(",\"uptime\":") - 1u), ",\"uptime\":"},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(",\"reqs\":") - 1u), ",\"reqs\":"},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(",\"temp_c\":") - 1u), ",\"temp_c\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("}") - 1u), "}"},
                                          MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)(240u)), MMGR_VU64((embed_u64)(198000u)),
                                    MMGR_VU64((embed_u64)(123456u)), MMGR_VU64((embed_u64)(4200u)),
                                    MMGR_VI64((embed_i64)(-7))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(sizeof(buf)),
                               .spec = spec, .vals = values, .nvals = 5u);
    }());
    g_sink += (embed_u32)n;
}

static void json_frame()
{
    g_sink += (embed_u32)frame.build(buf, sizeof(buf), FRAME_JSON,
                                     (const protocore_fval[]){PROTOCORE_VU32(240u), PROTOCORE_VU32(198000u),
                                                              PROTOCORE_VU32(123456u), PROTOCORE_VU32(4200u),
                                                              PROTOCORE_VI64(-7)},
                                     5);
}

// ---------------------------------------------------------------------------
// Primitives in isolation - where the binary-ops rewrite should show up.
// ---------------------------------------------------------------------------
static void u32_snprintf()
{
    g_sink += (embed_u32)([&]() -> int {
        static const mmgr_field spec[] = {MMGR_U64, MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)(4294967295u))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(sizeof(buf)),
                               .spec = spec, .vals = values, .nvals = 1u);
    }());
}

static void u32_sb()
{
    protocore_sb b = {buf, sizeof(buf), 0, true};
    protocore_sb_u32(&b, 4294967295u);
    g_sink += (embed_u32)protocore_sb_finish(&b);
}

// hex is the case the shift/mask split targets: one digit IS four bits, no division needed
static void hex_snprintf()
{
    g_sink += (embed_u32)([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_HEX, 8u, 0u, EMBED_NULL}, MMGR_END};
        const mmgr_fval values[] = {MMGR_VHEX((embed_u64)(0xdeadbeefu))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(sizeof(buf)),
                               .spec = spec, .vals = values, .nvals = 1u);
    }());
}

static void hex_sb()
{
    protocore_sb b = {buf, sizeof(buf), 0, true};
    protocore_sb_hex(&b, 0xdeadbeefu, 8);
    g_sink += (embed_u32)protocore_sb_finish(&b);
}

// %g is where the libc float formatter is linked in at all; protocore_sb_g reads the decimal exponent
// straight out of the IEEE-754 exponent field instead of converging on it with divides.
static void g_snprintf()
{
    g_sink += (embed_u32)([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_G, 6u, 0u, EMBED_NULL}, MMGR_END};
        const mmgr_fval values[] = {MMGR_VG((double)(3.14159265358979))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(sizeof(buf)),
                               .spec = spec, .vals = values, .nvals = 1u);
    }());
}

static void g_sb()
{
    protocore_sb b = {buf, sizeof(buf), 0, true};
    protocore_sb_g(&b, 3.14159265358979, 6);
    g_sink += (embed_u32)protocore_sb_finish(&b);
}

static void fix_snprintf()
{
    g_sink += (embed_u32)([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_FIX, 2u, 0u, EMBED_NULL}, MMGR_END};
        const mmgr_fval values[] = {MMGR_VFIX((double)(1234.5678))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(sizeof(buf)),
                               .spec = spec, .vals = values, .nvals = 1u);
    }());
}

static void fix_sb()
{
    protocore_sb b = {buf, sizeof(buf), 0, true};
    protocore_sb_fixed(&b, 1234.5678, 2);
    g_sink += (embed_u32)protocore_sb_finish(&b);
}

// A pure literal copy: the floor for both, and the case a format string should lose least on.
static void lit_snprintf()
{
    g_sink += (embed_u32)([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u,
                                           (embed_u16)(sizeof("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n") - 1u),
                                           "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"},
                                          MMGR_END};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(sizeof(buf)),
                               .spec = spec, .vals = nullptr, .nvals = 0u);
    }());
}

static const protocore_field FRAME_LIT[] = {{PROTOCORE_FK_LIT, 0, 38, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"},
                                            PROTOCORE_END};

static void lit_frame()
{
    g_sink += (embed_u32)frame.build(buf, sizeof(buf), FRAME_LIT, EMBED_NULL, 0);
}

// Correctness gate: a bench that measures the wrong output is worthless. Thus every pair is proven
// byte-identical before any of it is timed.
static bool same_output(void (*a)(), void (*b)())
{
    char first[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .bytes = (sizeof(buf)), .val = (embed_u8)(0));
    a();
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (first), .src = (buf), .bytes = (sizeof(first)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .bytes = (sizeof(buf)), .val = (embed_u8)(0));
    b();
    return ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (first), .other = (buf), .bytes = (sizeof(first)))) == 0;
}

#define CHECK_PAIR(name, a, b)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        bool _ok = same_output(a, b);                                                                                  \
        Serial.printf("CB CHECK %-22s %s\n", name, _ok ? "identical" : "*** DIFFERS ***");                             \
        Serial.flush();                                                                                                \
        vTaskDelay(2); /* the first capture lost two CHECK lines to the CDC ring under a fast burst */                 \
        if (!_ok)                                                                                                      \
        {                                                                                                              \
            a();                                                                                                       \
            Serial.printf("CB   snprintf: [%s]\n", buf);                                                               \
            b();                                                                                                       \
            Serial.printf("CB   ours    : [%s]\n", buf);                                                               \
        }                                                                                                              \
    } while (0)

static void fmt_bench_task(void *)
{
    g_mhz = (double)getCpuFrequencyMhz();
    Serial.printf("CB --- fmtbench @ %.0f MHz ---\n", g_mhz);

    CHECK_PAIR("resp sb", resp_snprintf, resp_sb);
    CHECK_PAIR("resp frame", resp_snprintf, resp_frame);
    CHECK_PAIR("json frame", json_snprintf, json_frame);
    CHECK_PAIR("u32", u32_snprintf, u32_sb);
    CHECK_PAIR("hex", hex_snprintf, hex_sb);
    CHECK_PAIR("g", g_snprintf, g_sb);
    CHECK_PAIR("fixed", fix_snprintf, fix_sb);
    CHECK_PAIR("literal", lit_snprintf, lit_frame);

    Serial.println("CB --- frames ---");
    BENCH("resp/snprintf", 2000, resp_snprintf());
    BENCH("resp/protocore_sb", 2000, resp_sb());
    BENCH("resp/protocore_frame", 2000, resp_frame());
    BENCH("json/snprintf", 2000, json_snprintf());
    BENCH("json/protocore_frame", 2000, json_frame());
    BENCH("literal/snprintf", 2000, lit_snprintf());
    BENCH("literal/protocore_frame", 2000, lit_frame());

    Serial.println("CB --- primitives ---");
    BENCH("u32/snprintf", 5000, u32_snprintf());
    BENCH("u32/protocore_sb", 5000, u32_sb());
    BENCH("hex8/snprintf", 5000, hex_snprintf());
    BENCH("hex8/protocore_sb", 5000, hex_sb());
    BENCH("g6/snprintf", 2000, g_snprintf());
    BENCH("g6/protocore_sb", 2000, g_sb());
    BENCH("fixed2/snprintf", 2000, fix_snprintf());
    BENCH("fixed2/protocore_sb", 2000, fix_sb());

    Serial.printf("CB done (sink=%u)\n", (unsigned)g_sink);
    vTaskDelete(nullptr);
}

void setup()
{
    Serial.begin(115200);
    embed_u32 t0 = millis();
    while (!Serial && millis() - t0 < 3000)
    {
        delay(10);
    }
    delay(400);
    xTaskCreatePinnedToCore(fmt_bench_task, "fmtbench", 16384, nullptr, 5, nullptr, 1);
}

void loop()
{
    delay(1000);
}
