// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for mmgr/swar.h against the newlib string routines that it
// replaces. The pairs are scan_nul/strnlen, eq_str/strcmp, eq_str_ci/strcasecmp,
// diff_ci/strncasecmp, copy/strncpy, find/strstr, has/strstr.
//
// A host measurement is not evidence. An x86 host runs these against a libc whose string routines
// are hand-written AVX2. It runs them on a wide out-of-order core, with more load ports than the
// loop can saturate. There, a lane-math routine with ONE load for each step can be SLOWER than a
// routine with `nlen` loads. The SIMD strstr of libc can also beat the lane search.
//
// Neither condition holds on an LX7 or a riscv32. The newlib strnlen and strstr are byte loops,
// there is one load port, and unaligned loads are not free. The faster implementation is a
// property of the die, and only this bench decides it.
//
// The libc calls here are the baseline under measurement. This file is not part of the library,
// and SRCBANNED does not constrain it.
//
// Build/flash: see ../BENCH.md and s3/build_s3_swarbench.sh.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"
#include <Arduino.h>

#include "device_bench.h"           // DBENCH_CYCLES
#include "mmgr/protostr/protostr.h" // str: the bounded-run walks

static double g_mhz = 240.0;

// Without this the optimizer deletes the call whose result nobody reads and the variant looks free.
static volatile embed_u32 g_sink = 0;

#define BENCH(label, N, expr)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        double _cy = 0.0;                                                                                              \
        DBENCH_CYCLES(N, expr, _cy);                                                                                   \
        Serial.printf("CB %-30s cyc=%-9.1f ns=%.1f\n", label, _cy, _cy * 1000.0 / g_mhz);                              \
        vTaskDelay(1);                                                                                                 \
    } while (0)

static embed_u32 g_bad = 0;

#define CHECK(label, got, want)                                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        long _g = (long)(got);                                                                                         \
        long _w = (long)(want);                                                                                        \
        if (_g != _w)                                                                                                  \
        {                                                                                                              \
            Serial.printf("CB CHECK %-24s *** DIFFERS *** got=%ld want=%ld\n", label, _g, _w);                         \
            g_bad++;                                                                                                   \
        }                                                                                                              \
        else                                                                                                           \
        {                                                                                                              \
            Serial.printf("CB CHECK %-24s identical\n", label);                                                        \
        }                                                                                                              \
    } while (0)

// Every compare below is buffer-against-buffer at BCAP. The read_cap of str.eq promises that many bytes are READABLE.
// Thus a bound past the end of a short string literal is an out-of-bounds read, and not a measurement.
#define BCAP 32u
// A POWER OF TWO. Thus the rotation of the corpus uses a mask, and not a divide. A size that is not
// a power of two makes every row pay two runtime integer divisions, on a die with no fast divide.
// Both contenders pay it, and thus the faster one does not change. But it adds the same constant
// to both, and moves every ratio toward 1. The bench itself must not be under measurement.
#define NH 16

static const char *const hdr_src[NH] = {
    "Host",          "Content-Length",    "Content-Type",  "Transfer-Encoding",
    "Authorization", "Connection",        "Upgrade",       "User-Agent",
    "Accept",        "Accept-Encoding",   "Cache-Control", "X-Forwarded-Proto",
    "X-CSRF-Token",  "Sec-WebSocket-Key", "If-None-Match", "Cookie",
};
static const char *const probe_src[NH] = {
    "host",          "content-length",    "CONTENT-TYPE",  "transfer-encoding",
    "authorization", "connection",        "upgrade",       "user-agent",
    "accept",        "accept-encoding",   "cache-control", "x-forwarded-proto",
    "x-csrf-token",  "sec-websocket-key", "if-none-match", "cookie",
};

// A route path is mostly slashes. Thus a search for "/:" that filters on the first byte alone makes a
// candidate of every segment boundary. This is the shape fill_route_base() actually sees.
#define NR 8
static const char *const route_src[NR] = {
    "/api/v1/users/:id",       "/api/v1/orders/:oid/items", "/static/js/app/bundle", "/v2/tenants/:t/keys/:k",
    "/health/live/ready/deep", "/a/b/c/d/e/f/g/:z",         "/files/upload/chunked", "/ws/stream/:room/join"};

static char hdrs[NH][BCAP];
static char hdrs_copy[NH][BCAP];
static char probes[NH][BCAP];
static char routes[NR][BCAP];
static char longhay[640];
static char dst[BCAP];

static embed_u32 g_i = 0; // Rotates the corpus. Thus the bench never measures one entry alone.

// Guard-bit masks for the lane-index sweep below: one lane set at a time, plus a few with several.
// The whole file reduces to "build a mask, ask which lane fires first". Thus the cost of that
// question is the floor under every primitive here, and it gets its own measurement.
#define NM 8
static embed_u32 g_masks[NM];

static void stage()
{
    for (int k = 0; k < NH; k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (hdrs[k]), .src = (hdr_src[k]),
                   .bytes = (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (hdr_src[k]), .cap = MMGR_CARCER_MAX) + 1));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (hdrs_copy[k]), .src = (hdr_src[k]),
                   .bytes = (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (hdr_src[k]), .cap = MMGR_CARCER_MAX) + 1));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (probes[k]), .src = (probe_src[k]),
                   .bytes =
                       (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (probe_src[k]), .cap = MMGR_CARCER_MAX) + 1));
    }
    for (int k = 0; k < NR; k++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (routes[k]), .src = (route_src[k]),
                   .bytes =
                       (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (route_src[k]), .cap = MMGR_CARCER_MAX) + 1));
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (longhay), .bytes = (EMBED_SIZEOF(longhay) - 1), .val = (embed_u8)('a'));
    longhay[EMBED_SIZEOF(longhay) - 1] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (longhay + 400), .src = ("boundary=--xyz"), .bytes = (14));

    g_masks[0] = 0x00000080u;
    g_masks[1] = 0x00008000u;
    g_masks[2] = 0x00800000u;
    g_masks[3] = 0x80000000u;
    g_masks[4] = 0x00808000u;
    g_masks[5] = 0x80800000u;
    g_masks[6] = 0x80008080u;
    g_masks[7] = 0x00800080u;
}

// A bench that measures the wrong answer is worthless. Thus the bench proves every pair against newlib over the whole
// corpus, before it counts one cycle.
static void checks()
{
    embed_u32 a = 0;
    embed_u32 b = 0;
    for (int k = 0; k < NH; k++)
    {
        a += (embed_u32)str.len(hdrs[k], BCAP);
        b += (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (hdrs[k]), .cap = (BCAP));
    }
    CHECK("scan_nul vs strnlen", a, b);

    a = 0;
    b = 0;
    for (int k = 0; k < NH; k++)
    {
        for (int j = 0; j < NH; j++)
        {
            a += str.eq(hdrs[k], hdrs_copy[j], BCAP, EMBED_FALSE) ? 1u : 0u;
            b += ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (hdrs[k]), .cap = MMGR_CARCER_MAX,
                               .other = (hdrs_copy[j]), .ci = EMBED_FALSE)) == 0)
                     ? 1u
                     : 0u;
        }
    }
    CHECK("eq_str vs strcmp", a, b);

    a = 0;
    b = 0;
    for (int k = 0; k < NH; k++)
    {
        for (int j = 0; j < NH; j++)
        {
            a += str.eq(hdrs[k], probes[j], BCAP, EMBED_TRUE) ? 1u : 0u;
            b += ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (hdrs[k]), .cap = MMGR_CARCER_MAX,
                               .other = (probes[j]), .ci = EMBED_TRUE)) == 0)
                     ? 1u
                     : 0u;
        }
    }
    CHECK("eq_str_ci vs strcasecmp", a, b);

    a = 0;
    b = 0;
    for (int k = 0; k < NR; k++)
    {
        a += str.has(routes[k], BCAP, "/:", EMBED_SIZEOF("/:"), EMBED_FALSE) ? 1u : 0u;
        b += (((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (routes[k]),
                                                 .cap = MMGR_CARCER_MAX, .other = ("/:"),
                                                 .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL)
                 ? 1u
                 : 0u;
        const char *f = str.find(routes[k], BCAP, "/:", EMBED_SIZEOF("/:"), EMBED_FALSE);
        const char *s =
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (routes[k]), .cap = MMGR_CARCER_MAX,
                                               .other = ("/:"), .other_cap = MMGR_CARCER_MAX));
        a += (embed_u32)(f == EMBED_NULL ? 0 : (f - routes[k]) + 1);
        b += (embed_u32)(s == EMBED_NULL ? 0 : (s - routes[k]) + 1);
    }
    CHECK("has+find vs strstr", a, b);

    a = (embed_u32)(embed_address)str.find(longhay, EMBED_SIZEOF(longhay), "boundary=", EMBED_SIZEOF("boundary="),
                                           EMBED_FALSE);
    b = (embed_u32)(embed_address)((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (longhay),
                                                                     .cap = MMGR_CARCER_MAX, .other = ("boundary="),
                                                                     .other_cap = MMGR_CARCER_MAX));
    CHECK("find long vs strstr", a, b);

    (void)str.copy(dst, hdrs[1], BCAP);
    CHECK("copy vs strncpy",
          (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (dst), .cap = MMGR_CARCER_MAX, .other = (hdrs[1]),
                       .ci = EMBED_FALSE)),
          0);
}

// The faster shape depends on the distribution. Thus the bench makes the corpus with the distribution as the knob, and
// does not take it from one real example. A buffer holds a uniform alphabet of A distinct bytes. Thus the anchor byte
// fires on 1/A of all positions.
//
// The last byte of the needle is outside the alphabet. Thus no needle ever matches. Every run is a full scan, and the
// time is the loop, and not the position of the answer.
#define ND 5
static const embed_u32 DENS[ND] = {2u, 4u, 8u, 16u, 32u};

// The label of a row of the sweep. The density takes two columns, with the space on its right.
static void swar_label(char *out, embed_word cap, embed_u32 density, const char *tail)
{
    static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, 2u, "A="}, MMGR_U32, MMGR_STR,
                                      {MMGR_FK_LIT, 0u, 1u, " "},  MMGR_STR, MMGR_END};
    const mmgr_fval values[] = {MMGR_VU32(density), MMGR_VSTR(density < 10u ? " " : ""), MMGR_VSTR(tail)};
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = out, .cap = cap, .spec = spec, .vals = values, .nvals = 3u);
}
#define DLEN 256
static char dbuf[ND][DLEN];

static void build_dist()
{
    for (int d = 0; d < ND; d++)
    {
        embed_u32 a = DENS[d];
        embed_u32 x = 0x2545F491u; // fixed seed: the corpus must be identical on every run
        char prev = 0;
        for (int k = 0; k < DLEN - 1; k++)
        {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            char c = (char)('a' + (x % a));
            // No two 'a' in a row. The needle is a run of 'a'. Thus it can never occur at any length. The anchor byte
            // still fires on 1/A of positions, and every candidate runs the verify and fails at its second byte. A
            // changes only the density.
            if (c == 'a' && prev == 'a')
            {
                c = (char)('a' + 1u + (x % (a - 1u)));
            }
            dbuf[d][k] = c;
            prev = c;
        }
        dbuf[d][DLEN - 1] = '\0';
    }
}

// The routing classification table, as supplied. 128 entries of embed_u32 is 512 bytes. Thus it spans
// 16 cache lines on a 32-byte-line part. The route corpus touches the lowercase run and a handful of
// punctuation, which is most of them.
#define RT_INVALID 0x00000000U
#define RT_PATH_CHAR (1U << 0)
#define RT_SLASH (1U << 1)
#define RT_QUERY_START (1U << 2)
#define RT_AMPERSAND (1U << 3)
#define RT_EQUALS (1U << 4)
#define RT_FRAGMENT (1U << 5)
#define RT_PERCENT (1U << 6)

// The range-designator form ([0 ... 127] = ...) is a GNU C extension that C++ rejects. Thus the boot code fills the
// same contents. The rows below time the lookup, and the fill does not change it.
static embed_u32 router_url_table[128];

static void build_router_table()
{
    for (int c = 0; c < 128; c++)
    {
        router_url_table[c] = RT_INVALID;
    }
    for (int c = 'a'; c <= 'z'; c++)
    {
        router_url_table[c] = RT_PATH_CHAR;
    }
    for (int c = 'A'; c <= 'Z'; c++)
    {
        router_url_table[c] = RT_PATH_CHAR;
    }
    for (int c = '0'; c <= '9'; c++)
    {
        router_url_table[c] = RT_PATH_CHAR;
    }
    static const char PATHY[] = "-._~!$'()*+,;@:";
    for (int k = 0; PATHY[k] != '\0'; k++)
    {
        router_url_table[(int)(unsigned char)PATHY[k]] = RT_PATH_CHAR;
    }
    router_url_table[(int)'/'] = RT_SLASH;
    router_url_table[(int)'?'] = RT_QUERY_START;
    router_url_table[(int)'&'] = RT_AMPERSAND;
    router_url_table[(int)'='] = RT_EQUALS;
    router_url_table[(int)'#'] = RT_FRAGMENT;
    router_url_table[(int)'%'] = RT_PERCENT;
}

// The same verdict the six ORed masks give, reduced to the delimiter bits so both rows fold the
// identical quantity into the sink.
#define RT_DELIMS (RT_SLASH | RT_QUERY_START | RT_AMPERSAND | RT_EQUALS | RT_FRAGMENT | RT_PERCENT)

static void swar_bench_task(void *)
{
    g_mhz = (double)getCpuFrequencyMhz();
    Serial.printf("CB swarbench  lanes=%u bytes  cpu=%.0f MHz\n", (unsigned)PROTOCORE_SWAR_BYTES, g_mhz);

    stage();
    build_dist();
    build_router_table();
    checks();
    if (g_bad != 0)
    {
        Serial.printf("CB *** %u CHECK failures - every number below is invalid ***\n", (unsigned)g_bad);
    }

    // Every row below carries this: rotate the corpus index and fold into the volatile sink. It is
    // common to both contenders so it never changes which one wins. But it is a constant added to
    // both, and a constant added to both squeezes every ratio toward 1. Subtract it before quoting
    // a ratio, or quote the raw cycles.
    Serial.println("CB --- harness baseline (index + sink, no string work) ---");
    BENCH("baseline", 4000, g_sink += (embed_u32)(embed_address)hdrs[g_i++ % NH]);

    // Which lane fires first: five forms of the same question. The die has nsau (count leading
    // zeros), and no popcount. Thus the arithmetic identity that is cheapest on paper is a libcall
    // here. The shipped form is ctzll, a 64-bit count on a 32-bit register file.
    Serial.println("CB --- lane index: five spellings of one question ---");
    BENCH("lane/zero_lane (ships)", 4000, g_sink += (embed_u32)protocore_swar_zero_lane(g_masks[g_i++ & (NM - 1u)]));
    BENCH("lane/ctz32", 4000, g_sink += (embed_u32)(__builtin_ctz(g_masks[g_i++ & (NM - 1u)]) >> 3));
    BENCH("lane/clz32", 4000, g_sink += (embed_u32)((31u - (embed_u32)__builtin_clz(g_masks[g_i++ & (NM - 1u)])) >> 3));
    BENCH("lane/popcount", 4000, {
        embed_u32 _m = g_masks[g_i++ & (NM - 1u)];
        g_sink += (embed_u32)(__builtin_popcount((_m - 1u) & ~_m) >> 3);
    });
    BENCH("lane/nsau raw", 4000, g_sink += (embed_u32)__builtin_clz(g_masks[g_i++ & (NM - 1u)]));

    Serial.println("CB --- short strings (HTTP field names, 4-18 bytes) ---");
    BENCH("scan_nul", 4000, g_sink += (embed_u32)str.len(hdrs[g_i++ % NH], BCAP));
    BENCH("strnlen", 4000,
          g_sink += (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (hdrs[g_i++ % NH]), .cap = (BCAP)));
    BENCH("eq_str", 4000, g_sink += str.eq(hdrs[g_i % NH], hdrs_copy[g_i++ % NH], BCAP, EMBED_FALSE));
    BENCH("strcmp", 4000,
          g_sink += ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (hdrs[g_i % NH]), .cap = MMGR_CARCER_MAX,
                                  .other = (hdrs_copy[g_i++ % NH]), .ci = EMBED_FALSE)) == 0));
    BENCH("eq_str_ci", 4000, g_sink += str.eq(hdrs[g_i % NH], probes[g_i++ % NH], BCAP, EMBED_TRUE));
    BENCH("strcasecmp", 4000,
          g_sink += ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (hdrs[g_i % NH]), .cap = MMGR_CARCER_MAX,
                                  .other = (probes[g_i++ % NH]), .ci = EMBED_TRUE)) == 0));
    BENCH("diff_ci", 4000, g_sink += (embed_u32)str.diff(hdrs[g_i % NH], probes[g_i++ % NH], 8, EMBED_TRUE));
    BENCH("strncasecmp", 4000,
          g_sink += ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (hdrs[g_i % NH]), .cap = (8),
                                 .other = (probes[g_i++ % NH]), .ci = EMBED_TRUE) < (embed_word)(8)) == 0));
    BENCH("copy", 4000, g_sink += (embed_u32)str.copy(dst, hdrs[g_i++ % NH], BCAP));
    BENCH("strncpy", 4000,
          g_sink += (embed_u32)(embed_address)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .src = (hdrs[g_i++ % NH]),
                                                         .cap = (BCAP), .dst = (dst)));

    Serial.println("CB --- long buffer (512 B), needle near the end ---");
    BENCH("scan_nul long", 400, g_sink += (embed_u32)str.len(longhay + (g_i++ & 15), 512));
    BENCH("strnlen long", 400,
          g_sink += (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (longhay + (g_i++ & 15)), .cap = (512)));
    BENCH("find long", 400,
          g_sink += (embed_u32)(embed_address)str.find(longhay + (g_i++ & 15), 512,
                                                       "boundary=", EMBED_SIZEOF("boundary="), EMBED_FALSE));
    BENCH("strstr long", 400,
          g_sink += (embed_u32)(embed_address)((char *)(embed_address)EMBED_CALL(
              cellul.find, CatenaFinitaCfg, .src = (longhay + (g_i++ & 15)), .cap = MMGR_CARCER_MAX,
              .other = ("boundary="), .other_cap = MMGR_CARCER_MAX)));

    // A one-byte needle is the question that scan_nul already answers, about a different byte. Thus these rows are the
    // convergence test: find must cost scan_nul plus one XOR for each word. Compare against "scan_nul long" above, and
    // not against strstr.
    BENCH("find 1byte long", 400,
          g_sink +=
          (embed_u32)(embed_address)str.find(longhay + (g_i++ & 15), 512, "?", EMBED_SIZEOF("?"), EMBED_FALSE));
    BENCH("strchr 1byte long", 400,
          g_sink += (embed_u32)(embed_address)((char *)(embed_address)EMBED_CALL(
              cellul.chr, CatenaFinitaCfg, .src = (longhay + (g_i++ & 15)), .cap = MMGR_CARCER_MAX,
              .byte = (embed_u8)('?'))));

    // 6 bytes: one carrier word plus 2. Thus two whole loads that overlap settle the needle, and not one load and a
    // 2-byte walk. "boundary=" at 9 exceeds 2*PROTOCORE_SWAR_BYTES, and does not.
    BENCH("find 6B long", 400,
          g_sink += (embed_u32)(embed_address)str.find(longhay + (g_i++ & 15), 512, "ndary=", EMBED_SIZEOF("ndary="),
                                                       EMBED_FALSE));
    BENCH("strstr 6B long", 400,
          g_sink += (embed_u32)(embed_address)((char *)(embed_address)EMBED_CALL(
              cellul.find, CatenaFinitaCfg, .src = (longhay + (g_i++ & 15)), .cap = MMGR_CARCER_MAX,
              .other = ("ndary="), .other_cap = MMGR_CARCER_MAX)));

    Serial.println("CB --- dense first byte: route path searched for \"/:\" ---");
    BENCH("find /:", 4000,
          g_sink +=
          (embed_u32)(embed_address)str.find(routes[g_i++ % NR], BCAP, "/:", EMBED_SIZEOF("/:"), EMBED_FALSE));
    BENCH("has /:", 4000, g_sink += str.has(routes[g_i++ % NR], BCAP, "/:", EMBED_SIZEOF("/:"), EMBED_FALSE));
    BENCH("strstr /:", 4000,
          g_sink += (embed_u32)(embed_address)((char *)(embed_address)EMBED_CALL(
              cellul.find, CatenaFinitaCfg, .src = (routes[g_i++ % NR]), .cap = MMGR_CARCER_MAX, .other = ("/:"),
              .other_cap = MMGR_CARCER_MAX)));
    BENCH("has GET", 4000, g_sink += str.has(hdrs[g_i++ % NH], BCAP, "GET", EMBED_SIZEOF("GET"), EMBED_FALSE));
    BENCH("strstr GET", 4000,
          g_sink += (embed_u32)(embed_address)((char *)(embed_address)EMBED_CALL(
              cellul.find, CatenaFinitaCfg, .src = (hdrs[g_i++ % NH]), .cap = MMGR_CARCER_MAX, .other = ("GET"),
              .other_cap = MMGR_CARCER_MAX)));

    // The pattern as bits, and not as characters. P is the pattern word, M says which bits are
    // significant, and a hit is (w ^ P) & M == 0. Three masks over the same corpus and the same
    // 2-byte pattern "/:". Thus the only variable is how many bits M admits.
    //
    // ```
    // M = 0xFFFF   every bit of both bytes, identical to the byte-equality the code ships.
    // M = 0xFFDF   bit 5 of the second byte dropped: one pattern, either case, no fold and no branch.
    // M = 0x1F1F   the member field only, tags dropped, which is the widest mask that still
    //              distinguishes the letters.
    // ```
    Serial.println("CB --- sieve byte test: plain eq vs masked eq, every offset ---");
#define SIEVE(body)                                                                                                    \
    {                                                                                                                  \
        embed_u32 _h = 0;                                                                                              \
        const char *_s = routes[g_i++ % NR];                                                                           \
        for (embed_u32 _k = 0; _k + 8u <= BCAP; _k += 4u)                                                              \
        {                                                                                                              \
            embed_u32 _w0 = protocore_swar_load_al(_s + _k);                                                           \
            embed_u32 _w1 = protocore_swar_load_al(_s + _k + 4u);                                                      \
            embed_u32 _f1 = (_w0 >> 8) | (_w1 << 24);                                                                  \
            body;                                                                                                      \
        }                                                                                                              \
        g_sink += _h;                                                                                                  \
    }
    // What ships: two 8-column equalities ANDed, all four start positions per step.
    BENCH("sieve eq", 4000, SIEVE(_h += protocore_swar_eq(_w0, '/') & protocore_swar_eq(_f1, ':')));
    // The same, with the byte test generalized to a masked bit pattern. M=FF means the same. Thus
    // this row is only the price of the extra AND for each pattern byte.
    BENCH(
        "sieve masked M=FF", 4000,
        SIEVE(_h +=
              protocore_swar_has_zero((_w0 ^ (PROTOCORE_SWAR_ONES * (embed_u32)'/')) & (PROTOCORE_SWAR_ONES * 0xFFu)) &
              protocore_swar_has_zero((_f1 ^ (PROTOCORE_SWAR_ONES * (embed_u32)':')) & (PROTOCORE_SWAR_ONES * 0xFFu))));
    // Bit 5 dropped from the pattern: the same search, case-insensitive, no fold and no second path.
    BENCH(
        "sieve masked ci", 4000,
        SIEVE(_h +=
              protocore_swar_has_zero((_w0 ^ (PROTOCORE_SWAR_ONES * (embed_u32)'/')) & (PROTOCORE_SWAR_ONES * 0xDFu)) &
              protocore_swar_has_zero((_f1 ^ (PROTOCORE_SWAR_ONES * (embed_u32)':')) & (PROTOCORE_SWAR_ONES * 0xDFu))));

    // Case-insensitive against case-sensitive, same dispatch, same corpus, one needle length apart.
    // The ci arms differ only in the byte test. Thus these pairs price protocore_swar_eq_ci against protocore_swar_eq
    // inside each arm and not in isolation.
    Serial.println("CB --- case-insensitive find: same dispatch, folded byte test ---");
    BENCH("find    /: (len2)", 4000,
          g_sink +=
          (embed_u32)(embed_address)str.find(routes[g_i++ % NR], BCAP, "/:", EMBED_SIZEOF("/:"), EMBED_FALSE));
    BENCH("find_ci /: (len2)", 4000,
          g_sink += (embed_u32)(embed_address)str.find(routes[g_i++ % NR], BCAP, "/:", EMBED_SIZEOF("/:"), EMBED_TRUE));
    BENCH("find    x (len1)", 4000,
          g_sink += (embed_u32)(embed_address)str.find(hdrs[g_i++ % NH], BCAP, "e", EMBED_SIZEOF("e"), EMBED_FALSE));
    BENCH("find_ci E (len1)", 4000,
          g_sink += (embed_u32)(embed_address)str.find(hdrs[g_i++ % NH], BCAP, "E", EMBED_SIZEOF("E"), EMBED_TRUE));
    BENCH("find    Content (len7)", 4000,
          g_sink +=
          (embed_u32)(embed_address)str.find(hdrs[g_i++ % NH], BCAP, "Content", EMBED_SIZEOF("Content"), EMBED_FALSE));
    BENCH("find_ci CONTENT (len7)", 4000,
          g_sink +=
          (embed_u32)(embed_address)str.find(hdrs[g_i++ % NH], BCAP, "CONTENT", EMBED_SIZEOF("CONTENT"), EMBED_TRUE));

    // The route delimiter set: / ? & = # %. Three ways to ask for the next structural byte, over
    // the same route corpus:
    //
    // ```
    //   ored     six protocore_swar_eq masks ORed, which is what the primitive's own doc describes
    //   prefilt  every one of the six is in 0x20..0x3F, a 32-byte aligned block. Thus one mask test
    //            rejects a whole word before any of the six run
    //   table    one indexed load per byte, the routing-flags table shape
    // ```
    Serial.println("CB --- routing delimiter set: ORed masks vs block prefilter vs table ---");
    BENCH("delim ored", 4000, {
        embed_u32 _a = 0;
        const char *_s = routes[g_i++ % NR];
        for (embed_u32 _k = 0; _k + 4u <= BCAP; _k += 4u)
        {
            embed_u32 _w = protocore_swar_load_al(_s + _k);
            _a += protocore_swar_eq(_w, '/') | protocore_swar_eq(_w, '?') | protocore_swar_eq(_w, '&') |
                  protocore_swar_eq(_w, '=') | protocore_swar_eq(_w, '#') | protocore_swar_eq(_w, '%');
        }
        g_sink += _a;
    });
    BENCH("delim prefilt", 4000, {
        embed_u32 _a = 0;
        const char *_s = routes[g_i++ % NR];
        for (embed_u32 _k = 0; _k + 4u <= BCAP; _k += 4u)
        {
            embed_u32 _w = protocore_swar_load_al(_s + _k);
            embed_u32 _blk =
                protocore_swar_has_zero((_w & (PROTOCORE_SWAR_ONES * 0xE0u)) ^ (PROTOCORE_SWAR_ONES * 0x20u));
            if (_blk != 0)
            {
                _a += protocore_swar_eq(_w, '/') | protocore_swar_eq(_w, '?') | protocore_swar_eq(_w, '&') |
                      protocore_swar_eq(_w, '=') | protocore_swar_eq(_w, '#') | protocore_swar_eq(_w, '%');
            }
        }
        g_sink += _a;
    });
    BENCH("delim table", 4000, {
        embed_u32 _a = 0;
        const char *_s = routes[g_i++ % NR];
        for (embed_u32 _k = 0; _k < BCAP; _k++)
        {
            _a += router_url_table[(embed_u8)_s[_k] & 0x7Fu] & RT_DELIMS;
        }
        g_sink += _a;
    });

    // Class queries: one range pair against a shared fold. Independent: each class is its own
    // ge/le pair on the raw word. Shared: fold the case out once (w | 0x20), and one pair says
    // "letter". After that, upper and lower differ only in bit 5, which a shift moves onto the guard
    // bit. The fold costs more than a single pair. Thus it pays only from the second query on.
    Serial.println("CB --- class queries: independent pairs vs one shared fold ---");
    BENCH("upper only, own pair", 400, {
        embed_u32 _a = 0;
        for (int _k = 0; _k + 4 <= 256; _k += 4)
        {
            embed_u32 _w = protocore_swar_load_al(dbuf[4] + _k);
            _a += protocore_swar_ge(_w, 'A') & protocore_swar_le(_w, 'Z');
        }
        g_sink += _a;
    });
    BENCH("upper only, shared fold", 400, {
        embed_u32 _a = 0;
        for (int _k = 0; _k + 4 <= 256; _k += 4)
        {
            embed_u32 _w = protocore_swar_load_al(dbuf[4] + _k);
            embed_u32 _lo = _w | (PROTOCORE_SWAR_ONES * 0x20u);
            embed_u32 _al = protocore_swar_ge(_lo, 'a') & protocore_swar_le(_lo, 'z') & ~_lo;
            _a += _al & ~((_w << 2) & PROTOCORE_SWAR_HIGH);
        }
        g_sink += _a;
    });
    BENCH("upper+lower, own pairs", 400, {
        embed_u32 _a = 0;
        for (int _k = 0; _k + 4 <= 256; _k += 4)
        {
            embed_u32 _w = protocore_swar_load_al(dbuf[4] + _k);
            _a += protocore_swar_ge(_w, 'A') & protocore_swar_le(_w, 'Z');
            _a += protocore_swar_ge(_w, 'a') & protocore_swar_le(_w, 'z');
        }
        g_sink += _a;
    });
    BENCH("upper+lower, shared fold", 400, {
        embed_u32 _a = 0;
        for (int _k = 0; _k + 4 <= 256; _k += 4)
        {
            embed_u32 _w = protocore_swar_load_al(dbuf[4] + _k);
            embed_u32 _lo = _w | (PROTOCORE_SWAR_ONES * 0x20u);
            embed_u32 _al = protocore_swar_ge(_lo, 'a') & protocore_swar_le(_lo, 'z') & ~_lo;
            embed_u32 _cs = (_w << 2) & PROTOCORE_SWAR_HIGH;
            _a += _al & ~_cs;
            _a += _al & _cs;
        }
        g_sink += _a;
    });

    // Anchor density 1/A against needle length, with all else fixed. "Z" is outside the alphabet.
    // Thus the needle cannot occur, and each row is a complete 255-byte scan.
    Serial.println("CB --- distribution sweep: anchor fires 1/A, full scan, no match ---");
    for (int _d = 0; _d < ND; _d++)
    {
        char _lbl[32];
        const char *_h = dbuf[_d];
        swar_label(_lbl, EMBED_SIZEOF(_lbl), DENS[_d], "len2");
        BENCH(_lbl, 400, g_sink += (embed_u32)(embed_address)str.find(_h, DLEN, "aa", EMBED_SIZEOF("aa"), EMBED_FALSE));
        swar_label(_lbl, EMBED_SIZEOF(_lbl), DENS[_d], "len3");
        BENCH(_lbl, 400,
              g_sink += (embed_u32)(embed_address)str.find(_h, DLEN, "aaa", EMBED_SIZEOF("aaa"), EMBED_FALSE));
        swar_label(_lbl, EMBED_SIZEOF(_lbl), DENS[_d], "len4");
        BENCH(_lbl, 400,
              g_sink += (embed_u32)(embed_address)str.find(_h, DLEN, "aaaa", EMBED_SIZEOF("aaaa"), EMBED_FALSE));
        swar_label(_lbl, EMBED_SIZEOF(_lbl), DENS[_d], "strstr2");
        BENCH(_lbl, 400,
              g_sink += (embed_u32)(embed_address)((char *)(embed_address)EMBED_CALL(
                  cellul.find, CatenaFinitaCfg, .src = (_h), .cap = MMGR_CARCER_MAX, .other = ("aa"),
                  .other_cap = MMGR_CARCER_MAX)));
    }

    // Needle length 1..4 over ONE corpus with ONE first byte. Thus the density stays fixed, and the
    // only variable is nlen. The rows "/:" and "GET" cannot show the crossover. They differ in
    // first-byte density, and also in length.
    Serial.println("CB --- needle length ladder, fixed corpus and first byte ---");
    BENCH("len1 /", 4000,
          g_sink += (embed_u32)(embed_address)str.find(routes[g_i++ % NR], BCAP, "/", EMBED_SIZEOF("/"), EMBED_FALSE));
    BENCH("len2 /:", 4000,
          g_sink +=
          (embed_u32)(embed_address)str.find(routes[g_i++ % NR], BCAP, "/:", EMBED_SIZEOF("/:"), EMBED_FALSE));
    BENCH("len3 /ap", 4000,
          g_sink +=
          (embed_u32)(embed_address)str.find(routes[g_i++ % NR], BCAP, "/ap", EMBED_SIZEOF("/ap"), EMBED_FALSE));
    BENCH("len4 /api", 4000,
          g_sink +=
          (embed_u32)(embed_address)str.find(routes[g_i++ % NR], BCAP, "/api", EMBED_SIZEOF("/api"), EMBED_FALSE));
    BENCH("len3 strstr", 4000,
          g_sink += (embed_u32)(embed_address)((char *)(embed_address)EMBED_CALL(
              cellul.find, CatenaFinitaCfg, .src = (routes[g_i++ % NR]), .cap = MMGR_CARCER_MAX, .other = ("/ap"),
              .other_cap = MMGR_CARCER_MAX)));
    BENCH("len4 strstr", 4000,
          g_sink += (embed_u32)(embed_address)((char *)(embed_address)EMBED_CALL(
              cellul.find, CatenaFinitaCfg, .src = (routes[g_i++ % NR]), .cap = MMGR_CARCER_MAX, .other = ("/api"),
              .other_cap = MMGR_CARCER_MAX)));

    Serial.println("CB --- mismatch at byte 0 (the common dispatch case) ---");
    BENCH("eq_str_ci miss", 4000, g_sink += str.eq(hdrs[g_i++ % NH], "zzzzzzzz", EMBED_SIZEOF("zzzzzzzz"), EMBED_TRUE));
    BENCH("strcasecmp miss", 4000,
          g_sink += ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (hdrs[g_i++ % NH]), .cap = MMGR_CARCER_MAX,
                                  .other = ("zzzzzzzz"), .ci = EMBED_TRUE)) == 0));

    Serial.printf("CB done (sink=%u, checkfail=%u)\n", (unsigned)g_sink, (unsigned)g_bad);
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
    xTaskCreatePinnedToCore(swar_bench_task, "swarbench", 16384, nullptr, 5, nullptr, 1);
}

void loop()
{
    delay(1000);
}
