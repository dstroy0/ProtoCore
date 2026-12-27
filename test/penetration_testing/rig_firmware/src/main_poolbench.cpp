// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the memory manager (server/mmgr): the two pools, their
// ownership test, and what the secure pool's wipe-on-release actually costs. Prints "PB <op> ..."
// lines over USB-CDC, the same shape as the crypto bench.
//
// Three claims were made while building the pools, all of the kind that sound obviously true and are
// worth nothing until a cycle counter says so:
//
//   1. borrowing from a pool is cheap - it is a bump allocation behind an accessor
//   2. ownership testing is "virtually free": the slot count and slot size are compile-time. Thus it is
//      one unsigned subtract and compare with no bookkeeping and no loop
//   3. wipe-on-release is the ONLY real cost difference between the two pools, and it is linear in
//      the bytes reclaimed
//
// Claim 3 is the one that matters for the design: the two pools are the same mechanism. Thus releasing
// the same byte count from each isolates the wipe exactly.
//
// This lives in the rig firmware and not examples/ because the pools are private - their state
// has internal linkage and the accessor headers are not reachable from a user sketch. A shipped
// example calling them would hand every user the capability the design exists to withhold.

#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"

#include "mmgr/plaintext/plaintext.h"
#include "mmgr/secure/secure.h"

#include "device_bench.h" // DBENCH_CYCLES

static inline embed_u32 cyc_now()
{
    return ESP.getCycleCount();
}

// CCOUNT ticks at the CPU clock, which differs per die (S3 240 MHz, P4 360 MHz). Thus the conversion
// must read the live frequency. The raw cycle counts are frequency-independent.
static double g_mhz = 240.0;

// Per-call op. Warm once, then N iters, average cycles. These calls are tens of cycles. Thus N is large
// and the loop overhead is measured separately by BENCH_BASELINE below and reported alongside.
#define BENCH_OP(label, N, expr)                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        double _cy = 0.0;                                                                                              \
        DBENCH_CYCLES(N, expr, _cy);                                                                                   \
        Serial.printf("PB %-34s cyc=%-9.1f ns=%.1f\n", label, _cy, _cy * 1000.0 / g_mhz);                              \
        vTaskDelay(1);                                                                                                 \
    } while (0)

// Keeps a result observable so the optimizer cannot delete the call being timed.
static volatile bool g_sink = false;
static volatile int g_isink = 0;

#define BENCH_ITERS 2000

static void bench_borrow()
{
    Serial.println("PB -- borrow (per allocation, scope released each iteration) --");

    BENCH_OP("scratch_span 256B", BENCH_ITERS, {
        PlaintextScope s;
        g_sink = protocore_span_ok(protocore_plaintext_span(256, 16));
    });
    BENCH_OP("secure_span 256B", BENCH_ITERS, {
        SecureScope s;
        g_sink = protocore_span_ok(protocore_secure_span(256, 16));
    });
    // The SSH reply buffer - the borrow the rule-19 sweep was aimed at.
    BENCH_OP("scratch_span 2048B (SSH reply)", BENCH_ITERS, {
        PlaintextScope s;
        g_sink = protocore_span_ok(protocore_plaintext_span(2048, 16));
    });
}

// Where does a pool operation's time actually go? mark+alloc+release is three trivial offset
// updates. Thus ~413 cycles has to be something else. The debug owner tripwire calls
// xTaskGetCurrentTaskHandle() on EVERY entry point, and this build has no NDEBUG - so time that call
// on its own and see how much of the 413 it explains.
static void bench_probe()
{
    Serial.println("PB -- where the time goes --");
    BENCH_OP("xTaskGetCurrentTaskHandle", BENCH_ITERS, g_sink = (xTaskGetCurrentTaskHandle() != nullptr));
    BENCH_OP("protocore_plaintext_mark alone", BENCH_ITERS, g_isink = (int)protocore_plaintext_mark());
    BENCH_OP("protocore_secure_mark alone", BENCH_ITERS, g_isink = (int)protocore_secure_mark());
}

static void bench_owns()
{
    Serial.println("PB -- ownership test (the access control) --");

    PlaintextScope pscope;
    protocore_span plain = protocore_plaintext_span(64, 16);
    SecureScope sscope;
    protocore_span sec = protocore_secure_span(64, 16);
    static embed_u8 foreign[16];

    if (!protocore_span_ok(plain) || !protocore_span_ok(sec))
    {
        Serial.println("PB ownership: SKIPPED (a pool borrow failed)");
        return;
    }

    BENCH_OP("protocore_plaintext_owns hit", BENCH_ITERS, g_sink = protocore_plaintext_owns(plain.buf));
    // The security-relevant direction: a secure pointer offered where plaintext is expected.
    BENCH_OP("protocore_plaintext_owns secure ptr (reject)", BENCH_ITERS, g_sink = protocore_plaintext_owns(sec.buf));
    BENCH_OP("protocore_secure_owns hit", BENCH_ITERS, g_sink = protocore_secure_owns(sec.buf));
    BENCH_OP("protocore_secure_owns foreign ptr (reject)", BENCH_ITERS, g_sink = protocore_secure_owns(foreign));
    BENCH_OP("protocore_secure_slot_of", BENCH_ITERS, g_isink = protocore_secure_slot_of(sec.buf));
}

// Same mechanism on both sides. Thus the difference at equal byte counts IS the wipe.
static void bench_release(embed_word n)
{
    char label[48];

    ([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u,
                                           (embed_u16)(EMBED_SIZEOF("protocore_plaintext_release ") - 1u),
                                           "protocore_plaintext_release "},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("B") - 1u), "B"},
                                          MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)n))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(label),
                               .cap = (embed_word)(EMBED_SIZEOF(label)), .spec = spec, .vals = values, .nvals = 1u);
    }());
    embed_u32 c0 = cyc_now();
    for (embed_u32 i = 0; i < BENCH_ITERS; i++)
    {
        embed_word mark = protocore_plaintext_mark();
        g_sink = protocore_span_ok(protocore_plaintext_span(n, 16));
        protocore_plaintext_release(mark);
    }
    double plain = (double)(cyc_now() - c0) / (double)BENCH_ITERS;
    Serial.printf("PB %-34s cyc=%-9.1f ns=%.1f\n", label, plain, plain * 1000.0 / g_mhz);
    vTaskDelay(1);

    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("secure_release ") - 1u), "secure_release "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("B (wipes)") - 1u), "B (wipes)"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)n))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(label),
                               .cap = (embed_word)(EMBED_SIZEOF(label)), .spec = spec, .vals = values, .nvals = 1u);
    }());
    c0 = cyc_now();
    for (embed_u32 i = 0; i < BENCH_ITERS; i++)
    {
        embed_word mark = protocore_secure_mark();
        g_sink = protocore_span_ok(protocore_secure_span(n, 16));
        protocore_secure_release(mark);
    }
    double secure = (double)(cyc_now() - c0) / (double)BENCH_ITERS;
    Serial.printf("PB %-34s cyc=%-9.1f ns=%.1f\n", label, secure, secure * 1000.0 / g_mhz);
    vTaskDelay(1);

    double delta = (secure > plain) ? (secure - plain) : 0.0;
    Serial.printf("PB %-34s cyc=%-9.1f cyc/B=%.3f\n", "  -> the wipe alone", delta, n ? delta / (double)n : 0.0);
    vTaskDelay(1);
}

// Per-sample timing, reported as min/median/max. A mean would hide the property actually under test:
// the pool claims a bounded, repeatable cost. Spread is the evidence.
#define SPREAD_N 256
static embed_u32 g_spread[SPREAD_N];
static embed_u32 g_spread_scratch[SPREAD_N]; // the room that the merges of memor.sort write

static int cmp_u32(const void *a, const void *b)
{
    embed_u32 x = *(const embed_u32 *)a;
    embed_u32 y = *(const embed_u32 *)b;
    return (x > y) - (x < y);
}

#define BENCH_SPREAD(label, expr)                                                                                      \
    do                                                                                                                 \
    {                                                                                                                  \
        expr; /* warm */                                                                                               \
        for (int _i = 0; _i < SPREAD_N; _i++)                                                                          \
        {                                                                                                              \
            embed_u32 _a = cyc_now();                                                                                  \
            expr;                                                                                                      \
            g_spread[_i] = cyc_now() - _a;                                                                             \
        }                                                                                                              \
        (void)EMBED_CALL(memor.sort, MemoriaCfg, .dst = g_spread, .bytes = EMBED_SIZEOF(g_spread[0]),                  \
                         .scratch = g_spread_scratch, .count = SPREAD_N, .order = cmp_u32);                            \
        Serial.printf("PB %-30s min=%-7u med=%-7u max=%-7u spread=%ux\n", label, g_spread[0], g_spread[SPREAD_N / 2],  \
                      g_spread[SPREAD_N - 1], g_spread[0] ? (unsigned)(g_spread[SPREAD_N - 1] / g_spread[0]) : 0u);    \
        vTaskDelay(1);                                                                                                 \
    } while (0)

// Op-for-op against a stack local. Same payload size, same work, one borrow+release each.
static void bench_vs_traditional()
{
    Serial.println("PB -- our access method vs a stack local (256 B, per-sample spread) --");

    // The baseline rule 19 took away: a stack local costs a stack-pointer adjustment and nothing else.
    // This is the honest cost of moving off the stack, and it should be stated plainly.
    BENCH_SPREAD("stack local (what r19 removed)", {
        volatile embed_u8 local[256];
        local[0] = 1;
        local[255] = 2;
        g_sink = (local[0] != local[255]);
    });

    BENCH_SPREAD("pool borrow+release", {
        PlaintextScope s;
        protocore_span sp = protocore_plaintext_span(256, 16);
        g_sink = protocore_span_ok(sp);
    });

    // Two boundary crossings instead of three: mark+alloc in the ctor, release in the dtor. Same
    // work, one fewer call, and the slot resolved once.
    BENCH_SPREAD("pool borrow+release (2-call)", {
        PlaintextBorrow b(256, 16);
        g_sink = protocore_span_ok(b.span());
    });

    // The secure pool also wipes each borrow on its release.
    BENCH_SPREAD("secure borrow+release (wipes)", {
        SecureScope s;
        protocore_span sp = protocore_secure_span(256, 16);
        g_sink = protocore_span_ok(sp);
    });

    // Two sizes in turn. Thus the pool cannot give back the same block each time.
    Serial.println("PB -- pool under interleaved sizes --");
    BENCH_SPREAD("pool borrow 256/2048 alternating", {
        static bool _big2 = false;
        PlaintextScope s;
        protocore_span sp = protocore_plaintext_span(_big2 ? 2048 : 256, 16);
        g_sink = protocore_span_ok(sp);
        _big2 = !_big2;
    });
}

static void bench_task(void *)
{
    g_mhz = (double)getCpuFrequencyMhz();
    Serial.println("PB ==== memory-manager microbench start (CCOUNT) ====");
    Serial.printf("PB cpu_mhz=%u slots=%u plaintext_slot=%uB secure_slot=%uB\n", (unsigned)getCpuFrequencyMhz(),
                  (unsigned)PROTOCORE_REG_POOL_SLOTS, (unsigned)protocore_plaintext_capacity(),
                  (unsigned)protocore_secure_capacity());

    bench_borrow();
    bench_owns();
    bench_probe();
    bench_vs_traditional();

    Serial.println("PB -- reclaim: the only real difference between the pools --");
    bench_release(64);
    bench_release(256);
    bench_release(2048);

    // The backward direction of the size constants: what the pools actually needed.
    Serial.printf("PB high_water plaintext=%u/%uB secure=%u/%uB\n", (unsigned)protocore_plaintext_high_water(),
                  (unsigned)protocore_plaintext_capacity(), (unsigned)protocore_secure_high_water(),
                  (unsigned)protocore_secure_capacity());
    Serial.println("PB ==== done ====");
    vTaskDelete(nullptr);
}

void setup()
{
    Serial.begin(115200);
    delay(2000);
    // Run off a task with a known stack: the bench borrows from the pools, and the Arduino loop task's
    // stack is not the one the worker pool sizing assumes.
    xTaskCreatePinnedToCore(bench_task, "poolbench", 8192, nullptr, 5, nullptr, 0);
}

void loop()
{
    delay(1000);
}
