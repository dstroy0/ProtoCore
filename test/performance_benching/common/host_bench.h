// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Shared host microbench macros for performance_benching/<layer>/<feature>/host.c. Times an
// expression over N iterations against the monotonic clock of the OS and writes one table row per benched
// operation. The host number is a relative baseline on a desktop/RPi core. The device cost comes
// from the matching main/main.c CCOUNT bench (device_bench.h).

#ifndef PROTOCORE_PERF_HOST_BENCH_H
#define PROTOCORE_PERF_HOST_BENCH_H

#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

/// Monotonic nanoseconds.
static inline double hbench_now_ns(void)
{
    return protocore_platform_monotonic_ns();
}

/// Run `expr` N times, leave the mean nanoseconds per iteration in `out_ns` (a double lvalue).
#define HBENCH_NS(iters, expr, out_ns)                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        double _t0 = hbench_now_ns();                                                                                  \
        for (embed_u64 _i = 0; _i < (embed_u64)(iters); _i++)                                                          \
        {                                                                                                              \
            expr;                                                                                                      \
        }                                                                                                              \
        (out_ns) = (hbench_now_ns() - _t0) / (double)(iters);                                                          \
    } while (0)

/// Column headers for the result table.
static inline void hbench_header(void)
{
    static const char head[] = "| Feature      | Operation                |     ns/op |    MB/s |\n"
                               "|--------------|--------------------------|-----------|---------|\n";
    protocore_console_write(PROTOCORE_CONSOLE_OUT, head, EMBED_SIZEOF(head) - 1u);
}

// One text cell of @p width octets, with its spaces on the right.
static inline embed_word hbench_text(char *out, embed_word cap, embed_word at, const char *text, embed_word width)
{
    const embed_word start = at;
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = text);
    return protocore_console_pad(out, cap, start, at, width);
}

// One number cell of @p width octets, with one decimal and its spaces on the left.
static inline embed_word hbench_number(char *out, embed_word cap, embed_word at, double value, embed_word width)
{
    char digits[48];
    const embed_word n = EMBED_CALL(verba_fractio.fixed, VerbaFractioCfg, .out = digits, .cap = EMBED_SIZEOF(digits),
                                    .real = value, .decimals = 1u);
    at = protocore_console_pad(out, cap, at, at, (n < width) ? width - n : 0u);
    return EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = digits,
                      .text_len = n);
}

/// One result row; MB/s is 0 when the op has no byte count.
static inline void hbench_row(const char *feature, const char *op, double ns_per_op, double bytes_per_op)
{
    double mbps = bytes_per_op > 0 ? (bytes_per_op / (ns_per_op * 1e-9)) / 1e6 : 0.0;
    char line[PROTOCORE_CONSOLE_LINE_MAX];
    embed_word at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .text = "| ");
    at = hbench_text(line, EMBED_SIZEOF(line), at, feature, 12u);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at, .text = " | ");
    at = hbench_text(line, EMBED_SIZEOF(line), at, op, 24u);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at, .text = " | ");
    at = hbench_number(line, EMBED_SIZEOF(line), at, ns_per_op, 10u);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at, .text = " | ");
    at = hbench_number(line, EMBED_SIZEOF(line), at, mbps, 9u);
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at, .text = " |\n");
    protocore_console_write(PROTOCORE_CONSOLE_OUT, line, at);
}

#endif // PROTOCORE_PERF_HOST_BENCH_H
