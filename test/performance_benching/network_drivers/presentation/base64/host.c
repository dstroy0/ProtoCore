// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the base64 codec (network_drivers/presentation/codec/base64): encode +
// decode of a 1 KiB payload. A deterministic ns/op + MB/s baseline that complements the on-device
// ESP32-S3 numbers. The host figure is a relative baseline (a fast desktop/RPi core), not the device
// cost. Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/performance_benching/common
//   test/performance_benching/network_drivers/presentation/base64/host.c
//   src/network_drivers/presentation/codec/base64/base64.c -o /tmp/hb && /tmp/hb
// ```

#include "network_drivers/presentation/codec/base64/base64.h"

#include "host_bench.h"

static embed_u8 base64_work[16]; // the borrow an entry takes; Base64 never reads it

int main(void)
{
    hbench_header();

    const embed_word N = 1024;
    embed_u8 src[N];
    for (embed_word i = 0; i < N; i++)
    {
        src[i] = (embed_u8)(i * 31 + 7);
    }
    char enc[((N + 2) / 3) * 4 + 1];
    embed_u8 dec[N];
    volatile embed_word sink = 0;

    double ns_e = 0.0;
    Base64V.encode_args.src = src;
    Base64V.encode_args.src_len = N;
    Base64V.encode_args.dst = enc;
    Base64.encode(base64_work);
    HBENCH_NS(200000, Base64V.ok, ns_e);
    hbench_row("base64", "encode 1 KiB", ns_e, (double)N);

    double ns_d = 0.0;
    Base64V.decode_args.src = enc;
    Base64V.decode_args.dst = dec;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(dec);
    Base64.decode(base64_work);
    HBENCH_NS(200000, sink += Base64V.n, ns_d);
    hbench_row("base64", "decode 1 KiB", ns_d, (double)N);

    (void)sink;
    return 0;
}
