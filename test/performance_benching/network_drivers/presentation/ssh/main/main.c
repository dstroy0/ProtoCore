// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for representative SSH crypto primitives (network_drivers/
// crypto): SHA-256 and the ChaCha20 stream cipher (bulk). The full crypto suite is
// exercised in depth by penetration_testing/rig_firmware/main_cryptobench; this is the performance_benching/
// counterpart. Build/flash: pio run -d performance_benching/network_drivers/presentation/ssh -t upload
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "protocore_config.h"
#include "src/crypto/cipher/chacha20.h"
#include "src/sha256.h"

EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 g_work[1024]; // the working set of each call, one at a time

void dbench_run(void)
{
    static embed_u8 buf[1024];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(buf)));
    static const embed_u8 KEY[IDEMIP_CHACHA20_KEY_LEN] = {0};
    static const embed_u8 NONCE[IDEMIP_CHACHA20_NONCE64_LEN] = {0};
    for (;;)
    {
        DBENCH_BANNER("ssh");
        volatile embed_u32 sink = 0;
        DBENCH_BULK("sha256 (1 KiB)", 2000, 1024, {
            sha256.begin(g_work);
            sha256.take(g_work, buf, EMBED_SIZEOF(buf));
            sink += sha256.finish(g_work)[0];
        });
        (void)chacha20.key(g_work, KEY, NONCE, EMBED_SIZEOF(NONCE));
        DBENCH_BULK("chacha20 (1 KiB)", 1000, 1024, {
            (void)chacha20.crypt(g_work, 1u, buf, buf, EMBED_SIZEOF(buf));
            sink += buf[0];
        });
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("ssh")
