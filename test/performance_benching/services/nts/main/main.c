// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Network Time Security wire codec (network_drivers/application/nts, RFC 8915):
// building the standard NTS-KE client request (Next-Protocol + AEAD + End-of-Message TLV records),
// building a single NTS-KE record, walking an NTS-KE response stream, and framing the NTS NTP
// extension fields (Unique Identifier / Cookie, with RFC 7822 4-byte padding). All of this is pure
// wire framing - zero heap, no stdlib, no sockets - so every call here exercises the real production
// code path (like performance_benching/device/modbus, and unlike a peripheral driver). Deliberately out of scope: the
// AES-SIV-CMAC-256 AEAD (RFC 5297) and the TLS-exporter key derivation that sit on top of this framing
// are crypto integration, not part of this codec. Thus they are not benched here. The NTS-KE parse
// callback (protocore_nts_ke_cb) is satisfied by a tiny local no-op sink - it is a required function pointer,
// not a hardware/transport dependency.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/nts -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/nts/nts.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint8_t nts_work[16]; // the borrow an entry takes; Nts never reads it

// No-op sink satisfying the protocore_nts_ke_cb function-pointer arg of protocore_nts_ke_parse; counts records so the
// parse cannot be optimized away. Not a hardware/transport stub - the parser has no such dependency.
static void nts_ke_sink(bool critical, uint16_t type, const uint8_t *body, size_t body_len, void *arg)
{
    (void)critical;
    (void)type;
    (void)body;
    (void)body_len;
    if (arg)
    {
        (*(volatile uint32_t *)arg)++;
    }
}

void dbench_run(void)
{
    // 32-byte "random" for a Unique Identifier EF (RFC 8915 sec 5.3 requires >= 32 bytes). The exact
    // byte fill matches test/test_nts/test_nts.cpp (0xAB) so this is known-good, spec-conformant data.
    static uint8_t uid[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (uid), .val = (uint8_t)(0xAB), .bytes = (sizeof(uid)));
    // A representative NTS cookie blob (server-opaque; length is what drives the padding math).
    static uint8_t cookie[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (cookie), .val = (uint8_t)(0x5A), .bytes = (sizeof(cookie)));
    // A 2-byte AEAD-algorithm body, as carried by one critical NTS-KE record.
    static const uint8_t aead_body[2] = {0x00, 0x0F}; // AES-SIV-CMAC-256 = 15

    // Pre-build the standard 16-byte NTS-KE request once; the parse bench walks this known-good stream.
    static uint8_t req[32];
    NtsV.ke_request_args.out = req;
    NtsV.ke_request_args.cap = sizeof(req);
    Nts.ke_request(nts_work);
    size_t req_len = NtsV.n;

    static uint8_t out[128];

    for (;;)
    {
        DBENCH_BANNER("nts");
        volatile size_t sink = 0;
        volatile uint32_t rec_count = 0;

        DBENCH_OP("protocore_nts_ke_request", 100000, sink += protocore_nts_ke_request(out, sizeof(out)));
        DBENCH_OP("protocore_nts_ke_record aead", 100000,
                  sink +=
                  protocore_nts_ke_record(true, NTS_KE_AEAD_ALGORITHM, aead_body, sizeof(aead_body), out, sizeof(out)));
        DBENCH_OP("protocore_nts_ke_parse request", 100000,
                  sink += protocore_nts_ke_parse(req, req_len, nts_ke_sink, (void *)&rec_count));
        DBENCH_OP("protocore_nts_ef_unique_id 32B", 100000,
                  sink += protocore_nts_ef_unique_id(uid, sizeof(uid), out, sizeof(out)));
        DBENCH_OP("protocore_nts_ef_cookie 64B", 100000,
                  sink += protocore_nts_ef_cookie(cookie, sizeof(cookie), out, sizeof(out)));

        (void)sink;
        (void)rec_count;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("nts")
