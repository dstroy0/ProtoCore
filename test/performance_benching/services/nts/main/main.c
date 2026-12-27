// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

static embed_u8 nts_work[16]; // the borrow an entry takes; Nts never reads it

// No-op sink satisfying the protocore_nts_ke_cb function-pointer arg of Nts.ke_parse; counts records so the
// parse cannot be optimized away. Not a hardware/transport stub - the parser has no such dependency.
static void nts_ke_sink(embed_bool critical, embed_u16 type, const embed_u8 *body, embed_word body_len, void *arg)
{
    (void)critical;
    (void)type;
    (void)body;
    (void)body_len;
    if (arg)
    {
        (*(volatile embed_u32 *)arg)++;
    }
}

void dbench_run(void)
{
    // 32-byte "random" for a Unique Identifier EF (RFC 8915 sec 5.3 requires >= 32 bytes). The exact
    // byte fill matches test/test_nts/test_nts.cpp (0xAB) so this is known-good, spec-conformant data.
    static embed_u8 uid[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (uid), .val = (embed_u8)(0xAB), .bytes = (EMBED_SIZEOF(uid)));
    // A representative NTS cookie blob (server-opaque; length is what drives the padding math).
    static embed_u8 cookie[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (cookie), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(cookie)));
    // A 2-byte AEAD-algorithm body, as carried by one critical NTS-KE record.
    static const embed_u8 aead_body[2] = {0x00, 0x0F}; // AES-SIV-CMAC-256 = 15

    // Pre-build the standard 16-byte NTS-KE request once; the parse bench walks this known-good stream.
    static embed_u8 req[32];
    NtsV.ke_request_args.out = req;
    NtsV.ke_request_args.cap = EMBED_SIZEOF(req);
    Nts.ke_request(nts_work);
    embed_word req_len = NtsV.n;

    static embed_u8 out[128];

    for (;;)
    {
        DBENCH_BANNER("nts");
        volatile embed_word sink = 0;
        volatile embed_u32 rec_count = 0;

        NtsV.ke_request_args.out = out;
        NtsV.ke_request_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Nts.ke_request", 100000, (Nts.ke_request(nts_work), sink += NtsV.n));
        NtsV.ke_record_args.critical = EMBED_TRUE;
        NtsV.ke_record_args.type = NTS_KE_AEAD_ALGORITHM;
        NtsV.ke_record_args.body = aead_body;
        NtsV.ke_record_args.body_len = EMBED_SIZEOF(aead_body);
        NtsV.ke_record_args.out = out;
        NtsV.ke_record_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Nts.ke_record aead", 100000, (Nts.ke_record(nts_work), sink += NtsV.n));
        NtsV.ke_parse_args.buf = req;
        NtsV.ke_parse_args.len = req_len;
        NtsV.ke_parse_args.cb = nts_ke_sink;
        NtsV.ke_parse_args.arg = (void *)&rec_count;
        DBENCH_OP("Nts.ke_parse request", 100000, (Nts.ke_parse(nts_work), sink += NtsV.ok));
        NtsV.ef_unique_id_args.nonce = uid;
        NtsV.ef_unique_id_args.nonce_len = EMBED_SIZEOF(uid);
        NtsV.ef_unique_id_args.out = out;
        NtsV.ef_unique_id_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Nts.ef_unique_id 32B", 100000, (Nts.ef_unique_id(nts_work), sink += NtsV.n));
        NtsV.ef_cookie_args.cookie = cookie;
        NtsV.ef_cookie_args.cookie_len = EMBED_SIZEOF(cookie);
        NtsV.ef_cookie_args.out = out;
        NtsV.ef_cookie_args.cap = EMBED_SIZEOF(out);
        DBENCH_OP("Nts.ef_cookie 64B", 100000, (Nts.ef_cookie(nts_work), sink += NtsV.n));

        (void)sink;
        (void)rec_count;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("nts")
