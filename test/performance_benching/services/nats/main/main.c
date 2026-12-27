// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the NATS client protocol codec (services/iot/nats): the
// line-oriented pub/sub builders (pc_nats_build_pub / _sub / _connect) and the inbound message
// parser (pc_nats_parse over MSG / control lines). Like performance_benching/device/modbus, this is a pure
// protocol codec with no hardware involved - the builders write into a caller buffer and the parser
// decodes one inbound message at the buffer head. Thus every call here exercises the real production
// code path (no sockets, no heap, no transport). The outbound client transport that a real device
// would pump these bytes over is deliberately out of scope; only the deterministic CPU-side codec is
// benched.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/nats -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/iot/nats/nats.h"

static embed_u8 nats_work[16]; // the borrow an entry takes; Nats never reads it

void dbench_run(void)
{
    static char out[128];

    // PUB payload (known-good literal from test/test_nats/test_nats.cpp).
    static const embed_u8 payload[] = {'h', 'e', 'l', 'l', 'o'};

    // Two inbound streams straight out of the host tests (already spec-conformant / known-good):
    // a MSG with subject/sid/payload, and a MSG carrying an explicit reply-to token.
    static const char msg_raw[] = "MSG foo 1 5\r\nhello\r\n";
    static const char msg_reply_raw[] = "MSG foo 1 _INBOX.7 5\r\nhello\r\n";
    // A server INFO control line (JSON arg parse path).
    static const char info_raw[] = "INFO {\"server_id\":\"x\"}\r\n";

    for (;;)
    {
        DBENCH_BANNER("nats");
        volatile embed_word sink = 0;
        NatsMsg m;
        embed_word consumed;

        // --- builders ---
        NatsV.out.buf = (char *)out;
        NatsV.out.cap = EMBED_SIZEOF(out);
        NatsV.publish.subject = "foo";
        NatsV.publish.reply_to = EMBED_NULL;
        NatsV.publish.payload = payload;
        NatsV.publish.payload_len = EMBED_SIZEOF(payload);
        DBENCH_OP("Nats.pub", 50000, (Nats.pub(nats_work), sink += NatsV.n));
        NatsV.subscription.subject = "foo";
        NatsV.subscription.queue_group = "workers";
        NatsV.subscription.sid = "9";
        DBENCH_OP("Nats.sub", 50000, (Nats.sub(nats_work), sink += NatsV.n));
        NatsV.client.options = "{\"verbose\":false}";
        DBENCH_OP("Nats.connect", 50000, (Nats.connect(nats_work), sink += NatsV.n));

        // --- parser ---
        NatsV.in.buf = (const char *)msg_raw;
        NatsV.in.len = EMBED_SIZEOF(msg_raw) - 1;
        DBENCH_OP("Nats.parse MSG", 50000, (Nats.parse(nats_work), sink += NatsV.consumed));
        NatsV.in.buf = (const char *)msg_reply_raw;
        NatsV.in.len = EMBED_SIZEOF(msg_reply_raw) - 1;
        DBENCH_OP("Nats.parse MSG+reply", 50000, (Nats.parse(nats_work), sink += NatsV.consumed));
        NatsV.in.buf = (const char *)info_raw;
        NatsV.in.len = EMBED_SIZEOF(info_raw) - 1;
        DBENCH_OP("Nats.parse INFO", 50000, (Nats.parse(nats_work), sink += NatsV.consumed));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("nats")
