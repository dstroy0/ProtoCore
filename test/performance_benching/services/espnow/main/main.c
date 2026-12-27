// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the ESP-NOW envelope codec + peer registry
// (services/radio/espnow): protocore_espnow_encode/decode (typed [magic][type][len] + payload framing) and
// the bounded peer registry (protocore_espnow_peer_add/has), all pure - no heap, no radio. Per
// test_matrix.json, the envelope codec + peer registry are host-tested here while the esp_now
// radio binding is ESP32-only. This rig benches only the shared pure core. Deliberately out of
// scope: protocore_espnow_begin/add_peer/send/broadcast, which call esp_now_init()/esp_now_add_peer()/
// esp_now_send() against real WiFi/radio state this rig does not have configured - exercising
// them here would be real radio I/O, not a deterministic CPU-side microbenchmark.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/espnow -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/radio/espnow/espnow.h"

void dbench_run(void)
{
    Espnow.peers_reset(protocore_espnow_span());

    // Small envelope, mirrors test_espnow.cpp's roundtrip fixture.
    static const embed_u8 payload_small[] = {1, 2, 3, 4, 5};
    static embed_u8 frame_small[PROTOCORE_ESPNOW_HDR + EMBED_SIZEOF(payload_small)];
    EspnowV.encode_args.type = 42;
    EspnowV.encode_args.payload = payload_small;
    EspnowV.encode_args.len = EMBED_SIZEOF(payload_small);
    EspnowV.encode_args.out = frame_small;
    EspnowV.encode_args.cap = EMBED_SIZEOF(frame_small);
    Espnow.encode(protocore_espnow_span());
    embed_word n_small = EspnowV.n;

    // Max-size envelope (radio MTU minus header) for the bulk/throughput numbers.
    static embed_u8 payload_max[PROTOCORE_ESPNOW_MAX_PAYLOAD];
    for (embed_word i = 0; i < EMBED_SIZEOF(payload_max); i++)
    {
        payload_max[i] = (embed_u8)i;
    }
    static embed_u8 frame_max[PROTOCORE_ESPNOW_HDR + PROTOCORE_ESPNOW_MAX_PAYLOAD];
    EspnowV.encode_args.type = 7;
    EspnowV.encode_args.payload = payload_max;
    EspnowV.encode_args.len = EMBED_SIZEOF(payload_max);
    EspnowV.encode_args.out = frame_max;
    EspnowV.encode_args.cap = EMBED_SIZEOF(frame_max);
    Espnow.encode(protocore_espnow_span());
    embed_word n_max = EspnowV.n;

    // One registered peer to exercise the registry's lookup/add-idempotent paths.
    static const embed_u8 mac_a[6] = {0x01, 0x00, 0x00, 0x00, 0x00, 0xAA};
    EspnowV.peer_add_args.mac = mac_a;
    Espnow.peer_add(protocore_espnow_span());

    static embed_u8 g_type_out = 0;
    static const embed_u8 *g_payload_out = EMBED_NULL;
    static embed_word g_plen_out = 0;

    for (;;)
    {
        DBENCH_BANNER("espnow");
        volatile embed_word sink = 0;
        volatile embed_bool bsink = EMBED_FALSE;

        EspnowV.encode_args.type = 42;
        EspnowV.encode_args.payload = payload_small;
        EspnowV.encode_args.len = EMBED_SIZEOF(payload_small);
        EspnowV.encode_args.out = frame_small;
        EspnowV.encode_args.cap = EMBED_SIZEOF(frame_small);
        DBENCH_OP("Espnow.encode", 100000, (Espnow.encode(protocore_espnow_span()), sink += EspnowV.n));
        EspnowV.decode_args.buf = frame_small;
        EspnowV.decode_args.len = n_small;
        EspnowV.decode_args.type = &g_type_out;
        EspnowV.decode_args.payload = &g_payload_out;
        EspnowV.decode_args.plen = &g_plen_out;
        DBENCH_OP("Espnow.decode", 100000, (Espnow.decode(protocore_espnow_span()), bsink = EspnowV.ok));
        EspnowV.encode_args.type = 7;
        EspnowV.encode_args.payload = payload_max;
        EspnowV.encode_args.len = EMBED_SIZEOF(payload_max);
        EspnowV.encode_args.out = frame_max;
        EspnowV.encode_args.cap = EMBED_SIZEOF(frame_max);
        DBENCH_BULK("Espnow.encode max", 20000, PROTOCORE_ESPNOW_MAX_PAYLOAD,
                    (Espnow.encode(protocore_espnow_span()), sink += EspnowV.n));
        EspnowV.decode_args.buf = frame_max;
        EspnowV.decode_args.len = n_max;
        DBENCH_BULK("Espnow.decode max", 20000, PROTOCORE_ESPNOW_MAX_PAYLOAD,
                    (Espnow.decode(protocore_espnow_span()), bsink = EspnowV.ok));
        EspnowV.peer_has_args.mac = mac_a;
        DBENCH_OP("Espnow.peer_has", 100000, (Espnow.peer_has(protocore_espnow_span()), bsink = EspnowV.ok));
        // The peer is in the registry. Thus the add finds it.
        DBENCH_OP("Espnow.peer_add", 100000, (Espnow.peer_add(protocore_espnow_span()), bsink = EspnowV.ok));

        (void)sink;
        (void)bsink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("espnow")
