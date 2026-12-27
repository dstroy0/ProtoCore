// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the WebSocket client codec (services/net/ws_client): the RFC 6455
// handshake builder, the Sec-WebSocket-Accept derivation, and the masked frame build/parse. Pure;
// the TCP/TLS transport is out of scope.
//
// Build/flash:  idf.py -C test/performance_benching/ws_client -t upload --upload-port COM7
#include "device_bench.h"
#include "services/net/ws_client/ws_client.h"

static embed_u8 ws_client_work[16]; // the borrow of an entry that has no state

void dbench_run(void)
{
    static const embed_u8 mask[4] = {0x37, 0xFA, 0x21, 0x3D};
    static const embed_u8 payload[32] = {'h', 'e', 'l', 'l', 'o', '-', 'f', 'r', 'o', 'm', '-',
                                         'd', 'w', 's', '-', 'r', 'i', 'g', '-', 'w', 's', 'c',
                                         'l', 'i', 'e', 'n', 't', '!', '!', '!', '!', '!'};
    static embed_u8 frame[64];
    WsClientV.buf.out = frame;
    WsClientV.buf.cap = EMBED_SIZEOF(frame);
    WsClientV.frame.opcode = WSC_OP_TEXT;
    WsClientV.frame.fin = EMBED_TRUE;
    WsClientV.frame.payload = payload;
    WsClientV.frame.payload_len = EMBED_SIZEOF(payload);
    WsClientV.frame.masking_key = mask;
    WsClient.build_frame(ws_client_work);
    const embed_word flen = WsClientV.n;

    for (;;)
    {
        DBENCH_BANNER("ws_client");
        volatile embed_word sink = 0;
        static embed_u8 out[256];
        static char acc[32];
        WsClientV.handshake.host = "pc.example";
        WsClientV.handshake.port = 80;
        WsClientV.handshake.secure = EMBED_FALSE;
        WsClientV.handshake.resource_name = "/ws";
        WsClientV.handshake.key = "dGhlIHNhbXBsZSBub25jZQ==";
        WsClientV.handshake.subprotocol = EMBED_NULL;
        WsClientV.handshake.accept = acc;
        WsClientV.handshake.accept_cap = EMBED_SIZEOF(acc);
        WsClientV.buf.out = (embed_u8 *)out;
        WsClientV.buf.cap = EMBED_SIZEOF(out);
        DBENCH_OP("WsClient.build_opening_handshake", 200000,
                  (WsClient.build_opening_handshake(ws_client_work), sink += WsClientV.n));
        DBENCH_OP("WsClient.accept_for_key", 200000, (WsClient.accept_for_key(ws_client_work), sink += acc[0]));
        WsClientV.frame.payload = payload;
        WsClientV.frame.payload_len = EMBED_SIZEOF(payload);
        DBENCH_OP("WsClient.build_frame (masked)", 200000, (WsClient.build_frame(ws_client_work), sink += WsClientV.n));
        WsClientV.buf.in = frame;
        WsClientV.buf.avail = flen;
        DBENCH_OP("WsClient.parse_frame", 200000,
                  (WsClient.parse_frame(ws_client_work), sink += WsClientV.frame.payload_len));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("ws_client")
