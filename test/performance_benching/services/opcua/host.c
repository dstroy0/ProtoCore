// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the OPC UA Binary server codec (IEC 62541 / OPC UA Part 6). It covers the UACP
// Hello/Acknowledge handshake, which runs on every new connection (protocore_opcua_parse_hello +
// protocore_opcua_build_ack). It also covers the per-node DataValue Variant encode (protocore_ua_w_datavalue, the
// Read-service hot op). All pure (no sockets, no heap). The call opcua_rx() (not benched here) references a few
// transport symbols, with stubs below. The device number comes from the rig /bench endpoint; this host ns/op + MB/s is
// a relative baseline.
//
// Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_OPCUA=1 test/performance_benching/services/opcua/host.c
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
//   src/services/opcua/opcua.c src/memoria_operor/memoria_operor.h.c src/cellularum_laboro/cellularum_laboro.h.c -o
//   /tmp/bo && /tmp/bo
// ```

#define PROTOCORE_ENABLE_OPCUA 1
#include "network_drivers/transport/tcp/tcp.h" // TcpConn / conn_pool type (for the stubs)
#include "services/opcua/opcua.h"

#include "host_bench.h"

// The call opcua_rx() (not exercised) references these transport symbols. Satisfy the linker with stubs. Thus the pure
// codec benches with no transport.
TcpConn conn_pool[CONN_POOL_SLOTS];

embed_bool pc_conn_send(embed_u8 slot, const void *data, embed_u16 len)
{
    (void)slot;
    (void)data;
    (void)len;
    return EMBED_TRUE;
}

void protocore_conn_flush(embed_u8 slot)
{
    (void)slot;
}

void pc_conn_close(embed_u8 slot)
{
    (void)slot;
}

static void put_u32(embed_u8 *p, embed_u32 v)
{
    p[0] = v & 0xFF;
    p[1] = (v >> 8) & 0xFF;
    p[2] = (v >> 16) & 0xFF;
    p[3] = (v >> 24) & 0xFF;
}

// Build a UACP HEL message (Part 6 7.1.2): "HELF" + MessageSize + 5 sizes + EndpointUrl string.
static embed_word build_hel(embed_u8 *b, const char *url)
{
    int ul = (int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (url), .cap = MMGR_CARCER_MAX);
    embed_word total = 8 + 20 + 4 + (embed_word)ul;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b), .src = ("HELF"), .bytes = (4));
    put_u32(b + 4, (embed_u32)total);
    put_u32(b + 8, 0);        // ProtocolVersion
    put_u32(b + 12, 65535);   // ReceiveBufferSize
    put_u32(b + 16, 65535);   // SendBufferSize
    put_u32(b + 20, 4 << 20); // MaxMessageSize (4 MiB)
    put_u32(b + 24, 5000);    // MaxChunkCount
    put_u32(b + 28, (embed_u32)ul);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b + 32), .src = (url), .bytes = ((embed_word)ul));
    return total;
}

int main(void)
{
    embed_u8 hel[128];
    embed_word heln = build_hel(hel, "opc.tcp://192.168.1.29:4840");
    OpcUaHello hello;
    embed_u8 ack[64];

    hbench_header();

    // Parse HEL: the first thing every OPC UA connection does.
    {
        volatile int sink = 0;
        double ns = 0.0;
        HBENCH_NS(2000000, sink += protocore_opcua_parse_hello(hel, heln, &hello) ? 1 : 0, ns);
        hbench_row("opcua", "parse HELLO", ns, (double)heln);
        (void)sink;
    }
    // Build ACK: negotiate the buffer sizes down to the server limit and emit the reply.
    protocore_opcua_parse_hello(hel, heln, &hello);
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(2000000, sink += protocore_opcua_build_ack(&hello, ack, EMBED_SIZEOF(ack)), ns);
        embed_word n = protocore_opcua_build_ack(&hello, ack, EMBED_SIZEOF(ack));
        hbench_row("opcua", "build ACK", ns, (double)n);
        (void)sink;
    }
    // Encode a scalar DataValue (Variant + status): the per-node Read-response hot op.
    {
        embed_u8 out[64];
        OpcUaVariant v = {0};
        v.type = OPCUA_VAR_DOUBLE;
        v.f64 = 23.5;
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            2000000,
            {
                UaWriter w;
                w.o = out;
                w.cap = EMBED_SIZEOF(out);
                w.n = 0;
                w.ok = EMBED_TRUE;
                protocore_ua_w_datavalue(&w, &v, 0);
                sink += w.n;
            },
            ns);
        UaWriter w;
        w.o = out;
        w.cap = EMBED_SIZEOF(out);
        w.n = 0;
        w.ok = EMBED_TRUE;
        protocore_ua_w_datavalue(&w, &v, 0);
        hbench_row("opcua", "encode DataValue (f64)", ns, (double)w.n);
        (void)sink;
    }

    return 0;
}
