// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the Modbus TCP slave codec (Modbus Application Protocol). The call Modbus.process_adu
// takes a complete ADU (MBAP header + PDU) and produces the response ADU. It parses the MBAP header, dispatches the
// function code against the data model, and builds the reply. Pure (no sockets, no heap). The PROTO_MODBUS rx handler
// (not benched) references a few transport symbols, with stubs below. The device number comes from the rig /bench
// endpoint; this host ns/op + MB/s is a relative baseline.
//
// Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_MODBUS=1 test/performance_benching/services/modbus/host.c
//   src/services/fieldbus/modbus/modbus.c src/memoria_operor/memoria_operor.h.c
//   src/cellularum_laboro/cellularum_laboro.h.c -o /tmp/bm && /tmp/bm
// ```

#define PROTOCORE_ENABLE_MODBUS 1
#include "network_drivers/transport/tcp/tcp.h" // TcpConn / conn_pool type (for the stubs)
#include "services/fieldbus/modbus/modbus/modbus.h"

#include "host_bench.h"

// The PROTO_MODBUS rx handler (not exercised) references these transport symbols. Stub them. Thus the pure codec
// benches with no transport.
TcpConn conn_pool[CONN_POOL_SLOTS];

embed_bool protocore_conn_send(embed_u8 slot, const void *data, embed_u16 len)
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

void protocore_conn_close(embed_u8 slot)
{
    (void)slot;
}

int main(void)
{
    Modbus.server_init(protocore_modbus_span());
    for (int i = 0; i < 16; i++)
    {
        ModbusV.set_holding_reg_args.addr = (embed_u16)i;
        ModbusV.set_holding_reg_args.value = (embed_u16)(0x1000 + i);
        Modbus.set_holding_reg(protocore_modbus_span());
    }

    // Read Holding Registers (FC 0x03), 8 regs from addr 0: MBAP(txn,proto,len,unit) + PDU(fc,addr,qty).
    const embed_u8 rd8[] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x08};
    // Write Multiple Registers (FC 0x10), 2 regs from addr 0.
    const embed_u8 wr2[] = {0x00, 0x02, 0x00, 0x00, 0x00, 0x0B, 0x01, 0x10, 0x00,
                            0x00, 0x00, 0x02, 0x04, 0xAB, 0xCD, 0xEF, 0x01};

    embed_u8 resp[260];

    hbench_header();

    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        ModbusV.process_adu_args.req = rd8;
        ModbusV.process_adu_args.req_len = EMBED_SIZEOF(rd8);
        ModbusV.process_adu_args.resp = resp;
        ModbusV.process_adu_args.protocore_resp_cap = EMBED_SIZEOF(resp);
        Modbus.process_adu(protocore_modbus_span());
        HBENCH_NS(1000000, sink += ModbusV.n, ns);
        hbench_row("modbus", "read holding x8 (FC3)", ns, (double)EMBED_SIZEOF(rd8));
        (void)sink;
    }
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        ModbusV.process_adu_args.req = wr2;
        ModbusV.process_adu_args.req_len = EMBED_SIZEOF(wr2);
        ModbusV.process_adu_args.resp = resp;
        ModbusV.process_adu_args.protocore_resp_cap = EMBED_SIZEOF(resp);
        Modbus.process_adu(protocore_modbus_span());
        HBENCH_NS(1000000, sink += ModbusV.n, ns);
        hbench_row("modbus", "write multi x2 (FC16)", ns, (double)EMBED_SIZEOF(wr2));
        (void)sink;
    }

    return 0;
}
