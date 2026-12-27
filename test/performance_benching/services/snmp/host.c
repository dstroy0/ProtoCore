// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the SNMP v1/v2c agent codec. The call protocore_snmp_agent_process() takes a complete
// request datagram and produces the response datagram. It BER-decodes the message + PDU, walks the MIB, and BER-encodes
// the reply. Pure (no sockets, no heap). Thus it links standalone (the UDP transport symbols it references come from
// udp.c's host no-op stubs). The device number comes from the rig /bench endpoint; this host ns/op + MB/s is a relative
// baseline.
//
// Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_SNMP=1 test/performance_benching/services/snmp/host.c
//   src/services/net/snmp/snmp_agent.c src/services/net/snmp/snmp_ber.c
//   src/network_drivers/transport/udp.c src/network_drivers/transport/udp/udp_listener.c
//   src/network_drivers/transport/udp/udp_client.c src/network_drivers/transport/net_addr.c
//   src/memoria_operor/memoria_operor.h.c src/cellularum_laboro/cellularum_laboro.h.c src/shared/ip/ip.c -o /tmp/bs &&
//   /tmp/bs
// ```

#define PROTOCORE_ENABLE_SNMP 1
#include "services/net/snmp/snmp_agent/snmp_agent.h"
#include "services/net/snmp/snmp_ber/snmp_ber.h"

#include "host_bench.h"

static embed_u8 snmp_ber_work[16]; // the borrow an entry takes; SnmpBer never reads it

// Build a v2c request datagram (mirrors the SNMP agent test's builder).
static embed_word build_req(embed_u8 *buf, embed_word cap, embed_u8 pdu, long reqid, long f2, long f3,
                            const embed_u32 *oid, embed_word oidn)
{
    BerEnc e;
    protocore_ber_enc_init(&e, buf, cap);
    embed_word msg = protocore_ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 1;
    SnmpBer.put_integer(snmp_ber_work); // v2c
    protocore_ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, (const embed_u8 *)"public", 6);
    embed_word pdus = protocore_ber_seq_begin(&e, pdu);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = reqid;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = f2;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = f3;
    SnmpBer.put_integer(snmp_ber_work);
    embed_word vbl = protocore_ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    embed_word vb = protocore_ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    protocore_ber_put_oid(&e, oid, oidn);
    protocore_ber_put_null(&e);
    protocore_ber_seq_end(&e, vb);
    protocore_ber_seq_end(&e, vbl);
    protocore_ber_seq_end(&e, pdus);
    protocore_ber_seq_end(&e, msg);
    return e.ok ? e.len : 0;
}

int main(void)
{
    protocore_snmp_agent_init("public");
    protocore_snmp_agent_set_system("ProtoCore SNMP agent bench", "admin@example.com", "esp32-pc", "lab bench", 72);

    static const embed_u32 OID_SYSDESCR[] = {1, 3, 6, 1, 2, 1, 1, 1, 0}; // sysDescr.0 (OCTET STRING)
    static const embed_u32 OID_SYSTEM[] = {1, 3, 6, 1, 2, 1, 1};         // system group (GetNext walk root)

    embed_u8 reqget[128], reqnext[128], resp[512];
    embed_word nget =
        build_req(reqget, EMBED_SIZEOF(reqget), (embed_u8)SNMP_TAG_SNMP_PDU_GET, 0x0102, 0, 0, OID_SYSDESCR, 9);
    embed_word nnext =
        build_req(reqnext, EMBED_SIZEOF(reqnext), (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT, 0x0103, 0, 0, OID_SYSTEM, 7);

    hbench_header();

    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(500000, sink += protocore_snmp_agent_process(reqget, nget, resp, EMBED_SIZEOF(resp)), ns);
        hbench_row("snmp", "process GET sysDescr.0", ns, (double)nget);
        (void)sink;
    }
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(500000, sink += protocore_snmp_agent_process(reqnext, nnext, resp, EMBED_SIZEOF(resp)), ns);
        hbench_row("snmp", "process GETNEXT (walk)", ns, (double)nnext);
        (void)sink;
    }

    return 0;
}
