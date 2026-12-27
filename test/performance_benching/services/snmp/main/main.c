// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the SNMP agent (services/net/snmp): the v2c GET and GETNEXT
// request processing (BER decode, MIB dispatch, response BER encode) - the untrusted-input hot op an
// SNMP agent runs per datagram. The request datagrams are built in-buffer with the BER encoder; the
// UDP socket is out of scope.
//
// Build/flash:  idf.py -C test/performance_benching/snmp -t upload --upload-port COM7
#include "device_bench.h"
#include "services/net/snmp/snmp_agent/snmp_agent.h"
#include "services/net/snmp/snmp_ber/snmp_ber.h"

static embed_u8 snmp_ber_work[16]; // the borrow an entry takes; SnmpBer never reads it

static embed_word seq_begin(embed_u8 tag)
{
    SnmpBerV.tlv.tag = tag;
    SnmpBer.seq_begin(snmp_ber_work);
    return SnmpBerV.tlv.token;
}

static void seq_end(embed_word token)
{
    SnmpBerV.tlv.token = token;
    SnmpBer.seq_end(snmp_ber_work);
}

static void put_integer(long value)
{
    SnmpBerV.tlv.ival = value;
    SnmpBer.put_integer(snmp_ber_work);
}

// Writes a request of version 2c with one variable.
static embed_word build_req(embed_u8 *buf, embed_word cap, embed_u8 pdu, long reqid, const embed_u32 *oid,
                            embed_word oidn)
{
    BerEnc enc;
    SnmpBerV.enc = &enc;
    SnmpBerV.buf.out = buf;
    SnmpBerV.buf.cap = cap;
    SnmpBer.enc_init(snmp_ber_work);
    const embed_word msg = seq_begin((embed_u8)SNMP_TAG_BER_SEQUENCE);
    put_integer(1);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = (const embed_u8 *)"public";
    SnmpBerV.tlv.len = 6;
    SnmpBer.put_octet_string(snmp_ber_work);
    const embed_word pdus = seq_begin(pdu);
    put_integer(reqid);
    put_integer(0);
    put_integer(0);
    const embed_word vbl = seq_begin((embed_u8)SNMP_TAG_BER_SEQUENCE);
    const embed_word vb = seq_begin((embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.tlv.arcs = oid;
    SnmpBerV.tlv.arc_count = oidn;
    SnmpBer.put_oid(snmp_ber_work);
    SnmpBer.put_null(snmp_ber_work);
    seq_end(vb);
    seq_end(vbl);
    seq_end(pdus);
    seq_end(msg);
    return enc.ok ? enc.len : 0;
}

void dbench_run(void)
{
    embed_u8 *const agent = protocore_snmp_agent_span();
    SnmpAgentV.community.ro = "public";
    SnmpAgent.init(agent);
    SnmpAgentV.system.descr = "ProtoCore SNMP agent bench";
    SnmpAgentV.system.contact = "admin@pc";
    SnmpAgentV.system.name = "esp32-pc";
    SnmpAgentV.system.location = "lab";
    SnmpAgentV.system.services = 72;
    SnmpAgent.set_system(agent);

    static const embed_u32 OID_SYSDESCR[] = {1, 3, 6, 1, 2, 1, 1, 1, 0}; // sysDescr.0
    static const embed_u32 OID_SYSTEM[] = {1, 3, 6, 1, 2, 1, 1};         // system group (GetNext root)
    static embed_u8 reqget[128], reqnext[128], resp[512];
    embed_word nget = build_req(reqget, EMBED_SIZEOF(reqget), (embed_u8)SNMP_TAG_SNMP_PDU_GET, 0x0102, OID_SYSDESCR, 9);
    embed_word nnext =
        build_req(reqnext, EMBED_SIZEOF(reqnext), (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT, 0x0103, OID_SYSTEM, 7);

    for (;;)
    {
        DBENCH_BANNER("snmp");
        volatile embed_word sink = 0;
        SnmpAgentV.msg.resp = resp;
        SnmpAgentV.msg.resp_cap = EMBED_SIZEOF(resp);
        SnmpAgentV.msg.req = reqget;
        SnmpAgentV.msg.req_len = nget;
        DBENCH_OP("SnmpAgent.process GET", 100000, (SnmpAgent.process(agent), sink += SnmpAgentV.n));
        SnmpAgentV.msg.req = reqnext;
        SnmpAgentV.msg.req_len = nnext;
        DBENCH_OP("SnmpAgent.process GETNEXT", 100000, (SnmpAgent.process(agent), sink += SnmpAgentV.n));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("snmp")
