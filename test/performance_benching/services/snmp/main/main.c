// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

static uint8_t snmp_ber_work[16]; // the borrow an entry takes; SnmpBer never reads it

static size_t seq_begin(uint8_t tag)
{
    SnmpBerV.tlv.tag = tag;
    SnmpBer.seq_begin(snmp_ber_work);
    return SnmpBerV.tlv.token;
}

static void seq_end(size_t token)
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
static size_t build_req(uint8_t *buf, size_t cap, uint8_t pdu, long reqid, const uint32_t *oid, size_t oidn)
{
    BerEnc enc;
    SnmpBerV.enc = &enc;
    SnmpBerV.buf.out = buf;
    SnmpBerV.buf.cap = cap;
    SnmpBer.enc_init(snmp_ber_work);
    const size_t msg = seq_begin((uint8_t)SNMP_TAG_BER_SEQUENCE);
    put_integer(1);
    SnmpBerV.tlv.tag = (uint8_t)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = (const uint8_t *)"public";
    SnmpBerV.tlv.len = 6;
    SnmpBer.put_octet_string(snmp_ber_work);
    const size_t pdus = seq_begin(pdu);
    put_integer(reqid);
    put_integer(0);
    put_integer(0);
    const size_t vbl = seq_begin((uint8_t)SNMP_TAG_BER_SEQUENCE);
    const size_t vb = seq_begin((uint8_t)SNMP_TAG_BER_SEQUENCE);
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
    uint8_t *const agent = protocore_snmp_agent_span();
    SnmpAgentV.community.ro = "public";
    SnmpAgent.init(agent);
    SnmpAgentV.system.descr = "ProtoCore SNMP agent bench";
    SnmpAgentV.system.contact = "admin@pc";
    SnmpAgentV.system.name = "esp32-pc";
    SnmpAgentV.system.location = "lab";
    SnmpAgentV.system.services = 72;
    SnmpAgent.set_system(agent);

    static const uint32_t OID_SYSDESCR[] = {1, 3, 6, 1, 2, 1, 1, 1, 0}; // sysDescr.0
    static const uint32_t OID_SYSTEM[] = {1, 3, 6, 1, 2, 1, 1};         // system group (GetNext root)
    static uint8_t reqget[128], reqnext[128], resp[512];
    size_t nget = build_req(reqget, sizeof(reqget), (uint8_t)SNMP_TAG_SNMP_PDU_GET, 0x0102, OID_SYSDESCR, 9);
    size_t nnext = build_req(reqnext, sizeof(reqnext), (uint8_t)SNMP_TAG_SNMP_PDU_GETNEXT, 0x0103, OID_SYSTEM, 7);

    for (;;)
    {
        DBENCH_BANNER("snmp");
        volatile size_t sink = 0;
        SnmpAgentV.msg.resp = resp;
        SnmpAgentV.msg.resp_cap = sizeof(resp);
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
