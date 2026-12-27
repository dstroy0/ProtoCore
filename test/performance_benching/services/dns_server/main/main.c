// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the authoritative DNS server codec (services/net/dns_server):
// DnsServer.build_response() (QNAME parse + compressed A answer / NXDOMAIN) and the
// built-in name->IP table (DnsServer.add / DnsServer.lookup) - all pure (no clock, no
// sockets, no heap). Worked example category: a pure protocol codec with no hardware involved
// (contrast with performance_benching/device/ads1115, a peripheral driver where the bus transaction is stubbed).
// DnsServer.begin() (binds UDP/53 via the transport UDP service) is out of scope everywhere
// on this rig - it is a thin wrapper with no CPU-bound work of its own to measure.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/dns_server -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/dns/dns_server/dns_server.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore_config.h" // PROTOCORE_DNS_SERVER_MAX_RECORDS

// Build a DNS query: header + one question (QNAME / QTYPE / QCLASS=IN). Copied verbatim from
// test/test_dns_server/test_dns_server.cpp (already known-good, spec-conformant wire encoding).
static embed_word make_query(embed_u8 *buf, embed_u16 id, const char *name, embed_u16 qtype, embed_bool rd)
{
    embed_word n = 0;
    buf[n++] = (embed_u8)(id >> 8);
    buf[n++] = (embed_u8)id;
    buf[n++] = rd ? 0x01 : 0x00; // flags hi: standard query, RD bit
    buf[n++] = 0x00;             // flags lo
    buf[n++] = 0x00;
    buf[n++] = 0x01; // QDCOUNT = 1
    for (int i = 0; i < 6; i++)
    {
        buf[n++] = 0x00; // AN/NS/AR = 0
    }
    const char *p = name;
    while (*p)
    {
        const char *dot = ((char *)(embed_address)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = (p),
                                                             .cap = MMGR_CARCER_MAX, .byte = (embed_u8)('.')));
        embed_word label =
            dot ? (embed_word)(dot - p) : EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (p), .cap = MMGR_CARCER_MAX);
        buf[n++] = (embed_u8)label;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf + n), .src = (p), .bytes = (label));
        n += label;
        p += label;
        if (*p == '.')
        {
            p++;
        }
    }
    buf[n++] = 0x00; // end of QNAME
    buf[n++] = (embed_u8)(qtype >> 8);
    buf[n++] = (embed_u8)qtype;
    buf[n++] = 0x00;
    buf[n++] = 0x01; // QCLASS = IN
    return n;
}

// Resolvers matching test_dns_server.cpp's resolve_foo/resolve_none: a fixed A-record hit and an
// always-miss, used to bench the answer path and the NXDOMAIN path independently of table state.
static embed_u32 resolve_foo(const char *name)
{
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .other = ("foo.lan"), .cap = MMGR_CARCER_MAX,
                        .ci = EMBED_FALSE)) == 0
               ? 0xC0A80105u
               : 0; // 192.168.1.5
}
static embed_u32 resolve_none(const char *name)
{
    (void)name;
    return 0;
}

static void add_record(const char *name, embed_u8 last)
{
    DnsServerV.rec.name = name;
    DnsServerV.rec.a = 10;
    DnsServerV.rec.b = 0;
    DnsServerV.rec.c = 0;
    DnsServerV.rec.d = last;
    DnsServer.add(protocore_dns_server_span());
}

void dbench_run(void)
{
    embed_u8 *const work = protocore_dns_server_span();
    static embed_u8 q_hit[128], q_miss[128], out[256];
    embed_word qlen_hit = make_query(q_hit, 0x1234, "foo.lan", 1, EMBED_TRUE);   // A hit -> answer
    embed_word qlen_miss = make_query(q_miss, 1, "unknown.lan", 1, EMBED_FALSE); // A miss -> NXDOMAIN

    char nm[16];

    for (;;)
    {
        DBENCH_BANNER("dns_server");
        volatile embed_word sink = 0;
        volatile embed_u32 sink32 = 0;
        volatile embed_bool sinkb = EMBED_FALSE;

        DnsServerV.msg.out = out;
        DnsServerV.msg.out_cap = sizeof(out);
        DnsServerV.ans.ttl = 60;
        DnsServerV.msg.query = q_hit;
        DnsServerV.msg.qlen = qlen_hit;
        DnsServerV.ans.resolve = resolve_foo;
        DBENCH_OP("DnsServer.build_response A", 20000, (DnsServer.build_response(work), sink += DnsServerV.n));
        DnsServerV.msg.query = q_miss;
        DnsServerV.msg.qlen = qlen_miss;
        DnsServerV.ans.resolve = resolve_none;
        DBENCH_OP("DnsServer.build_response NXDOMAIN", 20000, (DnsServer.build_response(work), sink += DnsServerV.n));

        // Re-seed the built-in table (8 records, matching test_dns_add_and_lookup_guards) so the
        // lookup benches below always run against a full, known table before the add bench (which
        // clears it) runs last.
        DnsServer.clear(work);
        for (int i = 0; i < PROTOCORE_DNS_SERVER_MAX_RECORDS; i++)
        {
            ((void)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(nm), .cap = (embed_word)(sizeof(nm)),
                              .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("h") - 1u), "h"},
                                                           MMGR_I64,
                                                           {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(".lan") - 1u), ".lan"},
                                                           MMGR_END},
                              .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
            add_record(nm, (embed_u8)i);
        }

        DnsServerV.rec.name = "H7.LAN"; // the last record, in the other case
        DBENCH_OP("DnsServer.lookup hit", 50000, (DnsServer.lookup(work), sink32 += DnsServerV.ip));
        DnsServerV.rec.name = "absent.lan";
        DBENCH_OP("DnsServer.lookup miss", 50000, (DnsServer.lookup(work), sink32 += DnsServerV.ip));
        DBENCH_OP("DnsServer.add", 50000, (DnsServer.clear(work), add_record("bench.lan", 1), sinkb = DnsServerV.ok));

        (void)sink;
        (void)sink32;
        (void)sinkb;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("dns_server")
