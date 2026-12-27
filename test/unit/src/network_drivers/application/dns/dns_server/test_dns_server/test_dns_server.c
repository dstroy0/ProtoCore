// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/dns/dns_server/dns_server.h"
#include "network_drivers/transport/udp/server/server.h"
#include "network_drivers/transport/udp/udp.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore_config.h"

#include <unity.h>

static embed_word make_query(embed_u8 *buf, embed_u16 id, const char *name, embed_u16 qtype, embed_bool rd)
{
    embed_word n = 0;
    buf[n++] = (embed_u8)(id >> 8);
    buf[n++] = (embed_u8)id;
    buf[n++] = rd ? 0x01 : 0x00;
    buf[n++] = 0x00;
    buf[n++] = 0x00;
    buf[n++] = 0x01;
    for (int i = 0; i < 6; i++)
    {
        buf[n++] = 0x00;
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
    buf[n++] = 0x00;
    buf[n++] = (embed_u8)(qtype >> 8);
    buf[n++] = (embed_u8)qtype;
    buf[n++] = 0x00;
    buf[n++] = 0x01;
    return n;
}

static embed_u32 resolve_foo(const char *name)
{
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .other = ("foo.lan"), .cap = MMGR_CARCER_MAX,
                        .ci = EMBED_FALSE)) == 0
               ? 0xC0A80105u
               : 0;
}
static embed_u32 resolve_none(const char *name)
{
    (void)name;
    return 0;
}

void setUp()
{
    DnsServer.clear(protocore_dns_server_span());
}
void tearDown()
{
}

void test_a_record_answer()
{
    embed_u8 q[128], out[256];
    embed_word qlen = make_query(q, 0x1234, "foo.lan", 1, EMBED_TRUE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    embed_word n = DnsServerV.n;

    TEST_ASSERT_EQUAL_UINT(qlen + 16, n);
    TEST_ASSERT_EQUAL_UINT8(0x12, out[0]);
    TEST_ASSERT_EQUAL_UINT8(0x34, out[1]);
    TEST_ASSERT_TRUE(out[2] & 0x80);
    TEST_ASSERT_TRUE(out[2] & 0x04);
    TEST_ASSERT_TRUE(out[2] & 0x01);
    TEST_ASSERT_EQUAL_UINT8(0x00, out[3] & 0x0F);
    TEST_ASSERT_EQUAL_UINT8(0x01, out[5]);
    TEST_ASSERT_EQUAL_UINT8(0x01, out[7]);

    const embed_u8 *a = out + qlen;
    TEST_ASSERT_EQUAL_UINT8(0xC0, a[0]);
    TEST_ASSERT_EQUAL_UINT8(0x0C, a[1]);
    TEST_ASSERT_EQUAL_UINT8(0x00, a[2]);
    TEST_ASSERT_EQUAL_UINT8(0x01, a[3]);
    TEST_ASSERT_EQUAL_UINT8(0x00, a[4]);
    TEST_ASSERT_EQUAL_UINT8(0x01, a[5]);
    TEST_ASSERT_EQUAL_UINT8(60, a[9]);
    TEST_ASSERT_EQUAL_UINT8(0x04, a[11]);
    TEST_ASSERT_EQUAL_UINT8(192, a[12]);
    TEST_ASSERT_EQUAL_UINT8(168, a[13]);
    TEST_ASSERT_EQUAL_UINT8(1, a[14]);
    TEST_ASSERT_EQUAL_UINT8(5, a[15]);
}

void test_nxdomain()
{
    embed_u8 q[128], out[256];
    embed_word qlen = make_query(q, 1, "unknown.lan", 1, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_none;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    embed_word n = DnsServerV.n;
    TEST_ASSERT_EQUAL_UINT(qlen, n);
    TEST_ASSERT_EQUAL_UINT8(0x00, out[7]);
    TEST_ASSERT_EQUAL_UINT8(0x03, out[3] & 0x0F);
}

void test_non_a_query_no_error()
{
    embed_u8 q[128], out[256];
    embed_word qlen = make_query(q, 1, "foo.lan", 28, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    embed_word n = DnsServerV.n;
    TEST_ASSERT_EQUAL_UINT(qlen, n);
    TEST_ASSERT_EQUAL_UINT8(0x00, out[7]);
    TEST_ASSERT_EQUAL_UINT8(0x00, out[3] & 0x0F);
}

static char g_seen[128];
static embed_u32 capture_name(const char *name)
{
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_seen), .src = (name), .cap = (EMBED_SIZEOF(g_seen)));
    g_seen[EMBED_SIZEOF(g_seen) - 1] = 0;
    return 0;
}

void test_multilabel_name_reaches_resolver()
{
    embed_u8 q[128], out[256];
    embed_word qlen = make_query(q, 1, "a.b.c.example", 1, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = capture_name;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_STRING("a.b.c.example", g_seen);
}

void test_malformed_guards()
{
    embed_u8 q[128], out[256];
    embed_word qlen = make_query(q, 1, "foo.lan", 1, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = 11;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    DnsServerV.msg.query = EMBED_NULL;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = EMBED_NULL;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = EMBED_NULL;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);

    embed_u8 bad[16] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1};
    DnsServerV.msg.query = bad;
    DnsServerV.msg.qlen = EMBED_SIZEOF(bad);
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);

    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = qlen + 8;
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
}

void test_table_add_lookup_case_insensitive()
{
    DnsServerV.rec.name = "Printer.LAN";
    DnsServerV.rec.a = 192;
    DnsServerV.rec.b = 168;
    DnsServerV.rec.c = 1;
    DnsServerV.rec.d = 10;
    DnsServer.add(protocore_dns_server_span());
    TEST_ASSERT_TRUE(DnsServerV.ok);
    DnsServerV.rec.name = "clock.lan";
    DnsServerV.rec.a = 192;
    DnsServerV.rec.b = 168;
    DnsServerV.rec.c = 1;
    DnsServerV.rec.d = 11;
    DnsServer.add(protocore_dns_server_span());
    TEST_ASSERT_TRUE(DnsServerV.ok);
    DnsServerV.rec.name = "printer.lan";
    DnsServer.lookup(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_HEX32(0xC0A8010Au, DnsServerV.ip);
    DnsServerV.rec.name = "PRINTER.LAN";
    DnsServer.lookup(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_HEX32(0xC0A8010Au, DnsServerV.ip);
    DnsServerV.rec.name = "clock.lan";
    DnsServer.lookup(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_HEX32(0xC0A8010Bu, DnsServerV.ip);
    DnsServerV.rec.name = "absent.lan";
    DnsServer.lookup(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_HEX32(0u, DnsServerV.ip);

    DnsServerV.rec.name = "clock";
    DnsServer.lookup(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_HEX32(0u, DnsServerV.ip);
    DnsServer.clear(protocore_dns_server_span());
    DnsServerV.rec.name = "printer.lan";
    DnsServer.lookup(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_HEX32(0u, DnsServerV.ip);
}

void test_end_to_end_with_table()
{
    DnsServerV.rec.name = "gw.lan";
    DnsServerV.rec.a = 10;
    DnsServerV.rec.b = 0;
    DnsServerV.rec.c = 0;
    DnsServerV.rec.d = 1;
    DnsServer.add(protocore_dns_server_span());
    embed_u8 q[128], out[256];
    embed_word qlen = make_query(q, 0xABCD, "gw.lan", 1, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = protocore_dns_server_resolve; // the built-in table as a DnsResolveFn
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    embed_word n = DnsServerV.n;
    TEST_ASSERT_EQUAL_UINT(qlen + 16, n);
    const embed_u8 *a = out + qlen;
    TEST_ASSERT_EQUAL_UINT8(10, a[12]);
    TEST_ASSERT_EQUAL_UINT8(0, a[13]);
    TEST_ASSERT_EQUAL_UINT8(0, a[14]);
    TEST_ASSERT_EQUAL_UINT8(1, a[15]);
}

static embed_word make_query_labels(embed_u8 *buf, const embed_u8 *label_lens, int nlabels)
{
    static const embed_u8 hdr[12] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (hdr), .bytes = (12));
    embed_word n = 12;
    for (int i = 0; i < nlabels; i++)
    {
        buf[n++] = label_lens[i];
        for (int k = 0; k < label_lens[i]; k++)
        {
            buf[n++] = 'a';
        }
    }
    buf[n++] = 0x00;
    buf[n++] = 0x00;
    buf[n++] = 0x01;
    buf[n++] = 0x00;
    buf[n++] = 0x01;
    return n;
}

void test_dns_opcode_notimp()
{
    embed_u8 q[128], out[256];
    embed_word qlen = make_query(q, 0x2222, "foo.lan", 1, EMBED_FALSE);
    q[2] = (embed_u8)(q[2] | (2u << 3));
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    embed_word n = DnsServerV.n;
    TEST_ASSERT_EQUAL_UINT(12, n);
    TEST_ASSERT_TRUE(out[2] & 0x80);
    TEST_ASSERT_EQUAL_UINT8(0x04, out[3] & 0x0F);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = 8;
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
}

void test_dns_truncated_questions()
{
    embed_u8 out[64];
    embed_u8 hdr_only[12] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    DnsServerV.msg.query = hdr_only;
    DnsServerV.msg.qlen = EMBED_SIZEOF(hdr_only);
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    embed_u8 label_past[15] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x05, 'a', 'b'};
    DnsServerV.msg.query = label_past;
    DnsServerV.msg.qlen = EMBED_SIZEOF(label_past);
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    embed_u8 no_qtype[17] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x03, 'a', 'b', 'c', 0x00};
    DnsServerV.msg.query = no_qtype;
    DnsServerV.msg.qlen = EMBED_SIZEOF(no_qtype);
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
}

void test_dns_oversized_name()
{
    embed_u8 q[320], out[64];
    const embed_u8 dot_overflow[3] = {63, 63, 1};
    embed_word qa = make_query_labels(q, dot_overflow, 3);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qa;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    const embed_u8 char_overflow[3] = {63, 62, 2};
    embed_word qb = make_query_labels(q, char_overflow, 3);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qb;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = EMBED_SIZEOF(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
}

void test_dns_question_exceeds_out_cap()
{
    embed_u8 q[128], out[256];
    embed_word qlen = make_query(q, 1, "foo.lan", 1, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = 20;
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
}

void test_dns_add_and_lookup_guards()
{
    DnsServerV.rec.name = EMBED_NULL;
    DnsServerV.rec.a = 1;
    DnsServerV.rec.b = 2;
    DnsServerV.rec.c = 3;
    DnsServerV.rec.d = 4;
    DnsServer.add(protocore_dns_server_span());
    TEST_ASSERT_FALSE(DnsServerV.ok);
    DnsServerV.rec.name = "";
    DnsServerV.rec.a = 1;
    DnsServerV.rec.b = 2;
    DnsServerV.rec.c = 3;
    DnsServerV.rec.d = 4;
    DnsServer.add(protocore_dns_server_span());
    TEST_ASSERT_FALSE(DnsServerV.ok);
    char toolong[PROTOCORE_DNS_NAME_MAX + 4];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (toolong), .val = (embed_u8)('a'), .bytes = (EMBED_SIZEOF(toolong) - 1));
    toolong[EMBED_SIZEOF(toolong) - 1] = '\0';
    DnsServerV.rec.name = toolong;
    DnsServerV.rec.a = 1;
    DnsServerV.rec.b = 2;
    DnsServerV.rec.c = 3;
    DnsServerV.rec.d = 4;
    DnsServer.add(protocore_dns_server_span());
    TEST_ASSERT_FALSE(DnsServerV.ok);

    char nm[16];
    for (int i = 0; i < PROTOCORE_DNS_SERVER_MAX_RECORDS; i++)
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(nm), .cap = (embed_word)(EMBED_SIZEOF(nm)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("h") - 1u), "h"},
                                                      MMGR_I64,
                                                      {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".lan") - 1u), ".lan"},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        DnsServerV.rec.name = nm;
        DnsServerV.rec.a = 10;
        DnsServerV.rec.b = 0;
        DnsServerV.rec.c = 0;
        DnsServerV.rec.d = (embed_u8)i;
        DnsServer.add(protocore_dns_server_span());
        TEST_ASSERT_TRUE(DnsServerV.ok);
    }
    DnsServerV.rec.name = "overflow.lan";
    DnsServerV.rec.a = 10;
    DnsServerV.rec.b = 0;
    DnsServerV.rec.c = 0;
    DnsServerV.rec.d = 99;
    DnsServer.add(protocore_dns_server_span());
    TEST_ASSERT_FALSE(DnsServerV.ok);
    DnsServerV.rec.name = EMBED_NULL;
    DnsServer.lookup(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_HEX32(0u, DnsServerV.ip);
}

void test_dns_begin_answers_a_query_over_the_wire()
{
    UdpListenerV.port = 53;
    UdpListener.close(protocore_udp_listener_span());
    (void)UdpListenerV.ok;
    protocore_net_host_udp_reset();
    DnsServer.clear(protocore_dns_server_span());
    DnsServerV.rec.name = "gw.lan";
    DnsServerV.rec.a = 192;
    DnsServerV.rec.b = 168;
    DnsServerV.rec.c = 1;
    DnsServerV.rec.d = 1;
    DnsServer.add(protocore_dns_server_span());
    TEST_ASSERT_TRUE(DnsServerV.ok);
    DnsServer.begin(protocore_dns_server_span());
    TEST_ASSERT_TRUE(DnsServerV.ok);

    embed_u8 q[256];
    embed_word qn = make_query(q, 0x1234, "gw.lan", 1, EMBED_TRUE);
    protocore_net_host_udp_deliver(53, "192.168.1.50", 40000, q, (embed_u16)qn);
    UdpListener.poll(protocore_udp_listener_span());

    TEST_ASSERT_EQUAL_size_t(1, protocore_net_host_udp_count());
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    TEST_ASSERT_EQUAL_UINT16(40000, d->dst_port);
    TEST_ASSERT_EQUAL_HEX8(0x12, d->data[0]);
    TEST_ASSERT_EQUAL_HEX8(0x34, d->data[1]);
    TEST_ASSERT_EQUAL_HEX8(0x84, d->data[2] & 0xFC);
    TEST_ASSERT_EQUAL_HEX8(0x01, d->data[7]);

    TEST_ASSERT_EQUAL_UINT8(192, d->data[d->len - 4]);
    TEST_ASSERT_EQUAL_UINT8(168, d->data[d->len - 3]);
    TEST_ASSERT_EQUAL_UINT8(1, d->data[d->len - 2]);
    TEST_ASSERT_EQUAL_UINT8(1, d->data[d->len - 1]);

    protocore_net_host_udp_reset();
    qn = make_query(q, 0x5678, "absent.lan", 1, EMBED_TRUE);
    protocore_net_host_udp_deliver(53, "192.168.1.50", 40000, q, (embed_u16)qn);
    UdpListener.poll(protocore_udp_listener_span());
    TEST_ASSERT_EQUAL_size_t(1, protocore_net_host_udp_count());
    TEST_ASSERT_EQUAL_HEX8(0x03, protocore_net_host_udp_at(0)->data[3] & 0x0F);
    TEST_ASSERT_EQUAL_HEX8(0x00, protocore_net_host_udp_at(0)->data[7]);

    UdpListenerV.port = 53;
    UdpListener.close(protocore_udp_listener_span());
    (void)UdpListenerV.ok;
}
