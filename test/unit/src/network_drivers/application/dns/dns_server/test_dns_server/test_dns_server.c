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

static embed_word make_query(uint8_t *buf, uint16_t id, const char *name, uint16_t qtype, embed_bool rd)
{
    embed_word n = 0;
    buf[n++] = (uint8_t)(id >> 8);
    buf[n++] = (uint8_t)id;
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
                                                             .cap = MMGR_CARCER_MAX, .byte = (uint8_t)('.')));
        embed_word label =
            dot ? (embed_word)(dot - p) : EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (p), .cap = MMGR_CARCER_MAX);
        buf[n++] = (uint8_t)label;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf + n), .src = (p), .bytes = (label));
        n += label;
        p += label;
        if (*p == '.')
        {
            p++;
        }
    }
    buf[n++] = 0x00;
    buf[n++] = (uint8_t)(qtype >> 8);
    buf[n++] = (uint8_t)qtype;
    buf[n++] = 0x00;
    buf[n++] = 0x01;
    return n;
}

static uint32_t resolve_foo(const char *name)
{
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .other = ("foo.lan"), .cap = MMGR_CARCER_MAX,
                        .ci = EMBED_FALSE)) == 0
               ? 0xC0A80105u
               : 0;
}
static uint32_t resolve_none(const char *name)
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
    uint8_t q[128], out[256];
    embed_word qlen = make_query(q, 0x1234, "foo.lan", 1, EMBED_TRUE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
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

    const uint8_t *a = out + qlen;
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
    uint8_t q[128], out[256];
    embed_word qlen = make_query(q, 1, "unknown.lan", 1, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_none;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    embed_word n = DnsServerV.n;
    TEST_ASSERT_EQUAL_UINT(qlen, n);
    TEST_ASSERT_EQUAL_UINT8(0x00, out[7]);
    TEST_ASSERT_EQUAL_UINT8(0x03, out[3] & 0x0F);
}

void test_non_a_query_no_error()
{
    uint8_t q[128], out[256];
    embed_word qlen = make_query(q, 1, "foo.lan", 28, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    embed_word n = DnsServerV.n;
    TEST_ASSERT_EQUAL_UINT(qlen, n);
    TEST_ASSERT_EQUAL_UINT8(0x00, out[7]);
    TEST_ASSERT_EQUAL_UINT8(0x00, out[3] & 0x0F);
}

static char g_seen[128];
static uint32_t capture_name(const char *name)
{
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (g_seen), .src = (name), .cap = (sizeof(g_seen)));
    g_seen[sizeof(g_seen) - 1] = 0;
    return 0;
}

void test_multilabel_name_reaches_resolver()
{
    uint8_t q[128], out[256];
    embed_word qlen = make_query(q, 1, "a.b.c.example", 1, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = capture_name;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_STRING("a.b.c.example", g_seen);
}

void test_malformed_guards()
{
    uint8_t q[128], out[256];
    embed_word qlen = make_query(q, 1, "foo.lan", 1, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = 11;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    DnsServerV.msg.query = NULL;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = NULL;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = NULL;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);

    uint8_t bad[16] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1};
    DnsServerV.msg.query = bad;
    DnsServerV.msg.qlen = sizeof(bad);
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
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
    uint8_t q[128], out[256];
    embed_word qlen = make_query(q, 0xABCD, "gw.lan", 1, EMBED_FALSE);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = protocore_dns_server_resolve; // the built-in table as a DnsResolveFn
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    embed_word n = DnsServerV.n;
    TEST_ASSERT_EQUAL_UINT(qlen + 16, n);
    const uint8_t *a = out + qlen;
    TEST_ASSERT_EQUAL_UINT8(10, a[12]);
    TEST_ASSERT_EQUAL_UINT8(0, a[13]);
    TEST_ASSERT_EQUAL_UINT8(0, a[14]);
    TEST_ASSERT_EQUAL_UINT8(1, a[15]);
}

static embed_word make_query_labels(uint8_t *buf, const uint8_t *label_lens, int nlabels)
{
    static const uint8_t hdr[12] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0};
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
    uint8_t q[128], out[256];
    embed_word qlen = make_query(q, 0x2222, "foo.lan", 1, EMBED_FALSE);
    q[2] = (uint8_t)(q[2] | (2u << 3));
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qlen;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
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
    uint8_t out[64];
    uint8_t hdr_only[12] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    DnsServerV.msg.query = hdr_only;
    DnsServerV.msg.qlen = sizeof(hdr_only);
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    uint8_t label_past[15] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x05, 'a', 'b'};
    DnsServerV.msg.query = label_past;
    DnsServerV.msg.qlen = sizeof(label_past);
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    uint8_t no_qtype[17] = {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x03, 'a', 'b', 'c', 0x00};
    DnsServerV.msg.query = no_qtype;
    DnsServerV.msg.qlen = sizeof(no_qtype);
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
}

void test_dns_oversized_name()
{
    uint8_t q[320], out[64];
    const uint8_t dot_overflow[3] = {63, 63, 1};
    embed_word qa = make_query_labels(q, dot_overflow, 3);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qa;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
    const uint8_t char_overflow[3] = {63, 62, 2};
    embed_word qb = make_query_labels(q, char_overflow, 3);
    DnsServerV.msg.query = q;
    DnsServerV.msg.qlen = qb;
    DnsServerV.ans.ttl = 60;
    DnsServerV.ans.resolve = resolve_foo;
    DnsServerV.msg.out = out;
    DnsServerV.msg.out_cap = sizeof(out);
    DnsServer.build_response(protocore_dns_server_span());
    TEST_ASSERT_EQUAL_UINT(0, DnsServerV.n);
}

void test_dns_question_exceeds_out_cap()
{
    uint8_t q[128], out[256];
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
    DnsServerV.rec.name = NULL;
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
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (toolong), .val = (uint8_t)('a'), .bytes = (sizeof(toolong) - 1));
    toolong[sizeof(toolong) - 1] = '\0';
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
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(nm), .cap = (embed_word)(sizeof(nm)),
                         .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("h") - 1u), "h"},
                                                      MMGR_I64,
                                                      {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(".lan") - 1u), ".lan"},
                                                      MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VI64((int64_t)(i))}, .nvals = 1u));
        DnsServerV.rec.name = nm;
        DnsServerV.rec.a = 10;
        DnsServerV.rec.b = 0;
        DnsServerV.rec.c = 0;
        DnsServerV.rec.d = (uint8_t)i;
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
    DnsServerV.rec.name = NULL;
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

    uint8_t q[256];
    embed_word qn = make_query(q, 0x1234, "gw.lan", 1, EMBED_TRUE);
    protocore_net_host_udp_deliver(53, "192.168.1.50", 40000, q, (uint16_t)qn);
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
    protocore_net_host_udp_deliver(53, "192.168.1.50", 40000, q, (uint16_t)qn);
    UdpListener.poll(protocore_udp_listener_span());
    TEST_ASSERT_EQUAL_size_t(1, protocore_net_host_udp_count());
    TEST_ASSERT_EQUAL_HEX8(0x03, protocore_net_host_udp_at(0)->data[3] & 0x0F);
    TEST_ASSERT_EQUAL_HEX8(0x00, protocore_net_host_udp_at(0)->data[7]);

    UdpListenerV.port = 53;
    UdpListener.close(protocore_udp_listener_span());
    (void)UdpListenerV.ok;
}
