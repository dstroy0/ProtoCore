// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IPsec policy and SA databases (services/system/esp/ipsec_db.h).
//
// RFC 4301 sec 4.4.1 makes the SPD an ORDERED list, which the lookup matches against a packet's selectors. The first
// entry that matches decides PROTECT, BYPASS or DISCARD, and the lookup reads no later entry. Sec 4.4.4.1 makes a
// packet with no match a discard.
//
// The main case is `test_rfc4301_spd_is_ordered_first_match`. That order is the whole security posture of the stack. A
// lookup that returned any match other than the earliest would silently bypass traffic that a policy above it protects.
//
// The SAD side is the SPI-keyed lookup of sec 4.4.2. RFC 4303 sec 3.3.3 fixes the outbound sequence number at 1 for the
// first packet, and forbids a cycle.

#include "memoria_operor/memoria_operor.h"
#include "services/system/esp/ipsec_db/ipsec_db.h"

#include <unity.h>

static embed_u8 ipsec_db_work[16]; // the borrow an entry takes; IpsecDb never reads it

static embed_u8 esp_work[16]; // the borrow an entry takes; Esp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// Big-endian IPv4 octets, the form RFC 4301 selectors and packets both carry.
static void v4(embed_u8 out[4], embed_u8 a, embed_u8 b, embed_u8 c, embed_u8 d)
{
    out[0] = a;
    out[1] = b;
    out[2] = c;
    out[3] = d;
}

// A selector over one IPv4 source range, one destination range, any protocol and any port.
static void sel_v4(IpsecSelector *s, const embed_u8 *src_lo, const embed_u8 *src_hi, const embed_u8 *dst_lo,
                   const embed_u8 *dst_hi, embed_u8 proto)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (s), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*s)));
    s->addr_len = 4;
    s->ip_protocol = proto;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s->src_lo), .src = (src_lo), .bytes = (4));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s->src_hi), .src = (src_hi), .bytes = (4));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s->dst_lo), .src = (dst_lo), .bytes = (4));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s->dst_hi), .src = (dst_hi), .bytes = (4));
    s->src_port_lo = 0;
    s->src_port_hi = 65535;
    s->dst_port_lo = 0;
    s->dst_port_hi = 65535;
}

// The main case: three policies whose selectors overlap, matched in the order of their adds. 10.0.0.5 falls inside all
// three ranges. Thus only the first may answer for it. Without the order, the lookup would hand back BYPASS or DISCARD
// for traffic that the first policy protects.
void test_rfc4301_spd_is_ordered_first_match(void)
{
    embed_u8 any_lo[4];
    embed_u8 any_hi[4];
    embed_u8 host_lo[4];
    embed_u8 host_hi[4];
    embed_u8 net_lo[4];
    embed_u8 net_hi[4];
    v4(any_lo, 0, 0, 0, 0);
    v4(any_hi, 255, 255, 255, 255);
    v4(host_lo, 10, 0, 0, 5);
    v4(host_hi, 10, 0, 0, 5);
    v4(net_lo, 10, 0, 0, 0);
    v4(net_hi, 10, 0, 0, 255);

    IpsecSpd spd;
    IpsecDbV.protocore_ipsec_spd_init_args.spd = &spd;
    IpsecDb.protocore_ipsec_spd_init(ipsec_db_work);
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)spd.count);

    IpsecSelector host;
    IpsecSelector net;
    IpsecSelector any;
    sel_v4(&host, host_lo, host_hi, any_lo, any_hi, 0);
    sel_v4(&net, net_lo, net_hi, any_lo, any_hi, 0);
    sel_v4(&any, any_lo, any_hi, any_lo, any_hi, 0);

    IpsecDbV.protocore_ipsec_spd_add_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_add_args.sel = &host;
    IpsecDbV.protocore_ipsec_spd_add_args.action = IPSEC_ACTION_PROTECT;
    IpsecDbV.protocore_ipsec_spd_add_args.sa_spi = 0xAAAA1111u;
    IpsecDb.protocore_ipsec_spd_add(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    IpsecDbV.protocore_ipsec_spd_add_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_add_args.sel = &net;
    IpsecDbV.protocore_ipsec_spd_add_args.action = IPSEC_ACTION_BYPASS;
    IpsecDbV.protocore_ipsec_spd_add_args.sa_spi = 0;
    IpsecDb.protocore_ipsec_spd_add(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    IpsecDbV.protocore_ipsec_spd_add_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_add_args.sel = &any;
    IpsecDbV.protocore_ipsec_spd_add_args.action = IPSEC_ACTION_DISCARD;
    IpsecDbV.protocore_ipsec_spd_add_args.sa_spi = 0;
    IpsecDb.protocore_ipsec_spd_add(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    TEST_ASSERT_EQUAL_UINT32(3, (embed_u32)spd.count);

    embed_u8 src[4];
    embed_u8 dst[4];
    v4(dst, 192, 168, 1, 1);
    IpsecFlow flow = {4, 6, src, dst, 1024, 443};

    v4(src, 10, 0, 0, 5); // matches all three: the first wins
    IpsecDbV.protocore_ipsec_spd_lookup_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_lookup_args.flow = &flow;
    IpsecDb.protocore_ipsec_spd_lookup(ipsec_db_work);
    const IpsecPolicy *p = IpsecDbV.ptr;
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_EQUAL_INT(IPSEC_ACTION_PROTECT, (int)p->action);
    TEST_ASSERT_EQUAL_HEX32(0xAAAA1111u, p->sa_spi);

    v4(src, 10, 0, 0, 6); // matches the /24 and the catch-all
    IpsecDbV.protocore_ipsec_spd_lookup_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_lookup_args.flow = &flow;
    IpsecDb.protocore_ipsec_spd_lookup(ipsec_db_work);
    p = IpsecDbV.ptr;
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_EQUAL_INT(IPSEC_ACTION_BYPASS, (int)p->action);

    v4(src, 172, 16, 0, 1); // only the catch-all
    IpsecDbV.protocore_ipsec_spd_lookup_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_lookup_args.flow = &flow;
    IpsecDb.protocore_ipsec_spd_lookup(ipsec_db_work);
    p = IpsecDbV.ptr;
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_EQUAL_INT(IPSEC_ACTION_DISCARD, (int)p->action);
}

// sec 4.4.4.1: with no policy matching, the lookup names none and the caller drops the packet.
void test_spd_lookup_reports_no_match(void)
{
    embed_u8 lo[4];
    embed_u8 hi[4];
    v4(lo, 10, 0, 0, 0);
    v4(hi, 10, 0, 0, 255);

    IpsecSpd spd;
    IpsecDbV.protocore_ipsec_spd_init_args.spd = &spd;
    IpsecDb.protocore_ipsec_spd_init(ipsec_db_work);
    IpsecSelector s;
    sel_v4(&s, lo, hi, lo, hi, 0);
    IpsecDbV.protocore_ipsec_spd_add_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_add_args.sel = &s;
    IpsecDbV.protocore_ipsec_spd_add_args.action = IPSEC_ACTION_PROTECT;
    IpsecDbV.protocore_ipsec_spd_add_args.sa_spi = 1;
    IpsecDb.protocore_ipsec_spd_add(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);

    embed_u8 src[4];
    embed_u8 dst[4];
    v4(src, 10, 0, 1, 1); // outside the /24
    v4(dst, 10, 0, 0, 1);
    IpsecFlow flow = {4, 6, src, dst, 1, 1};
    IpsecDbV.protocore_ipsec_spd_lookup_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_lookup_args.flow = &flow;
    IpsecDb.protocore_ipsec_spd_lookup(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.ptr);

    // An empty SPD matches nothing at all.
    IpsecSpd empty;
    IpsecDbV.protocore_ipsec_spd_init_args.spd = &empty;
    IpsecDb.protocore_ipsec_spd_init(ipsec_db_work);
    v4(src, 10, 0, 0, 1);
    IpsecDbV.protocore_ipsec_spd_lookup_args.spd = &empty;
    IpsecDbV.protocore_ipsec_spd_lookup_args.flow = &flow;
    IpsecDb.protocore_ipsec_spd_lookup(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.ptr);
}

// sec 4.4.1.1: a selector's address and port fields are inclusive ranges. Thus both endpoints match
// and the value just outside does not. The protocol is "any" when zero.
void test_selector_ranges_are_inclusive(void)
{
    embed_u8 slo[4];
    embed_u8 shi[4];
    embed_u8 dlo[4];
    embed_u8 dhi[4];
    v4(slo, 10, 0, 0, 10);
    v4(shi, 10, 0, 0, 20);
    v4(dlo, 192, 168, 0, 0);
    v4(dhi, 192, 168, 0, 255);

    IpsecSelector s;
    sel_v4(&s, slo, shi, dlo, dhi, 6); // TCP only
    s.src_port_lo = 1000;
    s.src_port_hi = 2000;
    s.dst_port_lo = 443;
    s.dst_port_hi = 443;

    embed_u8 src[4];
    embed_u8 dst[4];
    v4(src, 10, 0, 0, 15);
    v4(dst, 192, 168, 0, 7);
    IpsecFlow f = {4, 6, src, dst, 1500, 443};
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);

    v4(src, 10, 0, 0, 10); // the low endpoint
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    v4(src, 10, 0, 0, 20); // the high endpoint
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    v4(src, 10, 0, 0, 9); // one below
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    v4(src, 10, 0, 0, 21); // one above
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);

    v4(src, 10, 0, 0, 15);
    f.src_port = 1000;
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    f.src_port = 2000;
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    f.src_port = 999;
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    f.src_port = 2001;
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);

    f.src_port = 1500;
    f.dst_port = 444;
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    f.dst_port = 443;

    f.ip_protocol = 17; // UDP against a TCP-only selector
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    s.ip_protocol = 0; // "any" matches every protocol
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
}

// An address range compares whole addresses, and not octets. 10.0.1.255 is above 10.0.2.0 in no order, and a v4 flow
// never matches a v6 selector.
void test_selector_compares_whole_addresses_and_families(void)
{
    embed_u8 slo[4];
    embed_u8 shi[4];
    embed_u8 any_lo[4];
    embed_u8 any_hi[4];
    v4(slo, 10, 0, 1, 0);
    v4(shi, 10, 0, 2, 0);
    v4(any_lo, 0, 0, 0, 0);
    v4(any_hi, 255, 255, 255, 255);

    IpsecSelector s;
    sel_v4(&s, slo, shi, any_lo, any_hi, 0);

    embed_u8 src[4];
    embed_u8 dst[4];
    v4(dst, 1, 1, 1, 1);
    IpsecFlow f = {4, 6, src, dst, 1, 1};

    v4(src, 10, 0, 1, 255); // inside: below 10.0.2.0 as a whole address
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    v4(src, 10, 0, 2, 1); // outside: above the high endpoint
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    v4(src, 10, 0, 0, 255); // outside: below the low endpoint
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);

    // An IPv6-length flow cannot match an IPv4 selector.
    v4(src, 10, 0, 1, 1);
    embed_u8 src6[16] = {0};
    embed_u8 dst6[16] = {0};
    IpsecFlow f6 = {16, 6, src6, dst6, 1, 1};
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f6;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);

    // A selector whose address length is neither 4 nor 16 names no family.
    IpsecSelector bad = s;
    bad.addr_len = 8;
    IpsecFlow f8 = {8, 6, src, dst, 1, 1};
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &bad;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f8;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
}

// An IPv6 selector compares all sixteen octets.
void test_selector_matches_ipv6_ranges(void)
{
    IpsecSelector s;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&s), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(s)));
    s.addr_len = 16;
    s.ip_protocol = 0;
    // 2001:db8:: through 2001:db8::ffff, any destination.
    static const embed_u8 LO[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00};
    static const embed_u8 HI[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    static const embed_u8 ANY_LO[16] = {0};
    static const embed_u8 ANY_HI[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s.src_lo), .src = (LO), .bytes = (16));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s.src_hi), .src = (HI), .bytes = (16));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s.dst_lo), .src = (ANY_LO), .bytes = (16));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (s.dst_hi), .src = (ANY_HI), .bytes = (16));
    s.src_port_hi = 65535;
    s.dst_port_hi = 65535;

    embed_u8 src[16];
    embed_u8 dst[16] = {0};
    IpsecFlow f = {16, 6, src, dst, 0, 0};

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (src), .src = (LO), .bytes = (16));
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (src), .src = (HI), .bytes = (16));
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (src), .src = (HI), .bytes = (16));
    src[13] = 0x01; // 2001:db8::1:ffff, past the high endpoint
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (src), .src = (LO), .bytes = (16));
    src[3] = 0xb7; // 2001:db7::, below the low endpoint
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
}

// The storage of the SPD has a bound. It takes exactly PROTOCORE_IPSEC_SPD_MAX policies, and refuses the next one. It
// does not overwrite an earlier entry of higher priority.
void test_spd_is_bounded(void)
{
    embed_u8 lo[4];
    embed_u8 hi[4];
    v4(lo, 0, 0, 0, 0);
    v4(hi, 255, 255, 255, 255);
    IpsecSelector s;
    sel_v4(&s, lo, hi, lo, hi, 0);

    IpsecSpd spd;
    IpsecDbV.protocore_ipsec_spd_init_args.spd = &spd;
    IpsecDb.protocore_ipsec_spd_init(ipsec_db_work);
    for (unsigned i = 0; i < PROTOCORE_IPSEC_SPD_MAX; i++)
    {
        IpsecDbV.protocore_ipsec_spd_add_args.spd = &spd;
        IpsecDbV.protocore_ipsec_spd_add_args.sel = &s;
        IpsecDbV.protocore_ipsec_spd_add_args.action = IPSEC_ACTION_BYPASS;
        IpsecDbV.protocore_ipsec_spd_add_args.sa_spi = 0;
        IpsecDb.protocore_ipsec_spd_add(ipsec_db_work);
        TEST_ASSERT_TRUE(IpsecDbV.ok);
    }
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_IPSEC_SPD_MAX, (embed_u32)spd.count);
    IpsecDbV.protocore_ipsec_spd_add_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_add_args.sel = &s;
    IpsecDbV.protocore_ipsec_spd_add_args.action = IPSEC_ACTION_BYPASS;
    IpsecDbV.protocore_ipsec_spd_add_args.sa_spi = 0;
    IpsecDb.protocore_ipsec_spd_add(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_IPSEC_SPD_MAX, (embed_u32)spd.count);
}

// RFC 4301 sec 4.4.1.2 builds an SPD entry from the traffic selectors that IKEv2 negotiated. The local TS becomes the
// source range, and the peer TS the destination range. The protocol goes across unchanged.
void test_selector_from_ikev2_traffic_selectors(void)
{
    static const embed_u8 SRC_LO[4] = {10, 0, 0, 0};
    static const embed_u8 SRC_HI[4] = {10, 0, 0, 255};
    static const embed_u8 DST_LO[4] = {192, 168, 1, 0};
    static const embed_u8 DST_HI[4] = {192, 168, 1, 255};

    IkeTrafficSelector tsi;
    IkeTrafficSelector tsr;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&tsi), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(tsi)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&tsr), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(tsr)));
    tsi.ip_protocol = 6;
    tsi.start_port = 0;
    tsi.end_port = 65535;
    tsi.start_addr = SRC_LO;
    tsi.end_addr = SRC_HI;
    tsi.addr_len = 4;
    tsr.ip_protocol = 6;
    tsr.start_port = 443;
    tsr.end_port = 443;
    tsr.start_addr = DST_LO;
    tsr.end_addr = DST_HI;
    tsr.addr_len = 4;

    IpsecSelector s;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.out = &s;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_src = &tsi;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_dst = &tsr;
    IpsecDb.protocore_ipsec_selector_from_ts(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    TEST_ASSERT_EQUAL_UINT8(4, s.addr_len);
    TEST_ASSERT_EQUAL_UINT8(6, s.ip_protocol);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SRC_LO, s.src_lo, 4);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SRC_HI, s.src_hi, 4);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DST_LO, s.dst_lo, 4);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DST_HI, s.dst_hi, 4);
    TEST_ASSERT_EQUAL_UINT16(0, s.src_port_lo);
    TEST_ASSERT_EQUAL_UINT16(65535, s.src_port_hi);
    TEST_ASSERT_EQUAL_UINT16(443, s.dst_port_lo);
    TEST_ASSERT_EQUAL_UINT16(443, s.dst_port_hi);

    // The selector it produced matches traffic inside the negotiated ranges and nothing outside.
    embed_u8 src[4];
    embed_u8 dst[4];
    v4(src, 10, 0, 0, 7);
    v4(dst, 192, 168, 1, 9);
    IpsecFlow f = {4, 6, src, dst, 5000, 443};
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    f.dst_port = 80;
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);

    // Both selectors must name the same address family.
    tsr.addr_len = 16;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.out = &s;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_src = &tsi;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_dst = &tsr;
    IpsecDb.protocore_ipsec_selector_from_ts(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    tsr.addr_len = 4;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.out = EMBED_NULL;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_src = &tsi;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_dst = &tsr;
    IpsecDb.protocore_ipsec_selector_from_ts(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    IpsecDbV.protocore_ipsec_selector_from_ts_args.out = &s;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_src = EMBED_NULL;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_dst = &tsr;
    IpsecDb.protocore_ipsec_selector_from_ts(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    IpsecDbV.protocore_ipsec_selector_from_ts_args.out = &s;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_src = &tsi;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_dst = EMBED_NULL;
    IpsecDb.protocore_ipsec_selector_from_ts(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
}

static const embed_u8 SA_KEY[PROTOCORE_ESP_KEY_LEN] = {1};
static const embed_u8 SA_SALT[PROTOCORE_ESP_SALT_LEN] = {0xde, 0xad, 0xbe, 0xef};

// RFC 4301 sec 4.4.2: the SPI is the key of the SAD. The demux finds the SA of an inbound ESP packet by that key alone.
// SPIs are unique within the database.
void test_rfc4301_sad_is_keyed_by_spi(void)
{
    embed_u8 dst[4];
    v4(dst, 192, 168, 1, 1);

    IpsecSad sad;
    IpsecDbV.protocore_ipsec_sad_init_args.sad = &sad;
    IpsecDb.protocore_ipsec_sad_init(ipsec_db_work);
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)sad.count);
    IpsecDbV.protocore_ipsec_sad_find_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_find_args.spi = 0x1000u;
    IpsecDb.protocore_ipsec_sad_find(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.sa);

    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 0x1000u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_FALSE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    IpsecSaEntry *out = IpsecDbV.sa;
    TEST_ASSERT_NOT_NULL(out);
    TEST_ASSERT_EQUAL_HEX32(0x1000u, out->spi);
    TEST_ASSERT_FALSE(out->inbound);
    TEST_ASSERT_TRUE(out->valid);
    TEST_ASSERT_EQUAL_UINT32(0, out->seq); // no packet issued yet
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SA_KEY, out->key, PROTOCORE_ESP_KEY_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SA_SALT, out->salt, PROTOCORE_ESP_SALT_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(dst, out->dst, 4);

    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 0x2000u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_TRUE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    IpsecSaEntry *in = IpsecDbV.sa;
    TEST_ASSERT_NOT_NULL(in);
    TEST_ASSERT_TRUE(in->inbound);
    TEST_ASSERT_FALSE(in->replay.seen_any); // the anti-replay window starts empty

    IpsecDbV.protocore_ipsec_sad_find_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_find_args.spi = 0x1000u;
    IpsecDb.protocore_ipsec_sad_find(ipsec_db_work);
    TEST_ASSERT_EQUAL_PTR(out, IpsecDbV.sa);
    IpsecDbV.protocore_ipsec_sad_find_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_find_args.spi = 0x2000u;
    IpsecDb.protocore_ipsec_sad_find(ipsec_db_work);
    TEST_ASSERT_EQUAL_PTR(in, IpsecDbV.sa);
    IpsecDbV.protocore_ipsec_sad_find_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_find_args.spi = 0x3000u;
    IpsecDb.protocore_ipsec_sad_find(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.sa);

    // The database refuses a duplicate SPI. Two SAs that answer one demux key would be ambiguous.
    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 0x1000u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_TRUE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.sa);
    TEST_ASSERT_EQUAL_UINT32(2, (embed_u32)sad.count);
}

// An IKE DELETE removes an SA. Its SPI then names nothing, and the entry is free for a new SA.
void test_sad_remove(void)
{
    embed_u8 dst[4];
    v4(dst, 10, 0, 0, 1);
    IpsecSad sad;
    IpsecDbV.protocore_ipsec_sad_init_args.sad = &sad;
    IpsecDb.protocore_ipsec_sad_init(ipsec_db_work);
    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 1u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_FALSE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    TEST_ASSERT_NOT_NULL(IpsecDbV.sa);
    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 2u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_TRUE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    TEST_ASSERT_NOT_NULL(IpsecDbV.sa);

    IpsecDbV.protocore_ipsec_sad_remove_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_remove_args.spi = 1u;
    IpsecDb.protocore_ipsec_sad_remove(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    IpsecDbV.protocore_ipsec_sad_find_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_find_args.spi = 1u;
    IpsecDb.protocore_ipsec_sad_find(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.sa);
    IpsecDbV.protocore_ipsec_sad_find_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_find_args.spi = 2u;
    IpsecDb.protocore_ipsec_sad_find(ipsec_db_work);
    TEST_ASSERT_NOT_NULL(IpsecDbV.sa);
    IpsecDbV.protocore_ipsec_sad_remove_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_remove_args.spi = 1u;
    IpsecDb.protocore_ipsec_sad_remove(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok); // already gone
    IpsecDbV.protocore_ipsec_sad_remove_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_remove_args.spi = 99u;
    IpsecDb.protocore_ipsec_sad_remove(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);

    // The SPI is free again after the delete.
    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 1u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_TRUE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    TEST_ASSERT_NOT_NULL(IpsecDbV.sa);
    IpsecDbV.protocore_ipsec_sad_find_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_find_args.spi = 1u;
    IpsecDb.protocore_ipsec_sad_find(ipsec_db_work);
    TEST_ASSERT_NOT_NULL(IpsecDbV.sa);
}

// The storage of the SAD has a bound, and the SAD refuses the entry past its capacity.
void test_sad_is_bounded(void)
{
    embed_u8 dst[4];
    v4(dst, 10, 0, 0, 1);
    IpsecSad sad;
    IpsecDbV.protocore_ipsec_sad_init_args.sad = &sad;
    IpsecDb.protocore_ipsec_sad_init(ipsec_db_work);
    for (unsigned i = 0; i < PROTOCORE_IPSEC_SAD_MAX; i++)
    {
        IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
        IpsecDbV.protocore_ipsec_sad_add_args.spi = (embed_u32)(i + 1);
        IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
        IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
        IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
        IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
        IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_FALSE;
        IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
        TEST_ASSERT_NOT_NULL(IpsecDbV.sa);
    }
    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 0xFFFFu;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_FALSE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.sa);
    // Every SPI installed is still reachable.
    for (unsigned i = 0; i < PROTOCORE_IPSEC_SAD_MAX; i++)
    {
        IpsecDbV.protocore_ipsec_sad_find_args.sad = &sad;
        IpsecDbV.protocore_ipsec_sad_find_args.spi = (embed_u32)(i + 1);
        IpsecDb.protocore_ipsec_sad_find(ipsec_db_work);
        TEST_ASSERT_NOT_NULL(IpsecDbV.sa);
    }
}

// RFC 4303 sec 3.3.3: the sender's counter starts at 0 when the SA starts. Thus the first packet on a given SA contains
// a sequence number of 1. The sender MUST NOT send a packet that would cause the counter to cycle.
void test_rfc4303_outbound_sequence_starts_at_one_and_never_cycles(void)
{
    embed_u8 dst[4];
    v4(dst, 10, 0, 0, 1);
    IpsecSad sad;
    IpsecDbV.protocore_ipsec_sad_init_args.sad = &sad;
    IpsecDb.protocore_ipsec_sad_init(ipsec_db_work);
    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 7u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_FALSE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    IpsecSaEntry *sa = IpsecDbV.sa;
    TEST_ASSERT_NOT_NULL(sa);

    embed_u32 seq = 0xFFFFFFFFu;
    IpsecDbV.protocore_ipsec_sad_next_seq_args.sa = sa;
    IpsecDbV.protocore_ipsec_sad_next_seq_args.seq_out = &seq;
    IpsecDb.protocore_ipsec_sad_next_seq(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    TEST_ASSERT_EQUAL_HEX32(1u, seq);
    for (embed_u32 expect = 2; expect <= 100; expect++)
    {
        IpsecDbV.protocore_ipsec_sad_next_seq_args.sa = sa;
        IpsecDbV.protocore_ipsec_sad_next_seq_args.seq_out = &seq;
        IpsecDb.protocore_ipsec_sad_next_seq(ipsec_db_work);
        TEST_ASSERT_TRUE(IpsecDbV.ok);
        TEST_ASSERT_EQUAL_HEX32(expect, seq);
    }

    // One short of the wrap issues the last legal number. The next call refuses, and the counter stays where it was.
    // Thus a repeated sequence number can never reach the wire.
    sa->seq = 0xFFFFFFFEu;
    IpsecDbV.protocore_ipsec_sad_next_seq_args.sa = sa;
    IpsecDbV.protocore_ipsec_sad_next_seq_args.seq_out = &seq;
    IpsecDb.protocore_ipsec_sad_next_seq(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, seq);
    seq = 0x5A5A5A5Au;
    IpsecDbV.protocore_ipsec_sad_next_seq_args.sa = sa;
    IpsecDbV.protocore_ipsec_sad_next_seq_args.seq_out = &seq;
    IpsecDb.protocore_ipsec_sad_next_seq(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x5A5A5A5Au, seq); // untouched
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, sa->seq);
    IpsecDbV.protocore_ipsec_sad_next_seq_args.sa = sa;
    IpsecDbV.protocore_ipsec_sad_next_seq_args.seq_out = &seq;
    IpsecDb.protocore_ipsec_sad_next_seq(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok); // still refused
}

// Two SAs count independently: the sequence number belongs to the SA, and not to the database.
void test_sequence_numbers_are_per_sa(void)
{
    embed_u8 dst[4];
    v4(dst, 10, 0, 0, 1);
    IpsecSad sad;
    IpsecDbV.protocore_ipsec_sad_init_args.sad = &sad;
    IpsecDb.protocore_ipsec_sad_init(ipsec_db_work);
    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 1u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_FALSE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    IpsecSaEntry *a = IpsecDbV.sa;
    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 2u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_FALSE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    IpsecSaEntry *b = IpsecDbV.sa;

    embed_u32 sa_seq = 0;
    embed_u32 sb_seq = 0;
    for (embed_u32 i = 1; i <= 5; i++)
    {
        IpsecDbV.protocore_ipsec_sad_next_seq_args.sa = a;
        IpsecDbV.protocore_ipsec_sad_next_seq_args.seq_out = &sa_seq;
        IpsecDb.protocore_ipsec_sad_next_seq(ipsec_db_work);
        TEST_ASSERT_TRUE(IpsecDbV.ok);
        TEST_ASSERT_EQUAL_HEX32(i, sa_seq);
    }
    IpsecDbV.protocore_ipsec_sad_next_seq_args.sa = b;
    IpsecDbV.protocore_ipsec_sad_next_seq_args.seq_out = &sb_seq;
    IpsecDb.protocore_ipsec_sad_next_seq(ipsec_db_work);
    TEST_ASSERT_TRUE(IpsecDbV.ok);
    TEST_ASSERT_EQUAL_HEX32(1u, sb_seq);
    TEST_ASSERT_EQUAL_HEX32(5u, a->seq);
}

// An inbound SA carries its own anti-replay window, which the ESP receive path drives.
void test_inbound_sa_carries_its_replay_window(void)
{
    embed_u8 dst[4];
    v4(dst, 10, 0, 0, 1);
    IpsecSad sad;
    IpsecDbV.protocore_ipsec_sad_init_args.sad = &sad;
    IpsecDb.protocore_ipsec_sad_init(ipsec_db_work);
    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 3u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_TRUE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    IpsecSaEntry *sa = IpsecDbV.sa;
    TEST_ASSERT_NOT_NULL(sa);

    embed_bool esp_ok = Esp.replay_check(esp_work, &sa->replay, 1u);
    TEST_ASSERT_TRUE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &sa->replay, 1u);
    TEST_ASSERT_FALSE(esp_ok);
    esp_ok = Esp.replay_check(esp_work, &sa->replay, 2u);
    TEST_ASSERT_TRUE(esp_ok);

    // A second inbound SA's window is independent of the first's.
    IpsecDbV.protocore_ipsec_sad_add_args.sad = &sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 4u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_TRUE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    IpsecSaEntry *other = IpsecDbV.sa;
    TEST_ASSERT_NOT_NULL(other);
    esp_ok = Esp.replay_check(esp_work, &other->replay, 1u);
    TEST_ASSERT_TRUE(esp_ok);
}

// The call reports null arguments, and does not follow them.
void test_null_arguments_are_refused(void)
{
    embed_u8 lo[4];
    v4(lo, 0, 0, 0, 0);
    IpsecSelector s;
    sel_v4(&s, lo, lo, lo, lo, 0);
    IpsecSpd spd;
    IpsecDbV.protocore_ipsec_spd_init_args.spd = &spd;
    IpsecDb.protocore_ipsec_spd_init(ipsec_db_work);
    IpsecSad sad;
    IpsecDbV.protocore_ipsec_sad_init_args.sad = &sad;
    IpsecDb.protocore_ipsec_sad_init(ipsec_db_work);

    IpsecDbV.protocore_ipsec_spd_add_args.spd = EMBED_NULL;
    IpsecDbV.protocore_ipsec_spd_add_args.sel = &s;
    IpsecDbV.protocore_ipsec_spd_add_args.action = IPSEC_ACTION_BYPASS;
    IpsecDbV.protocore_ipsec_spd_add_args.sa_spi = 0;
    IpsecDb.protocore_ipsec_spd_add(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    IpsecDbV.protocore_ipsec_spd_add_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_add_args.sel = EMBED_NULL;
    IpsecDbV.protocore_ipsec_spd_add_args.action = IPSEC_ACTION_BYPASS;
    IpsecDbV.protocore_ipsec_spd_add_args.sa_spi = 0;
    IpsecDb.protocore_ipsec_spd_add(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    IpsecDbV.protocore_ipsec_spd_lookup_args.spd = EMBED_NULL;
    IpsecDbV.protocore_ipsec_spd_lookup_args.flow = EMBED_NULL;
    IpsecDb.protocore_ipsec_spd_lookup(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.ptr);
    IpsecDbV.protocore_ipsec_selector_match_args.sel = EMBED_NULL;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = EMBED_NULL;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = EMBED_NULL;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);

    embed_u8 dst[4];
    v4(dst, 10, 0, 0, 1);
    IpsecDbV.protocore_ipsec_sad_add_args.sad = EMBED_NULL;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 1u;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = 4;
    IpsecDbV.protocore_ipsec_sad_add_args.key = SA_KEY;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = SA_SALT;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_FALSE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.sa);
    IpsecDbV.protocore_ipsec_sad_find_args.sad = EMBED_NULL;
    IpsecDbV.protocore_ipsec_sad_find_args.spi = 1u;
    IpsecDb.protocore_ipsec_sad_find(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.sa);
    IpsecDbV.protocore_ipsec_sad_remove_args.sad = EMBED_NULL;
    IpsecDbV.protocore_ipsec_sad_remove_args.spi = 1u;
    IpsecDb.protocore_ipsec_sad_remove(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
    embed_u32 seq = 0;
    IpsecDbV.protocore_ipsec_sad_next_seq_args.sa = EMBED_NULL;
    IpsecDbV.protocore_ipsec_sad_next_seq_args.seq_out = &seq;
    IpsecDb.protocore_ipsec_sad_next_seq(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);

    // A flow with no address octets cannot match anything.
    IpsecFlow f = {4, 6, EMBED_NULL, EMBED_NULL, 0, 0};
    IpsecDbV.protocore_ipsec_selector_match_args.sel = &s;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = &f;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
}

static embed_bool from_ts(const IkeTrafficSelector *ts_src, const IkeTrafficSelector *ts_dst, IpsecSelector *out)
{
    IpsecDbV.protocore_ipsec_selector_from_ts_args.out = out;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_src = ts_src;
    IpsecDbV.protocore_ipsec_selector_from_ts_args.ts_dst = ts_dst;
    IpsecDb.protocore_ipsec_selector_from_ts(ipsec_db_work);
    return IpsecDbV.ok;
}

// A pair of traffic selectors that does not agree, or that has no address, gives no selector. The protocol 0 is each
// protocol. Thus the other side of the pair names the protocol.
void test_selector_from_a_pair_that_does_not_agree(void)
{
    static const embed_u8 LO[16] = {10, 0, 0, 0};
    static const embed_u8 HI[16] = {10, 0, 0, 255};
    const IkeTrafficSelector good = {.ts_type = IKE_TS_IPV4_ADDR_RANGE,
                                     .ip_protocol = 6u,
                                     .end_port = 65535u,
                                     .start_addr = LO,
                                     .end_addr = HI,
                                     .addr_len = 4u};
    IpsecSelector out;
    TEST_ASSERT_TRUE(from_ts(&good, &good, &out));

    IkeTrafficSelector other = good;
    other.ts_type = IKE_TS_IPV6_ADDR_RANGE;
    TEST_ASSERT_FALSE(from_ts(&good, &other, &out));
    other = good;
    other.addr_len = 5u;
    TEST_ASSERT_FALSE(from_ts(&other, &other, &out));
    other = good;
    other.start_addr = EMBED_NULL;
    TEST_ASSERT_FALSE(from_ts(&good, &other, &out));
    TEST_ASSERT_FALSE(from_ts(&other, &good, &out));
    other = good;
    other.end_addr = EMBED_NULL;
    TEST_ASSERT_FALSE(from_ts(&good, &other, &out));
    TEST_ASSERT_FALSE(from_ts(&other, &good, &out));
    other = good;
    other.ip_protocol = 17u;
    TEST_ASSERT_FALSE(from_ts(&good, &other, &out));
    other.ip_protocol = 0u;
    TEST_ASSERT_TRUE(from_ts(&good, &other, &out));
    TEST_ASSERT_EQUAL_UINT8(6u, out.ip_protocol);
    TEST_ASSERT_TRUE(from_ts(&other, &good, &out));
    TEST_ASSERT_EQUAL_UINT8(6u, out.ip_protocol);

    IkeTrafficSelector six = good;
    six.ts_type = IKE_TS_IPV6_ADDR_RANGE;
    six.addr_len = 16u;
    TEST_ASSERT_TRUE(from_ts(&six, &six, &out));
    TEST_ASSERT_EQUAL_UINT8(16u, out.addr_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(HI, out.dst_hi, 16);
}

static embed_bool matches(const IpsecSelector *sel, const IpsecFlow *flow)
{
    IpsecDbV.protocore_ipsec_selector_match_args.sel = sel;
    IpsecDbV.protocore_ipsec_selector_match_args.flow = flow;
    IpsecDb.protocore_ipsec_selector_match(ipsec_db_work);
    return IpsecDbV.ok;
}

// A flow to a destination outside the range, and a flow with no source or no destination, match no selector. An SPD
// lookup with no flow gives no policy.
void test_a_flow_outside_the_destinations_matches_nothing(void)
{
    static const embed_u8 LO[4] = {10, 0, 0, 0};
    static const embed_u8 HI[4] = {10, 0, 0, 255};
    static const embed_u8 IN[4] = {10, 0, 0, 7};
    static const embed_u8 OUTSIDE[4] = {10, 0, 1, 0};
    static IpsecSpd spd;
    IpsecSelector sel;
    sel_v4(&sel, LO, HI, LO, HI, 0u);
    IpsecFlow flow = {.addr_len = 4u, .ip_protocol = 6u, .src = IN, .dst = IN, .src_port = 1u, .dst_port = 2u};
    TEST_ASSERT_TRUE(matches(&sel, &flow));
    flow.dst = OUTSIDE;
    TEST_ASSERT_FALSE(matches(&sel, &flow));
    flow.dst = EMBED_NULL;
    TEST_ASSERT_FALSE(matches(&sel, &flow));
    flow.dst = IN;
    flow.src = EMBED_NULL;
    TEST_ASSERT_FALSE(matches(&sel, &flow));

    IpsecDbV.protocore_ipsec_spd_init_args.spd = &spd;
    IpsecDb.protocore_ipsec_spd_init(ipsec_db_work);
    IpsecDbV.protocore_ipsec_spd_lookup_args.spd = &spd;
    IpsecDbV.protocore_ipsec_spd_lookup_args.flow = EMBED_NULL;
    IpsecDb.protocore_ipsec_spd_lookup(ipsec_db_work);
    TEST_ASSERT_NULL(IpsecDbV.ptr);
    IpsecDbV.protocore_ipsec_spd_init_args.spd = EMBED_NULL;
    IpsecDb.protocore_ipsec_spd_init(ipsec_db_work);
    IpsecDbV.protocore_ipsec_sad_init_args.sad = EMBED_NULL;
    IpsecDb.protocore_ipsec_sad_init(ipsec_db_work);
}

static const IpsecSaEntry *sad_add(IpsecSad *sad, const embed_u8 *dst, embed_u8 addr_len, const embed_u8 *key,
                                   const embed_u8 *salt)
{
    IpsecDbV.protocore_ipsec_sad_add_args.sad = sad;
    IpsecDbV.protocore_ipsec_sad_add_args.spi = 0x100u + (embed_u32)sad->count;
    IpsecDbV.protocore_ipsec_sad_add_args.dst = dst;
    IpsecDbV.protocore_ipsec_sad_add_args.addr_len = addr_len;
    IpsecDbV.protocore_ipsec_sad_add_args.key = key;
    IpsecDbV.protocore_ipsec_sad_add_args.salt = salt;
    IpsecDbV.protocore_ipsec_sad_add_args.inbound = EMBED_FALSE;
    IpsecDb.protocore_ipsec_sad_add(ipsec_db_work);
    return IpsecDbV.sa;
}

// An SA with no address, no key or no salt, or with an address of a wrong length, does not go into the database. An SA
// for an IPv6 peer does.
void test_an_sa_with_a_part_missing_is_refused(void)
{
    static const embed_u8 PEER[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static IpsecSad sad;
    IpsecDbV.protocore_ipsec_sad_init_args.sad = &sad;
    IpsecDb.protocore_ipsec_sad_init(ipsec_db_work);
    TEST_ASSERT_NULL(sad_add(&sad, EMBED_NULL, 4u, SA_KEY, SA_SALT));
    TEST_ASSERT_NULL(sad_add(&sad, PEER, 4u, EMBED_NULL, SA_SALT));
    TEST_ASSERT_NULL(sad_add(&sad, PEER, 4u, SA_KEY, EMBED_NULL));
    TEST_ASSERT_NULL(sad_add(&sad, PEER, 5u, SA_KEY, SA_SALT));
    TEST_ASSERT_EQUAL_UINT(0u, sad.count);
    const IpsecSaEntry *const sa = sad_add(&sad, PEER, 16u, SA_KEY, SA_SALT);
    TEST_ASSERT_NOT_NULL(sa);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PEER, sa->dst, 16);
    IpsecDbV.protocore_ipsec_sad_next_seq_args.sa = &sad.entries[0];
    IpsecDbV.protocore_ipsec_sad_next_seq_args.seq_out = EMBED_NULL;
    IpsecDb.protocore_ipsec_sad_next_seq(ipsec_db_work);
    TEST_ASSERT_FALSE(IpsecDbV.ok);
}
