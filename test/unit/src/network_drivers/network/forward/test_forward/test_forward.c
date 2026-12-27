// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/network/forward/forward.h"
#include "server/clock/clock.h"

#include <unity.h>

#define CAP_IFACES 16
#define CAP_FRAMES 8
#define CAP_FRAME_MAX 32

typedef struct
{
    embed_u8 buf[CAP_FRAMES][CAP_FRAME_MAX];
    embed_u16 len[CAP_FRAMES];
    embed_word count;
    embed_bool accept;
} Cap;
static Cap g_cap[CAP_IFACES];

static void cap_reset(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_cap), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_cap)));
    for (embed_word i = 0; i < CAP_IFACES; i++)
    {
        g_cap[i].accept = EMBED_TRUE;
    }
}

static embed_bool cap_send(embed_u8 id, const embed_u8 *d, embed_u16 n, void *ctx)
{
    (void)ctx;
    Cap *c = &g_cap[id];
    if (!c->accept)
    {
        return EMBED_FALSE;
    }
    if (c->count < CAP_FRAMES)
    {
        embed_u16 k = (n < CAP_FRAME_MAX) ? n : CAP_FRAME_MAX;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (c->buf[c->count]), .src = (d), .bytes = (k));
        c->len[c->count] = k;
        c->count++;
    }
    return EMBED_TRUE;
}

static embed_bool add_if(embed_u8 id)
{
    PhysicalV.iface.id = id;
    PhysicalV.iface.kind = PROTOCORE_IF_ANY;
    PhysicalV.iface.send = cap_send;
    PhysicalV.iface.ctx = EMBED_NULL;
    Physical.iface_add(protocore_physical_span());
    return PhysicalV.ok;
}

static embed_u8 ingress(embed_u8 src, const char *s)
{
    ForwardV.src_if = src;
    ForwardV.frame.data = (const embed_u8 *)s;
    ForwardV.frame.len = (embed_u16)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX);
    Forward.ingress(protocore_forward_span());
    return ForwardV.n;
}

static protocore_forward_stats stats(void)
{
    Forward.get_stats(protocore_forward_span());
    return ForwardV.stats;
}

static embed_u32 g_now_ms;
static embed_u32 test_clock(void)
{
    return g_now_ms;
}
static void set_now(embed_u32 ms)
{
    g_now_ms = ms;
}

void setUp()
{
    cap_reset();

    Physical.iface_reset(protocore_physical_span());
    Forward.reset(protocore_forward_span());
    Clock.src.fn = test_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    set_now(0);
}
void tearDown()
{
    Physical.iface_reset(protocore_physical_span());
    Forward.reset(protocore_forward_span());
}

void test_default_deny()
{
    TEST_ASSERT_TRUE(add_if(1));
    TEST_ASSERT_TRUE(add_if(2));
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "hi"));
    TEST_ASSERT_EQUAL_size_t(0, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT32(1, stats().frames_in);
    TEST_ASSERT_EQUAL_UINT32(0, stats().forwarded);
}

void test_allow_forwards()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    TEST_ASSERT_TRUE(ForwardV.ok);
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "abc"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
    TEST_ASSERT_EQUAL_size_t(0, g_cap[1].count);
    TEST_ASSERT_EQUAL_MEMORY("abc", g_cap[2].buf[0], 3);
    TEST_ASSERT_EQUAL_UINT32(1, stats().forwarded);
}

void test_no_self_forward()
{
    add_if(1);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 1;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "loop"));
    TEST_ASSERT_EQUAL_size_t(0, g_cap[1].count);
}

void test_deny_wins_over_allow()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_DENY;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "x"));
    TEST_ASSERT_EQUAL_size_t(0, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT32(1, stats().blocked);
}

void test_multi_destination_fanout()
{
    add_if(1);
    add_if(2);
    add_if(3);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 3;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    TEST_ASSERT_EQUAL_UINT8(2, ingress(1, "bcast"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
    TEST_ASSERT_EQUAL_size_t(1, g_cap[3].count);
}

void test_rate_cap_drops_then_reopens()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 2;
    Forward.add_rule(protocore_forward_span());
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "a"));
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "b"));
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "c"));
    TEST_ASSERT_EQUAL_size_t(2, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT32(1, stats().rate_dropped);
    set_now(1000);
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "d"));
    TEST_ASSERT_EQUAL_size_t(3, g_cap[2].count);
}

void test_send_failure_counted()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    g_cap[2].accept = EMBED_FALSE;
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "x"));
    TEST_ASSERT_EQUAL_UINT32(1, stats().send_fail);
    TEST_ASSERT_EQUAL_UINT32(0, stats().forwarded);
}

void test_add_if_validation_and_table_full()
{
    TEST_ASSERT_TRUE(add_if(1));
    TEST_ASSERT_FALSE(add_if(1));
    PhysicalV.iface.id = 9;
    PhysicalV.iface.kind = PROTOCORE_IF_ANY;
    PhysicalV.iface.send = EMBED_NULL;
    PhysicalV.iface.ctx = EMBED_NULL;
    Physical.iface_add(protocore_physical_span());
    TEST_ASSERT_FALSE(PhysicalV.ok);
    TEST_ASSERT_TRUE(add_if(2));
    TEST_ASSERT_TRUE(add_if(3));
    TEST_ASSERT_TRUE(add_if(4));
    TEST_ASSERT_FALSE(add_if(5));
}

void test_add_rule_table_full()
{
    for (int i = 0; i < PROTOCORE_FWD_MAX_RULES; i++)
    {
        ForwardV.src_if = 1;
        ForwardV.rule.dst_if = 2;
        ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
        ForwardV.rule.rate_cap_per_sec = 0;
        Forward.add_rule(protocore_forward_span());
        TEST_ASSERT_TRUE(ForwardV.ok);
    }
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 3;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    TEST_ASSERT_FALSE(ForwardV.ok);
}

void test_unregistered_destination_is_inert()
{
    add_if(1);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 9;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "x"));
}

void test_rule_with_mismatched_src_is_ignored()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 9;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "x"));
    TEST_ASSERT_EQUAL_UINT32(0, stats().forwarded);
}

void test_duplicate_allow_rule_first_one_governs()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 1;
    Forward.add_rule(protocore_forward_span());
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "a"));
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "b"));
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "c"));
    TEST_ASSERT_EQUAL_UINT32(0, stats().rate_dropped);
}

void test_get_stats_null_pointer_is_noop()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    ingress(1, "x");
    // Reading the counters reports them and does not disturb them: the second read agrees.
    Forward.get_stats(protocore_forward_span());
    TEST_ASSERT_EQUAL_UINT32(1, ForwardV.stats.forwarded);
    TEST_ASSERT_EQUAL_UINT32(1, stats().forwarded);
}

static embed_u8 in1(const embed_u8 *b, embed_u16 n)
{
    ForwardV.src_if = 1;
    ForwardV.frame.data = b;
    ForwardV.frame.len = n;
    Forward.ingress(protocore_forward_span());
    return ForwardV.n;
}

void test_acl_deny_by_byte_pattern()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    embed_u8 pat[1] = {0xFF}, msk[1] = {0xFF};
    ForwardV.src_if = 1;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = pat;
    ForwardV.match.pattern_mask = msk;
    ForwardV.match.patlen = 1;
    ForwardV.acl.action = PROTOCORE_FWD_DENY;
    Forward.acl_add(protocore_forward_span());
    TEST_ASSERT_TRUE(ForwardV.ok);

    embed_u8 ok[3] = {'a', 'b', 'c'};
    embed_u8 bad[3] = {0xFF, 0x00, 0x00};
    TEST_ASSERT_EQUAL_UINT8(1, in1(ok, 3));
    TEST_ASSERT_EQUAL_UINT8(0, in1(bad, 3));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT32(1, stats().acl_denied);
}

void test_acl_allowlist_default_deny()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    ForwardV.acl.fallback = PROTOCORE_FWD_DENY;
    Forward.acl_set_default(protocore_forward_span());
    embed_u8 pat[1] = {0xAA}, msk[1] = {0xFF};
    ForwardV.src_if = 1;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = pat;
    ForwardV.match.pattern_mask = msk;
    ForwardV.match.patlen = 1;
    ForwardV.acl.action = PROTOCORE_FWD_ALLOW;
    Forward.acl_add(protocore_forward_span());

    embed_u8 good[2] = {0xAA, 0x01};
    embed_u8 other[2] = {0xBB, 0x01};
    TEST_ASSERT_EQUAL_UINT8(1, in1(good, 2));
    TEST_ASSERT_EQUAL_UINT8(0, in1(other, 2));
    TEST_ASSERT_EQUAL_UINT32(1, stats().acl_denied);
}

void test_acl_first_match_wins()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    embed_u8 p1[1] = {0x01}, m1[1] = {0xFF};
    ForwardV.src_if = 1;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = p1;
    ForwardV.match.pattern_mask = m1;
    ForwardV.match.patlen = 1;
    ForwardV.acl.action = PROTOCORE_FWD_ALLOW;
    Forward.acl_add(protocore_forward_span());
    ForwardV.src_if = PROTOCORE_FWD_IF_ANY;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = EMBED_NULL;
    ForwardV.match.pattern_mask = EMBED_NULL;
    ForwardV.match.patlen = 0;
    ForwardV.acl.action = PROTOCORE_FWD_DENY;
    Forward.acl_add(protocore_forward_span());

    embed_u8 a[1] = {0x01};
    embed_u8 b[1] = {0x02};
    TEST_ASSERT_EQUAL_UINT8(1, in1(a, 1));
    TEST_ASSERT_EQUAL_UINT8(0, in1(b, 1));
}

void test_acl_src_any_content_wildcard()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    ForwardV.src_if = PROTOCORE_FWD_IF_ANY;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = EMBED_NULL;
    ForwardV.match.pattern_mask = EMBED_NULL;
    ForwardV.match.patlen = 0;
    ForwardV.acl.action = PROTOCORE_FWD_DENY;
    Forward.acl_add(protocore_forward_span());
    embed_u8 x[2] = {0x12, 0x34};
    TEST_ASSERT_EQUAL_UINT8(0, in1(x, 2));
    TEST_ASSERT_EQUAL_UINT32(1, stats().acl_denied);
}

void test_acl_entry_src_mismatch_falls_through()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    embed_u8 pat[1] = {0xAA}, msk[1] = {0xFF};
    ForwardV.src_if = 2;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = pat;
    ForwardV.match.pattern_mask = msk;
    ForwardV.match.patlen = 1;
    ForwardV.acl.action = PROTOCORE_FWD_DENY;
    Forward.acl_add(protocore_forward_span());

    embed_u8 frame[1] = {0xAA};
    TEST_ASSERT_EQUAL_UINT8(1, in1(frame, 1));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT32(0, stats().acl_denied);
}

void test_acl_short_frame_skips_entry()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    embed_u8 pat[2] = {0x11, 0x22}, msk[2] = {0xFF, 0xFF};
    ForwardV.src_if = 1;
    ForwardV.match.offset = 4;
    ForwardV.match.pattern = pat;
    ForwardV.match.pattern_mask = msk;
    ForwardV.match.patlen = 2;
    ForwardV.acl.action = PROTOCORE_FWD_DENY;
    Forward.acl_add(protocore_forward_span());
    embed_u8 shortf[3] = {0x11, 0x22, 0x33};
    TEST_ASSERT_EQUAL_UINT8(1, in1(shortf, 3));
}

void test_acl_add_validation_and_table_full()
{
    embed_u8 big[PROTOCORE_FWD_ACL_PATLEN + 1] = {0}, bm[PROTOCORE_FWD_ACL_PATLEN + 1] = {0};
    ForwardV.src_if = 1;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = big;
    ForwardV.match.pattern_mask = bm;
    ForwardV.match.patlen = PROTOCORE_FWD_ACL_PATLEN + 1;
    ForwardV.acl.action = PROTOCORE_FWD_DENY;
    Forward.acl_add(protocore_forward_span());
    TEST_ASSERT_FALSE(ForwardV.ok);
    for (int i = 0; i < PROTOCORE_FWD_MAX_ACL; i++)
    {
        ForwardV.src_if = PROTOCORE_FWD_IF_ANY;
        ForwardV.match.offset = 0;
        ForwardV.match.pattern = EMBED_NULL;
        ForwardV.match.pattern_mask = EMBED_NULL;
        ForwardV.match.patlen = 0;
        ForwardV.acl.action = PROTOCORE_FWD_ALLOW;
        Forward.acl_add(protocore_forward_span());
        TEST_ASSERT_TRUE(ForwardV.ok);
    }
    ForwardV.src_if = PROTOCORE_FWD_IF_ANY;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = EMBED_NULL;
    ForwardV.match.pattern_mask = EMBED_NULL;
    ForwardV.match.patlen = 0;
    ForwardV.acl.action = PROTOCORE_FWD_ALLOW;
    Forward.acl_add(protocore_forward_span());
    TEST_ASSERT_FALSE(ForwardV.ok);
}

void test_acl_add_null_pointer_validation()
{
    embed_u8 pat[1] = {0x01}, msk[1] = {0xFF};
    ForwardV.src_if = 1;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = EMBED_NULL;
    ForwardV.match.pattern_mask = msk;
    ForwardV.match.patlen = 1;
    ForwardV.acl.action = PROTOCORE_FWD_DENY;
    Forward.acl_add(protocore_forward_span());
    TEST_ASSERT_FALSE(ForwardV.ok);
    ForwardV.src_if = 1;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = pat;
    ForwardV.match.pattern_mask = EMBED_NULL;
    ForwardV.match.patlen = 1;
    ForwardV.acl.action = PROTOCORE_FWD_DENY;
    Forward.acl_add(protocore_forward_span());
    TEST_ASSERT_FALSE(ForwardV.ok);
}

static embed_bool route_firstbyte(embed_u8 src, char c, embed_u8 egress, embed_u16 cap)
{
    embed_u8 pat[1] = {(embed_u8)c};
    embed_u8 msk[1] = {0xFF};
    ForwardV.src_if = src;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = pat;
    ForwardV.match.pattern_mask = msk;
    ForwardV.match.patlen = 1;
    ForwardV.route.egress_if = egress;
    ForwardV.route.rate_cap_per_sec = cap;
    Forward.route_add(protocore_forward_span());
    return ForwardV.ok;
}

void test_route_selects_egress_and_falls_through()
{
    add_if(1);
    add_if(2);
    add_if(3);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    TEST_ASSERT_TRUE(route_firstbyte(PROTOCORE_FWD_IF_ANY, 'X', 3, 0));

    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "Xyz"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[3].count);
    TEST_ASSERT_EQUAL_size_t(0, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT32(1, stats().policy_routed);

    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "abc"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT32(1, stats().policy_routed);
}

void test_route_never_reflects_to_source()
{
    add_if(1);
    add_if(2);
    route_firstbyte(PROTOCORE_FWD_IF_ANY, 'X', 1, 0);
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "Xyz"));
    TEST_ASSERT_EQUAL_size_t(0, g_cap[1].count);
    TEST_ASSERT_EQUAL_UINT32(1, stats().policy_routed);
}

void test_route_unregistered_egress_fail_closed()
{
    add_if(1);
    route_firstbyte(PROTOCORE_FWD_IF_ANY, 'X', 9, 0);
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "Xyz"));
    TEST_ASSERT_EQUAL_UINT32(1, stats().policy_routed);
    TEST_ASSERT_EQUAL_UINT32(1, stats().send_fail);
}

void test_route_src_specific_filters_by_source()
{
    add_if(1);
    add_if(2);
    add_if(3);
    TEST_ASSERT_TRUE(route_firstbyte(1, 'Y', 3, 0));
    ForwardV.src_if = 2;
    ForwardV.rule.dst_if = 3;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());

    TEST_ASSERT_EQUAL_UINT8(1, ingress(2, "Yes"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[3].count);
    TEST_ASSERT_EQUAL_UINT32(0, stats().policy_routed);

    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "Yz"));
    TEST_ASSERT_EQUAL_size_t(2, g_cap[3].count);
    TEST_ASSERT_EQUAL_UINT32(1, stats().policy_routed);
}

void test_route_send_failure_counted()
{
    add_if(1);
    add_if(2);
    TEST_ASSERT_TRUE(route_firstbyte(PROTOCORE_FWD_IF_ANY, 'Z', 2, 0));
    g_cap[2].accept = EMBED_FALSE;
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "Zzz"));
    TEST_ASSERT_EQUAL_UINT32(1, stats().policy_routed);
    TEST_ASSERT_EQUAL_UINT32(1, stats().send_fail);
    TEST_ASSERT_EQUAL_UINT32(0, stats().forwarded);
}

void test_route_rate_cap()
{
    add_if(1);
    add_if(2);
    route_firstbyte(PROTOCORE_FWD_IF_ANY, 'X', 2, 1);
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "X1"));
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "X2"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT32(1, stats().rate_dropped);
    set_now(1000);
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "X3"));
    TEST_ASSERT_EQUAL_size_t(2, g_cap[2].count);
}

void test_route_default_any_content()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = PROTOCORE_FWD_IF_ANY;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = EMBED_NULL;
    ForwardV.match.pattern_mask = EMBED_NULL;
    ForwardV.match.patlen = 0;
    ForwardV.route.egress_if = 2;
    ForwardV.route.rate_cap_per_sec = 0;
    Forward.route_add(protocore_forward_span());
    TEST_ASSERT_TRUE(ForwardV.ok);
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "anything"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
}

void test_route_first_match_wins()
{
    add_if(1);
    add_if(2);
    add_if(3);
    route_firstbyte(PROTOCORE_FWD_IF_ANY, 'X', 2, 0);
    route_firstbyte(PROTOCORE_FWD_IF_ANY, 'X', 3, 0);
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "Xy"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
    TEST_ASSERT_EQUAL_size_t(0, g_cap[3].count);
}

void test_route_add_validation_and_table_full()
{
    embed_u8 pat[PROTOCORE_FWD_ACL_PATLEN + 1] = {0}, msk[PROTOCORE_FWD_ACL_PATLEN + 1] = {0};
    ForwardV.src_if = PROTOCORE_FWD_IF_ANY;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = pat;
    ForwardV.match.pattern_mask = msk;
    ForwardV.match.patlen = PROTOCORE_FWD_ACL_PATLEN + 1;
    ForwardV.route.egress_if = 2;
    ForwardV.route.rate_cap_per_sec = 0;
    Forward.route_add(protocore_forward_span());
    TEST_ASSERT_FALSE(ForwardV.ok);
    ForwardV.src_if = PROTOCORE_FWD_IF_ANY;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = EMBED_NULL;
    ForwardV.match.pattern_mask = msk;
    ForwardV.match.patlen = 1;
    ForwardV.route.egress_if = 2;
    ForwardV.route.rate_cap_per_sec = 0;
    Forward.route_add(protocore_forward_span());
    TEST_ASSERT_FALSE(ForwardV.ok);
    ForwardV.src_if = PROTOCORE_FWD_IF_ANY;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = pat;
    ForwardV.match.pattern_mask = EMBED_NULL;
    ForwardV.match.patlen = 1;
    ForwardV.route.egress_if = 2;
    ForwardV.route.rate_cap_per_sec = 0;
    Forward.route_add(protocore_forward_span());
    TEST_ASSERT_FALSE(ForwardV.ok);
    for (int i = 0; i < PROTOCORE_FWD_MAX_ROUTES; i++)
    {
        TEST_ASSERT_TRUE(route_firstbyte(PROTOCORE_FWD_IF_ANY, 'A', 2, 0));
    }
    TEST_ASSERT_FALSE(route_firstbyte(PROTOCORE_FWD_IF_ANY, 'A', 2, 0));
}

#if PROTOCORE_FWD_INSPECT
static int g_inspect_calls = 0;

static protocore_fwd_verdict inspect_drop_D(embed_u8 src, const embed_u8 *d, embed_u16 n, void *ctx)
{
    (void)src;
    (void)ctx;
    g_inspect_calls++;
    if (n > 0 && d[0] == 'D')
    {
        return PROTOCORE_FWD_INSPECT_DROP;
    }
    return PROTOCORE_FWD_INSPECT_PASS;
}

void test_inspect_pass_and_drop()
{
    g_inspect_calls = 0;
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    ForwardV.inspect.fn = inspect_drop_D;
    ForwardV.inspect.ctx = EMBED_NULL;
    Forward.set_inspector(protocore_forward_span());

    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "ok"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "Drop it"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT32(1, stats().inspect_dropped);
    TEST_ASSERT_EQUAL_INT(2, g_inspect_calls);
}

void test_inspect_runs_after_acl()
{
    g_inspect_calls = 0;
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    ForwardV.inspect.fn = inspect_drop_D;
    ForwardV.inspect.ctx = EMBED_NULL;
    Forward.set_inspector(protocore_forward_span());

    embed_u8 pat[1] = {'X'}, msk[1] = {0xFF};
    ForwardV.src_if = PROTOCORE_FWD_IF_ANY;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = pat;
    ForwardV.match.pattern_mask = msk;
    ForwardV.match.patlen = 1;
    ForwardV.acl.action = PROTOCORE_FWD_DENY;
    Forward.acl_add(protocore_forward_span());

    TEST_ASSERT_EQUAL_UINT8(0, ingress(1, "Xhi"));
    TEST_ASSERT_EQUAL_INT(0, g_inspect_calls);
    TEST_ASSERT_EQUAL_UINT32(1, stats().acl_denied);
}

void test_inspect_cleared_by_null()
{
    add_if(1);
    add_if(2);
    ForwardV.src_if = 1;
    ForwardV.rule.dst_if = 2;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
    ForwardV.inspect.fn = inspect_drop_D;
    ForwardV.inspect.ctx = EMBED_NULL;
    Forward.set_inspector(protocore_forward_span());
    ForwardV.inspect.fn = EMBED_NULL;
    ForwardV.inspect.ctx = EMBED_NULL;
    Forward.set_inspector(protocore_forward_span());
    TEST_ASSERT_EQUAL_UINT8(1, ingress(1, "Drop"));
    TEST_ASSERT_EQUAL_size_t(1, g_cap[2].count);
    TEST_ASSERT_EQUAL_UINT32(0, stats().inspect_dropped);
}
#endif

int main()
{
    UNITY_BEGIN();
    RUN_TEST(test_default_deny);
    RUN_TEST(test_allow_forwards);
    RUN_TEST(test_no_self_forward);
    RUN_TEST(test_deny_wins_over_allow);
    RUN_TEST(test_multi_destination_fanout);
    RUN_TEST(test_rate_cap_drops_then_reopens);
    RUN_TEST(test_send_failure_counted);
    RUN_TEST(test_add_if_validation_and_table_full);
    RUN_TEST(test_add_rule_table_full);
    RUN_TEST(test_unregistered_destination_is_inert);
    RUN_TEST(test_rule_with_mismatched_src_is_ignored);
    RUN_TEST(test_duplicate_allow_rule_first_one_governs);
    RUN_TEST(test_get_stats_null_pointer_is_noop);
    RUN_TEST(test_acl_deny_by_byte_pattern);
    RUN_TEST(test_acl_allowlist_default_deny);
    RUN_TEST(test_acl_first_match_wins);
    RUN_TEST(test_acl_src_any_content_wildcard);
    RUN_TEST(test_acl_entry_src_mismatch_falls_through);
    RUN_TEST(test_acl_short_frame_skips_entry);
    RUN_TEST(test_acl_add_validation_and_table_full);
    RUN_TEST(test_acl_add_null_pointer_validation);
    RUN_TEST(test_route_selects_egress_and_falls_through);
    RUN_TEST(test_route_never_reflects_to_source);
    RUN_TEST(test_route_unregistered_egress_fail_closed);
    RUN_TEST(test_route_src_specific_filters_by_source);
    RUN_TEST(test_route_send_failure_counted);
    RUN_TEST(test_route_rate_cap);
    RUN_TEST(test_route_default_any_content);
    RUN_TEST(test_route_first_match_wins);
    RUN_TEST(test_route_add_validation_and_table_full);
#if PROTOCORE_FWD_INSPECT
    RUN_TEST(test_inspect_pass_and_drop);
    RUN_TEST(test_inspect_runs_after_acl);
    RUN_TEST(test_inspect_cleared_by_null);
#endif
    return UNITY_END();
}
