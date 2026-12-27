// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the lifeline watchdog (server/core/failsafe.h).
//
// No standard governs a software watchdog. Thus each expectation here is one of two kinds. The first
// kind is arithmetic from the module's own definition of overdue, with the derivation beside it. That
// definition reads "the unsigned delta now - last_feed is correct across a millis() rollover". The
// second kind is a property of each implementation: one bit per lifeline, one callback per stuck
// episode, and a feed that arms it again.
//
// The report is the exception. RFC 8259 sec 3 fixes false and
// true as bare literals, and sec 4 fixes the object form.
//
// test_overdue_is_a_wrap_safe_unsigned_delta is the main case. This predicate sends a machine to its
// safe state. The millisecond counter wraps 49.7 days after boot. A signed or clamped comparison then
// reports each lifeline overdue at once. That is a false emergency stop on a correct machine.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/core/failsafe/failsafe.h"

#include <unity.h>

void setUp(void)
{
    Failsafe.reset(protocore_failsafe_span());
}
void tearDown(void)
{
}

static int add(const char *name, embed_u32 deadline_ms, embed_u32 now)
{
    FailsafeV.args.name = name;
    FailsafeV.args.deadline_ms = deadline_ms;
    FailsafeV.args.now = now;
    Failsafe.add(protocore_failsafe_span());
    return FailsafeV.i32;
}

static embed_bool feed(int id, embed_u32 now)
{
    FailsafeV.args.id = id;
    FailsafeV.args.now = now;
    Failsafe.feed(protocore_failsafe_span());
    return FailsafeV.ok;
}

static embed_u32 check(embed_u32 now)
{
    FailsafeV.args.now = now;
    Failsafe.check(protocore_failsafe_span());
    return FailsafeV.breached;
}

static char g_json[512];

static const char *report(embed_u32 now)
{
    FailsafeV.args.now = now;
    FailsafeV.out_args.out = g_json;
    FailsafeV.out_args.cap = EMBED_SIZEOF(g_json);
    Failsafe.json(protocore_failsafe_span());
    return g_json;
}

static int g_fires;
static int g_last_id;
static const char *g_last_name;

static void on_breach(int id, const char *name, void *arg)
{
    (void)arg;
    g_fires++;
    g_last_id = id;
    g_last_name = name;
}

static void install(protocore_failsafe_cb cb)
{
    g_fires = 0;
    g_last_id = -1;
    g_last_name = EMBED_NULL;
    FailsafeV.out_args.cb = cb;
    FailsafeV.out_args.arg = EMBED_NULL;
    Failsafe.on_breach(protocore_failsafe_span());
}

// overdue is (embed_u32)(now - last_feed) > deadline. Thus the gap is the modular difference.
//
//   last_feed = 0xFFFFFFF6 (2^32 - 10), now = 10
//   now - last_feed = 10 - (2^32 - 10) = 20  (mod 2^32)
//
// Thus 20 ms go by across the wrap. The lifeline meets a deadline of 20 exactly and misses 19. A
// comparison of the operands as signed values sees -4294967276 and reports neither.
void test_overdue_is_a_wrap_safe_unsigned_delta(void)
{
    const embed_u32 last = 0xFFFFFFF6u;
    TEST_ASSERT_FALSE(protocore_lifeline_overdue(10u, last, 20u));
    TEST_ASSERT_TRUE(protocore_lifeline_overdue(10u, last, 19u));

    // and away from the wrap, the same rule: equal to the deadline is still fed
    TEST_ASSERT_FALSE(protocore_lifeline_overdue(1100u, 1000u, 100u));
    TEST_ASSERT_TRUE(protocore_lifeline_overdue(1101u, 1000u, 100u));
    TEST_ASSERT_FALSE(protocore_lifeline_overdue(1000u, 1000u, 0u)); // fed this instant
}

// The add arms a lifeline as if it checks in at that moment. Thus a lifeline that boot adds does not
// fire at the first check.
void test_a_lifeline_starts_fed(void)
{
    const int id = add("motor", 100u, 1000u);
    TEST_ASSERT_EQUAL_INT(0, id);
    TEST_ASSERT_EQUAL_HEX32(0u, check(1100u)); // exactly at the deadline
    TEST_ASSERT_EQUAL_HEX32(1u, check(1101u));
}

// A check-in moves the deadline forward from its own moment. The previous check-in has no effect.
void test_a_feed_moves_the_deadline(void)
{
    const int id = add("motor", 100u, 1000u);
    TEST_ASSERT_TRUE(feed(id, 1090u));
    TEST_ASSERT_EQUAL_HEX32(0u, check(1190u));
    TEST_ASSERT_EQUAL_HEX32(1u, check(1191u));
}

// The registry is a fixed table. Thus the add refuses the entry past the last one, and writes nothing.
void test_the_registry_is_bounded(void)
{
    for (int i = 0; i < PROTOCORE_FAILSAFE_MAX_LIFELINES; i++)
    {
        TEST_ASSERT_EQUAL_INT(i, add("line", 100u, 0u));
    }
    TEST_ASSERT_EQUAL_INT(-1, add("one too many", 100u, 0u));
}

// The mask carries one bit per lifeline id. Thus a caller learns which subsystems wedged and not
// only that something did.
void test_check_reports_one_bit_per_lifeline(void)
{
    const int a = add("a", 100u, 0u);
    const int b = add("b", 100u, 0u);
    const int c = add("c", 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(0, a);
    TEST_ASSERT_EQUAL_INT(1, b);
    TEST_ASSERT_EQUAL_INT(2, c);

    TEST_ASSERT_TRUE(feed(b, 200u));
    const embed_u32 mask = check(200u);
    TEST_ASSERT_EQUAL_HEX32((1u << 0), mask); // only a is past its 100 ms
    TEST_ASSERT_EQUAL_HEX32(0u, mask & (1u << 1));
    TEST_ASSERT_EQUAL_HEX32(0u, mask & (1u << 2));
}

// One stuck episode is one alarm. A lifeline that stays wedged keeps its bit set on each check, but it
// does not fire the callback again. Thus the caller goes to its safe state once and not once per tick.
void test_a_breach_fires_once_per_episode(void)
{
    install(on_breach);
    const int id = add("motor", 100u, 0u);
    TEST_ASSERT_EQUAL_HEX32(1u, check(500u));
    TEST_ASSERT_EQUAL_INT(1, g_fires);
    TEST_ASSERT_EQUAL_INT(id, g_last_id);
    TEST_ASSERT_EQUAL_STRING("motor", g_last_name);

    TEST_ASSERT_EQUAL_HEX32(1u, check(600u)); // still stuck, still reported
    TEST_ASSERT_EQUAL_HEX32(1u, check(700u));
    TEST_ASSERT_EQUAL_INT(1, g_fires); // and still one alarm
}

// A check-in ends the episode. Thus the next time it wedges it fires again.
void test_a_feed_rearms_the_callback(void)
{
    install(on_breach);
    const int id = add("motor", 100u, 0u);
    TEST_ASSERT_EQUAL_HEX32(1u, check(500u));
    TEST_ASSERT_EQUAL_INT(1, g_fires);

    TEST_ASSERT_TRUE(feed(id, 500u));
    TEST_ASSERT_EQUAL_HEX32(0u, check(550u));
    TEST_ASSERT_EQUAL_HEX32(1u, check(1000u));
    TEST_ASSERT_EQUAL_INT(2, g_fires);
}

// A feed names a lifeline by id. The module refuses a feed that names no armed lifeline. Thus such a
// feed does not keep a different subsystem alive.
void test_a_feed_names_an_armed_lifeline(void)
{
    const int id = add("motor", 100u, 0u);
    TEST_ASSERT_TRUE(feed(id, 10u));
    TEST_ASSERT_FALSE(feed(-1, 10u));
    TEST_ASSERT_FALSE(feed(PROTOCORE_FAILSAFE_MAX_LIFELINES, 10u));
    TEST_ASSERT_FALSE(feed(id + 1, 10u)); // in range, never armed
}

// RFC 8259 sec 3: false and true are bare literals and are not strings. The report shows each armed
// lifeline with the age from its last check-in and the deadline of its add.
void test_the_report_is_an_rfc8259_object(void)
{
    const int motor = add("motor", 100u, 1000u);
    (void)add("loop", 50u, 1000u);
    TEST_ASSERT_TRUE(feed(motor, 1200u));
    // motor: 1260 - 1200 = 60, inside its 100.  loop: 1260 - 1000 = 260, past its 50.
    TEST_ASSERT_EQUAL_STRING("{\"lifelines\":["
                             "{\"name\":\"motor\",\"overdue\":false,\"age_ms\":60,\"deadline_ms\":100},"
                             "{\"name\":\"loop\",\"overdue\":true,\"age_ms\":260,\"deadline_ms\":50}"
                             "]}",
                             report(1260u));
    TEST_ASSERT_EQUAL_INT((int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_json), .cap = MMGR_CARCER_MAX),
                          FailsafeV.n);
}

// A lifeline without a name reports an empty name.
void test_a_lifeline_without_a_name_reports_an_empty_name(void)
{
    (void)add(EMBED_NULL, 100u, 1000u);
    TEST_ASSERT_EQUAL_STRING("{\"lifelines\":[{\"name\":\"\",\"overdue\":false,\"age_ms\":0,\"deadline_ms\":100}]}",
                             report(1000u));
}

// An empty registry still reports a well-formed object. Thus a panel parses it and does not fail on
// an empty body.
void test_an_empty_registry_still_reports_an_object(void)
{
    TEST_ASSERT_EQUAL_STRING("{\"lifelines\":[]}", report(0u));
}

// A report is always terminated inside the destination, whatever the table holds.
void test_the_report_stays_inside_its_buffer(void)
{
    for (int i = 0; i < PROTOCORE_FAILSAFE_MAX_LIFELINES; i++)
    {
        (void)add("a name long enough to overrun a small destination", 100u, 0u);
    }
    char small[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (small), .val = (embed_u8)('x'), .bytes = (EMBED_SIZEOF(small)));
    FailsafeV.args.now = 500u;
    FailsafeV.out_args.out = small;
    FailsafeV.out_args.cap = EMBED_SIZEOF(small);
    Failsafe.json(protocore_failsafe_span());
    TEST_ASSERT_LESS_THAN_size_t(EMBED_SIZEOF(small),
                                 EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (small), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_INT((int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (small), .cap = MMGR_CARCER_MAX),
                          FailsafeV.n);
}

void test_the_report_refuses_null_and_zero_capacity(void)
{
    (void)add("motor", 100u, 0u);
    char buf[64];
    buf[0] = 'x';
    FailsafeV.args.now = 0u;
    FailsafeV.out_args.out = EMBED_NULL;
    FailsafeV.out_args.cap = EMBED_SIZEOF(buf);
    Failsafe.json(protocore_failsafe_span());
    TEST_ASSERT_EQUAL_INT(0, FailsafeV.n);

    FailsafeV.out_args.out = buf;
    FailsafeV.out_args.cap = 0;
    Failsafe.json(protocore_failsafe_span());
    TEST_ASSERT_EQUAL_INT(0, FailsafeV.n);
    TEST_ASSERT_EQUAL_CHAR('x', buf[0]);
}

// A reset disarms every lifeline and drops the callback. Thus nothing left over from a previous
// configuration can fire.
void test_reset_empties_the_registry_and_drops_the_callback(void)
{
    install(on_breach);
    const int id = add("motor", 100u, 0u);
    Failsafe.reset(protocore_failsafe_span());
    TEST_ASSERT_EQUAL_HEX32(0u, check(100000u));
    TEST_ASSERT_EQUAL_INT(0, g_fires);
    TEST_ASSERT_FALSE(feed(id, 0u));
    TEST_ASSERT_EQUAL_INT(0, add("first again", 100u, 0u)); // the table starts again from entry zero
}
