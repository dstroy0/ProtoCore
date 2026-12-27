// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "network_drivers/presentation/http/sse/sse.h"
#include "network_drivers/presentation/presentation.h"
#include "network_drivers/transport/tcp/common/common.h"

#include "network_drivers/transport/tcp/tcp.h"
#include <unity.h>

// The SSE pool, reached through its namespace: set the members a call takes, invoke it, read the
// outcome off the same handle.
static SseConn *sse_alloc(embed_u8 slot, const char *path)
{
    SseV.slot = slot;
    SseV.route.path = path;
    Sse.alloc(protocore_sse_span());
    return SseV.conn;
}

static SseConn *sse_find(embed_u8 slot)
{
    SseV.slot = slot;
    Sse.find(protocore_sse_span());
    return SseV.conn;
}

static void sse_free(embed_u8 slot)
{
    SseV.slot = slot;
    Sse.free(protocore_sse_span());
}

static int sse_format(char *buf, embed_word cap, const char *data, const char *event, const char *event_id)
{
    SseV.out.buf = buf;
    SseV.out.cap = cap;
    SseV.event_args.data = data;
    SseV.event_args.event = event;
    SseV.event_args.event_id = event_id;
    Sse.format(protocore_sse_span());
    return SseV.n;
}

static embed_bool sse_write(SseConn *stream, const char *data, const char *event, const char *event_id)
{
    SseV.stream = stream;
    SseV.event_args.data = data;
    SseV.event_args.event = event;
    SseV.event_args.event_id = event_id;
    Sse.write(protocore_sse_span());
    return SseV.ok;
}

void setUp()
{
    Sse.init(protocore_sse_span());
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = (embed_u8)i;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].pcb = protocore_net_host_pcb();
    }
}

void tearDown()
{
}

void test_sse_pool_size()
{
    TEST_ASSERT_EQUAL(2, MAX_SSE_CONNS);
}

void test_sse_ids_match_indices_after_init()
{
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        TEST_ASSERT_EQUAL(i, (int)protocore_sse_pool[i].protocore_sse_id);
    }
}

void test_sse_all_inactive_after_init()
{
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        TEST_ASSERT_FALSE(protocore_sse_pool[i].active);
    }
}

void test_sse_path_empty_after_init()
{
    for (int i = 0; i < MAX_SSE_CONNS; i++)
    {
        TEST_ASSERT_EQUAL('\0', protocore_sse_pool[i].path[0]);
    }
}

void test_sse_alloc_returns_non_null()
{
    TEST_ASSERT_NOT_NULL(sse_alloc(0, "/events"));
}

void test_sse_alloc_sets_active()
{
    SseConn *sse = sse_alloc(0, "/events");
    TEST_ASSERT_TRUE(sse->active);
}

void test_sse_alloc_sets_slot_id()
{
    SseConn *sse = sse_alloc(0, "/events");
    TEST_ASSERT_EQUAL(0, (int)sse->slot_id);
}

void test_sse_alloc_stores_path()
{
    SseConn *sse = sse_alloc(0, "/sensors");
    TEST_ASSERT_EQUAL_STRING("/sensors", sse->path);
}

void test_sse_alloc_stores_different_paths_per_slot()
{
    SseConn *s0 = sse_alloc(0, "/events");
    SseConn *s1 = sse_alloc(1, "/metrics");
    TEST_ASSERT_EQUAL_STRING("/events", s0->path);
    TEST_ASSERT_EQUAL_STRING("/metrics", s1->path);
}

void test_sse_alloc_path_truncated_to_max()
{

    char long_path[MAX_PATH_LEN + 16];
    long_path[0] = '/';
    for (int i = 1; i < MAX_PATH_LEN + 15; i++)
    {
        long_path[i] = 'x';
    }
    long_path[MAX_PATH_LEN + 15] = '\0';

    SseConn *sse = sse_alloc(0, long_path);
    TEST_ASSERT_NOT_NULL(sse);
    TEST_ASSERT_EQUAL(MAX_PATH_LEN - 1,
                      (int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (sse->path), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL('\0', sse->path[MAX_PATH_LEN - 1]);
}

void test_sse_alloc_pool_full_returns_null()
{
    TEST_ASSERT_NOT_NULL(sse_alloc(0, "/a"));
    TEST_ASSERT_NOT_NULL(sse_alloc(1, "/b"));
    TEST_ASSERT_NULL(sse_alloc(2, "/c"));
}

void test_sse_alloc_sse_id_is_pool_index()
{

    SseConn *s0 = sse_alloc(0, "/a");
    TEST_ASSERT_EQUAL(0, (int)s0->protocore_sse_id);

    SseConn *s1 = sse_alloc(1, "/b");
    TEST_ASSERT_EQUAL(1, (int)s1->protocore_sse_id);
}

void test_sse_find_returns_correct_conn()
{
    SseConn *allocated = sse_alloc(0, "/events");
    SseConn *found = sse_find(0);
    TEST_ASSERT_NOT_NULL(found);
    TEST_ASSERT_EQUAL_PTR(allocated, found);
}

void test_sse_find_returns_null_when_empty()
{
    TEST_ASSERT_NULL(sse_find(0));
}

void test_sse_find_returns_null_for_different_slot()
{
    sse_alloc(0, "/events");
    TEST_ASSERT_NULL(sse_find(1));
}

void test_sse_find_after_both_slots_allocated()
{
    sse_alloc(0, "/a");
    sse_alloc(1, "/b");
    TEST_ASSERT_NOT_NULL(sse_find(0));
    TEST_ASSERT_NOT_NULL(sse_find(1));
}

void test_sse_find_checks_slot_id_not_sse_id()
{

    SseConn *sse = sse_alloc(3, "/x");
    TEST_ASSERT_NULL(sse_find(0));
    TEST_ASSERT_NOT_NULL(sse_find(3));
    TEST_ASSERT_EQUAL_PTR(sse, sse_find(3));
}

void test_sse_free_deactivates_slot()
{
    sse_alloc(0, "/events");
    sse_free(0);
    TEST_ASSERT_FALSE(protocore_sse_pool[0].active);
}

void test_sse_free_restores_sse_id()
{
    sse_alloc(0, "/events");
    sse_free(0);
    TEST_ASSERT_EQUAL(0, (int)protocore_sse_pool[0].protocore_sse_id);
}

void test_sse_free_makes_slot_findable_as_null()
{
    sse_alloc(0, "/events");
    sse_free(0);
    TEST_ASSERT_NULL(sse_find(0));
}

void test_sse_free_clears_path()
{
    sse_alloc(0, "/events");
    sse_free(0);
    TEST_ASSERT_EQUAL('\0', protocore_sse_pool[0].path[0]);
}

void test_sse_free_nop_on_unallocated()
{
    sse_free(2);

    TEST_ASSERT_FALSE(protocore_sse_pool[0].active);
    TEST_ASSERT_FALSE(protocore_sse_pool[1].active);
    TEST_PASS();
}

void test_sse_alloc_after_free_succeeds()
{
    sse_alloc(0, "/events");
    sse_free(0);
    SseConn *sse = sse_alloc(0, "/new");
    TEST_ASSERT_NOT_NULL(sse);
    TEST_ASSERT_TRUE(sse->active);
    TEST_ASSERT_EQUAL_STRING("/new", sse->path);
}

void test_sse_free_only_frees_matching_slot()
{
    sse_alloc(0, "/a");
    sse_alloc(1, "/b");
    sse_free(0);
    TEST_ASSERT_FALSE(protocore_sse_pool[0].active);
    TEST_ASSERT_TRUE(protocore_sse_pool[1].active);
    TEST_ASSERT_EQUAL_STRING("/b", protocore_sse_pool[1].path);
}

void test_sse_write_null_data_returns_false()
{
    SseConn *sse = sse_alloc(0, "/events");
    TEST_ASSERT_FALSE(sse_write(sse, EMBED_NULL, EMBED_NULL, EMBED_NULL));
}

void test_sse_write_returns_false_when_conn_not_active()
{
    SseConn *sse = sse_alloc(0, "/events");
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_FREE);
    TEST_ASSERT_FALSE(sse_write(sse, "hello", EMBED_NULL, EMBED_NULL));
}

void test_sse_write_returns_false_when_pcb_null()
{
    SseConn *sse = sse_alloc(0, "/events");
    conn_pool[0].pcb = EMBED_NULL;
    TEST_ASSERT_FALSE(sse_write(sse, "data", EMBED_NULL, EMBED_NULL));
}

void test_sse_write_data_only_returns_true()
{
    SseConn *sse = sse_alloc(0, "/events");
    TEST_ASSERT_TRUE(sse_write(sse, "hello", EMBED_NULL, EMBED_NULL));
}

void test_sse_write_with_event_returns_true()
{
    SseConn *sse = sse_alloc(0, "/events");
    TEST_ASSERT_TRUE(sse_write(sse, "payload", "update", EMBED_NULL));
}

void test_sse_write_with_id_returns_true()
{
    SseConn *sse = sse_alloc(0, "/events");
    TEST_ASSERT_TRUE(sse_write(sse, "payload", EMBED_NULL, "42"));
}

void test_sse_write_with_all_fields_returns_true()
{
    SseConn *sse = sse_alloc(0, "/events");
    TEST_ASSERT_TRUE(sse_write(sse, "body", "status", "1"));
}

void test_sse_write_does_not_affect_other_slots()
{
    SseConn *s0 = sse_alloc(0, "/a");
    SseConn *s1 = sse_alloc(1, "/b");

    sse_write(s0, "msg", EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_TRUE(s1->active);
    TEST_ASSERT_EQUAL_STRING("/b", s1->path);
    TEST_ASSERT_EQUAL(1, (int)s1->slot_id);
}

void test_http_conn_open_releases_stale_sse_binding()
{
    sse_alloc(0, "/events");
    TEST_ASSERT_NOT_NULL(sse_find(0));
    HttpConnV.slot = 0;
    HttpConn.conn_open(protocore_http_conn_span());
    TEST_ASSERT_NULL(sse_find(0));
}

void test_http_conn_open_leaves_other_slot_sse_binding()
{
    sse_alloc(0, "/events");
    sse_alloc(1, "/metrics");
    HttpConnV.slot = 0;
    HttpConn.conn_open(protocore_http_conn_span());
    TEST_ASSERT_NULL(sse_find(0));
    TEST_ASSERT_NOT_NULL(sse_find(1));
}

void test_sse_format_data_only()
{
    char buf[64];
    int n = sse_format(buf, EMBED_SIZEOF(buf), "hello", EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_STRING("data: hello\n\n", buf);
    TEST_ASSERT_EQUAL((int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("data: hello\n\n"), .cap = MMGR_CARCER_MAX),
                      n);
}

void test_sse_format_event_and_data()
{
    char buf[64];
    int n = sse_format(buf, EMBED_SIZEOF(buf), "payload", "update", EMBED_NULL);
    TEST_ASSERT_EQUAL_STRING("event: update\ndata: payload\n\n", buf);
    TEST_ASSERT_EQUAL((int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("event: update\ndata: payload\n\n"),
                                      .cap = MMGR_CARCER_MAX),
                      n);
}

void test_sse_format_id_and_data()
{
    char buf[64];
    int n = sse_format(buf, EMBED_SIZEOF(buf), "payload", EMBED_NULL, "42");
    TEST_ASSERT_EQUAL_STRING("id: 42\ndata: payload\n\n", buf);
    TEST_ASSERT_EQUAL(
        (int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("id: 42\ndata: payload\n\n"), .cap = MMGR_CARCER_MAX), n);
}

void test_sse_format_all_fields_ordering()
{

    char buf[64];
    int n = sse_format(buf, EMBED_SIZEOF(buf), "body", "status", "1");
    TEST_ASSERT_EQUAL_STRING("event: status\nid: 1\ndata: body\n\n", buf);
    TEST_ASSERT_EQUAL((int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("event: status\nid: 1\ndata: body\n\n"),
                                      .cap = MMGR_CARCER_MAX),
                      n);
}

// WHATWG HTML, Server-sent events: a line end ends a field. Thus each line of the data needs a data field of its own.
// An empty line in the data then ends no event.
void test_sse_format_gives_each_line_its_data_field()
{
    char buf[96];
    TEST_ASSERT_GREATER_THAN_INT(0,
                                 sse_format(buf, EMBED_SIZEOF(buf), "one\ntwo\r\nthree\rfour", EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_STRING("data: one\ndata: two\ndata: three\ndata: four\n\n", buf);
    TEST_ASSERT_GREATER_THAN_INT(0, sse_format(buf, EMBED_SIZEOF(buf), "a\n\nevent: b", EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_STRING("data: a\ndata: \ndata: event: b\n\n", buf);
    TEST_ASSERT_GREATER_THAN_INT(0, sse_format(buf, EMBED_SIZEOF(buf), "end\n", EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_STRING("data: end\ndata: \n\n", buf);
    TEST_ASSERT_GREATER_THAN_INT(0, sse_format(buf, EMBED_SIZEOF(buf), "", EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_EQUAL_STRING("data: \n\n", buf);
}

void test_sse_format_refuses_a_line_end_in_a_name_or_an_id()
{
    char buf[96];
    TEST_ASSERT_EQUAL_INT(0, sse_format(buf, EMBED_SIZEOF(buf), "x", "name\ndata: forged", EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(0, sse_format(buf, EMBED_SIZEOF(buf), "x", EMBED_NULL, "7\rdata: forged"));
}

// Each place of the record where the bytes can run out gives 0. A size one byte larger than the record gives it whole.
void test_sse_format_at_each_size_is_whole_or_nothing()
{
    static const char WHOLE[] = "event: e\nid: 1\ndata: a\ndata: b\n\n";
    char buf[EMBED_SIZEOF(WHOLE)];
    for (embed_word size = 0u; size < EMBED_SIZEOF(WHOLE); size++)
    {
        TEST_ASSERT_EQUAL_INT(0, sse_format(buf, size, "a\nb", "e", "1"));
    }
    TEST_ASSERT_EQUAL_INT((int)EMBED_SIZEOF(WHOLE) - 1, sse_format(buf, EMBED_SIZEOF(WHOLE), "a\nb", "e", "1"));
    TEST_ASSERT_EQUAL_STRING(WHOLE, buf);
}

void test_sse_format_null_data_returns_zero()
{
    char buf[64];
    TEST_ASSERT_EQUAL(0, sse_format(buf, EMBED_SIZEOF(buf), EMBED_NULL, "x", "1"));
}

void test_sse_format_overflow_returns_zero()
{

    char buf[8];
    TEST_ASSERT_EQUAL(0, sse_format(buf, EMBED_SIZEOF(buf), "a-long-payload-value", "an-event", "99"));
}

void test_sse_format_zero_size_returns_zero()
{
    char buf[8];
    TEST_ASSERT_EQUAL(0, sse_format(buf, 0, "data", EMBED_NULL, EMBED_NULL));
}

void test_sse_format_event_prefix_itself_overflows()
{
    char buf[5];
    TEST_ASSERT_EQUAL(0, sse_format(buf, EMBED_SIZEOF(buf), "y", "x", EMBED_NULL));
}

void test_sse_format_event_newline_overflows()
{
    char buf[10];
    TEST_ASSERT_EQUAL(0, sse_format(buf, EMBED_SIZEOF(buf), "unused", "ab", EMBED_NULL));
}

void test_sse_format_id_block_failure_arms()
{
    char a[4];
    TEST_ASSERT_EQUAL(0, sse_format(a, EMBED_SIZEOF(a), "d", EMBED_NULL, "z"));

    char b[7];
    TEST_ASSERT_EQUAL(0, sse_format(b, EMBED_SIZEOF(b), "d", EMBED_NULL, "XYZ"));

    char c[7];
    TEST_ASSERT_EQUAL(0, sse_format(c, EMBED_SIZEOF(c), "d", EMBED_NULL, "XY"));
}

void test_sse_format_data_block_failure_arms()
{
    char a[5];
    TEST_ASSERT_EQUAL(0, sse_format(a, EMBED_SIZEOF(a), "abcdef", EMBED_NULL, EMBED_NULL));

    char b[10];
    TEST_ASSERT_EQUAL(0, sse_format(b, EMBED_SIZEOF(b), "abcdef", EMBED_NULL, EMBED_NULL));

    char c[9];
    TEST_ASSERT_EQUAL(0, sse_format(c, EMBED_SIZEOF(c), "ab", EMBED_NULL, EMBED_NULL));
}

void stress_sse_alloc_free_100_cycles()
{
    for (int i = 0; i < 100; i++)
    {
        SseConn *sse = sse_alloc(0, "/events");
        TEST_ASSERT_NOT_NULL_MESSAGE(sse, "alloc failed");
        TEST_ASSERT_TRUE_MESSAGE(sse->active, "not active");
        TEST_ASSERT_EQUAL_STRING_MESSAGE("/events", sse->path, "path wrong");
        sse_free(0);
        TEST_ASSERT_FALSE_MESSAGE(protocore_sse_pool[0].active, "still active after free");
    }
}

void stress_sse_alloc_free_both_slots_alternating()
{
    for (int cycle = 0; cycle < 50; cycle++)
    {
        SseConn *s0 = sse_alloc(0, "/a");
        SseConn *s1 = sse_alloc(1, "/b");
        TEST_ASSERT_NOT_NULL(s0);
        TEST_ASSERT_NOT_NULL(s1);
        TEST_ASSERT_NULL(sse_alloc(2, "/c"));

        sse_free(1);
        SseConn *s1b = sse_alloc(1, "/new");
        TEST_ASSERT_NOT_NULL(s1b);
        TEST_ASSERT_EQUAL_STRING("/new", s1b->path);

        sse_free(0);
        sse_free(1);
    }
}

void stress_sse_write_100_calls()
{
    SseConn *sse = sse_alloc(0, "/events");
    for (int i = 0; i < 100; i++)
    {
        embed_bool ok = sse_write(sse, "data", "update", "1");
        TEST_ASSERT_TRUE_MESSAGE(ok, "write failed");
    }

    TEST_ASSERT_TRUE(sse->active);
    TEST_ASSERT_EQUAL(0, (int)sse->slot_id);
}

void stress_sse_find_with_full_pool()
{
    SseConn *s0 = sse_alloc(0, "/x");
    SseConn *s1 = sse_alloc(1, "/y");
    for (int i = 0; i < 50; i++)
    {
        TEST_ASSERT_EQUAL_PTR(s0, sse_find(0));
        TEST_ASSERT_EQUAL_PTR(s1, sse_find(1));
        TEST_ASSERT_NULL(sse_find(2));
        TEST_ASSERT_NULL(sse_find(3));
    }
}

void stress_sse_write_slot_isolation()
{
    SseConn *s0 = sse_alloc(0, "/events");
    SseConn *s1 = sse_alloc(1, "/metrics");

    for (int i = 0; i < 50; i++)
    {
        sse_write(s0, "event_data", "update", "123");
    }

    TEST_ASSERT_EQUAL_STRING("/metrics", s1->path);
    TEST_ASSERT_TRUE(s1->active);
    TEST_ASSERT_EQUAL(1, (int)s1->slot_id);
    TEST_ASSERT_EQUAL(1, (int)s1->protocore_sse_id);
}

int main()
{
    UNITY_BEGIN();

    RUN_TEST(test_sse_pool_size);
    RUN_TEST(test_sse_ids_match_indices_after_init);
    RUN_TEST(test_sse_all_inactive_after_init);
    RUN_TEST(test_sse_path_empty_after_init);

    RUN_TEST(test_sse_alloc_returns_non_null);
    RUN_TEST(test_sse_alloc_sets_active);
    RUN_TEST(test_sse_alloc_sets_slot_id);
    RUN_TEST(test_sse_alloc_stores_path);
    RUN_TEST(test_sse_alloc_stores_different_paths_per_slot);
    RUN_TEST(test_sse_alloc_path_truncated_to_max);
    RUN_TEST(test_sse_alloc_pool_full_returns_null);
    RUN_TEST(test_sse_alloc_sse_id_is_pool_index);

    RUN_TEST(test_sse_find_returns_correct_conn);
    RUN_TEST(test_sse_find_returns_null_when_empty);
    RUN_TEST(test_sse_find_returns_null_for_different_slot);
    RUN_TEST(test_sse_find_after_both_slots_allocated);
    RUN_TEST(test_sse_find_checks_slot_id_not_sse_id);

    RUN_TEST(test_sse_free_deactivates_slot);
    RUN_TEST(test_sse_free_restores_sse_id);
    RUN_TEST(test_sse_free_makes_slot_findable_as_null);
    RUN_TEST(test_sse_free_clears_path);
    RUN_TEST(test_sse_free_nop_on_unallocated);
    RUN_TEST(test_sse_alloc_after_free_succeeds);
    RUN_TEST(test_sse_free_only_frees_matching_slot);

    RUN_TEST(test_sse_write_null_data_returns_false);
    RUN_TEST(test_sse_write_returns_false_when_conn_not_active);
    RUN_TEST(test_sse_write_returns_false_when_pcb_null);
    RUN_TEST(test_sse_write_data_only_returns_true);
    RUN_TEST(test_sse_write_with_event_returns_true);
    RUN_TEST(test_sse_write_with_id_returns_true);
    RUN_TEST(test_sse_write_with_all_fields_returns_true);
    RUN_TEST(test_sse_write_does_not_affect_other_slots);

    RUN_TEST(test_http_conn_open_releases_stale_sse_binding);
    RUN_TEST(test_http_conn_open_leaves_other_slot_sse_binding);

    RUN_TEST(test_sse_format_data_only);
    RUN_TEST(test_sse_format_event_and_data);
    RUN_TEST(test_sse_format_id_and_data);
    RUN_TEST(test_sse_format_all_fields_ordering);
    RUN_TEST(test_sse_format_gives_each_line_its_data_field);
    RUN_TEST(test_sse_format_refuses_a_line_end_in_a_name_or_an_id);
    RUN_TEST(test_sse_format_at_each_size_is_whole_or_nothing);
    RUN_TEST(test_sse_format_null_data_returns_zero);
    RUN_TEST(test_sse_format_overflow_returns_zero);
    RUN_TEST(test_sse_format_zero_size_returns_zero);
    RUN_TEST(test_sse_format_event_prefix_itself_overflows);
    RUN_TEST(test_sse_format_event_newline_overflows);
    RUN_TEST(test_sse_format_id_block_failure_arms);
    RUN_TEST(test_sse_format_data_block_failure_arms);

    RUN_TEST(stress_sse_alloc_free_100_cycles);
    RUN_TEST(stress_sse_alloc_free_both_slots_alternating);
    RUN_TEST(stress_sse_write_100_calls);
    RUN_TEST(stress_sse_find_with_full_pool);
    RUN_TEST(stress_sse_write_slot_isolation);

    return UNITY_END();
}
