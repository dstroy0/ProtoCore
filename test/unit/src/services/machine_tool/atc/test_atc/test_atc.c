// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the ATC field-I/O snapshot (services/machine_tool/atc/atc.h).
//
// No standard publishes this snapshot. The ATC specification gives the host platform of the
// controller and its field-I/O API. It gives no JSON document. atc.h states that the shape here
// belongs to this library. Thus the expectations below are PROPERTIES and one published rule.
// RFC 8259 sec 7 requires an escape for a quotation mark and a reverse solidus inside a JSON string.
//
// The main case is test_snapshot_partitions_the_map. An engine reads sensors from "inputs" and
// drivers from "outputs", and that is the purpose of the snapshot. Thus a point in the wrong array,
// or in both, is the important failure.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/machine_tool/atc/atc.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static char g_out[512];

// Two detector inputs and two signal outputs, interleaved so the order in the table is not the
// order in either array.
static AtcPoint g_points[4];
static AtcFieldIo g_io;

static void build_map(void)
{
    g_points[0].name = "det.1";
    g_points[0].is_output = EMBED_FALSE;
    g_points[0].value = 1;
    g_points[1].name = "phase.2.green";
    g_points[1].is_output = EMBED_TRUE;
    g_points[1].value = 0;
    g_points[2].name = "det.2";
    g_points[2].is_output = EMBED_FALSE;
    g_points[2].value = 0;
    g_points[3].name = "phase.4.red";
    g_points[3].is_output = EMBED_TRUE;
    g_points[3].value = 255;
    g_io.points = g_points;
    g_io.count = 4;
}

// Each point appears once, in the array its direction names, in table order. An input is a sensor
// the engine reads; an output is a driver it sets.
void test_snapshot_partitions_the_map(void)
{
    build_map();
    const embed_word n = protocore_atc_snapshot_json(&g_io, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_STRING("{\"inputs\":["
                             "{\"name\":\"det.1\",\"value\":1},"
                             "{\"name\":\"det.2\",\"value\":0}"
                             "],\"outputs\":["
                             "{\"name\":\"phase.2.green\",\"value\":0},"
                             "{\"name\":\"phase.4.red\",\"value\":255}"
                             "]}",
                             g_out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX), n);
}

// A map with no points still gives a correct snapshot of two empty arrays, and not an error.
void test_snapshot_of_an_empty_map(void)
{
    AtcFieldIo empty = {EMBED_NULL, 0};
    const embed_word n = protocore_atc_snapshot_json(&empty, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_STRING("{\"inputs\":[],\"outputs\":[]}", g_out);
    TEST_ASSERT_EQUAL_UINT(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX), n);
}

// A map of one direction leaves the other array empty, and keeps its brackets.
void test_snapshot_of_one_direction(void)
{
    AtcPoint only[1];
    only[0].name = "det.1";
    only[0].is_output = EMBED_FALSE;
    only[0].value = 7;
    AtcFieldIo io = {only, 1};
    (void)protocore_atc_snapshot_json(&io, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_STRING("{\"inputs\":[{\"name\":\"det.1\",\"value\":7}],\"outputs\":[]}", g_out);
}

// RFC 8259 sec 7: inside a JSON string, the quotation mark and the reverse solidus must have an
// escape. Sec 7 gives "\\" as the short form of a lone reverse solidus. A point name with either
// must not break the document that a consumer parses.
void test_point_names_are_json_escaped(void)
{
    AtcPoint p[1];
    p[0].name = "a\"b\\c";
    p[0].is_output = EMBED_FALSE;
    p[0].value = 0;
    AtcFieldIo io = {p, 1};
    (void)protocore_atc_snapshot_json(&io, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_STRING("{\"inputs\":[{\"name\":\"a\\\"b\\\\c\",\"value\":0}],\"outputs\":[]}", g_out);
}

// The value is an 8-bit point: a bit reads 0 or 1, a byte reads 0..255, and each renders as plain
// decimal digits with no leading zero.
void test_value_range(void)
{
    static const embed_u8 V[] = {0, 1, 9, 10, 99, 100, 254, 255};
    for (embed_word i = 0; i < EMBED_SIZEOF(V) / EMBED_SIZEOF(V[0]); i++)
    {
        AtcPoint p[1];
        p[0].name = "v";
        p[0].is_output = EMBED_FALSE;
        p[0].value = V[i];
        AtcFieldIo io = {p, 1};
        (void)protocore_atc_snapshot_json(&io, g_out, EMBED_SIZEOF(g_out));

        char want[64];
        char digits[4];
        embed_word d = 0;
        embed_u8 v = V[i];
        do
        {
            digits[d++] = (char)('0' + (v % 10u));
            v = (embed_u8)(v / 10u);
        } while (v);
        embed_word w = 0;
        const char *head = "{\"inputs\":[{\"name\":\"v\",\"value\":";
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (want), .src = (head),
                   .bytes = (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (head), .cap = MMGR_CARCER_MAX)));
        w = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (head), .cap = MMGR_CARCER_MAX);
        while (d)
        {
            want[w++] = digits[--d];
        }
        const char *tail = "}],\"outputs\":[]}";
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (want + w), .src = (tail),
                   .bytes = (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (tail), .cap = MMGR_CARCER_MAX) + 1));
        TEST_ASSERT_EQUAL_STRING(want, g_out);
    }
}

// A buffer too small for the whole document reports 0, and not a part of a snapshot. Half a JSON
// object does not parse, and a consumer would take it for a transport error.
void test_snapshot_refuses_a_short_buffer(void)
{
    build_map();
    const embed_word full = protocore_atc_snapshot_json(&g_io, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_TRUE(full > 0);

    char small[16];
    TEST_ASSERT_EQUAL_UINT(0u, protocore_atc_snapshot_json(&g_io, small, EMBED_SIZEOF(small)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_atc_snapshot_json(&g_io, g_out, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_atc_snapshot_json(&g_io, EMBED_NULL, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_atc_snapshot_json(EMBED_NULL, g_out, EMBED_SIZEOF(g_out)));
}

// A buffer of exactly the document's length plus its NUL succeeds, and one octet less does not.
void test_snapshot_buffer_boundary(void)
{
    build_map();
    const embed_word full = protocore_atc_snapshot_json(&g_io, g_out, EMBED_SIZEOF(g_out));

    char exact[256];
    TEST_ASSERT_TRUE(full + 1 <= EMBED_SIZEOF(exact));
    TEST_ASSERT_EQUAL_UINT(full, protocore_atc_snapshot_json(&g_io, exact, full + 1));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_atc_snapshot_json(&g_io, exact, full));
}

// A command drives an output by name, and the getter reads back exactly the value of the command.
void test_set_output_then_get(void)
{
    build_map();
    embed_bool found = EMBED_FALSE;

    TEST_ASSERT_EQUAL_UINT8(0u, protocore_atc_get(&g_io, "phase.2.green", &found));
    TEST_ASSERT_TRUE(found);

    TEST_ASSERT_TRUE(protocore_atc_set_output(&g_io, "phase.2.green", 1));
    TEST_ASSERT_EQUAL_UINT8(1u, protocore_atc_get(&g_io, "phase.2.green", &found));
    TEST_ASSERT_TRUE(found);

    TEST_ASSERT_TRUE(protocore_atc_set_output(&g_io, "phase.2.green", 200));
    TEST_ASSERT_EQUAL_UINT8(200u, protocore_atc_get(&g_io, "phase.2.green", &found));

    // The set is visible in the snapshot the engine reads back.
    (void)protocore_atc_snapshot_json(&g_io, g_out, EMBED_SIZEOF(g_out));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (g_out), .cap = MMGR_CARCER_MAX,
        .other = ("{\"name\":\"phase.2.green\",\"value\":200}"), .other_cap = MMGR_CARCER_MAX)));
}

// An input is a sensor, and not a driver. Thus a command to an input changes nothing.
void test_set_output_refuses_an_input(void)
{
    build_map();
    TEST_ASSERT_FALSE(protocore_atc_set_output(&g_io, "det.1", 0));

    embed_bool found = EMBED_FALSE;
    TEST_ASSERT_EQUAL_UINT8(1u, protocore_atc_get(&g_io, "det.1", &found)); // unchanged
    TEST_ASSERT_TRUE(found);
}

// A name that is not in the map reads as absent, and not as the value zero. The found flag of the
// getter tells the two apart.
void test_unknown_point(void)
{
    build_map();
    embed_bool found = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT8(0u, protocore_atc_get(&g_io, "nope", &found));
    TEST_ASSERT_FALSE(found);

    TEST_ASSERT_FALSE(protocore_atc_set_output(&g_io, "nope", 1));

    // The getter finds a point with the value zero.
    found = EMBED_FALSE;
    TEST_ASSERT_EQUAL_UINT8(0u, protocore_atc_get(&g_io, "det.2", &found));
    TEST_ASSERT_TRUE(found);
}

// A name matches only whole and with its case. A prefix of a point name is a different point.
void test_names_match_whole(void)
{
    build_map();
    embed_bool found = EMBED_TRUE;
    (void)protocore_atc_get(&g_io, "det", &found);
    TEST_ASSERT_FALSE(found);

    found = EMBED_TRUE;
    (void)protocore_atc_get(&g_io, "det.1.extra", &found);
    TEST_ASSERT_FALSE(found);

    found = EMBED_TRUE;
    (void)protocore_atc_get(&g_io, "DET.1", &found);
    TEST_ASSERT_FALSE(found);
}

// The found flag is optional; a caller that does not want it passes EMBED_NULL and still gets the value.
void test_get_without_the_found_flag(void)
{
    build_map();
    TEST_ASSERT_EQUAL_UINT8(1u, protocore_atc_get(&g_io, "det.1", EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT8(0u, protocore_atc_get(&g_io, "nope", EMBED_NULL));
}

// The accessors report an absent map or an absent name, and do not read through it.
void test_accessors_refuse_missing_arguments(void)
{
    build_map();
    embed_bool found = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT8(0u, protocore_atc_get(EMBED_NULL, "det.1", &found));
    TEST_ASSERT_FALSE(found);

    found = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT8(0u, protocore_atc_get(&g_io, EMBED_NULL, &found));
    TEST_ASSERT_FALSE(found);

    TEST_ASSERT_FALSE(protocore_atc_set_output(EMBED_NULL, "phase.2.green", 1));
    TEST_ASSERT_FALSE(protocore_atc_set_output(&g_io, EMBED_NULL, 1));
}

// Each call refuses a map with a count and no points.
void test_a_map_without_points_is_refused(void)
{
    AtcFieldIo io = {EMBED_NULL, 2};
    embed_bool found = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT(0u, protocore_atc_snapshot_json(&io, g_out, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT8(0u, protocore_atc_get(&io, "det.1", &found));
    TEST_ASSERT_FALSE(found);
    TEST_ASSERT_FALSE(protocore_atc_set_output(&io, "phase.2.green", 1));
}

// A point without a name renders as an empty name, and no lookup finds it.
void test_a_point_without_a_name(void)
{
    AtcPoint p[2];
    p[0].name = EMBED_NULL;
    p[0].is_output = EMBED_TRUE;
    p[0].value = 7;
    p[1].name = "out.1";
    p[1].is_output = EMBED_TRUE;
    p[1].value = 0;
    AtcFieldIo io = {p, 2};
    embed_bool found = EMBED_FALSE;

    TEST_ASSERT_TRUE(protocore_atc_snapshot_json(&io, g_out, EMBED_SIZEOF(g_out)) > 0u);
    TEST_ASSERT_EQUAL_STRING(
        "{\"inputs\":[],\"outputs\":[{\"name\":\"\",\"value\":7},{\"name\":\"out.1\",\"value\":0}]}", g_out);
    TEST_ASSERT_TRUE(protocore_atc_set_output(&io, "out.1", 1));
    TEST_ASSERT_EQUAL_UINT8(1u, protocore_atc_get(&io, "out.1", &found));
    TEST_ASSERT_TRUE(found);
}
