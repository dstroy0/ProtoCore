// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the NTCIP transportation-device object identifiers
// (services/transportation/ntcip/ntcip.h).
//
// The load-bearing case is test_roots_sit_under_the_nema_enterprise_arc. Two registries fix that
// prefix: RFC 2578 sec 4 defines iso(1).org(3).dod(6).internet(1).private(4).enterprises(1), giving
// 1.3.6.1.4.1, and the IANA Private Enterprise Number registry assigns 1206 to the National
// Electrical Manufacturers Association (NEMA). An OID that does not start with those arcs is not
// addressing an NTCIP device at all, whatever the rest of it says.
//
// The NTCIP 1202 and 1203 object trees are paid NEMA standards and were not obtainable here. Thus the
// column arcs below the device-class node are asserted structurally only (distinct, self-consistent
// lengths, correctly extended by the builder), never against an invented published number.

#include "services/transportation/ntcip/ntcip.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// 1.3.6.1.4.1 = enterprises, .1206 = NEMA, .4.2 = the transportation-device subtree.
static const embed_u32 NEMA_PREFIX[] = {1, 3, 6, 1, 4, 1, 1206, 4, 2};

static void assert_under_nema(const embed_u32 *root, embed_word len, const char *what)
{
    TEST_ASSERT_TRUE_MESSAGE(len > EMBED_SIZEOF(NEMA_PREFIX) / EMBED_SIZEOF(NEMA_PREFIX[0]), what);
    for (embed_word i = 0; i < EMBED_SIZEOF(NEMA_PREFIX) / EMBED_SIZEOF(NEMA_PREFIX[0]); i++)
    {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(NEMA_PREFIX[i], root[i], what);
    }
}

void test_roots_sit_under_the_nema_enterprise_arc(void)
{
    assert_under_nema(NTCIP_1202_MAX_PHASES, NTCIP_1202_MAX_PHASES_LEN, "maxPhases");
    assert_under_nema(NTCIP_1202_PHASE_MIN_GREEN, NTCIP_1202_PHASE_MIN_GREEN_LEN, "phaseMinimumGreen");
    assert_under_nema(NTCIP_1202_PHASE_STATUS, NTCIP_1202_PHASE_STATUS_LEN, "phaseStatusGroupGreens");
    assert_under_nema(NTCIP_1203_DMS_MAX_LENGTH, NTCIP_1203_DMS_MAX_LENGTH_LEN, "dmsMaxMultiStringLength");
    assert_under_nema(NTCIP_1203_DMS_MESSAGE_MULTI, NTCIP_1203_DMS_MESSAGE_MULTI_LEN, "dmsMessageMultiString");
}

// The arc after 1206.4.2 selects the device class: NTCIP 1202 signal controllers hang off .1, NTCIP
// 1203 dynamic message signs off .3. Thus a controller object can never be read as a sign object.
void test_device_class_arc_separates_1202_from_1203(void)
{
    const embed_word k = EMBED_SIZEOF(NEMA_PREFIX) / EMBED_SIZEOF(NEMA_PREFIX[0]); // index of the device-class arc

    TEST_ASSERT_EQUAL_UINT32(1u, NTCIP_1202_MAX_PHASES[k]);
    TEST_ASSERT_EQUAL_UINT32(1u, NTCIP_1202_PHASE_MIN_GREEN[k]);
    TEST_ASSERT_EQUAL_UINT32(1u, NTCIP_1202_PHASE_STATUS[k]);
    TEST_ASSERT_EQUAL_UINT32(3u, NTCIP_1203_DMS_MAX_LENGTH[k]);
    TEST_ASSERT_EQUAL_UINT32(3u, NTCIP_1203_DMS_MESSAGE_MULTI[k]);
}

// No two objects may share an OID: an SNMP agent keys its registry on exactly this.
void test_every_root_is_distinct(void)
{
    const embed_u32 *const ROOT[5] = {NTCIP_1202_MAX_PHASES, NTCIP_1202_PHASE_MIN_GREEN, NTCIP_1202_PHASE_STATUS,
                                      NTCIP_1203_DMS_MAX_LENGTH, NTCIP_1203_DMS_MESSAGE_MULTI};
    const embed_word LEN[5] = {NTCIP_1202_MAX_PHASES_LEN, NTCIP_1202_PHASE_MIN_GREEN_LEN, NTCIP_1202_PHASE_STATUS_LEN,
                               NTCIP_1203_DMS_MAX_LENGTH_LEN, NTCIP_1203_DMS_MESSAGE_MULTI_LEN};

    for (embed_word a = 0; a < 5; a++)
    {
        TEST_ASSERT_TRUE(LEN[a] > 0);
        for (embed_word b = a + 1; b < 5; b++)
        {
            embed_bool same = (LEN[a] == LEN[b]) ? EMBED_TRUE : EMBED_FALSE;
            if (same)
            {
                for (embed_word i = 0; i < LEN[a]; i++)
                {
                    if (ROOT[a][i] != ROOT[b][i])
                    {
                        same = EMBED_FALSE;
                        break;
                    }
                }
            }
            TEST_ASSERT_FALSE(same);
        }
    }
}

// The builder copies the root and appends one instance arc. Thus the result is root_len + 1 arcs.
void test_oid_builder_appends_the_instance(void)
{
    embed_u32 out[24];
    embed_word n = protocore_ntcip_oid(NTCIP_1202_PHASE_MIN_GREEN, NTCIP_1202_PHASE_MIN_GREEN_LEN, 4, out,
                                       EMBED_SIZEOF(out) / EMBED_SIZEOF(out[0]));

    TEST_ASSERT_EQUAL_UINT(NTCIP_1202_PHASE_MIN_GREEN_LEN + 1u, n);
    for (embed_word i = 0; i < NTCIP_1202_PHASE_MIN_GREEN_LEN; i++)
    {
        TEST_ASSERT_EQUAL_UINT32(NTCIP_1202_PHASE_MIN_GREEN[i], out[i]);
    }
    TEST_ASSERT_EQUAL_UINT32(4u, out[n - 1]); // phase 4's row in the phase table
}

// A scalar takes instance 0 - the .0 an SNMP scalar object is always read at.
void test_oid_builder_scalar_takes_zero(void)
{
    embed_u32 out[24];
    embed_word n = protocore_ntcip_oid(NTCIP_1202_MAX_PHASES, NTCIP_1202_MAX_PHASES_LEN, 0, out,
                                       EMBED_SIZEOF(out) / EMBED_SIZEOF(out[0]));

    TEST_ASSERT_EQUAL_UINT(NTCIP_1202_MAX_PHASES_LEN + 1u, n);
    TEST_ASSERT_EQUAL_UINT32(0u, out[n - 1]);

    // the same root with a different index is a different OID
    embed_u32 other[24];
    TEST_ASSERT_EQUAL_UINT(n, protocore_ntcip_oid(NTCIP_1202_MAX_PHASES, NTCIP_1202_MAX_PHASES_LEN, 1, other,
                                                  EMBED_SIZEOF(other) / EMBED_SIZEOF(other[0])));
    TEST_ASSERT_EQUAL_UINT32(1u, other[n - 1]);
    TEST_ASSERT_NOT_EQUAL(out[n - 1], other[n - 1]);
}

// A buffer that cannot hold root_len + 1 arcs reports 0 and is not written into.
void test_oid_builder_refuses_a_short_buffer(void)
{
    embed_u32 out[24];
    const embed_word need = NTCIP_1203_DMS_MESSAGE_MULTI_LEN + 1u;

    out[0] = 0xDEADBEEFu;
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_ntcip_oid(NTCIP_1203_DMS_MESSAGE_MULTI, NTCIP_1203_DMS_MESSAGE_MULTI_LEN, 1, out, need - 1u));
    TEST_ASSERT_EQUAL_HEX32(0xDEADBEEFu, out[0]);

    TEST_ASSERT_EQUAL_UINT(
        need, protocore_ntcip_oid(NTCIP_1203_DMS_MESSAGE_MULTI, NTCIP_1203_DMS_MESSAGE_MULTI_LEN, 1, out, need));
}

// Null pointers and an empty root are refused and not dereferenced.
void test_oid_builder_null_guards(void)
{
    embed_u32 out[24];
    TEST_ASSERT_EQUAL_UINT(0u, protocore_ntcip_oid(EMBED_NULL, 4, 0, out, EMBED_SIZEOF(out) / EMBED_SIZEOF(out[0])));
    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_ntcip_oid(NTCIP_1202_MAX_PHASES, NTCIP_1202_MAX_PHASES_LEN, 0, EMBED_NULL, 24));
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_ntcip_oid(NTCIP_1202_MAX_PHASES, 0, 0, out, EMBED_SIZEOF(out) / EMBED_SIZEOF(out[0])));
}

// The published length constant must match the array it describes, or every caller walks off the end.
void test_lengths_are_self_consistent(void)
{
    TEST_ASSERT_EQUAL_UINT(12u, NTCIP_1202_MAX_PHASES_LEN);
    TEST_ASSERT_EQUAL_UINT(13u, NTCIP_1202_PHASE_MIN_GREEN_LEN);
    TEST_ASSERT_EQUAL_UINT(14u, NTCIP_1202_PHASE_STATUS_LEN);
    TEST_ASSERT_EQUAL_UINT(12u, NTCIP_1203_DMS_MAX_LENGTH_LEN);
    TEST_ASSERT_EQUAL_UINT(14u, NTCIP_1203_DMS_MESSAGE_MULTI_LEN);

    // a table column carries entry + column arcs below the table node. Thus it is longer than a scalar
    TEST_ASSERT_TRUE(NTCIP_1202_PHASE_MIN_GREEN_LEN > NTCIP_1202_MAX_PHASES_LEN);
    TEST_ASSERT_TRUE(NTCIP_1203_DMS_MESSAGE_MULTI_LEN > NTCIP_1203_DMS_MAX_LENGTH_LEN);
}
