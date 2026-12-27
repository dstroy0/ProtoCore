// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "services/southbound/southbound/southbound.h"
#include <unity.h>

typedef struct
{
    embed_i32 regs[16];
    int fail_next;
} FakeCtx;

static int fake_read(void *ctx, embed_u32 p, embed_i32 *out)
{
    FakeCtx *f = (FakeCtx *)ctx;
    if (f->fail_next)
    {
        int e = f->fail_next;
        f->fail_next = 0;
        return e;
    }
    if (p >= 16)
    {
        return SB_ERR_ARG;
    }
    *out = f->regs[p];
    return SB_OK;
}

static int fake_write(void *ctx, embed_u32 p, embed_i32 v)
{
    FakeCtx *f = (FakeCtx *)ctx;
    if (p >= 16)
    {
        return SB_ERR_ARG;
    }
    f->regs[p] = v;
    return SB_OK;
}

static int fake_read_block(void *ctx, embed_u32 first, embed_i32 *out, embed_word n)
{
    FakeCtx *f = (FakeCtx *)ctx;
    if (first + n > 16)
    {
        return SB_ERR_ARG;
    }
    for (embed_word i = 0; i < n; i++)
    {
        out[i] = f->regs[first + i];
    }
    return (int)n;
}

static int fake_write_block(void *ctx, embed_u32 first, const embed_i32 *in, embed_word n)
{
    FakeCtx *f = (FakeCtx *)ctx;
    if (first + n > 16)
    {
        return SB_ERR_ARG;
    }
    for (embed_word i = 0; i < n; i++)
    {
        f->regs[first + i] = in[i];
    }
    return (int)n;
}

static FakeCtx g_ctx;
static SouthboundDriver g_full = {"fake", fake_read, fake_write, fake_read_block, fake_write_block, &g_ctx};

// Register one borrowed driver and report the code.
static embed_i32 sb_add(const SouthboundDriver *drv)
{
    SouthboundV.drv = drv;
    Southbound.add(protocore_southbound_span());
    return SouthboundV.i32;
}

// Look up a name and report the driver it matched.
static const SouthboundDriver *sb_find(const char *name)
{
    SouthboundV.name = name;
    Southbound.find(protocore_southbound_span());
    return SouthboundV.driver;
}

static embed_i32 sb_read(const char *name, embed_u32 point, embed_i32 *value_out)
{
    SouthboundV.name = name;
    SouthboundV.point.point = point;
    SouthboundV.point.value_out = value_out;
    Southbound.read(protocore_southbound_span());
    return SouthboundV.i32;
}

static embed_i32 sb_write(const char *name, embed_u32 point, embed_i32 value)
{
    SouthboundV.name = name;
    SouthboundV.point.point = point;
    SouthboundV.point.value = value;
    Southbound.write(protocore_southbound_span());
    return SouthboundV.i32;
}

static embed_i32 sb_read_block(const char *name, embed_u32 first, embed_i32 *out, embed_word n)
{
    SouthboundV.name = name;
    SouthboundV.block.first = first;
    SouthboundV.block.out = out;
    SouthboundV.block.n = n;
    Southbound.read_block(protocore_southbound_span());
    return SouthboundV.i32;
}

static embed_i32 sb_write_block(const char *name, embed_u32 first, const embed_i32 *in, embed_word n)
{
    SouthboundV.name = name;
    SouthboundV.block.first = first;
    SouthboundV.block.in = in;
    SouthboundV.block.n = n;
    Southbound.write_block(protocore_southbound_span());
    return SouthboundV.i32;
}

static embed_word sb_count(void)
{
    Southbound.count(protocore_southbound_span());
    return SouthboundV.n;
}

void setUp(void)
{
    Southbound.clear(protocore_southbound_span());
    for (int i = 0; i < 16; i++)
    {
        g_ctx.regs[i] = i * 10;
    }
    g_ctx.fail_next = 0;
}
void tearDown(void)
{
}

void test_register_and_find(void)
{
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_add(&g_full));
    TEST_ASSERT_EQUAL_size_t(1, sb_count());
    TEST_ASSERT_EQUAL_PTR(&g_full, sb_find("fake"));
    TEST_ASSERT_NULL(sb_find("nope"));

    TEST_ASSERT_EQUAL_INT(SB_ERR_DUP, sb_add(&g_full));

    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_add(EMBED_NULL));
    SouthboundDriver noname = {EMBED_NULL, fake_read, EMBED_NULL, EMBED_NULL, EMBED_NULL, EMBED_NULL};
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_add(&noname));
}

void test_read_write_dispatch(void)
{
    sb_add(&g_full);
    embed_i32 v = -1;
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_read("fake", 3, &v));
    TEST_ASSERT_EQUAL_INT32(30, v);
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_write("fake", 3, 999));
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_read("fake", 3, &v));
    TEST_ASSERT_EQUAL_INT32(999, v);

    TEST_ASSERT_EQUAL_INT(SB_ERR_NOT_FOUND, sb_read("x", 0, &v));
    TEST_ASSERT_EQUAL_INT(SB_ERR_NOT_FOUND, sb_write("x", 0, 0));

    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_read("fake", 0, EMBED_NULL));

    g_ctx.fail_next = -42;
    TEST_ASSERT_EQUAL_INT(-42, sb_read("fake", 0, &v));
}

void test_block_atomic(void)
{
    sb_add(&g_full);
    embed_i32 out[4] = {0};
    TEST_ASSERT_EQUAL_INT(4, sb_read_block("fake", 2, out, 4));
    TEST_ASSERT_EQUAL_INT32(20, out[0]);
    TEST_ASSERT_EQUAL_INT32(50, out[3]);
    embed_i32 in[3] = {7, 8, 9};
    TEST_ASSERT_EQUAL_INT(3, sb_write_block("fake", 5, in, 3));
    embed_i32 v = 0;
    sb_read("fake", 6, &v);
    TEST_ASSERT_EQUAL_INT32(8, v);

    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_read_block("fake", 0, out, 0));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_write_block("fake", 0, EMBED_NULL, 3));
}

void test_unsupported_capability(void)
{

    SouthboundDriver ro = {"ro", fake_read, EMBED_NULL, EMBED_NULL, EMBED_NULL, &g_ctx};
    sb_add(&ro);
    embed_i32 v = 0, out[2] = {0};
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_read("ro", 0, &v));
    TEST_ASSERT_EQUAL_INT(SB_ERR_UNSUPPORTED, sb_write("ro", 0, 1));
    TEST_ASSERT_EQUAL_INT(SB_ERR_UNSUPPORTED, sb_read_block("ro", 0, out, 2));
    TEST_ASSERT_EQUAL_INT(SB_ERR_UNSUPPORTED, sb_write_block("ro", 0, out, 2));
}

void test_registry_full(void)
{

    static SouthboundDriver drv[9];
    static char names[9][8];
    int registered = 0;
    for (int i = 0; i < 9; i++)
    {
        names[i][0] = 'd';
        names[i][1] = (char)('0' + i);
        names[i][2] = '\0';
        drv[i] = (SouthboundDriver){names[i], fake_read, EMBED_NULL, EMBED_NULL, EMBED_NULL, &g_ctx};
        if (sb_add(&drv[i]) == SB_OK)
        {
            registered++;
        }
        else
        {
            TEST_ASSERT_EQUAL_INT(SB_ERR_FULL, sb_add(&drv[i]));
        }
    }

    TEST_ASSERT_EQUAL_size_t(8, sb_count());
    TEST_ASSERT_EQUAL_INT(8, registered);
}

void test_dispatch_not_found_guards()
{
    Southbound.clear(protocore_southbound_span());
    TEST_ASSERT_NULL(sb_find("nope"));
    embed_i32 v = 0;
    TEST_ASSERT_EQUAL_INT(SB_ERR_NOT_FOUND, sb_read("nope", 0, &v));
    TEST_ASSERT_EQUAL_INT(SB_ERR_NOT_FOUND, sb_write("nope", 0, 42));
}

void test_find_null_name(void)
{

    TEST_ASSERT_NULL(sb_find(EMBED_NULL));
}

void test_read_missing_capability(void)
{

    SouthboundDriver wo = {"wo", EMBED_NULL, fake_write, EMBED_NULL, EMBED_NULL, &g_ctx};
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_add(&wo));
    embed_i32 v = 0;
    TEST_ASSERT_EQUAL_INT(SB_ERR_UNSUPPORTED, sb_read("wo", 0, &v));
}

void test_find_skips_driver_mutated_name_null(void)
{

    static SouthboundDriver mutable_drv = {"mutable", fake_read, EMBED_NULL, EMBED_NULL, EMBED_NULL, &g_ctx};
    TEST_ASSERT_EQUAL_INT(SB_OK, sb_add(&mutable_drv));
    mutable_drv.name = EMBED_NULL;
    TEST_ASSERT_NULL(sb_find("mutable"));
}

void test_block_not_found_and_arg_edges(void)
{
    sb_add(&g_full);
    embed_i32 out[2] = {0};
    embed_i32 in[2] = {1, 2};

    TEST_ASSERT_EQUAL_INT(SB_ERR_NOT_FOUND, sb_read_block("nope", 0, out, 2));
    TEST_ASSERT_EQUAL_INT(SB_ERR_NOT_FOUND, sb_write_block("nope", 0, in, 2));

    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_read_block("fake", 0, EMBED_NULL, 2));
    TEST_ASSERT_EQUAL_INT(SB_ERR_ARG, sb_write_block("fake", 0, in, 0));
}
