// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the console line (shared/console/console.h) and for the fields that stand for each printf
// conversion in this tree.
//
// Each print of the tree uses one numer field in place of a printf conversion. The snprintf of the C library is the
// oracle. For each conversion and each value below, the field writes the same octets that snprintf writes. A test may
// call the C library, and the library under test does not.

#include "cellularum_laboro/cellularum_laboro.h" // cellul.eq: the compare with the text of the oracle
#include "shared/console/console.h"

#include <math.h>  // fabs, floor, pow: where the contract of fixed departs from %f
#include <stdio.h> // snprintf: the oracle

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// The text that one field writes for one value.
static const char *field_text(char *out, size_t cap, mmgr_field field, mmgr_fval value)
{
    const mmgr_field spec[] = {field, MMGR_END};
    out[0] = '\0';
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = out, .cap = cap, .spec = spec, .vals = &value, .nvals = 1u);
    return out;
}

static const int64_t SIGNED[] = {
    0, 1, -1, 7, -7, 42, 99999, -100000, 2147483647, -2147483647 - 1, INT64_MAX, INT64_MIN + 1};
static const uint64_t UNSIGNED[] = {0u, 1u, 9u, 10u, 255u, 65535u, 4294967295u, 1234567890123u, UINT64_MAX};

// %d, %i, %ld and %lld: MMGR_FK_I64.
void test_i64_writes_what_percent_d_writes(void)
{
    char got[64];
    char want[64];
    for (size_t i = 0; i < EMBED_SIZEOF(SIGNED) / EMBED_SIZEOF(SIGNED[0]); i++)
    {
        (void)snprintf(want, EMBED_SIZEOF(want), "%lld", (long long)SIGNED[i]);
        TEST_ASSERT_EQUAL_STRING(
            want, field_text(got, EMBED_SIZEOF(got), (mmgr_field)MMGR_I64, (mmgr_fval)MMGR_VI64(SIGNED[i])));
    }
}

// %u, %lu, %llu and %zu: MMGR_FK_U64.
void test_u64_writes_what_percent_u_writes(void)
{
    char got[64];
    char want[64];
    for (size_t i = 0; i < EMBED_SIZEOF(UNSIGNED) / EMBED_SIZEOF(UNSIGNED[0]); i++)
    {
        (void)snprintf(want, EMBED_SIZEOF(want), "%llu", (unsigned long long)UNSIGNED[i]);
        TEST_ASSERT_EQUAL_STRING(
            want, field_text(got, EMBED_SIZEOF(got), (mmgr_field)MMGR_U64, (mmgr_fval)MMGR_VU64(UNSIGNED[i])));
    }
}

// %0Nd and %0Nu of a value that is not negative: MMGR_FK_DEC of width N.
void test_dec_writes_what_percent_zero_n_d_writes(void)
{
    static const uint32_t values[] = {0u, 5u, 42u, 999u, 12345u, 123456u, 4294967295u};
    static const uint8_t widths[] = {2u, 3u, 4u, 5u};
    char got[64];
    char want[64];
    for (size_t w = 0; w < EMBED_SIZEOF(widths); w++)
    {
        for (size_t i = 0; i < EMBED_SIZEOF(values) / EMBED_SIZEOF(values[0]); i++)
        {
            (void)snprintf(want, EMBED_SIZEOF(want), "%0*u", (int)widths[w], (unsigned)values[i]);
            const mmgr_field field = {MMGR_FK_DEC, widths[w], 0u, NULL};
            TEST_ASSERT_EQUAL_STRING(want, field_text(got, EMBED_SIZEOF(got), field, (mmgr_fval)MMGR_VDEC(values[i])));
        }
    }
}

// %x, %llx and %0Nx: MMGR_FK_HEX, of width 0 for none.
void test_hex_writes_what_percent_x_writes(void)
{
    static const uint8_t widths[] = {0u, 2u, 4u, 8u, 16u};
    char got[64];
    char want[64];
    for (size_t w = 0; w < EMBED_SIZEOF(widths); w++)
    {
        for (size_t i = 0; i < EMBED_SIZEOF(UNSIGNED) / EMBED_SIZEOF(UNSIGNED[0]); i++)
        {
            if (widths[w] == 0u)
            {
                (void)snprintf(want, EMBED_SIZEOF(want), "%llx", (unsigned long long)UNSIGNED[i]);
            }
            else
            {
                (void)snprintf(want, EMBED_SIZEOF(want), "%0*llx", (int)widths[w], (unsigned long long)UNSIGNED[i]);
            }
            const mmgr_field field = {MMGR_FK_HEX, widths[w], 0u, NULL};
            TEST_ASSERT_EQUAL_STRING(want,
                                     field_text(got, EMBED_SIZEOF(got), field, (mmgr_fval)MMGR_VHEX(UNSIGNED[i])));
        }
    }
}

// %c: MMGR_FK_CH.
void test_ch_writes_what_percent_c_writes(void)
{
    char got[8];
    char want[8];
    for (int c = 32; c < 127; c++)
    {
        (void)snprintf(want, EMBED_SIZEOF(want), "%c", c);
        TEST_ASSERT_EQUAL_STRING(want,
                                 field_text(got, EMBED_SIZEOF(got), (mmgr_field)MMGR_CH, (mmgr_fval)MMGR_VCH((char)c)));
    }
}

// %s: MMGR_FK_STR.
void test_str_writes_what_percent_s_writes(void)
{
    static const char *const texts[] = {"", "a", "GET /index.html HTTP/1.1", "%d is not a conversion here"};
    char got[64];
    char want[64];
    for (size_t i = 0; i < EMBED_SIZEOF(texts) / EMBED_SIZEOF(texts[0]); i++)
    {
        (void)snprintf(want, EMBED_SIZEOF(want), "%s", texts[i]);
        TEST_ASSERT_EQUAL_STRING(
            want, field_text(got, EMBED_SIZEOF(got), (mmgr_field)MMGR_STR, (mmgr_fval)MMGR_VSTR(texts[i])));
    }
}

static const double REALS[] = {0.0, 1.0, -1.0, 0.5, 2.25, 3.14159265358979, 1234.5678, -0.001, 100.0, 1e-7, 6.02e23};

// Where the contract of verba_fractio.fixed departs from %f. A half that the value holds exactly rounds away from
// zero. A magnitude of 2^64 or more goes out in the form of g at ten significant digits. The %f conversion rounds an
// exact half to even, and writes every digit of the integer part. Thus the oracle does not judge these two cases, and
// the two cases below judge them against the contract.
static embed_bool fix_departs(double value, int precision)
{
    const double magnitude = fabs(value);
    if (magnitude >= 18446744073709551616.0)
    {
        return EMBED_TRUE;
    }
    const double scaled = magnitude * pow(10.0, precision);
    return (embed_bool)(scaled - floor(scaled) == 0.5);
}

// Each value of REALS at each precision, against the conversion @p conv of snprintf. Every difference goes into one
// message. Thus a failure names each value that differs, and not only the first.
static void reals_agree(mmgr_fk type, char conv, const uint8_t *precisions, size_t count)
{
    char report[1024];
    size_t used = 0u;
    char got[96];
    char want[96];
    for (size_t p = 0; p < count; p++)
    {
        for (size_t i = 0; i < EMBED_SIZEOF(REALS) / EMBED_SIZEOF(REALS[0]); i++)
        {
            const int precision = (type == MMGR_FK_G && precisions[p] == 0u) ? 6 : (int)precisions[p];
            if (type == MMGR_FK_FIX && fix_departs(REALS[i], precision))
            {
                continue;
            }
            (void)snprintf(want, EMBED_SIZEOF(want), conv == 'f' ? "%.*f" : "%.*g", precision, REALS[i]);
            const mmgr_field field = {type, precisions[p], 0u, NULL};
            const mmgr_fval value = {type, {.real = REALS[i]}, 0u};
            (void)field_text(got, EMBED_SIZEOF(got), field, value);
            if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = got, .cap = EMBED_SIZEOF(got), .other = want) &&
                used < EMBED_SIZEOF(report))
            {
                used += (size_t)snprintf(report + used, EMBED_SIZEOF(report) - used, " [%%.%d%c of %g: want %s got %s]",
                                         precision, conv, REALS[i], want, got);
            }
        }
    }
    if (used != 0u)
    {
        TEST_FAIL_MESSAGE(report);
    }
}

// %f and %.Nf: MMGR_FK_FIX of width N, and 6 where the conversion names no precision.
void test_fix_writes_what_percent_f_writes(void)
{
    static const uint8_t precisions[] = {0u, 1u, 2u, 3u, 4u, 6u};
    reals_agree(MMGR_FK_FIX, 'f', precisions, EMBED_SIZEOF(precisions));
}

// The contract of fixed at an exact half: away from zero, on each side of zero.
void test_fix_rounds_an_exact_half_away_from_zero(void)
{
    char got[32];
    const mmgr_field none = {MMGR_FK_FIX, 0u, 0u, NULL};
    const mmgr_field one = {MMGR_FK_FIX, 1u, 0u, NULL};
    TEST_ASSERT_EQUAL_STRING("1", field_text(got, EMBED_SIZEOF(got), none, (mmgr_fval)MMGR_VFIX(0.5)));
    TEST_ASSERT_EQUAL_STRING("-1", field_text(got, EMBED_SIZEOF(got), none, (mmgr_fval)MMGR_VFIX(-0.5)));
    TEST_ASSERT_EQUAL_STRING("2.3", field_text(got, EMBED_SIZEOF(got), one, (mmgr_fval)MMGR_VFIX(2.25)));
    TEST_ASSERT_EQUAL_STRING("-2.3", field_text(got, EMBED_SIZEOF(got), one, (mmgr_fval)MMGR_VFIX(-2.25)));
}

// The contract of fixed past 64 bits of integer part: the form of g at ten significant digits, which %.10g writes.
void test_fix_past_64_bits_writes_the_form_of_g(void)
{
    char got[64];
    char want[64];
    static const double large[] = {6.02e23, -1.5e30, 18446744073709551616.0};
    const mmgr_field field = {MMGR_FK_FIX, 2u, 0u, NULL};
    for (size_t i = 0; i < EMBED_SIZEOF(large) / EMBED_SIZEOF(large[0]); i++)
    {
        (void)snprintf(want, EMBED_SIZEOF(want), "%.10g", large[i]);
        TEST_ASSERT_EQUAL_STRING(want, field_text(got, EMBED_SIZEOF(got), field, (mmgr_fval)MMGR_VFIX(large[i])));
    }
}

// %g and %.Ng: MMGR_FK_G of width N, and of width 0, the default of 6, where the conversion names no precision.
void test_g_writes_what_percent_g_writes(void)
{
    static const uint8_t precisions[] = {0u, 3u, 6u};
    reals_agree(MMGR_FK_G, 'g', precisions, EMBED_SIZEOF(precisions));
}

// %-Ns: the text, then protocore_console_pad to N octets.
void test_pad_writes_what_percent_minus_n_s_writes(void)
{
    static const char *const texts[] = {"", "ab", "exactly8", "longer than the cell"};
    char got[64];
    char want[64];
    for (size_t i = 0; i < EMBED_SIZEOF(texts) / EMBED_SIZEOF(texts[0]); i++)
    {
        (void)snprintf(want, EMBED_SIZEOF(want), "%-8s|", texts[i]);
        size_t at =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = got, .cap = EMBED_SIZEOF(got), .text = texts[i]);
        at = protocore_console_pad(got, EMBED_SIZEOF(got), 0u, at, 8u);
        at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = got, .cap = EMBED_SIZEOF(got), .at = at, .text = "|");
        (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = got, .cap = EMBED_SIZEOF(got), .at = at);
        TEST_ASSERT_EQUAL_STRING(want, got);
    }
}

// A whole line of literal text and fields, as a converted printf builds it.
void test_a_line_writes_what_printf_writes(void)
{
    char want[128];
    (void)snprintf(want, EMBED_SIZEOF(want), "DB %s cyc=%llu ns=%.2f (%uB)\n", "crc32", 1234ull, 56.789, 1024u);
    const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, 3u, "DB "},   MMGR_STR,
                               {MMGR_FK_LIT, 0u, 5u, " cyc="}, MMGR_U64,
                               {MMGR_FK_LIT, 0u, 4u, " ns="},  {MMGR_FK_FIX, 2u, 0u, NULL},
                               {MMGR_FK_LIT, 0u, 2u, " ("},    MMGR_U32,
                               {MMGR_FK_LIT, 0u, 3u, "B)\n"},  MMGR_END};
    const mmgr_fval vals[] = {MMGR_VSTR("crc32"), MMGR_VU64(1234u), MMGR_VFIX(56.789), MMGR_VU32(1024u)};
    char got[128];
    const size_t n = EMBED_CALL(numer.build, NumerosCfg, .out = got, .cap = EMBED_SIZEOF(got), .spec = spec,
                                .vals = vals, .nvals = 4u);
    TEST_ASSERT_EQUAL_STRING(want, got);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = EMBED_SIZEOF(want)), n);
}
