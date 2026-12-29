// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SoC power governor (server/core/power_mgmt.h).
//
// No published standard governs a clock governor. Thus the decision cases take their expectations from exactly two
// places and nowhere else.
//
// The thresholds come from the published contract in power_mgmt.h. The governor throttles at or above temp_hot_c,
// and releases the throttle at or below temp_cool_c. It uses the ceiling at or above busy_pct, and mhz_min is the
// clock when the part is idle, throttled, or in recovery. The other place is src/config/features/feature_en_error.h.
// Its #error guards enforce temp_cool_c < temp_hot_c, mhz_min <= mhz_max and busy_pct in 0..100.
//
// Everything else is a property that holds whatever the governor does. The band between the two thresholds keeps the
// state, and a feedback ramp crosses once per direction. The call decide is a pure function of its arguments, and a
// percentage saturates at 100.
//
// The report cases use RFC 8259. The cases walk the document with the sec 2 / 4 / 6 / 7 grammar, which json_ok() below
// transcribes. They do not compare it to a golden string, because the field names are the module's own and nothing
// publishes them. RFC 8259 publishes the literal forms (sec 3: false, null, true, "MUST be lowercase") and the number
// form (sec 6: no leading zeros, no plus sign). The cases assert those.

#include "server/core/power_mgmt/power_mgmt.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "test/core_setup/hal/host/host_platform.h"
#include <unity.h>

void setUp(void)
{
    protocore_host_platform_reset();
}
void tearDown(void)
{
}

static const PowerCfg CFG = {
    .mhz_max = 240,
    .mhz_min = 80,
    .busy_pct = 40,
    .temp_hot_c = 80,
    .temp_cool_c = 70,
    .recover_ms = 10000,
};

// Run the decision over one set of arguments and hand back what it decided.
static PowerPlan decide_cfg(const PowerCfg *cfg, embed_u8 load_pct, embed_i16 temp_c, embed_bool brownout,
                            embed_u32 since_boot_ms, embed_bool was_throttled)
{
    PowerV.plan_args.cfg = cfg;
    PowerV.plan_args.load_pct = load_pct;
    PowerV.plan_args.temp_c = temp_c;
    PowerV.plan_args.brownout_boot = brownout;
    PowerV.plan_args.since_boot_ms = since_boot_ms;
    PowerV.plan_args.was_throttled = was_throttled;
    Power.decide(protocore_power_mgmt_span());
    return PowerV.plan;
}

static PowerPlan decide(embed_u8 load_pct, embed_i16 temp_c, embed_bool brownout, embed_u32 since_boot_ms,
                        embed_bool was_throttled)
{
    return decide_cfg(&CFG, load_pct, temp_c, brownout, since_boot_ms, was_throttled);
}

// ---------------------------------------------------------------------------
// The decision
// ---------------------------------------------------------------------------

// power_mgmt.h: temp_hot_c is "throttle at/above this die temperature". Thus hot-1 does not and hot
// does, from a cold start.
void test_the_throttle_engages_at_the_hot_threshold(void)
{
    TEST_ASSERT_FALSE(decide(100, (embed_i16)(CFG.temp_hot_c - 1), EMBED_FALSE, 60000u, EMBED_FALSE).throttled);
    TEST_ASSERT_TRUE(decide(100, CFG.temp_hot_c, EMBED_FALSE, 60000u, EMBED_FALSE).throttled);
    TEST_ASSERT_TRUE(decide(100, (embed_i16)(CFG.temp_hot_c + 50), EMBED_FALSE, 60000u, EMBED_FALSE).throttled);
}

// power_mgmt.h: temp_cool_c is "release the throttle at/below this one". Thus cool+1 holds and cool
// releases, from a throttled start.
void test_the_throttle_releases_at_the_cool_threshold(void)
{
    TEST_ASSERT_TRUE(decide(100, (embed_i16)(CFG.temp_cool_c + 1), EMBED_FALSE, 60000u, EMBED_TRUE).throttled);
    TEST_ASSERT_FALSE(decide(100, CFG.temp_cool_c, EMBED_FALSE, 60000u, EMBED_TRUE).throttled);
    TEST_ASSERT_FALSE(decide(100, (embed_i16)(CFG.temp_cool_c - 50), EMBED_FALSE, 60000u, EMBED_TRUE).throttled);
}

// Between the two thresholds neither rule applies, because the temperature is below hot and above cool. Thus the only
// answer that the pair defines is the earlier state.
void test_the_band_between_the_thresholds_retains_state(void)
{
    for (embed_i16 t = (embed_i16)(CFG.temp_cool_c + 1); t < CFG.temp_hot_c; t++)
    {
        TEST_ASSERT_FALSE(decide(100, t, EMBED_FALSE, 60000u, EMBED_FALSE).throttled);
        TEST_ASSERT_TRUE(decide(100, t, EMBED_FALSE, 60000u, EMBED_TRUE).throttled);
    }
}

// Feed the decision its own previous output over a ramp up through hot and back down through cool.
// A single threshold flaps once per degree inside the band; two thresholds cross once per direction.
void test_a_feedback_ramp_crosses_once_per_direction(void)
{
    embed_bool held = EMBED_FALSE;
    int up = 0;
    for (embed_i16 t = (embed_i16)(CFG.temp_cool_c - 10); t <= (embed_i16)(CFG.temp_hot_c + 10); t++)
    {
        embed_bool now = decide(100, t, EMBED_FALSE, 60000u, held).throttled;
        if (now != held)
        {
            up++;
        }
        held = now;
    }
    TEST_ASSERT_TRUE(held);
    TEST_ASSERT_EQUAL_INT(1, up);

    int down = 0;
    for (embed_i16 t = (embed_i16)(CFG.temp_hot_c + 10); t >= (embed_i16)(CFG.temp_cool_c - 10); t--)
    {
        embed_bool now = decide(100, t, EMBED_FALSE, 60000u, held).throttled;
        if (now != held)
        {
            down++;
        }
        held = now;
    }
    TEST_ASSERT_FALSE(held);
    TEST_ASSERT_EQUAL_INT(1, down);
}

// The rule in power_mgmt.c: -32768 means no sensor on this part, and it must not read as ice-cold and release the
// throttle. Thus a part with no sensor keeps a throttle that it already has. That rule separates the sentinel from the
// coldest reading that an int16 can carry. -32768+1 is a temperature, is at or below cool, and does release.
void test_no_sensor_holds_a_throttle_already_held(void)
{
    TEST_ASSERT_FALSE(decide(100, (embed_i16)((-32767 - 1) + 1), EMBED_FALSE, 60000u, EMBED_TRUE).throttled);
    TEST_ASSERT_TRUE(decide(100, (-32767 - 1), EMBED_FALSE, 60000u, EMBED_TRUE).throttled);
}

// A reading that does not exist cannot cross a threshold. Thus an absent sensor never starts a throttle on its own.
void test_no_sensor_never_engages_a_throttle(void)
{
    TEST_ASSERT_FALSE(decide(0, (-32767 - 1), EMBED_FALSE, 60000u, EMBED_FALSE).throttled);
    TEST_ASSERT_FALSE(decide(100, (-32767 - 1), EMBED_FALSE, 60000u, EMBED_FALSE).throttled);
    TEST_ASSERT_FALSE(decide(255, (-32767 - 1), EMBED_TRUE, 0u, EMBED_FALSE).throttled);
}

// The contract in power_mgmt.h: the governor uses the ceiling at or above busy_pct. The clock mhz_max applies when
// there is work to do, and mhz_min applies when the part is idle. The sweep covers every busy_pct that the config
// contract admits, and every embed_u8 that a caller can report. The guard in feature_en_error.h refuses a busy_pct
// above 100.
void test_the_load_picks_the_rail(void)
{
    static const embed_u8 BUSY[] = {0u, 1u, 40u, 99u, 100u};
    for (embed_word b = 0; b < EMBED_SIZEOF(BUSY) / EMBED_SIZEOF(BUSY[0]); b++)
    {
        PowerCfg cfg = CFG;
        cfg.busy_pct = BUSY[b];
        for (int load = 0; load <= 255; load++)
        {
            const embed_u8 pct = (load > 100) ? 100u : (embed_u8)load; // a percentage saturates at 100
            const embed_u16 want = (pct >= cfg.busy_pct) ? cfg.mhz_max : cfg.mhz_min;
            TEST_ASSERT_EQUAL_UINT16(want,
                                     decide_cfg(&cfg, (embed_u8)load, 25, EMBED_FALSE, 60000u, EMBED_FALSE).cpu_mhz);
        }
    }
}

// load_pct is a percentage. Thus anything a caller reports above 100 decides exactly as 100 does.
void test_a_load_over_a_hundred_decides_as_a_hundred(void)
{
    const PowerPlan at_full = decide(100, 25, EMBED_FALSE, 60000u, EMBED_FALSE);
    for (int load = 101; load <= 255; load++)
    {
        const PowerPlan p = decide((embed_u8)load, 25, EMBED_FALSE, 60000u, EMBED_FALSE);
        TEST_ASSERT_EQUAL_UINT16(at_full.cpu_mhz, p.cpu_mhz);
        TEST_ASSERT_EQUAL_INT(at_full.throttled, p.throttled);
    }
}

// power_mgmt.h: recover_ms is "how long to stay at the floor after a brownout reset". A window of
// recover_ms milliseconds opened at since_boot_ms 0 covers 0 .. recover_ms-1. Thus recover_ms itself
// is the first instant outside it.
void test_a_brownout_boot_holds_the_floor_for_its_window(void)
{
    TEST_ASSERT_TRUE(decide(100, 25, EMBED_TRUE, 0u, EMBED_FALSE).recovering);
    TEST_ASSERT_TRUE(decide(100, 25, EMBED_TRUE, CFG.recover_ms - 1u, EMBED_FALSE).recovering);
    TEST_ASSERT_FALSE(decide(100, 25, EMBED_TRUE, CFG.recover_ms, EMBED_FALSE).recovering);
    TEST_ASSERT_FALSE(decide(100, 25, EMBED_TRUE, 0xFFFFFFFFu, EMBED_FALSE).recovering);
}

// The window only opens for a boot that followed a brownout.
void test_a_clean_boot_never_recovers(void)
{
    for (embed_u32 ms = 0; ms < CFG.recover_ms; ms += CFG.recover_ms / 8u)
    {
        TEST_ASSERT_FALSE(decide(100, 25, EMBED_FALSE, ms, EMBED_FALSE).recovering);
    }
}

// The contract in power_mgmt.h: mhz_min is the clock when the part is idle, throttled, or in recovery. Thus either hold
// takes the floor away from a load that would otherwise buy the ceiling, and both together do the same.
void test_either_hold_forces_the_floor(void)
{
    TEST_ASSERT_EQUAL_UINT16(CFG.mhz_max, decide(100, 25, EMBED_FALSE, 60000u, EMBED_FALSE).cpu_mhz);

    const PowerPlan hot = decide(100, (embed_i16)(CFG.temp_hot_c + 5), EMBED_FALSE, 60000u, EMBED_FALSE);
    TEST_ASSERT_TRUE(hot.throttled);
    TEST_ASSERT_FALSE(hot.recovering);
    TEST_ASSERT_EQUAL_UINT16(CFG.mhz_min, hot.cpu_mhz);

    const PowerPlan brown = decide(100, 25, EMBED_TRUE, 0u, EMBED_FALSE);
    TEST_ASSERT_FALSE(brown.throttled);
    TEST_ASSERT_TRUE(brown.recovering);
    TEST_ASSERT_EQUAL_UINT16(CFG.mhz_min, brown.cpu_mhz);

    const PowerPlan both = decide(100, (embed_i16)(CFG.temp_hot_c + 5), EMBED_TRUE, 0u, EMBED_FALSE);
    TEST_ASSERT_TRUE(both.throttled);
    TEST_ASSERT_TRUE(both.recovering);
    TEST_ASSERT_EQUAL_UINT16(CFG.mhz_min, both.cpu_mhz);
}

// power_mgmt.h: decide chooses "reading nothing outside plan_args". Thus the same arguments decide the
// same way however many other decisions ran in between.
void test_the_decision_is_a_pure_function_of_its_arguments(void)
{
    const PowerPlan first = decide(100, (embed_i16)(CFG.temp_hot_c + 5), EMBED_TRUE, 0u, EMBED_TRUE);
    (void)decide(0, (embed_i16)(CFG.temp_cool_c - 20), EMBED_FALSE, 0xFFFFFFFFu, EMBED_FALSE);
    (void)decide(50, (-32767 - 1), EMBED_TRUE, 1u, EMBED_TRUE);
    const PowerPlan again = decide(100, (embed_i16)(CFG.temp_hot_c + 5), EMBED_TRUE, 0u, EMBED_TRUE);

    TEST_ASSERT_EQUAL_UINT16(first.cpu_mhz, again.cpu_mhz);
    TEST_ASSERT_EQUAL_INT(first.throttled, again.throttled);
    TEST_ASSERT_EQUAL_INT(first.recovering, again.recovering);
}

// With no thresholds there is nothing to compare against. Thus the plan names no clock at all: 0 is
// neither rail, and a caller that applied it would be setting the part to no frequency.
void test_a_null_config_decides_nothing(void)
{
    const PowerPlan p = decide_cfg(EMBED_NULL, 100, (embed_i16)(CFG.temp_hot_c + 5), EMBED_TRUE, 0u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT16(0u, p.cpu_mhz);
    TEST_ASSERT_FALSE(p.throttled);
    TEST_ASSERT_FALSE(p.recovering);
}

// Each field takes its own build flag. The three invariants that feature_en_error.h enforces hold in the result: #error
// on cool >= hot, on min > max, and on busy_pct > 100.
void test_the_defaults_carry_each_build_flag(void)
{
    PowerCfg cfg;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cfg), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(cfg)));
    PowerV.cfg_out = &cfg;
    Power.defaults(protocore_power_mgmt_span());

    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_POWER_MHZ_MAX, cfg.mhz_max);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_POWER_MHZ_MIN, cfg.mhz_min);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_POWER_BUSY_PCT, cfg.busy_pct);
    TEST_ASSERT_EQUAL_INT16(PROTOCORE_POWER_TEMP_HOT_C, cfg.temp_hot_c);
    TEST_ASSERT_EQUAL_INT16(PROTOCORE_POWER_TEMP_COOL_C, cfg.temp_cool_c);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_POWER_RECOVER_MS, cfg.recover_ms);

    TEST_ASSERT_TRUE(cfg.temp_cool_c < cfg.temp_hot_c);
    TEST_ASSERT_TRUE(cfg.mhz_min <= cfg.mhz_max);
    TEST_ASSERT_TRUE(cfg.busy_pct <= 100u);
}

// The call refuses a null destination, and does not write through it. The next fill still lands.
void test_defaults_refuse_a_null_destination(void)
{
    PowerCfg cfg;
    PowerV.cfg_out = EMBED_NULL;
    Power.defaults(protocore_power_mgmt_span());

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cfg), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(cfg)));
    PowerV.cfg_out = &cfg;
    Power.defaults(protocore_power_mgmt_span());
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_POWER_MHZ_MAX, cfg.mhz_max);
}

// ---------------------------------------------------------------------------
// The report: RFC 8259 sec 2 / 3 / 4 / 6 / 7
// ---------------------------------------------------------------------------

static char g_json[128];

static const char *report(const PowerPlan *plan, embed_i16 temp_c, embed_word cap)
{
    PowerV.out_args.plan = plan;
    PowerV.out_args.temp_c = temp_c;
    PowerV.out_args.out = g_json;
    PowerV.out_args.cap = cap;
    Power.json(protocore_power_mgmt_span());
    return g_json;
}

// Every value the walk accepted, in the order it met them.
#define MAX_TOK 16
static char g_tok[MAX_TOK][40];
static int g_ntok;

static int is_ws(char c)
{
    return c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D; // ws, sec 2
}

static int skip_ws(const char *s, int i)
{
    while (is_ws(s[i]))
    {
        i++;
    }
    return i;
}

static int parse_value(const char *s, int i);

// string = quotation-mark *char quotation-mark, unescaped = %x20-21 / %x23-5B / %x5D-10FFFF, sec 7.
static int parse_string(const char *s, int i)
{
    if (s[i] != '"')
    {
        return -1;
    }
    i++;
    for (;;)
    {
        const unsigned char c = (unsigned char)s[i];
        if (c == '"')
        {
            return i + 1;
        }
        if (c == '\\')
        {
            const char e = s[i + 1];
            if (e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't')
            {
                i += 2;
                continue;
            }
            if (e == 'u')
            {
                for (int k = 0; k < 4; k++)
                {
                    const char h = s[i + 2 + k];
                    if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F')))
                    {
                        return -1;
                    }
                }
                i += 6;
                continue;
            }
            return -1;
        }
        if (c < 0x20)
        {
            return -1; // a control character, or the terminator: the string never closed
        }
        i++;
    }
}

// Sec 6 gives number = [ minus ] int [ frac ] [ exp ], and int = zero / ( digit1-9 *DIGIT ). The walker refuses a
// leading zero or a leading plus. Without that refusal, the reading cases prove nothing.
static int parse_number(const char *s, int i)
{
    if (s[i] == '-')
    {
        i++;
    }
    if (s[i] == '0')
    {
        i++;
    }
    else if (s[i] >= '1' && s[i] <= '9')
    {
        while (s[i] >= '0' && s[i] <= '9')
        {
            i++;
        }
    }
    else
    {
        return -1;
    }
    if (s[i] == '.')
    {
        i++;
        if (!(s[i] >= '0' && s[i] <= '9'))
        {
            return -1;
        }
        while (s[i] >= '0' && s[i] <= '9')
        {
            i++;
        }
    }
    if (s[i] == 'e' || s[i] == 'E')
    {
        i++;
        if (s[i] == '+' || s[i] == '-')
        {
            i++;
        }
        if (!(s[i] >= '0' && s[i] <= '9'))
        {
            return -1;
        }
        while (s[i] >= '0' && s[i] <= '9')
        {
            i++;
        }
    }
    return i;
}

// false = %x66.61.6c.73.65, null = %x6e.75.6c.6c, true = %x74.72.75.65, sec 3. Lowercase only.
static int parse_literal(const char *s, int i, const char *lit)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (lit), .cap = MMGR_CARCER_MAX);
    return (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (s + i), .other = (lit), .cap = (n), .ci = EMBED_FALSE) <
            (embed_word)(n)) == 0
               ? i + (int)n
               : -1;
}

static int keep(const char *s, int from, int to)
{
    const int n = to - from;
    if (g_ntok < MAX_TOK && n < (int)EMBED_SIZEOF(g_tok[0]))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_tok[g_ntok]), .src = (s + from), .bytes = ((embed_word)n));
        g_tok[g_ntok][n] = '\0';
        g_ntok++;
    }
    return to;
}

// object = begin-object [ member *( value-separator member ) ] end-object, member = string
// name-separator value, sec 4.
static int parse_object(const char *s, int i)
{
    i = skip_ws(s, i + 1);
    if (s[i] == '}')
    {
        return i + 1;
    }
    for (;;)
    {
        i = skip_ws(s, i);
        int j = parse_string(s, i);
        if (j < 0)
        {
            return -1;
        }
        i = skip_ws(s, j);
        if (s[i] != ':')
        {
            return -1;
        }
        j = parse_value(s, skip_ws(s, i + 1));
        if (j < 0)
        {
            return -1;
        }
        i = skip_ws(s, j);
        if (s[i] == ',')
        {
            i++;
            continue;
        }
        if (s[i] == '}')
        {
            return i + 1;
        }
        return -1;
    }
}

// array = begin-array [ value *( value-separator value ) ] end-array, sec 5.
static int parse_array(const char *s, int i)
{
    i = skip_ws(s, i + 1);
    if (s[i] == ']')
    {
        return i + 1;
    }
    for (;;)
    {
        int j = parse_value(s, skip_ws(s, i));
        if (j < 0)
        {
            return -1;
        }
        i = skip_ws(s, j);
        if (s[i] == ',')
        {
            i++;
            continue;
        }
        if (s[i] == ']')
        {
            return i + 1;
        }
        return -1;
    }
}

// value = false / null / true / object / array / number / string, sec 3.
static int parse_value(const char *s, int i)
{
    int j;
    if (s[i] == '{')
    {
        return parse_object(s, i);
    }
    if (s[i] == '[')
    {
        return parse_array(s, i);
    }
    if (s[i] == '"')
    {
        j = parse_string(s, i);
        return j < 0 ? -1 : keep(s, i, j);
    }
    if ((j = parse_literal(s, i, "false")) > 0)
    {
        return keep(s, i, j);
    }
    if ((j = parse_literal(s, i, "null")) > 0)
    {
        return keep(s, i, j);
    }
    if ((j = parse_literal(s, i, "true")) > 0)
    {
        return keep(s, i, j);
    }
    j = parse_number(s, i);
    return j < 0 ? -1 : keep(s, i, j);
}

// JSON-text = ws value ws, sec 2, with nothing left over.
static int json_ok(const char *s)
{
    g_ntok = 0;
    int i = parse_value(s, skip_ws(s, 0));
    if (i < 0)
    {
        return 0;
    }
    return s[skip_ws(s, i)] == '\0';
}

static int token_int(const char *t, long *out)
{
    int i = 0;
    long sign = 1;
    long v = 0;
    if (t[i] == '-')
    {
        sign = -1;
        i++;
    }
    if (!(t[i] >= '0' && t[i] <= '9'))
    {
        return 0;
    }
    for (; t[i]; i++)
    {
        if (t[i] < '0' || t[i] > '9')
        {
            return 0;
        }
        v = (v * 10) + (t[i] - '0');
    }
    *out = sign * v;
    return 1;
}

static int has_number(long want)
{
    for (int i = 0; i < g_ntok; i++)
    {
        long v;
        if (token_int(g_tok[i], &v) && v == want)
        {
            return 1;
        }
    }
    return 0;
}

static int has_literal(const char *lit)
{
    for (int i = 0; i < g_ntok; i++)
    {
        if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (g_tok[i]), .other = (lit), .cap = MMGR_CARCER_MAX,
                         .ci = EMBED_FALSE)) == 0)
        {
            return 1;
        }
    }
    return 0;
}

// Every report is a JSON-text by the sec 2 grammar. That holds across the whole space of plans that the decision can
// produce, and the range of readings that an int16 can carry.
void test_every_report_is_a_json_text(void)
{
    static const embed_i16 TEMP[] = {(-32767 - 1), (embed_i16)((-32767 - 1) + 1), -100, -40, -1, 0, 1, 25, 85, 32767};
    for (embed_word t = 0; t < EMBED_SIZEOF(TEMP) / EMBED_SIZEOF(TEMP[0]); t++)
    {
        for (int thr = 0; thr < 2; thr++)
        {
            for (int rec = 0; rec < 2; rec++)
            {
                PowerPlan p;
                p.cpu_mhz = (thr || rec) ? CFG.mhz_min : CFG.mhz_max;
                p.throttled = thr ? EMBED_TRUE : EMBED_FALSE;
                p.recovering = rec ? EMBED_TRUE : EMBED_FALSE;
                TEST_ASSERT_TRUE_MESSAGE(json_ok(report(&p, TEMP[t], EMBED_SIZEOF(g_json))), g_json);
                TEST_ASSERT_EQUAL_UINT(
                    (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_json), .cap = MMGR_CARCER_MAX),
                    (unsigned)PowerV.n);
            }
        }
    }
}

// RFC 8259 sec 3: the three literal names are false, null and true, and they MUST be lowercase. The RFC allows no other
// literal names. Thus a report with both flags writes them exactly in those forms.
void test_the_flags_use_the_literal_names_the_rfc_publishes(void)
{
    PowerPlan p;
    p.cpu_mhz = CFG.mhz_min;
    p.throttled = EMBED_TRUE;
    p.recovering = EMBED_FALSE;
    TEST_ASSERT_TRUE(json_ok(report(&p, 85, EMBED_SIZEOF(g_json))));
    TEST_ASSERT_TRUE(has_literal("true"));
    TEST_ASSERT_TRUE(has_literal("false"));

    p.throttled = EMBED_FALSE;
    p.recovering = EMBED_TRUE;
    TEST_ASSERT_TRUE(json_ok(report(&p, 85, EMBED_SIZEOF(g_json))));
    TEST_ASSERT_TRUE(has_literal("true"));
    TEST_ASSERT_TRUE(has_literal("false"));
}

// A reading crosses the report unchanged and in the sec 6 number form. The grammar walker refuses a leading zero and a
// leading plus. Thus the same integer back out of the document shows that the sign and the digits both survived.
void test_a_reading_survives_the_report(void)
{
    static const embed_i16 TEMP[] = {(embed_i16)((-32767 - 1) + 1), -1000, -100, -40, -1, 0, 1, 25, 85, 1000, 32767};
    for (embed_word t = 0; t < EMBED_SIZEOF(TEMP) / EMBED_SIZEOF(TEMP[0]); t++)
    {
        PowerPlan p;
        p.cpu_mhz = CFG.mhz_max;
        p.throttled = EMBED_FALSE;
        p.recovering = EMBED_FALSE;
        TEST_ASSERT_TRUE(json_ok(report(&p, TEMP[t], EMBED_SIZEOF(g_json))));
        TEST_ASSERT_TRUE_MESSAGE(has_number((long)TEMP[t]), g_json);
    }
}

// The clock the plan names crosses the report unchanged too.
void test_the_clock_survives_the_report(void)
{
    static const embed_u16 MHZ[] = {0u, 1u, 80u, 240u, 65535u};
    for (embed_word m = 0; m < EMBED_SIZEOF(MHZ) / EMBED_SIZEOF(MHZ[0]); m++)
    {
        PowerPlan p;
        p.cpu_mhz = MHZ[m];
        p.throttled = EMBED_FALSE;
        p.recovering = EMBED_FALSE;
        TEST_ASSERT_TRUE(json_ok(report(&p, 25, EMBED_SIZEOF(g_json))));
        TEST_ASSERT_TRUE_MESSAGE(has_number((long)MHZ[m]), g_json);
    }
}

// The contract in power_mgmt.h: temp_c is "the die temperature, or -32768 when there is no sensor". A sentinel is
// not a reading. Thus it must not appear as a number. RFC 8259 sec 3 publishes null for exactly this case. A consumer
// that saw -32768 would take it for the coldest reading in the range.
void test_the_sentinel_is_never_reported_as_a_reading(void)
{
    PowerPlan p;
    p.cpu_mhz = CFG.mhz_max;
    p.throttled = EMBED_FALSE;
    p.recovering = EMBED_FALSE;
    TEST_ASSERT_TRUE(json_ok(report(&p, (-32767 - 1), EMBED_SIZEOF(g_json))));
    TEST_ASSERT_TRUE(has_literal("null"));
    TEST_ASSERT_FALSE(has_number(-32768L));

    TEST_ASSERT_TRUE(json_ok(report(&p, (embed_i16)((-32767 - 1) + 1), EMBED_SIZEOF(g_json))));
    TEST_ASSERT_FALSE(has_literal("null"));
    TEST_ASSERT_TRUE(has_number(-32767L));
}

// Half a JSON-text is not a JSON-text. At every capacity below the need of the document, the result is the empty string
// with n == 0. It is never a prefix that a consumer would try to parse.
void test_a_short_buffer_yields_nothing_not_a_prefix(void)
{
    PowerPlan p;
    p.cpu_mhz = CFG.mhz_min;
    p.throttled = EMBED_TRUE;
    p.recovering = EMBED_TRUE;
    (void)report(&p, -40, EMBED_SIZEOF(g_json));
    const embed_word full = PowerV.n;
    TEST_ASSERT_TRUE(full > 0u);

    for (embed_word cap = 1; cap <= full; cap++)
    {
        (void)report(&p, -40, cap);
        TEST_ASSERT_EQUAL_UINT(0u, (unsigned)PowerV.n);
        TEST_ASSERT_EQUAL_CHAR('\0', g_json[0]);
    }

    (void)report(&p, -40, full + 1u);
    TEST_ASSERT_EQUAL_UINT((unsigned)full, (unsigned)PowerV.n);
    TEST_ASSERT_TRUE(json_ok(g_json));
}

// Nothing to describe, nowhere to write it, or no room at all: each reports zero bytes.
void test_the_report_refuses_what_it_cannot_write(void)
{
    PowerPlan p;
    p.cpu_mhz = CFG.mhz_max;
    p.throttled = EMBED_FALSE;
    p.recovering = EMBED_FALSE;

    PowerV.out_args.plan = EMBED_NULL;
    PowerV.out_args.temp_c = 25;
    PowerV.out_args.out = g_json;
    PowerV.out_args.cap = EMBED_SIZEOF(g_json);
    Power.json(protocore_power_mgmt_span());
    TEST_ASSERT_EQUAL_UINT(0u, (unsigned)PowerV.n);

    PowerV.out_args.plan = &p;
    PowerV.out_args.out = EMBED_NULL;
    Power.json(protocore_power_mgmt_span());
    TEST_ASSERT_EQUAL_UINT(0u, (unsigned)PowerV.n);

    PowerV.out_args.out = g_json;
    PowerV.out_args.cap = 0;
    g_json[0] = 'x';
    Power.json(protocore_power_mgmt_span());
    TEST_ASSERT_EQUAL_UINT(0u, (unsigned)PowerV.n);
    TEST_ASSERT_EQUAL_CHAR('x', g_json[0]);
}

// ---------------------------------------------------------------------------
// The device
// ---------------------------------------------------------------------------

// The temperature and the clock come from the part.
void test_the_readings_are_the_ones_of_the_part(void)
{
    protocore_host_set_die_temp_c(-12);
    Power.die_temp(protocore_power_mgmt_span());
    TEST_ASSERT_EQUAL_INT16(-12, PowerV.temp_c);
    protocore_host_set_cpu_mhz(160u);
    Power.cpu_mhz(protocore_power_mgmt_span());
    TEST_ASSERT_EQUAL_UINT16(160u, PowerV.mhz);
}

// The boot sets the reset cause. A later change of the platform answer does not change it.
void test_the_reset_cause_is_read_one_time(void)
{
    static EMBED_ALIGN(16) embed_u8 brown[PROTOCORE_POWER_MGMT_BORROW];
    static EMBED_ALIGN(16) embed_u8 clean[PROTOCORE_POWER_MGMT_BORROW];
    protocore_host_set_brownout(1);
    Power.brownout(brown);
    TEST_ASSERT_TRUE(PowerV.ok);
    protocore_host_set_brownout(0);
    Power.brownout(brown);
    TEST_ASSERT_TRUE(PowerV.ok);
    Power.brownout(clean);
    TEST_ASSERT_FALSE(PowerV.ok);
    protocore_host_set_brownout(1);
    Power.brownout(clean);
    TEST_ASSERT_FALSE(PowerV.ok);
}

// A plan sets the clock where the clock is a different one. No plan, and a plan with no clock, set nothing.
void test_a_plan_sets_the_clock(void)
{
    PowerPlan plan = {0};
    protocore_host_set_cpu_mhz(240u);
    PowerV.out_args.plan = EMBED_NULL;
    Power.apply(protocore_power_mgmt_span());
    TEST_ASSERT_FALSE(PowerV.ok);
    PowerV.out_args.plan = &plan;
    Power.apply(protocore_power_mgmt_span());
    TEST_ASSERT_FALSE(PowerV.ok);
    plan.cpu_mhz = 80u;
    Power.apply(protocore_power_mgmt_span());
    TEST_ASSERT_TRUE(PowerV.ok);
    Power.cpu_mhz(protocore_power_mgmt_span());
    TEST_ASSERT_EQUAL_UINT16(80u, PowerV.mhz);
    Power.apply(protocore_power_mgmt_span());
    TEST_ASSERT_FALSE(PowerV.ok);
}

// The radio memory goes back one time. A part that refuses it keeps the memory, and a later call tries again.
void test_the_radio_memory_goes_back_one_time(void)
{
    static EMBED_ALIGN(16) embed_u8 first[PROTOCORE_POWER_MGMT_BORROW];
    static EMBED_ALIGN(16) embed_u8 second[PROTOCORE_POWER_MGMT_BORROW];
    Power.gate_bt(first);
    TEST_ASSERT_TRUE(PowerV.ok);
    TEST_ASSERT_TRUE(protocore_host_bt_released());
    Power.gate_bt(first);
    TEST_ASSERT_FALSE(PowerV.ok);
    Power.gate_bt(second); // the platform has nothing to give back
    TEST_ASSERT_FALSE(PowerV.ok);
    protocore_host_platform_reset();
    Power.gate_bt(second);
    TEST_ASSERT_TRUE(PowerV.ok);
}
