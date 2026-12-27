// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file worst.c
 * @brief Measures the longest time of each function of the library on an ESP32-S3, in cycles of the processor.
 *
 * The compiler puts a call at the start and at the end of each function of the library. The benches of this tree call
 * the library. For each op, one run measures the functions of one call depth, and the functions inside them only count.
 *
 * Each measured call starts with an empty cache, and no interrupt comes into it. Thus each line of its code and of its
 * constants comes from the flash. The count of the functions inside stays in the number. Thus a time can be too long,
 * and it is never too short.
 *
 * The program writes a line `WC <address> <cycles>` for each function. tools/ci_tooling/trace/board.py reads them. A
 * bench that stops the board does not stop the program: the board starts again, and the program goes on with the next
 * bench.
 */

#include "device_bench.h"
#include "worst_list.h" // the benches of this image
#include "worst_suite.h"

#include "esp32s3/rom/cache.h" // the calls that empty the cache
#include "esp_attr.h"
#include "esp_cpu.h"
#include "esp_system.h"
#include "esp_timer.h"

#include <unity.h> // the test framework: a test that stops comes back to the runner

/** @brief The most functions that one bench can run. A bench with more of them says so. */
#define WORST_ROWS 1024u
/** @brief The mark of a count that lived through a start of the board. Another image has another mark. */
#define WORST_MARK (0x57435354u ^ WORST_SHEET)
/** @brief The cycles of the wait that proves the measurement: 100 microseconds. */
#define WORST_PROOF 24000u
/** @brief The stack of the task that runs the benches, in octets. */
#define WORST_STACK 32768u
/** @brief The tests of one suite that can stop the board. The program goes on with the next suite after that. */
#define WORST_SKIPS 12u
/** @brief The most octets of the text of a check that fails, its terminator included. */
#define WORST_TEXT 200u
/** @brief The number of a test when no test runs. */
#define WORST_NO_TEST 0xFFFFFFFFu
/** @brief The most calls that one run measures. An empty cache makes each of them slow. */
#define WORST_CALLS 1000u
/** @brief The most time of all runs of one test, in microseconds. */
#define WORST_TEST_US 20000000

/** @brief One function: its address, and the cycles of its longest call. */
typedef struct
{
    embed_u32 place;
    embed_u32 cycles;
} WorstRow;

extern embed_u8 _worst_shared_start[]; ///< the linker gives it: the memory that the arrays of all suites share
extern embed_u8 _worst_shared_end[];
static WorstRow s_rows[WORST_ROWS];
static embed_u32 s_count;
static embed_u32 s_lost;   ///< the functions that found no free row
static embed_u32 s_depth;  ///< the functions that are open
static embed_u32 s_wanted; ///< the depth that this run measures
static embed_u32 s_seen;   ///< the calls of that depth
static embed_u32 s_began;
static embed_u32 s_state; ///< the interrupts before the call
static volatile embed_bool s_on;
static embed_bool s_open;  ///< a measured call did not end yet
static embed_u32 s_test;   ///< the number of the next test of the suite
static embed_u32 s_failed; ///< the tests that did not pass

static RTC_NOINIT_ATTR embed_u32 s_mark;
static RTC_NOINIT_ATTR embed_u32 s_bench;   ///< the bench that runs now
static RTC_NOINIT_ATTR embed_u32 s_running; ///< the test that runs now
static RTC_NOINIT_ATTR embed_u32 s_skips;
static RTC_NOINIT_ATTR embed_u32 s_planned;           ///< not 0: the program made the last start of the board
static RTC_NOINIT_ATTR embed_u32 s_skip[WORST_SKIPS]; ///< the tests of this suite that stopped the board

void __cyg_profile_func_enter(void *place, void *from);
void __cyg_profile_func_exit(void *place, void *from);

static void worst_keep(embed_u32 place, embed_u32 cycles)
{
    embed_u32 at = 0u;
    while (at < s_count && s_rows[at].place != place)
    {
        at++;
    }
    if (at == WORST_ROWS)
    {
        s_lost++;
        return;
    }
    if (at == s_count)
    {
        s_rows[at].place = place;
        s_rows[at].cycles = 0u;
        s_count++;
    }
    s_rows[at].cycles = cycles > s_rows[at].cycles ? cycles : s_rows[at].cycles;
}

IRAM_ATTR void __cyg_profile_func_enter(void *place, void *from)
{
    (void)place;
    (void)from;
    if (!s_on)
    {
        return;
    }
    const embed_u32 depth = s_depth;
    s_depth = depth + 1u;
    if (depth == s_wanted && s_seen < WORST_CALLS)
    {
        s_open = EMBED_TRUE;
        s_state = portSET_INTERRUPT_MASK_FROM_ISR();
        Cache_Invalidate_DCache_All();
        Cache_Invalidate_ICache_All();
        s_began = esp_cpu_get_cycle_count();
    }
}

IRAM_ATTR void __cyg_profile_func_exit(void *place, void *from)
{
    const embed_u32 now = esp_cpu_get_cycle_count();
    (void)from;
    if (!s_on)
    {
        return;
    }
    s_depth--;
    if (s_depth == s_wanted && s_open)
    {
        portCLEAR_INTERRUPT_MASK_FROM_ISR(s_state);
        s_open = EMBED_FALSE;
        s_seen++;
        // Explicit cast takes the address of a function, which has 32 bits on this processor
        worst_keep((embed_u32)place, now - s_began);
    }
}

void worst_begin(embed_u32 depth)
{
    s_depth = 0u;
    s_wanted = depth;
    s_seen = 0u;
    s_on = EMBED_TRUE;
}

embed_bool worst_end(void)
{
    s_on = EMBED_FALSE;
    if (s_open)
    {
        // A test that jumps out of a measured call leaves its interrupts off.
        portCLEAR_INTERRUPT_MASK_FROM_ISR(s_state);
        s_open = EMBED_FALSE;
    }
    return (embed_bool)(s_seen != 0u);
}

// One line of the console: a word, a number, a second number.
static void worst_say(const char *word, embed_u32 first, embed_u32 second)
{
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, 3u, "WC "},
                                               MMGR_STR,
                                               {MMGR_FK_LIT, 0u, 1u, " "},
                                               MMGR_U32,
                                               {MMGR_FK_LIT, 0u, 1u, " "},
                                               MMGR_U32,
                                               {MMGR_FK_LIT, 0u, 1u, "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VSTR(word), MMGR_VU32(first), MMGR_VU32(second)}, 3u);
}

// The text of the first check that fails in a test. The test framework writes it one octet at a time.
static char s_text[WORST_TEXT];
static embed_u32 s_text_len;
void __wrap_unity_putc(int octet);
void __wrap_unity_putc(int octet)
{
    if (s_text_len < WORST_TEXT - 1u && octet != '\n')
    {
        // Explicit cast narrows an octet of the text to a character
        s_text[s_text_len] = (char)octet;
        s_text_len++;
    }
}

void worst_test(WorstStep test, WorstStep before, WorstStep after)
{
    const embed_u32 number = s_test;
    s_test = number + 1u;
    for (embed_u32 at = 0u; at < s_skips; at++)
    {
        if (s_skip[at] == number)
        {
            return;
        }
    }
    s_running = number;
    const embed_i64 began = esp_timer_get_time();
    embed_bool more = EMBED_TRUE;
    embed_u32 failed = WORST_NO_TEST; // the depth of the first run that did not pass
    Unity.CurrentTestFailed = 0u;
    s_text_len = 0u;
    for (embed_u32 depth = 0u; more && esp_timer_get_time() - began < WORST_TEST_US; depth++)
    {
        worst_begin(depth);
        if (TEST_PROTECT())
        {
            before();
            test();
        }
        if (TEST_PROTECT())
        {
            after();
        }
        more = worst_end();
        if (Unity.CurrentTestFailed != 0u && failed == WORST_NO_TEST)
        {
            failed = depth;
            s_text[s_text_len] = '\0';
        }
        // The idle task runs here.
        vTaskDelay(1u);
    }
    if (failed != WORST_NO_TEST)
    {
        s_failed++;
        worst_say("failed", number, failed);
        protocore_console_put(PROTOCORE_CONSOLE_OUT,
                              (const mmgr_field[]){MMGR_STR, {MMGR_FK_LIT, 0u, 1u, "\n"}, MMGR_END},
                              (const mmgr_fval[]){MMGR_VSTR(s_text)}, 1u);
    }
    s_running = WORST_NO_TEST;
}

// Measures a wait of a known length, as if it is a function of the library. board.py compares the two numbers.
static void worst_prove(void)
{
    void *const place = (void *)worst_prove;
    s_count = 0u;
    worst_begin(0u);
    __cyg_profile_func_enter(place, EMBED_NULL);
    const embed_u32 start = esp_cpu_get_cycle_count();
    while (esp_cpu_get_cycle_count() - start < WORST_PROOF)
    {
    }
    __cyg_profile_func_exit(place, EMBED_NULL);
    (void)worst_end();
    worst_say("proof", s_rows[0].cycles, WORST_PROOF);
    vTaskDelay(20u);
}

static void worst_task(void *arg)
{
    (void)arg;
    worst_prove();
    if (s_bench < WORST_BENCHES)
    {
        s_count = 0u;
        s_lost = 0u;
        // Explicit cast takes the distance of two places of one memory, and the second is behind the first
        EMBED_CALL(memor.set, MemoriaCfg, .dst = _worst_shared_start, .val = 0,
                   .bytes = (embed_word)(_worst_shared_end - _worst_shared_start));
        s_test = 0u;
        s_failed = 0u;
        s_running = WORST_NO_TEST;
        worst_say(worst_list[s_bench].name, s_bench, WORST_BENCHES);
        vTaskDelay(20u);
        worst_list[s_bench].run();
        s_on = EMBED_FALSE;
        for (embed_u32 at = 0u; at < s_count; at++)
        {
            worst_say("f", s_rows[at].place, s_rows[at].cycles);
            // The port of the console sends a small number of lines in one tick.
            vTaskDelay(1u);
        }
        worst_say("tests", s_test, s_failed);
        worst_say("end", s_count, s_lost);
        vTaskDelay(20u);
        // Each bench starts with the pools of a board that just started, as each test program of the host does.
        s_bench++;
        s_skips = 0u;
        s_planned = 1u;
        esp_restart();
    }
    s_mark = 0u;
    for (;;)
    {
        worst_say("done", WORST_BENCHES, 0u);
        vTaskDelay(1000u);
    }
}

void app_main(void);
void app_main(void)
{
    if (s_mark == WORST_MARK && s_planned != 0u)
    {
        vTaskDelay(200u);
    }
    else if (s_mark == WORST_MARK)
    {
        vTaskDelay(1000u);
        worst_say("stopped", s_bench, s_running);
        if (s_running == WORST_NO_TEST || s_skips >= WORST_SKIPS)
        {
            s_bench++;
            s_skips = 0u;
        }
        else
        {
            // The suite starts again without the test that stopped the board.
            s_skip[s_skips] = s_running;
            s_skips++;
        }
    }
    else
    {
        vTaskDelay(2500u);
        s_mark = WORST_MARK;
        s_bench = 0u;
        s_skips = 0u;
    }
    s_planned = 0u;
    xTaskCreatePinnedToCore(worst_task, "worst", WORST_STACK, EMBED_NULL, 24, EMBED_NULL, 0);
}
