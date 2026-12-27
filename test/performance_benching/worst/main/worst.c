// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

#include "esp32s3/rom/cache.h" // the calls that empty the cache
#include "esp_attr.h"
#include "esp_cpu.h"

/** @brief The most functions that one bench can run. A bench with more of them says so. */
#define WORST_ROWS 1024u
/** @brief The mark of a count that lived through a start of the board. */
#define WORST_MARK 0x57435354u
/** @brief The cycles of the wait that proves the measurement: 100 microseconds. */
#define WORST_PROOF 24000u
/** @brief The stack of the task that runs the benches, in octets. */
#define WORST_STACK 24576u

/** @brief One function: its address, and the cycles of its longest call. */
typedef struct
{
    uint32_t place;
    uint32_t cycles;
} WorstRow;

static WorstRow s_rows[WORST_ROWS];
static uint32_t s_count;
static uint32_t s_lost;   ///< the functions that found no free row
static uint32_t s_depth;  ///< the functions that are open
static uint32_t s_wanted; ///< the depth that this run measures
static uint32_t s_seen;   ///< the calls of that depth
static uint32_t s_began;
static uint32_t s_state; ///< the interrupts before the call
static volatile embed_bool s_on;

static RTC_NOINIT_ATTR uint32_t s_mark;
static RTC_NOINIT_ATTR uint32_t s_bench; ///< the bench that runs now

void __cyg_profile_func_enter(void *place, void *from);
void __cyg_profile_func_exit(void *place, void *from);

static void worst_keep(uint32_t place, uint32_t cycles)
{
    uint32_t at = 0u;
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
    const uint32_t depth = s_depth;
    s_depth = depth + 1u;
    if (depth == s_wanted)
    {
        s_state = portSET_INTERRUPT_MASK_FROM_ISR();
        Cache_Invalidate_DCache_All();
        Cache_Invalidate_ICache_All();
        s_began = esp_cpu_get_cycle_count();
    }
}

IRAM_ATTR void __cyg_profile_func_exit(void *place, void *from)
{
    const uint32_t now = esp_cpu_get_cycle_count();
    (void)from;
    if (!s_on)
    {
        return;
    }
    s_depth--;
    if (s_depth == s_wanted)
    {
        portCLEAR_INTERRUPT_MASK_FROM_ISR(s_state);
        s_seen++;
        // Explicit cast takes the address of a function, which has 32 bits on this processor
        worst_keep((uint32_t)place, now - s_began);
    }
}

void worst_begin(uint32_t depth)
{
    s_depth = 0u;
    s_wanted = depth;
    s_seen = 0u;
    s_on = EMBED_TRUE;
}

embed_bool worst_end(void)
{
    s_on = EMBED_FALSE;
    return (embed_bool)(s_seen != 0u);
}

// One line of the console: a word, a number, a second number.
static void worst_say(const char *word, uint32_t first, uint32_t second)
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

// Measures a wait of a known length, as if it is a function of the library. board.py compares the two numbers.
static void worst_prove(void)
{
    void *const place = (void *)worst_prove;
    s_count = 0u;
    worst_begin(0u);
    __cyg_profile_func_enter(place, NULL);
    const uint32_t start = esp_cpu_get_cycle_count();
    while (esp_cpu_get_cycle_count() - start < WORST_PROOF)
    {
    }
    __cyg_profile_func_exit(place, NULL);
    (void)worst_end();
    worst_say("proof", s_rows[0].cycles, WORST_PROOF);
    vTaskDelay(20u);
}

static void worst_task(void *arg)
{
    (void)arg;
    worst_prove();
    for (; s_bench < WORST_BENCHES; s_bench++)
    {
        s_count = 0u;
        s_lost = 0u;
        worst_say(worst_list[s_bench].name, s_bench, WORST_BENCHES);
        vTaskDelay(20u);
        worst_list[s_bench].run();
        s_on = EMBED_FALSE;
        for (uint32_t at = 0u; at < s_count; at++)
        {
            worst_say("f", s_rows[at].place, s_rows[at].cycles);
            // The port of the console sends a small number of lines in one tick.
            vTaskDelay(1u);
        }
        worst_say("end", s_count, s_lost);
        vTaskDelay(20u);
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
    vTaskDelay(2500u);
    if (s_mark == WORST_MARK)
    {
        worst_say("stopped", s_bench, 0u);
        s_bench++;
    }
    else
    {
        s_mark = WORST_MARK;
        s_bench = 0u;
    }
    xTaskCreatePinnedToCore(worst_task, "worst", WORST_STACK, NULL, 24, NULL, 0);
}
