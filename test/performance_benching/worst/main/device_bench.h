// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file device_bench.h
 * @brief The macros of common/device_bench.h, for the program that measures the longest time of each function.
 *
 * Each bench of this folder tree includes this header in place of the one in common/. An op of a bench then runs one
 * time for each call depth, and worst.c measures the functions of that depth.
 */

#ifndef PROTOCORE_PERF_WORST_DEVICE_BENCH_H
#define PROTOCORE_PERF_WORST_DEVICE_BENCH_H

#include "server/clock/clock.h"
#include "shared/console/console.h" // each bench takes its text calls from here

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

/** @brief Starts the measurement of the functions of the call depth @p depth. */
void worst_begin(embed_u32 depth);

/**
 * @brief Stops the measurement.
 * @return EMBED_TRUE when a function of that depth ran. Then the next depth can have functions too.
 */
embed_bool worst_end(void);

/** @brief Runs @p expr one time for each call depth that it has. */
#define DBENCH_WORST(expr)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        embed_u32 worst_depth_ = 0u;                                                                                   \
        embed_bool worst_more_ = EMBED_TRUE;                                                                           \
        while (worst_more_)                                                                                            \
        {                                                                                                              \
            worst_begin(worst_depth_);                                                                                 \
            expr;                                                                                                      \
            worst_more_ = worst_end();                                                                                 \
            worst_depth_++;                                                                                            \
        }                                                                                                              \
    } while (0)

/** @brief One op of a bench. The count of its turns has no use here. */
#define DBENCH_OP(label_, turns_, expr) DBENCH_WORST(expr)
/** @brief One op of a bench over many octets. The rate has no use here. */
#define DBENCH_BULK(label_, turns_, bytes_, expr) DBENCH_WORST(expr)
/** @brief The program writes the name of each bench. */
#define DBENCH_BANNER(label_) ((void)0)
/** @brief A bench has a loop that does not end. The program needs one turn of it. */
#define DBENCH_DONE() return
/** @brief worst.c has the start of the program. */
#define DBENCH_MAIN(label_)
/** @brief A bench can write a text of its own, and the program does not need it. */
#define DBENCH_SAY(text_) ((void)0)

/** @brief The ops of one bench. The build gives each of them its own name. */
void dbench_run(void);

#endif // PROTOCORE_PERF_WORST_DEVICE_BENCH_H
