// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file worst_suite.h
 * @brief The runner of a unit test suite on the board. board.py writes one source file for each suite, and that file
 * calls it.
 */

#ifndef PROTOCORE_PERF_WORST_SUITE_H
#define PROTOCORE_PERF_WORST_SUITE_H

/** @brief A test, or the step before or after each test of a suite. */
typedef void (*WorstStep)(void);

/** @brief Runs @p test one time for each call depth that it has, with its two steps around it. */
void worst_test(WorstStep test, WorstStep before, WorstStep after);

#endif // PROTOCORE_PERF_WORST_SUITE_H
