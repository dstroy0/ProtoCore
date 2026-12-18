// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file coverage_dump.c
 * @brief The stop of an instrumented host example: SIGTERM or SIGINT writes the gcov counters, then ends the process.
 *
 * A host example runs its loop until a signal stops it. The gcov runtime writes its counters at a normal exit, and a
 * default SIGTERM ends the process before that. Thus a build with PROTOCORE_HOST_COVERAGE links this file. Its handler
 * writes the counters, then ends the process with status 0. The example itself does not change.
 */

#if defined(__linux__)

#include <signal.h>
#include <unistd.h>

// The gcov runtime: it writes the counters of each instrumented object to its .gcda file.
extern void __gcov_dump(void);

// The handler of SIGTERM and SIGINT. The loop of the example has one thread, and the handler runs one time.
static void coverage_dump_stop(int signal_number)
{
    (void)signal_number;
    __gcov_dump();
    _exit(0);
}

// The process installs the handler before main runs.
__attribute__((constructor)) static void coverage_dump_install(void)
{
    struct sigaction action = {0};
    action.sa_handler = coverage_dump_stop;
    (void)sigemptyset(&action.sa_mask);
    (void)sigaction(SIGTERM, &action, NULL);
    (void)sigaction(SIGINT, &action, NULL);
}

#endif // __linux__
