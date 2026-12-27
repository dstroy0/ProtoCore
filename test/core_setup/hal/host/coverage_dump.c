// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

#include "ports/host/linux_call.h" // rt_sigaction: the call of the kernel that installs a handler

#define COVERAGE_SIGNAL_INT 2L          // SIGINT of the kernel
#define COVERAGE_SIGNAL_TERM 15L        // SIGTERM of the kernel
#define COVERAGE_HAS_RESTORER 0x4000000 // SA_RESTORER of the kernel: the field restorer has an address

// The gcov runtime: it writes the counters of each instrumented object to its .gcda file.
extern void __gcov_dump(void);

// The handler of SIGTERM and SIGINT. The loop of the example has one thread, and the handler runs one time.
static void coverage_dump_stop(int signal_number)
{
    (void)signal_number;
    __gcov_dump();
    (void)protocore_linux_call(__NR_exit_group, 0, 0, 0, 0);
}

// The process installs the handler before main runs.
__attribute__((constructor)) static void coverage_dump_install(void)
{
    // The form of the kernel. The handler ends the process, thus nothing runs the restorer.
    const struct
    {
        void (*handler)(int);
        unsigned long flags;
        void (*restorer)(int);
        embed_u64 mask;
    } action = {coverage_dump_stop, COVERAGE_HAS_RESTORER, coverage_dump_stop, 0u};
    // Explicit casts give each operand the width of a register
    const long mask_size = (long)EMBED_SIZEOF(action.mask);
    (void)protocore_linux_call(__NR_rt_sigaction, COVERAGE_SIGNAL_TERM, (long)&action, 0, mask_size);
    (void)protocore_linux_call(__NR_rt_sigaction, COVERAGE_SIGNAL_INT, (long)&action, 0, mask_size);
}

#endif // __linux__
