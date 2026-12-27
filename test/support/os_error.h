// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file os_error.h
 * @brief The code of the last OS call that failed, for the peer programs of the tests on Linux.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TEST_OS_ERROR_H
#define PROTOCORE_TEST_OS_ERROR_H

#include <linux/errno.h> // EAGAIN and the other codes of the kernel

// Each C library of Linux keeps the code of a thread at this address.
#ifdef __cplusplus
extern "C" int *__errno_location(void) noexcept(EMBED_TRUE);
#else
extern int *__errno_location(void);
#endif

/** @brief The code of the last OS call of this thread that failed. */
static inline int os_error(void)
{
    return *__errno_location();
}

// The names that the headers of the kernel do not have.
#ifndef EWOULDBLOCK
#define EWOULDBLOCK EAGAIN
#endif

#endif // PROTOCORE_TEST_OS_ERROR_H
