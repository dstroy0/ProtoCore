// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the two arenas of the ghost (src/server/core/worker/worker.c).
//
// The temporary tier of a cellblock starts at the top of the cellblock and goes down. Thus a temporary cell starts on a
// word only where the size of the cellblock is a whole number of words. The owner word at the foot of each cell takes
// atomic stores. A die with strict alignment faults at such a store to an address off a word. The build of this suite
// pins each arena two octets past a word boundary, as a sum of odd terms can be.

#include "server/core/worker/worker.h"

#include <unity.h>

/** @brief The size of each borrow: not a whole number of words. */
#define WORKER_ARENA_BORROW 3u

void setUp(void)
{
}

void tearDown(void)
{
}

// A temporary borrow from the secure arena starts on a word.
void test_a_temporary_borrow_of_the_secure_arena_is_word_aligned(void)
{
    void *const borrow = protocore_secure_guard()->temporary_buf_alloc(WORKER_ARENA_BORROW, protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(borrow);
    // Explicit cast reads the address as an integer for the test of its low bits
    TEST_ASSERT_EQUAL_UINT(0u, (uintptr_t)borrow % MMGR_CARCER_ALIGN);
    protocore_secure_guard()->buf_release(borrow, protocore_secure_owner());
}

// A temporary borrow from the plaintext arena starts on a word.
void test_a_temporary_borrow_of_the_plaintext_arena_is_word_aligned(void)
{
    void *const borrow = protocore_plain_guard()->temporary_buf_alloc(WORKER_ARENA_BORROW, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(borrow);
    // Explicit cast reads the address as an integer for the test of its low bits
    TEST_ASSERT_EQUAL_UINT(0u, (uintptr_t)borrow % MMGR_CARCER_ALIGN);
    protocore_plain_guard()->buf_release(borrow, protocore_plain_owner());
}
