// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file linux_start.c
 * @brief The start of a Linux program that links no C library, and the hooks that embedded_types asks a program for.
 *
 * A program with this file links with -nostdlib. The kernel enters at _start, and the end of main ends the process.
 * The program has one thread. Thus its place is always 0. No constructor runs before main.
 *
 * The compiler writes calls of memcpy, memmove, memset and memcmp where no source has one. The string shim of MMgr
 * defines the four, over the calls of MMgr.
 */

#if defined(__linux__)

#include "ports/host/linux_call.h" // The calls of the kernel.

#include "embed_turnstile.h" // The hooks: embed_word_wait, embed_word_wake, embed_clock_ns, embed_thread_place.

#include "../../../deps/MMgr/src/config/mmgr_string_shim.c"

EMBED_BEGIN_DECLS

#define LINUX_CLOCK_MONOTONIC 1L
#define LINUX_FUTEX_WAIT_PRIVATE 128L
#define LINUX_FUTEX_WAKE_PRIVATE 129L
#define LINUX_EVERY_WAITER 0x7FFFFFFFL
#define LINUX_SECOND_NS 1000000000ULL

/** @brief A time of the kernel: the seconds, and the nanoseconds. */
typedef struct
{
    long seconds;
    long nanoseconds;
} LinuxTime;

extern int main(int count, char **words);

/** @brief The first function in C. The kernel puts the count of the words at @p stack, and then the words. */
__attribute__((noreturn, used)) void protocore_linux_start(long *stack);
void protocore_linux_start(long *stack)
{
    // Explicit casts narrow the count, which is small, and give the words their type
    const int status = main((int)stack[0], (char **)(stack + 1));

    for (;;)
    {
        (void)protocore_linux_call(__NR_exit_group, status, 0, 0, 0);
    }
}

// The kernel gives the address of the count in the stack pointer. That address is the operand of the first function.
#if defined(__x86_64__)
__asm__(".text\n.globl _start\n.type _start, @function\n_start:\n"
        "    xorl %ebp, %ebp\n    movq %rsp, %rdi\n    andq $-16, %rsp\n    call protocore_linux_start\n");
#elif defined(__aarch64__)
__asm__(".text\n.globl _start\n.type _start, %function\n_start:\n"
        "    mov x29, #0\n    mov x30, #0\n    mov x0, sp\n    bl protocore_linux_start\n");
#elif defined(__riscv)
__asm__(".text\n.globl _start\n.type _start, @function\n_start:\n"
        ".option push\n.option norelax\n    la gp, __global_pointer$\n.option pop\n"
        "    mv a0, sp\n    andi sp, sp, -16\n    call protocore_linux_start\n");
#endif

// The address of the 32 bits that the kernel compares: the low half of the word. A big-endian machine with a word of 64
// bits has that half last. The wait and the wake must have the same address.
static long futex_at(const embed_atomic_word *word)
{
    const embed_word low = EMBED_BIG_ENDIAN ? EMBED_SIZEOF(embed_atomic_word_value) - EMBED_SIZEOF(embed_u32) : 0u;
    // Explicit casts give the address the width of a register
    return (long)((embed_address)&word->value + low);
}

int embed_word_wait(const EmbedWordWaitCfg *args)
{
    if (args->nanoseconds != 0u)
    {
        // Explicit casts widen the limit, and then give each part the type of the kernel, which holds it
        const LinuxTime span = {.seconds = (long)((embed_u64)args->nanoseconds / LINUX_SECOND_NS),
                                .nanoseconds = (long)((embed_u64)args->nanoseconds % LINUX_SECOND_NS)};
        const long limit = args->nanoseconds == EMBED_WAIT_INFINITE ? 0L : (long)&span;

        // The kernel compares 32 bits of the word. Explicit casts give each operand the width of a register.
        (void)protocore_linux_call(__NR_futex, futex_at(args->word), LINUX_FUTEX_WAIT_PRIVATE,
                                   (long)(embed_u32)args->old_value, limit);
    }
    return EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = args->word) != args->old_value;
}

void embed_word_wake(const EmbedWordWakeCfg *args)
{
    (void)protocore_linux_call(__NR_futex, futex_at(args->word), LINUX_FUTEX_WAKE_PRIVATE, LINUX_EVERY_WAITER, 0);
}

embed_word embed_clock_ns(void)
{
    LinuxTime now = {0, 0};

    // Explicit cast gives the address the width of a register
    (void)protocore_linux_call(__NR_clock_gettime, LINUX_CLOCK_MONOTONIC, (long)&now, 0, 0);
    // Explicit casts: no field is below zero, and the clock counts modulo the word
    return (embed_word)((embed_u64)now.seconds * LINUX_SECOND_NS + (embed_u64)now.nanoseconds);
}

embed_u32 embed_thread_place(void)
{
    return 0u;
}

EMBED_END_DECLS

#endif // __linux__
