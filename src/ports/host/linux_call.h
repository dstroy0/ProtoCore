// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file linux_call.h
 * @brief A call of the Linux kernel, with no function of the C library.
 *
 * The numbers and the flags come from the headers of the kernel. A result from -4095 to -1 is an error number with a
 * minus sign, and errno does not change.
 */

#ifndef PROTOCORE_LINUX_CALL_H
#define PROTOCORE_LINUX_CALL_H

#if defined(__linux__)

#include "embed_types.h" // the widths

#include <asm/fcntl.h>  // O_RDONLY and its group, AT_FDCWD
#include <asm/unistd.h> // __NR_read and its group

/** @brief The directory of a path that does not start at the root: the current one. */
#define PROTOCORE_LINUX_HERE (-100L)

/** @brief Calls @p number of the kernel with four operands. A call that takes fewer does not read the others. */
static inline long protocore_linux_call(long number, long first, long second, long third, long fourth)
{
#if defined(__x86_64__)
    long result = number;
    register long fourth_register __asm__("r10") = fourth;
    __asm__ volatile("syscall"
                     : "+a"(result)
                     : "D"(first), "S"(second), "d"(third), "r"(fourth_register)
                     : "rcx", "r11", "memory");
    return result;
#elif defined(__i386__)
    long result = number;
    __asm__ volatile("int $0x80" : "+a"(result) : "b"(first), "c"(second), "d"(third), "S"(fourth) : "memory");
    return result;
#elif defined(__aarch64__)
    register long number_register __asm__("x8") = number;
    register long result __asm__("x0") = first;
    register long second_register __asm__("x1") = second;
    register long third_register __asm__("x2") = third;
    register long fourth_register __asm__("x3") = fourth;
    __asm__ volatile("svc 0"
                     : "+r"(result)
                     : "r"(number_register), "r"(second_register), "r"(third_register), "r"(fourth_register)
                     : "memory");
    return result;
#elif defined(__riscv) && __riscv_xlen == 64
    register long number_register __asm__("a7") = number;
    register long result __asm__("a0") = first;
    register long second_register __asm__("a1") = second;
    register long third_register __asm__("a2") = third;
    register long fourth_register __asm__("a3") = fourth;
    __asm__ volatile("ecall"
                     : "+r"(result)
                     : "r"(number_register), "r"(second_register), "r"(third_register), "r"(fourth_register)
                     : "memory");
    return result;
#else
#error "linux_call.h has the kernel calls of x86, AArch64 and 64-bit RISC-V. Add the registers of this processor."
#endif
}

/** @brief Opens the file at @p path with the O_* flags @p flags and the rights @p rights. Below zero for an error. */
static inline int protocore_linux_open(const char *path, int flags, int rights)
{
    // Explicit cast narrows the descriptor or the error, which an int holds
    return (int)protocore_linux_call(__NR_openat, PROTOCORE_LINUX_HERE, (long)path, flags, rights);
}

/** @brief Reads at most @p size octets into @p bytes. Below zero for an error. */
static inline long protocore_linux_read(int file, void *bytes, embed_word size)
{
    // Explicit casts give each operand the width of a register
    return protocore_linux_call(__NR_read, file, (long)bytes, (long)size, 0);
}

/** @brief Writes at most @p size octets from @p bytes. Below zero for an error. */
static inline long protocore_linux_write(int file, const void *bytes, embed_word size)
{
    // Explicit casts give each operand the width of a register
    return protocore_linux_call(__NR_write, file, (long)bytes, (long)size, 0);
}

/** @brief Closes the descriptor @p file. */
static inline void protocore_linux_close(int file)
{
    (void)protocore_linux_call(__NR_close, file, 0, 0, 0);
}

#endif // __linux__

#endif // PROTOCORE_LINUX_CALL_H
