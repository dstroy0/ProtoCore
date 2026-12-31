// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_os.h
 * @brief The console, the files, the environment and the exit of a host program, over the calls of the OS.
 *
 * A host program takes no C library call. Each call here goes to the OS. On Windows that is kernel32, on Linux the
 * kernel through linux_call.h, and on macOS libSystem. The program builds its text with MMgr
 * first, and then writes the octets. A file is a handle: an embed_i64 that is -1 where the open failed.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HOST_OS_H
#define PROTOCORE_HOST_OS_H

#include "embed_types.h" // the widths, embed_word and embed_bool

#include "cellularum_laboro/cellularum_laboro.h" // cellul: the walk over the environment block

#if defined(_WIN32)
// Only the kernel calls are in use. Thus the window, message and drawing parts stay out, with each name that they
// declare.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define NOUSER
#define NOGDI
#include <windows.h>
// These macros are plain words, and a source of the tree can have a variable with such a name. No call here needs them.
#undef near
#undef far
#undef IN
#undef OUT
#undef IGNORE
#elif defined(__APPLE__)
#include <fcntl.h>
#include <mach/mach_time.h> // mach_absolute_time: the monotonic count of the kernel
#include <unistd.h>
#else
#include "ports/host/linux_call.h" // the calls of the kernel
#endif

#ifdef __cplusplus
extern "C"
{
#endif

/** @brief The console streams: the output of the program, and its errors. */
#define PROTOCORE_CONSOLE_OUT 1u
#define PROTOCORE_CONSOLE_ERR 2u

/** @brief The modes of a file open: read a file that exists, or write a new one in place of what is there. */
#define PROTOCORE_FILE_READ 1u
#define PROTOCORE_FILE_WRITE 2u
/** @brief The mode of an open for reads and writes at each place. A file that is not there gets made. */
#define PROTOCORE_FILE_UPDATE 3u

    /** @brief Write @p len octets of @p buf to the console stream @p stream. Returns the octets written, or -1. */
    static inline int protocore_platform_console_write(embed_u8 stream, const void *buf, embed_u32 len)
    {
#if defined(_WIN32)
        HANDLE const out = GetStdHandle(stream == PROTOCORE_CONSOLE_ERR ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
        DWORD done = 0u;
        return WriteFile(out, buf, len, &done, EMBED_NULL) ? (int)done : -1;
#elif defined(__APPLE__)
    return (int)write(stream == PROTOCORE_CONSOLE_ERR ? 2 : 1, buf, len);
#else
    const long done = protocore_linux_write(stream == PROTOCORE_CONSOLE_ERR ? 2 : 1, buf, len);
    // Explicit cast narrows the count, which the kernel holds below 2^31
    return done < 0 ? -1 : (int)done;
#endif
    }

    /** @brief Open the file at @p path in @p mode, a PROTOCORE_FILE_* value. Returns the handle, or -1. */
    static inline embed_i64 protocore_platform_file_open(const char *path, embed_u8 mode)
    {
#if defined(_WIN32)
        if (mode == PROTOCORE_FILE_UPDATE)
        {
            HANDLE const both = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0u, EMBED_NULL, OPEN_ALWAYS,
                                            FILE_ATTRIBUTE_NORMAL, EMBED_NULL);
            return (both == INVALID_HANDLE_VALUE) ? (embed_i64)-1 : (embed_i64)(embed_address)both;
        }
        HANDLE const h = (mode == PROTOCORE_FILE_WRITE) ? CreateFileA(path, GENERIC_WRITE, 0u, EMBED_NULL,
                                                                      CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, EMBED_NULL)
                                                        : CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, EMBED_NULL,
                                                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, EMBED_NULL);
        return (h == INVALID_HANDLE_VALUE) ? (embed_i64)-1 : (embed_i64)(embed_address)h;
#elif defined(__APPLE__)
    if (mode == PROTOCORE_FILE_UPDATE)
    {
        return (embed_i64)open(path, O_RDWR | O_CREAT, 0600);
    }
    return (embed_i64)((mode == PROTOCORE_FILE_WRITE) ? open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600)
                                                      : open(path, O_RDONLY));
#else
    int flags = O_RDONLY;
    if (mode == PROTOCORE_FILE_UPDATE)
    {
        flags = O_RDWR | O_CREAT;
    }
    else if (mode == PROTOCORE_FILE_WRITE)
    {
        flags = O_WRONLY | O_CREAT | O_TRUNC;
    }
    const int file = protocore_linux_open(path, flags, 0600); // a read makes no file, and the rights have no effect
    return file < 0 ? -1 : (embed_i64)file;
#endif
    }

    /** @brief Read at most @p len octets of the file @p handle into @p buf. Returns the octets read, 0 at the end, or
     * -1. */
    static inline embed_i32 protocore_platform_file_read(embed_i64 handle, void *buf, embed_u32 len)
    {
#if defined(_WIN32)
        DWORD done = 0u;
        return ReadFile((HANDLE)(embed_address)handle, buf, len, &done, EMBED_NULL) ? (embed_i32)done : -1;
#elif defined(__APPLE__)
    return (embed_i32)read((int)handle, buf, len);
#else
    // Explicit casts narrow the descriptor to an int, and the count, which the kernel holds below 2^31
    const long done = protocore_linux_read((int)handle, buf, len);
    return done < 0 ? -1 : (embed_i32)done;
#endif
    }

    /** @brief Write @p len octets of @p buf to the file @p handle. Returns the octets written, or -1. */
    static inline embed_i32 protocore_platform_file_write(embed_i64 handle, const void *buf, embed_u32 len)
    {
#if defined(_WIN32)
        DWORD done = 0u;
        return WriteFile((HANDLE)(embed_address)handle, buf, len, &done, EMBED_NULL) ? (embed_i32)done : -1;
#elif defined(__APPLE__)
    return (embed_i32)write((int)handle, buf, len);
#else
    // Explicit casts narrow the descriptor to an int, and the count, which the kernel holds below 2^31
    const long done = protocore_linux_write((int)handle, buf, len);
    return done < 0 ? -1 : (embed_i32)done;
#endif
    }

    /** @brief The octets of the file @p handle, or -1. The read position does not move. */
    static inline embed_i64 protocore_platform_file_size(embed_i64 handle)
    {
#if defined(_WIN32)
        DWORD high = 0u;
        const DWORD low = GetFileSize((HANDLE)(embed_address)handle, &high);
        return (low == INVALID_FILE_SIZE && GetLastError() != NO_ERROR) ? -1
                                                                        : (embed_i64)(((embed_u64)high << 32) | low);
#elif defined(__APPLE__)
    const off_t at = lseek((int)handle, 0, SEEK_CUR);
    const off_t end = lseek((int)handle, 0, SEEK_END);
    (void)lseek((int)handle, at, SEEK_SET);
    return (embed_i64)end;
#else
    // The origins of the kernel: 0 is the start, 1 is the position, and 2 is the end
    const long at = protocore_linux_call(__NR_lseek, (long)handle, 0, 1, 0);
    const long end = protocore_linux_call(__NR_lseek, (long)handle, 0, 2, 0);
    (void)protocore_linux_call(__NR_lseek, (long)handle, at, 0, 0);
    return end < 0 ? -1 : (embed_i64)end;
#endif
    }

    /** @brief Move the place of the file @p handle to the octet @p at. */
    static inline embed_bool protocore_platform_file_seek(embed_i64 handle, embed_u64 at)
    {
#if defined(_WIN32)
        LARGE_INTEGER to;
        to.QuadPart = (LONGLONG)at; // explicit cast: a file has less than 2^63 octets
        return (embed_bool)(SetFilePointerEx((HANDLE)(embed_address)handle, to, EMBED_NULL, FILE_BEGIN) != 0);
#elif defined(__APPLE__)
    return (embed_bool)(lseek((int)handle, (off_t)at, SEEK_SET) == (off_t)at);
#else
    // Explicit casts: a file has less than 2^63 octets
    return (embed_bool)(protocore_linux_call(__NR_lseek, (long)handle, (long)at, 0, 0) == (long)at);
#endif
    }

    /** @brief Close the file @p handle. */
    static inline void protocore_platform_file_close(embed_i64 handle)
    {
#if defined(_WIN32)
        (void)CloseHandle((HANDLE)(embed_address)handle);
#elif defined(__APPLE__)
    (void)close((int)handle);
#else
    protocore_linux_close((int)handle);
#endif
    }

    /**
     * @brief Find the variable @p name in the @p used octets of @p block, and copy its value into @p out. The block has
     * NAME=VALUE texts, each with its terminator.
     *
     * @return EMBED_TRUE where the block has the variable and its value fits the @p cap octets of @p out
     */
    static inline embed_bool protocore_platform_env_find(const char *block, embed_word used, const char *name,
                                                         char *out, embed_word cap)
    {
        const embed_word name_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = used);
        embed_word at = 0u;
        while (at < used)
        {
            const char *const entry = block + at;
            const embed_word entry_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = entry, .cap = used - at);
            if (entry_len > name_len && entry[name_len] == '=' &&
                EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = entry, .cap = name_len, .other = name) == name_len)
            {
                const embed_word copied =
                    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .src = entry + name_len + 1u, .cap = cap, .dst = out);
                return (embed_bool)(copied == entry_len - name_len - 1u);
            }
            at += entry_len + 1u;
        }
        return EMBED_FALSE;
    }

    /**
     * @brief Copy the value of the environment variable @p name into @p out, @p cap octets with the terminator.
     *
     * @return EMBED_TRUE where the environment holds the variable and its value fits @p out
     */
    static inline embed_bool protocore_platform_env_get(const char *name, char *out, embed_word cap)
    {
        if (name == EMBED_NULL || out == EMBED_NULL || cap == 0u)
        {
            return EMBED_FALSE;
        }
#if defined(_WIN32)
        const DWORD n = GetEnvironmentVariableA(name, out, (DWORD)cap);
        return (embed_bool)(n != 0u && n < cap);
#elif defined(__APPLE__)
    // macOS has no /proc, and thus no block to read
    return EMBED_FALSE;
#else
    // The environment of the process, as NAME=VALUE texts, each with its terminator. Where the open fails, the first
    // read fails too, and the block stays empty.
    char block[16384];
    const int fd = protocore_linux_open("/proc/self/environ", O_RDONLY, 0);
    embed_word used = 0u;
    for (;;)
    {
        const long got = protocore_linux_read(fd, block + used, EMBED_SIZEOF(block) - 1u - used);
        if (got <= 0)
        {
            break;
        }
        used += (embed_word)got;
    }
    protocore_linux_close(fd);
    block[used] = '\0';
    return protocore_platform_env_find(block, used, name, out, cap);
#endif
    }

    /** @brief The nanoseconds of a monotonic clock. Only the difference of two readings gives a duration. */
    static inline double protocore_platform_monotonic_ns(void)
    {
#if defined(_WIN32)
        LARGE_INTEGER count;
        LARGE_INTEGER rate;
        (void)QueryPerformanceCounter(&count);
        (void)QueryPerformanceFrequency(&rate);
        return (double)count.QuadPart * 1e9 / (double)rate.QuadPart;
#elif defined(__APPLE__)
    mach_timebase_info_data_t scale;
    (void)mach_timebase_info(&scale);
    return (double)mach_absolute_time() * (double)scale.numer / (double)scale.denom;
#else
    // The kernel writes two words of long: the seconds, and the nanoseconds. The clock 1 is the monotonic one.
    struct
    {
        long seconds;
        long nanoseconds;
    } now = {0, 0};
    // Explicit cast gives the address the width of a register
    (void)protocore_linux_call(__NR_clock_gettime, 1L, (long)&now, 0, 0);
    return (double)now.seconds * 1e9 + (double)now.nanoseconds;
#endif
    }

    /** @brief The milliseconds of the monotonic clock, modulo 2^32. */
    static inline embed_u32 protocore_platform_monotonic_ms(void)
    {
        // Explicit casts drop the fraction, and then keep the low 32 bits of the count
        return (embed_u32)(embed_u64)(protocore_platform_monotonic_ns() / 1e6);
    }

    /**
     * @brief The seconds since the POSIX epoch, from the clock that the user of the host sets.
     *
     * It is for the validity of a certificate (RFC 5280 sec 4.1.2.5). It can go back, and thus no wait reads it.
     */
    static inline embed_u64 protocore_platform_unix_time(void)
    {
#if defined(_WIN32)
        FILETIME now;
        GetSystemTimeAsFileTime(&now);
        // The count is in units of 100 ns from the year 1601, 11644473600 s before the epoch.
        const embed_u64 ticks = ((embed_u64)now.dwHighDateTime << 32) | now.dwLowDateTime;
        return ticks / 10000000ULL - 11644473600ULL;
#elif defined(__APPLE__)
    // Explicit cast: the time is after the epoch, and thus above 0
    return (embed_u64)time(EMBED_NULL);
#else
    // The kernel writes two words of long. The clock 0 is that of the epoch.
    struct
    {
        long seconds;
        long nanoseconds;
    } now = {0, 0};
    // Explicit cast gives the address the width of a register
    (void)protocore_linux_call(__NR_clock_gettime, 0L, (long)&now, 0, 0);
    // Explicit cast: the time is after the epoch, and thus above 0
    return (embed_u64)now.seconds;
#endif
    }

    /** @brief Wait @p ms milliseconds. A signal does not cut the wait. */
    static inline void protocore_platform_wait_ms(embed_u32 ms)
    {
#if defined(_WIN32)
        Sleep(ms);
#else
    const double end = protocore_platform_monotonic_ns() + (double)ms * 1e6;
    double left = (double)ms * 1e6;
    while (left > 0.0)
    {
#if defined(__APPLE__)
        // Explicit cast drops the fraction of a microsecond. A wait of one second is the most that usleep takes.
        (void)usleep((left < 1e9) ? (useconds_t)(left / 1e3) + 1u : 999999u);
#else
        // Explicit casts give the whole seconds, and then the rest in nanoseconds.
        const long seconds = (long)(left / 1e9);
        const struct
        {
            long seconds;
            long nanoseconds;
        } gap = {seconds, (long)(left - (double)seconds * 1e9)};
        (void)protocore_linux_call(__NR_nanosleep, (long)&gap, 0, 0, 0);
#endif
        left = end - protocore_platform_monotonic_ns();
    }
#endif
    }

    /** @brief End the process with the exit status @p code. */
    static inline void protocore_platform_exit(int code)
    {
#if defined(_WIN32)
        ExitProcess((UINT)code);
#elif defined(__APPLE__)
    _exit(code);
#else
    (void)protocore_linux_call(__NR_exit_group, code, 0, 0, 0);
#endif
    }

#ifdef __cplusplus
}
#endif

#endif // PROTOCORE_HOST_OS_H
