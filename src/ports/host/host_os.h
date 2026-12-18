// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_os.h
 * @brief The console, the files, the environment and the exit of a host program, over the calls of the OS.
 *
 * A host program takes no C library call. Each call here goes to the OS: the Win32 calls of kernel32 on Windows,
 * and the POSIX calls on each other host. The program builds its text with MMgr first, and then writes the octets.
 * A file is a handle: an intptr_t that is -1 where the open failed.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HOST_OS_H
#define PROTOCORE_HOST_OS_H

#include <stddef.h>
#include <stdint.h>

#include "cellularum_laboro/cellularum_laboro.h" // cellul: the walk over the environment block

#if defined(_WIN32)
// Only the kernel calls are in use. Thus the window, message and drawing parts stay out, with each name that they
// declare.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define NOUSER
#define NOGDI
#include <windows.h>
#else
#include <fcntl.h>
#include <time.h> // clock_gettime: the monotonic clock of POSIX
#include <unistd.h>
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

    /** @brief Write @p len octets of @p buf to the console stream @p stream. Returns the octets written, or -1. */
    static inline int protocore_platform_console_write(uint8_t stream, const void *buf, uint32_t len)
    {
#if defined(_WIN32)
        HANDLE const out = GetStdHandle(stream == PROTOCORE_CONSOLE_ERR ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
        DWORD done = 0u;
        return WriteFile(out, buf, len, &done, NULL) ? (int)done : -1;
#else
    return (int)write(stream == PROTOCORE_CONSOLE_ERR ? 2 : 1, buf, len);
#endif
    }

    /** @brief Open the file at @p path in @p mode, a PROTOCORE_FILE_* value. Returns the handle, or -1. */
    static inline intptr_t protocore_platform_file_open(const char *path, uint8_t mode)
    {
#if defined(_WIN32)
        HANDLE const h =
            (mode == PROTOCORE_FILE_WRITE)
                ? CreateFileA(path, GENERIC_WRITE, 0u, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL)
                : CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        return (h == INVALID_HANDLE_VALUE) ? (intptr_t)-1 : (intptr_t)h;
#else
    return (intptr_t)((mode == PROTOCORE_FILE_WRITE) ? open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600)
                                                     : open(path, O_RDONLY));
#endif
    }

    /** @brief Read at most @p len octets of the file @p handle into @p buf. Returns the octets read, 0 at the end, or
     * -1. */
    static inline int32_t protocore_platform_file_read(intptr_t handle, void *buf, uint32_t len)
    {
#if defined(_WIN32)
        DWORD done = 0u;
        return ReadFile((HANDLE)handle, buf, len, &done, NULL) ? (int32_t)done : -1;
#else
    return (int32_t)read((int)handle, buf, len);
#endif
    }

    /** @brief Write @p len octets of @p buf to the file @p handle. Returns the octets written, or -1. */
    static inline int32_t protocore_platform_file_write(intptr_t handle, const void *buf, uint32_t len)
    {
#if defined(_WIN32)
        DWORD done = 0u;
        return WriteFile((HANDLE)handle, buf, len, &done, NULL) ? (int32_t)done : -1;
#else
    return (int32_t)write((int)handle, buf, len);
#endif
    }

    /** @brief The octets of the file @p handle, or -1. The read position does not move. */
    static inline int64_t protocore_platform_file_size(intptr_t handle)
    {
#if defined(_WIN32)
        DWORD high = 0u;
        const DWORD low = GetFileSize((HANDLE)handle, &high);
        return (low == INVALID_FILE_SIZE && GetLastError() != NO_ERROR) ? -1 : (int64_t)(((uint64_t)high << 32) | low);
#else
    const off_t at = lseek((int)handle, 0, SEEK_CUR);
    const off_t end = lseek((int)handle, 0, SEEK_END);
    (void)lseek((int)handle, at, SEEK_SET);
    return (at < 0 || end < 0) ? -1 : (int64_t)end;
#endif
    }

    /** @brief Close the file @p handle. */
    static inline void protocore_platform_file_close(intptr_t handle)
    {
#if defined(_WIN32)
        (void)CloseHandle((HANDLE)handle);
#else
    (void)close((int)handle);
#endif
    }

    /**
     * @brief Copy the value of the environment variable @p name into @p out, @p cap octets with the terminator.
     *
     * @return EMBED_TRUE where the environment holds the variable and its value fits @p out
     */
    static inline embed_bool protocore_platform_env_get(const char *name, char *out, size_t cap)
    {
        if (name == NULL || out == NULL || cap == 0u)
        {
            return EMBED_FALSE;
        }
#if defined(_WIN32)
        const DWORD n = GetEnvironmentVariableA(name, out, (DWORD)cap);
        return (embed_bool)(n != 0u && n < cap);
#else
    // The environment of the process, as NAME=VALUE texts, each with its terminator.
    char block[16384];
    const int fd = open("/proc/self/environ", O_RDONLY);
    if (fd < 0)
    {
        return EMBED_FALSE;
    }
    size_t used = 0u;
    for (;;)
    {
        const ssize_t got = read(fd, block + used, sizeof(block) - 1u - used);
        if (got <= 0)
        {
            break;
        }
        used += (size_t)got;
    }
    (void)close(fd);
    block[used] = '\0';
    const size_t name_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = cap);
    size_t at = 0u;
    while (at < used)
    {
        const char *const entry = block + at;
        const size_t entry_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = entry, .cap = used - at);
        if (entry_len > name_len && entry[name_len] == '=' &&
            EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = entry, .cap = name_len, .other = name) == name_len)
        {
            const size_t copied =
                EMBED_CALL(cellul.copy, CatenaFinitaCfg, .src = entry + name_len + 1u, .cap = cap, .dst = out);
            return (embed_bool)(copied == entry_len - name_len - 1u);
        }
        at += entry_len + 1u;
    }
    return EMBED_FALSE;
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
#else
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
#endif
    }

    /** @brief End the process with the exit status @p code. */
    static inline void protocore_platform_exit(int code)
    {
#if defined(_WIN32)
        ExitProcess((UINT)code);
#else
    _exit(code);
#endif
    }

#ifdef __cplusplus
}
#endif

#endif // PROTOCORE_HOST_OS_H
