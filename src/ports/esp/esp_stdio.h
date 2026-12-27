// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_stdio.h
 * @brief printf and fprintf as function-like macros over the console, and snprintf and sprintf from MMgr, for an
 *        image with no C library.
 *
 * The build puts this header before each vendor source that it compiles, with -include. Each call of these names then
 * expands at compile time. The call references no C library name, and no variable argument list exists.
 *
 * fprintf writes to the console whatever its stream is. The image has one console and no other stream.
 *
 * A C++ unit gets no macro here, as mmgr_stdio_shim.h notes.
 */

#ifndef PROTOCORE_PORTS_ESP_STDIO_H
#define PROTOCORE_PORTS_ESP_STDIO_H

#include "mmgr_stdio_shim.h"          // snprintf and sprintf, and <stdio.h> before them
#include "verba_scribo/verba_forma.h" // VerbaFormaCfg, MMGR_FORMA_ARGUMENTS

#ifdef __cplusplus
extern "C"
{
#endif

    /**
     * @brief Writes a format and its tagged arguments to the console.
     *
     * @param args the arguments and the argument count. The call does not read the line member
     * @return     the bytes of the whole output, or -1 where that count passes 2147483647
     */
    int protocore_console_format_write(const VerbaFormaCfg *args);

#ifdef __cplusplus
}
#endif

#if !defined(__cplusplus)
#undef printf
#undef fprintf

/** @brief Writes a format to the console, as the C standard's printf does. */
#define printf(...) EMBED_CALL(protocore_console_format_write, VerbaFormaCfg, MMGR_FORMA_ARGUMENTS(__VA_ARGS__))

/** @brief Evaluates stream_ one time, and writes a format to the console. */
#define fprintf(stream_, ...) ((void)(stream_), printf(__VA_ARGS__))
#endif

#endif // PROTOCORE_PORTS_ESP_STDIO_H
