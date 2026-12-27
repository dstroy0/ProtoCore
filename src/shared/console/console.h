// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file console.h
 * @brief One line of text to the console: numer.build writes it, and the platform writes the octets.
 *
 * A program writes its text to the console through this call, and takes no C library call. The line is
 * PROTOCORE_CONSOLE_LINE_MAX octets at most. The call refuses a line that does not fit, and nothing goes out.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_CONSOLE_H
#define PROTOCORE_CONSOLE_H

#include "memoria_operor/memoria_operor.h" // memor.set: the spaces of a pad
#include "numeros_scribo/numeros_scribo.h" // numer.build: the text of the line

#if defined(ESP_PLATFORM)
#include "protocore_config.h" // the ESP arm of protocore_platform_console_write
#else
#include "ports/host/host_os.h" // the host arm of protocore_platform_console_write
#endif
#include "server/core/worker/worker.h" // temporary_buf_alloc, buf_release: the line and the values of a line

#ifdef __cplusplus
extern "C"
{
#endif

/** @brief The octets of one line, its terminator included. */
#ifndef PROTOCORE_CONSOLE_LINE_MAX
#define PROTOCORE_CONSOLE_LINE_MAX 512u
#endif

    /**
     * @brief Write the fields of @p spec, filled with @p vals, to the console stream @p stream.
     *
     * @param stream a PROTOCORE_CONSOLE_* value
     * @param spec   the fields, with MMGR_END at the end
     * @param vals   the values of the fields that take one
     * @param nvals  the count of @p vals
     * @return       the octets of the line, or 0 where it did not build
     */
    static inline embed_word protocore_console_put(embed_u8 stream, const mmgr_field *spec, const mmgr_fval *vals,
                                                   embed_word nvals)
    {
        EMBED_STATIC_ASSERT(PROTOCORE_CONSOLE_LINE_MAX + (2u * EMBED_SIZEOF(mmgr_fval)) + (2u * PROTOCORE_CELL_COST) <=
                                PROTOCORE_PLAIN_WORK_CONSOLE,
                            "PROTOCORE_PLAIN_WORK_CONSOLE must cover a line and two values");
        char *const line =
            (char *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_CONSOLE_LINE_MAX, protocore_plain_owner());
        if (line == EMBED_NULL)
        {
            return 0u;
        }
        const embed_word n = EMBED_CALL(numer.build, NumerosCfg, .out = line, .cap = PROTOCORE_CONSOLE_LINE_MAX,
                                        .spec = spec, .vals = vals, .nvals = nvals);
        if (n != 0u)
        {
            // Explicit cast narrows the length, which PROTOCORE_CONSOLE_LINE_MAX holds far below 2^32
            (void)protocore_platform_console_write(stream, line, (embed_u32)n);
        }
        protocore_plain_guard()->buf_release(line, protocore_plain_owner());
        return n;
    }

    /**
     * @brief Write spaces at @p at until the cell that starts at @p start is @p width octets wide.
     *
     * A cell that is already that wide gets no space. The pad stops at the last octet before the terminator room.
     *
     * @return the offset after the cell
     */
    static inline embed_word protocore_console_pad(char *out, embed_word cap, embed_word start, embed_word at,
                                                   embed_word width)
    {
        const embed_word want = start + width;
        const embed_word end = (want < cap) ? want : cap - 1u;
        if (at >= end)
        {
            return at;
        }
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out + at, .bytes = end - at, .val = (embed_u8)' ');
        return end;
    }

    /** @brief Write @p len octets of the text @p out to the console stream @p stream. */
    static inline void protocore_console_write(embed_u8 stream, const char *out, embed_word len)
    {
        // Explicit cast narrows the length, which a caller holds to its line buffer, far below 2^32
        (void)protocore_platform_console_write(stream, out, (embed_u32)len);
    }

    /** @brief Write "@p what: error @p code" and a newline to the error stream, for a call of the OS that failed. */
    static inline void protocore_console_fail(const char *what, int code)
    {
        static const mmgr_field spec[] = {
            MMGR_STR, {MMGR_FK_LIT, 0u, 8u, ": error "}, MMGR_I64, {MMGR_FK_LIT, 0u, 1u, "\n"}, MMGR_END};
        mmgr_fval *const vals = (mmgr_fval *)protocore_plain_guard()->temporary_buf_alloc(2u * EMBED_SIZEOF(mmgr_fval),
                                                                                          protocore_plain_owner());
        if (vals == EMBED_NULL)
        {
            return;
        }
        const mmgr_fval what_value = MMGR_VSTR(what);
        const mmgr_fval code_value = MMGR_VI64((embed_i64)code);
        vals[0] = what_value;
        vals[1] = code_value;
        (void)protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, vals, 2u);
        protocore_plain_guard()->buf_release(vals, protocore_plain_owner());
    }

#ifdef __cplusplus
}
#endif

#endif // PROTOCORE_CONSOLE_H
