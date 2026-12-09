/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file verba_linea.h
 * @brief A line written into a caller's buffer and passed on as it fills, one field at a time.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-10-23
 *
 * @note Every entry takes the line and the value it writes as plain arguments, and therefore a C++ translation
 *       unit calls them as they are. This header includes mmgr.h alone and defines no table, which
 *       retains it free of the designated initializers verba_scribo.h carries.
 * @note A write that does not fit a line with no flush writes what fits and leaves at at capacity.
 *       Every later write then finds no room. A line with a flush passes what it holds to the flush as it
 *       fills and goes on.
 * @note Every write leaves the buffer terminated: at at while the line has room, in its last byte once a
 *       write did not fit. A written line whose buffer holds no terminator took damage from
 *       something other than the line. A line no write reached yet has what its buffer contained until
 *       mmgr_line_finish runs.
 * @note A text entry answers the bytes of the text the line took. Where that is fewer than the text holds,
 *       the line filled. Text plus the answer is where the caller goes on from, in the same room with
 *       at set to zero once those bytes are out.
 */
#ifndef MMGR_VERBA_LINEA_H
#define MMGR_VERBA_LINEA_H

/** @addtogroup mod_verba
 *  @{ */

#include "mmgr.h"

EMBED_BEGIN_DECLS

/**
 * @brief Where a line passes the size bytes at bytes it holds once it is full.
 *
 * @param[in] context The line's context [BORROWS].
 * @param[in] bytes   What the line holds [BORROWS].
 * @param[in] size    Bytes at bytes.
 * @return            1 where the bytes went, 0 where they did not go.
 */
typedef int (*VerbaLineaFlush)(void *context, const char *bytes, size_t size);

/**
 * @brief A line written into out, at bytes so far, and passed to flush as it fills.
 *
 * @note One byte of out stays reserved for the terminator, and every write stores it. A write that did not
 *       fit leaves at at capacity, with capacity minus one bytes written.
 * @note flushed counts the bytes the line passed on.
 * @warning out must be writable for capacity bytes.
 */
typedef struct
{
    char *out;             /**< The line's buffer [BORROWS]. */
    size_t capacity;       /**< Bytes in out. */
    size_t at;             /**< Bytes written, and capacity once a write did not fit. */
    VerbaLineaFlush flush; /**< Where the line passes what it holds, or NULL for a line that fills. */
    void *context;         /**< Passed to flush with every call [BORROWS]. */
    size_t flushed;        /**< Bytes passed to flush so far. */
} VerbaLinea;

/**
 * @brief Makes a line over a buffer, of no capacity where the buffer is NULL.
 *
 * @param[in] out      The line's buffer, or NULL where its take failed [BORROWS].
 * @param[in] capacity Bytes in out.
 * @return             The line, nothing written and no flush.
 * @note A line over a refused take stores nothing and mmgr_line_finish answers 0, and therefore a
 *       caller tests the take once and writes the line either way.
 */
EMBED_HOST_DEVICE VerbaLinea mmgr_line_over(char *out, size_t capacity);

/**
 * @brief Passes what the line holds to its flush and empties it.
 *
 * @param[in,out] line The line [BORROWS].
 * @return             EMBED_TRUE where the flush took the bytes or grew the line, EMBED_FALSE where
 *                     the line has no flush, is full, or its flush refused.
 * @note A flush that refuses leaves the line full.
 */
EMBED_HOST_DEVICE embed_bool mmgr_line_flush(VerbaLinea *line);

/**
 * @brief Writes length bytes of text.
 *
 * @param[in,out] line   The line [BORROWS].
 * @param[in]     text   Bytes to write [BORROWS].
 * @param[in]     length Bytes of text.
 * @return               Bytes of text the line took, passed on included: length where every byte went.
 * @note A text past the room left goes on in pieces where the line has a flush. It fills the
 *       line where it has none, what fits written.
 * @note A line of fewer than two bytes holds none past its terminator, and so any text fills it.
 * @warning text must be readable for length bytes.
 */
EMBED_HOST_DEVICE size_t mmgr_line_put_n(VerbaLinea *line, const char *text, size_t length);

/**
 * @brief Writes a terminated text.
 *
 * @param[in,out] line The line [BORROWS].
 * @param[in]     text Terminated text to write [BORROWS].
 * @return             Bytes of text the line took, passed on included.
 * @note The read of the text goes a piece the size of the room left at a time, never past its terminator. So a
 *       line with a flush takes a text of any length and needs no bound on it. A text longer than its
 *       room fills a line with none, what fits written.
 */
EMBED_HOST_DEVICE size_t mmgr_line_put(VerbaLinea *line, const char *text);

/**
 * @brief Writes a terminated text, at max max bytes of it.
 *
 * @param[in,out] line The line [BORROWS].
 * @param[in]     text Text to write [BORROWS].
 * @param[in]     max The max bytes of text read.
 * @return             Bytes of text the line took, passed on included.
 */
EMBED_HOST_DEVICE size_t mmgr_line_put_max(VerbaLinea *line, const char *text, size_t max);

/**
 * @brief Writes a terminated text and spaces after it out to columns.
 *
 * @param[in,out] line    The line [BORROWS].
 * @param[in]     text    Terminated text to write [BORROWS].
 * @param[in]     columns Bytes the text and its spaces fill. A longer text gets no spaces.
 * @note The read of the text goes as mmgr_line_put reads it.
 */
EMBED_HOST_DEVICE void mmgr_line_put_columns(VerbaLinea *line, const char *text, unsigned int columns);

/**
 * @brief Writes spaces out to columns and then a terminated text, and so the text is right aligned.
 *
 * @param[in,out] line    The line [BORROWS].
 * @param[in]     text    Terminated text to write [BORROWS].
 * @param[in]     columns Bytes the spaces and the text fill. A text of columns bytes or more gets no spaces.
 * @note The measure of the text reads at max columns bytes of it. The text then goes as mmgr_line_put reads it.
 */
EMBED_HOST_DEVICE void mmgr_line_put_right(VerbaLinea *line, const char *text, unsigned int columns);

/**
 * @brief Writes one character.
 *
 * @param[in,out] line      The line [BORROWS].
 * @param[in]     character The character.
 */
EMBED_HOST_DEVICE void mmgr_line_ch(VerbaLinea *line, char character);

/**
 * @brief Writes value in base ten, padded on the left with zeros to digits_least digits.
 *
 * @param[in,out] line         The line [BORROWS].
 * @param[in]     value        The value.
 * @param[in]     digits_least Fewest digits written, clamped at 255.
 */
EMBED_HOST_DEVICE void mmgr_line_decimal(VerbaLinea *line, uint64_t value, unsigned int digits_least);

/**
 * @brief Writes value in base ten, right aligned in columns with spaces before it.
 *
 * @param[in,out] line    The line [BORROWS].
 * @param[in]     value   The value.
 * @param[in]     columns Bytes the value and its spaces fill, clamped at 255.
 */
EMBED_HOST_DEVICE void mmgr_line_decimal_columns(VerbaLinea *line, uint64_t value, unsigned int columns);

/**
 * @brief Writes a signed value in base ten, a minus sign before a negative one.
 *
 * @param[in,out] line  The line [BORROWS].
 * @param[in]     value The value. INT64_MIN goes out whole.
 */
EMBED_HOST_DEVICE void mmgr_line_decimal_signed(VerbaLinea *line, int64_t value);

/**
 * @brief Writes value in lower case base sixteen, padded on the left with zeros to digits_least digits.
 *
 * @param[in,out] line         The line [BORROWS].
 * @param[in]     value        The value.
 * @param[in]     digits_least Fewest digits written, clamped at 255.
 */
EMBED_HOST_DEVICE void mmgr_line_hex(VerbaLinea *line, uint64_t value, unsigned int digits_least);

/**
 * @brief Writes a double with decimals digits after the point, right aligned in columns with spaces before it.
 *
 * @param[in,out] line     The line [BORROWS].
 * @param[in]     value    The value.
 * @param[in]     decimals Digits after the point, clamped at MMGR_FIXED_MAX_DECIMALS. A count of 0 writes no point.
 * @param[in]     columns  Bytes the value, its sign and its spaces fill, clamped at 255.
 * @param[in]     plus     EMBED_TRUE writes a plus sign before a value whose sign bit is clear.
 * @note The fraction rounds from the exact value of the double, as mmgr_verba_fixed rounds it. An exact tie goes to
 *       the even digit, as the C library rounds it. A negative zero writes its minus sign.
 * @warning A magnitude too large for 64 bits of integer part goes out as mmgr_verba_g writes it, at ten
 *          significant digits.
 */
EMBED_HOST_DEVICE void mmgr_line_fixed(VerbaLinea *line, double value, unsigned int decimals, unsigned int columns,
                                       embed_bool plus);

/**
 * @brief Writes a double as one digit, a point, decimals digits, e, a sign and a power of two digits or more, right
 *        aligned in columns with spaces before it.
 *
 * @param[in,out] line     The line [BORROWS].
 * @param[in]     value    The value.
 * @param[in]     decimals Digits after the point, clamped at MMGR_G_MAX_SIG less one. A count of 0 writes no point.
 * @param[in]     columns  Bytes the value, its sign and its spaces fill, clamped at 255.
 * @param[in]     plus     EMBED_TRUE writes a plus sign before a value whose sign bit is clear.
 * @note The digits round from the exact value of the double. An exact tie goes to the even digit, as the C library
 *       rounds it. A zero writes zeros and a power of +00.
 * @note An infinity or a NaN goes out as mmgr_verba_fixed writes it.
 */
EMBED_HOST_DEVICE void mmgr_line_exponent(VerbaLinea *line, double value, unsigned int decimals, unsigned int columns,
                                          embed_bool plus);

/**
 * @brief Writes a double to significant digits in the shorter form that printf's %g chooses, right aligned in columns
 *        with spaces before it.
 *
 * @param[in,out] line        The line [BORROWS].
 * @param[in]     value       The value.
 * @param[in]     significant Digits kept, 1 where it is 0, clamped at MMGR_G_MAX_SIG.
 * @param[in]     columns     Bytes the value, its sign and its spaces fill, clamped at 255.
 * @param[in]     plus        EMBED_TRUE writes a plus sign before a value whose sign bit is clear.
 * @note The digits round as mmgr_line_exponent rounds them. A power below -4, or of significant or more, writes the
 *       exponent form, and any other power writes the plain form. Each form drops the zeros at the end of its digits,
 *       and a point with no digit after it.
 * @note A zero writes 0. An infinity or a NaN goes out as mmgr_verba_fixed writes it.
 */
EMBED_HOST_DEVICE void mmgr_line_general(VerbaLinea *line, double value, unsigned int significant, unsigned int columns,
                                         embed_bool plus);

/**
 * @brief Stores the terminator, the one store a line no write reached yet still needs.
 *
 * @param[in,out] line The line [BORROWS].
 * @return             The length the line holds, or 0 where it is full.
 * @note A full line holds the terminator in its last byte, and capacity minus one bytes before it.
 */
EMBED_HOST_DEVICE size_t mmgr_line_finish(VerbaLinea *line);

/**
 * @brief Reports whether every write fit.
 *
 * @param[in] line The line [BORROWS].
 * @return         EMBED_TRUE while the line has room, EMBED_FALSE once a write did not fit.
 */
EMBED_HOST_DEVICE embed_bool mmgr_line_ok(const VerbaLinea *line);

EMBED_END_DECLS

/** @} */

#endif
