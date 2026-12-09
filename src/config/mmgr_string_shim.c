/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file mmgr_string_shim.c
 * @brief memset, memcpy, memmove and memcmp as symbols over memor, and the string functions of the C standard over
 *        cellul.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-11-23
 *
 * @note A compiler writes a call to memset, memcpy, memmove or memcmp where no source names one: for a copy of a
 *       struct, for the zero members of a literal, and for a loop that it recognizes. The macros of
 *       mmgr_string_shim.h do not reach such a call. These definitions do, and so a program with no C library links.
 * @note Each memory definition is one call of memor, as each mmgr_shim_ function of mmgr_string_shim.h is.
 * @note A program can link code that another compiler built against the C standard, as a vendor library is. That code
 *       calls strlen, strcmp and the rest by name. So the string definitions here keep each contract of the standard,
 *       the order of strcmp and the return of strlcpy among them. The macros of mmgr_string_shim.h keep their own
 *       contracts for a source that includes them.
 * @note Each string definition finds the length with cellul.len, which reads a word at a time. A bound of SIZE_MAX
 *       counts as no bound, because cellul.len adds the bound to no address.
 * @note Under gcc and clang each definition is strong. GNU ld for PE-COFF leaves a call from another object to a
 *       weak definition of these names unresolved. Under MSVC each body has the name with _default after it, and the
 *       linker's alternate name points the name at it, as EMBED_WEAK_DEFAULT says.
 * @note The target of this file is opt in: mmgr_<env> does not link it. A suite that checks MMgr against the C
 *       library links the C library's names, and these definitions would take them first.
 * @note The target of this file has no LTO. The code generator writes its calls to these names after LTO chose
 *       what to keep, and an LTO that saw no call to them drops them from the image.
 * @note harness.py nolibc holds that the code of each definition calls none of the four names again.
 * @warning This file includes no <string.h> and not mmgr_string_shim.h. The macros of that header would rename
 *          the definitions here.
 */
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"

EMBED_BEGIN_DECLS

/**
 * @brief Fills bytes of dest with the low byte of value, as the C standard's memset does.
 *
 * @param[out] dest  Destination [BORROWS].
 * @param[in]  value The fill, of which the low eight bits count.
 * @param[in]  bytes Bytes to write.
 * @return           dest [BORROWS].
 * @note The types are the C standard's, and not the project's, since a compiler calls this name with them.
 * @warning dest must be writable for bytes.
 */
EMBED_HOST_DEVICE void *EMBED_WEAK_NAME(memset)(void *dest, int value, size_t bytes);

/**
 * @brief Copies bytes from source to dest, as the C standard's memcpy does.
 *
 * @param[out] dest   Destination [BORROWS].
 * @param[in]  source Source [BORROWS].
 * @param[in]  bytes  Bytes to copy.
 * @return            dest [BORROWS].
 * @warning The two regions must not overlap.
 */
EMBED_HOST_DEVICE void *EMBED_WEAK_NAME(memcpy)(void *dest, const void *source, size_t bytes);

/**
 * @brief Copies bytes from source to dest, the regions free to overlap, as the C standard's memmove does.
 *
 * @param[out] dest   Destination [BORROWS].
 * @param[in]  source Source [BORROWS].
 * @param[in]  bytes  Bytes to copy.
 * @return            dest [BORROWS].
 * @note A destination at or below the source takes memor.move_down, and one above it takes memor.move_up, as
 *       mmgr_shim_move does.
 */
EMBED_HOST_DEVICE void *EMBED_WEAK_NAME(memmove)(void *dest, const void *source, size_t bytes);

/**
 * @brief Orders bytes of left against right, as the C standard's memcmp does.
 *
 * @param[in] left  First region [BORROWS].
 * @param[in] right Second region [BORROWS].
 * @param[in] bytes Bytes to compare.
 * @return          The difference of the first byte pair that differs, 0 where every byte matches.
 * @warning Both regions must be readable for bytes rounded up to a whole word, as memor.cmp reads them.
 */
EMBED_HOST_DEVICE int EMBED_WEAK_NAME(memcmp)(const void *left, const void *right, size_t bytes);

/**
 * @brief Counts the bytes of text before its terminator, as the C standard's strlen does.
 *
 * @param[in] text The string [BORROWS].
 * @return         The bytes before the terminator.
 * @warning text must have a terminator. The read of the last word reaches past it, inside the same aligned word.
 */
EMBED_HOST_DEVICE size_t EMBED_WEAK_NAME(strlen)(const char *text);

/**
 * @brief Counts the bytes of text before its terminator, at most limit, as the C standard's strnlen does.
 *
 * @param[in] text  The string [BORROWS].
 * @param[in] limit The most bytes to count.
 * @return          The bytes before the terminator, or limit where no terminator comes first.
 */
EMBED_HOST_DEVICE size_t EMBED_WEAK_NAME(strnlen)(const char *text, size_t limit);

/**
 * @brief Orders the string left against the string right, as the C standard's strcmp does.
 *
 * @param[in] left  First string [BORROWS].
 * @param[in] right Second string [BORROWS].
 * @return          The difference of the first byte pair that differs, as unsigned bytes. 0 where the strings match.
 * @note The compare covers the shorter string and its terminator. The terminator then differs from the byte of the
 *       longer string, and so a prefix orders first.
 */
EMBED_HOST_DEVICE int EMBED_WEAK_NAME(strcmp)(const char *left, const char *right);

/**
 * @brief Orders at most limit bytes of left against right, as the C standard's strncmp does.
 *
 * @param[in] left  First string [BORROWS].
 * @param[in] right Second string [BORROWS].
 * @param[in] limit The most bytes to compare.
 * @return          The difference of the first byte pair that differs, as unsigned bytes. 0 where they match.
 */
EMBED_HOST_DEVICE int EMBED_WEAK_NAME(strncmp)(const char *left, const char *right, size_t limit);

/**
 * @brief Finds the first byte of text that equals value, as the C standard's strchr does.
 *
 * @param[in] text  The string [BORROWS].
 * @param[in] value The byte to find, of which the low eight bits count.
 * @return          The address of the byte, or NULL where it does not come before the terminator [BORROWS].
 * @note A value of 0 finds the terminator.
 */
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strchr)(const char *text, int value);

/**
 * @brief Copies source to dest and fills dest with zeros to limit, as the C standard's strncpy does.
 *
 * @param[out] dest   Destination [BORROWS].
 * @param[in]  source The string to copy [BORROWS].
 * @param[in]  limit  The bytes to write at dest.
 * @return            dest [BORROWS].
 * @warning dest has no terminator where source has limit bytes or more before its terminator.
 */
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strncpy)(char *dest, const char *source, size_t limit);

/**
 * @brief Copies source to dest in at most limit bytes with a terminator, as the BSD strlcpy does.
 *
 * @param[out] dest   Destination [BORROWS].
 * @param[in]  source The string to copy [BORROWS].
 * @param[in]  limit  The bytes that dest holds.
 * @return            The length of source. A value of limit or more tells the caller that the copy cut source.
 * @note A limit of 0 writes nothing.
 */
EMBED_HOST_DEVICE size_t EMBED_WEAK_NAME(strlcpy)(char *dest, const char *source, size_t limit);

/**
 * @brief Adds source after the string at dest, as the C standard's strcat does.
 *
 * @param[in,out] dest   The string to extend [BORROWS].
 * @param[in]     source The string to add [BORROWS].
 * @return               dest [BORROWS].
 * @warning dest must have room for both strings and one terminator.
 */
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strcat)(char *dest, const char *source);

/**
 * @brief Copies source and its terminator to dest, as the C standard's strcpy does.
 *
 * @param[out] dest   Destination [BORROWS].
 * @param[in]  source The string to copy [BORROWS].
 * @return            dest [BORROWS].
 * @warning dest must have room for source and its terminator.
 */
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strcpy)(char *dest, const char *source);

/**
 * @brief Finds the last byte of text that equals value, as the C standard's strrchr does.
 *
 * @param[in] text  The string [BORROWS].
 * @param[in] value The byte to find, of which the low eight bits count.
 * @return          The address of the byte, or NULL where it does not come before the terminator [BORROWS].
 * @note A value of 0 finds the terminator.
 */
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strrchr)(const char *text, int value);

/**
 * @brief Finds the first place in haystack where needle starts, as the C standard's strstr does.
 *
 * @param[in] haystack The string to search [BORROWS].
 * @param[in] needle   The string to find [BORROWS].
 * @return             The address in haystack, or NULL where needle does not occur [BORROWS].
 * @note An empty needle finds the start of haystack.
 */
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strstr)(const char *haystack, const char *needle);

/**
 * @brief Sets bytes of dest to zero, as the BSD bzero does.
 *
 * @param[out] dest  Destination [BORROWS].
 * @param[in]  bytes Bytes to write.
 */
EMBED_HOST_DEVICE void EMBED_WEAK_NAME(bzero)(void *dest, size_t bytes);

EMBED_WEAK_DEFAULT(memset)
EMBED_HOST_DEVICE void *EMBED_WEAK_NAME(memset)(void *dest, int value, size_t bytes)
{
    // Explicit cast narrows the fill to the byte that the standard says each write takes
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dest, .bytes = bytes, .val = (uint8_t)value);
    return dest;
}

EMBED_WEAK_DEFAULT(memcpy)
EMBED_HOST_DEVICE void *EMBED_WEAK_NAME(memcpy)(void *dest, const void *source, size_t bytes)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dest, .src = source, .bytes = bytes);
    return dest;
}

EMBED_WEAK_DEFAULT(memmove)
EMBED_HOST_DEVICE void *EMBED_WEAK_NAME(memmove)(void *dest, const void *source, size_t bytes)
{
    // Explicit casts give both addresses a byte type, since a compare of two pointers needs a complete type
    if ((const uint8_t *)dest <= (const uint8_t *)source)
    {
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = dest, .src = source, .bytes = bytes);
    }
    else
    {
        EMBED_CALL(memor.move_up, MemoriaCfg, .dst = dest, .src = source, .bytes = bytes);
    }
    return dest;
}

EMBED_WEAK_DEFAULT(memcmp)
EMBED_HOST_DEVICE int EMBED_WEAK_NAME(memcmp)(const void *left, const void *right, size_t bytes)
{
    // Explicit cast narrows the difference of two bytes, which lies from -255 to 255, to the int of the standard
    return (int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = left, .other = right, .bytes = bytes);
}

EMBED_WEAK_DEFAULT(strlen)
EMBED_HOST_DEVICE size_t EMBED_WEAK_NAME(strlen)(const char *text)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = SIZE_MAX);
}

EMBED_WEAK_DEFAULT(strnlen)
EMBED_HOST_DEVICE size_t EMBED_WEAK_NAME(strnlen)(const char *text, size_t limit)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = limit);
}

EMBED_WEAK_DEFAULT(strcmp)
EMBED_HOST_DEVICE int EMBED_WEAK_NAME(strcmp)(const char *left, const char *right)
{
    const size_t left_length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = left, .cap = SIZE_MAX);
    // The count of right stops one byte past the length of left, since no byte after that changes the order
    const size_t right_length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = right, .cap = left_length + 1u);
    const size_t shorter = (left_length < right_length) ? left_length : right_length;
    // Explicit cast narrows the difference of two bytes, which lies from -255 to 255, to the int of the standard
    return (int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = left, .other = right, .bytes = shorter + 1u);
}

EMBED_WEAK_DEFAULT(strncmp)
EMBED_HOST_DEVICE int EMBED_WEAK_NAME(strncmp)(const char *left, const char *right, size_t limit)
{
    const size_t left_length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = left, .cap = limit);
    const size_t right_length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = right, .cap = limit);
    const size_t shorter = (left_length < right_length) ? left_length : right_length;
    // A terminator inside the limit ends the compare after it. Otherwise the compare covers the whole limit
    const size_t compared = (shorter < limit) ? shorter + 1u : limit;
    // Explicit cast narrows the difference of two bytes, which lies from -255 to 255, to the int of the standard
    return (int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = left, .other = right, .bytes = compared);
}

EMBED_WEAK_DEFAULT(strchr)
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strchr)(const char *text, int value)
{
    // Explicit casts narrow the value to the byte that the standard compares, and drop the const of the result, as
    // the signature of the standard requires
    return (char *)(size_t)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = text, .cap = SIZE_MAX,
                                      .byte = (uint8_t)value);
}

EMBED_WEAK_DEFAULT(strncpy)
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strncpy)(char *dest, const char *source, size_t limit)
{
    const size_t taken = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = source, .cap = limit);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dest, .src = source, .bytes = taken);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dest + taken, .bytes = limit - taken, .val = 0u);
    return dest;
}

EMBED_WEAK_DEFAULT(strlcpy)
EMBED_HOST_DEVICE size_t EMBED_WEAK_NAME(strlcpy)(char *dest, const char *source, size_t limit)
{
    const size_t copied = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = dest, .src = source, .cap = limit);
    // The rest of source, past the bytes that the copy took. The sum is the length of source
    return copied + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = source + copied, .cap = SIZE_MAX);
}

EMBED_WEAK_DEFAULT(strcat)
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strcat)(char *dest, const char *source)
{
    const size_t at = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = dest, .cap = SIZE_MAX);
    const size_t added = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = source, .cap = SIZE_MAX);
    // The copy takes the terminator of source too
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dest + at, .src = source, .bytes = added + 1u);
    return dest;
}

EMBED_WEAK_DEFAULT(strcpy)
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strcpy)(char *dest, const char *source)
{
    const size_t length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = source, .cap = SIZE_MAX);
    // The copy takes the terminator of source too
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dest, .src = source, .bytes = length + 1u);
    return dest;
}

EMBED_WEAK_DEFAULT(strrchr)
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strrchr)(const char *text, int value)
{
    // The extent covers the terminator, and so a value of 0 finds it. chr_last reads to the end of its extent
    const size_t length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = SIZE_MAX);
    // Explicit casts narrow the value to the byte that the standard compares, and drop the const of the result, as
    // the signature of the standard requires
    return (char *)(size_t)EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = text, .cap = length + 1u,
                                      .byte = (uint8_t)value);
}

EMBED_WEAK_DEFAULT(strstr)
EMBED_HOST_DEVICE char *EMBED_WEAK_NAME(strstr)(const char *haystack, const char *needle)
{
    // find bounds itself by the extents and not by the terminators. So each string gives its exact length
    const size_t haystack_length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = haystack, .cap = SIZE_MAX);
    const size_t needle_length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = needle, .cap = SIZE_MAX);
    if (needle_length == 0u)
    {
        // Explicit cast drops the const of the result, as the signature of the standard requires
        return (char *)(size_t)haystack;
    }
    // Explicit cast drops the const of the result, as the signature of the standard requires
    return (char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = haystack, .cap = haystack_length,
                                      .other = needle, .other_cap = needle_length, .other_len = needle_length,
                                      .ci = EMBED_FALSE);
}

EMBED_WEAK_DEFAULT(bzero)
EMBED_HOST_DEVICE void EMBED_WEAK_NAME(bzero)(void *dest, size_t bytes)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dest, .bytes = bytes, .val = 0u);
}

EMBED_END_DECLS
