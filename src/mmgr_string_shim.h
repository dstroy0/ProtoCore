/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file mmgr_string_shim.h
 * @brief Redirects the <string.h> names onto MMgr's bounded implementations.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-30
 *
 * @note For code already written against <string.h> that has to run where there is no libc, or
 *       where an unbounded read is not acceptable. The call sites do not change. What the names
 *       mean does.
 * @note Defines the usual <string.h> include guards. A later #include <string.h> contributes
 *       nothing and the real declarations never arrive to conflict with these.
 * @note Not reached from mmgr.h. An include of this changes what the <string.h> names mean, which is a
 *       decision a consumer makes for itself.
 * @warning strcmp, strcasecmp, strncmp and strncasecmp report equality only and never order. Code
 *          that sorts with them is wrong here and compiles anyway.
 * @warning An include of this header changes what those names mean for the whole translation unit,
 *          and in headers it includes afterwards too.
 * @warning The six names bounded by MMGR_STR_MAX need the build to define it. Nothing here supplies
 *          a default, because the caller is what states how much storage there is.
 */
#ifndef MMGR_STRING_SHIM_H
#define MMGR_STRING_SHIM_H

#include "mmgr.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"

/**
 * @brief Claims the include guards several C libraries use for <string.h>.
 *
 * @note A later #include <string.h> then expands to nothing, and leaves these macros in place.
 * @warning A library whose guard is not among these five will still declare the real functions.
 */
#ifndef _STRING_H
#define _STRING_H 1
#endif
#ifndef _STRING_H_
#define _STRING_H_ 1
#endif
#ifndef __STRING_H__
#define __STRING_H__ 1
#endif
#ifndef _STRING_H_INCLUDED
#define _STRING_H_INCLUDED 1
#endif
#ifndef _INC_STRING
#define _INC_STRING 1
#endif

EMBED_BEGIN_DECLS

/**
 * @brief Copies bytes from source to dest and returns dest.
 *
 * @param[out] dest   Destination to write [BORROWS].
 * @param[in]  source Bytes to read [BORROWS].
 * @param[in]  bytes  Number of bytes to copy.
 * @return            dest [BORROWS].
 * @warning The two regions must not overlap. Use mmgr_shim_move when they might.
 * @warning dest must be writable for bytes and source readable for the same.
 */
EMBED_HOST_DEVICE EMBED_INLINE void *mmgr_shim_cpy(void *dest, const void *source, size_t bytes)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dest, .src = source, .bytes = bytes);
    return dest;
}

/**
 * @brief Copies bytes from source to dest, with overlap allowed, and returns dest.
 *
 * @param[out] dest   Destination to write [BORROWS].
 * @param[in]  source Bytes to read [BORROWS].
 * @param[in]  bytes  Number of bytes to copy.
 * @return            dest [BORROWS].
 * @note Compares the two addresses and walks upwards or downwards so a read of each shared byte
 *       comes before the write to it.
 * @warning dest must be writable for bytes and source readable for the same.
 */
EMBED_HOST_DEVICE EMBED_INLINE void *mmgr_shim_move(void *dest, const void *source, size_t bytes)
{
    // Explicit casts to a byte address, because a relational test wants both sides to point at a
    // complete object type and void is not one. The comparison picks which way the copy walks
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

/**
 * @brief Fills bytes of dest with the low byte of value and returns dest.
 *
 * @param[out] dest  Destination to write [BORROWS].
 * @param[in]  value Fill value, of which only the low eight bits count.
 * @param[in]  bytes Number of bytes to write.
 * @return           dest [BORROWS].
 * @note Explicit cast narrows value to uint8_t, the byte the fill writes.
 * @warning dest must be writable for bytes.
 */
EMBED_HOST_DEVICE EMBED_INLINE void *mmgr_shim_set(void *dest, embed_iword value, size_t bytes)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dest, .bytes = bytes, .val = (uint8_t)value);
    return dest;
}

/**
 * @brief Compares bytes of left against right.
 *
 * @param[in] left  First region [BORROWS].
 * @param[in] right Second region [BORROWS].
 * @param[in] bytes Number of bytes to compare.
 * @return          Difference of the first unequal byte pair, or 0 when all bytes match.
 * @note Unlike the strcmp shims, this one does order: the sign follows the bytes that differ.
 * @warning Both left and right must be readable for bytes.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword mmgr_shim_cmp(const void *left, const void *right, size_t bytes)
{
    return EMBED_CALL(memor.cmp, MemoriaCfg, .src = left, .other = right, .bytes = bytes);
}

/**
 * @brief Finds the first byte in region equal to the low byte of value.
 *
 * @param[in] region Bytes to search [BORROWS].
 * @param[in] value  Byte sought, of which only the low eight bits count.
 * @param[in] bytes  Number of bytes to search.
 * @return           Address of the match, or NULL when the byte does not occur [BORROWS].
 * @note The cast through size_t drops the const the backend returns, as the memchr signature requires.
 * @warning region must be readable for bytes.
 */
EMBED_HOST_DEVICE EMBED_INLINE void *mmgr_shim_chr(const void *region, embed_iword value, size_t bytes)
{
    return (void *)(size_t)EMBED_CALL(memor.chr, MemoriaCfg, .src = region, .bytes = bytes, .val = (uint8_t)value);
}

/**
 * @brief Replaces memcpy with mmgr_shim_cpy.
 *
 * @note Every argument sits in parentheses. Any expression may go in.
 */
#define memcpy(dest, source, bytes) mmgr_shim_cpy((dest), (source), (bytes))

/**
 * @brief Replaces memmove with mmgr_shim_move.
 *
 * @note Every argument sits in parentheses, as in the memcpy shim.
 */
#define memmove(dest, source, bytes) mmgr_shim_move((dest), (source), (bytes))

/**
 * @brief Replaces memset with mmgr_shim_set.
 *
 * @note value reaches mmgr_shim_set as embed_iword and narrows there, the signature the
 *       real memset has and the reason the shim takes a word and not a byte.
 */
#define memset(dest, value, bytes) mmgr_shim_set((dest), (value), (bytes))

/**
 * @brief Replaces memcmp with mmgr_shim_cmp.
 *
 * @note Retains the ordering the standard requires. The sign follows the first byte pair that differs.
 */
#define memcmp(left, right, bytes) mmgr_shim_cmp((left), (right), (bytes))

/**
 * @brief Replaces memchr with mmgr_shim_chr.
 *
 * @note The only one of the five mem shims with its own argument as its bound and not a
 *       terminator. So it needs no MMGR_STR_MAX and cannot stop short of the count.
 */
#define memchr(region, value, bytes) mmgr_shim_chr((region), (value), (bytes))

/**
 * @brief Replaces strlen with a scan bounded at MMGR_STR_MAX.
 *
 * @return Bytes before the terminator, at max MMGR_STR_MAX.
 * @warning Returns MMGR_STR_MAX when no terminator appears within it, and scans no further.
 * @warning text must be readable until its terminator, or for MMGR_STR_MAX bytes when it has none,
 *          with the tail word read whole as mmgr_cellul_len describes.
 */
#define strlen(text) EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_STR_MAX)

/**
 * @brief Replaces strnlen with a scan bounded at limit.
 *
 * @return Bytes before the terminator, at max limit.
 * @note Returns limit when no terminator appears within it, as strnlen does.
 * @warning text must be readable until its terminator, or for limit bytes when it has none, with the
 *          tail word read whole as mmgr_cellul_len describes.
 */
#define strnlen(text, limit) EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = (limit))

/**
 * @brief Replaces strstr with a case-sensitive search bounded at MMGR_STR_MAX.
 *
 * @return Address inside haystack where needle begins, or NULL when it does not occur [BORROWS].
 * @note The cast through size_t drops the const the backend returns, as the strstr signature requires.
 * @warning Both operands must have a terminator within MMGR_STR_MAX. Without a terminator the search
 *          reads that many bytes from them.
 */
#define strstr(haystack, needle)                                                                                       \
    ((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (haystack), .cap = MMGR_STR_MAX,                  \
                                .other = (needle), .other_cap = MMGR_STR_MAX, .ci = EMBED_FALSE))

/**
 * @brief Replaces strcasestr with a case-folded search bounded at MMGR_STR_MAX.
 *
 * @return Address inside haystack where needle begins, or NULL when it does not occur [BORROWS].
 * @note Differs from the strstr shim only in that it passes ci as EMBED_TRUE.
 * @warning Both operands must have a terminator within MMGR_STR_MAX. Without a terminator the search
 *          reads that many bytes from them.
 */
#define strcasestr(haystack, needle)                                                                                   \
    ((char *)(size_t)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (haystack), .cap = MMGR_STR_MAX,                  \
                                .other = (needle), .other_cap = MMGR_STR_MAX, .ci = EMBED_TRUE))

/**
 * @brief Replaces strcmp with an equality test bounded at MMGR_STR_MAX.
 *
 * @return 0 when left and right hold the same string, 1 when they differ.
 * @note Both == 0 and ! therefore test equality, as they do with the real strcmp.
 * @warning Never negative and never above 1: it cannot order strings.
 * @warning Both operands must have a terminator within MMGR_STR_MAX. Without a terminator the compare
 *          reads that many bytes from them.
 */
#define strcmp(left, right)                                                                                            \
    (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (left), .other = (right), .cap = MMGR_STR_MAX, .ci = EMBED_FALSE))

/**
 * @brief Replaces strcasecmp with a case-folded equality test bounded at MMGR_STR_MAX.
 *
 * @return 0 when left and right hold the same string whatever the case, 1 when they differ.
 * @warning Never negative and never above 1: it cannot order strings.
 * @warning Both operands must have a terminator within MMGR_STR_MAX. Without a terminator the compare
 *          reads that many bytes from them.
 */
#define strcasecmp(left, right)                                                                                        \
    (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (left), .other = (right), .cap = MMGR_STR_MAX, .ci = EMBED_TRUE))

/**
 * @brief Replaces strncmp with an equality test over at max limit bytes.
 *
 * @return 0 when left and right agree through limit bytes, 1 when they differ before it.
 * @warning Never negative and never above 1: it cannot order strings.
 * @warning A terminator does not end the comparison. All limit bytes must be readable in both
 *          operands, with the tail word read whole as mmgr_cellul_diff describes.
 * @warning limit appears twice in the expansion. An argument with a side effect runs twice.
 */
#define strncmp(left, right, limit)                                                                                    \
    (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (left), .other = (right), .cap = (limit), .ci = EMBED_FALSE) <    \
     (limit))

/**
 * @brief Replaces strncasecmp with a case-folded equality test over at max limit bytes.
 *
 * @return 0 when left and right agree through limit bytes whatever the case, 1 when they differ before it.
 * @warning Never negative and never above 1: it cannot order strings.
 * @warning A terminator does not end the comparison. All limit bytes must be readable in both
 *          operands, with the tail word read whole as mmgr_cellul_diff describes.
 * @warning limit appears twice in the expansion. An argument with a side effect runs twice.
 */
#define strncasecmp(left, right, limit)                                                                                \
    (EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (left), .other = (right), .cap = (limit), .ci = EMBED_TRUE) <     \
     (limit))

/**
 * @brief Replaces strlcpy with a bounded copy that always terminates unless limit is 0.
 *
 * @return Bytes copied, with the terminator not in the count.
 * @warning Not the source length the real strlcpy returns. A caller cannot detect truncation from
 *          a compare of the result against limit.
 * @warning dest must be writable for limit bytes and source readable for limit minus one.
 */
#define strlcpy(dest, source, limit)                                                                                   \
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (dest), .src = (source), .cap = (limit))

/**
 * @brief Replaces strchr with a search bounded at MMGR_STR_MAX.
 *
 * @return Address inside text where the byte occurs, or NULL when it does not [BORROWS].
 * @note A value of 0 returns the address of the terminator, as strchr does.
 * @note The cast through size_t drops the const the backend returns, as the strchr signature requires,
 *       and value narrows to uint8_t, the byte the search compares against.
 * @warning text must have a terminator within MMGR_STR_MAX. Without a terminator the search reads that
 *          many bytes from it.
 */
#define strchr(text, value)                                                                                            \
    ((char *)(size_t)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = (text), .cap = MMGR_STR_MAX,                       \
                                .byte = (uint8_t)(value)))

EMBED_END_DECLS

#endif
