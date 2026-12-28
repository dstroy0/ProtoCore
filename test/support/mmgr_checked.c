// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mmgr_checked.c
 * @brief The memory entries of MMgr with a check of each region, for the build with the sanitizers.
 *
 * MMgr reads and writes whole words. A read can thus pass the end of an object and stay in its last word, and the
 * address sanitizer reports such a read. The build with the sanitizers leaves that sanitizer out of MMgr. If nothing
 * takes its place, an overflow through memor.cpy shows nothing.
 *
 * Thus cmake/ProtoCoreSanitize.cmake gives each other source these entries in the place of those of MMgr. An entry asks
 * the sanitizer about each octet that the contract of MMgr names, and then calls MMgr. A region that is not valid stops
 * the program with the stack of the caller.
 */

// The build renames each entry in each source. This file calls the entries of MMgr.
#undef mmgr_memor_cpy
#undef mmgr_memor_move_down
#undef mmgr_memor_move_up
#undef mmgr_memor_cmp
#undef mmgr_memor_chr
#undef mmgr_memor_set
#undef mmgr_memor_run
#undef mmgr_memor_run_last
#undef mmgr_proxim_read
#undef mmgr_proxim_load16
#undef mmgr_proxim_load32
#undef mmgr_proxim_load64
#undef mmgr_proxim_put16
#undef mmgr_proxim_put32
#undef mmgr_proxim_put64
#undef mmgr_proxim_load
#undef mmgr_proxim_put
#undef mmgr_rd_le
#undef mmgr_rd_be
#undef mmgr_wr_le
#undef mmgr_wr_be
#undef mmgr_cellul_len
#undef mmgr_cellul_copy
#undef mmgr_cellul_diff
#undef mmgr_cellul_span
#undef mmgr_cellul_span_not
#undef mmgr_cellul_chr
#undef mmgr_verba_put
#undef mmgr_verba_put_n

#include "protocore_config.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "endian/endian.h"
#include "memoria_operor/memoria_operor.h"
#include "proximus_operor/proximus_operor.h"
#include "verba_scribo/verba_scribo.h"

// The call of the runtime of the sanitizer: the first octet of the region that a program must not touch, or null.
extern void *__asan_region_is_poisoned(void *from, __SIZE_TYPE__ count);

// Reads the first bad octet of a region. The sanitizer then stops the program, and names the caller.
static void region(const void *from, embed_word count)
{
    if (count == 0u)
    {
        return;
    }
    // Explicit cast takes the const away for the call, which does not write
    const volatile embed_u8 *const bad = (const volatile embed_u8 *)__asan_region_is_poisoned((void *)from, count);
    if (bad != EMBED_NULL)
    {
        (void)*bad;
    }
}

// A count, up to the next whole word. MMgr reads so much of a region that it compares or searches.
static embed_word whole(embed_word count)
{
    const embed_word word = EMBED_SIZEOF(embed_word);
    return (count + word - 1u) / word * word;
}

static embed_word least(embed_word left, embed_word right)
{
    return left < right ? left : right;
}

void protocore_checked_mmgr_memor_cpy(const MemoriaCfg *args)
{
    region(args->src, args->bytes);
    region(args->dst, args->bytes);
    mmgr_memor_cpy(args);
}

void protocore_checked_mmgr_memor_move_down(const MemoriaCfg *args)
{
    region(args->src, args->bytes);
    region(args->dst, args->bytes);
    mmgr_memor_move_down(args);
}

void protocore_checked_mmgr_memor_move_up(const MemoriaCfg *args)
{
    region(args->src, args->bytes);
    region(args->dst, args->bytes);
    mmgr_memor_move_up(args);
}

void protocore_checked_mmgr_memor_set(const MemoriaCfg *args)
{
    region(args->dst, args->bytes);
    mmgr_memor_set(args);
}

embed_iword protocore_checked_mmgr_memor_cmp(const MemoriaCfg *args)
{
    region(args->src, whole(args->bytes));
    region(args->other, whole(args->bytes));
    return mmgr_memor_cmp(args);
}

const void *protocore_checked_mmgr_memor_chr(const MemoriaCfg *args)
{
    region(args->src, whole(args->bytes));
    return mmgr_memor_chr(args);
}

embed_word protocore_checked_mmgr_memor_run(const MemoriaCfg *args)
{
    region(args->src, whole(args->bytes));
    return mmgr_memor_run(args);
}

embed_word protocore_checked_mmgr_memor_run_last(const MemoriaCfg *args)
{
    region(args->src, whole(args->bytes));
    return mmgr_memor_run_last(args);
}

void protocore_checked_mmgr_proxim_read(const ProximusCfg *args)
{
    region(args->at, args->size);
    region(args->dst, args->size);
    mmgr_proxim_read(args);
}

// The entries of a fixed width, which read @c at.
#define CHECKED_LOAD(name_, type_, count_)                                                                             \
    type_ protocore_checked_##name_(const ProximusCfg *args)                                                           \
    {                                                                                                                  \
        region(args->at, count_);                                                                                      \
        return name_(args);                                                                                            \
    }
CHECKED_LOAD(mmgr_proxim_load16, embed_u16, 2u)
CHECKED_LOAD(mmgr_proxim_load32, embed_u32, 4u)
CHECKED_LOAD(mmgr_proxim_load64, embed_u64, 8u)
CHECKED_LOAD(mmgr_proxim_load, embed_word, EMBED_SIZEOF(embed_word))

// The entries of a fixed width, which write @c dst.
#define CHECKED_PUT(name_, count_)                                                                                     \
    void protocore_checked_##name_(const ProximusCfg *args)                                                            \
    {                                                                                                                  \
        region(args->dst, count_);                                                                                     \
        name_(args);                                                                                                   \
    }
CHECKED_PUT(mmgr_proxim_put16, 2u)
CHECKED_PUT(mmgr_proxim_put32, 4u)
CHECKED_PUT(mmgr_proxim_put64, 8u)
CHECKED_PUT(mmgr_proxim_put, EMBED_SIZEOF(embed_word))

#define CHECKED_READ(name_)                                                                                            \
    embed_u64 protocore_checked_##name_(const EndianCfg *args)                                                         \
    {                                                                                                                  \
        region(args->src, (embed_word)args->width); /* explicit cast: the width is a count of octets */                \
        return name_(args);                                                                                            \
    }
CHECKED_READ(mmgr_rd_le)
CHECKED_READ(mmgr_rd_be)

#define CHECKED_WRITE(name_)                                                                                           \
    embed_word protocore_checked_##name_(const EndianCfg *args)                                                        \
    {                                                                                                                  \
        region(args->dst, (embed_word)args->width); /* explicit cast: the width is a count of octets */                \
        return name_(args);                                                                                            \
    }
CHECKED_WRITE(mmgr_wr_le)
CHECKED_WRITE(mmgr_wr_be)

// A text ends at its NUL or at its cap. The entry reads the octet that ends it, and none behind it.
embed_word protocore_checked_mmgr_cellul_len(const CatenaFinitaCfg *args)
{
    const embed_word len = mmgr_cellul_len(args);
    region(args->src + args->at, least(len + 1u, args->cap - args->at));
    return len;
}

embed_word protocore_checked_mmgr_cellul_copy(const CatenaFinitaCfg *args)
{
    if (args->cap > 0u)
    {
        const CatenaFinitaCfg measure = {.src = args->src, .cap = args->cap - 1u};
        const embed_word len = mmgr_cellul_len(&measure);
        region(args->src, len);
        region(args->dst, len + 1u);
    }
    return mmgr_cellul_copy(args);
}

embed_word protocore_checked_mmgr_cellul_diff(const CatenaFinitaCfg *args)
{
    const embed_word same = mmgr_cellul_diff(args);
    region(args->src, least(same + 1u, args->cap));
    region(args->other, least(same + 1u, args->cap));
    return same;
}

#define CHECKED_SPAN(name_)                                                                                            \
    embed_word protocore_checked_##name_(const CatenaFinitaCfg *args)                                                  \
    {                                                                                                                  \
        const embed_word count = name_(args);                                                                          \
        region(args->src, least(count + 1u, args->cap));                                                               \
        return count;                                                                                                  \
    }
CHECKED_SPAN(mmgr_cellul_span)
CHECKED_SPAN(mmgr_cellul_span_not)

const char *protocore_checked_mmgr_cellul_chr(const CatenaFinitaCfg *args)
{
    const char *const found = mmgr_cellul_chr(args);
    const CatenaFinitaCfg measure = {.src = args->src, .cap = args->cap};
    // Explicit cast counts the octets up to the one that the entry found
    const embed_word read = found != EMBED_NULL ? (embed_word)(found - args->src) : mmgr_cellul_len(&measure);
    region(args->src, least(read + 1u, args->cap));
    return found;
}

embed_word protocore_checked_mmgr_verba_put(const VerbaTextusCfg *args)
{
    region(args->out, args->cap);
    return mmgr_verba_put(args);
}

embed_word protocore_checked_mmgr_verba_put_n(const VerbaTextusCfg *args)
{
    region(args->out, args->cap);
    region(args->text, args->text_len);
    return mmgr_verba_put_n(args);
}
