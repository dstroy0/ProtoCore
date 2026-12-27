// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wcet_hooks.c
 * @brief Reads the monotonic clock at the start and at the end of each function of a test program.
 *
 * measure.py links this file into the test programs of a Linux host. No image of a board has it.
 *
 * A clock call in each function makes the time of the function around it too long. Thus one run measures the calls of
 * one depth alone: the functions inside them only count. That count stays in the time, some nanoseconds for each call.
 * Thus a time can be too long, and it is never too short.
 *
 * A program that starts in a folder with the file `wcet.sheet` reads the depth there, and one row for each call of that
 * depth. Each run puts the least time of the call into its row. At its end the program writes the rows again. It also
 * writes the most of the calls of each function into the file `wcet.most`.
 */

#include "ports/host/linux_call.h" // the calls of the kernel

#include <linux/auxvec.h> // AT_SYSINFO_EHDR
#include <linux/elf.h>    // the tables of the page that the kernel puts into each program

/** @brief A function with no call of the clock, because it is a part of the measurement. */
#define HOOKS_QUIET __attribute__((no_instrument_function))
/** @brief The most calls that a program can have. */
#define HOOKS_CALLS (1u << 25)
/** @brief The most octets of a program that has functions. */
#define HOOKS_PLACES (1u << 24)
/** @brief The most functions that can be open at one time. */
#define HOOKS_DEPTH 512

/** @brief One call: the place of the function, its least time in nanoseconds, and the two functions at the outside. */
typedef struct
{
    embed_u32 place;
    embed_u32 least;
    embed_u32 outer[2];
} HooksRow;

/** @brief The head of the two files: the rows, the calls that were not the same, the step of the clock, the depth. */
typedef struct
{
    embed_u64 count;
    embed_u64 other;
    embed_u64 step;
    embed_u64 depth;
} HooksHead;

extern char __executable_start; // the linker gives it: the place that each offset counts from
static HooksRow s_rows[HOOKS_CALLS];
static HooksRow s_most[HOOKS_PLACES];
static HooksHead s_head;
static embed_bool s_on;
static embed_u64 s_before; ///< the rows of the runs before this one
static embed_u64 s_began;  ///< the start of the call that the clock measures
static embed_u32 s_outer[2];
static void *s_places[HOOKS_DEPTH]; ///< the functions that are open
static embed_u32 s_depth;

void __cyg_profile_func_enter(void *place, void *from);
void __cyg_profile_func_exit(void *place, void *from);

/** @brief The clock of the kernel: it writes the seconds and the nanoseconds of the clock @p clock. */
typedef int (*HooksClock)(long clock, long at[2]);
static HooksClock s_clock;

static HOOKS_QUIET embed_bool hooks_same(const char *left, const char *right)
{
    while (*left != '\0' && *left == *right)
    {
        left++;
        right++;
    }
    return (embed_bool)(*left == *right);
}

// The kernel puts a page with its clock into each program. A call of it does not enter the kernel, and thus it takes
// less time than the functions between two of them. The list behind the environment has the address of that page.
static HOOKS_QUIET void hooks_clock_find(char *const *environment)
{
    while (*environment != 0)
    {
        environment++;
    }
    const unsigned long *item = (const unsigned long *)(environment + 1);
    while (item[0] != AT_NULL && item[0] != AT_SYSINFO_EHDR)
    {
        item += 2;
    }
    if (item[0] == AT_NULL)
    {
        return;
    }
    const char *const page = (const char *)item[1];
    const Elf64_Ehdr *const head = (const Elf64_Ehdr *)page;
    const Elf64_Phdr *const part = (const Elf64_Phdr *)(page + head->e_phoff);
    const char *base = page;
    const Elf64_Dyn *list = 0;
    for (unsigned at = 0u; at < head->e_phnum; at++)
    {
        if (part[at].p_type == PT_LOAD)
        {
            base = page + part[at].p_offset - part[at].p_vaddr;
        }
        if (part[at].p_type == PT_DYNAMIC)
        {
            list = (const Elf64_Dyn *)(page + part[at].p_offset);
        }
    }
    const Elf64_Sym *names = 0;
    const char *texts = 0;
    for (; list != 0 && list->d_tag != DT_NULL; list++)
    {
        if (list->d_tag == DT_SYMTAB)
        {
            names = (const Elf64_Sym *)(base + list->d_un.d_ptr);
        }
        if (list->d_tag == DT_STRTAB)
        {
            texts = base + list->d_un.d_ptr;
        }
    }
    // The texts of the names come behind the last name.
    for (const Elf64_Sym *name = names; name != 0 && (const char *)(name + 1) <= texts; name++)
    {
        if (hooks_same(texts + name->st_name, "__vdso_clock_gettime"))
        {
            s_clock = (HooksClock)(base + name->st_value);
        }
    }
}

static HOOKS_QUIET embed_u64 hooks_now(void)
{
    long at[2] = {0, 0};
    // The clock 1 is the monotonic one. Explicit casts take a time that is never below zero
    (void)s_clock(1L, at);
    return (embed_u64)at[0] * 1000000000u + (embed_u64)at[1];
}

static HOOKS_QUIET __attribute__((noinline)) void hooks_open(void *place)
{
    // Explicit cast narrows the distance, which is below the size of a test program
    const embed_u32 offset = (embed_u32)((char *)place - &__executable_start);
    if (s_head.count < HOOKS_CALLS)
    {
        HooksRow *const row = &s_rows[s_head.count];
        if (s_head.count < s_before && row->place != offset)
        {
            s_head.other = 1u;
        }
        row->place = offset;
        row->outer[0] = s_outer[0];
        row->outer[1] = s_outer[1];
    }
    s_began = hooks_now();
}

static HOOKS_QUIET __attribute__((noinline)) void hooks_close(void)
{
    const embed_u64 took = hooks_now() - s_began;
    // Explicit cast narrows the time, which the compare holds below 2^32
    const embed_u32 least = took > 0xFFFFFFFFu ? 0xFFFFFFFFu : (embed_u32)took;
    if (s_head.count < HOOKS_CALLS && (s_head.count >= s_before || least < s_rows[s_head.count].least))
    {
        s_rows[s_head.count].least = least;
    }
    s_head.count++;
}

HOOKS_QUIET void __cyg_profile_func_enter(void *place, void *from)
{
    (void)from;
    const embed_u32 depth = s_depth;
    s_depth++;
    if (depth < HOOKS_DEPTH)
    {
        s_places[depth] = place;
    }
    if (depth == 1u || depth == 2u)
    {
        s_outer[depth - 1u] = (embed_u32)((char *)place - &__executable_start);
        s_outer[1] = depth == 1u ? 0u : s_outer[1];
    }
    if (depth == s_head.depth && s_on)
    {
        hooks_open(place);
    }
}

HOOKS_QUIET void __cyg_profile_func_exit(void *place, void *from)
{
    (void)from;
    // A test that jumps out leaves its functions open. The one that ends here is below them.
    while (s_depth > 0u && (s_depth > HOOKS_DEPTH || s_places[s_depth - 1u] != place))
    {
        s_depth--;
    }
    s_depth -= s_depth > 0u ? 1u : 0u;
    if (s_depth == s_head.depth && s_on)
    {
        hooks_close();
    }
}

static HOOKS_QUIET embed_bool hooks_read(int file, void *bytes, embed_word size)
{
    embed_word done = 0u;
    long got = 1;
    while (done < size && got > 0)
    {
        got = protocore_linux_read(file, (char *)bytes + done, size - done);
        done += got > 0 ? (embed_word)got : 0u;
    }
    return (embed_bool)(done == size);
}

static HOOKS_QUIET void hooks_write(int file, const void *bytes, embed_word size)
{
    embed_word done = 0u;
    long put = 1;
    while (done < size && put > 0)
    {
        put = protocore_linux_write(file, (const char *)bytes + done, size - done);
        done += put > 0 ? (embed_word)put : 0u;
    }
}

// The least step of the clock.
static HOOKS_QUIET embed_u64 hooks_step(void)
{
    embed_u64 step = ~(embed_u64)0u;
    for (int turn = 0; turn < 200; turn++)
    {
        const embed_u64 first = hooks_now();
        embed_u64 next = first;
        while (next == first)
        {
            next = hooks_now();
        }
        step = next - first < step ? next - first : step;
    }
    return step;
}

static HOOKS_QUIET __attribute__((constructor)) void hooks_begin(int count, char **words, char **environment)
{
    (void)count;
    (void)words;
    const int file = protocore_linux_open("wcet.sheet", O_RDONLY, 0);
    if (file < 0)
    {
        return;
    }
    hooks_clock_find(environment);
    if (s_clock == 0)
    {
        protocore_linux_close(file);
        return;
    }
    if (hooks_read(file, &s_head, EMBED_SIZEOF(s_head)) && s_head.count <= HOOKS_CALLS &&
        hooks_read(file, s_rows, (embed_word)s_head.count * EMBED_SIZEOF(s_rows[0])))
    {
        s_before = s_head.count;
    }
    protocore_linux_close(file);
    s_head.count = 0u;
    s_head.step = hooks_step();
    s_on = EMBED_TRUE;
}

static HOOKS_QUIET __attribute__((destructor)) void hooks_end(void)
{
    if (!s_on)
    {
        return;
    }
    s_on = EMBED_FALSE;
    if (s_head.count > HOOKS_CALLS || (s_before != 0u && s_before != s_head.count))
    {
        s_head.other = 1u;
    }
    s_head.count = s_head.count > HOOKS_CALLS ? HOOKS_CALLS : s_head.count;
    const int sheet = protocore_linux_open("wcet.sheet", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    hooks_write(sheet, &s_head, EMBED_SIZEOF(s_head));
    hooks_write(sheet, s_rows, (embed_word)s_head.count * EMBED_SIZEOF(s_rows[0]));
    protocore_linux_close(sheet);
    embed_u32 top = 0u;
    for (embed_u64 at = 0u; at < s_head.count; at++)
    {
        const HooksRow *const row = &s_rows[at];
        if (row->place < HOOKS_PLACES && (s_most[row->place].place == 0u || row->least > s_most[row->place].least))
        {
            s_most[row->place] = *row;
            top = row->place > top ? row->place : top;
        }
    }
    const int most = protocore_linux_open("wcet.most", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    hooks_write(most, &s_head, EMBED_SIZEOF(s_head));
    for (embed_u32 at = 0u; at <= top; at++)
    {
        if (s_most[at].place != 0u)
        {
            hooks_write(most, &s_most[at], EMBED_SIZEOF(s_most[at]));
        }
    }
    protocore_linux_close(most);
}
