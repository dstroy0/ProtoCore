// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The filesystem of the device, on a flash in RAM.
//
// A test that walks a tree needs a real one: real directories, a real order, and a store that can be full. This header
// gives the filesystem of server/storage/little_fs three calls over an array. Thus the code of the device answers on
// the host.
//
// A test causes a failure as the device has it, and no call has a mark for it. A flash that takes no program makes a
// write fail. Handles that are all open make the next open fail.

#ifndef PROTOCORE_FLASH_MOCK_H
#define PROTOCORE_FLASH_MOCK_H

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "server/storage/little_fs/little_fs.h"

#define FLASH_MOCK_BLOCK 4096u
#define FLASH_MOCK_BLOCKS 96u
#define FLASH_MOCK_NO_FAILURE (-1)

typedef struct
{
    embed_u8 cell[FLASH_MOCK_BLOCKS * FLASH_MOCK_BLOCK];
    int programs_left;                   ///< the programs that still work, or FLASH_MOCK_NO_FAILURE
    int handles[PROTOCORE_MNT_MAX_OPEN]; ///< the ones that a test keeps open
    LittleFsDevice device;
    embed_u32 time; ///< the time for the next change, or 0 where the device has no clock
} FlashMock;
static FlashMock g_flash_mock;

static inline embed_u32 flash_mock_time(void)
{
    return g_flash_mock.time;
}

static inline embed_bool flash_mock_read(void *ctx, embed_u32 block, embed_u32 at, void *dst, embed_word bytes)
{
    const FlashMock *const mock = (const FlashMock *)ctx;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = mock->cell + block * FLASH_MOCK_BLOCK + at, .bytes = bytes);
    return EMBED_TRUE;
}

static inline embed_bool flash_mock_program(void *ctx, embed_u32 block, embed_u32 at, const void *src, embed_word bytes)
{
    FlashMock *const mock = (FlashMock *)ctx;
    const embed_u8 *const from = (const embed_u8 *)src;
    if (mock->programs_left == 0)
    {
        return EMBED_FALSE;
    }
    if (mock->programs_left > 0)
    {
        mock->programs_left--;
    }
    for (embed_word i = 0u; i < bytes; i++)
    {
        mock->cell[block * FLASH_MOCK_BLOCK + at + i] &=
            from[i]; // a program of a NOR flash clears bits, and it sets none
    }
    return EMBED_TRUE;
}

static inline embed_bool flash_mock_erase(void *ctx, embed_u32 block)
{
    FlashMock *const mock = (FlashMock *)ctx;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = mock->cell + block * FLASH_MOCK_BLOCK, .val = 0xFFu,
               .bytes = FLASH_MOCK_BLOCK);
    return EMBED_TRUE;
}

/** @brief The mount backend of the device. */
static inline const protocore_mnt_backend *flash_mock(void)
{
    return LittleFsV.backend;
}

/** @brief Make an empty filesystem, and close each handle of the case before. */
static inline void flash_mock_format(void)
{
    g_flash_mock.programs_left = FLASH_MOCK_NO_FAILURE;
    g_flash_mock.device = (LittleFsDevice){.read = flash_mock_read,
                                           .program = flash_mock_program,
                                           .erase = flash_mock_erase,
                                           .ctx = &g_flash_mock,
                                           .block_size = FLASH_MOCK_BLOCK,
                                           .block_count = FLASH_MOCK_BLOCKS,
                                           .program_size = 128u};
    for (int i = 0; i < PROTOCORE_MNT_MAX_OPEN; i++)
    {
        g_flash_mock.handles[i] = -1;
    }
    LittleFsV.args.device = &g_flash_mock.device;
    g_flash_mock.time = 0u;
    LittleFsV.args.unix_time = flash_mock_time;
    LittleFs.format(EMBED_NULL);
}

/** @brief Make a directory. One that exists is good also. */
static inline embed_bool flash_mock_mkdir(const char *path)
{
    return (embed_bool)(flash_mock()->exists(path) || flash_mock()->mkdir(path));
}

/** @brief Make each directory above @p path. */
static inline void flash_mock_mkdir_above(const char *path)
{
    static char above[256];
    const embed_word count = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = above, .src = path, .cap = 256u);
    for (embed_word at = 1u; at < count; at++)
    {
        if (above[at] == '/')
        {
            above[at] = '\0';
            (void)flash_mock_mkdir(above);
            above[at] = '/';
        }
    }
}

/** @brief Write a whole file. First make the directories above it. */
static inline embed_bool flash_mock_write_file(const char *path, const void *data, embed_word count)
{
    flash_mock_mkdir_above(path);
    const int h = flash_mock()->open(path, PROTOCORE_MNT_WRITE);
    if (h < 0)
    {
        return EMBED_FALSE;
    }
    const embed_bool good =
        (embed_bool)((count == 0u || flash_mock()->write(h, data, count) == (int)count) && flash_mock()->sync(h));
    flash_mock()->close(h);
    return good;
}

/** @brief Write a text as a whole file. */
static inline embed_bool flash_mock_write_text(const char *path, const char *text)
{
    return flash_mock_write_file(path, text, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 65536u));
}

/** @brief Write a text as a whole file, with the time @p time. */
static inline embed_bool flash_mock_write_text_at(const char *path, const char *text, embed_u32 time)
{
    g_flash_mock.time = time;
    const embed_bool good = flash_mock_write_text(path, text);
    g_flash_mock.time = 0u;
    return good;
}

/** @brief Let @p programs more programs work. Each one after them fails, as on a flash that is at its end of life. */
static inline void flash_mock_fail_after(int programs)
{
    g_flash_mock.programs_left = programs;
}

/** @brief Each program works again. */
static inline void flash_mock_no_failure(void)
{
    g_flash_mock.programs_left = FLASH_MOCK_NO_FAILURE;
}

/** @brief Open the root until no handle is free. The next open then has no place. */
static inline void flash_mock_hold_handles(void)
{
    for (int i = 0; i < PROTOCORE_MNT_MAX_OPEN; i++)
    {
        g_flash_mock.handles[i] = flash_mock()->opendir("/");
    }
}

/** @brief Close the ones that flash_mock_hold_handles() opened. */
static inline void flash_mock_release_handles(void)
{
    for (int i = 0; i < PROTOCORE_MNT_MAX_OPEN; i++)
    {
        flash_mock()->close(g_flash_mock.handles[i]);
        g_flash_mock.handles[i] = -1;
    }
}

#endif // PROTOCORE_FLASH_MOCK_H
