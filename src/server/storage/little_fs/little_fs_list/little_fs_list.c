// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_list.c
 * @brief The block list of a large file in the LittleFS format, version 2. See little_fs_list.h.
 */

#include "server/storage/little_fs/little_fs_list/little_fs_list.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "clz/clz.h"
#include "endian/endian.h"

#define POINTER_BYTES 4u
#define POINTERS_MEAN 8u // a block has less than two pointers in the mean

// The count of the ones in @p word: in each lane of 2, 4 and 8 bits, and then the sum of the lanes.
static embed_u32 bits_set(embed_u32 word)
{
    const embed_u32 twos = word - ((word >> 1) & 0x55555555u);
    const embed_u32 fours = (twos & 0x33333333u) + ((twos >> 2) & 0x33333333u);
    return (((fours + (fours >> 4)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24;
}

// The number of the block with the octet @p place. @p at gets the place of that octet in the block.
//
// The blocks 1 to n have 2n - bits_set(n) pointers. Thus the division has one correction for them, and no loop.
static embed_u32 block_of(embed_u32 block_size, embed_u32 place, embed_u32 *at)
{
    const embed_u32 mean = block_size - POINTERS_MEAN;
    if (place < mean)
    {
        *at = place;
        return 0u;
    }
    const embed_u32 near = place / mean;
    const embed_u32 number = (place - (POINTER_BYTES * (bits_set(near - 1u) + 2u))) / mean;
    *at = place - (mean * number) - (POINTER_BYTES * bits_set(number));
    return number;
}

embed_u32 protocore_little_fs_list_number(embed_u32 block_size, embed_u32 place)
{
    embed_u32 at = 0u;
    return block_of(block_size, place, &at);
}

embed_u32 protocore_little_fs_list_first(embed_u32 block_size, embed_u32 number)
{
    // The blocks 1 to number - 1 have 2(number - 1) - bits_set(number - 1) pointers
    return number == 0u ? 0u : (number * block_size) - (POINTER_BYTES * ((2u * (number - 1u)) - bits_set(number - 1u)));
}

// Go from the cursor back to the block @p number. Each step takes the longest pointer that does not go past it.
static embed_bool list_walk(const LittleFsListCfg *args, embed_u32 number)
{
    const LittleFsDevice *const device = args->device;
    while (args->cursor->number > number)
    {
        const embed_u32 now = args->cursor->number;
        // Explicit casts: both counts are 0 to 31, because no number here is 0
        const embed_u32 most = (embed_u32)EMBED_CALL(clz.trail, ClzCfg, .val = now);
        const embed_u32 far = 63u - (embed_u32)EMBED_CALL(clz.lead, ClzCfg, .val = now - number);
        const embed_u32 step = far < most ? far : most;
        embed_u32 raw = 0u;
        if (args->cursor->block >= device->block_count ||
            !device->read(device->ctx, args->cursor->block, POINTER_BYTES * step, &raw, POINTER_BYTES))
        {
            return EMBED_FALSE;
        }
        // Explicit casts: the octets of the number, and a read of four octets fits
        args->cursor->block = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = (const embed_u8 *)&raw,
                                                    .width = MMGR_ENDIAN_32);
        args->cursor->number = now - ((embed_u32)1u << step);
    }
    return (embed_bool)(args->cursor->block < device->block_count);
}

embed_bool protocore_little_fs_list_read(const LittleFsListCfg *args)
{
    const LittleFsDevice *const device = args->device;
    if (args->place > args->size || args->bytes > args->size - args->place)
    {
        return EMBED_FALSE;
    }
    embed_u32 done = 0u;
    while (done < args->bytes)
    {
        embed_u32 at = 0u;
        const embed_u32 number = block_of(device->block_size, args->place + done, &at);
        // The pointers go back alone. Thus a block behind the cursor needs a start from the last block of the file.
        if (args->cursor->block == PROTOCORE_LITTLE_FS_NO_BLOCK || args->cursor->number < number)
        {
            embed_u32 last_at = 0u;
            args->cursor->number = block_of(device->block_size, args->size - 1u, &last_at);
            args->cursor->block = args->head;
        }
        const embed_u32 room = device->block_size - at;
        const embed_u32 left = args->bytes - done;
        const embed_u32 take = left < room ? left : room;
        if (!list_walk(args, number) || !device->read(device->ctx, args->cursor->block, at, args->dst + done, take))
        {
            args->cursor->block = PROTOCORE_LITTLE_FS_NO_BLOCK;
            return EMBED_FALSE;
        }
        done += take;
    }
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_LITTLE_FS
