// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_little_fs.c
 * @brief An image file of a host as the flash of a LittleFS filesystem. See ports/little_fs_flash.h.
 *
 * The image has the octets of a flash partition. Thus an image from a board mounts here, and an image from here goes to
 * a board. A path with no file gets an erased image of PROTOCORE_LITTLE_FS_HOST_BLOCKS blocks.
 */

#include "ports/little_fs_flash.h"

#if PROTOCORE_ENABLE_LITTLE_FS && PROTOCORE_HOST

#include "memoria_operor/memoria_operor.h"
#include "ports/host/host_os.h"

#define IMAGE_BLOCK 4096u
#define IMAGE_PROGRAM 128u

EMBED_BEGIN_DECLS

// The one image that is open. A host program has one filesystem, as the board has.
typedef struct
{
    embed_i64 file;
    embed_bool is_open;
    embed_u8 erased[IMAGE_BLOCK];
} ImageState;
static ImageState s_image;

static embed_bool image_move(embed_u32 block, embed_u32 at)
{
    // Explicit cast: an image can have more than 2^32 octets
    return protocore_platform_file_seek(s_image.file, ((embed_u64)block * IMAGE_BLOCK) + at);
}

static embed_bool image_read(void *ctx, embed_u32 block, embed_u32 at, void *dst, embed_word bytes)
{
    (void)ctx;
    // Explicit casts: a read has one block at most
    return (embed_bool)(image_move(block, at) &&
                        protocore_platform_file_read(s_image.file, dst, (embed_u32)bytes) == (embed_i32)bytes);
}

static embed_bool image_program(void *ctx, embed_u32 block, embed_u32 at, const void *src, embed_word bytes)
{
    (void)ctx;
    // Explicit casts: a program has one block at most
    return (embed_bool)(image_move(block, at) &&
                        protocore_platform_file_write(s_image.file, src, (embed_u32)bytes) == (embed_i32)bytes);
}

static embed_bool image_erase(void *ctx, embed_u32 block)
{
    return image_program(ctx, block, 0u, s_image.erased, IMAGE_BLOCK);
}

embed_bool protocore_little_fs_flash(const char *where, LittleFsDevice *device)
{
    if (s_image.is_open)
    {
        protocore_platform_file_close(s_image.file);
    }
    s_image.file = protocore_platform_file_open(where, PROTOCORE_FILE_UPDATE);
    s_image.is_open = (embed_bool)(s_image.file != -1);
    if (!s_image.is_open)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_image.erased, .bytes = IMAGE_BLOCK, .val = 0xFFu);
    const embed_i64 size = protocore_platform_file_size(s_image.file);
    if (size < 0)
    {
        return EMBED_FALSE; // a terminal or a pipe has no place to move to, and it is no image
    }
    for (embed_u32 block = 0u; size == 0 && block < PROTOCORE_LITTLE_FS_HOST_BLOCKS; block++)
    {
        if (!image_erase(EMBED_NULL, block))
        {
            return EMBED_FALSE;
        }
    }
    *device = (LittleFsDevice){.read = image_read,
                               .program = image_program,
                               .erase = image_erase,
                               .block_size = IMAGE_BLOCK,
                               // Explicit cast: the count of the blocks of an image is below 2^32
                               .block_count = size > 0 ? (embed_u32)(size / (embed_i64)IMAGE_BLOCK)
                                                       : PROTOCORE_LITTLE_FS_HOST_BLOCKS,
                               .program_size = IMAGE_PROGRAM};
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS && PROTOCORE_HOST
