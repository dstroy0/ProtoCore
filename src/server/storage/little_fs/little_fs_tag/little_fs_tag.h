// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_tag.h
 * @brief The tags and the numbers of the LittleFS format, for the files of this directory alone.
 *
 * A tag has one invalid bit, a type of 11 bits, an id of 10 bits and a length of 10 bits. The flash has the XOR of the
 * tag and the one in front of it, big-endian. Each other number in the flash is little-endian. A length of
 * PROTOCORE_LITTLE_FS_NO_DATA marks an attribute with no value.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LITTLE_FS_TAG_H
#define PROTOCORE_LITTLE_FS_TAG_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "endian/endian.h"
#include "shared/crc/crc.h"

EMBED_BEGIN_DECLS

#define PROTOCORE_LITTLE_FS_TAG 4u              ///< the octets of a tag
#define PROTOCORE_LITTLE_FS_START 0xFFFFFFFFu   ///< in front of the first tag of a block
#define PROTOCORE_LITTLE_FS_INVALID 0x80000000u ///< the invalid bit
#define PROTOCORE_LITTLE_FS_FIELD 0x3FFu        ///< the bits of an id, and of a length
#define PROTOCORE_LITTLE_FS_NO_DATA 0x3FFu
#define PROTOCORE_LITTLE_FS_REVISION 4u ///< the octets of the revision, in front of the first tag
#define PROTOCORE_LITTLE_FS_CRC_BYTES 4u
#define PROTOCORE_LITTLE_FS_PAIR_BYTES 8u   ///< two block numbers
#define PROTOCORE_LITTLE_FS_STATE_BYTES 12u ///< the global state: one word, and one pair

/** @brief The types of a tag. */
#define PROTOCORE_LITTLE_FS_NAME 0x000u
#define PROTOCORE_LITTLE_FS_FILE 0x001u
#define PROTOCORE_LITTLE_FS_DIR 0x002u
#define PROTOCORE_LITTLE_FS_SUPER 0x0FFu
#define PROTOCORE_LITTLE_FS_STRUCT 0x200u
#define PROTOCORE_LITTLE_FS_INLINE 0x201u
#define PROTOCORE_LITTLE_FS_CTZ 0x202u
#define PROTOCORE_LITTLE_FS_ATTR 0x300u
#define PROTOCORE_LITTLE_FS_CREATE 0x401u
#define PROTOCORE_LITTLE_FS_DELETE 0x4FFu
#define PROTOCORE_LITTLE_FS_CRC 0x500u
#define PROTOCORE_LITTLE_FS_FCRC 0x5FFu
#define PROTOCORE_LITTLE_FS_TAIL 0x600u
#define PROTOCORE_LITTLE_FS_MOVE 0x7FFu

/** @brief The bits of a type that a search compares: the group, or the whole type. */
#define PROTOCORE_LITTLE_FS_GROUP 0x700u
#define PROTOCORE_LITTLE_FS_WHOLE 0x7FFu

static inline embed_u32 little_fs_tag(embed_u32 type, embed_u32 id, embed_u32 length)
{
    return (type << 20) | (id << 10) | length;
}

static inline embed_u32 little_fs_tag_type(embed_u32 tag)
{
    return (tag >> 20) & PROTOCORE_LITTLE_FS_WHOLE;
}

static inline embed_u32 little_fs_tag_id(embed_u32 tag)
{
    return (tag >> 10) & PROTOCORE_LITTLE_FS_FIELD;
}

static inline embed_u32 little_fs_tag_length(embed_u32 tag)
{
    const embed_u32 length = tag & PROTOCORE_LITTLE_FS_FIELD;
    return length == PROTOCORE_LITTLE_FS_NO_DATA ? 0u : length;
}

/** @brief Read the tag at @p at. @p beside is the tag in front of it. With the tag itself, the result is the tag in
 * front. */
static inline embed_u32 little_fs_tag_read(const embed_u8 *cell, embed_u32 at, embed_u32 beside)
{
    // Explicit cast: a read of four octets fits
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = cell + at, .width = MMGR_ENDIAN_32) ^ beside;
}

static inline embed_u32 little_fs_number_read(const embed_u8 *cell, embed_u32 at)
{
    // Explicit cast: a read of four octets fits
    return (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = cell + at, .width = MMGR_ENDIAN_32);
}

static inline void little_fs_number_write(embed_u8 *cell, embed_u32 at, embed_u32 number)
{
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = cell + at, .val = number, .width = MMGR_ENDIAN_32);
}

/** @brief The CRC of the format over @p bytes octets. */
static inline embed_u32 little_fs_crc(const embed_u8 *data, embed_word bytes)
{
    CrcV.args.params = &PROTOCORE_CRC32_JAMCRC;
    CrcV.args.data = data;
    CrcV.args.len = bytes;
    Crc.compute(EMBED_NULL);
    return CrcV.value;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS
#endif // PROTOCORE_LITTLE_FS_TAG_H
