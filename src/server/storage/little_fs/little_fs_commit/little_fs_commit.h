// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file little_fs_commit.h
 * @brief The writer of a metadata pair in the LittleFS format, version 2.1 (PROTOCORE_ENABLE_LITTLE_FS).
 *
 * A change goes into the log of the cell first. ::LittleFsCommitNs::append then writes the new end of the log behind
 * the last commit. Where the block has no room for it, ::LittleFsCommitNs::rewrite writes the newest state
 * into the other block of the pair. A loss of power leaves the last commit before the call or the new one.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LITTLE_FS_COMMIT_H
#define PROTOCORE_LITTLE_FS_COMMIT_H

#include "protocore_config.h"

#if PROTOCORE_ENABLE_LITTLE_FS

#include "server/storage/little_fs/little_fs_pair/little_fs_pair.h"

EMBED_BEGIN_DECLS

/** @brief The log in the cell with the changes of one commit in work. */
typedef struct
{
    const LittleFsDevice *device;
    embed_u8 *cell;     ///< the cell of the pair [BORROWS]
    embed_u8 *draft;    ///< PROTOCORE_LITTLE_FS_DRAFT octets for a block in work [BORROWS]
    LittleFsPair *pair; ///< the state of the pair, with the changes that are in the log
    embed_u32 good_end; ///< the end of the last commit that the flash has
    embed_u32 seen[8];  ///< one bit for each attribute type that a rewrite has already
} LittleFsCommit;

/** @brief What the calls take. Each call reads the members that its own text names. */
typedef struct
{
    LittleFsCommit *const commit;
    const embed_u16 type;
    const embed_u16 id;
    const embed_u16 length;
    const embed_u8 *const data;  ///< the data of a tag [BORROWS]
    const embed_u32 block;       ///< the block that a rewrite fills
    const embed_u32 revision;    ///< its revision
    const embed_u16 from;        ///< the first id that goes into it
    const embed_u16 to;          ///< the id behind the last one
    const embed_bool with_state; ///< the global state of the pair goes into it too
    embed_u32 *const bytes;      ///< the octets that these ids need
} LittleFsCommitCfg;

/**
 * @brief The calls.
 *
 * @var LittleFsCommitNs::add
 *                             put one tag into the log of the cell. EMBED_FALSE where the cell has no room for it
 * @var LittleFsCommitNs::append
 *                                write the new tags behind the last commit. EMBED_FALSE where the block cannot take
 * them
 * @var LittleFsCommitNs::measure
 *                                 count the octets that the ids @c from to @c to need in a block of their own
 * @var LittleFsCommitNs::rewrite
 *                                 write the ids @c from to @c to into @c block. The pair does not change. EMBED_FALSE
 *                                 where the block does not take the data, or the data does not fit
 * @var LittleFsCommitNs::gather
 *                                put the newest state of the file @c id into the draft, and its octets into @c bytes.
 *                                EMBED_FALSE where the draft has no room
 * @var LittleFsCommitNs::replay
 *                                add the @c bytes octets that a gather put into the draft, for the file @c id. The name
 *                                stays out
 */
typedef struct
{
    embed_bool (*add)(const LittleFsCommitCfg *args);
    embed_bool (*append)(const LittleFsCommitCfg *args);
    void (*measure)(const LittleFsCommitCfg *args);
    embed_bool (*rewrite)(const LittleFsCommitCfg *args);
    embed_bool (*gather)(const LittleFsCommitCfg *args);
    embed_bool (*replay)(const LittleFsCommitCfg *args);
} LittleFsCommitNs;

embed_bool protocore_little_fs_commit_add(const LittleFsCommitCfg *args);
embed_bool protocore_little_fs_commit_append(const LittleFsCommitCfg *args);
void protocore_little_fs_commit_measure(const LittleFsCommitCfg *args);
embed_bool protocore_little_fs_commit_rewrite(const LittleFsCommitCfg *args);
embed_bool protocore_little_fs_commit_gather(const LittleFsCommitCfg *args);
embed_bool protocore_little_fs_commit_replay(const LittleFsCommitCfg *args);

static const LittleFsCommitNs LittleFsCommits EMBED_UNUSED = {
    .add = protocore_little_fs_commit_add,
    .append = protocore_little_fs_commit_append,
    .measure = protocore_little_fs_commit_measure,
    .rewrite = protocore_little_fs_commit_rewrite,
    .gather = protocore_little_fs_commit_gather,
    .replay = protocore_little_fs_commit_replay,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LITTLE_FS
#endif // PROTOCORE_LITTLE_FS_COMMIT_H
