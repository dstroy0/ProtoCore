// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef PROTOCORE_MNT_BLOCK_H
#define PROTOCORE_MNT_BLOCK_H

#include "protocore_config.h"       // the entry point: protocore_types.h for the widths
#include "server/storage/mnt/mnt.h" // the complete type a public struct below holds by value

EMBED_BEGIN_DECLS

/**
 * @file mnt_block.h
 * @brief The RAM block buffer of the mount, between the mount and a store on flash or a card (PROTOCORE_ENABLE_MNT).
 *
 * The buffer is a backend over another backend. Each open file handle has one block of PROTOCORE_FS_BLOCK bytes in
 * RAM. Writes gather in the block, and the block goes to the store when it is full, at a seek away from the end of
 * the block, at a read, at sync and at close. The first block of a run ends on a block boundary of the file. Thus each
 * later block that goes to the store is one whole, aligned block. A read that is a whole number of aligned blocks goes
 * to the store directly. A shorter read fills the block once, and the reads after it come from RAM.
 *
 * A call that names a path flushes every block first. Thus a stat, a size or a new open sees each byte that a write
 * gave. A read flushes every block too. Thus a second handle on the same file reads what the first one wrote.
 *
 * The board mounts it over its store:
 *
 * MntV.args.backend = protocore_mnt_fs(&LittleFS);
 * MntV.args.backend = MntBlock.over(work);
 * Mnt.mount(work);
 *
 * @warning A write that the store refuses shows at the next call on that handle: a write, a read, a seek or sync. The
 *          close of the contract returns nothing. Thus a caller that must know that its last bytes are in the store
 *          calls sync before close.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    const protocore_mnt_backend *(*over)(const uint8_t *);
} MntBlockNs;
PROTOCORE_NS_LAYOUT(MntBlockNs, over);

/**
 * @brief Put the block buffer over the store in MntV.args.backend, and publish the vtable of the pair for the caller to
 *        mount. A second call puts it over a new store, and drops the state of the handles of the first.
 * @param work PROTOCORE_MNT_BLOCK_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return The vtable of the buffer over the store, or NULL where MntV.args.backend is NULL or the RAM of the buffer is
 *         not available.
 */
const protocore_mnt_backend *protocore_mnt_block_over(const uint8_t *work);

/**
 * @brief The PROTOCORE_MNT_BLOCK_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the cellblock of the module, which no mark and no release walks. Thus the blocks last the life of the
 * program, as the mount does.
 *
 * @return the span, or NULL where the cellblock cannot give it.
 */
uint8_t *protocore_mnt_block_span(void);

/** @brief Module namespace. */
PROTOCORE_NS MntBlockNs MntBlock PROTOCORE_UNUSED = {.over = protocore_mnt_block_over};

EMBED_END_DECLS

#endif // PROTOCORE_MNT_BLOCK_H
