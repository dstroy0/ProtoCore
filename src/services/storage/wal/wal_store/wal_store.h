// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wal_store.h
 * @brief Durable write-ahead store: A/B superblock + checkpoint over a block-device seam (PROTOCORE_ENABLE_WAL).
 *
 * Increment 2 on top of the pure record codec in wal.h. It turns the codec into a mountable, power-loss-safe
 * append log on a fixed backing region (a preallocated file on any fs::FS - SD card or LittleFS - or any RAM
 * buffer for host tests). All I/O goes through a ::WalDev of three function pointers. Thus the superblock and
 * checkpoint logic is pure and fully host-testable over a RAM device.
 *
 * **On-media layout** of the backing region:
 *
 *     [ superblock A : WAL_SUPER_SIZE ][ superblock B : WAL_SUPER_SIZE ][ WAL data region ... ]
 *
 * Records (wal.h framing) are **appended sequentially** into the data region and are *not* synced per op -
 * that matches the measured envelope (docs/FEATURE_PERFORMANCE.md): batch, then checkpoint in bulk.
 *
 * **Checkpoint = the atomic commit.** ::protocore_wal_store_checkpoint syncs the appended data, then writes an updated
 * superblock (with an incremented generation, the new durable head, and the next seq) to the *inactive* of
 * the two copies and syncs that. Flipping which copy is newest is the single durable pointer move. If a
 * crash tears the new superblock, its CRC fails and mount falls back to the older copy; either way mount
 * then **replays the tail** past the committed head - each record is self-validating (CRC). Thus records
 * appended after the last checkpoint are still recovered, and recovery stops at the first torn record.
 *
 * So durability is layered: the superblock bounds how far mount must scan, and the per-record CRC provides
 * the actual atomicity. A crash costs at most the last, un-appended (torn) record.
 */

#ifndef PROTOCORE_WAL_STORE_H
#define PROTOCORE_WAL_STORE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_WAL

EMBED_BEGIN_DECLS

#include "services/storage/wal/wal/wal.h"
/** @brief Superblock magic ("WSB1", little-endian). */
#define WAL_SUPER_MAGIC 0x31425357u

/** @brief Reserved bytes per superblock copy (28 used + 4 CRC = 32; padded for headroom). */
#define WAL_SUPER_SIZE 64

/** @brief Byte offset where the WAL data region begins (past both superblock copies). */
#define WAL_DATA_OFFSET (2u * (embed_u32)WAL_SUPER_SIZE)

/**
 * @brief The block-device seam. Every store I/O is one of these three ops. Thus the store is host-testable
 * over a RAM buffer and binds to fs::FS (or anything else) with a thin adapter.
 *
 * @c read / @c write move exactly @p len bytes at absolute byte offset @p off and return the number of
 * bytes moved (== @p len on success; a short/zero return is a failure). @c sync is the durability barrier
 * (fsync / File::flush) and returns true on success. @c size is the total bytes of the backing region.
 */
typedef struct
{
    embed_word (*read)(void *ctx, embed_u64 off, embed_u8 *buf, embed_word len);
    embed_word (*write)(void *ctx, embed_u64 off, const embed_u8 *buf, embed_word len);
    embed_bool (*sync)(void *ctx);
    void *ctx;
    embed_u64 size;
} WalDev;

/** @brief A mounted durable WAL store. Treat fields as read-only; use the accessors below. */
typedef struct
{
    WalDev dev;
    embed_u64 data_off;  ///< first byte of the data region (== ::WAL_DATA_OFFSET)
    embed_u64 data_cap;  ///< usable data-region bytes (dev.size - data_off)
    embed_u64 head;      ///< bytes used in the data region, including not-yet-checkpointed appends
    embed_u64 committed; ///< head as of the last durable checkpoint
    embed_u64 next_seq;  ///< sequence number the next appended record will carry
    embed_u64 gen;       ///< generation of the currently newest superblock
    int ab;              ///< index (0/1) of the newest superblock copy; the next checkpoint writes 1 - ab
} WalStore;

/**
 * @brief Format @p dev into an empty store (writes a generation-1 superblock). Erases any existing log.
 * @return false if @p dev is too small to hold both superblocks plus a data region.
 */
embed_bool protocore_wal_store_format(WalStore *s, const WalDev *dev);

/**
 * @brief Mount an existing store: pick the newest valid superblock, then replay the tail past its committed
 * head to recover records appended since the last checkpoint. @return false if neither superblock is valid
 * (unformatted / both torn).
 */
embed_bool protocore_wal_store_mount(WalStore *s, const WalDev *dev);

/**
 * @brief Append one record (wal.h framing) at the current head. Does **not** sync - call
 * ::protocore_wal_store_checkpoint to make appends durable. @return false if the record does not fit the remaining data
 * region (log full) or a device write is short.
 */
embed_bool protocore_wal_store_append(WalStore *s, const embed_u8 *payload, embed_u32 len);

/**
 * @brief Make every append so far durable and advance the committed head: sync data, write the next-generation
 * superblock to the inactive copy, sync it. @return false on a device write/sync failure.
 */
embed_bool protocore_wal_store_checkpoint(WalStore *s);

/** @brief Per-record callback for ::protocore_wal_store_scan - like ::WalRecordCb but also gives the record's
 * data-region byte offset (so an index can record where to re-read the payload later). */
typedef void (*WalStoreRecordCb)(embed_u64 seq, embed_u64 data_off, const embed_u8 *payload, embed_u32 len, void *ctx);

/**
 * @brief Walk every valid record currently in the store (offsets [0, head)) in order, invoking @p cb for each.
 *
 * Reads each record into @p scratch (which must be at least ::WAL_RECORD_HEADER plus the largest record
 * payload) and re-validates it with the codec, stopping at the first bad record. The point is to rebuild an
 * in-RAM index after mount (e.g. the dbm hash table replays puts/deletes this way). @return the record count.
 */
embed_word protocore_wal_store_scan(const WalStore *s, WalStoreRecordCb cb, void *ctx, embed_u8 *scratch,
                                    embed_word scratch_len);

/**
 * @brief Read @p len bytes from data-region offset @p off (as reported to ::WalStoreRecordCb) into @p buf.
 * @return true on success. Lets an index re-read a value straight from the log without buffering it.
 */
embed_bool protocore_wal_store_pread(const WalStore *s, embed_u64 off, embed_u8 *buf, embed_word len);

/** @brief Bytes used in the data region (including appends not yet checkpointed). */
static inline embed_u64 protocore_wal_store_used(const WalStore *s)
{
    return s->head;
}
/** @brief The durable committed head as of the last checkpoint. */
static inline embed_u64 protocore_wal_store_committed(const WalStore *s)
{
    return s->committed;
}
/** @brief Total usable data-region capacity in bytes. */
static inline embed_u64 protocore_wal_store_capacity(const WalStore *s)
{
    return s->data_cap;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WAL

#endif // PROTOCORE_WAL_STORE_H
