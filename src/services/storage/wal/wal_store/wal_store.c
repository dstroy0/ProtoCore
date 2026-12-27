// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wal_store.c
 * @brief A/B superblock + checkpoint + mount/recover over a block-device seam (see wal_store.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_WAL

#include "memoria_operor/memoria_operor.h"
#include "services/storage/wal/wal_store/wal_store.h"

#include "endian/endian.h"

EMBED_BEGIN_DECLS

// The CRC covers SUPER_USED bytes; the u32 CRC follows immediately.
static const embed_word SUPER_USED = 28;

// Exact-length device I/O: any short move is a failure.
static embed_bool dev_read(const WalDev *d, embed_u64 off, embed_u8 *buf, embed_word len)
{
    return d->read != EMBED_NULL && d->read(d->ctx, off, buf, len) == len;
}
static embed_bool dev_write(const WalDev *d, embed_u64 off, const embed_u8 *buf, embed_word len)
{
    return d->write != EMBED_NULL && d->write(d->ctx, off, buf, len) == len;
}

// Encode a superblock into a WAL_SUPER_SIZE scratch and write it to copy `ab` (0 or 1).
static embed_bool write_super(const WalStore *s, int ab, embed_u64 gen, embed_u64 head, embed_u64 seq)
{
    embed_u8 sb[WAL_SUPER_SIZE];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = sb, .val = 0, .bytes = EMBED_SIZEOF(sb));
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = sb + 0, .val = WAL_SUPER_MAGIC, .width = MMGR_ENDIAN_32);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = sb + 4, .val = gen, .width = MMGR_ENDIAN_64);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = sb + 12, .val = head, .width = MMGR_ENDIAN_64);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = sb + 20, .val = seq, .width = MMGR_ENDIAN_64);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = sb + 28, .val = protocore_wal_crc32(sb, SUPER_USED),
               .width = MMGR_ENDIAN_32);
    return dev_write(&s->dev, (embed_u64)ab * WAL_SUPER_SIZE, sb, EMBED_SIZEOF(sb));
}

// Read + validate a superblock copy. On a good CRC+magic fills gen/head/seq and returns true.
static embed_bool read_super(const WalStore *s, int ab, embed_u64 *gen, embed_u64 *head, embed_u64 *seq)
{
    embed_u8 sb[WAL_SUPER_SIZE];
    if (!dev_read(&s->dev, (embed_u64)ab * WAL_SUPER_SIZE, sb, EMBED_SIZEOF(sb)))
    {
        return EMBED_FALSE;
    }
    if ((embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = sb + 0, .width = MMGR_ENDIAN_32) !=
        WAL_SUPER_MAGIC)
    {
        return EMBED_FALSE;
    }
    if ((embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = sb + 28, .width = MMGR_ENDIAN_32) !=
        protocore_wal_crc32(sb, SUPER_USED))
    {
        return EMBED_FALSE;
    }
    *gen = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = sb + 4, .width = MMGR_ENDIAN_64);
    *head = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = sb + 12, .width = MMGR_ENDIAN_64);
    *seq = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = sb + 20, .width = MMGR_ENDIAN_64);
    // A head past the data region is corruption a matching CRC cannot happen for, but guard anyway.
    if (*head > s->data_cap)
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Reads the record at off past the committed head, and checks it. It gives the sequence number and the payload
// length. False at the durable end: no room for a header, a read fault, no magic, a truncated tail, or a torn record.
static embed_bool tail_record_read(const WalStore *s, embed_u64 off, embed_u64 *seq, embed_u32 *plen)
{
    embed_u8 hdr[WAL_RECORD_HEADER];
    embed_u8 chunk[256];
    if (off + WAL_RECORD_HEADER > s->data_cap || !dev_read(&s->dev, s->data_off + off, hdr, WAL_RECORD_HEADER))
    {
        return EMBED_FALSE;
    }
    if ((embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = hdr + 0, .width = MMGR_ENDIAN_32) != WAL_MAGIC)
    {
        return EMBED_FALSE;
    }
    *seq = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = hdr + 4, .width = MMGR_ENDIAN_64);
    *plen = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = hdr + 12, .width = MMGR_ENDIAN_32);
    const embed_u32 crc_stored =
        (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = hdr + 16, .width = MMGR_ENDIAN_32);
    if (off + (embed_u64)WAL_RECORD_HEADER + *plen > s->data_cap)
    {
        return EMBED_FALSE; // truncated tail
    }
    // CRC over the 16 header bytes then the payload, streamed in small chunks.
    embed_u32 crc = protocore_wal_crc32_update(protocore_wal_crc32_init(), hdr, 16);
    embed_u64 pos = s->data_off + off + WAL_RECORD_HEADER;
    embed_u32 left = *plen;
    while (left)
    {
        const embed_word n = left < EMBED_SIZEOF(chunk) ? left : EMBED_SIZEOF(chunk);
        if (!dev_read(&s->dev, pos, chunk, n))
        {
            return EMBED_FALSE;
        }
        crc = protocore_wal_crc32_update(crc, chunk, n);
        pos += n;
        left -= (embed_u32)n;
    }
    return protocore_wal_crc32_final(crc) == crc_stored;
}

// Replay records appended after the committed head: each is CRC self-validating. Thus recover them one by
// one and stop at the first torn / short / non-record. Advances s->head and s->next_seq.
static void protocore_wal_replay_tail(WalStore *s)
{
    embed_u64 seq = 0;
    embed_u32 plen = 0;
    while (tail_record_read(s, s->head, &seq, &plen))
    {
        s->head = s->head + (embed_u64)WAL_RECORD_HEADER + plen;
        if (seq + 1 > s->next_seq)
        {
            s->next_seq = seq + 1;
        }
    }
}

embed_bool protocore_wal_store_format(WalStore *s, const WalDev *dev)
{
    if (!dev || dev->size <= WAL_DATA_OFFSET)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = EMBED_SIZEOF(*s));
    s->dev = *dev;
    s->data_off = WAL_DATA_OFFSET;
    s->data_cap = dev->size - WAL_DATA_OFFSET;
    s->head = 0;
    s->committed = 0;
    s->next_seq = 0;
    s->gen = 1;
    s->ab = 0;
    // Invalidate copy B, then commit copy A as the live generation-1 superblock.
    embed_u8 zero[WAL_SUPER_SIZE];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = zero, .val = 0, .bytes = EMBED_SIZEOF(zero));
    if (!dev_write(&s->dev, (embed_u64)1 * WAL_SUPER_SIZE, zero, EMBED_SIZEOF(zero)))
    {
        return EMBED_FALSE;
    }
    if (!write_super(s, 0, 1, 0, 0))
    {
        return EMBED_FALSE;
    }
    return s->dev.sync ? s->dev.sync(s->dev.ctx) : EMBED_TRUE;
}

embed_bool protocore_wal_store_mount(WalStore *s, const WalDev *dev)
{
    if (!dev || dev->size <= WAL_DATA_OFFSET)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = EMBED_SIZEOF(*s));
    s->dev = *dev;
    s->data_off = WAL_DATA_OFFSET;
    s->data_cap = dev->size - WAL_DATA_OFFSET;

    embed_u64 genA = 0;
    embed_u64 headA = 0;
    embed_u64 seqA = 0;
    embed_u64 genB = 0;
    embed_u64 headB = 0;
    embed_u64 seqB = 0;
    embed_bool okA = read_super(s, 0, &genA, &headA, &seqA);
    embed_bool okB = read_super(s, 1, &genB, &headB, &seqB);
    if (!okA && !okB)
    {
        return EMBED_FALSE; // unformatted or both torn
    }

    // Newest valid superblock wins (higher generation).
    if (okA && (!okB || genA >= genB))
    {
        s->ab = 0;
        s->gen = genA;
        s->committed = headA;
        s->next_seq = seqA;
    }
    else
    {
        s->ab = 1;
        s->gen = genB;
        s->committed = headB;
        s->next_seq = seqB;
    }
    s->head = s->committed;

    // Recover any records appended after the committed head (each CRC self-validating).
    protocore_wal_replay_tail(s);
    return EMBED_TRUE;
}

embed_bool protocore_wal_store_append(WalStore *s, const embed_u8 *payload, embed_u32 len)
{
    embed_u64 need = (embed_u64)WAL_RECORD_HEADER + len;
    if (s->head + need > s->data_cap)
    {
        return EMBED_FALSE; // log full
    }
    // Assemble the 20-byte header (magic+seq+len+crc); CRC covers header + payload without buffering both.
    embed_u8 hdr[WAL_RECORD_HEADER];
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = hdr + 0, .val = WAL_MAGIC, .width = MMGR_ENDIAN_32);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = hdr + 4, .val = s->next_seq, .width = MMGR_ENDIAN_64);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = hdr + 12, .val = len, .width = MMGR_ENDIAN_32);
    embed_u32 crc = protocore_wal_crc32_update(protocore_wal_crc32_init(), hdr, 16);
    crc = protocore_wal_crc32_update(crc, payload, len);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = hdr + 16, .val = protocore_wal_crc32_final(crc),
               .width = MMGR_ENDIAN_32);

    embed_u64 at = s->data_off + s->head;
    if (!dev_write(&s->dev, at, hdr, WAL_RECORD_HEADER))
    {
        return EMBED_FALSE;
    }
    if (len && !dev_write(&s->dev, at + WAL_RECORD_HEADER, payload, len))
    {
        return EMBED_FALSE;
    }
    s->head += need;
    s->next_seq++;
    return EMBED_TRUE;
}

embed_bool protocore_wal_store_checkpoint(WalStore *s)
{
    // Data first: the appended records must be durable before the pointer that commits them advances.
    if (s->dev.sync && !s->dev.sync(s->dev.ctx))
    {
        return EMBED_FALSE;
    }
    int target = 1 - s->ab;
    embed_u64 gen = s->gen + 1;
    if (!write_super(s, target, gen, s->head, s->next_seq))
    {
        return EMBED_FALSE;
    }
    if (s->dev.sync && !s->dev.sync(s->dev.ctx))
    {
        return EMBED_FALSE;
    }
    // The superblock flip is the commit point.
    s->gen = gen;
    s->ab = target;
    s->committed = s->head;
    return EMBED_TRUE;
}

// Reads the whole record at off into scratch, and checks it. It gives the payload length. False at a read fault, at no
// magic, at a record past the head or too large for scratch, or at a CRC that does not match.
static embed_bool scan_record_read(const WalStore *s, embed_u64 off, embed_u8 *scratch, embed_word scratch_len,
                                   embed_u32 *plen)
{
    if (!dev_read(&s->dev, s->data_off + off, scratch, WAL_RECORD_HEADER))
    {
        return EMBED_FALSE;
    }
    if ((embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = scratch, .width = MMGR_ENDIAN_32) != WAL_MAGIC)
    {
        return EMBED_FALSE;
    }
    *plen = (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = scratch + 12, .width = MMGR_ENDIAN_32);
    // The length comes from the medium. A sum of 32 bits with it can wrap, and then a damaged record passes the check.
    const embed_u64 total = (embed_u64)WAL_RECORD_HEADER + *plen;
    if (total > s->head - off || total > scratch_len)
    {
        return EMBED_FALSE; // truncated within the log, or a record too large for the caller's scratch
    }
    // Explicit cast narrows a length that is not above the size of the scratch
    if (!dev_read(&s->dev, s->data_off + off, scratch, (embed_word)total))
    {
        return EMBED_FALSE;
    }
    embed_u32 crc = protocore_wal_crc32_update(protocore_wal_crc32_init(), scratch, 16);
    crc = protocore_wal_crc32_update(crc, scratch + WAL_RECORD_HEADER, *plen);
    return protocore_wal_crc32_final(crc) ==
           (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = scratch + 16, .width = MMGR_ENDIAN_32);
}

embed_word protocore_wal_store_scan(const WalStore *s, WalStoreRecordCb cb, void *ctx, embed_u8 *scratch,
                                    embed_word scratch_len)
{
    if (scratch_len < WAL_RECORD_HEADER)
    {
        return 0;
    }
    embed_word count = 0;
    embed_u64 off = 0;
    embed_u32 plen = 0;
    while (off + WAL_RECORD_HEADER <= s->head && scan_record_read(s, off, scratch, scratch_len, &plen))
    {
        if (cb)
        {
            cb(EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = scratch + 4, .width = MMGR_ENDIAN_64), off,
               scratch + WAL_RECORD_HEADER, plen, ctx);
        }
        count++;
        off += (embed_word)WAL_RECORD_HEADER + plen;
    }
    return count;
}

embed_bool protocore_wal_store_pread(const WalStore *s, embed_u64 off, embed_u8 *buf, embed_word len)
{
    if (off > s->data_cap || len > s->data_cap - off) // a sum can wrap
    {
        return EMBED_FALSE;
    }
    return dev_read(&s->dev, s->data_off + off, buf, len);
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WAL
