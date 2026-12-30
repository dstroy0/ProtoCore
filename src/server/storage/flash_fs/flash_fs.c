// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file flash_fs.c
 * @brief A filesystem for NOR flash, as a mount backend. See flash_fs.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FLASH_FS

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "ports/board_profiles/dram2_pools.h" // protocore_dram2_start: the zero of the state
#include "server/storage/flash_fs/flash_fs.h"
#include "shared/octets/octets.h"

EMBED_BEGIN_DECLS

#define FS_SECTOR PROTOCORE_FLASH_FS_SECTOR
#define FS_UNIT 16u     ///< a record starts on a multiple of this, because a flash with encryption programs 16 octets
#define FS_ERASED 0xFFu ///< an octet of an erased sector
#define FS_CHUNK 256u   ///< the octets of one step of a read back, a copy or a record
#define FS_TRIES 4u     ///< the sectors that a write tries before it gives up
#define FS_BANKS 2u     ///< the two copies of the log
#define FS_MAGIC 0x31534650u ///< "PFS1"
#define FS_PATH_MAX 256u     ///< the longest path, with its end

// The owner of a sector: the number of a name, with the state of the sector in the two high bits.
#define FS_NODE 0x3FFFu ///< the bits of the number
#define FS_NEW 0x4000u  ///< the writer put data here, and the log does not have it yet
#define FS_OLD 0x8000u  ///< the log has this sector for the file, and the writer has a newer one
#define FS_FREE 0xFFFFu ///< no file has it
#define FS_ROOT FS_NODE ///< the root directory. It is in no table
#define FS_NONE 0xFFFFu ///< no name, or no sector

EMBED_STATIC_ASSERT(PROTOCORE_FLASH_FS_FILES > 0 && PROTOCORE_FLASH_FS_FILES < FS_ROOT,
                    "PROTOCORE_FLASH_FS_FILES has 14 bits, and one value is the root");
EMBED_STATIC_ASSERT(PROTOCORE_FLASH_FS_SECTORS >= 16u && PROTOCORE_FLASH_FS_SECTORS <= 8000u,
                    "a record of 65535 octets has a run for each of 8000 sectors");
EMBED_STATIC_ASSERT(PROTOCORE_FLASH_FS_NAME_MAX >= 2u && PROTOCORE_FLASH_FS_NAME_MAX <= 200u,
                    "a name goes into one step of a record");

// The octets that the records of one name need in a bank, without its runs. The state takes a half of the first sectors
// of a bank at most. Thus a new bank has room for new records.
#define FS_NAME_COST (FS_UNIT + (8u + PROTOCORE_FLASH_FS_NAME_MAX + FS_UNIT - 1u) / FS_UNIT * FS_UNIT + 2u * FS_UNIT)
EMBED_STATIC_ASSERT(PROTOCORE_FLASH_FS_FILES *FS_NAME_COST <= PROTOCORE_FLASH_FS_LOG_SECTORS * (FS_SECTOR / 2u),
                    "PROTOCORE_FLASH_FS_LOG_SECTORS is too small for PROTOCORE_FLASH_FS_FILES names");

// The type of a record.
EMBED_ENUM_BYTE(FsRecordType,
                FS_REC_BANK = 1, ///< the head of a bank
                FS_REC_NAME,     ///< a new name, or a new place of one
                FS_REC_DATA,     ///< the size and the sectors of a file
                FS_REC_DROP,     ///< a name goes, with its sectors
);

// The head of each record. Its octets go to the flash after those of the rest of the record. Its first field is the
// CRC-32 of all that follows it.
typedef struct
{
    embed_u32 crc;
    embed_u16 bytes;  ///< the length of the record with its head, a multiple of FS_UNIT
    embed_u8 type;    ///< FsRecordType
    embed_u8 is_dir;  ///< FS_REC_NAME: a directory
    embed_u16 node;   ///< the number of the name
    embed_u16 parent; ///< FS_REC_NAME: the number of its directory. FS_REC_DATA: the count of the runs
    embed_u32 size;   ///< FS_REC_DATA: the octets of the file
} FsHead;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(FsHead) == FS_UNIT, "the head is one unit of the flash");

typedef struct
{
    embed_u32 magic;
    embed_u32 sectors;
    embed_u32 generation; ///< the bank with the higher one counts
    embed_u32 version;    ///< the highest version that a file had. The file can be absent now
} FsBank;

typedef struct
{
    embed_u32 mtime;
    embed_u16 name_len;
    embed_u16 replaces; ///< the name that goes, because this one takes its place, or FS_NONE
} FsName;               // the octets of the name follow it

typedef struct
{
    embed_u32 mtime;
    embed_u32 version;
} FsData; // the runs follow it

typedef struct
{
    embed_u16 index;  ///< the first sector of the run, counted in the file
    embed_u16 sector; ///< the same, counted in the flash
    embed_u16 count;
    embed_u16 zero;
} FsRun;

typedef struct
{
    embed_u32 size;
    embed_u32 mtime;
    embed_u32 version; ///< a number that no other content of a file has, or 0 for a new file
    embed_u32 name_at; ///< the place of its FS_REC_NAME in the bank
    embed_u32 next_at; ///< the same in the other bank, while the state goes there
    embed_u16 parent;
    embed_u16 hash; ///< of the name. Thus a search reads few names
    embed_u8 name_len;
    embed_bool used;
    embed_bool is_dir;
} FsNode;

typedef struct
{
    embed_u16 node; ///< FS_FREE, or the number of a name with a state
    embed_u16 index;
} FsOwner;

typedef struct
{
    embed_u32 pos;  ///< the place in the file. For a directory: the next number to look at
    embed_u32 size; ///< the size that the writer sees
    embed_u16 node; ///< the name, or FS_ROOT for a cursor of the root
    embed_bool open;
    embed_bool is_dir;
    embed_bool changed; ///< the log does not have the state of the writer
    embed_bool lost;    ///< the flash did not take an octet of the writer. The file then stays as the log has it
    protocore_mnt_mode mode;
} FsHandle;

// The place where a writer works: one sector of one file. Its octets go to the flash one behind the other, a page at a
// time. The page here has the last ones.
typedef struct
{
    EMBED_ALIGN(8) embed_u8 page[FS_CHUNK];
    embed_u32 index;  ///< the sector of the file
    embed_word at;    ///< the octets that the sector has, the ones in the page included
    embed_word have;  ///< the octets in the page
    embed_word whole; ///< the octets that the file had in this sector before
    embed_u16 from;   ///< the sector with those octets, or FS_NONE
    embed_u16 to;     ///< the sector that takes the new ones. It is the same one where they follow its end
    embed_i8 handle;  ///< the writer, or -1
} FsPen;

// A record on its way to the flash.
typedef struct
{
    EMBED_ALIGN(8) embed_u8 step[FS_CHUNK];
    FsHead head;
    embed_u32 at;    ///< where the next step goes
    embed_u32 start; ///< where the head goes
    embed_u32 crc;
    embed_word have; ///< the octets in the step
    embed_bool good;
} FsWriter;

typedef struct
{
    FsOwner owner[PROTOCORE_FLASH_FS_SECTORS];
    FsNode node[PROTOCORE_FLASH_FS_FILES];
    FsHandle handle[PROTOCORE_MNT_MAX_OPEN];
    FsPen pen;
    FsWriter writer;
    EMBED_ALIGN(8) embed_u8 check[FS_CHUNK]; ///< what a read back or a record gives
    const FlashFsDevice *device;
    embed_u32 (*unix_time)(void);
    embed_u32 sectors;      ///< of the filesystem
    embed_u32 bank_sectors; ///< of one bank
    embed_u32 bank;         ///< 0 or 1
    embed_u32 log_at;       ///< the first free octet of the bank
    embed_u32 generation;
    embed_u32 cursor;  ///< where the search for a free sector starts
    embed_u32 hint;    ///< the last sector that a search found
    embed_u32 version; ///< the highest version that a file had
    embed_bool unread; ///< a read failed since the caller cleared this
} FsCtx;
PROTOCORE_PLACEMENT_LARGE(flash_fs) static FsCtx s_flash_fs;

// ---------------------------------------------------------------------------
// The flash
// ---------------------------------------------------------------------------

// CRC-32 of IEEE 802.3, four bits in each step.
static embed_u32 crc_fold(embed_u32 crc, const embed_u8 *octets, embed_word count)
{
    static const embed_u32 TABLE[16] = {0x00000000u, 0x1DB71064u, 0x3B6E20C8u, 0x26D930ACu, 0x76DC4190u, 0x6B6B51F4u,
                                        0x4DB26158u, 0x5005713Cu, 0xEDB88320u, 0xF00F9344u, 0xD6D6A3E8u, 0xCB61B38Cu,
                                        0x9B64C2B0u, 0x86D3D2D4u, 0xA00AE278u, 0xBDBDF21Cu};
    for (embed_word i = 0u; i < count; i++)
    {
        crc ^= octets[i];
        crc = (crc >> 4u) ^ TABLE[crc & 15u];
        crc = (crc >> 4u) ^ TABLE[crc & 15u];
    }
    return crc;
}

static embed_bool flash_read(embed_u32 at, void *dst, embed_word bytes)
{
    const embed_bool good = s_flash_fs.device->read(s_flash_fs.device->ctx, at, dst, bytes);
    s_flash_fs.unread = (embed_bool)(s_flash_fs.unread || !good);
    return good;
}

// Program, and read back. FALSE: the flash does not have the octets.
static embed_bool flash_program(embed_u32 at, const embed_u8 *src, embed_word bytes)
{
    if (!s_flash_fs.device->program(s_flash_fs.device->ctx, at, src, bytes))
    {
        return EMBED_FALSE;
    }
    for (embed_word done = 0u; done < bytes; done += FS_CHUNK)
    {
        const embed_word left = bytes - done;
        const embed_word part = left < FS_CHUNK ? left : FS_CHUNK;
        if (!flash_read(at + done, s_flash_fs.check, part) || !protocore_octets_eq(s_flash_fs.check, src + done, part))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

static embed_bool flash_erase(embed_u32 sector)
{
    return s_flash_fs.device->erase(s_flash_fs.device->ctx, sector * FS_SECTOR);
}

// If the flash has only erased octets from @p at to @p end.
static embed_bool flash_is_blank(embed_u32 at, embed_u32 end)
{
    while (at < end)
    {
        const embed_u32 left = end - at;
        const embed_word part = left < FS_CHUNK ? left : FS_CHUNK;
        if (!flash_read(at, s_flash_fs.check, part) ||
            EMBED_CALL(memor.run, MemoriaCfg, .src = s_flash_fs.check, .bytes = part, .val = FS_ERASED) != part)
        {
            return EMBED_FALSE;
        }
        at += part;
    }
    return EMBED_TRUE;
}

static embed_u32 bank_place(embed_u32 bank)
{
    return bank * s_flash_fs.bank_sectors * FS_SECTOR;
}

static embed_u32 bank_bytes(void)
{
    return s_flash_fs.bank_sectors * FS_SECTOR;
}

static embed_u32 data_first(void)
{
    return FS_BANKS * s_flash_fs.bank_sectors;
}

// The sectors of a bank for a flash of @p sectors: the names, and a run for each sector.
static embed_u32 bank_sectors_of(embed_u32 sectors)
{
    return PROTOCORE_FLASH_FS_LOG_SECTORS + sectors / 128u;
}

static embed_u32 time_now(void)
{
    return s_flash_fs.unix_time != EMBED_NULL ? s_flash_fs.unix_time() : 0u;
}

// ---------------------------------------------------------------------------
// The sectors of a file
// ---------------------------------------------------------------------------

// The count of the sectors that @p size octets need.
static embed_u32 sectors_of(embed_u32 size)
{
    return size / FS_SECTOR + (size % FS_SECTOR != 0u ? 1u : 0u);
}

// If the sector @p at has the part @p index of the file. A writer sees its new sectors. Each other reader sees the
// sectors that the log has.
static embed_bool sector_is(embed_u32 at, embed_u16 node, embed_u32 index, embed_bool writer)
{
    const FsOwner *const owner = &s_flash_fs.owner[at];
    const embed_u16 hidden = writer ? FS_OLD : FS_NEW;
    return (embed_bool)(owner->index == index && owner->node != FS_FREE && (owner->node & FS_NODE) == node &&
                        (owner->node & hidden) == 0u);
}

// The sector that has the part @p index of a file, or FS_NONE. The parts of a file are often one behind the other.
static embed_u16 sector_find(embed_u16 node, embed_u32 index, embed_bool writer)
{
    const embed_u32 next = s_flash_fs.hint + 1u;
    if (next < s_flash_fs.sectors && sector_is(next, node, index, writer))
    {
        s_flash_fs.hint = next;
        return (embed_u16)next; // explicit cast: the count of the sectors has 16 bits
    }
    for (embed_u32 at = data_first(); at < s_flash_fs.sectors; at++)
    {
        if (sector_is(at, node, index, writer))
        {
            s_flash_fs.hint = at;
            return (embed_u16)at; // explicit cast: the count of the sectors has 16 bits
        }
    }
    return FS_NONE;
}

// A free sector, erased, or FS_NONE. The search starts behind the last one that it gave.
static embed_u16 sector_take(void)
{
    const embed_u32 first = data_first();
    const embed_u32 count = s_flash_fs.sectors - first;
    for (embed_u32 step = 0u; step < count; step++)
    {
        const embed_u32 at = first + (s_flash_fs.cursor + step) % count;
        if (s_flash_fs.owner[at].node == FS_FREE && flash_erase(at))
        {
            s_flash_fs.cursor = (at - first + 1u) % count;
            return (embed_u16)at; // explicit cast: the count of the sectors has 16 bits
        }
    }
    return FS_NONE;
}

// End the state that a writer gave to the sectors of @p node. With @p keep the new ones count, and without it the old
// ones do.
static void sectors_settle(embed_u16 node, embed_bool keep)
{
    const embed_u16 leaves = keep ? FS_OLD : FS_NEW;
    for (embed_u32 at = data_first(); at < s_flash_fs.sectors; at++)
    {
        FsOwner *const owner = &s_flash_fs.owner[at];
        if (owner->node == FS_FREE || (owner->node & FS_NODE) != node)
        {
            continue;
        }
        owner->node = (owner->node & leaves) != 0u ? FS_FREE : node;
    }
}

// Take each sector of @p node from it.
static void sectors_free(embed_u16 node)
{
    for (embed_u32 at = data_first(); at < s_flash_fs.sectors; at++)
    {
        if (s_flash_fs.owner[at].node != FS_FREE && (s_flash_fs.owner[at].node & FS_NODE) == node)
        {
            s_flash_fs.owner[at].node = FS_FREE;
        }
    }
}

// ---------------------------------------------------------------------------
// The log
// ---------------------------------------------------------------------------

static void step_out(void)
{
    FsWriter *const writer = &s_flash_fs.writer;
    writer->good = (embed_bool)(writer->good && flash_program(writer->at, writer->step, writer->have));
    writer->at += writer->have;
    writer->have = 0u;
}

// Begin a record at the octet @p at of the flash. The octets that follow its head have the length @p payload.
static void record_begin(embed_u32 at, FsHead head, embed_word payload)
{
    FsWriter *const writer = &s_flash_fs.writer;
    const embed_word whole = (FS_UNIT + payload + FS_UNIT - 1u) / FS_UNIT * FS_UNIT;
    head.bytes = (embed_u16)whole; // explicit cast: the callers bound a record below 64 KiB
    writer->head = head;
    writer->start = at;
    writer->at = at + FS_UNIT;
    writer->have = 0u;
    writer->good = EMBED_TRUE;
    const embed_word skip = EMBED_SIZEOF(head.crc);
    writer->crc = crc_fold(0xFFFFFFFFu, (const embed_u8 *)&writer->head + skip, FS_UNIT - skip);
}

static void record_put(const void *octets, embed_word count)
{
    FsWriter *const writer = &s_flash_fs.writer;
    const embed_u8 *from = (const embed_u8 *)octets;
    writer->crc = crc_fold(writer->crc, from, count);
    while (count != 0u)
    {
        const embed_word room = FS_CHUNK - writer->have;
        const embed_word part = count < room ? count : room;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = writer->step + writer->have, .src = from, .bytes = part);
        writer->have += part;
        from += part;
        count -= part;
        if (writer->have == FS_CHUNK)
        {
            step_out();
        }
    }
}

// Fill the record to its length with zeros, and then write its head. FALSE: the flash does not have the record.
static embed_bool record_end(void)
{
    static const embed_u8 ZEROS[FS_UNIT] = {0u};
    FsWriter *const writer = &s_flash_fs.writer;
    const embed_word put = (embed_word)(writer->at - writer->start) + writer->have;
    record_put(ZEROS, writer->head.bytes - put);
    if (writer->have != 0u)
    {
        step_out();
    }
    writer->head.crc = ~writer->crc;
    return (embed_bool)(writer->good && flash_program(writer->start, (const embed_u8 *)&writer->head, FS_UNIT));
}

// Give each run of the file to the record, or count them. A run is a row of sectors. They are one behind the other in
// the file, and in the flash also. With @p fresh, these are the new sectors of a writer. Without it, these are the
// sectors that the log has.
static embed_u32 runs_walk(embed_u16 node, embed_u32 size, embed_bool fresh, embed_bool put)
{
    FsRun run = {0};
    embed_u32 runs = 0u;
    const embed_u32 count = sectors_of(size);
    for (embed_u32 index = 0u; index < count; index++)
    {
        const embed_u16 at = sector_find(node, index, fresh);
        if (at == FS_NONE || (fresh && (s_flash_fs.owner[at].node & FS_NEW) == 0u))
        {
            continue;
        }
        if (run.count != 0u && run.index + run.count == index && run.sector + run.count == at)
        {
            run.count++;
            continue;
        }
        if (put && run.count != 0u)
        {
            record_put(&run, EMBED_SIZEOF(run));
        }
        runs++;
        run = (FsRun){.index = (embed_u16)index, .sector = at, .count = 1u}; // explicit cast: a file has fewer sectors
    }
    if (put && run.count != 0u)
    {
        record_put(&run, EMBED_SIZEOF(run));
    }
    return runs;
}

static embed_word data_payload(embed_u32 runs)
{
    // Explicit cast: a flash has 8000 sectors at most, and each run has one or more
    return (embed_word)(EMBED_SIZEOF(FsData) + runs * EMBED_SIZEOF(FsRun));
}

// Write the FS_REC_DATA of a file at @p at.
static embed_bool data_record(embed_u32 at, embed_u16 node, embed_u32 size, const FsData *data, embed_bool fresh)
{
    const embed_u32 runs = runs_walk(node, size, fresh, EMBED_FALSE);
    // Explicit cast: a flash has 8000 sectors at most, and each run has one or more
    const FsHead head = {.type = FS_REC_DATA, .node = node, .parent = (embed_u16)runs, .size = size};
    record_begin(at, head, data_payload(runs));
    record_put(data, EMBED_SIZEOF(*data));
    (void)runs_walk(node, size, fresh, EMBED_TRUE);
    return record_end();
}

// Read the name of @p node into the check buffer. Its FsName comes first.
static const char *name_read(const FsNode *node)
{
    const embed_word bytes = EMBED_SIZEOF(FsName) + node->name_len;
    if (!flash_read(bank_place(s_flash_fs.bank) + node->name_at + FS_UNIT, s_flash_fs.check, bytes))
    {
        return EMBED_NULL;
    }
    return (const char *)s_flash_fs.check + EMBED_SIZEOF(FsName);
}

// Write the head of the bank @p bank with @p generation. The caller erased the bank, and wrote its records.
static embed_bool bank_head(embed_u32 bank, embed_u32 generation)
{
    const FsHead head = {.type = FS_REC_BANK};
    const FsBank body = {
        .magic = FS_MAGIC, .sectors = s_flash_fs.sectors, .generation = generation, .version = s_flash_fs.version};
    record_begin(bank_place(bank), head, EMBED_SIZEOF(body));
    record_put(&body, EMBED_SIZEOF(body));
    return record_end();
}

static embed_bool bank_erase(embed_u32 bank)
{
    embed_bool good = EMBED_TRUE;
    for (embed_u32 at = 0u; good && at < s_flash_fs.bank_sectors; at++)
    {
        good = flash_erase(bank * s_flash_fs.bank_sectors + at);
    }
    return good;
}

#define FS_BANK_HEAD (FS_UNIT + EMBED_SIZEOF(FsBank))

// Copy the FS_REC_NAME of @p number into the bank @p into at @p at. The result is its length, or 0.
static embed_word name_copy(embed_u16 number, embed_u32 into, embed_u32 at)
{
    const FsNode *const node = &s_flash_fs.node[number];
    const char *const name = name_read(node);
    const embed_word payload = EMBED_SIZEOF(FsName) + node->name_len;
    if (name == EMBED_NULL)
    {
        return 0u;
    }
    const FsHead head = {.type = FS_REC_NAME, .is_dir = node->is_dir, .node = number, .parent = node->parent};
    const FsName body = {.mtime = node->mtime, .name_len = node->name_len, .replaces = FS_NONE};
    record_begin(bank_place(into) + at, head, payload);
    record_put(&body, EMBED_SIZEOF(body));
    record_put(name, node->name_len);
    return record_end() ? s_flash_fs.writer.head.bytes : 0u;
}

// Write the state that the log has into the other bank. The head of that bank goes last. Thus the old bank counts until
// the new one is whole. FALSE: the old bank still counts.
//
// The state and one new record always fit. By the assert above, the names take a half of
// PROTOCORE_FLASH_FS_LOG_SECTORS at most. Each run has a sector of its own, and the runs of a new record do too. A run
// takes 8 octets, and bank_sectors_of gives 32 octets for each sector of the flash.
static embed_bool log_turn(void)
{
    const embed_u32 into = s_flash_fs.bank ^ 1u;
    embed_u32 at = FS_BANK_HEAD;
    if (!bank_erase(into))
    {
        return EMBED_FALSE;
    }
    for (embed_u16 number = 0u; number < PROTOCORE_FLASH_FS_FILES; number++)
    {
        FsNode *const node = &s_flash_fs.node[number];
        if (!node->used)
        {
            continue;
        }
        node->next_at = at;
        const embed_word name = name_copy(number, into, at);
        at += name;
        if (name == 0u)
        {
            return EMBED_FALSE;
        }
        if (node->is_dir)
        {
            continue;
        }
        const FsData data = {.mtime = node->mtime, .version = node->version};
        if (!data_record(bank_place(into) + at, number, node->size, &data, EMBED_FALSE))
        {
            return EMBED_FALSE;
        }
        at += s_flash_fs.writer.head.bytes;
    }
    if (!bank_head(into, s_flash_fs.generation + 1u))
    {
        // The flash can have a head that the read back did not show. The old bank takes the next records. Thus that
        // head must not count at the next mount.
        (void)flash_erase(into * s_flash_fs.bank_sectors);
        return EMBED_FALSE;
    }
    s_flash_fs.bank = into;
    s_flash_fs.generation++;
    s_flash_fs.log_at = at;
    for (embed_u32 number = 0u; number < PROTOCORE_FLASH_FS_FILES; number++)
    {
        s_flash_fs.node[number].name_at = s_flash_fs.node[number].next_at;
    }
    return EMBED_TRUE;
}

// Make room in the log for a record of @p payload octets behind its head.
static embed_bool log_room(embed_word payload)
{
    const embed_word whole = (FS_UNIT + payload + FS_UNIT - 1u) / FS_UNIT * FS_UNIT;
    return (embed_bool)(s_flash_fs.log_at + whole <= bank_bytes() || log_turn());
}

static embed_u32 log_place(void)
{
    return bank_place(s_flash_fs.bank) + s_flash_fs.log_at;
}

// Count the record that is in the log now. A record that the flash did not take leaves octets that no record can use.
// The state then goes to the other bank, which starts with an erase.
static embed_bool log_added(embed_bool good)
{
    if (good)
    {
        s_flash_fs.log_at += s_flash_fs.writer.head.bytes;
        return EMBED_TRUE;
    }
    (void)log_turn();
    return EMBED_FALSE;
}

// ---------------------------------------------------------------------------
// The names
// ---------------------------------------------------------------------------

static embed_u16 name_hash(const char *name, embed_word len)
{
    const embed_u32 crc = crc_fold(0xFFFFFFFFu, (const embed_u8 *)name, len);
    return (embed_u16)(crc ^ (crc >> 16u)); // explicit cast keeps 16 bits of the hash
}

// The entry @p name of the directory @p parent, or FS_NONE.
static embed_u16 child_find(embed_u16 parent, const char *name, embed_word len)
{
    const embed_u16 hash = name_hash(name, len);
    for (embed_u16 number = 0u; number < PROTOCORE_FLASH_FS_FILES; number++)
    {
        const FsNode *const node = &s_flash_fs.node[number];
        if (!node->used || node->parent != parent || node->name_len != len || node->hash != hash)
        {
            continue;
        }
        const char *const stored = name_read(node);
        if (stored != EMBED_NULL && protocore_octets_eq(stored, name, len))
        {
            return number;
        }
    }
    return FS_NONE;
}

// What a path names: the entry, its directory, and its own name.
typedef struct
{
    const char *name;
    embed_word len;
    embed_u16 parent;
    embed_u16 node; ///< the entry, FS_ROOT, or FS_NONE where the directory has no such entry
} FsPlace;

// Follow @p path from the root. FALSE: a directory of the path does not exist, a name is too long, or the flash did not
// give a name. In the last case nobody knows if the entry exists, and thus no caller can make it.
static embed_bool path_find(const char *path, FsPlace *place)
{
    *place = (FsPlace){.parent = FS_ROOT, .node = FS_ROOT};
    if (s_flash_fs.device == EMBED_NULL || path == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = FS_PATH_MAX);
    if (len >= FS_PATH_MAX)
    {
        return EMBED_FALSE;
    }
    embed_word at = 0u;
    s_flash_fs.unread = EMBED_FALSE;
    while (at < len)
    {
        if (path[at] == '/')
        {
            at++;
            continue;
        }
        const char *const slash =
            EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = path + at, .cap = len - at, .byte = (embed_u8)'/');
        const embed_word part = slash != EMBED_NULL ? (embed_word)(slash - (path + at)) : len - at;
        const embed_bool below =
            (embed_bool)(place->node == FS_ROOT || (place->node != FS_NONE && s_flash_fs.node[place->node].is_dir));
        if (!below || part > PROTOCORE_FLASH_FS_NAME_MAX)
        {
            return EMBED_FALSE;
        }
        place->parent = place->node;
        place->name = path + at;
        place->len = part;
        place->node = child_find(place->parent, place->name, part);
        at += part;
    }
    return (embed_bool)!s_flash_fs.unread;
}

// The number of the file or the directory at @p path, or FS_NONE. The root has no number here.
static embed_u16 path_node(const char *path)
{
    FsPlace place;
    return path_find(path, &place) && place.node != FS_ROOT ? place.node : FS_NONE;
}

// Put the name of @p place into the log, as the number @p number. The time @p mtime goes with it. An entry that has the
// name already goes with the same record.
static embed_bool name_put(embed_u16 number, const FsPlace *place, embed_bool is_dir, embed_u32 mtime)
{
    const embed_word payload = EMBED_SIZEOF(FsName) + place->len;
    if (!log_room(payload))
    {
        return EMBED_FALSE;
    }
    const FsHead head = {.type = FS_REC_NAME, .is_dir = is_dir, .node = number, .parent = place->parent};
    // Explicit cast: path_find bounds the length of a name
    const FsName body = {.mtime = mtime, .name_len = (embed_u16)place->len, .replaces = place->node};
    const embed_u32 at = s_flash_fs.log_at;
    record_begin(log_place(), head, payload);
    record_put(&body, EMBED_SIZEOF(body));
    record_put(place->name, place->len);
    if (!log_added(record_end()))
    {
        return EMBED_FALSE;
    }
    FsNode *const node = &s_flash_fs.node[number];
    node->name_at = at;
    node->name_len = (embed_u8)place->len; // explicit cast: path_find bounds the length of a name
    node->hash = name_hash(place->name, place->len);
    node->parent = place->parent;
    node->is_dir = is_dir;
    node->mtime = mtime;
    node->used = EMBED_TRUE;
    if (place->node != FS_NONE)
    {
        sectors_free(place->node);
        s_flash_fs.node[place->node].used = EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// A new entry at @p place. The result is its number, or FS_NONE.
static embed_u16 name_new(const FsPlace *place, embed_bool is_dir)
{
    for (embed_u16 number = 0u; number < PROTOCORE_FLASH_FS_FILES; number++)
    {
        if (!s_flash_fs.node[number].used)
        {
            s_flash_fs.node[number].size = 0u;
            s_flash_fs.node[number].version = 0u;
            return name_put(number, place, is_dir, time_now()) ? number : FS_NONE;
        }
    }
    return FS_NONE;
}

static embed_bool name_drop(embed_u16 number)
{
    if (!log_room(0u))
    {
        return EMBED_FALSE;
    }
    const FsHead head = {.type = FS_REC_DROP, .node = number};
    record_begin(log_place(), head, 0u);
    if (!log_added(record_end()))
    {
        return EMBED_FALSE;
    }
    sectors_free(number);
    s_flash_fs.node[number].used = EMBED_FALSE;
    return EMBED_TRUE;
}

static embed_bool dir_is_empty(embed_u16 number)
{
    for (embed_u16 at = 0u; at < PROTOCORE_FLASH_FS_FILES; at++)
    {
        if (s_flash_fs.node[at].used && s_flash_fs.node[at].parent == number)
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// The handles
// ---------------------------------------------------------------------------

static FsHandle *handle_of(int number)
{
    const embed_bool good = (embed_bool)(s_flash_fs.device != EMBED_NULL && number >= 0 &&
                                         number < PROTOCORE_MNT_MAX_OPEN && s_flash_fs.handle[number].open);
    return good ? &s_flash_fs.handle[number] : EMBED_NULL;
}

// If a handle is open on @p node. @p writers looks at the handles that write alone.
static embed_bool node_is_open(embed_u16 node, embed_bool writers)
{
    for (int number = 0; number < PROTOCORE_MNT_MAX_OPEN; number++)
    {
        const FsHandle *const handle = &s_flash_fs.handle[number];
        if (handle->open && handle->node == node && (!writers || handle->mode != PROTOCORE_MNT_READ))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The first handle that is not open, or -1.
static int handle_free(void)
{
    for (int number = 0; number < PROTOCORE_MNT_MAX_OPEN; number++)
    {
        if (!s_flash_fs.handle[number].open)
        {
            return number;
        }
    }
    return -1;
}

// Take a free sector for the pen, and copy the first @p count octets of the sector that it has now. FALSE: no sector
// keeps them.
static embed_bool pen_move(embed_word count)
{
    FsPen *const pen = &s_flash_fs.pen;
    embed_u8 *const step = s_flash_fs.writer.step; // no record is on its way while a pen works
    for (embed_u32 attempt = 0u; attempt < FS_TRIES; attempt++)
    {
        const embed_u16 next = sector_take();
        if (next == FS_NONE)
        {
            return EMBED_FALSE;
        }
        embed_bool good = EMBED_TRUE;
        for (embed_word done = 0u; good && done < count; done += FS_CHUNK)
        {
            const embed_word left = count - done;
            const embed_word part = left < FS_CHUNK ? left : FS_CHUNK;
            good = (embed_bool)(flash_read(((embed_u32)pen->to * FS_SECTOR) + done, step, part) &&
                                flash_program(((embed_u32)next * FS_SECTOR) + done, step, part));
        }
        if (good)
        {
            // The number of a name and the index of a sector have 16 bits. Thus the casts keep each bit.
            FsOwner *const before = &s_flash_fs.owner[pen->to];
            const FsOwner owner = {.node = (embed_u16)((before->node & FS_NODE) | FS_NEW), .index = before->index};
            before->node = pen->to == pen->from ? (embed_u16)(before->node | FS_OLD) : FS_FREE;
            s_flash_fs.owner[next] = owner;
            pen->to = next;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Program the octets of the page. A program has whole units of the device, and the octets behind the data have the
// value of an erase. A sector that does not keep them gives its place to another one.
static embed_bool pen_page_out(void)
{
    FsPen *const pen = &s_flash_fs.pen;
    const embed_word unit = s_flash_fs.device->unit;
    const embed_word end = (pen->have + unit - 1u) / unit * unit;
    const embed_word start = pen->at - pen->have;
    if (pen->have == 0u)
    {
        return EMBED_TRUE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = pen->page + pen->have, .val = FS_ERASED, .bytes = end - pen->have);
    for (embed_u32 attempt = 0u; attempt < FS_TRIES; attempt++)
    {
        if (flash_program(((embed_u32)pen->to * FS_SECTOR) + start, pen->page, end))
        {
            pen->have = 0u;
            return EMBED_TRUE;
        }
        if (!pen_move(start))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_FALSE;
}

// Count @p part octets that are in the page now. A page of the flash that is full goes out.
static embed_bool pen_count(embed_word part)
{
    FsPen *const pen = &s_flash_fs.pen;
    pen->have += part;
    pen->at += part;
    return (embed_bool)(pen->at % FS_CHUNK != 0u || pen_page_out());
}

// Write @p count octets at the place of the pen.
static embed_bool pen_put(const embed_u8 *from, embed_word count)
{
    FsPen *const pen = &s_flash_fs.pen;
    embed_bool good = EMBED_TRUE;
    for (embed_word done = 0u; good && done < count;)
    {
        const embed_word room = FS_CHUNK - (pen->at % FS_CHUNK);
        const embed_word left = count - done;
        const embed_word part = left < room ? left : room;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pen->page + pen->have, .src = from + done, .bytes = part);
        done += part;
        good = pen_count(part);
    }
    return good;
}

// Copy the octets of the sector before, from the place of the pen up to @p until.
static embed_bool pen_copy(embed_word until)
{
    FsPen *const pen = &s_flash_fs.pen;
    embed_bool good = (embed_bool)(pen->at >= until || pen->from != FS_NONE);
    while (good && pen->at < until)
    {
        const embed_word room = FS_CHUNK - (pen->at % FS_CHUNK);
        const embed_word left = until - pen->at;
        const embed_word part = left < room ? left : room;
        good = (embed_bool)(flash_read(((embed_u32)pen->from * FS_SECTOR) + pen->at, pen->page + pen->have, part) &&
                            pen_count(part));
    }
    return good;
}

// End the work of the pen: the rest of the sector before, and the last page. Where the flash does not take them, the
// writer lost an octet.
static void pen_close(void)
{
    FsPen *const pen = &s_flash_fs.pen;
    if (pen->handle < 0)
    {
        return;
    }
    FsHandle *const handle = &s_flash_fs.handle[pen->handle];
    if (!handle->lost)
    {
        handle->lost = (embed_bool)(!pen_copy(pen->whole) || !pen_page_out());
    }
    if (pen->to != pen->from && pen->from != FS_NONE && (s_flash_fs.owner[pen->from].node & FS_NEW) != 0u)
    {
        s_flash_fs.owner[pen->from].node = FS_FREE; // the log never had that sector
    }
    pen->handle = -1;
}

// Bring the pen to the octet @p off of the sector @p index, for the writer @p number.
static embed_bool pen_open(int number, embed_u32 index, embed_word off)
{
    FsPen *const pen = &s_flash_fs.pen;
    if (pen->handle == number && pen->index == index && off >= pen->at)
    {
        return pen_copy(off);
    }
    pen_close();
    const FsHandle *const handle = &s_flash_fs.handle[number];
    if (handle->lost)
    {
        return EMBED_FALSE;
    }
    const embed_u32 start = index * FS_SECTOR;
    const embed_u32 behind = handle->size > start ? handle->size - start : 0u;
    pen->index = index;
    pen->at = 0u;
    pen->have = 0u;
    pen->whole = behind < FS_SECTOR ? behind : FS_SECTOR;
    pen->from = sector_find(handle->node, index, EMBED_TRUE);
    pen->handle = (embed_i8)number; // explicit cast: a handle is below PROTOCORE_MNT_MAX_OPEN

    // Octets that follow the end of the data go into the same sector, where the rest of it has the value of an erase.
    const embed_u32 here = (embed_u32)pen->from * FS_SECTOR;
    if (pen->from != FS_NONE && off == pen->whole && off % s_flash_fs.device->unit == 0u &&
        flash_is_blank(here + off, here + FS_SECTOR))
    {
        pen->to = pen->from;
        pen->at = off;
        return EMBED_TRUE;
    }
    pen->to = sector_take();
    if (pen->to == FS_NONE)
    {
        pen->handle = -1;
        return EMBED_FALSE;
    }
    if (pen->from != FS_NONE)
    {
        s_flash_fs.owner[pen->from].node |= FS_OLD;
    }
    // Explicit casts: a number of a name has 14 bits, and a file has fewer than 65536 sectors
    s_flash_fs.owner[pen->to] = (FsOwner){.node = (embed_u16)(handle->node | FS_NEW), .index = (embed_u16)index};
    return pen_copy(off);
}

// Give the state of a writer to the log. FALSE: the log has the state before it.
static embed_bool handle_commit(int number)
{
    FsHandle *const handle = &s_flash_fs.handle[number];
    if (s_flash_fs.pen.handle == number)
    {
        pen_close();
    }
    if (handle->lost)
    {
        return EMBED_FALSE;
    }
    if (!handle->changed)
    {
        return EMBED_TRUE;
    }
    const FsData data = {.mtime = time_now(), .version = s_flash_fs.version + 1u};
    const embed_u32 runs = runs_walk(handle->node, handle->size, EMBED_TRUE, EMBED_FALSE);
    if (!log_room(data_payload(runs)) ||
        !log_added(data_record(log_place(), handle->node, handle->size, &data, EMBED_TRUE)))
    {
        return EMBED_FALSE;
    }
    sectors_settle(handle->node, EMBED_TRUE);
    s_flash_fs.node[handle->node].size = handle->size;
    s_flash_fs.node[handle->node].mtime = data.mtime;
    s_flash_fs.node[handle->node].version = data.version;
    s_flash_fs.version = data.version;
    handle->changed = EMBED_FALSE;
    return EMBED_TRUE;
}

// Write @p count octets at the place of the handle. The result is the count that went in.
static embed_word handle_write(int number, const embed_u8 *from, embed_word count)
{
    FsHandle *const handle = &s_flash_fs.handle[number];
    embed_word done = 0u;
    while (done < count && !handle->lost)
    {
        const embed_word off = handle->pos % FS_SECTOR;
        const embed_word room = FS_SECTOR - off;
        const embed_word left = count - done;
        const embed_word part = left < room ? left : room;
        if (!pen_open(number, handle->pos / FS_SECTOR, off) || !pen_put(from + done, part))
        {
            handle->lost = EMBED_TRUE;
            break;
        }
        handle->changed = EMBED_TRUE;
        handle->pos += part;
        handle->size = handle->pos > handle->size ? handle->pos : handle->size;
        done += part;
    }
    return done;
}

// ---------------------------------------------------------------------------
// The calls of the mount
// ---------------------------------------------------------------------------

static int fs_open(const char *path, int mode)
{
    const protocore_mnt_mode wanted = (protocore_mnt_mode)mode; // the backend has the mode as an int
    const embed_bool makes = (embed_bool)(wanted == PROTOCORE_MNT_WRITE || wanted == PROTOCORE_MNT_APPEND);
    const int number = handle_free();
    FsPlace place;
    if (number < 0 || !path_find(path, &place) || place.node == FS_ROOT)
    {
        return -1;
    }
    embed_u16 node = place.node;
    if (node == FS_NONE && makes)
    {
        node = name_new(&place, EMBED_FALSE);
    }
    // One writer has a file at a time, because the filesystem keeps one state of a writer for each file.
    if (node == FS_NONE || s_flash_fs.node[node].is_dir ||
        (wanted != PROTOCORE_MNT_READ && node_is_open(node, EMBED_TRUE)))
    {
        return -1;
    }
    FsHandle *const handle = &s_flash_fs.handle[number];
    *handle = (FsHandle){.node = node, .open = EMBED_TRUE, .mode = wanted, .size = s_flash_fs.node[node].size};
    if (wanted == PROTOCORE_MNT_WRITE)
    {
        handle->changed = (embed_bool)(handle->size != 0u);
        handle->size = 0u;
        for (embed_u32 at = data_first(); at < s_flash_fs.sectors; at++)
        {
            if (s_flash_fs.owner[at].node == node)
            {
                s_flash_fs.owner[at].node = (embed_u16)(node | FS_OLD); // explicit cast: a number has 14 bits
            }
        }
    }
    return number;
}

static int fs_read(int number, void *buf, embed_word n)
{
    FsHandle *const handle = handle_of(number);
    if (handle == EMBED_NULL || handle->is_dir || buf == EMBED_NULL)
    {
        return -1;
    }
    const embed_bool writer = (embed_bool)(handle->mode != PROTOCORE_MNT_READ);
    if (s_flash_fs.pen.handle == number)
    {
        pen_close(); // a sector that a pen has is not whole
    }
    if (handle->lost)
    {
        return -1;
    }
    const embed_u32 size = writer ? handle->size : s_flash_fs.node[handle->node].size;
    embed_word done = 0u;
    while (done < n && handle->pos < size)
    {
        const embed_u32 index = handle->pos / FS_SECTOR;
        const embed_word off = handle->pos % FS_SECTOR;
        const embed_word room = FS_SECTOR - off;
        const embed_u32 behind = size - handle->pos;
        embed_word part = n - done < room ? n - done : room;
        part = part < behind ? part : behind;
        embed_u8 *const to = (embed_u8 *)buf + done;
        const embed_u16 at = sector_find(handle->node, index, writer);
        if (at == FS_NONE || !flash_read((embed_u32)at * FS_SECTOR + off, to, part))
        {
            return done != 0u ? (int)done : -1; // explicit cast: the count is below n
        }
        handle->pos += part;
        done += part;
    }
    return (int)done; // explicit cast: a caller asks for less than 2 GiB
}

static int fs_write(int number, const void *buf, embed_word n)
{
    static const embed_u8 ZEROS[64] = {0u};
    FsHandle *const handle = handle_of(number);
    if (handle == EMBED_NULL || handle->is_dir || handle->mode == PROTOCORE_MNT_READ || buf == EMBED_NULL)
    {
        return -1;
    }
    if (handle->mode == PROTOCORE_MNT_APPEND)
    {
        handle->pos = handle->size; // each write of this mode goes to the end
    }
    // The size of a file has 32 bits, and its sectors are those of the flash.
    const embed_u32 most = (s_flash_fs.sectors - data_first()) * FS_SECTOR;
    if (handle->pos > most || n > most - handle->pos)
    {
        return -1;
    }
    const embed_u32 wanted = handle->pos;
    if (n != 0u && wanted > handle->size)
    {
        // A write behind the end leaves a gap, which reads as zero.
        handle->pos = handle->size;
        while (handle->pos < wanted)
        {
            const embed_u32 gap = wanted - handle->pos;
            const embed_word part = gap < EMBED_SIZEOF(ZEROS) ? gap : EMBED_SIZEOF(ZEROS);
            if (handle_write(number, ZEROS, part) != part)
            {
                return -1;
            }
        }
    }
    const embed_word done = handle_write(number, (const embed_u8 *)buf, n);
    return done == 0u && n != 0u ? -1 : (int)done; // explicit cast: the flash has less than 2 GiB
}

static embed_bool fs_sync(int number)
{
    const FsHandle *const handle = handle_of(number);
    if (handle == EMBED_NULL || handle->is_dir)
    {
        return EMBED_FALSE;
    }
    return handle->mode == PROTOCORE_MNT_READ ? EMBED_TRUE : handle_commit(number);
}

static embed_bool fs_close(int number)
{
    FsHandle *const handle = handle_of(number);
    embed_bool good = EMBED_TRUE;
    if (handle == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    if (!handle->is_dir && handle->mode != PROTOCORE_MNT_READ)
    {
        good = handle_commit(number);
        if (!good)
        {
            sectors_settle(handle->node, EMBED_FALSE); // the file stays as the log has it
        }
    }
    handle->open = EMBED_FALSE;
    return good;
}

static embed_bool fs_seek(int number, embed_u64 off)
{
    FsHandle *const handle = handle_of(number);
    if (handle == EMBED_NULL || handle->is_dir || off > (embed_u64)s_flash_fs.sectors * FS_SECTOR)
    {
        return EMBED_FALSE;
    }
    handle->pos = (embed_u32)off; // explicit cast: the size of the flash bounds it
    return EMBED_TRUE;
}

static embed_bool fs_stat(const char *path, protocore_mnt_stat *out)
{
    FsPlace place;
    if (out == EMBED_NULL || !path_find(path, &place) || place.node == FS_NONE)
    {
        return EMBED_FALSE;
    }
    *out = (protocore_mnt_stat){.is_dir = EMBED_TRUE};
    if (place.node != FS_ROOT)
    {
        const FsNode *const node = &s_flash_fs.node[place.node];
        *out = (protocore_mnt_stat){
            .is_dir = node->is_dir, .size = node->size, .mtime = node->mtime, .version = node->version};
    }
    return EMBED_TRUE;
}

static long fs_size(const char *path)
{
    protocore_mnt_stat stat;
    return fs_stat(path, &stat) && !stat.is_dir ? (long)stat.size : -1; // explicit cast: the flash has less than 2 GiB
}

static embed_bool fs_exists(const char *path)
{
    protocore_mnt_stat stat;
    return fs_stat(path, &stat);
}

static embed_bool fs_remove(const char *path)
{
    const embed_u16 node = path_node(path);
    if (node == FS_NONE || s_flash_fs.node[node].is_dir || node_is_open(node, EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    return name_drop(node);
}

static embed_bool fs_rmdir(const char *path)
{
    const embed_u16 node = path_node(path);
    if (node == FS_NONE || !s_flash_fs.node[node].is_dir || node_is_open(node, EMBED_FALSE) || !dir_is_empty(node))
    {
        return EMBED_FALSE;
    }
    return name_drop(node);
}

static embed_bool fs_mkdir(const char *path)
{
    FsPlace place;
    if (!path_find(path, &place) || place.node != FS_NONE)
    {
        return EMBED_FALSE;
    }
    return (embed_bool)(name_new(&place, EMBED_TRUE) != FS_NONE);
}

static embed_bool fs_rename(const char *from, const char *to)
{
    const embed_u16 node = path_node(from);
    FsPlace place;
    if (node == FS_NONE || !path_find(to, &place) || place.node == FS_ROOT)
    {
        return EMBED_FALSE;
    }
    if (place.node == node)
    {
        return EMBED_TRUE; // the same entry, and nothing moves
    }
    const FsNode *const moved = &s_flash_fs.node[node];
    // A directory cannot move into itself.
    embed_u16 above = place.parent;
    while (above != FS_ROOT)
    {
        if (above == node)
        {
            return EMBED_FALSE;
        }
        above = s_flash_fs.node[above].parent;
    }
    // Only an entry of the same kind takes the place of another one, and a directory only while the other one is empty.
    if (place.node != FS_NONE &&
        (s_flash_fs.node[place.node].is_dir != moved->is_dir || node_is_open(place.node, EMBED_FALSE) ||
         (moved->is_dir && !dir_is_empty(place.node))))
    {
        return EMBED_FALSE;
    }
    return name_put(node, &place, moved->is_dir, moved->mtime);
}

static int fs_opendir(const char *path)
{
    const int number = handle_free();
    FsPlace place;
    if (number < 0 || !path_find(path, &place) || place.node == FS_NONE ||
        (place.node != FS_ROOT && !s_flash_fs.node[place.node].is_dir))
    {
        return -1;
    }
    s_flash_fs.handle[number] =
        (FsHandle){.node = place.node, .open = EMBED_TRUE, .is_dir = EMBED_TRUE, .mode = PROTOCORE_MNT_READ};
    return number;
}

static embed_bool fs_readdir(int number, protocore_mnt_stat *out, char *name, embed_word name_cap)
{
    FsHandle *const handle = handle_of(number);
    if (handle == EMBED_NULL || !handle->is_dir || out == EMBED_NULL || name == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    while (handle->pos < PROTOCORE_FLASH_FS_FILES)
    {
        const FsNode *const node = &s_flash_fs.node[handle->pos];
        handle->pos++;
        if (!node->used || node->parent != handle->node)
        {
            continue;
        }
        const char *const stored = name_read(node);
        if (stored == EMBED_NULL || node->name_len >= name_cap)
        {
            return EMBED_FALSE; // the buffer of the caller cannot hold the name
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = name, .src = stored, .bytes = node->name_len);
        name[node->name_len] = '\0';
        *out = (protocore_mnt_stat){
            .is_dir = node->is_dir, .size = node->size, .mtime = node->mtime, .version = node->version};
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

static const protocore_mnt_backend s_flash_backend = {
    .open = fs_open,
    .read = fs_read,
    .write = fs_write,
    .close = fs_close,
    .seek = fs_seek,
    .size = fs_size,
    .exists = fs_exists,
    .remove = fs_remove,
    .rename = fs_rename,
    .mkdir = fs_mkdir,
    .rmdir = fs_rmdir,
    .stat = fs_stat,
    .opendir = fs_opendir,
    .readdir = fs_readdir,
    .sync = fs_sync,
};

// ---------------------------------------------------------------------------
// The mount
// ---------------------------------------------------------------------------

// Forget each file, and take the device of the operands. FALSE: it is too small, or a call of it is absent.
static embed_bool state_begin(void)
{
    const FlashFsDevice *const device = FlashFsV.args.device;
    protocore_dram2_start(); // the zero of the state, on a die that has it there
    s_flash_fs.device = EMBED_NULL;
    FlashFsV.backend = EMBED_NULL;
    FlashFsV.blank = EMBED_FALSE;
    FlashFsV.ok = EMBED_FALSE;
    if (device == EMBED_NULL || device->read == EMBED_NULL || device->program == EMBED_NULL ||
        device->erase == EMBED_NULL || device->unit == 0u || FS_UNIT % device->unit != 0u)
    {
        return EMBED_FALSE;
    }
    const embed_u32 sectors =
        device->sectors < PROTOCORE_FLASH_FS_SECTORS ? device->sectors : PROTOCORE_FLASH_FS_SECTORS;
    if (sectors < FS_BANKS * bank_sectors_of(sectors) + FS_TRIES)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_flash_fs.owner, .val = 0xFFu, .bytes = EMBED_SIZEOF(s_flash_fs.owner));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_flash_fs.node, .val = 0u, .bytes = EMBED_SIZEOF(s_flash_fs.node));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_flash_fs.handle, .val = 0u, .bytes = EMBED_SIZEOF(s_flash_fs.handle));
    s_flash_fs.pen.handle = -1;
    s_flash_fs.hint = 0u;
    s_flash_fs.version = 0u;
    s_flash_fs.device = device;
    s_flash_fs.unix_time = FlashFsV.args.unix_time;
    s_flash_fs.sectors = sectors;
    s_flash_fs.bank_sectors = bank_sectors_of(s_flash_fs.sectors);
    return EMBED_TRUE;
}

// Read the record at @p at of the bank, whose whole length has @p room octets, and check its CRC. The head goes to
// @p head. FALSE: no whole record is there.
static embed_bool record_check(embed_u32 place, embed_u32 room, FsHead *head)
{
    if (room < FS_UNIT || !flash_read(place, head, FS_UNIT) || head->bytes < FS_UNIT || head->bytes % FS_UNIT != 0u ||
        head->bytes > room)
    {
        return EMBED_FALSE;
    }
    const embed_word skip = EMBED_SIZEOF(head->crc);
    embed_u32 crc = crc_fold(0xFFFFFFFFu, (const embed_u8 *)head + skip, FS_UNIT - skip);
    for (embed_word at = FS_UNIT; at < head->bytes; at += FS_CHUNK)
    {
        const embed_word left = head->bytes - at;
        const embed_word part = left < FS_CHUNK ? left : FS_CHUNK;
        if (!flash_read(place + at, s_flash_fs.check, part))
        {
            return EMBED_FALSE;
        }
        crc = crc_fold(crc, s_flash_fs.check, part);
    }
    return (embed_bool)(head->crc == ~crc);
}

// The head of the bank @p bank of a filesystem with @p sectors sectors. FALSE: no such bank is there.
static embed_bool bank_read(embed_u32 bank, FsBank *body)
{
    FsHead head;
    const embed_u32 place = bank_place(bank);
    return (embed_bool)(record_check(place, FS_BANK_HEAD, &head) && head.type == FS_REC_BANK &&
                        head.bytes == FS_BANK_HEAD && flash_read(place + FS_UNIT, body, EMBED_SIZEOF(*body)) &&
                        body->magic == FS_MAGIC && body->sectors == s_flash_fs.sectors);
}

// Take one name of the log. The body of the record is in the check buffer.
static embed_bool replay_name(const FsHead *head, embed_u32 at)
{
    FsName body;
    const embed_word most = EMBED_SIZEOF(body) + PROTOCORE_FLASH_FS_NAME_MAX;
    const embed_word have = head->bytes - FS_UNIT;
    if (!flash_read(bank_place(s_flash_fs.bank) + at + FS_UNIT, s_flash_fs.check, have < most ? have : most))
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &body, .src = s_flash_fs.check, .bytes = EMBED_SIZEOF(body));
    const embed_bool parent_good = (embed_bool)(head->parent == FS_ROOT || head->parent < PROTOCORE_FLASH_FS_FILES);
    if (!parent_good || body.name_len > PROTOCORE_FLASH_FS_NAME_MAX || body.name_len + EMBED_SIZEOF(body) > have)
    {
        return EMBED_FALSE;
    }
    if (body.replaces < PROTOCORE_FLASH_FS_FILES)
    {
        sectors_free(body.replaces);
        s_flash_fs.node[body.replaces].used = EMBED_FALSE;
    }
    FsNode *const node = &s_flash_fs.node[head->node];
    node->size = node->used ? node->size : 0u;
    node->version = node->used ? node->version : 0u;
    node->used = EMBED_TRUE;
    node->is_dir = head->is_dir;
    node->parent = head->parent;
    node->mtime = body.mtime;
    node->name_at = at;
    node->name_len = (embed_u8)body.name_len; // explicit cast: the test above bounds it
    node->hash = name_hash((const char *)s_flash_fs.check + EMBED_SIZEOF(body), body.name_len);
    return EMBED_TRUE;
}

// Take the size and the new sectors of a file.
static embed_bool replay_data(const FsHead *head, embed_u32 at)
{
    FsData body;
    const embed_u32 place = bank_place(s_flash_fs.bank) + at + FS_UNIT;
    if (!s_flash_fs.node[head->node].used || !flash_read(place, &body, EMBED_SIZEOF(body)) ||
        FS_UNIT + data_payload(head->parent) > head->bytes)
    {
        return EMBED_FALSE;
    }
    for (embed_u32 number = 0u; number < head->parent; number++)
    {
        FsRun run;
        if (!flash_read(place + data_payload(number), &run, EMBED_SIZEOF(run)) || run.sector < data_first() ||
            (embed_u32)run.sector + run.count > s_flash_fs.sectors)
        {
            return EMBED_FALSE;
        }
        for (embed_u32 sector = data_first(); sector < s_flash_fs.sectors; sector++)
        {
            FsOwner *const owner = &s_flash_fs.owner[sector];
            if (owner->node == head->node && owner->index >= run.index && owner->index - run.index < run.count)
            {
                owner->node = FS_FREE; // the run takes its place in the file
            }
        }
        for (embed_u32 step = 0u; step < run.count; step++)
        {
            // Explicit cast: the sum is the number of a sector of the file, which has 16 bits
            s_flash_fs.owner[run.sector + step] = (FsOwner){.node = head->node, .index = (embed_u16)(run.index + step)};
        }
    }
    const embed_u32 count = sectors_of(head->size);
    for (embed_u32 sector = data_first(); sector < s_flash_fs.sectors; sector++)
    {
        if (s_flash_fs.owner[sector].node == head->node && s_flash_fs.owner[sector].index >= count)
        {
            s_flash_fs.owner[sector].node = FS_FREE; // the file is shorter now
        }
    }
    s_flash_fs.node[head->node].size = head->size;
    s_flash_fs.node[head->node].mtime = body.mtime;
    s_flash_fs.node[head->node].version = body.version;
    s_flash_fs.version = body.version > s_flash_fs.version ? body.version : s_flash_fs.version;
    return EMBED_TRUE;
}

static embed_bool replay_one(const FsHead *head, embed_u32 at)
{
    if (head->node >= PROTOCORE_FLASH_FS_FILES)
    {
        return EMBED_FALSE; // the build that wrote the log has more names than this one
    }
    switch (head->type)
    {
    case FS_REC_NAME:
        return replay_name(head, at);
    case FS_REC_DATA:
        return replay_data(head, at);
    case FS_REC_DROP:
        sectors_free(head->node);
        s_flash_fs.node[head->node].used = EMBED_FALSE;
        return EMBED_TRUE;
    default:
        return EMBED_FALSE;
    }
}

// Read each record of the bank in its order. A record that the loss of power cut ends the log. The octets behind the
// end must have the value of an erase. If not, the state goes to the other bank.
//
// A read that fails is no such end. It can come before good records, and then the state in the other bank has none of
// them. Thus the mount stops there.
static embed_bool log_replay(void)
{
    const embed_u32 place = bank_place(s_flash_fs.bank);
    embed_u32 at = FS_BANK_HEAD;
    FsHead head;
    while (record_check(place + at, bank_bytes() - at, &head))
    {
        if (!replay_one(&head, at))
        {
            return EMBED_FALSE;
        }
        at += head.bytes;
    }
    s_flash_fs.log_at = at;
    const embed_bool blank = flash_is_blank(place + at, place + bank_bytes());
    return (embed_bool)(!s_flash_fs.unread && (blank || log_turn()));
}

// The filesystem is ready. The search for a free sector starts at a place that each mount changes.
static void state_ready(void)
{
    const embed_u32 count = s_flash_fs.sectors - data_first();
    s_flash_fs.cursor = (s_flash_fs.generation * 61u + s_flash_fs.log_at / FS_UNIT) % count;
    FlashFsV.backend = &s_flash_backend;
    FlashFsV.ok = EMBED_TRUE;
}

void protocore_flash_fs_mount(const embed_u8 *work)
{
    (void)work;
    FsBank low = {0};
    FsBank high = {0};
    if (!state_begin())
    {
        return;
    }
    s_flash_fs.unread = EMBED_FALSE;
    const embed_bool first = bank_read(0u, &low);
    const embed_bool second = bank_read(1u, &high);
    // Where one head does not come from the flash, the other bank can be the older one.
    if (s_flash_fs.unread || (!first && !second))
    {
        FlashFsV.blank = flash_is_blank(0u, FS_BANKS * bank_bytes());
        s_flash_fs.device = EMBED_NULL;
        return;
    }
    // Explicit cast: the difference of two generations has a sign. Thus a wrap is safe.
    const embed_bool newer = (embed_bool)((embed_i32)(high.generation - low.generation) > 0);
    s_flash_fs.bank = second && (!first || newer) ? 1u : 0u;
    s_flash_fs.generation = s_flash_fs.bank != 0u ? high.generation : low.generation;
    s_flash_fs.version = s_flash_fs.bank != 0u ? high.version : low.version;
    if (!log_replay())
    {
        s_flash_fs.device = EMBED_NULL;
        return;
    }
    state_ready();
}

void protocore_flash_fs_format(const embed_u8 *work)
{
    (void)work;
    if (!state_begin())
    {
        return;
    }
    s_flash_fs.bank = 0u;
    s_flash_fs.generation = 1u;
    s_flash_fs.log_at = FS_BANK_HEAD;
    if (!bank_erase(1u) || !bank_erase(0u) || !bank_head(0u, 1u))
    {
        s_flash_fs.device = EMBED_NULL;
        return;
    }
    state_ready();
}

void protocore_flash_fs_unmount(const embed_u8 *work)
{
    (void)work;
    FlashFsV.ok = EMBED_TRUE;
    for (int number = 0; number < PROTOCORE_MNT_MAX_OPEN; number++)
    {
        const embed_bool good = (embed_bool)(handle_of(number) == EMBED_NULL || fs_close(number));
        FlashFsV.ok = (embed_bool)(FlashFsV.ok && good);
    }
    s_flash_fs.device = EMBED_NULL;
    FlashFsV.backend = EMBED_NULL;
}

void protocore_flash_fs_usage(const embed_u8 *work)
{
    (void)work;
    protocore_dram2_start(); // a caller can ask before the first mount
    FlashFsV.usage = (FlashFsUsage){0};
    FlashFsV.ok = (embed_bool)(s_flash_fs.device != EMBED_NULL);
    if (!FlashFsV.ok)
    {
        return;
    }
    FlashFsV.usage.sectors = s_flash_fs.sectors - data_first();
    FlashFsV.usage.commits = s_flash_fs.generation;
    for (embed_u32 at = data_first(); at < s_flash_fs.sectors; at++)
    {
        FlashFsV.usage.used += s_flash_fs.owner[at].node != FS_FREE ? 1u : 0u;
    }
    for (embed_u32 number = 0u; number < PROTOCORE_FLASH_FS_FILES; number++)
    {
        FlashFsV.usage.files += s_flash_fs.node[number].used ? 1u : 0u;
    }
}

/** @brief The operands and the outcome. */
FlashFsVars FlashFsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FLASH_FS
