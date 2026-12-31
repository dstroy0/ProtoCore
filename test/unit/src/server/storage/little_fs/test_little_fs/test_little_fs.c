// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The filesystem for NOR flash, on a model of such a flash. A program can only clear bits, an erase sets a whole
// sector, and the power can go off at each of them. Then a part of the operation is on the flash, and nothing after it.

#include "little_fs_image.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "ports/little_fs_flash.h"
#include "server/core/worker/worker.h"
#include "server/storage/little_fs/little_fs.h"
#include "shared/octets/octets.h"

#include <unity.h>

#define SECTOR 4096u
#define SECTORS 72u
#define NAME_ROOM 256u // the longest name of the format, and its NUL
#define NO_CUT 0xFFFFFFFFu
#define NO_SECTOR 0xFFFFFFFFu

static embed_u8 fs_work[16]; // the borrow that an entry takes

// The operations are the programs and the erases. The power goes off at the operation @c cut_at. The sectors from @c
// bad on do not take what a program puts in them. The read @c no_read fails. A program that sets a bit, or that has a
// part of a unit, is @c wrong.
typedef struct
{
    embed_u8 cell[SECTORS * SECTOR];
    embed_u32 erases[SECTORS];
    embed_u32 operations;
    embed_u32 cut_at;
    embed_u32 bad;
    embed_u32 bad_count;
    embed_u32 bad_at; // such a sector keeps the octets below this place
    embed_u32 reads;
    embed_u32 no_read;
    embed_u32 unit;
    embed_bool dead;       // the power is off
    embed_bool erase_dead; // each erase fails
    embed_bool wrong;
} Flash;
static Flash flash;

static embed_bool model_read(void *ctx, embed_u32 block, embed_u32 off, void *dst, embed_word bytes)
{
    Flash *const model = (Flash *)ctx;
    const embed_u32 at = block * SECTOR + off;
    const embed_u32 number = model->reads;
    model->reads++;
    if (model->dead || number == model->no_read || at + bytes > EMBED_SIZEOF(model->cell))
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = model->cell + at, .bytes = bytes);
    return EMBED_TRUE;
}

// Count the operation, and give how many of its @p bytes come to the flash.
static embed_word model_step(Flash *model, embed_word bytes)
{
    const embed_u32 number = model->operations;
    model->operations++;
    if (number != model->cut_at)
    {
        return bytes;
    }
    model->dead = EMBED_TRUE;
    const embed_u32 kind = number % 3u;
    return kind == 0u ? 0u : (kind == 1u ? bytes / 2u : bytes);
}

static embed_bool model_program(void *ctx, embed_u32 block, embed_u32 off, const void *src, embed_word bytes)
{
    Flash *const model = (Flash *)ctx;
    const embed_u32 at = block * SECTOR + off;
    const embed_u8 *const from = (const embed_u8 *)src;
    if (model->dead)
    {
        return EMBED_FALSE;
    }
    model->wrong = (embed_bool)(model->wrong || at % model->unit != 0u || bytes % model->unit != 0u ||
                                at + bytes > EMBED_SIZEOF(model->cell));
    const embed_word count = model_step(model, bytes);
    for (embed_word i = 0u; i < count; i++)
    {
        model->wrong = (embed_bool)(model->wrong || (from[i] & ~model->cell[at + i]) != 0u);
        const embed_bool kept =
            (embed_bool)(at / SECTOR - model->bad >= model->bad_count || (at + i) % SECTOR < model->bad_at);
        model->cell[at + i] &= kept ? from[i] : 0u;
    }
    return (embed_bool)!model->dead;
}

static embed_bool model_erase(void *ctx, embed_u32 block)
{
    Flash *const model = (Flash *)ctx;
    const embed_u32 at = block * SECTOR;
    if (model->dead || model->erase_dead)
    {
        return EMBED_FALSE;
    }
    const embed_word count = model_step(model, SECTOR);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = model->cell + at, .val = 0xFFu, .bytes = count);
    model->erases[at / SECTOR]++;
    return (embed_bool)!model->dead;
}

static embed_bool image_read(void *ctx, embed_u32 block, embed_u32 off, void *dst, embed_word bytes)
{
    return model_read(ctx, 0u, block * IMAGE_BLOCK + off, dst, bytes);
}

static embed_bool image_program(void *ctx, embed_u32 block, embed_u32 off, const void *src, embed_word bytes)
{
    return model_program(ctx, 0u, block * IMAGE_BLOCK + off, src, bytes);
}

static embed_bool image_erase(void *ctx, embed_u32 block)
{
    Flash *const model = (Flash *)ctx;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = model->cell + block * IMAGE_BLOCK, .val = 0xFFu, .bytes = IMAGE_BLOCK);
    return EMBED_TRUE;
}

static LittleFsDevice device;
static const protocore_mnt_backend *fs;
static embed_u32 clock_now;

static embed_u32 model_time(void)
{
    return clock_now;
}

static void flash_blank(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &flash, .val = 0u, .bytes = EMBED_SIZEOF(flash));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = flash.cell, .val = 0xFFu, .bytes = EMBED_SIZEOF(flash.cell));
    flash.cut_at = NO_CUT;
    flash.bad_count = 1u;
    flash.bad = NO_SECTOR;
    flash.no_read = NO_CUT;
    flash.unit = 128u;
    device = (LittleFsDevice){.read = model_read,
                              .program = model_program,
                              .erase = model_erase,
                              .ctx = &flash,
                              .block_size = SECTOR,
                              .block_count = SECTORS,
                              .program_size = 128u};
    LittleFsV.args.device = &device;
    LittleFsV.args.unix_time = model_time;
}

// The die starts again. Nothing of the state before comes with it, and the power is on.
static void restart(void)
{
    flash.dead = EMBED_FALSE;
    flash.cut_at = NO_CUT;
    flash.no_read = NO_CUT;
    LittleFs.mount(fs_work);
    fs = LittleFsV.backend;
}

void setUp()
{
    clock_now = 1000u;
    flash_blank();
    LittleFs.format(fs_work);
    fs = LittleFsV.backend;
    TEST_ASSERT_TRUE(LittleFsV.ok);
}

void tearDown()
{
    TEST_ASSERT_FALSE_MESSAGE(flash.wrong, "a program is not good for a NOR flash");
}

static embed_u8 text_out[3u * SECTOR];
static embed_u8 text_in[3u * SECTOR];

// A pattern that tells one file and one version from another.
static void pattern(embed_u32 seed, embed_word count)
{
    for (embed_word i = 0u; i < count; i++)
    {
        text_out[i] = (embed_u8)(seed * 31u + i * 7u + (i >> 8u)); // explicit cast keeps 8 bits of the pattern
    }
}

static embed_bool put(const char *path, int mode, embed_u32 seed, embed_word count)
{
    const int h = fs->open(path, mode);
    if (h < 0)
    {
        return EMBED_FALSE;
    }
    pattern(seed, count);
    const embed_bool good = (embed_bool)(count == 0u || fs->write(h, text_out, count) == (int)count);
    const embed_bool kept = fs->sync(h);
    fs->close(h);
    return (embed_bool)(good && kept);
}

static void has(const char *path, embed_u32 seed, embed_word count)
{
    const int h = fs->open(path, PROTOCORE_MNT_READ);
    TEST_ASSERT_TRUE_MESSAGE(h >= 0, path);
    pattern(seed, count);
    TEST_ASSERT_EQUAL_INT(count, fs->read(h, text_in, EMBED_SIZEOF(text_in)));
    TEST_ASSERT_TRUE_MESSAGE(protocore_octets_eq(text_in, text_out, count), path);
    fs->close(h);
}

void test_a_file_comes_back_after_a_restart()
{
    TEST_ASSERT_TRUE(put("/index.html", PROTOCORE_MNT_WRITE, 1u, 10u));
    TEST_ASSERT_TRUE(put("/large.bin", PROTOCORE_MNT_WRITE, 2u, 2u * SECTOR + 77u));
    TEST_ASSERT_TRUE(put("/empty", PROTOCORE_MNT_WRITE, 0u, 0u));
    has("/index.html", 1u, 10u);
    restart();
    TEST_ASSERT_TRUE(LittleFsV.ok);
    has("/index.html", 1u, 10u);
    has("/large.bin", 2u, 2u * SECTOR + 77u);
    TEST_ASSERT_EQUAL_INT(0, fs->size("/empty"));
    TEST_ASSERT_EQUAL_INT(-1, fs->size("/absent"));
    TEST_ASSERT_FALSE(fs->exists("/absent"));
    TEST_ASSERT_TRUE(fs->exists("/"));

    protocore_mnt_stat stat;
    TEST_ASSERT_TRUE(fs->stat("/large.bin", &stat));
    TEST_ASSERT_FALSE(stat.is_dir);
    TEST_ASSERT_EQUAL_UINT32(2u * SECTOR + 77u, stat.size);
    TEST_ASSERT_EQUAL_UINT32(1000u, stat.mtime);
    TEST_ASSERT_FALSE(fs->stat("/large.bin", EMBED_NULL));
}

void test_no_room_for_a_change_loses_nothing()
{
    protocore_mnt_stat stat = {0};
    TEST_ASSERT_TRUE(put("/old", PROTOCORE_MNT_WRITE, 1u, 5000u));
    TEST_ASSERT_TRUE(put("/open", PROTOCORE_MNT_WRITE, 2u, 700u));
    const int half = fs->open("/open", PROTOCORE_MNT_WRITE);
    const int idle = fs->open("/idle", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_TRUE(half >= 0 && idle >= 0);
    pattern(3u, 5000u);
    TEST_ASSERT_EQUAL_INT(5000, fs->write(idle, text_out, 5000u));
    TEST_ASSERT_TRUE(fs->seek(idle, 0u));
    // Another borrow has the pool. Each change then ends at its start, and the reads go on.
    const MinimumSecurityGuard *const guard = protocore_plain_guard();
    void *const taken = guard->temporary_buf_alloc(guard->buf_available() - 1024u, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(taken);
    TEST_ASSERT_EQUAL_INT(-1, fs->write(half, text_out, 700u));
    TEST_ASSERT_EQUAL_INT(-1, fs->read(idle, text_in, 8u)); // the new content must end on the flash first
    TEST_ASSERT_FALSE(fs->sync(idle));
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/new", PROTOCORE_MNT_WRITE));
    TEST_ASSERT_FALSE(fs->mkdir("/dir"));
    TEST_ASSERT_FALSE(fs->remove("/old"));
    TEST_ASSERT_FALSE(fs->rename("/old", "/other"));
    LittleFs.usage(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
    has("/old", 1u, 5000u);
    TEST_ASSERT_TRUE(fs->stat("/old", &stat));
    TEST_ASSERT_FALSE(fs->exists("/new"));
    // A file that lost a write does not take the place of the old one
    TEST_ASSERT_FALSE(fs->close(half));
    has("/open", 2u, 700u);
    guard->buf_release(taken, protocore_plain_owner());

    TEST_ASSERT_TRUE(fs->sync(idle));
    TEST_ASSERT_TRUE(fs->close(idle));
    has("/idle", 3u, 5000u);
    TEST_ASSERT_TRUE(fs->rename("/old", "/other"));
    has("/other", 1u, 5000u);
}

// A flash that gives no block is not blank. Thus a mount cannot put a new filesystem on it.
void test_a_flash_that_does_not_read_is_not_blank()
{
    TEST_ASSERT_TRUE(put("/a", PROTOCORE_MNT_WRITE, 1u, 300u));
    flash.dead = EMBED_TRUE;
    LittleFs.mount(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
    TEST_ASSERT_FALSE(LittleFsV.blank);
    restart();
    has("/a", 1u, 300u);
}

// A mount that has no room did not look at the flash. Thus it must not say that the flash is blank.
void test_a_mount_with_no_room_is_not_blank()
{
    TEST_ASSERT_TRUE(put("/a", PROTOCORE_MNT_WRITE, 1u, 300u));
    const MinimumSecurityGuard *const guard = protocore_plain_guard();
    void *const taken = guard->temporary_buf_alloc(guard->buf_available() - 1024u, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(taken);
    LittleFs.mount(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
    TEST_ASSERT_FALSE(LittleFsV.blank);
    LittleFs.format(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
    guard->buf_release(taken, protocore_plain_owner());
    restart();
    has("/a", 1u, 300u);
}

void test_a_write_in_the_middle_keeps_the_rest()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 3u, 2u * SECTOR + 100u));
    const int h = fs->open("/f", PROTOCORE_MNT_RDWR);
    TEST_ASSERT_TRUE(fs->seek(h, SECTOR - 4u));
    TEST_ASSERT_EQUAL_INT(8, fs->write(h, "abcdefgh", 8u)); // over the end of a sector
    TEST_ASSERT_TRUE(fs->seek(h, SECTOR - 4u));
    TEST_ASSERT_EQUAL_INT(8, fs->read(h, text_in, 8u)); // the writer sees it before the sync
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, "abcdefgh", 8u));

    const int reader = fs->open("/f", PROTOCORE_MNT_READ);
    TEST_ASSERT_TRUE(fs->seek(reader, SECTOR - 4u));
    pattern(3u, 2u * SECTOR + 100u);
    TEST_ASSERT_EQUAL_INT(8, fs->read(reader, text_in, 8u)); // a reader sees the file of its open
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out + SECTOR - 4u, 8u));
    TEST_ASSERT_TRUE(fs->sync(h));
    TEST_ASSERT_TRUE(fs->seek(reader, SECTOR - 4u));
    TEST_ASSERT_EQUAL_INT(8, fs->read(reader, text_in, 8u)); // it has the version of its open to the end
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out + SECTOR - 4u, 8u));
    TEST_ASSERT_TRUE(fs->sync(reader));
    fs->close(reader);
    fs->close(h);

    restart();
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text_out + SECTOR - 4u, .src = "abcdefgh", .bytes = 8u);
    const int again = fs->open("/f", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(2u * SECTOR + 100u, fs->read(again, text_in, EMBED_SIZEOF(text_in)));
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out, 2u * SECTOR + 100u));
    fs->close(again);
}

void test_a_gap_reads_as_zero()
{
    TEST_ASSERT_TRUE(put("/gap", PROTOCORE_MNT_WRITE, 4u, 10u));
    const int h = fs->open("/gap", PROTOCORE_MNT_RDWR);
    TEST_ASSERT_TRUE(fs->seek(h, SECTOR + 200u));
    TEST_ASSERT_EQUAL_INT(0, fs->write(h, "x", 0u)); // a write of nothing makes no gap
    TEST_ASSERT_EQUAL_INT(1, fs->write(h, "x", 1u));
    fs->close(h);
    restart();
    const int r = fs->open("/gap", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(SECTOR + 201u, fs->read(r, text_in, EMBED_SIZEOF(text_in)));
    fs->close(r);
    TEST_ASSERT_EQUAL_UINT32(
        SECTOR + 190u, EMBED_CALL(memor.run, MemoriaCfg, .src = text_in + 10u, .bytes = SECTOR + 191u, .val = 0u));
    TEST_ASSERT_EQUAL_UINT8('x', text_in[SECTOR + 200u]);
}

static embed_u32 entries(const char *path, char *last)
{
    const int h = fs->opendir(path);
    protocore_mnt_stat stat;
    embed_u32 count = 0u;
    TEST_ASSERT_TRUE(h >= 0);
    while (fs->readdir(h, &stat, last, NAME_ROOM))
    {
        count++;
    }
    TEST_ASSERT_EQUAL_INT(-1, fs->read(h, text_in, 1u)); // a cursor has no octets
    TEST_ASSERT_EQUAL_INT(-1, fs->write(h, text_in, 1u));
    TEST_ASSERT_FALSE(fs->seek(h, 0u));
    TEST_ASSERT_FALSE(fs->sync(h));
    fs->close(h);
    return count;
}

void test_appends_go_to_the_end()
{
    TEST_ASSERT_TRUE(put("/log", PROTOCORE_MNT_WRITE, 0u, 0u));
    for (embed_u32 i = 0u; i < 200u; i++)
    {
        const int h = fs->open("/log", PROTOCORE_MNT_APPEND);
        TEST_ASSERT_TRUE(fs->seek(h, 0u)); // it does not move a write of this mode
        pattern(i, 50u);
        TEST_ASSERT_EQUAL_INT(50, fs->write(h, text_out, 50u));
        TEST_ASSERT_TRUE(fs->close(h));
        if (i % 60u == 0u)
        {
            restart();
        }
    }
    TEST_ASSERT_EQUAL_INT(10000, fs->size("/log"));
    const int h = fs->open("/log", PROTOCORE_MNT_READ);
    for (embed_u32 i = 0u; i < 200u; i++)
    {
        TEST_ASSERT_EQUAL_INT(50, fs->read(h, text_in, 50u));
        pattern(i, 50u);
        TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out, 50u));
    }
    TEST_ASSERT_EQUAL_INT(0, fs->read(h, text_in, 50u));
    fs->close(h);
}

// The partition of another writer: its files, its order of the names, a rename and a time.
void test_a_partition_of_the_library()
{
    static LittleFsDevice other;
    flash_blank();
    for (embed_u32 i = 0u; i < IMAGE_PARTS; i++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = flash.cell + IMAGE[i].block * IMAGE_BLOCK, .src = IMAGE[i].data,
                   .bytes = IMAGE[i].bytes);
    }
    other = device;
    other.read = image_read;
    other.program = image_program;
    other.erase = image_erase;
    other.block_size = IMAGE_BLOCK;
    other.block_count = IMAGE_BLOCKS;
    other.program_size = 16u;
    flash.unit = 16u;
    LittleFsV.args.device = &other;
    restart();
    TEST_ASSERT_TRUE(LittleFsV.ok);
    TEST_ASSERT_EQUAL_UINT32(0u, flash.operations); // a mount writes nothing

    pattern(0u, 3000u);
    const int h = fs->open("/d1/large", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(3000, fs->read(h, text_in, 4000u));
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out, 3000u));
    fs->close(h);
    protocore_mnt_stat stat;
    TEST_ASSERT_TRUE(fs->stat("/hello.txt", &stat));
    TEST_ASSERT_EQUAL_UINT32(0x12345678u, stat.mtime);
    TEST_ASSERT_EQUAL_UINT32(20u, (embed_u32)stat.size); // explicit cast: the size is small
    TEST_ASSERT_EQUAL_INT(3, fs->size("/d1/moved"));
    TEST_ASSERT_FALSE(fs->exists("/d2/f3"));
    TEST_ASSERT_FALSE(fs->exists("/d2/f5"));
    // A name comes behind each longer name that starts with it
    static const char *const ORDER[10] = {"f10", "f11", "f12", "f1", "f2", "f4", "f6", "f7", "f8", "f9"};
    char name[16];
    const int list = fs->opendir("/d2");
    for (embed_u32 i = 0u; i < 10u; i++)
    {
        TEST_ASSERT_TRUE(fs->readdir(list, &stat, name, EMBED_SIZEOF(name)));
        TEST_ASSERT_EQUAL_STRING(ORDER[i], name);
    }
    TEST_ASSERT_FALSE(fs->readdir(list, &stat, name, EMBED_SIZEOF(name)));
    fs->close(list);

    // Its files take changes, and the others stay
    TEST_ASSERT_TRUE(put("/d1/large", PROTOCORE_MNT_APPEND, 5u, 100u));
    TEST_ASSERT_TRUE(fs->rename("/d2/f9", "/d1/f9"));
    restart();
    TEST_ASSERT_EQUAL_INT(3100, fs->size("/d1/large"));
    TEST_ASSERT_EQUAL_INT(9, fs->size("/d1/f9"));
    TEST_ASSERT_EQUAL_INT(12, fs->size("/d2/f12"));
}

void test_a_directory_with_many_files()
{
    char path[] = "/d/file00";
    TEST_ASSERT_TRUE(fs->mkdir("/d"));
    for (embed_u32 i = 0u; i < 100u; i++)
    {
        path[7] = (char)('0' + i / 10u); // explicit casts: a digit
        path[8] = (char)('0' + i % 10u);
        TEST_ASSERT_TRUE(put(path, PROTOCORE_MNT_WRITE, i, 120u));
    }
    restart();
    // A list goes on while each file that it gave goes away
    protocore_mnt_stat stat;
    char name[16];
    embed_u32 seen = 0u;
    const int list = fs->opendir("/d");
    while (fs->readdir(list, &stat, name, EMBED_SIZEOF(name)))
    {
        path[7] = name[4];
        path[8] = name[5];
        TEST_ASSERT_TRUE(fs->remove(path));
        seen++;
    }
    fs->close(list);
    TEST_ASSERT_EQUAL_UINT32(100u, seen);
    TEST_ASSERT_TRUE(fs->rmdir("/d"));
    LittleFs.usage(fs_work);
    TEST_ASSERT_TRUE(LittleFsV.ok);
    TEST_ASSERT_EQUAL_UINT32(SECTORS, LittleFsV.blocks);
    TEST_ASSERT_EQUAL_UINT32(2u, LittleFsV.used); // the root alone
}

void test_an_open_file_follows_its_name()
{
    TEST_ASSERT_TRUE(fs->mkdir("/a"));
    const int h = fs->open("/a/f", PROTOCORE_MNT_WRITE);
    pattern(1u, 2000u);
    TEST_ASSERT_EQUAL_INT(1000, fs->write(h, text_out, 1000u));
    TEST_ASSERT_TRUE(fs->sync(h));
    TEST_ASSERT_TRUE(fs->rename("/a", "/longer_name"));
    TEST_ASSERT_EQUAL_INT(1000, fs->write(h, text_out + 1000, 1000u));
    TEST_ASSERT_TRUE(fs->close(h));
    TEST_ASSERT_FALSE(fs->exists("/a"));
    has("/longer_name/f", 1u, 2000u);
    const int back = fs->open("/longer_name/f", PROTOCORE_MNT_APPEND);
    TEST_ASSERT_TRUE(fs->sync(back)); // nothing is there to write
    TEST_ASSERT_TRUE(fs->rename("/longer_name", "/s"));
    TEST_ASSERT_EQUAL_INT(1, fs->write(back, "x", 1u));
    TEST_ASSERT_TRUE(fs->close(back));
    TEST_ASSERT_EQUAL_INT(2001, fs->size("/s/f"));
    TEST_ASSERT_TRUE(fs->rename("/s", "/longer_name"));

    // A file that goes away while a writer has it does not come back
    const int gone = fs->open("/longer_name/f", PROTOCORE_MNT_RDWR);
    TEST_ASSERT_EQUAL_INT(3, fs->write(gone, "abc", 3u));
    TEST_ASSERT_TRUE(fs->remove("/longer_name/f"));
    TEST_ASSERT_FALSE(fs->sync(gone));
    TEST_ASSERT_FALSE(fs->close(gone));
    TEST_ASSERT_FALSE(fs->exists("/longer_name/f"));

    // A path that gets too long loses its file, and the rename is still good
    char path[PROTOCORE_LITTLE_FS_PATH + 8u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = path, .val = 'n', .bytes = EMBED_SIZEOF(path));
    path[0] = '/';
    path[PROTOCORE_LITTLE_FS_PATH - 3u] = '\0';
    TEST_ASSERT_TRUE(put("/longer_name/name", PROTOCORE_MNT_WRITE, 3u, 10u));
    const int lost = fs->open("/longer_name/name", PROTOCORE_MNT_APPEND);
    TEST_ASSERT_TRUE(fs->rename("/longer_name", path));
    TEST_ASSERT_EQUAL_INT(1, fs->write(lost, "x", 1u));
    TEST_ASSERT_FALSE(fs->close(lost));
    path[PROTOCORE_LITTLE_FS_PATH - 3u] = 'n';
    path[PROTOCORE_LITTLE_FS_PATH] = '\0';
    TEST_ASSERT_FALSE(fs->exists(path)); // longer than each path
    TEST_ASSERT_FALSE(fs->exists(EMBED_NULL));
}

void test_a_full_flash_keeps_the_files()
{
    TEST_ASSERT_TRUE(put("/keep", PROTOCORE_MNT_WRITE, 1u, SECTOR));
    TEST_ASSERT_TRUE(put("/fill", PROTOCORE_MNT_WRITE, 2u, 10u));
    const int h = fs->open("/fill", PROTOCORE_MNT_WRITE);
    embed_u32 written = 0u;
    pattern(2u, SECTOR);
    while (fs->write(h, text_out, SECTOR) == (int)SECTOR)
    {
        written++;
        TEST_ASSERT_TRUE(written < SECTORS);
    }
    TEST_ASSERT_TRUE(written > SECTORS / 2u);
    TEST_ASSERT_FALSE(fs->sync(h));
    TEST_ASSERT_EQUAL_INT(-1, fs->write(h, "x", 1u));
    TEST_ASSERT_EQUAL_INT(-1, fs->read(h, text_in, 1u));
    TEST_ASSERT_FALSE(fs->close(h));
    has("/fill", 2u, 10u); // the version before the write
    has("/keep", 1u, SECTOR);
    TEST_ASSERT_TRUE(put("/after", PROTOCORE_MNT_WRITE, 3u, 2u * SECTOR));
    restart();
    has("/keep", 1u, SECTOR);
    has("/after", 3u, 2u * SECTOR);
}

void test_bad_blocks_go_out_of_use()
{
    for (embed_u32 bad = 2u; bad < SECTORS; bad += 5u)
    {
        flash.bad = bad;
        for (embed_u32 i = 0u; i < 40u; i++)
        {
            TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, i, 300u + i * 200u));
            has("/f", i, 300u + i * 200u);
        }
    }
}

void test_a_flash_that_takes_nothing_more()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 10u));
    TEST_ASSERT_TRUE(fs->mkdir("/d"));
    const int h = fs->open("/f", PROTOCORE_MNT_APPEND);
    TEST_ASSERT_EQUAL_INT(1, fs->write(h, "x", 1u));
    flash.dead = EMBED_TRUE;
    TEST_ASSERT_FALSE(fs->sync(h));
    TEST_ASSERT_FALSE(fs->close(h));
    TEST_ASSERT_FALSE(fs->mkdir("/e"));
    TEST_ASSERT_FALSE(fs->rmdir("/d"));
    TEST_ASSERT_FALSE(fs->rename("/f", "/g"));
    restart();
    has("/f", 1u, 10u);
    TEST_ASSERT_TRUE(fs->exists("/d"));
    flash.erase_dead = EMBED_TRUE;
    TEST_ASSERT_FALSE(put("/g", PROTOCORE_MNT_WRITE, 1u, 3000u)); // no block can lose its old data
    LittleFs.format(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
}

static void refuses(embed_u32 block_size, embed_u32 block_count, embed_u32 program_size)
{
    device.block_size = block_size;
    device.block_count = block_count;
    device.program_size = program_size;
    LittleFs.format(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
    TEST_ASSERT_NULL(LittleFsV.backend);
    LittleFs.mount(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
}

void test_what_a_mount_refuses()
{
    flash_blank();
    LittleFs.mount(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
    TEST_ASSERT_TRUE(LittleFsV.blank);
    TEST_ASSERT_NULL(LittleFsV.backend);
    flash.cell[5000] = 0u; // the flash has the content of another owner
    LittleFs.mount(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
    TEST_ASSERT_FALSE(LittleFsV.blank);
    LittleFs.usage(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
    TEST_ASSERT_EQUAL_UINT32(0u, flash.operations);
    refuses(PROTOCORE_LITTLE_FS_BLOCK * 2u, SECTORS / 2u, 128u);
    refuses(64u, SECTORS, 16u);
    refuses(SECTOR, 3u, 128u);
    refuses(SECTOR, SECTORS, 0u);
    refuses(SECTOR, SECTORS, 3u);
    TEST_ASSERT_EQUAL_UINT32(0u, flash.operations);
    // A filesystem with another count of blocks is not this one
    flash_blank();
    LittleFs.format(fs_work);
    TEST_ASSERT_TRUE(LittleFsV.ok);
    device.block_count = SECTORS - 1u;
    LittleFs.mount(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
    LittleFsV.args.device = EMBED_NULL;
    LittleFs.mount(fs_work);
    TEST_ASSERT_FALSE(LittleFsV.ok);
}

// The buffer of a handle must hold whole programs. Such a flash gives its files, and it takes no change of them.
void test_a_program_that_is_larger_than_the_buffer()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 10u));
    device.program_size = PROTOCORE_LITTLE_FS_BUFFER * 2u;
    flash.unit = PROTOCORE_LITTLE_FS_BUFFER * 2u;
    restart();
    TEST_ASSERT_TRUE(LittleFsV.ok);
    has("/f", 1u, 10u);
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/f", PROTOCORE_MNT_APPEND));
    has("/f", 1u, 10u);
}

// A path that does not open is no flash, and a terminal is none. Its read position does not move.
void test_a_path_that_is_no_image()
{
    LittleFsDevice image = {0};
    TEST_ASSERT_FALSE(protocore_little_fs_flash("no/such/directory/image", &image));
    TEST_ASSERT_FALSE(protocore_little_fs_flash("/dev/ptmx", &image));
    TEST_ASSERT_EQUAL_UINT32(0u, image.block_count);
}

// An image that closed gives nothing, and it takes nothing.
void test_a_closed_image_has_no_octets()
{
    LittleFsDevice image = {0};
    LittleFsDevice none = {0};
    embed_u8 octet[4] = {1u, 2u, 3u, 4u};
    TEST_ASSERT_TRUE(protocore_little_fs_flash("test_little_fs.img", &image));
    TEST_ASSERT_TRUE(image.read(image.ctx, 0u, 0u, octet, EMBED_SIZEOF(octet)));
    TEST_ASSERT_FALSE(image.read(image.ctx, image.block_count, 0u, octet, EMBED_SIZEOF(octet))); // behind the end
    TEST_ASSERT_FALSE(protocore_little_fs_flash("no/such/directory/image", &none));
    TEST_ASSERT_FALSE(image.read(image.ctx, 0u, 0u, octet, EMBED_SIZEOF(octet)));
    TEST_ASSERT_FALSE(image.program(image.ctx, 0u, 0u, octet, EMBED_SIZEOF(octet)));
}

// The flash of a host is an image file
void test_an_image_file()
{
    TEST_ASSERT_NULL(protocore_little_fs_begin(EMBED_NULL, EMBED_TRUE));
    TEST_ASSERT_NULL(protocore_little_fs_begin("no/such/directory/image", EMBED_TRUE));
    TEST_ASSERT_NULL(protocore_little_fs_begin("/dev/full", EMBED_TRUE)); // a disk with no room, or no file at all
    fs = protocore_little_fs_begin("test_little_fs.img", EMBED_TRUE);
    TEST_ASSERT_NOT_NULL(fs);
    (void)fs->remove("/f"); // the file of a run before
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 5u, 3u * SECTOR));
    LittleFs.unmount(fs_work);
    fs = protocore_little_fs_begin("test_little_fs.img", EMBED_FALSE);
    TEST_ASSERT_NOT_NULL(fs);
    has("/f", 5u, 3u * SECTOR);
    LittleFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_LITTLE_FS_HOST_BLOCKS, LittleFsV.blocks);
    TEST_ASSERT_TRUE(LittleFsV.used >= 6u);
    LittleFs.unmount(fs_work);
}

static char name_out[NAME_ROOM];

void test_directories()
{
    TEST_ASSERT_TRUE(fs->mkdir("/www"));
    TEST_ASSERT_FALSE(fs->mkdir("/www"));      // it exists
    TEST_ASSERT_FALSE(fs->mkdir("/"));         // the root exists always
    TEST_ASSERT_FALSE(fs->mkdir("/none/sub")); // no directory above it
    TEST_ASSERT_TRUE(fs->mkdir("/www/img/"));  // a separator at the end changes nothing
    TEST_ASSERT_TRUE(put("/www/img/a.png", PROTOCORE_MNT_WRITE, 7u, 30u));
    TEST_ASSERT_TRUE(put("/top", PROTOCORE_MNT_WRITE, 8u, 30u));
    TEST_ASSERT_FALSE(fs->mkdir("/top/sub")); // a file is no directory
    restart();
    has("//www//img/a.png", 7u, 30u);
    TEST_ASSERT_EQUAL_UINT32(2u, entries("/", name_out));
    TEST_ASSERT_EQUAL_UINT32(1u, entries("/www", name_out));
    TEST_ASSERT_EQUAL_STRING("img", name_out);
    TEST_ASSERT_EQUAL_INT(-1, fs->opendir("/top"));
    TEST_ASSERT_EQUAL_INT(-1, fs->opendir("/absent"));
    TEST_ASSERT_EQUAL_INT(-1, fs->opendir("/top/sub"));
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/www", PROTOCORE_MNT_READ));
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/", PROTOCORE_MNT_WRITE));
    TEST_ASSERT_EQUAL_INT(-1, fs->size("/www"));

    TEST_ASSERT_FALSE(fs->rmdir("/www/img"));  // a file is in it
    TEST_ASSERT_FALSE(fs->remove("/www/img")); // a directory goes with rmdir
    TEST_ASSERT_FALSE(fs->rmdir("/top"));
    TEST_ASSERT_FALSE(fs->rmdir("/"));
    TEST_ASSERT_FALSE(fs->rmdir("/absent"));
    TEST_ASSERT_TRUE(fs->remove("/www/img/a.png"));
    TEST_ASSERT_FALSE(fs->remove("/www/img/a.png"));
    TEST_ASSERT_FALSE(fs->remove("/none/a.png"));
    const int cursor = fs->opendir("/www/img");
    TEST_ASSERT_TRUE(fs->rmdir("/www/img")); // the list of a directory that goes away ends
    protocore_mnt_stat gone;
    TEST_ASSERT_FALSE(fs->readdir(cursor, &gone, name_out, NAME_ROOM));
    TEST_ASSERT_TRUE(fs->close(cursor));
    TEST_ASSERT_TRUE(fs->rmdir("/www"));
    restart();
    TEST_ASSERT_EQUAL_UINT32(1u, entries("/", name_out));
}

void test_a_name_that_does_not_fit_the_buffer_ends_the_list()
{
    protocore_mnt_stat stat;
    TEST_ASSERT_TRUE(put("/name", PROTOCORE_MNT_WRITE, 1u, 1u));
    const int h = fs->opendir("/");
    TEST_ASSERT_FALSE(fs->readdir(h, EMBED_NULL, name_out, 8u));
    TEST_ASSERT_FALSE(fs->readdir(h, &stat, EMBED_NULL, 8u));
    TEST_ASSERT_FALSE(fs->readdir(h, &stat, name_out, 4u));
    fs->close(h);
    TEST_ASSERT_FALSE(fs->readdir(h, &stat, name_out, 8u)); // no cursor is there now
    const int file = fs->open("/name", PROTOCORE_MNT_READ);
    TEST_ASSERT_FALSE(fs->readdir(file, &stat, name_out, 8u));
    fs->close(file);
}

void test_rename()
{
    TEST_ASSERT_TRUE(fs->mkdir("/a"));
    TEST_ASSERT_TRUE(fs->mkdir("/a/b"));
    TEST_ASSERT_TRUE(fs->mkdir("/empty"));
    TEST_ASSERT_TRUE(put("/a/b/f", PROTOCORE_MNT_WRITE, 9u, 40u));
    TEST_ASSERT_TRUE(put("/new", PROTOCORE_MNT_WRITE, 10u, SECTOR + 1u));
    TEST_ASSERT_TRUE(put("/old", PROTOCORE_MNT_WRITE, 11u, 2u * SECTOR));

    TEST_ASSERT_TRUE(fs->rename("/new", "/moved"));
    TEST_ASSERT_TRUE(fs->rename("/moved", "/new"));
    TEST_ASSERT_TRUE(fs->rename("/new", "/new"));
    TEST_ASSERT_TRUE(fs->rename("/new", "/old")); // it takes the place of the file, in one record
    TEST_ASSERT_FALSE(fs->exists("/new"));
    has("/old", 10u, SECTOR + 1u);
    TEST_ASSERT_FALSE(fs->rename("/absent", "/x"));
    TEST_ASSERT_FALSE(fs->rename("/old", "/none/x"));
    TEST_ASSERT_FALSE(fs->rename("/old", "/"));
    TEST_ASSERT_FALSE(fs->rename("/old", "/empty")); // a file does not take the place of a directory
    TEST_ASSERT_FALSE(fs->rename("/a", "/old"));
    TEST_ASSERT_FALSE(fs->rename("/a", "/a/b/c")); // a directory does not go into itself
    TEST_ASSERT_FALSE(fs->rename("/empty", "/a")); // the other one is not empty
    TEST_ASSERT_TRUE(fs->rename("/a", "/empty"));  // the files below it come with it
    has("/empty/b/f", 9u, 40u);
    TEST_ASSERT_TRUE(put("/open", PROTOCORE_MNT_WRITE, 12u, 5u));
    const int h = fs->open("/open", PROTOCORE_MNT_READ);
    TEST_ASSERT_TRUE(fs->remove("/open")); // the reader still has the content
    TEST_ASSERT_EQUAL_INT(5, fs->read(h, text_in, 9u));
    TEST_ASSERT_TRUE(fs->close(h));
    restart();
    has("/empty/b/f", 9u, 40u);
    has("/old", 10u, SECTOR + 1u);
    TEST_ASSERT_FALSE(fs->exists("/a"));
}

void test_the_limits_of_the_handles()
{
    int h[PROTOCORE_MNT_MAX_OPEN];
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 9u));
    for (int i = 0; i < PROTOCORE_MNT_MAX_OPEN; i++)
    {
        h[i] = fs->open("/f", PROTOCORE_MNT_READ);
        TEST_ASSERT_TRUE(h[i] >= 0);
    }
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/other", PROTOCORE_MNT_WRITE));
    TEST_ASSERT_FALSE(fs->exists("/other")); // no new name stays behind
    TEST_ASSERT_EQUAL_INT(-1, fs->opendir("/"));
    TEST_ASSERT_EQUAL_INT(-1, fs->write(h[0], "x", 1u)); // it reads alone
    TEST_ASSERT_EQUAL_INT(-1, fs->read(h[0], EMBED_NULL, 1u));
    TEST_ASSERT_FALSE(fs->seek(h[0], 0x80000000u)); // no file has this octet
    for (int i = 0; i < PROTOCORE_MNT_MAX_OPEN; i++)
    {
        fs->close(h[i]);
    }
    fs->close(h[0]); // a second close does nothing
    fs->close(-1);
    fs->close(PROTOCORE_MNT_MAX_OPEN);
    TEST_ASSERT_EQUAL_INT(-1, fs->read(h[0], text_in, 1u));
    TEST_ASSERT_EQUAL_INT(-1, fs->write(h[0], text_in, 1u));
    TEST_ASSERT_FALSE(fs->sync(h[0]));
    TEST_ASSERT_FALSE(fs->seek(h[0], 0u));

    const int reader = fs->open("/f", PROTOCORE_MNT_READ);
    const int writer = fs->open("/f", PROTOCORE_MNT_APPEND); // a reader does not stop a writer
    TEST_ASSERT_TRUE(writer >= 0);
    fs->close(reader);
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/f", PROTOCORE_MNT_WRITE)); // one writer at a time
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/f", PROTOCORE_MNT_RDWR));
    TEST_ASSERT_EQUAL_INT(-1, fs->write(writer, EMBED_NULL, 1u));
    fs->close(writer);
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/absent", PROTOCORE_MNT_READ));
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/absent", PROTOCORE_MNT_RDWR));
}

void test_unmount_gives_each_open_file_to_the_flash()
{
    LittleFsV.args.unix_time = EMBED_NULL;
    LittleFs.format(fs_work);
    fs = LittleFsV.backend;
    const int h = fs->open("/f", PROTOCORE_MNT_WRITE);
    pattern(4u, 40u);
    TEST_ASSERT_EQUAL_INT(40, fs->write(h, text_out, 40u));
    LittleFs.unmount(fs_work);
    TEST_ASSERT_TRUE(LittleFsV.ok);
    TEST_ASSERT_NULL(LittleFsV.backend);
    TEST_ASSERT_FALSE(fs->exists("/f")); // a call without a device is safe
    TEST_ASSERT_EQUAL_INT(-1, fs->read(h, text_in, 1u));
    LittleFs.unmount(fs_work);
    restart();
    has("/f", 4u, 40u);
    protocore_mnt_stat stat;
    TEST_ASSERT_TRUE(fs->stat("/f", &stat));
    TEST_ASSERT_EQUAL_UINT32(0u, stat.mtime); // no clock, and thus no date
}

// Each content of a file has a version of its own: after a restart, after the file goes, and after a change of the
// bank.
void test_no_two_versions_are_the_same()
{
    protocore_mnt_stat stat;
    embed_u32 before = 0u;
    for (embed_u32 i = 0u; i < 120u; i++)
    {
        TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, i, 40u));
        TEST_ASSERT_TRUE(fs->stat("/f", &stat));
        TEST_ASSERT_TRUE(stat.version != before && stat.version != 0u);
        before = stat.version;
        TEST_ASSERT_TRUE(fs->rename("/f", "/g"));
        TEST_ASSERT_TRUE(fs->stat("/g", &stat));
        TEST_ASSERT_EQUAL_UINT32(before, stat.version); // the content is the same
        TEST_ASSERT_TRUE(fs->remove("/g"));
        if (i % 7u == 0u)
        {
            restart();
        }
    }
}

// ---------------------------------------------------------------------------
// The parts of the list of its blocks
// ---------------------------------------------------------------------------

// Each second sector goes to another file. Thus each sector is a run, and the record takes more than one step.
void test_a_file_in_many_pieces()
{
    const int a = fs->open("/a", PROTOCORE_MNT_WRITE);
    const int b = fs->open("/b", PROTOCORE_MNT_WRITE);
    for (embed_u32 i = 0u; i < 33u; i++)
    {
        pattern(i, SECTOR);
        TEST_ASSERT_EQUAL_INT(SECTOR, fs->write(a, text_out, SECTOR));
        TEST_ASSERT_EQUAL_INT(SECTOR, fs->write(b, text_out, SECTOR));
    }
    TEST_ASSERT_TRUE(fs->sync(b));
    flash.dead = EMBED_TRUE; // no step of the sync comes to the flash
    TEST_ASSERT_FALSE(fs->sync(a));
    restart();
    TEST_ASSERT_EQUAL_INT(0, fs->size("/a"));
    const int h = fs->open("/b", PROTOCORE_MNT_READ);
    for (embed_u32 i = 0u; i < 33u; i++)
    {
        pattern(i, SECTOR);
        TEST_ASSERT_EQUAL_INT(SECTOR, fs->read(h, text_in, SECTOR));
        TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out, SECTOR));
    }
    fs->close(h);
}

void test_changes_in_two_places_of_a_file()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 3u * SECTOR));
    const int h = fs->open("/f", PROTOCORE_MNT_RDWR);
    TEST_ASSERT_EQUAL_INT(3, fs->write(h, "one", 3u));
    TEST_ASSERT_EQUAL_INT(3, fs->write(h, "two", 3u)); // the same sector, before it goes to the flash
    TEST_ASSERT_TRUE(fs->seek(h, 2u * SECTOR));
    TEST_ASSERT_EQUAL_INT(5, fs->write(h, "three", 5u));
    TEST_ASSERT_TRUE(fs->seek(h, 0u)); // a new sector that no record has changes again
    TEST_ASSERT_EQUAL_INT(4, fs->write(h, "four", 4u));
    fs->close(h);
    restart();
    pattern(1u, 3u * SECTOR);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text_out, .src = "fourwo", .bytes = 6u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text_out + 2u * SECTOR, .src = "three", .bytes = 5u);
    const int r = fs->open("/f", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(3u * SECTOR, fs->read(r, text_in, EMBED_SIZEOF(text_in)));
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out, 3u * SECTOR));
    fs->close(r);
}

// A record as the filesystem writes it, with the fields that the case names.
typedef struct
{
    embed_u32 crc;
    embed_u16 bytes;
    embed_u8 type;
    embed_u8 is_dir;
    embed_u16 node;
    embed_u16 parent;
    embed_u32 size;
    embed_u32 body[8];
} Record;

#define NAME_BODY(len_) {0u, (len_) | 0xFFFF0000u, 0x7A7A7A7Au, 0u}

// ---------------------------------------------------------------------------
// Each read fails, one after the other
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// The power goes off at each operation, one after the other
// ---------------------------------------------------------------------------

#define STEPS 130u

static embed_u32 fold(embed_u32 sum, embed_u32 value)
{
    return (sum ^ value) * 16777619u;
}

// One number for all that is on the filesystem: each name, each size and each octet. The order of the names changes
// nothing.
static embed_u32 content(const char *dir, embed_u32 depth)
{
    static char path[2][64];
    protocore_mnt_stat stat;
    char *const here = path[depth];
    const embed_word base = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = dir, .cap = 64u);
    embed_u32 sum = 0u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = here, .src = dir, .bytes = base);
    const int h = fs->opendir(dir);
    TEST_ASSERT_TRUE(h >= 0);
    while (fs->readdir(h, &stat, here + base, 64u - base - 1u))
    {
        embed_u32 one = 2166136261u;
        const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = here + base, .cap = 64u);
        for (embed_word i = 0u; i < len; i++)
        {
            one = fold(one, here[base + i]);
        }
        one = fold(one, stat.is_dir);
        if (stat.is_dir)
        {
            here[base + len] = '/';
            here[base + len + 1u] = '\0';
            one = fold(one, content(here, depth + 1u));
        }
        else
        {
            const int file = fs->open(here, PROTOCORE_MNT_READ);
            const int count = fs->read(file, text_in, EMBED_SIZEOF(text_in));
            fs->close(file);
            TEST_ASSERT_EQUAL_INT(stat.size, count);
            for (int i = 0; i < count; i++)
            {
                one = fold(one, text_in[i]);
            }
        }
        sum += one;
    }
    fs->close(h);
    return sum;
}

// One change of the filesystem. A loss of power leaves it as it was before the change, or as it is after it.
static void change(embed_u32 step)
{
    static const char *const NAMES[4] = {"/a", "/b", "/d/c", "/d/e"};
    const char *const name = NAMES[step % 4u];
    int h = -1;
    switch (step % 13u)
    {
    case 0:
        (void)fs->mkdir("/d");
        break;
    case 5:
        (void)fs->rename("/a", "/d/e");
        break;
    case 7:
        (void)fs->remove(name);
        break;
    case 9:
        h = fs->open(name, PROTOCORE_MNT_RDWR);
        if (h >= 0)
        {
            (void)fs->seek(h, 90u);
            (void)fs->write(h, "middle", 6u);
            fs->close(h);
        }
        break;
    case 11:
        (void)put(name, PROTOCORE_MNT_WRITE, step, SECTOR + 300u);
        break;
    default:
        (void)put(name, step % 2u != 0u ? PROTOCORE_MNT_APPEND : PROTOCORE_MNT_WRITE, step, 60u + step);
        break;
    }
}

static embed_u32 state_after[STEPS + 1u];
// A new file gets its name first, and its bytes at the sync. This is the state between the two.
static embed_u32 state_named[STEPS + 1u];

// Make the file that a step makes, with no bytes in it.
static void change_name_alone(embed_u32 step)
{
    static const char *const NAMES[4] = {"/a", "/b", "/d/c", "/d/e"};
    const embed_u32 kind = step % 13u;
    if (kind != 0u && kind != 5u && kind != 7u && kind != 9u && !fs->exists(NAMES[step % 4u]))
    {
        fs->close(fs->open(NAMES[step % 4u], PROTOCORE_MNT_APPEND));
    }
}

static void begin_again(void)
{
    flash_blank();
    LittleFs.format(fs_work);
    fs = LittleFsV.backend;
    flash.operations = 0u;
}

void test_the_power_goes_off_at_each_operation()
{
    begin_again();
    state_after[0] = content("/", 0u);
    for (embed_u32 step = 0u; step < STEPS; step++)
    {
        change_name_alone(step);
        state_named[step + 1u] = content("/", 0u);
        change(step);
        state_after[step + 1u] = content("/", 0u);
    }
    begin_again();
    for (embed_u32 step = 0u; step < STEPS; step++)
    {
        change(step);
    }
    const embed_u32 operations = flash.operations;
    TEST_ASSERT_TRUE(operations > 100u);

    for (embed_u32 cut = 0u; cut < operations; cut++)
    {
        begin_again();
        flash.cut_at = cut;
        embed_u32 step = 0u;
        while (step < STEPS && !flash.dead)
        {
            change(step);
            step++;
        }
        TEST_ASSERT_TRUE(flash.dead);
        restart();
        if (cut % 2u == 0u)
        {
            // The power goes off one more time, while the first change after the mount repairs.
            begin_again();
            flash.cut_at = cut;
            for (embed_u32 again = 0u; again < step; again++)
            {
                change(again);
            }
            flash.dead = EMBED_FALSE;
            flash.cut_at = flash.operations + cut % 5u;
            LittleFs.mount(fs_work);
            fs = LittleFsV.backend;
            TEST_ASSERT_TRUE(LittleFsV.ok);
            (void)put("/after", PROTOCORE_MNT_WRITE, 1u, 10u);
            restart();
            (void)fs->remove("/after");
        }
        TEST_ASSERT_TRUE_MESSAGE(LittleFsV.ok, "the filesystem does not mount after a loss of power");
        const embed_u32 now = content("/", 0u);
        if (now != state_after[step] && now != state_after[step - 1u] && now != state_named[step])
        {
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(NO_CUT, cut, "this cut gave a state that no change made");
        }
        TEST_ASSERT_TRUE(put("/after", PROTOCORE_MNT_WRITE, cut, 200u));
        has("/after", cut, 200u);
        TEST_ASSERT_FALSE(flash.wrong);
    }
}
