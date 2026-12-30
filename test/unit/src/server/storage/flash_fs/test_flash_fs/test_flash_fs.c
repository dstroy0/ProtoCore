// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The filesystem for NOR flash, on a model of such a flash. A program can only clear bits, an erase sets a whole
// sector, and the power can go off at each of them. Then a part of the operation is on the flash, and nothing after it.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "server/storage/flash_fs/flash_fs.h"
#include "shared/octets/octets.h"

#include <unity.h>

#define SECTOR PROTOCORE_FLASH_FS_SECTOR
#define SECTORS 72u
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

static embed_bool model_read(void *ctx, embed_u32 at, void *dst, embed_word bytes)
{
    Flash *const model = (Flash *)ctx;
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

static embed_bool model_program(void *ctx, embed_u32 at, const void *src, embed_word bytes)
{
    Flash *const model = (Flash *)ctx;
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

static embed_bool model_erase(void *ctx, embed_u32 at)
{
    Flash *const model = (Flash *)ctx;
    if (model->dead || model->erase_dead)
    {
        return EMBED_FALSE;
    }
    model->wrong = (embed_bool)(model->wrong || at % SECTOR != 0u);
    const embed_word count = model_step(model, SECTOR);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = model->cell + at, .val = 0xFFu, .bytes = count);
    model->erases[at / SECTOR]++;
    return (embed_bool)!model->dead;
}

static FlashFsDevice device;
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
    flash.unit = 1u;
    device = (FlashFsDevice){.read = model_read,
                             .program = model_program,
                             .erase = model_erase,
                             .ctx = &flash,
                             .sectors = SECTORS,
                             .unit = 1u};
    FlashFsV.args.device = &device;
    FlashFsV.args.unix_time = model_time;
}

// The die starts again. Nothing of the state before comes with it, and the power is on.
static void restart(void)
{
    flash.dead = EMBED_FALSE;
    flash.cut_at = NO_CUT;
    flash.no_read = NO_CUT;
    FlashFs.mount(fs_work);
    fs = FlashFsV.backend;
}

void setUp()
{
    clock_now = 1000u;
    flash_blank();
    FlashFs.format(fs_work);
    fs = FlashFsV.backend;
    TEST_ASSERT_TRUE(FlashFsV.ok);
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
    TEST_ASSERT_TRUE(FlashFsV.ok);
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

void test_append_goes_to_the_end_and_erases_little()
{
    TEST_ASSERT_TRUE(put("/log", PROTOCORE_MNT_WRITE, 0u, 0u));
    for (embed_u32 i = 0u; i < 60u; i++)
    {
        const int h = fs->open("/log", PROTOCORE_MNT_APPEND);
        TEST_ASSERT_TRUE(fs->seek(h, 0u)); // it does not move a write of this mode
        pattern(i, 50u);
        TEST_ASSERT_EQUAL_INT(50, fs->write(h, text_out, 50u));
        fs->close(h);
    }
    restart();
    TEST_ASSERT_EQUAL_INT(3000, fs->size("/log"));
    const int h = fs->open("/log", PROTOCORE_MNT_READ);
    for (embed_u32 i = 0u; i < 60u; i++)
    {
        TEST_ASSERT_EQUAL_INT(50, fs->read(h, text_in, 50u));
        pattern(i, 50u);
        TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out, 50u));
    }
    TEST_ASSERT_EQUAL_INT(0, fs->read(h, text_in, 50u));
    fs->close(h);
    FlashFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(1u, FlashFsV.usage.used); // each append went into the one sector of the file
    TEST_ASSERT_EQUAL_UINT32(1u, FlashFsV.usage.files);
}

void test_an_append_after_one_that_lost_the_power()
{
    TEST_ASSERT_TRUE(put("/log", PROTOCORE_MNT_WRITE, 1u, 40u));
    flash.cut_at = flash.operations + 1u; // the data is on the flash, and the record of it is not
    TEST_ASSERT_FALSE(put("/log", PROTOCORE_MNT_APPEND, 2u, 40u));
    restart();
    has("/log", 1u, 40u);
    TEST_ASSERT_TRUE(put("/log", PROTOCORE_MNT_APPEND, 3u, 40u)); // the flash has old octets behind the end
    TEST_ASSERT_EQUAL_INT(80, fs->size("/log"));
    restart();
    const int h = fs->open("/log", PROTOCORE_MNT_READ);
    TEST_ASSERT_TRUE(fs->seek(h, 40u));
    TEST_ASSERT_EQUAL_INT(40, fs->read(h, text_in, 80u));
    pattern(3u, 40u);
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out, 40u));
    fs->close(h);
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
    TEST_ASSERT_EQUAL_INT(8, fs->read(reader, text_in, 8u)); // a reader sees the file of the last sync
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out + SECTOR - 4u, 8u));
    TEST_ASSERT_TRUE(fs->sync(h));
    TEST_ASSERT_TRUE(fs->seek(reader, SECTOR - 4u));
    TEST_ASSERT_EQUAL_INT(8, fs->read(reader, text_in, 8u));
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, "abcdefgh", 8u));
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

void test_a_shorter_version_gives_its_sectors_back()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 5u, 3u * SECTOR));
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 6u, 20u));
    has("/f", 6u, 20u);
    FlashFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(1u, FlashFsV.usage.used);
    restart();
    has("/f", 6u, 20u);
    FlashFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(1u, FlashFsV.usage.used);
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 0u, 0u));
    FlashFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(0u, FlashFsV.usage.used);
}

static embed_u32 entries(const char *path, char *last)
{
    const int h = fs->opendir(path);
    protocore_mnt_stat stat;
    embed_u32 count = 0u;
    TEST_ASSERT_TRUE(h >= 0);
    while (fs->readdir(h, &stat, last, PROTOCORE_FLASH_FS_NAME_MAX + 1u))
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

static char name_out[PROTOCORE_FLASH_FS_NAME_MAX + 1u];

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
    TEST_ASSERT_FALSE(fs->rmdir("/www/img")); // a cursor is on it
    fs->close(cursor);
    TEST_ASSERT_TRUE(fs->rmdir("/www/img"));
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
    TEST_ASSERT_FALSE(fs->rename("/old", "/open")); // a reader has it
    TEST_ASSERT_FALSE(fs->remove("/open"));
    fs->close(h);
    restart();
    has("/empty/b/f", 9u, 40u);
    has("/old", 10u, SECTOR + 1u);
    TEST_ASSERT_FALSE(fs->exists("/a"));
    FlashFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(4u, FlashFsV.usage.used);
}

void test_the_limits_of_the_tables()
{
    static char path[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = path, .val = 'n', .bytes = EMBED_SIZEOF(path));
    path[0] = '/';
    path[1u + PROTOCORE_FLASH_FS_NAME_MAX] = '\0';
    TEST_ASSERT_TRUE(put(path, PROTOCORE_MNT_WRITE, 1u, 1u));
    restart();
    has(path, 1u, 1u);
    path[1u + PROTOCORE_FLASH_FS_NAME_MAX] = 'n';
    path[2u + PROTOCORE_FLASH_FS_NAME_MAX] = '\0';
    TEST_ASSERT_FALSE(put(path, PROTOCORE_MNT_WRITE, 1u, 1u));
    path[2u + PROTOCORE_FLASH_FS_NAME_MAX] = 'n';
    path[299] = '\0';
    TEST_ASSERT_FALSE(fs->exists(path)); // longer than each path
    TEST_ASSERT_FALSE(fs->exists(EMBED_NULL));

    static char name[4] = "/a";
    embed_u32 made = 1u;
    for (; made < PROTOCORE_FLASH_FS_FILES; made++)
    {
        name[1] = (char)('A' + made); // explicit cast: a letter
        TEST_ASSERT_TRUE(put(name, PROTOCORE_MNT_WRITE, made, 1u));
    }
    TEST_ASSERT_FALSE(fs->mkdir("/more"));
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/more", PROTOCORE_MNT_APPEND));
    TEST_ASSERT_TRUE(fs->remove(name));
    TEST_ASSERT_TRUE(put("/more", PROTOCORE_MNT_APPEND, 3u, 3u));
    has("/more", 3u, 3u);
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
    TEST_ASSERT_FALSE(fs->seek(h[0], (embed_u64)SECTORS * SECTOR + 1u));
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

void test_two_writers_share_the_buffer()
{
    const int a = fs->open("/a", PROTOCORE_MNT_WRITE);
    const int b = fs->open("/b", PROTOCORE_MNT_WRITE);
    for (embed_u32 i = 0u; i < 20u; i++)
    {
        TEST_ASSERT_EQUAL_INT(4, fs->write(a, "aaaa", 4u));
        TEST_ASSERT_EQUAL_INT(4, fs->write(b, "bbbb", 4u));
    }
    fs->close(a);
    fs->close(b);
    restart();
    const int r = fs->open("/a", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(80, fs->read(r, text_in, 200u));
    TEST_ASSERT_EQUAL_UINT32(80u, EMBED_CALL(memor.run, MemoriaCfg, .src = text_in, .bytes = 80u, .val = 'a'));
    fs->close(r);
    const int s = fs->open("/b", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(80, fs->read(s, text_in, 200u));
    TEST_ASSERT_EQUAL_UINT32(80u, EMBED_CALL(memor.run, MemoriaCfg, .src = text_in, .bytes = 80u, .val = 'b'));
    fs->close(s);
}

void test_a_full_flash_keeps_the_files()
{
    TEST_ASSERT_TRUE(put("/keep", PROTOCORE_MNT_WRITE, 1u, SECTOR));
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
    fs->close(h);
    TEST_ASSERT_EQUAL_INT(0, fs->size("/fill")); // the version before the write
    FlashFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(1u, FlashFsV.usage.used);
    has("/keep", 1u, SECTOR);
    TEST_ASSERT_TRUE(put("/after", PROTOCORE_MNT_WRITE, 3u, 2u * SECTOR));
    restart();
    has("/keep", 1u, SECTOR);
    has("/after", 3u, 2u * SECTOR);

    // A write that no flash has room for, and a gap that has none.
    const int big = fs->open("/fill", PROTOCORE_MNT_RDWR);
    TEST_ASSERT_TRUE(fs->seek(big, (embed_u64)SECTORS * SECTOR));
    TEST_ASSERT_EQUAL_INT(-1, fs->write(big, "x", 1u));
    TEST_ASSERT_TRUE(fs->seek(big, 0u));
    TEST_ASSERT_EQUAL_INT(-1, fs->write(big, text_out, SECTORS * SECTOR));
    TEST_ASSERT_TRUE(fs->seek(big, (embed_u64)FlashFsV.usage.sectors * SECTOR - 1u));
    TEST_ASSERT_EQUAL_INT(-1, fs->write(big, "x", 1u));
    fs->close(big);
    has("/keep", 1u, SECTOR);
}

void test_the_log_goes_from_bank_to_bank()
{
    TEST_ASSERT_TRUE(fs->mkdir("/d"));
    TEST_ASSERT_TRUE(put("/d/static", PROTOCORE_MNT_WRITE, 77u, SECTOR + 5u));
    for (embed_u32 i = 0u; i < 500u; i++)
    {
        TEST_ASSERT_TRUE(put("/d/changes", PROTOCORE_MNT_WRITE, i, 100u));
        if (i % 97u == 0u)
        {
            restart();
        }
        has("/d/changes", i, 100u);
    }
    FlashFs.usage(fs_work);
    TEST_ASSERT_TRUE(FlashFsV.usage.commits > 3u);
    has("/d/static", 77u, SECTOR + 5u);
    // The erases go round the data area. A file that never moves has its sectors for itself.
    embed_u32 low = NO_CUT;
    embed_u32 high = 0u;
    for (embed_u32 at = SECTORS - FlashFsV.usage.sectors; at < SECTORS; at++)
    {
        high = flash.erases[at] > high ? flash.erases[at] : high;
        low = flash.erases[at] < low && flash.erases[at] > 1u ? flash.erases[at] : low;
    }
    TEST_ASSERT_TRUE_MESSAGE(high < 500u / 10u, "one sector has too many erases");
    TEST_ASSERT_TRUE_MESSAGE(high - low < 20u, "the erases do not spread");
}

void test_a_bad_sector_goes_out_of_use()
{
    FlashFs.usage(fs_work);
    for (embed_u32 bad = SECTORS - FlashFsV.usage.sectors; bad < SECTORS; bad += 5u)
    {
        flash.bad = bad;
        for (embed_u32 i = 0u; i < SECTORS; i++)
        {
            TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, i, 300u));
            has("/f", i, 300u);
        }
    }
    // A bad sector of the log: the state goes to the other bank.
    flash.bad = NO_SECTOR;
    TEST_ASSERT_TRUE(put("/g", PROTOCORE_MNT_WRITE, 5u, 10u));
}

void test_a_record_that_the_flash_refuses()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 10u));
    // The bank in use takes no more records, and the other one does.
    FlashFs.usage(fs_work);
    const embed_u32 banks = SECTORS - FlashFsV.usage.sectors;
    flash.bad = (FlashFsV.usage.commits % 2u) != 0u ? 0u : banks / 2u;
    TEST_ASSERT_FALSE(fs->mkdir("/d"));
    TEST_ASSERT_TRUE(fs->mkdir("/d"));
    TEST_ASSERT_TRUE(put("/g", PROTOCORE_MNT_WRITE, 2u, 10u));
    TEST_ASSERT_TRUE(fs->remove("/g"));
    restart();
    TEST_ASSERT_TRUE(fs->exists("/d"));
    has("/f", 1u, 10u);
}

void test_a_flash_that_takes_nothing_more()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 10u));
    TEST_ASSERT_TRUE(fs->mkdir("/d"));
    const int h = fs->open("/f", PROTOCORE_MNT_APPEND);
    TEST_ASSERT_EQUAL_INT(1, fs->write(h, "x", 1u));
    flash.dead = EMBED_TRUE;
    TEST_ASSERT_FALSE(fs->sync(h));
    fs->close(h);
    TEST_ASSERT_FALSE(fs->mkdir("/e"));
    TEST_ASSERT_FALSE(fs->rmdir("/d"));
    TEST_ASSERT_EQUAL_INT(-1, fs->open("/f", PROTOCORE_MNT_READ)); // no name can come from the flash
    restart();
    has("/f", 1u, 10u);
    TEST_ASSERT_TRUE(fs->exists("/d"));

    flash.erase_dead = EMBED_TRUE;
    TEST_ASSERT_FALSE(put("/g", PROTOCORE_MNT_WRITE, 1u, 10u)); // no sector is free of old data
    FlashFs.format(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
}

void test_a_flash_that_programs_sixteen_octets()
{
    flash_blank();
    flash.unit = 16u;
    device.unit = 16u;
    FlashFs.format(fs_work);
    fs = FlashFsV.backend;
    TEST_ASSERT_TRUE(FlashFsV.ok);
    for (embed_u32 i = 0u; i < 40u; i++)
    {
        TEST_ASSERT_TRUE(put("/log", PROTOCORE_MNT_APPEND, 1u, 16u + i % 2u));
    }
    restart();
    TEST_ASSERT_EQUAL_INT(20 * 33, fs->size("/log"));
}

void test_what_a_mount_refuses()
{
    flash_blank();
    FlashFs.mount(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
    TEST_ASSERT_TRUE(FlashFsV.blank);
    TEST_ASSERT_NULL(FlashFsV.backend);
    TEST_ASSERT_EQUAL_UINT32(0u, flash.operations);

    flash.cell[5000] = 0u; // the flash has the content of another owner
    FlashFs.mount(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
    TEST_ASSERT_FALSE(FlashFsV.blank);
    TEST_ASSERT_EQUAL_UINT32(0u, flash.operations);
    FlashFs.usage(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);

    FlashFsV.args.device = EMBED_NULL;
    FlashFs.mount(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
    FlashFs.format(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
    FlashFsV.args.device = &device;
    device.sectors = 5u;
    FlashFs.format(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
    device.sectors = SECTORS;
    device.unit = 0u;
    FlashFs.format(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
    device.unit = 3u;
    FlashFs.format(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
    device.unit = 1u;
    device.read = EMBED_NULL;
    FlashFs.format(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
    device.read = model_read;
    device.program = EMBED_NULL;
    FlashFs.format(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
    device.program = model_program;
    device.erase = EMBED_NULL;
    FlashFs.format(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
}

void test_unmount_gives_each_open_file_to_the_flash()
{
    FlashFsV.args.unix_time = EMBED_NULL;
    FlashFs.format(fs_work);
    fs = FlashFsV.backend;
    const int h = fs->open("/f", PROTOCORE_MNT_WRITE);
    pattern(4u, 40u);
    TEST_ASSERT_EQUAL_INT(40, fs->write(h, text_out, 40u));
    FlashFs.unmount(fs_work);
    TEST_ASSERT_TRUE(FlashFsV.ok);
    TEST_ASSERT_NULL(FlashFsV.backend);
    TEST_ASSERT_FALSE(fs->exists("/f")); // a call without a device is safe
    TEST_ASSERT_EQUAL_INT(-1, fs->read(h, text_in, 1u));
    FlashFs.unmount(fs_work);
    restart();
    has("/f", 4u, 40u);
    protocore_mnt_stat stat;
    TEST_ASSERT_TRUE(fs->stat("/f", &stat));
    TEST_ASSERT_EQUAL_UINT32(0u, stat.mtime); // no clock, and thus no date
}

// The unmount closes each file, and it tells of one that the flash did not take.
void test_an_unmount_that_loses_a_file()
{
    const int lost = fs->open("/lost", PROTOCORE_MNT_WRITE);
    const int same = fs->open("/same", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_EQUAL_INT(1, fs->write(lost, "x", 1u));
    TEST_ASSERT_TRUE(same >= 0);
    flash.dead = EMBED_TRUE;
    FlashFs.unmount(fs_work);
    TEST_ASSERT_FALSE(FlashFsV.ok);
    restart();
    TEST_ASSERT_EQUAL_INT(0, fs->size("/lost"));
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
        TEST_ASSERT_TRUE(stat.version > before);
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
    FlashFs.usage(fs_work);
    TEST_ASSERT_TRUE(FlashFsV.usage.commits > 2u);
}

// ---------------------------------------------------------------------------
// The parts of the log and of the sector table
// ---------------------------------------------------------------------------

void test_two_names_with_the_same_hash()
{
    TEST_ASSERT_TRUE(put("/agdg", PROTOCORE_MNT_WRITE, 1u, 11u));
    TEST_ASSERT_FALSE(fs->exists("/baaa"));
    TEST_ASSERT_TRUE(put("/baaa", PROTOCORE_MNT_WRITE, 2u, 22u));
    restart();
    has("/agdg", 1u, 11u);
    has("/baaa", 2u, 22u);
}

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
    flash.cut_at = flash.operations; // the first step of the record does not come to the flash, and it has two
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
    FlashFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(3u, FlashFsV.usage.used);
}

void test_four_bad_sectors_end_a_write()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 10u));
    flash.bad = 2u;
    flash.bad_count = SECTORS;
    TEST_ASSERT_FALSE(put("/f", PROTOCORE_MNT_WRITE, 2u, 10u));
    has("/f", 1u, 10u);
}

// The sector of the file @p path that has its first octet.
static embed_u32 sector_of(const char *path)
{
    embed_u8 first[16];
    const int h = fs->open(path, PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(16, fs->read(h, first, 16u));
    fs->close(h);
    for (embed_u32 at = 2u; at < SECTORS; at++)
    {
        if (protocore_octets_eq(flash.cell + at * SECTOR, first, 16u))
        {
            return at;
        }
    }
    TEST_FAIL_MESSAGE("no sector has the file");
    return 0u;
}

// A sector stops to keep data at its page 3. The pages before it go to another sector, and the file is whole.
void test_a_sector_that_fails_in_the_middle()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 700u));
    flash.bad = sector_of("/f");
    flash.bad_at = 768u;
    // The octets that follow the end go into the same sector first, and that sector has the file of the log.
    const int h = fs->open("/f", PROTOCORE_MNT_APPEND);
    pattern(2u, 2000u);
    TEST_ASSERT_EQUAL_INT(2000, fs->write(h, text_out, 2000u));
    TEST_ASSERT_TRUE(fs->close(h));
    restart();
    const int r = fs->open("/f", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(2700, fs->read(r, text_in, 3000u));
    fs->close(r);
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in + 700, text_out, 2000u));
    pattern(1u, 700u);
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, text_out, 700u));

    // The same in a new sector, with one more bad sector where its pages go first.
    flash.bad = sector_of("/f") + 1u;
    flash.bad_count = 3u;
    flash.bad_at = 512u;
    TEST_ASSERT_TRUE(put("/g", PROTOCORE_MNT_WRITE, 3u, SECTOR));
    has("/g", 3u, SECTOR);
}

// No sector keeps the first pages. The write ends, each later call of the writer fails, and the file stays as it was.
void test_a_writer_that_lost_an_octet()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 300u));
    flash.bad = 2u;
    flash.bad_count = SECTORS;
    flash.bad_at = 256u;
    const int h = fs->open("/f", PROTOCORE_MNT_WRITE);
    const int other = fs->open("/other", PROTOCORE_MNT_WRITE);
    pattern(2u, 600u);
    TEST_ASSERT_TRUE(other >= 0);
    TEST_ASSERT_EQUAL_INT(-1, fs->write(h, text_out, 600u));
    TEST_ASSERT_EQUAL_INT(-1, fs->write(h, text_out, 1u));
    TEST_ASSERT_TRUE(fs->seek(h, 0u));
    TEST_ASSERT_EQUAL_INT(-1, fs->read(h, text_in, 1u));
    TEST_ASSERT_FALSE(fs->sync(h));
    TEST_ASSERT_FALSE(fs->close(h));
    has("/f", 1u, 300u);

    // The octets of one writer are in the page, and another writer sends them out. The first one lost them.
    flash.bad_at = 0u;
    const int late = fs->open("/f", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_EQUAL_INT(5, fs->write(late, text_out, 5u));
    flash.bad_count = 0u;
    TEST_ASSERT_EQUAL_INT(5, fs->write(other, text_out, 5u));
    flash.bad_count = SECTORS;
    TEST_ASSERT_EQUAL_INT(5, fs->write(late, text_out, 5u));
    flash.bad_count = 0u;
    TEST_ASSERT_FALSE(fs->close(other));
    TEST_ASSERT_TRUE(fs->close(late));
    TEST_ASSERT_EQUAL_INT(10, fs->size("/f")); // the flash took each octet of this one
}

// The first page is on the flash. Then no sector takes a copy of it, and the writer lost its place.
void test_a_page_that_no_sector_takes()
{
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 2u * SECTOR));
    const int h = fs->open("/g", PROTOCORE_MNT_WRITE);
    pattern(2u, 600u);
    TEST_ASSERT_EQUAL_INT(300, fs->write(h, text_out, 300u));
    flash.bad = 2u;
    flash.bad_count = SECTORS;
    TEST_ASSERT_EQUAL_INT(-1, fs->write(h, text_out, 300u));
    TEST_ASSERT_FALSE(fs->close(h));

    // The rest of a sector does not go out when the writer goes to the next one.
    const int next = fs->open("/f", PROTOCORE_MNT_RDWR);
    TEST_ASSERT_EQUAL_INT(5, fs->write(next, text_out, 5u));
    TEST_ASSERT_TRUE(fs->seek(next, SECTOR));
    TEST_ASSERT_EQUAL_INT(-1, fs->write(next, text_out, 5u));
    TEST_ASSERT_FALSE(fs->close(next));
    flash.bad_count = 0u;
    has("/f", 1u, 2u * SECTOR);
    TEST_ASSERT_EQUAL_INT(0, fs->size("/g"));
    restart();
    has("/f", 1u, 2u * SECTOR);
}

// A sector fails after its first page, and one read after another fails while another sector takes its place. The file
// is whole, or it stays as it was.
void test_a_read_that_fails_while_a_sector_moves()
{
    for (embed_u32 fail = 0u; fail < 12u; fail++)
    {
        flash_blank();
        FlashFs.format(fs_work);
        fs = FlashFsV.backend;
        TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 40u));
        const int h = fs->open("/f", PROTOCORE_MNT_WRITE);
        pattern(2u, 900u);
        TEST_ASSERT_EQUAL_INT(300, fs->write(h, text_out, 300u));
        flash.bad = 2u; // each sector that has a first page of data, and the next one is good
        while (flash.cell[flash.bad * SECTOR + 256u] != 0xFFu || flash.cell[flash.bad * SECTOR + 255u] != text_out[255])
        {
            flash.bad++;
            TEST_ASSERT_TRUE(flash.bad < SECTORS);
        }
        flash.bad_at = 256u;
        flash.no_read = flash.reads + fail;
        const embed_bool wrote = (embed_bool)(fs->write(h, text_out + 300, 600u) == 600);
        const embed_bool good = (embed_bool)(fs->close(h) && wrote);
        restart();
        has("/f", good ? 2u : 1u, good ? 900u : 40u);
    }
}

// Writes that go back and forward in one sector, with no read and no sync between them.
void test_a_writer_goes_back_in_a_sector()
{
    static embed_u8 want[SECTOR];
    const int h = fs->open("/f", PROTOCORE_MNT_WRITE);
    embed_u32 seed = 7u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = want, .val = 0u, .bytes = SECTOR);
    for (embed_u32 turn = 0u; turn < 3u * SECTORS; turn++) // no sector stays in use after a turn
    {
        seed = seed * 1103515245u + 12345u;
        const embed_u32 at = (seed >> 8u) % 3500u;
        const embed_word count = 1u + (seed >> 20u) % 500u;
        pattern(turn, count);
        TEST_ASSERT_TRUE(fs->seek(h, at));
        TEST_ASSERT_EQUAL_INT(count, fs->write(h, text_out, count));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = want + at, .src = text_out, .bytes = count);
    }
    TEST_ASSERT_TRUE(fs->close(h));
    restart();
    const int r = fs->open("/f", PROTOCORE_MNT_READ);
    const int size = fs->read(r, text_in, EMBED_SIZEOF(text_in));
    fs->close(r);
    TEST_ASSERT_TRUE(size > 3000);
    TEST_ASSERT_TRUE(protocore_octets_eq(text_in, want, (embed_word)size)); // explicit cast: the test above it
    FlashFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(1u, FlashFsV.usage.used);
}

// The log is full to its last octet, and the next record goes into the other bank.
void test_a_log_that_is_full()
{
    for (embed_u32 i = 0u; i < 84u; i++)
    {
        TEST_ASSERT_TRUE(fs->mkdir("/d"));
        TEST_ASSERT_TRUE(fs->rmdir("/d"));
    }
    TEST_ASSERT_TRUE(fs->mkdir("/d"));
    TEST_ASSERT_TRUE(flash.cell[SECTOR - 16u] != 0xFFu);
    restart();
    FlashFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(1u, FlashFsV.usage.commits);
    TEST_ASSERT_TRUE(fs->exists("/d"));
    flash.no_read = flash.reads; // a name does not come from the flash, and the old bank still counts
    TEST_ASSERT_FALSE(fs->mkdir("/e"));
    TEST_ASSERT_TRUE(fs->exists("/d"));
    flash.erase_dead = EMBED_TRUE; // the other bank does not take the state
    TEST_ASSERT_FALSE(fs->mkdir("/e"));
    TEST_ASSERT_FALSE(fs->rmdir("/d"));
    const int h = fs->open("/d/f", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_EQUAL_INT(-1, h);
    flash.erase_dead = EMBED_FALSE;
    TEST_ASSERT_TRUE(fs->mkdir("/e"));
    FlashFs.usage(fs_work);
    TEST_ASSERT_EQUAL_UINT32(2u, FlashFsV.usage.commits);
}

void test_a_format_that_loses_the_power()
{
    for (embed_u32 cut = 0u; cut < 4u; cut++)
    {
        flash.dead = EMBED_FALSE;
        flash.cut_at = flash.operations + cut;
        FlashFs.format(fs_work);
        TEST_ASSERT_FALSE(FlashFsV.ok);
        TEST_ASSERT_NULL(FlashFsV.backend);
    }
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

static embed_u32 record_crc(const embed_u8 *octets, embed_word count)
{
    embed_u32 crc = 0xFFFFFFFFu;
    for (embed_word i = 0u; i < count; i++)
    {
        crc ^= octets[i];
        for (embed_u32 bit = 0u; bit < 8u; bit++)
        {
            crc = (crc >> 1u) ^ ((crc & 1u) != 0u ? 0xEDB88320u : 0u);
        }
    }
    return ~crc;
}

static void record_at(embed_u32 at, Record record)
{
    record.crc = record_crc((const embed_u8 *)&record + 4u, record.bytes - 4u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = flash.cell + at, .src = &record, .bytes = record.bytes);
}

// The mount of a filesystem with one file, and @p record behind its records.
static embed_bool mounts_with(Record record)
{
    flash_blank();
    FlashFs.format(fs_work);
    fs = FlashFsV.backend;
    TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 10u));
    record_at(32u + 32u + 32u, record); // the head of the bank, the name, and the data
    restart();
    return FlashFsV.ok;
}

#define NAME_BODY(len_) {0u, (len_) | 0xFFFF0000u, 0x7A7A7A7Au, 0u}

void test_records_with_wrong_fields()
{
    // The record is good, and thus each refusal below has one cause.
    TEST_ASSERT_TRUE(
        mounts_with((Record){.bytes = 32u, .type = 2u, .node = 1u, .parent = 0x3FFFu, .body = NAME_BODY(2u)}));
    TEST_ASSERT_TRUE(fs->exists("/zz"));
    TEST_ASSERT_TRUE(mounts_with((Record){.bytes = 32u, .type = 2u, .node = 1u, .parent = 5u, .body = NAME_BODY(2u)}));
    TEST_ASSERT_FALSE(
        mounts_with((Record){.bytes = 32u, .type = 2u, .node = 1u, .parent = 16u, .body = NAME_BODY(2u)}));
    TEST_ASSERT_FALSE(
        mounts_with((Record){.bytes = 32u, .type = 2u, .node = 1u, .parent = 0x3FFFu, .body = NAME_BODY(200u)}));
    TEST_ASSERT_FALSE(
        mounts_with((Record){.bytes = 32u, .type = 2u, .node = 1u, .parent = 0x3FFFu, .body = NAME_BODY(9u)}));
    TEST_ASSERT_FALSE(mounts_with((Record){.bytes = 16u, .type = 4u, .node = 16u}));
    TEST_ASSERT_FALSE(mounts_with((Record){.bytes = 16u, .type = 9u, .node = 0u}));

    // The data of a file: no such name, more runs than sectors, more runs than octets, and a run outside of the data.
    TEST_ASSERT_FALSE(mounts_with((Record){.bytes = 32u, .type = 3u, .node = 7u, .size = 0u}));
    TEST_ASSERT_FALSE(mounts_with((Record){.bytes = 32u, .type = 3u, .node = 0u, .parent = 60000u}));
    TEST_ASSERT_FALSE(mounts_with((Record){.bytes = 32u, .type = 3u, .node = 0u, .parent = 2u}));
    TEST_ASSERT_FALSE(mounts_with(
        (Record){.bytes = 32u, .type = 3u, .node = 0u, .parent = 1u, .size = 9u, .body = {0u, 1u, 0x00000000u, 1u}}));
    TEST_ASSERT_FALSE(mounts_with(
        (Record){.bytes = 32u, .type = 3u, .node = 0u, .parent = 1u, .size = 9u, .body = {0u, 1u, 0x00470000u, 2u}}));

    // A length that no record has ends the log, and the state goes to the other bank.
    static const embed_u16 LENGTHS[3] = {0u, 24u, 0xFF00u};
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        flash_blank();
        FlashFs.format(fs_work);
        fs = FlashFsV.backend;
        TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 1u, 10u));
        EMBED_CALL(memor.set, MemoriaCfg, .dst = flash.cell + 96u, .val = 0u, .bytes = 16u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = flash.cell + 100u, .src = &LENGTHS[i], .bytes = 2u);
        restart();
        TEST_ASSERT_TRUE(FlashFsV.ok);
        has("/f", 1u, 10u);
        FlashFs.usage(fs_work);
        TEST_ASSERT_EQUAL_UINT32(2u, FlashFsV.usage.commits);
    }
}

// A size with no sector for its second part. A read stops there, a write does not begin, and the log takes the file on.
void test_a_file_without_one_of_its_sectors()
{
    TEST_ASSERT_TRUE(
        mounts_with((Record){.bytes = 32u, .type = 3u, .node = 0u, .size = 2u * SECTOR, .body = {0u, 0u}}));
    flash.cell[4u * 32u + 16u + 2u] = 0u; // an octet behind the log, and the next mount writes the other bank
    restart();
    TEST_ASSERT_TRUE(FlashFsV.ok);
    int h = fs->open("/f", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(SECTOR, fs->read(h, text_in, EMBED_SIZEOF(text_in)));
    TEST_ASSERT_EQUAL_INT(-1, fs->read(h, text_in, 1u));
    fs->close(h);
    h = fs->open("/f", PROTOCORE_MNT_APPEND);
    TEST_ASSERT_TRUE(fs->seek(h, 0u));
    TEST_ASSERT_EQUAL_INT(1, fs->write(h, "x", 1u)); // the end is the first octet of a third sector
    fs->close(h);
    h = fs->open("/f", PROTOCORE_MNT_RDWR);
    TEST_ASSERT_TRUE(fs->seek(h, SECTOR + 4u));
    TEST_ASSERT_EQUAL_INT(-1, fs->write(h, "x", 1u));
    fs->close(h);
}

void test_heads_of_a_bank_with_wrong_fields()
{
    static const Record HEADS[4] = {
        {.bytes = 32u, .type = 4u, .body = {0x31534650u, SECTORS, 9u, 0u}},      // another type
        {.bytes = 16u, .type = 1u},                                              // no body
        {.bytes = 32u, .type = 1u, .body = {0x31534651u, SECTORS, 9u, 0u}},      // another format
        {.bytes = 32u, .type = 1u, .body = {0x31534650u, SECTORS - 1u, 9u, 0u}}, // a flash of another size
    };
    for (embed_u32 i = 0u; i < 4u; i++)
    {
        flash_blank();
        record_at(0u, HEADS[i]);
        restart();
        TEST_ASSERT_FALSE(FlashFsV.ok);
        TEST_ASSERT_FALSE(FlashFsV.blank);
    }
}

// ---------------------------------------------------------------------------
// Each read fails, one after the other
// ---------------------------------------------------------------------------

static embed_u32 flash_sum(void)
{
    embed_u32 sum = 0u;
    for (embed_word i = 0u; i < 2u * SECTOR; i++)
    {
        sum = sum * 31u + flash.cell[i];
    }
    return sum;
}

// A read that fails in a mount stops the mount. The log stays as it was, and thus the next mount has each file.
void test_a_read_that_fails_in_a_mount()
{
    TEST_ASSERT_TRUE(fs->mkdir("/d"));
    TEST_ASSERT_TRUE(put("/d/a", PROTOCORE_MNT_WRITE, 1u, SECTOR + 9u));
    TEST_ASSERT_TRUE(put("/b", PROTOCORE_MNT_WRITE, 2u, 9u));
    TEST_ASSERT_TRUE(put("/b", PROTOCORE_MNT_APPEND, 3u, 9u));
    flash.reads = 0u;
    restart();
    const embed_u32 reads = flash.reads;
    const embed_u32 before = flash_sum();
    for (embed_u32 fail = 0u; fail < reads; fail++)
    {
        flash.reads = 0u;
        flash.no_read = fail;
        FlashFs.mount(fs_work);
        TEST_ASSERT_FALSE_MESSAGE(FlashFsV.ok, "a mount without all of its log");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(before, flash_sum(), "the mount changed the log");
        restart();
        TEST_ASSERT_TRUE(FlashFsV.ok);
        has("/d/a", 1u, SECTOR + 9u);
        TEST_ASSERT_EQUAL_INT(18, fs->size("/b"));
    }
}

static embed_u32 names_in_root(void)
{
    protocore_mnt_stat stat;
    embed_u32 count = 0u;
    const int h = fs->opendir("/");
    while (fs->readdir(h, &stat, name_out, EMBED_SIZEOF(name_out)))
    {
        count++;
    }
    fs->close(h);
    return count;
}

// The same in a running filesystem. No name comes two times, and each file is as it was or as the call makes it.
void test_a_read_that_fails_in_a_call()
{
    embed_u32 reads = NO_CUT;
    for (embed_u32 fail = 0u; fail < reads; fail++)
    {
        flash_blank();
        FlashFs.format(fs_work);
        fs = FlashFsV.backend;
        TEST_ASSERT_TRUE(put("/keep", PROTOCORE_MNT_WRITE, 1u, 30u));
        TEST_ASSERT_TRUE(put("/f", PROTOCORE_MNT_WRITE, 2u, 2u * SECTOR));
        flash.reads = 0u;
        flash.no_read = fail;
        (void)put("/f", PROTOCORE_MNT_RDWR, 3u, 9u);
        (void)put("/keep", PROTOCORE_MNT_APPEND, 1u, 0u);
        (void)fs->mkdir("/d");
        const int h = fs->open("/f", PROTOCORE_MNT_READ);
        (void)fs->read(h, text_in, EMBED_SIZEOF(text_in));
        fs->close(h);
        (void)names_in_root();
        (void)fs->rename("/f", "/d/f");
        reads = flash.no_read < flash.reads ? flash.reads : fail;
        restart();
        TEST_ASSERT_TRUE(FlashFsV.ok);
        has("/keep", 1u, 30u);
        TEST_ASSERT_TRUE(fs->exists("/f") != fs->exists("/d/f"));
        TEST_ASSERT_TRUE(names_in_root() <= 3u);
    }
    TEST_ASSERT_TRUE(reads > 20u);
}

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
    FlashFs.format(fs_work);
    fs = FlashFsV.backend;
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
    FlashFs.usage(fs_work);
    TEST_ASSERT_TRUE_MESSAGE(FlashFsV.usage.commits > 1u, "the log must change its bank in this test");
    const embed_u32 operations = flash.operations;
    TEST_ASSERT_TRUE(operations > 300u);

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
            // The power goes off one more time, while the mount makes the log good.
            begin_again();
            flash.cut_at = cut;
            for (embed_u32 again = 0u; again < step; again++)
            {
                change(again);
            }
            flash.dead = EMBED_FALSE;
            flash.cut_at = flash.operations + cut % 5u;
            FlashFs.mount(fs_work);
            restart();
        }
        TEST_ASSERT_TRUE_MESSAGE(FlashFsV.ok, "the filesystem does not mount after a loss of power");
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
