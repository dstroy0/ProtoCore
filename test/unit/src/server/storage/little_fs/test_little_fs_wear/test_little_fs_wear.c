// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The LittleFS filesystem on a small flash that wears out fast: a pair goes to new blocks after 7 rewrites. Each case
// makes changes from a list of random numbers that is the same in each run. For each change, the power goes off at each
// step, and single reads fail. The files are then those before the change or those after it.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "server/storage/little_fs/little_fs.h"
#include "server/storage/little_fs/little_fs_store/little_fs_store.h"
#include "server/storage/little_fs/little_fs_tag/little_fs_tag.h"
#include "shared/octets/octets.h"

#include <unity.h>

#define BLOCK 512u
#define BLOCKS 96u
#define UNIT 16u
#define NEVER 0xFFFFFFFFu
#define PATH_ROOM 64u

typedef struct
{
    embed_u8 cell[BLOCKS * BLOCK];
    embed_u32 steps; // the programs and the erases
    embed_u32 cut_at;
    embed_u32 reads;
    embed_u32 no_read;
    embed_u32 bad_each; // each block with a number that this one divides is bad, or 0
    embed_bool dead;
    embed_bool wrong;
} Flash;
static Flash flash;
static embed_u8 image_before[BLOCKS * BLOCK];
static embed_u8 image_after[BLOCKS * BLOCK];

static embed_u8 fs_work[16];
static const protocore_mnt_backend *fs;
static LittleFsDevice device;
static embed_u32 random_now;

static embed_bool model_read(void *ctx, embed_u32 block, embed_u32 at, void *dst, embed_word bytes)
{
    (void)ctx;
    const embed_u32 number = flash.reads;
    flash.reads++;
    if (flash.dead || number == flash.no_read || block >= device.block_count || at + bytes > BLOCK)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = flash.cell + block * BLOCK + at, .bytes = bytes);
    return EMBED_TRUE;
}

// Count a step, and give how many of its @p bytes come to the flash.
static embed_word model_step(embed_word bytes)
{
    const embed_u32 number = flash.steps;
    flash.steps++;
    if (number != flash.cut_at)
    {
        return bytes;
    }
    flash.dead = EMBED_TRUE;
    return (bytes * (number % 4u)) / 3u;
}

static embed_bool model_program(void *ctx, embed_u32 block, embed_u32 at, const void *src, embed_word bytes)
{
    (void)ctx;
    const embed_u8 *const from = (const embed_u8 *)src;
    embed_u8 *const to = flash.cell + block * BLOCK + at;
    if (flash.dead)
    {
        return EMBED_FALSE;
    }
    flash.wrong =
        (embed_bool)(flash.wrong || at % UNIT != 0u || bytes % UNIT != 0u || at + bytes > BLOCK || block >= BLOCKS);
    if (flash.wrong)
    {
        return EMBED_FALSE;
    }
    const embed_word count = model_step(bytes);
    for (embed_word i = 0u; i < count; i++)
    {
        flash.wrong = (embed_bool)(flash.wrong || (from[i] & ~to[i]) != 0u);
        to[i] &= from[i];
    }
    if (flash.bad_each != 0u && block > 1u && block % flash.bad_each == 0u)
    {
        to[0] = (embed_u8)(to[0] ^ 1u); // explicit cast: the octet keeps its 8 bits
    }
    return (embed_bool)!flash.dead;
}

static embed_bool model_erase(void *ctx, embed_u32 block)
{
    (void)ctx;
    flash.wrong = (embed_bool)(flash.wrong || block >= BLOCKS);
    if (flash.dead || flash.wrong)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = flash.cell + block * BLOCK, .val = 0xFFu, .bytes = model_step(BLOCK));
    return (embed_bool)!flash.dead;
}

// The die starts again, with the power on.
static void restart(void)
{
    flash.dead = EMBED_FALSE;
    flash.cut_at = NEVER;
    flash.no_read = NEVER;
    LittleFs.mount(fs_work);
    fs = LittleFsV.backend;
}

static void restart_from(const embed_u8 *image)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = flash.cell, .src = image, .bytes = EMBED_SIZEOF(flash.cell));
    restart();
    TEST_ASSERT_TRUE(LittleFsV.ok);
    flash.steps = 0u;
    flash.reads = 0u;
}

static void keep(embed_u8 *image)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = image, .src = flash.cell, .bytes = EMBED_SIZEOF(flash.cell));
}

void setUp()
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &flash, .val = 0u, .bytes = EMBED_SIZEOF(flash));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = flash.cell, .val = 0xFFu, .bytes = EMBED_SIZEOF(flash.cell));
    flash.cut_at = NEVER;
    flash.no_read = NEVER;
    device = (LittleFsDevice){.read = model_read,
                              .program = model_program,
                              .erase = model_erase,
                              .block_size = BLOCK,
                              .block_count = BLOCKS,
                              .program_size = UNIT};
    LittleFsV.args.device = &device;
    LittleFsV.args.unix_time = EMBED_NULL;
    LittleFs.format(fs_work);
    TEST_ASSERT_TRUE(LittleFsV.ok);
    fs = LittleFsV.backend;
    random_now = 1u;
}

void tearDown()
{
    TEST_ASSERT_FALSE_MESSAGE(flash.wrong, "a program is not good for a NOR flash");
}

static embed_u32 any(embed_u32 count)
{
    random_now = random_now * 1664525u + 1013904223u;
    return (random_now >> 12u) % count;
}

// ---------------------------------------------------------------------------
// The files as one number
// ---------------------------------------------------------------------------

static embed_u32 fold(embed_u32 sum, embed_u32 value)
{
    return (sum ^ value) * 16777619u;
}

static embed_u8 octets[2048];

// The sum of the directory whose path has @p base octets. EMBED_FALSE in @c *whole says that a call failed.
static embed_u32 content_of(char *path, embed_word base, embed_bool *whole)
{
    protocore_mnt_stat stat;
    embed_u32 sum = 1u;
    const int list = fs->opendir(base == 0u ? "/" : path);
    *whole = (embed_bool)(*whole && list >= 0);
    path[base] = '/';
    while (list >= 0 && fs->readdir(list, &stat, path + base + 1u, PATH_ROOM - base - 1u))
    {
        const embed_word end = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PATH_ROOM);
        embed_u32 one = 2166136261u;
        for (embed_word i = base; i < end; i++)
        {
            one = fold(one, (embed_u8)path[i]); // explicit cast: a char can have a sign
        }
        if (stat.is_dir)
        {
            one = fold(one, content_of(path, end, whole));
            path[end] = '\0';
        }
        else
        {
            const int file = fs->open(path, PROTOCORE_MNT_READ);
            const int count = fs->read(file, octets, EMBED_SIZEOF(octets));
            *whole = (embed_bool)(*whole && file >= 0 && count >= 0 && (embed_u32)count == (embed_u32)stat.size);
            for (int i = 0; i < count; i++)
            {
                one = fold(one, octets[i]);
            }
            (void)fs->close(file);
        }
        sum += one; // the order of the names changes nothing
    }
    (void)fs->close(list);
    path[base] = '\0';
    return sum;
}

static embed_u32 content(void)
{
    static char path[PATH_ROOM];
    embed_bool whole = EMBED_TRUE;
    path[0] = '\0';
    const embed_u32 sum = content_of(path, 0u, &whole);
    TEST_ASSERT_TRUE_MESSAGE(whole, "a file or a directory does not read");
    return sum;
}

// ---------------------------------------------------------------------------
// The changes
// ---------------------------------------------------------------------------

typedef enum
{
    CHANGE_MAKE = 0,
    CHANGE_WRITE = 1,
    CHANGE_APPEND = 2,
    CHANGE_MIDDLE = 3,
    CHANGE_MKDIR = 4,
    CHANGE_REMOVE = 5,
    CHANGE_RENAME = 6
} ChangeKind;

typedef struct
{
    char path[PATH_ROOM];
    char to[PATH_ROOM];
    embed_u32 size;
    embed_u8 seed;
    ChangeKind kind;
} Change;

static const char *const DIRS[] = {"", "/d0", "/d1", "/d0/e0", "/d0/e1", "/d1/e0"};

// A path of a file or of a directory. @p names is the count of the file names of a directory.
static void any_path(char *path, embed_u32 names, embed_bool is_dir)
{
    const embed_u32 number = any(names);
    const char *const dir = DIRS[any(is_dir ? 3u : 6u)];
    const embed_word base = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = dir, .cap = PATH_ROOM);
    static const char LONG[] = "_with_a_long_name";
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path, .src = dir, .bytes = base);
    path[base] = '/';
    path[base + 1u] = is_dir ? (base == 0u ? 'd' : 'e') : 'f';
    const embed_u32 shown = is_dir ? number % 2u : number;
    // Explicit casts: a digit
    path[base + 2u] = (char)('0' + (shown / 10u) % 10u);
    path[base + 3u] = (char)('0' + shown % 10u);
    if (is_dir)
    {
        path[base + 2u] = path[base + 3u];
        path[base + 3u] = '\0';
        return;
    }
    path[base + 4u] = '\0';
    if (number % 5u == 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path + base + 4u, .src = LONG, .bytes = EMBED_SIZEOF(LONG));
    }
}

static void any_change(Change *change, embed_u32 names)
{
    static const embed_u8 KINDS[] = {CHANGE_MAKE,   CHANGE_MAKE,   CHANGE_WRITE, CHANGE_WRITE,
                                     CHANGE_APPEND, CHANGE_MIDDLE, CHANGE_MKDIR, CHANGE_REMOVE,
                                     CHANGE_REMOVE, CHANGE_RENAME, CHANGE_RENAME};
    change->kind = (ChangeKind)KINDS[any(EMBED_SIZEOF(KINDS))];
    const embed_bool is_dir =
        (embed_bool)(change->kind == CHANGE_MKDIR || (change->kind > CHANGE_MKDIR && any(3u) == 0u));
    any_path(change->path, names, is_dir);
    any_path(change->to, names, is_dir);
    change->size = any(4u) == 0u ? any(1500u) : any(90u);
    change->seed = (embed_u8)any(256u); // explicit cast: below 256
    if (change->kind <= CHANGE_MIDDLE)
    {
        // A file that is not there gets its name first
        const embed_bool there = fs->exists(change->path);
        change->kind = !there ? CHANGE_MAKE : change->kind == CHANGE_MAKE ? CHANGE_WRITE : change->kind;
    }
}

// Make the change. A loss of power leaves the files as they were before it, or as they are after it.
static embed_bool change_make(const Change *change)
{
    const embed_u8 seed = change->seed;
    static embed_u8 data[1500];
    for (embed_u32 i = 0u; i < change->size; i++)
    {
        data[i] = (embed_u8)(seed + i * 7u + (i >> 8u)); // explicit cast keeps 8 bits of the pattern
    }
    if (change->kind == CHANGE_MKDIR)
    {
        return fs->mkdir(change->path);
    }
    if (change->kind == CHANGE_REMOVE)
    {
        return (embed_bool)(fs->remove(change->path) || fs->rmdir(change->path));
    }
    if (change->kind == CHANGE_RENAME)
    {
        return fs->rename(change->path, change->to);
    }
    // A new file gets its name first and its octets at the close. These are two changes, and thus two kinds
    const int mode = change->kind == CHANGE_WRITE    ? PROTOCORE_MNT_WRITE
                     : change->kind == CHANGE_MIDDLE ? PROTOCORE_MNT_RDWR
                                                     : PROTOCORE_MNT_APPEND;
    const int file = fs->open(change->path, mode);
    if (file < 0 || change->kind == CHANGE_MAKE)
    {
        return (embed_bool)(file >= 0 && fs->close(file));
    }
    embed_bool good = (embed_bool)(change->kind != CHANGE_MIDDLE || fs->seek(file, seed));
    good = (embed_bool)(good && fs->write(file, data, change->size) == (int)change->size); // explicit cast: below 1500
    return (embed_bool)(fs->close(file) && good);
}

// A change that leaves nothing behind. It repairs what the loss of power left.
static embed_bool nothing_changes(void)
{
    return (embed_bool)(fs->mkdir("/zz") && fs->rmdir("/zz"));
}

static embed_u32 used(void)
{
    LittleFs.usage(fs_work);
    TEST_ASSERT_TRUE(LittleFsV.ok);
    return LittleFsV.used;
}

static void is_one_of(embed_u32 now, embed_u32 before, embed_u32 after, embed_u32 turn, const char *what)
{
    if (now != before && now != after)
    {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(NEVER, turn, what);
    }
}

// Make @p change, and give its steps. Then make it again with each fault. The flash has the change at the end.
//
// A change with less than @p steps_least steps runs with no fault. EMBED_FALSE says that the filesystem refused it.
static embed_bool faults(const Change *change, embed_u32 turn, embed_u32 reads_each, embed_u32 steps_least)
{
    keep(image_before);
    restart_from(image_before);
    const embed_u32 before = content();
    flash.steps = 0u;
    flash.reads = 0u;
    const embed_bool made = change_make(change);
    const embed_u32 steps = flash.steps;
    const embed_u32 reads = flash.reads;
    const embed_u32 after = content();
    TEST_ASSERT_TRUE_MESSAGE(made || before == after, "a change that fails changes nothing");
    if (!made || steps < steps_least)
    {
        return made;
    }
    keep(image_after);
    for (embed_u32 cut = 0u; cut < steps; cut++)
    {
        restart_from(image_before);
        flash.cut_at = cut;
        (void)change_make(change);
        restart();
        TEST_ASSERT_TRUE_MESSAGE(LittleFsV.ok, "no mount after a loss of power");
        const embed_u32 now = content();
        is_one_of(now, before, after, turn, "a loss of power gives other files");
        // The power goes off in the repair too
        flash.steps = 0u;
        flash.cut_at = any(12u);
        (void)nothing_changes();
        restart();
        TEST_ASSERT_TRUE(LittleFsV.ok);
        (void)fs->rmdir("/zz");
        is_one_of(content(), now, now, turn, "a loss of power in the repair gives other files");
        TEST_ASSERT_TRUE_MESSAGE(nothing_changes(), "the repair does not end");
        restart();
        is_one_of(content(), now, now, turn, "the repair gives other files");
    }
    for (embed_u32 read = any(reads_each); read < reads; read += reads_each)
    {
        restart_from(image_before);
        flash.no_read = read;
        (void)change_make(change);
        const embed_u32 now = content();
        is_one_of(now, before, after, turn, "a read that fails gives other files");
        TEST_ASSERT_TRUE(nothing_changes());
        restart();
        is_one_of(content(), now, now, turn, "a read that fails leaves other files behind");
    }
    restart_from(image_after);
    return EMBED_TRUE;
}

// Make @p turns changes that the filesystem takes. A change that it refuses is no turn.
static void sweep(embed_u32 turns, embed_u32 names, embed_u32 reads_each)
{
    static Change change;
    embed_u32 turn = 0u;
    for (embed_u32 tries = 0u; turn < turns; tries++)
    {
        TEST_ASSERT_TRUE_MESSAGE(tries < turns * 30u, "most changes do nothing");
        any_change(&change, names);
        turn += faults(&change, turn, reads_each, 0u);
    }
}

void test_few_files_and_many_rewrites()
{
    sweep(60u, 3u, 13u);
}

void test_directories_that_split()
{
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        static const char *const FIRST[3] = {"/d0", "/d1", "/d0/e0"};
        TEST_ASSERT_TRUE(fs->mkdir(FIRST[i]));
    }
    sweep(70u, 40u, 29u);
}

void test_a_flash_with_bad_blocks()
{
    flash.bad_each = 9u;
    sweep(40u, 6u, 29u);
}

// Each block comes back when its file goes. A leak ends in a full flash.
void test_no_block_is_lost()
{
    static Change change;
    for (embed_u32 turn = 0u; turn < 600u; turn++)
    {
        any_change(&change, 8u);
        if (turn % 7u == 0u)
        {
            flash.steps = 0u;
            flash.cut_at = any(10u);
        }
        (void)change_make(&change);
        restart();
        TEST_ASSERT_TRUE(LittleFsV.ok);
    }
    for (embed_u32 pass = 0u; pass < 3u; pass++)
    {
        for (embed_u32 dir = 0u; dir < EMBED_SIZEOF(DIRS) / EMBED_SIZEOF(DIRS[0]); dir++)
        {
            char path[PATH_ROOM];
            char name[PATH_ROOM];
            protocore_mnt_stat stat;
            const embed_word base = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = DIRS[dir], .cap = PATH_ROOM);
            const int list = fs->opendir(dir == 0u ? "/" : DIRS[dir]);
            while (list >= 0 && fs->readdir(list, &stat, name, PATH_ROOM))
            {
                const embed_word length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = PATH_ROOM);
                TEST_ASSERT_TRUE(base + length + 2u <= PATH_ROOM);
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path, .src = DIRS[dir], .bytes = base);
                path[base] = '/';
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path + base + 1u, .src = name, .bytes = length + 1u);
                (void)(stat.is_dir ? fs->rmdir(path) : fs->remove(path));
            }
            (void)fs->close(list);
        }
    }
    char path[PATH_ROOM] = "";
    embed_bool whole = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT32(1u, content_of(path, 0u, &whole)); // no name is there
    TEST_ASSERT_TRUE(used() <= 4u);                             // the superblock, and a root that moved
}

static embed_u8 pair_cell[PROTOCORE_LITTLE_FS_CELL(BLOCK)];
static embed_u8 pair_draft[PROTOCORE_LITTLE_FS_DRAFT(BLOCK)];

// Another writer makes a filesystem of version 2.0. A mount leaves it so, and the first change makes it version 2.1.
void test_a_filesystem_of_version_2_0()
{
    static const embed_u8 SUPER[24] = {0u,   0u, 2u, 0u, 0u,    2u,    0u,    0u,    BLOCKS, 0u, 0u, 0u,
                                       255u, 0u, 0u, 0u, 0xFFu, 0xFFu, 0xFFu, 0x7Fu, 0xFEu,  3u, 0u, 0u};
    LittleFsPair pair = {0};
    LittleFsCommit commit = {.device = &device, .cell = pair_cell, .draft = pair_draft, .pair = &pair};
    TEST_ASSERT_TRUE(EMBED_CALL(LittleFsPairs.fetch, LittleFsPairCfg, .device = &device, .cell = pair_cell,
                                .pair = &pair, .first = 0u, .second = 1u));
    commit.good_end = pair.end;
    TEST_ASSERT_TRUE(EMBED_CALL(LittleFsCommits.add, LittleFsCommitCfg, .commit = &commit,
                                .type = PROTOCORE_LITTLE_FS_INLINE, .id = 0u, .length = EMBED_SIZEOF(SUPER),
                                .data = SUPER));
    TEST_ASSERT_TRUE(EMBED_CALL(LittleFsCommits.append, LittleFsCommitCfg, .commit = &commit));
    keep(image_before);
    restart_from(image_before);
    TEST_ASSERT_TRUE(nothing_changes());
    const embed_u32 steps = flash.steps;
    for (embed_u32 cut = 0u; cut < steps; cut++)
    {
        restart_from(image_before);
        flash.cut_at = cut;
        (void)nothing_changes();
        restart();
        TEST_ASSERT_TRUE(LittleFsV.ok);
        (void)fs->rmdir("/zz");
        TEST_ASSERT_TRUE(nothing_changes());
    }
    LittleFsTag tag = {0};
    TEST_ASSERT_TRUE(EMBED_CALL(LittleFsPairs.fetch, LittleFsPairCfg, .device = &device, .cell = pair_cell,
                                .pair = &pair, .first = 0u, .second = 1u));
    TEST_ASSERT_TRUE(EMBED_CALL(LittleFsPairs.newest, LittleFsPairCfg, .cell = pair_cell, .pair = &pair,
                                .mask = PROTOCORE_LITTLE_FS_WHOLE, .type = PROTOCORE_LITTLE_FS_INLINE, .id = 0u,
                                .found = &tag));
    TEST_ASSERT_EQUAL_UINT8(1u, pair_cell[tag.at]); // the version is 2.1
    TEST_ASSERT_EQUAL_UINT8(2u, pair_cell[tag.at + 2u]);
}

// Another writer can keep a file in its directory that is longer than the buffer of a handle.
void test_a_small_file_that_is_longer_than_the_buffer()
{
    static LittleFsStore store;
    static embed_u8 data[PROTOCORE_LITTLE_FS_BUFFER + 40u];
    for (embed_u32 i = 0u; i < EMBED_SIZEOF(data); i++)
    {
        data[i] = (embed_u8)(i * 5u + 1u); // explicit cast keeps 8 bits of the pattern
    }
    store = (LittleFsStore){.tree = {.device = &device, .cell = pair_cell}, .commit = {.draft = pair_draft}};
    TEST_ASSERT_TRUE(EMBED_CALL(LittleFsStores.mount, LittleFsStoreCfg, .store = &store));
    TEST_ASSERT_TRUE(EMBED_CALL(LittleFsStores.put, LittleFsStoreCfg, .store = &store, .path = "/other",
                                .type = PROTOCORE_LITTLE_FS_INLINE, .length = EMBED_SIZEOF(data), .data = data));
    restart();
    const int reader = fs->open("/other", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(100, fs->read(reader, octets, 100u));
    TEST_ASSERT_TRUE(protocore_octets_eq(octets, data, 100u));

    const int writer = fs->open("/other", PROTOCORE_MNT_APPEND);
    TEST_ASSERT_EQUAL_INT(3, fs->write(writer, "end", 3u));
    TEST_ASSERT_TRUE(fs->close(writer));
    // The directory alone had the content of the reader, and the write took it away
    TEST_ASSERT_EQUAL_INT(-1, fs->read(reader, octets, 100u));
    (void)fs->close(reader);
    restart();
    const int again = fs->open("/other", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(EMBED_SIZEOF(data) + 3u, fs->read(again, octets, EMBED_SIZEOF(octets)));
    TEST_ASSERT_TRUE(protocore_octets_eq(octets, data, EMBED_SIZEOF(data)));
    TEST_ASSERT_TRUE(protocore_octets_eq(octets + EMBED_SIZEOF(data), "end", 3u));
    TEST_ASSERT_TRUE(fs->close(again));
}

// One file changes again and again. Its directory moves to new blocks, and then the directory above moves, and the
// root. The faults come to each change that moves a pair.
static void wear(const char *path, embed_u32 turns)
{
    static Change change;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = change.path, .src = path, .bytes = PATH_ROOM / 2u);
    for (embed_u32 turn = 0u; turn < turns; turn++)
    {
        change.kind = fs->exists(path) ? CHANGE_WRITE : CHANGE_MAKE;
        change.size = 150u;
        change.seed = (embed_u8)turn; // explicit cast keeps 8 bits
        TEST_ASSERT_TRUE(faults(&change, turn, 7u, 5u));
    }
}

void test_a_root_that_wears_out()
{
    static const char PATH[PATH_ROOM] = "/f";
    TEST_ASSERT_TRUE(fs->mkdir("/d0"));
    wear(PATH, 260u);
}

void test_a_directory_that_wears_out()
{
    static const char PATH[PATH_ROOM] = "/d0/e0/f";
    TEST_ASSERT_TRUE(fs->mkdir("/d0"));
    TEST_ASSERT_TRUE(fs->mkdir("/d0/e0"));
    TEST_ASSERT_TRUE(fs->mkdir("/d1"));
    wear(PATH, 260u);
}

// Read all that is there, with no demand on it. @p depth bounds the directories.
static void look(char *path, embed_word base, embed_u32 depth)
{
    protocore_mnt_stat stat;
    const int list = fs->opendir(base == 0u ? "/" : path);
    path[base] = '/';
    for (embed_u32 names = 0u; names < 40u && list >= 0; names++)
    {
        if (!fs->readdir(list, &stat, path + base + 1u, PATH_ROOM - base - 1u))
        {
            break;
        }
        if (stat.is_dir && depth < 3u)
        {
            look(path, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = path, .cap = PATH_ROOM), depth + 1u);
            continue;
        }
        const int file = fs->open(path, PROTOCORE_MNT_READ);
        (void)fs->read(file, octets, EMBED_SIZEOF(octets));
        (void)fs->close(file);
    }
    (void)fs->close(list);
    path[base] = '\0';
}

// A writer with a fault puts a tag with wrong data behind a good log, and its CRC is good. No call goes outside of the
// flash, and each call ends.
void test_wrong_data_with_a_good_crc()
{
    static const embed_u16 TYPES[] = {
        PROTOCORE_LITTLE_FS_FILE,   PROTOCORE_LITTLE_FS_DIR,    PROTOCORE_LITTLE_FS_SUPER,
        PROTOCORE_LITTLE_FS_STRUCT, PROTOCORE_LITTLE_FS_STRUCT, PROTOCORE_LITTLE_FS_INLINE,
        PROTOCORE_LITTLE_FS_CTZ,    PROTOCORE_LITTLE_FS_CTZ,    PROTOCORE_LITTLE_FS_CREATE,
        PROTOCORE_LITTLE_FS_DELETE, PROTOCORE_LITTLE_FS_TAIL,   PROTOCORE_LITTLE_FS_TAIL + 1u,
        PROTOCORE_LITTLE_FS_MOVE};
    static Change change;
    static char path[PATH_ROOM];
    for (embed_u32 turn = 0u; turn < 60u; turn++)
    {
        any_change(&change, 6u);
        (void)change_make(&change);
    }
    keep(image_before);
    for (embed_u32 turn = 0u; turn < 1500u; turn++)
    {
        restart_from(image_before);
        LittleFsPair pair = {.tail = {0u, 1u}};
        LittleFsCommit commit = {.device = &device, .cell = pair_cell, .draft = pair_draft, .pair = &pair};
        for (embed_u32 steps = any(6u) + 1u; steps != 0u && pair.tail[0] != PROTOCORE_LITTLE_FS_NO_BLOCK; steps--)
        {
            TEST_ASSERT_TRUE(EMBED_CALL(LittleFsPairs.fetch, LittleFsPairCfg, .device = &device, .cell = pair_cell,
                                        .pair = &pair, .first = pair.tail[0], .second = pair.tail[1]));
        }
        commit.good_end = pair.end;
        embed_u8 data[24] = {0};
        for (embed_u32 at = 0u; at < EMBED_SIZEOF(data); at += 4u)
        {
            data[at] = (embed_u8)any(BLOCKS + 4u);                  // explicit casts keep 8 bits
            data[at + 1u] = (embed_u8)(any(8u) == 0u ? 0xFFu : 0u); // some numbers are no block
            data[at + 3u] = (embed_u8)(any(8u) == 0u ? 0x80u : 0u);
        }
        const embed_u16 type = TYPES[any(EMBED_SIZEOF(TYPES) / EMBED_SIZEOF(TYPES[0]))];
        const embed_bool of_pair = (embed_bool)(type >= PROTOCORE_LITTLE_FS_TAIL);
        // Explicit casts: an id has 10 bits, and a length is 24 at most
        const embed_u16 id = of_pair ? PROTOCORE_LITTLE_FS_NO_ID : (embed_u16)any((embed_u32)pair.count + 1u);
        const embed_u16 length = type == PROTOCORE_LITTLE_FS_MOVE ? 12u
                                 : (type & PROTOCORE_LITTLE_FS_CREATE) == PROTOCORE_LITTLE_FS_CREATE
                                     ? 0u
                                     : (embed_u16)(any(4u) == 0u ? any(25u) : 8u);
        if (EMBED_CALL(LittleFsCommits.add, LittleFsCommitCfg, .commit = &commit, .type = type, .id = id,
                       .length = length, .data = data))
        {
            (void)EMBED_CALL(LittleFsCommits.append, LittleFsCommitCfg, .commit = &commit);
        }
        restart();
        if (!LittleFsV.ok)
        {
            continue;
        }
        path[0] = '\0';
        look(path, 0u, 0u);
        for (embed_u32 more = 0u; more < 3u; more++)
        {
            any_change(&change, 6u);
            (void)change_make(&change);
        }
        LittleFs.usage(fs_work);
        TEST_ASSERT_FALSE(flash.wrong);
    }
}
