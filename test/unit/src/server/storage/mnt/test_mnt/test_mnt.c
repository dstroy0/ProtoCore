// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"
#include "server/storage/filesystem/filesystem.h"
#include "server/storage/mnt_ram/mnt_ram.h"

#include <unity.h>

static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

static int s_root;

void setUp()
{
    const protocore_mnt_backend *mnt_ram_backend = MntRam.backend(mnt_work);
    MntV.args.backend = mnt_ram_backend;
    Mnt.mount(mnt_work);
    MntRam.format(mnt_work);
    Fs.mount = "/";
    Fs.begin(protocore_filesystem_span());
    s_root = Fs.i32;
}
void tearDown()
{
}

// A root names a directory of the store, and the bind makes it, with each directory above it. Thus a stat of the root
// finds a directory, and a listing of it opens, before any file is in it. The "ls /" of an SFTP client asks for that.
// The roots of the suite stay bound from case to case, and so this case binds a name that a later case binds too.
void test_a_bound_root_is_a_directory_of_the_store()
{
    Fs.mount = "/local";
    Fs.begin(protocore_filesystem_span());
    const int root = Fs.i32;
    TEST_ASSERT_TRUE(root >= 0);

    protocore_mnt_stat st = {0};
    Fs.path.root = root;
    Fs.path.dir = "/";
    Fs.path.name = "";
    Fs.io.stat = &st;
    Fs.stat(protocore_filesystem_span());
    TEST_ASSERT_TRUE_MESSAGE(Fs.ok, "the root of the bind is not on the store");
    TEST_ASSERT_TRUE(st.is_dir);

    Fs.path.root = root;
    Fs.path.dir = "/";
    Fs.path.name = "";
    Fs.opendir(protocore_filesystem_span());
    const int dh = Fs.i32;
    TEST_ASSERT_TRUE(dh >= 0);
    Fs.io.handle = dh;
    Fs.close(protocore_filesystem_span());
}

void test_write_then_read_file()
{
    const char *msg = "hello vfs";
    Fs.path.root = s_root;
    Fs.path.dir = "/a.txt";
    Fs.path.name = "";
    Fs.io.wbuf = msg;
    Fs.io.n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (msg), .cap = MMGR_CARCER_MAX);
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/a.txt";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/a.txt";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32((long)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (msg), .cap = MMGR_CARCER_MAX),
                            Fs.len);

    char buf[32];
    Fs.path.root = s_root;
    Fs.path.dir = "/a.txt";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    long n = Fs.len;
    TEST_ASSERT_EQUAL_INT32((long)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (msg), .cap = MMGR_CARCER_MAX), n);
    buf[n] = '\0';
    TEST_ASSERT_EQUAL_STRING(msg, buf);
}

void test_streamed_write_and_read()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/s.bin";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_WRITE;
    Fs.open(protocore_filesystem_span());
    int h = Fs.i32;
    TEST_ASSERT_TRUE(h >= 0);
    Fs.io.handle = h;
    Fs.io.wbuf = "abc";
    Fs.io.n = 3;
    Fs.write(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(3, Fs.i32);
    Fs.io.handle = h;
    Fs.io.wbuf = "def";
    Fs.io.n = 3;
    Fs.write(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(3, Fs.i32);
    Fs.io.handle = h;
    Fs.close(protocore_filesystem_span());
    Fs.path.root = s_root;
    Fs.path.dir = "/s.bin";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(6, Fs.len);

    Fs.path.root = s_root;
    Fs.path.dir = "/s.bin";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    h = Fs.i32;
    TEST_ASSERT_TRUE(h >= 0);
    char buf[8] = {0};
    Fs.io.handle = h;
    Fs.io.buf = buf;
    Fs.io.n = 4;
    Fs.read(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(4, Fs.i32);
    TEST_ASSERT_EQUAL_STRING("abcd", buf);
    Fs.io.handle = h;
    Fs.io.buf = buf;
    Fs.io.n = 4;
    Fs.read(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(2, Fs.i32);
    Fs.io.handle = h;
    Fs.io.buf = buf;
    Fs.io.n = 4;
    Fs.read(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(0, Fs.i32);
    Fs.io.handle = h;
    Fs.close(protocore_filesystem_span());
}

void test_write_mode_truncates()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/t.txt";
    Fs.path.name = "";
    Fs.io.wbuf = "longer original";
    Fs.io.n = 15;
    Fs.write_file(protocore_filesystem_span());
    Fs.path.root = s_root;
    Fs.path.dir = "/t.txt";
    Fs.path.name = "";
    Fs.io.wbuf = "short";
    Fs.io.n = 5;
    Fs.write_file(protocore_filesystem_span());
    Fs.path.root = s_root;
    Fs.path.dir = "/t.txt";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(5, Fs.len);
    char buf[16];
    Fs.path.root = s_root;
    Fs.path.dir = "/t.txt";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    long n = Fs.len;
    buf[n] = '\0';
    TEST_ASSERT_EQUAL_STRING("short", buf);
}

void test_append_extends()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/log";
    Fs.path.name = "";
    Fs.io.wbuf = "line1\n";
    Fs.io.n = 6;
    Fs.write_file(protocore_filesystem_span());
    Fs.path.root = s_root;
    Fs.path.dir = "/log";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_APPEND;
    Fs.open(protocore_filesystem_span());
    int h = Fs.i32;
    TEST_ASSERT_TRUE(h >= 0);
    Fs.io.handle = h;
    Fs.io.wbuf = "line2\n";
    Fs.io.n = 6;
    Fs.write(protocore_filesystem_span());
    Fs.io.handle = h;
    Fs.close(protocore_filesystem_span());
    Fs.path.root = s_root;
    Fs.path.dir = "/log";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(12, Fs.len);
    char buf[16];
    Fs.path.root = s_root;
    Fs.path.dir = "/log";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    long n = Fs.len;
    buf[n] = '\0';
    TEST_ASSERT_EQUAL_STRING("line1\nline2\n", buf);
}

void test_remove_and_rename()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/old";
    Fs.path.name = "";
    Fs.io.wbuf = "data";
    Fs.io.n = 4;
    Fs.write_file(protocore_filesystem_span());
    Fs.path.root = s_root;
    Fs.path.dir = "/old";
    Fs.path.name = "";
    Fs.dest.dir = "/new";
    Fs.dest.name = "";
    Fs.rename(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/old";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/new";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    char buf[8];
    Fs.path.root = s_root;
    Fs.path.dir = "/new";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    long n = Fs.len;
    buf[n] = '\0';
    TEST_ASSERT_EQUAL_STRING("data", buf);

    Fs.path.root = s_root;
    Fs.path.dir = "/new";
    Fs.path.name = "";
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/new";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/new";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(-1, Fs.len);
}

void test_missing_file_fails_closed()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/nope";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/nope";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(-1, Fs.len);
    Fs.path.root = s_root;
    Fs.path.dir = "/nope";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.i32 < 0);
    char buf[8];
    Fs.path.root = s_root;
    Fs.path.dir = "/nope";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(-1, Fs.len);
    Fs.path.root = s_root;
    Fs.path.dir = "/nope";
    Fs.path.name = "";
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/nope";
    Fs.path.name = "";
    Fs.dest.dir = "/x";
    Fs.dest.name = "";
    Fs.rename(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
}

void test_remove_refuses_the_root_itself()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/keep.txt";
    Fs.path.name = "";
    Fs.io.wbuf = "data";
    Fs.io.n = 4;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/sub";
    Fs.path.name = "";
    Fs.mkdir(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/sub/deep.txt";
    Fs.path.name = "";
    Fs.io.wbuf = "more";
    Fs.io.n = 4;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);

    Fs.path.root = s_root;
    Fs.path.dir = "/";
    Fs.path.name = "";
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "";
    Fs.path.name = "";
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);

    Fs.path.root = s_root;
    Fs.path.dir = "/keep.txt";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/sub/deep.txt";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
}

void test_read_buffer_too_small_fails_closed()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/big";
    Fs.path.name = "";
    Fs.io.wbuf = "0123456789";
    Fs.io.n = 10;
    Fs.write_file(protocore_filesystem_span());
    char tiny[4];
    Fs.path.root = s_root;
    Fs.path.dir = "/big";
    Fs.path.name = "";
    Fs.io.buf = tiny;
    Fs.io.n = EMBED_SIZEOF(tiny);
    Fs.read_file(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(-1, Fs.len);
}

void test_file_full_is_bounded()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/full";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_WRITE;
    Fs.open(protocore_filesystem_span());
    int h = Fs.i32;
    TEST_ASSERT_TRUE(h >= 0);
    static embed_u8 chunk[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (chunk), .val = (embed_u8)('x'), .bytes = (EMBED_SIZEOF(chunk)));
    embed_word written = 0;
    for (int i = 0; i < 100; i++)
    {
        Fs.io.handle = h;
        Fs.io.wbuf = chunk;
        Fs.io.n = EMBED_SIZEOF(chunk);
        Fs.write(protocore_filesystem_span());
        int w = Fs.i32;
        if (w <= 0)
        {
            break;
        }
        written += (embed_word)w;
    }
    Fs.io.handle = h;
    Fs.close(protocore_filesystem_span());

    Fs.path.root = s_root;
    Fs.path.dir = "/full";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32((long)PROTOCORE_MNT_RAM_FILE_SIZE, Fs.len);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_MNT_RAM_FILE_SIZE, (embed_u32)written);
}

void test_file_pool_exhaustion()
{
    char name[16];
    for (int i = 0; i < PROTOCORE_MNT_RAM_FILES; i++)
    {
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(name), .cap = (embed_word)(EMBED_SIZEOF(name)),
            .spec =
                (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("/f") - 1u), "/f"}, MMGR_I64, MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        Fs.path.root = s_root;
        Fs.path.dir = name;
        Fs.path.name = "";
        Fs.io.wbuf = "x";
        Fs.io.n = 1;
        Fs.write_file(protocore_filesystem_span());
        TEST_ASSERT_TRUE(Fs.ok);
    }

    Fs.path.root = s_root;
    Fs.path.dir = "/overflow";
    Fs.path.name = "";
    Fs.io.wbuf = "x";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
}

void test_handle_pool_exhaustion()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/h";
    Fs.path.name = "";
    Fs.io.wbuf = "data";
    Fs.io.n = 4;
    Fs.write_file(protocore_filesystem_span());
    int handles[PROTOCORE_MNT_MAX_OPEN];
    for (int i = 0; i < PROTOCORE_MNT_MAX_OPEN; i++)
    {
        Fs.path.root = s_root;
        Fs.path.dir = "/h";
        Fs.path.name = "";
        Fs.io.mode = PROTOCORE_MNT_READ;
        Fs.open(protocore_filesystem_span());
        handles[i] = Fs.i32;
        TEST_ASSERT_TRUE(handles[i] >= 0);
    }
    Fs.path.root = s_root;
    Fs.path.dir = "/h";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.i32 < 0);
    Fs.io.handle = handles[0];
    Fs.close(protocore_filesystem_span());
    Fs.path.root = s_root;
    Fs.path.dir = "/h";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.i32 >= 0);
}

void test_unmounted_fails_closed()
{
    MntV.args.backend = EMBED_NULL;
    Mnt.mount(mnt_work);
    Fs.path.root = s_root;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.i32 < 0);
    Fs.path.root = s_root;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(-1, Fs.len);
    Fs.path.root = s_root;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.io.wbuf = "x";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
}

void test_ram_guard_subconditions()
{
    const protocore_mnt_backend *mnt_ram_backend = MntRam.backend(mnt_work);
    MntV.args.backend = mnt_ram_backend;
    Mnt.mount(mnt_work);
    MntRam.format(mnt_work);
    embed_u8 b[8] = {0};

    Fs.path.root = s_root;
    Fs.path.dir = EMBED_NULL;
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_WRITE;
    Fs.open(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    char longname[256];
    for (int i = 0; i < 255; i++)
    {
        longname[i] = 'a';
    }
    longname[255] = '\0';
    Fs.path.root = s_root;
    Fs.path.dir = longname;
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_WRITE;
    Fs.open(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);

    Fs.io.handle = 999;
    Fs.io.buf = b;
    Fs.io.n = EMBED_SIZEOF(b);
    Fs.read(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    Fs.io.handle = 999;
    Fs.io.wbuf = b;
    Fs.io.n = EMBED_SIZEOF(b);
    Fs.write(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    Fs.io.handle = 999;
    Fs.close(protocore_filesystem_span());

    Fs.path.root = s_root;
    Fs.path.dir = "/nope";
    Fs.path.name = "";
    Fs.io.buf = b;
    Fs.io.n = EMBED_SIZEOF(b);
    Fs.read_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.len < 0);
}

void test_unmounted_all_entry_points()
{
    MntV.args.backend = EMBED_NULL;
    Mnt.mount(mnt_work);
    embed_u8 b[8] = {0};
    Fs.io.handle = 0;
    Fs.io.buf = b;
    Fs.io.n = EMBED_SIZEOF(b);
    Fs.read(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    Fs.io.handle = 0;
    Fs.io.wbuf = b;
    Fs.io.n = EMBED_SIZEOF(b);
    Fs.write(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    Fs.io.handle = 0;
    Fs.close(protocore_filesystem_span());
    Fs.path.root = s_root;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.dest.dir = "/b";
    Fs.dest.name = "";
    Fs.rename(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.io.buf = b;
    Fs.io.n = EMBED_SIZEOF(b);
    Fs.read_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.len < 0);
    const protocore_mnt_backend *mnt_ram_backend = MntRam.backend(mnt_work);
    MntV.args.backend = mnt_ram_backend;
    Mnt.mount(mnt_work);
    Fs.path.root = s_root;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.io.wbuf = "x";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
}

void test_handle_validity_edges()
{
    embed_u8 b[8] = {0};
    Fs.io.handle = -1;
    Fs.io.buf = b;
    Fs.io.n = EMBED_SIZEOF(b);
    Fs.read(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    Fs.io.handle = -1;
    Fs.io.wbuf = b;
    Fs.io.n = EMBED_SIZEOF(b);
    Fs.write(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    Fs.io.handle = -1;
    Fs.close(protocore_filesystem_span());

    Fs.path.root = s_root;
    Fs.path.dir = "/hv";
    Fs.path.name = "";
    Fs.io.wbuf = "data";
    Fs.io.n = 4;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/hv";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    int h = Fs.i32;
    TEST_ASSERT_TRUE(h >= 0);
    Fs.io.handle = h;
    Fs.close(protocore_filesystem_span());

    Fs.io.handle = h;
    Fs.io.buf = b;
    Fs.io.n = EMBED_SIZEOF(b);
    Fs.read(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    Fs.io.handle = h;
    Fs.io.wbuf = b;
    Fs.io.n = EMBED_SIZEOF(b);
    Fs.write(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    Fs.path.root = s_root;
    Fs.path.dir = "/hv";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.i32 >= 0);
}

void test_write_to_read_handle_rejected()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/ro";
    Fs.path.name = "";
    Fs.io.wbuf = "data";
    Fs.io.n = 4;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/ro";
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    int h = Fs.i32;
    TEST_ASSERT_TRUE(h >= 0);
    Fs.io.handle = h;
    Fs.io.wbuf = "xx";
    Fs.io.n = 2;
    Fs.write(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    Fs.io.handle = h;
    Fs.close(protocore_filesystem_span());
    Fs.path.root = s_root;
    Fs.path.dir = "/ro";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(4, Fs.len);
}

void test_rename_argument_guards()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/r1";
    Fs.path.name = "";
    Fs.io.wbuf = "data";
    Fs.io.n = 4;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    char longname[PROTOCORE_MNT_NAME_MAX + 8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (longname), .val = (embed_u8)('a'), .bytes = (EMBED_SIZEOF(longname) - 1));
    longname[EMBED_SIZEOF(longname) - 1] = '\0';
    Fs.path.root = s_root;
    Fs.path.dir = EMBED_NULL;
    Fs.path.name = "";
    Fs.dest.dir = "/r2";
    Fs.dest.name = "";
    Fs.rename(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/r1";
    Fs.path.name = "";
    Fs.dest.dir = EMBED_NULL;
    Fs.dest.name = "";
    Fs.rename(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/r1";
    Fs.path.name = "";
    Fs.dest.dir = longname;
    Fs.dest.name = "";
    Fs.rename(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/r1";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/r2";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
}

void test_rename_overwrites_destination()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/src";
    Fs.path.name = "";
    Fs.io.wbuf = "NEW";
    Fs.io.n = 3;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/dst";
    Fs.path.name = "";
    Fs.io.wbuf = "oldcontent";
    Fs.io.n = 10;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/src";
    Fs.path.name = "";
    Fs.dest.dir = "/dst";
    Fs.dest.name = "";
    Fs.rename(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/src";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/dst";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/dst";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(3, Fs.len);
    char buf[16];
    Fs.path.root = s_root;
    Fs.path.dir = "/dst";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    long n = Fs.len;
    TEST_ASSERT_EQUAL_INT32(3, n);
    buf[n] = '\0';
    TEST_ASSERT_EQUAL_STRING("NEW", buf);
}

void test_read_file_handle_exhaustion()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/rf";
    Fs.path.name = "";
    Fs.io.wbuf = "0123456789";
    Fs.io.n = 10;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    int handles[PROTOCORE_MNT_MAX_OPEN];
    for (int i = 0; i < PROTOCORE_MNT_MAX_OPEN; i++)
    {
        Fs.path.root = s_root;
        Fs.path.dir = "/rf";
        Fs.path.name = "";
        Fs.io.mode = PROTOCORE_MNT_READ;
        Fs.open(protocore_filesystem_span());
        handles[i] = Fs.i32;
        TEST_ASSERT_TRUE(handles[i] >= 0);
    }
    char buf[16];
    Fs.path.root = s_root;
    Fs.path.dir = "/rf";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(-1, Fs.len);
    for (int i = 0; i < PROTOCORE_MNT_MAX_OPEN; i++)
    {
        Fs.io.handle = handles[i];
        Fs.close(protocore_filesystem_span());
    }
    Fs.path.root = s_root;
    Fs.path.dir = "/rf";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(10, Fs.len);
}

void test_write_file_larger_than_capacity()
{
    static embed_u8 big[PROTOCORE_MNT_RAM_FILE_SIZE + 16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('z'), .bytes = (EMBED_SIZEOF(big)));
    Fs.path.root = s_root;
    Fs.path.dir = "/cap";
    Fs.path.name = "";
    Fs.io.wbuf = big;
    Fs.io.n = EMBED_SIZEOF(big);
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/cap";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32((long)PROTOCORE_MNT_RAM_FILE_SIZE, Fs.len);
}

static int stall_open(const char *path, int mode)
{
    (void)path;
    (void)mode;
    return 0;
}
static int stall_read(int handle, void *buf, embed_word n)
{
    (void)handle;
    (void)buf;
    (void)n;
    return 0;
}
static int stall_write(int handle, const void *buf, embed_word n)
{
    (void)handle;
    (void)buf;
    (void)n;
    return 0;
}
static embed_bool stall_close(int handle)
{
    (void)handle;
    return EMBED_TRUE;
}
static long stall_size(const char *path)
{
    (void)path;
    return 8;
}
static embed_bool stall_true(const char *path)
{
    (void)path;
    return EMBED_TRUE;
}
static embed_bool stall_rename(const char *from, const char *to)
{
    (void)from;
    (void)to;
    return EMBED_TRUE;
}
static embed_bool stall_seek(int handle, embed_u64 off)
{
    (void)handle;
    (void)off;
    return EMBED_TRUE;
}
static embed_bool stall_stat(const char *path, protocore_mnt_stat *out)
{
    (void)path;
    out->is_dir = EMBED_FALSE;
    out->size = 8;
    out->mtime = 0;
    return EMBED_TRUE;
}
static int stall_opendir(const char *path)
{
    (void)path;
    return 0;
}
static embed_bool stall_readdir(int handle, protocore_mnt_stat *out, char *name, embed_word name_cap)
{
    (void)handle;
    (void)out;
    (void)name;
    (void)name_cap;
    return EMBED_FALSE;
}
static const protocore_mnt_backend s_stall_backend = {stall_open, stall_read, stall_write,   stall_close,  stall_seek,
                                                      stall_size, stall_true, stall_true,    stall_rename, stall_true,
                                                      stall_true, stall_stat, stall_opendir, stall_readdir};

void test_zero_progress_backend_terminates()
{
    MntV.args.backend = &s_stall_backend;
    Mnt.mount(mnt_work);
    char buf[16];
    Fs.path.root = s_root;
    Fs.path.dir = "/x";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(0, Fs.len);
    Fs.path.root = s_root;
    Fs.path.dir = "/x";
    Fs.path.name = "";
    Fs.io.wbuf = "abcd";
    Fs.io.n = 4;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    const protocore_mnt_backend *mnt_ram_backend = MntRam.backend(mnt_work);
    MntV.args.backend = mnt_ram_backend;
    Mnt.mount(mnt_work);
    Fs.path.root = s_root;
    Fs.path.dir = "/x";
    Fs.path.name = "";
    Fs.io.wbuf = "abcd";
    Fs.io.n = 4;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
}

void test_root_without_trailing_slash()
{

    Fs.mount = "/gcode";
    Fs.begin(protocore_filesystem_span());
    int gcode = Fs.i32;
    Fs.mount = "/";
    Fs.begin(protocore_filesystem_span());
    int bare = Fs.i32;
    Fs.mount = "/gcode/";
    Fs.begin(protocore_filesystem_span());
    int gcode_slash = Fs.i32;
    TEST_ASSERT_TRUE(gcode >= 0 && bare >= 0 && gcode_slash >= 0);

    Fs.path.root = gcode;
    Fs.path.dir = "/p.nc";
    Fs.path.name = "";
    Fs.io.wbuf = "G0";
    Fs.io.n = 2;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = gcode;
    Fs.path.dir = "/p.nc";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(2, Fs.len);

    Fs.path.root = bare;
    Fs.path.dir = "/gcode/p.nc";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = bare;
    Fs.path.dir = "/gcodep.nc";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);

    Fs.path.root = gcode_slash;
    Fs.path.dir = "/p.nc";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
}

void test_leaf_joins_onto_a_directory()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/d";
    Fs.path.name = "";
    Fs.mkdir(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/d/";
    Fs.path.name = "f.txt";
    Fs.io.wbuf = "xy";
    Fs.io.n = 2;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/d/f.txt";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/d/";
    Fs.path.name = "f.txt";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(2, Fs.len);

    Fs.path.root = s_root;
    Fs.path.dir = "/d/";
    Fs.path.name = "../esc";
    Fs.io.wbuf = "x";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/../d/";
    Fs.path.name = "f.txt";
    Fs.io.wbuf = "x";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
}

void test_remove_takes_the_whole_subtree()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/tree";
    Fs.path.name = "";
    Fs.mkdir(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/tree/";
    Fs.path.name = "a";
    Fs.io.wbuf = "1";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/tree/";
    Fs.path.name = "b";
    Fs.io.wbuf = "22";
    Fs.io.n = 2;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);

    Fs.path.root = s_root;
    Fs.path.dir = "/tree";
    Fs.path.name = "";
    Fs.rmdir(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);

    Fs.path.root = s_root;
    Fs.path.dir = "/tree";
    Fs.path.name = "";
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/tree";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/tree/a";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/tree/b";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
}

void test_remove_file_and_missing_unchanged()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/one.txt";
    Fs.path.name = "";
    Fs.io.wbuf = "x";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/one.txt";
    Fs.path.name = "";
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/one.txt";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/one.txt";
    Fs.path.name = "";
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
}

void test_copy_file()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/c1";
    Fs.path.name = "";
    Fs.io.wbuf = "payload";
    Fs.io.n = 7;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/c1";
    Fs.path.name = "";
    Fs.dest.dir = "/c2";
    Fs.dest.name = "";
    Fs.copy(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/c1";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/c2";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(7, Fs.len);
    char buf[16];
    Fs.path.root = s_root;
    Fs.path.dir = "/c2";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    long n = Fs.len;
    TEST_ASSERT_EQUAL_INT32(7, n);
    buf[n] = '\0';
    TEST_ASSERT_EQUAL_STRING("payload", buf);
}

void test_copy_takes_the_whole_subtree()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/s";
    Fs.path.name = "";
    Fs.mkdir(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/s/";
    Fs.path.name = "f";
    Fs.io.wbuf = "xyz";
    Fs.io.n = 3;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);

    Fs.path.root = s_root;
    Fs.path.dir = "/s";
    Fs.path.name = "";
    Fs.dest.dir = "/t";
    Fs.dest.name = "";
    Fs.copy(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/t";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/t/f";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    char buf[8];
    Fs.path.root = s_root;
    Fs.path.dir = "/t/f";
    Fs.path.name = "";
    Fs.io.buf = buf;
    Fs.io.n = EMBED_SIZEOF(buf);
    Fs.read_file(protocore_filesystem_span());
    long n = Fs.len;
    TEST_ASSERT_EQUAL_INT32(3, n);
    buf[n] = '\0';
    TEST_ASSERT_EQUAL_STRING("xyz", buf);
    Fs.path.root = s_root;
    Fs.path.dir = "/s/f";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
}

void test_tree_ops_refuse_traversal()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/../escape";
    Fs.path.name = "";
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/../escape";
    Fs.path.name = "";
    Fs.dest.dir = "/x";
    Fs.dest.name = "";
    Fs.copy(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/x";
    Fs.path.name = "";
    Fs.dest.dir = "/../escape";
    Fs.dest.name = "";
    Fs.copy(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
}

void test_unbound_root_fails_closed()
{
    Fs.path.root = s_root;
    Fs.path.dir = "/u";
    Fs.path.name = "";
    Fs.io.wbuf = "x";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.path.root = -1;
    Fs.path.dir = "/u";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = -1;
    Fs.path.dir = "/u";
    Fs.path.name = "";
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = -1;
    Fs.path.dir = "/u";
    Fs.path.name = "";
    Fs.dest.dir = "/v";
    Fs.dest.name = "";
    Fs.copy(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = s_root;
    Fs.path.dir = "/u";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
}

void test_null_store_is_intentional_and_says_so()
{
    MntV.args.backend = EMBED_NULL;
    Mnt.mount(mnt_work);
    Fs.clear(protocore_filesystem_span());

    Fs.mount = "/local";
    Fs.begin(protocore_filesystem_span());
    int r = Fs.i32;
    TEST_ASSERT_TRUE(r >= 0);
    Fs.present(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.status(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_FS_OK, Fs.bits);

    Fs.path.root = r;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.io.wbuf = "x";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.status(protocore_filesystem_span());
    TEST_ASSERT_TRUE((Fs.bits & PROTOCORE_FS_STORAGE_EXHAUSTED) != 0);
    Fs.path.root = r;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = r;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.size(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(-1, Fs.len);

    const protocore_mnt_backend *mnt_ram_backend = MntRam.backend(mnt_work);
    MntV.args.backend = mnt_ram_backend;
    Mnt.mount(mnt_work);
    MntRam.format(mnt_work);
    Fs.present(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.status(protocore_filesystem_span());
    TEST_ASSERT_TRUE((Fs.bits & PROTOCORE_FS_STORAGE_EXHAUSTED) != 0);
    Fs.clear(protocore_filesystem_span());
    Fs.status(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_FS_OK, Fs.bits);
    // The bind came before the store, and so the store has no directory of the root. A second bind of the same name
    // gives the same root, and makes its directory in the store.
    Fs.mount = "/local";
    Fs.begin(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(r, Fs.i32);
    Fs.path.root = r;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.io.wbuf = "x";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.status(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_FS_OK, Fs.bits);
}

void test_status_separates_the_reasons()
{
    Fs.clear(protocore_filesystem_span());
    Fs.path.root = -1;
    Fs.path.dir = "/a";
    Fs.path.name = "";
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.status(protocore_filesystem_span());
    TEST_ASSERT_TRUE((Fs.bits & PROTOCORE_FS_BAD_ROOT) != 0);
    Fs.status(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_UINT32(0u, Fs.bits & PROTOCORE_FS_TRAVERSAL);

    Fs.clear(protocore_filesystem_span());
    Fs.path.root = s_root;
    Fs.path.dir = "/../escape";
    Fs.path.name = "";
    Fs.io.wbuf = "x";
    Fs.io.n = 1;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.status(protocore_filesystem_span());
    TEST_ASSERT_TRUE((Fs.bits & PROTOCORE_FS_TRAVERSAL) != 0);
    Fs.status(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_UINT32(0u, Fs.bits & PROTOCORE_FS_BAD_ROOT);

    Fs.clear(protocore_filesystem_span());
    static embed_u8 big[PROTOCORE_MNT_RAM_FILE_SIZE + 16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('z'), .bytes = (EMBED_SIZEOF(big)));
    Fs.path.root = s_root;
    Fs.path.dir = "/toobig";
    Fs.path.name = "";
    Fs.io.wbuf = big;
    Fs.io.n = EMBED_SIZEOF(big);
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.status(protocore_filesystem_span());
    TEST_ASSERT_TRUE((Fs.bits & PROTOCORE_FS_STORAGE_EXHAUSTED) != 0);
}

// Make the file @p path in the RAM store, with no content, and give whether the store made it.
static embed_bool make_file(const protocore_mnt_backend *b, const char *path)
{
    const int h = b->open(path, (int)PROTOCORE_MNT_WRITE);
    if (h < 0)
    {
        return EMBED_FALSE;
    }
    b->close(h);
    return EMBED_TRUE;
}

// A filesystem makes a file or a directory only inside a directory that exists, as POSIX does. The root
// always exists.
void test_a_file_or_a_directory_needs_its_parent()
{
    const protocore_mnt_backend *b = MntRam.backend(mnt_work);
    TEST_ASSERT_FALSE(make_file(b, "/no/x"));
    TEST_ASSERT_FALSE(b->mkdir("/no/sub"));
    TEST_ASSERT_FALSE(b->exists("/no/x"));
    TEST_ASSERT_TRUE(b->mkdir("/no"));
    TEST_ASSERT_TRUE(b->mkdir("/no/sub"));
    TEST_ASSERT_TRUE(make_file(b, "/no/x"));
    TEST_ASSERT_TRUE(make_file(b, "/top"));
}

// A rename needs the directory of its destination. A refused rename leaves the source where it was.
void test_a_rename_needs_the_parent_of_its_destination()
{
    const protocore_mnt_backend *b = MntRam.backend(mnt_work);
    TEST_ASSERT_TRUE(make_file(b, "/f"));
    TEST_ASSERT_FALSE(b->rename("/f", "/none/f"));
    TEST_ASSERT_TRUE(b->exists("/f"));
    TEST_ASSERT_TRUE(b->rename("/f", "/f"));
    TEST_ASSERT_TRUE(b->exists("/f"));
}

// The entries below a directory move with it, at each depth. A directory cannot move inside itself.
void test_a_directory_rename_moves_each_entry_below_it()
{
    const protocore_mnt_backend *b = MntRam.backend(mnt_work);
    TEST_ASSERT_TRUE(b->mkdir("/a"));
    TEST_ASSERT_TRUE(b->mkdir("/a/b"));
    TEST_ASSERT_TRUE(make_file(b, "/a/b/c"));
    TEST_ASSERT_TRUE(make_file(b, "/ab"));
    TEST_ASSERT_FALSE(b->rename("/a", "/a/b/a"));
    TEST_ASSERT_TRUE(b->rename("/a", "/z"));
    TEST_ASSERT_TRUE(b->exists("/z"));
    TEST_ASSERT_TRUE(b->exists("/z/b"));
    TEST_ASSERT_TRUE(b->exists("/z/b/c"));
    TEST_ASSERT_FALSE(b->exists("/a"));
    TEST_ASSERT_FALSE(b->exists("/a/b/c"));
    TEST_ASSERT_TRUE(b->exists("/ab")); // a name that starts with the same octets is not below the directory
}

// A rename replaces an entry only with an entry of its own kind, and a directory only while it is empty.
void test_a_rename_replaces_only_an_entry_of_its_kind()
{
    const protocore_mnt_backend *b = MntRam.backend(mnt_work);
    TEST_ASSERT_TRUE(b->mkdir("/full"));
    TEST_ASSERT_TRUE(make_file(b, "/full/x"));
    TEST_ASSERT_TRUE(b->mkdir("/empty"));
    TEST_ASSERT_TRUE(make_file(b, "/f"));
    TEST_ASSERT_FALSE(b->rename("/f", "/empty"));
    TEST_ASSERT_FALSE(b->rename("/empty", "/f"));
    TEST_ASSERT_FALSE(b->rename("/empty", "/full"));
    TEST_ASSERT_TRUE(b->exists("/full/x"));
    TEST_ASSERT_TRUE(b->rename("/full", "/empty"));
    TEST_ASSERT_TRUE(b->exists("/empty/x"));
    TEST_ASSERT_FALSE(b->exists("/full"));
}

// A directory rename that gives an entry below it a name past the bound of the store changes no name.
void test_a_directory_rename_past_the_name_bound_changes_nothing()
{
    const protocore_mnt_backend *b = MntRam.backend(mnt_work);
    // 43 octets. Under "/abcdefghij" the name takes 52, and the store holds fewer than 48.
    static const char LONG[] = "/a/0123456789012345678901234567890123456789";
    TEST_ASSERT_TRUE(b->mkdir("/a"));
    TEST_ASSERT_TRUE(make_file(b, LONG));
    TEST_ASSERT_FALSE(b->rename("/a", "/abcdefghij"));
    TEST_ASSERT_TRUE(b->exists("/a"));
    TEST_ASSERT_TRUE(b->exists(LONG));
    TEST_ASSERT_FALSE(b->exists("/abcdefghij"));
}

// ---------------------------------------------------------------------------
// A store that fails
// ---------------------------------------------------------------------------

// The RAM store, with one call that fails: the call number s_fault_at, counted from 1. 0 fails none.
static const protocore_mnt_backend *s_ram;
static embed_u32 s_fault_at;
static embed_u32 s_calls;

static embed_bool faults(void)
{
    s_calls++;
    return (embed_bool)(s_calls == s_fault_at);
}

static int faulty_open(const char *path, int mode)
{
    return faults() ? -1 : s_ram->open(path, mode);
}

static int faulty_write(int handle, const void *buf, embed_word n)
{
    return faults() ? -1 : s_ram->write(handle, buf, n);
}

static embed_bool faulty_remove(const char *path)
{
    return faults() ? EMBED_FALSE : s_ram->remove(path);
}

// "/" always exists. A store can answer a make of it with success, and this one does.
static embed_bool faulty_mkdir(const char *path)
{
    return faults() ? EMBED_FALSE : (embed_bool)(path[1] == '\0' || s_ram->mkdir(path));
}

static embed_bool faulty_rmdir(const char *path)
{
    return faults() ? EMBED_FALSE : s_ram->rmdir(path);
}

static embed_bool faulty_stat(const char *path, protocore_mnt_stat *out)
{
    return faults() ? EMBED_FALSE : s_ram->stat(path, out);
}

static int faulty_opendir(const char *path)
{
    return faults() ? -1 : s_ram->opendir(path);
}

static embed_bool faulty_close(int handle)
{
    (void)s_ram->close(handle);
    return EMBED_FALSE;
}

static protocore_mnt_backend s_faulty;

// Mounts the store that fails at its call @p at, from now on.
static void mount_faulty(embed_u32 at)
{
    s_ram = MntRam.backend(mnt_work);
    s_faulty = *s_ram;
    s_faulty.open = faulty_open;
    s_faulty.write = faulty_write;
    s_faulty.remove = faulty_remove;
    s_faulty.mkdir = faulty_mkdir;
    s_faulty.rmdir = faulty_rmdir;
    s_faulty.stat = faulty_stat;
    s_faulty.opendir = faulty_opendir;
    s_fault_at = at;
    s_calls = 0u;
    MntV.args.backend = &s_faulty;
    Mnt.mount(mnt_work);
}

static void mount_ram(void)
{
    MntV.args.backend = MntRam.backend(mnt_work);
    Mnt.mount(mnt_work);
}

static void name_path(const char *path)
{
    Fs.path = (FsPathArgs){.root = s_root, .dir = path, .name = ""};
}

// A store can take each octet and lose the last ones at the close. Each entry that writes a file tells of it.
void test_a_close_that_fails_is_a_write_that_fails()
{
    mount_faulty(0u);
    s_faulty.close = faulty_close;
    name_path("/lost");
    Fs.io.wbuf = "ab";
    Fs.io.n = 2u;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);

    name_path("/lost");
    Fs.dest = (FsDestArgs){.dir = "/copy", .name = ""};
    Fs.copy(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);

    name_path("/lost");
    Fs.io.mode = PROTOCORE_MNT_APPEND;
    Fs.open(protocore_filesystem_span());
    Fs.io.handle = Fs.i32;
    TEST_ASSERT_TRUE(Fs.io.handle >= 0);
    Fs.close(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    TEST_ASSERT_FALSE(MntRam.backend(mnt_work)->close(9)); // no such handle
    mount_ram();
}

static embed_bool present(const char *path)
{
    name_path(path);
    Fs.exists(protocore_filesystem_span());
    return Fs.ok;
}

static void put_file(const char *path)
{
    name_path(path);
    Fs.io.wbuf = path;
    Fs.io.n = 2u;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE_MESSAGE(Fs.ok, path);
}

static void put_dir(const char *path)
{
    name_path(path);
    Fs.mkdir(protocore_filesystem_span());
    TEST_ASSERT_TRUE_MESSAGE(Fs.ok, path);
}

// A directory "/t" with one file, and one directory that holds a file.
static void make_tree(void)
{
    mount_ram();
    MntRam.format(mnt_work);
    put_dir("/t");
    put_file("/t/f");
    put_dir("/t/d");
    put_file("/t/d/g");
}

// Each call of the store can fail. A tree remove, a tree copy and a whole write then report a failure, for each call.
void test_each_fault_of_the_store_fails_the_operation(void)
{
    for (embed_u32 operation = 0u; operation < 3u; operation++)
    {
        embed_bool fired = EMBED_TRUE;
        embed_u32 at = 0u;
        while (fired && at < 64u)
        {
            at++;
            make_tree();
            mount_faulty(at);
            name_path("/t");
            if (operation == 0u)
            {
                Fs.remove(protocore_filesystem_span());
            }
            else if (operation == 1u)
            {
                Fs.dest.dir = "/u";
                Fs.dest.name = "";
                Fs.copy(protocore_filesystem_span());
            }
            else
            {
                name_path("/w");
                Fs.io.wbuf = "abcd";
                Fs.io.n = 4u;
                Fs.write_file(protocore_filesystem_span());
            }
            fired = (embed_bool)(s_calls >= at);
            TEST_ASSERT_EQUAL_INT(fired ? EMBED_FALSE : EMBED_TRUE, Fs.ok);
        }
        TEST_ASSERT_GREATER_THAN_UINT32(2u, at); // more than one call failed, and the last run failed none
        TEST_ASSERT_LESS_THAN_UINT32(64u, at);
        mount_ram();
        if (operation == 1u)
        {
            TEST_ASSERT_TRUE(present("/u/d/g"));
        }
    }
}

// A file whose open fails after its size gives no length.
void test_a_read_whose_open_fails_gives_no_length(void)
{
    make_tree();
    mount_faulty(1u);
    char out[8];
    name_path("/t/f");
    Fs.io.buf = out;
    Fs.io.n = EMBED_SIZEOF(out);
    Fs.read_file(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT32(-1, (embed_i32)Fs.len);
    mount_ram();
}

// The destination of a copy can be the root of the store. Its path is one octet, and each child of it takes no
// second separator.
void test_a_tree_copies_into_the_root(void)
{
    make_tree();
    mount_faulty(0u);
    name_path("/t");
    Fs.dest.dir = "/";
    Fs.dest.name = "";
    Fs.copy(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    mount_ram();
    TEST_ASSERT_TRUE(present("/f"));
    TEST_ASSERT_TRUE(present("/d/g"));
}

// ---------------------------------------------------------------------------
// A store with no end
// ---------------------------------------------------------------------------

// Each path is a directory, and each directory holds one directory with the name s_child.
static const char *s_child;

static embed_bool endless_true(const char *path)
{
    (void)path;
    return EMBED_TRUE;
}

static embed_bool endless_stat(const char *path, protocore_mnt_stat *out)
{
    (void)path;
    *out = (protocore_mnt_stat){.is_dir = EMBED_TRUE};
    return EMBED_TRUE;
}

static int endless_opendir(const char *path)
{
    (void)path;
    return 0;
}

static embed_bool endless_readdir(int handle, protocore_mnt_stat *out, char *name, embed_word name_cap)
{
    (void)handle;
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s_child, .cap = MMGR_CARCER_MAX);
    if (len + 1u > name_cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = name, .src = s_child, .bytes = len + 1u);
    *out = (protocore_mnt_stat){.is_dir = EMBED_TRUE};
    return EMBED_TRUE;
}

static embed_bool endless_close(int handle)
{
    (void)handle;
    return EMBED_TRUE;
}

static const protocore_mnt_backend ENDLESS = {.close = endless_close,
                                              .mkdir = endless_true,
                                              .rmdir = endless_true,
                                              .stat = endless_stat,
                                              .opendir = endless_opendir,
                                              .readdir = endless_readdir};

// A path of @p len octets: a separator, then one name.
static const char *long_path(embed_word len)
{
    static char path[PROTOCORE_FILESYSTEM_PATH_MAX + 8];
    TEST_ASSERT_LESS_THAN_size_t(EMBED_SIZEOF(path), len);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = path, .val = 'a', .bytes = len);
    path[0] = '/';
    path[len] = '\0';
    return path;
}

static embed_bool tree_copy(const char *from, const char *to)
{
    name_path(from);
    Fs.dest.dir = to;
    Fs.dest.name = "";
    Fs.copy(protocore_filesystem_span());
    return Fs.ok;
}

// A walk stops at PROTOCORE_FS_MAX_DEPTH levels, and at the end of the path buffer.
void test_a_tree_past_the_bounds_is_refused(void)
{
    MntV.args.backend = &ENDLESS;
    Mnt.mount(mnt_work);
    s_child = "c";
    name_path("/t");
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    TEST_ASSERT_FALSE(tree_copy("/t", "/u"));
    TEST_ASSERT_FALSE(tree_copy("/", "/u")); // the source is the root, and its child takes no second separator

    // The path of the destination has no room for the child
    s_child = "child";
    TEST_ASSERT_FALSE(tree_copy("/t", long_path(PROTOCORE_FILESYSTEM_PATH_MAX - 3u)));

    // The path of the directory has no room for any child. Thus the walk reads none.
    name_path(long_path(PROTOCORE_FILESYSTEM_PATH_MAX - 2u));
    Fs.remove(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    TEST_ASSERT_TRUE(tree_copy(long_path(PROTOCORE_FILESYSTEM_PATH_MAX - 2u), "/u"));
    mount_ram();
}

// ---------------------------------------------------------------------------
// The guards of each entry
// ---------------------------------------------------------------------------

// Each entry that takes a path refuses a traversal with a store, and a good path with no store.
void test_each_path_entry_refuses_a_bad_path_and_no_store(void)
{
    void (*const ENTRY[])(embed_u8 *) = {Fs.open, Fs.size,  Fs.exists, Fs.stat,    Fs.remove,    Fs.rename,
                                         Fs.copy, Fs.mkdir, Fs.rmdir,  Fs.opendir, Fs.read_file, Fs.write_file};
    make_tree();
    for (embed_word i = 0u; i < EMBED_SIZEOF(ENTRY) / EMBED_SIZEOF(ENTRY[0]); i++)
    {
        for (embed_u32 bad = 0u; bad < 3u; bad++)
        {
            protocore_mnt_stat st;
            char out[8];
            name_path(bad == 0u ? "/../t" : "/t/f");
            Fs.dest.dir = (bad == 1u) ? "/../u" : "/u";
            Fs.dest.name = "";
            Fs.io.stat = &st;
            Fs.io.buf = out;
            Fs.io.wbuf = out;
            Fs.io.n = 0u;
            Fs.io.mode = PROTOCORE_MNT_READ;
            if (bad == 1u && ENTRY[i] != Fs.rename && ENTRY[i] != Fs.copy)
            {
                continue; // only these two read the destination
            }
            MntV.args.backend = (bad == 2u) ? EMBED_NULL : MntRam.backend(mnt_work);
            Mnt.mount(mnt_work);
            Fs.ok = EMBED_FALSE;
            Fs.i32 = -1;
            Fs.len = -1;
            ENTRY[i](protocore_filesystem_span());
            TEST_ASSERT_FALSE(Fs.ok);
            TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
            TEST_ASSERT_EQUAL_INT32(-1, (embed_i32)Fs.len);
        }
    }
    mount_ram();
    TEST_ASSERT_TRUE(present("/t/f"));
}

void test_a_path_with_no_root_or_no_text_is_refused(void)
{
    static const FsPathArgs BAD[] = {{.root = -1, .dir = "/t", .name = ""},
                                     {.root = PROTOCORE_FS_MAX_ROOTS, .dir = "/t", .name = ""},
                                     {.root = 0, .dir = EMBED_NULL, .name = ""},
                                     {.root = 0, .dir = "/t", .name = EMBED_NULL}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        Fs.path = BAD[i];
        Fs.text = "";
        Fs.resolve(protocore_filesystem_span());
        TEST_ASSERT_NULL(Fs.text);
    }
}

// A second store. It gives the RAM disk under the handle 7, and counts the calls that reach it with that handle.
static protocore_mnt_backend s_second;
static int s_second_file;
static unsigned s_second_calls;

static int second_open(const char *path, int mode)
{
    s_second_file = MntRam.backend(mnt_work)->open(path, mode);
    return s_second_file < 0 ? -1 : 7;
}
static int second_opendir(const char *path)
{
    s_second_file = MntRam.backend(mnt_work)->opendir(path);
    return s_second_file < 0 ? -1 : 7;
}
static int second_file(int handle)
{
    TEST_ASSERT_EQUAL_INT(7, handle);
    s_second_calls++;
    return s_second_file;
}
static int second_read(int handle, void *buf, embed_word n)
{
    return MntRam.backend(mnt_work)->read(second_file(handle), buf, n);
}
static int second_write(int handle, const void *buf, embed_word n)
{
    return MntRam.backend(mnt_work)->write(second_file(handle), buf, n);
}
static embed_bool second_seek(int handle, embed_u64 off)
{
    return MntRam.backend(mnt_work)->seek(second_file(handle), off);
}
static embed_bool second_readdir(int handle, protocore_mnt_stat *out, char *name, embed_word name_cap)
{
    return MntRam.backend(mnt_work)->readdir(second_file(handle), out, name, name_cap);
}
static embed_bool second_close(int handle)
{
    MntRam.backend(mnt_work)->close(second_file(handle));
    return EMBED_TRUE;
}

// Bind "/" in the second store. The result is the root.
static int second_root(void)
{
    s_second = *MntRam.backend(mnt_work);
    s_second.open = second_open;
    s_second.opendir = second_opendir;
    s_second.read = second_read;
    s_second.write = second_write;
    s_second.seek = second_seek;
    s_second.readdir = second_readdir;
    s_second.close = second_close;
    s_second_calls = 0u;
    Fs.mount = "/";
    Fs.backend = &s_second;
    Fs.begin(protocore_filesystem_span());
    TEST_ASSERT_NULL(Fs.backend); // the next bind has the mounted store again
    return Fs.i32;
}

// A root in a store of its own is not the root of the same name in the mounted store. Each call on it reaches its own
// store, also with no store in the mount. A handle goes back to the store that opened the file.
void test_a_root_has_a_store_of_its_own(void)
{
    make_tree();
    Fs.mount = "/";
    Fs.begin(protocore_filesystem_span());
    const int mounted = Fs.i32;
    const int root = second_root();
    TEST_ASSERT_TRUE(root > 0);
    TEST_ASSERT_NOT_EQUAL(mounted, root);
    TEST_ASSERT_EQUAL_INT(root, second_root());

    MntV.args.backend = EMBED_NULL;
    Mnt.mount(mnt_work);
    Fs.path = (FsPathArgs){.root = mounted, .dir = "/t/f", .name = ""};
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    Fs.path.root = root;
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);

    char octets[4] = {0};
    Fs.io.mode = PROTOCORE_MNT_RDWR;
    Fs.open(protocore_filesystem_span());
    const int handle = Fs.i32;
    TEST_ASSERT_TRUE(handle >= 0);
    Fs.io.handle = handle;
    Fs.io.wbuf = "xy";
    Fs.io.n = 2u;
    Fs.write(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(2, Fs.i32);
    Fs.io.off = 0u;
    Fs.seek(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.io.buf = octets;
    Fs.read(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(2, Fs.i32);
    TEST_ASSERT_EQUAL_STRING("xy", octets);
    Fs.close(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_UINT(4u, s_second_calls);

    protocore_mnt_stat st;
    char name[PROTOCORE_FILESYSTEM_PATH_MAX];
    Fs.path.dir = "/t";
    Fs.opendir(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.i32 >= 0);
    Fs.io.handle = Fs.i32;
    Fs.io.stat = &st;
    Fs.io.name_out = name;
    Fs.io.name_cap = EMBED_SIZEOF(name);
    Fs.readdir(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.close(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_UINT(6u, s_second_calls);
    Fs.path = (FsPathArgs){.root = PROTOCORE_FS_MAX_ROOTS, .dir = "/t/f", .name = ""};
    Fs.exists(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok); // no such root
    mount_ram();
}

static int s_far_closed;

static int far_open(const char *path, int mode)
{
    (void)path;
    (void)mode;
    return 0x10000;
}
static embed_bool far_close(int handle)
{
    s_far_closed = handle;
    return EMBED_TRUE;
}

// A handle of this file has room for 16 bits of the store handle. A larger one closes again, and the open fails.
void test_a_store_handle_past_its_room_fails_the_open(void)
{
    make_tree();
    protocore_mnt_backend far = *MntRam.backend(mnt_work);
    far.open = far_open;
    far.close = far_close;
    MntV.args.backend = &far;
    Mnt.mount(mnt_work);
    s_far_closed = 0;
    name_path("/t/f");
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    TEST_ASSERT_EQUAL_INT(0x10000, s_far_closed);
    mount_ram();
}

void test_seek_moves_the_position_of_a_handle(void)
{
    make_tree();
    name_path("/t/f");
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    const int file = Fs.i32;
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, file);
    char out[2] = {0};
    Fs.io.handle = file;
    Fs.io.off = 1u;
    Fs.seek(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    Fs.io.buf = out;
    Fs.io.n = 1u;
    Fs.read(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(1, Fs.i32);
    TEST_ASSERT_EQUAL_CHAR('t', out[0]);
    Fs.io.off = PROTOCORE_MNT_RAM_FILE_SIZE + 1u; // past the end of each file of the store
    Fs.seek(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    MntV.args.backend = EMBED_NULL;
    Mnt.mount(mnt_work);
    Fs.seek(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    mount_ram();
    Fs.io.handle = file;
    Fs.close(protocore_filesystem_span());
}

void test_a_directory_read_ends(void)
{
    make_tree();
    name_path("/t/d");
    Fs.opendir(protocore_filesystem_span());
    const int directory = Fs.i32;
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, directory);
    protocore_mnt_stat st;
    char name[PROTOCORE_FILESYSTEM_PATH_MAX];
    Fs.io.handle = directory;
    Fs.io.stat = &st;
    Fs.io.name_out = name;
    Fs.io.name_cap = EMBED_SIZEOF(name);
    Fs.readdir(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    TEST_ASSERT_EQUAL_STRING("g", name);
    Fs.readdir(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    MntV.args.backend = EMBED_NULL;
    Mnt.mount(mnt_work);
    Fs.readdir(protocore_filesystem_span());
    TEST_ASSERT_FALSE(Fs.ok);
    mount_ram();
    Fs.close(protocore_filesystem_span());
}

// The bind of a root, in a borrow with no root yet.
void test_a_bind_makes_and_bounds_its_roots(void)
{
    static _Alignas(16) embed_u8 work[PROTOCORE_FILESYSTEM_BORROW];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = EMBED_SIZEOF(work));
    make_tree();
    Fs.mount = EMBED_NULL;
    Fs.begin(work);
    TEST_ASSERT_EQUAL_INT(0, Fs.i32);
    Fs.mount = "";
    Fs.begin(work);
    TEST_ASSERT_EQUAL_INT(0, Fs.i32); // each of the two is "/"

    // The store refuses a directory with no parent. Thus the bind makes each directory above the root first.
    Fs.mount = "a/b/c";
    Fs.begin(work);
    TEST_ASSERT_EQUAL_INT(1, Fs.i32);
    TEST_ASSERT_TRUE(present("/a/b/c"));

    Fs.mount = "a/name/longer/than/the/bound";
    Fs.begin(work);
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    Fs.mount = long_path(PROTOCORE_FILESYSTEM_PATH_MAX + 1u);
    Fs.begin(work);
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);

    // A bind with no store still takes a root
    MntV.args.backend = EMBED_NULL;
    Mnt.mount(mnt_work);
    for (int root = 2; root < PROTOCORE_FS_MAX_ROOTS; root++)
    {
        static const char *const NAME[] = {"/r2/", "/r3", "/r4", "/r5"};
        Fs.mount = NAME[root - 2];
        Fs.begin(work);
        TEST_ASSERT_EQUAL_INT(root, Fs.i32);
    }
    Fs.mount = "/one/more";
    Fs.begin(work);
    TEST_ASSERT_EQUAL_INT(-1, Fs.i32);
    mount_ram();
}

// ---------------------------------------------------------------------------
// The RAM store with no accessor in front of it. A backend checks each argument itself.
// ---------------------------------------------------------------------------

// A file and a directory are different kinds. No call for the one takes the other, by its path or by its handle.
void test_the_ram_store_keeps_files_and_directories_apart()
{
    const protocore_mnt_backend *const ram = MntRam.backend(mnt_work);
    embed_u8 data[4] = {1, 2, 3, 4};
    protocore_mnt_stat st;
    char name[16];
    TEST_ASSERT_TRUE(ram->mkdir("/d"));
    const int file = ram->open("/f", PROTOCORE_MNT_WRITE);
    const int dir = ram->opendir("/d");
    TEST_ASSERT_TRUE(file >= 0 && dir >= 0);

    TEST_ASSERT_EQUAL_INT(-1, ram->open("/d", PROTOCORE_MNT_READ));
    TEST_ASSERT_EQUAL_INT(-1, ram->read(dir, data, 1u));
    TEST_ASSERT_EQUAL_INT(-1, ram->write(dir, data, 1u));
    TEST_ASSERT_FALSE(ram->seek(dir, 0u));
    TEST_ASSERT_EQUAL_INT32(-1, (embed_i32)ram->size("/d")); // Explicit cast: a size of the store fits 32 bits
    TEST_ASSERT_FALSE(ram->remove("/d"));
    TEST_ASSERT_EQUAL_INT(-1, ram->opendir("/f"));
    TEST_ASSERT_FALSE(ram->rmdir("/f"));
    TEST_ASSERT_FALSE(ram->readdir(file, &st, name, EMBED_SIZEOF(name)));
    TEST_ASSERT_FALSE(ram->mkdir("/f"));
    TEST_ASSERT_EQUAL_INT(4, ram->write(file, data, 4u));
    TEST_ASSERT_EQUAL_INT32(4, (embed_i32)ram->size("/f")); // Explicit cast: as above
}

// A path that is not there, no path at all, and a handle that is not open each give a refusal.
void test_the_ram_store_refuses_what_is_not_there()
{
    const protocore_mnt_backend *const ram = MntRam.backend(mnt_work);
    embed_u8 data[1] = {0};
    protocore_mnt_stat st;
    char name[16];
    TEST_ASSERT_EQUAL_INT(-1, ram->open(EMBED_NULL, PROTOCORE_MNT_READ));
    TEST_ASSERT_EQUAL_INT(-1, ram->opendir(EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(-1, ram->opendir("/gone"));
    TEST_ASSERT_EQUAL_INT(-1, ram->opendir("gone"));
    TEST_ASSERT_FALSE(ram->mkdir(EMBED_NULL));
    TEST_ASSERT_FALSE(ram->rmdir("/gone"));
    TEST_ASSERT_FALSE(ram->remove("/gone"));
    TEST_ASSERT_FALSE(ram->rename(EMBED_NULL, "/a"));
    TEST_ASSERT_FALSE(ram->rename("/a", EMBED_NULL));
    TEST_ASSERT_FALSE(ram->stat(EMBED_NULL, &st));
    TEST_ASSERT_FALSE(ram->stat("/", EMBED_NULL));
    TEST_ASSERT_FALSE(ram->stat("/gone", &st));
    TEST_ASSERT_FALSE(ram->stat("gone", &st));
    TEST_ASSERT_EQUAL_INT32(-1, (embed_i32)ram->size("/gone")); // Explicit cast: a size of the store fits 32 bits

    const int root = ram->opendir("/");
    TEST_ASSERT_TRUE(root >= 0);
    TEST_ASSERT_FALSE(ram->readdir(root, EMBED_NULL, name, EMBED_SIZEOF(name)));
    TEST_ASSERT_FALSE(ram->readdir(root, &st, EMBED_NULL, EMBED_SIZEOF(name)));
    TEST_ASSERT_FALSE(ram->readdir(root, &st, name, 0u));
    ram->close(root);
    static const int NO_HANDLE[] = {-1, PROTOCORE_MNT_MAX_OPEN};
    for (embed_word at = 0u; at < 3u; at++)
    {
        const int handle = at < 2u ? NO_HANDLE[at] : root;
        TEST_ASSERT_EQUAL_INT(-1, ram->read(handle, data, 1u));
        TEST_ASSERT_EQUAL_INT(-1, ram->write(handle, data, 1u));
        TEST_ASSERT_FALSE(ram->seek(handle, 0u));
        TEST_ASSERT_FALSE(ram->readdir(handle, &st, name, EMBED_SIZEOF(name)));
        ram->close(handle);
    }
}

// Each open handle in use: neither an open nor a listing gets one. A name of the longest length and one octet more has
// no room. A seek past the end of the longest file has no place.
void test_the_ram_store_at_its_limits()
{
    const protocore_mnt_backend *const ram = MntRam.backend(mnt_work);
    char name[PROTOCORE_MNT_NAME_MAX + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = name, .val = 'n', .bytes = EMBED_SIZEOF(name));
    name[PROTOCORE_MNT_NAME_MAX] = '\0';
    TEST_ASSERT_FALSE(ram->mkdir(name));
    name[PROTOCORE_MNT_NAME_MAX - 1] = '\0';
    TEST_ASSERT_TRUE(ram->mkdir(name));
    int file = -1;
    for (int at = 0; at < PROTOCORE_MNT_MAX_OPEN; at++)
    {
        file = ram->open("/f", PROTOCORE_MNT_WRITE);
        TEST_ASSERT_TRUE(file >= 0);
    }
    TEST_ASSERT_EQUAL_INT(-1, ram->open("/f", PROTOCORE_MNT_WRITE));
    TEST_ASSERT_EQUAL_INT(-1, ram->opendir("/"));
    TEST_ASSERT_TRUE(ram->seek(file, PROTOCORE_MNT_RAM_FILE_SIZE));
    TEST_ASSERT_FALSE(ram->seek(file, PROTOCORE_MNT_RAM_FILE_SIZE + 1u));
}

// A listing of a directory has the entries one level below it, each with its own name. An entry whose name does not fit
// the buffer of the caller is not in the listing, and the next one is.
void test_the_ram_store_lists_one_level()
{
    const protocore_mnt_backend *const ram = MntRam.backend(mnt_work);
    protocore_mnt_stat st;
    char name[4];
    TEST_ASSERT_TRUE(ram->mkdir("/d"));
    TEST_ASSERT_TRUE(ram->mkdir("/d/long_name"));
    TEST_ASSERT_TRUE(ram->mkdir("/d/s"));
    TEST_ASSERT_TRUE(ram->mkdir("/d/s/x"));
    TEST_ASSERT_TRUE(ram->mkdir("/dd"));
    const int dir = ram->opendir("/d");
    TEST_ASSERT_TRUE(ram->readdir(dir, &st, name, EMBED_SIZEOF(name)));
    TEST_ASSERT_EQUAL_STRING("s", name);
    TEST_ASSERT_TRUE(st.is_dir);
    TEST_ASSERT_FALSE(ram->readdir(dir, &st, name, EMBED_SIZEOF(name)));
    TEST_ASSERT_FALSE(ram->rmdir("/d"));
    TEST_ASSERT_TRUE(ram->rmdir("/dd"));
}

// A listing of the root has the entries of the root alone. A path with no name behind its last separator is no entry of
// a listing.
void test_the_ram_store_lists_the_root()
{
    const protocore_mnt_backend *const ram = MntRam.backend(mnt_work);
    protocore_mnt_stat st;
    char name[16];
    TEST_ASSERT_TRUE(ram->mkdir("/d"));
    TEST_ASSERT_TRUE(ram->mkdir("/d/s"));
    TEST_ASSERT_TRUE(ram->mkdir("/d/"));
    TEST_ASSERT_TRUE(ram->mkdir("/e"));
    const int root = ram->opendir("/");
    TEST_ASSERT_TRUE(ram->readdir(root, &st, name, EMBED_SIZEOF(name)));
    TEST_ASSERT_EQUAL_STRING("d", name);
    TEST_ASSERT_TRUE(ram->readdir(root, &st, name, EMBED_SIZEOF(name)));
    TEST_ASSERT_EQUAL_STRING("e", name);
    TEST_ASSERT_FALSE(ram->readdir(root, &st, name, EMBED_SIZEOF(name)));
    const int dir = ram->opendir("/d");
    TEST_ASSERT_TRUE(ram->readdir(dir, &st, name, EMBED_SIZEOF(name)));
    TEST_ASSERT_EQUAL_STRING("s", name);
    TEST_ASSERT_FALSE(ram->readdir(dir, &st, name, EMBED_SIZEOF(name)));
}
