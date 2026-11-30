// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The RAM block buffer of the mount (server/storage/mnt_block). The cases put it over the RAM backend, and read the
// store through the vtable of the RAM backend itself. Thus each case sees what got to the store, and when.

#include "server/storage/mnt_block/mnt_block.h"
#include "server/storage/filesystem/filesystem.h" // PROTOCORE_FS_BLOCK
#include "server/storage/mnt_ram/mnt_ram.h"

#include <unity.h>

static uint8_t mnt_work[16]; // the borrow an entry takes; Mnt never reads it

static const protocore_mnt_backend *s_store;
static const protocore_mnt_backend *s_block;
static uint8_t s_bytes[PROTOCORE_MNT_RAM_FILE_SIZE];

void setUp(void)
{
    s_store = MntRam.backend(mnt_work);
    MntRam.format(mnt_work);
    MntV.args.backend = s_store;
    s_block = MntBlock.over(protocore_mnt_block_span());
    for (size_t i = 0u; i < sizeof(s_bytes); i++)
    {
        s_bytes[i] = (uint8_t)(i * 7u + 3u);
    }
}
void tearDown(void)
{
}

static_assert(PROTOCORE_MNT_RAM_FILE_SIZE >= 2 * PROTOCORE_FS_BLOCK,
              "the cases write two blocks into one file of the RAM backend");

// The pair answers through one vtable, and the RAM backend has no sync. Thus the pair has none either: a buffer over a
// store that cannot promise durability cannot promise it.
void test_the_pair_has_a_vtable_and_no_sync_where_the_store_has_none(void)
{
    TEST_ASSERT_NOT_NULL(s_block);
    TEST_ASSERT_NULL(s_block->sync);
}

// There is no store to put the buffer over. Thus there is no pair.
void test_over_no_store_is_null(void)
{
    MntV.args.backend = NULL;
    TEST_ASSERT_NULL(MntBlock.over(protocore_mnt_block_span()));
}

// A write shorter than a block stays in RAM. The store gets it at the close.
void test_a_short_write_stays_in_ram_until_the_close(void)
{
    const int h = s_block->open("/f", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_TRUE(h >= 0);
    TEST_ASSERT_EQUAL_INT(100, s_block->write(h, s_bytes, 100u));
    TEST_ASSERT_EQUAL_INT(0, (int)s_store->size("/f"));
    s_block->close(h);
    TEST_ASSERT_EQUAL_INT(100, (int)s_store->size("/f"));
}

// The block goes to the store when it is full, as one whole block, and the rest of the write stays in RAM.
void test_a_full_block_goes_to_the_store_whole(void)
{
    const int h = s_block->open("/f", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_EQUAL_INT(300, s_block->write(h, s_bytes, 300u));
    TEST_ASSERT_EQUAL_INT(0, (int)s_store->size("/f"));
    TEST_ASSERT_EQUAL_INT(300, s_block->write(h, s_bytes + 300, 300u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_FS_BLOCK, (int)s_store->size("/f"));
    s_block->close(h);
    TEST_ASSERT_EQUAL_INT(600, (int)s_store->size("/f"));

    uint8_t back[600];
    const int r = s_store->open("/f", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(600, s_store->read(r, back, sizeof(back)));
    s_store->close(r);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(s_bytes, back, sizeof(back));
}

// A call that names a path flushes the blocks first. Thus a stat sees each byte that a write gave, and the file stays
// open.
void test_a_stat_sees_the_bytes_that_wait_in_ram(void)
{
    const int h = s_block->open("/f", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_EQUAL_INT(100, s_block->write(h, s_bytes, 100u));
    protocore_mnt_stat st = {0};
    TEST_ASSERT_TRUE(s_block->stat("/f", &st));
    TEST_ASSERT_EQUAL_UINT64(100u, st.size);
    TEST_ASSERT_EQUAL_INT(50, s_block->write(h, s_bytes + 100, 50u));
    s_block->close(h);
    TEST_ASSERT_EQUAL_INT(150, (int)s_store->size("/f"));
}

// The SFTP server seeks before each WRITE. A seek to the position that the caller sees already keeps the block. Thus
// the run still gathers.
void test_a_seek_to_the_position_keeps_the_block(void)
{
    const int h = s_block->open("/f", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_EQUAL_INT(100, s_block->write(h, s_bytes, 100u));
    TEST_ASSERT_TRUE(s_block->seek(h, 100u));
    TEST_ASSERT_EQUAL_INT(100, s_block->write(h, s_bytes + 100, 100u));
    TEST_ASSERT_EQUAL_INT(0, (int)s_store->size("/f"));
    s_block->close(h);
    TEST_ASSERT_EQUAL_INT(200, (int)s_store->size("/f"));
}

// A seek away from the end of the block puts the block in the store first, and the write after it lands at the seek.
void test_a_seek_away_writes_the_block_and_moves(void)
{
    const int h = s_block->open("/f", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_EQUAL_INT(200, s_block->write(h, s_bytes, 200u));
    TEST_ASSERT_TRUE(s_block->seek(h, 50u));
    TEST_ASSERT_EQUAL_INT(200, (int)s_store->size("/f"));
    TEST_ASSERT_EQUAL_INT(10, s_block->write(h, s_bytes + 500, 10u));
    s_block->close(h);

    uint8_t back[200];
    const int r = s_store->open("/f", PROTOCORE_MNT_READ);
    TEST_ASSERT_EQUAL_INT(200, s_store->read(r, back, sizeof(back)));
    s_store->close(r);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(s_bytes, back, 50u);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(s_bytes + 500, back + 50, 10u);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(s_bytes + 60, back + 60, 140u);
}

// Short reads across the edge of a block, and an aligned read of a whole block, give the bytes of the file in order.
void test_reads_through_the_block_give_the_file_in_order(void)
{
    const int w = s_store->open("/f", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_EQUAL_INT(700, s_store->write(w, s_bytes, 700u));
    s_store->close(w);

    uint8_t back[700];
    const int h = s_block->open("/f", PROTOCORE_MNT_READ);
    size_t at = 0u;
    while (at < 500u)
    {
        TEST_ASSERT_EQUAL_INT(10, s_block->read(h, back + at, 10u));
        at += 10u;
    }
    TEST_ASSERT_TRUE(s_block->seek(h, 0u));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_FS_BLOCK, s_block->read(h, back, PROTOCORE_FS_BLOCK));
    TEST_ASSERT_EQUAL_INT(700 - PROTOCORE_FS_BLOCK, s_block->read(h, back + PROTOCORE_FS_BLOCK, 300u));
    TEST_ASSERT_EQUAL_INT(0, s_block->read(h, back, 10u));
    s_block->close(h);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(s_bytes, back, sizeof(back));
}

// A second handle on the same file reads the bytes that the first one wrote, before the first one closes.
void test_a_second_handle_reads_what_the_first_wrote(void)
{
    const int h = s_block->open("/f", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_EQUAL_INT(100, s_block->write(h, s_bytes, 100u));
    const int r = s_block->open("/f", PROTOCORE_MNT_READ);
    TEST_ASSERT_TRUE(r >= 0);
    uint8_t back[100];
    TEST_ASSERT_EQUAL_INT(100, s_block->read(r, back, sizeof(back)));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(s_bytes, back, sizeof(back));
    s_block->close(r);
    s_block->close(h);
}

// The store takes PROTOCORE_MNT_RAM_FILE_SIZE bytes of one file, and refuses the rest. The write reports the refusal.
void test_a_write_that_the_store_refuses_is_an_error(void)
{
    static uint8_t big[PROTOCORE_MNT_RAM_FILE_SIZE + PROTOCORE_FS_BLOCK];
    const int h = s_block->open("/f", PROTOCORE_MNT_WRITE);
    TEST_ASSERT_EQUAL_INT(-1, s_block->write(h, big, sizeof(big)));
    TEST_ASSERT_EQUAL_INT(-1, s_block->write(h, big, 1u));
    s_block->close(h);
}
