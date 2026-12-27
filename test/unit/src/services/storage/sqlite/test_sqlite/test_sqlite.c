// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SQLite3 on-disk file-format reader (services/storage/sqlite/sqlite_format.h).
//
// The publisher gives the format as a field-offset table (sqlite.org/fileformat2.html). Sec 1.3 is the 100-byte
// database header, and sec 1.6 is the b-tree page header. Sec 2.1 is the varint and the record serial-type chart.
//
// The main case is test_fileformat_database_header_offsets. It reads every field of a database that an authoritative
// sqlite3 build wrote. It checks each against the offset, width and sense that the table gives it. Thus a field read
// from the wrong offset or with the wrong endianness fails, even when the file parses.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "db_multipage.h"
#include "db_overflow.h"
#include "memoria_operor/memoria_operor.h"
#include "services/storage/sqlite/sqlite_format/sqlite_format.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// Sec 1.3.1: every valid SQLite database file begins with these 16 bytes (in hex): 53 51 4c 69 74 65 20 66 6f 72 6d 61
// 74 20 33 00. That is the UTF-8 "SQLite format 3" plus its NUL.
void test_fileformat_magic_header_string(void)
{
    static const embed_u8 MAGIC[16] = {0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66,
                                       0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MAGIC, DB_MULTIPAGE, 16);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MAGIC, OVF_PAGE1, 16);

    SqliteDbHeader h;
    embed_u8 bad[100];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (DB_MULTIPAGE), .bytes = (EMBED_SIZEOF(bad)));
    TEST_ASSERT_TRUE(protocore_sqlite_parse_db_header(bad, EMBED_SIZEOF(bad), &h));
    bad[15] = 0x01; // the NUL at the end is part of the magic
    TEST_ASSERT_FALSE(protocore_sqlite_parse_db_header(bad, EMBED_SIZEOF(bad), &h));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (DB_MULTIPAGE), .bytes = (EMBED_SIZEOF(bad)));
    bad[0] = 0x73; // lowercase 's'
    TEST_ASSERT_FALSE(protocore_sqlite_parse_db_header(bad, EMBED_SIZEOF(bad), &h));

    // A buffer shorter than the 100-byte header cannot carry one.
    TEST_ASSERT_FALSE(protocore_sqlite_parse_db_header(DB_MULTIPAGE, 99, &h));
    TEST_ASSERT_FALSE(protocore_sqlite_parse_db_header(DB_MULTIPAGE, 0, &h));
}

// Big-endian field readers. Thus each expectation below is the value at the offset that the published table names,
// whatever the parser did.
static embed_u16 be16(const embed_u8 *p, embed_word off)
{
    return (embed_u16)((p[off] << 8) | p[off + 1]);
}

static embed_u32 be32(const embed_u8 *p, embed_word off)
{
    return ((embed_u32)p[off] << 24) | ((embed_u32)p[off + 1] << 16) | ((embed_u32)p[off + 2] << 8) |
           (embed_u32)p[off + 3];
}

// The main case: sec 1.3's Database Header Format table, field by field, over a real file.
void test_fileformat_database_header_offsets(void)
{
    SqliteDbHeader h;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_db_header(DB_MULTIPAGE, DB_MP_PAGE_SIZE, &h));

    TEST_ASSERT_EQUAL_UINT32(be16(DB_MULTIPAGE, 16), h.page_size); // offset 16, 2 bytes
    TEST_ASSERT_EQUAL_UINT8(DB_MULTIPAGE[18], h.write_version);    // offset 18, 1 byte
    TEST_ASSERT_EQUAL_UINT8(DB_MULTIPAGE[19], h.read_version);     // offset 19, 1 byte
    TEST_ASSERT_EQUAL_UINT8(DB_MULTIPAGE[20], h.reserved_per_page);
    TEST_ASSERT_EQUAL_UINT32(be32(DB_MULTIPAGE, 24), h.file_change_counter);
    TEST_ASSERT_EQUAL_UINT32(be32(DB_MULTIPAGE, 28), h.page_count);
    TEST_ASSERT_EQUAL_UINT32(be32(DB_MULTIPAGE, 32), h.freelist_first);
    TEST_ASSERT_EQUAL_UINT32(be32(DB_MULTIPAGE, 36), h.freelist_count);
    TEST_ASSERT_EQUAL_UINT32(be32(DB_MULTIPAGE, 40), h.schema_cookie);
    TEST_ASSERT_EQUAL_UINT32(be32(DB_MULTIPAGE, 44), h.schema_format);
    TEST_ASSERT_EQUAL_UINT32(be32(DB_MULTIPAGE, 56), h.text_encoding);
    TEST_ASSERT_EQUAL_UINT32(be32(DB_MULTIPAGE, 60), h.user_version);
    TEST_ASSERT_EQUAL_UINT32(be32(DB_MULTIPAGE, 68), h.application_id);
    TEST_ASSERT_EQUAL_UINT32(be32(DB_MULTIPAGE, 96), h.protocore_sqlite_version);

    // Sec 1.3 also fixes what several of those values may be. The page size is the page size of the fixture build. The
    // encoding value 1 means UTF-8, and the schema format is one of 1..4.
    TEST_ASSERT_EQUAL_UINT32(DB_MP_PAGE_SIZE, h.page_size);
    TEST_ASSERT_EQUAL_UINT32(1u, h.text_encoding);
    TEST_ASSERT_TRUE(h.schema_format >= 1u && h.schema_format <= 4u);
    // The format fixes offsets 21/22/23 at 64 / 32 / 32.
    TEST_ASSERT_EQUAL_UINT8(64, DB_MULTIPAGE[21]);
    TEST_ASSERT_EQUAL_UINT8(32, DB_MULTIPAGE[22]);
    TEST_ASSERT_EQUAL_UINT8(32, DB_MULTIPAGE[23]);
}

// Sec 1.3.2: the page size is a power of two from 512 to 32768. The value 1 is the magic number for 65536, which does
// not fit the two-byte field.
void test_fileformat_page_size_encoding(void)
{
    embed_u8 hdr[100];
    SqliteDbHeader h;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (hdr), .src = (DB_MULTIPAGE), .bytes = (EMBED_SIZEOF(hdr)));

    static const embed_u32 VALID[7] = {512, 1024, 2048, 4096, 8192, 16384, 32768};
    for (unsigned i = 0; i < 7; i++)
    {
        hdr[16] = (embed_u8)(VALID[i] >> 8);
        hdr[17] = (embed_u8)(VALID[i] & 0xFF);
        TEST_ASSERT_TRUE(protocore_sqlite_parse_db_header(hdr, EMBED_SIZEOF(hdr), &h));
        TEST_ASSERT_EQUAL_UINT32(VALID[i], h.page_size);
    }

    hdr[16] = 0x00;
    hdr[17] = 0x01; // the on-disk 1
    TEST_ASSERT_TRUE(protocore_sqlite_parse_db_header(hdr, EMBED_SIZEOF(hdr), &h));
    TEST_ASSERT_EQUAL_UINT32(65536u, h.page_size);

    static const embed_u16 INVALID[4] = {0, 3, 256, 1000}; // zero, not a power of two, below 512
    for (unsigned i = 0; i < 4; i++)
    {
        hdr[16] = (embed_u8)(INVALID[i] >> 8);
        hdr[17] = (embed_u8)(INVALID[i] & 0xFF);
        TEST_ASSERT_FALSE(protocore_sqlite_parse_db_header(hdr, EMBED_SIZEOF(hdr), &h));
    }
}

// sec 2.1: a varint is big-endian, the low seven bits of each of the first eight bytes and all eight
// bits of a ninth. Each expectation below is that definition applied by hand.
void test_fileformat_varint_decoding(void)
{
    static const struct
    {
        embed_u8 enc[9];
        embed_word len;
        embed_u64 value;
        const char *how;
    } CASES[] = {
        {{0x00}, 1, 0ull, "0"},
        {{0x7F}, 1, 127ull, "2^7-1"},
        {{0x81, 0x00}, 2, 128ull, "(1<<7)|0"},
        {{0x81, 0x01}, 2, 129ull, "(1<<7)|1"},
        {{0xFF, 0x7F}, 2, 16383ull, "(0x7f<<7)|0x7f"},
        {{0x81, 0x80, 0x00}, 3, 16384ull, "(1<<14)"},
        {{0xFF, 0xFF, 0x7F}, 3, 2097151ull, "2^21-1"},
        {{0x81, 0x80, 0x80, 0x00}, 4, 2097152ull, "(1<<21)"},
        {{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F}, 8, 0x00FFFFFFFFFFFFFFull, "2^56-1"},
        // The ninth byte contributes all eight of its bits. Thus eight 0x7f septets plus 0xff is 2^64-1.
        {{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, 9, 0xFFFFFFFFFFFFFFFFull, "2^64-1"},
        // In a nine-byte varint, the first byte's septet is the most significant. It is above the seven septets and the
        // whole ninth byte below it: 7*7 + 8 = 57 bits. Thus its low bit is 2^57.
        {{0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00}, 9, 0x0200000000000000ull, "1<<57"},
    };
    for (unsigned i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u64 v = 0xA5A5A5A5A5A5A5A5ull;
        TEST_ASSERT_EQUAL_UINT32_MESSAGE((embed_u32)CASES[i].len,
                                         (embed_u32)protocore_sqlite_varint_decode(CASES[i].enc, 9, &v), CASES[i].how);
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(CASES[i].value, v, CASES[i].how);
    }

    // A buffer that ends while the continuation bit is still set holds no complete varint.
    static const embed_u8 TRUNC[3] = {0x81, 0x80, 0x80};
    embed_u64 v = 0;
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_sqlite_varint_decode(TRUNC, 1, &v));
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_sqlite_varint_decode(TRUNC, 3, &v));
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_sqlite_varint_decode(TRUNC, 0, &v));
}

// sec 2.1: "A varint is between 1 and 9 bytes in length ... whichever is shorter". Thus a value below
// 2^(7n) takes n bytes for n up to 8 and anything at or above 2^56 takes nine. Encode then decode
// must be the identity at each of those boundaries.
void test_fileformat_varint_length_boundaries(void)
{
    static const struct
    {
        embed_u64 value;
        embed_word len;
    } CASES[] = {
        {0ull, 1},       {(1ull << 7) - 1, 1},       {1ull << 7, 2},  {(1ull << 14) - 1, 2},
        {1ull << 14, 3}, {(1ull << 21) - 1, 3},      {1ull << 21, 4}, {(1ull << 28) - 1, 4},
        {1ull << 28, 5}, {(1ull << 35) - 1, 5},      {1ull << 35, 6}, {(1ull << 42) - 1, 6},
        {1ull << 42, 7}, {(1ull << 49) - 1, 7},      {1ull << 49, 8}, {(1ull << 56) - 1, 8},
        {1ull << 56, 9}, {0xFFFFFFFFFFFFFFFFull, 9},
    };
    for (unsigned i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u8 enc[9];
        embed_word n = protocore_sqlite_varint_encode(CASES[i].value, enc, EMBED_SIZEOF(enc));
        TEST_ASSERT_EQUAL_UINT32((embed_u32)CASES[i].len, (embed_u32)n);

        embed_u64 back = 0;
        TEST_ASSERT_EQUAL_UINT32((embed_u32)n, (embed_u32)protocore_sqlite_varint_decode(enc, n, &back));
        TEST_ASSERT_EQUAL_UINT64(CASES[i].value, back);

        // The call refuses a buffer one byte short of the encoding, and does not write into it.
        TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_sqlite_varint_encode(CASES[i].value, enc, n - 1));
    }
}

// sec 2.1's "Serial Type Codes Of The Record Format" chart, entry by entry.
void test_fileformat_serial_type_content_sizes(void)
{
    TEST_ASSERT_EQUAL_UINT64(0ull, protocore_sqlite_serial_type_size(0));  // EMBED_NULL
    TEST_ASSERT_EQUAL_UINT64(1ull, protocore_sqlite_serial_type_size(1));  // 8-bit int
    TEST_ASSERT_EQUAL_UINT64(2ull, protocore_sqlite_serial_type_size(2));  // 16-bit
    TEST_ASSERT_EQUAL_UINT64(3ull, protocore_sqlite_serial_type_size(3));  // 24-bit
    TEST_ASSERT_EQUAL_UINT64(4ull, protocore_sqlite_serial_type_size(4));  // 32-bit
    TEST_ASSERT_EQUAL_UINT64(6ull, protocore_sqlite_serial_type_size(5));  // 48-bit
    TEST_ASSERT_EQUAL_UINT64(8ull, protocore_sqlite_serial_type_size(6));  // 64-bit
    TEST_ASSERT_EQUAL_UINT64(8ull, protocore_sqlite_serial_type_size(7));  // IEEE 754 double
    TEST_ASSERT_EQUAL_UINT64(0ull, protocore_sqlite_serial_type_size(8));  // the constant 0
    TEST_ASSERT_EQUAL_UINT64(0ull, protocore_sqlite_serial_type_size(9));  // the constant 1
    TEST_ASSERT_EQUAL_UINT64(0ull, protocore_sqlite_serial_type_size(10)); // reserved
    TEST_ASSERT_EQUAL_UINT64(0ull, protocore_sqlite_serial_type_size(11)); // reserved

    // N >= 12 and even: a BLOB of (N-12)/2 bytes. N >= 13 and odd: TEXT of (N-13)/2.
    TEST_ASSERT_EQUAL_UINT64(0ull, protocore_sqlite_serial_type_size(12));
    TEST_ASSERT_EQUAL_UINT64(0ull, protocore_sqlite_serial_type_size(13));
    TEST_ASSERT_EQUAL_UINT64(1ull, protocore_sqlite_serial_type_size(14));
    TEST_ASSERT_EQUAL_UINT64(1ull, protocore_sqlite_serial_type_size(15));
    TEST_ASSERT_EQUAL_UINT64(494ull, protocore_sqlite_serial_type_size(1000)); // (1000-12)/2
    TEST_ASSERT_EQUAL_UINT64(494ull, protocore_sqlite_serial_type_size(1001)); // (1001-13)/2
}

// Sec 1.6's B-tree Page Header Format table, read off page 1 of a real file and off a real interior root page. On page
// 1, the b-tree header starts at 100, after the database header.
void test_fileformat_btree_page_header_offsets(void)
{
    SqliteBtreeHeader b;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_btree_header(DB_MULTIPAGE, DB_MP_PAGE_SIZE, 100, &b));
    TEST_ASSERT_EQUAL_UINT8(DB_MULTIPAGE[100], b.type);
    TEST_ASSERT_EQUAL_UINT8(SQLITE_BTREE_LEAF_TABLE, b.type);
    TEST_ASSERT_EQUAL_UINT16(be16(DB_MULTIPAGE, 101), b.first_freeblock);
    TEST_ASSERT_EQUAL_UINT16(be16(DB_MULTIPAGE, 103), b.cell_count);
    TEST_ASSERT_EQUAL_UINT32(be16(DB_MULTIPAGE, 105), b.cell_content_start);
    TEST_ASSERT_EQUAL_UINT8(DB_MULTIPAGE[107], b.frag_free_bytes);
    TEST_ASSERT_EQUAL_UINT8(8, b.header_size); // a leaf header is 8 bytes
    TEST_ASSERT_EQUAL_UINT32(0, b.right_most_page);

    // The overflow fixture's table root is an interior table page: 12-byte header with the
    // right-most child pointer at offset 8.
    SqliteBtreeHeader r;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_btree_header(OVF_PAGES[OVF_ROOTPAGE - 1], OVF_PAGE_SIZE, 0, &r));
    TEST_ASSERT_EQUAL_UINT8(SQLITE_BTREE_INTERIOR_TABLE, r.type);
    TEST_ASSERT_EQUAL_UINT8(12, r.header_size);
    TEST_ASSERT_EQUAL_UINT32(be32(OVF_PAGES[OVF_ROOTPAGE - 1], 8), r.right_most_page);
    TEST_ASSERT_GREATER_THAN_UINT32(0, r.right_most_page);
}

// sec 1.6: "Any other value for the b-tree page type is an error", and a header that runs past the
// page is not a header.
void test_fileformat_btree_page_type_domain(void)
{
    embed_u8 page[512];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (page), .src = (OVF_PAGES[OVF_ROOTPAGE - 1]),
               .bytes = (EMBED_SIZEOF(page)));
    SqliteBtreeHeader b;
    for (unsigned t = 0; t < 256; t++)
    {
        page[0] = (embed_u8)t;
        embed_bool want = (t == SQLITE_BTREE_INTERIOR_INDEX || t == SQLITE_BTREE_INTERIOR_TABLE ||
                           t == SQLITE_BTREE_LEAF_INDEX || t == SQLITE_BTREE_LEAF_TABLE);
        TEST_ASSERT_EQUAL_INT((int)want, (int)protocore_sqlite_parse_btree_header(page, EMBED_SIZEOF(page), 0, &b));
    }

    // An interior page needs 12 bytes of header; 11 is short.
    page[0] = SQLITE_BTREE_INTERIOR_TABLE;
    TEST_ASSERT_FALSE(protocore_sqlite_parse_btree_header(page, 11, 0, &b));
    TEST_ASSERT_TRUE(protocore_sqlite_parse_btree_header(page, 12, 0, &b));
    page[0] = SQLITE_BTREE_LEAF_TABLE;
    TEST_ASSERT_FALSE(protocore_sqlite_parse_btree_header(page, 7, 0, &b));
    TEST_ASSERT_TRUE(protocore_sqlite_parse_btree_header(page, 8, 0, &b));
}

// Sec 1.6: for the cell content area start, a zero value means 65536.
void test_fileformat_cell_content_start_zero_means_65536(void)
{
    embed_u8 page[512];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (page), .src = (OVF_PAGES[OVF_ROOTPAGE - 1]),
               .bytes = (EMBED_SIZEOF(page)));
    page[5] = 0x00;
    page[6] = 0x00;
    SqliteBtreeHeader b;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_btree_header(page, EMBED_SIZEOF(page), 0, &b));
    TEST_ASSERT_EQUAL_UINT32(65536u, b.cell_content_start);
}

// sec 1.6: "The cell pointer array of a b-tree page immediately follows the b-tree page header ...
// K 2-byte integer offsets to the cell contents."
void test_fileformat_cell_pointer_array(void)
{
    SqliteBtreeHeader b;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_btree_header(DB_MULTIPAGE, DB_MP_PAGE_SIZE, 100, &b));
    for (embed_u16 i = 0; i < b.cell_count; i++)
    {
        embed_u32 want = be16(DB_MULTIPAGE, 100 + b.header_size + 2u * i);
        TEST_ASSERT_EQUAL_UINT32(want, protocore_sqlite_cell_pointer(DB_MULTIPAGE, DB_MP_PAGE_SIZE, &b, 100, i));
    }
    // An index at or past the cell count names no cell.
    TEST_ASSERT_EQUAL_UINT32(0, protocore_sqlite_cell_pointer(DB_MULTIPAGE, DB_MP_PAGE_SIZE, &b, 100, b.cell_count));
    // A page truncated before the pointer array cannot answer either.
    TEST_ASSERT_EQUAL_UINT32(0, protocore_sqlite_cell_pointer(DB_MULTIPAGE, 100 + b.header_size + 1, &b, 100, 0));
}

// sec 2.6: page 1's b-tree is sqlite_schema, whose columns are type, name, tbl_name, rootpage, sql.
// Reading the fixture's one schema row exercises the leaf cell, the record header and every column
// decoder against a row an authoritative writer laid out.
static embed_u32 schema_rootpage(const embed_u8 *page1, embed_u32 page_size, const char *want_name)
{
    SqliteBtreeHeader b;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_btree_header(page1, page_size, 100, &b));
    for (embed_u16 i = 0; i < b.cell_count; i++)
    {
        embed_u32 off = protocore_sqlite_cell_pointer(page1, page_size, &b, 100, i);
        TEST_ASSERT_GREATER_THAN_UINT32(0, off);
        SqliteTableLeafCell cell;
        TEST_ASSERT_TRUE(protocore_sqlite_parse_table_leaf_cell(page1, page_size, page_size, 0, off, &cell));
        TEST_ASSERT_FALSE(cell.has_overflow);

        SqliteRecordCursor row;
        TEST_ASSERT_TRUE(protocore_sqlite_record_begin(&row, page1 + cell.local_off, cell.local_len));

        embed_u64 st = 0;
        const embed_u8 *val = EMBED_NULL;
        embed_u32 vlen = 0;
        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen)); // type
        TEST_ASSERT_EQUAL_UINT32(5, vlen);
        TEST_ASSERT_EQUAL_MEMORY("table", val, 5);
        TEST_ASSERT_EQUAL_UINT64((embed_u64)(13 + 2 * 5), st); // TEXT of 5 bytes

        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen)); // name
        if (vlen != EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (want_name), .cap = MMGR_CARCER_MAX) ||
            ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (val), .other = (want_name), .bytes = (vlen))) != 0)
        {
            continue;
        }
        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen)); // tbl_name
        TEST_ASSERT_EQUAL_MEMORY(want_name, val, vlen);
        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen)); // rootpage
        embed_i64 root = protocore_sqlite_column_int(st, val, vlen);
        TEST_ASSERT_GREATER_THAN_INT64(1, root);                                // page 1 is the schema itself
        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen)); // sql
        TEST_ASSERT_TRUE(st >= 13 && (st % 2) == 1);
        TEST_ASSERT_EQUAL_MEMORY("CREATE TABLE ", val, 13);
        TEST_ASSERT_FALSE(protocore_sqlite_record_next(&row, &st, &val, &vlen)); // five columns only
        return (embed_u32)root;
    }
    TEST_FAIL_MESSAGE("no schema row for the table");
    return 0;
}

void test_fileformat_schema_row(void)
{
    TEST_ASSERT_EQUAL_UINT32(2u, schema_rootpage(DB_MULTIPAGE, DB_MP_PAGE_SIZE, "t"));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)OVF_ROOTPAGE, schema_rootpage(OVF_PAGE1, OVF_PAGE_SIZE, "big"));
}

// Sec 2.1: serial types 1-6 are big-endian twos-complement integers of 1/2/3/4/6/8 bytes. Types 8 and 9 are the
// constants 0 and 1, with no content bytes.
void test_fileformat_column_int_is_signextended_big_endian(void)
{
    static const embed_u8 NEG1[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    TEST_ASSERT_EQUAL_INT64(-1, protocore_sqlite_column_int(1, NEG1, 1));
    TEST_ASSERT_EQUAL_INT64(-1, protocore_sqlite_column_int(2, NEG1, 2));
    TEST_ASSERT_EQUAL_INT64(-1, protocore_sqlite_column_int(3, NEG1, 3));
    TEST_ASSERT_EQUAL_INT64(-1, protocore_sqlite_column_int(4, NEG1, 4));
    TEST_ASSERT_EQUAL_INT64(-1, protocore_sqlite_column_int(5, NEG1, 6));
    TEST_ASSERT_EQUAL_INT64(-1, protocore_sqlite_column_int(6, NEG1, 8));

    static const embed_u8 POS[8] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02};
    TEST_ASSERT_EQUAL_INT64(0x02, protocore_sqlite_column_int(1, POS + 7, 1));
    TEST_ASSERT_EQUAL_INT64(0x0102, protocore_sqlite_column_int(2, POS + 6, 2));
    TEST_ASSERT_EQUAL_INT64(0x0102, protocore_sqlite_column_int(3, POS + 5, 3));
    TEST_ASSERT_EQUAL_INT64(0x0102, protocore_sqlite_column_int(6, POS, 8));

    // The most negative 8-bit value, and the sign bit at each width boundary.
    static const embed_u8 MIN8[1] = {0x80};
    TEST_ASSERT_EQUAL_INT64(-128, protocore_sqlite_column_int(1, MIN8, 1));
    static const embed_u8 MIN16[2] = {0x80, 0x00};
    TEST_ASSERT_EQUAL_INT64(-32768, protocore_sqlite_column_int(2, MIN16, 2));
    static const embed_u8 MIN24[3] = {0x80, 0x00, 0x00};
    TEST_ASSERT_EQUAL_INT64(-8388608, protocore_sqlite_column_int(3, MIN24, 3));

    TEST_ASSERT_EQUAL_INT64(0, protocore_sqlite_column_int(8, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_INT64(1, protocore_sqlite_column_int(9, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_INT64(0, protocore_sqlite_column_int(0, EMBED_NULL, 0)); // EMBED_NULL
}

// sec 2.1: serial type 7 is a big-endian IEEE 754-2008 64-bit float. The bit patterns below are the
// IEEE 754 encodings of 1.0 (sign 0, exponent 1023 = 0x3FF, zero mantissa) and -2.0 (sign 1,
// exponent 1024 = 0x400, zero mantissa).
void test_fileformat_column_float_is_big_endian_ieee754(void)
{
    static const embed_u8 ONE[8] = {0x3F, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    static const embed_u8 MINUS_TWO[8] = {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    static const embed_u8 ZERO[8] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_TRUE(protocore_sqlite_column_float(ONE, 8) == 1.0);
    TEST_ASSERT_TRUE(protocore_sqlite_column_float(MINUS_TWO, 8) == -2.0);
    TEST_ASSERT_TRUE(protocore_sqlite_column_float(ZERO, 8) == 0.0);
    // A value that is not eight bytes is not a serial-type-7 value.
    TEST_ASSERT_TRUE(protocore_sqlite_column_float(ONE, 7) == 0.0);
    TEST_ASSERT_TRUE(protocore_sqlite_column_float(ONE, 0) == 0.0);
}

// --- reading whole tables through the page reader ----------------------------------------------

typedef struct
{
    const embed_u8 *image;
    embed_u32 pages;
} MemDb;

static embed_bool mem_read(void *ctx, embed_u32 pgno, embed_u8 *page, embed_u32 page_size)
{
    const MemDb *db = (const MemDb *)ctx;
    if (pgno < 1 || pgno > db->pages)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (page), .src = (db->image + (embed_word)(pgno - 1) * page_size),
               .bytes = (page_size));
    return EMBED_TRUE;
}

// The multipage fixture holds 40 rows of t(a INTEGER, b TEXT), with a = 1..40 and b built from a. Thus a walk of the
// table must yield rowids 1..40 in order, with the first column equal to the rowid.
void test_table_cursor_walks_every_row_in_rowid_order(void)
{
    MemDb db = {DB_MULTIPAGE, EMBED_SIZEOF(DB_MULTIPAGE) / DB_MP_PAGE_SIZE};
    embed_u8 leaf[512];
    embed_u8 work[512];
    SqliteTableCursor c;
    embed_u32 root = schema_rootpage(DB_MULTIPAGE, DB_MP_PAGE_SIZE, "t");
    TEST_ASSERT_TRUE(protocore_sqlite_table_cursor_begin(&c, mem_read, &db, DB_MP_PAGE_SIZE, 0, root, leaf, work));

    embed_u32 seen = 0;
    embed_u64 rowid = 0;
    SqliteRecordCursor row;
    embed_u64 prev = 0;
    while (protocore_sqlite_table_cursor_next(&c, &rowid, &row))
    {
        seen++;
        TEST_ASSERT_GREATER_THAN_UINT64(prev, rowid); // strictly ascending rowids
        prev = rowid;

        embed_u64 st = 0;
        const embed_u8 *val = EMBED_NULL;
        embed_u32 vlen = 0;
        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen));
        TEST_ASSERT_EQUAL_INT64((embed_i64)rowid, protocore_sqlite_column_int(st, val, vlen));

        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen));
        TEST_ASSERT_TRUE(st >= 13 && (st % 2) == 1); // TEXT
        TEST_ASSERT_EQUAL_UINT32((embed_u32)((st - 13) / 2), vlen);
        TEST_ASSERT_EQUAL_MEMORY("row", val, 3);
    }
    TEST_ASSERT_EQUAL_UINT32(DB_MP_ROWS, seen);
    TEST_ASSERT_EQUAL_UINT64((embed_u64)DB_MP_ROWS, prev);
}

static embed_bool ovf_read(void *ctx, embed_u32 pgno, embed_u8 *page, embed_u32 page_size)
{
    (void)ctx;
    if (pgno < 1 || pgno > OVF_PAGE_COUNT || page_size != OVF_PAGE_SIZE)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (page), .src = (OVF_PAGES[pgno - 1]), .bytes = (OVF_PAGE_SIZE));
    return EMBED_TRUE;
}

// Sec 1.6: a row too large for its leaf page keeps a prefix there. It continues on a chain of overflow pages, each a
// 4-byte next-page pointer plus content. With a reassembly buffer, the cursor must hand back the whole value. Without
// one, it flags the row and yields only the prefix.
void test_overflow_chain_reassembly(void)
{
    embed_u8 leaf[OVF_PAGE_SIZE];
    embed_u8 work[OVF_PAGE_SIZE];
    embed_u8 big[OVF_ROW3_LEN + 64];
    SqliteTableCursor c;
    TEST_ASSERT_TRUE(
        protocore_sqlite_table_cursor_begin(&c, ovf_read, EMBED_NULL, OVF_PAGE_SIZE, 0, OVF_ROOTPAGE, leaf, work));
    protocore_sqlite_table_cursor_set_overflow_buf(&c, big, EMBED_SIZEOF(big));

    static const struct
    {
        embed_u32 len;
        char fill;
    } WANT[3] = {{5, 0}, {OVF_ROW2_LEN, 'A'}, {OVF_ROW3_LEN, 'B'}};

    embed_u64 rowid = 0;
    SqliteRecordCursor row;
    unsigned i = 0;
    while (protocore_sqlite_table_cursor_next(&c, &rowid, &row))
    {
        TEST_ASSERT_LESS_THAN_UINT32(3, i);
        TEST_ASSERT_EQUAL_UINT64((embed_u64)(i + 1), rowid);

        embed_u64 st = 0;
        const embed_u8 *val = EMBED_NULL;
        embed_u32 vlen = 0;
        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen)); // id
        TEST_ASSERT_EQUAL_INT64((embed_i64)rowid, protocore_sqlite_column_int(st, val, vlen));

        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen)); // data
        TEST_ASSERT_EQUAL_UINT64((embed_u64)(13 + 2 * WANT[i].len), st);
        TEST_ASSERT_EQUAL_UINT32(WANT[i].len, vlen);
        if (WANT[i].fill)
        {
            for (embed_u32 k = 0; k < vlen; k++)
            {
                TEST_ASSERT_EQUAL_CHAR(WANT[i].fill, (char)val[k]);
            }
        }
        else
        {
            TEST_ASSERT_EQUAL_MEMORY(OVF_ROW1, val, vlen);
        }
        i++;
    }
    TEST_ASSERT_EQUAL_UINT32(3, i);
}

// Without a reassembly buffer, a row that overflows still parses, but only its in-page prefix is present. Thus the
// value is shorter than the length of its serial type.
void test_overflow_without_a_buffer_yields_the_prefix(void)
{
    embed_u8 leaf[OVF_PAGE_SIZE];
    embed_u8 work[OVF_PAGE_SIZE];
    SqliteTableCursor c;
    TEST_ASSERT_TRUE(
        protocore_sqlite_table_cursor_begin(&c, ovf_read, EMBED_NULL, OVF_PAGE_SIZE, 0, OVF_ROOTPAGE, leaf, work));

    embed_u64 rowid = 0;
    SqliteRecordCursor row;
    embed_bool saw_truncated = EMBED_FALSE;
    while (protocore_sqlite_table_cursor_next(&c, &rowid, &row))
    {
        embed_u64 st = 0;
        const embed_u8 *val = EMBED_NULL;
        embed_u32 vlen = 0;
        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen));
        if (!protocore_sqlite_record_next(&row, &st, &val, &vlen))
        {
            saw_truncated = EMBED_TRUE; // the text column did not fit the prefix at all
            continue;
        }
        if (st >= 13 && (st % 2) == 1 && vlen < (embed_u32)((st - 13) / 2))
        {
            saw_truncated = EMBED_TRUE;
        }
    }
    TEST_ASSERT_TRUE(saw_truncated);
}

// A page reader that fails leaves the cursor unopened and not reading uninitialized memory.
void test_table_cursor_refuses_an_unreadable_root(void)
{
    MemDb db = {DB_MULTIPAGE, EMBED_SIZEOF(DB_MULTIPAGE) / DB_MP_PAGE_SIZE};
    embed_u8 leaf[512];
    embed_u8 work[512];
    SqliteTableCursor c;
    TEST_ASSERT_FALSE(protocore_sqlite_table_cursor_begin(&c, mem_read, &db, DB_MP_PAGE_SIZE, 0, 999, leaf, work));
}

// Sec 1.2: page 1 is always a table b-tree, the root of sqlite_schema, and its b-tree header sits after the 100-byte
// database header. A cursor with its root there walks the schema table itself.
void test_table_cursor_walks_the_schema_table_on_page_one(void)
{
    MemDb db = {DB_MULTIPAGE, EMBED_SIZEOF(DB_MULTIPAGE) / DB_MP_PAGE_SIZE};
    embed_u8 leaf[512];
    embed_u8 work[512];
    SqliteTableCursor c;
    TEST_ASSERT_TRUE(protocore_sqlite_table_cursor_begin(&c, mem_read, &db, DB_MP_PAGE_SIZE, 0, 1, leaf, work));

    embed_u64 rowid = 0;
    SqliteRecordCursor row;
    unsigned rows = 0;
    while (protocore_sqlite_table_cursor_next(&c, &rowid, &row))
    {
        embed_u64 st = 0;
        const embed_u8 *val = EMBED_NULL;
        embed_u32 vlen = 0;
        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen));
        TEST_ASSERT_EQUAL_MEMORY("table", val, 5); // the fixture's only schema object
        rows++;
    }
    TEST_ASSERT_EQUAL_UINT32(1, rows);
}

// --- the bounded writer -------------------------------------------------------------------------

// sec 2.1: a record is a header (its own size as a varint, then one serial-type varint per column)
// followed by the value bytes. Encoding then reading back must round-trip, and each column must
// carry the serial type the chart assigns its value.
void test_encode_record_round_trip(void)
{
    static const embed_u8 BLOB[3] = {0xDE, 0xAD, 0xBE};
    SqliteValue cols[6];
    cols[0].type = SQLITE_COL_NULL;
    cols[1].type = SQLITE_COL_INT;
    cols[1].i = -1;
    cols[2].type = SQLITE_COL_INT;
    cols[2].i = 1;
    cols[3].type = SQLITE_COL_FLOAT;
    cols[3].f = -2.0;
    cols[4].type = SQLITE_COL_TEXT;
    cols[4].data = (const embed_u8 *)"hello";
    cols[4].len = 5;
    cols[5].type = SQLITE_COL_BLOB;
    cols[5].data = BLOB;
    cols[5].len = EMBED_SIZEOF(BLOB);

    embed_u8 rec[64];
    embed_u32 n = protocore_sqlite_encode_record(cols, 6, rec, EMBED_SIZEOF(rec));
    TEST_ASSERT_GREATER_THAN_UINT32(0, n);

    SqliteRecordCursor c;
    TEST_ASSERT_TRUE(protocore_sqlite_record_begin(&c, rec, n));
    embed_u64 st = 0;
    const embed_u8 *val = EMBED_NULL;
    embed_u32 vlen = 0;

    TEST_ASSERT_TRUE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
    TEST_ASSERT_EQUAL_UINT64(0ull, st); // EMBED_NULL
    TEST_ASSERT_EQUAL_UINT32(0, vlen);

    TEST_ASSERT_TRUE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
    TEST_ASSERT_EQUAL_UINT64(1ull, st); // -1 fits an 8-bit twos-complement int
    TEST_ASSERT_EQUAL_INT64(-1, protocore_sqlite_column_int(st, val, vlen));

    TEST_ASSERT_TRUE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
    TEST_ASSERT_EQUAL_UINT64(9ull, st); // the constant 1, zero content bytes
    TEST_ASSERT_EQUAL_UINT32(0, vlen);
    TEST_ASSERT_EQUAL_INT64(1, protocore_sqlite_column_int(st, val, vlen));

    TEST_ASSERT_TRUE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
    TEST_ASSERT_EQUAL_UINT64(7ull, st); // IEEE 754 double
    TEST_ASSERT_EQUAL_UINT32(8, vlen);
    TEST_ASSERT_TRUE(protocore_sqlite_column_float(val, vlen) == -2.0);
    // -2.0 is sign 1, exponent 1024, zero mantissa: 0xC000000000000000, stored big-endian.
    static const embed_u8 MINUS_TWO_BE[8] = {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(MINUS_TWO_BE, val, 8);

    TEST_ASSERT_TRUE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
    TEST_ASSERT_EQUAL_UINT64((embed_u64)(13 + 2 * 5), st);
    TEST_ASSERT_EQUAL_MEMORY("hello", val, 5);

    TEST_ASSERT_TRUE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
    TEST_ASSERT_EQUAL_UINT64((embed_u64)(12 + 2 * 3), st);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(BLOB, val, 3);

    TEST_ASSERT_FALSE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
}

// The chart's integer widths: the smallest serial type that holds the value, at each boundary of the
// 8/16/24/32/48/64-bit twos-complement ranges.
void test_encode_record_picks_the_narrowest_integer_type(void)
{
    static const struct
    {
        embed_i64 v;
        embed_u64 st;
    } CASES[] = {
        {0, 8},
        {1, 9},
        {2, 1},
        {-1, 1},
        {127, 1},
        {-128, 1},
        {128, 2},
        {-129, 2},
        {32767, 2},
        {-32768, 2},
        {32768, 3},
        {8388607, 3},
        {-8388608, 3},
        {8388608, 4},
        {2147483647, 4},
        {-2147483648LL, 4},
        {2147483648LL, 5},
        {140737488355327LL, 5},
        {140737488355328LL, 6},
        {-9223372036854775807LL - 1, 6},
    };
    for (unsigned i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        SqliteValue col;
        col.type = SQLITE_COL_INT;
        col.i = CASES[i].v;
        embed_u8 rec[32];
        embed_u32 n = protocore_sqlite_encode_record(&col, 1, rec, EMBED_SIZEOF(rec));
        TEST_ASSERT_GREATER_THAN_UINT32(0, n);

        SqliteRecordCursor c;
        TEST_ASSERT_TRUE(protocore_sqlite_record_begin(&c, rec, n));
        embed_u64 st = 0;
        const embed_u8 *val = EMBED_NULL;
        embed_u32 vlen = 0;
        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
        TEST_ASSERT_EQUAL_UINT64(CASES[i].st, st);
        TEST_ASSERT_EQUAL_UINT64(protocore_sqlite_serial_type_size(st), (embed_u64)vlen);
        TEST_ASSERT_EQUAL_INT64(CASES[i].v, protocore_sqlite_column_int(st, val, vlen));
    }
}

// The writer's own output must satisfy the published format. That is the magic string, the page size at offset 16, and
// a schema row on page 1. It is also a leaf-table b-tree on page 2 with the rows.
void test_build_table_db_writes_a_readable_file(void)
{
    static const embed_u8 B[4] = {1, 2, 3, 4};
    SqliteValue r0[3];
    r0[0].type = SQLITE_COL_INT;
    r0[0].i = 42;
    r0[1].type = SQLITE_COL_TEXT;
    r0[1].data = (const embed_u8 *)"hello";
    r0[1].len = 5;
    r0[2].type = SQLITE_COL_BLOB;
    r0[2].data = B;
    r0[2].len = EMBED_SIZEOF(B);

    SqliteValue r1[3];
    r1[0].type = SQLITE_COL_INT;
    r1[0].i = -7;
    r1[1].type = SQLITE_COL_TEXT;
    r1[1].data = (const embed_u8 *)"world";
    r1[1].len = 5;
    r1[2].type = SQLITE_COL_NULL;

    SqliteRow rows[2] = {{1, r0, 3}, {2, r1, 3}};
    static embed_u8 image[2 * 1024];
    embed_u32 n =
        protocore_sqlite_build_table_db(1024, "t", "CREATE TABLE t(a,b,c)", rows, 2, image, EMBED_SIZEOF(image));
    TEST_ASSERT_EQUAL_UINT32(2u * 1024u, n);

    SqliteDbHeader h;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_db_header(image, n, &h));
    TEST_ASSERT_EQUAL_UINT32(1024u, h.page_size);
    TEST_ASSERT_EQUAL_UINT32(be16(image, 16), h.page_size);
    TEST_ASSERT_EQUAL_UINT32(2u, h.page_count);
    TEST_ASSERT_EQUAL_UINT32(1u, h.text_encoding); // UTF-8

    TEST_ASSERT_EQUAL_UINT32(2u, schema_rootpage(image, 1024, "t"));

    MemDb db = {image, 2};
    embed_u8 leaf[1024];
    embed_u8 work[1024];
    SqliteTableCursor c;
    TEST_ASSERT_TRUE(protocore_sqlite_table_cursor_begin(&c, mem_read, &db, 1024, 0, 2, leaf, work));

    embed_u64 rowid = 0;
    SqliteRecordCursor row;
    TEST_ASSERT_TRUE(protocore_sqlite_table_cursor_next(&c, &rowid, &row));
    TEST_ASSERT_EQUAL_UINT64(1ull, rowid);
    embed_u64 st = 0;
    const embed_u8 *val = EMBED_NULL;
    embed_u32 vlen = 0;
    TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen));
    TEST_ASSERT_EQUAL_INT64(42, protocore_sqlite_column_int(st, val, vlen));
    TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen));
    TEST_ASSERT_EQUAL_MEMORY("hello", val, 5);
    TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen));
    TEST_ASSERT_EQUAL_UINT64((embed_u64)(12 + 2 * 4), st);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(B, val, 4);

    TEST_ASSERT_TRUE(protocore_sqlite_table_cursor_next(&c, &rowid, &row));
    TEST_ASSERT_EQUAL_UINT64(2ull, rowid);
    TEST_ASSERT_TRUE(protocore_sqlite_record_next(&row, &st, &val, &vlen));
    TEST_ASSERT_EQUAL_INT64(-7, protocore_sqlite_column_int(st, val, vlen));
    TEST_ASSERT_FALSE(protocore_sqlite_table_cursor_next(&c, &rowid, &row));
}

// The contract bounds the writer. These all fail closed: an output buffer smaller than two pages, and a page size that
// is not a power of two in range. Rows that will not fit one leaf page fail closed too.
void test_build_table_db_fails_closed(void)
{
    SqliteValue col;
    col.type = SQLITE_COL_INT;
    col.i = 1;
    SqliteRow row = {1, &col, 1};
    static embed_u8 image[4096];

    TEST_ASSERT_EQUAL_UINT32(0, protocore_sqlite_build_table_db(512, "t", "CREATE TABLE t(a)", &row, 1, image, 1023));
    TEST_ASSERT_EQUAL_UINT32(
        0, protocore_sqlite_build_table_db(500, "t", "CREATE TABLE t(a)", &row, 1, image, EMBED_SIZEOF(image)));
    TEST_ASSERT_EQUAL_UINT32(
        0, protocore_sqlite_build_table_db(512, EMBED_NULL, "CREATE TABLE t(a)", &row, 1, image, EMBED_SIZEOF(image)));
    TEST_ASSERT_EQUAL_UINT32(
        0, protocore_sqlite_build_table_db(512, "t", EMBED_NULL, &row, 1, image, EMBED_SIZEOF(image)));

    // One 512-byte leaf page cannot hold a row far larger than itself.
    static embed_u8 huge[4000];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (huge), .val = (embed_u8)('x'), .bytes = (EMBED_SIZEOF(huge)));
    SqliteValue big;
    big.type = SQLITE_COL_TEXT;
    big.data = huge;
    big.len = EMBED_SIZEOF(huge);
    SqliteRow bigrow = {1, &big, 1};
    TEST_ASSERT_EQUAL_UINT32(
        0, protocore_sqlite_build_table_db(512, "t", "CREATE TABLE t(a)", &bigrow, 1, image, EMBED_SIZEOF(image)));

    // An empty table is legal.
    TEST_ASSERT_EQUAL_UINT32(1024u, protocore_sqlite_build_table_db(512, "t", "CREATE TABLE t(a)", EMBED_NULL, 0, image,
                                                                    EMBED_SIZEOF(image)));
}

// The parser refuses a record whose header size varint points past the record, or whose columns run past its end. It
// does not read out of bounds.
void test_record_cursor_refuses_a_malformed_record(void)
{
    SqliteRecordCursor c;
    static const embed_u8 HDR_TOO_BIG[3] = {0x20, 0x01, 0x02}; // header claims 32 bytes of 3
    TEST_ASSERT_FALSE(protocore_sqlite_record_begin(&c, HDR_TOO_BIG, EMBED_SIZEOF(HDR_TOO_BIG)));
    static const embed_u8 EMPTY[1] = {0x00}; // a header size of 0 is not even its own varint
    TEST_ASSERT_FALSE(protocore_sqlite_record_begin(&c, EMPTY, EMBED_SIZEOF(EMPTY)));
    TEST_ASSERT_FALSE(protocore_sqlite_record_begin(&c, HDR_TOO_BIG, 0));

    // Header size 2 (itself plus one serial type), a TEXT column of 5 bytes, but no value bytes.
    static const embed_u8 SHORT_VALUE[2] = {0x02, 0x17};
    TEST_ASSERT_TRUE(protocore_sqlite_record_begin(&c, SHORT_VALUE, EMBED_SIZEOF(SHORT_VALUE)));
    embed_u64 st = 0;
    const embed_u8 *val = EMBED_NULL;
    embed_u32 vlen = 0;
    TEST_ASSERT_FALSE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
}

// The parser refuses a leaf cell whose varints or payload run past the page.
void test_leaf_cell_refuses_a_truncated_cell(void)
{
    SqliteTableLeafCell cell;
    embed_u8 page[512];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (page), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(page)));

    // A payload length far larger than the page, at the very end of it.
    page[510] = 0xFF;
    page[511] = 0x7F;
    TEST_ASSERT_FALSE(protocore_sqlite_parse_table_leaf_cell(page, EMBED_SIZEOF(page), 512, 0, 510, &cell));
    // A cell offset at or past the page has no cell.
    TEST_ASSERT_FALSE(protocore_sqlite_parse_table_leaf_cell(page, EMBED_SIZEOF(page), 512, 0, 512, &cell));
    TEST_ASSERT_FALSE(protocore_sqlite_parse_table_leaf_cell(page, EMBED_SIZEOF(page), 512, 0, 4096, &cell));
}

// --- a damaged file -----------------------------------------------------------------------------

#define PAGE 512u

// A database of four pages in RAM. The reader can refuse one read, or give another page for it.
typedef struct
{
    embed_u8 pages[4][PAGE];
    embed_u32 reads;     ///< the reads until now
    embed_u32 refuse_at; ///< the read that fails, 0 for none
    embed_u32 blank_at;  ///< the read that gives a page of zeros, 0 for none
} DamagedDb;

static DamagedDb s_db;
static embed_u8 s_leaf[PAGE];
static embed_u8 s_work[PAGE];

static embed_bool damaged_read(void *ctx, embed_u32 pgno, embed_u8 *page, embed_u32 page_size)
{
    DamagedDb *const db = (DamagedDb *)ctx;
    db->reads++;
    if (pgno < 1u || pgno > 4u || db->reads == db->refuse_at)
    {
        return EMBED_FALSE;
    }
    if (db->reads == db->blank_at)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = page, .val = 0u, .bytes = page_size);
        return EMBED_TRUE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = page, .src = db->pages[pgno - 1u], .bytes = page_size);
    return EMBED_TRUE;
}

static void db_clear(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &s_db, .val = 0u, .bytes = EMBED_SIZEOF(s_db));
}

// Make page @p pgno a leaf with one cell at offset 400.
static embed_u8 *one_cell_leaf(embed_u32 pgno)
{
    embed_u8 *const page = s_db.pages[pgno - 1u];
    page[0] = SQLITE_BTREE_LEAF_TABLE;
    page[4] = 1u;    // cell count
    page[8] = 0x01u; // the cell pointer: 400
    page[9] = 0x90u;
    return page + 400;
}

// Make page @p pgno an interior page with one cell at offset 400 that names @p left, and @p right as the last child.
static void interior_page(embed_u32 pgno, embed_u8 left, embed_u8 right)
{
    embed_u8 *const page = s_db.pages[pgno - 1u];
    page[0] = SQLITE_BTREE_INTERIOR_TABLE;
    page[4] = 1u;
    page[11] = right;
    page[12] = 0x01u;
    page[13] = 0x90u;
    page[403] = left;
}

static embed_bool cursor_at(SqliteTableCursor *c, embed_u32 root)
{
    return protocore_sqlite_table_cursor_begin(c, damaged_read, &s_db, PAGE, 0u, root, s_leaf, s_work);
}

static embed_bool cursor_row(SqliteTableCursor *c)
{
    embed_u64 rowid = 0u;
    SqliteRecordCursor row;
    return protocore_sqlite_table_cursor_next(c, &rowid, &row);
}

// A payload length has 64 bits in the file. A length past 32 bits must not come back as a short one, because the caller
// sizes its buffer by it.
void test_a_payload_length_past_32_bits_writes_nothing(void)
{
    static const embed_u8 CELL[6] = {0x90u, 0x80u, 0x80u, 0x80u, 0x0Au, 0x01u}; // 2^32 + 10 octets, rowid 1
    db_clear();
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = one_cell_leaf(2u), .src = CELL, .bytes = EMBED_SIZEOF(CELL));
    SqliteTableLeafCell cell;
    TEST_ASSERT_FALSE(protocore_sqlite_parse_table_leaf_cell(s_db.pages[1], PAGE, PAGE, 0u, 400u, &cell));

    embed_u8 big[64];
    embed_u8 untouched[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = big, .val = 0xA5u, .bytes = EMBED_SIZEOF(big));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = untouched, .val = 0xA5u, .bytes = EMBED_SIZEOF(untouched));
    SqliteTableCursor c;
    TEST_ASSERT_TRUE(cursor_at(&c, 2u));
    protocore_sqlite_table_cursor_set_overflow_buf(&c, big, 16u);
    TEST_ASSERT_FALSE(cursor_row(&c));
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(untouched + 16, big + 16, 48, "the row went past the end of the buffer");
}

// The size of a value comes from a serial type of 64 bits. A size past 32 bits must not wrap to one that fits.
void test_a_column_size_past_32_bits_is_no_value(void)
{
    static const embed_u8 WRAPS[8] = {0x06u, 0xA0u, 0x80u, 0x80u, 0x80u, 0x09u, 'a', 'b'};   // 2^32 - 2 octets of text
    static const embed_u8 NARROWS[8] = {0x06u, 0xA0u, 0x80u, 0x80u, 0x80u, 0x0Cu, 'a', 'b'}; // a blob of 2^32 octets
    static const embed_u8 *const RECORDS[] = {WRAPS, NARROWS};
    for (embed_word k = 0u; k < 2u; k++)
    {
        SqliteRecordCursor c;
        embed_u64 st = 0u;
        const embed_u8 *val = EMBED_NULL;
        embed_u32 vlen = 0u;
        TEST_ASSERT_TRUE(protocore_sqlite_record_begin(&c, RECORDS[k], 8u));
        TEST_ASSERT_FALSE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
    }
}

void test_a_varint_with_no_end_is_no_value(void)
{
    static const embed_u8 OPEN[8] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    embed_u64 v = 0u;
    TEST_ASSERT_EQUAL_size_t(0u, protocore_sqlite_varint_decode(OPEN, EMBED_SIZEOF(OPEN), &v));

    // The record has one column, and its serial type does not end in the header
    static const embed_u8 RECORD[3] = {0x02u, 0x80u, 0x01u};
    SqliteRecordCursor c;
    embed_u64 st = 0u;
    const embed_u8 *val = EMBED_NULL;
    embed_u32 vlen = 0u;
    TEST_ASSERT_TRUE(protocore_sqlite_record_begin(&c, RECORD, EMBED_SIZEOF(RECORD)));
    TEST_ASSERT_FALSE(protocore_sqlite_record_next(&c, &st, &val, &vlen));

    // An integer column with fewer octets than its type has, and a column that is no integer
    static const embed_u8 ONE[1] = {0x7Fu};
    TEST_ASSERT_EQUAL_INT64(0, protocore_sqlite_column_int(2u, ONE, 1u));
    TEST_ASSERT_EQUAL_INT64(0, protocore_sqlite_column_int(0u, ONE, 1u));
    TEST_ASSERT_EQUAL_INT64(0, protocore_sqlite_column_int(7u, ONE, 1u));
}

void test_a_cell_past_the_page_is_no_row(void)
{
    static embed_u8 page[PAGE];
    SqliteTableLeafCell cell;
    page[511] = 0xFFu; // the length does not end in the page
    TEST_ASSERT_FALSE(protocore_sqlite_parse_table_leaf_cell(page, PAGE, PAGE, 0u, 511u, &cell));
    page[450] = 100u; // 100 octets from offset 452
    page[451] = 1u;
    TEST_ASSERT_FALSE(protocore_sqlite_parse_table_leaf_cell(page, PAGE, PAGE, 0u, 450u, &cell));
    // Sec 1.3.4: a page has 480 usable octets at least
    page[0] = 1u;
    page[1] = 1u;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_table_leaf_cell(page, PAGE, PAGE, 32u, 0u, &cell));
    TEST_ASSERT_FALSE(protocore_sqlite_parse_table_leaf_cell(page, PAGE, PAGE, 33u, 0u, &cell));
    TEST_ASSERT_FALSE(protocore_sqlite_parse_table_leaf_cell(page, PAGE, 16u, 32u, 0u, &cell));
}

// The payload goes to the buffer of the caller only where the whole chain is there and fits.
void test_a_payload_with_a_broken_chain_is_no_row(void)
{
    static embed_u8 out[1000];
    db_clear();
    embed_u8 *const leaf = s_db.pages[1];
    leaf[200] = 7u;
    const SqliteTableLeafCell inside = {.rowid = 1u, .payload_len = 4u, .local_off = 200u, .local_len = 4u};
    TEST_ASSERT_TRUE(protocore_sqlite_read_payload(damaged_read, &s_db, PAGE, 0u, leaf, &inside, out, 4u, s_work));
    TEST_ASSERT_EQUAL_UINT8(7u, out[0]);

    const SqliteTableLeafCell refused[] = {
        {.payload_len = 1001u, .local_off = 200u, .local_len = 100u, .has_overflow = EMBED_TRUE}, // past the buffer
        {.payload_len = 200u, .local_off = 500u, .local_len = 100u, .has_overflow = EMBED_TRUE},  // past the page
        {.payload_len = 50u, .local_off = 200u, .local_len = 100u},                               // past the payload
        {.payload_len = 50u, .local_off = 200u, .local_len = 10u},                               // short, with no chain
        {.payload_len = 200u, .local_off = 409u, .local_len = 100u, .has_overflow = EMBED_TRUE}, // no page number
        {.payload_len = 200u, .local_off = 200u, .local_len = 100u, .has_overflow = EMBED_TRUE}, // a chain with no page
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(refused) / EMBED_SIZEOF(refused[0]); k++)
    {
        TEST_ASSERT_FALSE(protocore_sqlite_read_payload(damaged_read, &s_db, PAGE, 0u, leaf, &refused[k], out,
                                                        EMBED_SIZEOF(out), s_work));
    }
    leaf[303] = 9u; // the chain begins at a page that the file does not have
    TEST_ASSERT_FALSE(protocore_sqlite_read_payload(damaged_read, &s_db, PAGE, 0u, leaf, &refused[5], out,
                                                    EMBED_SIZEOF(out), s_work));
    leaf[303] = 3u;
    TEST_ASSERT_TRUE(protocore_sqlite_read_payload(damaged_read, &s_db, PAGE, 0u, leaf, &refused[5], out,
                                                   EMBED_SIZEOF(out), s_work));
    TEST_ASSERT_FALSE(protocore_sqlite_read_payload(damaged_read, &s_db, PAGE, 33u, leaf, &refused[5], out,
                                                    EMBED_SIZEOF(out), s_work));
}

void test_the_cursor_refuses_a_damaged_tree(void)
{
    SqliteTableCursor c;
    db_clear();
    TEST_ASSERT_FALSE(cursor_at(&c, 2u)); // a page of no type
    s_db.pages[1][0] = SQLITE_BTREE_LEAF_INDEX;
    TEST_ASSERT_FALSE(cursor_at(&c, 2u)); // an index, and not a table
    interior_page(2u, 2u, 2u);
    TEST_ASSERT_FALSE(cursor_at(&c, 2u)); // a page that is its own child
    s_db.pages[1][12] = 0u;
    s_db.pages[1][13] = 0u;
    TEST_ASSERT_FALSE(cursor_at(&c, 2u)); // no cell pointer
    s_db.pages[1][12] = 0x01u;
    s_db.pages[1][13] = 0xFEu;
    TEST_ASSERT_FALSE(cursor_at(&c, 2u)); // a cell that does not fit the page
}

// A cell that does not parse gives no row, and the cursor goes on.
void test_the_cursor_passes_a_damaged_cell(void)
{
    static const embed_u8 GOOD[4] = {0x02u, 0x05u, 0x02u, 0x08u}; // two octets, rowid 5: one column with the value 0
    db_clear();
    embed_u8 *const page = s_db.pages[1];
    page[0] = SQLITE_BTREE_LEAF_TABLE;
    page[4] = 4u;
    page[10] = 0x03u; // cell 1 lies past the page
    page[12] = 0x01u; // cell 2, at 300, has a record header of no octets
    page[13] = 0x2Cu;
    page[300] = 1u;
    page[301] = 4u;
    page[14] = 0x01u; // cell 3, at 400, is whole. Cell 0 has no pointer.
    page[15] = 0x90u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = page + 400, .src = GOOD, .bytes = EMBED_SIZEOF(GOOD));
    SqliteTableCursor c;
    embed_u64 rowid = 0u;
    SqliteRecordCursor row;
    TEST_ASSERT_TRUE(cursor_at(&c, 2u));
    TEST_ASSERT_TRUE(protocore_sqlite_table_cursor_next(&c, &rowid, &row));
    TEST_ASSERT_EQUAL_UINT64(5u, rowid);
    TEST_ASSERT_FALSE(protocore_sqlite_table_cursor_next(&c, &rowid, &row));
}

// A leaf with one row: two octets of payload, and one column with the value 0.
static void leaf_page_of_one(embed_u32 pgno, embed_u8 rowid)
{
    const embed_u8 cell[4] = {0x02u, rowid, 0x02u, 0x08u};
    embed_u8 *const page = s_db.pages[pgno - 1u];
    page[0] = SQLITE_BTREE_LEAF_TABLE;
    page[4] = 1u;
    page[8] = 0x01u; // the cell is at 400
    page[9] = 0x90u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = page + 400, .src = cell, .bytes = EMBED_SIZEOF(cell));
}

// A small file can name one leaf as the child of many cells. With some levels of such pages, a cursor that takes each
// child reads that leaf more times than anyone can count.
void test_the_cursor_reads_no_leaf_two_times(void)
{
    SqliteTableCursor c;
    db_clear();
    interior_page(2u, 3u, 3u);
    leaf_page_of_one(3u, 5u);
    TEST_ASSERT_TRUE(cursor_at(&c, 2u));
    TEST_ASSERT_TRUE(cursor_row(&c));
    TEST_ASSERT_FALSE(cursor_row(&c)); // the rowid 5 again

    interior_page(2u, 3u, 4u);
    s_db.pages[2][3] = 0u;
    s_db.pages[2][4] = 0u; // no cell
    leaf_page_of_one(4u, 6u);
    TEST_ASSERT_TRUE(cursor_at(&c, 2u));
    s_db.reads = 0u;
    TEST_ASSERT_FALSE(cursor_row(&c)); // only a table of one page has a leaf with no row
    TEST_ASSERT_EQUAL_UINT32(0u, s_db.reads);
}

// The cursor reads an interior page again when it comes back to it. That read can fail, or give another page.
void test_the_cursor_stops_where_a_page_does_not_come_back(void)
{
    SqliteTableCursor c;
    db_clear();
    interior_page(2u, 3u, 4u);
    leaf_page_of_one(3u, 5u);
    leaf_page_of_one(4u, 6u);
    TEST_ASSERT_TRUE(cursor_at(&c, 2u)); // the reads 1 and 2
    TEST_ASSERT_TRUE(cursor_row(&c));
    TEST_ASSERT_TRUE(cursor_row(&c)); // the reads 3 and 4
    TEST_ASSERT_FALSE(cursor_row(&c));
    TEST_ASSERT_EQUAL_UINT32(5u, s_db.reads);

    s_db.reads = 0u;
    s_db.refuse_at = 3u;
    TEST_ASSERT_TRUE(cursor_at(&c, 2u));
    TEST_ASSERT_TRUE(cursor_row(&c));
    TEST_ASSERT_FALSE(cursor_row(&c));
    TEST_ASSERT_EQUAL_UINT32(3u, s_db.reads);

    s_db.reads = 0u;
    s_db.refuse_at = 0u;
    s_db.blank_at = 3u;
    TEST_ASSERT_TRUE(cursor_at(&c, 2u));
    TEST_ASSERT_TRUE(cursor_row(&c));
    TEST_ASSERT_FALSE(cursor_row(&c));
    TEST_ASSERT_EQUAL_UINT32(3u, s_db.reads);

    s_db.blank_at = 0u;
    static const embed_u8 LAST_CHILD[2] = {0u, 9u}; // no page, and a page that the file does not have
    for (embed_word k = 0u; k < 2u; k++)
    {
        interior_page(2u, 3u, LAST_CHILD[k]);
        TEST_ASSERT_TRUE(cursor_at(&c, 2u));
        TEST_ASSERT_TRUE(cursor_row(&c));
        TEST_ASSERT_FALSE(cursor_row(&c));
    }
}

// --- the bounds of the writer -------------------------------------------------------------------

// A record of 130 columns has a header of more than 127 octets. Thus the size of the header takes two octets.
void test_encode_record_with_a_long_header(void)
{
    static SqliteValue cols[130];
    static embed_u8 rec[200];
    for (embed_word k = 0u; k < 130u; k++)
    {
        cols[k] = (SqliteValue){.type = SQLITE_COL_NULL};
    }
    cols[129] = (SqliteValue){.type = SQLITE_COL_INT, .i = 5};
    cols[0] = (SqliteValue){.type = SQLITE_COL_TEXT}; // an empty text
    TEST_ASSERT_EQUAL_UINT32(133u, protocore_sqlite_encode_record(cols, 130u, rec, EMBED_SIZEOF(rec)));
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_sqlite_encode_record(cols, 130u, rec, 132u));
    SqliteRecordCursor c;
    embed_u64 st = 0u;
    const embed_u8 *val = EMBED_NULL;
    embed_u32 vlen = 0u;
    TEST_ASSERT_TRUE(protocore_sqlite_record_begin(&c, rec, 133u));
    for (embed_word k = 0u; k < 130u; k++)
    {
        TEST_ASSERT_TRUE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
    }
    TEST_ASSERT_EQUAL_INT64(5, protocore_sqlite_column_int(st, val, vlen));
    TEST_ASSERT_FALSE(protocore_sqlite_record_next(&c, &st, &val, &vlen));
}

// The sum of the lengths passes 32 bits. It must not wrap to a size that fits the buffer.
void test_encode_record_refuses_a_length_past_32_bits(void)
{
    static const embed_u8 TEXT[1] = {'x'};
    const SqliteValue cols[2] = {{.type = SQLITE_COL_TEXT, .data = TEXT, .len = 0x80000000u},
                                 {.type = SQLITE_COL_BLOB, .data = TEXT, .len = 0x80000000u}};
    embed_u8 rec[64];
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_sqlite_encode_record(cols, 2u, rec, EMBED_SIZEOF(rec)));
}

void test_build_table_db_bounds_each_page(void)
{
    static embed_u8 image[131072];
    static SqliteRow rows[200];
    static char sql[600];
    const SqliteValue one = {.type = SQLITE_COL_INT, .i = 1};
    for (embed_word k = 0u; k < 200u; k++)
    {
        rows[k] = (SqliteRow){.rowid = k + 1u, .cols = &one, .ncols = 1u};
    }
    static const char SQL[] = "CREATE TABLE t(a)";
    // Each row fits the page, and all of them do not
    TEST_ASSERT_EQUAL_UINT32(0u,
                             protocore_sqlite_build_table_db(512u, "t", SQL, rows, 200u, image, EMBED_SIZEOF(image)));
    // The row of the schema does not fit page 1
    EMBED_CALL(memor.set, MemoriaCfg, .dst = sql, .val = (embed_u8)'x', .bytes = EMBED_SIZEOF(sql) - 1u);
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_sqlite_build_table_db(512u, "t", sql, rows, 1u, image, EMBED_SIZEOF(image)));
    TEST_ASSERT_EQUAL_UINT32(0u,
                             protocore_sqlite_build_table_db(1000u, "t", SQL, rows, 1u, image, EMBED_SIZEOF(image)));
    TEST_ASSERT_EQUAL_UINT32(0u,
                             protocore_sqlite_build_table_db(131072u, "t", SQL, rows, 1u, image, EMBED_SIZEOF(image)));

    // The largest page: the file has 1 for its size, and 0 for the start of the content of an empty page
    TEST_ASSERT_EQUAL_UINT32(
        131072u, protocore_sqlite_build_table_db(65536u, "t", SQL, EMBED_NULL, 0u, image, EMBED_SIZEOF(image)));
    SqliteDbHeader db;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_db_header(image, EMBED_SIZEOF(image), &db));
    TEST_ASSERT_EQUAL_UINT32(65536u, db.page_size);
    SqliteBtreeHeader leaf;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_btree_header(image + 65536, 65536u, 0u, &leaf));
    TEST_ASSERT_EQUAL_UINT32(65536u, leaf.cell_content_start);
    image[20] = 255u;
    TEST_ASSERT_TRUE(protocore_sqlite_parse_db_header(image, EMBED_SIZEOF(image), &db));

    TEST_ASSERT_EQUAL_UINT32(1024u,
                             protocore_sqlite_build_table_db(512u, "t", SQL, rows, 1u, image, EMBED_SIZEOF(image)));
    image[20] = 33u; // fewer than 480 usable octets
    TEST_ASSERT_FALSE(protocore_sqlite_parse_db_header(image, EMBED_SIZEOF(image), &db));
}
