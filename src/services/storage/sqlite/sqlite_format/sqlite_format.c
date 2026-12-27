// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sqlite_format.c
 * @brief SQLite3 on-disk file-format parsers (see sqlite_format.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SQLITE

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/storage/sqlite/sqlite_format/sqlite_format.h"

EMBED_BEGIN_DECLS

static embed_u16 be16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | p[1]);
}
static embed_u32 be32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}
// The 16-byte file magic, including the trailing NUL.
static const char SQLITE_MAGIC[16] = {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3', '\0'};

// Sec 1.3.2: a page size is a power of two from 512 to 65536.
static embed_bool page_size_ok(embed_u32 page_size)
{
    return page_size >= 512u && page_size <= 65536u && (page_size & (page_size - 1u)) == 0u;
}

// Sec 1.3.4: the usable octets of a page are its size less the reserved ones, and are 480 at least.
static embed_bool usable_ok(embed_u32 page_size, embed_u8 reserved)
{
    return page_size >= PROTOCORE_SQLITE_USABLE_MIN + reserved;
}

embed_word protocore_sqlite_varint_decode(const embed_u8 *buf, embed_word len, embed_u64 *out)
{
    embed_u64 v = 0;
    for (embed_word i = 0; i < 8; i++)
    {
        if (i >= len)
        {
            return 0; // incomplete varint
        }
        v = (v << 7) | (embed_u8)(buf[i] & 0x7f);
        if ((buf[i] & 0x80) == 0)
        {
            *out = v;
            return i + 1;
        }
    }
    if (len < 9)
    {
        return 0;
    }
    v = (v << 8) | buf[8]; // 9th byte carries all 8 bits
    *out = v;
    return 9;
}

embed_u64 protocore_sqlite_serial_type_size(embed_u64 t)
{
    switch (t)
    {
    case 0:
        return 0; // EMBED_NULL
    case 1:
        return 1;
    case 2:
        return 2;
    case 3:
        return 3;
    case 4:
        return 4;
    case 5:
        return 6;
    case 6:
        return 8;
    case 7:
        return 8; // IEEE 754 float64
    case 8:
        return 0; // integer 0
    case 9:
        return 0; // integer 1
    case 10:
    case 11:
        return 0; // reserved for internal use
    default:
        // >=12 even -> BLOB of (t-12)/2; >=13 odd -> TEXT of (t-13)/2. Floor division covers both.
        return (t - 12) / 2;
    }
}

embed_bool protocore_sqlite_parse_db_header(const embed_u8 *buf, embed_word len, SqliteDbHeader *out)
{
    if (len < 100 || EMBED_CALL(memor.cmp, MemoriaCfg, .src = buf, .other = SQLITE_MAGIC, .bytes = 16) != 0)
    {
        return EMBED_FALSE;
    }

    embed_u16 raw_ps = be16(buf + 16);
    embed_u32 page_size = (raw_ps == 1) ? 65536u : raw_ps;
    if (!page_size_ok(page_size) || !usable_ok(page_size, buf[20]))
    {
        return EMBED_FALSE;
    }

    out->page_size = page_size;
    out->write_version = buf[18];
    out->read_version = buf[19];
    out->reserved_per_page = buf[20];
    out->file_change_counter = be32(buf + 24);
    out->page_count = be32(buf + 28);
    out->freelist_first = be32(buf + 32);
    out->freelist_count = be32(buf + 36);
    out->schema_cookie = be32(buf + 40);
    out->schema_format = be32(buf + 44);
    out->text_encoding = be32(buf + 56);
    out->user_version = be32(buf + 60);
    out->application_id = be32(buf + 68);
    out->protocore_sqlite_version = be32(buf + 96);
    return EMBED_TRUE;
}

embed_bool protocore_sqlite_parse_btree_header(const embed_u8 *page, embed_word page_len, embed_word offset,
                                               SqliteBtreeHeader *out)
{
    if (offset + 8 > page_len)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *p = page + offset;
    embed_u8 type = p[0];
    embed_bool interior = (type == SQLITE_BTREE_INTERIOR_INDEX || type == SQLITE_BTREE_INTERIOR_TABLE);
    embed_bool leaf = (type == SQLITE_BTREE_LEAF_INDEX || type == SQLITE_BTREE_LEAF_TABLE);
    if (!interior && !leaf)
    {
        return EMBED_FALSE;
    }
    embed_u8 hdr = interior ? 12 : 8;
    if (offset + hdr > page_len)
    {
        return EMBED_FALSE;
    }

    out->type = type;
    out->first_freeblock = be16(p + 1);
    out->cell_count = be16(p + 3);
    embed_u16 ccs = be16(p + 5);
    out->cell_content_start = (ccs == 0) ? 65536u : ccs;
    out->frag_free_bytes = p[7];
    out->right_most_page = interior ? be32(p + 8) : 0;
    out->header_size = hdr;
    return EMBED_TRUE;
}

embed_u32 protocore_sqlite_cell_pointer(const embed_u8 *page, embed_word page_len, const SqliteBtreeHeader *bh,
                                        embed_word page_offset, embed_u16 i)
{
    if (i >= bh->cell_count)
    {
        return 0;
    }
    embed_word at = page_offset + bh->header_size + (embed_word)i * 2;
    if (at + 2 > page_len)
    {
        return 0;
    }
    return be16(page + at); // cell pointers are offsets from the start of the page
}

embed_bool protocore_sqlite_parse_table_leaf_cell(const embed_u8 *page, embed_word page_len, embed_u32 page_size,
                                                  embed_u8 reserved, embed_u32 cell_off, SqliteTableLeafCell *out)
{
    if (cell_off >= page_len || !usable_ok(page_size, reserved))
    {
        return EMBED_FALSE;
    }
    embed_u64 payload_len = 0;
    embed_u64 rowid = 0;
    embed_word n1 = protocore_sqlite_varint_decode(page + cell_off, page_len - cell_off, &payload_len);
    if (n1 == 0 || payload_len > PROTOCORE_SQLITE_PAYLOAD_MAX)
    {
        return EMBED_FALSE;
    }
    embed_word n2 = protocore_sqlite_varint_decode(page + cell_off + n1, page_len - cell_off - n1, &rowid);
    if (n2 == 0)
    {
        return EMBED_FALSE;
    }

    // SQLite overflow threshold for a table b-tree leaf (fileformat2.html section 1.6).
    embed_u32 usable = page_size - reserved;
    embed_u32 max_local = usable - 35;
    embed_u32 min_local = ((usable - 12) * 32) / 255 - 23;
    embed_u32 local;
    if (payload_len <= max_local)
    {
        local = (embed_u32)payload_len;
    }
    else
    {
        embed_u32 k = min_local + (embed_u32)((payload_len - min_local) % (usable - 4));
        local = (k <= max_local) ? k : min_local;
    }

    out->rowid = rowid;
    out->payload_len = (embed_u32)payload_len;
    out->local_off = cell_off + (embed_u32)(n1 + n2);
    out->local_len = local;
    out->has_overflow = local < payload_len;
    if (out->local_off + local > page_len)
    {
        return EMBED_FALSE; // the claimed local payload does not fit the page
    }
    return EMBED_TRUE;
}

embed_bool protocore_sqlite_read_payload(SqlitePageReader read, void *ctx, embed_u32 page_size, embed_u8 reserved,
                                         const embed_u8 *leaf_page, const SqliteTableLeafCell *cell, embed_u8 *out,
                                         embed_u32 out_cap, embed_u8 *work_page)
{
    if (cell->payload_len > out_cap)
    {
        return EMBED_FALSE; // fail closed and not overrun the caller buffer
    }
    if ((embed_word)cell->local_off + cell->local_len > page_size || cell->local_len > cell->payload_len ||
        !usable_ok(page_size, reserved))
    {
        return EMBED_FALSE;
    }

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = leaf_page + cell->local_off, .bytes = cell->local_len);
    embed_u32 got = cell->local_len;
    if (!cell->has_overflow)
    {
        return got == cell->payload_len; // wholly in-page: nothing to follow
    }

    // The 4-byte first-overflow-page number sits immediately after the local prefix.
    embed_word ptr_off = (embed_word)cell->local_off + cell->local_len;
    if (ptr_off + 4 > page_size)
    {
        return EMBED_FALSE;
    }
    embed_u32 next = be32(leaf_page + ptr_off);

    const embed_u32 content = page_size - reserved - 4u; // per overflow page: 4-byte next pointer + content

    // Each page adds its content, and the payload has a bound. Thus a chain with a loop ends too.
    while (next != 0 && got < cell->payload_len)
    {
        if (!read(ctx, next, work_page, page_size))
        {
            return EMBED_FALSE;
        }
        embed_u32 nnext = be32(work_page);
        embed_u32 chunk = cell->payload_len - got;
        if (chunk > content)
        {
            chunk = content;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + got, .src = work_page + 4, .bytes = chunk);
        got += chunk;
        next = nnext;
    }
    return got == cell->payload_len;
}

embed_bool protocore_sqlite_record_begin(SqliteRecordCursor *c, const embed_u8 *rec, embed_u32 rec_len)
{
    embed_u64 hdr_len = 0;
    embed_word n = protocore_sqlite_varint_decode(rec, rec_len, &hdr_len);
    if (n == 0 || hdr_len > rec_len || hdr_len < n)
    {
        return EMBED_FALSE;
    }
    c->rec = rec;
    c->rec_len = rec_len;
    c->hdr_pos = (embed_u32)n;
    c->hdr_end = (embed_u32)hdr_len;
    c->val_pos = (embed_u32)hdr_len;
    return EMBED_TRUE;
}

embed_bool protocore_sqlite_record_next(SqliteRecordCursor *c, embed_u64 *serial_type, const embed_u8 **val,
                                        embed_u32 *val_len)
{
    if (c->hdr_pos >= c->hdr_end)
    {
        return EMBED_FALSE;
    }
    embed_u64 st = 0;
    embed_word n = protocore_sqlite_varint_decode(c->rec + c->hdr_pos, c->hdr_end - c->hdr_pos, &st);
    if (n == 0)
    {
        return EMBED_FALSE;
    }
    const embed_u64 size = protocore_sqlite_serial_type_size(st);
    if (size > c->rec_len - c->val_pos)
    {
        return EMBED_FALSE; // value runs past the record (a truncated / overflowing row)
    }
    // Explicit cast narrows a size that the record holds, and the record has 32 bits of octets at most
    const embed_u32 sz = (embed_u32)size;
    *serial_type = st;
    *val = c->rec + c->val_pos;
    *val_len = sz;
    c->hdr_pos += (embed_u32)n;
    c->val_pos += sz;
    return EMBED_TRUE;
}

embed_i64 protocore_sqlite_column_int(embed_u64 serial_type, const embed_u8 *val, embed_u32 val_len)
{
    if (serial_type == 8)
    {
        return 0;
    }
    if (serial_type == 9)
    {
        return 1;
    }
    if (serial_type < 1 || serial_type > 6)
    {
        return 0;
    }
    embed_word nbytes = (embed_word)protocore_sqlite_serial_type_size(serial_type);
    if (val_len < nbytes)
    {
        return 0;
    }
    embed_u64 u = 0;
    for (embed_word i = 0; i < nbytes; i++)
    {
        u = (u << 8) | val[i];
    }
    embed_word bits = nbytes * 8;
    if (bits < 64 && (u & (1ULL << (bits - 1))))
    {
        u |= ~((1ULL << bits) - 1); // sign-extend from the stored width
    }
    return (embed_i64)u;
}

double protocore_sqlite_column_float(const embed_u8 *val, embed_u32 val_len)
{
    if (val_len < 8)
    {
        return 0.0;
    }
    embed_u64 u = 0;
    for (int i = 0; i < 8; i++)
    {
        u = (u << 8) | val[i];
    }
    double d = 0.0;
    // u holds the big-endian-read IEEE-754 bit pattern as a native u64
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &d, .src = &u, .bytes = 8);
    return d;
}

// The page byte offset of an interior page's b-tree header (100 only for page 1, the schema root).
static embed_word page_hdr_off(embed_u32 pgno)
{
    return pgno == 1 ? 100 : 0;
}

// Child page pointer to descend for child index `i` of an interior table page: the left-child of cell i,
// or the right-most pointer when i == cell_count. 0 on a bad pointer.
static embed_u32 interior_child(const embed_u8 *page, embed_word page_len, const SqliteBtreeHeader *h, embed_word off,
                                embed_u16 i)
{
    if (i >= h->cell_count)
    {
        return h->right_most_page;
    }
    embed_u32 cp = protocore_sqlite_cell_pointer(page, page_len, h, off, i);
    if (cp == 0 || (embed_word)cp + 4 > page_len)
    {
        return 0;
    }
    return be32(page + cp); // an interior-table cell starts with the u32 left-child page number
}

// Descend leftmost from `pgno`, pushing interior frames, until a leaf table page is loaded into c->leaf.
static embed_bool cursor_descend(SqliteTableCursor *c, embed_u32 pgno)
{
    for (;;)
    {
        if (!c->read(c->ctx, pgno, c->work, c->page_size))
        {
            return EMBED_FALSE;
        }
        embed_word off = page_hdr_off(pgno);
        SqliteBtreeHeader h;
        if (!protocore_sqlite_parse_btree_header(c->work, c->page_size, off, &h))
        {
            return EMBED_FALSE;
        }
        if (h.type == SQLITE_BTREE_LEAF_TABLE)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->leaf, .src = c->work, .bytes = c->page_size);
            c->leaf_hdr = h;
            c->leaf_off = (embed_u32)off;
            c->leaf_pgno = pgno;
            c->leaf_count = h.cell_count;
            c->leaf_cell = 0;
            c->leaf_row = EMBED_FALSE;
            return EMBED_TRUE;
        }
        if (h.type != SQLITE_BTREE_INTERIOR_TABLE)
        {
            return EMBED_FALSE; // an index b-tree or garbage - not a table scan
        }
        if (c->depth >= SQLITE_BTREE_MAX_DEPTH)
        {
            return EMBED_FALSE;
        }
        embed_u32 child = interior_child(c->work, c->page_size, &h, off, 0);
        if (child == 0)
        {
            return EMBED_FALSE;
        }
        c->stack_pg[c->depth] = pgno;
        c->stack_idx[c->depth] = 1; // child 0 taken; next is 1
        c->depth++;
        pgno = child;
    }
}

embed_bool protocore_sqlite_table_cursor_begin(SqliteTableCursor *c, SqlitePageReader read, void *ctx,
                                               embed_u32 page_size, embed_u8 reserved, embed_u32 rootpage,
                                               embed_u8 *leaf_buf, embed_u8 *work_buf)
{
    c->read = read;
    c->ctx = ctx;
    c->page_size = page_size;
    c->reserved = reserved;
    c->leaf = leaf_buf;
    c->work = work_buf;
    c->ovf_buf = EMBED_NULL;
    c->ovf_cap = 0;
    c->depth = 0;
    c->leaf_count = 0;
    c->leaf_cell = 0;
    c->last_rowid = 0;
    c->any_row = EMBED_FALSE;
    c->leaf_row = EMBED_FALSE;
    return cursor_descend(c, rootpage);
}

void protocore_sqlite_table_cursor_set_overflow_buf(SqliteTableCursor *c, embed_u8 *buf, embed_u32 cap)
{
    c->ovf_buf = buf;
    c->ovf_cap = cap;
}

// Begin reading a row record from one leaf cell: straight from the leaf page, or (for an overflowing
// cell) reassembled into the caller's overflow buffer first. Extracted to keep the cursor loop flat.
static embed_bool protocore_sqlite_cursor_begin_row(SqliteTableCursor *c, const SqliteTableLeafCell *cell,
                                                    SqliteRecordCursor *row)
{
    if (!cell->has_overflow || !c->ovf_buf)
    {
        return protocore_sqlite_record_begin(row, c->leaf + cell->local_off, cell->local_len);
    }
    // c->work is free here (we are at a leaf, not descending). Thus it serves as the scratch page.
    if (!protocore_sqlite_read_payload(c->read, c->ctx, c->page_size, c->reserved, c->leaf, cell, c->ovf_buf,
                                       c->ovf_cap, c->work))
    {
        return EMBED_FALSE;
    }
    return protocore_sqlite_record_begin(row, c->ovf_buf, cell->payload_len);
}

embed_bool protocore_sqlite_table_cursor_next(SqliteTableCursor *c, embed_u64 *rowid, SqliteRecordCursor *row)
{
    for (;;)
    {
        if (c->leaf_cell < c->leaf_count)
        {
            embed_u32 cp =
                protocore_sqlite_cell_pointer(c->leaf, c->page_size, &c->leaf_hdr, c->leaf_off, c->leaf_cell);
            c->leaf_cell++;
            if (cp == 0)
            {
                continue;
            }
            SqliteTableLeafCell cell;
            if (!protocore_sqlite_parse_table_leaf_cell(c->leaf, c->page_size, c->page_size, c->reserved, cp, &cell))
            {
                continue;
            }
            // The cast gives the rowid its sign back. The file keeps the 64 bits of a signed number.
            const embed_i64 place = (embed_i64)cell.rowid;
            if (c->any_row && place <= c->last_rowid)
            {
                return EMBED_FALSE; // the rowids of a table go up. Thus this page came before
            }
            c->last_rowid = place;
            c->any_row = EMBED_TRUE;
            c->leaf_row = EMBED_TRUE;
            if (!protocore_sqlite_cursor_begin_row(c, &cell, row))
            {
                continue;
            }
            *rowid = cell.rowid;
            return EMBED_TRUE;
        }
        // Current leaf is exhausted: advance the descent stack to the next subtree.
        if (c->depth == 0)
        {
            return EMBED_FALSE; // whole table consumed
        }
        if (!c->leaf_row)
        {
            return EMBED_FALSE; // only a table of one page can have a leaf with no row
        }
        int top = c->depth - 1;
        if (!c->read(c->ctx, c->stack_pg[top], c->work, c->page_size))
        {
            return EMBED_FALSE;
        }
        embed_word off = page_hdr_off(c->stack_pg[top]);
        SqliteBtreeHeader h;
        if (!protocore_sqlite_parse_btree_header(c->work, c->page_size, off, &h))
        {
            return EMBED_FALSE;
        }
        if (c->stack_idx[top] <= h.cell_count)
        {
            embed_u32 child = interior_child(c->work, c->page_size, &h, off, c->stack_idx[top]);
            c->stack_idx[top]++;
            if (child == 0 || !cursor_descend(c, child))
            {
                return EMBED_FALSE;
            }
        }
        else
        {
            c->depth--; // this interior frame's children are all visited; pop to its parent
        }
    }
}

// ---------------------------------------------------------------------------
// Writer (bounded): build a fresh single-table database image.
// ---------------------------------------------------------------------------

static void wr_be16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)v;
}
static void wr_be32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v >> 24);
    p[1] = (embed_u8)(v >> 16);
    p[2] = (embed_u8)(v >> 8);
    p[3] = (embed_u8)v;
}

// Number of bytes a varint of value v occupies (mirror of protocore_sqlite_varint_encode's length).
static embed_word varint_len(embed_u64 v)
{
    if (v <= 0x7fULL)
    {
        return 1;
    }
    if (v <= 0x3fffULL)
    {
        return 2;
    }
    if (v <= 0x1fffffULL)
    {
        return 3;
    }
    if (v <= 0xfffffffULL)
    {
        return 4;
    }
    if (v <= 0x7ffffffffULL)
    {
        return 5;
    }
    if (v <= 0x3ffffffffffULL)
    {
        return 6;
    }
    if (v <= 0x1ffffffffffffULL)
    {
        return 7;
    }
    if (v <= 0xffffffffffffffULL)
    {
        return 8;
    }
    return 9;
}

// The serial type + value byte length for a column value. Integers get the minimal encoding.
static void value_serial(const SqliteValue *v, embed_u64 *st, embed_u32 *vlen)
{
    switch (v->type)
    {
    case SQLITE_COL_NULL:
        *st = 0;
        *vlen = 0;
        return;
    case SQLITE_COL_FLOAT:
        *st = 7;
        *vlen = 8;
        return;
    case SQLITE_COL_TEXT:
        *st = 13 + (embed_u64)2 * v->len;
        *vlen = v->len;
        return;
    case SQLITE_COL_BLOB:
        *st = 12 + (embed_u64)2 * v->len;
        *vlen = v->len;
        return;
    case SQLITE_COL_INT:
    default:
        break;
    }
    embed_i64 x = v->i;
    if (x == 0)
    {
        *st = 8;
        *vlen = 0;
    }
    else if (x == 1)
    {
        *st = 9;
        *vlen = 0;
    }
    else if (x >= -128 && x <= 127)
    {
        *st = 1;
        *vlen = 1;
    }
    else if (x >= -32768 && x <= 32767)
    {
        *st = 2;
        *vlen = 2;
    }
    else if (x >= -8388608 && x <= 8388607)
    {
        *st = 3;
        *vlen = 3;
    }
    else if (x >= -2147483648LL && x <= 2147483647LL)
    {
        *st = 4;
        *vlen = 4;
    }
    else if (x >= -140737488355328LL && x <= 140737488355327LL)
    {
        *st = 5;
        *vlen = 6;
    }
    else
    {
        *st = 6;
        *vlen = 8;
    }
}

// Write a column's value bytes (big-endian for ints/floats) into out; returns the count.
static embed_u32 write_value(const SqliteValue *v, embed_u64 st, embed_u32 vlen, embed_u8 *out)
{
    if (v->type == SQLITE_COL_TEXT || v->type == SQLITE_COL_BLOB)
    {
        if (vlen)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = v->data, .bytes = vlen);
        }
        return vlen;
    }
    if (v->type == SQLITE_COL_FLOAT)
    {
        embed_u64 u = 0;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &u, .src = &v->f, .bytes = 8); // native bit pattern -> emit big-endian
        for (int i = 7; i >= 0; i--)
        {
            *out++ = (embed_u8)(u >> (i * 8));
        }
        return 8;
    }
    if (st >= 1 && st <= 6) // signed big-endian integer of `vlen` bytes
    {
        embed_u64 u = (embed_u64)v->i;
        for (int i = (int)vlen - 1; i >= 0; i--)
        {
            out[(int)vlen - 1 - i] = (embed_u8)(u >> (i * 8));
        }
        return vlen;
    }
    return 0; // EMBED_NULL / 0 / 1 constants carry no bytes
}

// The octets of a record: its header, and the header with the values. The lengths of the values can sum past 32 bits.
typedef struct
{
    embed_u64 header;
    embed_u64 total;
} RecordSize;

static RecordSize record_size(const SqliteValue *cols, embed_u32 n)
{
    embed_u64 types = 0u;
    embed_u64 values = 0u;
    for (embed_u32 c = 0; c < n; c++)
    {
        embed_u64 st = 0;
        embed_u32 vl = 0;
        value_serial(&cols[c], &st, &vl);
        types += varint_len(st);
        values += vl;
    }
    // The header size counts its own varint. A longer varint can make the size need one octet more.
    embed_word own = 1u;
    while (varint_len(own + types) != own)
    {
        own = varint_len(own + types);
    }
    return (RecordSize){.header = own + types, .total = own + types + values};
}

// Write a leaf-table page (b-tree header at hdr_off, then the rows as cells) into `page`. hdr_off is 100 for
// page 1, else 0. Fails closed if a row would overflow the page or the cells + pointer array do not fit.
static embed_bool write_leaf_page(embed_u8 *page, embed_u32 page_size, embed_u32 hdr_off, const SqliteRow *rows,
                                  embed_u32 nrows)
{
    const embed_u32 usable = page_size; // reserved = 0 for images we build
    const embed_u32 max_local = usable - 35;

    // Measure each cell first. Thus a page that does not fit gets no octet.
    embed_u64 total = 0u;
    for (embed_u32 r = 0; r < nrows; r++)
    {
        const embed_u64 rl = record_size(rows[r].cols, rows[r].ncols).total;
        if (rl > max_local)
        {
            return EMBED_FALSE; // would need an overflow page - out of scope for the bounded writer
        }
        total += varint_len(rl) + varint_len(rows[r].rowid) + rl;
    }
    const embed_u64 header_end = hdr_off + 8u + 2u * (embed_u64)nrows; // 8-byte leaf header + 2-byte pointer each
    if (header_end + total > page_size)
    {
        return EMBED_FALSE; // does not fit one leaf page
    }

    // Explicit cast narrows a size that the page holds
    const embed_u32 content_start = page_size - (embed_u32)total;

    // b-tree leaf-table header.
    embed_u8 *h = page + hdr_off;
    h[0] = (embed_u8)SQLITE_BTREE_LEAF_TABLE;
    wr_be16(h + 1, 0);                        // first freeblock
    wr_be16(h + 3, (embed_u16)nrows);         // cell count
    wr_be16(h + 5, (embed_u16)content_start); // the cast makes 65536 the 0 that stands for it
    h[7] = 0;                                 // fragmented free bytes

    // Pack cells from the top of the content area downward; pointer array (rowid order) follows the header.
    embed_u32 off = page_size;
    for (embed_u32 r = 0; r < nrows; r++)
    {
        // Explicit casts narrow sizes that the page holds
        const embed_u32 rl = (embed_u32)record_size(rows[r].cols, rows[r].ncols).total;
        const embed_u32 cell_len = (embed_u32)varint_len(rl) + (embed_u32)varint_len(rows[r].rowid) + rl;
        off -= cell_len;
        embed_u8 *const cp = page + off;
        embed_word k = protocore_sqlite_varint_encode(rl, cp, cell_len);
        k += protocore_sqlite_varint_encode(rows[r].rowid, cp + k, cell_len - k);
        (void)protocore_sqlite_encode_record(rows[r].cols, rows[r].ncols, cp + k, rl);
        wr_be16(page + hdr_off + 8 + 2 * r, (embed_u16)off); // cell pointer for row r
    }
    return EMBED_TRUE;
}

embed_word protocore_sqlite_varint_encode(embed_u64 v, embed_u8 *out, embed_word cap)
{
    embed_word n = varint_len(v);
    if (n > cap)
    {
        return 0;
    }
    if (n == 9)
    {
        // Bytes 0-7 carry bits 63..8 (7 bits each, high bit = continuation); byte 8 carries the low 8 bits.
        for (int i = 0; i < 8; i++)
        {
            out[i] = (embed_u8)(0x80 | (embed_u8)((v >> (57 - 7 * i)) & 0x7f));
        }
        out[8] = (embed_u8)v;
        return 9;
    }
    // The low 7 bits of each of the n bytes; high bit set on all but the last.
    for (embed_word i = 0; i < n; i++)
    {
        embed_u8 bits = (embed_u8)((v >> (7 * (n - 1 - i))) & 0x7f);
        out[i] = (i + 1 < n) ? (embed_u8)(bits | 0x80) : bits;
    }
    return n;
}

embed_u32 protocore_sqlite_encode_record(const SqliteValue *cols, embed_u32 n, embed_u8 *out, embed_u32 out_cap)
{
    const RecordSize size = record_size(cols, n);
    if (size.total > out_cap)
    {
        return 0;
    }

    embed_u32 pos = (embed_u32)protocore_sqlite_varint_encode(size.header, out, out_cap);
    // Serial-type varints (the header body).
    for (embed_u32 c = 0; c < n; c++)
    {
        embed_u64 st = 0;
        embed_u32 vl = 0;
        value_serial(&cols[c], &st, &vl);
        pos += (embed_u32)protocore_sqlite_varint_encode(st, out + pos, out_cap - pos);
    }
    // Value bytes, in column order.
    for (embed_u32 c = 0; c < n; c++)
    {
        embed_u64 st = 0;
        embed_u32 vl = 0;
        value_serial(&cols[c], &st, &vl);
        pos += write_value(&cols[c], st, vl, out + pos);
    }
    return pos;
}

embed_u32 protocore_sqlite_build_table_db(embed_u32 page_size, const char *table_name, const char *create_sql,
                                          const SqliteRow *rows, embed_u32 nrows, embed_u8 *out, embed_u32 out_cap)
{
    if (!page_size_ok(page_size))
    {
        return 0;
    }
    if ((embed_u64)page_size * 2 > out_cap || !table_name || !create_sql)
    {
        return 0;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = (embed_word)page_size * 2);

    // --- Page 1: the 100-byte database header ---
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = SQLITE_MAGIC, .bytes = 16);
    wr_be16(out + 16, (embed_u16)(page_size == 65536 ? 1 : page_size));
    out[18] = 1;                // write version (legacy)
    out[19] = 1;                // read version (legacy)
    out[20] = 0;                // reserved bytes per page
    out[21] = 64;               // max embedded payload fraction
    out[22] = 32;               // min embedded payload fraction
    out[23] = 32;               // leaf payload fraction
    wr_be32(out + 24, 1);       // file change counter
    wr_be32(out + 28, 2);       // page count
    wr_be32(out + 40, 1);       // schema cookie
    wr_be32(out + 44, 4);       // schema format number
    wr_be32(out + 56, 1);       // text encoding = UTF-8
    wr_be32(out + 92, 1);       // version-valid-for (== file change counter)
    wr_be32(out + 96, 3046001); // SQLITE_VERSION_NUMBER that wrote the file

    // --- Page 1: the protocore_sqlite_schema row for our table (type,name,tbl_name,rootpage,sql) ---
    embed_u32 name_len = (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = table_name, .cap = out_cap);
    embed_u32 sql_len = (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = create_sql, .cap = out_cap);
    SqliteValue master[5];
    master[0] = (SqliteValue){SQLITE_COL_TEXT, 0, 0, (const embed_u8 *)"table", 5};
    master[1] = (SqliteValue){SQLITE_COL_TEXT, 0, 0, (const embed_u8 *)table_name, name_len};
    master[2] = (SqliteValue){SQLITE_COL_TEXT, 0, 0, (const embed_u8 *)table_name, name_len};
    master[3] = (SqliteValue){SQLITE_COL_INT, 2, 0, EMBED_NULL, 0}; // rootpage = 2
    master[4] = (SqliteValue){SQLITE_COL_TEXT, 0, 0, (const embed_u8 *)create_sql, sql_len};
    SqliteRow master_row = {1, master, 5};
    if (!write_leaf_page(out, page_size, 100, &master_row, 1))
    {
        return 0;
    }

    // --- Page 2: the table's leaf b-tree with the caller's rows ---
    if (!write_leaf_page(out + page_size, page_size, 0, rows, nrows))
    {
        return 0;
    }

    return page_size * 2;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SQLITE
