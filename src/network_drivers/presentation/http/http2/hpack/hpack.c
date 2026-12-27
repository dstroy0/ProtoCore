// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hpack.c
 * @brief HPACK (RFC 7541) - implementation. See hpack.h.
 *
 * The static table is RFC 7541 Appendix A verbatim. The Huffman code of Appendix B is in hpack_prim.
 * Header names and values do not touch the heap. The dynamic table is a fixed byte ring with FIFO eviction.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP2

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/codec/hpack_prim/hpack_prim.h" // shared prefix-int + Huffman
#include "network_drivers/presentation/http/http2/hpack/hpack.h"

EMBED_BEGIN_DECLS

/** @brief One dynamic-table entry descriptor (its bytes live in the table's byte ring). */
typedef struct
{
    embed_u16 name_len; ///< header name length
    embed_u16 val_len;  ///< header value length
    embed_u16 ring_pos; ///< start of name||value in the byte ring
} HpackEntry;

/**
 * @brief Per-connection HPACK dynamic table (the peer encoder's state, tracked by our decoder).
 * FIFO: newest entry is dynamic index 62, oldest is evicted first. Fixed storage, no heap.
 */
typedef struct
{
    embed_u32 max_size; ///< negotiated maximum size in bytes (RFC 7541 sec 4.2)
    embed_u32 used;     ///< current size = sum of (name_len + val_len + 32) over entries
    embed_u16 ehead;    ///< descriptor ring: index one past the newest entry
    embed_u16 ecount;   ///< number of live entries
    embed_u16 rtail;    ///< byte ring: start of the oldest entry's bytes
    embed_u16 rused;    ///< byte ring: bytes in use
    HpackEntry ent[PROTOCORE_HPACK_MAX_ENTRIES];
    char ring[PROTOCORE_HPACK_TABLE_BYTES];
} HpackDynTable;

// The caller's borrow, split: the table at its offset. One pointer arrives and every region is
// that pointer plus a compile-time offset. Thus the assert below proves the span covers it before
// anything runs.
#define HPACK_OFF_CTX 0u
EMBED_STATIC_ASSERT(HPACK_OFF_CTX + EMBED_SIZEOF(HpackDynTable) <= PROTOCORE_HPACK_BORROW,
                    "PROTOCORE_HPACK_BORROW is short of the dynamic table - raise it in protocore_config.h,"
                    " which sums it into the connection that owns it");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(HPACK_OFF_CTX % EMBED_ALIGNOF(HpackDynTable) == 0,
                    "HPACK_OFF_CTX is not a multiple of alignof(HpackDynTable) - HPACK_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define HPACK_CTX(w)                                                                                                   \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const HpackDynTable *)(const void *)((w) + HPACK_OFF_CTX),                                  \
        default: (HpackDynTable *)(void *)((w) + HPACK_OFF_CTX))

#define HPACK_BYTES PROTOCORE_HPACK_TABLE_BYTES
#define HPACK_ENTS PROTOCORE_HPACK_MAX_ENTRIES

// Static table (1-indexed; entry 0 is a placeholder). {name, value}. Generated from RFC 7541 App A.
static const char *const STATIC[62][2] = {
    {"", ""},
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"},
    {"accept-language", ""},
    {"accept-ranges", ""},
    {"accept", ""},
    {"access-control-allow-origin", ""},
    {"age", ""},
    {"allow", ""},
    {"authorization", ""},
    {"cache-control", ""},
    {"content-disposition", ""},
    {"content-encoding", ""},
    {"content-language", ""},
    {"content-length", ""},
    {"content-location", ""},
    {"content-range", ""},
    {"content-type", ""},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"expect", ""},
    {"expires", ""},
    {"from", ""},
    {"host", ""},
    {"if-match", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"if-range", ""},
    {"if-unmodified-since", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"max-forwards", ""},
    {"proxy-authenticate", ""},
    {"proxy-authorization", ""},
    {"range", ""},
    {"referer", ""},
    {"refresh", ""},
    {"retry-after", ""},
    {"server", ""},
    {"set-cookie", ""},
    {"strict-transport-security", ""},
    {"transfer-encoding", ""},
    {"user-agent", ""},
    {"vary", ""},
    {"via", ""},
    {"www-authenticate", ""},
};

// --- Dynamic table byte-ring helpers ---------------------------------------------------------

// A run of bytes can pass the end of the ring. Thus a copy is two runs at most: the bytes up to the end of the ring,
// and the rest from its start. Each caller gives a pos below HPACK_BYTES and a run that the ring holds.
static void ring_write(HpackDynTable *t, embed_u16 pos, const char *src, embed_word n)
{
    embed_word head = HPACK_BYTES - (embed_word)pos;
    if (head > n)
    {
        head = n;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = t->ring + pos, .src = src, .bytes = head);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = t->ring, .src = src + head, .bytes = n - head);
}
static void ring_read(const HpackDynTable *t, embed_u16 pos, char *dst, embed_word n)
{
    embed_word head = HPACK_BYTES - (embed_word)pos;
    if (head > n)
    {
        head = n;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = t->ring + pos, .bytes = head);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst + head, .src = t->ring, .bytes = n - head);
}

// Descriptor for the k-th newest live entry (k = 1 is newest); null if out of range.
// k<1 is dead: both callers pass idx-61 with idx>61 already established (idx<=61 takes the static
// branch in resolve_name/emit_indexed). Thus k>=1 always holds here.
static const HpackEntry *dyn_entry(const HpackDynTable *t, embed_u32 k)
{
    if (k < 1 || k > t->ecount)
    {
        return EMBED_NULL;
    }
    embed_u16 di = (embed_u16)((t->ehead + HPACK_ENTS - k) % HPACK_ENTS);
    return &t->ent[di];
}

// Each caller runs this only in a loop that holds while the table has an entry.
static void dyn_evict_oldest(HpackDynTable *t)
{
    embed_u16 oi = (embed_u16)((t->ehead + HPACK_ENTS - t->ecount) % HPACK_ENTS);
    const HpackEntry *e = &t->ent[oi];
    embed_u16 bytes = (embed_u16)(e->name_len + e->val_len);
    t->rtail = (embed_u16)((t->rtail + bytes) % HPACK_BYTES);
    t->rused = (embed_u16)(t->rused - bytes);
    t->used -= (embed_u32)e->name_len + e->val_len + 32;
    t->ecount--;
}

// The caller refuses a maximum past HPACK_BYTES as a decoding error (RFC 7541 sec 6.3). Thus new_max is in bounds.
static void dyn_set_max(HpackDynTable *t, embed_u32 new_max)
{
    t->max_size = new_max;
    // ecount>0 is dead here: ecount==0 implies used==0 (dyn_insert/dyn_evict_oldest keep that
    // invariant). Thus used>max_size can't be true while ecount==0.
    while (t->used > t->max_size && t->ecount > 0)
    {
        dyn_evict_oldest(t);
    }
}

static void dyn_insert(HpackDynTable *t, const char *name, embed_word nlen, const char *val, embed_word vlen)
{
    embed_u32 entry_size = (embed_u32)nlen + (embed_u32)vlen + 32;
    if (entry_size > t->max_size)
    { // RFC 7541 sec 4.4: clears the table, entry not added
        t->ecount = 0;
        t->used = 0;
        t->rused = 0;
        t->rtail = 0;
        t->ehead = 0;
        return;
    }
    // Both the entry-count half of the || and the trailing ecount>0 check are dead: entry_size <=
    // t->max_size is already guaranteed above, and PROTOCORE_HPACK_TABLE_BYTES / 32 == PROTOCORE_HPACK_MAX_ENTRIES
    // exactly. Thus the byte-budget half always trips at or before the entry-count half could, and
    // ecount can't be 0 whenever either half of the || is true.
    while ((t->used + entry_size > t->max_size || t->ecount >= HPACK_ENTS) && t->ecount > 0)
    {
        dyn_evict_oldest(t);
    }
    embed_u16 rpos = (embed_u16)((t->rtail + t->rused) % HPACK_BYTES);
    HpackEntry *e = &t->ent[t->ehead];
    e->name_len = (embed_u16)nlen;
    e->val_len = (embed_u16)vlen;
    e->ring_pos = rpos;
    ring_write(t, rpos, name, nlen);
    ring_write(t, (embed_u16)((rpos + nlen) % HPACK_BYTES), val, vlen);
    t->rused = (embed_u16)(t->rused + nlen + vlen);
    t->ehead = (embed_u16)((t->ehead + 1) % HPACK_ENTS);
    t->ecount++;
    t->used += entry_size;
}

// Copy an indexed header's name (idx>=1) into out; false if idx invalid / too big.
// idx>=1 is always true here: the only caller (decode_literal) routes name_idx==0 to the inline-name
// path and never calls resolve_name with it.
static embed_bool resolve_name(const HpackDynTable *t, embed_u32 idx, char *out, embed_word cap, embed_word *out_len)
{
    if (idx >= 1 && idx <= 61)
    {
        embed_word nl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = STATIC[idx][0], .cap = cap + 1);
        if (nl > cap)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = STATIC[idx][0], .bytes = nl);
        *out_len = nl;
        return EMBED_TRUE;
    }
    const HpackEntry *e = dyn_entry(t, idx - 61);
    if (!e || e->name_len > cap)
    {
        return EMBED_FALSE;
    }
    ring_read(t, e->ring_pos, out, e->name_len);
    *out_len = e->name_len;
    return EMBED_TRUE;
}

// Emit a fully-indexed field (idx resolves to name+value). Copies both into scratch.
// idx>=1 is always true here: the only caller (protocore_hpack_decode's 6.1 Indexed Header Field case)
// already rejects idx==0 before calling emit_indexed.
static embed_bool emit_indexed(const HpackDynTable *t, embed_u32 idx, char *scratch, embed_word cap, HpackEmitFn emit,
                               void *ctx)
{
    embed_word nl;
    embed_word vl;
    if (idx >= 1 && idx <= 61)
    {
        nl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = STATIC[idx][0], .cap = cap + 1);
        vl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = STATIC[idx][1], .cap = cap + 1);
        if (nl + vl > cap)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = scratch, .src = STATIC[idx][0], .bytes = nl);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = scratch + nl, .src = STATIC[idx][1], .bytes = vl);
    }
    else
    {
        const HpackEntry *e = dyn_entry(t, idx - 61);
        if (!e)
        {
            return EMBED_FALSE;
        }
        nl = e->name_len;
        vl = e->val_len;
        if (nl + vl > cap)
        {
            return EMBED_FALSE;
        }
        ring_read(t, e->ring_pos, scratch, nl);
        ring_read(t, (embed_u16)((e->ring_pos + nl) % HPACK_BYTES), scratch + nl, vl);
    }
    return emit(ctx, scratch, nl, scratch + nl, vl);
}

// Decode a literal representation (name via index or inline, value inline; optional indexing).
static embed_bool decode_literal(const embed_u8 *work, HpackDynTable *t, const embed_u8 *block, embed_word len,
                                 embed_word *pos, embed_u8 prefix_bits, embed_bool do_index, char *scratch,
                                 embed_word cap, HpackEmitFn emit, void *ctx)
{
    embed_word c = 0;
    embed_u32 name_idx = 0;
    embed_bool hpack_prim_ok = HpackPrim.decode_int(work, block + *pos, len - *pos, prefix_bits, &c, &name_idx);
    if (!hpack_prim_ok)
    {
        return EMBED_FALSE;
    }
    *pos += c;
    embed_word name_len = 0;
    if (name_idx == 0)
    {
        hpack_prim_ok = HpackPrim.decode_str(work, block, len, pos, scratch, cap, &name_len);
        if (!hpack_prim_ok)
        {
            return EMBED_FALSE;
        }
    }
    else if (!resolve_name(t, name_idx, scratch, cap, &name_len))
    {
        return EMBED_FALSE;
    }
    embed_word val_len = 0;
    embed_bool hpack_prim_ok2 =
        HpackPrim.decode_str(work, block, len, pos, scratch + name_len, cap - name_len, &val_len);
    if (!hpack_prim_ok2)
    {
        return EMBED_FALSE;
    }
    if (do_index)
    {
        dyn_insert(t, scratch, name_len, scratch + name_len, val_len);
    }
    return emit(ctx, scratch, name_len, scratch + name_len, val_len);
}

// --- Public API ------------------------------------------------------------------------------

static void hpack_dyn_init_run(HpackDynTable *t, embed_u32 max_bytes)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = t, .val = 0, .bytes = EMBED_SIZEOF(*t));
    t->max_size = (embed_u32)HPACK_BYTES; // a maximum of zero takes the storage of the table
    if (max_bytes != 0u)
    {
        t->max_size = max_bytes;
    }
    if (t->max_size > HPACK_BYTES)
    {
        t->max_size = HPACK_BYTES;
    }
}

static embed_bool hpack_decode_run(const embed_u8 *work, HpackDynTable *t, const embed_u8 *block, embed_word len,
                                   char *scratch, embed_word scratch_cap, HpackEmitFn emit, void *ctx)
{
    embed_word pos = 0;
    while (pos < len)
    {
        embed_u8 b = block[pos];
        if (b & 0x80)
        { // 6.1 Indexed Header Field
            embed_word c = 0;
            embed_u32 idx = 0;
            embed_bool hpack_prim_ok = HpackPrim.decode_int(work, block + pos, len - pos, 7, &c, &idx);
            if (!hpack_prim_ok || idx == 0)
            {
                return EMBED_FALSE;
            }
            pos += c;
            if (!emit_indexed(t, idx, scratch, scratch_cap, emit, ctx))
            {
                return EMBED_FALSE;
            }
        }
        else if (b & 0x40)
        { // 6.2.1 Literal with incremental indexing (name prefix 6)
            if (!decode_literal(work, t, block, len, &pos, 6, EMBED_TRUE, scratch, scratch_cap, emit, ctx))
            {
                return EMBED_FALSE;
            }
        }
        else if ((b & 0xE0) == 0x20)
        { // 6.3 Dynamic table size update (prefix 5)
            embed_word c = 0;
            embed_u32 nm = 0;
            embed_bool hpack_prim_ok = HpackPrim.decode_int(work, block + pos, len - pos, 5, &c, &nm);
            if (!hpack_prim_ok)
            {
                return EMBED_FALSE;
            }
            pos += c;
            // RFC 7541 sec 6.3: a size update above the limit the enclosing protocol set is a
            // decoding error, and RFC 9113 sec 4.3 makes a decoding error a connection error. We
            // advertise no SETTINGS_HEADER_TABLE_SIZE. Thus the limit is the RFC 9113 sec 6.5.2 default
            // that HPACK_BYTES holds. Clamping would take a peer's illegal update as if it were legal.
            if (nm > HPACK_BYTES)
            {
                return EMBED_FALSE;
            }
            dyn_set_max(t, nm);
        }
        else
        { // 6.2.2 without / 6.2.3 never indexed (name prefix 4, no table insert)
            if (!decode_literal(work, t, block, len, &pos, 4, EMBED_FALSE, scratch, scratch_cap, emit, ctx))
            {
                return EMBED_FALSE;
            }
        }
    }
    return EMBED_TRUE;
}

static embed_word hpack_encode_header_run(const embed_u8 *work, embed_u8 *out, embed_word cap, const char *name,
                                          embed_word name_len, const char *value, embed_word value_len)
{
    int name_idx = 0;
    int full_idx = 0;
    for (int i = 1; i <= 61; i++)
    {
        if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = STATIC[i][0], .cap = name_len + 1) == name_len &&
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = STATIC[i][0], .other = name, .bytes = name_len) == 0)
        {
            if (!name_idx)
            {
                name_idx = i;
            }
            if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = STATIC[i][1], .cap = value_len + 1) == value_len &&
                EMBED_CALL(memor.cmp, MemoriaCfg, .src = STATIC[i][1], .other = value, .bytes = value_len) == 0)
            {
                full_idx = i;
                break;
            }
        }
    }
    if (full_idx)
    {
        embed_word hpack_prim_n = HpackPrim.encode_int(work, out, cap, 7, 0x80, (embed_u32)full_idx);
        return hpack_prim_n;
    }
    // Literal without indexing (top nibble 0000), name prefix 4.
    embed_word hpack_prim_n2 = HpackPrim.encode_int(work, out, cap, 4, 0x00, (embed_u32)name_idx);
    embed_word o = hpack_prim_n2;
    if (!o)
    {
        return 0;
    }
    if (name_idx == 0)
    {
        embed_word hpack_prim_n = HpackPrim.encode_str(work, out + o, cap - o, name, name_len);
        embed_word ns = hpack_prim_n;
        if (!ns)
        {
            return 0;
        }
        o += ns;
    }
    embed_word hpack_prim_n3 = HpackPrim.encode_str(work, out + o, cap - o, value, value_len);
    embed_word vs = hpack_prim_n3;
    if (!vs)
    {
        return 0;
    }
    return o + vs;
}

// --- the entries ---

void protocore_hpack_dyn_init(embed_u8 *work)
{
    hpack_dyn_init_run(HPACK_CTX(work), HpackV.init_args.max_bytes);
}

void protocore_hpack_decode(embed_u8 *work)
{
    HpackV.ok = hpack_decode_run(work, HPACK_CTX(work), HpackV.decode_args.block, HpackV.decode_args.len,
                                 HpackV.decode_args.scratch, HpackV.decode_args.scratch_cap, HpackV.decode_args.emit,
                                 HpackV.decode_args.ctx);
}

void protocore_hpack_encode_header(const embed_u8 *work)
{
    HpackV.n =
        hpack_encode_header_run(work, HpackV.encode_args.out, HpackV.encode_args.cap, HpackV.encode_args.name,
                                HpackV.encode_args.name_len, HpackV.encode_args.value, HpackV.encode_args.value_len);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
HpackVars HpackV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP2
