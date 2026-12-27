// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protobuf.c
 * @brief The Protocol Buffers wire format: the record encoder and the record cursor decoder.
 *
 * Google's "Encoding" document (https://protobuf.dev/programming-guides/encoding/) governs every
 * layout here; it is not an IETF document and no RFC number applies. An encode appends a tag varint
 * then a payload sized by the tag's wire type. A decode reads the tag at the cursor, takes the
 * payload the wire type calls for, and leaves the cursor past it.
 */

#include "services/iot/protobuf/protobuf.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.

#if PROTOCORE_ENABLE_PROTOBUF

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the bounded length of a NUL-terminated LEN payload
#include "memoria_operor/memoria_operor.h"       // memor.cpy: the payload octets and the float bit patterns

EMBED_BEGIN_DECLS

// The largest field number (Protocol Buffers language guide, field numbers). The smallest one is 1. A tag
// with it fits 32 bits.
#define PROTOBUF_FIELD_MAX 0x1FFFFFFFu

// One encoder row: the caller buffer it appends into, how far it appended, and the sticky flag
// an overflow sets.
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_word pos;
    embed_bool error;
} ProtobufWriterRow;

// One decoder row: the encoded octets it walks and the offset it walked to.
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    embed_word pos;
} ProtobufReaderRow;

/**
 * @brief The codec's compile-time storage: the encoder rows and the decoder rows.
 *
 * All of it BSS. Thus an embedded message costs no heap and lands on no task stack.
 */
struct ProtobufStorage
{
    ProtobufWriterRow writers[PROTOCORE_PROTOBUF_SLOTS]; ///< the rows an encode appends into
    ProtobufReaderRow readers[PROTOCORE_PROTOBUF_SLOTS]; ///< the rows a decode walks
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define PROTOBUF_OFF_CTX 0u
EMBED_STATIC_ASSERT(PROTOBUF_OFF_CTX + EMBED_SIZEOF(struct ProtobufStorage) <= PROTOCORE_PROTOBUF_BORROW,
                    "PROTOCORE_PROTOBUF_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define PROTOBUF_CTX(w)                                                                                                \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct ProtobufStorage *)(const void *)((w) + PROTOBUF_OFF_CTX),                      \
        default: (struct ProtobufStorage *)(void *)((w) + PROTOBUF_OFF_CTX))

// The encoder row that the call names, or EMBED_NULL when its index is past the pool.
static ProtobufWriterRow *writer_row(embed_u8 *work)
{
    if (ProtobufV.slot >= PROTOCORE_PROTOBUF_SLOTS)
    {
        return EMBED_NULL;
    }
    return &PROTOBUF_CTX(work)->writers[ProtobufV.slot];
}

// The decoder row that the call names, or EMBED_NULL when its index is past the pool.
static ProtobufReaderRow *reader_row(embed_u8 *work)
{
    if (ProtobufV.slot >= PROTOCORE_PROTOBUF_SLOTS)
    {
        return EMBED_NULL;
    }
    return &PROTOBUF_CTX(work)->readers[ProtobufV.slot];
}

// Append v as a Base 128 varint: seven payload bits per octet, little-endian, the continuation bit
// (MSB) set on every octet but the last. Sets the row's sticky error when it does not fit.
static embed_bool writer_varint(embed_u8 *work, embed_u64 v)
{
    ProtobufWriterRow *w = writer_row(work);
    if (!w || w->error)
    {
        return EMBED_FALSE;
    }
    embed_u8 tmp[PROTOCORE_PROTOBUF_VARINT_MAX];
    embed_word n = 0;
    do
    {
        embed_u8 b = (embed_u8)(v & 0x7Fu);
        v >>= 7;
        if (v)
        {
            b |= 0x80u;
        }
        tmp[n++] = b;
    } while (v);
    if (w->pos + n > w->cap)
    {
        w->error = EMBED_TRUE;
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->buf + w->pos, .src = tmp, .bytes = n);
    w->pos += n;
    return EMBED_TRUE;
}

// Append the low n octets of v, least significant first, the layout I32 and I64 payloads take. The tag of the record
// went before it. Thus the row is there and has no error.
static embed_bool writer_le(embed_u8 *work, embed_u64 v, embed_word n)
{
    ProtobufWriterRow *w = writer_row(work);
    if (n > w->cap - w->pos)
    {
        w->error = EMBED_TRUE;
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i < n; i++)
    {
        w->buf[w->pos++] = (embed_u8)(v >> (8u * i));
    }
    return EMBED_TRUE;
}

// Append the tag (field_number << 3) | wire_type. The field number comes from ns->tag. A field number out of its range
// sets the error of the row, because no reader takes the message.
static embed_bool writer_tag(embed_u8 *work, embed_u8 wire_type)
{
    ProtobufWriterRow *w = writer_row(work);
    if (w != EMBED_NULL && (ProtobufV.tag.field_number == 0 || ProtobufV.tag.field_number > PROTOBUF_FIELD_MAX))
    {
        w->error = EMBED_TRUE;
    }
    return writer_varint(work, ((embed_u64)ProtobufV.tag.field_number << 3) | (embed_u64)(wire_type & 0x07u));
}

// Append a LEN record: the tag, the length prefix varint, then len payload octets.
static embed_bool writer_len(embed_u8 *work, const embed_u8 *data, embed_word len)
{
    if (!writer_tag(work, PROTOCORE_PROTOBUF_WT_LEN) || !writer_varint(work, (embed_u64)len))
    {
        return EMBED_FALSE;
    }
    ProtobufWriterRow *w = writer_row(work); // it took the tag, and so it is there and has no error
    if (len == 0)
    {
        return EMBED_TRUE;
    }
    // The caller gives the length. A sum with it can wrap, and the difference cannot.
    if (!data || len > w->cap - w->pos)
    {
        w->error = EMBED_TRUE;
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->buf + w->pos, .src = data, .bytes = len);
    w->pos += len;
    return EMBED_TRUE;
}

// Decode the Base 128 varint at the row's cursor into *out and advance the cursor past it. False on
// a truncated varint or one that runs past ten octets.
static embed_bool reader_varint(embed_u8 *work, embed_u64 *out)
{
    ProtobufReaderRow *r = reader_row(work);
    if (!r || !r->buf)
    {
        return EMBED_FALSE;
    }
    embed_u64 v = 0;
    embed_word shift = 0;
    embed_word i = r->pos;
    for (embed_word b = 0; b < PROTOCORE_PROTOBUF_VARINT_MAX; b++)
    {
        if (i >= r->len)
        {
            return EMBED_FALSE;
        }
        embed_u8 c = r->buf[i++];
        v |= (embed_u64)(c & 0x7Fu) << shift;
        if (!(c & 0x80u))
        {
            *out = v;
            r->pos = i;
            return EMBED_TRUE;
        }
        shift += 7;
    }
    return EMBED_FALSE;
}

// Take n little-endian octets at the row's cursor into *out and advance the cursor past them. The tag of the record
// came off the same row. Thus the row is there and has octets.
static embed_bool reader_le(embed_u8 *work, embed_word n, embed_u64 *out)
{
    ProtobufReaderRow *r = reader_row(work);
    if (n > r->len - r->pos)
    {
        return EMBED_FALSE;
    }
    embed_u64 v = 0;
    for (embed_word i = 0; i < n; i++)
    {
        v |= (embed_u64)r->buf[r->pos + i] << (8u * i);
    }
    r->pos += n;
    *out = v;
    return EMBED_TRUE;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_PROTOBUF_BORROW persistent bytes
} ProtobufOwnCtx;
static ProtobufOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(protobuf_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_PROTOBUF_BORROW));
LocusCarcerum(protobuf_span_site, MMGR_MINIMUM_SECURITY(protobuf_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_protobuf_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&protobuf_span_site.protobuf_span_cells,
                                                              PROTOCORE_PROTOBUF_BORROW);
    }
    return s_own.span;
}

// Seat the named encoder row on ns->writer and empty it.
void protocore_protobuf_writer_open(embed_u8 *work)
{
    ProtobufWriterRow *w = writer_row(work);
    ProtobufV.ok = EMBED_FALSE;
    if (!w)
    {
        return;
    }
    w->buf = ProtobufV.writer.buf;
    w->cap = ProtobufV.writer.cap;
    w->pos = 0;
    w->error = (w->buf == EMBED_NULL);
    ProtobufV.ok = !w->error;
}

// Append ns->value.u64 as a bare Base 128 varint, no tag.
void protocore_protobuf_write_varint(embed_u8 *work)
{
    ProtobufV.ok = writer_varint(work, ProtobufV.value.u64);
}

// Append the tag ns->tag names.
void protocore_protobuf_write_tag(embed_u8 *work)
{
    ProtobufV.ok = writer_tag(work, ProtobufV.tag.wire_type);
}

// Append a VARINT record with ns->value.u64.
void protocore_protobuf_write_uint64(embed_u8 *work)
{
    ProtobufV.ok = writer_tag(work, PROTOCORE_PROTOBUF_WT_VARINT) && writer_varint(work, ProtobufV.value.u64);
}

// Append a VARINT record with ns->value.i64 in two's complement. A negative value takes ten octets.
void protocore_protobuf_write_int64(embed_u8 *work)
{
    ProtobufV.ok =
        writer_tag(work, PROTOCORE_PROTOBUF_WT_VARINT) && writer_varint(work, (embed_u64)ProtobufV.value.i64);
}

// Append a VARINT record with ns->value.i64 as ZigZag: (n << 1) ^ (n >> 63).
void protocore_protobuf_write_sint64(embed_u8 *work)
{
    const embed_i64 v = ProtobufV.value.i64;
    const embed_u64 zz = ((embed_u64)v << 1) ^ (embed_u64)(v >> 63);
    ProtobufV.ok = writer_tag(work, PROTOCORE_PROTOBUF_WT_VARINT) && writer_varint(work, zz);
}

// Append a VARINT record with ns->value.flag as 0 or 1.
void protocore_protobuf_write_bool(embed_u8 *work)
{
    ProtobufV.ok =
        writer_tag(work, PROTOCORE_PROTOBUF_WT_VARINT) && writer_varint(work, ProtobufV.value.flag ? 1u : 0u);
}

// Append an I32 record with ns->value.u32 in four little-endian octets.
void protocore_protobuf_write_fixed32(embed_u8 *work)
{
    ProtobufV.ok = writer_tag(work, PROTOCORE_PROTOBUF_WT_I32) && writer_le(work, (embed_u64)ProtobufV.value.u32, 4);
}

// Append an I64 record with ns->value.u64 in eight little-endian octets.
void protocore_protobuf_write_fixed64(embed_u8 *work)
{
    ProtobufV.ok = writer_tag(work, PROTOCORE_PROTOBUF_WT_I64) && writer_le(work, ProtobufV.value.u64, 8);
}

// Append an I32 record with the four octets of ns->value.f32.
void protocore_protobuf_write_float(embed_u8 *work)
{
    embed_u32 bits = 0;
    const float v = ProtobufV.value.f32;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &bits, .src = &v, .bytes = 4);
    ProtobufV.ok = writer_tag(work, PROTOCORE_PROTOBUF_WT_I32) && writer_le(work, (embed_u64)bits, 4);
}

// Append an I64 record with the eight octets of ns->value.f64.
void protocore_protobuf_write_double(embed_u8 *work)
{
    embed_u64 bits = 0;
    const double v = ProtobufV.value.f64;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &bits, .src = &v, .bytes = 8);
    ProtobufV.ok = writer_tag(work, PROTOCORE_PROTOBUF_WT_I64) && writer_le(work, bits, 8);
}

// Append a LEN record with ns->value.len octets of ns->value.data.
void protocore_protobuf_write_bytes(embed_u8 *work)
{
    ProtobufV.ok = writer_len(work, ProtobufV.value.data, ProtobufV.value.len);
}

// Append a LEN record with ns->value.text up to its NUL. The capacity of the row is the bound.
void protocore_protobuf_write_string(embed_u8 *work)
{
    ProtobufWriterRow *w = writer_row(work);
    ProtobufV.ok = EMBED_FALSE;
    if (!w)
    {
        return;
    }
    const char *s = ProtobufV.value.text;
    if (!s)
    {
        w->error = EMBED_TRUE;
        return;
    }
    ProtobufV.ok =
        writer_len(work, (const embed_u8 *)s, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = w->cap + 1));
}

// Report the encoded octet count in ns->n, or 0 when any append overflowed.
void protocore_protobuf_writer_finish(embed_u8 *work)
{
    const ProtobufWriterRow *w = writer_row(work);
    ProtobufV.ok = (w != EMBED_NULL) && !w->error;
    ProtobufV.n = ProtobufV.ok ? w->pos : 0;
}

// Seat the named decoder row on ns->source, its cursor at ns->source.pos clamped to the length.
void protocore_protobuf_reader_open(embed_u8 *work)
{
    ProtobufReaderRow *r = reader_row(work);
    ProtobufV.ok = EMBED_FALSE;
    ProtobufV.n = 0;
    if (!r)
    {
        return;
    }
    r->buf = ProtobufV.source.buf;
    r->len = ProtobufV.source.len;
    r->pos = (ProtobufV.source.pos < ProtobufV.source.len) ? ProtobufV.source.pos : ProtobufV.source.len;
    ProtobufV.n = r->pos;
    ProtobufV.ok = (r->buf != EMBED_NULL);
}

// Decode the Base 128 varint at the cursor into ns->u64 and report the offset it landed at.
void protocore_protobuf_read_varint(embed_u8 *work)
{
    embed_u64 v = 0;
    ProtobufV.ok = reader_varint(work, &v);
    ProtobufV.u64 = ProtobufV.ok ? v : 0;
    const ProtobufReaderRow *r = reader_row(work);
    ProtobufV.n = r ? r->pos : 0;
}

// Decode the record at the cursor into ns->record and leave the cursor past its payload. False at
// end of buffer, on a truncated payload, and on the deprecated group IDs.
void protocore_protobuf_read_record(embed_u8 *work)
{
    ProtobufReaderRow *r = reader_row(work);
    ProtobufV.ok = EMBED_FALSE;
    ProtobufV.record.field_number = 0;
    ProtobufV.record.wire_type = 0;
    ProtobufV.record.value = 0;
    ProtobufV.record.data = EMBED_NULL;
    ProtobufV.record.len = 0;
    ProtobufV.n = r ? r->pos : 0;
    if (!r || !r->buf || r->pos >= r->len)
    {
        return;
    }
    embed_u64 tag = 0;
    if (!reader_varint(work, &tag) || (tag >> 3) == 0u || (tag >> 3) > PROTOBUF_FIELD_MAX)
    {
        ProtobufV.n = r->pos;
        return;
    }
    ProtobufV.record.field_number = (embed_u32)(tag >> 3); // PROTOBUF_FIELD_MAX bounds it
    ProtobufV.record.wire_type = (embed_u8)(tag & 0x07u);

    switch (ProtobufV.record.wire_type)
    {
    case PROTOCORE_PROTOBUF_WT_VARINT: {
        embed_u64 v = 0;
        if (reader_varint(work, &v))
        {
            ProtobufV.record.value = v;
            ProtobufV.ok = EMBED_TRUE;
        }
        break;
    }
    case PROTOCORE_PROTOBUF_WT_I64: {
        embed_u64 v = 0;
        if (reader_le(work, 8, &v))
        {
            ProtobufV.record.value = v;
            ProtobufV.ok = EMBED_TRUE;
        }
        break;
    }
    case PROTOCORE_PROTOBUF_WT_I32: {
        embed_u64 v = 0;
        if (reader_le(work, 4, &v))
        {
            ProtobufV.record.value = v;
            ProtobufV.ok = EMBED_TRUE;
        }
        break;
    }
    case PROTOCORE_PROTOBUF_WT_LEN: {
        embed_u64 l = 0;
        if (reader_varint(work, &l) && l <= (embed_u64)(r->len - r->pos))
        {
            ProtobufV.record.data = r->buf + r->pos;
            ProtobufV.record.len = (embed_word)l;
            r->pos += (embed_word)l;
            ProtobufV.ok = EMBED_TRUE;
        }
        break;
    }
    default:
        break; // this decoder does not take SGROUP and EGROUP, and the last two IDs name nothing
    }
    ProtobufV.n = r->pos;
}

// Convert the ZigZag varint ns->value.u64 to the sint64 ns->i64: even maps to positive, odd to negative.
void protocore_protobuf_zigzag64(const embed_u8 *work)
{
    (void)work;
    const embed_u64 v = ProtobufV.value.u64;
    ProtobufV.i64 = (embed_i64)(v >> 1) ^ -(embed_i64)(v & 1u);
    ProtobufV.ok = EMBED_TRUE;
}

// Convert the ZigZag varint ns->value.u32 to the sint32 ns->i32: even maps to positive, odd to negative.
void protocore_protobuf_zigzag32(const embed_u8 *work)
{
    (void)work;
    const embed_u32 v = ProtobufV.value.u32;
    ProtobufV.i32 = (embed_i32)(v >> 1) ^ -(embed_i32)(v & 1u);
    ProtobufV.ok = EMBED_TRUE;
}

// Read the I32 bit pattern ns->value.u32 as the float ns->f32.
void protocore_protobuf_float_bits(const embed_u8 *work)
{
    (void)work;
    const embed_u32 bits = ProtobufV.value.u32;
    float f = 0.0f;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &f, .src = &bits, .bytes = 4);
    ProtobufV.f32 = f;
    ProtobufV.ok = EMBED_TRUE;
}

// Read the I64 bit pattern ns->value.u64 as the double ns->f64.
void protocore_protobuf_double_bits(const embed_u8 *work)
{
    (void)work;
    const embed_u64 bits = ProtobufV.value.u64;
    double d = 0.0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &d, .src = &bits, .bytes = 8);
    ProtobufV.f64 = d;
    ProtobufV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
ProtobufVars ProtobufV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PROTOBUF
