// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protobuf.h
 * @brief The Protocol Buffers wire format (PROTOCORE_ENABLE_PROTOBUF): a streaming encoder and a
 *        cursor decoder over caller buffers, zero heap.
 *
 * The governing specification is Google's Protocol Buffers "Encoding" document
 * (https://protobuf.dev/programming-guides/encoding/). It is not an IETF document and no RFC
 * number applies to it. Every normative term below is that document's.
 *
 * "Message Structure": a message is a sequence of records, and each record is "the field number, a
 * wire type and a payload". The tag "is encoded as a varint formed from the field number and the
 * wire type via the formula `(field_number << 3) | wire_type`".
 *
 * "Base 128 Varints": "Each byte in the varint has a continuation bit that indicates if the byte
 * that follows it is part of the varint. This is the most significant bit (MSB) of the byte." The
 * lower seven bits are payload, appended in little-endian order, and an unsigned 64-bit value takes
 * "anywhere between one and ten bytes".
 *
 * The wire types, from the same document's table:
 *
 *     ID  Name    Used For
 *     0   VARINT  int32, int64, uint32, uint64, sint32, sint64, bool, enum
 *     1   I64     fixed64, sfixed64, double
 *     2   LEN     string, bytes, embedded messages, packed repeated fields
 *     3   SGROUP  group start (deprecated)
 *     4   EGROUP  group end (deprecated)
 *     5   I32     fixed32, sfixed32, float
 *
 * "Length-Delimited Records": "The LEN wire type has a dynamic length, specified by a varint
 * immediately after the tag, which is followed by the payload as usual."
 *
 * "Groups": "Groups are a deprecated feature that should not be used." SGROUP and EGROUP records
 * are rejected by the decoder here, as are the two IDs the table does not name.
 *
 * sint32 and sint64 carry ZigZag: `(n << 1) ^ (n >> 31)` and `(n << 1) ^ (n >> 63)`.
 *
 * An encoder row appends one record at a time into a caller buffer and fails closed on overflow;
 * an embedded message is encoded into a second row's buffer and added with @ref ProtobufNs::write_bytes.
 * A decoder row is a cursor: it decodes the record at its own offset and reports where that offset
 * landed. Rows nest, which is what an embedded message needs. Thus @ref ProtobufVars::slot names one.
 *
 * The module exports one symbol, @ref Protobuf. Everything in protobuf.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PROTOBUF_H
#define PROTOCORE_PROTOBUF_H

#include "protocore_config.h"

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_PROTOBUF

// Wire type IDs, from the "Encoding" document's wire type table.
#define PROTOCORE_PROTOBUF_WT_VARINT 0 ///< int32, int64, uint32, uint64, sint32, sint64, bool, enum
#define PROTOCORE_PROTOBUF_WT_I64 1    ///< fixed64, sfixed64, double
#define PROTOCORE_PROTOBUF_WT_LEN 2    ///< string, bytes, embedded messages, packed repeated fields
#define PROTOCORE_PROTOBUF_WT_SGROUP 3 ///< group start, deprecated, rejected by a decode
#define PROTOCORE_PROTOBUF_WT_EGROUP 4 ///< group end, deprecated, rejected by a decode
#define PROTOCORE_PROTOBUF_WT_I32 5    ///< fixed32, sfixed32, float

/** @brief One varint holds at most ten octets, the width an unsigned 64-bit value reaches. */
#define PROTOCORE_PROTOBUF_VARINT_MAX 10

#ifndef PROTOCORE_PROTOBUF_SLOTS
/** @brief Encoder rows and decoder rows, each. An embedded message holds a second row open. */
#define PROTOCORE_PROTOBUF_SLOTS 4
#endif

/** @brief The caller buffer one encoder row appends into. */
typedef struct
{
    embed_u8 *buf;  ///< the octets an encode writes over
    embed_word cap; ///< how many of them there are
} ProtobufWriterArgs;

/** @brief The tag an encode stamps: `(field_number << 3) | wire_type`. */
typedef struct
{
    embed_u32 field_number; ///< the record's field number, the tag's high bits
    embed_u8 wire_type;     ///< the record's wire type, the tag's low three bits
} ProtobufTagArgs;

/** @brief The payload a record carries, one member per wire type the encoders and decoders take. */
typedef struct
{
    embed_u64 u64;        ///< VARINT payload, I64 bits, or the ZigZag source a decode converts
    embed_i64 i64;        ///< signed VARINT payload: two's complement for int64, the ZigZag source for sint64
    embed_u32 u32;        ///< I32 bits: a fixed32 payload, or the bits a decode converts
    float f32;            ///< float payload, encoded as I32
    double f64;           ///< double payload, encoded as I64
    embed_bool flag;      ///< bool payload, encoded as the VARINT 0 or 1
    const embed_u8 *data; ///< LEN payload octets
    embed_word len;       ///< how many of them there are
    const char *text;     ///< NUL-terminated LEN payload, bounded by the row's capacity
} ProtobufValueArgs;

/** @brief The encoded octets one decoder row walks. */
typedef struct
{
    const embed_u8 *buf; ///< the message octets
    embed_word len;      ///< how many are buffered
    embed_word pos;      ///< the offset an open seats the cursor at, clamped to @c len
} ProtobufSourceArgs;

/** @brief One decoded record. For LEN, @c data points INTO the source octets and nothing is copied. */
typedef struct
{
    embed_u32 field_number; ///< the tag's high bits
    embed_u8 wire_type;     ///< the tag's low three bits
    embed_u64 value;        ///< the VARINT payload, or the raw little-endian bits of an I32 / I64 payload
    const embed_u8 *data;   ///< the LEN payload
    embed_word len;         ///< the length prefix that preceded it
} ProtobufRecord;

/**
 * @brief The Protocol Buffers wire format: the record encoder and the record decoder.
 *
 * A caller sets the members a call takes, invokes it through ::Protobuf, and reads the outcome off
 * the same handle.
 *
 * @var ProtobufVars::slot
 *                                  the row a call acts on; a @c write_ names an encoder row, a @c read_ a decoder row
 * @var ProtobufVars::writer
 *                                  the caller buffer an encoder row appends into
 * @var ProtobufVars::tag
 *                                  the field number and wire type a tag carries
 * @var ProtobufVars::value
 *                                  the payload one record carries
 * @var ProtobufVars::source
 *                                  the encoded octets a decoder row walks
 * @var ProtobufVars::ok
 *                                  a call's true/false outcome
 * @var ProtobufVars::n
 *                                  the encoded octet count a finish reports, or the offset a decode left its cursor at
 * @var ProtobufVars::u64
 *                                  the varint a read decoded
 * @var ProtobufVars::i64
 *                                  the sint64 a ZigZag decode produced
 * @var ProtobufVars::i32
 *                                  the sint32 a ZigZag decode produced
 * @var ProtobufVars::f32
 *                                  the float an I32 bit pattern names
 * @var ProtobufVars::f64
 *                                  the double an I64 bit pattern names
 * @var ProtobufVars::record
 *                                  the record a read decoded
 * @var ProtobufNs::writer_open
 *                                seat an encoder row on @c writer and empty it
 * @var ProtobufNs::write_varint
 *                                append @c value.u64 as a Base 128 varint, no tag
 * @var ProtobufNs::write_tag
 *                                append the tag `(tag.field_number << 3) | tag.wire_type`
 * @var ProtobufNs::write_uint64
 *                                append a VARINT record carrying @c value.u64
 * @var ProtobufNs::write_int64
 *                                append a VARINT record carrying @c value.i64 in two's complement
 * @var ProtobufNs::write_sint64
 *                                append a VARINT record carrying @c value.i64 in ZigZag
 * @var ProtobufNs::write_bool
 *                                append a VARINT record carrying @c value.flag as 0 or 1
 * @var ProtobufNs::write_fixed32
 *                                append an I32 record carrying @c value.u32
 * @var ProtobufNs::write_fixed64
 *                                append an I64 record carrying @c value.u64
 * @var ProtobufNs::write_float
 *                                append an I32 record carrying the bits of @c value.f32
 * @var ProtobufNs::write_double
 *                                append an I64 record carrying the bits of @c value.f64
 * @var ProtobufNs::write_bytes
 *                                append a LEN record carrying @c value.data for @c value.len
 * @var ProtobufNs::write_string
 *                                append a LEN record carrying @c value.text up to its NUL
 * @var ProtobufNs::writer_finish
 *                                report the encoded octet count in @c n, or 0 if any append overflowed
 * @var ProtobufNs::reader_open
 *                                seat a decoder row on @c source at @c source.pos
 * @var ProtobufNs::read_varint
 *                                decode the Base 128 varint at the cursor into @c u64 and advance it
 * @var ProtobufNs::read_record
 *                                decode the record at the cursor into @c record and advance past it
 * @var ProtobufNs::zigzag64
 *                                convert the ZigZag varint @c value.u64 to the sint64 @c i64
 * @var ProtobufNs::zigzag32
 *                                convert the ZigZag varint @c value.u32 to the sint32 @c i32
 * @var ProtobufNs::float_bits
 *                                convert the I32 bit pattern @c value.u32 to the float @c f32
 * @var ProtobufNs::double_bits
 *                                convert the I64 bit pattern @c value.u64 to the double @c f64
 */
typedef struct
{
    embed_u8 slot;             ///< the encoder or decoder row every call names
    ProtobufWriterArgs writer; ///< where an encode lands
    ProtobufTagArgs tag;       ///< what a tag says
    ProtobufValueArgs value;   ///< what a payload carries
    ProtobufSourceArgs source; ///< what a decode walks
    embed_bool ok;
    embed_word n;
    embed_u64 u64;
    embed_i64 i64;
    embed_i32 i32;
    float f32;
    double f64;
    ProtobufRecord record;
} ProtobufVars;

/** @brief The operands and the outcome. */
extern ProtobufVars ProtobufV;

/** @brief The entries. */
typedef struct
{
    void (*const writer_open)(embed_u8 *work);
    void (*const write_varint)(embed_u8 *work);
    void (*const write_tag)(embed_u8 *work);
    void (*const write_uint64)(embed_u8 *work);
    void (*const write_int64)(embed_u8 *work);
    void (*const write_sint64)(embed_u8 *work);
    void (*const write_bool)(embed_u8 *work);
    void (*const write_fixed32)(embed_u8 *work);
    void (*const write_fixed64)(embed_u8 *work);
    void (*const write_float)(embed_u8 *work);
    void (*const write_double)(embed_u8 *work);
    void (*const write_bytes)(embed_u8 *work);
    void (*const write_string)(embed_u8 *work);
    void (*const writer_finish)(embed_u8 *work);
    void (*const reader_open)(embed_u8 *work);
    void (*const read_varint)(embed_u8 *work);
    void (*const read_record)(embed_u8 *work);
    void (*const zigzag64)(const embed_u8 *work);
    void (*const zigzag32)(const embed_u8 *work);
    void (*const float_bits)(const embed_u8 *work);
    void (*const double_bits)(const embed_u8 *work);
} ProtobufNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ProtobufV, or a region of the borrow at a fixed offset.
void protocore_protobuf_writer_open(embed_u8 *work);
void protocore_protobuf_write_varint(embed_u8 *work);
void protocore_protobuf_write_tag(embed_u8 *work);
void protocore_protobuf_write_uint64(embed_u8 *work);
void protocore_protobuf_write_int64(embed_u8 *work);
void protocore_protobuf_write_sint64(embed_u8 *work);
void protocore_protobuf_write_bool(embed_u8 *work);
void protocore_protobuf_write_fixed32(embed_u8 *work);
void protocore_protobuf_write_fixed64(embed_u8 *work);
void protocore_protobuf_write_float(embed_u8 *work);
void protocore_protobuf_write_double(embed_u8 *work);
void protocore_protobuf_write_bytes(embed_u8 *work);
void protocore_protobuf_write_string(embed_u8 *work);
void protocore_protobuf_writer_finish(embed_u8 *work);
void protocore_protobuf_reader_open(embed_u8 *work);
void protocore_protobuf_read_varint(embed_u8 *work);
void protocore_protobuf_read_record(embed_u8 *work);
void protocore_protobuf_zigzag64(const embed_u8 *work);
void protocore_protobuf_zigzag32(const embed_u8 *work);
void protocore_protobuf_float_bits(const embed_u8 *work);
void protocore_protobuf_double_bits(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Protobuf.writer_open(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const ProtobufNs Protobuf __attribute__((unused)) = {
    .writer_open = protocore_protobuf_writer_open,
    .write_varint = protocore_protobuf_write_varint,
    .write_tag = protocore_protobuf_write_tag,
    .write_uint64 = protocore_protobuf_write_uint64,
    .write_int64 = protocore_protobuf_write_int64,
    .write_sint64 = protocore_protobuf_write_sint64,
    .write_bool = protocore_protobuf_write_bool,
    .write_fixed32 = protocore_protobuf_write_fixed32,
    .write_fixed64 = protocore_protobuf_write_fixed64,
    .write_float = protocore_protobuf_write_float,
    .write_double = protocore_protobuf_write_double,
    .write_bytes = protocore_protobuf_write_bytes,
    .write_string = protocore_protobuf_write_string,
    .writer_finish = protocore_protobuf_writer_finish,
    .reader_open = protocore_protobuf_reader_open,
    .read_varint = protocore_protobuf_read_varint,
    .read_record = protocore_protobuf_read_record,
    .zigzag64 = protocore_protobuf_zigzag64,
    .zigzag32 = protocore_protobuf_zigzag32,
    .float_bits = protocore_protobuf_float_bits,
    .double_bits = protocore_protobuf_double_bits,
};

/**
 * @brief The PROTOCORE_PROTOBUF_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_protobuf_span(void);

#endif // PROTOCORE_ENABLE_PROTOBUF

EMBED_END_DECLS

#endif // PROTOCORE_PROTOBUF_H
