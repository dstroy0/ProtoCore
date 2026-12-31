// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sparkplug.c
 * @brief The Sparkplug B codec: the sec 4.1 topic joiner and the sec 6.4.1 Protocol Buffers
 *        encoder and decoder.
 *
 * A build writes into the caller's buffer and touches no socket. A Payload build serializes each
 * Metric into the codec's own scratch first, then adds that as the length-delimited metrics(2)
 * field.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SPARKPLUG

#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "services/iot/sparkplug/sparkplug.h"

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the bounded length of each topic element
#include "memoria_operor/memoria_operor.h"       // memor.cpy / memor.set: the spans a topic and a decode move
#include "services/iot/protobuf/protobuf.h"      // the wire codec a Payload and a Metric are written with

EMBED_BEGIN_DECLS

// Sparkplug 3.0.0 sec 4.1: the namespace element and the MQTT topic level separator that follows it.
#define SPB_TOPIC_PREFIX SPB_NAMESPACE "/"
#define SPB_TOPIC_PREFIX_LEN ((embed_word)EMBED_SIZEOF(SPB_TOPIC_PREFIX) - 1u)

// Sparkplug 3.0.0 sec 6.4.1 Payload field numbers. uuid(4) and body(5) are not written.
#define SPB_PAYLOAD_TIMESTAMP 1
#define SPB_PAYLOAD_METRICS 2
#define SPB_PAYLOAD_SEQ 3

// Sparkplug 3.0.0 sec 6.4.1 Metric field numbers. is_historical(5) through properties(9), and
// bytes_value(16) through extension_value(19), are not written.
#define SPB_METRIC_NAME 1
#define SPB_METRIC_ALIAS 2
#define SPB_METRIC_TIMESTAMP 3
#define SPB_METRIC_DATATYPE 4
#define SPB_METRIC_INT_VALUE 10
#define SPB_METRIC_LONG_VALUE 11
#define SPB_METRIC_FLOAT_VALUE 12
#define SPB_METRIC_DOUBLE_VALUE 13
#define SPB_METRIC_BOOLEAN_VALUE 14
#define SPB_METRIC_STRING_VALUE 15

// The Protobuf rows this codec drives. A Payload build holds its own row open while each Metric is
// serialized in the second one.
#define SPB_SLOT_MSG 0    ///< the row a Payload or a Metric build appends into, and a decode walks
#define SPB_SLOT_METRIC 1 ///< the row each Metric of a Payload is serialized in

/**
 * @brief The codec's compile-time storage: the scratch one Metric is serialized into.
 *
 * BSS. Thus a Payload build puts no Metric on a task stack.
 */
struct SparkplugStorage
{
    embed_u8 metric[PROTOCORE_SPB_METRIC_MAX]; ///< one encoded Metric, before it becomes a metrics(2) field
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SPARKPLUG_OFF_CTX 0u
EMBED_STATIC_ASSERT(SPARKPLUG_OFF_CTX + EMBED_SIZEOF(struct SparkplugStorage) <= PROTOCORE_SPARKPLUG_BORROW,
                    "PROTOCORE_SPARKPLUG_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SPARKPLUG_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SparkplugStorage *)(const void *)((w) + SPARKPLUG_OFF_CTX),                    \
        default: (struct SparkplugStorage *)(void *)((w) + SPARKPLUG_OFF_CTX))

// Append a VARINT record carrying v under field, on the encoder row slot names.
static void pb_varint(embed_u8 slot, embed_u32 field, embed_u64 v)
{
    ProtobufV.slot = slot;
    ProtobufV.tag.field_number = field;
    ProtobufV.value.u64 = v;
    Protobuf.write_uint64(protocore_protobuf_span());
}

// Append a LEN record carrying the NUL-terminated s under field.
static void pb_text(embed_u8 slot, embed_u32 field, const char *s)
{
    ProtobufV.slot = slot;
    ProtobufV.tag.field_number = field;
    ProtobufV.value.text = s;
    Protobuf.write_string(protocore_protobuf_span());
}

// Append a LEN record carrying len octets of data under field.
static void pb_span(embed_u8 slot, embed_u32 field, const embed_u8 *data, embed_word len)
{
    ProtobufV.slot = slot;
    ProtobufV.tag.field_number = field;
    ProtobufV.value.data = data;
    ProtobufV.value.len = len;
    Protobuf.write_bytes(protocore_protobuf_span());
}

// Serialize one Metric (Sparkplug 3.0.0 sec 6.4.6) into buf over the encoder row slot names,
// returning its length or 0 on overflow. Holds no codec state. Thus it takes the row, span and Metric.
static embed_word metric_encode(embed_u8 slot, embed_u8 *buf, embed_word cap, const SpbMetric *m)
{
    ProtobufV.slot = slot;
    ProtobufV.writer.buf = buf;
    ProtobufV.writer.cap = cap;
    Protobuf.writer_open(protocore_protobuf_span());
    if (m->name)
    {
        pb_text(slot, SPB_METRIC_NAME, m->name);
    }
    if (m->has_alias)
    {
        pb_varint(slot, SPB_METRIC_ALIAS, m->alias);
    }
    if (m->has_timestamp)
    {
        pb_varint(slot, SPB_METRIC_TIMESTAMP, m->timestamp);
    }
    pb_varint(slot, SPB_METRIC_DATATYPE, m->datatype); // datatype is a uint32; the varint covers it
    switch (m->kind)
    {
    case SPB_M_INT:
        pb_varint(slot, SPB_METRIC_INT_VALUE, m->int_value);
        break;
    case SPB_M_LONG:
        pb_varint(slot, SPB_METRIC_LONG_VALUE, m->long_value);
        break;
    case SPB_M_FLOAT:
        ProtobufV.slot = slot;
        ProtobufV.tag.field_number = SPB_METRIC_FLOAT_VALUE;
        ProtobufV.value.f32 = m->float_value;
        Protobuf.write_float(protocore_protobuf_span());
        break;
    case SPB_M_DOUBLE:
        ProtobufV.slot = slot;
        ProtobufV.tag.field_number = SPB_METRIC_DOUBLE_VALUE;
        ProtobufV.value.f64 = m->double_value;
        Protobuf.write_double(protocore_protobuf_span());
        break;
    case SPB_M_BOOL:
        ProtobufV.slot = slot;
        ProtobufV.tag.field_number = SPB_METRIC_BOOLEAN_VALUE;
        ProtobufV.value.flag = m->bool_value;
        Protobuf.write_bool(protocore_protobuf_span());
        break;
    case SPB_M_STRING:
        if (m->string_value)
        {
            pb_text(slot, SPB_METRIC_STRING_VALUE, m->string_value);
        }
        break;
    }
    ProtobufV.slot = slot;
    Protobuf.writer_finish(protocore_protobuf_span());
    return ProtobufV.n;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SPARKPLUG_BORROW persistent bytes
} SparkplugOwnCtx;
static SparkplugOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(sparkplug_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SPARKPLUG_BORROW));
LocusCarcerum(sparkplug_span_site, MMGR_MINIMUM_SECURITY(sparkplug_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_sparkplug_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&sparkplug_span_site.sparkplug_span_cells,
                                                                PROTOCORE_SPARKPLUG_BORROW);
    }
    return s_own.borrow;
}

// Join `spBv1.0/group_id/message_type/edge_node_id[/device_id]` (Sparkplug 3.0.0 sec 4.1) into
// ns->topic_out, and report its length in ns->n. A topic that does not fit writes nothing.
void protocore_sparkplug_build_topic(const embed_u8 *work)
{
    (void)work;
    SparkplugV.n = 0;
    SparkplugV.ok = EMBED_FALSE;
    char *out = SparkplugV.topic_out.out;
    const embed_word cap = SparkplugV.topic_out.cap;
    const char *group = SparkplugV.topic.group_id;
    const char *type = SparkplugV.topic.message_type;
    const char *node = SparkplugV.topic.edge_node_id;
    const char *device = SparkplugV.topic.device_id;
    if (!out || !group || !type || !node)
    {
        return;
    }
    embed_word need = SPB_TOPIC_PREFIX_LEN + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = group, .cap = cap) + 1 +
                      EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = type, .cap = cap) + 1 +
                      EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = node, .cap = cap);
    if (device)
    {
        need += 1 + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = device, .cap = cap);
    }
    if (need + 1 > cap) // + NUL
    {
        return;
    }
    embed_word p = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = SPB_TOPIC_PREFIX, .bytes = SPB_TOPIC_PREFIX_LEN);
    p += SPB_TOPIC_PREFIX_LEN;
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = group, .cap = cap);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = group, .bytes = n);
    p += n;
    out[p++] = '/';
    n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = type, .cap = cap);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = type, .bytes = n);
    p += n;
    out[p++] = '/';
    n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = node, .cap = cap);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = node, .bytes = n);
    p += n;
    if (device)
    {
        out[p++] = '/';
        n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = device, .cap = cap);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = device, .bytes = n);
        p += n;
    }
    out[p] = '\0';
    SparkplugV.n = p;
    SparkplugV.ok = EMBED_TRUE;
}

// Serialize ns->metrics.list[0] as one Metric message into ns->out, reporting its length in ns->n.
void protocore_sparkplug_build_metric(const embed_u8 *work)
{
    (void)work;
    SparkplugV.n = 0;
    SparkplugV.ok = EMBED_FALSE;
    if (!SparkplugV.out.buf || !SparkplugV.metrics.list)
    {
        return;
    }
    SparkplugV.n = metric_encode(SPB_SLOT_MSG, SparkplugV.out.buf, SparkplugV.out.cap, &SparkplugV.metrics.list[0]);
    SparkplugV.ok = SparkplugV.n != 0;
}

// Serialize a Payload (Sparkplug 3.0.0 sec 6.4.5): timestamp(1), then metrics(2) once per Metric,
// then seq(3). Each Metric goes into the codec's scratch first; one that overflows it fails the
// whole build closed.
void protocore_sparkplug_build_payload(embed_u8 *work)
{
    SparkplugV.n = 0;
    SparkplugV.ok = EMBED_FALSE;
    const embed_word count = SparkplugV.metrics.count;
    if (!SparkplugV.out.buf || (count && !SparkplugV.metrics.list))
    {
        return;
    }
    ProtobufV.slot = SPB_SLOT_MSG;
    ProtobufV.writer.buf = SparkplugV.out.buf;
    ProtobufV.writer.cap = SparkplugV.out.cap;
    Protobuf.writer_open(protocore_protobuf_span());
    pb_varint(SPB_SLOT_MSG, SPB_PAYLOAD_TIMESTAMP, SparkplugV.payload.timestamp);
    for (embed_word i = 0; i < count; i++)
    {
        embed_word mlen = metric_encode(SPB_SLOT_METRIC, SPARKPLUG_CTX(work)->metric,
                                        EMBED_SIZEOF(SPARKPLUG_CTX(work)->metric), &SparkplugV.metrics.list[i]);
        if (!mlen)
        {
            return;
        }
        pb_span(SPB_SLOT_MSG, SPB_PAYLOAD_METRICS, SPARKPLUG_CTX(work)->metric, mlen);
    }
    pb_varint(SPB_SLOT_MSG, SPB_PAYLOAD_SEQ, SparkplugV.payload.seq);
    ProtobufV.slot = SPB_SLOT_MSG;
    Protobuf.writer_finish(protocore_protobuf_span());
    SparkplugV.n = ProtobufV.n;
    SparkplugV.ok = SparkplugV.n != 0;
}

// Read a Payload's timestamp(1) and seq(3) from ns->source into ns->header. metrics(2), uuid(4) and
// body(5) are stepped over.
void protocore_sparkplug_parse_payload(const embed_u8 *work)
{
    (void)work;
    SparkplugV.ok = EMBED_FALSE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &SparkplugV.header, .val = 0, .bytes = EMBED_SIZEOF(SparkplugV.header));
    if (!SparkplugV.source.buf)
    {
        return;
    }
    const embed_word len = SparkplugV.source.len;
    ProtobufV.slot = SPB_SLOT_MSG;
    ProtobufV.source.buf = SparkplugV.source.buf;
    ProtobufV.source.len = len;
    ProtobufV.source.pos = 0;
    Protobuf.reader_open(protocore_protobuf_span());
    embed_word pos = 0;
    while (pos < len)
    {
        ProtobufV.slot = SPB_SLOT_MSG;
        Protobuf.read_record(protocore_protobuf_span());
        if (!ProtobufV.ok)
        {
            return;
        }
        pos = ProtobufV.n;
        if (ProtobufV.record.field_number == SPB_PAYLOAD_TIMESTAMP &&
            ProtobufV.record.wire_type == PROTOCORE_PROTOBUF_WT_VARINT)
        {
            SparkplugV.header.has_timestamp = EMBED_TRUE;
            SparkplugV.header.timestamp = ProtobufV.record.value;
        }
        else if (ProtobufV.record.field_number == SPB_PAYLOAD_SEQ &&
                 ProtobufV.record.wire_type == PROTOCORE_PROTOBUF_WT_VARINT)
        {
            SparkplugV.header.has_seq = EMBED_TRUE;
            SparkplugV.header.seq = ProtobufV.record.value;
        }
    }
    SparkplugV.ok = EMBED_TRUE;
}

// Report the next metrics(2) sub-message of a Payload in ns->metric_bytes / ns->metric_len and
// advance ns->source.cursor past it. False at the end of the Payload or on a malformed field.
void protocore_sparkplug_next_metric(const embed_u8 *work)
{
    (void)work;
    SparkplugV.ok = EMBED_FALSE;
    SparkplugV.metric_bytes = EMBED_NULL;
    SparkplugV.metric_len = 0;
    if (!SparkplugV.source.buf)
    {
        return;
    }
    const embed_word len = SparkplugV.source.len;
    ProtobufV.slot = SPB_SLOT_MSG;
    ProtobufV.source.buf = SparkplugV.source.buf;
    ProtobufV.source.len = len;
    ProtobufV.source.pos = SparkplugV.source.cursor;
    Protobuf.reader_open(protocore_protobuf_span());
    while (SparkplugV.source.cursor < len)
    {
        ProtobufV.slot = SPB_SLOT_MSG;
        Protobuf.read_record(protocore_protobuf_span());
        if (!ProtobufV.ok)
        {
            return;
        }
        SparkplugV.source.cursor = ProtobufV.n;
        if (ProtobufV.record.field_number == SPB_PAYLOAD_METRICS &&
            ProtobufV.record.wire_type == PROTOCORE_PROTOBUF_WT_LEN)
        {
            SparkplugV.metric_bytes = ProtobufV.record.data;
            SparkplugV.metric_len = ProtobufV.record.len;
            SparkplugV.ok = EMBED_TRUE;
            return;
        }
    }
}

// Apply a Metric metadata field - name(1), alias(2), timestamp(3), datatype(4) - from f to out.
static void spb_apply_meta_field(SpbMetricDecoded *out, const ProtobufRecord *f)
{
    switch (f->field_number)
    {
    case SPB_METRIC_NAME:
        if (f->wire_type == PROTOCORE_PROTOBUF_WT_LEN)
        {
            out->name = (const char *)f->data;
            out->name_len = f->len;
        }
        break;
    case SPB_METRIC_ALIAS:
        if (f->wire_type == PROTOCORE_PROTOBUF_WT_VARINT)
        {
            out->has_alias = EMBED_TRUE;
            out->alias = f->value;
        }
        break;
    case SPB_METRIC_TIMESTAMP:
        if (f->wire_type == PROTOCORE_PROTOBUF_WT_VARINT)
        {
            out->has_timestamp = EMBED_TRUE;
            out->timestamp = f->value;
        }
        break;
    case SPB_METRIC_DATATYPE:
        if (f->wire_type == PROTOCORE_PROTOBUF_WT_VARINT)
        {
            out->datatype = (embed_u32)f->value;
        }
        break;
    default:
        break;
    }
}

// Apply one member of the Metric value oneof - int_value(10) through string_value(15) - from f to out.
static void spb_apply_value_field(SpbMetricDecoded *out, const ProtobufRecord *f)
{
    switch (f->field_number)
    {
    case SPB_METRIC_INT_VALUE:
        if (f->wire_type == PROTOCORE_PROTOBUF_WT_VARINT)
        {
            out->has_value = EMBED_TRUE;
            out->kind = SPB_M_INT;
            out->int_value = (embed_u32)f->value;
        }
        break;
    case SPB_METRIC_LONG_VALUE:
        if (f->wire_type == PROTOCORE_PROTOBUF_WT_VARINT)
        {
            out->has_value = EMBED_TRUE;
            out->kind = SPB_M_LONG;
            out->long_value = f->value;
        }
        break;
    case SPB_METRIC_FLOAT_VALUE:
        if (f->wire_type == PROTOCORE_PROTOBUF_WT_I32)
        {
            out->has_value = EMBED_TRUE;
            out->kind = SPB_M_FLOAT;
            ProtobufV.value.u32 = (embed_u32)f->value;
            Protobuf.float_bits(protocore_protobuf_span());
            out->float_value = ProtobufV.f32;
        }
        break;
    case SPB_METRIC_DOUBLE_VALUE:
        if (f->wire_type == PROTOCORE_PROTOBUF_WT_I64)
        {
            out->has_value = EMBED_TRUE;
            out->kind = SPB_M_DOUBLE;
            ProtobufV.value.u64 = f->value;
            Protobuf.double_bits(protocore_protobuf_span());
            out->double_value = ProtobufV.f64;
        }
        break;
    case SPB_METRIC_BOOLEAN_VALUE:
        if (f->wire_type == PROTOCORE_PROTOBUF_WT_VARINT)
        {
            out->has_value = EMBED_TRUE;
            out->kind = SPB_M_BOOL;
            out->bool_value = f->value != 0;
        }
        break;
    case SPB_METRIC_STRING_VALUE:
        if (f->wire_type == PROTOCORE_PROTOBUF_WT_LEN)
        {
            out->has_value = EMBED_TRUE;
            out->kind = SPB_M_STRING;
            out->string_value = (const char *)f->data;
            out->string_value_len = f->len;
        }
        break;
    default:
        break;
    }
}

// Decode the Metric in ns->source into ns->metric: the metadata fields and the value oneof member.
void protocore_sparkplug_parse_metric(const embed_u8 *work)
{
    (void)work;
    SparkplugV.ok = EMBED_FALSE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &SparkplugV.metric, .val = 0, .bytes = EMBED_SIZEOF(SparkplugV.metric));
    if (!SparkplugV.source.buf)
    {
        return;
    }
    const embed_word len = SparkplugV.source.len;
    ProtobufV.slot = SPB_SLOT_MSG;
    ProtobufV.source.buf = SparkplugV.source.buf;
    ProtobufV.source.len = len;
    ProtobufV.source.pos = 0;
    Protobuf.reader_open(protocore_protobuf_span());
    embed_word pos = 0;
    while (pos < len)
    {
        ProtobufV.slot = SPB_SLOT_MSG;
        Protobuf.read_record(protocore_protobuf_span());
        if (!ProtobufV.ok)
        {
            return;
        }
        pos = ProtobufV.n;
        const ProtobufRecord rec = ProtobufV.record;
        spb_apply_meta_field(&SparkplugV.metric, &rec);  // name / alias / timestamp / datatype
        spb_apply_value_field(&SparkplugV.metric, &rec); // the value oneof member
    }
    SparkplugV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SparkplugVars SparkplugV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SPARKPLUG
