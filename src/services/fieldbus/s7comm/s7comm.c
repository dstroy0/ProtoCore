// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file s7comm.c
 * @brief Siemens S7comm PDU builder + parser (pure, host-tested; constants per Wireshark).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_S7COMM

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/s7comm/s7comm.h"

EMBED_BEGIN_DECLS

static embed_word put16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)v;
    return 2;
}

static embed_u16 get16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | p[1]);
}

// Write the 10-octet job/request header (protocol id, ROSCTR, redundancy, pdu-ref, lengths).
static embed_word write_job_header(embed_u8 *buf, embed_u16 pdu_ref, embed_u16 param_len, embed_u16 data_len)
{
    embed_word p = 0;
    buf[p++] = S7_PROTOCOL_ID;
    buf[p++] = S7_ROSCTR_JOB;
    p += put16(buf + p, 0); // redundancy id (reserved)
    p += put16(buf + p, pdu_ref);
    p += put16(buf + p, param_len);
    p += put16(buf + p, data_len);
    return p; // 10
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_s7comm_build_setup(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = S7commV.build_setup_args.buf;
    embed_word cap = S7commV.build_setup_args.cap;
    embed_u16 pdu_ref = S7commV.build_setup_args.pdu_ref;
    embed_u16 max_amq_calling = S7commV.build_setup_args.max_amq_calling;
    embed_u16 max_amq_called = S7commV.build_setup_args.max_amq_called;
    embed_u16 pdu_size = S7commV.build_setup_args.pdu_size;

    if (!buf)
    {
        S7commV.n = 0;
        return;
    }
    const embed_u16 param_len = 8;
    embed_word total = 10 + param_len;
    if (total > cap)
    {
        S7commV.n = 0;
        return;
    }
    embed_word p = write_job_header(buf, pdu_ref, param_len, 0);
    buf[p++] = S7_FUNC_SETUP_COMM;
    buf[p++] = 0x00; // reserved
    p += put16(buf + p, max_amq_calling);
    p += put16(buf + p, max_amq_called);
    p += put16(buf + p, pdu_size);
    S7commV.n = p;
}

void protocore_s7comm_build_read_request(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = S7commV.build_read_request_args.buf;
    embed_word cap = S7commV.build_read_request_args.cap;
    embed_u16 pdu_ref = S7commV.build_read_request_args.pdu_ref;
    const S7ReadItem *items = S7commV.build_read_request_args.items;
    embed_word n = S7commV.build_read_request_args.n;

    if (!buf || !items || n == 0 || n > 0xFF)
    {
        S7commV.n = 0;
        return;
    }
    embed_u16 param_len = (embed_u16)(2 + 12 * n); // func + count + items
    embed_word total = 10 + param_len;
    if (total > cap)
    {
        S7commV.n = 0;
        return;
    }
    embed_word p = write_job_header(buf, pdu_ref, param_len, 0);
    buf[p++] = S7_FUNC_READ_VAR;
    buf[p++] = (embed_u8)n;
    for (embed_word i = 0; i < n; i++)
    {
        const S7ReadItem *it = &items[i];
        buf[p++] = 0x12;            // variable specification
        buf[p++] = 0x0A;            // length of the address spec that follows
        buf[p++] = S7_SYNTAX_S7ANY; // syntax id
        buf[p++] = it->transport_size;
        p += put16(buf + p, it->count);
        p += put16(buf + p, it->db_number);
        buf[p++] = it->area;
        embed_u32 addr = it->byte_address << 3; // bit address = byte * 8 (bit offset 0)
        buf[p++] = (embed_u8)(addr >> 16);
        buf[p++] = (embed_u8)(addr >> 8);
        buf[p++] = (embed_u8)(addr & 0xFF);
    }
    S7commV.n = p;
}

// The 2-octet data-item length is expressed in bits for the bit/byte/int data transport sizes, else in bytes
// (the inverse of S7comm.read_next_item's decode).
static embed_u16 s7_data_wire_len(embed_u8 data_transport_size, embed_u16 data_len)
{
    if (data_transport_size == S7_DTS_BIT || data_transport_size == S7_DTS_BYTE || data_transport_size == S7_DTS_INT)
    {
        return (embed_u16)(data_len * 8);
    }
    return data_len;
}

void protocore_s7comm_build_write_request(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = S7commV.build_write_request_args.buf;
    embed_word cap = S7commV.build_write_request_args.cap;
    embed_u16 pdu_ref = S7commV.build_write_request_args.pdu_ref;
    const S7WriteItem *items = S7commV.build_write_request_args.items;
    embed_word n = S7commV.build_write_request_args.n;

    if (!buf || !items || n == 0 || n > 0xFF)
    {
        S7commV.n = 0;
        return;
    }
    embed_u16 param_len = (embed_u16)(2 + 12 * n); // func + count + item specs (same 12-octet spec as a read)
    // Sum the data section: each item is a 4-octet data header + the value bytes, even-padded except the last.
    embed_word data_len = 0;
    for (embed_word i = 0; i < n; i++)
    {
        if (items[i].data_len && !items[i].data)
        {
            S7commV.n = 0;
            return;
        }
        embed_word item_bytes = 4 + items[i].data_len;
        if (i + 1 < n && (items[i].data_len & 1)) // pad every item but the last to an even length
        {
            item_bytes++;
        }
        data_len += item_bytes;
    }
    if (data_len > 0xFFFF)
    {
        S7commV.n = 0;
        return;
    }
    embed_word total = 10 + param_len + data_len;
    if (total > cap)
    {
        S7commV.n = 0;
        return;
    }

    embed_word p = write_job_header(buf, pdu_ref, param_len, (embed_u16)data_len);
    buf[p++] = S7_FUNC_WRITE_VAR;
    buf[p++] = (embed_u8)n;
    for (embed_word i = 0; i < n; i++) // parameter: one S7-ANY item spec per item (identical layout to a read)
    {
        const S7WriteItem *it = &items[i];
        buf[p++] = 0x12;
        buf[p++] = 0x0A;
        buf[p++] = S7_SYNTAX_S7ANY;
        buf[p++] = it->transport_size;
        p += put16(buf + p, it->count);
        p += put16(buf + p, it->db_number);
        buf[p++] = it->area;
        embed_u32 addr = it->byte_address << 3; // bit address = byte * 8 (bit offset 0)
        buf[p++] = (embed_u8)(addr >> 16);
        buf[p++] = (embed_u8)(addr >> 8);
        buf[p++] = (embed_u8)(addr & 0xFF);
    }
    for (embed_word i = 0; i < n; i++) // data: one data item per item
    {
        const S7WriteItem *it = &items[i];
        buf[p++] = 0x00; // return code (reserved in a request)
        buf[p++] = it->data_transport_size;
        p += put16(buf + p, s7_data_wire_len(it->data_transport_size, it->data_len));
        if (it->data_len)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = it->data, .bytes = it->data_len);
            p += it->data_len;
        }
        if (i + 1 < n && (it->data_len & 1)) // even-pad all but the last
        {
            buf[p++] = 0x00;
        }
    }
    S7commV.n = p;
}

void protocore_s7comm_parse_header(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = S7commV.parse_header_args.buf;
    embed_word len = S7commV.parse_header_args.len;
    S7Header *out = S7commV.parse_header_args.out;

    if (!buf || !out || len < 10)
    {
        S7commV.ok = EMBED_FALSE;
        return;
    }
    if (buf[0] != S7_PROTOCOL_ID)
    {
        S7commV.ok = EMBED_FALSE;
        return;
    }
    out->rosctr = buf[1];
    out->pdu_ref = get16(buf + 4);
    out->param_len = get16(buf + 6);
    out->data_len = get16(buf + 8);
    out->error_class = 0;
    out->error_code = 0;
    // A response ROSCTR (Ack or Ack_Data) carries an error class + error code after the lengths.
    out->header_len = (out->rosctr == S7_ROSCTR_ACK || out->rosctr == S7_ROSCTR_ACK_DATA) ? 12 : 10;
    if (out->header_len == 12)
    {
        if (len < 12)
        {
            S7commV.ok = EMBED_FALSE;
            return;
        }
        out->error_class = buf[10];
        out->error_code = buf[11];
    }
    if (out->header_len + (embed_word)out->param_len + (embed_word)out->data_len > len)
    {
        S7commV.ok = EMBED_FALSE;
        return; // not fully buffered
    }
    out->param = buf + out->header_len;
    out->data = out->param + out->param_len;
    S7commV.ok = EMBED_TRUE;
}

void protocore_s7comm_read_next_item(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = S7commV.read_next_item_args.data;
    embed_word data_len = S7commV.read_next_item_args.data_len;
    embed_word *offset = S7commV.read_next_item_args.offset;
    S7DataItem *out = S7commV.read_next_item_args.out;

    if (!data || !offset || !out)
    {
        S7commV.ok = EMBED_FALSE;
        return;
    }
    embed_word o = *offset;
    if (o + 4 > data_len) // return code + transport size + 2-octet length
    {
        S7commV.ok = EMBED_FALSE;
        return;
    }
    out->return_code = data[o];
    out->transport_size = data[o + 1];
    embed_u16 raw_len = get16(data + o + 2);

    // The length is in bits for the bit/byte/int transport sizes, otherwise in bytes.
    embed_word bytes;
    if (out->transport_size == S7_DTS_BIT || out->transport_size == S7_DTS_BYTE || out->transport_size == S7_DTS_INT)
    {
        bytes = ((embed_word)raw_len + 7u) / 8u;
    }
    else
    {
        bytes = raw_len;
    }

    if (o + 4 + bytes > data_len)
    {
        S7commV.ok = EMBED_FALSE;
        return;
    }
    out->data = data + o + 4;
    out->data_len = bytes;

    o += 4 + bytes;
    // Each item except the last is padded to an even length; skip the fill byte.
    if (o < data_len && (bytes & 1))
    {
        o++;
    }
    *offset = o;
    S7commV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
S7commVars S7commV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_S7COMM
