// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hart.c
 * @brief HART / HART-IP protocol codec (see hart.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HART

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/hart/hart.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_hart_checksum(const uint8_t *work);

void protocore_hart_checksum(const uint8_t *work)
{
    (void)work;
    const uint8_t *bytes = HartV.checksum_args.bytes;
    embed_word len = HartV.checksum_args.len;

    uint8_t x = 0;
    for (embed_word i = 0; i < len; i++)
    {
        x ^= bytes[i];
    }
    HartV.value = x;
}

void protocore_hart_build(const uint8_t *work)
{
    uint8_t delimiter = HartV.build_args.delimiter;
    const uint8_t *addr = HartV.build_args.addr;
    embed_word addr_len = HartV.build_args.addr_len;
    uint8_t command = HartV.build_args.command;
    const uint8_t *data = HartV.build_args.data;
    embed_word data_len = HartV.build_args.data_len;
    uint8_t *out = HartV.build_args.out;
    embed_word cap = HartV.build_args.cap;

    if (addr_len != 1 && addr_len != 5)
    {
        HartV.n = 0;
        return;
    }
    if (!addr || (data_len && !data))
    {
        HartV.n = 0;
        return;
    }
    // delimiter + addr + command + byte-count + data + checksum
    embed_word n = 1 + addr_len + 1 + 1 + data_len + 1;
    if (n > cap || data_len > 0xFF)
    {
        HartV.n = 0;
        return;
    }

    embed_word i = 0;
    out[i++] = delimiter;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + i, .src = addr, .bytes = addr_len);
    i += addr_len;
    out[i++] = command;
    out[i++] = (uint8_t)data_len; // byte count
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + i, .src = data, .bytes = data_len);
        i += data_len;
    }
    HartV.checksum_args.bytes = out;
    HartV.checksum_args.len = i;
    protocore_hart_checksum(work);
    out[i] = HartV.value; // XOR over delimiter..last data byte
    i++;
    HartV.n = i;
}

void protocore_hart_parse(const uint8_t *work)
{
    const uint8_t *frame = HartV.parse_args.frame;
    embed_word len = HartV.parse_args.len;
    HartFrame *out = HartV.parse_args.out;

    if (!frame || !out)
    {
        HartV.ok = EMBED_FALSE;
        return;
    }
    embed_word addr_len = (frame[0] & HART_DELIM_LONG_ADDR) ? 5 : 1;
    // delimiter + addr + command + byte-count + checksum = minimum with no data
    embed_word min = 1 + addr_len + 1 + 1 + 1;
    if (len < min)
    {
        HartV.ok = EMBED_FALSE;
        return;
    }

    embed_word bc_idx = 1 + addr_len + 1; // index of the byte-count field
    uint8_t byte_count = frame[bc_idx];
    embed_word expect = 1 + addr_len + 1 + 1 + byte_count + 1; // full frame incl checksum
    if (len < expect)
    {
        HartV.ok = EMBED_FALSE;
        return;
    }

    HartV.checksum_args.bytes = frame;
    HartV.checksum_args.len = expect - 1;
    protocore_hart_checksum(work);
    uint8_t want = HartV.value;
    if (want != frame[expect - 1])
    {
        HartV.ok = EMBED_FALSE;
        return;
    }

    out->delimiter = frame[0];
    out->addr = frame + 1;
    out->addr_len = addr_len;
    out->command = frame[1 + addr_len];
    out->byte_count = byte_count;
    out->data = byte_count ? (frame + bc_idx + 1) : NULL;
    out->data_len = byte_count;
    HartV.ok = EMBED_TRUE;
}

void protocore_hart_ip_build_header(const uint8_t *work)
{
    (void)work;
    uint8_t msg_type = HartV.ip_build_header_args.msg_type;
    uint8_t msg_id = HartV.ip_build_header_args.msg_id;
    uint8_t status = HartV.ip_build_header_args.status;
    uint16_t seq = HartV.ip_build_header_args.seq;
    uint16_t total_len = HartV.ip_build_header_args.total_len;
    uint8_t *out = HartV.ip_build_header_args.out;
    embed_word cap = HartV.ip_build_header_args.cap;

    if (cap < HARTIP_HEADER_LEN || !out)
    {
        HartV.n = 0;
        return;
    }
    out[0] = 1; // HART-IP protocol version
    out[1] = msg_type;
    out[2] = msg_id;
    out[3] = status;
    out[4] = (uint8_t)(seq >> 8);
    out[5] = (uint8_t)seq;
    out[6] = (uint8_t)(total_len >> 8);
    out[7] = (uint8_t)total_len;
    HartV.n = HARTIP_HEADER_LEN;
}

void protocore_hart_ip_parse_header(const uint8_t *work)
{
    (void)work;
    const uint8_t *buf = HartV.ip_parse_header_args.buf;
    embed_word len = HartV.ip_parse_header_args.len;
    HartIpHeader *out = HartV.ip_parse_header_args.out;

    if (!buf || !out || len < HARTIP_HEADER_LEN)
    {
        HartV.ok = EMBED_FALSE;
        return;
    }
    uint16_t total = (uint16_t)((buf[6] << 8) | buf[7]);
    if (total < HARTIP_HEADER_LEN || total > len) // the byte count must include the header and be present
    {
        HartV.ok = EMBED_FALSE;
        return;
    }
    out->version = buf[0];
    out->msg_type = buf[1];
    out->msg_id = buf[2];
    out->status = buf[3];
    out->seq = (uint16_t)((buf[4] << 8) | buf[5]);
    out->total_len = total;
    out->payload_len = (embed_word)(total - HARTIP_HEADER_LEN);
    out->payload = out->payload_len ? buf + HARTIP_HEADER_LEN : NULL;
    HartV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
HartVars HartV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HART
