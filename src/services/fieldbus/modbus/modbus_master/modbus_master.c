// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file modbus_master.c
 * @brief Modbus TCP master codec - build read requests, parse responses (pure).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_MODBUS_MASTER

#include "services/fieldbus/modbus/modbus_master/modbus_master.h"

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

// The PDU of a request with two words: fc(1) + word(2) + word(2).
#define READ_PDU_LEN 5u

// Writes the first 12 octets of a request: the MBAP header, the function code @p fc, and two words. @p pdu_len is the
// length of the whole PDU. Returns 12.
static embed_word request_head(embed_u8 *out, embed_u16 txid, embed_u8 unit, embed_u8 fc, embed_word pdu_len,
                               embed_u16 first, embed_u16 second)
{
    const embed_u16 mbap_len =
        (embed_u16)(1u + pdu_len); // unit + PDU. Explicit cast narrows it: a PDU has 253 octets at most
    out[0] = (embed_u8)(txid >> 8);
    out[1] = (embed_u8)(txid & 0xFF);
    out[2] = 0; // protocol id (Modbus) = 0
    out[3] = 0;
    out[4] = (embed_u8)(mbap_len >> 8);
    out[5] = (embed_u8)(mbap_len & 0xFF);
    out[6] = unit;
    out[7] = fc;
    out[8] = (embed_u8)(first >> 8);
    out[9] = (embed_u8)(first & 0xFF);
    out[10] = (embed_u8)(second >> 8);
    out[11] = (embed_u8)(second & 0xFF);
    return 12;
}

embed_word protocore_modbus_master_build_read(const embed_u8 *work, embed_u8 fc, embed_u16 txid, embed_u8 unit,
                                              embed_u16 start, embed_u16 count, embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!out || cap < 12)
    {
        return 0;
    }
    if (fc != 0x03 && fc != 0x04) // read holding / input registers only
    {
        return 0;
    }
    if (count < 1 || count > 125)
    {
        return 0;
    }

    return request_head(out, txid, unit, fc, READ_PDU_LEN, start, count);
}

// MODBUS Messaging on TCP/IP Implementation Guide V1.0b sec 3.1.3: the Length field counts the octets after it, the
// unit id and the PDU. The result is the length of the response that starts at @p adu, or 0 where the header is not
// valid. A response has a function code and one octet more at the least. Octets past the response are not part of it.
static embed_word response_len(const embed_u8 *adu, embed_word len)
{
    if (!adu || len < 9u || adu[2] != 0u || adu[3] != 0u) // the protocol id must be 0
    {
        return 0u;
    }
    // Explicit casts widen the two octets of the field
    const embed_word whole = 6u + (((embed_word)adu[4] << 8) | (embed_word)adu[5]);
    return (whole < 9u || whole > len) ? 0u : whole;
}

embed_bool protocore_modbus_master_response_matches(const embed_u8 *work, const embed_u8 *req, const embed_u8 *adu,
                                                    embed_word len)
{
    (void)work;
    return (embed_bool)(req != EMBED_NULL && response_len(adu, len) != 0u && adu[0] == req[0] && adu[1] == req[1] &&
                        adu[6] == req[6] && (adu[7] & 0x7Fu) == req[7]);
}

int protocore_modbus_master_parse_response(const embed_u8 *work, const embed_u8 *adu, embed_word len,
                                           embed_u16 *regs_out, embed_word max_regs, embed_u8 *exception_out)
{
    (void)work;

    if (exception_out)
    {
        *exception_out = 0;
    }
    len = response_len(adu, len);
    if (len == 0u)
    {
        return -1;
    }

    embed_u8 fc = adu[7];
    if (fc & 0x80) // exception response: FC | 0x80, then the exception code
    {
        if (exception_out)
        {
            *exception_out = adu[8];
        }
        return 0;
    }
    if (fc != 0x03 && fc != 0x04 && fc != 0x17) // read holding / input / read-write-multiple all reply the same
    {
        return -1;
    }

    embed_u8 byte_count = adu[8];
    if ((byte_count & 1) || len < (embed_word)(9 + byte_count)) // must be even and present
    {
        return -1;
    }

    int nregs = byte_count / 2;
    int copied = 0;
    for (int i = 0; i < nregs && (embed_word)i < max_regs; i++)
    {
        if (regs_out)
        {
            regs_out[i] = (embed_u16)((adu[9 + i * 2] << 8) | adu[9 + i * 2 + 1]);
        }
        copied++;
    }
    return copied;
}

embed_word protocore_modbus_master_build_read_bits(const embed_u8 *work, embed_u8 fc, embed_u16 txid, embed_u8 unit,
                                                   embed_u16 start, embed_u16 count, embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!out || cap < 12)
    {
        return 0;
    }
    if (fc != 0x01 && fc != 0x02) // read coils / discrete inputs only
    {
        return 0;
    }
    if (count < 1 || count > 2000) // FC 0x01/0x02 cap
    {
        return 0;
    }

    // The read PDU is identical for bits and registers.
    return request_head(out, txid, unit, fc, READ_PDU_LEN, start, count);
}

int protocore_modbus_master_parse_read_bits_response(const embed_u8 *work, const embed_u8 *adu, embed_word len,
                                                     embed_u16 count, embed_u8 *bits_out, embed_word max_bits,
                                                     embed_u8 *exception_out)
{
    (void)work;

    if (exception_out)
    {
        *exception_out = 0;
    }
    len = response_len(adu, len);
    if (len == 0u)
    {
        return -1;
    }

    embed_u8 fc = adu[7];
    if (fc & 0x80) // exception response: FC | 0x80, then the exception code
    {
        if (exception_out)
        {
            *exception_out = adu[8];
        }
        return 0;
    }
    if (fc != 0x01 && fc != 0x02)
    {
        return -1;
    }
    if (count < 1 || count > 2000)
    {
        return -1;
    }

    embed_u8 byte_count = adu[8];
    embed_u16 expect_bytes = (embed_u16)((count + 7) / 8);
    if (byte_count != expect_bytes || len < (embed_word)(9 + byte_count)) // must match the request and be present
    {
        return -1;
    }

    int copied = 0;
    for (embed_u16 i = 0; i < count && (embed_word)i < max_bits; i++)
    {
        embed_u8 byte = adu[9 + (i / 8)];
        if (bits_out)
        {
            bits_out[i] = (embed_u8)((byte >> (i % 8)) & 1); // LSB-first packing (Modbus)
        }
        copied++;
    }
    return copied;
}

embed_word protocore_modbus_master_build_write_single_coil(const embed_u8 *work, embed_u16 txid, embed_u8 unit,
                                                           embed_u16 addr, embed_bool on, embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!out || cap < 12)
    {
        return 0;
    }

    out[0] = (embed_u8)(txid >> 8);
    out[1] = (embed_u8)(txid & 0xFF);
    out[2] = 0;
    out[3] = 0;
    out[4] = 0; // length = unit(1) + PDU(5) = 6
    out[5] = 6;
    out[6] = unit;
    // PDU (FC 0x05: address + value, where 0xFF00 = on and 0x0000 = off)
    out[7] = 0x05;
    out[8] = (embed_u8)(addr >> 8);
    out[9] = (embed_u8)(addr & 0xFF);
    out[10] = on ? 0xFF : 0x00;
    out[11] = 0x00;
    return 12;
}

embed_word protocore_modbus_master_build_write_multiple_coils(const embed_u8 *work, embed_u16 txid, embed_u8 unit,
                                                              embed_u16 start, const embed_u8 *bits, embed_u16 count,
                                                              embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!out || !bits)
    {
        return 0;
    }
    if (count < 1 || count > 1968) // FC 0x0F cap (0x07B0)
    {
        return 0;
    }

    embed_u8 byte_count = (embed_u8)((count + 7) / 8);
    embed_word pdu_len = 6u + (embed_word)byte_count; // fc(1) + start(2) + count(2) + byte_count(1) + data
    embed_word total = 7u + pdu_len;                  // MBAP(7) + PDU
    if (cap < total)
    {
        return 0;
    }

    // PDU (FC 0x0F: start + count + byte count + packed bits)
    (void)request_head(out, txid, unit, 0x0F, pdu_len, start, count);
    out[12] = byte_count;
    for (embed_u16 i = 0; i < byte_count; i++)
    {
        out[13 + i] = 0;
    }
    for (embed_u16 i = 0; i < count; i++)
    {
        if (bits[i])
        {
            out[13 + (i / 8)] |= (embed_u8)(1u << (i % 8)); // LSB-first packing (Modbus)
        }
    }
    return total;
}

embed_word protocore_modbus_master_build_write_single(const embed_u8 *work, embed_u16 txid, embed_u8 unit,
                                                      embed_u16 addr, embed_u16 value, embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!out || cap < 12)
    {
        return 0;
    }

    // PDU (FC 0x06: address + value)
    return request_head(out, txid, unit, 0x06, READ_PDU_LEN, addr, value);
}

embed_word protocore_modbus_master_build_write_multiple(const embed_u8 *work, embed_u16 txid, embed_u8 unit,
                                                        embed_u16 start, const embed_u16 *values, embed_u16 count,
                                                        embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!out || !values)
    {
        return 0;
    }
    if (count < 1 || count > 123) // FC 0x10 caps at 123 registers (PDU fits 253 bytes)
    {
        return 0;
    }

    embed_u8 byte_count = (embed_u8)(count * 2);
    embed_word pdu_len = 6u + (embed_word)byte_count; // fc(1) + start(2) + count(2) + byte_count(1) + data
    embed_word total = 7u + pdu_len;                  // MBAP(7) + PDU
    if (cap < total)
    {
        return 0;
    }

    // PDU (FC 0x10: start + count + byte count + data)
    (void)request_head(out, txid, unit, 0x10, pdu_len, start, count);
    out[12] = byte_count;
    for (embed_u16 i = 0; i < count; i++)
    {
        out[13 + i * 2] = (embed_u8)(values[i] >> 8);
        out[13 + i * 2 + 1] = (embed_u8)(values[i] & 0xFF);
    }
    return total;
}

int protocore_modbus_master_parse_write_response(const embed_u8 *work, const embed_u8 *adu, embed_word len,
                                                 embed_u16 *addr_out, embed_u8 *exception_out)
{
    (void)work;

    if (exception_out)
    {
        *exception_out = 0;
    }
    if (addr_out)
    {
        *addr_out = 0;
    }
    len = response_len(adu, len);
    if (len == 0u)
    {
        return -1;
    }

    embed_u8 fc = adu[7];
    if (fc & 0x80) // exception response: FC | 0x80, then the exception code
    {
        if (exception_out)
        {
            *exception_out = adu[8];
        }
        return 0;
    }
    if (fc != 0x05 && fc != 0x06 && fc != 0x0F && fc != 0x10)
    {
        return -1;
    }
    if (len < 12) // every reply is MBAP(7) + FC(1) + addr(2) + value-or-count(2) = 12 bytes
    {
        return -1;
    }

    if (addr_out)
    {
        *addr_out = (embed_u16)((adu[8] << 8) | adu[9]);
    }
    embed_u16 tail = (embed_u16)((adu[10] << 8) | adu[11]); // value (0x05/0x06) or quantity (0x0F/0x10)
    embed_bool single = (fc == 0x05 || fc == 0x06);         // single-write echoes a value; multi echoes a count
    return single ? 1 : (int)tail;
}

embed_word protocore_modbus_master_build_mask_write(const embed_u8 *work, embed_u16 txid, embed_u8 unit, embed_u16 addr,
                                                    embed_u16 and_mask, embed_u16 or_mask, embed_u8 *out,
                                                    embed_word cap)
{
    (void)work;

    if (!out || cap < 14) // MBAP(7) + FC(1) + addr(2) + And_Mask(2) + Or_Mask(2)
    {
        return 0;
    }
    // PDU (FC 0x16: address + And_Mask + Or_Mask)
    (void)request_head(out, txid, unit, 0x16, 7u, addr, and_mask);
    out[12] = (embed_u8)(or_mask >> 8);
    out[13] = (embed_u8)(or_mask & 0xFF);
    return 14;
}

embed_word protocore_modbus_master_build_read_write_multiple(const embed_u8 *work, embed_u16 txid, embed_u8 unit,
                                                             embed_u16 read_start, embed_u16 read_count,
                                                             embed_u16 write_start, const embed_u16 *values,
                                                             embed_u16 write_count, embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!out || !values)
    {
        return 0;
    }
    if (read_count < 1 || read_count > 125 || write_count < 1 || write_count > 121)
    {
        return 0;
    }

    embed_u8 byte_count = (embed_u8)(write_count * 2);
    embed_word pdu_len = 10u + (embed_word)byte_count; // fc + rStart(2) + rQty(2) + wStart(2) + wQty(2) + wBC(1) + data
    embed_word total = 7u + pdu_len;                   // MBAP(7) + PDU
    if (cap < total)
    {
        return 0;
    }

    // PDU (FC 0x17: read span, write span, then the write data)
    (void)request_head(out, txid, unit, 0x17, pdu_len, read_start, read_count);
    out[12] = (embed_u8)(write_start >> 8);
    out[13] = (embed_u8)(write_start & 0xFF);
    out[14] = (embed_u8)(write_count >> 8);
    out[15] = (embed_u8)(write_count & 0xFF);
    out[16] = byte_count;
    for (embed_u16 i = 0; i < write_count; i++)
    {
        out[17 + i * 2] = (embed_u8)(values[i] >> 8);
        out[17 + i * 2 + 1] = (embed_u8)(values[i] & 0xFF);
    }
    return total;
}

int protocore_modbus_master_parse_mask_write_response(const embed_u8 *work, const embed_u8 *adu, embed_word len,
                                                      embed_u16 *addr_out, embed_u16 *and_out, embed_u16 *or_out,
                                                      embed_u8 *exception_out)
{
    (void)work;

    if (exception_out)
    {
        *exception_out = 0;
    }
    len = response_len(adu, len);
    if (len == 0u)
    {
        return -1;
    }
    embed_u8 fc = adu[7];
    if (fc & 0x80)
    {
        if (exception_out)
        {
            *exception_out = adu[8];
        }
        return 0;
    }
    if (fc != 0x16 || len < 14) // MBAP(7) + FC(1) + addr(2) + And_Mask(2) + Or_Mask(2)
    {
        return -1;
    }
    if (addr_out)
    {
        *addr_out = (embed_u16)((adu[8] << 8) | adu[9]);
    }
    if (and_out)
    {
        *and_out = (embed_u16)((adu[10] << 8) | adu[11]);
    }
    if (or_out)
    {
        *or_out = (embed_u16)((adu[12] << 8) | adu[13]);
    }
    return 1;
}

#endif // PROTOCORE_ENABLE_MODBUS_MASTER
