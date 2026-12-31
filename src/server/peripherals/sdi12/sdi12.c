// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sdi12.c
 * @brief SDI-12 command / response codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SDI12

#include "memoria_operor/memoria_operor.h"
#include "server/peripherals/sdi12/sdi12.h"
#include "shared/octets/octets.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC16_ARC

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_sdi12_build(const embed_u8 *work);
void protocore_sdi12_crc16(const embed_u8 *work);
void protocore_sdi12_crc_encode(const embed_u8 *work);

void protocore_sdi12_build(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_args.buf;
    embed_word cap = Sdi12V.build_args.cap;
    char addr = Sdi12V.build_args.addr;
    const char *body = Sdi12V.build_args.body;

    if (!buf || !body)
    {
        Sdi12V.n = 0;
        return;
    }
    embed_word blen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = body, .cap = cap);
    embed_word n = 1 + blen + 1; // addr + body + '!'
    if (cap < n + 1)             // + room for the NUL terminator
    {
        Sdi12V.n = 0;
        return;
    }
    buf[0] = addr;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 1, .src = body, .bytes = blen);
    buf[1 + blen] = '!';
    buf[n] = '\0';
    Sdi12V.n = n;
}

void protocore_sdi12_build_ack(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_ack_args.buf;
    embed_word cap = Sdi12V.build_ack_args.cap;
    char addr = Sdi12V.build_ack_args.addr;

    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = addr;
    Sdi12V.build_args.body = "";
    protocore_sdi12_build(work);
}

void protocore_sdi12_build_identify(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_identify_args.buf;
    embed_word cap = Sdi12V.build_identify_args.cap;
    char addr = Sdi12V.build_identify_args.addr;

    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = addr;
    Sdi12V.build_args.body = "I";
    protocore_sdi12_build(work);
}

void protocore_sdi12_build_measure(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_measure_args.buf;
    embed_word cap = Sdi12V.build_measure_args.cap;
    char addr = Sdi12V.build_measure_args.addr;
    embed_bool with_crc = Sdi12V.build_measure_args.with_crc;

    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = addr;
    Sdi12V.build_args.body = with_crc ? "MC" : "M";
    protocore_sdi12_build(work);
}

void protocore_sdi12_build_concurrent(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_concurrent_args.buf;
    embed_word cap = Sdi12V.build_concurrent_args.cap;
    char addr = Sdi12V.build_concurrent_args.addr;
    embed_bool with_crc = Sdi12V.build_concurrent_args.with_crc;

    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = addr;
    Sdi12V.build_args.body = with_crc ? "CC" : "C";
    protocore_sdi12_build(work);
}

void protocore_sdi12_build_measure_additional(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_measure_additional_args.buf;
    embed_word cap = Sdi12V.build_measure_additional_args.cap;
    char addr = Sdi12V.build_measure_additional_args.addr;
    embed_u8 m_index = Sdi12V.build_measure_additional_args.m_index;
    embed_bool with_crc = Sdi12V.build_measure_additional_args.with_crc;

    if (m_index < 1 || m_index > 9)
    {
        Sdi12V.n = 0;
        return;
    }
    char body[4];
    embed_word b = 0;
    body[b++] = 'M';
    if (with_crc)
    {
        body[b++] = 'C';
    }
    body[b++] = (char)('0' + m_index);
    body[b] = '\0';
    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = addr;
    Sdi12V.build_args.body = body;
    protocore_sdi12_build(work);
    Sdi12V.build_args.body = EMBED_NULL;
}

void protocore_sdi12_build_concurrent_additional(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_concurrent_additional_args.buf;
    embed_word cap = Sdi12V.build_concurrent_additional_args.cap;
    char addr = Sdi12V.build_concurrent_additional_args.addr;
    embed_u8 c_index = Sdi12V.build_concurrent_additional_args.c_index;
    embed_bool with_crc = Sdi12V.build_concurrent_additional_args.with_crc;

    if (c_index < 1 || c_index > 9)
    {
        Sdi12V.n = 0;
        return;
    }
    char body[4];
    embed_word b = 0;
    body[b++] = 'C';
    if (with_crc)
    {
        body[b++] = 'C';
    }
    body[b++] = (char)('0' + c_index);
    body[b] = '\0';
    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = addr;
    Sdi12V.build_args.body = body;
    protocore_sdi12_build(work);
    Sdi12V.build_args.body = EMBED_NULL;
}

void protocore_sdi12_build_continuous(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_continuous_args.buf;
    embed_word cap = Sdi12V.build_continuous_args.cap;
    char addr = Sdi12V.build_continuous_args.addr;
    embed_u8 r_index = Sdi12V.build_continuous_args.r_index;
    embed_bool with_crc = Sdi12V.build_continuous_args.with_crc;

    if (r_index > 9)
    {
        Sdi12V.n = 0;
        return;
    }
    char body[4];
    embed_word b = 0;
    body[b++] = 'R';
    if (with_crc)
    {
        body[b++] = 'C';
    }
    body[b++] = (char)('0' + r_index);
    body[b] = '\0';
    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = addr;
    Sdi12V.build_args.body = body;
    protocore_sdi12_build(work);
    Sdi12V.build_args.body = EMBED_NULL;
}

void protocore_sdi12_build_verify(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_verify_args.buf;
    embed_word cap = Sdi12V.build_verify_args.cap;
    char addr = Sdi12V.build_verify_args.addr;

    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = addr;
    Sdi12V.build_args.body = "V";
    protocore_sdi12_build(work);
}

void protocore_sdi12_build_data(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_data_args.buf;
    embed_word cap = Sdi12V.build_data_args.cap;
    char addr = Sdi12V.build_data_args.addr;
    embed_u8 d_index = Sdi12V.build_data_args.d_index;

    if (d_index > 9)
    {
        Sdi12V.n = 0;
        return;
    }
    char body[3] = {'D', (char)('0' + d_index), '\0'};
    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = addr;
    Sdi12V.build_args.body = body;
    protocore_sdi12_build(work);
    Sdi12V.build_args.body = EMBED_NULL;
}

void protocore_sdi12_build_change_address(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_change_address_args.buf;
    embed_word cap = Sdi12V.build_change_address_args.cap;
    char addr = Sdi12V.build_change_address_args.addr;
    char new_addr = Sdi12V.build_change_address_args.new_addr;

    char body[3] = {'A', new_addr, '\0'};
    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = addr;
    Sdi12V.build_args.body = body;
    protocore_sdi12_build(work);
    Sdi12V.build_args.body = EMBED_NULL;
}

void protocore_sdi12_build_query_address(const embed_u8 *work)
{
    (void)work;
    char *buf = Sdi12V.build_query_address_args.buf;
    embed_word cap = Sdi12V.build_query_address_args.cap;

    Sdi12V.build_args.buf = buf;
    Sdi12V.build_args.cap = cap;
    Sdi12V.build_args.addr = '?';
    Sdi12V.build_args.body = "";
    protocore_sdi12_build(work);
}

void protocore_sdi12_parse_measure(const embed_u8 *work)
{
    (void)work;
    const char *resp = Sdi12V.parse_measure_args.resp;
    embed_word len = Sdi12V.parse_measure_args.len;
    char *addr = Sdi12V.parse_measure_args.addr;
    embed_u16 *ready_sec = Sdi12V.parse_measure_args.ready_sec;
    embed_u8 *num_values = Sdi12V.parse_measure_args.num_values;

    if (!resp || len < 5) // a<ttt><n> is at least 5 octets
    {
        Sdi12V.ok = EMBED_FALSE;
        return;
    }
    for (int i = 1; i <= 3; i++)
    {
        if (!EMBED_CALL(cellul.digit, CatenaFinitaCfg, .src = resp, .at = (embed_word)i))
        {
            Sdi12V.ok = EMBED_FALSE;
            return;
        }
    }
    if (!EMBED_CALL(cellul.digit, CatenaFinitaCfg, .src = resp, .at = 4))
    {
        Sdi12V.ok = EMBED_FALSE;
        return;
    }
    if (addr)
    {
        *addr = resp[0];
    }
    if (ready_sec)
    {
        *ready_sec = (embed_u16)((resp[1] - '0') * 100 + (resp[2] - '0') * 10 + (resp[3] - '0'));
    }
    // The other digits give the value count (1 digit for aM!, 2 for aC!).
    embed_u16 count = 0;
    for (embed_word i = 4; i < len && EMBED_CALL(cellul.digit, CatenaFinitaCfg, .src = resp, .at = i); i++)
    {
        count = (embed_u16)(count * 10 + (resp[i] - '0'));
    }
    if (num_values)
    {
        *num_values = (embed_u8)count;
    }
    Sdi12V.ok = EMBED_TRUE;
}

// Read the value at @p text, whose first octet is its sign. The result is the count of its octets, and @p digits is the
// count of its digits. The number is right for PROTOCORE_SDI12_VALUE_DIGITS digits at most.
static embed_word value_read(const char *text, embed_word len, Sdi12Value *out, embed_word *digits)
{
    embed_word at = 1u;
    embed_i32 number = 0;
    embed_u8 decimals = 0u;
    embed_bool point = EMBED_FALSE;
    for (; at < len; at++)
    {
        if (text[at] == '.' && !point)
        {
            point = EMBED_TRUE;
            continue;
        }
        if (!EMBED_CALL(cellul.digit, CatenaFinitaCfg, .src = text, .at = at))
        {
            break;
        }
        *digits += 1u;
        if (*digits <= PROTOCORE_SDI12_VALUE_DIGITS)
        {
            number = number * 10 + (text[at] - '0');
            decimals = (embed_u8)(decimals + (point ? 1u : 0u)); // explicit cast: PROTOCORE_SDI12_VALUE_DIGITS at most
        }
    }
    *out = (Sdi12Value){.digits = text[0] == '-' ? -number : number, .decimals = decimals};
    return at;
}

void protocore_sdi12_parse_values(const embed_u8 *work)
{
    (void)work;
    const char *resp = Sdi12V.parse_values_args.resp;
    embed_word len = Sdi12V.parse_values_args.len;
    Sdi12Value *out = Sdi12V.parse_values_args.out;
    embed_word max = Sdi12V.parse_values_args.max;
    embed_word *n = Sdi12V.parse_values_args.n;

    if (!resp || !out || !n)
    {
        Sdi12V.ok = EMBED_FALSE;
        return;
    }
    embed_word cnt = 0;
    embed_word i = 1; // skip the leading address
    while (i < len && cnt < max)
    {
        char c = resp[i];
        if (c == '\r' || c == '\n')
        {
            break;
        }
        if (c == '+' || c == '-')
        {
            embed_word digits = 0u;
            const embed_word used = value_read(resp + i, len - i, &out[cnt], &digits);
            if (digits > PROTOCORE_SDI12_VALUE_DIGITS)
            {
                Sdi12V.ok = EMBED_FALSE;
                return;
            }
            cnt += digits != 0u ? 1u : 0u; // a sign with no digit is no value
            i += used;
        }
        else
        {
            i++; // step over the octets of the CRC: none of them is a sign
        }
    }
    *n = cnt;
    Sdi12V.ok = EMBED_TRUE;
}

void protocore_sdi12_parse_identify(const embed_u8 *work)
{
    (void)work;
    const char *resp = Sdi12V.parse_identify_args.resp;
    embed_word len = Sdi12V.parse_identify_args.len;
    Sdi12Identity *out = Sdi12V.parse_identify_args.out;

    if (!resp || !out || len < 20) // addr(1) + version(2) + vendor(8) + model(6) + sensor version(3)
    {
        Sdi12V.ok = EMBED_FALSE;
        return;
    }
    out->addr = resp[0];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->sdi_version, .src = resp + 1, .bytes = 2);
    out->sdi_version[2] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->vendor, .src = resp + 3, .bytes = 8);
    out->vendor[8] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->model, .src = resp + 11, .bytes = 6);
    out->model[6] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->sensor_version, .src = resp + 17, .bytes = 3);
    out->sensor_version[3] = '\0';
    Sdi12V.ok = EMBED_TRUE;
}

void protocore_sdi12_crc16(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = Sdi12V.crc16_args.data;
    embed_word len = Sdi12V.crc16_args.len;

    // SDI-12 v1.3 uses the reflected CRC-16 (SDI12_CRC_POLY = 0xA001 = reflect(0x8005), init 0, no final XOR)
    // - cataloged as CRC-16/ARC.
    CrcV.args.params = &PROTOCORE_CRC16_ARC;
    CrcV.args.data = data;
    CrcV.args.len = len;
    Crc.compute(work);
    Sdi12V.crc = (embed_u16)CrcV.value;
}

void protocore_sdi12_crc_encode(const embed_u8 *work)
{
    (void)work;
    embed_u16 crc = Sdi12V.crc_encode_args.crc;
    char *out = Sdi12V.crc_encode_args.out;

    out[0] = (char)(0x40u | (crc >> 12)); // top bits
    out[1] = (char)(0x40u | ((crc >> 6) & 0x3Fu));
    out[2] = (char)(0x40u | (crc & 0x3Fu));
}

void protocore_sdi12_check_crc(const embed_u8 *work)
{
    (void)work;
    const char *resp = Sdi12V.check_crc_args.resp;
    embed_word len = Sdi12V.check_crc_args.len;

    if (!resp)
    {
        Sdi12V.ok = EMBED_FALSE;
        return;
    }
    // Take the <CR><LF> off the end, if there is one.
    while (len > 0 && (resp[len - 1] == '\n' || resp[len - 1] == '\r'))
    {
        len--;
    }
    if (len < SDI12_CRC_CHARS + 1) // need at least 1 data octet + the 3 CRC octets
    {
        Sdi12V.ok = EMBED_FALSE;
        return;
    }
    embed_word data_len = len - SDI12_CRC_CHARS;
    char enc[SDI12_CRC_CHARS];
    // Both calls report through the one namespace. Thus the checksum goes to a local before the encode runs.
    Sdi12V.crc16_args.data = (const embed_u8 *)resp;
    Sdi12V.crc16_args.len = data_len;
    protocore_sdi12_crc16(work);
    const embed_u16 crc = Sdi12V.crc;
    Sdi12V.crc_encode_args.crc = crc;
    Sdi12V.crc_encode_args.out = enc;
    protocore_sdi12_crc_encode(work);
    Sdi12V.ok = protocore_octets_eq(enc, resp + data_len, SDI12_CRC_CHARS);
}

/** @brief The operands and the outcome. */
Sdi12Vars Sdi12V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SDI12
