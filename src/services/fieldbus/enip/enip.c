// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file enip.c
 * @brief EtherNet/IP encapsulation builder + parser (pure, host-tested; constants per Wireshark).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_ENIP

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/enip/enip.h"

EMBED_BEGIN_DECLS

// EtherNet/IP fields are little-endian.
static embed_word put16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v & 0xFF);
    p[1] = (embed_u8)(v >> 8);
    return 2;
}

static embed_word put32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v & 0xFF);
    p[1] = (embed_u8)(v >> 8);
    p[2] = (embed_u8)(v >> 16);
    p[3] = (embed_u8)(v >> 24);
    return 4;
}

static embed_u16 get16(const embed_u8 *p)
{
    return (embed_u16)(p[0] | ((embed_u16)p[1] << 8));
}

static embed_u32 get32(const embed_u8 *p)
{
    return (embed_u32)p[0] | ((embed_u32)p[1] << 8) | ((embed_u32)p[2] << 16) | ((embed_u32)p[3] << 24);
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_enip_build(const embed_u8 *work);

void protocore_enip_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = EnipV.build_args.buf;
    embed_word cap = EnipV.build_args.cap;
    const EipHeader *h = EnipV.build_args.h;
    const embed_u8 *data = EnipV.build_args.data;
    embed_word data_len = EnipV.build_args.data_len;

    if (!buf || !h || (data_len && !data) || data_len > 0xFFFF)
    {
        EnipV.n = 0;
        return;
    }
    embed_word total = EIP_HEADER_SIZE + data_len;
    if (total > cap)
    {
        EnipV.n = 0;
        return;
    }
    embed_word p = 0;
    p += put16(buf + p, h->command);
    p += put16(buf + p, (embed_u16)data_len); // length covers the command data only
    p += put32(buf + p, h->session_handle);
    p += put32(buf + p, h->status);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = h->sender_context, .bytes = 8);
    p += 8;
    p += put32(buf + p, h->options);
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = data, .bytes = data_len);
        p += data_len;
    }
    EnipV.n = p;
}

void protocore_enip_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = EnipV.parse_args.buf;
    embed_word len = EnipV.parse_args.len;
    EipHeader *out = EnipV.parse_args.out;
    const embed_u8 **data = EnipV.parse_args.data;
    embed_word *data_len = EnipV.parse_args.data_len;

    if (!buf || !out || len < EIP_HEADER_SIZE)
    {
        EnipV.ok = EMBED_FALSE;
        return;
    }
    out->command = get16(buf);
    out->length = get16(buf + 2);
    out->session_handle = get32(buf + 4);
    out->status = get32(buf + 8);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->sender_context, .src = buf + 12, .bytes = 8);
    out->options = get32(buf + 20);
    if ((embed_word)EIP_HEADER_SIZE + out->length > len) // declared data not fully buffered
    {
        EnipV.ok = EMBED_FALSE;
        return;
    }
    if (data)
    {
        *data = buf + EIP_HEADER_SIZE;
    }
    if (data_len)
    {
        *data_len = out->length;
    }
    EnipV.ok = EMBED_TRUE;
}

void protocore_enip_build_register_session(const embed_u8 *work)
{
    embed_u8 *buf = EnipV.build_register_session_args.buf;
    embed_word cap = EnipV.build_register_session_args.cap;
    const embed_u8 *sender_context = EnipV.build_register_session_args.sender_context;

    EipHeader h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &h, .val = 0, .bytes = EMBED_SIZEOF(h));
    h.command = EIP_CMD_REGISTER_SESSION;
    if (sender_context)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h.sender_context, .src = sender_context, .bytes = 8);
    }
    embed_u8 data[4];
    put16(data, 1);     // protocol version
    put16(data + 2, 0); // options flags
    EnipV.build_args.buf = buf;
    EnipV.build_args.cap = cap;
    EnipV.build_args.h = &h;
    EnipV.build_args.data = data;
    EnipV.build_args.data_len = EMBED_SIZEOF(data);
    protocore_enip_build(work);
    EnipV.build_args.data = EMBED_NULL;
    EnipV.build_args.h = EMBED_NULL;
}

void protocore_enip_build_unregister_session(const embed_u8 *work)
{
    embed_u8 *buf = EnipV.build_unregister_session_args.buf;
    embed_word cap = EnipV.build_unregister_session_args.cap;
    embed_u32 session_handle = EnipV.build_unregister_session_args.session_handle;
    const embed_u8 *sender_context = EnipV.build_unregister_session_args.sender_context;

    EipHeader h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &h, .val = 0, .bytes = EMBED_SIZEOF(h));
    h.command = EIP_CMD_UNREGISTER_SESSION;
    h.session_handle = session_handle; // the session to close
    if (sender_context)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h.sender_context, .src = sender_context, .bytes = 8);
    }
    EnipV.build_args.buf = buf;
    EnipV.build_args.cap = cap;
    EnipV.build_args.h = &h;
    EnipV.build_args.data = EMBED_NULL;
    EnipV.build_args.data_len = 0;
    protocore_enip_build(work); // no command-specific data
    EnipV.build_args.h = EMBED_NULL;
}

void protocore_enip_build_send_rr_data(const embed_u8 *work)
{
    embed_u8 *buf = EnipV.build_send_rr_data_args.buf;
    embed_word cap = EnipV.build_send_rr_data_args.cap;
    embed_u32 session_handle = EnipV.build_send_rr_data_args.session_handle;
    const embed_u8 *sender_context = EnipV.build_send_rr_data_args.sender_context;
    embed_u16 timeout = EnipV.build_send_rr_data_args.timeout;
    const embed_u8 *cip = EnipV.build_send_rr_data_args.cip;
    embed_word cip_len = EnipV.build_send_rr_data_args.cip_len;

    // command data: interface handle(4) + timeout(2) + CPF{ count(2) + null item(4) + unconn item(4+cip) }
    const embed_word fixed_len = 4 + 2 + 2 + 4 + 4;
    if (!buf || (cip_len && !cip) || cip_len > 0xFFFF - fixed_len) // the length field has 16 bits
    {
        EnipV.n = 0;
        return;
    }
    const embed_word data_len = fixed_len + cip_len;
    if (EIP_HEADER_SIZE + data_len > cap)
    {
        EnipV.n = 0;
        return;
    }

    // Write the header (length = the command-data length) then the command data straight into
    // buf - no temp buffer. Thus a large CIP payload never lands on the stack.
    EipHeader h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &h, .val = 0, .bytes = EMBED_SIZEOF(h));
    h.command = EIP_CMD_SEND_RR_DATA;
    h.session_handle = session_handle;
    if (sender_context)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h.sender_context, .src = sender_context, .bytes = 8);
    }
    EnipV.build_args.buf = buf;
    EnipV.build_args.cap = cap;
    EnipV.build_args.h = &h;
    EnipV.build_args.data = EMBED_NULL;
    EnipV.build_args.data_len = 0;
    protocore_enip_build(work); // the 24-octet header alone, and it fits
    EnipV.build_args.h = EMBED_NULL;
    // Patch the length field (offset 2) to the real command-data length.
    put16(buf + 2, (embed_u16)data_len);

    embed_word p = EIP_HEADER_SIZE;
    p += put32(buf + p, 0);       // interface handle (CIP)
    p += put16(buf + p, timeout); // timeout
    p += put16(buf + p, 2);       // CPF item count
    p += put16(buf + p, EIP_CPF_NULL);
    p += put16(buf + p, 0); // null address item length
    p += put16(buf + p, EIP_CPF_UNCONNECTED_DATA);
    p += put16(buf + p, (embed_u16)cip_len);
    if (cip_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = cip, .bytes = cip_len);
        p += cip_len;
    }
    EnipV.n = p;
}

void protocore_enip_build_list_identity(const embed_u8 *work)
{
    embed_u8 *buf = EnipV.build_list_identity_args.buf;
    embed_word cap = EnipV.build_list_identity_args.cap;
    const embed_u8 *sender_context = EnipV.build_list_identity_args.sender_context;

    EipHeader h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &h, .val = 0, .bytes = EMBED_SIZEOF(h));
    h.command = EIP_CMD_LIST_IDENTITY;
    if (sender_context)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h.sender_context, .src = sender_context, .bytes = 8);
    }
    EnipV.build_args.buf = buf;
    EnipV.build_args.cap = cap;
    EnipV.build_args.h = &h;
    EnipV.build_args.data = EMBED_NULL;
    EnipV.build_args.data_len = 0;
    protocore_enip_build(work); // no command-specific data
    EnipV.build_args.h = EMBED_NULL;
}

void protocore_enip_parse_list_identity(const embed_u8 *work)
{
    (void)work;
    EnipV.build_args.h = EMBED_NULL;
    const embed_u8 *data = EnipV.parse_list_identity_args.data;
    embed_word data_len = EnipV.parse_list_identity_args.data_len;
    EipIdentity *out = EnipV.parse_list_identity_args.out;

    if (!data || !out || data_len < 2) // item count
    {
        EnipV.ok = EMBED_FALSE;
        return;
    }
    embed_u16 item_count = get16(data);
    embed_word pos = 2;
    for (embed_u16 i = 0; i < item_count; i++)
    {
        if (pos + 4 > data_len)
        {
            EnipV.ok = EMBED_FALSE;
            return;
        }
        embed_u16 type = get16(data + pos);
        embed_u16 ilen = get16(data + pos + 2);
        pos += 4;
        if (pos + ilen > data_len)
        {
            EnipV.ok = EMBED_FALSE;
            return;
        }
        if (type == EIP_CPF_LIST_IDENTITY)
        {
            const embed_u8 *it = data + pos;
            if (ilen <
                33) // proto(2) + sockaddr(16) + vendor/type/code(6) + rev(2) + status(2) + serial(4) + namelen(1)
            {
                EnipV.ok = EMBED_FALSE;
                return;
            }
            embed_u8 name_len = it[32];
            if ((embed_word)ilen < (embed_word)34 + name_len) // + the name + the state octet at the end
            {
                EnipV.ok = EMBED_FALSE;
                return;
            }
            out->protocol_version = get16(it);
            // it[2..17] is the 16-octet CIP socket address (network-order); not reinterpreted here.
            out->vendor_id = get16(it + 18);
            out->device_type = get16(it + 20);
            out->product_code = get16(it + 22);
            out->revision_major = it[24];
            out->revision_minor = it[25];
            out->status = get16(it + 26);
            out->serial_number = get32(it + 28);
            out->product_name_len = name_len;
            out->product_name = (const char *)(it + 33);
            out->state = it[33 + name_len];
            EnipV.ok = EMBED_TRUE;
            return;
        }
        pos += ilen;
    }
    EnipV.ok = EMBED_FALSE; // no List Identity item
}

void protocore_enip_parse_send_rr_data(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *data = EnipV.parse_send_rr_data_args.data;
    embed_word data_len = EnipV.parse_send_rr_data_args.data_len;
    const embed_u8 **cip = EnipV.parse_send_rr_data_args.cip;
    embed_word *cip_len = EnipV.parse_send_rr_data_args.cip_len;

    if (!data || data_len < 8) // interface handle(4) + timeout(2) + item count(2)
    {
        EnipV.ok = EMBED_FALSE;
        return;
    }
    embed_word pos = 6; // skip interface handle + timeout
    embed_u16 item_count = get16(data + pos);
    pos += 2;
    for (embed_u16 i = 0; i < item_count; i++)
    {
        if (pos + 4 > data_len)
        {
            EnipV.ok = EMBED_FALSE;
            return;
        }
        embed_u16 type = get16(data + pos);
        embed_u16 ilen = get16(data + pos + 2);
        pos += 4;
        if (pos + ilen > data_len)
        {
            EnipV.ok = EMBED_FALSE;
            return;
        }
        if (type == EIP_CPF_UNCONNECTED_DATA)
        {
            if (cip)
            {
                *cip = data + pos;
            }
            if (cip_len)
            {
                *cip_len = ilen;
            }
            EnipV.ok = EMBED_TRUE;
            return;
        }
        pos += ilen;
    }
    EnipV.ok = EMBED_FALSE; // no unconnected data item
}

/** @brief The operands and the outcome. */
EnipVars EnipV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ENIP
