// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ble_gatt.c
 * @brief Bluetooth ATT protocol codec + GATT characteristic bridge (see ble_gatt.h).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_BLE_GATT

#include "memoria_operor/memoria_operor.h"
#include "services/radio/ble_gatt/ble_gatt.h"
#include "shared/hex/hex.h"            // PROTOCORE_HEX: the shared digit tables
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_ble_gatt_att_read_req(const embed_u8 *work, embed_u16 handle, embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!out || cap < 3)
    {
        return 0;
    }
    out[0] = ATT_OP_READ_REQ;
    out[1] = (embed_u8)handle;
    out[2] = (embed_u8)(handle >> 8);
    return 3;
}

embed_word protocore_ble_gatt_att_read_rsp(const embed_u8 *work, const embed_u8 *val, embed_word vlen, embed_u8 *out,
                                           embed_word cap)
{
    (void)work;

    if (!out || (vlen && !val) || cap < 1 + vlen)
    {
        return 0;
    }
    out[0] = ATT_OP_READ_RSP;
    if (vlen)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 1, .src = val, .bytes = vlen);
    }
    return 1 + vlen;
}

static embed_word att_handle_value(embed_u8 op, embed_u16 handle, const embed_u8 *val, embed_word vlen, embed_u8 *out,
                                   embed_word cap)
{
    if (!out || (vlen && !val) || cap < 3 + vlen)
    {
        return 0;
    }
    out[0] = op;
    out[1] = (embed_u8)handle;
    out[2] = (embed_u8)(handle >> 8);
    if (vlen)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 3, .src = val, .bytes = vlen);
    }
    return 3 + vlen;
}

embed_word protocore_ble_gatt_att_write_req(const embed_u8 *work, embed_u16 handle, const embed_u8 *val,
                                            embed_word vlen, embed_u8 *out, embed_word cap)
{
    (void)work;

    return att_handle_value(ATT_OP_WRITE_REQ, handle, val, vlen, out, cap);
}

embed_word protocore_ble_gatt_att_notify(const embed_u8 *work, embed_u16 handle, const embed_u8 *val, embed_word vlen,
                                         embed_u8 *out, embed_word cap)
{
    (void)work;

    return att_handle_value(ATT_OP_HANDLE_VALUE_NTF, handle, val, vlen, out, cap);
}

embed_word protocore_ble_gatt_att_error_rsp(const embed_u8 *work, embed_u8 req_op, embed_u16 handle, embed_u8 error,
                                            embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!out || cap < 5)
    {
        return 0;
    }
    out[0] = ATT_OP_ERROR_RSP;
    out[1] = req_op;
    out[2] = (embed_u8)handle;
    out[3] = (embed_u8)(handle >> 8);
    out[4] = error;
    return 5;
}

embed_bool protocore_ble_gatt_att_parse(const embed_u8 *work, const embed_u8 *pdu, embed_word len, AttPdu *out)
{
    embed_bool ok = EMBED_FALSE;
    (void)work;

    if (!pdu || !out || len < 1)
    {
        return EMBED_FALSE;
    }
    out->opcode = pdu[0];
    out->handle = 0;
    out->req_op = 0;
    out->error = 0;
    out->value = EMBED_NULL;
    out->value_len = 0;

    switch (pdu[0])
    {
    case ATT_OP_ERROR_RSP:
        if (len < 5)
        {
            return EMBED_FALSE;
        }
        out->req_op = pdu[1];
        out->handle = (embed_u16)(pdu[2] | (pdu[3] << 8));
        out->error = pdu[4];
        return EMBED_TRUE;
    case ATT_OP_READ_REQ:
        if (len < 3)
        {
            return EMBED_FALSE;
        }
        out->handle = (embed_u16)(pdu[1] | (pdu[2] << 8));
        return EMBED_TRUE;
    case ATT_OP_READ_RSP:
        if (len > 1)
        {
            out->value = pdu + 1;
            out->value_len = len - 1;
        }
        return EMBED_TRUE;
    case ATT_OP_WRITE_REQ:
    case ATT_OP_HANDLE_VALUE_NTF:
        if (len < 3)
        {
            return EMBED_FALSE;
        }
        out->handle = (embed_u16)(pdu[1] | (pdu[2] << 8));
        if (len > 3)
        {
            out->value = pdu + 3;
            out->value_len = len - 3;
        }
        return EMBED_TRUE;
    case ATT_OP_WRITE_RSP:
        return EMBED_TRUE;
    default:
        ok = EMBED_TRUE; // unknown opcode: still report it, no fixed fields
        break;
    }
    return ok;
}

static embed_word put_hex16(char *out, embed_word cap, embed_word at, embed_u16 v)
{
    char t[7] = "0x0000";
    for (int i = 0; i < 4; i++)
    {
        t[2 + i] = PROTOCORE_HEX.lower[(v >> ((3 - i) * 4)) & 0xF];
    }
    return EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = t);
}

embed_word protocore_ble_gatt_char_json(const embed_u8 *work, const GattChar *chars, embed_word n, char *out,
                                        embed_word cap)
{
    (void)work;

    if (!out || cap == 0 || (n && !chars))
    {
        return 0;
    }
    embed_word b = 0;
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "[");
    for (embed_word i = 0; i < n; i++)
    {
        if (i)
        {
            b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = ",");
        }
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "{\"handle\":");
        b = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = b, .val = chars[i].handle);
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = ",\"uuid\":\"");
        b = put_hex16(out, cap, b, chars[i].uuid);
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "\",\"props\":");
        b = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = out, .cap = cap, .at = b, .val = chars[i].props);
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "}");
    }
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "]");
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .cap = cap, .at = b))
    {
        return 0;
    }
    out[b] = '\0';
    return b;
}

#endif // PROTOCORE_ENABLE_BLE_GATT
