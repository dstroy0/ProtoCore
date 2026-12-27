// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file cip.c
 * @brief CIP message request builder + response parser (pure, host-tested; constants per Wireshark).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_CIP

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/cip/cip.h"

EMBED_BEGIN_DECLS

// Write one logical segment (class/instance/attribute) for @p id; 8-bit when it fits, else
// 16-bit (segment byte + pad + LE value). Returns the octets written (2 or 4), or 0 if it
// does not fit in [p, p+cap).
static embed_word write_segment(embed_u8 *p, embed_word cap, embed_u8 logical_type, embed_u16 id)
{
    if (id <= 0xFF)
    {
        if (cap < 2)
        {
            return 0;
        }
        p[0] = (embed_u8)(CIP_SEG_LOGICAL | logical_type | CIP_SEG_8BIT);
        p[1] = (embed_u8)id;
        return 2;
    }
    if (cap < 4)
    {
        return 0;
    }
    p[0] = (embed_u8)(CIP_SEG_LOGICAL | logical_type | CIP_SEG_16BIT);
    p[1] = 0x00; // pad to align the 16-bit value
    p[2] = (embed_u8)(id & 0xFF);
    p[3] = (embed_u8)(id >> 8);
    return 4;
}

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_cip_build_epath(const embed_u8 *work);
void protocore_cip_build_request(const embed_u8 *work);

void protocore_cip_build_epath(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = CipV.build_epath_args.buf;
    embed_word cap = CipV.build_epath_args.cap;
    embed_u16 class_id = CipV.build_epath_args.class_id;
    embed_u16 instance_id = CipV.build_epath_args.instance_id;
    embed_u16 attribute_id = CipV.build_epath_args.attribute_id;
    embed_bool with_attribute = CipV.build_epath_args.with_attribute;

    if (!buf)
    {
        CipV.n = 0;
        return;
    }
    embed_word p = 0;
    embed_word s = write_segment(buf + p, cap - p, CIP_SEG_CLASS, class_id);
    if (!s)
    {
        CipV.n = 0;
        return;
    }
    p += s;
    s = write_segment(buf + p, cap - p, CIP_SEG_INSTANCE, instance_id);
    if (!s)
    {
        CipV.n = 0;
        return;
    }
    p += s;
    if (with_attribute)
    {
        s = write_segment(buf + p, cap - p, CIP_SEG_ATTRIBUTE, attribute_id);
        if (!s)
        {
            CipV.n = 0;
            return;
        }
        p += s;
    }
    CipV.n = p;
}

void protocore_cip_build_request(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = CipV.build_request_args.buf;
    embed_word cap = CipV.build_request_args.cap;
    embed_u8 service = CipV.build_request_args.service;
    const embed_u8 *epath = CipV.build_request_args.epath;
    embed_word epath_len = CipV.build_request_args.epath_len;
    const embed_u8 *data = CipV.build_request_args.data;
    embed_word data_len = CipV.build_request_args.data_len;

    // EPATH must be whole 16-bit words and fit the 1-octet word count.
    if (!buf || !epath || (epath_len & 1) || (epath_len / 2) > 0xFF || (data_len && !data))
    {
        CipV.n = 0;
        return;
    }
    embed_word total = 2 + epath_len + data_len; // service + path size + EPATH + data
    if (total > cap)
    {
        CipV.n = 0;
        return;
    }
    embed_word p = 0;
    buf[p++] = service;
    buf[p++] = (embed_u8)(epath_len / 2); // path size in words
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = epath, .bytes = epath_len);
    p += epath_len;
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = data, .bytes = data_len);
        p += data_len;
    }
    CipV.n = p;
}

void protocore_cip_build_get_attr_single(const embed_u8 *work)
{
    embed_u8 *buf = CipV.build_get_attr_single_args.buf;
    embed_word cap = CipV.build_get_attr_single_args.cap;
    embed_u16 class_id = CipV.build_get_attr_single_args.class_id;
    embed_u16 instance_id = CipV.build_get_attr_single_args.instance_id;
    embed_u16 attribute_id = CipV.build_get_attr_single_args.attribute_id;

    embed_u8 epath[12];
    CipV.build_epath_args.buf = epath;
    CipV.build_epath_args.cap = EMBED_SIZEOF(epath);
    CipV.build_epath_args.class_id = class_id;
    CipV.build_epath_args.instance_id = instance_id;
    CipV.build_epath_args.attribute_id = attribute_id;
    CipV.build_epath_args.with_attribute = EMBED_TRUE;
    protocore_cip_build_epath(work);
    CipV.build_epath_args.buf = EMBED_NULL;
    embed_word elen = CipV.n;
    if (!elen)
    {
        CipV.n = 0;
        return;
    }
    CipV.build_request_args.buf = buf;
    CipV.build_request_args.cap = cap;
    CipV.build_request_args.service = CIP_SC_GET_ATTR_SINGLE;
    CipV.build_request_args.epath = epath;
    CipV.build_request_args.epath_len = elen;
    CipV.build_request_args.data = EMBED_NULL;
    CipV.build_request_args.data_len = 0;
    protocore_cip_build_request(work);
    CipV.build_request_args.epath = EMBED_NULL;
}

void protocore_cip_build_get_attr_all(const embed_u8 *work)
{
    embed_u8 *buf = CipV.build_get_attr_all_args.buf;
    embed_word cap = CipV.build_get_attr_all_args.cap;
    embed_u16 class_id = CipV.build_get_attr_all_args.class_id;
    embed_u16 instance_id = CipV.build_get_attr_all_args.instance_id;

    embed_u8 epath[8]; // class + instance logical segments only (no attribute), worst case 4B each
    CipV.build_epath_args.buf = epath;
    CipV.build_epath_args.cap = EMBED_SIZEOF(epath);
    CipV.build_epath_args.class_id = class_id;
    CipV.build_epath_args.instance_id = instance_id;
    CipV.build_epath_args.attribute_id = 0;
    CipV.build_epath_args.with_attribute = EMBED_FALSE;
    protocore_cip_build_epath(work);
    CipV.build_epath_args.buf = EMBED_NULL;
    embed_word elen = CipV.n;
    if (!elen)
    {
        CipV.n = 0;
        return;
    }
    CipV.build_request_args.buf = buf;
    CipV.build_request_args.cap = cap;
    CipV.build_request_args.service = CIP_SC_GET_ATTR_ALL;
    CipV.build_request_args.epath = epath;
    CipV.build_request_args.epath_len = elen;
    CipV.build_request_args.data = EMBED_NULL;
    CipV.build_request_args.data_len = 0;
    protocore_cip_build_request(work);
    CipV.build_request_args.epath = EMBED_NULL;
}

void protocore_cip_build_set_attr_single(const embed_u8 *work)
{
    embed_u8 *buf = CipV.build_set_attr_single_args.buf;
    embed_word cap = CipV.build_set_attr_single_args.cap;
    embed_u16 class_id = CipV.build_set_attr_single_args.class_id;
    embed_u16 instance_id = CipV.build_set_attr_single_args.instance_id;
    embed_u16 attribute_id = CipV.build_set_attr_single_args.attribute_id;
    const embed_u8 *value = CipV.build_set_attr_single_args.value;
    embed_word value_len = CipV.build_set_attr_single_args.value_len;

    embed_u8 epath[12];
    CipV.build_epath_args.buf = epath;
    CipV.build_epath_args.cap = EMBED_SIZEOF(epath);
    CipV.build_epath_args.class_id = class_id;
    CipV.build_epath_args.instance_id = instance_id;
    CipV.build_epath_args.attribute_id = attribute_id;
    CipV.build_epath_args.with_attribute = EMBED_TRUE;
    protocore_cip_build_epath(work);
    CipV.build_epath_args.buf = EMBED_NULL;
    embed_word elen = CipV.n;
    if (!elen)
    {
        CipV.n = 0;
        return;
    }
    CipV.build_request_args.buf = buf;
    CipV.build_request_args.cap = cap;
    CipV.build_request_args.service = CIP_SC_SET_ATTR_SINGLE;
    CipV.build_request_args.epath = epath;
    CipV.build_request_args.epath_len = elen;
    CipV.build_request_args.data = value;
    CipV.build_request_args.data_len = value_len;
    protocore_cip_build_request(work);
    CipV.build_request_args.epath = EMBED_NULL;
}

void protocore_cip_parse_response(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = CipV.parse_response_args.buf;
    embed_word len = CipV.parse_response_args.len;
    CipResponse *out = CipV.parse_response_args.out;

    if (!buf || !out || len < 4) // service + reserved + general status + additional-status size
    {
        CipV.ok = EMBED_FALSE;
        return;
    }
    out->service = buf[0];
    out->general_status = buf[2];
    embed_u8 addl_words = buf[3];
    embed_word data_start = 4 + (embed_word)addl_words * 2;
    if (data_start > len)
    {
        CipV.ok = EMBED_FALSE;
        return;
    }
    out->data = buf + data_start;
    out->data_len = len - data_start;
    CipV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
CipVars CipV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CIP
