// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file bacnet.c
 * @brief BACnet/IP BVLC + NPDU builder + parser (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_BACNET

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/bacnet/bacnet.h"

EMBED_BEGIN_DECLS

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_bacnet_bvlc_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = BacnetV.bvlc_build_args.buf;
    embed_word cap = BacnetV.bvlc_build_args.cap;
    embed_u8 function = BacnetV.bvlc_build_args.function;
    const embed_u8 *npdu = BacnetV.bvlc_build_args.npdu;
    embed_word npdu_len = BacnetV.bvlc_build_args.npdu_len;

    if (!buf || (npdu_len && !npdu) || npdu_len > 0xFFFFu - BVLC_HEADER_SIZE) // the length of a BVLL has 16 bits
    {
        BacnetV.n = 0;
        return;
    }
    const embed_word total = BVLC_HEADER_SIZE + npdu_len;
    if (total > cap)
    {
        BacnetV.n = 0;
        return;
    }
    buf[0] = BVLC_TYPE_BIP;
    buf[1] = function;
    buf[2] = (embed_u8)(total >> 8); // length, big-endian, the whole BVLL
    buf[3] = (embed_u8)(total & 0xFF);
    if (npdu_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + BVLC_HEADER_SIZE, .src = npdu, .bytes = npdu_len);
    }
    BacnetV.n = total;
}

void protocore_bacnet_bvlc_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = BacnetV.bvlc_parse_args.buf;
    embed_word len = BacnetV.bvlc_parse_args.len;
    embed_u8 *function = BacnetV.bvlc_parse_args.function;
    const embed_u8 **npdu = BacnetV.bvlc_parse_args.npdu;
    embed_word *npdu_len = BacnetV.bvlc_parse_args.npdu_len;

    if (!buf || len < BVLC_HEADER_SIZE || buf[0] != BVLC_TYPE_BIP)
    {
        BacnetV.ok = EMBED_FALSE;
        return;
    }
    embed_word total = ((embed_word)buf[2] << 8) | buf[3];
    if (total < BVLC_HEADER_SIZE || total > len)
    {
        BacnetV.ok = EMBED_FALSE;
        return;
    }
    if (function)
    {
        *function = buf[1];
    }
    if (npdu)
    {
        *npdu = buf + BVLC_HEADER_SIZE;
    }
    if (npdu_len)
    {
        *npdu_len = total - BVLC_HEADER_SIZE;
    }
    BacnetV.ok = EMBED_TRUE;
}

void protocore_bacnet_npdu_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = BacnetV.npdu_build_args.buf;
    embed_word cap = BacnetV.npdu_build_args.cap;
    embed_bool expecting_reply = BacnetV.npdu_build_args.expecting_reply;
    embed_u8 priority = BacnetV.npdu_build_args.priority;
    embed_bool has_dest = BacnetV.npdu_build_args.has_dest;
    embed_u16 dnet = BacnetV.npdu_build_args.dnet;
    const embed_u8 *dadr = BacnetV.npdu_build_args.dadr;
    embed_u8 dadr_len = BacnetV.npdu_build_args.dadr_len;
    embed_u8 hop_count = BacnetV.npdu_build_args.hop_count;
    const embed_u8 *apdu = BacnetV.npdu_build_args.apdu;
    embed_word apdu_len = BacnetV.npdu_build_args.apdu_len;

    if (!buf || (apdu_len && !apdu) || (dadr_len && !dadr))
    {
        BacnetV.n = 0;
        return;
    }
    // The version and the control octet, then the DNET, the DLEN, the DADR and the hop count.
    const embed_word head = 2u + (has_dest ? 2u + 1u + dadr_len + 1u : 0u);
    // A sum with the length of the caller can wrap, and the difference cannot.
    if (head > cap || apdu_len > cap - head)
    {
        BacnetV.n = 0;
        return;
    }

    embed_word p = 0;
    buf[p++] = NPDU_VERSION;
    embed_u8 control = (embed_u8)(priority & NPCI_PRIORITY_MASK);
    if (expecting_reply)
    {
        control |= NPCI_EXPECTING_REPLY;
    }
    if (has_dest)
    {
        control |= NPCI_DEST_PRESENT;
    }
    buf[p++] = control;
    if (has_dest)
    {
        buf[p++] = (embed_u8)(dnet >> 8);
        buf[p++] = (embed_u8)(dnet & 0xFF);
        buf[p++] = dadr_len;
        if (dadr_len)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = dadr, .bytes = dadr_len);
            p += dadr_len;
        }
        buf[p++] = hop_count; // follows the (absent) source fields when a destination is present
    }
    if (apdu_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + p, .src = apdu, .bytes = apdu_len);
        p += apdu_len;
    }
    BacnetV.n = p;
}

void protocore_bacnet_npdu_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = BacnetV.npdu_parse_args.buf;
    embed_word len = BacnetV.npdu_parse_args.len;
    NpduInfo *out = BacnetV.npdu_parse_args.out;

    if (!buf || !out || len < 2 || buf[0] != NPDU_VERSION)
    {
        BacnetV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 control = buf[1];
    embed_word p = 2;

    out->control = control;
    out->network_message = (control & NPCI_NETWORK_MSG) != 0;
    out->dest_present = (control & NPCI_DEST_PRESENT) != 0;
    out->src_present = (control & NPCI_SRC_PRESENT) != 0;
    out->dnet = 0;
    out->snet = 0;
    out->hop_count = 0;

    if (out->dest_present)
    {
        if (p + 3 > len)
        {
            BacnetV.ok = EMBED_FALSE;
            return;
        }
        out->dnet = (embed_u16)((buf[p] << 8) | buf[p + 1]);
        embed_u8 dlen = buf[p + 2];
        p += 3 + dlen;
        if (p > len)
        {
            BacnetV.ok = EMBED_FALSE;
            return;
        }
    }
    if (out->src_present)
    {
        if (p + 3 > len)
        {
            BacnetV.ok = EMBED_FALSE;
            return;
        }
        out->snet = (embed_u16)((buf[p] << 8) | buf[p + 1]);
        embed_u8 slen = buf[p + 2];
        p += 3 + slen;
        if (p > len)
        {
            BacnetV.ok = EMBED_FALSE;
            return;
        }
    }
    if (out->dest_present) // the hop count follows the source fields
    {
        if (p + 1 > len)
        {
            BacnetV.ok = EMBED_FALSE;
            return;
        }
        out->hop_count = buf[p++];
    }
    out->apdu = buf + p;
    out->apdu_len = len - p;
    BacnetV.ok = EMBED_TRUE;
}

// Encode a BACnet tagged unsigned integer (tag octet = tag-number<<4 | class | length), using the minimal
// number of value octets (big-endian). @p context selects the tag class: a context tag ORs 0x08 into the tag
// octet, an application tag does not. Callers pass values that fit the 4-bit length field (<= 4 octets).
static embed_word bacnet_put_tagged_uint(embed_u8 *buf, embed_u8 tag_number, embed_u32 value, embed_bool context)
{
    embed_u8 v[4];
    embed_word vlen = 0;
    if (value == 0)
    {
        v[vlen++] = 0;
    }
    else
    {
        for (int shift = 24; shift >= 0; shift -= 8) // big-endian, dropping the leading zero octets
        {
            embed_u8 b = (embed_u8)(value >> shift);
            if (vlen == 0 && b == 0)
            {
                continue;
            }
            v[vlen++] = b;
        }
    }
    embed_word p = 0;
    buf[p++] = (embed_u8)(((embed_u32)tag_number << 4) | (context ? 0x08u : 0x00u) | (embed_u8)vlen);
    for (embed_word i = 0; i < vlen; i++)
    {
        buf[p++] = v[i];
    }
    return p;
}

void protocore_bacnet_apdu_build_who_is(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = BacnetV.apdu_build_who_is_args.buf;
    embed_word cap = BacnetV.apdu_build_who_is_args.cap;
    embed_u32 low_limit = BacnetV.apdu_build_who_is_args.low_limit;
    embed_u32 high_limit = BacnetV.apdu_build_who_is_args.high_limit;
    embed_bool has_limits = BacnetV.apdu_build_who_is_args.has_limits;

    if (!buf)
    {
        BacnetV.n = 0;
        return;
    }
    embed_u8 tmp[16]; // worst case: 2 header + 2 * (1 tag + 3 value) = 10
    embed_word p = 0;
    tmp[p++] = (embed_u8)(BACNET_PDU_UNCONFIRMED_REQUEST << 4); // 0x10, no flags
    tmp[p++] = BACNET_SVC_UN_WHO_IS;                            // service choice 8
    if (has_limits)
    {
        if (low_limit > BACNET_MAX_INSTANCE || high_limit > BACNET_MAX_INSTANCE || low_limit > high_limit)
        {
            BacnetV.n = 0;
            return;
        }
        p += bacnet_put_tagged_uint(tmp + p, 0, low_limit, EMBED_TRUE);
        p += bacnet_put_tagged_uint(tmp + p, 1, high_limit, EMBED_TRUE);
    }
    if (cap < p)
    {
        BacnetV.n = 0;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = tmp, .bytes = p);
    BacnetV.n = p;
}

void protocore_bacnet_apdu_build_i_am(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = BacnetV.apdu_build_i_am_args.buf;
    embed_word cap = BacnetV.apdu_build_i_am_args.cap;
    embed_u32 device_instance = BacnetV.apdu_build_i_am_args.device_instance;
    embed_u32 max_apdu = BacnetV.apdu_build_i_am_args.max_apdu;
    embed_u8 segmentation = BacnetV.apdu_build_i_am_args.segmentation;
    embed_u16 vendor_id = BacnetV.apdu_build_i_am_args.vendor_id;

    if (!buf || device_instance > BACNET_MAX_INSTANCE || segmentation > 3)
    {
        BacnetV.n = 0;
        return;
    }
    embed_u8 tmp[24]; // worst case: 2 header + 5 oid + 5 max-apdu + 2 seg + 5 vendor = 19
    embed_word p = 0;
    tmp[p++] = (embed_u8)(BACNET_PDU_UNCONFIRMED_REQUEST << 4); // 0x10, no flags
    tmp[p++] = BACNET_SVC_UN_I_AM;                              // service choice 0
    // I-Am device object identifier: application tag 12, a 4-octet (object-type << 22) | instance.
    tmp[p++] = 0xC4; // application tag 12, length 4
    embed_u32 oid = ((embed_u32)BACNET_OBJ_DEVICE << 22) | device_instance;
    tmp[p++] = (embed_u8)(oid >> 24);
    tmp[p++] = (embed_u8)(oid >> 16);
    tmp[p++] = (embed_u8)(oid >> 8);
    tmp[p++] = (embed_u8)oid;
    p += bacnet_put_tagged_uint(tmp + p, 2, max_apdu, EMBED_FALSE); // max APDU length accepted (unsigned)
    tmp[p++] = 0x91; // segmentation supported: application tag 9 (enumerated), length 1
    tmp[p++] = segmentation;
    p += bacnet_put_tagged_uint(tmp + p, 2, vendor_id, EMBED_FALSE); // vendor id (unsigned)
    if (cap < p)
    {
        BacnetV.n = 0;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = tmp, .bytes = p);
    BacnetV.n = p;
}

void protocore_bacnet_apdu_build_read_property(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = BacnetV.apdu_build_read_property_args.buf;
    embed_word cap = BacnetV.apdu_build_read_property_args.cap;
    embed_u8 invoke_id = BacnetV.apdu_build_read_property_args.invoke_id;
    embed_u8 max_resp = BacnetV.apdu_build_read_property_args.max_resp;
    embed_u16 object_type = BacnetV.apdu_build_read_property_args.object_type;
    embed_u32 object_instance = BacnetV.apdu_build_read_property_args.object_instance;
    embed_u32 property_id = BacnetV.apdu_build_read_property_args.property_id;

    if (!buf || object_instance > BACNET_MAX_INSTANCE || object_type > 0x3FFu) // object type is 10 bits
    {
        BacnetV.n = 0;
        return;
    }
    embed_u8 tmp[16]; // 4 header + 5 object-id (tag + 4) + 5 property (tag + <= 4) = 14 worst case
    embed_word p = 0;
    tmp[p++] = (embed_u8)(BACNET_PDU_CONFIRMED_REQUEST << 4); // 0x00, unsegmented
    tmp[p++] = max_resp;                                      // max segments accepted / max APDU length accepted
    tmp[p++] = invoke_id;
    tmp[p++] = BACNET_SVC_CONF_READ_PROPERTY; // service choice 12
    // Object identifier: context tag 0, a 4-octet (object-type << 22) | instance.
    tmp[p++] = 0x0C; // context tag 0, length 4
    embed_u32 oid = ((embed_u32)object_type << 22) | object_instance;
    tmp[p++] = (embed_u8)(oid >> 24);
    tmp[p++] = (embed_u8)(oid >> 16);
    tmp[p++] = (embed_u8)(oid >> 8);
    tmp[p++] = (embed_u8)oid;
    // Property identifier: context tag 1 (enumerated), minimal-length.
    p += bacnet_put_tagged_uint(tmp + p, 1, property_id, EMBED_TRUE);
    if (cap < p)
    {
        BacnetV.n = 0;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = tmp, .bytes = p);
    BacnetV.n = p;
}

// Confirmed-Request APDU header: flags + the max-segs/max-apdu octet + invoke id, then a segment
// sequence/window pair when segmented, then the service choice. Advances *p; false on a short buffer.
static embed_bool apdu_parse_confirmed_request(const embed_u8 *apdu, embed_word len, BacnetApdu *out, embed_word *p)
{
    out->segmented = (apdu[0] & BACNET_APDU_SEG) != 0;
    out->more_follows = (apdu[0] & BACNET_APDU_MOR) != 0;
    out->sa = (apdu[0] & BACNET_APDU_SA) != 0;
    if (len < *p + 2) // max-segs/max-apdu octet + invoke id
    {
        return EMBED_FALSE;
    }
    out->invoke_id = apdu[*p + 1]; // apdu[1] is max segments / max APDU, apdu[2] is the invoke id
    *p += 2;
    if (out->segmented) // a segmented request carries a sequence number + proposed window size
    {
        if (len < *p + 2)
        {
            return EMBED_FALSE;
        }
        *p += 2;
    }
    if (len < *p + 1)
    {
        return EMBED_FALSE;
    }
    out->service_choice = apdu[(*p)++];
    return EMBED_TRUE;
}

// Complex-ACK APDU header: flags + invoke id, then a segment sequence/window pair when segmented, then
// the service-ACK choice. Advances *p; false on a short buffer.
static embed_bool apdu_parse_complex_ack(const embed_u8 *apdu, embed_word len, BacnetApdu *out, embed_word *p)
{
    out->segmented = (apdu[0] & BACNET_APDU_SEG) != 0;
    out->more_follows = (apdu[0] & BACNET_APDU_MOR) != 0;
    if (len < *p + 1) // invoke id
    {
        return EMBED_FALSE;
    }
    out->invoke_id = apdu[(*p)++];
    if (out->segmented)
    {
        if (len < *p + 2)
        {
            return EMBED_FALSE;
        }
        *p += 2;
    }
    if (len < *p + 1)
    {
        return EMBED_FALSE;
    }
    out->service_choice = apdu[(*p)++];
    return EMBED_TRUE;
}

void protocore_bacnet_apdu_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *apdu = BacnetV.apdu_parse_args.apdu;
    embed_word len = BacnetV.apdu_parse_args.len;
    BacnetApdu *out = BacnetV.apdu_parse_args.out;

    if (!apdu || !out || len < 1)
    {
        BacnetV.ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    out->pdu_type = (embed_u8)(apdu[0] >> 4);
    embed_word p = 1;
    switch (out->pdu_type)
    {
    case BACNET_PDU_CONFIRMED_REQUEST:
        if (!apdu_parse_confirmed_request(apdu, len, out, &p))
        {
            BacnetV.ok = EMBED_FALSE;
            return;
        }
        break;
    case BACNET_PDU_UNCONFIRMED_REQUEST:
        if (len < p + 1)
        {
            BacnetV.ok = EMBED_FALSE;
            return;
        }
        out->service_choice = apdu[p++];
        break;
    case BACNET_PDU_SIMPLE_ACK:
        if (len < p + 2) // invoke id + service-ACK choice
        {
            BacnetV.ok = EMBED_FALSE;
            return;
        }
        out->invoke_id = apdu[p++];
        out->service_choice = apdu[p++];
        break;
    case BACNET_PDU_COMPLEX_ACK:
        if (!apdu_parse_complex_ack(apdu, len, out, &p))
        {
            BacnetV.ok = EMBED_FALSE;
            return;
        }
        break;
    default:
        BacnetV.ok = EMBED_FALSE; // segment-ack / error / reject / abort are not decoded here
        return;
    }
    out->service_data = (p < len) ? apdu + p : EMBED_NULL;
    out->service_data_len = len - p;
    BacnetV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
BacnetVars BacnetV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_BACNET
