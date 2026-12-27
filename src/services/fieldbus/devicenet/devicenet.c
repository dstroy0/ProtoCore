// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file devicenet.c
 * @brief DeviceNet link-adaptation codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DEVICENET

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/devicenet/devicenet.h"
#include "shared/can/can.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. Each operand is in DevicenetV. Thus no entry reads its
// borrow.

void protocore_devicenet_encode_id(const embed_u8 *work);
void protocore_devicenet_frag_octet(const embed_u8 *work);
void protocore_devicenet_frag_reset(const embed_u8 *work);
void protocore_devicenet_msg_header(const embed_u8 *work);

void protocore_devicenet_encode_id(const embed_u8 *work)
{
    (void)work;
    embed_u32 *id = DevicenetV.encode_id_args.id;
    DeviceNetGroup group = DevicenetV.encode_id_args.group;
    embed_u8 msg_id = DevicenetV.encode_id_args.msg_id;
    embed_u8 mac_id = DevicenetV.encode_id_args.mac_id;

    if (!id || mac_id > DEVICENET_MAC_MASK)
    {
        DevicenetV.ok = EMBED_FALSE;
        return;
    }
    switch (group)
    {
    case DEVICENET_GROUP_1:
        if (msg_id > 0x0Fu)
        {
            DevicenetV.ok = EMBED_FALSE;
            return;
        }
        *id = DEVICENET_G1_BASE | ((embed_u32)msg_id << 6) | mac_id;
        DevicenetV.ok = EMBED_TRUE;
        return;
    case DEVICENET_GROUP_2:
        if (msg_id > 0x07u)
        {
            DevicenetV.ok = EMBED_FALSE;
            return;
        }
        *id = DEVICENET_G2_BASE | ((embed_u32)mac_id << 3) | msg_id;
        DevicenetV.ok = EMBED_TRUE;
        return;
    case DEVICENET_GROUP_3:
        if (msg_id > 0x06u) // msg id 7 puts the identifier at 0x7C0+, which is Group 4's range
        {
            DevicenetV.ok = EMBED_FALSE;
            return;
        }
        *id = DEVICENET_G3_BASE | ((embed_u32)msg_id << 6) | mac_id;
        DevicenetV.ok = EMBED_TRUE;
        return;
    case DEVICENET_GROUP_4:
        if (msg_id > 0x2Fu) // Group 4 has no MAC id; message ids 0x00..0x2F
        {
            DevicenetV.ok = EMBED_FALSE;
            return;
        }
        *id = DEVICENET_G4_BASE | msg_id;
        DevicenetV.ok = EMBED_TRUE;
        return;
    default:
        DevicenetV.ok = EMBED_FALSE;
        return;
    }
}

void protocore_devicenet_decode_id(const embed_u8 *work)
{
    (void)work;
    embed_u32 can_id = DevicenetV.decode_id_args.can_id;
    DeviceNetId *out = DevicenetV.decode_id_args.out;

    if (!out)
    {
        DevicenetV.ok = EMBED_FALSE;
        return;
    }
    embed_u32 id = can_id & PROTOCORE_CAN_STD_ID_MASK;
    if (id < DEVICENET_G2_BASE) // Group 1: 0 MsgID(4) MAC(6)
    {
        out->group = DEVICENET_GROUP_1;
        out->msg_id = (embed_u8)((id >> 6) & 0x0Fu);
        out->mac_id = (embed_u8)(id & DEVICENET_MAC_MASK);
        DevicenetV.ok = EMBED_TRUE;
        return;
    }
    if (id < DEVICENET_G3_BASE) // Group 2: 10 MAC(6) MsgID(3)
    {
        out->group = DEVICENET_GROUP_2;
        out->mac_id = (embed_u8)((id >> 3) & DEVICENET_MAC_MASK);
        out->msg_id = (embed_u8)(id & 0x07u);
        DevicenetV.ok = EMBED_TRUE;
        return;
    }
    if (id < DEVICENET_G4_BASE) // Group 3: 11 MsgID(3) MAC(6)
    {
        out->group = DEVICENET_GROUP_3;
        out->msg_id = (embed_u8)((id >> 6) & 0x07u);
        out->mac_id = (embed_u8)(id & DEVICENET_MAC_MASK);
        DevicenetV.ok = EMBED_TRUE;
        return;
    }
    if (id <= 0x7EFu) // Group 4: 11111 MsgID(6)
    {
        out->group = DEVICENET_GROUP_4;
        out->msg_id = (embed_u8)(id & 0x3Fu);
        out->mac_id = 0;
        DevicenetV.ok = EMBED_TRUE;
        return;
    }
    DevicenetV.ok = EMBED_FALSE; // 0x7F0..0x7FF are invalid identifiers
}

void protocore_devicenet_msg_header(const embed_u8 *work)
{
    (void)work;
    embed_bool frag = DevicenetV.msg_header_args.frag;
    embed_bool xid = DevicenetV.msg_header_args.xid;
    embed_u8 mac_id = DevicenetV.msg_header_args.mac_id;

    DevicenetV.value =
        (embed_u8)((frag ? DEVICENET_HDR_FRAG : 0u) | (xid ? DEVICENET_HDR_XID : 0u) | (mac_id & DEVICENET_MAC_MASK));
}

void protocore_devicenet_frag_octet(const embed_u8 *work)
{
    (void)work;
    embed_u8 type = DevicenetV.frag_octet_args.type;
    embed_u8 count = DevicenetV.frag_octet_args.count;

    DevicenetV.value = (embed_u8)((type & DEVICENET_FRAG_TYPE_MASK) | (count & DEVICENET_FRAG_COUNT_MASK));
}

void protocore_devicenet_build_explicit(const embed_u8 *work)
{
    CanFrame *out = DevicenetV.build_explicit_args.out;
    DeviceNetGroup group = DevicenetV.build_explicit_args.group;
    embed_u8 msg_id = DevicenetV.build_explicit_args.msg_id;
    embed_u8 mac_id = DevicenetV.build_explicit_args.mac_id;
    const embed_u8 *body = DevicenetV.build_explicit_args.body;
    embed_u8 body_len = DevicenetV.build_explicit_args.body_len;

    if (!out || body_len > 7 || (body_len && !body)) // 1 header octet + up to 7 body octets
    {
        DevicenetV.ok = EMBED_FALSE;
        return;
    }
    embed_u32 id;
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = group;
    DevicenetV.encode_id_args.msg_id = msg_id;
    DevicenetV.encode_id_args.mac_id = mac_id;
    protocore_devicenet_encode_id(work);
    DevicenetV.encode_id_args.id = EMBED_NULL;
    if (!DevicenetV.ok)
    {
        DevicenetV.ok = EMBED_FALSE;
        return;
    }
    out->id = id;
    out->extended = EMBED_FALSE;
    out->rtr = EMBED_FALSE;
    out->dlc = (embed_u8)(1 + body_len);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out->data, .val = 0, .bytes = EMBED_SIZEOF(out->data));
    DevicenetV.msg_header_args.frag = EMBED_FALSE;
    DevicenetV.msg_header_args.xid = EMBED_FALSE;
    DevicenetV.msg_header_args.mac_id = mac_id;
    protocore_devicenet_msg_header(work);
    out->data[0] = DevicenetV.value; // not fragmented
    if (body_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->data + 1, .src = body, .bytes = body_len);
    }
    DevicenetV.ok = EMBED_TRUE;
}

void protocore_devicenet_build_fragment(const embed_u8 *work)
{
    CanFrame *out = DevicenetV.build_fragment_args.out;
    DeviceNetGroup group = DevicenetV.build_fragment_args.group;
    embed_u8 msg_id = DevicenetV.build_fragment_args.msg_id;
    embed_u8 mac_id = DevicenetV.build_fragment_args.mac_id;
    embed_bool xid = DevicenetV.build_fragment_args.xid;
    embed_u8 frag_type = DevicenetV.build_fragment_args.frag_type;
    embed_u8 frag_count = DevicenetV.build_fragment_args.frag_count;
    const embed_u8 *data = DevicenetV.build_fragment_args.data;
    embed_u8 data_len = DevicenetV.build_fragment_args.data_len;

    // 1 header octet + 1 fragmentation octet + up to 6 data octets fill the 8-octet CAN frame.
    if (!out || data_len > 6 || (data_len && !data) || (frag_type & (embed_u8)~DEVICENET_FRAG_TYPE_MASK) ||
        (frag_count & (embed_u8)~DEVICENET_FRAG_COUNT_MASK))
    {
        DevicenetV.ok = EMBED_FALSE;
        return;
    }
    embed_u32 id;
    DevicenetV.encode_id_args.id = &id;
    DevicenetV.encode_id_args.group = group;
    DevicenetV.encode_id_args.msg_id = msg_id;
    DevicenetV.encode_id_args.mac_id = mac_id;
    protocore_devicenet_encode_id(work);
    DevicenetV.encode_id_args.id = EMBED_NULL;
    if (!DevicenetV.ok)
    {
        DevicenetV.ok = EMBED_FALSE;
        return;
    }
    out->id = id;
    out->extended = EMBED_FALSE;
    out->rtr = EMBED_FALSE;
    out->dlc = (embed_u8)(2 + data_len);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out->data, .val = 0, .bytes = EMBED_SIZEOF(out->data));
    DevicenetV.msg_header_args.frag = EMBED_TRUE;
    DevicenetV.msg_header_args.xid = xid;
    DevicenetV.msg_header_args.mac_id = mac_id;
    protocore_devicenet_msg_header(work);
    out->data[0] = DevicenetV.value; // FRAG set
    DevicenetV.frag_octet_args.type = frag_type;
    DevicenetV.frag_octet_args.count = frag_count;
    protocore_devicenet_frag_octet(work);
    out->data[1] = DevicenetV.value;
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out->data + 2, .src = data, .bytes = data_len);
    }
    DevicenetV.ok = EMBED_TRUE;
}

void protocore_devicenet_frag_reset(const embed_u8 *work)
{
    (void)work;
    DeviceNetFragRx *rx = DevicenetV.frag_reset_args.rx;

    if (rx)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = rx, .val = 0, .bytes = EMBED_SIZEOF(*rx));
    }
}

// A single append into an empty buffer always fits. Its count has 8 bits, and the header octet of the body is not in
// it.
EMBED_STATIC_ASSERT(
    PROTOCORE_DEVICENET_MSG_MAX >= 0xFFu - 1,
    "PROTOCORE_DEVICENET_MSG_MAX must be 254 or more: the largest body of one frame without its header");

// Append @p n octets to the reassembly buffer. The caller knows that they fit.
static void frag_append(DeviceNetFragRx *rx, const embed_u8 *p, embed_u8 n)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rx->buf + rx->len, .src = p, .bytes = n);
    rx->len = (embed_u16)(rx->len + n); // narrow: PROTOCORE_DEVICENET_MSG_MAX bounds the sum
}

void protocore_devicenet_frag_feed(const embed_u8 *work)
{
    DeviceNetFragRx *rx = DevicenetV.frag_feed_args.rx;
    const embed_u8 *body = DevicenetV.frag_feed_args.body;
    embed_u8 body_len = DevicenetV.frag_feed_args.body_len;

    if (!rx || !body || body_len < 1)
    {
        DevicenetV.frag = DEVICENET_FRAG_IGNORED;
        return;
    }

    if (!(body[0] & DEVICENET_HDR_FRAG)) // a complete, non-fragmented message in one frame
    {
        DevicenetV.frag_reset_args.rx = rx;
        protocore_devicenet_frag_reset(work);
        frag_append(rx, body + 1, (embed_u8)(body_len - 1)); // narrow: body_len is 1 or more
        DevicenetV.frag = DEVICENET_FRAG_COMPLETE;
        return;
    }
    if (body_len < 2)
    {
        DevicenetV.frag = DEVICENET_FRAG_ERR; // FRAG set but no fragmentation octet
        return;
    }
    embed_u8 type = body[1] & DEVICENET_FRAG_TYPE_MASK;
    embed_u8 count = body[1] & DEVICENET_FRAG_COUNT_MASK;
    const embed_u8 *data = body + 2;
    embed_u8 data_len = (embed_u8)(body_len - 2);

    switch (type)
    {
    case DEVICENET_FRAG_FIRST:
        DevicenetV.frag_reset_args.rx = rx;
        protocore_devicenet_frag_reset(work);
        rx->active = EMBED_TRUE;
        rx->next_count = (embed_u8)((count + 1u) & DEVICENET_FRAG_COUNT_MASK);
        frag_append(rx, data, data_len);
        DevicenetV.frag = DEVICENET_FRAG_STARTED;
        return;
    case DEVICENET_FRAG_MIDDLE:
    case DEVICENET_FRAG_LAST:
        // The message ends at a fragment out of sequence, and at one that does not fit.
        if (!rx->active || count != rx->next_count || data_len > PROTOCORE_DEVICENET_MSG_MAX - rx->len)
        {
            DevicenetV.frag_reset_args.rx = rx;
            protocore_devicenet_frag_reset(work);
            DevicenetV.frag = DEVICENET_FRAG_ERR;
            return;
        }
        frag_append(rx, data, data_len);
        rx->next_count = (embed_u8)((count + 1u) & DEVICENET_FRAG_COUNT_MASK);
        rx->active = type == DEVICENET_FRAG_MIDDLE;
        DevicenetV.frag = rx->active ? DEVICENET_FRAG_PROGRESS : DEVICENET_FRAG_COMPLETE;
        return;
    default: // DEVICENET_FRAG_ACK is flow control, not data
        DevicenetV.frag = DEVICENET_FRAG_IGNORED;
        return;
    }
}

/** @brief The operands and the outcome. */
DevicenetVars DevicenetV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DEVICENET
