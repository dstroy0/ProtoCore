// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ocit.c
 * @brief OCIT-Outstations message codec (see ocit.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_OCIT

#include "memoria_operor/memoria_operor.h"
#include "services/transportation/ocit/ocit.h"

EMBED_BEGIN_DECLS

embed_word protocore_ocit_build(embed_u8 msg_type, embed_u16 object_type, embed_u16 instance, embed_u8 data_type,
                                const embed_u8 *value, embed_word value_len, embed_u8 *out, embed_word cap)
{
    if (!out || (value_len && !value))
    {
        return 0;
    }
    embed_word n = 6 + value_len; // msg-type + object-type(2) + instance(2) + data-type + value
    if (n > cap)
    {
        return 0;
    }
    out[0] = msg_type;
    out[1] = (embed_u8)(object_type >> 8);
    out[2] = (embed_u8)object_type;
    out[3] = (embed_u8)(instance >> 8);
    out[4] = (embed_u8)instance;
    out[5] = data_type;
    if (value_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 6, .src = value, .bytes = value_len);
    }
    return n;
}

embed_word protocore_ocit_set_u16(embed_u16 object_type, embed_u16 instance, embed_u16 value, embed_u8 *out,
                                  embed_word cap)
{
    embed_u8 v[2] = {(embed_u8)(value >> 8), (embed_u8)value};
    return protocore_ocit_build(OCIT_MSG_SET, object_type, instance, OCIT_TYPE_UINT16, v, 2, out, cap);
}

embed_bool protocore_ocit_parse(const embed_u8 *msg, embed_word len, OcitMsg *out)
{
    if (!msg || !out || len < 6)
    {
        return EMBED_FALSE;
    }
    out->msg_type = msg[0];
    out->object_type = (embed_u16)((msg[1] << 8) | msg[2]);
    out->instance = (embed_u16)((msg[3] << 8) | msg[4]);
    out->data_type = msg[5];
    out->value = (len > 6) ? (msg + 6) : EMBED_NULL;
    out->value_len = len - 6;
    return EMBED_TRUE;
}

embed_u16 protocore_ocit_value_u16(const OcitMsg *m)
{
    if (!m || m->data_type != OCIT_TYPE_UINT16 || m->value_len < 2 || !m->value)
    {
        return 0;
    }
    return (embed_u16)((m->value[0] << 8) | m->value[1]);
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OCIT
