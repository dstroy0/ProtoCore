// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wisun.c
 * @brief Wi-SUN FAN border-router connector (see wisun.h).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_WISUN

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/radio/wisun/wisun.h"
#include "verba_scribo/verba_scribo.h" // verba_scribo frame builder

// The number of the Uri-Path option, and the largest length of its value (RFC 7252 sec 5.10).
#define WISUN_COAP_URI_PATH 11u
#define WISUN_COAP_SEGMENT_MAX 255u

// Append one Uri-Path option (RFC 7252 sec 3.1). The first octet has the delta of the option number and the length. A
// length of 13 or more goes into one more octet, less 13. An option that does not fit changes nothing and gives false.
static embed_bool put_segment(embed_u8 *out, embed_word *o, embed_word cap, embed_u8 delta, const char *segment,
                              embed_word len)
{
    const embed_word head = len < 13u ? 1u : 2u;
    if (len > WISUN_COAP_SEGMENT_MAX || head + len > cap - *o)
    {
        return EMBED_FALSE;
    }
    // The casts narrow values below 256: the test above bounds the length.
    out[*o] = (embed_u8)(((embed_u32)delta << 4) | (head == 1u ? len : 13u));
    if (head == 2u)
    {
        out[*o + 1u] = (embed_u8)(len - 13u);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + *o + head, .src = segment, .bytes = len);
    *o += head + len;
    return EMBED_TRUE;
}

embed_word protocore_wisun_build_coap(const embed_u8 *work, embed_u8 type, embed_u8 code, embed_u16 msg_id,
                                      const embed_u8 *token, embed_u8 tkl, const char *uri_path,
                                      const embed_u8 *payload, embed_word plen, embed_u8 *out, embed_word cap)
{
    (void)work;

    if (!out || tkl > 8 || (tkl && !token) || (plen && !payload))
    {
        return 0;
    }
    embed_word o = 0;
    if (cap < (embed_word)(4 + tkl))
    {
        return 0;
    }
    out[o++] = (embed_u8)(0x40 | ((type & 0x03) << 4) | (tkl & 0x0F)); // version 1
    out[o++] = code;
    out[o++] = (embed_u8)(msg_id >> 8);
    out[o++] = (embed_u8)msg_id;
    if (tkl)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + o, .src = token, .bytes = tkl);
        o += tkl;
    }

    // One option for each segment between the slashes. The first one has the delta 11, and each other one 0.
    embed_u8 delta = WISUN_COAP_URI_PATH;
    const char *at = uri_path ? uri_path : "";
    for (;;)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = at, .cap = MMGR_CARCER_MAX, .other = "/");
        const embed_word len =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = at, .cap = MMGR_CARCER_MAX, .other = "/");
        if (len == 0u)
        {
            break;
        }
        if (!put_segment(out, &o, cap, delta, at, len))
        {
            return 0;
        }
        delta = 0u;
        at += len;
    }

    if (plen)
    {
        if (cap - o < 1u || plen > cap - o - 1u) // a sum with the length of the caller can wrap
        {
            return 0;
        }
        out[o++] = 0xFF; // payload marker
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + o, .src = payload, .bytes = plen);
        o += plen;
    }
    return o;
}

void protocore_wisun_init(const embed_u8 *work, WisunFan *fan, const protocore_ip *border_router, WisunNode *storage,
                          embed_word cap)
{
    (void)work;

    if (!fan)
    {
        return;
    }
    if (border_router)
    {
        fan->border_router = *border_router;
    }
    else
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &fan->border_router, .val = 0,
                   .bytes = EMBED_SIZEOF(fan->border_router));
    }
    fan->nodes = storage;
    fan->cap = storage ? cap : 0;
    fan->count = 0;
}

int protocore_wisun_node_register(const embed_u8 *work, WisunFan *fan, const protocore_ip *addr, embed_u32 now)
{
    if (!fan || !fan->nodes || !addr)
    {
        return -1;
    }
    embed_word idx = 0;
    embed_bool wisun_ok = Wisun.node_find(work, fan, addr, &idx);
    if (wisun_ok)
    {
        fan->nodes[idx].joined = EMBED_TRUE;
        fan->nodes[idx].last_seen = now;
        return (int)idx;
    }
    if (fan->count >= fan->cap)
    {
        return -1;
    }
    fan->nodes[fan->count].addr = *addr;
    fan->nodes[fan->count].joined = EMBED_TRUE;
    fan->nodes[fan->count].last_seen = now;
    return (int)fan->count++;
}

embed_bool protocore_wisun_node_find(const embed_u8 *work, const WisunFan *fan, const protocore_ip *addr,
                                     embed_word *idx)
{
    if (!fan || !fan->nodes || !addr)
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i < fan->count; i++)
    {
        IpV.args.ip = &fan->nodes[i].addr;
        IpV.args.b = addr;
        Ip.equal(work);
        if (IpV.ok)
        {
            if (idx)
            {
                *idx = i;
            }
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

embed_word protocore_wisun_joined_count(const embed_u8 *work, const WisunFan *fan)
{
    (void)work;

    if (!fan || !fan->nodes)
    {
        return 0;
    }
    embed_word c = 0;
    for (embed_word i = 0; i < fan->count; i++)
    {
        if (fan->nodes[i].joined)
        {
            c++;
        }
    }
    return c;
}

embed_word protocore_wisun_nodes_json(const embed_u8 *work, const WisunFan *fan, char *out, embed_word cap)
{
    if (!fan || !out || cap == 0)
    {
        return 0;
    }
    embed_word b = 0;
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "[");
    for (embed_word i = 0; i < fan->count; i++)
    {
        if (i)
        {
            b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = ",");
        }
        char astr[PROTOCORE_IP_STR_MAX];
        astr[0] = '\0'; // a family-less address formats to nothing and not to stack contents
        IpV.args.ip = &fan->nodes[i].addr;
        IpV.args.buf = astr;
        IpV.args.cap = EMBED_SIZEOF(astr);
        Ip.format(work);
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "{\"addr\":\"");
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = astr);
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "\",\"joined\":");
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b,
                       .text = fan->nodes[i].joined ? "true" : "false");
        b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "}");
    }
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "]");
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = out, .cap = cap, .at = b))
    {
        return 0;
    }
    out[b] = '\0';
    return b;
}

#endif // PROTOCORE_ENABLE_WISUN
