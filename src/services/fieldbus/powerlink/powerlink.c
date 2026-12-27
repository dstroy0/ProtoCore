// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file powerlink.c
 * @brief Ethernet POWERLINK basic frame codec (see powerlink.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_POWERLINK

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/powerlink/powerlink.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_powerlink_build(const embed_u8 *work);

void protocore_powerlink_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 msg_type = PowerlinkV.build_args.msg_type;
    embed_u8 dest = PowerlinkV.build_args.dest;
    embed_u8 source = PowerlinkV.build_args.source;
    const embed_u8 *payload = PowerlinkV.build_args.payload;
    embed_word payload_len = PowerlinkV.build_args.payload_len;
    embed_u8 *out = PowerlinkV.build_args.out;
    embed_word cap = PowerlinkV.build_args.cap;

    if (!out || (payload_len && !payload))
    {
        PowerlinkV.n = 0;
        return;
    }
    embed_word n = 3 + payload_len;
    if (n > cap)
    {
        PowerlinkV.n = 0;
        return;
    }
    out[0] = msg_type;
    out[1] = dest;
    out[2] = source;
    if (payload_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 3, .src = payload, .bytes = payload_len);
    }
    PowerlinkV.n = n;
}

void protocore_powerlink_soc(const embed_u8 *work)
{
    embed_u8 source = PowerlinkV.soc_args.source;
    embed_u8 *out = PowerlinkV.soc_args.out;
    embed_word cap = PowerlinkV.soc_args.cap;

    PowerlinkV.build_args.msg_type = EPL_MSG_SOC;
    PowerlinkV.build_args.dest = EPL_NODE_BROADCAST;
    PowerlinkV.build_args.source = source;
    PowerlinkV.build_args.payload = EMBED_NULL;
    PowerlinkV.build_args.payload_len = 0;
    PowerlinkV.build_args.out = out;
    PowerlinkV.build_args.cap = cap;
    protocore_powerlink_build(work);
}

void protocore_powerlink_preq(const embed_u8 *work)
{
    embed_u8 dest_cn = PowerlinkV.preq_args.dest_cn;
    embed_u8 source = PowerlinkV.preq_args.source;
    const embed_u8 *pdo = PowerlinkV.preq_args.pdo;
    embed_word pdo_len = PowerlinkV.preq_args.pdo_len;
    embed_u8 *out = PowerlinkV.preq_args.out;
    embed_word cap = PowerlinkV.preq_args.cap;

    PowerlinkV.build_args.msg_type = EPL_MSG_PREQ;
    PowerlinkV.build_args.dest = dest_cn;
    PowerlinkV.build_args.source = source;
    PowerlinkV.build_args.payload = pdo;
    PowerlinkV.build_args.payload_len = pdo_len;
    PowerlinkV.build_args.out = out;
    PowerlinkV.build_args.cap = cap;
    protocore_powerlink_build(work);
}

void protocore_powerlink_pres(const embed_u8 *work)
{
    embed_u8 source_cn = PowerlinkV.pres_args.source_cn;
    const embed_u8 *pdo = PowerlinkV.pres_args.pdo;
    embed_word pdo_len = PowerlinkV.pres_args.pdo_len;
    embed_u8 *out = PowerlinkV.pres_args.out;
    embed_word cap = PowerlinkV.pres_args.cap;

    PowerlinkV.build_args.msg_type = EPL_MSG_PRES;
    PowerlinkV.build_args.dest = EPL_NODE_BROADCAST;
    PowerlinkV.build_args.source = source_cn;
    PowerlinkV.build_args.payload = pdo;
    PowerlinkV.build_args.payload_len = pdo_len;
    PowerlinkV.build_args.out = out;
    PowerlinkV.build_args.cap = cap;
    protocore_powerlink_build(work);
}

void protocore_powerlink_soa(const embed_u8 *work)
{
    embed_u8 source = PowerlinkV.soa_args.source;
    const embed_u8 *payload = PowerlinkV.soa_args.payload;
    embed_word payload_len = PowerlinkV.soa_args.payload_len;
    embed_u8 *out = PowerlinkV.soa_args.out;
    embed_word cap = PowerlinkV.soa_args.cap;

    PowerlinkV.build_args.msg_type = EPL_MSG_SOA;
    PowerlinkV.build_args.dest = EPL_NODE_BROADCAST;
    PowerlinkV.build_args.source = source;
    PowerlinkV.build_args.payload = payload;
    PowerlinkV.build_args.payload_len = payload_len;
    PowerlinkV.build_args.out = out;
    PowerlinkV.build_args.cap = cap;
    protocore_powerlink_build(work);
}

void protocore_powerlink_asnd(const embed_u8 *work)
{
    embed_u8 dest = PowerlinkV.asnd_args.dest;
    embed_u8 source = PowerlinkV.asnd_args.source;
    const embed_u8 *payload = PowerlinkV.asnd_args.payload;
    embed_word payload_len = PowerlinkV.asnd_args.payload_len;
    embed_u8 *out = PowerlinkV.asnd_args.out;
    embed_word cap = PowerlinkV.asnd_args.cap;

    PowerlinkV.build_args.msg_type = EPL_MSG_ASND;
    PowerlinkV.build_args.dest = dest;
    PowerlinkV.build_args.source = source;
    PowerlinkV.build_args.payload = payload;
    PowerlinkV.build_args.payload_len = payload_len;
    PowerlinkV.build_args.out = out;
    PowerlinkV.build_args.cap = cap;
    protocore_powerlink_build(work);
}

void protocore_powerlink_parse(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *frame = PowerlinkV.parse_args.frame;
    embed_word len = PowerlinkV.parse_args.len;
    EplFrame *out = PowerlinkV.parse_args.out;

    if (!frame || !out || len < 3)
    {
        PowerlinkV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 mt = frame[0];
    if (mt != EPL_MSG_SOC && mt != EPL_MSG_PREQ && mt != EPL_MSG_PRES && mt != EPL_MSG_SOA && mt != EPL_MSG_ASND)
    {
        PowerlinkV.ok = EMBED_FALSE;
        return;
    }
    out->msg_type = mt;
    out->dest = frame[1];
    out->source = frame[2];
    out->payload = (len > 3) ? (frame + 3) : EMBED_NULL;
    out->payload_len = len - 3;
    PowerlinkV.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
PowerlinkVars PowerlinkV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_POWERLINK
