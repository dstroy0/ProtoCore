// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file iolink.c
 * @brief IO-Link (SDCI) data-link message codec (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_IOLINK

#include "services/fieldbus/iolink/iolink.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_iolink_checksum6(const embed_u8 *work);

void protocore_iolink_mc(const embed_u8 *work)
{
    (void)work;
    embed_bool read = IolinkV.mc_args.read;
    embed_u8 channel = IolinkV.mc_args.channel;
    embed_u8 address = IolinkV.mc_args.address;

    IolinkV.value = (embed_u8)((read ? IOL_MC_READ : 0u) | ((channel & 0x03u) << 5) | (address & 0x1Fu));
}

void protocore_iolink_mc_is_read(const embed_u8 *work)
{
    (void)work;
    embed_u8 mc = IolinkV.mc_is_read_args.mc;

    IolinkV.ok = (mc & IOL_MC_READ) != 0;
}

void protocore_iolink_mc_channel(const embed_u8 *work)
{
    (void)work;
    embed_u8 mc = IolinkV.mc_channel_args.mc;

    IolinkV.value = (embed_u8)((mc >> 5) & 0x03u);
}

void protocore_iolink_mc_address(const embed_u8 *work)
{
    (void)work;
    embed_u8 mc = IolinkV.mc_address_args.mc;

    IolinkV.value = (embed_u8)(mc & 0x1Fu);
}

void protocore_iolink_ckt(const embed_u8 *work)
{
    (void)work;
    embed_u8 mseq_type = IolinkV.ckt_args.mseq_type;
    embed_u8 checksum6 = IolinkV.ckt_args.checksum6;

    IolinkV.value = (embed_u8)(((mseq_type & 0x03u) << 6) | (checksum6 & IOL_CHECK_SUM_MASK));
}

void protocore_iolink_cks(const embed_u8 *work)
{
    (void)work;
    embed_bool event = IolinkV.cks_args.event;
    embed_bool pd_invalid = IolinkV.cks_args.pd_invalid;
    embed_u8 checksum6 = IolinkV.cks_args.checksum6;

    IolinkV.value = (embed_u8)((event ? IOL_CKS_EVENT : 0u) | (pd_invalid ? IOL_CKS_PD_INVALID : 0u) |
                               (checksum6 & IOL_CHECK_SUM_MASK));
}

// Compress the 8-bit XOR result to 6 bits per IO-Link spec v1.1.4 Annex A.1.6 equation (A.1).
static embed_u8 compress6(embed_u8 b)
{
    embed_u8 b0 = b & 1u;
    embed_u8 b1 = (b >> 1) & 1u;
    embed_u8 b2 = (b >> 2) & 1u;
    embed_u8 b3 = (b >> 3) & 1u;
    embed_u8 b4 = (b >> 4) & 1u;
    embed_u8 b5 = (b >> 5) & 1u;
    embed_u8 b6 = (b >> 6) & 1u;
    embed_u8 b7 = (b >> 7) & 1u;
    embed_u8 d5 = (embed_u8)(b7 ^ b5 ^ b3 ^ b1);
    embed_u8 d4 = (embed_u8)(b6 ^ b4 ^ b2 ^ b0);
    embed_u8 d3 = (embed_u8)(b7 ^ b6);
    embed_u8 d2 = (embed_u8)(b5 ^ b4);
    embed_u8 d1 = (embed_u8)(b3 ^ b2);
    embed_u8 d0 = (embed_u8)(b1 ^ b0);
    return (embed_u8)((d5 << 5) | (d4 << 4) | (d3 << 3) | (d2 << 2) | (d1 << 1) | d0);
}

void protocore_iolink_checksum6(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *msg = IolinkV.checksum6_args.msg;
    embed_word len = IolinkV.checksum6_args.len;

    embed_u8 x = IOL_CHECKSUM_SEED; // seed XORed with the first octet, then every octet
    for (embed_word i = 0; i < len; i++)
    {
        x ^= msg[i];
    }
    IolinkV.value = compress6(x);
}

void protocore_iolink_finalize(const embed_u8 *work)
{
    embed_u8 *msg = IolinkV.finalize_args.msg;
    embed_word len = IolinkV.finalize_args.len;
    embed_word check_idx = IolinkV.finalize_args.check_idx;

    if (!msg || check_idx >= len)
    {
        IolinkV.value = 0;
        return;
    }
    msg[check_idx] = (embed_u8)(msg[check_idx] & IOL_CHECK_HIGH_MASK); // zero the checksum field
    IolinkV.checksum6_args.msg = msg;
    IolinkV.checksum6_args.len = len;
    protocore_iolink_checksum6(work);
    embed_u8 c6 = IolinkV.value;
    msg[check_idx] = (embed_u8)(msg[check_idx] | (c6 & IOL_CHECK_SUM_MASK));
    IolinkV.value = msg[check_idx];
}

void protocore_iolink_verify(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *msg = IolinkV.verify_args.msg;
    embed_word len = IolinkV.verify_args.len;
    embed_word check_idx = IolinkV.verify_args.check_idx;

    if (!msg || check_idx >= len)
    {
        IolinkV.ok = EMBED_FALSE;
        return;
    }
    embed_u8 x = IOL_CHECKSUM_SEED;
    for (embed_word i = 0; i < len; i++)
    {
        x ^= (i == check_idx) ? (embed_u8)(msg[i] & IOL_CHECK_HIGH_MASK) : msg[i];
    }
    IolinkV.ok = compress6(x) == (embed_u8)(msg[check_idx] & IOL_CHECK_SUM_MASK);
}

/** @brief The operands and the outcome. */
IolinkVars IolinkV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_IOLINK
