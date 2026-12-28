// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ad9238.c
 * @brief AD9238 SPI configuration-port codec - implementation.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_AD9238

#include "server/peripherals/ad9238/ad9238.h"

EMBED_BEGIN_DECLS

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_ad9238_build_instruction(const embed_u8 *work)
{
    (void)work;
    embed_bool read = Ad9238V.build_instruction_args.read;
    embed_u16 reg_addr = Ad9238V.build_instruction_args.reg_addr;
    embed_u8 nbytes = Ad9238V.build_instruction_args.nbytes;
    embed_u8 *out2 = Ad9238V.build_instruction_args.out2;

    if (!out2 || nbytes == 0 || nbytes > 4 || reg_addr > 0x1FFF)
    {
        Ad9238V.ok = EMBED_FALSE;
        return;
    }
    embed_u16 w1w0 = (embed_u16)(nbytes - 1) & 0x3;
    embed_u16 word = (embed_u16)((read ? 0x8000u : 0x0000u) | ((embed_u32)w1w0 << 13) | (reg_addr & 0x1FFFu));
    out2[0] = (embed_u8)(word >> 8);
    out2[1] = (embed_u8)(word & 0xFF);
    Ad9238V.ok = EMBED_TRUE;
}

void protocore_ad9238_build_write(const embed_u8 *work)
{
    (void)work;
    embed_u16 reg_addr = Ad9238V.build_write_args.reg_addr;
    embed_u8 value = Ad9238V.build_write_args.value;
    embed_u8 *out = Ad9238V.build_write_args.out;
    embed_word cap = Ad9238V.build_write_args.cap;

    if (!out || cap < 3)
    {
        Ad9238V.n = 0;
        return;
    }
    embed_u8 hdr[2];
    Ad9238V.build_instruction_args.read = EMBED_FALSE;
    Ad9238V.build_instruction_args.reg_addr = reg_addr;
    Ad9238V.build_instruction_args.nbytes = 1;
    Ad9238V.build_instruction_args.out2 = hdr;
    protocore_ad9238_build_instruction(work);
    Ad9238V.build_instruction_args.out2 = EMBED_NULL;
    if (!Ad9238V.ok)
    {
        Ad9238V.n = 0;
        return;
    }
    out[0] = hdr[0];
    out[1] = hdr[1];
    out[2] = value;
    Ad9238V.n = 3;
}

void protocore_ad9238_build_read(const embed_u8 *work)
{
    (void)work;
    embed_u16 reg_addr = Ad9238V.build_read_args.reg_addr;
    embed_u8 *out = Ad9238V.build_read_args.out;
    embed_word cap = Ad9238V.build_read_args.cap;

    if (!out || cap < 2)
    {
        Ad9238V.n = 0;
        return;
    }
    embed_u8 hdr[2];
    Ad9238V.build_instruction_args.read = EMBED_TRUE;
    Ad9238V.build_instruction_args.reg_addr = reg_addr;
    Ad9238V.build_instruction_args.nbytes = 1;
    Ad9238V.build_instruction_args.out2 = hdr;
    protocore_ad9238_build_instruction(work);
    Ad9238V.build_instruction_args.out2 = EMBED_NULL;
    if (!Ad9238V.ok)
    {
        Ad9238V.n = 0;
        return;
    }
    out[0] = hdr[0];
    out[1] = hdr[1];
    Ad9238V.n = 2;
}

void protocore_ad9238_build_transfer(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = Ad9238V.build_transfer_args.out;
    embed_word cap = Ad9238V.build_transfer_args.cap;

    Ad9238V.build_write_args.reg_addr = (embed_u16)AD9238_REG_DEVICE_UPDATE;
    Ad9238V.build_write_args.value = 0x01;
    Ad9238V.build_write_args.out = out;
    Ad9238V.build_write_args.cap = cap;
    protocore_ad9238_build_write(work);
}

/** @brief The operands and the outcome. */
Ad9238Vars Ad9238V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_AD9238
