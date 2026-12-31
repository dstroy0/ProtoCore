// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file crc.c
 * @brief The Rocksoft CRC model, and the catalogue presets. See crc.h.
 *
 * Bitwise, not table-driven: a 256-entry table per polynomial would cost more flash than the frames
 * are worth on this class of device, and every caller here checksums tens to hundreds of octets, not
 * megabytes. Nothing is held between calls - the running register is the caller's, carried on the
 * handle - so there is no storage member.
 */

#include "shared/crc/crc.h"

// --- Catalogue presets ------------------------------------------------------------------------
// Each carries its published check value: the CRC of the ASCII octets "123456789". test_crc asserts
// every one of them. Thus an incorrect parameter here fails the suite and not corrupting a codec.

const protocore_crc_params PROTOCORE_CRC8_SMBUS = {8, 0x07u, 0x00u, EMBED_FALSE, EMBED_FALSE, 0x00u};
const protocore_crc_params PROTOCORE_CRC8_MAXIM_DOW = {8, 0x31u, 0x00u, EMBED_TRUE, EMBED_TRUE, 0x00u};
const protocore_crc_params PROTOCORE_CRC8_NRSC5 = {8, 0x31u, 0xFFu, EMBED_FALSE, EMBED_FALSE, 0x00u};

const protocore_crc_params PROTOCORE_CRC16_ARC = {16, 0x8005u, 0x0000u, EMBED_TRUE, EMBED_TRUE, 0x0000u};
const protocore_crc_params PROTOCORE_CRC16_MODBUS = {16, 0x8005u, 0xFFFFu, EMBED_TRUE, EMBED_TRUE, 0x0000u};
const protocore_crc_params PROTOCORE_CRC16_IBM_3740 = {16, 0x1021u, 0xFFFFu, EMBED_FALSE, EMBED_FALSE, 0x0000u};
const protocore_crc_params PROTOCORE_CRC16_XMODEM = {16, 0x1021u, 0x0000u, EMBED_FALSE, EMBED_FALSE, 0x0000u};
const protocore_crc_params PROTOCORE_CRC16_KERMIT = {16, 0x1021u, 0x0000u, EMBED_TRUE, EMBED_TRUE, 0x0000u};
const protocore_crc_params PROTOCORE_CRC16_X25 = {16, 0x1021u, 0xFFFFu, EMBED_TRUE, EMBED_TRUE, 0xFFFFu};
const protocore_crc_params PROTOCORE_CRC16_DNP = {16, 0x3D65u, 0x0000u, EMBED_TRUE, EMBED_TRUE, 0xFFFFu};

const protocore_crc_params PROTOCORE_CRC24_OPENPGP = {24, 0x864CFBu, 0xB704CEu, EMBED_FALSE, EMBED_FALSE, 0x000000u};

const protocore_crc_params PROTOCORE_CRC32_ISO_HDLC = {32,         0x04C11DB7u, 0xFFFFFFFFu,
                                                       EMBED_TRUE, EMBED_TRUE,  0xFFFFFFFFu};
const protocore_crc_params PROTOCORE_CRC32_JAMCRC = {32, 0x04C11DB7u, 0xFFFFFFFFu, EMBED_TRUE, EMBED_TRUE, 0x00000000u};
const protocore_crc_params PROTOCORE_CRC32_BZIP2 = {32,          0x04C11DB7u, 0xFFFFFFFFu,
                                                    EMBED_FALSE, EMBED_FALSE, 0xFFFFFFFFu};

// Mask of width low bits. Width 32 is handled without a 32-bit shift, which is undefined.
static embed_u32 crc_mask(embed_u8 width)
{
    return (width >= 32) ? 0xFFFFFFFFu : ((1u << width) - 1u);
}

// Clamp a register width to the supported 8..32 range.
static embed_u8 crc_clamp_width(embed_u8 width)
{
    if (width < 8)
    {
        return 8;
    }
    if (width > 32)
    {
        return 32;
    }
    return width;
}

// Reverse the 8 bits of b.
static embed_u8 crc_rev8(embed_u8 b)
{
    b = (embed_u8)(((b & 0xF0u) >> 4) | ((b & 0x0Fu) << 4));
    b = (embed_u8)(((b & 0xCCu) >> 2) | ((b & 0x33u) << 2));
    b = (embed_u8)(((b & 0xAAu) >> 1) | ((b & 0x55u) << 1));
    return b;
}

// Reverse the low width bits of v.
static embed_u32 crc_revN(embed_u32 v, embed_u8 width)
{
    embed_u32 r = 0;
    for (embed_u8 i = 0; i < width; i++)
    {
        r = (r << 1) | (v & 1u);
        v >>= 1;
    }
    return r;
}

// The register value a start produces. Thus the three steps and the one-shot share one definition.
static embed_u32 crc_start(const protocore_crc_params *p)
{
    return p ? (p->init & crc_mask(p->width)) : 0u;
}

// Fold len octets at data into the running register crc.
static embed_u32 crc_fold(const protocore_crc_params *p, embed_u32 crc, const embed_u8 *data, embed_word len)
{
    if (!p || (!data && len))
    {
        return crc;
    }
    const embed_u8 width = crc_clamp_width(p->width);
    const embed_u32 m = crc_mask(width);
    const embed_u32 top = 1u << (width - 1);

    for (embed_word i = 0; i < len; i++)
    {
        embed_u8 b = p->refin ? crc_rev8(data[i]) : data[i];
        crc ^= ((embed_u32)b) << (width - 8);
        for (int k = 0; k < 8; k++)
        {
            crc = (crc & top) ? (((crc << 1) ^ p->poly) & m) : ((crc << 1) & m);
        }
    }
    return crc & m;
}

// Apply the output reflection and the final XOR.
static embed_u32 crc_finish(const protocore_crc_params *p, embed_u32 crc)
{
    if (!p)
    {
        return 0u;
    }
    const embed_u8 width = crc_clamp_width(p->width);
    const embed_u32 m = crc_mask(width);
    if (p->refout)
    {
        crc = crc_revN(crc & m, width);
    }
    return (crc ^ p->xorout) & m;
}

void protocore_crc_begin(const embed_u8 *work)
{
    (void)work;
    CrcV.value = crc_start(CrcV.args.params);
}

void protocore_crc_update(const embed_u8 *work)
{
    (void)work;
    CrcV.value = crc_fold(CrcV.args.params, CrcV.args.crc, CrcV.args.data, CrcV.args.len);
}

void protocore_crc_final(const embed_u8 *work)
{
    (void)work;
    CrcV.value = crc_finish(CrcV.args.params, CrcV.args.crc);
}

void protocore_crc_compute(const embed_u8 *work)
{
    (void)work;
    const protocore_crc_params *p = CrcV.args.params;
    CrcV.value = crc_finish(p, crc_fold(p, crc_start(p), CrcV.args.data, CrcV.args.len));
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
CrcVars CrcV;
