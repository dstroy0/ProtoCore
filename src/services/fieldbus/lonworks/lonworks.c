// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file lonworks.c
 * @brief LonWorks / LON-IP network-variable codec (see lonworks.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_LONWORKS

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/lonworks/lonworks.h"

EMBED_BEGIN_DECLS

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_lonworks_build_nv(const embed_u8 *work)
{
    (void)work;
    embed_u8 msg_code = LonworksV.build_nv_args.msg_code;
    embed_u16 selector = LonworksV.build_nv_args.selector;
    const embed_u8 *value = LonworksV.build_nv_args.value;
    embed_word value_len = LonworksV.build_nv_args.value_len;
    embed_u8 *out = LonworksV.build_nv_args.out;
    embed_word cap = LonworksV.build_nv_args.cap;

    if (!out || (value_len && !value) || selector > LON_NV_SELECTOR_MAX)
    {
        LonworksV.n = 0;
        return;
    }
    embed_word n = LON_NV_HDR_LEN + value_len;
    if (n > cap)
    {
        LonworksV.n = 0;
        return;
    }
    // Octet 0 is the message bit and the direction bit off msg_code, then selector bits 13..8;
    // octet 1 is selector bits 7..0.
    out[0] = (embed_u8)((msg_code & LON_NV_TYPE_MASK) | (embed_u8)(selector >> 8));
    out[1] = (embed_u8)selector;
    if (value_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + LON_NV_HDR_LEN, .src = value, .bytes = value_len);
    }
    LonworksV.n = n;
}

void protocore_lonworks_parse_nv(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *pdu = LonworksV.parse_nv_args.pdu;
    embed_word len = LonworksV.parse_nv_args.len;
    LonNv *out = LonworksV.parse_nv_args.out;

    if (!pdu || !out || len < LON_NV_HDR_LEN)
    {
        LonworksV.ok = EMBED_FALSE;
        return;
    }
    out->msg_code = (embed_u8)(pdu[0] & LON_NV_TYPE_MASK);
    out->selector = (embed_u16)(((embed_u16)(pdu[0] & LON_NV_SEL_HI_MASK) << 8) | pdu[1]);
    out->value = (len > LON_NV_HDR_LEN) ? (pdu + LON_NV_HDR_LEN) : EMBED_NULL;
    out->value_len = len - LON_NV_HDR_LEN;
    LonworksV.ok = EMBED_TRUE;
}

// The raw of 0 degrees Celsius, the temperature of the largest raw in tenths of a degree, and the raw of 100 %
#define SNVT_TEMP_ZERO 2740
#define SNVT_TEMP_MOST 62795
#define SNVT_SWITCH_MOST 200

void protocore_lonworks_snvt_temp_encode(const embed_u8 *work)
{
    (void)work;
    const embed_i32 tenths = LonworksV.snvt_temp_encode_args.tenths;
    embed_u8 *out = LonworksV.snvt_temp_encode_args.out;

    // SNVT_temp: tenths of a degree Celsius above -274, as an unsigned 16-bit big-endian.
    // Scaled value = 1 * 10^-1 * (raw - 2740), raw 0..65535.
    embed_u16 raw = 0u;
    if (tenths > SNVT_TEMP_MOST)
    {
        raw = 0xFFFFu;
    }
    else if (tenths > -SNVT_TEMP_ZERO)
    {
        raw = (embed_u16)(tenths + SNVT_TEMP_ZERO); // explicit cast: the two tests give 1..65535
    }
    out[0] = (embed_u8)(raw >> 8);
    out[1] = (embed_u8)raw;
}

void protocore_lonworks_snvt_temp_decode(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *in = LonworksV.snvt_temp_decode_args.in;

    embed_u16 v = (embed_u16)(((embed_u16)in[0] << 8) | in[1]);
    LonworksV.value = (embed_i32)v - SNVT_TEMP_ZERO; // explicit cast: 16 bits fit in 32
}

void protocore_lonworks_snvt_switch_encode(const embed_u8 *work)
{
    (void)work;
    const embed_i32 halves = LonworksV.snvt_switch_encode_args.halves;
    embed_u8 state = LonworksV.snvt_switch_encode_args.state;
    embed_u8 *out = LonworksV.snvt_switch_encode_args.out;

    // SNVT_switch: value is 0..200 in 0.5 % steps (0..100 %), state is 0 OFF / 1 ON / 0xFF EMBED_NULL.
    embed_u8 level = 0u;
    if (halves > SNVT_SWITCH_MOST)
    {
        level = SNVT_SWITCH_MOST;
    }
    else if (halves > 0)
    {
        level = (embed_u8)halves; // explicit cast: the two tests give 1..200
    }
    out[0] = level;
    out[1] = state;
}

void protocore_lonworks_snvt_switch_decode(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *in = LonworksV.snvt_switch_decode_args.in;
    embed_u8 *halves = LonworksV.snvt_switch_decode_args.halves;
    embed_u8 *state = LonworksV.snvt_switch_decode_args.state;

    if (halves)
    {
        *halves = in[0];
    }
    if (state)
    {
        *state = in[1];
    }
}

/** @brief The operands and the outcome. */
LonworksVars LonworksV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LONWORKS
