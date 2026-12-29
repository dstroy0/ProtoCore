// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pmbus.c
 * @brief PMBus 1.3 command set - implementation. See pmbus.h.
 *
 * The exponent in every PMBus encoding is a power of two. Thus each decode is a shift in one
 * direction or the other and never a divide. The intermediate is 64-bit because a mantissa scaled
 * to micro-units and then shifted up leaves the 32-bit range a positive exponent can reach.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_PMBUS

// A bus owner, through Smbus: every transaction below is an Smbus call. smbus.c refuses the same
// way. Thus PMBUS on a vendor with no bus master is not a configuration - it is two requirements
// that cannot both hold, and the failure belongs here and not three includes deep.
#if !PROTOCORE_HAS_BUS
#error "ProtoCore: PROTOCORE_ENABLE_PMBUS needs a bus master (an I2C master). Provide one in ports/<port>, or\
 turn the driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "server/peripherals/pmbus/pmbus.h"

#include "server/peripherals/smbus/smbus.h"

EMBED_BEGIN_DECLS

// Micro-units per unit: every value this returns is scaled by it.
#define PROTOCORE_PMBUS_MICRO 1000000

// A decoded value is refused past this, which is what an int32 of micro-units holds.
#define PROTOCORE_PMBUS_MAX_MICRO 2147483647LL
#define PROTOCORE_PMBUS_MIN_MICRO (-2147483647LL - 1)

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

// The entries that this file calls before their definitions.
static void pmbus_l11_exponent(const embed_u8 *work);
static void pmbus_l11_mantissa(const embed_u8 *work);
static void pmbus_linear11_micro(const embed_u8 *work);
static void pmbus_linear16_encode(const embed_u8 *work);
static void pmbus_linear16_micro(const embed_u8 *work);

static void pmbus_vout_mode_kind(const embed_u8 *work)
{
    (void)work;
    embed_u8 vout_mode = Pmbus.vout_mode_kind_args.vout_mode;

    Pmbus.kind = (embed_u8)((vout_mode >> 5) & 0x07u);
}

static void pmbus_vout_exponent(const embed_u8 *work)
{
    (void)work;
    embed_u8 vout_mode = Pmbus.vout_exponent_args.vout_mode;

    embed_u8 e = (embed_u8)(vout_mode & 0x1Fu);
    // Sign-extend from 5 bits: bit 4 set means the value is negative. (e ^ 0x10) - 0x10 maps 0..15 to 0..15 and 16..31
    // to -16..-1.
    // Explicit casts move the 5-bit field to a signed int, and narrow the result, which -16..15 holds within 8 bits
    Pmbus.exp = (embed_i8)((embed_i32)(e ^ 0x10u) - 0x10);
}

static void pmbus_l11_mantissa(const embed_u8 *work)
{
    (void)work;
    embed_u16 word = Pmbus.l11_mantissa_args.word;

    embed_u16 y = (embed_u16)(word & 0x07FFu);
    // Sign-extend from 11 bits: bit 10 set means the value is negative. (y ^ 0x400) - 0x400 maps 0..1023 to 0..1023 and
    // 1024..2047 to -1024..-1.
    // Explicit casts move the 11-bit field to a signed int, and narrow the result, which -1024..1023 holds in 16 bits
    Pmbus.mantissa = (embed_i16)((embed_i32)(y ^ 0x0400u) - 0x0400);
}

static void pmbus_l11_exponent(const embed_u8 *work)
{
    (void)work;
    embed_u16 word = Pmbus.l11_exponent_args.word;

    embed_u8 n = (embed_u8)((word >> 11) & 0x1Fu);
    // Sign-extend from 5 bits, as for the exponent of VOUT_MODE.
    // Explicit casts move the 5-bit field to a signed int, and narrow the result, which -16..15 holds within 8 bits
    Pmbus.exp = (embed_i8)((embed_i32)(n ^ 0x10u) - 0x10);
}

// Scale @p mantissa by 2^@p exponent into micro-units, refusing anything that leaves an int32.
static embed_i32 scale_micro(embed_i64 mantissa, embed_i8 exponent)
{
    embed_i64 v = mantissa * PROTOCORE_PMBUS_MICRO;
    if (exponent < 0)
    {
        embed_i32 sh = -(embed_i32)exponent;
        if (sh >= 63)
        {
            return 0;
        }
        v >>= sh;
    }
    else if (exponent > 0)
    {
        if (exponent >= 32)
        {
            return PROTOCORE_PMBUS_INVALID;
        }
        // Refuse and not wrap: the shift would carry the value out of the returned range.
        embed_i64 limit = PROTOCORE_PMBUS_MAX_MICRO >> exponent;
        if (v > limit || v < (PROTOCORE_PMBUS_MIN_MICRO >> exponent))
        {
            return PROTOCORE_PMBUS_INVALID;
        }
        v *= (embed_i64)1 << exponent; // a product: a shift of a negative value has no defined result
    }
    // A mantissa below zero has 11 bits. Thus only a value above zero can pass the range here.
    if (v > PROTOCORE_PMBUS_MAX_MICRO)
    {
        return PROTOCORE_PMBUS_INVALID;
    }
    return (embed_i32)v;
}

static void pmbus_linear11_micro(const embed_u8 *work)
{
    (void)work;
    embed_u16 word = Pmbus.linear11_micro_args.word;

    // Each half is captured before the other runs: both report through the one namespace. Thus
    // reading them in a single expression would read the second twice.
    Pmbus.l11_mantissa_args.word = word;
    pmbus_l11_mantissa(work);
    const embed_i16 m = Pmbus.mantissa;
    Pmbus.l11_exponent_args.word = word;
    pmbus_l11_exponent(work);
    const embed_i8 e = Pmbus.exp;
    Pmbus.micro = scale_micro((embed_i64)m, e);
}

// The mantissa @p micro takes at exponent @p n: micro / (10^6 * 2^n), the shift going whichever
// way the sign of @p n calls for.
static embed_i64 l11_mantissa_at(embed_i32 micro, embed_i32 n)
{
    if (n >= 0)
    {
        return (embed_i64)micro / ((embed_i64)PROTOCORE_PMBUS_MICRO << n);
    }
    // A product: a shift of a negative value has no defined result
    return (embed_i64)micro * ((embed_i64)1 << (-n)) / PROTOCORE_PMBUS_MICRO;
}

static void pmbus_linear11_encode(const embed_u8 *work)
{
    (void)work;
    embed_i32 micro = Pmbus.linear11_encode_args.micro;

    if (micro == 0)
    {
        Pmbus.word = 0;
        return;
    }
    // Take the exponent as low as it goes while the mantissa still fits its 11 signed bits, which
    // is what keeps the most significant bits of the value.
    embed_i32 n = 15;
    while (n > -16)
    {
        embed_i64 next = l11_mantissa_at(micro, n - 1);
        if (next > 1023 || next < -1024)
        {
            break;
        }
        n--;
    }
    // The loop keeps the mantissa in its 11 bits. It is 0 at the exponent where the loop starts.
    const embed_i64 y = l11_mantissa_at(micro, n);
    Pmbus.word = (embed_u16)((((embed_u32)n & 0x1Fu) << 11) | ((embed_u16)y & 0x07FFu));
}

static void pmbus_linear16_micro(const embed_u8 *work)
{
    (void)work;
    embed_u16 word = Pmbus.linear16_micro_args.word;
    embed_i8 exponent = Pmbus.linear16_micro_args.exponent;

    Pmbus.micro = scale_micro((embed_i64)word, exponent);
}

static void pmbus_linear16_encode(const embed_u8 *work)
{
    (void)work;
    embed_i32 micro = Pmbus.linear16_encode_args.micro;
    embed_i8 exponent = Pmbus.linear16_encode_args.exponent;

    if (micro <= 0)
    {
        Pmbus.word = 0;
        return;
    }
    embed_i64 v = (embed_i64)micro;
    // Undo the exponent the part applies, then take the value out of micro-units.
    if (exponent < 0)
    {
        embed_i32 sh = -(embed_i32)exponent;
        if (sh >= 40)
        {
            Pmbus.word = 0;
            return;
        }
        v <<= sh;
    }
    else if (exponent > 0)
    {
        v >>= exponent;
    }
    embed_i64 y = v / PROTOCORE_PMBUS_MICRO;
    // A value past 16 bits takes the top of the range.
    Pmbus.word = 0xFFFFu;
    if (y <= 0xFFFF)
    {
        // Explicit cast narrows y, which the test above holds within 16 bits
        Pmbus.word = (embed_u16)y;
    }
}

static void pmbus_direct_micro(const embed_u8 *work)
{
    (void)work;
    embed_u16 word = Pmbus.direct_micro_args.word;
    embed_i16 m = Pmbus.direct_micro_args.m;
    embed_i16 b = Pmbus.direct_micro_args.b;
    embed_i8 r = Pmbus.direct_micro_args.r;

    if (m == 0)
    {
        Pmbus.micro = PROTOCORE_PMBUS_INVALID;
        return;
    }
    // X = (Y * 10^-R - b) / m, carried in micro-units so the divide keeps its precision.
    embed_i64 v = (embed_i64)(embed_i16)word * PROTOCORE_PMBUS_MICRO;
    embed_i32 k = r;
    while (k > 0)
    {
        v /= 10;
        k--;
    }
    while (k < 0)
    {
        v *= 10;
        k++;
    }
    v -= (embed_i64)b * PROTOCORE_PMBUS_MICRO;
    v /= m;
    if (v > PROTOCORE_PMBUS_MAX_MICRO || v < PROTOCORE_PMBUS_MIN_MICRO)
    {
        Pmbus.micro = PROTOCORE_PMBUS_INVALID;
        return;
    }
    Pmbus.micro = (embed_i32)v;
}

#if PROTOCORE_HAS_BUS

static void pmbus_begin(const embed_u8 *work)
{
    (void)work;

    embed_bool smbus_ok = Smbus.begin(protocore_smbus_span());
    Pmbus.ok = smbus_ok;
}

static void pmbus_set_page(const embed_u8 *work)
{
    (void)work;
    embed_u8 addr = Pmbus.set_page_args.addr;
    embed_u8 page = Pmbus.set_page_args.page;

    embed_bool smbus_ok = Smbus.write_byte(protocore_smbus_span(), addr, PROTOCORE_PMBUS_PAGE, page);
    Pmbus.ok = smbus_ok;
}

static void pmbus_read_vout_mode(const embed_u8 *work)
{
    (void)work;
    embed_u8 addr = Pmbus.read_vout_mode_args.addr;
    embed_u8 *out = Pmbus.read_vout_mode_args.out;

    embed_bool smbus_ok = Smbus.read_byte(protocore_smbus_span(), addr, PROTOCORE_PMBUS_VOUT_MODE, out);
    Pmbus.ok = smbus_ok;
}

static void pmbus_read_linear11(const embed_u8 *work)
{
    (void)work;
    embed_u8 addr = Pmbus.read_linear11_args.addr;
    embed_u8 cmd = Pmbus.read_linear11_args.cmd;
    embed_i32 *micro = Pmbus.read_linear11_args.micro;

    if (micro == EMBED_NULL)
    {
        Pmbus.ok = EMBED_FALSE;
        return;
    }
    embed_u16 w = 0;
    embed_bool smbus_ok = Smbus.read_word(protocore_smbus_span(), addr, cmd, &w);
    if (!smbus_ok)
    {
        Pmbus.ok = EMBED_FALSE;
        return;
    }
    Pmbus.linear11_micro_args.word = w;
    pmbus_linear11_micro(work);
    *micro = Pmbus.micro;
    Pmbus.ok = *micro != PROTOCORE_PMBUS_INVALID;
}

static void pmbus_read_linear16(const embed_u8 *work)
{
    (void)work;
    embed_u8 addr = Pmbus.read_linear16_args.addr;
    embed_u8 cmd = Pmbus.read_linear16_args.cmd;
    embed_i8 exponent = Pmbus.read_linear16_args.exponent;
    embed_i32 *micro = Pmbus.read_linear16_args.micro;

    if (micro == EMBED_NULL)
    {
        Pmbus.ok = EMBED_FALSE;
        return;
    }
    embed_u16 w = 0;
    embed_bool smbus_ok = Smbus.read_word(protocore_smbus_span(), addr, cmd, &w);
    if (!smbus_ok)
    {
        Pmbus.ok = EMBED_FALSE;
        return;
    }
    Pmbus.linear16_micro_args.word = w;
    Pmbus.linear16_micro_args.exponent = exponent;
    pmbus_linear16_micro(work);
    *micro = Pmbus.micro;
    Pmbus.ok = *micro != PROTOCORE_PMBUS_INVALID;
}

static void pmbus_write_linear16(const embed_u8 *work)
{
    (void)work;
    embed_u8 addr = Pmbus.write_linear16_args.addr;
    embed_u8 cmd = Pmbus.write_linear16_args.cmd;
    embed_i8 exponent = Pmbus.write_linear16_args.exponent;
    embed_i32 micro = Pmbus.write_linear16_args.micro;

    Pmbus.linear16_encode_args.micro = micro;
    Pmbus.linear16_encode_args.exponent = exponent;
    pmbus_linear16_encode(work);
    embed_bool smbus_ok = Smbus.write_word(protocore_smbus_span(), addr, cmd, Pmbus.word);
    Pmbus.ok = smbus_ok;
}

static void pmbus_status_byte(const embed_u8 *work)
{
    (void)work;
    embed_u8 addr = Pmbus.status_byte_args.addr;
    embed_u8 *out = Pmbus.status_byte_args.out;

    embed_bool smbus_ok = Smbus.read_byte(protocore_smbus_span(), addr, PROTOCORE_PMBUS_STATUS_BYTE, out);
    Pmbus.ok = smbus_ok;
}

static void pmbus_status_word(const embed_u8 *work)
{
    (void)work;
    embed_u8 addr = Pmbus.status_word_args.addr;
    embed_u16 *out = Pmbus.status_word_args.out;

    embed_bool smbus_ok = Smbus.read_word(protocore_smbus_span(), addr, PROTOCORE_PMBUS_STATUS_WORD, out);
    Pmbus.ok = smbus_ok;
}

static void pmbus_clear_faults(const embed_u8 *work)
{
    (void)work;
    embed_u8 addr = Pmbus.clear_faults_args.addr;

    embed_bool smbus_ok = Smbus.send_byte(protocore_smbus_span(), addr, PROTOCORE_PMBUS_CLEAR_FAULTS);
    Pmbus.ok = smbus_ok;
}

static void pmbus_read_mfr_string(const embed_u8 *work)
{
    (void)work;
    embed_u8 addr = Pmbus.read_mfr_string_args.addr;
    embed_u8 cmd = Pmbus.read_mfr_string_args.cmd;
    embed_u8 *out = Pmbus.read_mfr_string_args.out;
    embed_word cap = Pmbus.read_mfr_string_args.cap;
    embed_word *len = Pmbus.read_mfr_string_args.len;

    embed_bool smbus_ok = Smbus.read_block(protocore_smbus_span(), addr, cmd, out, cap, len);
    Pmbus.ok = smbus_ok;
}

#endif // PROTOCORE_HAS_BUS

PmbusNs Pmbus = {.vout_mode_kind = pmbus_vout_mode_kind,
                 .vout_exponent = pmbus_vout_exponent,
                 .l11_mantissa = pmbus_l11_mantissa,
                 .l11_exponent = pmbus_l11_exponent,
                 .linear11_micro = pmbus_linear11_micro,
                 .linear11_encode = pmbus_linear11_encode,
                 .linear16_micro = pmbus_linear16_micro,
                 .linear16_encode = pmbus_linear16_encode,
                 .direct_micro = pmbus_direct_micro,
                 .begin = pmbus_begin,
                 .set_page = pmbus_set_page,
                 .read_vout_mode = pmbus_read_vout_mode,
                 .read_linear11 = pmbus_read_linear11,
                 .read_linear16 = pmbus_read_linear16,
                 .write_linear16 = pmbus_write_linear16,
                 .status_byte = pmbus_status_byte,
                 .status_word = pmbus_status_word,
                 .clear_faults = pmbus_clear_faults,
                 .read_mfr_string = pmbus_read_mfr_string};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PMBUS
