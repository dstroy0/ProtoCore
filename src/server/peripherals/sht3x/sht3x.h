// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sht3x.h
 * @brief Sensirion SHT3x temperature / humidity sensor codec (PROTOCORE_ENABLE_SHT3X).
 *
 * The SHT3x (SHT30 / SHT31 / SHT35) answers a single-shot measurement command with six bytes:
 * a 16-bit temperature word + its CRC-8, then a 16-bit humidity word + its CRC-8. The CRC is
 * the Sensirion CRC-8 (polynomial 0x31, init 0xFF, no reflection, no final XOR; the datasheet
 * check value is 0xBEEF -> 0x92). Raw ticks convert linearly:
 *   T[C]   = -45 + 175 * raw / 65535
 *   RH[%]  =       100 * raw / 65535
 *
 * To stay heap- and float-printf-free, the results are returned as signed integer milli-units
 * (milli-degrees C, milli-percent RH). The CRC check and the conversion are pure and
 * host-tested; only the command write / data read touches I2C.
 *
 * A cheap solder-and-bench-test breakout (GY-SHT31 etc.): read it, bridge the reading onto the
 * network as telemetry.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SHT3X_H
#define PROTOCORE_SHT3X_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SHT3X

EMBED_BEGIN_DECLS

// PROTOCORE_I2C_DEVICE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

#define SHT3X_CMD_SINGLE_HIGH 0x2400 ///< high repeatability, no clock stretching

#define SHT3X_CMD_SINGLE_MED 0x240B ///< medium repeatability

#define SHT3X_CMD_SINGLE_LOW 0x2416 ///< low repeatability

#define SHT3X_CMD_SOFT_RESET 0x30A2 ///< soft reset

#define SHT3X_CMD_READ_STATUS 0xF32D ///< read the status register

#define SHT3X_CMD_HEATER_ON 0x306D ///< enable the on-chip heater

#define SHT3X_CMD_HEATER_OFF 0x3066 ///< disable the on-chip heater

/** @brief What crc8 takes: data, len. */
typedef struct
{
    const embed_u8 *data;
    embed_word len;
} Sht3xCrc8Args;

/** @brief What temp_mc takes: raw. */
typedef struct
{
    embed_u16 raw;
} Sht3xTempMcArgs;

/** @brief What rh_mpct takes: raw. */
typedef struct
{
    embed_u16 raw;
} Sht3xRhMpctArgs;

/** @brief What parse takes: resp, temp_mc, rh_mpct. */
typedef struct
{
    const embed_u8 *resp; ///< 6 bytes.
    embed_i32 *temp_mc;
    embed_i32 *rh_mpct;
} Sht3xParseArgs;

/** @brief What begin takes: addr. */
typedef struct
{
    embed_u8 addr;
} Sht3xBeginArgs;

/** @brief What read takes: temp_mc, rh_mpct. */
typedef struct
{
    embed_i32 *temp_mc;
    embed_i32 *rh_mpct;
} Sht3xReadArgs;

/**
 * @brief Sensirion SHT3x temperature / humidity sensor codec (PROTOCORE_ENABLE_SHT3X). The SHT3x (SHT30 / SHT31 / ...
 *
 * A caller sets the members a call takes, invokes it through ::Sht3x with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Sht3x.crc8_args.data = ...;
 *   Sht3x.crc8_args.len = ...;
 *   Sht3x.crc8(work);
 *   // Result: Sht3x.crc
 * @endcode
 *
 * @var Sht3xVars::crc8_args
 *                            what crc8 takes: data, len
 * @var Sht3xVars::temp_mc_args
 *                               what temp_mc takes: raw
 * @var Sht3xVars::rh_mpct_args
 *                               what rh_mpct takes: raw
 * @var Sht3xVars::parse_args
 *                             what parse takes: resp, temp_mc, rh_mpct
 * @var Sht3xVars::begin_args
 *                             what begin takes: addr
 * @var Sht3xVars::read_args
 *                            what read takes: temp_mc, rh_mpct
 * @var Sht3xVars::ok
 *                     false if a CRC does not match (a corrupt read)
 * @var Sht3xVars::crc
 *                      what a call reports
 * @var Sht3xVars::milli
 *                        what a call reports
 * @var Sht3xNs::crc8
 *                     sensirion CRC-8 (poly 0x31, init 0xFF) over len bytes
 * @var Sht3xNs::temp_mc
 *                        convert a raw 16-bit temperature tick to milli-degrees Celsius
 * @var Sht3xNs::rh_mpct
 *                        convert a raw 16-bit humidity tick to milli-percent relative ...
 * @var Sht3xNs::parse
 *                      decode a six-byte single-shot response (T msb/lsb/crc, RH ...
 * @var Sht3xNs::begin
 *                      soft-reset the SHT3x at addr over I2C. true if it acknowledged
 * @var Sht3xNs::read
 *                     trigger a single-shot high-repeatability measurement, read + verify ...
 *
 * @c work is PROTOCORE_I2C_DEVICE_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    Sht3xCrc8Args crc8_args;
    Sht3xTempMcArgs temp_mc_args;
    Sht3xRhMpctArgs rh_mpct_args;
    Sht3xParseArgs parse_args;
    Sht3xBeginArgs begin_args;
    Sht3xReadArgs read_args;
    embed_bool ok;
    embed_u8 crc;
    embed_i32 milli;
} Sht3xVars;

/** @brief The operands and the outcome. */
extern Sht3xVars Sht3xV;

/** @brief The entries. */
typedef struct
{
    void (*const crc8)(const embed_u8 *work);
    void (*const temp_mc)(const embed_u8 *work);
    void (*const rh_mpct)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const read)(embed_u8 *work);
} Sht3xNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Sht3xV, or a region of the borrow at a fixed offset.
void protocore_sht3x_crc8(const embed_u8 *work);
void protocore_sht3x_temp_mc(const embed_u8 *work);
void protocore_sht3x_rh_mpct(const embed_u8 *work);
void protocore_sht3x_parse(const embed_u8 *work);
void protocore_sht3x_begin(embed_u8 *work);
void protocore_sht3x_read(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Sht3x.crc8(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const Sht3xNs Sht3x __attribute__((unused)) = {
    .crc8 = protocore_sht3x_crc8,
    .temp_mc = protocore_sht3x_temp_mc,
    .rh_mpct = protocore_sht3x_rh_mpct,
    .parse = protocore_sht3x_parse,
    .begin = protocore_sht3x_begin,
    .read = protocore_sht3x_read,
};

/**
 * @brief The PROTOCORE_I2C_DEVICE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_sht3x_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SHT3X

#endif // PROTOCORE_SHT3X_H
