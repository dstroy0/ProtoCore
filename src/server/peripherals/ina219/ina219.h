// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ina219.h
 * @brief TI INA219 high-side current / power monitor codec (PROTOCORE_ENABLE_INA219).
 *
 * The INA219 measures the voltage across a shunt resistor (LSB 10 uV) and the bus voltage (LSB
 * 4 mV, in the upper 13 bits of its register), and - once a calibration value derived from the
 * shunt resistance and a chosen current LSB is programmed - reports current and power directly.
 * From those you get how much current and power a circuit draws.
 *
 * This codec is pure and host-tested: ::protocore_ina219_bus_mv / ::protocore_ina219_shunt_uv decode the voltage
 * registers, ::protocore_ina219_calibration computes the calibration register, and ::protocore_ina219_current_ua /
 * ::protocore_ina219_power_uw scale the raw current / power registers by the current LSB. On an ESP32 the
 * binding programs the calibration + config and reads the registers over I2C (Wire); only that
 * touches hardware.
 *
 * A cheap solder-and-bench-test breakout: put it in series with a load and watch the current.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_INA219_H
#define PROTOCORE_INA219_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_INA219

EMBED_BEGIN_DECLS

// PROTOCORE_I2C_DEVICE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

#define INA219_REG_CONFIG 0x00 ///< configuration

#define INA219_REG_SHUNT 0x01 ///< shunt voltage

#define INA219_REG_BUS 0x02 ///< bus voltage

#define INA219_REG_POWER 0x03 ///< power

#define INA219_REG_CURRENT 0x04 ///< current

#define INA219_REG_CALIBRATION 0x05 ///< calibration

/** @brief What bus_mv takes: raw. */
typedef struct
{
    embed_u16 raw;
} Ina219BusMvArgs;

/** @brief What shunt_uv takes: raw. */
typedef struct
{
    embed_i16 raw;
} Ina219ShuntUvArgs;

/** @brief What calibration takes: current_lsb_ua, shunt_mohm. */
typedef struct
{
    embed_u32 current_lsb_ua;
    embed_u32 shunt_mohm;
} Ina219CalibrationArgs;

/** @brief What current_ua takes: raw, current_lsb_ua. */
typedef struct
{
    embed_i16 raw;
    embed_u32 current_lsb_ua;
} Ina219CurrentUaArgs;

/** @brief What power_uw takes: raw, current_lsb_ua. */
typedef struct
{
    embed_i16 raw;
    embed_u32 current_lsb_ua;
} Ina219PowerUwArgs;

/** @brief What begin takes: addr, current_lsb_ua, shunt_mohm. */
typedef struct
{
    embed_u8 addr;
    embed_u32 current_lsb_ua;
    embed_u32 shunt_mohm;
} Ina219BeginArgs;

/** @brief What read_bus_mv takes: millivolts. */
typedef struct
{
    embed_i32 *millivolts;
} Ina219ReadBusMvArgs;

/** @brief What read_shunt_uv takes: microvolts. */
typedef struct
{
    embed_i32 *microvolts;
} Ina219ReadShuntUvArgs;

/** @brief What read_current_ua takes: microamps. */
typedef struct
{
    embed_i32 *microamps;
} Ina219ReadCurrentUaArgs;

/** @brief What read_power_uw takes: microwatts. */
typedef struct
{
    embed_i32 *microwatts;
} Ina219ReadPowerUwArgs;

/**
 * @brief TI INA219 high-side current / power monitor codec (PROTOCORE_ENABLE_INA219).
 *
 * A caller sets the members a call takes, invokes it through ::Ina219 with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Ina219.bus_mv_args.raw = ...;
 *   Ina219.bus_mv(work);
 *   // Result: Ina219.value
 * @endcode
 *
 * @var Ina219Vars::bus_mv_args
 *                               what bus_mv takes: raw
 * @var Ina219Vars::shunt_uv_args
 *                                 what shunt_uv takes: raw
 * @var Ina219Vars::calibration_args
 *                                    what calibration takes: current_lsb_ua, shunt_mohm
 * @var Ina219Vars::current_ua_args
 *                                   what current_ua takes: raw, current_lsb_ua
 * @var Ina219Vars::power_uw_args
 *                                 what power_uw takes: raw, current_lsb_ua
 * @var Ina219Vars::begin_args
 *                              what begin takes: addr, current_lsb_ua, shunt_mohm
 * @var Ina219Vars::read_bus_mv_args
 *                                    what read_bus_mv takes: millivolts
 * @var Ina219Vars::read_shunt_uv_args
 *                                      what read_shunt_uv takes: microvolts
 * @var Ina219Vars::read_current_ua_args
 *                                        what read_current_ua takes: microamps
 * @var Ina219Vars::read_power_uw_args
 *                                      what read_power_uw takes: microwatts
 * @var Ina219Vars::ok
 *                      a call's true/false outcome
 * @var Ina219Vars::value
 *                         the value a call reports
 * @var Ina219Vars::cal
 *                       what a call reports
 * @var Ina219Ns::bus_mv
 *                        decode the bus-voltage register to millivolts (value is bits ...
 * @var Ina219Ns::shunt_uv
 *                          decode the shunt-voltage register to microvolts (signed, LSB 10 uV)
 * @var Ina219Ns::calibration
 *                             compute the calibration register from the current LSB (microamps ...
 * @var Ina219Ns::current_ua
 *                            scale the raw current register to microamps (raw * current_lsb_ua)
 * @var Ina219Ns::power_uw
 *                          scale the raw power register to microwatts (power LSB is 20 * ...
 * @var Ina219Ns::begin
 *                       program the INA219 at addr: write the calibration for ...
 * @var Ina219Ns::read_bus_mv
 *                             read the bus voltage into millivolts. false on I2C error
 * @var Ina219Ns::read_shunt_uv
 *                               read the shunt voltage into microvolts. false on I2C error
 * @var Ina219Ns::read_current_ua
 *                                 read the current into microamps (needs the calibration set by ...
 * @var Ina219Ns::read_power_uw
 *                               read the power into microwatts (needs the calibration set by ...
 *
 * @c work is PROTOCORE_I2C_DEVICE_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    Ina219BusMvArgs bus_mv_args;
    Ina219ShuntUvArgs shunt_uv_args;
    Ina219CalibrationArgs calibration_args;
    Ina219CurrentUaArgs current_ua_args;
    Ina219PowerUwArgs power_uw_args;
    Ina219BeginArgs begin_args;
    Ina219ReadBusMvArgs read_bus_mv_args;
    Ina219ReadShuntUvArgs read_shunt_uv_args;
    Ina219ReadCurrentUaArgs read_current_ua_args;
    Ina219ReadPowerUwArgs read_power_uw_args;
    embed_bool ok;
    embed_i32 value;
    embed_u16 cal;
} Ina219Vars;

/** @brief The operands and the outcome. */
extern Ina219Vars Ina219V;

/** @brief The entries. */
typedef struct
{
    void (*const bus_mv)(const embed_u8 *work);
    void (*const shunt_uv)(const embed_u8 *work);
    void (*const calibration)(const embed_u8 *work);
    void (*const current_ua)(const embed_u8 *work);
    void (*const power_uw)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const read_bus_mv)(embed_u8 *work);
    void (*const read_shunt_uv)(embed_u8 *work);
    void (*const read_current_ua)(embed_u8 *work);
    void (*const read_power_uw)(embed_u8 *work);
} Ina219Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Ina219V, or a region of the borrow at a fixed offset.
void protocore_ina219_bus_mv(const embed_u8 *work);
void protocore_ina219_shunt_uv(const embed_u8 *work);
void protocore_ina219_calibration(const embed_u8 *work);
void protocore_ina219_current_ua(const embed_u8 *work);
void protocore_ina219_power_uw(const embed_u8 *work);
void protocore_ina219_begin(embed_u8 *work);
void protocore_ina219_read_bus_mv(embed_u8 *work);
void protocore_ina219_read_shunt_uv(embed_u8 *work);
void protocore_ina219_read_current_ua(embed_u8 *work);
void protocore_ina219_read_power_uw(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Ina219.bus_mv(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const Ina219Ns Ina219 __attribute__((unused)) = {
    .bus_mv = protocore_ina219_bus_mv,
    .shunt_uv = protocore_ina219_shunt_uv,
    .calibration = protocore_ina219_calibration,
    .current_ua = protocore_ina219_current_ua,
    .power_uw = protocore_ina219_power_uw,
    .begin = protocore_ina219_begin,
    .read_bus_mv = protocore_ina219_read_bus_mv,
    .read_shunt_uv = protocore_ina219_read_shunt_uv,
    .read_current_ua = protocore_ina219_read_current_ua,
    .read_power_uw = protocore_ina219_read_power_uw,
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
embed_u8 *protocore_ina219_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_INA219

#endif // PROTOCORE_INA219_H
