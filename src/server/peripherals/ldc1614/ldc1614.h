// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ldc1614.h
 * @brief TI LDC1614 inductance-to-digital field-sensing codec (PROTOCORE_ENABLE_LDC1614).
 *
 * The LDC1614 measures the resonant frequency of an external LC tank driven by a coil; a nearby
 * conductor changes the coil's effective inductance (eddy currents), moving that frequency - so the
 * 28-bit conversion result tracks metal proximity, displacement, and EM-field perturbation without
 * contact. It shares TI's FDC/LDC register architecture: each channel's result is a DATA MSB register
 * (top 4 bits error flags, low 12 bits data MSB) plus a DATA LSB register, combining into 28 bits, with
 * `f_sensor = data / 2^28 * f_ref` and `L = 1 / (C * (2*pi*f)^2)` derived by the app from the tank C.
 *
 * This codec is pure and host-tested: ::protocore_ldc1614_data combines the register pair, ::protocore_ldc1614_error
 * pulls the flags, ::protocore_ldc1614_sensor_freq_hz scales to frequency, and ::protocore_ldc1614_build_config emits a
 * single-channel bring-up. On an ESP32 the binding replays that config and reads the channel over I2C;
 * only that touches hardware. Bridge the readings northbound like any sensor.
 */

#ifndef PROTOCORE_LDC1614_H
#define PROTOCORE_LDC1614_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_LDC1614

EMBED_BEGIN_DECLS

// PROTOCORE_I2C_DEVICE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

#define LDC1614_REG_DATA_CH0_MSB 0x00

#define LDC1614_REG_DATA_CH0_LSB 0x01

#define LDC1614_REG_RCOUNT_CH0 0x08

#define LDC1614_REG_SETTLECOUNT_CH0 0x10

#define LDC1614_REG_CLOCK_DIVIDERS_CH0 0x14

#define LDC1614_REG_STATUS 0x18

#define LDC1614_REG_ERROR_CONFIG 0x19

#define LDC1614_REG_CONFIG 0x1A

#define LDC1614_REG_MUX_CONFIG 0x1B

#define LDC1614_REG_DRIVE_CURRENT_CH0 0x1E

#define LDC1614_REG_MANUFACTURER_ID 0x7E

#define LDC1614_REG_DEVICE_ID 0x7F

#define LDC1614_MANUFACTURER_ID 0x5449 ///< "TI".

#define LDC1614_DEVICE_ID 0x3055 ///< LDC1614 / LDC1612.

#define LDC1614_CONFIG_MAX 21

/** @brief What data takes: msb_reg, lsb_reg. */
typedef struct
{
    embed_u16 msb_reg;
    embed_u16 lsb_reg;
} Ldc1614DataArgs;

/** @brief What error takes: msb_reg. */
typedef struct
{
    embed_u16 msb_reg;
} Ldc1614ErrorArgs;

/** @brief What sensor_freq_hz takes: data28, fref_hz. */
typedef struct
{
    embed_u32 data28;
    embed_u32 fref_hz;
} Ldc1614SensorFreqHzArgs;

/** @brief What build_config takes: buf, cap, rcount, settlecount. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u16 rcount;
    embed_u16 settlecount;
} Ldc1614BuildConfigArgs;

/** @brief What begin takes: addr, rcount, settlecount. */
typedef struct
{
    embed_u8 addr;
    embed_u16 rcount;
    embed_u16 settlecount;
} Ldc1614BeginArgs;

/** @brief What read_ch0 takes: out. */
typedef struct
{
    embed_u32 *out;
} Ldc1614ReadCh0Args;

/**
 * @brief TI LDC1614 inductance-to-digital field-sensing codec (PROTOCORE_ENABLE_LDC1614).
 *
 * A caller sets the members a call takes, invokes it through ::Ldc1614 with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Ldc1614.data_args.msb_reg = ...;
 *   Ldc1614.data_args.lsb_reg = ...;
 *   Ldc1614.data(work);
 *   // Result: Ldc1614.value
 * @endcode
 *
 * @var Ldc1614Vars::data_args
 *                              what data takes: msb_reg, lsb_reg
 * @var Ldc1614Vars::error_args
 *                               what error takes: msb_reg
 * @var Ldc1614Vars::sensor_freq_hz_args
 *                                        what sensor_freq_hz takes: data28, fref_hz
 * @var Ldc1614Vars::build_config_args
 *                                      what build_config takes: buf, cap, rcount, settlecount
 * @var Ldc1614Vars::begin_args
 *                               what begin takes: addr, rcount, settlecount
 * @var Ldc1614Vars::read_ch0_args
 *                                  what read_ch0 takes: out
 * @var Ldc1614Vars::ok
 *                       a call's true/false outcome
 * @var Ldc1614Vars::value
 *                          the value a call reports
 * @var Ldc1614Vars::flags
 *                          what a call reports
 * @var Ldc1614Vars::hz
 *                       what a call reports
 * @var Ldc1614Vars::n
 *                      bytes written (7 * 3 = 21), or 0 if cap < LDC1614_CONFIG_MAX
 * @var Ldc1614Ns::data
 *                       combine a DATA MSB register (low 12 bits) and DATA LSB register ...
 * @var Ldc1614Ns::error
 *                        the 4 error flags from the top of a DATA MSB register (bits 15:12)
 * @var Ldc1614Ns::sensor_freq_hz
 *                                 sensor frequency in Hz for a 28-bit result against a reference ...
 * @var Ldc1614Ns::build_config
 *                               emit a single-channel (CH0) continuous-conversion bring-up as ...
 * @var Ldc1614Ns::begin
 *                        verify the device id and apply the CH0 config at addr. true if ...
 * @var Ldc1614Ns::read_ch0
 *                           read channel 0's 28-bit conversion result into out. false on I2C ...
 *
 * @c work is PROTOCORE_I2C_DEVICE_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    Ldc1614DataArgs data_args;
    Ldc1614ErrorArgs error_args;
    Ldc1614SensorFreqHzArgs sensor_freq_hz_args;
    Ldc1614BuildConfigArgs build_config_args;
    Ldc1614BeginArgs begin_args;
    Ldc1614ReadCh0Args read_ch0_args;
    embed_bool ok;
    embed_u32 value;
    embed_u8 flags;
    embed_u64 hz;
    embed_word n;
} Ldc1614Vars;

/** @brief The operands and the outcome. */
extern Ldc1614Vars Ldc1614V;

/** @brief The entries. */
typedef struct
{
    void (*const data)(const embed_u8 *work);
    void (*const error)(const embed_u8 *work);
    void (*const sensor_freq_hz)(const embed_u8 *work);
    void (*const build_config)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const read_ch0)(embed_u8 *work);
} Ldc1614Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Ldc1614V, or a region of the borrow at a fixed offset.
void protocore_ldc1614_data(const embed_u8 *work);
void protocore_ldc1614_error(const embed_u8 *work);
void protocore_ldc1614_sensor_freq_hz(const embed_u8 *work);
void protocore_ldc1614_build_config(const embed_u8 *work);
void protocore_ldc1614_begin(embed_u8 *work);
void protocore_ldc1614_read_ch0(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Ldc1614.data(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const Ldc1614Ns Ldc1614 __attribute__((unused)) = {
    .data = protocore_ldc1614_data,
    .error = protocore_ldc1614_error,
    .sensor_freq_hz = protocore_ldc1614_sensor_freq_hz,
    .build_config = protocore_ldc1614_build_config,
    .begin = protocore_ldc1614_begin,
    .read_ch0 = protocore_ldc1614_read_ch0,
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
embed_u8 *protocore_ldc1614_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LDC1614

#endif // PROTOCORE_LDC1614_H
