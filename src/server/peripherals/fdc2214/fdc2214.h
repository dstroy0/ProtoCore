// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file fdc2214.h
 * @brief TI FDC2114/2214 capacitance-to-digital field-sensing codec (PROTOCORE_ENABLE_FDC2214).
 *
 * The FDC2x14 measures the resonant frequency of an external LC tank; a capacitance shift (a finger
 * near the electrode, a liquid rising past it, a material change) moves that frequency. Thus watching the
 * 28-bit conversion result gives proximity / level / material sensing without contact. Each channel's
 * result is two 16-bit registers - a DATA MSB register whose top 4 bits are error flags and low 12 bits
 * are the data MSB, and a DATA LSB register - which combine into the 28-bit reading. `f_sensor =
 * data / 2^28 * f_ref`.
 *
 * This codec is pure and host-tested: ::protocore_fdc2214_data combines the register pair, ::protocore_fdc2214_error
 * pulls the flags, ::protocore_fdc2214_sensor_freq_hz scales to frequency, and ::protocore_fdc2214_build_config emits a
 * single-channel continuous-conversion bring-up as `(reg, msb, lsb)` triples. On an ESP32 the binding
 * replays that config and reads the channel over I2C (Wire); only that touches hardware. Bridge the
 * readings northbound like any sensor.
 */

#ifndef PROTOCORE_FDC2214_H
#define PROTOCORE_FDC2214_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_FDC2214

EMBED_BEGIN_DECLS

// PROTOCORE_I2C_DEVICE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

#define FDC2214_REG_DATA_CH0_MSB 0x00

#define FDC2214_REG_DATA_CH0_LSB 0x01

#define FDC2214_REG_RCOUNT_CH0 0x08

#define FDC2214_REG_SETTLECOUNT_CH0 0x10

#define FDC2214_REG_CLOCK_DIVIDERS_CH0 0x14

#define FDC2214_REG_STATUS 0x18

#define FDC2214_REG_ERROR_CONFIG 0x19

#define FDC2214_REG_CONFIG 0x1A

#define FDC2214_REG_MUX_CONFIG 0x1B

#define FDC2214_REG_DRIVE_CURRENT_CH0 0x1E

#define FDC2214_REG_MANUFACTURER_ID 0x7E

#define FDC2214_REG_DEVICE_ID 0x7F

#define FDC2214_MANUFACTURER_ID 0x5449 ///< "TI".

#define FDC2214_DEVICE_ID 0x3055 ///< FDC2214 (the 12-bit FDC2114 reads 0x3054).

#define FDC2214_CONFIG_MAX 21

/** @brief What data takes: msb_reg, lsb_reg. */
typedef struct
{
    embed_u16 msb_reg;
    embed_u16 lsb_reg;
} Fdc2214DataArgs;

/** @brief What error takes: msb_reg. */
typedef struct
{
    embed_u16 msb_reg;
} Fdc2214ErrorArgs;

/** @brief What sensor_freq_hz takes: data28, fref_hz. */
typedef struct
{
    embed_u32 data28;
    embed_u32 fref_hz;
} Fdc2214SensorFreqHzArgs;

/** @brief What build_config takes: buf, cap, rcount, settlecount. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u16 rcount;
    embed_u16 settlecount;
} Fdc2214BuildConfigArgs;

/** @brief What begin takes: addr, rcount, settlecount. */
typedef struct
{
    embed_u8 addr;
    embed_u16 rcount;
    embed_u16 settlecount;
} Fdc2214BeginArgs;

/** @brief What read_ch0 takes: out. */
typedef struct
{
    embed_u32 *out;
} Fdc2214ReadCh0Args;

/**
 * @brief TI FDC2114/2214 capacitance-to-digital field-sensing codec (PROTOCORE_ENABLE_FDC2214).
 *
 * A caller sets the members a call takes, invokes it through ::Fdc2214 with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Fdc2214.data_args.msb_reg = ...;
 *   Fdc2214.data_args.lsb_reg = ...;
 *   Fdc2214.data(work);
 *   // Result: Fdc2214.value
 * @endcode
 *
 * @var Fdc2214Vars::data_args
 *                              what data takes: msb_reg, lsb_reg
 * @var Fdc2214Vars::error_args
 *                               what error takes: msb_reg
 * @var Fdc2214Vars::sensor_freq_hz_args
 *                                        what sensor_freq_hz takes: data28, fref_hz
 * @var Fdc2214Vars::build_config_args
 *                                      what build_config takes: buf, cap, rcount, settlecount
 * @var Fdc2214Vars::begin_args
 *                               what begin takes: addr, rcount, settlecount
 * @var Fdc2214Vars::read_ch0_args
 *                                  what read_ch0 takes: out
 * @var Fdc2214Vars::ok
 *                       a call's true/false outcome
 * @var Fdc2214Vars::value
 *                          the value a call reports
 * @var Fdc2214Vars::flags
 *                          what a call reports
 * @var Fdc2214Vars::hz
 *                       what a call reports
 * @var Fdc2214Vars::n
 *                      bytes written (7 * 3 = 21), or 0 if cap < FDC2214_CONFIG_MAX
 * @var Fdc2214Ns::data
 *                       combine a DATA MSB register (low 12 bits) and DATA LSB register ...
 * @var Fdc2214Ns::error
 *                        the 4 error flags from the top of a DATA MSB register (bits 15:12)
 * @var Fdc2214Ns::sensor_freq_hz
 *                                 sensor frequency in Hz for a 28-bit result against a reference ...
 * @var Fdc2214Ns::build_config
 *                               emit a single-channel (CH0) continuous-conversion bring-up as ...
 * @var Fdc2214Ns::begin
 *                        verify the device id and apply the CH0 config at addr. true if ...
 * @var Fdc2214Ns::read_ch0
 *                           read channel 0's 28-bit conversion result into out. false on I2C ...
 *
 * @c work is PROTOCORE_I2C_DEVICE_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    Fdc2214DataArgs data_args;
    Fdc2214ErrorArgs error_args;
    Fdc2214SensorFreqHzArgs sensor_freq_hz_args;
    Fdc2214BuildConfigArgs build_config_args;
    Fdc2214BeginArgs begin_args;
    Fdc2214ReadCh0Args read_ch0_args;
    embed_bool ok;
    embed_u32 value;
    embed_u8 flags;
    embed_u64 hz;
    embed_word n;
} Fdc2214Vars;

/** @brief The operands and the outcome. */
extern Fdc2214Vars Fdc2214V;

/** @brief The entries. */
typedef struct
{
    void (*const data)(const embed_u8 *work);
    void (*const error)(const embed_u8 *work);
    void (*const sensor_freq_hz)(const embed_u8 *work);
    void (*const build_config)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const read_ch0)(embed_u8 *work);
} Fdc2214Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Fdc2214V, or a region of the borrow at a fixed offset.
void protocore_fdc2214_data(const embed_u8 *work);
void protocore_fdc2214_error(const embed_u8 *work);
void protocore_fdc2214_sensor_freq_hz(const embed_u8 *work);
void protocore_fdc2214_build_config(const embed_u8 *work);
void protocore_fdc2214_begin(embed_u8 *work);
void protocore_fdc2214_read_ch0(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Fdc2214.data(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const Fdc2214Ns Fdc2214 __attribute__((unused)) = {
    .data = protocore_fdc2214_data,
    .error = protocore_fdc2214_error,
    .sensor_freq_hz = protocore_fdc2214_sensor_freq_hz,
    .build_config = protocore_fdc2214_build_config,
    .begin = protocore_fdc2214_begin,
    .read_ch0 = protocore_fdc2214_read_ch0,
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
embed_u8 *protocore_fdc2214_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FDC2214

#endif // PROTOCORE_FDC2214_H
