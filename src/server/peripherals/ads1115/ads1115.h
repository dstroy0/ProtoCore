// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ads1115.h
 * @brief TI ADS1115 16-bit ADC codec (PROTOCORE_ENABLE_ADS1115).
 *
 * The ADS1115 is a 4-channel 16-bit analog-to-digital converter on the I2C bus with a
 * programmable-gain amplifier - far more resolution and range control than the ESP32's own ADC.
 * A reading is a 16-bit config-register write (start, channel, gain, mode, data rate) followed
 * by a 16-bit read of the conversion register. The signed result scales to a voltage by the
 * selected gain's full-scale range.
 *
 * This codec is pure and host-tested: ::protocore_ads1115_config_single builds the config word for a
 * single-shot single-ended reading, and ::protocore_ads1115_raw_to_uv converts the signed sample to
 * microvolts. On an ESP32 the binding writes the config, waits for the conversion, and reads it
 * back over I2C (Wire); only that touches hardware.
 *
 * A cheap solder-and-bench-test breakout: measure a battery, a potentiometer, or an analog
 * sensor and bridge the reading onto the network.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_ADS1115_H
#define PROTOCORE_ADS1115_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_ADS1115

EMBED_BEGIN_DECLS

// PROTOCORE_I2C_DEVICE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

#define ADS1115_REG_CONVERSION 0x00 ///< conversion result register

#define ADS1115_REG_CONFIG 0x01 ///< configuration register

#define ADS1115_GAIN_TWOTHIRDS 0 ///< +/- 6.144 V

#define ADS1115_GAIN_1 1 ///< +/- 4.096 V

#define ADS1115_GAIN_2 2 ///< +/- 2.048 V (default)

#define ADS1115_GAIN_4 3 ///< +/- 1.024 V

#define ADS1115_GAIN_8 4 ///< +/- 0.512 V

#define ADS1115_GAIN_16 5 ///< +/- 0.256 V

#define ADS1115_DR_8 0 ///< 8 SPS

#define ADS1115_DR_16 1 ///< 16 SPS

#define ADS1115_DR_32 2 ///< 32 SPS

#define ADS1115_DR_64 3 ///< 64 SPS

#define ADS1115_DR_128 4 ///< 128 SPS (default)

#define ADS1115_DR_250 5 ///< 250 SPS

#define ADS1115_DR_475 6 ///< 475 SPS

#define ADS1115_DR_860 7 ///< 860 SPS

/** @brief What config_single takes: channel, gain, dr. */
typedef struct
{
    embed_u8 channel;
    embed_u8 gain;
    embed_u8 dr;
} Ads1115ConfigSingleArgs;

/** @brief What raw_to_uv takes: raw, gain. */
typedef struct
{
    embed_i16 raw;
    embed_u8 gain;
} Ads1115RawToUvArgs;

/** @brief What begin takes: addr. */
typedef struct
{
    embed_u8 addr;
} Ads1115BeginArgs;

/** @brief What read_raw takes: channel, gain, raw. */
typedef struct
{
    embed_u8 channel;
    embed_u8 gain;
    embed_i16 *raw;
} Ads1115ReadRawArgs;

/** @brief What read_uv takes: channel, gain, microvolts. */
typedef struct
{
    embed_u8 channel;
    embed_u8 gain;
    embed_i32 *microvolts;
} Ads1115ReadUvArgs;

/**
 * @brief TI ADS1115 16-bit ADC codec (PROTOCORE_ENABLE_ADS1115). The ADS1115 is a 4-channel 16-bit analog-to-digital
 * ...
 *
 * A caller sets the members a call takes, invokes it through ::Ads1115 with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Ads1115.config_single_args.channel = ...;
 *   Ads1115.config_single_args.gain = ...;
 *   Ads1115.config_single_args.dr = ...;
 *   Ads1115.config_single(work);
 *   // Result: Ads1115.word
 * @endcode
 *
 * @var Ads1115Vars::config_single_args
 *                                       what config_single takes: channel, gain, dr
 * @var Ads1115Vars::raw_to_uv_args
 *                                   what raw_to_uv takes: raw, gain
 * @var Ads1115Vars::begin_args
 *                               what begin takes: addr
 * @var Ads1115Vars::read_raw_args
 *                                  what read_raw takes: channel, gain, raw
 * @var Ads1115Vars::read_uv_args
 *                                 what read_uv takes: channel, gain, microvolts
 * @var Ads1115Vars::ok
 *                       a call's true/false outcome
 * @var Ads1115Vars::word
 *                         what a call reports
 * @var Ads1115Vars::uv
 *                       what a call reports
 * @var Ads1115Ns::config_single
 *                                build the 16-bit config word for a single-shot, single-ended ...
 * @var Ads1115Ns::raw_to_uv
 *                            convert a signed 16-bit sample to microvolts for gain's full-scale ...
 * @var Ads1115Ns::begin
 *                        initialize the I2C bus for the ADS1115 at addr. true on ESP32
 * @var Ads1115Ns::read_raw
 *                           single-shot read of channel (0..3) at gain into raw. false on error
 * @var Ads1115Ns::read_uv
 *                          single-shot read of channel at gain, converted to microvolts in ...
 *
 * @c work is PROTOCORE_I2C_DEVICE_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    Ads1115ConfigSingleArgs config_single_args;
    Ads1115RawToUvArgs raw_to_uv_args;
    Ads1115BeginArgs begin_args;
    Ads1115ReadRawArgs read_raw_args;
    Ads1115ReadUvArgs read_uv_args;
    embed_bool ok;
    embed_u16 word;
    embed_i32 uv;
} Ads1115Vars;

/** @brief The operands and the outcome. */
extern Ads1115Vars Ads1115V;

/** @brief The entries. */
typedef struct
{
    void (*const config_single)(const embed_u8 *work);
    void (*const raw_to_uv)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const read_raw)(embed_u8 *work);
    void (*const read_uv)(embed_u8 *work);
} Ads1115Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Ads1115V, or a region of the borrow at a fixed offset.
void protocore_ads1115_config_single(const embed_u8 *work);
void protocore_ads1115_raw_to_uv(const embed_u8 *work);
void protocore_ads1115_begin(embed_u8 *work);
void protocore_ads1115_read_raw(embed_u8 *work);
void protocore_ads1115_read_uv(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Ads1115.config_single(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const Ads1115Ns Ads1115 __attribute__((unused)) = {
    .config_single = protocore_ads1115_config_single,
    .raw_to_uv = protocore_ads1115_raw_to_uv,
    .begin = protocore_ads1115_begin,
    .read_raw = protocore_ads1115_read_raw,
    .read_uv = protocore_ads1115_read_uv,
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
embed_u8 *protocore_ads1115_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ADS1115

#endif // PROTOCORE_ADS1115_H
