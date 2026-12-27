// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mpr121.h
 * @brief NXP MPR121 12-channel capacitive-touch controller codec (PROTOCORE_ENABLE_MPR121).
 *
 * The MPR121 reports a 16-bit touch-status word (registers 0x00/0x01): bits 0-11 are the twelve
 * electrodes, bit 12 is the proximity electrode, and bit 15 is the over-current flag. It also
 * exposes 10-bit filtered capacitance and 8-bit baseline per electrode. Bringing it up is a
 * fixed sequence of register writes (soft reset, the NXP filter/AFE defaults, per-electrode
 * touch/release thresholds, and the electrode-configuration register that starts it running).
 *
 * This codec is pure and host-tested: ::protocore_mpr121_touched / ::protocore_mpr121_word10 decode the reported
 * words, and ::protocore_mpr121_build_init emits the whole bring-up sequence as `(register, value)` byte
 * pairs (so the exact bytes are verifiable off-target). On an ESP32 the binding replays that
 * sequence over I2C (Wire) and reads the status; only that touches hardware.
 *
 * A cheap solder-and-bench-test breakout for touch buttons / sliders: wire it up, touch a pad,
 * watch the bit set.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_MPR121_H
#define PROTOCORE_MPR121_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_MPR121

EMBED_BEGIN_DECLS

// PROTOCORE_MPR121_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its arena. A
// caller takes them once, and passes the pointer to every call. This module alone sets their layout, and this
// file never names it.

#define MPR121_ELECTRODES 12

#define MPR121_INIT_MAX 82

/** @brief What touched takes: status_lo, status_hi. */
typedef struct
{
    embed_u8 status_lo;
    embed_u8 status_hi;
} Mpr121TouchedArgs;

/** @brief What is_touched takes: electrode_bits, e. */
typedef struct
{
    embed_u16 electrode_bits;
    embed_u8 e;
} Mpr121IsTouchedArgs;

/** @brief What proximity takes: status_hi. */
typedef struct
{
    embed_u8 status_hi;
} Mpr121ProximityArgs;

/** @brief What overcurrent takes: status_hi. */
typedef struct
{
    embed_u8 status_hi;
} Mpr121OvercurrentArgs;

/** @brief What word10 takes: lsb, msb. */
typedef struct
{
    embed_u8 lsb;
    embed_u8 msb;
} Mpr121Word10Args;

/** @brief What build_init takes: buf, cap, n_electrodes, touch_thr, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u8 n_electrodes;
    embed_u8 touch_thr;
    embed_u8 release_thr;
} Mpr121BuildInitArgs;

/** @brief What begin takes: addr. */
typedef struct
{
    embed_u8 addr;
} Mpr121BeginArgs;

/** @brief What read_filtered takes: e. */
typedef struct
{
    embed_u8 e;
} Mpr121ReadFilteredArgs;

/**
 * @brief NXP MPR121 12-channel capacitive-touch controller codec (PROTOCORE_ENABLE_MPR121).
 *
 * A caller sets the members a call takes, invokes it through ::Mpr121 with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Mpr121.touched_args.status_lo = ...;
 *   Mpr121.touched_args.status_hi = ...;
 *   Mpr121.touched(work);
 *   // Result: Mpr121.value
 * @endcode
 *
 * @var Mpr121Vars::touched_args
 *                                what touched takes: status_lo, status_hi
 * @var Mpr121Vars::is_touched_args
 *                                   what is_touched takes: electrode_bits, e
 * @var Mpr121Vars::proximity_args
 *                                  what proximity takes: status_hi
 * @var Mpr121Vars::overcurrent_args
 *                                    what overcurrent takes: status_hi
 * @var Mpr121Vars::word10_args
 *                               what word10 takes: lsb, msb
 * @var Mpr121Vars::build_init_args
 *                                   what build_init takes: buf, cap, n_electrodes, touch_thr,
 * @var Mpr121Vars::begin_args
 *                              what begin takes: addr
 * @var Mpr121Vars::read_filtered_args
 *                                      what read_filtered takes: e
 * @var Mpr121Vars::ok
 *                      a call's true/false outcome
 * @var Mpr121Vars::value
 *                         the value a call reports
 * @var Mpr121Vars::n
 *                     the number of bytes written (pairs * 2), or 0 if cap is too small / ...
 * @var Mpr121Ns::touched
 *                         decode the 12-electrode touch bitmask from the two status registers ...
 * @var Mpr121Ns::is_touched
 *                            true if electrode e (0..11) is touched in a mask from ...
 * @var Mpr121Ns::proximity
 *                           true if the proximity electrode (status bit 12) is active
 * @var Mpr121Ns::overcurrent
 *                             true if the over-current flag (status bit 15) is set (wiring fault ...
 * @var Mpr121Ns::word10
 *                        combine a little-endian LSB/MSB register pair into a 10-bit value ...
 * @var Mpr121Ns::build_init
 *                            build the MPR121 bring-up sequence as consecutive `(register, value)` byte pairs
 * @var Mpr121Ns::begin
 *                       reset + configure the MPR121 at addr over I2C. true if it ...
 * @var Mpr121Ns::read_touched
 *                              read the current 12-electrode touch bitmask (0 if the device is ...
 * @var Mpr121Ns::read_filtered
 *                               read electrode e's 10-bit filtered capacitance value
 *
 * @c work is PROTOCORE_MPR121_BORROW bytes the CALLER took, at an address it knows. It is not held past the call. Thus
 * nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */
typedef struct
{
    Mpr121TouchedArgs touched_args;
    Mpr121IsTouchedArgs is_touched_args;
    Mpr121ProximityArgs proximity_args;
    Mpr121OvercurrentArgs overcurrent_args;
    Mpr121Word10Args word10_args;
    Mpr121BuildInitArgs build_init_args;
    Mpr121BeginArgs begin_args;
    Mpr121ReadFilteredArgs read_filtered_args;
    embed_bool ok;
    embed_u16 value;
    embed_word n;
} Mpr121Vars;

/** @brief The operands and the outcome. */
extern Mpr121Vars Mpr121V;

/** @brief The entries. */
typedef struct
{
    void (*const touched)(const embed_u8 *work);
    void (*const is_touched)(const embed_u8 *work);
    void (*const proximity)(const embed_u8 *work);
    void (*const overcurrent)(const embed_u8 *work);
    void (*const word10)(const embed_u8 *work);
    void (*const build_init)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const read_touched)(embed_u8 *work);
    void (*const read_filtered)(embed_u8 *work);
} Mpr121Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Mpr121V, or a region of the borrow at a fixed offset.
void protocore_mpr121_touched(const embed_u8 *work);
void protocore_mpr121_is_touched(const embed_u8 *work);
void protocore_mpr121_proximity(const embed_u8 *work);
void protocore_mpr121_overcurrent(const embed_u8 *work);
void protocore_mpr121_word10(const embed_u8 *work);
void protocore_mpr121_build_init(const embed_u8 *work);
void protocore_mpr121_begin(embed_u8 *work);
void protocore_mpr121_read_touched(embed_u8 *work);
void protocore_mpr121_read_filtered(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Mpr121.touched(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const Mpr121Ns Mpr121 __attribute__((unused)) = {
    .touched = protocore_mpr121_touched,
    .is_touched = protocore_mpr121_is_touched,
    .proximity = protocore_mpr121_proximity,
    .overcurrent = protocore_mpr121_overcurrent,
    .word10 = protocore_mpr121_word10,
    .build_init = protocore_mpr121_build_init,
    .begin = protocore_mpr121_begin,
    .read_touched = protocore_mpr121_read_touched,
    .read_filtered = protocore_mpr121_read_filtered,
};

/**
 * @brief The PROTOCORE_MPR121_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_mpr121_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MPR121

#endif // PROTOCORE_MPR121_H
