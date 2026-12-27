// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file power_mgmt.h
 * @brief SoC power governor: frequency scaling, thermal throttle, brownout recovery, power gates
 *        (PROTOCORE_ENABLE_POWER_MGMT).
 *
 * network_drivers/physical/radio_power owns the radio and server/sleep_sched decides how *long* to sleep. Neither
 * owns the SoC itself, where the rest of the power budget goes. That is the CPU clock, the die
 * temperature, and the peripherals that the firmware does not use.
 *
 * The governor answers one question - given the current load, die temperature, and how the board
 * last reset, what should the CPU clock be right now:
 *
 *  - **Scaling.** Busy work runs at the ceiling; an idle server drops to the floor. Running a
 *    240 MHz core to poll an idle socket is the single easiest power win on this part.
 *  - **Thermal throttle.** Hot parts clock down, and the restore threshold is *lower* than the
 *    throttle threshold. Without that gap, a device exactly at the limit oscillates between full
 *    speed and floor forever, which is worse than either.
 *  - **Brownout recovery.** A board that just browned out is on a supply that could not hold up the
 *    last load it saw. Thus a jump straight back to full speed invites the same collapse and a boot
 *    loop. After a brownout reset it comes up at the floor and stays there for a settle window.
 *  - **Power gates.** Blocks that the firmware never uses still burn current. Bluetooth is the big
 *    one, because the controller draws power with or without a connection.
 *
 * The decision is pure and takes every input explicitly. The inputs are load, temperature, the
 * brownout flag, the time since boot, and the previous throttle state for the hysteresis. Thus the
 * whole governor is host-testable with no hardware. The binding only reads the sensors and applies
 * the result.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_POWER_MGMT_H
#define PROTOCORE_POWER_MGMT_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_POWER_MGMT

EMBED_BEGIN_DECLS

/** @brief Governor limits. Temperatures in whole degrees C; frequencies in MHz. */
typedef struct
{
    embed_u16 mhz_max;     ///< clock when there is work to do.
    embed_u16 mhz_min;     ///< the clock when the part is idle, throttled, or in recovery.
    embed_u8 busy_pct;     ///< the load at or above which the governor uses the ceiling.
    embed_i16 temp_hot_c;  ///< throttle at/above this die temperature.
    embed_i16 temp_cool_c; ///< release the throttle at/below this one (must be < temp_hot_c).
    embed_u32 recover_ms;  ///< how long to stay at the floor after a brownout reset.
} PowerCfg;

/** @brief What the governor decided this tick. */
typedef struct
{
    embed_u16 cpu_mhz;     ///< clock to apply.
    embed_bool throttled;  ///< the thermal limit holds the clock down.
    embed_bool recovering; ///< still inside the post-brownout settle window.
} PowerPlan;

/** @brief What the pure plan reads. */
typedef struct
{
    const PowerCfg *cfg;      ///< the thresholds
    embed_u8 load_pct;        ///< the load of the loop
    embed_i16 temp_c;         ///< the die temperature, or (-32767 - 1) when there is no sensor
    embed_bool brownout_boot; ///< this boot followed a brownout
    embed_u32 since_boot_ms;  ///< the time since boot
    embed_bool was_throttled; ///< the plan's own previous output, which gives it hysteresis
} PowerPlanArgs;

/** @brief The plan a call acts on, and the buffer for a report. */
typedef struct
{
    const PowerPlan *plan; ///< the plan an apply carries out, or a report describes
    embed_i16 temp_c;      ///< the temperature that report carries
    char *out;             ///< where the JSON lands
    embed_word cap;        ///< how much room it has
} PowerOutArgs;

/**
 * @brief The CPU clock governor.
 *
 * A caller sets the members a call takes, invokes it through ::Power, and reads the outcome off the
 * same handle. The latched boot cause and the released-domain flag are internal.
 *
 * @var PowerVars::plan_args
 *                               what the pure plan reads
 * @var PowerVars::out_args
 *                               the plan a call acts on, and the buffer for a report
 * @var PowerVars::cfg_out
 *                               where the defaults go
 * @var PowerVars::plan
 *                               the plan a decide produced
 * @var PowerVars::ok
 *                               a call's true/false outcome
 * @var PowerVars::n
 *                               bytes a report wrote, or 0 when it did not fit
 * @var PowerVars::temp_c
 *                               the die temperature a read reports, -32768 for no sensor
 * @var PowerVars::mhz
 *                               the CPU clock a read reports
 * @var PowerMgmtNs::defaults
 *                               fill a config from the build flags
 * @var PowerMgmtNs::decide
 *                               choose a clock, reading nothing outside plan_args
 * @var PowerMgmtNs::json
 *                               serialize a plan
 * @var PowerMgmtNs::brownout
 *                               this boot followed a brownout; latched. Thus it stays true
 * @var PowerMgmtNs::die_temp
 *                               the die temperature, from the platform seam
 * @var PowerMgmtNs::cpu_mhz
 *                               the clock the part is running at
 * @var PowerMgmtNs::apply
 *                               set the clock a plan asks for, when it is not already there
 * @var PowerMgmtNs::gate_bt
 *                               release the radio controller's power domain
 *
 * The call decide takes its own previous output back in as @c plan_args.was_throttled. With one
 * threshold, a part at the limit would flap between ceiling and floor every tick. Thus once
 * throttled, it holds until the die drops to the cool threshold.
 */
typedef struct
{
    PowerPlanArgs plan_args;
    PowerOutArgs out_args;
    PowerCfg *cfg_out;
    PowerPlan plan;
    embed_bool ok;
    embed_word n;
    embed_i16 temp_c;
    embed_u16 mhz;
#if PROTOCORE_HAS_VENDOR_PM
#endif
#if PROTOCORE_HAS_VENDOR_BT
#endif
} PowerVars;

/** @brief The operands and the outcome. */
extern PowerVars PowerV;

/** @brief The entries. */
typedef struct
{
    void (*const defaults)(const embed_u8 *work);
    void (*const decide)(const embed_u8 *work);
    void (*const json)(const embed_u8 *work);
    void (*const brownout)(embed_u8 *work);
    void (*const die_temp)(const embed_u8 *work);
    void (*const cpu_mhz)(const embed_u8 *work);
    void (*const apply)(const embed_u8 *work);
    void (*const gate_bt)(embed_u8 *work);
} PowerMgmtNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in PowerV, or a region of the borrow at a fixed offset.
void protocore_power_defaults(const embed_u8 *work);
void protocore_power_decide(const embed_u8 *work);
void protocore_power_json(const embed_u8 *work);
#if PROTOCORE_HAS_VENDOR_PM
void protocore_power_brownout(embed_u8 *work);
void protocore_power_die_temp(const embed_u8 *work);
void protocore_power_cpu_mhz(const embed_u8 *work);
void protocore_power_apply(const embed_u8 *work);
#endif
#if PROTOCORE_HAS_VENDOR_BT
void protocore_power_gate_bt(embed_u8 *work);
#endif

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Power.defaults(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const PowerMgmtNs Power __attribute__((unused)) = {
    .defaults = protocore_power_defaults,
    .decide = protocore_power_decide,
    .json = protocore_power_json,
#if PROTOCORE_HAS_VENDOR_PM
    .brownout = protocore_power_brownout,
    .die_temp = protocore_power_die_temp,
    .cpu_mhz = protocore_power_cpu_mhz,
    .apply = protocore_power_apply,
#else
    .brownout = EMBED_NULL,
    .die_temp = EMBED_NULL,
    .cpu_mhz = EMBED_NULL,
    .apply = EMBED_NULL,
#endif
#if PROTOCORE_HAS_VENDOR_BT
    .gate_bt = protocore_power_gate_bt,
#else
    .gate_bt = EMBED_NULL,
#endif
};

/**
 * @brief The PROTOCORE_POWER_MGMT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_power_mgmt_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_POWER_MGMT

#endif // PROTOCORE_POWER_MGMT_H
