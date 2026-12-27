// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hw_health.h
 * @brief Hardware-health diagnostics: rail droop, SPI CRC backoff, GPIO short, cap leakage
 *        (PROTOCORE_ENABLE_HW_HEALTH).
 *
 * Four pure decision cores an app feeds with samples it reads from the hardware (ADC millivolts, a SPI
 * CRC pass/fail, a driven-vs-readback GPIO level, a capacitor decay time). Each turns raw measurements
 * into an actionable verdict for a "/health" panel or a fail-safe hook, without touching a peripheral
 * itself:
 *
 *  - **Power-rail voltage-drop logger**: track a rail's worst droop and count sag / brownout crossings.
 *  - **SPI-bus CRC audit + clock backoff**: a hysteretic state machine that halves the SPI clock after a
 *    run of CRC failures and steps it back up after a run of good transfers.
 *  - **GPIO short-circuit test**: compare a driven level to its readback to spot a short to ground / Vcc.
 *  - **Capacitor-leakage diag**: compare a measured RC decay time to the expected one to spot a leaky
 *    cap (too fast) or a high-ESR / open path (too slow).
 *
 * Pure, zero heap, no stdlib, host-testable.
 */

#ifndef PROTOCORE_HW_HEALTH_H
#define PROTOCORE_HW_HEALTH_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_HW_HEALTH

EMBED_BEGIN_DECLS

/** @brief Rail sample verdict (the sole return of protocore_hwhealth_rail_sample). */
EMBED_ENUM_BYTE(HwRailVerdict,
                HW_RAIL_OK = 0,      ///< at or above the warn threshold.
                HW_RAIL_SAG = 1,     ///< below warn, at or above crit.
                HW_RAIL_BROWNOUT = 2 ///< below the crit threshold.
);

/** @brief GPIO short-circuit verdict (the sole return of protocore_hwhealth_gpio_short). */
EMBED_ENUM_BYTE(HwGpioVerdict,
                HW_GPIO_OK = 0,        ///< readback matches the driven level.
                HW_GPIO_SHORT_GND = 1, ///< drove high, read low: shorted to ground.
                HW_GPIO_SHORT_VCC = 2  ///< drove low, read high: shorted to Vcc.
);

/** @brief Capacitor-leakage verdict (the sole return of protocore_hwhealth_cap_leak). */
EMBED_ENUM_BYTE(HwCapVerdict,
                HW_CAP_OK = 0,      ///< decay time within tolerance of expected.
                HW_CAP_LEAK = 1,    ///< decays too fast: leaky capacitor.
                HW_CAP_HIGH_ESR = 2 ///< decays too slow: high-ESR / open charge path.
);

/** @brief Rolling monitor for one power rail (in millivolts). */
typedef struct
{
    embed_u32 nominal_mv;
    embed_u32 warn_mv; ///< below this -> SAG.
    embed_u32 crit_mv; ///< below this -> BROWNOUT.
    embed_u32 min_mv;  ///< lowest sample seen (worst droop).
    embed_u32 sag_events;
    embed_u32 brownout_events;
} HwRailMonitor;

/** @brief Hysteretic SPI clock backoff state. */
typedef struct
{
    embed_u32 hz;     ///< current clock.
    embed_u32 min_hz; ///< floor.
    embed_u32 max_hz; ///< ceiling.
    embed_u16 fail_streak;
    embed_u16 ok_streak;
    embed_u16 fail_trip; ///< consecutive failures that halve the clock.
    embed_u16 ok_trip;   ///< consecutive successes that double the clock.
} HwSpiBackoff;

/** @brief The rail a call watches, and the reading it just took. */
typedef struct
{
    HwRailMonitor *m;          ///< the monitor a call acts on
    const HwRailMonitor *m_ro; ///< the same monitor, where a call only reads it
    embed_u32 nominal_mv;      ///< the rail's nominal level
    embed_u32 warn_mv;         ///< below this a reading is a sag
    embed_u32 crit_mv;         ///< below this it is a brownout
    embed_u32 mv;              ///< the reading just taken
} HwRailArgs;

/** @brief The bus a backoff governs, and how it just fared. */
typedef struct
{
    HwSpiBackoff *s;     ///< the backoff state a call acts on
    embed_u32 start_hz;  ///< the clock it starts at
    embed_u32 min_hz;    ///< its floor
    embed_u32 max_hz;    ///< its ceiling
    embed_u16 fail_trip; ///< consecutive failures before it halves
    embed_u16 ok_trip;   ///< consecutive successes before it doubles
    embed_bool crc_ok;   ///< the transfer just completed checked out
} HwSpiArgs;

/** @brief A pin driven against what it read back, and a discharge against what was expected. */
typedef struct
{
    embed_bool driven_high; ///< the level the pin was driven to
    embed_bool read_high;   ///< the level it read back
    embed_u32 measured_ms;  ///< the discharge just timed
    embed_u32 expected_ms;  ///< what it should have been
    embed_u8 tol_pct;       ///< the tolerance band around that, as a percentage
} HwProbeArgs;

/** @brief Where a report is written. */
typedef struct
{
    char *out;      ///< where the JSON lands
    embed_word cap; ///< how much room it has
} HwOutArgs;

/**
 * @brief The hardware health checks over caller-owned monitors.
 *
 * A caller sets the members a call takes, invokes it through ::HwHealth, and reads the outcome off
 * the same handle. Every monitor is the caller's.
 *
 * @var HwHealthVars::rail
 *                                the rail a call watches, and the reading it just took
 * @var HwHealthVars::spi
 *                                the bus a backoff governs, and how it just fared
 * @var HwHealthVars::probe
 *                                a pin driven against what it read back, and a timed discharge
 * @var HwHealthVars::out_args
 *                                where a report is written
 * @var HwHealthVars::rail_verdict
 *                                  what a rail sample decided
 * @var HwHealthVars::gpio_verdict
 *                                  what a pin probe decided
 * @var HwHealthVars::cap_verdict
 *                                  what a discharge probe decided
 * @var HwHealthVars::hz
 *                                the clock a backoff settled on
 * @var HwHealthVars::n
 *                                bytes a report wrote, or 0 when it did not fit
 * @var HwHealthNs::rail_init
 *                              arm a rail monitor at its thresholds
 * @var HwHealthNs::rail_sample
 *                              judge one reading and tally what it was
 * @var HwHealthNs::rail_json
 *                              report the rail's tallies
 * @var HwHealthNs::spi_init
 *                              arm a bus backoff between its floor and ceiling
 * @var HwHealthNs::spi_result
 *                              feed one transfer's outcome in and take the new clock
 * @var HwHealthNs::gpio_short
 *                              a pin that does not read back what it was driven to
 * @var HwHealthNs::cap_leak
 *                              a discharge outside its tolerance band
 *
 * No storage member: every call works in the caller's monitor.
 */
typedef struct
{
    HwRailArgs rail;
    HwSpiArgs spi;
    HwProbeArgs probe;
    HwOutArgs out_args;
    HwRailVerdict rail_verdict;
    HwGpioVerdict gpio_verdict;
    HwCapVerdict cap_verdict;
    embed_u32 hz;
    embed_word n;
} HwHealthVars;

/** @brief The operands and the outcome. */
extern HwHealthVars HwHealthV;

/** @brief The entries. */
typedef struct
{
    void (*const rail_init)(const embed_u8 *work);
    void (*const rail_sample)(const embed_u8 *work);
    void (*const rail_json)(const embed_u8 *work);
    void (*const spi_init)(const embed_u8 *work);
    void (*const spi_result)(const embed_u8 *work);
    void (*const gpio_short)(const embed_u8 *work);
    void (*const cap_leak)(const embed_u8 *work);
} HwHealthNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HwHealthV, or a region of the borrow at a fixed offset.
void protocore_hw_health_rail_init(const embed_u8 *work);
void protocore_hw_health_rail_sample(const embed_u8 *work);
void protocore_hw_health_rail_json(const embed_u8 *work);
void protocore_hw_health_spi_init(const embed_u8 *work);
void protocore_hw_health_spi_result(const embed_u8 *work);
void protocore_hw_health_gpio_short(const embed_u8 *work);
void protocore_hw_health_cap_leak(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `HwHealth.rail_init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const HwHealthNs HwHealth __attribute__((unused)) = {
    .rail_init = protocore_hw_health_rail_init,
    .rail_sample = protocore_hw_health_rail_sample,
    .rail_json = protocore_hw_health_rail_json,
    .spi_init = protocore_hw_health_spi_init,
    .spi_result = protocore_hw_health_spi_result,
    .gpio_short = protocore_hw_health_gpio_short,
    .cap_leak = protocore_hw_health_cap_leak,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HW_HEALTH

#endif // PROTOCORE_HW_HEALTH_H
