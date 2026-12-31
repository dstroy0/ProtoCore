// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sleep_sched.h
 * @brief Dynamic sleep-cycle scheduler (PROTOCORE_ENABLE_SLEEP_SCHED).
 *
 * Decides, from the time since the last activity, whether a low-power device should sleep between
 * requests and for how long - so a battery / solar node idles most of the time yet still serves. It is
 * a pure decision core (`protocore_sleep_next`): given `now`, the last-activity timestamp, and a config, it
 * returns the number of milliseconds to sleep (0 = stay awake). The device stays awake until it has
 * been idle for `idle_ms`, then sleeps in windows that ramp from `min_ms` up to `max_ms` the longer the
 * idle streak runs (so a briefly-idle device wakes often and responsively, a long-idle one sleeps deep).
 *
 * Pure, zero heap, no stdlib, and takes an explicit `now`. Thus it is fully host-testable with a synthetic
 * clock. The scheduler only decides the window. The app applies it per its own policy (a light
 * sleep with a timer wakeup, modem sleep, or deep sleep). It sits beside
 * network_drivers/physical/radio_power (modem sleep): that trims radio power while awake, this schedules the sleep.
 */

#ifndef PROTOCORE_SLEEP_SCHED_H
#define PROTOCORE_SLEEP_SCHED_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SLEEP_SCHED

EMBED_BEGIN_DECLS

/** @brief Scheduler configuration (all times in ms). */
typedef struct
{
    embed_u32 idle_ms; ///< stay fully awake until idle at least this long.
    embed_u32 min_ms;  ///< first sleep window once idle (also the floor).
    embed_u32 max_ms;  ///< longest single sleep window (the ceiling as the idle streak grows).
    embed_u32 ramp_ms; ///< every additional `ramp_ms` of idle doubles the window (0 => jump to max_ms).
} protocore_sleep_cfg;

/** @brief What the decision reads: where the clock stands against the last activity. */
typedef struct
{
    embed_u32 now;                  ///< current time (protocore_millis units)
    embed_u32 last_active_ms;       ///< timestamp of the last activity (a request, a send, app work)
    const protocore_sleep_cfg *cfg; ///< the thresholds
} SleepAskArgs;

/**
 * @brief The dynamic sleep-cycle scheduler.
 *
 * A caller sets the members the call takes, invokes it through ::SleepSched, and reads the window
 * off the same handle.
 *
 * @var SleepSchedVars::ask
 *                                where the clock stands against the last activity
 * @var SleepSchedVars::ms
 *                                milliseconds to sleep, or 0 to stay awake
 * @var SleepSchedNs::next
 *                              decide the window
 *
 * Wrap-safe: uses the unsigned delta `now - last_active_ms`, correct across a millis() rollover.
 * Reports 0 while idle < `idle_ms`; otherwise a window clamped to [min_ms, max_ms] that grows with
 * the idle streak (doubling every `cfg.ramp_ms`, or straight to `max_ms` when `ramp_ms` is 0). If
 * `max_ms` < `min_ms` the result is clamped to `min_ms`.
 *
 * No storage member: the decision reads its operands and holds nothing.
 */
typedef struct
{
    SleepAskArgs ask;
    embed_u32 ms; // NOSONAR(c:S1117): C keeps the names of members apart from the globals
} SleepSchedVars;

/** @brief The operands and the outcome. */
extern SleepSchedVars SleepSchedV;

/** @brief The entries. */
typedef struct
{
    void (*const next)(const embed_u8 *work);
} SleepSchedNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SleepSchedV, or a region of the borrow at a fixed offset.
void protocore_sleep_sched_next(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SleepSched.next(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SleepSchedNs SleepSched EMBED_UNUSED = {
    .next = protocore_sleep_sched_next,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SLEEP_SCHED

#endif // PROTOCORE_SLEEP_SCHED_H
