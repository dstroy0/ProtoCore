// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file failsafe.h
 * @brief Software watchdog: deadlock detection + fail-safe safe-state (PROTOCORE_ENABLE_FAILSAFE).
 *
 * A fixed registry of "lifelines" - a task, worker, or control loop that must check in
 * (`protocore_failsafe_feed`) at least every `deadline_ms`. If one stops checking in (a hang, a
 * deadlock, a wedged loop), `protocore_failsafe_check()` detects it and fires a breach callback exactly
 * once per stuck episode. Thus the app can drive its outputs to a known-safe state (motors off, valves
 * closed), log, and optionally reset. It complements the hardware task watchdog: this one is
 * app-defined, per-lifeline, and knows *which* subsystem wedged.
 *
 * Zero heap (a static registry), no stdlib. The overdue test is a wrap-safe unsigned time delta. Thus it
 * is correct across a `millis()` rollover. The evaluation core takes an explicit `now`. Thus it is fully
 * host-testable with a synthetic clock; the no-`now` wrappers read the pluggable `protocore_millis()`.
 */

#ifndef PROTOCORE_FAILSAFE_H
#define PROTOCORE_FAILSAFE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_FAILSAFE

EMBED_BEGIN_DECLS

/** @brief One monitored lifeline. */
typedef struct
{
    const char *name;       ///< label (for the breach callback + JSON); not copied.
    embed_u32 deadline_ms;  ///< max interval between feeds before it is considered stuck.
    embed_u32 last_feed_ms; ///< time of the last check-in (protocore_millis units).
    embed_bool armed;       ///< slot in use.
    embed_bool breached;    ///< currently in breach (so the callback fires once per episode).
} protocore_lifeline;

/** @brief Breach callback: invoked once when @p id (named @p name) misses its deadline. */
typedef void (*protocore_failsafe_cb)(int id, const char *name, void *arg);

// ---------------------------------------------------------------------------
// Host-testable core
// ---------------------------------------------------------------------------

/**
 * @brief Is a lifeline overdue at @p now?
 *
 * Wrap-safe: the unsigned delta `now - last_feed` is correct across a millis() rollover as long as the
 * true gap is under 2^32 ms (~49 days), which any real deadline is.
 */
static inline embed_bool protocore_lifeline_overdue(embed_u32 now, embed_u32 last_feed_ms, embed_u32 deadline_ms)
{
    return (now - last_feed_ms) > deadline_ms;
}

// ---------------------------------------------------------------------------
// Registry API
// ---------------------------------------------------------------------------

/** @brief The lifeline a call names, and what arming it takes. */
typedef struct
{
    const char *name;      ///< the lifeline's label; a persistent string
    embed_u32 deadline_ms; ///< how long it may go unfed before it is overdue
    int id;                ///< the lifeline a feed names
    embed_u32 now;         ///< the caller's clock. Thus the module stays testable against a synthetic one
} FailsafeArgs;

/** @brief What a breach fires, and where a report is written. */
typedef struct
{
    protocore_failsafe_cb cb; ///< what a breach fires; EMBED_NULL leaves the callback off
    void *arg;                ///< the opaque pointer it is given back
    char *out;                ///< where the JSON lands
    embed_word cap;           ///< how much room it has
} FailsafeOutArgs;

/**
 * @brief The lifeline watchdog.
 *
 * A caller sets the members a call takes, invokes it through ::Failsafe, and reads the outcome off
 * the same handle. The lifeline table is internal.
 *
 * @var FailsafeVars::args
 *                               the lifeline a call names, and what arming it takes
 * @var FailsafeVars::out_args
 *                               what a breach fires, and where a report is written
 * @var FailsafeVars::ok
 *                               a call's true/false outcome
 * @var FailsafeVars::i32
 *                               the lifeline a register took, or < 0 when the table is full
 * @var FailsafeVars::breached
 *                               one bit per lifeline that went overdue on this check
 * @var FailsafeVars::n
 *                               characters a report wrote
 * @var FailsafeNs::reset
 *                             clear every lifeline and drop the breach callback
 * @var FailsafeNs::add
 *                             arm a lifeline against args.now; it starts fed
 * @var FailsafeNs::feed
 *                             check one in against args.now
 * @var FailsafeNs::on_breach
 *                             install what a breach fires
 * @var FailsafeNs::check
 *                             judge every armed lifeline against args.now
 * @var FailsafeNs::json
 *                             report every armed lifeline
 *
 * Every call takes the clock as @c args.now and not reading one. Thus the whole module runs
 * against a synthetic clock on the host. A feed clears the breach so the lifeline can fire again.
 */
typedef struct
{
    FailsafeArgs args;
    FailsafeOutArgs out_args;
    embed_bool ok;
    int i32;
    embed_u32 breached;
    int n;
} FailsafeVars;

/** @brief The operands and the outcome. */
extern FailsafeVars FailsafeV;

/** @brief The entries. */
typedef struct
{
    void (*const reset)(embed_u8 *work);
    void (*const add)(embed_u8 *work);
    void (*const feed)(embed_u8 *work);
    void (*const on_breach)(embed_u8 *work);
    void (*const check)(embed_u8 *work);
    void (*const json)(embed_u8 *work);
} FailsafeNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in FailsafeV, or a region of the borrow at a fixed offset.
void protocore_failsafe_reset(embed_u8 *work);
void protocore_failsafe_add(embed_u8 *work);
void protocore_failsafe_feed(embed_u8 *work);
void protocore_failsafe_on_breach(embed_u8 *work);
void protocore_failsafe_check(embed_u8 *work);
void protocore_failsafe_json(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Failsafe.reset(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const FailsafeNs Failsafe __attribute__((unused)) = {
    .reset = protocore_failsafe_reset,
    .add = protocore_failsafe_add,
    .feed = protocore_failsafe_feed,
    .on_breach = protocore_failsafe_on_breach,
    .check = protocore_failsafe_check,
    .json = protocore_failsafe_json,
};

/**
 * @brief The PROTOCORE_FAILSAFE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_failsafe_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FAILSAFE

#endif // PROTOCORE_FAILSAFE_H
