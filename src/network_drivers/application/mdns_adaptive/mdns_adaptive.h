// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mdns_adaptive.h
 * @brief Adaptive mDNS beacon scheduling: RF-aware backoff, TTL refresher, auto-sleep beacon
 *        (PROTOCORE_ENABLE_MDNS_ADAPTIVE).
 *
 * The mDNS service (shipped) announces records with a TTL; caches on the network evict a record when its
 * TTL lapses. Thus a device must re-announce to stay discoverable. Two pressures shape *when* to announce:
 *
 *  - **Crowded RF**: on a busy 2.4 GHz channel, hammering announces just adds collisions. So back the
 *    announce interval off (toward a ceiling) when contention is high, and recover it toward the nominal
 *    cadence when the air is quiet.
 *  - **A continuous refresher**: re-announce at ~half the record TTL (RFC 6762 cache eviction is at TTL)
 *    so caches never lapse in steady state.
 *  - **Auto-sleep beacons**: before entering a sleep window that would run past the next refresh, announce
 *    *now* so the record survives the sleep instead of lapsing while the radio is off.
 *
 * These are the pure scheduling decisions - what interval, and is an announce due (incl. before a sleep).
 * The app owns the actual mDNS transmit. Wrap-safe time math, no heap, no stdlib, host-testable.
 */

#ifndef PROTOCORE_MDNS_ADAPTIVE_H
#define PROTOCORE_MDNS_ADAPTIVE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_MDNS_ADAPTIVE

EMBED_BEGIN_DECLS

// PROTOCORE_MDNS_ADAPTIVE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

/** @brief Adaptive beacon state. */
typedef struct
{
    embed_u32 base_ms;   ///< nominal refresh cadence (e.g. TTL/2), and the backoff floor.
    embed_u32 max_ms;    ///< backoff ceiling under heavy contention.
    embed_u32 cur_ms;    ///< current adaptive interval.
    embed_u16 hi_thresh; ///< contention count at/above which the interval backs off.
} MdnsBeacon;

/**
 * @brief Turns a free-running frame counter into a per-window contention value.
 *
 * The RF-contention signal is "how many 802.11 frames went by in the last window". A promiscuous
 * capture only offers a monotonic running total. Thus this converts that total into a delta over a
 * fixed window and clamps it to the uint16 the adapt step takes. Pure and wrap-safe (the counter and
 * the clock both wrap). Thus the whole sampling policy is host-testable with synthetic inputs.
 */
typedef struct
{
    embed_u32 last_count; ///< frame-counter value at the last emitted sample.
    embed_u32 last_ms;    ///< time of the last emitted sample.
    embed_u32 window_ms;  ///< how long a sampling window is.
} MdnsContentionWindow;

/** @brief What to advertise and how aggressively to adapt. */
typedef struct
{
    const char *key;           ///< TXT key re-applied to re-announce (must already exist on the service).
    const char *value;         ///< its value (re-applied unchanged; this is the no-bye refresh).
    embed_u32 ttl_s;           ///< record TTL; the base cadence is TTL/2.
    embed_u32 max_interval_ms; ///< requested backoff ceiling; capped at ~7/8 of the TTL so the most
                               ///< backed-off refresh still beats cache eviction (a longer TTL buys range).
    embed_u16 hi_contention;   ///< frames-per-window at/above which the interval backs off.
    embed_u32 window_ms;       ///< contention sampling window (0 => a 1000 ms default).
} MdnsAdaptiveCfg;

/** @brief What refresh_interval takes: ttl_s. */
typedef struct
{
    embed_u32 ttl_s;
} MdnsAdaptiveRefreshIntervalArgs;

/** @brief What beacon_init takes: b, base_ms, max_ms, hi_thresh. */
typedef struct
{
    MdnsBeacon *b;
    embed_u32 base_ms;
    embed_u32 max_ms;
    embed_u16 hi_thresh;
} MdnsAdaptiveBeaconInitArgs;

/** @brief What beacon_adapt takes: b, contention. */
typedef struct
{
    MdnsBeacon *b;
    embed_u16 contention;
} MdnsAdaptiveBeaconAdaptArgs;

/** @brief What beacon_due takes: b, last_ms, now_ms. */
typedef struct
{
    const MdnsBeacon *b;
    embed_u32 last_ms;
    embed_u32 now_ms;
} MdnsAdaptiveBeaconDueArgs;

/** @brief What beacon_presleep_due takes: b, last_ms, now_ms, sleep_ms. */
typedef struct
{
    const MdnsBeacon *b;
    embed_u32 last_ms;
    embed_u32 now_ms;
    embed_u32 sleep_ms;
} MdnsAdaptiveBeaconPresleepDueArgs;

/** @brief What contention_init takes: w, window_ms, frames_now, now_ms. */
typedef struct
{
    MdnsContentionWindow *w;
    embed_u32 window_ms;
    embed_u32 frames_now;
    embed_u32 now_ms;
} MdnsAdaptiveContentionInitArgs;

/** @brief What contention_sample takes: w, frames_now, now_ms, out. */
typedef struct
{
    MdnsContentionWindow *w;
    embed_u32 frames_now; ///< the current running frame total (monotonic; a wrap is handled)
    embed_u32 now_ms;
    embed_u16 *out; ///< receives the frame count for the window (saturated at 0xFFFF)
} MdnsAdaptiveContentionSampleArgs;

/** @brief What begin takes: cfg. */
typedef struct
{
    const MdnsAdaptiveCfg *cfg;
} MdnsAdaptiveBeginArgs;

/**
 * @brief Adaptive mDNS beacon scheduling: RF-aware backoff, TTL refresher, auto-sleep beacon
 * (PROTOCORE_ENABLE_MDNS_ADAPTIVE).
 *
 * A caller sets the members a call takes, invokes it through ::MdnsAdaptive with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   MdnsAdaptive.refresh_interval_args.ttl_s = ...;
 *   MdnsAdaptive.refresh_interval(work);
 *   // Result: MdnsAdaptive.ms
 * @endcode
 *
 * @var MdnsAdaptiveVars::refresh_interval_args
 *                                               what refresh_interval takes: ttl_s
 * @var MdnsAdaptiveVars::beacon_init_args
 *                                          what beacon_init takes: b, base_ms, max_ms, hi_thresh
 * @var MdnsAdaptiveVars::beacon_adapt_args
 *                                           what beacon_adapt takes: b, contention
 * @var MdnsAdaptiveVars::beacon_due_args
 *                                         what beacon_due takes: b, last_ms, now_ms
 * @var MdnsAdaptiveVars::beacon_presleep_due_args
 *                                                  what beacon_presleep_due takes: b, last_ms, now_ms, sleep_ms
 * @var MdnsAdaptiveVars::contention_init_args
 *                                              what contention_init takes: w, window_ms, frames_now, now_ms
 * @var MdnsAdaptiveVars::contention_sample_args
 *                                                what contention_sample takes: w, frames_now, now_ms, out
 * @var MdnsAdaptiveVars::begin_args
 *                                    what begin takes: cfg
 * @var MdnsAdaptiveVars::ok
 *                            true when a window closed and out was written; false if the window ...
 * @var MdnsAdaptiveVars::ms
 *                            the new interval (ms)
 * @var MdnsAdaptiveVars::value
 *                               the value a call reports
 * @var MdnsAdaptiveNs::refresh_interval
 *                                        the continuous-refresher cadence for a record TTL: half the TTL, in ...
 * @var MdnsAdaptiveNs::beacon_init
 *                                   initialize a beacon. cur_ms starts at base_ms
 * @var MdnsAdaptiveNs::beacon_adapt
 *                                    adapt the interval to observed RF contention (announces/collisions ...
 * @var MdnsAdaptiveNs::beacon_due
 *                                  is an announce due now? (wrap-safe: elapsed since last_ms >= the ...
 * @var MdnsAdaptiveNs::beacon_presleep_due
 *                                           auto-sleep beacon: should we announce *before* sleeping for ...
 * @var MdnsAdaptiveNs::contention_init
 *                                       start sampling at now_ms, anchored to the current counter frames_now
 * @var MdnsAdaptiveNs::contention_sample
 *                                         if a window elapsed, report the frames counted in it and start ...
 * @var MdnsAdaptiveNs::begin
 *                             start adaptive announcing: begin promiscuous capture on the ...
 * @var MdnsAdaptiveNs::tick
 *                            advance the schedule: sample contention, adapt the interval, follow ...
 * @var MdnsAdaptiveNs::end
 *                           stop adaptive announcing and release promiscuous mode
 * @var MdnsAdaptiveNs::interval_ms
 *                                   current adaptive announce interval (ms) - for a diagnostics panel
 * @var MdnsAdaptiveNs::contention
 *                                  frames counted in the most recently closed window - the live ...
 * @var MdnsAdaptiveNs::announces
 *                                 total announces sent since begin()
 *
 * @c work is PROTOCORE_MDNS_ADAPTIVE_BORROW bytes the CALLER took, at an address it knows. It is not held past the
 * call. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */
typedef struct
{
    MdnsAdaptiveRefreshIntervalArgs refresh_interval_args;
    MdnsAdaptiveBeaconInitArgs beacon_init_args;
    MdnsAdaptiveBeaconAdaptArgs beacon_adapt_args;
    MdnsAdaptiveBeaconDueArgs beacon_due_args;
    MdnsAdaptiveBeaconPresleepDueArgs beacon_presleep_due_args;
    MdnsAdaptiveContentionInitArgs contention_init_args;
    MdnsAdaptiveContentionSampleArgs contention_sample_args;
    MdnsAdaptiveBeginArgs begin_args;
    embed_bool ok;
    embed_u32 ms; // NOSONAR(c:S1117): C keeps the names of members apart from the globals
    embed_u16 value;
} MdnsAdaptiveVars;

/** @brief The operands and the outcome. */
extern MdnsAdaptiveVars MdnsAdaptiveV;

/** @brief The entries. */
typedef struct
{
    void (*const refresh_interval)(const embed_u8 *work);
    void (*const beacon_init)(const embed_u8 *work);
    void (*const beacon_adapt)(const embed_u8 *work);
    void (*const beacon_due)(const embed_u8 *work);
    void (*const beacon_presleep_due)(const embed_u8 *work);
    void (*const contention_init)(const embed_u8 *work);
    void (*const contention_sample)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const end)(embed_u8 *work);
    void (*const interval_ms)(embed_u8 *work);
    void (*const contention)(embed_u8 *work);
    void (*const announces)(embed_u8 *work);
} MdnsAdaptiveNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in MdnsAdaptiveV, or a region of the borrow at a fixed offset.
void protocore_mdns_adaptive_refresh_interval(const embed_u8 *work);
void protocore_mdns_adaptive_beacon_init(const embed_u8 *work);
void protocore_mdns_adaptive_beacon_adapt(const embed_u8 *work);
void protocore_mdns_adaptive_beacon_due(const embed_u8 *work);
void protocore_mdns_adaptive_beacon_presleep_due(const embed_u8 *work);
void protocore_mdns_adaptive_contention_init(const embed_u8 *work);
void protocore_mdns_adaptive_contention_sample(const embed_u8 *work);
void protocore_mdns_adaptive_begin(embed_u8 *work);
void protocore_mdns_adaptive_tick(embed_u8 *work);
void protocore_mdns_adaptive_end(embed_u8 *work);
void protocore_mdns_adaptive_interval_ms(embed_u8 *work);
void protocore_mdns_adaptive_contention(embed_u8 *work);
void protocore_mdns_adaptive_announces(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `MdnsAdaptive.refresh_interval(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const MdnsAdaptiveNs MdnsAdaptive EMBED_UNUSED = {
    .refresh_interval = protocore_mdns_adaptive_refresh_interval,
    .beacon_init = protocore_mdns_adaptive_beacon_init,
    .beacon_adapt = protocore_mdns_adaptive_beacon_adapt,
    .beacon_due = protocore_mdns_adaptive_beacon_due,
    .beacon_presleep_due = protocore_mdns_adaptive_beacon_presleep_due,
    .contention_init = protocore_mdns_adaptive_contention_init,
    .contention_sample = protocore_mdns_adaptive_contention_sample,
    .begin = protocore_mdns_adaptive_begin,
    .tick = protocore_mdns_adaptive_tick,
    .end = protocore_mdns_adaptive_end,
    .interval_ms = protocore_mdns_adaptive_interval_ms,
    .contention = protocore_mdns_adaptive_contention,
    .announces = protocore_mdns_adaptive_announces,
};

/**
 * @brief The PROTOCORE_MDNS_ADAPTIVE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_mdns_adaptive_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MDNS_ADAPTIVE

#endif // PROTOCORE_MDNS_ADAPTIVE_H
