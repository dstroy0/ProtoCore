// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wifi_sniffer.h
 * @brief 802.11 frame decode + traffic tally + RSSI roaming decision (PROTOCORE_ENABLE_WIFI_SNIFFER).
 *
 * The ESP32 can run its WiFi MAC in promiscuous mode and hand raw 802.11 frames to a callback. Turning
 * those into a useful sniffer / traffic analyzer / RF-diagnostics panel means decoding the 802.11 MAC
 * header (frame control type/subtype + flags, and the three addresses whose roles - receiver /
 * transmitter / BSSID - depend on the ToDS/FromDS bits), tallying frames by type, and, for
 * channel-agility roaming, deciding when a candidate AP is enough stronger than the current one to switch.
 *
 * This is that pure decode + decision layer; the promiscuous-mode radio callback belongs to the app. No
 * heap, no stdlib, host-testable against captured frame bytes.
 */

#ifndef PROTOCORE_WIFI_SNIFFER_H
#define PROTOCORE_WIFI_SNIFFER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_WIFI_SNIFFER

EMBED_BEGIN_DECLS

// PROTOCORE_WIFI_SNIFFER_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

/** @brief 802.11 frame type (Frame Control bits 2-3). */
#define WIFI_TYPE_MGMT 0 ///< management (beacon, probe, auth, assoc, ...).
#define WIFI_TYPE_CTRL 1 ///< control (RTS/CTS/ACK, ...).
#define WIFI_TYPE_DATA 2 ///< data.
#define WIFI_TYPE_EXT 3  ///< extension.

/** @brief Sentinel for "no frame heard yet" in WifiChannelSurvey::best_rssi. */
#define PROTOCORE_WIFI_RSSI_NONE (-128)

/** @brief A decoded 802.11 MAC header. Addresses not present for the frame's length are left zeroed. */
typedef struct
{
    embed_u8 version;           ///< protocol version (FC bits 0-1).
    embed_u8 type;              ///< WIFI_TYPE_*.
    embed_u8 subtype;           ///< FC bits 4-7.
    embed_bool to_ds;           ///< to the distribution system.
    embed_bool from_ds;         ///< from the distribution system.
    embed_bool retry;           ///< retransmission.
    embed_bool protected_frame; ///< the Protected Frame (WEP/WPA) flag.
    embed_u8 naddr;             ///< number of addresses decoded (1..3).
    embed_u8 addr1[6];          ///< receiver / destination (role varies by DS bits).
    embed_u8 addr2[6];          ///< transmitter / source (present when naddr >= 2).
    embed_u8 addr3[6];          ///< BSSID / source / dest (present when naddr >= 3).
} WifiFrame;

/** @brief Running per-type frame tally. */
typedef struct
{
    embed_u32 mgmt;
    embed_u32 ctrl;
    embed_u32 data;
    embed_u32 other;
    embed_u32 total;
} WifiStats;

/** @brief Channel-hop schedule across [chan_first, chan_last]. */
typedef struct
{
    embed_u8 chan_first;   ///< first channel of the sweep (1..14)
    embed_u8 chan_last;    ///< last channel of the sweep (>= chan_first)
    embed_u8 channel;      ///< channel currently dwelt on
    embed_u16 dwell_ms;    ///< dwell per channel
    embed_u32 last_hop_ms; ///< when the current dwell started
    embed_u32 sweeps;      ///< completed wraps back to chan_first
} WifiScan;

/** @brief What was heard on one channel during the survey. */
typedef struct
{
    embed_u32 frames;       ///< frames decoded on this channel
    embed_i8 best_rssi;     ///< strongest RSSI seen (dBm); PROTOCORE_WIFI_RSSI_NONE if nothing heard
    embed_u8 best_bssid[6]; ///< transmitter of the strongest frame
} WifiChannelSurvey;

/** @brief Survey across the scanned channel range (index 0 == @c first). */
typedef struct
{
    WifiChannelSurvey ch[PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS];
    embed_u8 first; ///< channel represented by ch[0]
    embed_u8 count; ///< channels tracked (<= PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS)
} WifiSurvey;

/** @brief What parse takes: frame, len, out. */
typedef struct
{
    const embed_u8 *frame;
    embed_word len;
    WifiFrame *out;
} WifiSnifferParseArgs;

/** @brief What stats_reset takes: s. */
typedef struct
{
    WifiStats *s;
} WifiSnifferStatsResetArgs;

/** @brief What stats_add takes: s, f. */
typedef struct
{
    WifiStats *s;
    const WifiFrame *f;
} WifiSnifferStatsAddArgs;

/** @brief What should_roam takes: cur_rssi, cand_rssi, hysteresis_db. */
typedef struct
{
    embed_i8 cur_rssi;
    embed_i8 cand_rssi;
    embed_u8 hysteresis_db;
} WifiSnifferShouldRoamArgs;

/** @brief What scan_init takes: s, first, last, dwell_ms, now_ms. */
typedef struct
{
    WifiScan *s;
    embed_u8 first;
    embed_u8 last;
    embed_u16 dwell_ms;
    embed_u32 now_ms;
} WifiSnifferScanInitArgs;

/** @brief What scan_due takes: s, now_ms. */
typedef struct
{
    const WifiScan *s;
    embed_u32 now_ms;
} WifiSnifferScanDueArgs;

/** @brief What scan_next takes: s, now_ms. */
typedef struct
{
    WifiScan *s;
    embed_u32 now_ms;
} WifiSnifferScanNextArgs;

/** @brief What survey_reset takes: s, first, count. */
typedef struct
{
    WifiSurvey *s;
    embed_u8 first;
    embed_u8 count;
} WifiSnifferSurveyResetArgs;

/** @brief What survey_add takes: s, channel, rssi, f. */
typedef struct
{
    WifiSurvey *s;
    embed_u8 channel;
    embed_i8 rssi;
    const WifiFrame *f;
} WifiSnifferSurveyAddArgs;

/** @brief What survey_get takes: s, channel. */
typedef struct
{
    const WifiSurvey *s;
    embed_u8 channel;
} WifiSnifferSurveyGetArgs;

/** @brief What survey_best takes: s, exclude_channel, out_channel, ... */
typedef struct
{
    const WifiSurvey *s;
    embed_u8 exclude_channel;
    embed_u8 *out_channel;
    embed_i8 *out_rssi;
} WifiSnifferSurveyBestArgs;

/** @brief What begin takes: first_chan, last_chan, dwell_ms. */
typedef struct
{
    embed_u8 first_chan;
    embed_u8 last_chan;
    embed_u16 dwell_ms;
} WifiSnifferBeginArgs;

/**
 * @brief 802.11 frame decode + traffic tally + RSSI roaming decision (PROTOCORE_ENABLE_WIFI_SNIFFER).
 *
 * A caller sets the members a call takes, invokes it through ::WifiSniffer with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   WifiSniffer.parse_args.frame = ...;
 *   WifiSniffer.parse_args.len = ...;
 *   WifiSniffer.parse_args.out = ...;
 *   WifiSniffer.parse(work);
 *   // Result: WifiSniffer.ok
 * @endcode
 *
 * @var WifiSnifferVars::parse_args
 *                                   what parse takes: frame, len, out
 * @var WifiSnifferVars::stats_reset_args
 *                                         what stats_reset takes: s
 * @var WifiSnifferVars::stats_add_args
 *                                       what stats_add takes: s, f
 * @var WifiSnifferVars::should_roam_args
 *                                         what should_roam takes: cur_rssi, cand_rssi, hysteresis_db
 * @var WifiSnifferVars::scan_init_args
 *                                       what scan_init takes: s, first, last, dwell_ms, now_ms
 * @var WifiSnifferVars::scan_due_args
 *                                      what scan_due takes: s, now_ms
 * @var WifiSnifferVars::scan_next_args
 *                                       what scan_next takes: s, now_ms
 * @var WifiSnifferVars::survey_reset_args
 *                                          what survey_reset takes: s, first, count
 * @var WifiSnifferVars::survey_add_args
 *                                        what survey_add takes: s, channel, rssi, f
 * @var WifiSnifferVars::survey_get_args
 *                                        what survey_get takes: s, channel
 * @var WifiSnifferVars::survey_best_args
 *                                         what survey_best takes: s, exclude_channel, out_channel,
 * @var WifiSnifferVars::begin_args
 *                                   what begin takes: first_chan, last_chan, dwell_ms
 * @var WifiSnifferVars::ok
 *                           true if len >= 10 and frame is non-null; false otherwise
 * @var WifiSnifferVars::value
 *                              the new channel, or 0 if s is null
 * @var WifiSnifferVars::ptr
 *                            the pointer a call reports
 * @var WifiSnifferVars::stats_out
 *                                   the running per-type tally the sniff fills
 * @var WifiSnifferVars::survey_out
 *                                   the per-channel survey the sniff fills
 * @var WifiSnifferVars::scan_out
 *                                   the channel-hop schedule the sniff is running
 * @var WifiSnifferNs::parse
 *                            decode the 802.11 MAC header of a captured frame. Requires at least ...
 * @var WifiSnifferNs::stats_reset
 *                                  zero a tally
 * @var WifiSnifferNs::stats_add
 *                                fold one decoded frame into the tally
 * @var WifiSnifferNs::should_roam
 *                                  channel-agility roaming decision
 * @var WifiSnifferNs::scan_init
 *                                start a sweep at first, dwelling dwell_ms per channel. Clamps to ...
 * @var WifiSnifferNs::scan_due
 *                               true once the current channel's dwell elapsed (wrap-safe ...
 * @var WifiSnifferNs::scan_next
 *                                advance to the next channel (wrapping to chan_first and counting a ...
 * @var WifiSnifferNs::survey_reset
 *                                   clear the survey to track count channels starting at first
 * @var WifiSnifferNs::survey_add
 *                                 fold one captured frame (on channel, at rssi) into the survey. ...
 * @var WifiSnifferNs::survey_get
 *                                 the survey entry for channel, or nullptr if it is outside the ...
 * @var WifiSnifferNs::survey_best
 *                                  find the strongest channel heard, ignoring exclude_channel (pass 0 ...
 * @var WifiSnifferNs::begin
 *                            start a live channel-hopping sniff across [first_chan, last_chan]. ...
 * @var WifiSnifferNs::tick
 *                           hop to the next channel when the dwell elapsed. Cheap to call ...
 * @var WifiSnifferNs::end
 *                          stop capture
 * @var WifiSnifferNs::stats
 *                            the running traffic tally (never null)
 * @var WifiSnifferNs::survey
 *                             the per-channel survey (never null)
 * @var WifiSnifferNs::scan
 *                           the live scan schedule (never null) - current channel, sweeps ...
 *
 * @c work is PROTOCORE_WIFI_SNIFFER_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    WifiSnifferParseArgs parse_args;
    WifiSnifferStatsResetArgs stats_reset_args;
    WifiSnifferStatsAddArgs stats_add_args;
    WifiSnifferShouldRoamArgs should_roam_args;
    WifiSnifferScanInitArgs scan_init_args;
    WifiSnifferScanDueArgs scan_due_args;
    WifiSnifferScanNextArgs scan_next_args;
    WifiSnifferSurveyResetArgs survey_reset_args;
    WifiSnifferSurveyAddArgs survey_add_args;
    WifiSnifferSurveyGetArgs survey_get_args;
    WifiSnifferSurveyBestArgs survey_best_args;
    WifiSnifferBeginArgs begin_args;
    embed_bool ok;
    embed_u8 value;
    const WifiChannelSurvey *ptr;
    const WifiStats *stats_out;
    const WifiSurvey *survey_out;
    const WifiScan *scan_out;
} WifiSnifferVars;

/** @brief The operands and the outcome. */
extern WifiSnifferVars WifiSnifferV;

/** @brief The entries. */
typedef struct
{
    void (*const parse)(const embed_u8 *work);
    void (*const stats_reset)(const embed_u8 *work);
    void (*const stats_add)(const embed_u8 *work);
    void (*const should_roam)(const embed_u8 *work);
    void (*const scan_init)(const embed_u8 *work);
    void (*const scan_due)(const embed_u8 *work);
    void (*const scan_next)(const embed_u8 *work);
    void (*const survey_reset)(const embed_u8 *work);
    void (*const survey_add)(const embed_u8 *work);
    void (*const survey_get)(const embed_u8 *work);
    void (*const survey_best)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const end)(embed_u8 *work);
    void (*const stats)(embed_u8 *work);
    void (*const survey)(embed_u8 *work);
    void (*const scan)(embed_u8 *work);
} WifiSnifferNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in WifiSnifferV, or a region of the borrow at a fixed offset.
void protocore_wifi_sniffer_parse(const embed_u8 *work);
void protocore_wifi_sniffer_stats_reset(const embed_u8 *work);
void protocore_wifi_sniffer_stats_add(const embed_u8 *work);
void protocore_wifi_sniffer_should_roam(const embed_u8 *work);
void protocore_wifi_sniffer_scan_init(const embed_u8 *work);
void protocore_wifi_sniffer_scan_due(const embed_u8 *work);
void protocore_wifi_sniffer_scan_next(const embed_u8 *work);
void protocore_wifi_sniffer_survey_reset(const embed_u8 *work);
void protocore_wifi_sniffer_survey_add(const embed_u8 *work);
void protocore_wifi_sniffer_survey_get(const embed_u8 *work);
void protocore_wifi_sniffer_survey_best(const embed_u8 *work);
void protocore_wifi_sniffer_begin(embed_u8 *work);
void protocore_wifi_sniffer_tick(embed_u8 *work);
void protocore_wifi_sniffer_end(embed_u8 *work);
void protocore_wifi_sniffer_stats(embed_u8 *work);
void protocore_wifi_sniffer_survey(embed_u8 *work);
void protocore_wifi_sniffer_scan(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `WifiSniffer.parse(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const WifiSnifferNs WifiSniffer __attribute__((unused)) = {
    .parse = protocore_wifi_sniffer_parse,
    .stats_reset = protocore_wifi_sniffer_stats_reset,
    .stats_add = protocore_wifi_sniffer_stats_add,
    .should_roam = protocore_wifi_sniffer_should_roam,
    .scan_init = protocore_wifi_sniffer_scan_init,
    .scan_due = protocore_wifi_sniffer_scan_due,
    .scan_next = protocore_wifi_sniffer_scan_next,
    .survey_reset = protocore_wifi_sniffer_survey_reset,
    .survey_add = protocore_wifi_sniffer_survey_add,
    .survey_get = protocore_wifi_sniffer_survey_get,
    .survey_best = protocore_wifi_sniffer_survey_best,
    .begin = protocore_wifi_sniffer_begin,
    .tick = protocore_wifi_sniffer_tick,
    .end = protocore_wifi_sniffer_end,
    .stats = protocore_wifi_sniffer_stats,
    .survey = protocore_wifi_sniffer_survey,
    .scan = protocore_wifi_sniffer_scan,
};

/**
 * @brief The PROTOCORE_WIFI_SNIFFER_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_wifi_sniffer_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WIFI_SNIFFER

#endif // PROTOCORE_WIFI_SNIFFER_H
