// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dashboard.h
 * @brief Real-time SVG telemetry dashboard (PROTOCORE_ENABLE_DASHBOARD).
 *
 * One fixed compile-time protocore_widget table declares the widgets - no heap,
 * fixed at link. protocore_dashboard_begin() serves three things at @p path:
 * @code{.c}
 *   - GET path           the self-contained SVG dashboard page (from web);
 *   - GET path/layout    the widget table serialized as a JSON array;
 * @endcode
 *   - SSE path/stream     a live stream of the current values.
 * The page fetches the layout, renders one SVG widget per entry, and updates them
 * from the SSE value stream. The application feeds readings with
 * protocore_dashboard_set(key, value) and pushes them with protocore_dashboard_publish().
 *
 * The widget-table -> JSON serializers (layout + values) are pure and have no
 * server dependency. Thus they unit-test on the host. Requires PROTOCORE_ENABLE_SSE.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DASHBOARD_H
#define PROTOCORE_DASHBOARD_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_DASHBOARD

EMBED_BEGIN_DECLS

// PROTOCORE_DASHBOARD_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its arena.
// A caller takes them once, and passes the pointer to every call. This module alone sets their layout, and
// this file never names it.

/** @brief Widget rendering / interaction style. */
EMBED_ENUM_BYTE(protocore_widget_type,
                // Display widgets - updated from the SSE value stream.
                PROTOCORE_WIDGET_VALUE = 0, ///< plain numeric readout
                PROTOCORE_WIDGET_GAUGE,     ///< radial arc gauge over [min, max]
                PROTOCORE_WIDGET_BAR,       ///< horizontal bar over [min, max]
                PROTOCORE_WIDGET_SPARKLINE, ///< recent-history SVG line over [min, max]
                PROTOCORE_WIDGET_CHART,     ///< dense Canvas line chart over [min, max]
                // Control widgets - send values back to the device over WebSocket.
                PROTOCORE_WIDGET_BUTTON, ///< momentary button -> control value 1
                PROTOCORE_WIDGET_TOGGLE, ///< on/off toggle -> control value 0/1 (reflects SSE state)
                PROTOCORE_WIDGET_SLIDER  ///< range slider over [min, max] -> control value
);

/** @brief Control callback: invoked when a control widget sends a value over WebSocket. The value is in thousandths. */
typedef void (*protocore_control_cb)(const char *key, embed_i64 value_milli);

/** @brief One dashboard widget, declared in a fixed compile-time table. */
typedef struct
{
    protocore_widget_type type; ///< rendering style.
    const char *label;          ///< display label.
    const char *key;            ///< telemetry source key (matches protocore_dashboard_set()).
    embed_i64 min_milli;        ///< scale minimum in thousandths (gauge / bar / sparkline).
    embed_i64 max_milli;        ///< scale maximum in thousandths.
    const char *unit;           ///< unit suffix shown by the widget (may be "").
} protocore_widget;

/** @brief What configure takes: widgets, count. */
typedef struct
{
    const protocore_widget *widgets;
    embed_u8 count;
} DashboardConfigureArgs;

/** @brief What set takes: key, value_milli. The value is in thousandths: 23.5 is 23500. */
typedef struct
{
    const char *key;
    embed_i64 value_milli;
} DashboardSetArgs;

/** @brief What layout_json takes: out, cap. */
typedef struct
{
    char *out;
    embed_u32 cap;
} DashboardLayoutJsonArgs;

/** @brief What values_json takes: out, cap. */
typedef struct
{
    char *out;
    embed_u32 cap;
} DashboardValuesJsonArgs;

/** @brief What on_control takes: cb. */
typedef struct
{
    protocore_control_cb cb;
} DashboardOnControlArgs;

/** @brief What parse_control takes: msg, key_out, key_cap, value_out. The value is in thousandths. */
typedef struct
{
    const char *msg;
    char *key_out;
    embed_word key_cap;
    embed_i64 *value_out;
} DashboardParseControlArgs;

/** @brief What dispatch_control takes: msg. */
typedef struct
{
    const char *msg;
} DashboardDispatchControlArgs;

/** @brief What begin takes: path, widgets, count. */
typedef struct
{
    const char *path;
    const protocore_widget *widgets;
    embed_u8 count;
} DashboardBeginArgs;

/**
 * @brief Real-time SVG telemetry dashboard (PROTOCORE_ENABLE_DASHBOARD).
 *
 * A caller sets the members that a call takes, and invokes it through ::Dashboard with its borrow. Then it reads the
 * outcome from the same handle.
 *
 * @code{.c}
 *   Dashboard.configure_args.widgets = ...;
 *   Dashboard.configure_args.count = ...;
 *   Dashboard.configure(work);
 * @endcode
 *
 * @var DashboardVars::configure_args
 *                                     what configure takes: widgets, count
 * @var DashboardVars::set_args
 *                               what set takes: key, value
 * @var DashboardVars::layout_json_args
 *                                       what layout_json takes: out, cap
 * @var DashboardVars::values_json_args
 *                                       what values_json takes: out, cap
 * @var DashboardVars::on_control_args
 *                                      what on_control takes: cb
 * @var DashboardVars::parse_control_args
 *                                         what parse_control takes: msg, key_out, key_cap, value_out
 * @var DashboardVars::dispatch_control_args
 *                                            what dispatch_control takes: msg
 * @var DashboardVars::begin_args
 *                                 what begin takes: path, widgets, count
 * @var DashboardVars::ok
 *                         true if well-formed; writes the key (bounded by key_cap) and value
 * @var DashboardVars::value
 *                            number of characters written, or 0 if cap is too small
 * @var DashboardNs::configure
 *                              bind the widget table and reset every value to 0
 * @var DashboardNs::set
 *                        set a widget's current value by key. false if the key is unknown
 * @var DashboardNs::layout_json
 *                                serialize the widget layout as a JSON array into out
 * @var DashboardNs::values_json
 *                                serialize the current values as a JSON object {key:value,...} into ...
 * @var DashboardNs::on_control
 *                               register the callback invoked when a control widget sends a value
 * @var DashboardNs::parse_control
 *                                  parse a control message `{"k":"<key>","v":<number>}` from the page
 * @var DashboardNs::dispatch_control
 *                                     parse a control message and invoke the registered control callback
 * @var DashboardNs::begin
 *                          serve the dashboard at path (page, layout JSON, and SSE value ...
 * @var DashboardNs::publish
 *                            broadcast the current values to all SSE subscribers (after ...
 *
 * @c work is PROTOCORE_DASHBOARD_BORROW bytes the CALLER took, at an address it knows. No call keeps it.
 * Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */
typedef struct
{
    DashboardConfigureArgs configure_args;
    DashboardSetArgs set_args;
    DashboardLayoutJsonArgs layout_json_args;
    DashboardValuesJsonArgs values_json_args;
    DashboardOnControlArgs on_control_args;
    DashboardParseControlArgs parse_control_args;
    DashboardDispatchControlArgs dispatch_control_args;
    DashboardBeginArgs begin_args;
    embed_bool ok;
    embed_i32 value;
} DashboardVars;

/** @brief The operands and the outcome. */
extern DashboardVars DashboardV;

/** @brief The entries. */
typedef struct
{
    void (*const configure)(embed_u8 *work);
    void (*const set)(embed_u8 *work);
    void (*const layout_json)(embed_u8 *work);
    void (*const values_json)(embed_u8 *work);
    void (*const on_control)(embed_u8 *work);
    void (*const parse_control)(const embed_u8 *work);
    void (*const dispatch_control)(embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const publish)(embed_u8 *work);
} DashboardNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in DashboardV, or a region of the borrow at a fixed offset.
void protocore_dashboard_configure(embed_u8 *work);
void protocore_dashboard_set(embed_u8 *work);
void protocore_dashboard_layout_json(embed_u8 *work);
void protocore_dashboard_values_json(embed_u8 *work);
void protocore_dashboard_on_control(embed_u8 *work);
void protocore_dashboard_parse_control(const embed_u8 *work);
void protocore_dashboard_dispatch_control(embed_u8 *work);
void protocore_dashboard_begin(embed_u8 *work);
void protocore_dashboard_publish(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Dashboard.configure(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const DashboardNs Dashboard EMBED_UNUSED = {
    .configure = protocore_dashboard_configure,
    .set = protocore_dashboard_set,
    .layout_json = protocore_dashboard_layout_json,
    .values_json = protocore_dashboard_values_json,
    .on_control = protocore_dashboard_on_control,
    .parse_control = protocore_dashboard_parse_control,
    .dispatch_control = protocore_dashboard_dispatch_control,
    .begin = protocore_dashboard_begin,
    .publish = protocore_dashboard_publish,
};

/**
 * @brief The PROTOCORE_DASHBOARD_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_dashboard_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DASHBOARD

#endif // PROTOCORE_DASHBOARD_H
