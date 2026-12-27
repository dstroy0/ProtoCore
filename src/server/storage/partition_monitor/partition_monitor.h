// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file partition_monitor.h
 * @brief Flash partition-map monitor (PROTOCORE_ENABLE_PARTITION_MONITOR).
 *
 * Reports the device's flash partition table as JSON for diagnostics / OTA
 * dashboards: each entry's label, a human "kind" (factory / ota / nvs / spiffs /
 * littlefs / coredump / ...), the raw type/subtype, flash offset, size, and which
 * app slot is currently running. The partition walk uses esp_partition /
 * esp_ota_ops (ESP32-only); the kind classifier and the JSON serializer are pure
 * and host-tested.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PARTITION_MONITOR_H
#define PROTOCORE_PARTITION_MONITOR_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_PARTITION_MONITOR

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief One flash partition entry. */
typedef struct
{
    char label[17];     ///< partition label (null-terminated).
    embed_u8 type;      ///< esp_partition type (0 = app, 1 = data).
    embed_u8 subtype;   ///< esp_partition subtype.
    embed_u32 address;  ///< flash offset (bytes).
    embed_u32 size;     ///< partition size (bytes).
    embed_bool running; ///< true for the currently-running app partition.
} protocore_partition_info;

/** @brief What kind takes: type, subtype. */
typedef struct
{
    embed_u8 type;
    embed_u8 subtype;
} PartitionMonitorKindArgs;

/** @brief What json takes: parts, count, out, cap. */
typedef struct
{
    const protocore_partition_info *parts;
    embed_u8 count;
    char *out;
    embed_u32 cap;
} PartitionMonitorJsonArgs;

/** @brief What collect takes: out, max. */
typedef struct
{
    protocore_partition_info *out;
    embed_u8 max;
} PartitionMonitorCollectArgs;

/** @brief What begin takes: path. */
typedef struct
{
    const char *path;
} PartitionMonitorBeginArgs;

/**
 * @brief Flash partition-map monitor (PROTOCORE_ENABLE_PARTITION_MONITOR). Reports the device's flash partition table
 * ...
 *
 * A caller sets the members a call takes, invokes it through ::PartitionMonitor with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   PartitionMonitor.kind_args.type = ...;
 *   PartitionMonitor.kind_args.subtype = ...;
 *   PartitionMonitor.kind(work);
 *   // Result: PartitionMonitor.text
 * @endcode
 *
 * @var PartitionMonitorVars::kind_args
 *                                       what kind takes: type, subtype
 * @var PartitionMonitorVars::json_args
 *                                       what json takes: parts, count, out, cap
 * @var PartitionMonitorVars::collect_args
 *                                          what collect takes: out, max
 * @var PartitionMonitorVars::begin_args
 *                                        what begin takes: path
 * @var PartitionMonitorVars::ok
 *                                a call's true/false outcome
 * @var PartitionMonitorVars::text
 *                                  the string a call reports
 * @var PartitionMonitorVars::n
 *                               characters written, or 0 if cap is too small
 * @var PartitionMonitorVars::u8
 *                                number of partitions written (<= max)
 * @var PartitionMonitorNs::kind
 *                                human name for a partition type/subtype (e.g. "factory", "ota", ...
 * @var PartitionMonitorNs::json
 *                                serialize a partition array as JSON `{"partitions":[...]}` into out
 * @var PartitionMonitorNs::collect
 *                                   walk the flash partition table into out (ESP32; 0 on host builds)
 * @var PartitionMonitorNs::begin
 *                                 serve the partition map as JSON at path (GET). Default "/partitions"
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    PartitionMonitorKindArgs kind_args;
    PartitionMonitorJsonArgs json_args;
    PartitionMonitorCollectArgs collect_args;
    PartitionMonitorBeginArgs begin_args;
    embed_bool ok;
    const char *text;
    embed_i32 n;
    embed_u8 u8;
} PartitionMonitorVars;

/** @brief The operands and the outcome. */
extern PartitionMonitorVars PartitionMonitorV;

/** @brief The entries. */
typedef struct
{
    void (*const kind)(const embed_u8 *work);
    void (*const json)(const embed_u8 *work);
    void (*const collect)(const embed_u8 *work);
    void (*const begin)(const embed_u8 *work);
} PartitionMonitorNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in PartitionMonitorV, or a region of the borrow at a fixed offset.
void protocore_partition_monitor_kind(const embed_u8 *work);
void protocore_partition_monitor_json(const embed_u8 *work);
void protocore_partition_monitor_collect(const embed_u8 *work);
void protocore_partition_monitor_begin(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `PartitionMonitor.kind(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const PartitionMonitorNs PartitionMonitor __attribute__((unused)) = {
    .kind = protocore_partition_monitor_kind,
    .json = protocore_partition_monitor_json,
    .collect = protocore_partition_monitor_collect,
    .begin = protocore_partition_monitor_begin,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PARTITION_MONITOR

#endif // PROTOCORE_PARTITION_MONITOR_H
