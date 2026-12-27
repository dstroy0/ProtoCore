// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hotswap.h
 * @brief Safeties for removable storage that can vanish mid-write (PROTOCORE_ENABLE_HOTSWAP).
 *
 * An SD card is a connector, and a connector can be pulled - during a log append, an upload, a
 * core-dump save. The failure is nasty because it is quiet: the driver keeps handing back a mounted
 * volume, every write reports an error nobody checks, and the code carries on believing it has
 * storage. What should happen instead is that the medium is declared unusable, stale handles are
 * dropped, and callers are told to stop and not write into nothing.
 *
 * That is what this owns. One state machine per volume:
 *
 *     ABSENT  --probe finds a card, mount succeeds-->  READY
 *     READY   --fail_threshold consecutive I/O errors-->  FAULTED  (unmount fires immediately)
 *     FAULTED --probe interval elapses, remount succeeds-->  READY
 *
 * The threshold matters: a single failed write is not proof a card left (a transient bus error, a
 * full volume). Thus one error does not tear down a working volume. A run of them is proof enough.
 * Any success resets the run. Thus intermittent noise never accumulates into a false removal.
 *
 * Callers gate on `protocore_hotswap_ready()` and report every filesystem outcome through
 * `protocore_hotswap_io()`. It is deliberately **fail-closed**: while not READY, ready() is false. Thus a
 * caller that honors it writes nothing and not writing into a stale mount.
 *
 * The core is pure and takes an explicit `now`. Thus the whole state machine is host-testable with a
 * synthetic clock; the device binding is three app callbacks (mount / unmount / optional
 * card-detect), because how a volume is mounted is the application's business, not this owner's.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HOTSWAP_H
#define PROTOCORE_HOTSWAP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_HOTSWAP

EMBED_BEGIN_DECLS

// PROTOCORE_HOTSWAP_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its arena. A
// caller takes them once, and passes the pointer to every call. This module alone sets their layout, and this
// file never names it.

/** @brief Where a removable volume currently stands. */
EMBED_ENUM_BYTE(StorageState,
                STORAGE_STATE_ABSENT = 0,  ///< nothing mounted; no filesystem call is safe.
                STORAGE_STATE_READY = 1,   ///< mounted and healthy.
                STORAGE_STATE_FAULTED = 2, ///< was mounted, I/O is failing; unmounted and awaiting a remount probe.
);

/** @brief The whole state machine. Pure: it decides, the binding acts. */
typedef struct
{
    StorageState state;          ///< current state.
    embed_u8 fail_run;           ///< consecutive I/O failures seen while READY.
    embed_u8 fail_threshold;     ///< failures in a row that declare the medium gone (>= 1).
    embed_u32 probe_interval_ms; ///< minimum gap between remount attempts while not READY.
    embed_u32 last_probe_ms;     ///< when the last probe ran.
    embed_u32 mounts;            ///< successful mounts since init (a removal/insert cycle count).
    embed_u32 faults;            ///< times a healthy volume was declared faulted.
} HotswapCore;

/** @brief Mount the volume. @return true on success. */
typedef embed_bool (*protocore_hotswap_mount)(void *ctx);

/** @brief Drop the mount and any handles it owns. Must tolerate being called when not mounted. */
typedef void (*protocore_hotswap_unmount)(void *ctx);

/** @brief Optional card-detect probe. nullptr means "assume present and let the mount decide". */
typedef embed_bool (*protocore_hotswap_present)(void *ctx);

/** @brief Fired on every state change. Thus an app can log it or light an LED. */
typedef void (*protocore_hotswap_event)(StorageState from, StorageState to, void *ctx);

/** @brief What core_init takes: c, fail_threshold, probe_interval_ms, ... */
typedef struct
{
    HotswapCore *c;
    embed_u8
        fail_threshold; ///< consecutive I/O errors that declare the medium gone; clamped to >= 1. Starting ABSENT ...
    embed_u32 probe_interval_ms;
    embed_u32 now;
} HotswapCoreInitArgs;

/** @brief What core_io takes: c, ok. */
typedef struct
{
    HotswapCore *c;
    embed_bool ok;
} HotswapCoreIoArgs;

/** @brief What core_due takes: c, now. */
typedef struct
{
    const HotswapCore *c;
    embed_u32 now;
} HotswapCoreDueArgs;

/** @brief What core_probe takes: c, present, mounted, now. */
typedef struct
{
    HotswapCore *c;
    embed_bool present; ///< true if a medium appears to be there (card-detect, or "assume yes" without one)
    embed_bool mounted; ///< true if the mount actually succeeded. Present-but-unmountable stays ABSENT and not ...
    embed_u32 now;
} HotswapCoreProbeArgs;

/** @brief What begin takes: mount, unmount, present, ctx. */
typedef struct
{
    protocore_hotswap_mount mount;
    protocore_hotswap_unmount unmount;
    protocore_hotswap_present present;
    void *ctx;
} HotswapBeginArgs;

/** @brief What set_event_cb takes: cb. */
typedef struct
{
    protocore_hotswap_event cb;
} HotswapSetEventCbArgs;

/** @brief What poll_at takes: now. */
typedef struct
{
    embed_u32 now;
} HotswapPollAtArgs;

/** @brief What io takes: ok. */
typedef struct
{
    embed_bool ok;
} HotswapIoArgs;

/** @brief What state_name takes: s. */
typedef struct
{
    StorageState s;
} HotswapStateNameArgs;

/** @brief What json takes: out, cap. */
typedef struct
{
    char *out;
    embed_word cap;
} HotswapJsonArgs;

/**
 * @brief Safeties for removable storage that can vanish mid-write (PROTOCORE_ENABLE_HOTSWAP).
 *
 * A caller sets the members a call takes, invokes it through ::Hotswap with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Hotswap.core_init_args.c = ...;
 *   Hotswap.core_init_args.fail_threshold = ...;
 *   Hotswap.core_init_args.probe_interval_ms = ...;
 *   Hotswap.core_init_args.now = ...;
 *   Hotswap.core_init(work);
 * @endcode
 *
 * @var HotswapVars::core_init_args
 *                                   what core_init takes: c, fail_threshold, probe_interval_ms,
 * @var HotswapVars::core_io_args
 *                                 what core_io takes: c, ok
 * @var HotswapVars::core_due_args
 *                                  what core_due takes: c, now
 * @var HotswapVars::core_probe_args
 *                                    what core_probe takes: c, present, mounted, now
 * @var HotswapVars::begin_args
 *                               what begin takes: mount, unmount, present, ctx
 * @var HotswapVars::set_event_cb_args
 *                                      what set_event_cb takes: cb
 * @var HotswapVars::poll_at_args
 *                                 what poll_at takes: now
 * @var HotswapVars::io_args
 *                            what io takes: ok
 * @var HotswapVars::state_name_args
 *                                    what state_name takes: s
 * @var HotswapVars::json_args
 *                              what json takes: out, cap
 * @var HotswapVars::ok
 *                       true if the state changed (so the binding knows to unmount + notify)
 * @var HotswapVars::value
 *                          the value a call reports
 * @var HotswapVars::text
 *                         the string a call reports
 * @var HotswapVars::n
 *                      length written (excl NUL), or 0 on overflow
 * @var HotswapNs::core_init
 *                            initialize to ABSENT at now
 * @var HotswapNs::core_io
 *                          report one filesystem outcome. A success while READY clears the ...
 * @var HotswapNs::core_due
 *                           is a (re)mount probe due at now? Only while not READY, and only ...
 * @var HotswapNs::core_probe
 *                             report what a probe found
 * @var HotswapNs::begin
 *                        install the callbacks and reset to ABSENT. A first poll will ...
 * @var HotswapNs::set_event_cb
 *                               install (or clear, with nullptr) the state-change callback
 * @var HotswapNs::poll
 *                       run the state machine: probe when due, unmount on a fresh fault. ...
 * @var HotswapNs::poll_at
 *                          poll_at
 * @var HotswapNs::ready
 *                        is it safe to touch the filesystem right now? The gate every caller ...
 * @var HotswapNs::io
 *                     report a filesystem outcome; unmounts and notifies if this is the ...
 * @var HotswapNs::state
 *                        current state
 * @var HotswapNs::state_name
 *                             short name for s ("absent" / "ready" / "faulted"), for logs and JSON
 * @var HotswapNs::json
 *                       serialize as `{"storage":"ready","mounts":N,"faults":N}` for a ...
 *
 * @c work is PROTOCORE_HOTSWAP_BORROW bytes the CALLER took, at an address it knows. It is not held past the call. Thus
 * nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */
typedef struct
{
    HotswapCoreInitArgs core_init_args;
    HotswapCoreIoArgs core_io_args;
    HotswapCoreDueArgs core_due_args;
    HotswapCoreProbeArgs core_probe_args;
    HotswapBeginArgs begin_args;
    HotswapSetEventCbArgs set_event_cb_args;
    HotswapPollAtArgs poll_at_args;
    HotswapIoArgs io_args;
    HotswapStateNameArgs state_name_args;
    HotswapJsonArgs json_args;
    embed_bool ok;
    StorageState value;
    const char *text;
    embed_word n;
} HotswapVars;

/** @brief The operands and the outcome. */
extern HotswapVars HotswapV;

/** @brief The entries. */
typedef struct
{
    void (*const core_init)(const embed_u8 *work);
    void (*const core_io)(const embed_u8 *work);
    void (*const core_due)(const embed_u8 *work);
    void (*const core_probe)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const set_event_cb)(embed_u8 *work);
    void (*const poll)(embed_u8 *work);
    void (*const poll_at)(embed_u8 *work);
    void (*const ready)(embed_u8 *work);
    void (*const io)(embed_u8 *work);
    void (*const state)(embed_u8 *work);
    void (*const state_name)(const embed_u8 *work);
    void (*const json)(embed_u8 *work);
} HotswapNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in HotswapV, or a region of the borrow at a fixed offset.
void protocore_hotswap_core_init(const embed_u8 *work);
void protocore_hotswap_core_io(const embed_u8 *work);
void protocore_hotswap_core_due(const embed_u8 *work);
void protocore_hotswap_core_probe(const embed_u8 *work);
void protocore_hotswap_begin(embed_u8 *work);
void protocore_hotswap_set_event_cb(embed_u8 *work);
void protocore_hotswap_poll(embed_u8 *work);
void protocore_hotswap_poll_at(embed_u8 *work);
void protocore_hotswap_ready(embed_u8 *work);
void protocore_hotswap_io(embed_u8 *work);
void protocore_hotswap_state(embed_u8 *work);
void protocore_hotswap_state_name(const embed_u8 *work);
void protocore_hotswap_json(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Hotswap.core_init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const HotswapNs Hotswap __attribute__((unused)) = {
    .core_init = protocore_hotswap_core_init,
    .core_io = protocore_hotswap_core_io,
    .core_due = protocore_hotswap_core_due,
    .core_probe = protocore_hotswap_core_probe,
    .begin = protocore_hotswap_begin,
    .set_event_cb = protocore_hotswap_set_event_cb,
    .poll = protocore_hotswap_poll,
    .poll_at = protocore_hotswap_poll_at,
    .ready = protocore_hotswap_ready,
    .io = protocore_hotswap_io,
    .state = protocore_hotswap_state,
    .state_name = protocore_hotswap_state_name,
    .json = protocore_hotswap_json,
};

/**
 * @brief The PROTOCORE_HOTSWAP_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_hotswap_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HOTSWAP

#endif // PROTOCORE_HOTSWAP_H
