// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file netadapt.h
 * @brief Network adaptation decisions: TCP window sizing by free RAM + DHCP->static fallback
 *        (PROTOCORE_ENABLE_NETADAPT).
 *
 * Two pure decisions a network manager needs on a memory-constrained, sometimes-headless device:
 *
 *  - `protocore_netadapt_window()` - size the TCP receive window / RX buffer from the free heap. Thus a device
 *    with RAM to spare uses a bigger window for throughput while a low-memory one shrinks to stay alive.
 *    Keeps a reserve untouched and clamps to a sane [min, max].
 *
 *  - `protocore_netadapt_dhcp_fallback()` - decide when to stop waiting on DHCP and configure a static IP. Thus
 *    a node on a network with no DHCP server still comes up. Triggers once the elapsed wait exceeds the
 *    timeout or the retry budget is spent.
 *
 * Pure, zero heap, no stdlib, host-testable; the app applies the results (TCP window / interface config).
 */

#ifndef PROTOCORE_NETADAPT_H
#define PROTOCORE_NETADAPT_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_NETADAPT

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief What window takes: free_heap, reserve, min_win, max_win. */
typedef struct
{
    embed_word free_heap; ///< current free heap (bytes)
    embed_word reserve;   ///< heap to leave untouched for everything else (bytes)
    embed_u32 min_win;    ///< floor for the returned window (always usable)
    embed_u32 max_win;    ///< ceiling for the returned window
} NetadaptWindowArgs;

/** @brief What dhcp_fallback takes: elapsed_ms, attempts, timeout_ms, ... */
typedef struct
{
    embed_u32 elapsed_ms;   ///< time since the DHCP attempt started (ms)
    embed_u32 attempts;     ///< DHCP attempts made so far
    embed_u32 timeout_ms;   ///< per-run wait budget before falling back (ms)
    embed_u32 max_attempts; ///< attempt budget before falling back (0 = ignore the attempt count)
} NetadaptDhcpFallbackArgs;

/**
 * @brief Network adaptation decisions: TCP window sizing by free RAM + DHCP->static fallback ...
 *
 * A caller sets the members a call takes, invokes it through ::Netadapt with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Netadapt.window_args.free_heap = ...;
 *   Netadapt.window_args.reserve = ...;
 *   Netadapt.window_args.min_win = ...;
 *   Netadapt.window_args.max_win = ...;
 *   Netadapt.window(work);
 *   // Result: Netadapt.u32
 * @endcode
 *
 * @var NetadaptVars::window_args
 *                                 what window takes: free_heap, reserve, min_win, max_win
 * @var NetadaptVars::dhcp_fallback_args
 *                                        what dhcp_fallback takes: elapsed_ms, attempts, timeout_ms,
 * @var NetadaptVars::ok
 *                        true once the elapsed wait exceeds timeout_ms, or (when ...
 * @var NetadaptVars::u32
 *                         a window in [min_win, max_win]: min_win if the heap at/below the ...
 * @var NetadaptNs::window
 *                          recommend a TCP receive window / RX buffer size (bytes) from the ...
 * @var NetadaptNs::dhcp_fallback
 *                                 should we stop waiting on DHCP and switch to the configured static ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    NetadaptWindowArgs window_args;
    NetadaptDhcpFallbackArgs dhcp_fallback_args;
    embed_bool ok;
    embed_u32 u32;
} NetadaptVars;

/** @brief The operands and the outcome. */
extern NetadaptVars NetadaptV;

/** @brief The entries. */
typedef struct
{
    void (*const window)(const embed_u8 *work);
    void (*const dhcp_fallback)(const embed_u8 *work);
} NetadaptNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in NetadaptV, or a region of the borrow at a fixed offset.
void protocore_netadapt_window(const embed_u8 *work);
void protocore_netadapt_dhcp_fallback(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Netadapt.window(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const NetadaptNs Netadapt __attribute__((unused)) = {
    .window = protocore_netadapt_window,
    .dhcp_fallback = protocore_netadapt_dhcp_fallback,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NETADAPT

#endif // PROTOCORE_NETADAPT_H
