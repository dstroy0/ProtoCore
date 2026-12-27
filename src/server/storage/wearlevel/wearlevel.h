// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file wearlevel.h
 * @brief Flash wear-leveling slot selector (PROTOCORE_ENABLE_WEARLEVEL).
 *
 * Flash/NVS cells wear out after a bounded number of erase cycles. Thus a device that repeatedly writes a
 * record (a log line, a config snapshot, a counter) to the *same* location burns that block out early.
 * This is the pure core of wear leveling: given a per-slot erase/write count, `protocore_wearlevel_pick`
 * returns the least-worn slot to write next. Thus writes spread evenly and the whole region ages together.
 *
 * The app owns the actual slots (NVS keys, flash sectors, VFS files) and the persisted counts. This core
 * just decides *where* the next write goes and reports the wear imbalance. Pure, zero heap, no stdlib,
 * so it is fully host-testable. It composes with the mount (the storage medium) and server/logbuf
 * (whose sink can offload to a wear-leveled store).
 */

#ifndef PROTOCORE_WEARLEVEL_H
#define PROTOCORE_WEARLEVEL_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_WEARLEVEL

EMBED_BEGIN_DECLS

/** @brief The slot table a call reads, and the slot it names. */
typedef struct
{
    const embed_u32 *counts; ///< per-slot write/erase counts; the app persists these across boots
    embed_u32 *counts_rw;    ///< the same table, where a mark writes to it
    embed_word n;            ///< number of slots
    embed_word idx;          ///< the slot a mark records a write to
} WearArgs;

/**
 * @brief The wear-levelling policy over a caller-owned count table.
 *
 * A caller sets the members a call takes, invokes it through ::Wearlevel, and reads the outcome off
 * the same handle. The table is the caller's; nothing is held here.
 *
 * @var WearlevelVars::args
 *                               the slot table a call reads, and the slot it names
 * @var WearlevelVars::n_out
 *                               the slot a pick chose
 * @var WearlevelVars::spread
 *                               the imbalance a spread reports
 * @var WearlevelNs::pick
 *                             the least-worn slot to write next
 * @var WearlevelNs::mark
 *                             record a write to args.idx (saturating. Thus a count never wraps to 0)
 * @var WearlevelNs::imbalance
 *                             max count - min count across the slots (0 = perfectly level)
 *
 * pick round-robins naturally: after writing to the chosen slot the app bumps its count with mark,
 * so the next pick moves on and the region wears uniformly. Ties resolve to the lowest index, and a
 * null table or zero length picks 0. imbalance is a monotone health metric for a /health-style
 * endpoint: it stays small under pick+mark and grows if the app writes off-policy.
 *
 * No storage member: every call works in the caller's table.
 */
typedef struct
{
    WearArgs args;
    embed_word n_out;
    embed_u32 spread;
} WearlevelVars;

/** @brief The operands and the outcome. */
extern WearlevelVars WearlevelV;

/** @brief The entries. */
typedef struct
{
    void (*const pick)(const embed_u8 *work);
    void (*const mark)(const embed_u8 *work);
    void (*const imbalance)(const embed_u8 *work);
} WearlevelNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in WearlevelV, or a region of the borrow at a fixed offset.
void protocore_wearlevel_pick(const embed_u8 *work);
void protocore_wearlevel_mark(const embed_u8 *work);
void protocore_wearlevel_imbalance(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Wearlevel.pick(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const WearlevelNs Wearlevel __attribute__((unused)) = {
    .pick = protocore_wearlevel_pick,
    .mark = protocore_wearlevel_mark,
    .imbalance = protocore_wearlevel_imbalance,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WEARLEVEL

#endif // PROTOCORE_WEARLEVEL_H
