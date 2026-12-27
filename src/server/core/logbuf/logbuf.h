// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file logbuf.h
 * @brief Fixed-RAM rotating log buffer with severity traps (PROTOCORE_ENABLE_LOGBUF).
 *
 * Keeps the last PROTOCORE_LOG_LINES log lines in a fixed ring (the oldest is pruned
 * on overflow - no heap, bounded latency), each line stored as `<L> message`
 * where L is the severity letter. Dump the ring oldest-first for a `/logs`
 * endpoint, and register a trap callback that fires when a line is logged at or
 * above a severity threshold (forward criticals as an SNMP trap / webhook). Pure
 * and fully host-tested - no vendor dependency.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LOGBUF_H
#define PROTOCORE_LOGBUF_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_LOGBUF

EMBED_BEGIN_DECLS

/** @brief Severity levels (ordered low -> high). Compared (level >= threshold) and passed through the
 *  embed_u8 trap-callback ABI. Thus integer constants in a namespacing struct - cast-free. */
#define PROTOCORE_LOG_DEBUG 0
#define PROTOCORE_LOG_INFO 1
#define PROTOCORE_LOG_WARN 2
#define PROTOCORE_LOG_ERROR 3

/** @brief Trap callback: fired for a line logged at level >= the threshold. */
typedef void (*protocore_log_trap_fn)(embed_u8 level, const char *line);

/** @brief What one append carries. */
typedef struct
{
    embed_u8 level;  ///< severity; the line is stored as `<L> msg`
    const char *msg; ///< the message; EMBED_NULL renders empty
} LogLineArgs;

/** @brief Where a dump writes, and the line a lookup names. */
typedef struct
{
    char *out;      ///< where a dump writes the held lines, oldest-first, newline-separated
    embed_word cap; ///< how much room it has
    embed_u16 i;    ///< the line a lookup names (0 = oldest .. count-1 = newest)
} LogReadArgs;

/** @brief What a trap fires on. */
typedef struct
{
    embed_u8 threshold;       ///< fire for a line logged at this level or above; 0xFF disables
    protocore_log_trap_fn cb; ///< what fires; EMBED_NULL leaves the trap off
} LogTrapArgs;

/**
 * @brief The in-memory log ring.
 *
 * A caller sets the members a call takes, invokes it through ::Logbuf, and reads the outcome off the
 * same handle. The ring itself is internal.
 *
 * @var LogbufVars::line
 *                            what one append carries
 * @var LogbufVars::read
 *                            where a dump writes, and the line a lookup names
 * @var LogbufVars::trap
 *                            what a trap fires on
 * @var LogbufVars::count
 *                            lines currently held (0 .. PROTOCORE_LOG_LINES)
 * @var LogbufVars::text
 *                            the line a lookup reports, or EMBED_NULL when the index is out of range
 * @var LogbufVars::n
 *                            characters a dump wrote, or 0 when the buffer is too small
 * @var LogbufNs::reset
 *                          empty the ring and clear the line count
 * @var LogbufNs::put
 *                          append one line, truncated to fit
 * @var LogbufNs::held
 *                          how many lines are held
 * @var LogbufNs::at
 *                          one held line by index
 * @var LogbufNs::dump
 *                          every held line, oldest-first, newline-separated
 * @var LogbufNs::set_trap
 *                          install the severity trap
 *
 * dump fails closed: a buffer that cannot hold every line writes nothing and reports 0.
 */
typedef struct
{
    LogLineArgs line;
    LogReadArgs read;
    LogTrapArgs trap;
    embed_u16 count;
    const char *text;
    int n;
} LogbufVars;

/** @brief The operands and the outcome. */
extern LogbufVars LogbufV;

/** @brief The entries. */
typedef struct
{
    void (*const reset)(embed_u8 *work);
    void (*const put)(embed_u8 *work);
    void (*const held)(embed_u8 *work);
    void (*const at)(embed_u8 *work);
    void (*const dump)(embed_u8 *work);
    void (*const set_trap)(embed_u8 *work);
} LogbufNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in LogbufV, or a region of the borrow at a fixed offset.
void protocore_logbuf_reset(embed_u8 *work);
void protocore_logbuf_put(embed_u8 *work);
void protocore_logbuf_held(embed_u8 *work);
void protocore_logbuf_at(embed_u8 *work);
void protocore_logbuf_dump(embed_u8 *work);
void protocore_logbuf_set_trap(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Logbuf.reset(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const LogbufNs Logbuf __attribute__((unused)) = {
    .reset = protocore_logbuf_reset,
    .put = protocore_logbuf_put,
    .held = protocore_logbuf_held,
    .at = protocore_logbuf_at,
    .dump = protocore_logbuf_dump,
    .set_trap = protocore_logbuf_set_trap,
};

/**
 * @brief The PROTOCORE_LOGBUF_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_logbuf_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LOGBUF

#endif // PROTOCORE_LOGBUF_H
