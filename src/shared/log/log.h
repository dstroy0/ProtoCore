// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file log.h
 * @brief Abstract logging whose disabled levels cost nothing at all (PROTOCORE_LOG_LEVEL).
 *
 * Instrumentation is only worth leaving in the source permanently if a build that does not want it
 * pays nothing for it - not a branch, not a call, and not a format string sitting in flash. A
 * runtime `if (level >= threshold)` fails that last part: every message is still linked in, and on
 * a device flash is the scarce resource.
 *
 * So the filter is the preprocessor. A call below PROTOCORE_LOG_LEVEL expands to a form that names its
 * arguments only inside `EMBED_SIZEOF(...)` - an unevaluated context - which emits no code and no string
 * literal, yet still runs the compiler's printf format checking over them and marks the arguments
 * used (so a variable read only by a log does not warn). Enable the level and the same line starts
 * logging, with no source change.
 *
 * Where an emitted line goes is the caller's choice: it is handed to server/logbuf's ring when
 * PROTOCORE_ENABLE_LOGBUF is on, and to a sink callback registered with ::LogNs::set_sink (a serial port,
 * syslog, a websocket console) if there is one.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LOG_H
#define PROTOCORE_LOG_H

#include "numeros_scribo/numeros_scribo.h"
#include "protocore_config.h"

EMBED_BEGIN_DECLS

/** @brief Receives an emitted line, already formatted. @p level is a PROTOCORE_LOG_LEVEL_* value. */
typedef void (*protocore_log_sink_fn)(embed_u8 level, const char *line);

/**
 * @brief Declared, never defined: only ever named inside `EMBED_SIZEOF`. Thus no call is ever generated.
 *
 * It exists to mark a discarded statement's arguments as used. Thus a variable read only by a log
 * does not warn its way into being deleted.
 */
int protocore_log_discard_args(const mmgr_field *spec, const mmgr_fval *v, embed_word nv);

/** @brief The discarded form: marks arguments used, emits nothing. */
#define PROTOCORE_LOG_DISCARD(spec, v, nv)                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)EMBED_SIZEOF(protocore_log_discard_args((spec), (v), (nv)));                                             \
    } while (0)

/** @brief One line to emit: its level, and the spec that shapes it. */
typedef struct
{
    embed_u8 level;         ///< the severity the line carries
    const mmgr_field *spec; ///< the shape of the message
    const mmgr_fval *v;     ///< the values that fill it
    embed_word nv;          ///< how many
} LogFrameArgs;

/**
 * @brief The frame logger.
 *
 * A caller sets the members a call takes and invokes it through ::Log. The installed sink is
 * internal; the level macros below do the member-set and the call in one statement.
 *
 * @var LogVars::frame
 *                         one line to emit: its level, and the spec that shapes it
 * @var LogVars::sink
 *                         the sink an install registers; EMBED_NULL clears it
 * @var LogNs::emit
 *                       build the line and route it to the ring and/or the sink
 * @var LogNs::set_sink
 *                       install (or clear) the sink emitted lines are handed to
 *
 * A spec, not a format string: the shape of the message is decided when the code is written. Thus
 * nothing here parses anything at runtime, and a build whose logs declare no float field links no
 * float formatter. A build with every level compiled out still carries the handle. Thus a caller
 * compiles either way and emit is the no-op.
 */
typedef struct
{
    LogFrameArgs frame;
    protocore_log_sink_fn sink;
} LogVars;

/** @brief The operands and the outcome. */
extern LogVars LogV;

/** @brief The entries. */
typedef struct
{
    void (*const emit)(const embed_u8 *work);
    void (*const set_sink)(embed_u8 *work);
} LogNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in LogV, or a region of the borrow at a fixed offset.
void protocore_log_emit(const embed_u8 *work);
void protocore_log_set_sink(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Log.emit(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const LogNs Log __attribute__((unused)) = {
    .emit = protocore_log_emit,
    .set_sink = protocore_log_set_sink,
};

/**
 * @brief The PROTOCORE_LOG_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_log_span(void);

/** @brief Set the frame members and emit, as one statement. */
#define PROTOCORE_LOG_EMIT(lvl, spec_, v_, nv_)                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        LogV.frame.level = (lvl);                                                                                      \
        LogV.frame.spec = (spec_);                                                                                     \
        LogV.frame.v = (v_);                                                                                           \
        LogV.frame.nv = (nv_);                                                                                         \
        Log.emit(protocore_log_span());                                                                                \
    } while (0)

#if PROTOCORE_LOG_LEVEL <= PROTOCORE_LOG_LEVEL_DEBUG
#define PROTOCORE_LOGD(spec, v, nv) PROTOCORE_LOG_EMIT(PROTOCORE_LOG_LEVEL_DEBUG, (spec), (v), (nv))
#else
#define PROTOCORE_LOGD(spec, v, nv) PROTOCORE_LOG_DISCARD((spec), (v), (nv))
#endif

#if PROTOCORE_LOG_LEVEL <= PROTOCORE_LOG_LEVEL_INFO
#define PROTOCORE_LOGI(spec, v, nv) PROTOCORE_LOG_EMIT(PROTOCORE_LOG_LEVEL_INFO, (spec), (v), (nv))
#else
#define PROTOCORE_LOGI(spec, v, nv) PROTOCORE_LOG_DISCARD((spec), (v), (nv))
#endif

#if PROTOCORE_LOG_LEVEL <= PROTOCORE_LOG_LEVEL_WARN
#define PROTOCORE_LOGW(spec, v, nv) PROTOCORE_LOG_EMIT(PROTOCORE_LOG_LEVEL_WARN, (spec), (v), (nv))
#else
#define PROTOCORE_LOGW(spec, v, nv) PROTOCORE_LOG_DISCARD((spec), (v), (nv))
#endif

#if PROTOCORE_LOG_LEVEL <= PROTOCORE_LOG_LEVEL_ERROR
#define PROTOCORE_LOGE(spec, v, nv) PROTOCORE_LOG_EMIT(PROTOCORE_LOG_LEVEL_ERROR, (spec), (v), (nv))
#else
#define PROTOCORE_LOGE(spec, v, nv) PROTOCORE_LOG_DISCARD((spec), (v), (nv))
#endif

EMBED_END_DECLS

#endif // PROTOCORE_LOG_H
