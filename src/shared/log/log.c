// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file log.c
 * @brief The emitted half of the PROTOCORE_LOG* macros (see log.h).
 *
 * Nothing here is compiled when PROTOCORE_LOG_LEVEL is PROTOCORE_NONE - not even the sink pointer - so a build that
 * logs nothing links no logging code and spends no BSS on it.
 */

#include "shared/log/log.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#include "numeros_scribo/numeros_scribo.h" // numer.build: the line is a spec, not a format string
#if PROTOCORE_ENABLE_LOGBUF
#include "server/core/logbuf/logbuf.h"
#endif

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_LOG_BORROW persistent bytes
} LogOwnCtx;
static LogOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(log_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_LOG_BORROW));
LocusCarcerum(log_span_site, MMGR_MINIMUM_SECURITY(log_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_log_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&log_span_site.log_span_cells, PROTOCORE_LOG_BORROW);
    }
    return s_own.borrow;
}

#if PROTOCORE_LOG_LEVEL < PROTOCORE_LOG_LEVEL_NONE

/**
 * @brief The logger's compile-time storage: just the sink a formatted line is handed to.
 */
struct LogStorage
{
    protocore_log_sink_fn sink;
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define LOG_OFF_CTX 0u
EMBED_STATIC_ASSERT(LOG_OFF_CTX + EMBED_SIZEOF(struct LogStorage) <= PROTOCORE_LOG_BORROW,
                    "PROTOCORE_LOG_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define LOG_CTX(w)                                                                                                     \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct LogStorage *)(const void *)((w) + LOG_OFF_CTX),                                \
        default: (struct LogStorage *)(void *)((w) + LOG_OFF_CTX))

void protocore_log_set_sink(embed_u8 *work)
{
    LOG_CTX(work)->sink = LogV.sink;
}

void protocore_log_emit(const embed_u8 *work)
{
    const embed_u8 level = LogV.frame.level;
    const mmgr_field *spec = LogV.frame.spec;

    if (!spec)
    {
        return;
    }

    // One line's worth of stack, matching what the ring can store. A spec whose worst case exceeds
    // it is a spec that was written wrong, not a runtime condition to absorb: every log frame
    // states its literals' lengths and bounds its string fields. Thus whether a message fits is
    // settled when the frame is declared. Nothing here decides it from the data.
    char line[PROTOCORE_LOG_LINE_LEN];
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = line, .cap = EMBED_SIZEOF(line), .spec = spec,
                     .vals = LogV.frame.v, .nvals = LogV.frame.nv);

#if PROTOCORE_ENABLE_LOGBUF
    LogbufV.line.level = level;
    LogbufV.line.msg = line;
    Logbuf.put(protocore_logbuf_span());
#endif
    if (LOG_CTX(work)->sink)
    {
        LOG_CTX(work)->sink(level, line);
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
LogVars LogV;

#else // every level compiled out: the handle stays so a caller still compiles

void protocore_log_emit(const embed_u8 *work)
{
    (void)work;
}

void protocore_log_set_sink(embed_u8 *work) // NOSONAR(c:S995): the LogNs table fixes it
{
    (void)work;
}

/** @brief The operands and the outcome. */
LogVars LogV;

#endif // PROTOCORE_LOG_LEVEL < PROTOCORE_LOG_LEVEL_NONE
