// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file logbuf.c
 * @brief Fixed-RAM rotating log ring + severity trap - implementation (pure).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_LOGBUF

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h" // the one frame engine
#include "server/core/logbuf/logbuf.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.

EMBED_BEGIN_DECLS

// A log line is its severity letter, a space, then the message.
static const mmgr_field LOG_LINE[] = {MMGR_CH, {MMGR_FK_LIT, 0, 1, " "}, MMGR_STR, MMGR_END};

/**
 * @brief The ring's compile-time storage: the lines, their severities, and the cursors over them.
 */
struct LogbufStorage
{
    char lines[PROTOCORE_LOG_LINES][PROTOCORE_LOG_LINE_LEN]; // ring storage (BSS)
    embed_u8 level[PROTOCORE_LOG_LINES];                     // per-line severity
    embed_u16 head;                                          // index of the oldest line
    embed_u16 count;                                         // lines currently held
    embed_u8 trap_threshold;                                 // set with `trap` by the set_trap call; 0xFF disables
    protocore_log_trap_fn trap; // EMBED_NULL until set. The null check gates trap_threshold
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define LOGBUF_OFF_CTX 0u
EMBED_STATIC_ASSERT(LOGBUF_OFF_CTX + EMBED_SIZEOF(struct LogbufStorage) <= PROTOCORE_LOGBUF_BORROW,
                    "PROTOCORE_LOGBUF_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define LOGBUF_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct LogbufStorage *)(const void *)((w) + LOGBUF_OFF_CTX),                          \
        default: (struct LogbufStorage *)(void *)((w) + LOGBUF_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_LOGBUF_BORROW persistent bytes
} LogbufOwnCtx;
static LogbufOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(logbuf_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_LOGBUF_BORROW));
LocusCarcerum(logbuf_span_site, MMGR_MINIMUM_SECURITY(logbuf_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_logbuf_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&logbuf_span_site.logbuf_span_cells, PROTOCORE_LOGBUF_BORROW);
    }
    return s_own.borrow;
}

static char level_letter(embed_u8 level)
{
    switch (level)
    {
    case PROTOCORE_LOG_ERROR:
        return 'E';
    case PROTOCORE_LOG_WARN:
        return 'W';
    case PROTOCORE_LOG_INFO:
        return 'I';
    default:
        return 'D';
    }
}

void protocore_logbuf_reset(embed_u8 *work)
{
    LOGBUF_CTX(work)->head = 0;
    LOGBUF_CTX(work)->count = 0;
}

void protocore_logbuf_put(embed_u8 *work)
{
    const embed_u8 level = LogbufV.line.level;
    embed_u16 slot;

    if (LOGBUF_CTX(work)->count < PROTOCORE_LOG_LINES)
    {
        slot = (embed_u16)((LOGBUF_CTX(work)->head + LOGBUF_CTX(work)->count) % PROTOCORE_LOG_LINES);
        LOGBUF_CTX(work)->count++;
    }
    else // full: overwrite the oldest and advance head
    {
        slot = LOGBUF_CTX(work)->head;
        LOGBUF_CTX(work)->head = (embed_u16)((LOGBUF_CTX(work)->head + 1) % PROTOCORE_LOG_LINES);
    }
    // A EMBED_NULL msg renders empty and an over-long line empties the slot, both from the frame contract.
    EMBED_CALL(numer.build, NumerosCfg, .out = LOGBUF_CTX(work)->lines[slot], .cap = PROTOCORE_LOG_LINE_LEN,
               .spec = LOG_LINE,
               .vals = (const mmgr_fval[]){MMGR_VCH(level_letter(level)), MMGR_VSTR(LogbufV.line.msg)}, .nvals = 2);
    LOGBUF_CTX(work)->level[slot] = level;

    if (LOGBUF_CTX(work)->trap && level >= LOGBUF_CTX(work)->trap_threshold)
    {
        LOGBUF_CTX(work)->trap(level, LOGBUF_CTX(work)->lines[slot]);
    }
}

void protocore_logbuf_held(embed_u8 *work)
{
    LogbufV.count = LOGBUF_CTX(work)->count;
}

void protocore_logbuf_at(embed_u8 *work)
{
    const embed_u16 i = LogbufV.read.i;

    LogbufV.text = EMBED_NULL;
    if (i >= LOGBUF_CTX(work)->count)
    {
        return;
    }
    LogbufV.text = LOGBUF_CTX(work)->lines[(LOGBUF_CTX(work)->head + i) % PROTOCORE_LOG_LINES];
}

void protocore_logbuf_dump(embed_u8 *work)
{
    char *out = LogbufV.read.out;
    const embed_word cap = LogbufV.read.cap;

    LogbufV.n = 0;
    if (!out || cap == 0)
    {
        return;
    }
    out[0] = '\0';
    embed_word pos = 0;
    for (embed_u16 i = 0; i < LOGBUF_CTX(work)->count; i++)
    {
        const char *line = LOGBUF_CTX(work)->lines[(LOGBUF_CTX(work)->head + i) % PROTOCORE_LOG_LINES];
        embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = line, .cap = cap);
        embed_word need = n + (i + 1 < LOGBUF_CTX(work)->count ? 1 : 0); // +1 for the '\n' separator
        if (pos + need >= cap)                                           // keep room for the null terminator
        {
            out[0] = '\0';
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + pos, .src = line, .bytes = n);
        pos += n;
        if (i + 1 < LOGBUF_CTX(work)->count)
        {
            out[pos++] = '\n';
        }
    }
    out[pos] = '\0';
    LogbufV.n = (int)pos;
}

void protocore_logbuf_set_trap(embed_u8 *work)
{
    LOGBUF_CTX(work)->trap_threshold = LogbufV.trap.threshold;
    LOGBUF_CTX(work)->trap = LogbufV.trap.cb;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
LogbufVars LogbufV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LOGBUF
