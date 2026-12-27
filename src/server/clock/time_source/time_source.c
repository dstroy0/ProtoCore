// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file time_source.c
 * @brief Multi-source time fallback matrix - implementation.
 *
 * A fixed BSS table of sources queried in ascending priority. See time_source.h.
 */

#include "time_source.h"
#include "shared/http_date/http_date.h" // protocore_http_date() - the shared IMF-fixdate formatter

#if PROTOCORE_ENABLE_TIME_SOURCE

static embed_u8 http_date_work[16]; // the borrow an entry takes; HttpDate never reads it

EMBED_BEGIN_DECLS

typedef struct
{
    const char *name;
    TimeSourceFn fn;
    embed_u8 priority;
    embed_bool used;
} Src;

// All time-source state, owned by one instance (internal linkage): the priority-ordered
// source table and the last-selected source name, grouped so it is one named owner.
typedef struct
{
    Src sources[PROTOCORE_TIME_SOURCE_MAX];
    const char *active;
} TimeSourceCtx;
static TimeSourceCtx s_ts;

embed_bool protocore_time_source_add(const char *name, embed_u8 priority, TimeSourceFn fn)
{
    if (!fn)
    {
        return EMBED_FALSE;
    }
    for (int i = 0; i < PROTOCORE_TIME_SOURCE_MAX; i++)
    {
        if (!s_ts.sources[i].used)
        {
            s_ts.sources[i].name = name;
            s_ts.sources[i].fn = fn;
            s_ts.sources[i].priority = priority;
            s_ts.sources[i].used = EMBED_TRUE;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE; // table full
}

embed_u32 protocore_time_now(void)
{
    s_ts.active = EMBED_NULL;

    // Query sources in ascending priority (lowest value first); stop at the first
    // that returns a nonzero epoch. A selection scan avoids sorting and, more
    // importantly, does not invoke lower-priority callbacks once a higher-priority
    // source answered (reading an RTC / GPS can be costly).
    embed_u32 queried = 0; // bitmask of sources already tried
    for (int pass = 0; pass < PROTOCORE_TIME_SOURCE_MAX; pass++)
    {
        int sel = -1;
        for (int i = 0; i < PROTOCORE_TIME_SOURCE_MAX; i++)
        {
            if (!s_ts.sources[i].used || (queried & (1u << i)))
            {
                continue;
            }
            if (sel < 0 || s_ts.sources[i].priority < s_ts.sources[sel].priority)
            {
                sel = i;
            }
        }
        if (sel < 0)
        {
            break; // no more sources
        }

        queried |= (1u << sel);
        embed_u32 epoch = s_ts.sources[sel].fn();
        if (epoch != 0)
        {
            s_ts.active = s_ts.sources[sel].name;
            return epoch;
        }
    }
    return 0;
}

const char *protocore_time_source_active(void)
{
    return s_ts.active;
}

void protocore_time_source_reset(void)
{
    const Src blank = {0};
    for (int i = 0; i < PROTOCORE_TIME_SOURCE_MAX; i++)
    {
        s_ts.sources[i] = blank;
    }
    s_ts.active = EMBED_NULL;
}

#else // PROTOCORE_ENABLE_TIME_SOURCE == 0 -> no-op stubs

embed_bool protocore_time_source_add(const char *name, embed_u8 priority, TimeSourceFn fn)
{
    (void)name;
    (void)priority;
    (void)fn;
    return EMBED_FALSE;
}
embed_u32 protocore_time_now(void)
{
    return 0;
}
const char *protocore_time_source_active(void)
{
    return EMBED_NULL;
}
void protocore_time_source_reset(void)
{
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TIME_SOURCE
