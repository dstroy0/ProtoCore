// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file middleware.c
 * @brief Middleware chain + built-in fixed-window rate limiter for PC.
 *
 * use() registers a middleware; run_middleware() runs the chain in order (first MW_HALT stops
 * dispatch); enable_rate_limit() / rate_limit_check() implement a rollover-safe fixed-window
 * counter that answers 429 + Retry-After past the budget.
 */

#include "numeros_scribo/numeros_scribo.h" // the one frame engine
#include "protocore.h"
#include "server/clock/clock.h" // protocore_millis: the library clock, not the platform's
#include "shared/mime/mime.h"   // PROTOCORE_MIME_TEXT_PLAIN

// Retry-After carries one number and nothing else.
static const mmgr_field RETRY_AFTER[] = {MMGR_U32, MMGR_END};

// ---------------------------------------------------------------------------
// Middleware chain + built-in rate limiter
// ---------------------------------------------------------------------------

// Both live here (internal linkage) because nothing outside this file reads either one: the
// dispatcher calls run_middleware() and rate_limit_check() and takes the answer. They share a
// context and not getting one each because they are the same thing to a caller - the work that
// runs before a request is allowed to reach a route - and splitting them would be two owners for
// one decision point.
typedef struct
{
    Middleware middleware[MAX_MIDDLEWARE];
    embed_u8 middleware_count;

    embed_u16 rl_max;          ///< Max requests per window; 0 = rate limiting off.
    embed_u32 rl_window_ms;    ///< Window length in milliseconds.
    embed_u32 rl_window_start; ///< Start of the current window.
    embed_u16 rl_count;        ///< Requests counted in the current window.
} MiddlewareCtx;
static MiddlewareCtx s_mw;

void protocore_middleware_reset(void)
{
    // The chain and the rate-limit window are both per-run configuration, and a test case starts
    // with neither. One store: the zero state is the initial state (empty chain, limiter off).
    s_mw = (MiddlewareCtx){0};
}

void use(Middleware mw)
{
    if (mw == EMBED_NULL || s_mw.middleware_count >= MAX_MIDDLEWARE)
    {
        return;
    }
    s_mw.middleware[s_mw.middleware_count++] = mw;
}

// Run the chain in registration order. The first middleware to return MW_HALT stops dispatch; it is
// responsible for having sent a response.
embed_bool run_middleware(embed_u8 slot_id, HttpReq *req)
{
    for (embed_u8 i = 0; i < s_mw.middleware_count; i++)
    {
        // s_mw.middleware[i] is never null here: use() is the only writer, and it always stores a
        // non-null entry together with the count increment that admits index i - a slot below
        // s_mw.middleware_count can never regress to null.
        if (s_mw.middleware[i] && s_mw.middleware[i](slot_id, req) == MW_HALT)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

void enable_rate_limit(embed_u16 max_requests, embed_u32 window_ms)
{
    s_mw.rl_max = max_requests;
    s_mw.rl_window_ms = window_ms;
    s_mw.rl_window_start = Clock.ms;
    s_mw.rl_count = 0;
}

// Fixed-window counter. Unsigned subtraction is rollover-safe across the millis()
// wrap. On the request that tips past s_mw.rl_max, reply 429 + Retry-After and stop.
embed_bool rate_limit_check(embed_u8 slot_id)
{
    if (s_mw.rl_max == 0 || s_mw.rl_window_ms == 0)
    {
        return EMBED_FALSE; // disabled
    }

    embed_u32 now = Clock.ms;
    if ((now - s_mw.rl_window_start) >= s_mw.rl_window_ms)
    {
        s_mw.rl_window_start = now; // new window
        s_mw.rl_count = 0;
    }

    s_mw.rl_count++;
    if (s_mw.rl_count <= s_mw.rl_max)
    {
        return EMBED_FALSE; // within budget
    }

    // Over budget: advertise how long until the window resets, then 429.
    embed_u32 elapsed = (now - s_mw.rl_window_start);
    // The ":0" arm is unreachable: the check above either just reset s_mw.rl_window_start to `now`
    // (elapsed == 0) or left it in place because elapsed was already < s_mw.rl_window_ms - either way
    // elapsed < s_mw.rl_window_ms always holds here. Thus the ">" arm always taken.
    embed_u32 remain_ms = (s_mw.rl_window_ms > elapsed) ? (s_mw.rl_window_ms - elapsed) : 0;
    char secs[12];
    // Fails closed to an empty string on its own. Thus there is no failure arm to write here.
    EMBED_CALL(numer.build, NumerosCfg, .out = secs, .cap = EMBED_SIZEOF(secs), .spec = RETRY_AFTER,
               .vals = (const mmgr_fval[]){MMGR_VU32((embed_u32)((remain_ms + 999) / 1000))}, .nvals = 1);
    proto_add_response_header(slot_id, "Retry-After", secs);
    send_text(slot_id, 429, PROTOCORE_MIME_TEXT_PLAIN, "Too Many Requests");
    return EMBED_TRUE;
}
