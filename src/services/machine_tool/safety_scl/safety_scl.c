// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file safety_scl.c
 * @brief IEC 61784-3 black-channel SCL shared primitives - implementation. See safety_scl.h.
 *
 * The whole module is one small state machine, and every transition out of RUNNING is one-way. The
 * elapsed-time test is an unsigned difference (`now - stamp >= limit`). Thus the watchdog is safe at a
 * wrap. At a millis() rollover the subtraction wraps with it, and still gives the true interval.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SAFETY_SCL

#include "services/machine_tool/safety_scl/safety_scl.h"

EMBED_BEGIN_DECLS

// Latch the first fault. Both callers, protocore_scl_on_frame and protocore_scl_poll, return before this call when
// the state is FAILSAFE. Thus a later failure never writes over the fault that broke the connection.
static void trip(SclConn *c, SclFault why)
{
    c->state = SCL_STATE_FAILSAFE;
    c->fault = why;
}

static embed_u32 wrap(embed_u32 v, embed_u32 mod)
{
    return mod ? (v % mod) : v;
}

void protocore_scl_init(SclConn *c, embed_u32 first_counter, embed_u32 counter_mod, embed_u32 watchdog_ms,
                        embed_u32 now)
{
    if (!c)
    {
        return;
    }
    c->state = SCL_STATE_INIT;
    c->fault = SCL_FAULT_PROTOCORE_NONE;
    c->counter_mod = counter_mod;
    c->expected = wrap(first_counter, counter_mod);
    c->watchdog_ms = watchdog_ms;
    c->last_ok_ms = now;
    c->accepted = 0;
    c->rejected = 0;
}

embed_bool protocore_scl_on_frame(SclConn *c, embed_bool signature_ok, embed_u32 counter, embed_u32 now)
{
    if (!c)
    {
        return EMBED_FALSE;
    }
    if (c->state == SCL_STATE_FAILSAFE)
    {
        c->rejected++; // refused, but the original fault stands
        return EMBED_FALSE;
    }

    // The signature test comes first. A frame with a failed signature cannot carry a counter that we
    // can trust. Thus SIGNATURE is the correct fault.
    if (!signature_ok)
    {
        c->rejected++;
        trip(c, SCL_FAULT_SIGNATURE);
        return EMBED_FALSE;
    }
    if (wrap(counter, c->counter_mod) != c->expected)
    {
        c->rejected++;
        trip(c, SCL_FAULT_COUNTER);
        return EMBED_FALSE;
    }

    c->expected = protocore_scl_next_counter(c->expected, c->counter_mod);
    c->last_ok_ms = now;
    c->accepted++;
    c->state = SCL_STATE_RUNNING;
    return EMBED_TRUE;
}

embed_bool protocore_scl_poll(SclConn *c, embed_u32 now)
{
    if (!c)
    {
        return EMBED_FALSE;
    }
    if (c->state == SCL_STATE_FAILSAFE)
    {
        return EMBED_FALSE;
    }
    // Only a connection in RUNNING can time out. A connection in INIT has not started, and is not
    // silent. A zero watchdog disables the check.
    if (c->state == SCL_STATE_RUNNING && c->watchdog_ms && (now - c->last_ok_ms) >= c->watchdog_ms)
    {
        trip(c, SCL_FAULT_TIMEOUT);
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

void protocore_scl_reset(SclConn *c, embed_u32 first_counter, embed_u32 now)
{
    if (!c)
    {
        return;
    }
    c->state = SCL_STATE_INIT;
    c->fault = SCL_FAULT_PROTOCORE_NONE;
    c->expected = wrap(first_counter, c->counter_mod);
    c->last_ok_ms = now;
    // The reset keeps accepted and rejected. They count the whole session, and not one connection
    // attempt. Thus a link that fails again and again stays visible.
}

embed_bool protocore_scl_ok(const SclConn *c)
{
    return c && c->state != SCL_STATE_FAILSAFE;
}

SclState protocore_scl_state(const SclConn *c)
{
    return c ? c->state : SCL_STATE_FAILSAFE; // no connection is not a usable connection
}

SclFault protocore_scl_fault(const SclConn *c)
{
    return c ? c->fault : SCL_FAULT_PROTOCORE_NONE;
}

embed_u32 protocore_scl_next_counter(embed_u32 counter, embed_u32 counter_mod)
{
    embed_u32 n = counter + 1u; // wraps at 2^32 when the connection has no modulus
    return counter_mod ? (n % counter_mod) : n;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SAFETY_SCL
