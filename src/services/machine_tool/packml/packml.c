// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file packml.c
 * @brief PackML / OMAC state model (ISA-TR88.00.02) - state engine + owned PackTags service. See packml.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_PACKML

#include "services/machine_tool/packml/packml.h"

#include "server/clock/clock.h" // Clock - the monotonic source

EMBED_BEGIN_DECLS

// The milliseconds since boot, from a reading of this moment.
static embed_u32 now_ms(void)
{
    Clock.millis(Clock.internal);
    return Clock.ms;
}

// ---------------------------------------------------------------------------
// Pure state engine
// ---------------------------------------------------------------------------

PackMlState protocore_packml_command(PackMlState s, PackMlCommand c)
{
    // Abort is legal from every state except the abort branch itself. It goes to `Aborting`.
    if (c == PACK_ML_COMMAND_ABORT && s != PACK_ML_STATE_ABORTING && s != PACK_ML_STATE_ABORTED)
    {
        return PACK_ML_STATE_ABORTING;
    }
    // Stop is legal from every state except five: `Aborting`, `Aborted`, `Stopping`, `Stopped` and `Clearing`. It goes
    // to `Stopping`.
    if (c == PACK_ML_COMMAND_STOP && s != PACK_ML_STATE_ABORTING && s != PACK_ML_STATE_ABORTED &&
        s != PACK_ML_STATE_STOPPING && s != PACK_ML_STATE_STOPPED && s != PACK_ML_STATE_CLEARING)
    {
        return PACK_ML_STATE_STOPPING;
    }

    switch (s)
    {
    case PACK_ML_STATE_STOPPED:
        if (c == PACK_ML_COMMAND_RESET)
        {
            return PACK_ML_STATE_RESETTING;
        }
        break;
    case PACK_ML_STATE_IDLE:
        if (c == PACK_ML_COMMAND_START)
        {
            return PACK_ML_STATE_STARTING;
        }
        break;
    case PACK_ML_STATE_EXECUTE:
        if (c == PACK_ML_COMMAND_HOLD)
        {
            return PACK_ML_STATE_HOLDING;
        }
        if (c == PACK_ML_COMMAND_SUSPEND)
        {
            return PACK_ML_STATE_SUSPENDING;
        }
        break;
    case PACK_ML_STATE_HELD:
        if (c == PACK_ML_COMMAND_UNHOLD)
        {
            return PACK_ML_STATE_UNHOLDING;
        }
        break;
    case PACK_ML_STATE_SUSPENDED:
        if (c == PACK_ML_COMMAND_UNSUSPEND)
        {
            return PACK_ML_STATE_UNSUSPENDING;
        }
        break;
    case PACK_ML_STATE_COMPLETE:
        if (c == PACK_ML_COMMAND_RESET)
        {
            return PACK_ML_STATE_RESETTING;
        }
        break;
    case PACK_ML_STATE_ABORTED:
        if (c == PACK_ML_COMMAND_CLEAR)
        {
            return PACK_ML_STATE_CLEARING;
        }
        break;
    default:
        break; // a transient state accepts only the Stop and the Abort of the tests above
    }
    return s; // command not legal in this state: no transition
}

PackMlState protocore_packml_state_complete(PackMlState s)
{
    switch (s)
    {
    case PACK_ML_STATE_RESETTING:
        return PACK_ML_STATE_IDLE;
    case PACK_ML_STATE_STARTING:
        return PACK_ML_STATE_EXECUTE;
    case PACK_ML_STATE_HOLDING:
        return PACK_ML_STATE_HELD;
    case PACK_ML_STATE_UNHOLDING:
        return PACK_ML_STATE_EXECUTE;
    case PACK_ML_STATE_SUSPENDING:
        return PACK_ML_STATE_SUSPENDED;
    case PACK_ML_STATE_UNSUSPENDING:
        return PACK_ML_STATE_EXECUTE;
    case PACK_ML_STATE_COMPLETING:
        return PACK_ML_STATE_COMPLETE;
    case PACK_ML_STATE_STOPPING:
        return PACK_ML_STATE_STOPPED;
    case PACK_ML_STATE_ABORTING:
        return PACK_ML_STATE_ABORTED;
    case PACK_ML_STATE_CLEARING:
        return PACK_ML_STATE_STOPPED;
    default:
        return s; // wait states have no State-Complete transition
    }
}

PackMlState protocore_packml_execute_complete(PackMlState s)
{
    return (s == PACK_ML_STATE_EXECUTE) ? PACK_ML_STATE_COMPLETING : s;
}

embed_bool protocore_packml_is_acting(PackMlState s)
{
    switch (s)
    {
    case PACK_ML_STATE_CLEARING:
    case PACK_ML_STATE_STARTING:
    case PACK_ML_STATE_STOPPING:
    case PACK_ML_STATE_ABORTING:
    case PACK_ML_STATE_HOLDING:
    case PACK_ML_STATE_UNHOLDING:
    case PACK_ML_STATE_SUSPENDING:
    case PACK_ML_STATE_UNSUSPENDING:
    case PACK_ML_STATE_RESETTING:
    case PACK_ML_STATE_COMPLETING:
        return EMBED_TRUE;
    default:
        return EMBED_FALSE;
    }
}

embed_bool protocore_packml_command_valid(PackMlState s, PackMlCommand c)
{
    return protocore_packml_command(s, c) != s;
}

const char *protocore_packml_state_name(PackMlState s)
{
    switch (s)
    {
    case PACK_ML_STATE_CLEARING:
        return "Clearing";
    case PACK_ML_STATE_STOPPED:
        return "Stopped";
    case PACK_ML_STATE_STARTING:
        return "Starting";
    case PACK_ML_STATE_IDLE:
        return "Idle";
    case PACK_ML_STATE_SUSPENDED:
        return "Suspended";
    case PACK_ML_STATE_EXECUTE:
        return "Execute";
    case PACK_ML_STATE_STOPPING:
        return "Stopping";
    case PACK_ML_STATE_ABORTING:
        return "Aborting";
    case PACK_ML_STATE_ABORTED:
        return "Aborted";
    case PACK_ML_STATE_HOLDING:
        return "Holding";
    case PACK_ML_STATE_HELD:
        return "Held";
    case PACK_ML_STATE_UNHOLDING:
        return "Unholding";
    case PACK_ML_STATE_SUSPENDING:
        return "Suspending";
    case PACK_ML_STATE_UNSUSPENDING:
        return "Unsuspending";
    case PACK_ML_STATE_RESETTING:
        return "Resetting";
    case PACK_ML_STATE_COMPLETING:
        return "Completing";
    case PACK_ML_STATE_COMPLETE:
        return "Complete";
    default:
        return "Undefined";
    }
}

const char *protocore_packml_command_name(PackMlCommand c)
{
    switch (c)
    {
    case PACK_ML_COMMAND_RESET:
        return "Reset";
    case PACK_ML_COMMAND_START:
        return "Start";
    case PACK_ML_COMMAND_STOP:
        return "Stop";
    case PACK_ML_COMMAND_HOLD:
        return "Hold";
    case PACK_ML_COMMAND_UNHOLD:
        return "Unhold";
    case PACK_ML_COMMAND_SUSPEND:
        return "Suspend";
    case PACK_ML_COMMAND_UNSUSPEND:
        return "Unsuspend";
    case PACK_ML_COMMAND_ABORT:
        return "Abort";
    case PACK_ML_COMMAND_CLEAR:
        return "Clear";
    default:
        return "None";
    }
}

// ---------------------------------------------------------------------------
// Owned service (one named owner, internal linkage)
// ---------------------------------------------------------------------------

// All state of the PackML service, in one owner (BSS, no heap). It has the current state, the unit mode, the commanded
// speed, the production counters and the times of the last changes. No other translation unit can reach it.
typedef struct
{
    PackMlState state;
    PackMlMode mode;
    embed_u32 speed_milli; // the commanded speed, in 1/1000 of a unit per minute
    embed_u32 prod_processed;
    embed_u32 prod_defective;
    embed_u32 reset_ms;       // the clock at the last Reset -> AccTimeSinceReset base
    embed_u32 state_entry_ms; // the clock at the last state change -> StateCurrentTime base
} PackMlSvcCtx;
// Only mode has a default that is not the zero fill. PACK_ML_MODE_PRODUCING is 1, and no call of this module sets it
// before a read.
// PACK_ML_STATE_UNDEFINED is 0. Thus state needs no initializer.
static PackMlSvcCtx s_pml = {
    .mode = PACK_ML_MODE_PRODUCING,
};

static void enter_state(PackMlState s)
{
    if (s == s_pml.state)
    {
        return;
    }
    s_pml.state = s;
    s_pml.state_entry_ms = now_ms();
}

void protocore_packml_svc_init(PackMlMode mode)
{
    s_pml.mode = mode;
    s_pml.speed_milli = 0u;
    s_pml.prod_processed = 0;
    s_pml.prod_defective = 0;
    s_pml.reset_ms = now_ms();
    s_pml.state = PACK_ML_STATE_UNDEFINED; // force enter_state to stamp the entry time
    enter_state(PACK_ML_STATE_STOPPED);
}

embed_bool protocore_packml_svc_command(PackMlCommand c)
{
    PackMlState next = protocore_packml_command(s_pml.state, c);
    if (next == s_pml.state)
    {
        return EMBED_FALSE;
    }
    if (c == PACK_ML_COMMAND_RESET) // a fresh run: restart the accumulated-time clock
    {
        s_pml.reset_ms = now_ms();
    }
    enter_state(next);
    return EMBED_TRUE;
}

PackMlState protocore_packml_svc_state_complete(void)
{
    enter_state(protocore_packml_state_complete(s_pml.state));
    return s_pml.state;
}

void protocore_packml_svc_count(embed_bool defective)
{
    if (s_pml.state != PACK_ML_STATE_EXECUTE)
    {
        return; // the machine makes units only in Execute
    }
    s_pml.prod_processed++;
    if (defective)
    {
        s_pml.prod_defective++;
    }
}

embed_bool protocore_packml_svc_complete_run(void)
{
    PackMlState next = protocore_packml_execute_complete(s_pml.state);
    if (next == s_pml.state)
    {
        return EMBED_FALSE;
    }
    enter_state(next);
    return EMBED_TRUE;
}

embed_bool protocore_packml_svc_set_mode(PackMlMode mode)
{
    // A unit-mode change is legal only in a stable state with no production (ISA-TR88.00.02 mode-change rules).
    if (s_pml.state != PACK_ML_STATE_STOPPED && s_pml.state != PACK_ML_STATE_IDLE &&
        s_pml.state != PACK_ML_STATE_ABORTED)
    {
        return EMBED_FALSE;
    }
    s_pml.mode = mode;
    return EMBED_TRUE;
}

void protocore_packml_svc_set_speed(embed_u32 speed_milli)
{
    s_pml.speed_milli = speed_milli;
}

PackMlState protocore_packml_svc_state(void)
{
    return s_pml.state;
}

void protocore_packml_svc_status(PackMlStatus *out)
{
    if (!out)
    {
        return;
    }
    embed_u32 now = now_ms();
    out->state_current = s_pml.state;
    out->unit_mode_current = s_pml.mode;
    // MachSpeedActual is the commanded speed in Execute, and zero in each other state.
    out->mach_speed_milli = (s_pml.state == PACK_ML_STATE_EXECUTE) ? s_pml.speed_milli : 0u;
    out->state_current_ms = now - s_pml.state_entry_ms;
    out->acc_time_since_reset_ms = now - s_pml.reset_ms;
    out->prod_processed = s_pml.prod_processed;
    out->prod_defective = s_pml.prod_defective;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PACKML
