// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file packml.h
 * @brief PackML / OMAC packaging-machine state model (ISA-TR88.00.02) - the state engine + PackTags.
 *
 * Reference standard: ISA-TR88.00.02-2022, "Machine and Unit States: An Implementation Example of ISA-88"
 * (ISBN 978-1-64331-224-8) - the OMAC PackML state model and PackTags. The 17-state model, the numeric
 * StateCurrent values, the command set, and the transition graph below follow that document.
 *
 * PackML is the OMAC / ISA-88 state model that packaging and process machines expose. Thus a line
 * controller (usually over OPC UA) can command and observe them all in the same way. Two pieces:
 *
 *  - the **state machine**: 17 states, which the control commands drive
 *    (Reset/Start/Stop/Hold/Unhold/Suspend/Unsuspend/Abort/Clear). The states are
 *    `Stopped/Idle/Execute/Held/Suspended/Complete/Aborted`, plus the transient `Acting` states
 *    (`Starting/Resetting/Holding/...`). An `Acting` state advances by itself when its action
 *    finishes. Stop and Abort are the transitions to the shutdown / fault branches from almost
 *    every state.
 *  - the **PackTags**: the standard Command / Status / Admin tag groups of the model. They are the
 *    current state + unit mode, the requested/actual machine speed, and the production counters.
 *
 * This is a pure, fixed-BSS service: no heap, no I/O. The state engine (protocore_packml_command /
 * protocore_packml_state_complete) is a pure transition table. The owned service (protocore_packml_svc_*) layers the
 * PackTags + counters + timers on top for a machine to run directly. Host-tested (native_packml).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PACKML_H
#define PROTOCORE_PACKML_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_PACKML

EMBED_BEGIN_DECLS

/**
 * @brief PackML unit / machine state. The underlying value is the ISA-TR88.00.02 StateCurrent wire number
 *        (1..17). Thus casting to the byte a PackTags Status.StateCurrent carries is a no-op at the boundary.
 */
EMBED_ENUM_BYTE(PackMlState,
                PACK_ML_STATE_UNDEFINED = 0, ///< Not yet initialized.
                PACK_ML_STATE_CLEARING = 1,  ///< `Acting`: clears a fault (Aborted -> Stopped).
                PACK_ML_STATE_STOPPED = 2,   ///< `Wait`: powered, safe, with no production.
                PACK_ML_STATE_STARTING = 3,  ///< `Acting`: Idle -> Execute.
                PACK_ML_STATE_IDLE = 4,      ///< `Wait`: ready to start.
                PACK_ML_STATE_SUSPENDED = 5, ///< `Wait`: paused by an external condition (starved/blocked).

                PACK_ML_STATE_EXECUTE = 6,  ///< `Wait`, with production: the machine does its work.
                PACK_ML_STATE_STOPPING = 7, ///< `Acting`: -> Stopped.
                PACK_ML_STATE_ABORTING = 8, ///< `Acting`: -> Aborted (fault).
                PACK_ML_STATE_ABORTED = 9,  ///< `Wait`: faulted; needs Clear.
                PACK_ML_STATE_HOLDING = 10, ///< `Acting`: Execute -> `Held`.
                PACK_ML_STATE_HELD = 11,    ///< `Wait`: the operator paused production.

                PACK_ML_STATE_UNHOLDING = 12,    ///< `Acting`: `Held` -> Execute.
                PACK_ML_STATE_SUSPENDING = 13,   ///< `Acting`: Execute -> Suspended.
                PACK_ML_STATE_UNSUSPENDING = 14, ///< `Acting`: Suspended -> Execute.
                PACK_ML_STATE_RESETTING = 15,    ///< `Acting`: Stopped/Complete -> Idle.
                PACK_ML_STATE_COMPLETING = 16,   ///< `Acting`: Execute (production done) -> Complete.
                PACK_ML_STATE_COMPLETE = 17      ///< `Wait`: the production run finished.
);

/** @brief PackML control command (the Command.CntrlCmd tag). Value is the conventional CntrlCmd number. */
EMBED_ENUM_BYTE(PackMlCommand, PACK_ML_COMMAND_PROTOCORE_NONE = 0, PACK_ML_COMMAND_RESET = 1, PACK_ML_COMMAND_START = 2,
                PACK_ML_COMMAND_STOP = 3, PACK_ML_COMMAND_HOLD = 4, PACK_ML_COMMAND_UNHOLD = 5,
                PACK_ML_COMMAND_SUSPEND = 6, PACK_ML_COMMAND_UNSUSPEND = 7, PACK_ML_COMMAND_ABORT = 8,
                PACK_ML_COMMAND_CLEAR = 9);

/** @brief PackML unit mode (Command.UnitMode / Status.UnitModeCurrent). `Producing` is the full state model. */
EMBED_ENUM_BYTE(PackMlMode, PACK_ML_MODE_PRODUCING = 1, PACK_ML_MODE_MAINTENANCE = 2, PACK_ML_MODE_MANUAL = 3);

// ---------------------------------------------------------------------------
// Pure state engine (no state stored here - the caller holds the current state)
// ---------------------------------------------------------------------------

/**
 * @brief Apply a control command to a state, and return the new state.
 *
 * Stop and Abort are the universal transitions. Abort applies in every state except the abort branch. Stop applies in
 * every state except the abort branch and the `Stopping`, Stopped and `Clearing` states. In each other case, only the
 * valid command in @p s causes a transition of the model. An invalid command returns @p s unchanged.
 */
PackMlState protocore_packml_command(PackMlState s, PackMlCommand c);

/**
 * @brief Advance an `Acting` (transient) state to its target when its action completes. That is the SC / State Complete
 *        transition, for example `Starting` -> Execute, `Aborting` -> Aborted. A `Wait` state comes back unchanged,
 *        because only `Acting` states advance by themselves.
 */
PackMlState protocore_packml_state_complete(PackMlState s);

/** @brief The production cycle finished: Execute -> `Completing`. Each other state comes back unchanged. */
PackMlState protocore_packml_execute_complete(PackMlState s);

/** @brief True if @p s is an `Acting` state (transient, and advances by itself), and not a `Wait` (stable) state. */
embed_bool protocore_packml_is_acting(PackMlState s);

/** @brief True if @p c is a legal command in @p s (i.e. protocore_packml_command would change the state). */
embed_bool protocore_packml_command_valid(PackMlState s, PackMlCommand c);

/** @brief Human-readable state name (e.g. "Execute") for an HMI / log. Never null. */
const char *protocore_packml_state_name(PackMlState s);

/** @brief Human-readable command name (e.g. "Start"). Never null. */
const char *protocore_packml_command_name(PackMlCommand c);

// ---------------------------------------------------------------------------
// Owned service: the PackTags + counters + timers a machine runs directly (fixed BSS, one owner)
// ---------------------------------------------------------------------------

/** @brief Status PackTags snapshot (Status.*). */
typedef struct
{
    PackMlState state_current;         ///< Status.StateCurrent
    PackMlMode unit_mode_current;      ///< Status.UnitModeCurrent
    embed_u32 mach_speed_milli;        ///< Status.MachSpeedActual, in 1/1000 of a unit per minute
    embed_u32 state_current_ms;        ///< time in the current state (ms), Admin.StateCurrentTime
    embed_u32 acc_time_since_reset_ms; ///< Admin.AccTimeSinceReset
    embed_u32 prod_processed;          ///< Admin.ProdProcessedCount
    embed_u32 prod_defective;          ///< Admin.ProdDefectiveCount
} PackMlStatus;

/** @brief Initialize the service: state = Stopped, unit mode @p mode, counters/speed cleared. */
void protocore_packml_svc_init(PackMlMode mode);

/**
 * @brief Apply a control command (Command.CntrlCmd) to the running service.
 * @return true if the command was legal in the current state and the state advanced.
 */
embed_bool protocore_packml_svc_command(PackMlCommand c);

/**
 * @brief Signal that the action of the current `Acting` state finished (the State-Complete of the machine). Advances an
 *        `Acting` state to its target; does nothing in a `Wait` state.
 * @return the new state.
 */
PackMlState protocore_packml_svc_state_complete(void);

/**
 * @brief Signal one production unit finished while in Execute: increments ProdProcessedCount (and, if
 *        @p defective, ProdDefectiveCount). Does not itself leave Execute (call protocore_packml_svc_complete_run
 *        to end the run).
 */
void protocore_packml_svc_count(embed_bool defective);

/** @brief End the production run: Execute -> `Completing`, then State-Complete takes it to Complete. */
embed_bool protocore_packml_svc_complete_run(void);

/** @brief Request a unit-mode change. Permitted only in a stable state with no production (Stopped/Idle/Aborted). */
embed_bool protocore_packml_svc_set_mode(PackMlMode mode);

/** @brief Set the commanded machine speed (Command.MachSpeed), in 1/1000 of a unit per minute. MachSpeedActual has this
 * value during Execute. */
void protocore_packml_svc_set_speed(embed_u32 speed_milli);

/** @brief Current state. */
PackMlState protocore_packml_svc_state(void);

/** @brief Fill @p out with the current Status/Admin tag snapshot. */
void protocore_packml_svc_status(PackMlStatus *out);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PACKML

#endif // PROTOCORE_PACKML_H
