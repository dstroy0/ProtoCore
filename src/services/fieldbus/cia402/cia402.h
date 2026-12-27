// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file cia402.h
 * @brief CiA 402 / IEC 61800-7-201 drive + motion profile (PROTOCORE_ENABLE_CIA402) over CANopen.
 *
 * The standardized servo / stepper drive profile: the power state machine (Controlword 0x6040 /
 * Statusword 0x6041), the Modes of Operation, and the target/actual position-velocity-torque
 * objects. This is the pure profile layer - the state decode + controlword commands are just
 * value logic, and the setters/getters wrap the shipped `services/canopen` SDO / PDO codec. Thus
 * the CAN stack (ESP32 TWAI or an MCP2515) becomes a motion master. Close the loop with a
 * `services/control` PID.
 *
 * Statusword state masks, Controlword command values, and the object indices are verified against
 * IEC 61800-7-201 (CiA 402) and multiple drive vendors' state-machine tables. Pure, host-tested.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_CIA402_H
#define PROTOCORE_CIA402_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths
#include "shared/can/can.h"   // CanFrame: the type a parameter points at

#if PROTOCORE_ENABLE_CIA402

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

// --- object dictionary indices (sub-index 0 unless noted); the comment gives the CANopen type ---
#define CIA402_OD_ERROR_CODE 0x603Fu         ///< u16   last error code
#define CIA402_OD_CONTROLWORD 0x6040u        ///< u16   command word (drives the state machine)
#define CIA402_OD_STATUSWORD 0x6041u         ///< u16   status word (reports the state)
#define CIA402_OD_QUICK_STOP_OPTION 0x605Au  ///< i16   quick-stop option code
#define CIA402_OD_MODES_OF_OPERATION 0x6060u ///< i8    requested mode
#define CIA402_OD_MODES_DISPLAY 0x6061u      ///< i8    active mode (read-back)
#define CIA402_OD_POSITION_ACTUAL 0x6064u    ///< i32   position actual value
#define CIA402_OD_VELOCITY_ACTUAL 0x606Cu    ///< i32   velocity actual value
#define CIA402_OD_TARGET_TORQUE 0x6071u      ///< i16   target torque (per-mille of rated)
#define CIA402_OD_TORQUE_ACTUAL 0x6077u      ///< i16   torque actual value
#define CIA402_OD_TARGET_POSITION 0x607Au    ///< i32   target position (PP / CSP)
#define CIA402_OD_PROFILE_VELOCITY 0x6081u   ///< u32   profile velocity (PP)
#define CIA402_OD_PROFILE_ACCEL 0x6083u      ///< u32   profile acceleration
#define CIA402_OD_PROFILE_DECEL 0x6084u      ///< u32   profile deceleration
#define CIA402_OD_TARGET_VELOCITY 0x60FFu    ///< i32   target velocity (PV / CSV)
#define CIA402_OD_SUPPORTED_MODES 0x6502u    ///< u32   supported drive modes bitfield

/// Controlword bit masks (object 0x6040).
#define CIA402_CW_SWITCH_ON 0x0001
#define CIA402_CW_ENABLE_VOLTAGE 0x0002
#define CIA402_CW_QUICK_STOP 0x0004 ///< active-low: 0 requests quick stop
#define CIA402_CW_ENABLE_OPERATION 0x0008
#define CIA402_CW_FAULT_RESET 0x0080 ///< acts on the rising edge
#define CIA402_CW_HALT 0x0100

/// Statusword bit masks (object 0x6041).
#define CIA402_SW_READY_TO_SWITCH_ON 0x0001
#define CIA402_SW_SWITCHED_ON 0x0002
#define CIA402_SW_OPERATION_ENABLED 0x0004
#define CIA402_SW_FAULT 0x0008
#define CIA402_SW_VOLTAGE_ENABLED 0x0010
#define CIA402_SW_QUICK_STOP 0x0020 ///< 0 = quick stop active
#define CIA402_SW_SWITCH_ON_DISABLED 0x0040
#define CIA402_SW_WARNING 0x0080
#define CIA402_SW_REMOTE 0x0200
#define CIA402_SW_TARGET_REACHED 0x0400
#define CIA402_SW_INTERNAL_LIMIT 0x0800

/// @return true if the Statusword's Target Reached flag (bit 10) is set.
static inline embed_bool protocore_cia402_target_reached(embed_u16 sw)
{
    return (sw & CIA402_SW_TARGET_REACHED) != 0;
}
/// @return true if the drive reports a fault (bit 3).
static inline embed_bool protocore_cia402_has_fault(embed_u16 sw)
{
    return (sw & CIA402_SW_FAULT) != 0;
}
/// @return true if a warning is present (bit 7).
static inline embed_bool protocore_cia402_warning(embed_u16 sw)
{
    return (sw & CIA402_SW_WARNING) != 0;
}
/// @return true if the drive's power stage voltage is applied (bit 4).
static inline embed_bool protocore_cia402_voltage_enabled(embed_u16 sw)
{
    return (sw & CIA402_SW_VOLTAGE_ENABLED) != 0;
}
/// @return true if the drive follows the Controlword (bit 9 remote).
static inline embed_bool protocore_cia402_remote(embed_u16 sw)
{
    return (sw & CIA402_SW_REMOTE) != 0;
}
/// @return true if a set-point was internally limited (bit 11).
static inline embed_bool protocore_cia402_internal_limit(embed_u16 sw)
{
    return (sw & CIA402_SW_INTERNAL_LIMIT) != 0;
}

EMBED_ENUM_BYTE(Cia402Mode, CIA402_MODE_NO_MODE = 0,
                CIA402_MODE_PROFILE_POSITION = 1,      ///< PP
                CIA402_MODE_VELOCITY = 2,              ///< VL (frequency-converter CIA402_MODE_VELOCITY)
                CIA402_MODE_PROFILE_VELOCITY = 3,      ///< PV
                CIA402_MODE_PROFILE_TORQUE = 4,        ///< TQ
                CIA402_MODE_HOMING = 6,                ///< HM
                CIA402_MODE_INTERPOLATED_POSITION = 7, ///< IP
                CIA402_MODE_CYCLIC_SYNC_POSITION = 8,  ///< CSP
                CIA402_MODE_CYCLIC_SYNC_VELOCITY = 9,  ///< CSV
                CIA402_MODE_CYCLIC_SYNC_TORQUE = 10,   ///< CST
);

EMBED_ENUM_BYTE(Cia402State, CIA402_STATE_NOT_READY_TO_SWITCH_ON, CIA402_STATE_SWITCH_ON_DISABLED,
                CIA402_STATE_READY_TO_SWITCH_ON, CIA402_STATE_SWITCHED_ON, CIA402_STATE_OPERATION_ENABLED,
                CIA402_STATE_QUICK_STOP_ACTIVE, CIA402_STATE_FAULT_REACTION_ACTIVE, CIA402_STATE_FAULT,
                CIA402_STATE_UNKNOWN, ///< Statusword matched no defined state
);

EMBED_ENUM_BYTE(Cia402Command,
                CIA402_COMMAND_SHUTDOWN,          ///< -> Ready to switch on
                CIA402_COMMAND_SWITCH_ON,         ///< -> Switched on
                CIA402_COMMAND_ENABLE_OPERATION,  ///< -> Operation enabled
                CIA402_COMMAND_DISABLE_VOLTAGE,   ///< -> Switch on disabled
                CIA402_COMMAND_QUICK_STOP,        ///< -> Quick stop active
                CIA402_COMMAND_DISABLE_OPERATION, ///< -> Switched on
                CIA402_COMMAND_FAULT_RESET,       ///< clear a fault (rising edge of bit 7)
);

/** @brief What state takes: statusword. */
typedef struct
{
    embed_u16 statusword;
} Cia402StateArgs;

/** @brief What controlword takes: cmd. */
typedef struct
{
    Cia402Command cmd;
} Cia402ControlwordArgs;

/** @brief What enable_sequence takes: state. */
typedef struct
{
    Cia402State state;
} Cia402EnableSequenceArgs;

/** @brief What sdo_set_controlword takes: out, node, controlword. */
typedef struct
{
    CanFrame *out;
    embed_u8 node;
    embed_u16 controlword;
} Cia402SdoSetControlwordArgs;

/** @brief What sdo_set_mode takes: out, node, mode. */
typedef struct
{
    CanFrame *out;
    embed_u8 node;
    Cia402Mode mode;
} Cia402SdoSetModeArgs;

/** @brief What sdo_set_target_position takes: out, node, position. */
typedef struct
{
    CanFrame *out;
    embed_u8 node;
    embed_i32 position;
} Cia402SdoSetTargetPositionArgs;

/** @brief What sdo_set_target_velocity takes: out, node, velocity. */
typedef struct
{
    CanFrame *out;
    embed_u8 node;
    embed_i32 velocity;
} Cia402SdoSetTargetVelocityArgs;

/** @brief What sdo_set_target_torque takes: out, node, torque. */
typedef struct
{
    CanFrame *out;
    embed_u8 node;
    embed_i16 torque;
} Cia402SdoSetTargetTorqueArgs;

/** @brief What sdo_read takes: out, node, index, sub. */
typedef struct
{
    CanFrame *out;
    embed_u8 node;
    embed_u16 index;
    embed_u8 sub;
} Cia402SdoReadArgs;

/** @brief What sdo_get_u16 takes: f, want_index, value. */
typedef struct
{
    const CanFrame *f;
    embed_u16 want_index;
    embed_u16 *value;
} Cia402SdoGetU16Args;

/** @brief What sdo_get_i32 takes: f, want_index, value. */
typedef struct
{
    const CanFrame *f;
    embed_u16 want_index;
    embed_i32 *value;
} Cia402SdoGetI32Args;

/** @brief What pack_command takes: buf, cap, controlword, target. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u16 controlword;
    embed_i32 target;
} Cia402PackCommandArgs;

/** @brief What unpack_status takes: buf, len, statusword, actual. */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    embed_u16 *statusword;
    embed_i32 *actual;
} Cia402UnpackStatusArgs;

/**
 * @brief CiA 402 / IEC 61800-7-201 drive + motion profile (PROTOCORE_ENABLE_CIA402) over CANopen.
 *
 * A caller sets the members a call takes, invokes it through ::Cia402 with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Cia402.state_args.statusword = ...;
 *   Cia402.state(work);
 *   // Result: Cia402.value
 * @endcode
 *
 * @var Cia402Vars::state_args
 *                              what state takes: statusword
 * @var Cia402Vars::controlword_args
 *                                    what controlword takes: cmd
 * @var Cia402Vars::enable_sequence_args
 *                                        what enable_sequence takes: state
 * @var Cia402Vars::sdo_set_controlword_args
 *                                            what sdo_set_controlword takes: out, node, controlword
 * @var Cia402Vars::sdo_set_mode_args
 *                                     what sdo_set_mode takes: out, node, mode
 * @var Cia402Vars::sdo_set_target_position_args
 *                                                what sdo_set_target_position takes: out, node, position
 * @var Cia402Vars::sdo_set_target_velocity_args
 *                                                what sdo_set_target_velocity takes: out, node, velocity
 * @var Cia402Vars::sdo_set_target_torque_args
 *                                              what sdo_set_target_torque takes: out, node, torque
 * @var Cia402Vars::sdo_read_args
 *                                 what sdo_read takes: out, node, index, sub
 * @var Cia402Vars::sdo_get_u16_args
 *                                    what sdo_get_u16 takes: f, want_index, value
 * @var Cia402Vars::sdo_get_i32_args
 *                                    what sdo_get_i32 takes: f, want_index, value
 * @var Cia402Vars::pack_command_args
 *                                     what pack_command takes: buf, cap, controlword, target
 * @var Cia402Vars::unpack_status_args
 *                                      what unpack_status takes: buf, len, statusword, actual
 * @var Cia402Vars::ok
 *                      a call's true/false outcome
 * @var Cia402Vars::value
 *                         the value a call reports
 * @var Cia402Vars::u16
 *                       what a call reports
 * @var Cia402Vars::n
 *                     the count a call reports
 * @var Cia402Ns::state
 *                       state
 * @var Cia402Ns::controlword
 *                             controlword
 * @var Cia402Ns::enable_sequence
 *                                 enable_sequence
 * @var Cia402Ns::sdo_set_controlword
 *                                     sdo_set_controlword
 * @var Cia402Ns::sdo_set_mode
 *                              sdo_set_mode
 * @var Cia402Ns::sdo_set_target_position
 *                                         sdo_set_target_position
 * @var Cia402Ns::sdo_set_target_velocity
 *                                         sdo_set_target_velocity
 * @var Cia402Ns::sdo_set_target_torque
 *                                       sdo_set_target_torque
 * @var Cia402Ns::sdo_read
 *                          sdo_read
 * @var Cia402Ns::sdo_get_u16
 *                             sdo_get_u16
 * @var Cia402Ns::sdo_get_i32
 *                             sdo_get_i32
 * @var Cia402Ns::pack_command
 *                              pack_command
 * @var Cia402Ns::unpack_status
 *                               unpack_status
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    Cia402StateArgs state_args;
    Cia402ControlwordArgs controlword_args;
    Cia402EnableSequenceArgs enable_sequence_args;
    Cia402SdoSetControlwordArgs sdo_set_controlword_args;
    Cia402SdoSetModeArgs sdo_set_mode_args;
    Cia402SdoSetTargetPositionArgs sdo_set_target_position_args;
    Cia402SdoSetTargetVelocityArgs sdo_set_target_velocity_args;
    Cia402SdoSetTargetTorqueArgs sdo_set_target_torque_args;
    Cia402SdoReadArgs sdo_read_args;
    Cia402SdoGetU16Args sdo_get_u16_args;
    Cia402SdoGetI32Args sdo_get_i32_args;
    Cia402PackCommandArgs pack_command_args;
    Cia402UnpackStatusArgs unpack_status_args;
    embed_bool ok;
    Cia402State value;
    embed_u16 u16;
    embed_word n;
} Cia402Vars;

/** @brief The operands and the outcome. */
extern Cia402Vars Cia402V;

/** @brief The entries. */
typedef struct
{
    void (*const state)(const embed_u8 *work);
    void (*const controlword)(const embed_u8 *work);
    void (*const enable_sequence)(const embed_u8 *work);
    void (*const sdo_set_controlword)(const embed_u8 *work);
    void (*const sdo_set_mode)(const embed_u8 *work);
    void (*const sdo_set_target_position)(const embed_u8 *work);
    void (*const sdo_set_target_velocity)(const embed_u8 *work);
    void (*const sdo_set_target_torque)(const embed_u8 *work);
    void (*const sdo_read)(const embed_u8 *work);
    void (*const sdo_get_u16)(const embed_u8 *work);
    void (*const sdo_get_i32)(const embed_u8 *work);
    void (*const pack_command)(const embed_u8 *work);
    void (*const unpack_status)(const embed_u8 *work);
} Cia402Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Cia402V, or a region of the borrow at a fixed offset.
void protocore_cia402_state(const embed_u8 *work);
void protocore_cia402_controlword(const embed_u8 *work);
void protocore_cia402_enable_sequence(const embed_u8 *work);
void protocore_cia402_sdo_set_controlword(const embed_u8 *work);
void protocore_cia402_sdo_set_mode(const embed_u8 *work);
void protocore_cia402_sdo_set_target_position(const embed_u8 *work);
void protocore_cia402_sdo_set_target_velocity(const embed_u8 *work);
void protocore_cia402_sdo_set_target_torque(const embed_u8 *work);
void protocore_cia402_sdo_read(const embed_u8 *work);
void protocore_cia402_sdo_get_u16(const embed_u8 *work);
void protocore_cia402_sdo_get_i32(const embed_u8 *work);
void protocore_cia402_pack_command(const embed_u8 *work);
void protocore_cia402_unpack_status(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Cia402.state(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const Cia402Ns Cia402 __attribute__((unused)) = {
    .state = protocore_cia402_state,
    .controlword = protocore_cia402_controlword,
    .enable_sequence = protocore_cia402_enable_sequence,
    .sdo_set_controlword = protocore_cia402_sdo_set_controlword,
    .sdo_set_mode = protocore_cia402_sdo_set_mode,
    .sdo_set_target_position = protocore_cia402_sdo_set_target_position,
    .sdo_set_target_velocity = protocore_cia402_sdo_set_target_velocity,
    .sdo_set_target_torque = protocore_cia402_sdo_set_target_torque,
    .sdo_read = protocore_cia402_sdo_read,
    .sdo_get_u16 = protocore_cia402_sdo_get_u16,
    .sdo_get_i32 = protocore_cia402_sdo_get_i32,
    .pack_command = protocore_cia402_pack_command,
    .unpack_status = protocore_cia402_unpack_status,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CIA402

#endif // PROTOCORE_CIA402_H
