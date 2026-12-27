// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file cia402.c
 * @brief CiA 402 drive profile: state machine + Controlword/Statusword + CANopen object access.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_CIA402

#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/canopen/canopen.h"
#include "services/fieldbus/cia402/cia402.h"
#include "shared/can/can.h"

#include "endian/endian.h"

EMBED_BEGIN_DECLS

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_cia402_controlword(const embed_u8 *work);

void protocore_cia402_state(const embed_u8 *work)
{
    (void)work;
    embed_u16 sw = Cia402V.state_args.statusword;

    // Mask/value table from IEC 61800-7-201 (CiA 402). Order matters where masks differ.
    if ((sw & 0x4F) == 0x00)
    {
        Cia402V.value = CIA402_STATE_NOT_READY_TO_SWITCH_ON;
        return;
    }
    if ((sw & 0x4F) == 0x40)
    {
        Cia402V.value = CIA402_STATE_SWITCH_ON_DISABLED;
        return;
    }
    if ((sw & 0x6F) == 0x21)
    {
        Cia402V.value = CIA402_STATE_READY_TO_SWITCH_ON;
        return;
    }
    if ((sw & 0x6F) == 0x23)
    {
        Cia402V.value = CIA402_STATE_SWITCHED_ON;
        return;
    }
    if ((sw & 0x6F) == 0x27)
    {
        Cia402V.value = CIA402_STATE_OPERATION_ENABLED;
        return;
    }
    if ((sw & 0x6F) == 0x07)
    {
        Cia402V.value = CIA402_STATE_QUICK_STOP_ACTIVE;
        return;
    }
    if ((sw & 0x4F) == 0x0F)
    {
        Cia402V.value = CIA402_STATE_FAULT_REACTION_ACTIVE;
        return;
    }
    if ((sw & 0x4F) == 0x08)
    {
        Cia402V.value = CIA402_STATE_FAULT;
        return;
    }
    Cia402V.value = CIA402_STATE_UNKNOWN;
}

void protocore_cia402_controlword(const embed_u8 *work)
{
    (void)work;
    Cia402Command cmd = Cia402V.controlword_args.cmd;

    switch (cmd)
    {
    case CIA402_COMMAND_SHUTDOWN:
        Cia402V.u16 = 0x0006; // enable voltage + quick stop, switch-on 0
        return;
    case CIA402_COMMAND_SWITCH_ON:
    case CIA402_COMMAND_DISABLE_OPERATION:
        Cia402V.u16 = 0x0007; // switch-on + enable voltage + quick stop
        return;
    case CIA402_COMMAND_ENABLE_OPERATION:
        Cia402V.u16 = 0x000F; // + enable operation
        return;
    case CIA402_COMMAND_DISABLE_VOLTAGE:
        Cia402V.u16 = 0x0000;
        return;
    case CIA402_COMMAND_QUICK_STOP:
        Cia402V.u16 = 0x0002; // enable voltage, quick-stop bit cleared (active)
        return;
    case CIA402_COMMAND_FAULT_RESET:
        Cia402V.u16 = 0x0080; // bit 7 rising edge
        return;
    }
    Cia402V.u16 = 0x0000;
}

void protocore_cia402_enable_sequence(const embed_u8 *work)
{
    Cia402State state = Cia402V.enable_sequence_args.state;

    switch (state)
    {
    case CIA402_STATE_FAULT:
    case CIA402_STATE_FAULT_REACTION_ACTIVE:
        Cia402V.controlword_args.cmd = CIA402_COMMAND_FAULT_RESET;
        protocore_cia402_controlword(work);
        return;
    case CIA402_STATE_SWITCH_ON_DISABLED:
        Cia402V.controlword_args.cmd = CIA402_COMMAND_SHUTDOWN;
        protocore_cia402_controlword(work);
        return;
    case CIA402_STATE_READY_TO_SWITCH_ON:
        Cia402V.controlword_args.cmd = CIA402_COMMAND_SWITCH_ON;
        protocore_cia402_controlword(work);
        return;
    case CIA402_STATE_SWITCHED_ON:
    case CIA402_STATE_QUICK_STOP_ACTIVE:
    case CIA402_STATE_OPERATION_ENABLED:
        Cia402V.controlword_args.cmd = CIA402_COMMAND_ENABLE_OPERATION;
        protocore_cia402_controlword(work);
        return;
    default: // not_ready_to_switch_on / unknown: wait, hold voltage off
        Cia402V.controlword_args.cmd = CIA402_COMMAND_DISABLE_VOLTAGE;
        protocore_cia402_controlword(work);
        return;
    }
}

void protocore_cia402_sdo_set_controlword(const embed_u8 *work)
{
    (void)work;
    CanFrame *out = Cia402V.sdo_set_controlword_args.out;
    embed_u8 node = Cia402V.sdo_set_controlword_args.node;
    embed_u16 controlword = Cia402V.sdo_set_controlword_args.controlword;

    embed_u8 d[2];
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = d, .val = controlword, .width = MMGR_ENDIAN_16);
    CanopenV.build_sdo_write_args.out = out;
    CanopenV.build_sdo_write_args.node_id = node;
    CanopenV.build_sdo_write_args.index = CIA402_OD_CONTROLWORD;
    CanopenV.build_sdo_write_args.sub = 0;
    CanopenV.build_sdo_write_args.data = d;
    CanopenV.build_sdo_write_args.len = 2;
    Canopen.build_sdo_write(work);
    Cia402V.ok = CanopenV.ok;
}

void protocore_cia402_sdo_set_mode(const embed_u8 *work)
{
    (void)work;
    CanFrame *out = Cia402V.sdo_set_mode_args.out;
    embed_u8 node = Cia402V.sdo_set_mode_args.node;
    Cia402Mode mode = Cia402V.sdo_set_mode_args.mode;

    embed_u8 d = (embed_u8)(embed_i8)mode; // wire byte
    CanopenV.build_sdo_write_args.out = out;
    CanopenV.build_sdo_write_args.node_id = node;
    CanopenV.build_sdo_write_args.index = CIA402_OD_MODES_OF_OPERATION;
    CanopenV.build_sdo_write_args.sub = 0;
    CanopenV.build_sdo_write_args.data = &d;
    CanopenV.build_sdo_write_args.len = 1;
    Canopen.build_sdo_write(work);
    Cia402V.ok = CanopenV.ok;
}

void protocore_cia402_sdo_set_target_position(const embed_u8 *work)
{
    (void)work;
    CanFrame *out = Cia402V.sdo_set_target_position_args.out;
    embed_u8 node = Cia402V.sdo_set_target_position_args.node;
    embed_i32 position = Cia402V.sdo_set_target_position_args.position;

    embed_u8 d[4];
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = d, .val = (embed_u32)position, .width = MMGR_ENDIAN_32);
    CanopenV.build_sdo_write_args.out = out;
    CanopenV.build_sdo_write_args.node_id = node;
    CanopenV.build_sdo_write_args.index = CIA402_OD_TARGET_POSITION;
    CanopenV.build_sdo_write_args.sub = 0;
    CanopenV.build_sdo_write_args.data = d;
    CanopenV.build_sdo_write_args.len = 4;
    Canopen.build_sdo_write(work);
    Cia402V.ok = CanopenV.ok;
}

void protocore_cia402_sdo_set_target_velocity(const embed_u8 *work)
{
    (void)work;
    CanFrame *out = Cia402V.sdo_set_target_velocity_args.out;
    embed_u8 node = Cia402V.sdo_set_target_velocity_args.node;
    embed_i32 velocity = Cia402V.sdo_set_target_velocity_args.velocity;

    embed_u8 d[4];
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = d, .val = (embed_u32)velocity, .width = MMGR_ENDIAN_32);
    CanopenV.build_sdo_write_args.out = out;
    CanopenV.build_sdo_write_args.node_id = node;
    CanopenV.build_sdo_write_args.index = CIA402_OD_TARGET_VELOCITY;
    CanopenV.build_sdo_write_args.sub = 0;
    CanopenV.build_sdo_write_args.data = d;
    CanopenV.build_sdo_write_args.len = 4;
    Canopen.build_sdo_write(work);
    Cia402V.ok = CanopenV.ok;
}

void protocore_cia402_sdo_set_target_torque(const embed_u8 *work)
{
    (void)work;
    CanFrame *out = Cia402V.sdo_set_target_torque_args.out;
    embed_u8 node = Cia402V.sdo_set_target_torque_args.node;
    embed_i16 torque = Cia402V.sdo_set_target_torque_args.torque;

    embed_u8 d[2];
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = d, .val = (embed_u16)torque, .width = MMGR_ENDIAN_16);
    CanopenV.build_sdo_write_args.out = out;
    CanopenV.build_sdo_write_args.node_id = node;
    CanopenV.build_sdo_write_args.index = CIA402_OD_TARGET_TORQUE;
    CanopenV.build_sdo_write_args.sub = 0;
    CanopenV.build_sdo_write_args.data = d;
    CanopenV.build_sdo_write_args.len = 2;
    Canopen.build_sdo_write(work);
    Cia402V.ok = CanopenV.ok;
}

void protocore_cia402_sdo_read(const embed_u8 *work)
{
    (void)work;
    CanFrame *out = Cia402V.sdo_read_args.out;
    embed_u8 node = Cia402V.sdo_read_args.node;
    embed_u16 index = Cia402V.sdo_read_args.index;
    embed_u8 sub = Cia402V.sdo_read_args.sub;

    CanopenV.build_sdo_read_args.out = out;
    CanopenV.build_sdo_read_args.node_id = node;
    CanopenV.build_sdo_read_args.index = index;
    CanopenV.build_sdo_read_args.sub = sub;
    Canopen.build_sdo_read(work);
    Cia402V.ok = CanopenV.ok;
}

// Validate an expedited SDO upload response and copy its inline payload into @p out (>= need
// octets). No shared state - the parsed response lives on this call's stack.
static embed_bool sdo_upload_bytes(const embed_u8 *work, const CanFrame *f, embed_u16 want_index, embed_u8 need,
                                   embed_u8 *out)
{
    CanopenSdoResponse resp;
    CanopenV.parse_sdo_response_args.f = f;
    CanopenV.parse_sdo_response_args.out = &resp;
    Canopen.parse_sdo_response(work);
    if (!CanopenV.ok)
    {
        return EMBED_FALSE;
    }
    if (resp.is_abort || !resp.is_upload || !resp.expedited || resp.len < need)
    {
        return EMBED_FALSE;
    }
    if (want_index != 0 && resp.index != want_index)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = resp.data, .bytes = need);
    return EMBED_TRUE;
}

void protocore_cia402_sdo_get_u16(const embed_u8 *work)
{
    (void)work;
    const CanFrame *f = Cia402V.sdo_get_u16_args.f;
    embed_u16 want_index = Cia402V.sdo_get_u16_args.want_index;
    embed_u16 *value = Cia402V.sdo_get_u16_args.value;

    embed_u8 d[2];
    if (!value || !sdo_upload_bytes(work, f, want_index, 2, d))
    {
        Cia402V.ok = EMBED_FALSE;
        return;
    }
    *value = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d, .width = MMGR_ENDIAN_16);
    Cia402V.ok = EMBED_TRUE;
}

void protocore_cia402_sdo_get_i32(const embed_u8 *work)
{
    (void)work;
    const CanFrame *f = Cia402V.sdo_get_i32_args.f;
    embed_u16 want_index = Cia402V.sdo_get_i32_args.want_index;
    embed_i32 *value = Cia402V.sdo_get_i32_args.value;

    embed_u8 d[4];
    if (!value || !sdo_upload_bytes(work, f, want_index, 4, d))
    {
        Cia402V.ok = EMBED_FALSE;
        return;
    }
    *value = (embed_i32)(embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = d, .width = MMGR_ENDIAN_32);
    Cia402V.ok = EMBED_TRUE;
}

void protocore_cia402_pack_command(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Cia402V.pack_command_args.buf;
    embed_word cap = Cia402V.pack_command_args.cap;
    embed_u16 controlword = Cia402V.pack_command_args.controlword;
    embed_i32 target = Cia402V.pack_command_args.target;

    if (!buf || cap < 6)
    {
        Cia402V.n = 0;
        return;
    }
    embed_word p = EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf, .val = controlword, .width = MMGR_ENDIAN_16);
    p += EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = buf + p, .val = (embed_u32)target, .width = MMGR_ENDIAN_32);
    Cia402V.n = p; // 6
}

void protocore_cia402_unpack_status(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = Cia402V.unpack_status_args.buf;
    embed_word len = Cia402V.unpack_status_args.len;
    embed_u16 *statusword = Cia402V.unpack_status_args.statusword;
    embed_i32 *actual = Cia402V.unpack_status_args.actual;

    if (!buf || !statusword || !actual || len < 6)
    {
        Cia402V.ok = EMBED_FALSE;
        return;
    }
    *statusword = (embed_u16)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf, .width = MMGR_ENDIAN_16);
    *actual = (embed_i32)(embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = buf + 2, .width = MMGR_ENDIAN_32);
    Cia402V.ok = EMBED_TRUE;
}

/** @brief The operands and the outcome. */
Cia402Vars Cia402V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CIA402
