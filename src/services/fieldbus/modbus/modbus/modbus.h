// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file modbus.h
 * @brief Zero-heap Modbus TCP slave/server (Modbus Application Protocol v1.1b3).
 *
 * Split like the CoAP/SNMP services into a pure, host-testable core and an
 * ESP32-only TCP transport:
 *
 *  - protocore_modbus_process_adu() takes a complete Modbus TCP ADU (MBAP header + PDU) and
 *    produces the response ADU in a caller buffer - no sockets, no heap. It is
 *    unit-tested on the host (env:native_modbus).
 *  - protocore_modbus_rx() is the ProtoConn::PROTO_MODBUS data handler dispatched by the session layer;
 *    it frames ADUs out of the rx ring and feeds them through
 *    protocore_modbus_process_adu(). The slave keeps no per-connection state (a partial
 *    frame waits in the rx ring). Thus no accept/close hooks are needed. Open the
 *    port with listen(502, ProtoConn::PROTO_MODBUS).
 *
 * The data model is four fixed BSS tables (coils, discrete inputs, holding
 * registers, input registers). The application reads and writes them with the
 * accessors below; a write arriving from a client also fires protocore_modbus_on_write().
 *
 * Supported function codes: 0x01 Read Coils, 0x02 Read Discrete Inputs,
 * 0x03 Read Holding Registers, 0x04 Read Input Registers, 0x05 Write Single Coil,
 * 0x06 Write Single Register, 0x0F Write Multiple Coils, 0x10 Write Multiple
 * Registers. Any other function code returns exception 0x01 (Illegal Function).
 *
 * Modbus has no authentication or encryption - run it only on a trusted network.
 */

#ifndef PROTOCORE_MODBUS_H
#define PROTOCORE_MODBUS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_MODBUS

EMBED_BEGIN_DECLS

// PROTOCORE_MODBUS_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its arena. A
// caller takes them once, and passes the pointer to every call. This module alone sets their layout, and this
// file never names it.

/** @brief Largest Modbus TCP ADU (7-byte MBAP + 253-byte PDU). */
#define MODBUS_ADU_MAX 260

/** @brief Modbus function codes (Modbus Application Protocol §6). */
EMBED_ENUM_BYTE(ModbusFunction, MODBUS_FC_READ_COILS = 0x01, MODBUS_FC_READ_DISCRETE_INPUTS = 0x02,
                MODBUS_FC_READ_HOLDING_REGS = 0x03, MODBUS_FC_READ_INPUT_REGS = 0x04,
                MODBUS_FC_WRITE_SINGLE_COIL = 0x05, MODBUS_FC_WRITE_SINGLE_REG = 0x06,
                MODBUS_FC_WRITE_MULTIPLE_COILS = 0x0F, MODBUS_FC_WRITE_MULTIPLE_REGS = 0x10,
                MODBUS_FC_MASK_WRITE_REG = 0x16, MODBUS_FC_READ_WRITE_MULTIPLE_REGS = 0x17, );

/** @brief Modbus exception codes (Modbus Application Protocol §7). */
EMBED_ENUM_BYTE(ModbusException, MODBUS_EX_ILLEGAL_FUNCTION = 0x01, MODBUS_EX_ILLEGAL_DATA_ADDRESS = 0x02,
                MODBUS_EX_ILLEGAL_DATA_VALUE = 0x03, MODBUS_EX_SERVER_FAILURE = 0x04, );

/**
 * @brief Notified after a client write is applied to the data model.
 *
 * @param fc    the write function code (5, 6, 0x0F, or 0x10).
 * @param start first coil/register address written.
 * @param count number of coils/registers written.
 */
typedef void (*ModbusWriteCb)(embed_u8 fc, embed_u16 start, embed_u16 count);

/** @brief What on_write takes: cb. */
typedef struct
{
    ModbusWriteCb cb;
} ModbusOnWriteArgs;

/** @brief What get_coil takes: addr. */
typedef struct
{
    embed_u16 addr;
} ModbusGetCoilArgs;

/** @brief What set_coil takes: addr, on. */
typedef struct
{
    embed_u16 addr;
    embed_bool on;
} ModbusSetCoilArgs;

/** @brief What get_discrete_input takes: addr. */
typedef struct
{
    embed_u16 addr;
} ModbusGetDiscreteInputArgs;

/** @brief What set_discrete_input takes: addr, on. */
typedef struct
{
    embed_u16 addr;
    embed_bool on;
} ModbusSetDiscreteInputArgs;

/** @brief What get_holding_reg takes: addr. */
typedef struct
{
    embed_u16 addr;
} ModbusGetHoldingRegArgs;

/** @brief What set_holding_reg takes: addr, value. */
typedef struct
{
    embed_u16 addr;
    embed_u16 value;
} ModbusSetHoldingRegArgs;

/** @brief What get_input_reg takes: addr. */
typedef struct
{
    embed_u16 addr;
} ModbusGetInputRegArgs;

/** @brief What set_input_reg takes: addr, value. */
typedef struct
{
    embed_u16 addr;
    embed_u16 value;
} ModbusSetInputRegArgs;

/** @brief What process_adu takes: req, req_len, resp, ... */
typedef struct
{
    const embed_u8 *req;
    embed_word req_len;
    embed_u8 *resp;
    embed_word protocore_resp_cap;
} ModbusProcessAduArgs;

/** @brief What rtu_process_adu takes: req, req_len, resp, ... */
typedef struct
{
    const embed_u8 *req;
    embed_word req_len;
    embed_u8 *resp;
    embed_word protocore_resp_cap;
    embed_u8 my_addr;
} ModbusRtuProcessAduArgs;

/** @brief What rx takes: slot. */
typedef struct
{
    embed_u8 slot;
} ModbusRxArgs;

/** @brief The Layer 5 dispatch record; server/core/proto_handler.h defines it. */
struct ProtoHandler;

/**
 * @brief Zero-heap Modbus TCP slave/server (Modbus Application Protocol v1.1b3).
 *
 * A caller sets the members a call takes, invokes it through ::Modbus with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Modbus.server_init(work);
 * @endcode
 *
 * @var ModbusVars::on_write_args
 *                                 what on_write takes: cb
 * @var ModbusVars::get_coil_args
 *                                 what get_coil takes: addr
 * @var ModbusVars::set_coil_args
 *                                 what set_coil takes: addr, on
 * @var ModbusVars::get_discrete_input_args
 *                                           what get_discrete_input takes: addr
 * @var ModbusVars::set_discrete_input_args
 *                                           what set_discrete_input takes: addr, on
 * @var ModbusVars::get_holding_reg_args
 *                                        what get_holding_reg takes: addr
 * @var ModbusVars::set_holding_reg_args
 *                                        what set_holding_reg takes: addr, value
 * @var ModbusVars::get_input_reg_args
 *                                      what get_input_reg takes: addr
 * @var ModbusVars::set_input_reg_args
 *                                      what set_input_reg takes: addr, value
 * @var ModbusVars::process_adu_args
 *                                    what process_adu takes: req, req_len, resp,
 * @var ModbusVars::rtu_process_adu_args
 *                                        what rtu_process_adu takes: req, req_len, resp,
 * @var ModbusVars::rx_args
 *                           what rx takes: slot
 * @var ModbusVars::ok
 *                      a call's true/false outcome
 * @var ModbusVars::value
 *                         the value a call reports
 * @var ModbusVars::n
 *                     number of response bytes written, or 0 to send nothing
 * @var ModbusVars::ptr
 *                       the pointer a call reports
 * @var ModbusNs::server_init
 *                             zero the entire data model and clear the write callback
 * @var ModbusNs::on_write
 *                          register a callback invoked after each client write (nullable)
 * @var ModbusNs::get_coil
 *                          get_coil
 * @var ModbusNs::set_coil
 *                          set_coil
 * @var ModbusNs::get_discrete_input
 *                                    get_discrete_input
 * @var ModbusNs::set_discrete_input
 *                                    set_discrete_input
 * @var ModbusNs::get_holding_reg
 *                                 get_holding_reg
 * @var ModbusNs::set_holding_reg
 *                                 set_holding_reg
 * @var ModbusNs::get_input_reg
 *                               get_input_reg
 * @var ModbusNs::set_input_reg
 *                               set_input_reg
 * @var ModbusNs::process_adu
 *                             process one Modbus TCP ADU and build the response ADU. Parses the ...
 * @var ModbusNs::rtu_process_adu
 *                                 process one complete Modbus RTU ADU (`[addr][PDU][CRC16]`) for slave
 * @var ModbusNs::rx
 *                    frame and process received Modbus ADUs for the connection on slot
 * @var ModbusNs::handler
 *                         handler
 *
 * @c work is PROTOCORE_MODBUS_BORROW bytes the CALLER took, at an address it knows. It is not held past the call. Thus
 * nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */
typedef struct
{
    ModbusOnWriteArgs on_write_args;
    ModbusGetCoilArgs get_coil_args;
    ModbusSetCoilArgs set_coil_args;
    ModbusGetDiscreteInputArgs get_discrete_input_args;
    ModbusSetDiscreteInputArgs set_discrete_input_args;
    ModbusGetHoldingRegArgs get_holding_reg_args;
    ModbusSetHoldingRegArgs set_holding_reg_args;
    ModbusGetInputRegArgs get_input_reg_args;
    ModbusSetInputRegArgs set_input_reg_args;
    ModbusProcessAduArgs process_adu_args;
    ModbusRtuProcessAduArgs rtu_process_adu_args;
    ModbusRxArgs rx_args;
    embed_bool ok;
    embed_u16 value;
    embed_word n;
    const struct ProtoHandler *ptr;
} ModbusVars;

/** @brief The operands and the outcome. */
extern ModbusVars ModbusV;

/** @brief The entries. */
typedef struct
{
    void (*const server_init)(embed_u8 *work);
    void (*const on_write)(embed_u8 *work);
    void (*const get_coil)(embed_u8 *work);
    void (*const set_coil)(embed_u8 *work);
    void (*const get_discrete_input)(embed_u8 *work);
    void (*const set_discrete_input)(embed_u8 *work);
    void (*const get_holding_reg)(embed_u8 *work);
    void (*const set_holding_reg)(embed_u8 *work);
    void (*const get_input_reg)(embed_u8 *work);
    void (*const set_input_reg)(embed_u8 *work);
    void (*const process_adu)(embed_u8 *work);
    void (*const rtu_process_adu)(embed_u8 *work);
    void (*const rx)(embed_u8 *work);
    void (*const handler)(const embed_u8 *work);
} ModbusNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ModbusV, or a region of the borrow at a fixed offset.
void protocore_modbus_server_init(embed_u8 *work);
void protocore_modbus_on_write(embed_u8 *work);
void protocore_modbus_get_coil(embed_u8 *work);
void protocore_modbus_set_coil(embed_u8 *work);
void protocore_modbus_get_discrete_input(embed_u8 *work);
void protocore_modbus_set_discrete_input(embed_u8 *work);
void protocore_modbus_get_holding_reg(embed_u8 *work);
void protocore_modbus_set_holding_reg(embed_u8 *work);
void protocore_modbus_get_input_reg(embed_u8 *work);
void protocore_modbus_set_input_reg(embed_u8 *work);
void protocore_modbus_process_adu(embed_u8 *work);
void protocore_modbus_rtu_process_adu(embed_u8 *work);
void protocore_modbus_rx(embed_u8 *work);
void protocore_modbus_handler(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Modbus.server_init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const ModbusNs Modbus __attribute__((unused)) = {
    .server_init = protocore_modbus_server_init,
    .on_write = protocore_modbus_on_write,
    .get_coil = protocore_modbus_get_coil,
    .set_coil = protocore_modbus_set_coil,
    .get_discrete_input = protocore_modbus_get_discrete_input,
    .set_discrete_input = protocore_modbus_set_discrete_input,
    .get_holding_reg = protocore_modbus_get_holding_reg,
    .set_holding_reg = protocore_modbus_set_holding_reg,
    .get_input_reg = protocore_modbus_get_input_reg,
    .set_input_reg = protocore_modbus_set_input_reg,
    .process_adu = protocore_modbus_process_adu,
    .rtu_process_adu = protocore_modbus_rtu_process_adu,
    .rx = protocore_modbus_rx,
    .handler = protocore_modbus_handler,
};

/**
 * @brief The PROTOCORE_MODBUS_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_modbus_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MODBUS

#endif // PROTOCORE_MODBUS_H
