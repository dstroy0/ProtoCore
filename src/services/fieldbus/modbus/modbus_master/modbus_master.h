// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_MODBUS_MASTER_H
#define PROTOCORE_MODBUS_MASTER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file modbus_master.h
 * @brief Modbus TCP master codec + register scanner (PROTOCORE_ENABLE_MODBUS_MASTER).
 *
 * The master/client side of Modbus: build a read-request ADU (MBAP header + PDU)
 * and parse the slave's response into register values. Thus an application can poll
 * or auto-discover a slave's registers. Pure - no sockets, no heap - so it is
 * host-tested as a full round-trip against the slave codec (Modbus.process_adu).
 * The app supplies the transport (send the ADU, receive the reply).
 *
 * Auto-discovery pattern: walk the address space one read at a time; a register
 * exists where the response parses without a Modbus exception.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_MODBUS_MASTER_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*build_read)(const embed_u8 *, embed_u8, embed_u16, embed_u8, embed_u16, embed_u16, embed_u8 *,
                             embed_word);
    int (*parse_response)(const embed_u8 *, const embed_u8 *, embed_word, embed_u16 *, embed_word, embed_u8 *);
    embed_word (*build_read_bits)(const embed_u8 *, embed_u8, embed_u16, embed_u8, embed_u16, embed_u16, embed_u8 *,
                                  embed_word);
    int (*parse_read_bits_response)(const embed_u8 *, const embed_u8 *, embed_word, embed_u16, embed_u8 *, embed_word,
                                    embed_u8 *);
    embed_word (*build_write_single_coil)(const embed_u8 *, embed_u16, embed_u8, embed_u16, embed_bool, embed_u8 *,
                                          embed_word);
    embed_word (*build_write_multiple_coils)(const embed_u8 *, embed_u16, embed_u8, embed_u16, const embed_u8 *,
                                             embed_u16, embed_u8 *, embed_word);
    embed_word (*build_write_single)(const embed_u8 *, embed_u16, embed_u8, embed_u16, embed_u16, embed_u8 *,
                                     embed_word);
    embed_word (*build_write_multiple)(const embed_u8 *, embed_u16, embed_u8, embed_u16, const embed_u16 *, embed_u16,
                                       embed_u8 *, embed_word);
    int (*parse_write_response)(const embed_u8 *, const embed_u8 *, embed_word, embed_u16 *, embed_u8 *);
    embed_word (*build_mask_write)(const embed_u8 *, embed_u16, embed_u8, embed_u16, embed_u16, embed_u16, embed_u8 *,
                                   embed_word);
    embed_word (*build_read_write_multiple)(const embed_u8 *, embed_u16, embed_u8, embed_u16, embed_u16, embed_u16,
                                            const embed_u16 *, embed_u16, embed_u8 *, embed_word);
    int (*parse_mask_write_response)(const embed_u8 *, const embed_u8 *, embed_word, embed_u16 *, embed_u16 *,
                                     embed_u16 *, embed_u8 *);
    embed_bool (*response_matches)(const embed_u8 *, const embed_u8 *, const embed_u8 *, embed_word);
} ModbusMasterNs;
PROTOCORE_NS_LAYOUT(ModbusMasterNs, build_read, parse_response, build_read_bits, parse_read_bits_response,
                    build_write_single_coil, build_write_multiple_coils, build_write_single, build_write_multiple,
                    parse_write_response, build_mask_write, build_read_write_multiple, parse_mask_write_response,
                    response_matches);

/**
 * @brief Build a read-request ADU (FC 0x03 holding or 0x04 input registers).
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param fc MODBUS_FC_READ_HOLDING_REGS (0x03) or MODBUS_FC_READ_INPUT_REGS (0x04)
 * @param txid transaction id echoed by the slave (caller's correlation token)
 * @param unit unit / slave id
 * @param start first register address
 * @param count number of registers (1..125)
 * @param out destination buffer
 * @param cap destination capacity (>= 12)
 * @return The embed_word.
 */
embed_word protocore_modbus_master_build_read(const embed_u8 *work, embed_u8 fc, embed_u16 txid, embed_u8 unit,
                                              embed_u16 start, embed_u16 count, embed_u8 *out, embed_word cap);
/**
 * @brief Parse a read-response ADU into register values.
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param adu response bytes (MBAP + PDU)
 * @param len response length
 * @param regs_out destination for parsed 16-bit register values
 * @param max_regs capacity of regs_out
 * @param exception_out set to the Modbus exception code if the slave returned one (then the function returns 0
 * @return The int.
 */
int protocore_modbus_master_parse_response(const embed_u8 *work, const embed_u8 *adu, embed_word len,
                                           embed_u16 *regs_out, embed_word max_regs, embed_u8 *exception_out);
/**
 * @brief Build a read-bits request ADU (FC 0x01 coils or 0x02 discrete .
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param fc MODBUS_FC_READ_COILS (0x01) or ::MODBUS_FC_READ_DISCRETE_INPUTS (0x02)
 * @param txid transaction id echoed by the slave
 * @param unit unit / slave id
 * @param start first bit address
 * @param count number of bits (1..2000)
 * @param out destination buffer
 * @param cap destination capacity (>= 12)
 * @return The embed_word.
 */
embed_word protocore_modbus_master_build_read_bits(const embed_u8 *work, embed_u8 fc, embed_u16 txid, embed_u8 unit,
                                                   embed_u16 start, embed_u16 count, embed_u8 *out, embed_word cap);
/**
 * @brief Parse a read-bits response ADU (FC 0x01 / 0x02) into one byte (0/1).
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param adu Adu
 * @param len Len
 * @param count the number of bits requested (1..2000)
 * @param bits_out destination for count unpacked bits (nullable to just validate)
 * @param max_bits capacity of bits_out
 * @param exception_out set to the Modbus exception code if the slave returned one (then 0 is returned)
 * @return The int.
 */
int protocore_modbus_master_parse_read_bits_response(const embed_u8 *work, const embed_u8 *adu, embed_word len,
                                                     embed_u16 count, embed_u8 *bits_out, embed_word max_bits,
                                                     embed_u8 *exception_out);
/**
 * @brief Build a Write Single Coil request ADU (FC 0x05).
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param txid Txid
 * @param unit Unit
 * @param addr Addr
 * @param on the coil value; encoded on the wire as 0xFF00 (on) or 0x0000 (off) per the Modbus spec
 * @param out Out
 * @param cap destination capacity (>= 12)
 * @return The embed_word.
 */
embed_word protocore_modbus_master_build_write_single_coil(const embed_u8 *work, embed_u16 txid, embed_u8 unit,
                                                           embed_u16 addr, embed_bool on, embed_u8 *out,
                                                           embed_word cap);
/**
 * @brief Build a Write Multiple Coils request ADU (FC 0x0F).
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param txid Txid
 * @param unit Unit
 * @param start Start
 * @param bits one byte (0/1) per coil to write; packed LSB-first into the wire bytes
 * @param count number of coils (1..1968)
 * @param out Out
 * @param cap destination capacity (>= 14 + ceil(count/8))
 * @return The embed_word.
 */
embed_word protocore_modbus_master_build_write_multiple_coils(const embed_u8 *work, embed_u16 txid, embed_u8 unit,
                                                              embed_u16 start, const embed_u8 *bits, embed_u16 count,
                                                              embed_u8 *out, embed_word cap);
/**
 * @brief Build a Write Single Register request ADU (FC 0x06).
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param txid transaction id echoed by the slave
 * @param unit unit / slave id
 * @param addr register address
 * @param value 16-bit value to write
 * @param out destination buffer
 * @param cap destination capacity (>= 12)
 * @return The embed_word.
 */
embed_word protocore_modbus_master_build_write_single(const embed_u8 *work, embed_u16 txid, embed_u8 unit,
                                                      embed_u16 addr, embed_u16 value, embed_u8 *out, embed_word cap);
/**
 * @brief Build a Write Multiple Registers request ADU (FC 0x10).
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param txid transaction id echoed by the slave
 * @param unit unit / slave id
 * @param start first register address
 * @param values the count register values
 * @param count number of registers (1..123)
 * @param out destination buffer
 * @param cap destination capacity (>= 13 + 2*count)
 * @return The embed_word.
 */
embed_word protocore_modbus_master_build_write_multiple(const embed_u8 *work, embed_u16 txid, embed_u8 unit,
                                                        embed_u16 start, const embed_u16 *values, embed_u16 count,
                                                        embed_u8 *out, embed_word cap);
/**
 * @brief Parse a write-response ADU (FC 0x05, 0x06, 0x0F, or 0x10). A normal .
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param adu response bytes (MBAP + PDU)
 * @param len response length
 * @param addr_out set to the echoed address / start (nullable)
 * @param exception_out set to the Modbus exception code if the slave returned one (then 0 is returned)
 * @return The int.
 */
int protocore_modbus_master_parse_write_response(const embed_u8 *work, const embed_u8 *adu, embed_word len,
                                                 embed_u16 *addr_out, embed_u8 *exception_out);
/**
 * @brief Build a Mask Write Register request ADU (FC 0x16). The slave .
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param txid Txid
 * @param unit Unit
 * @param addr Addr
 * @param and_mask And mask
 * @param or_mask Or mask
 * @param out Out
 * @param cap destination capacity (>= 14)
 * @return The embed_word.
 */
embed_word protocore_modbus_master_build_mask_write(const embed_u8 *work, embed_u16 txid, embed_u8 unit, embed_u16 addr,
                                                    embed_u16 and_mask, embed_u16 or_mask, embed_u8 *out,
                                                    embed_word cap);
/**
 * @brief Build a Read/Write Multiple Registers request ADU (FC 0x17): write.
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param txid Txid
 * @param unit Unit
 * @param read_start / read_count the registers to read back (1..125)
 * @param read_count Read count
 * @param write_start / write_count the registers to write (1..121); values holds write_count words
 * @param values Values
 * @param write_count Write count
 * @param out Out
 * @param cap destination capacity (>= 17 + 2*write_count)
 * @return The embed_word.
 */
embed_word protocore_modbus_master_build_read_write_multiple(const embed_u8 *work, embed_u16 txid, embed_u8 unit,
                                                             embed_u16 read_start, embed_u16 read_count,
                                                             embed_u16 write_start, const embed_u16 *values,
                                                             embed_u16 write_count, embed_u8 *out, embed_word cap);
/**
 * @brief Parse a Mask Write Register response (FC 0x16), which echoes the .
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param adu Adu
 * @param len Len
 * @param addr_out / and_out / or_out receive the echoed fields (each nullable)
 * @param and_out And out
 * @param or_out Or out
 * @param exception_out set to the Modbus exception code if the slave returned one
 * @return The int.
 */
int protocore_modbus_master_parse_mask_write_response(const embed_u8 *work, const embed_u8 *adu, embed_word len,
                                                      embed_u16 *addr_out, embed_u16 *and_out, embed_u16 *or_out,
                                                      embed_u8 *exception_out);
/**
 * @brief Tell if a response is the answer to a request.
 *
 * MODBUS Messaging on TCP/IP Implementation Guide V1.0b sec 4.4.1.3: a client discards a response whose transaction id
 * refers to no pending transaction. A slave repeats the transaction id, the unit and the function of the request, and
 * an exception sets the high bit of the function. A late response to an earlier request thus does not match. Call this
 * before a parse call.
 * @param work PROTOCORE_MODBUS_MASTER_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param req the request, as a build call wrote it
 * @param adu response bytes (MBAP + PDU)
 * @param len response length
 * @return True when the response answers the request and its header is valid.
 */
embed_bool protocore_modbus_master_response_matches(const embed_u8 *work, const embed_u8 *req, const embed_u8 *adu,
                                                    embed_word len);

/** @brief Module namespace. */
PROTOCORE_NS ModbusMasterNs ModbusMaster PROTOCORE_UNUSED = {
    .build_read = protocore_modbus_master_build_read,
    .parse_response = protocore_modbus_master_parse_response,
    .build_read_bits = protocore_modbus_master_build_read_bits,
    .parse_read_bits_response = protocore_modbus_master_parse_read_bits_response,
    .build_write_single_coil = protocore_modbus_master_build_write_single_coil,
    .build_write_multiple_coils = protocore_modbus_master_build_write_multiple_coils,
    .build_write_single = protocore_modbus_master_build_write_single,
    .build_write_multiple = protocore_modbus_master_build_write_multiple,
    .parse_write_response = protocore_modbus_master_parse_write_response,
    .build_mask_write = protocore_modbus_master_build_mask_write,
    .build_read_write_multiple = protocore_modbus_master_build_read_write_multiple,
    .parse_mask_write_response = protocore_modbus_master_parse_mask_write_response,
    .response_matches = protocore_modbus_master_response_matches};

EMBED_END_DECLS

#endif // PROTOCORE_MODBUS_MASTER_H
