// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SMBUS_H
#define PROTOCORE_SMBUS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file smbus.h
 * @brief SMBus 3.1 transaction shapes over the shared I2C bus.
 *
 * SMBus is I2C with named transaction shapes and a defined checksum. A battery gauge, a fan controller, a power
 * sequencer and a temperature sensor can each speak it. Such a part answers a fixed set of forms, and not a
 * register layout of its own. Thus one driver reaches all of them. The forms are quick command, send and receive
 * byte, write and read byte and word, block write and read, and the two process calls.
 *
 * The Packet Error Code is a CRC-8 over every byte of the transaction, the address bytes and
 * their R/W bits included. It is the CRC-8/SMBUS of the catalog. Thus it comes from the shared engine
 * (::PROTOCORE_CRC8_SMBUS in shared/crc/crc.h) and not a loop written here. Turn it on with
 * ::protocore_smbus_set_pec; a part that does not implement PEC NACKs the extra byte.
 *
 * The PEC computation is pure and host-tested. The transfers are I2C. Thus a build with no bus seam
 * refuses them.
 *
 * @c work is PROTOCORE_SMBUS_BORROW bytes the CALLER took, at an address it knows. No call keeps it after it
 * returns. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names
 * it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#define PROTOCORE_SMBUS_BLOCK_MAX 32

#define PROTOCORE_SMBUS_WRITE 0u

#define PROTOCORE_SMBUS_READ 1u

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_u8 (*addr_byte)(const embed_u8 *, embed_u8, embed_u8);
    embed_u8 (*pec_write)(const embed_u8 *, embed_u8, const embed_u8 *, embed_word);
    embed_u8 (*pec_read)(const embed_u8 *, embed_u8, const embed_u8 *, embed_word, const embed_u8 *, embed_word);
    void (*set_pec)(embed_u8 *, embed_bool);
    embed_bool (*pec_enabled)(embed_u8 *);
    embed_bool (*begin)(const embed_u8 *);
    embed_bool (*quick)(embed_u8 *, embed_u8, embed_u8);
    embed_bool (*send_byte)(embed_u8 *, embed_u8, embed_u8);
    embed_bool (*receive_byte)(embed_u8 *, embed_u8, embed_u8 *);
    embed_bool (*write_byte)(embed_u8 *, embed_u8, embed_u8, embed_u8);
    embed_bool (*read_byte)(embed_u8 *, embed_u8, embed_u8, embed_u8 *);
    embed_bool (*write_word)(embed_u8 *, embed_u8, embed_u8, embed_u16);
    embed_bool (*read_word)(embed_u8 *, embed_u8, embed_u8, embed_u16 *);
    embed_bool (*write_block)(embed_u8 *, embed_u8, embed_u8, const embed_u8 *, embed_word);
    embed_bool (*read_block)(embed_u8 *, embed_u8, embed_u8, embed_u8 *, embed_word, embed_word *);
    embed_bool (*process_call)(embed_u8 *, embed_u8, embed_u8, embed_u16, embed_u16 *);
    embed_bool (*block_process_call)(embed_u8 *, embed_u8, embed_u8, const embed_u8 *, embed_word, embed_u8 *,
                                     embed_word, embed_word *);
} SmbusNs;
PROTOCORE_NS_LAYOUT(SmbusNs, addr_byte, pec_write, pec_read, set_pec, pec_enabled, begin, quick, send_byte,
                    receive_byte, write_byte, read_byte, write_word, read_word, write_block, read_block, process_call,
                    block_process_call);

/**
 * @brief The address byte as it goes on the wire: the 7-bit address shifted up, @p rw in bit 0.
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param rw Rw
 * @return The embed_u8.
 */
embed_u8 protocore_smbus_addr_byte(const embed_u8 *work, embed_u8 addr, embed_u8 rw);
/**
 * @brief PEC over a write transaction: the write address byte, then len .
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr 7-bit device address
 * @param payload everything after the address byte (command, then data)
 * @param len Len
 * @return The embed_u8.
 */
embed_u8 protocore_smbus_pec_write(const embed_u8 *work, embed_u8 addr, const embed_u8 *payload, embed_word len);
/**
 * @brief PEC over a read transaction: the write address byte and the bytes sent, then the read address byte and the
 * bytes that came back.
 *
 * SMBus 3.1 section 6.4 puts each address byte of the message in the PEC. A read with no write half, as Receive Byte
 * in section 6.5.4, has no write address byte. Thus the write address byte goes in only when @p sent_len is not zero.
 * @param work     PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr     7-bit device address
 * @param sent     the bytes of the write half, or EMBED_NULL when there is no write half
 * @param sent_len the count of bytes in @p sent
 * @param got      the bytes that came back, without the PEC byte
 * @param got_len  the count of bytes in @p got
 * @return         The PEC byte.
 */
embed_u8 protocore_smbus_pec_read(const embed_u8 *work, embed_u8 addr, const embed_u8 *sent, embed_word sent_len,
                                  const embed_u8 *got, embed_word got_len);
/**
 * @brief Turn the Packet Error Code on or off for every transaction that follows.
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param on On
 */
void protocore_smbus_set_pec(embed_u8 *work, embed_bool on);
/**
 * @brief Whether the Packet Error Code is on.
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_pec_enabled(embed_u8 *work);
/**
 * @brief Bring up the shared I2C bus for SMBus traffic.
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_begin(const embed_u8 *work);
/**
 * @brief Quick command: address the part with rw and stop. The direction bit .
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param rw Rw
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_quick(embed_u8 *work, embed_u8 addr, embed_u8 rw);
/**
 * @brief Send byte: one byte with no command code in front of it.
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param value Value
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_send_byte(embed_u8 *work, embed_u8 addr, embed_u8 value);
/**
 * @brief Receive byte: one byte with no command code, from whatever the part last pointed at.
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_receive_byte(embed_u8 *work, embed_u8 addr, embed_u8 *out);
/**
 * @brief Write byte: cmd then one data byte.
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param cmd Cmd
 * @param value Value
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_write_byte(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u8 value);
/**
 * @brief Read byte: cmd, a repeated start, then one data byte back.
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param cmd Cmd
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_read_byte(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u8 *out);
/**
 * @brief Write word: cmd then two data bytes, low byte first.
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param cmd Cmd
 * @param value Value
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_write_word(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u16 value);
/**
 * @brief Read word: cmd, a repeated start, then two data bytes back, low .
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param cmd Cmd
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_read_word(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u16 *out);
/**
 * @brief Block write: cmd, a count byte, then len payload bytes (at most .
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param cmd Cmd
 * @param buf Buf
 * @param len Len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_write_block(embed_u8 *work, embed_u8 addr, embed_u8 cmd, const embed_u8 *buf,
                                       embed_word len);
/**
 * @brief Block read: cmd, a repeated start, then a count byte and that many .
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param cmd Cmd
 * @param out caller-owned, cap bytes
 * @param cap Cap
 * @param len out: how many bytes the part returned
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_read_block(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u8 *out, embed_word cap,
                                      embed_word *len);
/**
 * @brief Process call: write a word to cmd and read a word back in the same .
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param cmd Cmd
 * @param value Value
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_process_call(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u16 value, embed_u16 *out);
/**
 * @brief Block process call: write len bytes to cmd and read a block back in .
 * @param work PROTOCORE_SMBUS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param addr Addr
 * @param cmd Cmd
 * @param buf Buf
 * @param len Len
 * @param out Out
 * @param cap Cap
 * @param out_len Out len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smbus_block_process_call(embed_u8 *work, embed_u8 addr, embed_u8 cmd, const embed_u8 *buf,
                                              embed_word len, embed_u8 *out, embed_word cap, embed_word *out_len);

/**
 * @brief The PROTOCORE_SMBUS_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_smbus_span(void);

/** @brief Module namespace. */
PROTOCORE_NS SmbusNs Smbus PROTOCORE_UNUSED = {.addr_byte = protocore_smbus_addr_byte,
                                               .pec_write = protocore_smbus_pec_write,
                                               .pec_read = protocore_smbus_pec_read,
                                               .set_pec = protocore_smbus_set_pec,
                                               .pec_enabled = protocore_smbus_pec_enabled,
                                               .begin = protocore_smbus_begin,
                                               .quick = protocore_smbus_quick,
                                               .send_byte = protocore_smbus_send_byte,
                                               .receive_byte = protocore_smbus_receive_byte,
                                               .write_byte = protocore_smbus_write_byte,
                                               .read_byte = protocore_smbus_read_byte,
                                               .write_word = protocore_smbus_write_word,
                                               .read_word = protocore_smbus_read_word,
                                               .write_block = protocore_smbus_write_block,
                                               .read_block = protocore_smbus_read_block,
                                               .process_call = protocore_smbus_process_call,
                                               .block_process_call = protocore_smbus_block_process_call};

EMBED_END_DECLS

#endif // PROTOCORE_SMBUS_H
