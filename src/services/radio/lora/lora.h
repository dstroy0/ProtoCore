// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_LORA_H
#define PROTOCORE_LORA_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file lora.h
 * @brief LoRa radio codec + driver (PROTOCORE_ENABLE_LORA) - Semtech SX127x / RFM95-96.
 *
 * A per-radio plugin for the gateway (PROTOCORE_ENABLE_GATEWAY): the southbound-radio half of
 * a LoRa-to-web bridge. Two layers:
 *
 * - **Codec** - the RadioHead-compatible 4-byte frame header (`to` / `from` / `id` /
 * `flags`) that virtually every hobby / sensor LoRa deployment uses on top of the
 * header-less LoRa PHY. protocore_lora_frame_parse() splits a received frame into that header and
 * the payload; protocore_lora_frame_build() prepends it. Pure, no hardware.
 * - **Driver** - the SX127x register protocol (init / send / receive / enter-RX) over a
 * caller-supplied register-access **bus** (@ref protocore_lora_bus). The SPI transfer and the
 * chip-select / reset GPIOs are the integration's - you implement two callbacks that
 * read and write a chip register - so the register sequence is host-testable with a mock
 * bus and portable across whatever SPI peripheral you wire the module to.
 *
 * Wiring to the gateway (see example LoRaGateway): poll protocore_lora_recv(); on a frame,
 * protocore_lora_frame_parse() then protocore_gateway_uplink(port, header.from, payload, len, rssi). A downlink
 * builds a frame with protocore_lora_frame_build() and protocore_lora_send()s it. The codec + register protocol
 * are verified on the host; the RF link itself needs the module.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_LORA_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief RadioHead-compatible LoRa frame header (precedes the payload). */
typedef struct
{
    embed_u8 to;    ///< destination node address (0xFF = broadcast)
    embed_u8 from;  ///< source node address
    embed_u8 id;    ///< sequence / message id
    embed_u8 flags; ///< application flags
} protocore_lora_header;

/** @brief Read one SX127x register (@p reg is the bare 7-bit address). */
typedef embed_u8 (*protocore_lora_reg_read_fn)(embed_u8 reg, void *ctx);

/** @brief Write one SX127x register (@p reg is the bare 7-bit address). */
typedef void (*protocore_lora_reg_write_fn)(embed_u8 reg, embed_u8 val, void *ctx);

/** @brief The register-access bus a driver call uses (your SPI + chip-select behind it). */
typedef struct
{
    protocore_lora_reg_read_fn read;
    protocore_lora_reg_write_fn write;
    void *ctx;
} protocore_lora_bus;

/** @brief Radio configuration applied by protocore_lora_init(). */
typedef struct
{
    embed_u32 freq_hz;    ///< carrier frequency in Hz (e.g. 868100000 / 915000000).
    embed_u8 spreading;   ///< spreading factor 6..12 (SF7 default is a good start).
    embed_u8 bandwidth;   ///< bandwidth code 0..9 (7 = 125 kHz - the common default).
    embed_u8 coding_rate; ///< coding rate 1..4 (1 = 4/5).
    embed_u8 sync_word;   ///< 0x12 private / 0x34 LoRaWAN.
    embed_u8 tx_power;    ///< PA_BOOST power 2..17 dBm.
} protocore_lora_config;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*frame_parse)(const embed_u8 *, const embed_u8 *, embed_u16, protocore_lora_header *, const embed_u8 **,
                              embed_u16 *);
    embed_u16 (*frame_build)(const embed_u8 *, const protocore_lora_header *, const embed_u8 *, embed_u16, embed_u8 *,
                             embed_u16);
    embed_bool (*init)(const embed_u8 *, const protocore_lora_bus *, const protocore_lora_config *);
    embed_bool (*send)(const embed_u8 *, const protocore_lora_bus *, const embed_u8 *, embed_u8);
    embed_bool (*tx_done)(const embed_u8 *, const protocore_lora_bus *);
    void (*set_rx)(const embed_u8 *, const protocore_lora_bus *);
    int (*recv)(const embed_u8 *, const protocore_lora_bus *, embed_u8 *, embed_u8, embed_i16 *);
} LoraNs;
PROTOCORE_NS_LAYOUT(LoraNs, frame_parse, frame_build, init, send, tx_done, set_rx, recv);

/**
 * @brief Split a received frame into its header and payload.
 * @param work PROTOCORE_LORA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param raw Raw
 * @param len Len
 * @param hdr Hdr
 * @param[out] payload set to the first payload byte (points into @p raw).
 * @param[out] payload_len set to the payload length.
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_lora_frame_parse(const embed_u8 *work, const embed_u8 *raw, embed_u16 len,
                                      protocore_lora_header *hdr, const embed_u8 **payload, embed_u16 *payload_len);
/**
 * @brief Build a frame (header + payload) into out.
 * @param work PROTOCORE_LORA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param hdr Hdr
 * @param payload Payload
 * @param len Len
 * @param out Out
 * @param cap Cap
 * @return the total frame length, or 0 if it would not fit @p cap or exceeds the payload max.
 */
embed_u16 protocore_lora_frame_build(const embed_u8 *work, const protocore_lora_header *hdr, const embed_u8 *payload,
                                     embed_u16 len, embed_u8 *out, embed_u16 cap);
/**
 * @brief Initialize the SX127x: verify the chip, switch to LoRa mode, and apply @p cfg.
 * @param work PROTOCORE_LORA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param bus Bus
 * @param cfg Cfg
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_lora_init(const embed_u8 *work, const protocore_lora_bus *bus, const protocore_lora_config *cfg);
/**
 * @brief Load frame into the FIFO and start a transmit (the radio returns to .
 * @param work PROTOCORE_LORA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param bus Bus
 * @param frame Frame
 * @param len Len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_lora_send(const embed_u8 *work, const protocore_lora_bus *bus, const embed_u8 *frame,
                               embed_u8 len);
/**
 * @brief True once a transmit finished (RegIrqFlags TxDone); clears the .
 * @param work PROTOCORE_LORA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param bus Bus
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_lora_tx_done(const embed_u8 *work, const protocore_lora_bus *bus);
/**
 * @brief Put the radio in continuous-receive mode (call once, then poll protocore_lora_recv()).
 * @param work PROTOCORE_LORA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param bus Bus
 */
void protocore_lora_set_rx(const embed_u8 *work, const protocore_lora_bus *bus);
/**
 * @brief If a frame has been received, copy it into buf and report its RSSI.
 * @param work PROTOCORE_LORA_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param bus Bus
 * @param buf Buf
 * @param cap Cap
 * @param[out] rssi set to the packet RSSI in dBm (may be null).
 * @return the frame length (>=0), or -1 if no frame is ready or the CRC failed.
 */
int protocore_lora_recv(const embed_u8 *work, const protocore_lora_bus *bus, embed_u8 *buf, embed_u8 cap,
                        embed_i16 *rssi);

/** @brief Read one SX127x register (@p reg is the bare 7-bit address). */
typedef embed_u8 (*protocore_lora_reg_read_fn)(embed_u8 reg, void *ctx);
/** @brief Write one SX127x register (@p reg is the bare 7-bit address). */
typedef void (*protocore_lora_reg_write_fn)(embed_u8 reg, embed_u8 val, void *ctx);

/** @brief Module namespace. */
PROTOCORE_NS LoraNs Lora PROTOCORE_UNUSED = {.frame_parse = protocore_lora_frame_parse,
                                             .frame_build = protocore_lora_frame_build,
                                             .init = protocore_lora_init,
                                             .send = protocore_lora_send,
                                             .tx_done = protocore_lora_tx_done,
                                             .set_rx = protocore_lora_set_rx,
                                             .recv = protocore_lora_recv};

EMBED_END_DECLS

#endif // PROTOCORE_LORA_H
