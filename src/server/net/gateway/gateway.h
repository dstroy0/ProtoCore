// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_GATEWAY_H
#define PROTOCORE_GATEWAY_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file gateway.h
 * @brief Radio / wireless gateway bridge (PROTOCORE_ENABLE_GATEWAY) - the v5 southbound-to-
northbound bridge.
 *
 * The generic gateway pattern that ties the hardware-ingest pipeline to the web stack. A
 * southbound radio (LoRa / nRF24 / CC1101 / Zigbee / Z-Wave / ... reached over SPI / I2C /
 * UART) is a **port**. When it receives a frame - the data-ready ISR reads it over DMA
 * (mmgr/dma), posts it onto the FORWARD lane (services/system/preempt_queue), and a per-radio
 * codec extracts the source node address and payload - you call protocore_gateway_uplink(). The
 * gateway **envelopes** the frame (source address, port, RSSI, a sequence number) and
 * **publishes it northbound** through the uplink callback, which you wire to MQTT / HTTP /
 * WebSocket / UDP. A northbound command runs the other way through protocore_gateway_downlink() to the
 * port's transmit callback (the radio's SPI / UART write).
 *
 * The radio transmit and the northbound publish are **callbacks** - the seam a real radio
 * driver and a real protocol binding plug into - so the bridge is fully host- and
 * device-testable with no radio hardware (the tests / example supply capturing callbacks
 * and feed simulated frames). This is the northbound half; the DMA + FORWARD lane carry the
 * bytes, and each radio's frame format is its own codec.
 *
 * Per-port uplink rate cap (fail-closed), a routing-key helper (protocore_gateway_topic() formats
 * `<prefix>/<port>/<addr>`), and static tables (zero heap): PROTOCORE_GW_MAX_PORTS ports.
 *
 * @c work is PROTOCORE_GATEWAY_BORROW bytes the CALLER took, at an address it knows. It is not held past the call. Thus
nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief Southbound radio / bus kind a port bridges (informational + topic hint). */
EMBED_ENUM_BYTE(protocore_gateway_kind, PROTOCORE_GW_OTHER = 0, PROTOCORE_GW_LORA, PROTOCORE_GW_NRF24,
                PROTOCORE_GW_CC1101, PROTOCORE_GW_THREAD, PROTOCORE_GW_ZIGBEE, PROTOCORE_GW_ZWAVE, PROTOCORE_GW_ENOCEAN,
                PROTOCORE_GW_SIGFOX, PROTOCORE_GW_WISUN, PROTOCORE_GW_NFC, PROTOCORE_GW_BLE, );

/**
 * @brief A northbound message: a southbound frame enveloped with its routing metadata.
 *        @ref payload points at the caller's bytes and is valid only for the duration of
 *        the uplink callback - copy what you publish asynchronously.
 */
typedef struct
{
    const embed_u8 *payload;     ///< frame payload bytes
    embed_u32 seq;               ///< per-gateway uplink sequence (wraps)
    embed_u16 len;               ///< payload length
    embed_u16 src_addr;          ///< source node address on the radio
    embed_i16 rssi;              ///< received signal strength (0 if the driver has none)
    embed_u8 port_id;            ///< the port the frame arrived on
    protocore_gateway_kind kind; ///< protocore_gateway_kind of that port
} protocore_gateway_msg;

/**
 * @brief Northbound publish: emit @p msg to MQTT / HTTP / WebSocket / UDP.
 * @return true if the northbound stack accepted it; false drops (counted).
 */
typedef embed_bool (*protocore_gateway_uplink_fn)(const protocore_gateway_msg *msg, void *ctx);

/**
 * @brief Southbound transmit (downlink): send @p payload to @p dst_addr on @p port_id.
 * @return true if the radio accepted the frame; false drops (counted).
 */
typedef embed_bool (*protocore_gateway_tx_fn)(embed_u8 port_id, embed_u16 dst_addr, const embed_u8 *payload,
                                              embed_u16 len, void *ctx);

/** @brief Southbound port (radio / bus) configuration passed to protocore_gateway_add_port(). */
typedef struct
{
    embed_u8 port_id;            ///< caller-assigned id (used in topics and up/down-link calls).
    protocore_gateway_kind kind; ///< protocore_gateway_kind.
    protocore_gateway_tx_fn tx;  ///< downlink transmit (may be null for a receive-only port).
    void *ctx;                   ///< opaque, forwarded to @ref tx.
    embed_u16 rate_cap;          ///< max uplink frames/second from this port (0 = unlimited).
} protocore_gateway_port_config;

/** @brief Gateway counters (monotonic since the last protocore_gateway_reset()). */
typedef struct
{
    embed_u32 up_in;        ///< protocore_gateway_uplink() calls
    embed_u32 up_published; ///< frames the uplink callback accepted
    embed_u32 up_dropped;   ///< uplinks dropped (rate cap / no sink / refused / bad port)
    embed_u32 down_in;      ///< protocore_gateway_downlink() calls
    embed_u32 down_sent;    ///< downlinks the port transmit accepted
    embed_u32 down_dropped; ///< downlinks dropped (bad port / no tx / refused)
} protocore_gateway_stats;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*reset)(embed_u8 *);
    embed_bool (*add_port)(embed_u8 *, const protocore_gateway_port_config *);
    void (*set_uplink_cb)(embed_u8 *, protocore_gateway_uplink_fn, void *);
    void (*set_topic_prefix)(embed_u8 *, const char *);
    embed_bool (*uplink)(embed_u8 *, embed_u8, embed_u16, const embed_u8 *, embed_u16, embed_i16);
    embed_bool (*downlink)(embed_u8 *, embed_u8, embed_u16, const embed_u8 *, embed_u16);
    embed_u16 (*topic)(embed_u8 *, const protocore_gateway_msg *, char *, embed_u16);
    void (*get_stats)(embed_u8 *, protocore_gateway_stats *);
} GatewayNs;
PROTOCORE_NS_LAYOUT(GatewayNs, reset, add_port, set_uplink_cb, set_topic_prefix, uplink, downlink, topic, get_stats);

/**
 * @brief Clear all ports, the uplink sink, the topic prefix, and stats.
 * @param work PROTOCORE_GATEWAY_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_gateway_reset(embed_u8 *work);
/**
 * @brief Register a southbound port.
 * @param work PROTOCORE_GATEWAY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param cfg Cfg
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_gateway_add_port(embed_u8 *work, const protocore_gateway_port_config *cfg);
/**
 * @brief Install the northbound publish callback (required to publish anything).
 * @param work PROTOCORE_GATEWAY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param fn Fn
 * @param ctx Ctx
 */
void protocore_gateway_set_uplink_cb(embed_u8 *work, protocore_gateway_uplink_fn fn, void *ctx);
/**
 * @brief Set the topic prefix used by protocore_gateway_topic() (caller-owned string; default "gw").
 * @param work PROTOCORE_GATEWAY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param prefix Prefix
 */
void protocore_gateway_set_topic_prefix(embed_u8 *work, const char *prefix);
/**
 * @brief Bridge a received southbound frame northbound: envelope it and publish.
 * @param work PROTOCORE_GATEWAY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param port_id Port id
 * @param src_addr Src addr
 * @param payload Payload
 * @param len Len
 * @param rssi Rssi
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_gateway_uplink(embed_u8 *work, embed_u8 port_id, embed_u16 src_addr, const embed_u8 *payload,
                                    embed_u16 len, embed_i16 rssi);
/**
 * @brief Bridge a northbound command southbound: transmit it on port_id's .
 * @param work PROTOCORE_GATEWAY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param port_id Port id
 * @param dst_addr Dst addr
 * @param payload Payload
 * @param len Len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_gateway_downlink(embed_u8 *work, embed_u8 port_id, embed_u16 dst_addr, const embed_u8 *payload,
                                      embed_u16 len);
/**
 * @brief Format a northbound routing key `<prefix>/<port>/<addr>` for msg .
 * @param work PROTOCORE_GATEWAY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param msg Msg
 * @param buf Buf
 * @param buflen Buflen
 * @return the string length written (without the NUL), or 0 if @p buf is too small.
 */
embed_u16 protocore_gateway_topic(embed_u8 *work, const protocore_gateway_msg *msg, char *buf, embed_u16 buflen);
/**
 * @brief Copy the current gateway counters into out. The uplink rate window .
 * @param work PROTOCORE_GATEWAY_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 */
void protocore_gateway_get_stats(embed_u8 *work, protocore_gateway_stats *out);

/**
 * @brief Northbound publish: emit @p msg to MQTT / HTTP / WebSocket / UDP.
 * @return true if the northbound stack accepted it; false drops (counted).
 */
typedef embed_bool (*protocore_gateway_uplink_fn)(const protocore_gateway_msg *msg, void *ctx);
/**
 * @brief The PROTOCORE_GATEWAY_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_gateway_span(void);

/** @brief Module namespace. */
PROTOCORE_NS GatewayNs Gateway PROTOCORE_UNUSED = {.reset = protocore_gateway_reset,
                                                   .add_port = protocore_gateway_add_port,
                                                   .set_uplink_cb = protocore_gateway_set_uplink_cb,
                                                   .set_topic_prefix = protocore_gateway_set_topic_prefix,
                                                   .uplink = protocore_gateway_uplink,
                                                   .downlink = protocore_gateway_downlink,
                                                   .topic = protocore_gateway_topic,
                                                   .get_stats = protocore_gateway_get_stats};

EMBED_END_DECLS

#endif // PROTOCORE_GATEWAY_H
