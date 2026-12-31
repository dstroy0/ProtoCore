// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file feature_en_error.h
 * @brief What the enabled features require of each other and of the sizing, as compile-time refusals.
 *
 * protocore_config.h includes this file. That header is the single entry point, and it states the feature flags that
 * gate each block here. An include of this file alone reads those flags before they have their final values.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_FEATURE_EN_ERROR_H
#define PROTOCORE_FEATURE_EN_ERROR_H

#ifndef PROTOCORE_CONFIG_H
#error "include protocore_config.h instead of this file - it is the entry point that states the feature flags"
#endif

// These produce a clear #error in the compiler output and not a cryptic linker failure
// or silent misbehavior.

#if PROTOCORE_WORKER_COUNT < 1
#error "ProtoCore: PROTOCORE_WORKER_COUNT must be >= 1"
#endif
#if PROTOCORE_WORKER_COUNT > MAX_CONNS
#error "ProtoCore: PROTOCORE_WORKER_COUNT must be <= MAX_CONNS"
#endif

#if PROTOCORE_ENABLE_PREEMPT_QUEUE && (PROTOCORE_PQ_DEPTH < 1 || PROTOCORE_PQ_ITEM_SIZE < 1)
#error "ProtoCore: PROTOCORE_PQ_DEPTH and PROTOCORE_PQ_ITEM_SIZE must be >= 1"
#endif

#if PROTOCORE_ENABLE_DMA && (PROTOCORE_DMA_CHANNELS < 1 || PROTOCORE_DMA_BUF_SIZE < 1)
#error "ProtoCore: PROTOCORE_DMA_CHANNELS and PROTOCORE_DMA_BUF_SIZE must be >= 1"
#endif

#if PROTOCORE_ENABLE_TRACE_CAPTURE && PROTOCORE_TC_MAX_WINDOW_SAMPLES < 1
#error "ProtoCore: PROTOCORE_TC_MAX_WINDOW_SAMPLES must be >= 1"
#endif

#if PROTOCORE_ENABLE_FORWARD &&                                                                                        \
    (PROTOCORE_PHY_MAX_IFACES < 1 || PROTOCORE_FWD_MAX_RULES < 1 || PROTOCORE_FWD_ACL_PATLEN < 1)
#error "ProtoCore: PROTOCORE_PHY_MAX_IFACES / PROTOCORE_FWD_MAX_RULES / PROTOCORE_FWD_ACL_PATLEN must be >= 1"
#endif

#if PROTOCORE_ENABLE_GATEWAY && (PROTOCORE_GW_MAX_PORTS < 1)
#error "ProtoCore: PROTOCORE_GW_MAX_PORTS must be >= 1"
#endif

#if PROTOCORE_ENABLE_LORA && (PROTOCORE_LORA_MAX_PAYLOAD < 1 || PROTOCORE_LORA_MAX_PAYLOAD > 251)
#error "ProtoCore: PROTOCORE_LORA_MAX_PAYLOAD must be 1..251"
#endif

#if PROTOCORE_ENABLE_NRF24 && (PROTOCORE_NRF24_PAYLOAD < 1 || PROTOCORE_NRF24_PAYLOAD > 32)
#error "ProtoCore: PROTOCORE_NRF24_PAYLOAD must be 1..32"
#endif

#if PROTOCORE_ENABLE_ENOCEAN && (PROTOCORE_ENOCEAN_MAX_DATA < 1)
#error "ProtoCore: PROTOCORE_ENOCEAN_MAX_DATA must be >= 1"
#endif

#if PROTOCORE_ENABLE_PN532 && (PROTOCORE_PN532_MAX_DATA < 1 || PROTOCORE_PN532_MAX_DATA > 254)
#error "ProtoCore: PROTOCORE_PN532_MAX_DATA must be 1..254"
#endif

#if PROTOCORE_ENABLE_SIGFOX && (PROTOCORE_SIGFOX_MAX_PAYLOAD < 1 || PROTOCORE_SIGFOX_MAX_PAYLOAD > 12)
#error "ProtoCore: PROTOCORE_SIGFOX_MAX_PAYLOAD must be 1..12"
#endif

#if PROTOCORE_ENABLE_ZWAVE && (PROTOCORE_ZWAVE_MAX_DATA < 1)
#error "ProtoCore: PROTOCORE_ZWAVE_MAX_DATA must be >= 1"
#endif

#if PROTOCORE_ENABLE_ZIGBEE && (PROTOCORE_ZIGBEE_MAX_DATA < 1)
#error "ProtoCore: PROTOCORE_ZIGBEE_MAX_DATA must be >= 1"
#endif

#if PROTOCORE_ENABLE_THREAD && (PROTOCORE_THREAD_MAX_DATA < 1)
#error "ProtoCore: PROTOCORE_THREAD_MAX_DATA must be >= 1"
#endif

// ---------------------------------------------------------------------------
// Feature flags
// ---------------------------------------------------------------------------
// Set one of these to 0 in your sketch BEFORE the library include. The build
// then has none of that feature: no code, RAM or flash cost.
//
//   #define PROTOCORE_ENABLE_WEBSOCKET 0
//   #include <protocore.h>
//
// ---------------------------------------------------------------------------
// BUILD-FLAG DEPENDENCY TREE
// ---------------------------------------------------------------------------
// Most features are independent. A few build on another feature, and cannot
// compile without it. A clear #error near the bottom of this file enforces
// those HARD dependencies. Thus an illegal combination fails fast at compile
// time, and does not give a cryptic linker error. Enable a child only together
// with its parent(s).
//
// The config tree DECLARES the hard dependencies (child needs parent), and does not only describe them. Each one is a
// symbol:
//
// ```
//   #define PROTOCORE_ENABLE_MQTT_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
//   #if PROTOCORE_ENABLE_MQTT && !PROTOCORE_ENABLE_MQTT_NEEDS_TCP_CLIENT
//   #error "ProtoCore: PROTOCORE_ENABLE_MQTT needs PROTOCORE_ENABLE_TCP_CLIENT"
//   #endif
// ```
//
// The symbols are in config/memory_sizing/buffer_sizing.h. A grep of `_NEEDS_[A-Z_0-9]+` over src/config gives them,
// and both sides come out of the name. The guard tests the symbol, and does not state the condition again. Thus the
// enforced text and the declared text are the same. The guards below in this file use the nested `#if` form, with an
// #error that says "requires".
//
// Optional integrations (these build fine on their own; the named feature is
// simply inert or reduced until you also enable the other flag):
//   ```
//   WEBHOOK   + HTTP_CLIENT : without it, Webhook.post() leaves Webhook.i32 at -1
//   OAUTH2    + HTTP_CLIENT : the token-endpoint POST helpers compile only with it
//   DASHBOARD + WEBSOCKET   : adds live control widgets; the SSE value stream works alone
//   ```
//
// Auto-derived (do NOT set these yourself; the library computes them):
//
// ```
//   STREAM_BODY         = OTA || UPLOAD
//   CAPTURE_AUTH_HEADER = AUTH || JWT || OIDC
//   CAPTURE_DAV_HEADERS = WEBDAV
// ```
//
// The same tree appears in README.md and examples/Foundation/Configuration.
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_POWER_MGMT && (PROTOCORE_POWER_TEMP_COOL_C >= PROTOCORE_POWER_TEMP_HOT_C)
#error "ProtoCore: PROTOCORE_POWER_TEMP_COOL_C must be below PROTOCORE_POWER_TEMP_HOT_C (hysteresis)"
#endif

#if PROTOCORE_ENABLE_POWER_MGMT && (PROTOCORE_POWER_MHZ_MIN > PROTOCORE_POWER_MHZ_MAX)
#error "ProtoCore: PROTOCORE_POWER_MHZ_MIN must not exceed PROTOCORE_POWER_MHZ_MAX"
#endif

#if PROTOCORE_ENABLE_POWER_MGMT && (PROTOCORE_POWER_BUSY_PCT > 100)
#error "ProtoCore: PROTOCORE_POWER_BUSY_PCT must be 0..100"
#endif

#if PROTOCORE_ENABLE_HOTSWAP && (PROTOCORE_HOTSWAP_FAIL_THRESHOLD < 1 || PROTOCORE_HOTSWAP_FAIL_THRESHOLD > 255)
#error "ProtoCore: PROTOCORE_HOTSWAP_FAIL_THRESHOLD must be in [1, 255]"
#endif

#if PROTOCORE_ENABLE_FTP_SESSION && (PROTOCORE_FTP_REPLY_BUF < 128)
#error "ProtoCore: PROTOCORE_FTP_REPLY_BUF must be >= 128 (a multiline greeting needs room)"
#endif

#if PROTOCORE_ENABLE_FTP_SESSION && (PROTOCORE_FTP_CHUNK < 64)
#error "ProtoCore: PROTOCORE_FTP_CHUNK must be >= 64"
#endif

#if PROTOCORE_ENABLE_EXC_DECODER && (PROTOCORE_EXC_COREDUMP_CHUNK < 64)
#error "ProtoCore: PROTOCORE_EXC_COREDUMP_CHUNK must be >= 64"
#endif

#if PROTOCORE_ENABLE_HTTP_DELIVERY && (PROTOCORE_DELIVERY_PRECACHE_MAX < 1)
#error "ProtoCore: PROTOCORE_DELIVERY_PRECACHE_MAX must be >= 1"
#endif
#if PROTOCORE_ENABLE_HTTP_DELIVERY && (PROTOCORE_DELIVERY_MANIFEST_BUF < 64)
#error "ProtoCore: PROTOCORE_DELIVERY_MANIFEST_BUF must be >= 64"
#endif

#if PROTOCORE_ENABLE_WIFI_SNIFFER &&                                                                                   \
    ((PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS < 1) || (PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS > 14))
#error "ProtoCore: PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS must be 1..14"
#endif

#if (PROTOCORE_LOG_LEVEL < PROTOCORE_LOG_LEVEL_DEBUG) || (PROTOCORE_LOG_LEVEL > PROTOCORE_LOG_LEVEL_NONE)
#error "ProtoCore: PROTOCORE_LOG_LEVEL must be one of the PROTOCORE_LOG_LEVEL_* constants"
#endif

/**
 * @brief The HPACK dynamic table one connection tracks for its peer's encoder.
 *
 * The entry descriptors and the byte ring they index into. The connection owns these bytes; the
 * exact width is hpack.c's, and the static_assert there is what proves this covers it.
 */
#ifndef PROTOCORE_HPACK_BORROW
#define PROTOCORE_HPACK_BORROW ((embed_word)PROTOCORE_HPACK_MAX_ENTRIES * 8 + PROTOCORE_HPACK_TABLE_BYTES + 32)
#endif

// The ring indexes with `% cap` (mmgr/ring.h). A power-of-two capacity makes that an AND. Any other
// value emits a divide, which on a target without one is a call into a software routine per access.
#if (PROTOCORE_UDP_RX_RING & (PROTOCORE_UDP_RX_RING - 1)) != 0
#error "ProtoCore: PROTOCORE_UDP_RX_RING must be a power of two"
#endif

// A ring holds a frame header plus a payload, and keeps one position free to tell full from empty. Thus a ring that
// cannot take one largest datagram drops every receive.
#if PROTOCORE_UDP_RX_RING < (PROTOCORE_UDP_RX_BUF_SIZE + 64)
#error "ProtoCore: PROTOCORE_UDP_RX_RING must exceed PROTOCORE_UDP_RX_BUF_SIZE by at least one frame header"
#endif

/**
 * @brief Maximum concurrent SSH channels for each connection (RFC 4254 channel multiplex).
 *
 * Default 1 - one "session" channel per connection, byte-for-byte the original single-channel behavior. Raise it to
 * multiplex several channels over one SSH connection, e.g. several concurrent shells/exec. With the forward build
 * flags, the channels can also be tunnels. Each channel gets its own id, window, and peer state. Fixed BSS
 * (ssh_chan[MAX_SSH_CONNS][PROTOCORE_SSH_MAX_CHANNELS]), no heap.
 */
#ifndef PROTOCORE_SSH_MAX_CHANNELS
#define PROTOCORE_SSH_MAX_CHANNELS 1
#endif
#if PROTOCORE_SSH_MAX_CHANNELS < 1
#error "ProtoCore: PROTOCORE_SSH_MAX_CHANNELS must be >= 1"
#endif

// One borrow for each HTTP/3 connection from the cellblock of quic_server.c: the context, and then one reassembly
// buffer for each stream. The size of a buffer is a power of two. Thus stream i gets to its bytes with a shift. Proved
// by a static_assert in h3_conn.c.
//
// The context leads the borrow, as the digest context leads sha256's: it carries no key material. Thus it belongs with
// the stream bytes and not in the secure arena. It has one record for each stream. Proved against
// EMBED_SIZEOF(H3ConnCtx) by a static_assert in h3_conn.c.
#ifndef PROTOCORE_H3_CONN_CTX
#define PROTOCORE_H3_CONN_CTX (128u + (embed_word)PROTOCORE_H3_MAX_STREAMS * 32u)
#endif
// After the per-stream regions, there are four that a dispatch reads one at a time, and that no stream owns. They are
// the body for the handler, the QPACK scratch, and the encoded block of the header decode. The fourth is the buffer for
// the response build. H3_OFF_BODY through H3_OFF_OUT in h3_conn.c.
#ifndef PROTOCORE_H3_CONN_BORROW
#define PROTOCORE_H3_CONN_BORROW                                                                                       \
    ((embed_word)PROTOCORE_H3_CONN_CTX + (embed_word)PROTOCORE_H3_MAX_STREAMS * (embed_word)PROTOCORE_H3_STREAM_BUF +  \
     2u * (embed_word)PROTOCORE_H3_STREAM_BUF + (embed_word)PROTOCORE_H3_QPACK_SCRATCH +                               \
     (embed_word)PROTOCORE_H3_QPACK_BLOCK)
#endif

// The whole QUIC/HTTP3 server: its control state, the connection pool and the ingest ring. All come from the one span
// that protocore.c gives it. The measured sizes are 3584 bytes of control state, and 40 for each pool entry. The state
// has the datagram that goes out now, and the keys of the packet that refuses a client. Each ring entry has one
// buffered datagram plus its peer, whose text takes PROTOCORE_IP_STR_MAX octets: an IPv6 peer fits. The static_assert
// in quic_server.c proves that the three regions fit.
//
// 14912 bytes for the default PROTOCORE_QUIC_MAX_CONNS of 2 and PROTOCORE_QUIC_INGEST_RING of 8, and scales with both
// and with PROTOCORE_QUIC_MAX_DATAGRAM. Entry records and datagrams, and no key material of its own. Thus the plaintext
// end.
#ifndef PROTOCORE_QUIC_SERVER_BORROW
#define PROTOCORE_QUIC_SERVER_BORROW                                                                                   \
    (3584u + (embed_word)PROTOCORE_QUIC_MAX_CONNS * 40u +                                                              \
     (embed_word)PROTOCORE_QUIC_INGEST_RING * ((embed_word)PROTOCORE_QUIC_MAX_DATAGRAM + 56u))
#endif

// The QUIC transport under it takes its own borrow from the same cellblock. That borrow holds the bytes for each
// stream, and the CRYPTO window of each packet-number space. Proved by a static_assert in quic_conn.c. Only the byte
// buffers: the connection's context is key material and takes a secure borrow instead (PROTOCORE_QUIC_CONN_CTX_BORROW).
// Proved against the real split by a static_assert in quic_conn.c.
#ifndef PROTOCORE_QUIC_CONN_BORROW
#define PROTOCORE_QUIC_CONN_BORROW                                                                                     \
    (((embed_word)PROTOCORE_QUIC_MAX_STREAMS * PROTOCORE_QUIC_STREAM_TX) + 3u * (embed_word)PROTOCORE_QUIC_CRYPTO_RX)
#endif

// The EUROMAP 77 model state: the pointer to the caller-owned EmImm the resolvers read out of. Plaintext, because a
// machine model has no key material. It comes from the persistent end. Thus the bind before begin() lasts longer than
// every Read and Browse after it. A literal and not a formula, because the term is in euromap77.h, and that header
// includes this file. Proved against EMBED_SIZEOF(EuroMap77Ctx) by a static_assert in euromap77.c.
#ifndef PROTOCORE_EUROMAP77_BORROW
#define PROTOCORE_EUROMAP77_BORROW 16
#endif

// The umati model state. It has the pointer to the UmatiMachineTool of the caller, which the resolvers read. It also
// has the NamespaceIndex that the OPC UA server gave to the URI of this model. Plaintext for the same reason as EUROMAP
// 77 above. It comes from the persistent end, and thus the bind before begin() lasts longer than every Read and Browse.
// Proved against EMBED_SIZEOF(UmatiCtx) by a static_assert in umati.c.
#ifndef PROTOCORE_UMATI_BORROW
#define PROTOCORE_UMATI_BORROW 16
#endif

// The robotics model state. It is the same as that of umati, plus the per-axis BrowseName table that the Browse gives
// out by pointer. That table has PROTOCORE_ROBOTICS_AXES names of "Axis_" plus up to two digits. Proved against
// EMBED_SIZEOF(RoboticsCtx) by a static_assert in robotics.c.
#ifndef PROTOCORE_ROBOTICS_BORROW
#define PROTOCORE_ROBOTICS_BORROW (32u + 12u * PROTOCORE_ROBOTICS_AXES) // the name of an axis takes 12 octets
#endif

// The SIMATIC helper operands: the block that the helper walks, with its length, position and BCC variant. On the
// receive side, the link of the caller, and the byte that arrived and its time. No key material. Thus the plaintext
// end. Proved against EMBED_SIZEOF(SimaticCtx) by a static_assert in simatic.c.
#ifndef PROTOCORE_SIMATIC_BORROW
#define PROTOCORE_SIMATIC_BORROW 48
#endif

// The J1939 frame-builder operands: the CanFrame that the builder fills, its PGN, priority, source and destination
// addresses, and its data length. That is the widest set that one entry gives its private helper. No key material. Thus
// the plaintext end. Proved against EMBED_SIZEOF(J1939Ctx) by a static_assert in j1939.c.
#ifndef PROTOCORE_J1939_BORROW
#define PROTOCORE_J1939_BORROW 16
#endif

// The Modbus data model: one bit for each coil and each discrete input, and one 16-bit word for each holding register
// and each input register. Also the write callback, the alignment between them, and the request and the response of
// one Modbus TCP ADU, 260 bytes each. Scales with the four table sizes above. No key material. Thus the plaintext end.
// A static_assert in modbus.c proves this size against EMBED_SIZEOF(ModbusCtx).
#ifndef PROTOCORE_MODBUS_BORROW
#define PROTOCORE_MODBUS_BORROW                                                                                        \
    ((embed_word)((PROTOCORE_MODBUS_COILS + 7) / 8) + (embed_word)((PROTOCORE_MODBUS_DISCRETE_INPUTS + 7) / 8) +       \
     (embed_word)PROTOCORE_MODBUS_HOLDING_REGS * 2u + (embed_word)PROTOCORE_MODBUS_INPUT_REGS * 2u + 2u * 260u + 32u)
#endif

// The ESP-NOW peer registry: a MAC and a used flag for each peer. On the vendor arm, also the receive callback, and the
// channel of its bind. No key material. Thus the plaintext end. Proved against EMBED_SIZEOF(EspnowCtx) by a
// static_assert in espnow.c.
#ifndef PROTOCORE_ESPNOW_BORROW
#define PROTOCORE_ESPNOW_BORROW ((embed_word)PROTOCORE_ESPNOW_MAX_PEERS * 8u + 32u)
#endif

// The promiscuous-capture state: the frame sink the radio binding calls. No key material. Thus the
// plaintext end. Proved against EMBED_SIZEOF(PromiscCtx) by a static_assert in promisc.c.
#ifndef PROTOCORE_PROMISC_BORROW
#define PROTOCORE_PROMISC_BORROW 16
#endif

// The live sniff state: the packet-type tallies, the per-channel survey and the scan cursor, plus
// the running flag. No key material. Thus the plaintext end. Proved against EMBED_SIZEOF(WifiSnifferCtx)
// by a static_assert in wifi_sniffer.c.
#ifndef PROTOCORE_WIFI_SNIFFER_BORROW
#define PROTOCORE_WIFI_SNIFFER_BORROW 256
#endif

// The radio keep-awake refcount: how many transfers are holding active mode. No key material. Thus
// the plaintext end. Proved against EMBED_SIZEOF(struct RadioStorage) by a static_assert in radio_power.c.
#ifndef PROTOCORE_RADIO_POWER_BORROW
#define PROTOCORE_RADIO_POWER_BORROW 16
#endif

// The authoritative A records this server answers from - the owner names, their addresses and the
// count - plus the response staged for the last query. Scales with the record table. No key
// material. Thus the plaintext end. Proved against EMBED_SIZEOF(struct DnsServerStorage) by a static_assert
// in dns_server.c.
#ifndef PROTOCORE_DNS_SERVER_BORROW
#define PROTOCORE_DNS_SERVER_BORROW                                                                                    \
    ((embed_word)PROTOCORE_DNS_SERVER_MAX_RECORDS * ((embed_word)PROTOCORE_DNS_NAME_MAX + 4u) +                        \
     (embed_word)PROTOCORE_DNS_NAME_MAX + 96u)
#endif

// The forwarding plane's tables: the (src, dst) controls, the access list, the policy routes, the
// default verdict, the counters and the inspection hook. Scales with the three table caps. No key
// material. Thus the plaintext end. Proved against EMBED_SIZEOF(struct ForwardStorage) by a static_assert
// in forward.c.
#ifndef PROTOCORE_FORWARD_BORROW
#define PROTOCORE_FORWARD_BORROW                                                                                       \
    ((embed_word)PROTOCORE_FWD_MAX_RULES * 24u +                                                                       \
     (embed_word)PROTOCORE_FWD_MAX_ACL * ((embed_word)PROTOCORE_FWD_ACL_PATLEN * 2u + 24u) +                           \
     (embed_word)PROTOCORE_FWD_MAX_ROUTES * ((embed_word)PROTOCORE_FWD_ACL_PATLEN * 2u + 32u) + 128u)
#endif

// The one installed log sink, the function that gets every emitted line. A single pointer. No key material. Thus the
// plaintext end. Proved against EMBED_SIZEOF(struct LogStorage) by a static_assert in log.c.
#ifndef PROTOCORE_LOG_BORROW
#define PROTOCORE_LOG_BORROW 16u
#endif

// The two server-wide DSCP defaults: the mark outbound TCP connections start from and the mark
// outbound UDP datagrams take. Two bytes, fixed. No key material. Thus the plaintext end. Proved
// against EMBED_SIZEOF(struct DiffServStorage) by a static_assert in diffserv.c.
#ifndef PROTOCORE_DIFFSERV_BORROW
#define PROTOCORE_DIFFSERV_BORROW 8u
#endif

// The one outbound control block of the UDP send side, which opens on the first send. A single pointer. No key
// material. Thus the plaintext end. Proved against EMBED_SIZEOF(struct UdpClientStorage) by a static_assert in
// udp/client/client.c.
#ifndef PROTOCORE_UDP_CLIENT_BORROW
#define PROTOCORE_UDP_CLIENT_BORROW 16u
#endif

// The UDP receive side. It has one entry for each bound port, and each entry has its own receive ring. It also has the
// payload stage of one delivery, and the two header stages at the ends of that ring. It also has the bitmap of bound
// ports, the reentrancy latch, and the text of a joined group.
//
// Scales with the listener count and the ring. No key material. Thus the plaintext end.
//
// Proved against EMBED_SIZEOF(struct UdpListenerStorage) by a static_assert in udp/server/server.c. One ring of MMgr:
// MMGR_RING_WORDS machine words. MMgr takes that count from MMGR_RING_LOCULI of mmgr_settings.h. The
// static_assert behind each borrow that uses it proves it against the size of the ring type.
#include "memoria_anularis/memoria_anularis.h" // MMGR_RING_WORDS: the size of one ring of MMgr.
#define PROTOCORE_RING_STORAGE_BYTES ((embed_word)MMGR_RING_WORDS * EMBED_SIZEOF(embed_address))

#ifndef PROTOCORE_UDP_LISTENER_BORROW
#define PROTOCORE_UDP_LISTENER_BORROW                                                                                  \
    ((embed_word)PROTOCORE_MAX_UDP_LISTENERS *                                                                         \
         ((embed_word)PROTOCORE_UDP_RX_RING + PROTOCORE_RING_STORAGE_BYTES + 96u) +                                    \
     (embed_word)PROTOCORE_UDP_RX_BUF_SIZE + 256u)
#endif

// The TCP/lower-level seam: one marshal record per connection entry. It also holds the stack thread it
// captured on its first op and the TTL it stamps outbound segments with. No key material - the
// record carries a pointer to the caller's bytes, never a copy - so the plaintext end. Proved
// against EMBED_SIZEOF(struct TcpLowerStorage) by a static_assert in tcp/lower/lower.c.
#ifndef PROTOCORE_TCP_LOWER_BORROW
#define PROTOCORE_TCP_LOWER_BORROW ((embed_word)CONN_POOL_SLOTS * 96u + 64u)
#endif

// The own state of the connection pool: the nine close-reason counters, the idle deadline, and the installed observer.
// No key material, because the connection payloads are in conn_pool, and not here. Thus the plaintext end. Proved
// against EMBED_SIZEOF(struct ConnPoolStorage) by a static_assert in tcp/protocol/protocol.c.
#ifndef PROTOCORE_CONN_POOL_BORROW
#define PROTOCORE_CONN_POOL_BORROW 64u
#endif

// The accept-time state of the accept side: the global fixed-window throttle, the per-source-address bucket table, and
// the CIDR allowlist. Above one worker, also the per-worker event queues. Scales with the two table caps and the worker
// count. No key material, because a source address is not a secret. Thus the plaintext end. Proved against
// EMBED_SIZEOF(struct TcpListenerStorage) by a static_assert in tcp/server/server.c.
#ifndef PROTOCORE_TCP_LISTENER_BORROW
#define PROTOCORE_TCP_LISTENER_BORROW                                                                                  \
    ((embed_word)PROTOCORE_PER_IP_THROTTLE_SLOTS * 32u + (embed_word)PROTOCORE_IP_ALLOWLIST_SLOTS * 32u +              \
     (embed_word)PROTOCORE_WORKER_COUNT * ((embed_word)EVT_QUEUE_DEPTH * 24u + 128u) + 256u)
#endif

// The dial side: one record for each outbound connection, and each record has its own receive ring. Also the record
// that the private first step of every call points at. Scales with the connection count and that ring. No key material,
// because the secrets of a TLS client are in the TLS context, and not here. Thus the plaintext end. Proved against
// EMBED_SIZEOF(struct TcpClientStorage) by a static_assert in tcp/client/client.c.
#ifndef PROTOCORE_TCP_CLIENT_BORROW
#define PROTOCORE_TCP_CLIENT_BORROW                                                                                    \
    ((embed_word)PROTOCORE_CLIENT_CONNS * ((embed_word)PROTOCORE_CLIENT_RX_BUF + PROTOCORE_RING_STORAGE_BYTES + 96u) + \
     64u)
#endif

// The one address that a Happy Eyeballs preference step scores. The sort compares a key that it holds against the
// element beside it. Thus the operand changes on each call, and it goes in the context, and not in a parameter.
//
// One pointer. No key material. Thus the plaintext end. Proved against EMBED_SIZEOF(HappyEyeballsCtx) by a
// static_assert in happy_eyeballs.c.
#ifndef PROTOCORE_HAPPY_EYEBALLS_BORROW
#define PROTOCORE_HAPPY_EYEBALLS_BORROW 16u
#endif

// The Layer 1 interface registry: one row for each interface that the application registered. Each row has the callback
// that puts octets on it, and the context that the callback gets back. Scales with PROTOCORE_PHY_MAX_IFACES. No key
// material, because a send callback is not a secret. Thus the plaintext end. Proved against EMBED_SIZEOF(struct
// PhysicalStorage) by a static_assert in physical.c.
#ifndef PROTOCORE_PHYSICAL_BORROW
#define PROTOCORE_PHYSICAL_BORROW ((embed_word)PROTOCORE_PHY_MAX_IFACES * 32u + 32u)
#endif

// Each of these headers of idemIP has the work bytes of its algorithm as a macro.
#include "src/crypto/aead/aes_gcm.h"
#include "src/crypto/asymmetric/dh_group14.h"
#include "src/crypto/asymmetric/ecdsa_p256.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/rsa.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/crypto/hash/sha3.h"
#include "src/crypto/hash/sha512.h"
#include "src/crypto/kdf/hkdf.h"
#include "src/crypto/kdf/kdf_counter.h"
#include "src/crypto/pqc/ml_kem.h"
#include "src/crypto/pqc/sntrup761.h"
#include "src/crypto/random/chacha20_rng.h"
#include "src/md5.h"
#include "src/sha1.h"
#include "src/sha256.h"

/**
 * @brief Worst-case bytes each module borrows from the secure pool in a single call.
 *
 * This file declares them, because PROTOCORE_SECURE_ARENA_SIZE below comes from them, and only this file can see them
 * all. A module header cannot hold its own, because every module header includes this file. The file of each struct
 * PROVES its value: the .cpp that owns it has a EMBED_STATIC_ASSERT(EMBED_SIZEOF(X) <= PROTOCORE_WORK_X). Thus a
 * working set that grows past its declaration fails the build, and names itself. It does not use all of the pool at run
 * time.
 *
 * These are SIZES, and not offsets. Nothing here couples one module to another. Each is a term in a sum, the order is
 * not important, and a new module moves no other module.
 *
 * Values are what the ESP32 toolchain reported for the real structs, rounded up.
 */

// The SSH key-exchange digest borrow, split by offset in ssh_kexhash.c. First the region of the bound hash, at the
// width of SHA-512, the wider of the two. Then the octet that names the hash. Proved by a static_assert in
// ssh_kexhash.c.
#ifndef PROTOCORE_SSH_KEXHASH_BORROW
#define PROTOCORE_SSH_KEXHASH_BORROW (IDEMIP_SHA512_WORK_BYTES + 8)
#endif

// The work bytes of a TLS 1.3 handshake, in TLS, DTLS and QUIC. The Ed25519 signature, each X25519 and the ML-KEM-768
// take the region in turn. Thus it has the size of the widest working set.
#if PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_TLS_SIGN_BORROW IDEMIP_ML_KEM_WORK_BYTES
#else
#define PROTOCORE_TLS_SIGN_BORROW IDEMIP_ED25519_WORK_BYTES
#endif
// The RSA modulus, and thus the signature, of an SSH host key: RSA-2048.
#ifndef PROTOCORE_RSA_KEY_BYTES
#define PROTOCORE_RSA_KEY_BYTES 256
#endif
// The hash of a hash-based signature: the wider of the SHA-256 working set and a sponge, to a multiple of 16.
#define PROTOCORE_HBS_HASH_STATE                                                                                       \
    (((IDEMIP_SHA256_STREAM_BYTES > IDEMIP_SHA3_WORK_BYTES ? IDEMIP_SHA256_STREAM_BYTES : IDEMIP_SHA3_WORK_BYTES) +    \
      15u) /                                                                                                           \
     16u * 16u)
// The XMSS and XMSS^MT borrow, split by offset in xmss.h. First one hash region, the hash state and a digest of 32
// octets. Then the address, the pad, the input of F or H, the bitmask and two tree nodes. Last, the WOTS+ key of 67
// values of 32 octets and the public key of a sign call. The parts after the region are 2,576 octets. Proved by a
// static_assert in xmss.h.
#ifndef PROTOCORE_XMSS_BORROW
#define PROTOCORE_XMSS_BORROW (PROTOCORE_HBS_HASH_STATE + 2608)
#endif
// The borrow of the generator, split by offset in rng.c: the state of the ChaCha20 generator, then the mark of its
// begin entry.
//
// This one comes from the PERSISTENT end of the pool, and lasts for the life of the program. Thus the seed survives
// across calls and a reseed lands in the same bytes. Proved by a static_assert in rng.c.
#ifndef PROTOCORE_RNG_BORROW
#define PROTOCORE_RNG_BORROW (IDEMIP_CHACHA20_RNG_WORK_BYTES + 8u)
#endif

// SSH frames every outbound packet in the secure pool: the payload it carries is the session's own plaintext until the
// cipher runs over it. The pool holds one transient payload of SSH_PKT_BUF_SIZE bytes during the build of a message.
//
// The own bytes of a connection are not here. Each of them is a named offset in the span of the connection
// (network_drivers/presentation/ssh/common/common.h). They are the two key epochs, the DH ephemeral, and the handshake
// constants. They are also the wire, the work of the packet MAC and of the handshake crypto, and the receive buffers. A
// static_assert there proves this term against one payload.
#ifndef PROTOCORE_WORK_SSH_CONN
#define PROTOCORE_WORK_SSH_CONN ((embed_word)SSH_PKT_BUF_SIZE)
#endif

// The software TLS 1.3 handshake driver takes one borrow for each connection from the secure cellblock of handshake.c.
// It splits it by offset. TX is at 0, where the driver builds a message to send. RX is at PROTOCORE_TLS_CONN_MSG_CAP.
// The worker fills it with one record, and the driver opens the record there.
//
// The terms after it are the key share, the ECDHE secret, and the current transcript hash. The last terms are the
// Finished MAC and Transcript-Hash(CH..server Finished).
//
// Every offset is a multiple of 32. Thus the borrow stays aligned end to end.
//
// The X25519MLKEM768 hybrid (PROTOCORE_ENABLE_PQC_KEX) makes the ServerHello larger. The key share of the server holds
// the 1088-octet ciphertext of ML-KEM-768. TX then holds a ServerHello near 1210 octets.
//
// The peer chooses the size of a record. RFC 8446 sec 5.2 lets it hold 2^14 octets of data, with the type octet, the
// tag of 16 and the header of 5. RX has the room for that. A smaller value saves memory, and it refuses the larger
// records of the peer.
#ifndef PROTOCORE_TLS_CONN_MSG_CAP
#if PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_TLS_CONN_MSG_CAP 1536
#else
#define PROTOCORE_TLS_CONN_MSG_CAP 1024
#endif
#endif
#ifndef PROTOCORE_TLS_CONN_REC_CAP
#define PROTOCORE_TLS_CONN_REC_CAP 16416
#endif
// The share and the secret of the X25519MLKEM768 hybrid (draft-ietf-tls-ecdhe-mlkem sec 4). The share of the server is
// the ML-KEM-768 ciphertext, then its X25519 key: 1120 octets. The secret is the ML-KEM secret, then the X25519 secret:
// 64 octets. Neither fits a term. Thus the borrow has a region of 1184 octets for them, with no hybrid 0.
#ifndef PROTOCORE_TLS_CONN_KEM_CAP
#if PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_TLS_CONN_KEM_CAP 1184u
#else
#define PROTOCORE_TLS_CONN_KEM_CAP 0u
#endif
#endif
// RFC 8446 sec 7.1 keys the schedule off the negotiated cipher suite's hash. Thus a term is 32 octets under a SHA-256
// suite and 48 under a SHA-384 one. The layout has the width of the wider of the two. A connection reads back the
// length of the hash that its suite binds (Tls13KsNs::len).
#ifndef PROTOCORE_TLS13_SECRET_MAX
#define PROTOCORE_TLS13_SECRET_MAX 48
#endif
// The key share, the ECDHE secret, the transcript hash in hand, the Finished MAC, and
// Transcript-Hash(CH..server Finished). Session resumption adds two: the binder key and the
// resumption_master_secret (RFC 8446 sec 4.2.11, 7.1). The peer's public key is NOT one of these. It
// can be an RSA modulus. Thus it has its own region (PROTOCORE_TLS_CONN_PEERKEY_CAP), and not a
// PROTOCORE_TLS13_SECRET_MAX term.
#ifndef PROTOCORE_TLS_CONN_TERMS
#if PROTOCORE_ENABLE_TLS_RESUMPTION
#define PROTOCORE_TLS_CONN_TERMS 7u
#else
#define PROTOCORE_TLS_CONN_TERMS 5u
#endif
#endif
#ifndef PROTOCORE_TLS_CONN_TERMS_CAP
#define PROTOCORE_TLS_CONN_TERMS_CAP ((embed_word)PROTOCORE_TLS_CONN_TERMS * PROTOCORE_TLS13_SECRET_MAX)
#endif
// The state region holds the working bytes of the transcript, the parsed ClientHello and the key schedule. It also
// holds the work bytes of the Ed25519 signature and of X25519. The driver reaches each of them by pointer. This file
// states them in bytes, and a static_assert in handshake.c proves them against their real sizes.
//
// The parsed ClientHello has 160 bytes at most, and 64 more with the PSK fields of session resumption. The sum is a
// multiple of 32. Thus the offsets after it stay aligned.
#ifndef PROTOCORE_TLS_CONN_STATE_CAP
#if PROTOCORE_ENABLE_TLS_RESUMPTION
#define PROTOCORE_TLS_CONN_HELLO_CAP 224u
#else
#define PROTOCORE_TLS_CONN_HELLO_CAP 160u
#endif
#define PROTOCORE_TLS_CONN_STATE_CAP                                                                                   \
    ((PROTOCORE_TLS13_TRANSCRIPT_BORROW + PROTOCORE_TLS_CONN_HELLO_CAP + PROTOCORE_TLS13_KS_BORROW +                   \
      PROTOCORE_TLS_SIGN_BORROW + 31u) /                                                                               \
     32u * 32u)
#endif
// The subjectPublicKey of the peer, kept from its Certificate to the CertificateVerify that it checks. The next
// handshake message uses the message buffer of the certificate again. Thus a view over that buffer dangles.
//
// An RSAPublicKey SEQUENCE is a little over its modulus, a P-256 point is 65 octets and an Ed25519 key 32. Thus this
// covers the widest key of IDEMIP_RSA_BITS_MAX, and the header that names its algorithm and length. Only the client
// role checks a CertificateVerify. Thus a build without it holds no such key.
#ifndef PROTOCORE_TLS_CONN_PEERKEY_CAP
#if PROTOCORE_ENABLE_TLS_CLIENT
#define PROTOCORE_TLS_CONN_PEERKEY_CAP (IDEMIP_RSA_BITS_MAX / 8u + 64u)
#else
#define PROTOCORE_TLS_CONN_PEERKEY_CAP 0
#endif
#endif
// The terms of one TLS 1.3 key schedule: early, handshake and master secrets. The four traffic secrets; the empty hash,
// the derived salt, the finished key, the zero IKM, and the Finished verify_data. The connection that runs the schedule
// owns the storage. Thus this file states the size, and the connection uses it: PROTOCORE_TLS13_KS_CAP.
#ifndef PROTOCORE_TLS13_KS_TERMS
#define PROTOCORE_TLS13_KS_TERMS 12
#endif
// The schedule's terms, then the bytes its HKDF works out of. One borrow, split by offset in
// key_schedule.h, taken by whichever connection runs the handshake. The working set of HKDF fits both hashes of a
// suite.
#ifndef PROTOCORE_TLS13_KS_BORROW
#define PROTOCORE_TLS13_KS_BORROW                                                                                      \
    ((embed_word)PROTOCORE_TLS13_KS_TERMS * PROTOCORE_TLS13_SECRET_MAX + IDEMIP_HKDF_WORK_BYTES)
#endif
// The bytes of one running Transcript-Hash, at the width of the wider of the two suite hashes. Thus the region does not
// depend on the hash that the connection binds. Taken by the connection that keeps the transcript and passed to
// Tls13Ks.transcript_*.
#ifndef PROTOCORE_TLS13_TRANSCRIPT_BORROW
#define PROTOCORE_TLS13_TRANSCRIPT_BORROW IDEMIP_SHA512_WORK_BYTES
#endif

/**
 * @brief Size in bytes of the per-partition SECURE pool (see worker.h), DERIVED.
 *
 * Not a chosen number. Every borrow from this pool is a working set that a module declares. See the PROTOCORE_WORK_*
 * constants. A static_assert in the module that owns each one proves it against the EMBED_SIZEOF of its struct. The
 * floor is the sum of the ones a build actually compiles.
 *
 * A sum, not a deepest-nest figure. The sum is a strict upper bound, and it is correct for each nest of those working
 * sets. A nest depth is correct only while the call graph does not change. This value must not be wrong. Thus it buys
 * certainty with a little slack.
 *
 * A module whose working set grows past its declaration fails the build, and names itself. It does not use all of the
 * pool at run time. Override PROTOCORE_SECURE_ARENA_SIZE to pin a size in all cases.
 */
// This file declares the borrow of every module, above the arena guard. A static_assert in the module names it in every
// build. A pin of PROTOCORE_SECURE_ARENA_SIZE overrides only the sum below, and never a declaration. The SSE module's
// bytes: one subscribe handler per route and the buffer a write frames its record in. Taken from the persistent end so
// it lasts the life of the program. Proved against the real split by a static_assert in sse.c.
#ifndef PROTOCORE_SSE_BORROW
#define PROTOCORE_SSE_BORROW (MAX_ROUTES * 8 + SSE_BUF_SIZE + 32)
#endif

// The bytes of the WebSocket module: one handler set for each route, and the outbound fragment size. Also the scratch
// for the bytes of a connection in the frame walk. Taken from the persistent end so it lasts the life of the program.
// Proved against the real split by a static_assert in websocket.c.
#ifndef PROTOCORE_WS_BORROW
#define PROTOCORE_WS_BORROW (MAX_ROUTES * 24 + 32) // WsRoute is three handlers
#endif

// The CSRF issuer's bytes: its HMAC secret and nonce counter, then the region the nested
// HMAC-SHA256 runs out of. Secure because the secret is key material, and taken from the persistent
// end so it lasts the life of the program. Proved against the real split by a static_assert in csrf.c.
#ifndef PROTOCORE_CSRF_BORROW
#define PROTOCORE_CSRF_BORROW (64 + IDEMIP_SHA256_STREAM_BYTES)
#endif

// The authentication lockout table: one bucket for each recently seen source address. Secure, because a bucket names a
// throttled source. It comes from the persistent end, and thus the table lasts the life of the program. Proved against
// EMBED_SIZEOF(LockoutCtx) by a static_assert in auth_lockout.c.
#ifndef PROTOCORE_AUTH_LOCKOUT_BORROW
#define PROTOCORE_AUTH_LOCKOUT_BORROW ((embed_word)PROTOCORE_AUTH_LOCKOUT_SLOTS * 48u)
#endif

// The trusted-proxy table that the server checks a forwarded header against. Secure because it names which peers may
// rewrite a client address, and taken from the persistent end so it lasts the life of the program. Proved against the
// real table by a static_assert in forwarded_trust.c.
#ifndef PROTOCORE_FORWARDED_TRUST_BORROW
#define PROTOCORE_FORWARDED_TRUST_BORROW ((embed_word)PROTOCORE_TRUSTED_PROXY_MAX * 32u)
#endif

// The audit ring: the retained records, their cursors, the chain anchor, the sink and the state of the hash. Secure
// because a record names who did what, and taken from the persistent end so the chain survives the
// requests it spans. Proved against EMBED_SIZEOF(AuditCtx) by a static_assert in audit_log.c.
#ifndef PROTOCORE_AUDIT_LOG_BORROW
#define PROTOCORE_AUDIT_LOG_BORROW                                                                                     \
    ((embed_word)PROTOCORE_AUDIT_LOG_ENTRIES * (PROTOCORE_AUDIT_MSG_LEN + PROTOCORE_AUDIT_HASH_LEN + 64u) + 128u +     \
     IDEMIP_SHA256_STREAM_BYTES)
#endif

// The command callback of the web terminal, its WebSocket path, and the connections that are terminal browsers. Taken
// from the persistent end so it outlives the connections it tracks. Proved by a static_assert in web_terminal.c.
#ifndef PROTOCORE_WEB_TERMINAL_BORROW
#define PROTOCORE_WEB_TERMINAL_BORROW (MAX_PATH_LEN + MAX_WS_CONNS + 32u)
#endif

// The config store's open namespace name. Secure because a namespace names where settings live, and taken from the
// persistent end so it outlives the request that opened it. Proved by a static_assert in config_store.c.
#ifndef PROTOCORE_CONFIG_STORE_BORROW
#define PROTOCORE_CONFIG_STORE_BORROW (PROTOCORE_CONFIG_KEY_MAX + 32u)
#endif

// The table of the forward listener: the published front-port binds, and one live bridge for each forward connection.
// Each bridge has the two PROTOCORE_RELAY_BUF carry buffers of the forward engine. It comes from the persistent end.
// Thus a bridge lasts longer than the poll ticks that it spans. Proved against EMBED_SIZEOF(RelayListenerCtx) by a
// static_assert in relay_listener.c.
#ifndef PROTOCORE_RELAY_LISTENER_BORROW
#define PROTOCORE_RELAY_LISTENER_BORROW                                                                                \
    ((embed_word)PROTOCORE_RELAY_MAX_PUBLISH * (PROTOCORE_RELAY_HOST_MAX + 16u) +                                      \
     (embed_word)PROTOCORE_RELAY_MAX_CONNS * (2u * PROTOCORE_RELAY_BUF + 128u) + 64u)
#endif

// The table of the southbound gateway: one entry for each published radio port, with its rate-limit window. Also the
// northbound sink, the topic prefix and the counters. It comes from the persistent end. Thus a published port lasts
// longer than the frames that it carries. Proved against EMBED_SIZEOF(GatewayCtx) by a static_assert in gateway.c.
#ifndef PROTOCORE_GATEWAY_BORROW
#define PROTOCORE_GATEWAY_BORROW ((embed_word)PROTOCORE_GW_MAX_PORTS * 32u + 128u)
#endif

// The rule table of the interface bridge: one address:port -> bus map for each rule. Each rule has a bind address, and
// the bus target that it forwards to. It comes from the persistent end. Thus a published rule lasts longer than the
// connections that it serves. Proved against EMBED_SIZEOF(BridgeCtx) by a static_assert in iface_bridge.c.
#ifndef PROTOCORE_IFACE_BRIDGE_BORROW
#define PROTOCORE_IFACE_BRIDGE_BORROW ((embed_word)PROTOCORE_BRIDGE_MAX_RULES * 64u + 64u)
#endif

// The state of the bridge glue has the listener of each rule, the state of the handler, and the shared SPI bus.
// It also has the one chunk that a STREAM target moves on each pump, and the frame and the read bytes of one
// TRANSACTION. It comes from the persistent end. Thus a published bind lasts longer than the connections that it
// serves. The 64 bytes of slack hold the flags and the 4-byte frame header. A static_assert in iface_bridge_hw.c
// proves this size against EMBED_SIZEOF(BridgeGlueCtx).
#ifndef PROTOCORE_IFACE_BRIDGE_HW_BORROW
#define PROTOCORE_IFACE_BRIDGE_HW_BORROW                                                                               \
    ((embed_word)PROTOCORE_BRIDGE_MAX_RULES * 16u + PROTOCORE_BRIDGE_STREAM_CHUNK + 2u * PROTOCORE_BRIDGE_TXN_MAX + 64u)
#endif

// The state of the WebDAV handler. It has the accessor root for each path, and the 207 Multi-Status build buffer
// (PROTOCORE_WEBDAV_BUF_SIZE). It has the Depth-1 list of each connection, with the name of one member
// (PROTOCORE_FILESYSTEM_PATH_MAX). It has one streaming-PUT destination for each connection, and the server-global lock
// table (PROTOCORE_DAV_LOCK_MAX entries of path + token).
//
// It comes from the persistent end. Thus a lock lasts longer than the request that took it. The part for the locks is a
// literal, because the lock terms are in webdav.h, and that header includes this file. Proved against
// EMBED_SIZEOF(DavCtx) by a static_assert in webdav_handler.c.
#ifndef PROTOCORE_WEBDAV_BORROW
#define PROTOCORE_WEBDAV_BORROW                                                                                        \
    (2408u + PROTOCORE_WEBDAV_BUF_SIZE + (3u * PROTOCORE_FILESYSTEM_PATH_MAX) + MAX_PATH_LEN +                         \
     (CONN_POOL_SLOTS * (PROTOCORE_FILESYSTEM_PATH_MAX + MAX_PATH_LEN + 64u)))
#endif

// The state of the provisioning service holds the softAP address that the captive-portal DNS answers with. The
// call begin() stamps that address from the interface of the radio. It also holds the DNS reply of 300 octets, the SSID
// of 33 octets and the passphrase of 64 octets. It comes from the persistent end. Thus it lasts longer than the DNS
// callbacks that read it. A static_assert in provisioning_service.c proves it against EMBED_SIZEOF(ProvCtx).
#ifndef PROTOCORE_PROVISIONING_BORROW
#define PROTOCORE_PROVISIONING_BORROW 416
#endif

// The hot-swap binding. It has the state machine: state, failure run and threshold, probe interval and stamp, mount and
// fault counts. It also has the four callbacks that the application registered, and the context that it passes back.
//
// It comes from the persistent end. Thus the state of a volume survives the polls that watch it. A literal and not a
// formula, because the terms are in hotswap.h, and that header includes this file. Proved against
// EMBED_SIZEOF(HotswapCtx) by a static_assert in hotswap.c.
#ifndef PROTOCORE_HOTSWAP_BORROW
#define PROTOCORE_HOTSWAP_BORROW 128
#endif

// The SMBus transaction state. It has the state of the Packet Error Code, and the frame of a transaction. The frame has
// two address bytes, a command, a count, a 32-octet block and the PEC. That is the longest sequence that a shape puts
// on the wire.
//
// It comes from the persistent end. Thus the PEC setting lasts longer than the transactions that use it. A literal and
// not a formula, because the terms are in smbus.h, and that header includes this file. Proved against
// EMBED_SIZEOF(SmbusCtx) by a static_assert in smbus.c.
#ifndef PROTOCORE_SMBUS_BORROW
#define PROTOCORE_SMBUS_BORROW 64
#endif

// The I2C binding of the MPR121: the device address, the two-octet register frame, and the bring-up sequence. The
// sequence has MPR121_INIT_MAX register/value pairs, and the driver writes one pair at a time. It comes from the
// persistent end. Thus the address from begin() lasts longer than the reads that use it. A literal and not a formula,
// because the terms are in mpr121.h, and that header includes this file. Proved against EMBED_SIZEOF(Mpr121Ctx) by a
// static_assert in mpr121.c.
#ifndef PROTOCORE_MPR121_BORROW
#define PROTOCORE_MPR121_BORROW 128
#endif

// The UART binding of the HMMD radar. It has the frame reassembler: a 45-octet frame plus its cursor. It has the last
// decoded report: detect, distance and 16 gate energies. It has the 64-octet chunk of a poll.
//
// It comes from the persistent end. Thus a frame across polls reassembles. A literal and not a formula, because the
// terms are in hmmd.h, and that header includes this file. Proved against EMBED_SIZEOF(HmmdCtx) by a static_assert in
// hmmd.c.
#ifndef PROTOCORE_HMMD_BORROW
#define PROTOCORE_HMMD_BORROW 256
#endif

// The UART binding of the LD2410 radar. It has the frame reassembler: a 72-octet frame plus its cursor. It has the last
// decoded report with its 9 gate energies, the 64-octet receive chunk, and the 16-octet command frame.
//
// It comes from the persistent end. Thus a frame across polls reassembles. A literal and not a formula, because the
// terms are those of ld2410. Proved against EMBED_SIZEOF(Ld2410Ctx) by a static_assert in ld2410.c.
#ifndef PROTOCORE_LD2410_BORROW
#define PROTOCORE_LD2410_BORROW 320
#endif

// The state of the dashboard. It has the widget table that the application registered, the current value of each
// widget, and the inbound-control callback. It also has the two route paths that begin() makes, the SSE stream and the
// control socket, each of MAX_PATH_LEN. Taken from the persistent end so the layout outlives the requests that render
// it. Proved against EMBED_SIZEOF(DashboardCtx) by a static_assert in dashboard.c.
#ifndef PROTOCORE_DASHBOARD_BORROW
#define PROTOCORE_DASHBOARD_BORROW ((embed_word)PROTOCORE_DASHBOARD_MAX_WIDGETS * 4u + 2u * MAX_PATH_LEN + 64u)
#endif

// An I2C peripheral binding: the device address and the widest bus frame the part moves. Taken from the persistent end
// so the address set at begin() outlives the transfers that use it. One size covers them all, because the widest frame
// here is a register byte plus a 16-bit value. The own static_assert of each module proves its context against it.
#ifndef PROTOCORE_I2C_DEVICE_BORROW
#define PROTOCORE_I2C_DEVICE_BORROW 32
#endif

// The TPM driver: the link, the response code, and the counts of the command and the response. It also holds one
// block of 64 bytes and the frame of one bus transfer. The driver takes it from the persistent end, and thus the
// link outlives the commands. A static_assert in tpm.c proves it against EMBED_SIZEOF(TpmCtx).
#ifndef PROTOCORE_TPM_BORROW
#define PROTOCORE_TPM_BORROW 192u
#endif

// The bus capture's binding: the frame sink a capture delivers to, and whether one is running.
// Taken from the persistent end so the binding outlives the poll ticks it spans. Proved against
// EMBED_SIZEOF(BusCaptureCtx) by a static_assert in bus_capture.c.
#ifndef PROTOCORE_BUS_CAPTURE_BORROW
#define PROTOCORE_BUS_CAPTURE_BORROW 32u
#endif

// A QUIC connection's context: the packet-number spaces, the stream table, and the TLS handshake with its traffic
// secrets. Secure and not plaintext, because of that last term. The bytes of the streams of the connection are the
// plaintext borrow beside it (PROTOCORE_QUIC_CONN_BORROW). Only these carry key material.
//
// One for each connection. It comes from the persistent end, and thus it lasts as long as the connection.
//
// The first term has the TLS handshake and the packet keys: two sets for the packets of the client, one for each key
// phase. A stream takes 88 bytes, and each packet in flight takes 24 in each packet number space. The QuicTls inside it
// carries ks_store (TLS13_KS_BORROW) and two transcript contexts (TLS13_TRANSCRIPT_BORROW each). Thus it tracks both. A
// static_assert in quic_conn.c proves it against EMBED_SIZEOF(QuicConnCtx).
//
// The key share of ML-KEM-768 makes the context larger by 2288 bytes.
#ifndef PROTOCORE_QUIC_CONN_CTX_BORROW
#define PROTOCORE_QUIC_CONN_CTX_BORROW                                                                                 \
    (14272u + (PROTOCORE_ENABLE_PQC_KEX ? 2304u : 0u) + (embed_word)PROTOCORE_QUIC_MAX_STREAMS * 88u +                 \
     3u * (embed_word)PROTOCORE_QUIC_INFLIGHT * 24u)
#endif

// The load of the RSA host key of SSH: the private exponent for the life of the program, and the DER during its parse.
#if PROTOCORE_ENABLE_SSH_RSA && (PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT)
#define PROTOCORE_SECURE_WORK_HOST_KEY PROTOCORE_WORK_SSH_HOST_KEY
#else
#define PROTOCORE_SECURE_WORK_HOST_KEY 0
#endif

// The network port: the key of the interface identifiers for the life of the program. Then the two keys of a start, or
// the key of the source ports. Static_asserts in idemip_net.c prove it.
#define PROTOCORE_SECURE_WORK_NET 64u

// Feature-gated terms: a build pays only for the borrows its modules take. An algorithm module takes no storage,
// because its caller hands over the work bytes. Thus an algorithm term counts only where a module of the build takes
// that borrow from this pool. The working set of AES-GCM has two takers here: ikev2.c, and esp.c, which builds with
// IKEv2.
#if PROTOCORE_ENABLE_IKEV2
#define PROTOCORE_SECURE_WORK_AEAD IDEMIP_AES_GCM_WORK_BYTES
#else
#define PROTOCORE_SECURE_WORK_AEAD 0
#endif

// The one sequential dialog of the SMB client. It has the send and receive frame buffers, the NTLMv2 response, and the
// AUTHENTICATE blob. It also has the second SESSION_SETUP body, the UTF-16 staging, and the CHALLENGE target-info. It
// also has the bytes for the crypto calls of this connection.
//
// Measured at 6272 bytes for the default PROTOCORE_SMB_BUF of 1024, and scales with it. It holds the NTLM response and
// a keyed MAC context. Thus the secure end.
#ifndef PROTOCORE_SMB_CLIENT_BORROW
#define PROTOCORE_SMB_CLIENT_BORROW (2u * PROTOCORE_SMB_BUF + 5u * (PROTOCORE_SMB_BUF / 2) + IDEMIP_SHA512_WORK_BYTES)
#endif

// The UTF-16LE form of a password, or of a user and a domain together, has this many octets at most. Windows takes a
// password of 256 characters.
#ifndef PROTOCORE_NTLM_TEXT_MAX
#define PROTOCORE_NTLM_TEXT_MAX 512u
#endif

// The keys of one SESSION_SETUP: the NT hash, the NTOWFv2, the session key and the signature key.
#define PROTOCORE_SMB_KEYS_BORROW 64u

#if PROTOCORE_ENABLE_SMB
#define PROTOCORE_SECURE_WORK_SMB                                                                                      \
    (IDEMIP_AES_GCM_WORK_BYTES + IDEMIP_MD5_WORK_BYTES + IDEMIP_KDF_COUNTER_WORK_BYTES + PROTOCORE_NTLM_TEXT_MAX +     \
     PROTOCORE_SMB_KEYS_BORROW)
#else
#define PROTOCORE_SECURE_WORK_SMB 0
#endif

// The SSH cipher runs in the packet region of the span of the connection. Thus it takes nothing from here.
#if PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT
#define PROTOCORE_SECURE_WORK_SSHCONN PROTOCORE_WORK_SSH_CONN
#else
#define PROTOCORE_SECURE_WORK_SSHCONN 0
#endif

// One operation with a key of SSH: an exchange, a signature or its check. They run one at a time. Thus the term is the
// widest working set: the RSA signature of the host key, sntrup761 or group 14. The asserts in transport.c prove it for
// the others.
#if PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT
#define PROTOCORE_SSH_KEX_WORK                                                                                         \
    (IDEMIP_SNTRUP761_WORK_BYTES > IDEMIP_DH_GROUP14_WORK_BYTES ? IDEMIP_SNTRUP761_WORK_BYTES                          \
                                                                : IDEMIP_DH_GROUP14_WORK_BYTES)
#if PROTOCORE_ENABLE_SSH_RSA
#define PROTOCORE_SECURE_WORK_SSH_KEY                                                                                  \
    (IDEMIP_RSA_SIGN_BYTES > PROTOCORE_SSH_KEX_WORK ? IDEMIP_RSA_SIGN_BYTES : PROTOCORE_SSH_KEX_WORK)
#else
#define PROTOCORE_SECURE_WORK_SSH_KEY PROTOCORE_SSH_KEX_WORK
#endif
#else
#define PROTOCORE_SECURE_WORK_SSH_KEY 0
#endif

// The session of the dial role: the negotiated methods, the connection to the remote server, and the KEX private
// scalar. Also the hybrid decapsulation key, in a build with one. Measured at 368 bytes classical, 2136 with sntrup761,
// and 2768 with ML-KEM-768. The two share one union, and thus the larger arm is the size. Carries the KEX private and
// the hybrid secret key. Thus the secure end.
#ifndef PROTOCORE_SSH_CLIENT_BORROW
#if PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_SSH_CLIENT_BORROW 2816u
#elif PROTOCORE_ENABLE_SSH_SNTRUP761
#define PROTOCORE_SSH_CLIENT_BORROW 2176u
#else
#define PROTOCORE_SSH_CLIENT_BORROW 384u
#endif
#endif

// The SSH RSA host key: the borrowed span with the private exponent, and the parse state. Measured at 40 bytes; the key
// bytes themselves are a separate PROTOCORE_RSA_KEY_BYTES borrow this points at. A private exponent. Thus the secure
// end.
#ifndef PROTOCORE_SSH_RSA_BORROW
#define PROTOCORE_SSH_RSA_BORROW 64u
#endif

// The SSH channel layer keeps the remote-forward bindings (RFC 4254 sec 7.1) and the accepted sockets they bridge
// (sec 7.2). It also keeps the application hooks it calls back into, and the local-forward admission policy. The size
// scales with PROTOCORE_SSH_RFWD_MAX and PROTOCORE_SSH_RFWD_BRIDGE_MAX. It carries the bound addresses that a forward
// names. Thus it takes the secure end, with the rest of the SSH state.
#ifndef PROTOCORE_SSH_CONNECTION_BORROW
#define PROTOCORE_SSH_CONNECTION_BORROW                                                                                \
    ((embed_word)PROTOCORE_SSH_RFWD_MAX * (PROTOCORE_SSH_FWD_HOST_MAX + 16u) +                                         \
     (embed_word)PROTOCORE_SSH_RFWD_BRIDGE_MAX * 12u + 144u)
#endif

// The per-connection state of the SSH auth layer. It has failure counts, the sec 4 timeout stamps, and the user and
// service of each connection. It also has the deferred password change, the armed keyboard-interactive exchange, and
// the three application verifiers. Measured at 112 bytes, 144 with PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE, and
// scales with MAX_SSH_CONNS. Carries user names and a password change in flight. Thus the secure end.
#ifndef PROTOCORE_SSH_AUTH_BORROW
#define PROTOCORE_SSH_AUTH_BORROW ((embed_word)MAX_SSH_CONNS * 160u + 32u)
#endif

// The host signing keys of the SSH transport machine: the ed25519 seed and public half, the P-256 scalar and point, and
// their load state. Also the runtime KEX preference. Measured at 164 bytes. Host private keys. Thus the secure end.
#ifndef PROTOCORE_SSH_TRANSPORT_BORROW
#define PROTOCORE_SSH_TRANSPORT_BORROW 192u
#endif

// The bytes of the HTTP/2 engine: one connection record for each transport connection, and the per-connection
// header-block bits. Taken from the persistent end so it lasts the life of the program. Proved against the real split
// by a static_assert in h2_server.c. One H2Conn: the frame and header-block cursors, the HPACK decoder table, the peer
// settings and the stream table. The exact width is h2_conn.h's, which protocore_config.h cannot see. Thus the
// static_assert in h2_server.c is what proves this covers it.
#ifndef PROTOCORE_H2_CONN_RECORD
#define PROTOCORE_H2_CONN_RECORD 32768
#endif

// The MAC check of a JWT: the working set of HMAC-SHA-256, and the base64url text of the MAC. A static_assert in jwt.c
// proves it.
#if PROTOCORE_ENABLE_JWT
#define PROTOCORE_SECURE_WORK_JWT ((embed_word)IDEMIP_SHA256_STREAM_BYTES + 48u)
#else
#define PROTOCORE_SECURE_WORK_JWT 0
#endif

// A SHA-1 digest: the accept value of a WebSocket, the device identifier, a one-time password, and the NAT detection of
// IKEv2. They run one at a time.
#if PROTOCORE_ENABLE_WEBSOCKET || PROTOCORE_ENABLE_WS_CLIENT || PROTOCORE_ENABLE_DEVICE_ID || PROTOCORE_ENABLE_TOTP || \
    PROTOCORE_ENABLE_IKEV2
#define PROTOCORE_SECURE_WORK_SHA1 IDEMIP_SHA1_WORK_BYTES
#else
#define PROTOCORE_SECURE_WORK_SHA1 0
#endif

// The audit log takes the SHA-256 borrow from here for its hash chain.
#if PROTOCORE_ENABLE_AUDIT_LOG
#define PROTOCORE_SECURE_WORK_SHA256 IDEMIP_SHA256_STREAM_BYTES
#else
#define PROTOCORE_SECURE_WORK_SHA256 0
#endif

// IKEv2 takes the X25519 borrow from here for its key exchange.
#if PROTOCORE_ENABLE_IKEV2
#define PROTOCORE_SECURE_WORK_CURVE25519 IDEMIP_X25519_WORK_BYTES
#else
#define PROTOCORE_SECURE_WORK_CURVE25519 0
#endif

// OIDC takes the working set of an RSA check from here for a token. IKEv2 takes it for the AUTH payload, or the working
// set of ECDSA, and one of the two at a time. Thus its term is the wider one.
#if PROTOCORE_ENABLE_IKEV2
#define PROTOCORE_SECURE_WORK_RSA                                                                                      \
    (IDEMIP_RSA_VERIFY_BYTES > IDEMIP_ECDSA_P256_WORK_BYTES ? IDEMIP_RSA_VERIFY_BYTES : IDEMIP_ECDSA_P256_WORK_BYTES)
#elif PROTOCORE_ENABLE_OIDC
#define PROTOCORE_SECURE_WORK_RSA IDEMIP_RSA_VERIFY_BYTES
#else
#define PROTOCORE_SECURE_WORK_RSA 0
#endif

// QUIC takes the working set of AES-GCM from here for the integrity tag of a Retry packet. The SMB term above has its
// own.
#if PROTOCORE_ENABLE_HTTP3
#define PROTOCORE_SECURE_WORK_AES128GCM IDEMIP_AES_GCM_WORK_BYTES
#else
#define PROTOCORE_SECURE_WORK_AES128GCM 0
#endif

// The TLS record layer derives each traffic key in the temporary tier (record.c). It takes the key of the suite, at
// most 32 octets, and the working set of HKDF. It releases both before it returns.
#if PROTOCORE_ENABLE_TLS
#define PROTOCORE_SECURE_WORK_TLS_RECORD (32u + (embed_word)IDEMIP_HKDF_WORK_BYTES)
#else
#define PROTOCORE_SECURE_WORK_TLS_RECORD 0
#endif

// The DTLS record layer derives each epoch key in the temporary tier (dtls_record.c). It takes the AES-128 key and the
// sequence number key, 16 octets each, and the working set of HKDF. It releases all three before it returns. A
// static_assert in dtls_record.c proves the key length.
#if PROTOCORE_ENABLE_DTLS
#define PROTOCORE_SECURE_WORK_DTLS_RECORD (32u + (embed_word)IDEMIP_HKDF_WORK_BYTES)
#else
#define PROTOCORE_SECURE_WORK_DTLS_RECORD 0
#endif

// The own state of the resolver: the result of its last resolve. The stack holds the questions and the answers. A
// static_assert in dns_resolver.c proves the size against EMBED_SIZEOF(struct ResolverStorage).
#ifndef PROTOCORE_DNS_RESOLVER_BORROW
#define PROTOCORE_DNS_RESOLVER_BORROW 8u
#endif

// What one pump of a handshake owes the wire. The whole flight of the server fits in one build, and the seam sends it
// in one raw write. Sized by the largest flight this engine produces. The X25519MLKEM768 hybrid adds 1088 octets of
// ciphertext to the ServerHello. The install of a certificate also derives an Ed25519 key in these bytes. Thus they
// have the size of IDEMIP_ED25519_WORK_BYTES at least.
#ifndef PROTOCORE_TLS_SEAM_OUT_CAP
#if PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_TLS_SEAM_OUT_CAP 3072
#else
#define PROTOCORE_TLS_SEAM_OUT_CAP 2176
#endif
#endif

// The connection-indexed TLS surface. It has one TlsConn for each connection, and the per-connection configuration with
// its own ephemeral key and Hello random. It also has the pcb of each connection, the credential that this end
// presents, and the flight buffer above. A TlsConn holds its four traffic key generations inline and the credential is
// a signing seed. Thus these are key material and take the end whose release wipes.
//
// Proved against EMBED_SIZEOF(struct TlsStorage) by a static_assert in tls.c. For each connection:
// EMBED_SIZEOF(TlsConn) 3312 + EMBED_SIZEOF(TlsConnConfig) 64 + the pcb 8 + the ephemeral key and Hello random 64, on
// the host at the default widths. 3584 rounds that up. Session resumption adds the two AES-256-GCM contexts of the
// ticket keys, and the 32-byte key of one of them. It also adds 32 bytes for the period and the flags of the keys, and
// 16 fresh bytes for each connection. A connection takes those 16 bytes for the ticket that it gets (RFC 8446
// sec 4.6.1).
#if PROTOCORE_ENABLE_TLS_RESUMPTION
#define PROTOCORE_TLS_TICKET_BORROW (2u * (embed_word)IDEMIP_AES_GCM_WORK_BYTES + 64u + (embed_word)MAX_CONNS * 16u)
#else
#define PROTOCORE_TLS_TICKET_BORROW 0u
#endif
#ifndef PROTOCORE_TLS_BORROW
#define PROTOCORE_TLS_BORROW                                                                                           \
    ((embed_word)MAX_CONNS * 3584u + (embed_word)PROTOCORE_TLS_SEAM_OUT_CAP + 128u + PROTOCORE_TLS_TICKET_BORROW)
#endif

// The state of the TLS connections that this device opens. Each one has its engine state, its configuration, its
// ephemeral key and its Random. One flight buffer and the trust come behind them. It has traffic keys. Thus it takes
// the end whose release wipes. Proved against EMBED_SIZEOF(struct TlsClientStorage) by a static_assert in tls_client.c.
#ifndef PROTOCORE_TLS_CLIENT_BORROW
#define PROTOCORE_TLS_CLIENT_BORROW                                                                                    \
    ((embed_word)PROTOCORE_TLS_CLIENT_SESSIONS * 3712u + (embed_word)PROTOCORE_TLS_SEAM_OUT_CAP + 128u)
#endif

// One certificate signature check: the working set of the widest algorithm. The asserts in x509_verify.c prove it.
#ifndef PROTOCORE_X509_VERIFY_BORROW
#define PROTOCORE_X509_VERIFY_BORROW                                                                                   \
    (IDEMIP_RSA_VERIFY_BYTES > IDEMIP_ECDSA_P256_WORK_BYTES ? IDEMIP_RSA_VERIFY_BYTES : IDEMIP_ECDSA_P256_WORK_BYTES)
#endif

// The room for the borrows of the application. A sketch that takes key material or a crypto working set from
// protocore_secure_guard() has this much of the pool for it.
#ifndef PROTOCORE_SECURE_APP_ROOM
#define PROTOCORE_SECURE_APP_ROOM 1024u
#endif

// The keys of the Wi-Fi station, which an ESP die holds for the life of the program. A static_assert in
// ports/esp/esp_wifi_start.c proves the value.
#ifndef PROTOCORE_WIFI_KEYS_BORROW
#define PROTOCORE_WIFI_KEYS_BORROW 1408u
#endif
#if PROTOCORE_VENDOR_ESP
#define PROTOCORE_SECURE_WORK_WIFI PROTOCORE_WIFI_KEYS_BORROW
#else
#define PROTOCORE_SECURE_WORK_WIFI 0
#endif

// One datagram of a DTLS server: the request and the response of a CoAP message, or the cookie exchange with a new
// peer. Static asserts in coaps.c and dtls_conn.c prove the value.
#if PROTOCORE_ENABLE_DTLS
#define PROTOCORE_SECURE_WORK_DTLS (2u * (1152u + PROTOCORE_CELL_COST))
#else
#define PROTOCORE_SECURE_WORK_DTLS 0
#endif

#ifndef PROTOCORE_SECURE_ARENA_SIZE
#define PROTOCORE_SECURE_ARENA_SIZE                                                                                    \
    (PROTOCORE_SECURE_WORK_HOST_KEY + PROTOCORE_SECURE_WORK_NET + PROTOCORE_SECURE_WORK_AEAD +                         \
     PROTOCORE_SECURE_WORK_SMB + PROTOCORE_SECURE_WORK_SSHCONN + PROTOCORE_SECURE_WORK_SSH_KEY +                       \
     PROTOCORE_SECURE_WORK_JWT + PROTOCORE_SECURE_WORK_SHA1 + PROTOCORE_SECURE_WORK_SHA256 +                           \
     PROTOCORE_SECURE_WORK_CURVE25519 + PROTOCORE_SECURE_WORK_RSA + PROTOCORE_SECURE_WORK_AES128GCM +                  \
     PROTOCORE_SECURE_WORK_TLS_RECORD + PROTOCORE_SECURE_WORK_DTLS_RECORD + PROTOCORE_SECURE_WORK_WIFI +               \
     PROTOCORE_SECURE_WORK_DTLS + PROTOCORE_SECURE_APP_ROOM +                                                          \
     256) // + 256: alignment round-up across the individual borrows
#endif

// Both of these are struct members (TcpConn::proto, TcpConn::iface, Listener::proto, and a route's interface gate).
// Thus their width is per-connection BSS, and not a detail of the type. This file pins it, because the footprint comes
// from the pool sizes in this file.
EMBED_STATIC_ASSERT(EMBED_SIZEOF(ProtoConn) == 1, "ProtoConn must stay one byte: it is a per-slot struct member");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(protocore_if_kind) == 1,
                    "protocore_if_kind must stay one byte: it is a per-slot struct member");

// ---------------------------------------------------------------------------
// Compile-time sanity checks
// ---------------------------------------------------------------------------
// These produce a clear #error message in the compiler output and not a
// cryptic linker failure or silent misbehavior.

#if EVT_QUEUE_DEPTH < MAX_CONNS * 4
#error "ProtoCore: EVT_QUEUE_DEPTH must be >= MAX_CONNS * 4 to absorb event bursts without blocking the stack task"
#endif

#if MAX_CONNS < 1
#error "ProtoCore: MAX_CONNS must be >= 1"
#endif

#if MAX_CONNS > 255
#error "ProtoCore: MAX_CONNS must be <= 255 (slot IDs are embed_u8)"
#endif

#if PROTOCORE_ENABLE_WEBSOCKET && PROTOCORE_ENABLE_SSE
#if MAX_WS_CONNS + MAX_SSE_CONNS > MAX_CONNS
#error "ProtoCore: MAX_WS_CONNS + MAX_SSE_CONNS must not exceed MAX_CONNS"
#endif
#elif PROTOCORE_ENABLE_WEBSOCKET
#if MAX_WS_CONNS > MAX_CONNS
#error "ProtoCore: MAX_WS_CONNS must not exceed MAX_CONNS"
#endif
#elif PROTOCORE_ENABLE_SSE
#if MAX_SSE_CONNS > MAX_CONNS
#error "ProtoCore: MAX_SSE_CONNS must not exceed MAX_CONNS"
#endif
#endif

#if BODY_BUF_SIZE < 1
#error "ProtoCore: BODY_BUF_SIZE must be >= 1"
#endif

#if BODY_BUF_SIZE > RX_BUF_SIZE
#error "ProtoCore: BODY_BUF_SIZE must not exceed RX_BUF_SIZE (parser reads from the ring buffer)"
#endif

#if PROTOCORE_ENABLE_FILE_SERVING && FILE_CHUNK_SIZE > RX_BUF_SIZE
#error "ProtoCore: FILE_CHUNK_SIZE must not exceed RX_BUF_SIZE"
#endif

#if MAX_KEY_LEN < 4
#error "ProtoCore: MAX_KEY_LEN must be >= 4 (minimum valid HTTP header name length)"
#endif

#if MAX_VAL_LEN < 1
#error "ProtoCore: MAX_VAL_LEN must be >= 1"
#endif

#if MAX_PATH_LEN < 2
#error "ProtoCore: MAX_PATH_LEN must be >= 2 (minimum: \"/\")"
#endif

#if MAX_ROUTES < 1
#error "ProtoCore: MAX_ROUTES must be >= 1"
#endif

#if MAX_MIDDLEWARE < 1
#error "ProtoCore: MAX_MIDDLEWARE must be >= 1"
#endif

#if CHUNK_BUF_SIZE < 16
#error "ProtoCore: CHUNK_BUF_SIZE must be >= 16"
#endif

#if JSON_MAX_DEPTH < 1
#error "ProtoCore: JSON_MAX_DEPTH must be >= 1"
#endif

#if RE_MAX_STEPS < 64
#error "ProtoCore: RE_MAX_STEPS must be >= 64"
#endif

// RSA-2048 verification (OIDC / SSH host key / JWKS) runs on a worker task. Its call chain needs the documented floor
// of worker stack. Enforce that floor. Thus the build stops a worker stack that is too low, and the stack does not
// overflow on the first verify.
#if PROTOCORE_ENABLE_OIDC && !PROTOCORE_ENABLE_SSH && (PROTOCORE_WORKER_TASK_STACK < PROTOCORE_WORKER_STACK_RSA_MIN)
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_WORKER_TASK_STACK is below PROTOCORE_WORKER_STACK_RSA_MIN; RSA-2048 verification (OIDC) needs ~7 KB of worker stack - raise PROTOCORE_WORKER_TASK_STACK (>= 8192) or marshal RSA verifies onto a dedicated larger-stack task"
#endif

// SSH can also negotiate curve25519-sha256 + ssh-ed25519, whose software field arithmetic peaks at ~10.5 KB of worker
// stack. That is deeper than the RSA path. Enforce the higher floor. Thus the build stops a stack that is too low, and
// the first modern-crypto handshake does not trip the task stack canary.
#if (PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT || PROTOCORE_ENABLE_HTTP3) &&                                 \
    (PROTOCORE_WORKER_TASK_STACK < PROTOCORE_WORKER_STACK_CURVE_MIN)
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_WORKER_TASK_STACK is below PROTOCORE_WORKER_STACK_CURVE_MIN; SSH (server or reverse-SSH client) and HTTP/3 (QUIC TLS-1.3) curve25519/ed25519 need ~10.5 KB of worker stack - raise PROTOCORE_WORKER_TASK_STACK (>= 12288) or marshal the handshake onto a dedicated larger-stack task"
#endif

// The PQ/T hybrid KEX (PROTOCORE_ENABLE_PQC_KEX) runs ML-KEM-768 Encaps in the handshake path. Its NTT
// and its sample step peak at ~7 KB of worker stack, on top of the classical curve/ed25519 work.
// Enforce a higher floor. Thus the build stops a stack that is too low, and the first hybrid
// handshake does not overflow it.
#ifndef PROTOCORE_WORKER_STACK_PQC_MIN
#define PROTOCORE_WORKER_STACK_PQC_MIN 16384
#endif
// TLS 1.3 over TCP and HTTP/3 run the ML-KEM hybrid with no sntrup761. SSH runs it here only with no sntrup761, because
// the heavier floor below covers SSH with sntrup761.
#if PROTOCORE_ENABLE_PQC_KEX &&                                                                                        \
    (PROTOCORE_ENABLE_TLS || PROTOCORE_ENABLE_HTTP3 ||                                                                 \
     ((PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT) && !PROTOCORE_ENABLE_SSH_SNTRUP761)) &&                    \
    (PROTOCORE_WORKER_TASK_STACK < PROTOCORE_WORKER_STACK_PQC_MIN)
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_WORKER_TASK_STACK is below PROTOCORE_WORKER_STACK_PQC_MIN; the ML-KEM-768 hybrid KEX (PROTOCORE_ENABLE_PQC_KEX) needs ~7 KB more worker stack - raise PROTOCORE_WORKER_TASK_STACK (>= 16384) or marshal the handshake onto a dedicated larger-stack task"
#endif

// sntrup761x25519-sha512 is heavier than ML-KEM. Its flag is PROTOCORE_ENABLE_SSH_SNTRUP761, on by default with the
// hybrid. The server runs Encaps (~22 KB). The reverse-SSH client runs KeyGen+Decaps, whose FO re-encrypt peaks at ~32
// KB. Enforce the matching floor. Thus the build stops a stack that is too low.
#ifndef PROTOCORE_WORKER_STACK_SNTRUP_MIN
#if defined(PROTOCORE_ENABLE_SSH_CLIENT) && PROTOCORE_ENABLE_SSH_CLIENT
#define PROTOCORE_WORKER_STACK_SNTRUP_MIN 40960
#else
#define PROTOCORE_WORKER_STACK_SNTRUP_MIN 32768
#endif
#endif
// sntrup761x25519-sha512 is an SSH key exchange; only an SSH server / reverse-SSH client runs its heavy
// KeyGen/Encaps/Decaps on the worker stack. HTTP/3's PQC is the lighter ML-KEM hybrid. Thus an HTTP/3-only
// build (PROTOCORE_ENABLE_SSH_SNTRUP761 defaults on with PQC but is dormant without SSH) must not trip this.
#if PROTOCORE_ENABLE_SSH_SNTRUP761 && (PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT) &&                         \
    (PROTOCORE_WORKER_TASK_STACK < PROTOCORE_WORKER_STACK_SNTRUP_MIN)
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_WORKER_TASK_STACK is below PROTOCORE_WORKER_STACK_SNTRUP_MIN; sntrup761x25519-sha512 needs ~32 KB worker stack for the server Encaps and ~40 KB for the reverse-SSH client KeyGen+Decaps - raise PROTOCORE_WORKER_TASK_STACK (>= 32768 server / 40960 client), set PROTOCORE_ENABLE_SSH_SNTRUP761 0 to keep ML-KEM only, or marshal the handshake onto a dedicated larger-stack task"
#endif

// A key exchange of hybrids only needs a hybrid. With no PQC KEX, the list holds no method, and no peer can connect.
#if PROTOCORE_SSH_KEX_HYBRID_ONLY && !PROTOCORE_ENABLE_PQC_KEX
#error "ProtoCore: PROTOCORE_SSH_KEX_HYBRID_ONLY requires PROTOCORE_ENABLE_PQC_KEX"
#endif

#if PROTOCORE_ENABLE_TLS
#if MAX_TLS_CONNS < 1 || MAX_TLS_CONNS > MAX_CONNS
#error "ProtoCore: MAX_TLS_CONNS must be between 1 and MAX_CONNS"
#endif
#if PROTOCORE_TLS_ARENA_SIZE < 8192
#error "ProtoCore: PROTOCORE_TLS_ARENA_SIZE is far too small for a TLS handshake"
#endif
// Concurrent TLS guard: the TLS arena of ProtoCore is static .bss. The ESP32 internal dram0_0_seg ceiling is only
// ~122 KB, with ROM reserves at both ends. Thus the arena of a 2nd connection overflows the link. Reject
// MAX_TLS_CONNS > 1 with a clear message, unless the arena moves to PSRAM, or the build acknowledges its size. That
// message is much clearer than the raw "region `dram0_0_seg' overflowed" linker error.
#if PROTOCORE_HAS_BOUNDED_DRAM && (MAX_TLS_CONNS > 1) && !PROTOCORE_TLS_ARENA_IN_PSRAM &&                              \
    !PROTOCORE_TLS_ACK_MULTI_CONN_DRAM
#error "ProtoCore: MAX_TLS_CONNS > 1 - the static TLS arena will not fit the ~122 KB internal dram0_0_seg. "              \
    "Pick a path (docs/KNOWN_LIMITATIONS.md): set PROTOCORE_TLS_ARENA_IN_PSRAM=1 on a PSRAM board, "                   \
    "OR lower PROTOCORE_TLS_ARENA_SIZE and PROTOCORE_TLS_MAX_FRAG_LEN, OR reclaim internal DRAM; "                     \
    "then set PROTOCORE_TLS_ACK_MULTI_CONN_DRAM=1 to confirm."
#endif
#endif

// HTTP/2's per-connection engine pool (~MAX_CONNS x 28 KB) cannot fit internal DRAM alongside
// TLS. Thus it must live in PSRAM. Fail fast with guidance instead of the raw linker overflow.
#if PROTOCORE_ENABLE_HTTP2 && PROTOCORE_HAS_BOUNDED_DRAM && !PROTOCORE_H2_POOL_IN_PSRAM
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_ENABLE_HTTP2 needs PSRAM - the HTTP/2 engine pool (~MAX_CONNS x 28 KB) overflows the ~122 KB internal dram0_0_seg alongside TLS. Set PROTOCORE_H2_POOL_IN_PSRAM=1 on a PSRAM board (S3 / P4 / WROVER) built with CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y (tools/psram/README.md)."
#endif

#if PROTOCORE_ENABLE_SNMP
#if SNMP_MAX_OID_LEN < 4
#error "ProtoCore: SNMP_MAX_OID_LEN must be >= 4"
#endif
#if SNMP_MAX_MIB_ENTRIES < 1
#error "ProtoCore: SNMP_MAX_MIB_ENTRIES must be >= 1"
#endif
#if SNMP_MAX_VARBINDS < 1
#error "ProtoCore: SNMP_MAX_VARBINDS must be >= 1"
#endif
#if SNMP_MSG_BUF_SIZE < 484
#error "ProtoCore: SNMP_MSG_BUF_SIZE must be >= 484 (RFC 1157 minimum)"
#endif
#endif

#if PROTOCORE_ENABLE_COAP
#if PROTOCORE_COAP_MAX_RESOURCES < 1
#error "ProtoCore: PROTOCORE_COAP_MAX_RESOURCES must be >= 1"
#endif
#if PROTOCORE_COAP_MAX_PATH < 2
#error "ProtoCore: PROTOCORE_COAP_MAX_PATH must be >= 2 (minimum: \"/\")"
#endif
#if PROTOCORE_COAP_MAX_PAYLOAD < 1
#error "ProtoCore: PROTOCORE_COAP_MAX_PAYLOAD must be >= 1"
#endif
#if PROTOCORE_COAP_MSG_BUF_SIZE < (PROTOCORE_COAP_MAX_PAYLOAD + 16)
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_COAP_MSG_BUF_SIZE must be >= PROTOCORE_COAP_MAX_PAYLOAD + 16 (header + token + Content-Format option + payload marker)"
#endif
#endif

#if PROTOCORE_ENABLE_AUTH && MAX_AUTH_LEN < 2
#error "ProtoCore: MAX_AUTH_LEN must be >= 2 when PROTOCORE_ENABLE_AUTH is set"
#endif

#if PROTOCORE_ENABLE_PER_IP_THROTTLE
#if PROTOCORE_PER_IP_THROTTLE_SLOTS < 1
#error "ProtoCore: PROTOCORE_PER_IP_THROTTLE_SLOTS must be >= 1 when PROTOCORE_ENABLE_PER_IP_THROTTLE is set"
#endif
#if PROTOCORE_PER_IP_THROTTLE_MAX < 1
#error "ProtoCore: PROTOCORE_PER_IP_THROTTLE_MAX must be >= 1 when PROTOCORE_ENABLE_PER_IP_THROTTLE is set"
#endif
#endif

#if PROTOCORE_ENABLE_IP_ALLOWLIST && PROTOCORE_IP_ALLOWLIST_SLOTS < 1
#error "ProtoCore: PROTOCORE_IP_ALLOWLIST_SLOTS must be >= 1 when PROTOCORE_ENABLE_IP_ALLOWLIST is set"
#endif

#if PROTOCORE_ENABLE_AUTH_LOCKOUT
#if !PROTOCORE_ENABLE_AUTH
#error "ProtoCore: PROTOCORE_ENABLE_AUTH_LOCKOUT requires PROTOCORE_ENABLE_AUTH"
#endif
#if PROTOCORE_AUTH_LOCKOUT_SLOTS < 1
#error "ProtoCore: PROTOCORE_AUTH_LOCKOUT_SLOTS must be >= 1 when PROTOCORE_ENABLE_AUTH_LOCKOUT is set"
#endif
#if PROTOCORE_AUTH_LOCKOUT_THRESHOLD < 1
#error "ProtoCore: PROTOCORE_AUTH_LOCKOUT_THRESHOLD must be >= 1 when PROTOCORE_ENABLE_AUTH_LOCKOUT is set"
#endif
#if PROTOCORE_AUTH_LOCKOUT_BASE_MS < 1 || PROTOCORE_AUTH_LOCKOUT_MAX_MS < PROTOCORE_AUTH_LOCKOUT_BASE_MS
#error "ProtoCore: need 1 <= PROTOCORE_AUTH_LOCKOUT_BASE_MS <= PROTOCORE_AUTH_LOCKOUT_MAX_MS"
#endif
// The backoff doubles a uint32 capped at MAX_MS. Thus MAX_MS must leave headroom for
// one more shift (cap <= 0x80000000 => cap<<1 fits in uint32 without overflow).
#if PROTOCORE_AUTH_LOCKOUT_MAX_MS > 0x80000000
#error "ProtoCore: PROTOCORE_AUTH_LOCKOUT_MAX_MS must be <= 0x80000000 (2147483648)"
#endif
#endif

#if PROTOCORE_ENABLE_FORWARDED_TRUST
#if !PROTOCORE_ENABLE_AUTH_LOCKOUT
#error "ProtoCore: PROTOCORE_ENABLE_FORWARDED_TRUST requires PROTOCORE_ENABLE_AUTH_LOCKOUT"
#endif
#if PROTOCORE_TRUSTED_PROXY_MAX < 1
#error "ProtoCore: PROTOCORE_TRUSTED_PROXY_MAX must be >= 1 when PROTOCORE_ENABLE_FORWARDED_TRUST is set"
#endif
#endif

#if PROTOCORE_ENABLE_WEBDAV
#if !PROTOCORE_ENABLE_FILE_SERVING
#error "ProtoCore: PROTOCORE_ENABLE_WEBDAV requires PROTOCORE_ENABLE_FILE_SERVING"
#endif
#if PROTOCORE_WEBDAV_BUF_SIZE < 256
#error "ProtoCore: PROTOCORE_WEBDAV_BUF_SIZE must be >= 256"
#endif
#if PROTOCORE_METHOD_BUF_SIZE < 10
#error "ProtoCore: PROTOCORE_METHOD_BUF_SIZE must be >= 10 when PROTOCORE_ENABLE_WEBDAV is set (PROPPATCH)"
#endif
#endif

#if PROTOCORE_ENABLE_MODBUS
#if PROTOCORE_MODBUS_COILS < 1 || PROTOCORE_MODBUS_DISCRETE_INPUTS < 1 || PROTOCORE_MODBUS_HOLDING_REGS < 1 ||         \
    PROTOCORE_MODBUS_INPUT_REGS < 1
#error "ProtoCore: each PROTOCORE_MODBUS_* table size must be >= 1 when PROTOCORE_ENABLE_MODBUS is set"
#endif
#endif

#if PROTOCORE_ENABLE_KEEPALIVE && PROTOCORE_KEEPALIVE_MAX_REQUESTS < 1
#error "ProtoCore: PROTOCORE_KEEPALIVE_MAX_REQUESTS must be >= 1 when PROTOCORE_ENABLE_KEEPALIVE is set"
#endif

#if (PROTOCORE_ENABLE_STATS || PROTOCORE_ENABLE_METRICS) && !PROTOCORE_ENABLE_WEB_ASSETS
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_ENABLE_STATS and PROTOCORE_ENABLE_METRICS render templates from PROTOCORE_ENABLE_WEB_ASSETS"
#endif

#if PROTOCORE_ENABLE_WS_DEFLATE && !PROTOCORE_ENABLE_DEFLATE_RFC1951
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_ENABLE_WS_DEFLATE builds its Huffman codes from the PROTOCORE_ENABLE_DEFLATE_RFC1951 tables"
#endif

#if PROTOCORE_ENABLE_RANGE && !PROTOCORE_ENABLE_FILE_SERVING && !PROTOCORE_ENABLE_EDGE_CACHE
#error "ProtoCore: PROTOCORE_ENABLE_RANGE requires PROTOCORE_ENABLE_FILE_SERVING or PROTOCORE_ENABLE_EDGE_CACHE"
#endif

// The portable TLS arm authenticates by raw public key and asserts on PROTOCORE_ENABLE_TLS_RPK. Thus it is
// the third thing that carries the extension, alongside DTLS and HTTP/3.
#if PROTOCORE_ENABLE_TLS_RPK && !(PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_TLS)
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_ENABLE_TLS_RPK requires PROTOCORE_ENABLE_DTLS, PROTOCORE_ENABLE_HTTP3 or the portable TLS arm (PROTOCORE_ENABLE_TLS without a vendor stack)"
#endif

// The client role of TLS 1.3 is a part of the portable TLS 1.3 arm. Without it, a TLS build is a server alone. Then
// the checks of a certificate chain and of a CertificateVerify of a peer stay out of the image.
#if PROTOCORE_ENABLE_TLS_CLIENT && !PROTOCORE_ENABLE_TLS
#error "ProtoCore: PROTOCORE_ENABLE_TLS_CLIENT requires PROTOCORE_ENABLE_TLS"
#endif
#if PROTOCORE_ENABLE_TLS_CLIENT && PROTOCORE_ENABLE_TCP_CLIENT &&                                                      \
    (PROTOCORE_TLS_CLIENT_SESSIONS < 1 || PROTOCORE_TLS_CLIENT_SESSIONS > MAX_TLS_CONNS)
#error "ProtoCore: PROTOCORE_TLS_CLIENT_SESSIONS must be 1 to MAX_TLS_CONNS"
#endif
#if PROTOCORE_ENABLE_X509 && (PROTOCORE_X509_PATH_MAX < 1 || PROTOCORE_X509_PATH_CHECKS < 1)
#error "ProtoCore: PROTOCORE_X509_PATH_MAX and PROTOCORE_X509_PATH_CHECKS must be 1 or more"
#endif

// Session resumption (RFC 8446 sec 4.6.1) is a part of the portable TLS 1.3 arm, and AES-256-GCM seals its
// tickets.
#if PROTOCORE_ENABLE_TLS_RESUMPTION && !PROTOCORE_ENABLE_TLS
#error "ProtoCore: PROTOCORE_ENABLE_TLS_RESUMPTION requires PROTOCORE_ENABLE_TLS"
#endif

// RFC 8446 sec 4.6.1 sets 604800 seconds as the largest ticket_lifetime. A ticket of this server takes 87
// bytes, and the ticket field of a NewSessionTicket holds at most 65535 bytes.
#if PROTOCORE_ENABLE_TLS_RESUMPTION
#if PROTOCORE_TLS_TICKET_LIFETIME_S < 1u || PROTOCORE_TLS_TICKET_LIFETIME_S > 604800u
#error "ProtoCore: PROTOCORE_TLS_TICKET_LIFETIME_S must be 1 to 604800 seconds (RFC 8446 sec 4.6.1)"
#endif
#if PROTOCORE_TLS_TICKET_MAX < 87u || PROTOCORE_TLS_TICKET_MAX > 65535u
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_TLS_TICKET_MAX must be 87 to 65535 bytes, the size of a ticket of this server and the field limit"
#endif
#endif

#if PROTOCORE_ENABLE_COAP_BLOCK
#if !PROTOCORE_ENABLE_COAP
#error "ProtoCore: PROTOCORE_ENABLE_COAP_BLOCK requires PROTOCORE_ENABLE_COAP"
#endif
#if PROTOCORE_COAP_BLOCK_SZX_MAX > 6
#error "ProtoCore: PROTOCORE_COAP_BLOCK_SZX_MAX must be <= 6 (block size 2^(SZX+4); SZX 7 is reserved)"
#endif
#if PROTOCORE_COAP_MSG_BUF_SIZE < ((1 << (PROTOCORE_COAP_BLOCK_SZX_MAX + 4)) + 16)
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_COAP_MSG_BUF_SIZE must hold one full block (2^(PROTOCORE_COAP_BLOCK_SZX_MAX+4)) + 16 header/option bytes"
#endif
#if PROTOCORE_COAP_BLOCK1_MAX < (1 << (PROTOCORE_COAP_BLOCK_SZX_MAX + 4))
#error "ProtoCore: PROTOCORE_COAP_BLOCK1_MAX must be >= one block (2^(PROTOCORE_COAP_BLOCK_SZX_MAX+4))"
#endif
#endif

#if PROTOCORE_ENABLE_SSH_ZLIB
#if !PROTOCORE_ENABLE_DEFLATE_RFC1951
#error "ProtoCore: PROTOCORE_ENABLE_SSH_ZLIB builds its Huffman codes from the PROTOCORE_ENABLE_DEFLATE_RFC1951 tables"
#endif
// Window must be a power of two in [256, 32768] (32 KB is zlib's max; the client's inflate window).
#if (PROTOCORE_SSH_ZLIB_WINDOW & (PROTOCORE_SSH_ZLIB_WINDOW - 1)) != 0 || PROTOCORE_SSH_ZLIB_WINDOW < 256 ||           \
    PROTOCORE_SSH_ZLIB_WINDOW > 32768
#error "ProtoCore: PROTOCORE_SSH_ZLIB_WINDOW must be a power of two in [256, 32768]"
#endif
// Positions index a uint16 hash chain. Thus window + max-input must stay under 65535.
#if (PROTOCORE_SSH_ZLIB_WINDOW + PROTOCORE_SSH_ZLIB_MAX_IN) > 65534
#error "ProtoCore: PROTOCORE_SSH_ZLIB_WINDOW + PROTOCORE_SSH_ZLIB_MAX_IN must be <= 65534"
#endif
// The compressor must accept a full packet payload. If not, a max-size outbound packet fails to compress and drops, and
// the stateful stream loses its sync.
#if PROTOCORE_SSH_ZLIB_MAX_IN < SSH_PKT_BUF_SIZE
#error "ProtoCore: PROTOCORE_SSH_ZLIB_MAX_IN must be >= SSH_PKT_BUF_SIZE"
#endif
// The per-connection compression pool is ~80 KB: the s2c deflate work buffer + hash chain (~48 KB) plus the c2s 32 KB
// context-takeover inflate window. On ARDUINO, pick a path. Move it to PSRAM (PROTOCORE_SSH_ZLIB_IN_PSRAM, a PSRAM
// board with the BSS-in-PSRAM core). Or acknowledge the internal-DRAM cost (PROTOCORE_SSH_ZLIB_ACK_DRAM). That is
// correct for MAX_SSH_CONNS=1, without TLS, on an S3 / P4 with much RAM. Fail fast with guidance instead of a raw
// linker overflow.
#if PROTOCORE_HAS_BOUNDED_DRAM && !PROTOCORE_SSH_ZLIB_IN_PSRAM && !PROTOCORE_SSH_ZLIB_ACK_DRAM
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_ENABLE_SSH_ZLIB - the per-connection compression pool is ~80 KB (s2c deflate ~48 KB + the c2s 32 KB inflate window). Set PROTOCORE_SSH_ZLIB_IN_PSRAM=1 on a PSRAM board (S3 / P4 / WROVER, core built with CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y, tools/psram/README.md), OR set PROTOCORE_SSH_ZLIB_ACK_DRAM=1 to accept the internal-DRAM cost (fits MAX_SSH_CONNS=1 without TLS on a roomy chip)."
#endif
#endif

#if PROTOCORE_ENABLE_WEBSOCKET && WS_FRAME_SIZE < 2
#error "ProtoCore: WS_FRAME_SIZE must be >= 2 when PROTOCORE_ENABLE_WEBSOCKET is set"
#endif

#if PROTOCORE_ENABLE_SSE && SSE_BUF_SIZE < 8
#error "ProtoCore: SSE_BUF_SIZE must be >= 8 when PROTOCORE_ENABLE_SSE is set"
#endif

#if PROTOCORE_ENABLE_MULTIPART && MAX_MULTIPART_PARTS < 1
#error "ProtoCore: MAX_MULTIPART_PARTS must be >= 1 when PROTOCORE_ENABLE_MULTIPART is set"
#endif

#if RESP_HDR_BUF_SIZE < 128
#error "ProtoCore: RESP_HDR_BUF_SIZE must be >= 128 (status line + headers + CORS block)"
#endif

#if PROTOCORE_ENABLE_WEBSOCKET && WS_HDR_BUF_SIZE < 128
#error "ProtoCore: WS_HDR_BUF_SIZE must be >= 128 when PROTOCORE_ENABLE_WEBSOCKET is set"
#endif

#if CORS_HDR_BUF_SIZE < 64
#error "ProtoCore: CORS_HDR_BUF_SIZE must be >= 64"
#endif

// The longest status line, Content-Length, Date and Connection of an answer with no body take 132 octets.
#if RESP_HDR_BUF_SIZE < (CORS_HDR_BUF_SIZE + EXTRA_HDR_BUF_SIZE + 160)
#error                                                                                                                 \
    "ProtoCore: RESP_HDR_BUF_SIZE must be >= CORS_HDR_BUF_SIZE + EXTRA_HDR_BUF_SIZE + 160 (status line + CORS block + custom-header block are injected into response headers)"
#endif

// ===========================================================================
// Feature knobs (grouped and gated by feature)
// ===========================================================================
//
// One place for every knob: buffer sizes, table depths, limits, thresholds. Thus you never open a feature header to
// change one. Each is a default that you can override in your build flags. The module that owns it includes this
// header, and uses the value. The PROTOCORE_ENABLE_* flag of an optional feature wraps its group, and the flag has its
// value above. Thus a knob exists only in a build with its feature.
//
// What is NOT here: the constants that a protocol or an algorithm fixes. These are wire opcodes, magic bytes, crypto
// digest / block sizes, and PDU / field widths that a spec sets. They also include the deflate/inflate scratch sizes
// that a static_assert pins to the table layout. Those are not knobs, because a change to them breaks conformance. Thus
// they stay in their feature file, next to the code that they bind.

// -- Core: protocol dispatch + shared outbound transport (always built) --
/** @brief Size of the protocol-handler dispatch table; must exceed the largest ProtoConn id. */
#ifndef PROTO_MAX_HANDLERS
#define PROTO_MAX_HANDLERS 12
#endif
// proto_register / proto_get index this table by ProtoConn id. Thus it must be wide enough for every id.
EMBED_STATIC_ASSERT((unsigned)PROTO_UDP < PROTO_MAX_HANDLERS,
                    "PROTO_MAX_HANDLERS must exceed the largest ProtoConn id");
/** @brief Reverse-SSH tunnel: max concurrent forwarded-tcpip channels bridged at once. A remote server that
 * forwards to a web UI opens one channel per inbound TCP connection. Thus this bounds concurrency. */
#if PROTOCORE_ENABLE_SSH_CLIENT
#ifndef PROTOCORE_SSH_CLIENT_MAX_CHANNELS
#define PROTOCORE_SSH_CLIENT_MAX_CHANNELS 4
#endif
#if PROTOCORE_SSH_CLIENT_MAX_CHANNELS < 1
#error "ProtoCore: PROTOCORE_SSH_CLIENT_MAX_CHANNELS must be >= 1"
#endif
#endif

// The FTP session driver holds a control connection and a data connection at the same time. With a
// smaller pool the data open would fail after login and every transfer would abort mid-session.
#if PROTOCORE_ENABLE_FTP_SESSION && (PROTOCORE_CLIENT_CONNS < 2)
#error "ProtoCore: PROTOCORE_ENABLE_FTP_SESSION needs PROTOCORE_CLIENT_CONNS >= 2 (control + data)"
#endif

// The reverse-SSH tunnel needs the connection to the remote server, plus one local bridge for each forwarded channel.
#if PROTOCORE_ENABLE_SSH_CLIENT && (PROTOCORE_CLIENT_CONNS < 1 + PROTOCORE_SSH_CLIENT_MAX_CHANNELS)
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_ENABLE_SSH_CLIENT needs PROTOCORE_CLIENT_CONNS >= 1 + PROTOCORE_SSH_CLIENT_MAX_CHANNELS (relay + one local bridge per channel)"
#endif

/**
 * @brief Max stored size of the exchange value the client sends (RFC 4253 sec 8 'e', RFC 8731 Q_C,
 *        or a hybrid C_INIT), kept for the exchange hash.
 *
 * Worst case for the build: an ML-KEM-768 ek (1184) or sntrup761 pk (1158), then the 32-byte X25519 public. If not, the
 * 256-byte dh-group14 'e'. transport.c static_asserts this against MLKEM768_EK_BYTES and
 * PROTOCORE_SNTRUP761_PK_BYTES, which only that translation unit can see.
 */
#ifndef PROTOCORE_SSH_CPUB_MAX
#if PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_SSH_CPUB_MAX 1216
#elif PROTOCORE_ENABLE_SSH_SNTRUP761
#define PROTOCORE_SSH_CPUB_MAX 1190
#else
#define PROTOCORE_SSH_CPUB_MAX 256
#endif
#endif

#if PROTOCORE_ENABLE_OPCUA
// -- OPC UA (services/fieldbus/opcua) --
#ifndef PROTOCORE_OPCUA_BUF
#define PROTOCORE_OPCUA_BUF 8192 ///< Server's advertised buffer / max-message size for the handshake.
#endif
#if PROTOCORE_OPCUA_BUF < 8192
#error "ProtoCore: PROTOCORE_OPCUA_BUF must be >= 8192 (OPC UA Part 6 sec 7.1.2.3)"
#endif
#ifndef PROTOCORE_OPCUA_MAX_CONNS
#define PROTOCORE_OPCUA_MAX_CONNS 2 ///< clients at one time. Each one has a message buffer of PROTOCORE_OPCUA_BUF.
#endif
#if PROTOCORE_OPCUA_MAX_CONNS < 1
#error "ProtoCore: PROTOCORE_OPCUA_MAX_CONNS must be >= 1"
#endif
#ifndef PROTOCORE_OPCUA_READ_MAX
#define PROTOCORE_OPCUA_READ_MAX 8 ///< max NodesToRead handled per ReadRequest.
#endif
#ifndef PROTOCORE_OPCUA_BROWSE_MAX
#define PROTOCORE_OPCUA_BROWSE_MAX 4 ///< max NodesToBrowse handled per BrowseRequest.
#endif
#ifndef PROTOCORE_OPCUA_REF_MAX
#define PROTOCORE_OPCUA_REF_MAX 8 ///< max references returned per browsed node.
#endif
#ifndef PROTOCORE_OPCUA_BROWSE_POINTS
#define PROTOCORE_OPCUA_BROWSE_POINTS 4 ///< ContinuationPoints of a Session (OPC UA Part 4 sec 5.8.2).
#endif
#if PROTOCORE_OPCUA_BROWSE_POINTS < 1
#error "ProtoCore: PROTOCORE_OPCUA_BROWSE_POINTS must be >= 1 (OPC UA Part 4 sec 5.8.2: one per Session at least)"
#endif
#if PROTOCORE_OPCUA_REF_MAX < 1
#error "ProtoCore: PROTOCORE_OPCUA_REF_MAX must be >= 1 (each BrowseResult of a long list holds a reference)"
#endif
#ifndef PROTOCORE_OPCUA_WRITE_MAX
#define PROTOCORE_OPCUA_WRITE_MAX 8 ///< max NodesToWrite handled per WriteRequest.
#endif

// Advertised server identity (endpoint descriptions), overridable per deployment; the app may
// also set these at runtime via protocore_opcua_set_endpoint_url() / the OpcUaServerInfo it passes.
#ifndef PROTOCORE_OPCUA_DEFAULT_ENDPOINT
#define PROTOCORE_OPCUA_DEFAULT_ENDPOINT "opc.tcp://localhost:4840" ///< default endpoint URL.
#endif
#ifndef PROTOCORE_OPCUA_DEFAULT_APP_URI
#define PROTOCORE_OPCUA_DEFAULT_APP_URI "urn:det:opcua:server" ///< default ApplicationUri.
#endif
#ifndef PROTOCORE_OPCUA_DEFAULT_APP_NAME
#define PROTOCORE_OPCUA_DEFAULT_APP_NAME "protocore_opcua_server" ///< default ApplicationName.
#endif
#endif // PROTOCORE_ENABLE_OPCUA

// These features write or read JSON. Thus each one calls the JSON codec.
#if PROTOCORE_ENABLE_CLOUDEVENTS && !PROTOCORE_ENABLE_JSON
#error "ProtoCore: PROTOCORE_ENABLE_CLOUDEVENTS requires PROTOCORE_ENABLE_JSON"
#endif
#if PROTOCORE_ENABLE_OAUTH2 && !PROTOCORE_ENABLE_JSON
#error "ProtoCore: PROTOCORE_ENABLE_OAUTH2 requires PROTOCORE_ENABLE_JSON"
#endif
#if PROTOCORE_ENABLE_SENML && !PROTOCORE_ENABLE_JSON
#error "ProtoCore: PROTOCORE_ENABLE_SENML requires PROTOCORE_ENABLE_JSON"
#endif
#if PROTOCORE_ENABLE_WAMP && !PROTOCORE_ENABLE_JSON
#error "ProtoCore: PROTOCORE_ENABLE_WAMP requires PROTOCORE_ENABLE_JSON"
#endif

// These features have a message inside the message of another codec. Thus each one calls that codec.
#if PROTOCORE_ENABLE_CIA402 && !PROTOCORE_ENABLE_CANOPEN
#error "ProtoCore: PROTOCORE_ENABLE_CIA402 requires PROTOCORE_ENABLE_CANOPEN"
#endif
#if PROTOCORE_ENABLE_NMEA2000 && !PROTOCORE_ENABLE_J1939
#error "ProtoCore: PROTOCORE_ENABLE_NMEA2000 requires PROTOCORE_ENABLE_J1939"
#endif
#if PROTOCORE_ENABLE_SENML && !PROTOCORE_ENABLE_CBOR
#error "ProtoCore: PROTOCORE_ENABLE_SENML requires PROTOCORE_ENABLE_CBOR"
#endif
#if PROTOCORE_ENABLE_SPARKPLUG && !PROTOCORE_ENABLE_PROTOBUF
#error "ProtoCore: PROTOCORE_ENABLE_SPARKPLUG requires PROTOCORE_ENABLE_PROTOBUF"
#endif
#if PROTOCORE_ENABLE_SNMP_TRAP && !PROTOCORE_ENABLE_SNMP
#error "ProtoCore: PROTOCORE_ENABLE_SNMP_TRAP requires PROTOCORE_ENABLE_SNMP"
#endif
#if PROTOCORE_ENABLE_SNMP_V3 && !PROTOCORE_ENABLE_SNMP
#error "ProtoCore: PROTOCORE_ENABLE_SNMP_V3 requires PROTOCORE_ENABLE_SNMP"
#endif
#if PROTOCORE_ENABLE_LITTLE_FS && !PROTOCORE_ENABLE_MNT
#error "ProtoCore: PROTOCORE_ENABLE_LITTLE_FS requires PROTOCORE_ENABLE_MNT"
#endif
#if PROTOCORE_ENABLE_FTP_SESSION && !PROTOCORE_ENABLE_FTP
#error "ProtoCore: PROTOCORE_ENABLE_FTP_SESSION requires PROTOCORE_ENABLE_FTP"
#endif

// The information models and the client use the data types of the OPC UA server.
#if PROTOCORE_ENABLE_EUROMAP77 && !PROTOCORE_ENABLE_OPCUA
#error "ProtoCore: PROTOCORE_ENABLE_EUROMAP77 requires PROTOCORE_ENABLE_OPCUA"
#endif
#if PROTOCORE_ENABLE_ROBOTICS && !PROTOCORE_ENABLE_OPCUA
#error "ProtoCore: PROTOCORE_ENABLE_ROBOTICS requires PROTOCORE_ENABLE_OPCUA"
#endif
#if PROTOCORE_ENABLE_UMATI && !PROTOCORE_ENABLE_OPCUA
#error "ProtoCore: PROTOCORE_ENABLE_UMATI requires PROTOCORE_ENABLE_OPCUA"
#endif
#if PROTOCORE_ENABLE_OPCUA_CLIENT && !PROTOCORE_ENABLE_OPCUA
#error "ProtoCore: PROTOCORE_ENABLE_OPCUA_CLIENT requires PROTOCORE_ENABLE_OPCUA"
#endif

// These features store their data through another one.
#if PROTOCORE_ENABLE_CONFIG_IO && !PROTOCORE_ENABLE_CONFIG_STORE
#error "ProtoCore: PROTOCORE_ENABLE_CONFIG_IO requires PROTOCORE_ENABLE_CONFIG_STORE"
#endif
#if PROTOCORE_ENABLE_DBM && !PROTOCORE_ENABLE_WAL
#error "ProtoCore: PROTOCORE_ENABLE_DBM requires PROTOCORE_ENABLE_WAL"
#endif
#if PROTOCORE_ENABLE_EDGE_CACHE && !PROTOCORE_ENABLE_HTTP_CACHE
#error "ProtoCore: PROTOCORE_ENABLE_EDGE_CACHE requires PROTOCORE_ENABLE_HTTP_CACHE"
#endif
#if PROTOCORE_ENABLE_EDGE_CACHE && !PROTOCORE_ENABLE_HTTP_CLIENT
#error "ProtoCore: PROTOCORE_ENABLE_EDGE_CACHE requires PROTOCORE_ENABLE_HTTP_CLIENT"
#endif
#if PROTOCORE_ENABLE_EDGE_MESH && !PROTOCORE_ENABLE_EDGE_CACHE
#error "ProtoCore: PROTOCORE_ENABLE_EDGE_MESH requires PROTOCORE_ENABLE_EDGE_CACHE"
#endif

// These features send a page of the web assets. The page then opens a stream of its own.
#if PROTOCORE_ENABLE_DASHBOARD && !PROTOCORE_ENABLE_WEB_ASSETS
#error "ProtoCore: PROTOCORE_ENABLE_DASHBOARD requires PROTOCORE_ENABLE_WEB_ASSETS"
#endif
#if PROTOCORE_ENABLE_DASHBOARD && !PROTOCORE_ENABLE_SSE
#error "ProtoCore: PROTOCORE_ENABLE_DASHBOARD requires PROTOCORE_ENABLE_SSE"
#endif
#if PROTOCORE_ENABLE_HTTP_DELIVERY && !PROTOCORE_ENABLE_WEB_ASSETS
#error "ProtoCore: PROTOCORE_ENABLE_HTTP_DELIVERY requires PROTOCORE_ENABLE_WEB_ASSETS"
#endif
#if PROTOCORE_ENABLE_WEB_TERMINAL && !PROTOCORE_ENABLE_WEB_ASSETS
#error "ProtoCore: PROTOCORE_ENABLE_WEB_TERMINAL requires PROTOCORE_ENABLE_WEB_ASSETS"
#endif
#if PROTOCORE_ENABLE_WEB_TERMINAL && !PROTOCORE_ENABLE_WEBSOCKET
#error "ProtoCore: PROTOCORE_ENABLE_WEB_TERMINAL requires PROTOCORE_ENABLE_WEBSOCKET"
#endif

// The NTP server answers from the registry of time sources. With no registry it has no clock.
#if PROTOCORE_ENABLE_NTP_SERVER && !PROTOCORE_ENABLE_TIME_SOURCE
#error "ProtoCore: PROTOCORE_ENABLE_NTP_SERVER requires PROTOCORE_ENABLE_TIME_SOURCE"
#endif

// The adaptive announcer sends through the mDNS responder, and it counts frames through the promiscuous sink.
#if PROTOCORE_ENABLE_MDNS_ADAPTIVE && !PROTOCORE_ENABLE_MDNS
#error "ProtoCore: PROTOCORE_ENABLE_MDNS_ADAPTIVE requires PROTOCORE_ENABLE_MDNS"
#endif
#if PROTOCORE_ENABLE_MDNS_ADAPTIVE && !PROTOCORE_ENABLE_PROMISC
#error "ProtoCore: PROTOCORE_ENABLE_MDNS_ADAPTIVE requires PROTOCORE_ENABLE_PROMISC"
#endif

#endif // PROTOCORE_FEATURE_EN_ERROR_H
