// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
//   CLIENT_TLS          = HTTP_CLIENT_TLS || MQTT_TLS || WS_CLIENT_TLS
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
#define PROTOCORE_HPACK_BORROW ((size_t)PROTOCORE_HPACK_MAX_ENTRIES * 8 + PROTOCORE_HPACK_TABLE_BYTES + 32)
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

// One borrow for each HTTP/2 connection from the PERSISTENT end of the plaintext pool. Offsets split it into the frame
// payload buffer, the header block, the HPACK emit scratch, and the 9-octet frame header. The frame header gets 16
// bytes of its own. Thus the three power-of-two regions keep their alignment. Proved against the real
// PROTOCORE_H2_CONN_BORROW by a static_assert in h2_conn.c.
#ifndef PROTOCORE_WORK_H2_CONN
#define PROTOCORE_WORK_H2_CONN                                                                                         \
    ((size_t)MAX_CONNS * ((size_t)PROTOCORE_H2_MAX_FRAME + 2u * (size_t)PROTOCORE_H2_HDR_BLOCK + 16u))
#endif

// One borrow for each HTTP/3 connection from the same persistent end: the context, and then one reassembly buffer for
// each stream. The size of a buffer is a power of two. Thus stream i gets to its bytes with a shift. Proved by a
// static_assert in h3_conn.c.
//
// The context leads the borrow, as the digest context leads sha256's: it carries no key material. Thus it belongs with
// the stream bytes and not in the secure arena. It has one record for each stream. Proved against sizeof(H3ConnCtx) by
// a static_assert in h3_conn.c.
#ifndef PROTOCORE_H3_CONN_CTX
#define PROTOCORE_H3_CONN_CTX (128u + (size_t)PROTOCORE_H3_MAX_STREAMS * 32u)
#endif
// After the per-stream regions, there are four that a dispatch reads one at a time, and that no stream owns. They are
// the body for the handler, the QPACK scratch, and the encoded block of the header decode. The fourth is the buffer for
// the response build. H3_OFF_BODY through H3_OFF_OUT in h3_conn.c.
#ifndef PROTOCORE_H3_CONN_BORROW
#define PROTOCORE_H3_CONN_BORROW                                                                                       \
    ((size_t)PROTOCORE_H3_CONN_CTX + (size_t)PROTOCORE_H3_MAX_STREAMS * (size_t)PROTOCORE_H3_STREAM_BUF +              \
     2u * (size_t)PROTOCORE_H3_STREAM_BUF + (size_t)PROTOCORE_H3_QPACK_SCRATCH + (size_t)PROTOCORE_H3_QPACK_BLOCK)
#endif
#ifndef PROTOCORE_WORK_H3_CONN
#define PROTOCORE_WORK_H3_CONN ((size_t)PROTOCORE_QUIC_MAX_CONNS * PROTOCORE_H3_CONN_BORROW)
#endif

// The whole QUIC/HTTP3 server: its control state, the connection pool and the ingest ring. All come from the one span
// that protocore.c gives it. The measured sizes are 104 bytes of control state, and 88 for each pool entry. Each ring
// entry has one buffered datagram plus its peer, whose text takes PROTOCORE_IP_STR_MAX octets: an IPv6 peer fits. The
// static_assert in quic_server.c proves that the three regions fit.
//
// 11496 bytes for the default PROTOCORE_QUIC_MAX_CONNS of 2 and PROTOCORE_QUIC_INGEST_RING of 8, and scales with both
// and with PROTOCORE_QUIC_MAX_DATAGRAM. Entry records and datagrams, and no key material of its own. Thus the plaintext
// end.
#ifndef PROTOCORE_QUIC_SERVER_BORROW
#define PROTOCORE_QUIC_SERVER_BORROW                                                                                   \
    (104u + (size_t)PROTOCORE_QUIC_MAX_CONNS * 88u +                                                                   \
     (size_t)PROTOCORE_QUIC_INGEST_RING * ((size_t)PROTOCORE_QUIC_MAX_DATAGRAM + 56u))
#endif

// The QUIC transport under it takes its own borrow from the same end. That borrow holds the bytes for each stream, and
// the CRYPTO window of each packet-number space. Proved by a static_assert in quic_conn.c. Only the byte buffers: the
// connection's context is key material and takes a secure borrow instead (PROTOCORE_QUIC_CONN_CTX_BORROW). Proved
// against the real split by a static_assert in quic_conn.c.
#ifndef PROTOCORE_QUIC_CONN_BORROW
#define PROTOCORE_QUIC_CONN_BORROW                                                                                     \
    (((size_t)PROTOCORE_QUIC_MAX_STREAMS * PROTOCORE_QUIC_STREAM_TX) + 3u * (size_t)PROTOCORE_QUIC_CRYPTO_RX)
#endif
#ifndef PROTOCORE_WORK_QUIC_CONN
#define PROTOCORE_WORK_QUIC_CONN ((size_t)PROTOCORE_QUIC_MAX_CONNS * PROTOCORE_QUIC_CONN_BORROW)
#endif

// The state of the edge cache, split across both pools, as a QUIC connection is. The L1 response store, the route maps,
// the fetch entries and the per-connection scratch hold cached origin bytes, and nothing secret. Thus they take the
// PLAINTEXT borrow. Measured at 18168 bytes with the default widths, and at 26128 with the mesh, L2 and range arms all
// on. This number covers the second case. The static_assert refuses a build that needs more.
//
// Only the TLS half is secure, below. A literal and not a formula, because the terms are in edge_cache.h, and that
// header includes this file. Proved against sizeof(EdgeCacheProxyCtx) by a static_assert in edge_cache_proxy.c.
#ifndef PROTOCORE_EDGE_PROXY_BORROW
#define PROTOCORE_EDGE_PROXY_BORROW 28672
#endif

// The EUROMAP 77 model state: the pointer to the caller-owned EmImm the resolvers read out of. Plaintext, because a
// machine model has no key material. It comes from the persistent end. Thus the bind before begin() lasts longer than
// every Read and Browse after it. A literal and not a formula, because the term is in euromap77.h, and that header
// includes this file. Proved against sizeof(EuroMap77Ctx) by a static_assert in euromap77.c.
#ifndef PROTOCORE_EUROMAP77_BORROW
#define PROTOCORE_EUROMAP77_BORROW 16
#endif

// The umati model state. It has the pointer to the UmatiMachineTool of the caller, which the resolvers read. It also
// has the NamespaceIndex that the OPC UA server gave to the URI of this model. Plaintext for the same reason as EUROMAP
// 77 above. It comes from the persistent end, and thus the bind before begin() lasts longer than every Read and Browse.
// Proved against sizeof(UmatiCtx) by a static_assert in umati.c.
#ifndef PROTOCORE_UMATI_BORROW
#define PROTOCORE_UMATI_BORROW 16
#endif

// The robotics model state. It is the same as that of umati, plus the per-axis BrowseName table that the Browse gives
// out by pointer. That table has PROTOCORE_ROBOTICS_AXES names of "Axis_" plus up to two digits. Proved against
// sizeof(RoboticsCtx) by a static_assert in robotics.c.
#ifndef PROTOCORE_ROBOTICS_BORROW
#define PROTOCORE_ROBOTICS_BORROW 128
#endif

// The SIMATIC helper operands: the block that the helper walks, with its length, position and BCC variant. On the
// receive side, the link of the caller, and the byte that arrived and its time. No key material. Thus the plaintext
// end. Proved against sizeof(SimaticCtx) by a static_assert in simatic.c.
#ifndef PROTOCORE_SIMATIC_BORROW
#define PROTOCORE_SIMATIC_BORROW 48
#endif

// The J1939 frame-builder operands: the CanFrame that the builder fills, its PGN, priority, source and destination
// addresses, and its data length. That is the widest set that one entry gives its private helper. No key material. Thus
// the plaintext end. Proved against sizeof(J1939Ctx) by a static_assert in j1939.c.
#ifndef PROTOCORE_J1939_BORROW
#define PROTOCORE_J1939_BORROW 16
#endif

// The Modbus data model: one bit for each coil and each discrete input, and one 16-bit word for each holding register
// and each input register. Also the write callback, the alignment between them, and the request and the response of
// one Modbus TCP ADU, 260 bytes each. Scales with the four table sizes above. No key material. Thus the plaintext end.
// A static_assert in modbus.c proves this size against sizeof(ModbusCtx).
#ifndef PROTOCORE_MODBUS_BORROW
#define PROTOCORE_MODBUS_BORROW                                                                                        \
    ((size_t)((PROTOCORE_MODBUS_COILS + 7) / 8) + (size_t)((PROTOCORE_MODBUS_DISCRETE_INPUTS + 7) / 8) +               \
     (size_t)PROTOCORE_MODBUS_HOLDING_REGS * 2u + (size_t)PROTOCORE_MODBUS_INPUT_REGS * 2u + 2u * 260u + 32u)
#endif

// The ESP-NOW peer registry: a MAC and a used flag for each peer. On the vendor arm, also the receive callback, and the
// channel of its bind. No key material. Thus the plaintext end. Proved against sizeof(EspnowCtx) by a static_assert in
// espnow.c.
#ifndef PROTOCORE_ESPNOW_BORROW
#define PROTOCORE_ESPNOW_BORROW ((size_t)PROTOCORE_ESPNOW_MAX_PEERS * 8u + 32u)
#endif

// The promiscuous-capture state: the frame sink the radio binding calls. No key material. Thus the
// plaintext end. Proved against sizeof(PromiscCtx) by a static_assert in promisc.c.
#ifndef PROTOCORE_PROMISC_BORROW
#define PROTOCORE_PROMISC_BORROW 16
#endif

// The live sniff state: the packet-type tallies, the per-channel survey and the scan cursor, plus
// the running flag. No key material. Thus the plaintext end. Proved against sizeof(WifiSnifferCtx)
// by a static_assert in wifi_sniffer.c.
#ifndef PROTOCORE_WIFI_SNIFFER_BORROW
#define PROTOCORE_WIFI_SNIFFER_BORROW 256
#endif

// The radio keep-awake refcount: how many transfers are holding active mode. No key material. Thus
// the plaintext end. Proved against sizeof(struct RadioStorage) by a static_assert in radio_power.c.
#ifndef PROTOCORE_RADIO_POWER_BORROW
#define PROTOCORE_RADIO_POWER_BORROW 16
#endif

// The authoritative A records this server answers from - the owner names, their addresses and the
// count - plus the response staged for the last query. Scales with the record table. No key
// material. Thus the plaintext end. Proved against sizeof(struct DnsServerStorage) by a static_assert
// in dns_server.c.
#ifndef PROTOCORE_DNS_SERVER_BORROW
#define PROTOCORE_DNS_SERVER_BORROW                                                                                    \
    ((size_t)PROTOCORE_DNS_SERVER_MAX_RECORDS * ((size_t)PROTOCORE_DNS_NAME_MAX + 4u) +                                \
     (size_t)PROTOCORE_DNS_NAME_MAX + 96u)
#endif

// The forwarding plane's tables: the (src, dst) controls, the access list, the policy routes, the
// default verdict, the counters and the inspection hook. Scales with the three table caps. No key
// material. Thus the plaintext end. Proved against sizeof(struct ForwardStorage) by a static_assert
// in forward.c.
#ifndef PROTOCORE_FORWARD_BORROW
#define PROTOCORE_FORWARD_BORROW                                                                                       \
    ((size_t)PROTOCORE_FWD_MAX_RULES * 24u +                                                                           \
     (size_t)PROTOCORE_FWD_MAX_ACL * ((size_t)PROTOCORE_FWD_ACL_PATLEN * 2u + 24u) +                                   \
     (size_t)PROTOCORE_FWD_MAX_ROUTES * ((size_t)PROTOCORE_FWD_ACL_PATLEN * 2u + 32u) + 128u)
#endif

// The one installed log sink, the function that gets every emitted line. A single pointer. No key material. Thus the
// plaintext end. Proved against sizeof(struct LogStorage) by a static_assert in log.c.
#ifndef PROTOCORE_LOG_BORROW
#define PROTOCORE_LOG_BORROW 16u
#endif

// The two server-wide DSCP defaults: the mark outbound TCP connections start from and the mark
// outbound UDP datagrams take. Two bytes, fixed. No key material. Thus the plaintext end. Proved
// against sizeof(struct DiffServStorage) by a static_assert in diffserv.c.
#ifndef PROTOCORE_DIFFSERV_BORROW
#define PROTOCORE_DIFFSERV_BORROW 8u
#endif

// The one outbound control block of the UDP send side, which opens on the first send. A single pointer. No key
// material. Thus the plaintext end. Proved against sizeof(struct UdpClientStorage) by a static_assert in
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
// Proved against sizeof(struct UdpListenerStorage) by a static_assert in udp/server/server.c. One ring of MMgr:
// MMGR_RING_WORDS machine words. The header mmgr_settings.h gives that count to MMgr and to this header. The
// static_assert behind each borrow that uses it proves it against the size of the ring type.
#include "mmgr_settings.h" // MMGR_RING_WORDS: the size of one ring of MMgr
#define PROTOCORE_RING_STORAGE_BYTES ((size_t)MMGR_RING_WORDS * sizeof(size_t))

#ifndef PROTOCORE_UDP_LISTENER_BORROW
#define PROTOCORE_UDP_LISTENER_BORROW                                                                                  \
    ((size_t)PROTOCORE_MAX_UDP_LISTENERS * ((size_t)PROTOCORE_UDP_RX_RING + PROTOCORE_RING_STORAGE_BYTES + 96u) +      \
     (size_t)PROTOCORE_UDP_RX_BUF_SIZE + 256u)
#endif

// The TCP/lower-level seam: one marshal record per connection entry. It also holds the stack thread it
// captured on its first op and the TTL it stamps outbound segments with. No key material - the
// record carries a pointer to the caller's bytes, never a copy - so the plaintext end. Proved
// against sizeof(struct TcpLowerStorage) by a static_assert in tcp/lower/lower.c.
#ifndef PROTOCORE_TCP_LOWER_BORROW
#define PROTOCORE_TCP_LOWER_BORROW ((size_t)CONN_POOL_SLOTS * 96u + 64u)
#endif

// The own state of the connection pool: the nine close-reason counters, the idle deadline, and the installed observer.
// No key material, because the connection payloads are in conn_pool, and not here. Thus the plaintext end. Proved
// against sizeof(struct ConnPoolStorage) by a static_assert in tcp/protocol/protocol.c.
#ifndef PROTOCORE_CONN_POOL_BORROW
#define PROTOCORE_CONN_POOL_BORROW 64u
#endif

// The accept-time state of the accept side: the global fixed-window throttle, the per-source-address bucket table, and
// the CIDR allowlist. Above one worker, also the per-worker event queues. Scales with the two table caps and the worker
// count. No key material, because a source address is not a secret. Thus the plaintext end. Proved against
// sizeof(struct TcpListenerStorage) by a static_assert in tcp/server/server.c.
#ifndef PROTOCORE_TCP_LISTENER_BORROW
#define PROTOCORE_TCP_LISTENER_BORROW                                                                                  \
    ((size_t)PROTOCORE_PER_IP_THROTTLE_SLOTS * 32u + (size_t)PROTOCORE_IP_ALLOWLIST_SLOTS * 32u +                      \
     (size_t)PROTOCORE_WORKER_COUNT * ((size_t)EVT_QUEUE_DEPTH * 24u + 128u) + 256u)
#endif

// The dial side: one record for each outbound connection, and each record has its own receive ring. Also the record
// that the private first step of every call points at. Scales with the connection count and that ring. No key material,
// because the secrets of a TLS client are in the TLS context, and not here. Thus the plaintext end. Proved against
// sizeof(struct TcpClientStorage) by a static_assert in tcp/client/client.c.
#ifndef PROTOCORE_TCP_CLIENT_BORROW
#define PROTOCORE_TCP_CLIENT_BORROW                                                                                    \
    ((size_t)PROTOCORE_CLIENT_CONNS * ((size_t)PROTOCORE_CLIENT_RX_BUF + PROTOCORE_RING_STORAGE_BYTES + 96u) + 64u)
#endif

// The one address that a Happy Eyeballs preference step scores. The sort compares a key that it holds against the
// element beside it. Thus the operand changes on each call, and it goes in the context, and not in a parameter.
//
// One pointer. No key material. Thus the plaintext end. Proved against sizeof(HappyEyeballsCtx) by a static_assert in
// happy_eyeballs.c.
#ifndef PROTOCORE_HAPPY_EYEBALLS_BORROW
#define PROTOCORE_HAPPY_EYEBALLS_BORROW 16u
#endif

// The Layer 1 interface registry: one row for each interface that the application registered. Each row has the callback
// that puts octets on it, and the context that the callback gets back. Scales with PROTOCORE_PHY_MAX_IFACES. No key
// material, because a send callback is not a secret. Thus the plaintext end. Proved against sizeof(struct
// PhysicalStorage) by a static_assert in physical.c.
#ifndef PROTOCORE_PHYSICAL_BORROW
#define PROTOCORE_PHYSICAL_BORROW ((size_t)PROTOCORE_PHY_MAX_IFACES * 32u + 32u)
#endif

/**
 * @brief Worst-case bytes each module borrows from the secure pool in a single call.
 *
 * This file declares them, because PROTOCORE_SECURE_ARENA_SIZE below comes from them, and only this file can see them
 * all. A module header cannot hold its own, because every module header includes this file. The file of each struct
 * PROVES its value: the .cpp that owns it has a EMBED_STATIC_ASSERT(sizeof(X) <= PROTOCORE_WORK_X). Thus a working set
 * that grows past its declaration fails the build, and names itself. It does not use all of the pool at run time.
 *
 * These are SIZES, and not offsets. Nothing here couples one module to another. Each is a term in a sum, the order is
 * not important, and a new module moves no other module.
 *
 * Values are what the ESP32 toolchain reported for the real structs, rounded up.
 */

// The SHA-256 borrow, split by offset in sha256.c. It holds the 64-byte block as it arrives, and the
// padded last block. It also holds the 32-byte state copy that the final step compresses into. Thus
// the running hash survives the final step. The sum is 64 + 64 + 32 = 160.
//
// The context is the own state of that module, and is not a region here. The schedule is a register
// window, and not storage.
//
// One figure for both arms. The accelerator compresses a block. It does not pad, buffer a partial block, or hold a
// digest that a caller can continue to feed. Thus the borrow takes the same regions, if the compression runs on the
// peripheral or in software. Proved against the real layout by a static_assert in sha256.c.
#ifndef PROTOCORE_SHA256_BORROW
#define PROTOCORE_SHA256_BORROW 256
#endif

// The SHA-1 borrow, split by offset in sha1.c. First the running state (uint32_t h[5], 20 bytes). Then the two padded
// final blocks (128 bytes) of a message whose tail gets to 56 bytes. 148 bytes, rounded up to the next 32-byte
// multiple. One figure, both arms: the accelerated arm keeps the same state and blocks, and the accelerator runs only
// the compression. Proved against the real split by a static_assert in sha1.c.
#ifndef PROTOCORE_SHA1_BORROW
#define PROTOCORE_SHA1_BORROW 160
#endif

// The SSH key-exchange digest borrow, split by offset in ssh_kexhash.c. First the region of the bound hash, at the
// width of SHA-512, the wider of the two. Then the octet that names the hash. Proved by a static_assert in
// ssh_kexhash.c.
#ifndef PROTOCORE_SSH_KEXHASH_BORROW
#define PROTOCORE_SSH_KEXHASH_BORROW (PROTOCORE_SHA512_BORROW + 8)
#endif

// A SHA-512 context works out of the same regions as SHA-256, at its own widths. They are the context itself, the
// 128-byte block as it arrives, and the padded last block. The fourth is the 64-byte state copy that the final step
// compresses into. The schedule is a register window, and not storage. One figure for both arms, for the reason stated
// above SHA-256. Proved by a static_assert in sha512.c.
#ifndef PROTOCORE_SHA512_BORROW
#define PROTOCORE_SHA512_BORROW 448
#endif

// A SHA-384 context is a SHA-512 one: same block width, same state, same regions, and only the seed
// and the digest length differ. Thus the figure is SHA-512's. Proved by a static_assert in sha384.c.
#ifndef PROTOCORE_SHA384_BORROW
#define PROTOCORE_SHA384_BORROW 448
#endif

// An HMAC-SHA512 context works out of two SHA-512 borrows: the inner hash that it keeps across updates, and the outer
// hash of the final step. It also holds the two key blocks, and the inner digest between them. Proved against the real
// split by a static_assert in hmac_sha512.c.
#ifndef PROTOCORE_HMAC_SHA512_BORROW
#define PROTOCORE_HMAC_SHA512_BORROW (2 * PROTOCORE_SHA512_BORROW + 768)
#endif

// An HMAC-SHA384 context is the same split at the same widths: the block is SHA-512's 128 octets and
// only the inner digest is shorter. Proved against the real split by a static_assert in hmac_sha384.c.
#ifndef PROTOCORE_HMAC_SHA384_BORROW
#define PROTOCORE_HMAC_SHA384_BORROW (2 * PROTOCORE_SHA384_BORROW + 768)
#endif

// An HMAC-SHA256 context works out of two SHA-256 borrows: the inner hash that it keeps across updates, and the outer
// hash of the final step. It also holds the key blocks and the digest between them. Proved against the real split by a
// static_assert in hmac_sha256.c.
#ifndef PROTOCORE_HMAC_SHA256_BORROW
#define PROTOCORE_HMAC_SHA256_BORROW (2 * PROTOCORE_SHA256_BORROW + 384)
#endif

// The accelerated modexp backend: the base, the result and the ladder's product, one protocore_bignum each. Proved by
// a static_assert in src/ports/esp/esp_bignum.c and src/ports/host/host_bignum.c.
#ifndef PROTOCORE_WORK_BIGNUM_HW
#define PROTOCORE_WORK_BIGNUM_HW 768
#endif
#ifndef PROTOCORE_WORK_BIGNUM_SW
#define PROTOCORE_WORK_BIGNUM_SW 1408
#endif
// AES-256-GCM keyed context. Its size is per vendor, for the same reason as the bignum working set above. A build
// compiles one backend or the other, and never both. This is more important here than for a transient borrow. A
// consumer holds two of these for each connection (send and receive), for the life of the key.
//
// Thus one flat size for the largest backend is RAM that every target pays, and only one target uses. The static_assert
// in each backend keeps these correct against a vendor header that the project does not own.
#ifndef PROTOCORE_AESGCM_BORROW_HW
#define PROTOCORE_AESGCM_BORROW_HW 416 // GcmWork with the key the accelerator takes, then the nested GHASH borrow
#endif
#ifndef PROTOCORE_AESGCM_BORROW_SW
#define PROTOCORE_AESGCM_BORROW_SW 640 // GcmWork is 608: AES-256 round keys + the 4-bit GHASH table
#endif
#ifndef PROTOCORE_AESGCM_BORROW
#if PROTOCORE_HAS_HW_AESGCM
#define PROTOCORE_AESGCM_BORROW PROTOCORE_AESGCM_BORROW_HW
#else
#define PROTOCORE_AESGCM_BORROW PROTOCORE_AESGCM_BORROW_SW
#endif
#endif
#ifndef PROTOCORE_WORK_AESCCM
#define PROTOCORE_WORK_AESCCM 448
#endif
// AES-128 single-block context (QUIC/DTLS header + sequence-number protection). There is one for each key, for the same
// reason as the AEAD contexts, but the gain is smaller. On an S3, a new build of it for each record costs ~556 cycles,
// plus a pool borrow and wipe. The ECB block that it protects costs ~7,842 cycles alone, which is one HW-AES operation.
// That block is the larger per-packet cost in QUIC and DTLS.
#ifndef PROTOCORE_WORK_AES128_HW
#define PROTOCORE_WORK_AES128_HW 288 // the block context of the accelerator arm: the key that it takes
#endif
#ifndef PROTOCORE_WORK_AES128_SW
#define PROTOCORE_WORK_AES128_SW 176 // uint32_t rk[44]
#endif
#ifndef PROTOCORE_WORK_AES128
#if PROTOCORE_HAS_HW_AESGCM
#define PROTOCORE_WORK_AES128 PROTOCORE_WORK_AES128_HW
#else
#define PROTOCORE_WORK_AES128 PROTOCORE_WORK_AES128_SW
#endif
#endif

// AES-128-GCM keyed context. Its size is per vendor, as PROTOCORE_AESGCM_BORROW above, and for the same reason. A build
// compiles one backend. A consumer with a context for each direction must not hold storage for the backend that it does
// not build.
#ifndef PROTOCORE_WORK_AES128GCM_HW
#define PROTOCORE_WORK_AES128GCM_HW 416 // Aes128GcmWork with the key that the accelerator takes
#endif
#ifndef PROTOCORE_WORK_AES128GCM_SW
#define PROTOCORE_WORK_AES128GCM_SW 576 // Aes128GcmWork is 560: AES-128 round keys + the 4-bit GHASH table
#endif
#ifndef PROTOCORE_WORK_AES128GCM
#if PROTOCORE_HAS_HW_AESGCM
#define PROTOCORE_WORK_AES128GCM PROTOCORE_WORK_AES128GCM_HW
#else
#define PROTOCORE_WORK_AES128GCM PROTOCORE_WORK_AES128GCM_SW
#endif
#endif
// The chacha20-poly1305 borrow, split by offset in chachapoly.c. First the per-packet working set, 60 octets: the
// nonce, the derived one-time Poly1305 key, the computed tag, and the decrypted length word. Then a region for the
// nested ChaCha20, and one for the nested Poly1305. Each runs through its own namespace. Proved by a static_assert in
// chachapoly.c.
#ifndef PROTOCORE_CHACHAPOLY_BORROW
#define PROTOCORE_CHACHAPOLY_BORROW (64 + PROTOCORE_CHACHA20_BORROW + PROTOCORE_POLY1305_BORROW)
#endif
// The ChaCha20 borrow: the 16-word input state and the 16-word round state, then one keystream block.
// 192 octets. Proved by a static_assert in chacha20.c.
#ifndef PROTOCORE_CHACHA20_BORROW
#define PROTOCORE_CHACHA20_BORROW 192
#endif
// The AES-256-CTR borrow: the expanded key, then one keystream block. The accelerator's context is the
// larger of the two arms at 304 octets. Proved by a static_assert in aes256ctr.c.
#ifndef PROTOCORE_AES256CTR_BORROW
#define PROTOCORE_AES256CTR_BORROW 384
#endif
// The Poly1305 borrow: the clamped key part, its reduction multipliers and the accumulator, five
// 26-bit limbs each, then the padded final block. 76 octets. Proved by a static_assert in poly1305.c.
#ifndef PROTOCORE_POLY1305_BORROW
#define PROTOCORE_POLY1305_BORROW 96
#endif
// The AES-128-CMAC borrow: the block context, then the prepared last block, the CBC-MAC accumulator
// and the XOR scratch. The accelerator's context is the larger of the two arms at 336 octets. Proved
// by a static_assert in aes_cmac.c.
#ifndef PROTOCORE_AES_CMAC_BORROW
#define PROTOCORE_AES_CMAC_BORROW 384
#endif
// The MD-family borrow, split by offset in md.c. First the running digest state. Then the regions that HMAC-MD5 needs:
// the key block, its two pads, and the inner digest. The last is the state for the hash of a key longer than the block.
//
// All of it is NTLM password and session-key material. Thus none of it may sit on the stack. Proved against the real
// split by a static_assert in md.c.
#ifndef PROTOCORE_MD_BORROW
#define PROTOCORE_MD_BORROW 448
#endif
// The Keccak borrow: one sponge, at offset 0 in sha3.c. A KeccakCtx is 25 lanes, the rate, the absorb and squeeze
// positions, the domain byte and the padded flag, 216 octets. The borrow IS the sponge. Thus a stream and a one-shot
// run in two borrows. Proved by a static_assert in sha3.c.
#ifndef PROTOCORE_SHA3_BORROW
#define PROTOCORE_SHA3_BORROW 224
#endif
// The SP800-108 KDF borrow, split by offset in kdf.c: the PRF's own bytes, then K(i) and the 32-bit
// counter, 36 octets. Proved by a static_assert in kdf.c.
#ifndef PROTOCORE_KDF_BORROW
#define PROTOCORE_KDF_BORROW (PROTOCORE_HMAC_SHA256_BORROW + 64)
#endif
// The GHASH borrow: the 4-bit table built from the subkey H, 16 rows of 4 words. The table is the
// state the module's own entries carry between them - key_init builds it, update and mul read it.
// Proved by a static_assert in ghash.c.
#ifndef PROTOCORE_GHASH_BORROW
#define PROTOCORE_GHASH_BORROW 256
#endif
// The bignum borrow: the operands an entry stages for its helpers, then the value a conversion or a
// compare runs over. The modexp's own scratch is not here - that lives in the backend the build
// selects, sized by PROTOCORE_WORK_BIGNUM_HW / _SW above. Proved by a static_assert in bignum.c.
#ifndef PROTOCORE_BIGNUM_BORROW
#define PROTOCORE_BIGNUM_BORROW 304
#endif
// The AES-CCM borrow: the keyed context one record runs out of. The software arm holds the AES key schedule, the round
// count, the CBC-MAC accumulator, the format block, the counter block and the keystream, 308 octets. The accelerator
// arm holds the key that the accelerator takes in place of the key schedule. Proved by a static_assert in aesccm.c.
#ifndef PROTOCORE_AESCCM_BORROW
#define PROTOCORE_AESCCM_BORROW PROTOCORE_WORK_AESCCM
#endif
// The AES-128-GCM borrow, split by offset in aes128gcm.c: the keyed AEAD context, then the
// single-block context the header protection uses. Both terms are already sized per vendor above. Thus
// the borrow is their sum and follows the arm the build selects. Proved by a static_assert in
// aes128gcm.c.
#ifndef PROTOCORE_AES128GCM_BORROW
#define PROTOCORE_AES128GCM_BORROW (PROTOCORE_WORK_AES128GCM + PROTOCORE_WORK_AES128)
#endif

// A TLS 1.3 record key holds one keyed AEAD context for each direction. The suite that the connection negotiated
// decides the AEAD: AEAD_AES_128_GCM for 0x1301, AEAD_AES_256_GCM for 0x1302. The field has the width of the wider of
// the two. The AES-128-GCM context is not the smaller one, although its key is shorter. That borrow also holds the
// single-block context of aes128gcm.h, and AES-256-GCM has no such context. Proved against both by a static_assert in
// record.c.
#ifndef PROTOCORE_TLS_RECORD_AEAD_BORROW
#if PROTOCORE_AES128GCM_BORROW > PROTOCORE_AESGCM_BORROW
#define PROTOCORE_TLS_RECORD_AEAD_BORROW PROTOCORE_AES128GCM_BORROW
#else
#define PROTOCORE_TLS_RECORD_AEAD_BORROW PROTOCORE_AESGCM_BORROW
#endif
#endif
// The X25519 borrow: the clamped scalar, the base point, and the Montgomery ladder's running points
// and per-bit intermediates. The radix-2^16 protocore_gf arm is the larger of the two at 960 octets,
// seven 128-octet field elements over the two 32-octet scalars. The radix-2^32 fe arm is 576. Proved
// by a static_assert in curve25519.c.
#ifndef PROTOCORE_CURVE25519_BORROW
#define PROTOCORE_CURVE25519_BORROW 960
#endif
// The Ed25519 borrow, split by offset in ed25519.c. First the signature working set, 768 octets. It has the S
// accumulator, the clamped hash of the seed, the two reduced scalars, the public point and the packed comparison value.
// Then the region of SHA-512. Proved by a static_assert in ed25519.c.
#ifndef PROTOCORE_ED25519_BORROW
#define PROTOCORE_ED25519_BORROW (768 + PROTOCORE_SHA512_BORROW)
#endif
// The RSA modulus, and thus the signature: RSA-2048. This file states it, and not rsa.h, because the arena gets the
// size of X509_VERIFY_BORROW from it. A config header cannot reach into the header of a module. That is most true where
// the value is inside `#if PROTOCORE_ENABLE_RSA`, and is not there with the flag off.
#ifndef PROTOCORE_RSA_KEY_BYTES
#define PROTOCORE_RSA_KEY_BYTES 256
#endif
// The RSA borrow, split by offset in rsa.c. First the regions of SHA-256, SHA-512 and the bignum conversions. Then the
// working set of the ladder, 2,688 octets. It has the staged multiply, the digest, the encoded block, the recovered
// block, the six 256-octet bignums, and the double-width product. Proved by a static_assert in rsa.c.
#ifndef PROTOCORE_RSA_BORROW
#define PROTOCORE_RSA_BORROW (PROTOCORE_SHA256_BORROW + PROTOCORE_SHA512_BORROW + PROTOCORE_BIGNUM_BORROW + 2688)
#endif
// The ML-KEM-768 borrow: the region SHA-3 runs in. The module carries nothing across its entries. Thus
// the sponge is the whole working set. Proved by a static_assert in mlkem.c.
#ifndef PROTOCORE_MLKEM_BORROW
#define PROTOCORE_MLKEM_BORROW PROTOCORE_SHA3_BORROW
#endif
// The sntrup761 borrow: the region SHA-512 runs in. The module carries nothing across its entries.
// Proved by a static_assert in sntrup761.c.
#ifndef PROTOCORE_SNTRUP761_BORROW
#define PROTOCORE_SNTRUP761_BORROW PROTOCORE_SHA512_BORROW
#endif
// The hash state of a hash-based signature: the wider of a SHA-256 context and a sponge.
#if PROTOCORE_SHA256_BORROW > PROTOCORE_SHA3_BORROW
#define PROTOCORE_HBS_HASH_STATE PROTOCORE_SHA256_BORROW
#else
#define PROTOCORE_HBS_HASH_STATE PROTOCORE_SHA3_BORROW
#endif
// The LMS and HSS verifier borrow, split by offset in lms.c. First two hash regions, each the hash state and a digest
// of 32 octets. Then the input of one chain step, Q with its checksum, the candidate key, one tree node and the hash
// prefix, 175 octets. Proved by a static_assert in lms.c.
#ifndef PROTOCORE_LMS_BORROW
#define PROTOCORE_LMS_BORROW (2 * PROTOCORE_HBS_HASH_STATE + 240)
#endif
// The XMSS and XMSS^MT borrow, split by offset in xmss.h. First one hash region, the hash state and a digest of 32
// octets. Then the address, the pad, the input of F or H, the bitmask and two tree nodes. Last, the WOTS+ key of 67
// values of 32 octets and the public key of a sign call. The parts after the region are 2,576 octets. Proved by a
// static_assert in xmss.h.
#ifndef PROTOCORE_XMSS_BORROW
#define PROTOCORE_XMSS_BORROW (PROTOCORE_HBS_HASH_STATE + 2608)
#endif
// The pre-hash borrow of HashML-DSA and HashSLH-DSA: the wider of the SHA-512 and SHA-3 borrows. One hash runs at a
// time. A static_assert in pqc_prehash.c proves that the SHA-256 and SHA-384 borrows fit in it too.
#ifndef PROTOCORE_PQC_PREHASH_BORROW
#if PROTOCORE_SHA512_BORROW > PROTOCORE_SHA3_BORROW
#define PROTOCORE_PQC_PREHASH_BORROW PROTOCORE_SHA512_BORROW
#else
#define PROTOCORE_PQC_PREHASH_BORROW PROTOCORE_SHA3_BORROW
#endif
#endif
// The ML-DSA borrows, split by offset in mldsa.c. First two sponges: one samples, and one hashes the message and the
// commitment. Then 1,120 octets of seeds, digests, and one buffer for a squeeze or a packed field. Last, the
// polynomials of 1,024 octets each.
//
// A verification needs 4 polynomials. A key generation or a signature needs k + 3, at most 11. The pre-hash runs in
// the first polynomials, before they hold a value. Proved by static_asserts in mldsa.c.
#ifndef PROTOCORE_MLDSA_VERIFY_BORROW
#define PROTOCORE_MLDSA_VERIFY_BORROW (2 * PROTOCORE_SHA3_BORROW + 1120 + 4 * 1024)
#endif
#ifndef PROTOCORE_MLDSA_BORROW
#define PROTOCORE_MLDSA_BORROW (2 * PROTOCORE_SHA3_BORROW + 1120 + 11 * 1024)
#endif
// The SLH-DSA borrow, split by offset in slhdsa.c. First the two seeded states of SHA-256 and SHA-512. Then two hash
// regions, each the widest hash state and a digest of 64 octets. Then the region of the message, the widest of an
// HMAC, a pre-hash and a hash region. Last, 1,152 octets of addresses, nodes, the treehash stack and the digest.
// Proved by static_asserts in slhdsa.c.
#if PROTOCORE_SHA512_BORROW > PROTOCORE_SHA3_BORROW
#define PROTOCORE_SLHDSA_HASH_STATE PROTOCORE_SHA512_BORROW
#else
#define PROTOCORE_SLHDSA_HASH_STATE PROTOCORE_SHA3_BORROW
#endif
#define PROTOCORE_SLHDSA_HASH_REGION (PROTOCORE_SLHDSA_HASH_STATE + 64)
#if PROTOCORE_HMAC_SHA512_BORROW > PROTOCORE_SLHDSA_HASH_REGION
#define PROTOCORE_SLHDSA_MSG_REGION PROTOCORE_HMAC_SHA512_BORROW
#else
#define PROTOCORE_SLHDSA_MSG_REGION PROTOCORE_SLHDSA_HASH_REGION
#endif
#ifndef PROTOCORE_SLHDSA_BORROW
#define PROTOCORE_SLHDSA_BORROW                                                                                        \
    (PROTOCORE_SHA256_BORROW + PROTOCORE_SHA512_BORROW + 2 * PROTOCORE_SLHDSA_HASH_REGION +                            \
     PROTOCORE_SLHDSA_MSG_REGION + 1152)
#endif
#if PROTOCORE_ENABLE_SLHDSA &&                                                                                         \
    !(PROTOCORE_ENABLE_SHA512 && PROTOCORE_ENABLE_HMAC_SHA256 && PROTOCORE_ENABLE_HMAC_SHA512)
#error "ProtoCore: PROTOCORE_ENABLE_SLHDSA requires SHA-512, HMAC-SHA-256 and HMAC-SHA-512"
#endif
// The borrow of the generator, split by offset in rng.c. First the draw counter, the seeded flag, the seed, the nonce,
// and the next seed of the ratchet. Then the region of ChaCha20. 88 octets over the own borrow of the cipher.
//
// This one comes from the PERSISTENT end of the pool, and lasts for the life of the program. Thus the seed survives
// across calls and a reseed lands in the same bytes. Proved by a static_assert in rng.c.
#ifndef PROTOCORE_RNG_BORROW
#define PROTOCORE_RNG_BORROW (88 + PROTOCORE_CHACHA20_BORROW)
#endif
// The min-entropy of one noise sample in eighths of a bit: the stated one, or 64 where the vendor has no noise source.
// Then the octet samples that carry @p bits of min-entropy (SP 800-90B sec 3.1, SP 800-90C sec 3.1).
#if PROTOCORE_HAS_VENDOR_NOISE_SOURCE
#define PROTOCORE_ENTROPY_MIN_ENTROPY PROTOCORE_NOISE_SOURCE_MIN_ENTROPY
#else
#define PROTOCORE_ENTROPY_MIN_ENTROPY 64
#endif
#define PROTOCORE_ENTROPY_SAMPLES(bits)                                                                                \
    ((8u * (bits) + PROTOCORE_ENTROPY_MIN_ENTROPY - 1u) / PROTOCORE_ENTROPY_MIN_ENTROPY)
// The place of one entropy request in the borrow of HMAC_DRBG: the 3s/2 = 384 bits of an instantiate (SP 800-90C sec
// 5.2.1). The known-answer test needs 256 octets of it. The place is a multiple of 8 octets.
#if PROTOCORE_ENTROPY_SAMPLES(384u) > 256u
#define PROTOCORE_HMAC_DRBG_SEED_BYTES ((PROTOCORE_ENTROPY_SAMPLES(384u) + 7u) / 8u * 8u)
#else
#define PROTOCORE_HMAC_DRBG_SEED_BYTES 256u
#endif
// The borrow of HMAC_DRBG, split by offset in hmac_drbg.c. First the two counters and the flags, K and V: 152 octets.
// Then the place of one entropy request, and the region of HMAC-SHA-512. The span of the program comes from the
// persistent end of the pool, as the span of rng.c does. Proved by a static_assert in hmac_drbg.c.
#ifndef PROTOCORE_HMAC_DRBG_BORROW
#define PROTOCORE_HMAC_DRBG_BORROW (152 + PROTOCORE_HMAC_DRBG_SEED_BYTES + PROTOCORE_HMAC_SHA512_BORROW)
#endif
#if PROTOCORE_ENABLE_HMAC_DRBG && !PROTOCORE_ENABLE_HMAC_SHA512
#error "ProtoCore: PROTOCORE_ENABLE_HMAC_DRBG requires PROTOCORE_ENABLE_HMAC_SHA512"
#endif
#if PROTOCORE_ENABLE_HMAC_DRBG && !PROTOCORE_ENABLE_ENTROPY_SOURCE
#error "ProtoCore: PROTOCORE_ENABLE_HMAC_DRBG requires PROTOCORE_ENABLE_ENTROPY_SOURCE"
#endif
// The state of the entropy source, split by offset in entropy_source.c: the state of the health tests, then the
// place of 64 startup samples. Proved by a static_assert in entropy_source.c.
#ifndef PROTOCORE_ENTROPY_SOURCE_BORROW
#define PROTOCORE_ENTROPY_SOURCE_BORROW 80
#endif

// SSH frames every outbound packet in the secure pool: the payload it carries is the session's own plaintext until the
// cipher runs over it. The pool holds one transient payload of SSH_PKT_BUF_SIZE bytes during the build of a message.
//
// The own bytes of a connection are not here. Each of them is a named offset in the span of the connection
// (network_drivers/presentation/ssh/common/common.h). They are the two key epochs, the DH ephemeral, and the handshake
// constants. They are also the wire, the work of the packet MAC and of the handshake crypto, and the receive buffers. A
// static_assert there proves this term against one payload.
#ifndef PROTOCORE_WORK_SSH_CONN
#define PROTOCORE_WORK_SSH_CONN ((size_t)SSH_PKT_BUF_SIZE)
#endif

// The software TLS 1.3 handshake driver takes one borrow for each connection from the PERSISTENT end of the secure
// pool. It splits it by offset. TX is at 0, where the driver builds a message to send, and opens a received record. RX
// is at PROTOCORE_TLS_CONN_MSG_CAP, and the worker fills it with one record. The terms after it are the key share, the
// ECDHE secret, and the current transcript hash. The last terms are the Finished MAC and Transcript-Hash(CH..server
// Finished).
//
// Every offset is a multiple of 32. Thus the borrow stays aligned end to end.
//
// The X25519MLKEM768 hybrid (PROTOCORE_ENABLE_PQC_KEX) makes the two hellos larger. The key share of the client holds
// the 1184-octet ML-KEM-768 key, and the key share of the server holds the 1088-octet ciphertext. TX then holds a
// ServerHello near 1210 octets. RX holds the whole record of a ClientHello, near 1550 octets from OpenSSL 3.5.
#ifndef PROTOCORE_TLS_CONN_MSG_CAP
#if PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_TLS_CONN_MSG_CAP 1536
#else
#define PROTOCORE_TLS_CONN_MSG_CAP 1024
#endif
#endif
#ifndef PROTOCORE_TLS_CONN_REC_CAP
#if PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_TLS_CONN_REC_CAP 2048
#else
#define PROTOCORE_TLS_CONN_REC_CAP 1024
#endif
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
#define PROTOCORE_TLS_CONN_TERMS_CAP ((size_t)PROTOCORE_TLS_CONN_TERMS * PROTOCORE_TLS13_SECRET_MAX)
#endif
// The state region holds the working bytes of the transcript, the parsed ClientHello and the key schedule. It also
// holds the work bytes of the Ed25519 signature and of X25519. The driver reaches each of them by pointer. This file
// states them in bytes, and a static_assert in handshake.c proves them against their real sizes.
//
// The sum is 448 (TLS13_TRANSCRIPT_BORROW) + sizeof(Tls13ClientHello) + 2802 (TLS13_KS_BORROW) + 1216
// (ED25519_BORROW, the wider of it and CURVE25519_BORROW). That is 4610 with the PQC arm off, and 4618 with it on.
// Session resumption adds the PSK fields of the parsed ClientHello, 56 bytes on a 64-bit host. The cap is the sum,
// rounded up to a multiple of 32. Thus the offsets after it stay aligned.
#ifndef PROTOCORE_TLS_CONN_STATE_CAP
#if PROTOCORE_ENABLE_TLS_RESUMPTION
#define PROTOCORE_TLS_CONN_STATE_CAP 4704u
#else
#define PROTOCORE_TLS_CONN_STATE_CAP 4640u
#endif
#endif
// The subjectPublicKey of the peer, kept from its Certificate to the CertificateVerify that it checks. The next
// handshake message uses the message buffer of the certificate again. Thus a view over that buffer dangles.
//
// An RSA-2048
// RSAPublicKey SEQUENCE is a little over 256 octets, a P-256 point 65 and an Ed25519 key 32. Thus this covers the
// widest and the header naming its algorithm and length. Only the client role checks a CertificateVerify. Thus a
// build without it holds no such key.
#ifndef PROTOCORE_TLS_CONN_PEERKEY_CAP
#if PROTOCORE_ENABLE_TLS_CLIENT
#define PROTOCORE_TLS_CONN_PEERKEY_CAP 320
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
// key_schedule.h, taken by whichever connection runs the handshake. The HKDF figure is the SHA-384
// one because it is the larger of the two and a connection binds either.
#ifndef PROTOCORE_TLS13_KS_BORROW
#define PROTOCORE_TLS13_KS_BORROW                                                                                      \
    ((size_t)PROTOCORE_TLS13_KS_TERMS * PROTOCORE_TLS13_SECRET_MAX + PROTOCORE_HKDF_SHA384_BORROW)
#endif
// The bytes of one running Transcript-Hash, at the width of the wider of the two suite hashes. Thus the region does not
// depend on the hash that the connection binds. Taken by the connection that keeps the transcript and passed to
// Tls13Ks.transcript_*.
#ifndef PROTOCORE_TLS13_TRANSCRIPT_BORROW
#if PROTOCORE_SHA384_BORROW > PROTOCORE_SHA256_BORROW
#define PROTOCORE_TLS13_TRANSCRIPT_BORROW PROTOCORE_SHA384_BORROW
#else
#define PROTOCORE_TLS13_TRANSCRIPT_BORROW PROTOCORE_SHA256_BORROW
#endif
#endif
#ifndef PROTOCORE_WORK_TLS_CONN
#define PROTOCORE_WORK_TLS_CONN                                                                                        \
    ((size_t)MAX_TLS_CONNS * ((size_t)PROTOCORE_TLS_CONN_MSG_CAP + (size_t)PROTOCORE_TLS_CONN_REC_CAP +                \
                              (size_t)PROTOCORE_TLS_CONN_TERMS_CAP + (size_t)PROTOCORE_TLS_CONN_STATE_CAP +            \
                              (size_t)PROTOCORE_TLS_CONN_PEERKEY_CAP + (size_t)PROTOCORE_TLS_CONN_KEM_CAP))
#endif

/**
 * @brief Size in bytes of the per-partition SECURE pool (see mmgr/secure.h), DERIVED.
 *
 * Not a chosen number. Every borrow from this pool is a working set that a module declares. See the PROTOCORE_WORK_*
 * constants. A static_assert in the module that owns each one proves it against the sizeof of its struct. The floor is
 * the sum of the ones a build actually compiles.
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
#define PROTOCORE_CSRF_BORROW (64 + PROTOCORE_HMAC_SHA256_BORROW)
#endif

// The authentication lockout table: one bucket for each recently seen source address. Secure, because a bucket names a
// throttled source. It comes from the persistent end, and thus the table lasts the life of the program. Proved against
// sizeof(LockoutCtx) by a static_assert in auth_lockout.c.
#ifndef PROTOCORE_AUTH_LOCKOUT_BORROW
#define PROTOCORE_AUTH_LOCKOUT_BORROW ((size_t)PROTOCORE_AUTH_LOCKOUT_SLOTS * 48u)
#endif

// The trusted-proxy table that the server checks a forwarded header against. Secure because it names which peers may
// rewrite a client address, and taken from the persistent end so it lasts the life of the program. Proved against the
// real table by a static_assert in forwarded_trust.c.
#ifndef PROTOCORE_FORWARDED_TRUST_BORROW
#define PROTOCORE_FORWARDED_TRUST_BORROW ((size_t)PROTOCORE_TRUSTED_PROXY_MAX * 32u)
#endif

// The audit ring: the retained records, their cursors, the chain anchor and the sink. Secure
// because a record names who did what, and taken from the persistent end so the chain survives the
// requests it spans. Proved against sizeof(AuditCtx) by a static_assert in audit_log.c.
#ifndef PROTOCORE_AUDIT_LOG_BORROW
#define PROTOCORE_AUDIT_LOG_BORROW                                                                                     \
    ((size_t)PROTOCORE_AUDIT_LOG_ENTRIES * (PROTOCORE_AUDIT_MSG_LEN + PROTOCORE_AUDIT_HASH_LEN + 64u) + 128u)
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
// Thus a bridge lasts longer than the poll ticks that it spans. Proved against sizeof(RelayListenerCtx) by a
// static_assert in relay_listener.c.
#ifndef PROTOCORE_RELAY_LISTENER_BORROW
#define PROTOCORE_RELAY_LISTENER_BORROW                                                                                \
    ((size_t)PROTOCORE_RELAY_MAX_PUBLISH * (PROTOCORE_RELAY_HOST_MAX + 16u) +                                          \
     (size_t)PROTOCORE_RELAY_MAX_CONNS * (2u * PROTOCORE_RELAY_BUF + 128u) + 64u)
#endif

// The table of the southbound gateway: one entry for each published radio port, with its rate-limit window. Also the
// northbound sink, the topic prefix and the counters. It comes from the persistent end. Thus a published port lasts
// longer than the frames that it carries. Proved against sizeof(GatewayCtx) by a static_assert in gateway.c.
#ifndef PROTOCORE_GATEWAY_BORROW
#define PROTOCORE_GATEWAY_BORROW ((size_t)PROTOCORE_GW_MAX_PORTS * 32u + 128u)
#endif

// The rule table of the interface bridge: one address:port -> bus map for each rule. Each rule has a bind address, and
// the bus target that it forwards to. It comes from the persistent end. Thus a published rule lasts longer than the
// connections that it serves. Proved against sizeof(BridgeCtx) by a static_assert in iface_bridge.c.
#ifndef PROTOCORE_IFACE_BRIDGE_BORROW
#define PROTOCORE_IFACE_BRIDGE_BORROW ((size_t)PROTOCORE_BRIDGE_MAX_RULES * 64u + 64u)
#endif

// The state of the bridge glue has the listener of each rule, the state of the handler, and the shared SPI bus.
// It also has the one chunk that a STREAM target moves on each pump, and the frame and the read bytes of one
// TRANSACTION. It comes from the persistent end. Thus a published bind lasts longer than the connections that it
// serves. The 64 bytes of slack hold the flags and the 4-byte frame header. A static_assert in iface_bridge_hw.c
// proves this size against sizeof(BridgeGlueCtx).
#ifndef PROTOCORE_IFACE_BRIDGE_HW_BORROW
#define PROTOCORE_IFACE_BRIDGE_HW_BORROW                                                                               \
    ((size_t)PROTOCORE_BRIDGE_MAX_RULES * 16u + PROTOCORE_BRIDGE_STREAM_CHUNK + 2u * PROTOCORE_BRIDGE_TXN_MAX + 64u)
#endif

// The state of the WebDAV handler. It has the accessor root for each path, and the 207 Multi-Status build buffer
// (PROTOCORE_WEBDAV_BUF_SIZE). It has the name of one directory entry for the Depth-1 list
// (PROTOCORE_FILESYSTEM_PATH_MAX). It has one streaming-PUT destination for each connection, and the server-global lock
// table (PROTOCORE_DAV_LOCK_MAX entries of path + token).
//
// It comes from the persistent end. Thus a lock lasts longer than the request that took it. A literal and not a
// formula, because the lock terms are in webdav.h, and that header includes this file. Proved against sizeof(DavCtx) by
// a static_assert in webdav_handler.c.
#ifndef PROTOCORE_WEBDAV_BORROW
#define PROTOCORE_WEBDAV_BORROW 4096
#endif

// The state of the provisioning service holds the softAP address that the captive-portal DNS answers with. The
// call begin() stamps that address from the interface of the radio. It also holds the DNS reply of 300 octets, the SSID
// of 33 octets and the passphrase of 64 octets. It comes from the persistent end. Thus it lasts longer than the DNS
// callbacks that read it. A static_assert in provisioning_service.c proves it against sizeof(ProvCtx).
#ifndef PROTOCORE_PROVISIONING_BORROW
#define PROTOCORE_PROVISIONING_BORROW 416
#endif

// The hot-swap binding. It has the state machine: state, failure run and threshold, probe interval and stamp, mount and
// fault counts. It also has the four callbacks that the application registered, and the context that it passes back.
//
// It comes from the persistent end. Thus the state of a volume survives the polls that watch it. A literal and not a
// formula, because the terms are in hotswap.h, and that header includes this file. Proved against sizeof(HotswapCtx) by
// a static_assert in hotswap.c.
#ifndef PROTOCORE_HOTSWAP_BORROW
#define PROTOCORE_HOTSWAP_BORROW 128
#endif

// The SMBus transaction state. It has the state of the Packet Error Code, and the frame of a transaction. The frame has
// two address bytes, a command, a count, a 32-octet block and the PEC. That is the longest sequence that a shape puts
// on the wire.
//
// It comes from the persistent end. Thus the PEC setting lasts longer than the transactions that use it. A literal and
// not a formula, because the terms are in smbus.h, and that header includes this file. Proved against sizeof(SmbusCtx)
// by a static_assert in smbus.c.
#ifndef PROTOCORE_SMBUS_BORROW
#define PROTOCORE_SMBUS_BORROW 64
#endif

// The I2C binding of the MPR121: the device address, the two-octet register frame, and the bring-up sequence. The
// sequence has MPR121_INIT_MAX register/value pairs, and the driver writes one pair at a time. It comes from the
// persistent end. Thus the address from begin() lasts longer than the reads that use it. A literal and not a formula,
// because the terms are in mpr121.h, and that header includes this file. Proved against sizeof(Mpr121Ctx) by a
// static_assert in mpr121.c.
#ifndef PROTOCORE_MPR121_BORROW
#define PROTOCORE_MPR121_BORROW 128
#endif

// The UART binding of the HMMD radar. It has the frame reassembler: a 45-octet frame plus its cursor. It has the last
// decoded report: detect, distance and 16 gate energies. It has the 64-octet chunk of a poll.
//
// It comes from the persistent end. Thus a frame across polls reassembles. A literal and not a formula, because the
// terms are in hmmd.h, and that header includes this file. Proved against sizeof(HmmdCtx) by a static_assert in hmmd.c.
#ifndef PROTOCORE_HMMD_BORROW
#define PROTOCORE_HMMD_BORROW 256
#endif

// The UART binding of the LD2410 radar. It has the frame reassembler: a 72-octet frame plus its cursor. It has the last
// decoded report with its 9 gate energies, the 64-octet receive chunk, and the 16-octet command frame.
//
// It comes from the persistent end. Thus a frame across polls reassembles. A literal and not a formula, because the
// terms are those of ld2410. Proved against sizeof(Ld2410Ctx) by a static_assert in ld2410.c.
#ifndef PROTOCORE_LD2410_BORROW
#define PROTOCORE_LD2410_BORROW 320
#endif

// The state of the dashboard. It has the widget table that the application registered, the current value of each
// widget, and the inbound-control callback. It also has the two route paths that begin() makes, the SSE stream and the
// control socket, each of MAX_PATH_LEN. Taken from the persistent end so the layout outlives the requests that render
// it. Proved against sizeof(DashboardCtx) by a static_assert in dashboard.c.
#ifndef PROTOCORE_DASHBOARD_BORROW
#define PROTOCORE_DASHBOARD_BORROW ((size_t)PROTOCORE_DASHBOARD_MAX_WIDGETS * 4u + 2u * MAX_PATH_LEN + 64u)
#endif

// An I2C peripheral binding: the device address and the widest bus frame the part moves. Taken from the persistent end
// so the address set at begin() outlives the transfers that use it. One size covers them all, because the widest frame
// here is a register byte plus a 16-bit value. The own static_assert of each module proves its context against it.
#ifndef PROTOCORE_I2C_DEVICE_BORROW
#define PROTOCORE_I2C_DEVICE_BORROW 32
#endif

// The TPM driver: the link, the response code, and the counts of the command and the response. It also holds one
// block of 64 bytes and the frame of one bus transfer. The driver takes it from the persistent end, and thus the
// link outlives the commands. A static_assert in tpm.c proves it against sizeof(TpmCtx).
#ifndef PROTOCORE_TPM_BORROW
#define PROTOCORE_TPM_BORROW 192u
#endif

// The bus capture's binding: the frame sink a capture delivers to, and whether one is running.
// Taken from the persistent end so the binding outlives the poll ticks it spans. Proved against
// sizeof(BusCaptureCtx) by a static_assert in bus_capture.c.
#ifndef PROTOCORE_BUS_CAPTURE_BORROW
#define PROTOCORE_BUS_CAPTURE_BORROW 32u
#endif

// A QUIC connection's context: the packet-number spaces, the stream table, and the TLS handshake with its traffic
// secrets. Secure and not plaintext, because of that last term. The bytes of the streams of the connection are the
// plaintext borrow beside it (PROTOCORE_QUIC_CONN_BORROW). Only these carry key material.
//
// One for each connection. It comes from the persistent end, and thus it lasts as long as the connection. Measured at
// 13568 bytes, a record of 88 for each stream, and in each packet number space a record of 16 for each packet in
// flight. The QuicTls inside it carries ks_store (TLS13_KS_BORROW) and two transcript contexts (TLS13_TRANSCRIPT_BORROW
// each). Thus it tracks both. Proved against sizeof(QuicConnCtx) by a static_assert in quic_conn.c.
#ifndef PROTOCORE_QUIC_CONN_CTX_BORROW
#define PROTOCORE_QUIC_CONN_CTX_BORROW                                                                                 \
    (13600u + (size_t)PROTOCORE_QUIC_MAX_STREAMS * 88u + 3u * (size_t)PROTOCORE_QUIC_INFLIGHT * 16u)
#endif

// The modexp is the largest term. A build compiles one backend or the other, and never both. The software arm also
// counts PROTOCORE_WORK_SSH_HOST_KEY.
#if PROTOCORE_HAS_HW_BIGNUM
#define PROTOCORE_SECURE_WORK_BIGNUM PROTOCORE_WORK_BIGNUM_HW
#else
#define PROTOCORE_SECURE_WORK_BIGNUM (PROTOCORE_WORK_BIGNUM_SW + PROTOCORE_WORK_SSH_HOST_KEY)
#endif

// Feature-gated terms: a build pays only for the borrows its modules take. An algorithm module takes no storage,
// because its caller hands over the work bytes. Thus an algorithm term counts only where a module of the build takes
// that borrow from this pool. The AES-GCM borrow has three takers: smb2.c, ikev2.c and esp.c, which builds with IKEv2.
#if PROTOCORE_ENABLE_SMB || PROTOCORE_ENABLE_IKEV2
#define PROTOCORE_SECURE_WORK_AEAD PROTOCORE_AESGCM_BORROW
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
#define PROTOCORE_SMB_CLIENT_BORROW                                                                                    \
    (2u * PROTOCORE_SMB_BUF + 5u * (PROTOCORE_SMB_BUF / 2) + PROTOCORE_CRYPTO_BORROW_MAX)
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
    (PROTOCORE_WORK_AESCCM + PROTOCORE_WORK_AES128GCM + PROTOCORE_MD_BORROW + PROTOCORE_KDF_BORROW +                   \
     PROTOCORE_NTLM_TEXT_MAX + PROTOCORE_SMB_KEYS_BORROW)
#else
#define PROTOCORE_SECURE_WORK_SMB 0
#endif

// The SSH cipher runs in the packet region of the span of the connection. Thus it takes nothing from here.
#if PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT
#define PROTOCORE_SECURE_WORK_SSHCONN PROTOCORE_WORK_SSH_CONN
#else
#define PROTOCORE_SECURE_WORK_SSHCONN 0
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
    ((size_t)PROTOCORE_SSH_RFWD_MAX * (PROTOCORE_SSH_FWD_HOST_MAX + 16u) +                                             \
     (size_t)PROTOCORE_SSH_RFWD_BRIDGE_MAX * 12u + 128u)
#endif

// The per-connection state of the SSH auth layer. It has failure counts, the sec 4 timeout stamps, and the user and
// service of each connection. It also has the deferred password change, the armed keyboard-interactive exchange, and
// the three application verifiers. Measured at 112 bytes, 144 with PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE, and
// scales with MAX_SSH_CONNS. Carries user names and a password change in flight. Thus the secure end.
#ifndef PROTOCORE_SSH_AUTH_BORROW
#define PROTOCORE_SSH_AUTH_BORROW ((size_t)MAX_SSH_CONNS * 160u + 32u)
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

// HTTP/2 runs over TLS. Thus a connection's bytes are secure. The connection table holds the pointers, and the
// connections hold the bytes.
#if PROTOCORE_ENABLE_HTTP2 && PROTOCORE_ENABLE_TLS
#define PROTOCORE_SECURE_WORK_H2_SERVER                                                                                \
    (PROTOCORE_H2_SERVER_BORROW +                                                                                      \
     (size_t)MAX_CONNS * (PROTOCORE_H2_CONN_RECORD + PROTOCORE_H2_MAX_FRAME + 2 * PROTOCORE_H2_HDR_BLOCK + 16))
#else
#define PROTOCORE_SECURE_WORK_H2_SERVER 0
#endif

#if PROTOCORE_ENABLE_TLS
#define PROTOCORE_SECURE_WORK_TLSCONN PROTOCORE_WORK_TLS_CONN
#else
#define PROTOCORE_SECURE_WORK_TLSCONN 0
#endif

// The HTTP/3 connection above it carries no key material. Thus its context sits in the plaintext
// borrow with the stream bytes and takes nothing from here.
#if PROTOCORE_ENABLE_HTTP3
#define PROTOCORE_SECURE_WORK_QUICCONN ((size_t)PROTOCORE_QUIC_MAX_CONNS * PROTOCORE_QUIC_CONN_CTX_BORROW)
#else
#define PROTOCORE_SECURE_WORK_QUICCONN 0
#endif

#if PROTOCORE_ENABLE_SHA1
#define PROTOCORE_SECURE_WORK_SHA1 PROTOCORE_SHA1_BORROW
#else
#define PROTOCORE_SECURE_WORK_SHA1 0
#endif

#if PROTOCORE_ENABLE_SHA3
#define PROTOCORE_SECURE_WORK_SHA3 PROTOCORE_SHA3_BORROW
#else
#define PROTOCORE_SECURE_WORK_SHA3 0
#endif

// The audit log takes the SHA-256 borrow from here for its hash chain.
#if PROTOCORE_ENABLE_AUDIT_LOG
#define PROTOCORE_SECURE_WORK_SHA256 PROTOCORE_SHA256_BORROW
#else
#define PROTOCORE_SECURE_WORK_SHA256 0
#endif

// IKEv2 takes the X25519 borrow from here for its key exchange.
#if PROTOCORE_ENABLE_IKEV2
#define PROTOCORE_SECURE_WORK_CURVE25519 PROTOCORE_CURVE25519_BORROW
#else
#define PROTOCORE_SECURE_WORK_CURVE25519 0
#endif

// OIDC takes the RSA borrow from here for the RS256 check of a token. Ed25519, ECDSA, ML-KEM and
// sntrup761 have no taker here: each caller hands over its own work bytes.
#if PROTOCORE_ENABLE_OIDC
#define PROTOCORE_SECURE_WORK_RSA PROTOCORE_RSA_BORROW
#else
#define PROTOCORE_SECURE_WORK_RSA 0
#endif

// The record AEAD that QUIC keys per direction, one borrow with both the AEAD context and the
// header-protection block context. The SMB term above carries its own.
#if PROTOCORE_ENABLE_HTTP3
#define PROTOCORE_SECURE_WORK_AES128GCM PROTOCORE_AES128GCM_BORROW
#else
#define PROTOCORE_SECURE_WORK_AES128GCM 0
#endif

// The TLS record layer derives each traffic key in the temporary tier (record.c). It takes the key of the suite, at
// most 32 octets, and the work bytes of HKDF-SHA384. It releases both before it returns.
#if PROTOCORE_ENABLE_TLS
#define PROTOCORE_SECURE_WORK_TLS_RECORD (32u + (size_t)PROTOCORE_HKDF_SHA384_BORROW)
#else
#define PROTOCORE_SECURE_WORK_TLS_RECORD 0
#endif

// The DTLS record layer derives each epoch key in the temporary tier (dtls_record.c). It takes the AES-128 key and the
// sequence number key, 16 octets each, and the work bytes of HKDF-SHA256. It releases all three before it returns. A
// static_assert in dtls_record.c proves the key length.
#if PROTOCORE_ENABLE_DTLS
#define PROTOCORE_SECURE_WORK_DTLS_RECORD (32u + (size_t)PROTOCORE_HKDF_BORROW)
#else
#define PROTOCORE_SECURE_WORK_DTLS_RECORD 0
#endif

// The own state of the resolver. It has the span for the walk of the owner name of a record, the query in flight, and
// the nameserver of that query. It also has the query ID (RFC 1035 sec 4.1.1), the deadline of the wait, and the busy
// flag that a second host waits on.
//
// The vendor arm holds the stack's reported address instead of the query. The spans it hands out are already taken from
// the secure end and its release wipes. Thus the handles to them are kept beside their bytes. Proved against
// sizeof(struct ResolverStorage) by a static_assert in dns_resolver.c.
#ifndef PROTOCORE_DNS_RESOLVER_BORROW
#define PROTOCORE_DNS_RESOLVER_BORROW 192u
#endif

// What one pump of a handshake owes the wire. The whole flight of the server fits in one build, and the seam sends it
// in one raw write. Sized by the largest flight this engine produces. The X25519MLKEM768 hybrid adds 1088 octets of
// ciphertext to the ServerHello.
#ifndef PROTOCORE_TLS_SEAM_OUT_CAP
#if PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_TLS_SEAM_OUT_CAP 3072
#else
#define PROTOCORE_TLS_SEAM_OUT_CAP 2048
#endif
#endif

// The connection-indexed TLS surface. It has one TlsConn for each connection, and the per-connection configuration with
// its own ephemeral key and Hello random. It also has the pcb of each connection, the credential that this end
// presents, and the flight buffer above. A TlsConn holds its four traffic key generations inline and the credential is
// a signing seed. Thus these are key material and take the end whose release wipes.
//
// Proved against sizeof(struct TlsStorage) by a static_assert in tls.c. For each connection: sizeof(TlsConn) 3312 +
// sizeof(TlsConnConfig) 64 + the pcb 8 + the ephemeral key and Hello random 64, on the host at the default widths. 3584
// rounds that up. Session resumption adds the two AES-256-GCM contexts of the ticket keys, and the 32-byte key of one
// of them. It also adds 32 bytes for the period and the flags of the keys, and 16 fresh bytes for each connection. A
// connection takes those 16 bytes for the ticket that it gets (RFC 8446 sec 4.6.1).
#if PROTOCORE_ENABLE_TLS_RESUMPTION
#define PROTOCORE_TLS_TICKET_BORROW (2u * (size_t)PROTOCORE_AESGCM_BORROW + 64u + (size_t)MAX_CONNS * 16u)
#else
#define PROTOCORE_TLS_TICKET_BORROW 0u
#endif
#ifndef PROTOCORE_TLS_BORROW
#define PROTOCORE_TLS_BORROW                                                                                           \
    ((size_t)MAX_CONNS * 3584u + (size_t)PROTOCORE_TLS_SEAM_OUT_CAP + 128u + PROTOCORE_TLS_TICKET_BORROW)
#endif

// One certificate signature check: the RSA modulus and exponent left-padded into the fields the
// verifier takes, then the region the algorithm itself works in. RSA sizes the second - a
// verification runs over the modulus - and the ECDSA and Ed25519 paths use a fraction of it.
// Proved against sizeof(X509VerifyCtx) + PROTOCORE_RSA_BORROW by a static_assert in x509_verify.c.
#ifndef PROTOCORE_X509_VERIFY_BORROW
#define PROTOCORE_X509_VERIFY_BORROW ((size_t)PROTOCORE_RSA_KEY_BYTES + 8u + PROTOCORE_RSA_BORROW)
#endif

#ifndef PROTOCORE_SECURE_ARENA_SIZE
#define PROTOCORE_SECURE_ARENA_SIZE                                                                                    \
    (PROTOCORE_SECURE_WORK_BIGNUM + PROTOCORE_SECURE_WORK_AEAD + PROTOCORE_SECURE_WORK_SMB +                           \
     PROTOCORE_SECURE_WORK_SSHCONN + PROTOCORE_SECURE_WORK_TLSCONN + PROTOCORE_SECURE_WORK_SHA1 +                      \
     PROTOCORE_SECURE_WORK_SHA3 + PROTOCORE_SECURE_WORK_SHA256 + PROTOCORE_SECURE_WORK_CURVE25519 +                    \
     PROTOCORE_SECURE_WORK_RSA + PROTOCORE_SECURE_WORK_AES128GCM + PROTOCORE_SECURE_WORK_QUICCONN +                    \
     PROTOCORE_SECURE_WORK_H2_SERVER + PROTOCORE_SECURE_WORK_TLS_RECORD + PROTOCORE_SECURE_WORK_DTLS_RECORD +          \
     256) // + 256: alignment round-up across the individual borrows
#endif

// Both of these are struct members (TcpConn::proto, TcpConn::iface, Listener::proto, and a route's interface gate).
// Thus their width is per-connection BSS, and not a detail of the type. This file pins it, because the footprint comes
// from the pool sizes in this file.
EMBED_STATIC_ASSERT(sizeof(ProtoConn) == 1, "ProtoConn must stay one byte: it is a per-slot struct member");
EMBED_STATIC_ASSERT(sizeof(protocore_if_kind) == 1,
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
#error "ProtoCore: MAX_CONNS must be <= 255 (slot IDs are uint8_t)"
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

// Session resumption (RFC 8446 sec 4.6.1) is a part of the portable TLS 1.3 arm, and AES-256-GCM seals its
// tickets.
#if PROTOCORE_ENABLE_TLS_RESUMPTION && !(PROTOCORE_ENABLE_TLS && PROTOCORE_ENABLE_AESGCM)
#error "ProtoCore: PROTOCORE_ENABLE_TLS_RESUMPTION requires PROTOCORE_ENABLE_TLS and PROTOCORE_ENABLE_AESGCM"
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

#if RESP_HDR_BUF_SIZE < (CORS_HDR_BUF_SIZE + EXTRA_HDR_BUF_SIZE + 96)
#error                                                                                                                 \
    "ProtoCore: RESP_HDR_BUF_SIZE must be >= CORS_HDR_BUF_SIZE + EXTRA_HDR_BUF_SIZE + 96 (status line + CORS block + custom-header block are injected into response headers)"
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
 * 256-byte dh-group14 'e'. ssh_transport.c static_asserts this against MLKEM768_EK_BYTES and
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

#endif // PROTOCORE_FEATURE_EN_ERROR_H
