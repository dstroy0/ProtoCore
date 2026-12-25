// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file buffer_sizing.h
 * @brief Every capacity, buffer extent and pool borrow that sets the size of the enabled features.
 *
 * protocore_config.h includes this file. That header is the single entry point, and it states the feature flags that
 * gate each block here. An include of this file alone reads those flags before they have their final values.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_BUFFER_SIZING_H
#define PROTOCORE_BUFFER_SIZING_H

#ifndef PROTOCORE_CONFIG_H
#error "include protocore_config.h instead of this file - it is the entry point that states the feature flags"
#endif

// ---------------------------------------------------------------------------
// Compile-time capacity constants (affect static array sizes)
// ---------------------------------------------------------------------------

/**
 * @brief Maximum simultaneous TCP connections (fixed static pool; ~3.95 KB of internal RAM for each connection).
 *
 * Default 8. A keep-alive server needs headroom above its peak count of concurrent clients. The keep-alive fairness cap
 * (PROTOCORE_KEEPALIVE_MAX_REQUESTS) closes a connection, and that connection stays in CONN_CLOSING for a short time
 * while it drains. A client that connects again needs a free connection in that time. If the concurrency equals the
 * pool size, no connection is free, and the server refuses the overflow connection. That is correct backpressure, but
 * it caps clean throughput at concurrency == MAX_CONNS - 1.
 *
 * Set it lower (e.g. -DMAX_CONNS=4, ~16 KB less RAM) on a RAM-constrained target, or higher (16/32) for an HTTP server
 * with many connections. The event queue follows it automatically (EVT_QUEUE_DEPTH below).
 */
#ifndef MAX_CONNS
#define MAX_CONNS 8
#endif

/**
 * @brief Disable Nagle's algorithm (set TCP_NODELAY) on every accepted connection.
 *
 * A request/response server puts latency first. The server buffers the whole response (`protocore_net_write`) and
 * pushes it with a single `protocore_net_output`. Thus Nagle delays only the final sub-MSS segment of a multi-segment
 * response, or of a streamed chunk. Nagle waits for the ACK of the prior segment from the peer. That costs a
 * ~40-200 ms delayed-ACK stall, and here it gives no bandwidth benefit.
 *
 * With Nagle off, that tail goes out immediately. Set it to 0 only if the device mainly streams bulk data, and you
 * prefer the segment coalescence of Nagle to per-response latency.
 */
#ifndef PROTOCORE_TCP_NODELAY
#define PROTOCORE_TCP_NODELAY 1
#endif

/**
 * @brief Use the SWAR base64 decoder (classify 4 characters per 32-bit word). Default on.
 *
 * The base64 decode is the only base64 path that touches a secret: the Basic-auth credential (RFC 7617), and the JWT /
 * JWS segments (RFC 7515). Thus it must be **constant-time**. Branchless arithmetic masks map each character to its
 * value, with no data-dependent branch or table. There are two constant-time implementations. The scalar one classifies
 * one character at a time. This SWAR one packs 4 characters into a word, and classifies all four lanes in parallel with
 * guard-bit range masks.
 *
 * Every base64 character is < 0x80, and thus borrows never cross lanes. Both give the same bytes (`test_base64` runs
 * against each), and both are constant-time. On the ESP32-S3, SWAR is ~1.9x faster than the scalar path. The counts
 * are 882 and 1639 cycles on a credential, with no input-dependent variance.
 *
 * SWAR is the default. Set it to 0 for the smaller, simpler scalar decoder, if code size is more important than the
 * ~1.9x decode gain on each request. Portable (any 32-bit target). The encode does not change, and is always software.
 */
#ifndef PROTOCORE_BASE64_SWAR
#define PROTOCORE_BASE64_SWAR 1
#endif

/** @brief Ring-buffer capacity in bytes for each connection. The header derived_sizing.h enforces the
 *  feature floors last, and raises a value below the need of an enabled feature. */
#ifndef RX_BUF_SIZE
#define RX_BUF_SIZE 1024
#endif

/**
 * @brief Compile-time default for connection idle timeout in milliseconds.
 *
 * `WebServerConfig::conn_timeout_ms` holds the runtime value. `Tcp.conn->init()` loads it, and `Tcp.conn->timeout_ms()`
 * reads it back.
 */
#ifndef CONN_TIMEOUT_MS
#define CONN_TIMEOUT_MS 5000
#endif

/**
 * @brief Request-header read deadline in milliseconds (slow-loris defense). Default 10 s; 0 disables.
 *
 * The idle timeout (CONN_TIMEOUT_MS) starts again on every accepted byte. Thus a slow-loris that sends one header byte
 * just under the idle window keeps a connection forever. With a few such connections, it denies the whole fixed pool to
 * legitimate clients, and hardware tests show this DoS.
 *
 * This is an ABSOLUTE deadline from the first byte of a request to the end of its HEADERS, and a trickle cannot reset
 * it. If the request headers are not complete within PROTOCORE_REQUEST_TIMEOUT_MS, the server answers 408 and closes
 * the connection. That is the semantic of nginx client_header_timeout.
 *
 * The deadline applies only to the header phase. Thus it never stops a legitimate slow body. The streaming handler and
 * the idle timer control a large streaming upload (PARSE_BODY). The deadline also does not touch WebSocket / SSE
 * connections, which have a long life by design. Lower it to make the window smaller on a trusted LAN, and 0 turns the
 * defense off.
 */
#ifndef PROTOCORE_REQUEST_TIMEOUT_MS
#define PROTOCORE_REQUEST_TIMEOUT_MS 10000
#endif

/**
 * @brief Upper bound (ms) for a connection in CONN_CLOSING after a graceful close, before the idle sweep aborts it.
 *
 * On a graceful (local) close, the connection stays in CONN_CLOSING with its PCB and callbacks, until the peer ACKs the
 * response. It then frees itself in the sent callback. If the peer never ACKs (dead or black-holed), this bound lets
 * the timeout sweep get the connection back. Thus the fixed pool cannot leak.
 */
#ifndef PROTOCORE_CLOSING_TIMEOUT_MS
#define PROTOCORE_CLOSING_TIMEOUT_MS 2000
#endif

// ---------------------------------------------------------------------------
// Worker model (server task concurrency)
// ---------------------------------------------------------------------------
//
// The server pipeline (drain events -> dispatch -> send) runs in one or more dedicated worker tasks, and not in the
// loop() of the user. Each worker owns a disjoint partition of the conn_pool connections (connection i -> worker i %
// PROTOCORE_WORKER_COUNT), and its own pool partition. Thus no two workers ever touch the same connection. The workers
// share nothing, and the hot path has no locks. Latency stays bounded and deterministic, while the cores run disjoint
// connections in parallel.
//
// PROTOCORE_WORKER_COUNT == 1 (default) is byte-for-byte the single-pipeline model: one worker owns every connection,
// with the single event queue. N > 1 is opt-in. Each pool costs its arena size one time for each partition, and every
// worker gets a partition.

/** @brief Number of server worker tasks (connections partitioned i % N). Default 1. */
#ifndef PROTOCORE_WORKER_COUNT
#define PROTOCORE_WORKER_COUNT 1
#endif

// The pool partition of the library, one past the server workers. Each independent task borrows from its own partition,
// and thus a borrow needs no lock. A library task prefers the ghost partition, and uses the rest when it must. Each
// pool decides how many partitions that gives. See the cellblock that each partition binds in server/core/worker.
#define PROTOCORE_GHOST_WORKER_SLOT (PROTOCORE_WORKER_COUNT)

/**
 * @brief Stack (bytes) for each server worker task (ESP32).
 *
 * Floor note: two heavy computations run on the worker.
 *   - RSA-2048 verification (OIDC / SSH host key / JWKS) needs the floor of
 *     PROTOCORE_WORKER_STACK_RSA_MIN.
 *   - SSH modern crypto (curve25519-sha256 KEX + ssh-ed25519, software field
 *     arithmetic in radix-2^16) peaks at ~10.5 KB on an ESP32-S3. The deep
 *     protocore_gf call chain and the field inversion on the accelerator go deeper
 *     than the RSA path.
 *
 * Thus the default changes with the build: 12 KB when SSH is on (the peer can
 * choose curve/ed25519), and 8 KB if not. Do NOT lower it below the matching floor
 * (::PROTOCORE_WORKER_STACK_CURVE_MIN for SSH, ::PROTOCORE_WORKER_STACK_RSA_MIN for
 * OIDC). If you do, the first handshake overflows the task stack. A build-time guard
 * at the bottom of this file enforces the floor. Thus the compiler stops a stack that
 * is too low.
 */
// True when the build has a feature that runs the SSH-class handshake. It comes from other flags, it is not
// configurable, and it has a definition on each path. A predicate that is only inside one #ifndef is a trap for a later
// test of it. Lower in the file, it then reads 0 with no message.
#if (defined(PROTOCORE_ENABLE_SSH) && PROTOCORE_ENABLE_SSH) ||                                                         \
    (defined(PROTOCORE_ENABLE_SSH_CLIENT) && PROTOCORE_ENABLE_SSH_CLIENT) ||                                           \
    (defined(PROTOCORE_ENABLE_HTTP3) && PROTOCORE_ENABLE_HTTP3)
#define PROTOCORE_SSH_ANY 1
#else
#define PROTOCORE_SSH_ANY 0
#endif

#ifndef PROTOCORE_WORKER_TASK_STACK
// SSH (curve25519 + ssh-ed25519, server OR the reverse-SSH client) and HTTP/3 all peak at ~10.5 KB on the worker task.
// The QUIC TLS-1.3 handshake uses the same protocore_ed25519 signer for CertificateVerify. The PQ/T hybrid
// (PROTOCORE_ENABLE_PQC_KEX) runs ML-KEM-768 on top, ~7 KB more. The default follows the matching floor, and thus a
// hybrid build gets enough stack. The guard at the bottom of this file is the backstop for a stack that a person sets
// by hand.
//
// A flag that only the config block below sets, and not -D, is still undefined here, and reads as 0. The guard then
// catches a shortfall. sntrup761x25519-sha512 is the heavy case. It is on by default with the PQC hybrid, but a
// standalone -D can enable it without ML-KEM. The reverse-SSH CLIENT runs KeyGen+Decaps, whose FO re-encrypt peaks at
// ~32 KB, and the SERVER runs only Encaps (~22 KB).
//
// ML-KEM alone stays at 16 KB. Thus a build that drops sntrup761 keeps the lighter floor. This default block sees only
// -D flags, because the config defaults below have not run yet. Thus this block assumes that sntrup761 follows PQC. The
// guard at the bottom is the backstop when the config block, and not -D, changes it.
#if (PROTOCORE_ENABLE_PQC_KEX || (defined(PROTOCORE_ENABLE_SSH_SNTRUP761) && PROTOCORE_ENABLE_SSH_SNTRUP761)) &&       \
    PROTOCORE_SSH_ANY
#if defined(PROTOCORE_ENABLE_SSH_SNTRUP761) && !PROTOCORE_ENABLE_SSH_SNTRUP761
#define PROTOCORE_WORKER_TASK_STACK 16384
#elif defined(PROTOCORE_ENABLE_SSH_CLIENT) && PROTOCORE_ENABLE_SSH_CLIENT
#define PROTOCORE_WORKER_TASK_STACK 40960
#else
#define PROTOCORE_WORKER_TASK_STACK 32768
#endif
#elif PROTOCORE_SSH_ANY
#define PROTOCORE_WORKER_TASK_STACK 12288
// TLS 1.3 over TCP runs the X25519MLKEM768 hybrid on the worker. ML-KEM-768 needs the floor of 16 KB.
#elif PROTOCORE_ENABLE_PQC_KEX && defined(PROTOCORE_ENABLE_TLS) && PROTOCORE_ENABLE_TLS
#define PROTOCORE_WORKER_TASK_STACK 16384
#else
#define PROTOCORE_WORKER_TASK_STACK 8192
#endif
#endif

/**
 * @brief Minimum worker-task stack (bytes) for a build with an RSA-2048 verifier (OIDC / SSH).
 *
 * 8 KB holds the RSA-2048 verify and the rest of the request call chain. Change it
 * only for an advanced build that moves every RSA verify onto a dedicated task with a larger stack. Then the worker
 * never runs one. If not, keep the default.
 */
#ifndef PROTOCORE_WORKER_STACK_RSA_MIN
#define PROTOCORE_WORKER_STACK_RSA_MIN 8192
#endif

/**
 * @brief Minimum worker-task stack (bytes) for a build with SSH.
 *
 * SSH can negotiate curve25519-sha256 + ssh-ed25519, and their software field arithmetic peaks at ~10.5 KB of worker
 * stack. 12 KB leaves ~1.8 KB of margin for the rest of the handshake call chain, near the margin of the RSA floor. If
 * you extend the handshake, raise both this and ::PROTOCORE_WORKER_TASK_STACK. On a very tight build, you can force
 * only RSA/DH (ssh_kex_set_prefer_rsa). But the server still advertises the modern suite, and a modern-only client
 * still uses it.
 */
#ifndef PROTOCORE_WORKER_STACK_CURVE_MIN
#define PROTOCORE_WORKER_STACK_CURVE_MIN 12288
#endif

/** @brief FreeRTOS priority for each server worker task (ESP32). */
#ifndef PROTOCORE_WORKER_TASK_PRIORITY
#define PROTOCORE_WORKER_TASK_PRIORITY 5
#endif

/**
 * @brief Core that worker 0 pins to (ESP32). Worker k pins to (PROTOCORE_WORKER_CORE
 * + k) % portNUM_PROCESSORS. Default 1 (APP_CPU). Thus Core 0 stays free for the
 * WiFi driver and the stack task, and the loop() of the user moves off it.
 */
#ifndef PROTOCORE_WORKER_CORE
#define PROTOCORE_WORKER_CORE 1
#endif

/**
 * @brief Depth of each worker's deferred-callback queue.
 *
 * App code on loop() or on another task gives work to the worker that owns a connection, through
 * Session.workers->defer() / protocore_defer_slot(). The worker runs it in its own single-thread context. Thus an async
 * push (ws_send / protocore_sse_send from a timer) has no race. Each worker has one queue of this depth, and each entry
 * is a {fn, arg} pair of ~8 bytes.
 */
#ifndef PROTOCORE_DEFER_QUEUE_DEPTH
#define PROTOCORE_DEFER_QUEUE_DEPTH 8
#endif

/**
 * @brief Idle-sweep timeout, in FreeRTOS ticks, that a worker blocks between
 *        service iterations when no events are pending.
 *
 * The worker does not poll in a free loop. It blocks on a task notification, and a producer wakes it when work arrives.
 * A producer is a new connection event or a deferred submission. Thus event latency does not depend on this value. The
 * block still times out after this many ticks. Thus the idle timeout sweep (check_timeouts) continues to remove stale
 * connections when nothing is in flight.
 *
 * Default 1, which is 1 tick at the Arduino 1 kHz FreeRTOS config. Events wake the worker immediately. Thus a higher
 * value lowers idle wakeups (CPU/power on a battery device), WITHOUT a latency penalty. For example, 100 gives a ~10 Hz
 * idle sweep, still far below any connection timeout. The internal time base stays 1000 Hz for each value (see
 * server/clock/clock.h).
 */
#ifndef PROTOCORE_WORKER_POLL_TICKS
#define PROTOCORE_WORKER_POLL_TICKS 1
#endif

// ---------------------------------------------------------------------------
// Preempting work queue (PROTOCORE_ENABLE_PREEMPT_QUEUE) - v5 real-time ingest
// ---------------------------------------------------------------------------
//
// Fixed-capacity queues, and each one feeds one core-pinned task. A producer posts a fixed-size item, from a task or an
// ISR, and the scheduler preempts directly to the task. Each lane has a name. The app gets one USER lane. The internal
// DMA, forward and device-access lanes run at a higher priority, and thus internal ingest always preempts user work.
//
// Queue storage is static (zero heap). Thus the depth and the item size are compile-time, and a task gets its stack
// only when its lane starts. The no-lane protocore_pq_* API drives the USER lane. See preempt_queue.h.

/** @brief Capacity of the preempting queue in items (static-allocated). */
#ifndef PROTOCORE_PQ_DEPTH
#define PROTOCORE_PQ_DEPTH 16
#endif

/** @brief Bytes per preempting-queue item (the posted item must fit). */
#ifndef PROTOCORE_PQ_ITEM_SIZE
#define PROTOCORE_PQ_ITEM_SIZE 32
#endif

/** @brief Stack (bytes) for each task of the preempt queue (ESP32). */
#ifndef PROTOCORE_PQ_STACK
#define PROTOCORE_PQ_STACK 4096
#endif

/**
 * @brief Base FreeRTOS priority for the internal preempt lanes (DMA / forward / device access). They run at this and
 *        just above. Thus internal ingest preempts the user lane. Keep it above the priority of the user lane, and
 *        below the stack task and the WiFi tasks. Thus the network tasks always get CPU time. See preempt_queue.h.
 */
#ifndef PROTOCORE_PQ_INTERNAL_PRIORITY
#define PROTOCORE_PQ_INTERNAL_PRIORITY 8
#endif

// ---------------------------------------------------------------------------
// DMA peripheral ingest / egress (PROTOCORE_ENABLE_DMA) - v5 hardware ingest
// ---------------------------------------------------------------------------
//
// Move peripheral bytes (UART / I2C / SPI) between the wire and a static buffer, with the CPU free during the transfer.
// A DMA-complete event carries the bytes to a user callback. That callback usually posts a descriptor into the preempt
// work queue (PROTOCORE_ENABLE_PREEMPT_QUEUE). Thus the heavy work runs off the ISR.
//
// RX has two buffers (ping-pong): the step gives the complete buffer up while the DMA engine fills the other. Storage
// is static (zero heap), and the channel count and buffer size are compile-time. See mmgr/dma.h.
//
// PROTOCORE_DMA_SIMULATE routes the transfers through an in-memory ingress/egress simulator. It feeds bytes in,
// captures bytes out, and has an optional TX->RX loopback. Thus the whole pipeline runs with no physical loopback wire.
// It runs on the host test bench, and with the flag set, on the device itself. It is the shipped, tested engine. A real
// silicon backend plugs into mmgr_praet_hw_* when PROTOCORE_DMA_SIMULATE=0.

/** @brief Number of DMA channels (static-allocated; each is one peripheral link). */
#ifndef PROTOCORE_DMA_CHANNELS
#define PROTOCORE_DMA_CHANNELS 2
#endif

/** @brief Bytes in each DMA transfer buffer. RX has two buffers of this size. */
#ifndef PROTOCORE_DMA_BUF_SIZE
#define PROTOCORE_DMA_BUF_SIZE 256
#endif

/**
 * @brief HttpRoute DMA transfers through the ingress/egress simulator (default on).
 *        Set to 0 to drive real silicon via the mmgr_praet_hw_* backend hooks.
 */

// ---------------------------------------------------------------------------
// Trace capture: pre/post-trigger window assembler (PROTOCORE_ENABLE_TRACE_CAPTURE)
// ---------------------------------------------------------------------------
//
// It is downstream of PROTOCORE_ENABLE_DMA, or of another sample source, on a high-rate acquisition front end. The
// front end calls protocore_tc_feed() with each batch of new samples. A pre-trigger ring runs continuously, and always
// holds the most recent samples. The call protocore_tc_trigger() freezes that ring as the pre-trigger half of a window,
// and the next samples fill the post-trigger half. Thus the window spans the trigger instant, as the
// pretrigger/posttrigger split of a benchtop oscilloscope does.
//
// One capture in flight at a time, fail-closed. Storage is static (zero heap). The sum of the pretrigger and
// posttrigger sample counts must fit PROTOCORE_TC_MAX_WINDOW_SAMPLES. See `server/signaling/trace_capture.h`.

/** @brief Max samples a window may hold (pretrigger_samples + posttrigger_samples), static-allocated. */
#ifndef PROTOCORE_TC_MAX_WINDOW_SAMPLES
#define PROTOCORE_TC_MAX_WINDOW_SAMPLES 4096
#endif

// ---------------------------------------------------------------------------
// AD9238 SPI configuration-port codec (PROTOCORE_ENABLE_AD9238)
// ---------------------------------------------------------------------------
//
// A pure codec for the low-speed SPI CONFIGURATION port of the AD9238 dual ADC: power-down, output format, output test
// patterns and offset trim. It is NOT for the parallel sample-data bus, because an MCU cannot read it at the sample
// rates of this part. See server/peripherals/ad9238/ad9238.h for the hardware-verification caveat. The per-register bit
// fields come from the datasheet, and no test on physical silicon confirms them yet.

// ---------------------------------------------------------------------------
// Interface forwarding plane (PROTOCORE_ENABLE_FORWARD) - v5 hardware ingest
// ---------------------------------------------------------------------------
//
// A forward plane over the ingest pipeline. Register interfaces (Wi-Fi STA / AP, Ethernet, a peripheral bus, a radio),
// each with an egress send callback. Then add allow / deny rules for each pair, with an optional rate cap.
//
// A frame that arrives on one interface goes to every allowed destination. Set Forward.src_if and Forward.frame.data /
// .len, and then call Forward.ingress, usually from a DMA-complete event on the FORWARD lane. Thus the device bridges
// and routes between its interfaces, and is not only an end point of traffic. Forward.n reports how many next hops the
// frame reached.
//
// Default-deny and fail-closed: a full destination or an exceeded rate cap drops, and never blocks. Static tables (zero
// heap). See network_drivers/network/forward/forward.h.

/** @brief Interfaces layer 1 can carry: wifi station and softAP, ethernet, a bridged bus, a radio.
 *  The registry is L1's because an interface is a physical thing; the forwarding plane reads it. */
#ifndef PROTOCORE_PHY_MAX_IFACES
#define PROTOCORE_PHY_MAX_IFACES 4
#endif

/** @brief Max forwarding rules (src -> dst allow/deny + rate cap; static-allocated). */
#ifndef PROTOCORE_FWD_MAX_RULES
#define PROTOCORE_FWD_MAX_RULES 8
#endif

/** @brief Max ingress access-control entries (byte-pattern permit/deny; static). */
#ifndef PROTOCORE_FWD_MAX_ACL
#define PROTOCORE_FWD_MAX_ACL 8
#endif

/** @brief Bytes an ACL entry can match (its pattern / mask length). */
#ifndef PROTOCORE_FWD_ACL_PATLEN
#define PROTOCORE_FWD_ACL_PATLEN 4
#endif

/** @brief Max policy routes (byte-pattern -> egress interface; static). Policy routes take
 *         precedence over the src->dst rules. Thus tagged traffic leaves a chosen interface. */
#ifndef PROTOCORE_FWD_MAX_ROUTES
#define PROTOCORE_FWD_MAX_ROUTES 8
#endif

/** @brief Build-time toggle for the inspection hook of the forward path (default off, for cost +
 *         privacy). When 1, Forward.inspect.fn + Forward.set_inspector install a runtime callback.
 *         That callback observes or filters each ingress frame before the forward. When 0, the
 *         build has no hook and no call site. Runtime toggle: register or clear (null) the
 *         inspector. */
#ifndef PROTOCORE_FWD_INSPECT
#define PROTOCORE_FWD_INSPECT 0
#endif

// ---------------------------------------------------------------------------
// Radio / wireless gateway (PROTOCORE_ENABLE_GATEWAY) - v5 southbound-to-northbound bridge
// ---------------------------------------------------------------------------
//
// The generic gateway pattern. A southbound radio (LoRa / nRF24 / Zigbee / ..., over SPI / I2C / UART) is a "port". A
// frame that it receives goes through the data-ready ISR, DMA, the FORWARD lane and a per-radio codec to
// protocore_gateway_uplink(). That call wraps it with its source node address, port and RSSI. It then publishes it
// northbound through the uplink callback, which you wire to MQTT / HTTP / WebSocket / UDP.
//
// A northbound command goes the other way, through protocore_gateway_downlink() to the transmit callback of the port.
// The radio TX and the northbound publish are callbacks, the seam for a real radio driver or protocol binding. Thus the
// bridge has tests on the host and on the device with no radio. Static tables (zero heap). See
// server/net/gateway/gateway.h.

/** @brief Max southbound gateway ports (radios / buses; static-allocated). */
#ifndef PROTOCORE_GW_MAX_PORTS
#define PROTOCORE_GW_MAX_PORTS 4
#endif

/** @brief Default northbound topic prefix (overridable at runtime via protocore_gateway_set_topic_prefix). */
#ifndef PROTOCORE_GW_DEFAULT_PREFIX
#define PROTOCORE_GW_DEFAULT_PREFIX "gw"
#endif

// ---------------------------------------------------------------------------
// LoRa radio (PROTOCORE_ENABLE_LORA) - Semtech SX127x / RFM95-96 codec + driver
// ---------------------------------------------------------------------------
//
// A per-radio codec + driver that plugs into the gateway (PROTOCORE_ENABLE_GATEWAY). It has the codec of the
// RadioHead-compatible 4-byte frame header (to / from / id / flags). It also has an SX127x register driver over a
// register-access bus from the caller. Thus the integration owns the SPI + chip-select wiring, and a mock bus tests the
// register protocol on the host.
//
// Bridge received frames northbound with protocore_gateway_uplink(). A check of the real RF link needs the module. See
// services/radio/lora/lora.h.

/** @brief Max LoRa payload bytes (SX127x FIFO is 256; RadioHead uses 251 + 4 header). */
#ifndef PROTOCORE_LORA_MAX_PAYLOAD
#define PROTOCORE_LORA_MAX_PAYLOAD 251
#endif

// ---------------------------------------------------------------------------
// nRF24 radio (PROTOCORE_ENABLE_NRF24) - Nordic nRF24L01+ 2.4 GHz driver
// ---------------------------------------------------------------------------
//
// A radio driver that plugs into the gateway (PROTOCORE_ENABLE_GATEWAY). The nRF24L01+ speaks an SPI command protocol
// (not plain register r/w) and needs a separate CE pin. Thus the driver runs over a caller-supplied SPI transfer + CE
// bus (nrf_bus). Its hardware pipes mean that the "source address" of a received frame is the pipe number, with no
// header in the payload. Thus there is no separate codec. Bridge received payloads northbound with
// protocore_gateway_uplink(port, pipe, ...).
//
// A check of the RF link needs the module. See services/radio/nrf24/nrf24.h.

/** @brief nRF24 fixed payload width in bytes (1..32; the chip's static payload size). */
#ifndef PROTOCORE_NRF24_PAYLOAD
#define PROTOCORE_NRF24_PAYLOAD 32
#endif

// ---------------------------------------------------------------------------
// EnOcean ESP3 (PROTOCORE_ENABLE_ENOCEAN) - serial codec for the 868 MHz energy-harvest radio
// ---------------------------------------------------------------------------
//
// A UART telegram codec for ESP3 (EnOcean Serial Protocol 3), the frame format of USB/serial EnOcean gateways (TCM 310
// / USB 300). A telegram has sync 0x55 and a 4-byte header (data length, optional length, packet type) with a CRC8.
// Then it has the data and the optional data, with a second CRC8.
//
// The call protocore_esp3_parse() frames one telegram out of a byte stream, and verifies both CRCs. The call
// protocore_esp3_build() assembles one. Pure: it has no UART code, and you feed it the serial bytes. Thus it has full
// tests on the host. See services/radio/enocean/enocean.h.

/** @brief Reject an ESP3 telegram whose declared data length exceeds this (framing sanity). */
#ifndef PROTOCORE_ENOCEAN_MAX_DATA
#define PROTOCORE_ENOCEAN_MAX_DATA 512
#endif

// ---------------------------------------------------------------------------
// PN532 NFC (PROTOCORE_ENABLE_PN532) - NXP PN532 NFC/RFID controller frame codec
// ---------------------------------------------------------------------------
//
// The NXP PN532 (I2C / SPI / HSU) command-frame protocol - a tag read/write bridged to an HTTP / MQTT event. The host
// drives the chip with "normal information frames": 00 00 FF | LEN | LCS | TFI | PData | DCS | 00. They have a length
// checksum and a data checksum. There is also a 6-byte ACK frame. protocore_pn532_build_frame() /
// protocore_pn532_parse_frame() assemble and verify those frames (the per-command PData is the application's), and
// protocore_pn532_is_ack() detects the ACK. Pure - you carry the frame bytes over your I2C / SPI / UART - so it is
// fully host-testable. See server/peripherals/pn532/pn532.h.

/** @brief Reject a PN532 normal frame whose declared length exceeds this (framing sanity). */
#ifndef PROTOCORE_PN532_MAX_DATA
#define PROTOCORE_PN532_MAX_DATA 254
#endif

// ---------------------------------------------------------------------------
// Sigfox (PROTOCORE_ENABLE_SIGFOX) - Wisol / Murata Sigfox modem AT-command codec
// ---------------------------------------------------------------------------
//
// Tiny low-power uplinks over the Sigfox 0G network. The host drives a Wisol / Murata Sigfox modem with AT commands
// over UART. The call protocore_sigfox_build_uplink() formats an `AT$SF=<hex>` frame for a <= 12-byte payload, and
// protocore_sigfox_parse_response() classifies the modem's reply (OK / ERROR / still pending). Pure text-command codec:
// you carry it over your UART. Thus it has full tests on the host. See services/radio/sigfox/sigfox.h.

/** @brief Maximum Sigfox uplink payload (the network caps a message at 12 bytes). */
#ifndef PROTOCORE_SIGFOX_MAX_PAYLOAD
#define PROTOCORE_SIGFOX_MAX_PAYLOAD 12
#endif

// ---------------------------------------------------------------------------
// Z-Wave (PROTOCORE_ENABLE_ZWAVE) - Silicon Labs Z-Wave Serial API frame codec
// ---------------------------------------------------------------------------
//
// The host-side Serial API of a Silicon Labs 500 / 700-series Z-Wave controller over UART: a Z-Wave mesh bridged to the
// web. Data frames are SOF (0x01) | LEN | Type | Command | Data | Checksum. The checksum is 0xFF, XOR-folded over
// LEN..last-data. Single-byte ACK (0x06) / NAK (0x15) / CAN (0x18) frames control their flow.
// protocore_zwave_build_frame() / protocore_zwave_parse_frame() assemble and verify a data frame; the per-command
// payload is the application's. Pure - you carry the bytes over your UART - so it is fully host-testable. See
// services/radio/zwave/zwave.h.

/** @brief Reject a Z-Wave frame whose declared length exceeds this data cap (sanity). */
#ifndef PROTOCORE_ZWAVE_MAX_DATA
#define PROTOCORE_ZWAVE_MAX_DATA 64
#endif

// ---------------------------------------------------------------------------
// Zigbee (PROTOCORE_ENABLE_ZIGBEE) - Silicon Labs EZSP / ASH serial framing codec
// ---------------------------------------------------------------------------
//
// The ASH (Asynchronous Serial Host) data-link layer, which carries EZSP frames to a Silicon Labs EmberZNet NCP over
// UART. Thus a Zigbee network has a bridge to the web. ASH delimits frames with a Flag byte (0x7E). It byte-stuffs the
// reserved control bytes. It protects each frame with a CRC-16/CCITT.
//
// The call protocore_ash_frame_encode() wraps a control byte + payload into a stuffed frame with a CRC. The call
// protocore_ash_frame_decode() removes the stuffs and verifies the CRC. The application owns the EZSP command payload
// of the frame (version, stack status, a received APS message, ...). Pure: you carry the bytes over your UART. Thus it
// has full tests on the host. See services/radio/zigbee/zigbee.h.

/** @brief Max ASH payload bytes (an EZSP frame; the ASH data field caps near 128). */
#ifndef PROTOCORE_ZIGBEE_MAX_DATA
#define PROTOCORE_ZIGBEE_MAX_DATA 128
#endif

// ---------------------------------------------------------------------------
// Thread (PROTOCORE_ENABLE_THREAD) - OpenThread spinel over HDLC-lite framing codec
// ---------------------------------------------------------------------------
//
// The HDLC-lite frame format that carries spinel frames to an OpenThread radio co-processor (RCP: an nRF52840 / EFR32)
// over UART. Thus an 802.15.4 / Thread mesh has a bridge to IP and the web. HDLC-lite wraps each spinel frame. It
// appends an FCS (CRC-16/X-25), and byte-stuffs the reserved bytes. A Flag byte (0x7E) ends the frame.
//
// The calls protocore_spinel_frame_encode() / protocore_spinel_frame_decode() do the frame format + FCS. The
// application owns the spinel command inside, such as a property get/set/insert or a stream frame. Pure: you carry the
// bytes over your UART. Thus it has full tests on the host. See services/radio/thread/thread.h.

/** @brief Max spinel payload bytes carried in one HDLC-lite frame. */
#ifndef PROTOCORE_THREAD_MAX_DATA
#define PROTOCORE_THREAD_MAX_DATA 256
#endif

// ---------------------------------------------------------------------------
// Wired Ethernet PHY (PROTOCORE_ENABLE_ETHERNET) - run the server over an RMII PHY
// ---------------------------------------------------------------------------
//
// Bring up a wired Ethernet link (an RMII PHY: LAN8720 / TLK110 / RTL8201 / DP83848) so the server runs over Ethernet
// instead of (or alongside) Wi-Fi. Physical.eth_init is a thin wrapper over the Arduino ETH library. The PHY pins, type
// and clock come from the standard ETH_PHY_* build flags for your board (see example Ethernet).
//
// The egress report (Physical.egress -> Physical.if_kind == PROTOCORE_IF_ETH) and the per-route interface classifier
// already handle a wired route. Thus, when the link has an IP, the server accepts on it with no other change. Default
// off: zero cost, and the build does not link the ETH library. ESP32-only.

// W5500 SPI Ethernet (arduino-esp32 3.x only). Set PROTOCORE_ETH_W5500=1 to select the SPI PHY over the RMII default;
// the pins below are the ESP32-S3-DevKitC wiring (HSPI / SPI3). The 2.x ETH library has no W5500. Thus, on an older
// core, Physical.eth_init uses the RMII ETH.begin().
#ifndef PROTOCORE_ETH_W5500
#define PROTOCORE_ETH_W5500 0
#endif
#ifndef PROTOCORE_ETH_W5500_CS
#define PROTOCORE_ETH_W5500_CS 7 ///< chip select
#endif
#ifndef PROTOCORE_ETH_W5500_RST
#define PROTOCORE_ETH_W5500_RST 6 ///< reset
#endif
#ifndef PROTOCORE_ETH_W5500_INT
#define PROTOCORE_ETH_W5500_INT 5 ///< interrupt
#endif
#ifndef PROTOCORE_ETH_W5500_SCK
#define PROTOCORE_ETH_W5500_SCK 12 ///< HSPI clock (S3-DevKitC default)
#endif
#ifndef PROTOCORE_ETH_W5500_MISO
#define PROTOCORE_ETH_W5500_MISO 13 ///< HSPI MISO (S3-DevKitC default)
#endif
#ifndef PROTOCORE_ETH_W5500_MOSI
#define PROTOCORE_ETH_W5500_MOSI 11 ///< HSPI MOSI (S3-DevKitC default)
#endif
// W5500 SPI clock in MHz. The W5500 datasheet allows up to 33.3 MHz; 20 is the arduino-esp32 default and
// a safe value for breadboard jumper wiring. Higher clocks raise throughput (the link is SPI-bound, not
// PHY-bound) but need clean, short wiring - marginal signal integrity at high MHz corrupts frames.
#ifndef PROTOCORE_ETH_W5500_SPI_MHZ
#define PROTOCORE_ETH_W5500_SPI_MHZ 20 ///< W5500 SPI clock (MHz); raise for throughput on clean wiring
#endif

// The feature, service and codec knobs are at the END of config/features/feature_en_error.h, in the section "Feature
// knobs (grouped and gated by feature)". There, each PROTOCORE_ENABLE_* flag already has its value. Thus each group can
// gate on its own feature.

/** @brief Maximum HTTP headers stored per request. */
#ifndef MAX_HEADERS
#define MAX_HEADERS 8
#endif

/** @brief Maximum URL path length, with the leading `/`. */
#ifndef MAX_PATH_LEN
#define MAX_PATH_LEN 64
#endif

/**
 * @brief Maximum header field-name length (e.g. `"Content-Type"`).
 *
 * Must accommodate the longest header name the app needs to read by key. Standard names reach 30+ chars
 * (`Sec-WebSocket-Extensions` = 24, `Access-Control-Request-Headers` = 30). Thus the default leaves margin. The parser
 * truncates an over-long key, and does not reject it.
 */
#ifndef MAX_KEY_LEN
#define MAX_KEY_LEN 32
#endif

/** @brief Maximum header field-value length. */
#ifndef MAX_VAL_LEN
#define MAX_VAL_LEN 48
#endif

/** @brief Maximum raw length of the query (all text after `?`). */
#ifndef MAX_QUERY_LEN
#define MAX_QUERY_LEN 128
#endif

/** @brief Maximum number of parsed query parameters. */
#ifndef MAX_QUERY_PARAMS
#define MAX_QUERY_PARAMS 8
#endif

/** @brief Maximum number of `:name` path parameters captured per route match. */
#ifndef MAX_PATH_PARAMS
#define MAX_PATH_PARAMS 4
#endif

/**
 * @brief Capacity for the full `Authorization` header value (Digest auth).
 *
 * A Digest `Authorization` header (username, `realm`, nonce, uri, response, qop, nc, cnonce) is far longer than
 * MAX_VAL_LEN. Thus, with PROTOCORE_ENABLE_AUTH on, the parser captures it whole into a dedicated per-request buffer.
 */
#ifndef DIGEST_AUTH_HDR_MAX
#define DIGEST_AUTH_HDR_MAX 384
#endif

/**
 * @brief Lifetime of a Digest `nonce`, in milliseconds (default 5 minutes).
 *
 * The server makes a stateless, keyed nonce with a timestamp (RFC 7616 3.3), and not a fixed one. Each challenge
 * carries the issue time and a MAC over the server secret. Thus the server needs no per-nonce table.
 *
 * The server treats a client `Authorization` whose nonce is older than this window as @c stale. It checks the
 * credentials again. If they are correct, the server sends a new challenge with `stale=true`, and the client tries
 * again with no prompt. This bounds the time in which an attacker can replay a captured Digest response, with no
 * server-side state. The worker model shares nothing, and it cannot hold such state safely.
 */
#ifndef PROTOCORE_DIGEST_NONCE_LIFETIME_MS
#define PROTOCORE_DIGEST_NONCE_LIFETIME_MS (5u * 60u * 1000u)
#endif

/** @brief Maximum query-parameter key length. */
#ifndef QUERY_KEY_LEN
#define QUERY_KEY_LEN 24
#endif

/** @brief Maximum query-parameter value length. */
#ifndef QUERY_VAL_LEN
#define QUERY_VAL_LEN 48
#endif

/**
 * @brief Maximum request body bytes stored in `HttpReq::body`.
 *
 * Bodies larger than this trigger a 413 Payload Too Large response - the parser detects the overflow via
 * `Content-Length` before any body bytes arrive. Thus the server reads and stores no data for an oversized request.
 */
#ifndef BODY_BUF_SIZE
#define BODY_BUF_SIZE 256
#endif

/** @brief Maximum simultaneously registered routes. */
#ifndef MAX_ROUTES
#define MAX_ROUTES 16
#endif

/**
 * @brief Maximum globally-registered middleware functions.
 *
 * The middleware chain is a fixed array of function pointers run in
 * registration order before a request reaches its route handler (see
 * use()). Costs MAX_MIDDLEWARE pointers of BSS; an empty chain
 * adds no per-request work.
 */
#ifndef MAX_MIDDLEWARE
#define MAX_MIDDLEWARE 4
#endif

/**
 * @brief Per-chunk staging buffer for send_chunked()'s ChunkSource (max bytes a
 *        source produces per call, hence the largest single chunk on the wire).
 *
 * It is on the worker stack only while the pump frames a chunk, and has no persistent RAM cost. The pump asks the
 * source for at most this many bytes, or fewer when the send window is smaller. Thus it bounds the chunk size, and not
 * the total body.
 *
 * Sized to one TCP segment (~MSS): the pump frames + sends each chunk in a single
 * stack-task round-trip (~23 us on-device). Thus a bigger chunk = fewer round-trips per
 * byte. 1440 keeps the framed chunk within one segment. Raise it (up to the send window)
 * to cut the round-trip count further on a fast transport (e.g. Ethernet), at more stack.
 */
#ifndef CHUNK_BUF_SIZE
#define CHUNK_BUF_SIZE 1440
#endif

/**
 * @brief Maximum object/array depth for the JsonWriter (see json.h).
 *
 * Bounds the per-level comma stack of the writer (one bool for each level). A begin_object()/begin_array() beyond this
 * fails the writer, and does not overflow. No heap. The writer object holds ~JSON_MAX_DEPTH bytes of stack.
 */
#ifndef JSON_MAX_DEPTH
#define JSON_MAX_DEPTH 8
#endif

/**
 * @brief Step budget for the regex route matcher (see on_regex()).
 *
 * The matcher is a bounded backtracker. It counts match steps, and fails closed (no match) when it uses all of this
 * budget. Thus a pathological pattern can never backtrack unboundedly. Keeps regex routing deterministic. Routing
 * patterns hit only a handful of steps; the default leaves wide margin.
 */
#ifndef RE_MAX_STEPS
#define RE_MAX_STEPS 2000
#endif

// ---------------------------------------------------------------------------
// WebSocket sizing constants
// ---------------------------------------------------------------------------

/**
 * @brief Maximum simultaneous WebSocket connections.
 *
 * Each connection uses one TCP connection from MAX_CONNS, and one entry in ws_pool[]. MAX_WS_CONNS + MAX_SSE_CONNS must
 * not exceed MAX_CONNS.
 */
#ifndef MAX_WS_CONNS
#define MAX_WS_CONNS 2
#endif

/**
 * @brief Maximum WebSocket frame payload in bytes.
 *
 * The server rejects a frame larger than this with Close code 1009 (Message Too Big). The server does not support
 * fragmented messages, and each message must fit in one frame.
 */
#ifndef WS_FRAME_SIZE
#define WS_FRAME_SIZE 512
#endif

/**
 * @brief Largest outbound payload permessage-deflate will compress, in bytes.
 *
 * The compressor borrows `len + len/8 + 16` from the scratch arena. Thus, with no bound on the outbound length, the
 * arena has no worst case. `Ws.frame.len` is a `uint16_t`. WS_FRAME_SIZE bounds only the *inbound* reassembled message.
 * PROTOCORE_WS_FRAG_SIZE is off by default, and it is also a runtime setter. Thus neither bounds it.
 *
 * This is that bound, and it makes PROTOCORE_PLAIN_WORK_WS_SEND a compile-time constant.
 *
 * The server still sends a larger message, with no compression, and the per-message RSV1 flag makes that legal. That is
 * a choice, and not the result of an allocation failure. A higher value costs arena: the term grows by about 1.125x the
 * increase.
 */
#ifndef PROTOCORE_WS_DEFLATE_MAX
#define PROTOCORE_WS_DEFLATE_MAX WS_FRAME_SIZE
#endif

// ---------------------------------------------------------------------------
// Server-Sent Events sizing constants
// ---------------------------------------------------------------------------

/**
 * @brief Maximum simultaneous SSE connections.
 *
 * Each connection uses one TCP connection from MAX_CONNS, and one entry in protocore_sse_pool[]. MAX_WS_CONNS +
 * MAX_SSE_CONNS must not exceed MAX_CONNS.
 */
#ifndef MAX_SSE_CONNS
#define MAX_SSE_CONNS 2
#endif

/**
 * @brief Output buffer size in bytes for a single SSE event.
 *
 * An event larger than this is silently truncated. The buffer holds the formatted `data: ...\n\n` line before
 * protocore_net_write() gets it.
 */
#ifndef SSE_BUF_SIZE
#define SSE_BUF_SIZE 256
#endif

// ---------------------------------------------------------------------------
// Size constants of the static file server
// ---------------------------------------------------------------------------

/**
 * @brief Bytes read from the filesystem and passed to protocore_net_write() per loop().
 *
 * Each read+send is one stack-task round-trip (~23 us on-device). Thus a larger chunk = fewer round-trips per byte
 * (better throughput on a fast transport), at more peak stack. It must be <= RX_BUF_SIZE, or the TCP send window
 * stalls. 1024 follows the default RX_BUF_SIZE. Lower it (e.g. -DFILE_CHUNK_SIZE=512) on a stack-constrained target.
 */
#ifndef FILE_CHUNK_SIZE
#define FILE_CHUNK_SIZE 1024
#endif

// ---------------------------------------------------------------------------
// Basic Auth sizing constants
// ---------------------------------------------------------------------------

/**
 * @brief Maximum username or password length for HTTP Basic Authentication.
 *
 * Both the username and the password must fit in this many bytes, with the null terminator. Longer credentials are
 * silently rejected with 401.
 */
#ifndef MAX_AUTH_LEN
#define MAX_AUTH_LEN 32
#endif

// ---------------------------------------------------------------------------
// MultipartBody form-data sizing constants
// ---------------------------------------------------------------------------

/**
 * @brief Maximum simultaneously parsed multipart parts per request.
 *
 * Parts beyond this limit are silently ignored. A typical upload form
 * has 1-4 fields; increase this for forms with more.
 */
#ifndef MAX_MULTIPART_PARTS
#define MAX_MULTIPART_PARTS 4
#endif

/**
 * @brief Maximum MIME boundary length (RFC 2046 allows up to 70 characters).
 */
#ifndef MAX_BOUNDARY_LEN
#define MAX_BOUNDARY_LEN 72
#endif

// ---------------------------------------------------------------------------
// Event queue depth
// ---------------------------------------------------------------------------

/**
 * @brief Depth of the FreeRTOS event queue shared between the callbacks of the stack task and
 *        the main-loop task.
 *
 * Each entry holds one TcpEvt (8 bytes). The queue is the only heap allocation the library makes at begin() time:
 *
 * @code{.c}
 *   heap = sizeof(StaticQueue_t) + EVT_QUEUE_DEPTH * sizeof(TcpEvt)
 * @endcode
 *
 * Must be large enough to absorb a burst of MAX_CONNS * 4 events without
 * blocking the stack task. So it tracks MAX_CONNS automatically (a raised
 * MAX_CONNS never trips the EVT_QUEUE_DEPTH >= MAX_CONNS * 4 guard below).
 */
#ifndef EVT_QUEUE_DEPTH
#define EVT_QUEUE_DEPTH (MAX_CONNS * 4)
#endif

// ---------------------------------------------------------------------------
// Internal response buffer sizing constants
// ---------------------------------------------------------------------------

/**
 * @brief Stack buffer for HTTP response header lines in send() / send_empty() /
 *        send_unauth() / serve_file().
 *
 * Must be large enough to hold the status line, Content-Type, Content-Length,
 * Connection, and any CORS headers. The CORS block alone can reach
 * CORS_HDR_BUF_SIZE bytes. Thus this value should be at least
 * CORS_HDR_BUF_SIZE + 96.
 */
#ifndef RESP_HDR_BUF_SIZE
#define RESP_HDR_BUF_SIZE 768
#endif

/**
 * @brief Per-connection buffer for app-supplied custom response headers and
 *        cookies.
 *
 * Filled by proto_add_response_header() / set_cookie() and injected into send() /
 * send_empty() / redirect() the same way the CORS block is. RESP_HDR_BUF_SIZE
 * must be large enough to hold the status line plus the CORS block plus this
 * block (see the assert below).
 */
#ifndef EXTRA_HDR_BUF_SIZE
#define EXTRA_HDR_BUF_SIZE 256
#endif

/**
 * @brief Stack buffer for the HTTP 101 Switching Protocols response sent during
 *        the WebSocket handshake.
 *
 * Must hold: status line + Upgrade + Connection + Sec-WebSocket-Accept (28
 * base64 chars) + CRLF pairs. Minimum is ~120 bytes; default leaves margin.
 */
#ifndef WS_HDR_BUF_SIZE
#define WS_HDR_BUF_SIZE 256
#endif

/**
 * @brief Size of the pre-built CORS header block stored in PC.
 *
 * Built once by set_cors() and injected into every response. Must hold
 * Access-Control-Allow-Origin, Access-Control-Allow-Methods, and
 * Access-Control-Allow-Headers lines for the configured origin.
 */
#ifndef CORS_HDR_BUF_SIZE
#define CORS_HDR_BUF_SIZE 192
#endif

/**
 * @brief Size of the optional Cache-Control header line stored in PC.
 *
 * Built once by set_cache_control() and injected into static-file responses
 * (serve_file / serve_static) beside the ETag. Holds "Cache-Control: <value>\r\n".
 */
#ifndef CACHE_CONTROL_BUF_SIZE
#define CACHE_CONTROL_BUF_SIZE 64
#endif

/**
 * @brief WebSocket outbound fragmentation size (RFC 6455 sec 5.4), in payload bytes. 0 = off.
 *
 * When >0, the server splits an outbound data message (text/binary) that is longer than this many payload bytes. It
 * sends WebSocket frames of this size, and not one large frame. The first frame has the opcode, and the RFC 7692 RSV1
 * bit for a compressed message. The rest are CONTINUATION, and the last has FIN.
 *
 * A value near the TCP MSS (e.g. 1400) keeps each frame within whole segments (MTU-aligned). Then a peer with a bounded
 * per-frame reassembly buffer can receive a message of any length. The runtime override is Ws.set_frag_size.
 * Compression applies to the whole message first, and the split then applies to the compressed bytes. Default 0 (one
 * frame for each message).
 */
#ifndef PROTOCORE_WS_FRAG_SIZE
#define PROTOCORE_WS_FRAG_SIZE 0
#endif

/** @brief Buffer (BSS) for a WebDAV 207 Multi-Status response, in bytes (see PROTOCORE_ENABLE_WEBDAV). */
#ifndef PROTOCORE_WEBDAV_BUF_SIZE
#define PROTOCORE_WEBDAV_BUF_SIZE 2048
#endif

/** @brief Maximum children listed in a WebDAV Depth-1 PROPFIND (bounds the response). */
#ifndef PROTOCORE_WEBDAV_MAX_ENTRIES
#define PROTOCORE_WEBDAV_MAX_ENTRIES 32
#endif

/**
 * @brief Deepest tree that a WebDAV DELETE / COPY walks before it refuses (see PROTOCORE_ENABLE_WEBDAV).
 *
 * The recursive walkers carry one path and one child name for each level. Thus this bound gives their work storage a
 * fixed size, and not a size that grows with the tree.
 */
#ifndef PROTOCORE_DAV_MAX_DEPTH
#define PROTOCORE_DAV_MAX_DEPTH 8
#endif

/** @brief Maximum properties echoed in a WebDAV PROPPATCH 207 response (bounds the response). */
#ifndef PROTOCORE_WEBDAV_MAX_PROPS
#define PROTOCORE_WEBDAV_MAX_PROPS 16
#endif

/**
 * @brief HTTP method-token buffer size (bytes, with the NUL).
 *
 * Its size fits the longest method that the server must recognize. That is 8 usually (OPTIONS). With WebDAV on, it
 * grows to fit the WebDAV methods (PROPPATCH is 9 chars).
 */
#ifndef PROTOCORE_METHOD_BUF_SIZE
#if PROTOCORE_ENABLE_WEBDAV
#define PROTOCORE_METHOD_BUF_SIZE 12
#else
#define PROTOCORE_METHOD_BUF_SIZE 8
#endif
#endif

/** @brief Max header lines parsed for each STOMP frame. The parser ignores the extra lines. */
#ifndef PROTOCORE_STOMP_MAX_HEADERS
#define PROTOCORE_STOMP_MAX_HEADERS 16
#endif

/** @brief 3964R block-body buffer size (built/received bytes: DLE-stuffed payload + DLE ETX + BCC). */
#ifndef PROTOCORE_SIMATIC_BLOCK_MAX
#define PROTOCORE_SIMATIC_BLOCK_MAX 256
#endif

/** @brief 3964R QVZ (Quittungsverzugszeit): handshake acknowledge-delay timeout, ms.
 *         Siemens AcknDelayTime, default 16#07D0. */
#ifndef PROTOCORE_SIMATIC_QVZ_MS
#define PROTOCORE_SIMATIC_QVZ_MS 2000
#endif

/** @brief 3964R ZVZ (Zeichenverzugszeit): inter-character timeout in the receipt of a block, ms.
 *         Siemens CharacterDelayTime, default 16#00DC. */
#ifndef PROTOCORE_SIMATIC_ZVZ_MS
#define PROTOCORE_SIMATIC_ZVZ_MS 220
#endif

/** @brief Max serialized size of one Sparkplug B metric submessage (stack temp, bytes). */
#ifndef PROTOCORE_SPB_METRIC_MAX
#define PROTOCORE_SPB_METRIC_MAX 256
#endif

/** @brief Number of Modbus coils (FC 1/5/15), single-bit R/W (BSS, bit-packed). */
#ifndef PROTOCORE_MODBUS_COILS
#define PROTOCORE_MODBUS_COILS 64
#endif

/** @brief Number of Modbus discrete inputs (FC 2), single-bit read-only (BSS, bit-packed). */
#ifndef PROTOCORE_MODBUS_DISCRETE_INPUTS
#define PROTOCORE_MODBUS_DISCRETE_INPUTS 64
#endif

/** @brief Number of Modbus holding registers (FC 3/6/16), 16-bit R/W (BSS). */
#ifndef PROTOCORE_MODBUS_HOLDING_REGS
#define PROTOCORE_MODBUS_HOLDING_REGS 64
#endif

/** @brief Number of Modbus input registers (FC 4), 16-bit read-only (BSS). */
#ifndef PROTOCORE_MODBUS_INPUT_REGS
#define PROTOCORE_MODBUS_INPUT_REGS 64
#endif

/** @brief The maximum number of TLS connections at the same time. */
#ifndef MAX_TLS_CONNS
#define MAX_TLS_CONNS 1
#endif

/**
 * @brief The ticket_lifetime of a session ticket in seconds, and the time between two ticket keys.
 *
 * A ticket opens under the current key or the key before it. Thus a ticket stays valid for at most
 * two periods, and the server refuses it when its lifetime ends.
 */
#ifndef PROTOCORE_TLS_TICKET_LIFETIME_S
#define PROTOCORE_TLS_TICKET_LIFETIME_S 86400u
#endif

/**
 * @brief The largest session ticket that a client keeps, in bytes (RFC 8446 sec 4.6.1).
 *
 * A ticket of this server takes 87 bytes. A client refuses a longer ticket from a peer, and the
 * connection then keeps no ticket.
 */
#ifndef PROTOCORE_TLS_TICKET_MAX
#define PROTOCORE_TLS_TICKET_MAX 256u
#endif

/** @brief Maximum length of a verified mTLS peer subject DN string (incl. NUL). */
#ifndef PROTOCORE_MTLS_SUBJECT_MAX
#define PROTOCORE_MTLS_SUBJECT_MAX 128
#endif

/** @brief Maximum extra variable-bindings (beyond sysUpTime/snmpTrapOID) in one notification. */
#ifndef PROTOCORE_SNMP_TRAP_MAX_VARBINDS
#define PROTOCORE_SNMP_TRAP_MAX_VARBINDS 8
#endif

/** @brief Static datagram buffer for an outbound SNMP notification, bytes. */
#ifndef PROTOCORE_SNMP_TRAP_BUF_SIZE
#define PROTOCORE_SNMP_TRAP_BUF_SIZE 1024
#endif

/** @brief Maximum sub-identifiers (arcs) in an SNMP object identifier. */
#ifndef SNMP_MAX_OID_LEN
#define SNMP_MAX_OID_LEN 32
#endif

/**
 * @brief Maximum registered MIB objects (the agent's fixed OID table).
 *
 * Each entry holds its OID, a value descriptor, and optional get/set callbacks (see
 * src/services/net/snmp/snmp_agent.h). The table is in BSS. The agent scans the entries linearly (small table), and you
 * can register them in any OID order.
 */
#ifndef SNMP_MAX_MIB_ENTRIES
#define SNMP_MAX_MIB_ENTRIES 16
#endif

/**
 * @brief Maximum variable bindings the agent will emit in one response.
 *
 * Bounds the GetBulk expansion and the per-request decode scratch. The agent clamps max-repetitions, and thus the
 * varbind count of a response never goes above this.
 */
#ifndef SNMP_MAX_VARBINDS
#define SNMP_MAX_VARBINDS 16
#endif

/**
 * @brief Static request/response datagram buffers for the SNMP UDP agent.
 *
 * Two buffers of this size live in BSS (one in, one out) - no heap. 484 is the
 * RFC 1157 minimum maximum message size; the default holds a one-frame UDP
 * payload so GetBulk walks fit without IP fragmentation.
 */
#ifndef SNMP_MSG_BUF_SIZE
#define SNMP_MSG_BUF_SIZE 1472
#endif

/** @brief Maximum length of the SNMP community name, with the null terminator. */
#ifndef SNMP_COMMUNITY_MAX
#define SNMP_COMMUNITY_MAX 32
#endif

/** @brief Default read-only community (overridable at runtime via SnmpAgent.community.ro + SnmpAgent.init).
 *  Deployments SHOULD change this from the RFC-1157 well-known "public" for anything but a closed
 *  network. */
#ifndef PROTOCORE_SNMP_DEFAULT_RO_COMMUNITY
#define PROTOCORE_SNMP_DEFAULT_RO_COMMUNITY "public"
#endif

/** @brief Maximum length of the SNMPv3 USM user name, with the null terminator. */
#ifndef SNMP_V3_USER_MAX
#define SNMP_V3_USER_MAX 32
#endif

/** @brief Maximum SNMPv3 authoritative engine-ID length in bytes (RFC 3411 allows 5..32). */
#ifndef SNMP_V3_ENGINEID_MAX
#define SNMP_V3_ENGINEID_MAX 32
#endif

// ---------------------------------------------------------------------------
// CoAP server sizing constants  (PROTOCORE_ENABLE_COAP must be 1)
// ---------------------------------------------------------------------------

/** @brief Maximum simultaneous CoAP observers (one entry for each observed resource of each client). */
#ifndef PROTOCORE_COAP_MAX_OBSERVERS
#define PROTOCORE_COAP_MAX_OBSERVERS 4
#endif

/**
 * @brief CoAP message de-duplication cache size (RFC 7252 sec 4.5). The server knows a Confirmable request that it
 *        already answered by its (source endpoint, Message-ID). It answers again with the cached response, and does NOT
 *        run the handler again. Thus a CON retransmission of a client cannot do a non-idempotent request
 *        (POST/PUT/DELETE) two times. Set to 0 to compile the dedup cache out.
 */
#ifndef PROTOCORE_COAP_DEDUP_ENTRIES
#define PROTOCORE_COAP_DEDUP_ENTRIES 4
#endif

/** @brief Largest response that the dedup cache keeps for each entry. The cache does not keep a bigger
 *  response, and a retransmission runs it again. That is correct for the idempotent GET whose block-wise
 *  reply is bigger than this. */
#ifndef PROTOCORE_COAP_DEDUP_RESP_MAX
#define PROTOCORE_COAP_DEDUP_RESP_MAX 256
#endif

/** @brief How long (ms) a dedup entry stays fresh, by default RFC 7252 EXCHANGE_LIFETIME (~247 s). After
 *  that time, the server treats a repeat Message-ID as a new exchange. */
#ifndef PROTOCORE_COAP_DEDUP_LIFETIME_MS
#define PROTOCORE_COAP_DEDUP_LIFETIME_MS 247000u
#endif

/** @brief Largest block-size exponent (SZX) the server will use: block size = 2^(SZX+4) bytes, SZX 0..6 (16..1024). */
#ifndef PROTOCORE_COAP_BLOCK_SZX_MAX
#define PROTOCORE_COAP_BLOCK_SZX_MAX 6
#endif

/**
 * @brief Reassembly buffer for a block-wise (Block1) request upload, in bytes.
 *
 * One buffer of this size is in BSS, only when PROTOCORE_ENABLE_COAP_BLOCK is on. It bounds the largest payload a
 * chunked POST/PUT can deliver to a handler.
 */
#ifndef PROTOCORE_COAP_BLOCK1_MAX
#define PROTOCORE_COAP_BLOCK1_MAX 1024
#endif

/**
 * @brief Maximum registered CoAP resources (the server's fixed routing table).
 *
 * Each entry holds a path pointer, an allowed-methods bitmask, and a handler. The table is in BSS, and the server scans
 * it linearly (small table).
 */
#ifndef PROTOCORE_COAP_MAX_RESOURCES
#define PROTOCORE_COAP_MAX_RESOURCES 8
#endif

/** @brief Maximum length of the reconstructed Uri-Path, with the separators and the leading '/'. */
#ifndef PROTOCORE_COAP_MAX_PATH
#define PROTOCORE_COAP_MAX_PATH 64
#endif

/** @brief Maximum reconstructed Uri-Query length (segments joined by '&'). */
#ifndef PROTOCORE_COAP_MAX_QUERY
#define PROTOCORE_COAP_MAX_QUERY 64
#endif

/**
 * @brief Maximum CoAP request/response payload in bytes.
 *
 * Sizes the static scratch a handler writes its response body into and bounds
 * the request payload handed to it. One buffer of this size lives in BSS.
 */
#ifndef PROTOCORE_COAP_MAX_PAYLOAD
#define PROTOCORE_COAP_MAX_PAYLOAD 256
#endif

/**
 * @brief Static response-datagram buffer for the CoAP UDP server.
 *
 * One buffer of this size is in BSS, and the transport owns the request. It must
 * hold a 4-byte header + token (<=8) + the Content-Format option + a 0xFF marker,
 * plus PROTOCORE_COAP_MAX_PAYLOAD bytes. With block-wise transfer on, it must
 * also hold one full block (2^(PROTOCORE_COAP_BLOCK_SZX_MAX+4) bytes) + option
 * overhead. Thus the default grows accordingly.
 */
#ifndef PROTOCORE_COAP_MSG_BUF_SIZE
#if PROTOCORE_ENABLE_COAP_BLOCK
#define PROTOCORE_COAP_MSG_BUF_SIZE 1152
#else
#define PROTOCORE_COAP_MSG_BUF_SIZE 512
#endif
#endif

/** @brief Default UDP port the CoAP observe transport notifies from (IANA well-known 5683). */
#ifndef PROTOCORE_COAP_OBSERVE_PORT
#define PROTOCORE_COAP_OBSERVE_PORT 5683
#endif

/**
 * @brief Bytes of the static BSS arena of the TLS of ProtoCore (PROTOCORE_ENABLE_TLS).
 *
 * This knob sizes the TLS arena for the worst case handshake peak at MAX_TLS_CONNS. The TLS 1.3 engine
 * does not read it now: it takes its state from the secure pool.
 */
#ifndef PROTOCORE_TLS_ARENA_SIZE
// The size covers 48 KB for the first handshake, and 32 KB more for each additional connection at the
// same time. The value follows MAX_TLS_CONNS.
#define PROTOCORE_TLS_ARENA_SIZE (49152 + (MAX_TLS_CONNS - 1) * 32768)
#endif

/**
 * @brief Place the bytes of each TLS connection in external PSRAM instead of internal DRAM (ESP32).
 *
 * This knob puts the bytes of the MAX_TLS_CONNS live TLS connections in external RAM through `EXT_RAM_BSS_ATTR`. The
 * default is PROTOCORE_POOLS_IN_PSRAM (src/ports/board_profiles/pool_placement.h).
 *
 * It requires `CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY`, and PSRAM on, in the ESP-IDF/PlatformIO config. Without
 * it, the build stops with an error. No effect on the native host build.
 */
#ifndef PROTOCORE_TLS_ARENA_IN_PSRAM
#define PROTOCORE_TLS_ARENA_IN_PSRAM PROTOCORE_POOLS_IN_PSRAM
#endif

/**
 * @brief Cap TLS records via the Maximum Fragment Length extension (RFC 6066).
 *
 * 0 (default) leaves the 16 KB TLS record ceiling. 512, 1024, 2048 and 4096 are the RFC 6066 values of a smaller
 * maximum record.
 *
 * This knob sets the Maximum Fragment Length of the TLS of ProtoCore, for the server and the outbound client. The
 * TLS 1.3 engine does not read it now, and does not negotiate the extension. Thus a value other than 0 changes
 * nothing now.
 */
#ifndef PROTOCORE_TLS_MAX_FRAG_LEN
#define PROTOCORE_TLS_MAX_FRAG_LEN 0
#endif

/**
 * @brief Lead the ECDHE curve/group preference with secp256r1 (P-256) instead of x25519.
 *
 * The default follows `PROTOCORE_HW_ECC`, the assertion of the profile that the die has NIST-ECC hardware.
 *
 * This knob sets the ECDHE group preference of the TLS of ProtoCore, for the server and the outbound client. The
 * TLS 1.3 engine does not read it now. It offers X25519 (and the X25519MLKEM768 hybrid with PROTOCORE_ENABLE_PQC_KEX),
 * and has no P-256 key share. Thus the value changes nothing now.
 */
#ifndef PROTOCORE_TLS_ECDHE_PREFER_P256
#define PROTOCORE_TLS_ECDHE_PREFER_P256 PROTOCORE_HW_ECC
#endif

/**
 * @brief Acknowledge that a MAX_TLS_CONNS > 1 build has a size that fits.
 *
 * The whole TLS arena is static `.bss` and the internal `dram0_0_seg` ceiling is only ~122 KB. Thus a second concurrent
 * connection's arena overflows it on a stock build. Thus a validation guard at the bottom of this file rejects
 * MAX_TLS_CONNS > 1, unless you take one of the paths in docs/KNOWN_LIMITATIONS.md. One path moves the arena to PSRAM
 * (`PROTOCORE_TLS_ARENA_IN_PSRAM`), and that alone satisfies the guard. The other paths lower
 * `PROTOCORE_TLS_ARENA_SIZE` and `PROTOCORE_TLS_MAX_FRAG_LEN`, or free internal DRAM. After such a path, set this to 1
 * to confirm that you chose the size of the build.
 */
#ifndef PROTOCORE_TLS_ACK_MULTI_CONN_DRAM
#define PROTOCORE_TLS_ACK_MULTI_CONN_DRAM 0
#endif

// ---------------------------------------------------------------------------
// Optional network services (ESP32-only thin wrappers; each default-off so it
// costs no code/RAM/flash unless explicitly enabled).
// ---------------------------------------------------------------------------

/** @brief Services the responder advertises at once, `_http._tcp` included. */
#ifndef PROTOCORE_MDNS_MAX_SERVICES
#define PROTOCORE_MDNS_MAX_SERVICES 4
#endif

/** @brief Bytes of packed `key=value` TXT strings, each with its own length byte ahead of it. */
#ifndef PROTOCORE_MDNS_TXT_MAX
#define PROTOCORE_MDNS_TXT_MAX 128
#endif

/** @brief Longest host label, service type or proto label the responder holds, NUL included. */
#ifndef PROTOCORE_MDNS_LABEL_MAX
#define PROTOCORE_MDNS_LABEL_MAX 32
#endif

/**
 * @brief Response datagram the responder composes.
 *
 * One answer set is an A plus, per service, two PTRs, an SRV and a TXT. Thus this bounds how many services fit one
 * packet, and not how many you can register.
 */
#ifndef PROTOCORE_MDNS_TX_MAX
#define PROTOCORE_MDNS_TX_MAX 512
#endif

/**
 * @brief Local UDP port the portable SNTP client asks from.
 *
 * Not 123: a device running PROTOCORE_ENABLE_NTP_SERVER already holds that port, and the client has to
 * bind one of its own to hear the reply come back.
 */
#ifndef PROTOCORE_NTP_CLIENT_PORT
#define PROTOCORE_NTP_CLIENT_PORT 1123
#endif

/** @brief Stratum the NTP server advertises (distance from a reference clock; 1-15). */
#ifndef PROTOCORE_NTP_SERVER_STRATUM
#define PROTOCORE_NTP_SERVER_STRATUM 3
#endif

/** @brief Max A records in the DNS server's fixed table. */
#ifndef PROTOCORE_DNS_SERVER_MAX_RECORDS
#define PROTOCORE_DNS_SERVER_MAX_RECORDS 8
#endif

/** @brief TTL (seconds) the DNS server puts on its answers. */
#ifndef PROTOCORE_DNS_SERVER_TTL
#define PROTOCORE_DNS_SERVER_TTL 60
#endif

/** @brief Max length of a queried/stored DNS name (bytes, incl NUL). */
#ifndef PROTOCORE_DNS_NAME_MAX
#define PROTOCORE_DNS_NAME_MAX 128
#endif

/**
 * @brief Auto-inject a `Date` response header (RFC 7231 7.1.1.2) when a wall-clock
 *        time is available.
 *
 * Default off: a clock-less device must not emit a wrong `Date`, and most embedded
 * responses do not need one. Thus it stays off the hot path. When set, every dynamic
 * response carries `Date: <IMF-fixdate>` - but only once a real time exists. Before a
 * source has valid time it is silently omitted (still correct for a clock-less boot).
 *
 * With PROTOCORE_ENABLE_TIME_SOURCE on, the time comes from the multi-source registry: each enabled NTP / GPS / RTC /
 * ... source, by priority. Register your sources with protocore_time_source_add() (protocore_rtc_time_source,
 * protocore_ntp_time_source, ...). If not, the time comes directly from the NTP client. Needs at least one such time
 * source to emit.
 *
 * ::HttpClock decides which of the two a build has, one time, in server/io/http_clock, and each caller does not decide.
 * This flag compiles that module in. That module takes ::PROTOCORE_HTTP_CLOCK_BORROW from the plaintext arena, to hold
 * the rendered value.
 */
#ifndef PROTOCORE_ENABLE_HTTP_CLOCK
#define PROTOCORE_ENABLE_HTTP_CLOCK 0
#endif

/** @brief Maximum registered time sources (PROTOCORE_ENABLE_TIME_SOURCE). */
#ifndef PROTOCORE_TIME_SOURCE_MAX
#define PROTOCORE_TIME_SOURCE_MAX 4
#endif

/**
 * @brief Shared I2C bus pins for the sensor / peripheral drivers (RTC, SHT3x, MPR121, ADS1115,
 * INA219, PCA9685). All of them share one bus through protocore_i2c_begin()
 * (server/peripherals/i2c.h). Thus this is the single place to move it. The default -1 uses the
 * default pins of the platform (GPIO 21 SDA / 22 SCL on the classic ESP32).
 *
 * Set both to free GPIOs when another part uses those pins. The most important case is a
 * **wired-Ethernet PHY**. The LAN8720 RMII uses GPIO 21 (TX_EN) and GPIO 22 (TXD1) on the classic
 * ESP32 (WROOM/WROVER) and the ESP32-P4, which have the RMII EMAC. Thus, with that Ethernet on, move
 * the I2C bus off them (e.g. 32 / 33).
 *
 * The ESP32-S3/C3 have no RMII MAC, and use an SPI Ethernet (W5500). There, move the bus off the SPI
 * pins of that part. UART peripherals (LD2410) take their RX/TX pins at protocore_ld2410_begin(). Thus
 * remap those too.
 */
#ifndef PROTOCORE_I2C_SDA_PIN
#define PROTOCORE_I2C_SDA_PIN -1
#endif
#ifndef PROTOCORE_I2C_SCL_PIN
#define PROTOCORE_I2C_SCL_PIN -1
#endif

/**
 * @brief Shared SPI bus pins for the peripheral drivers, as the drivers share the I2C pins above.
 * The default -1 uses the default pins of the platform for its VSPI/HSPI host. Set them when another
 * part uses those pins. Usually that part is a W5500 SPI Ethernet on a chip with no RMII MAC (the
 * ESP32-S3 / C3), and it drives this same bus.
 */
#ifndef PROTOCORE_SPI_MOSI_PIN
#define PROTOCORE_SPI_MOSI_PIN -1
#endif
#ifndef PROTOCORE_SPI_MISO_PIN
#define PROTOCORE_SPI_MISO_PIN -1
#endif
#ifndef PROTOCORE_SPI_SCLK_PIN
#define PROTOCORE_SPI_SCLK_PIN -1
#endif

/** @brief I2C address of the RTC (the DS1307/DS3231 address is always 0x68). */
#ifndef PROTOCORE_RTC_I2C_ADDR
#define PROTOCORE_RTC_I2C_ADDR 0x68
#endif

/** @brief HMMD UART baud rate (the module's factory default is 115200). */
#ifndef PROTOCORE_HMMD_BAUD
#define PROTOCORE_HMMD_BAUD 115200
#endif

/** @brief UART unit of the HMMD wires. On most boards, only unit 2 is free of the console. */
#ifndef PROTOCORE_HMMD_UART
#define PROTOCORE_HMMD_UART 2
#endif

/** @brief LD2410 UART baud rate (the module's fixed factory default is 256000). */
#ifndef PROTOCORE_LD2410_BAUD
#define PROTOCORE_LD2410_BAUD 256000
#endif

/** @brief UART unit of the LD2410 wires. On most boards, only unit 2 is free of the console. */
#ifndef PROTOCORE_LD2410_UART
#define PROTOCORE_LD2410_UART 2
#endif

/** @brief GPIO of the SEN0192 OUT line. */
#ifndef PROTOCORE_SEN0192_PIN
#define PROTOCORE_SEN0192_PIN 4
#endif

/** @brief Presence stays on for this many ms after the last active (motion) sample, and then clears. */
#ifndef PROTOCORE_SEN0192_HOLD_MS
#define PROTOCORE_SEN0192_HOLD_MS 2000
#endif

/** @brief SEN0192 OUT polarity: 1 = the OUT line reads HIGH on motion, 0 = active-LOW. */
#ifndef PROTOCORE_SEN0192_ACTIVE_HIGH
#define PROTOCORE_SEN0192_ACTIVE_HIGH 1
#endif

/** @brief I2C address of the MPR121 (0x5A default; 0x5B/0x5C/0x5D via the ADDR pin). */
#ifndef PROTOCORE_MPR121_I2C_ADDR
#define PROTOCORE_MPR121_I2C_ADDR 0x5A
#endif

/** @brief MPR121 per-electrode touch threshold (delta counts from baseline; NXP AN3944 suggests ~4..12).
 *         Higher = less sensitive. Keep the release threshold below it for hysteresis. */
#ifndef PROTOCORE_MPR121_TOUCH_THRESHOLD
#define PROTOCORE_MPR121_TOUCH_THRESHOLD 12
#endif

/** @brief MPR121 per-electrode release threshold (delta counts; should be below the touch threshold). */
#ifndef PROTOCORE_MPR121_RELEASE_THRESHOLD
#define PROTOCORE_MPR121_RELEASE_THRESHOLD 6
#endif

/** @brief I2C address of the SHT3x (0x44 with ADDR low; 0x45 with ADDR high). */
#ifndef PROTOCORE_SHT3X_I2C_ADDR
#define PROTOCORE_SHT3X_I2C_ADDR 0x44
#endif

/** @brief I2C address of the PCA9685 (0x40 default; the six address pins select 0x40..0x7F). */
#ifndef PROTOCORE_PCA9685_I2C_ADDR
#define PROTOCORE_PCA9685_I2C_ADDR 0x40
#endif

/** @brief Default PWM output frequency in Hz (50 Hz suits hobby servos). */
#ifndef PROTOCORE_PCA9685_FREQ
#define PROTOCORE_PCA9685_FREQ 50
#endif

/** @brief I2C address of the ADS1115 (0x48 with ADDR to GND; 0x49/0x4A/0x4B for VDD/SDA/SCL). */
#ifndef PROTOCORE_ADS1115_I2C_ADDR
#define PROTOCORE_ADS1115_I2C_ADDR 0x48
#endif

/** @brief Default ADS1115 PGA gain code (ADS1115_GAIN_*): 0=+/-6.144V, 1=+/-4.096V, 2=+/-2.048V (default),
 *         3=+/-1.024V, 4=+/-0.512V, 5=+/-0.256V. Also the fallback when a read passes an invalid gain. */
#ifndef PROTOCORE_ADS1115_GAIN
#define PROTOCORE_ADS1115_GAIN 2 // ADS1115_GAIN_2 (+/- 2.048 V)
#endif

/** @brief Default ADS1115 data-rate code (ADS1115_DR_*): 0=8, 1=16, 2=32, 3=64, 4=128 (default), 5=250,
 *         6=475, 7=860 SPS. The single-shot read waits the matching conversion time. */
#ifndef PROTOCORE_ADS1115_DR
#define PROTOCORE_ADS1115_DR 4 // ADS1115_DR_128 (128 SPS)
#endif

/** @brief ADS1115 input mode: 0 = single-ended (AINx vs GND), 1 = differential. In differential mode the
 *         channel selects the pair: 0=AIN0-AIN1, 1=AIN0-AIN3, 2=AIN1-AIN3, 3=AIN2-AIN3. */
#ifndef PROTOCORE_ADS1115_DIFFERENTIAL
#define PROTOCORE_ADS1115_DIFFERENTIAL 0
#endif

/** @brief I2C address of the INA219 (0x40 default; the A0/A1 pins select 0x40..0x4F). */
#ifndef PROTOCORE_INA219_I2C_ADDR
#define PROTOCORE_INA219_I2C_ADDR 0x40
#endif

/** @brief Default INA219 current LSB in microamps per bit (calibration input). The fallback when
 *         Ina219.begin gets 0. 100 uA/bit with a 100 mohm shunt -> a 2 A full-scale range. */
#ifndef PROTOCORE_INA219_CURRENT_LSB_UA
#define PROTOCORE_INA219_CURRENT_LSB_UA 100
#endif

/** @brief Default INA219 shunt resistance in milliohms (calibration input). The fallback when
 *         Ina219.begin gets 0. 100 mohm is the common breakout value. */
#ifndef PROTOCORE_INA219_SHUNT_MOHM
#define PROTOCORE_INA219_SHUNT_MOHM 100
#endif

/** @brief Max key/value entries in the host (test) config backend. */
#ifndef PROTOCORE_CONFIG_MAX_ENTRIES
#define PROTOCORE_CONFIG_MAX_ENTRIES 16
#endif

/** @brief Max key length incl. null (NVS caps keys at 15 chars). */
#ifndef PROTOCORE_CONFIG_KEY_MAX
#define PROTOCORE_CONFIG_KEY_MAX 16
#endif

/**
 * @brief Max value bytes per entry in the host (test) config backend.
 *
 * Holds the largest blob of the seam: the PKCS#8 DER of the SSH host key (SSH_RSA_KEY_DER_MAX, 1700). A power of two
 * keeps the row stride a shift.
 */
#ifndef PROTOCORE_CONFIG_VAL_MAX
#define PROTOCORE_CONFIG_VAL_MAX 2048
#endif

/**
 * @brief Include the trademark-named themes in the embedded set (default on / open-source).
 *
 * A few themes have the name of a company or product (Darcula, Windows XP, Discord, Spotify, ...). The palette is just
 * colors, but a commercial product should not ship the branded name. Thus a commercial build sets this to 0 to drop
 * those blobs from the registry (the list is `RESTRICTED` in `src/web_assets/wizard/gen_themes.py`). The open-source
 * (AGPL) build keeps them.
 */
#ifndef PROTOCORE_THEMES_INCLUDE_TRADEMARKED
#define PROTOCORE_THEMES_INCLUDE_TRADEMARKED 1
#endif

/** @brief Maximum widgets in the dashboard table (BSS value array). */
#ifndef PROTOCORE_DASHBOARD_MAX_WIDGETS
#define PROTOCORE_DASHBOARD_MAX_WIDGETS 16
#endif

/** @brief Stack buffer for the dashboard layout / values JSON (bytes). */
#ifndef PROTOCORE_DASHBOARD_JSON_BUF
#define PROTOCORE_DASHBOARD_JSON_BUF 1024
#endif

/** @brief Maximum partitions the monitor reports (BSS table). */
#ifndef PROTOCORE_PARTITION_MAX
#define PROTOCORE_PARTITION_MAX 16
#endif

/** @brief Stack buffer for the partition-map JSON (bytes). */
#ifndef PROTOCORE_PARTITION_JSON_BUF
#define PROTOCORE_PARTITION_JSON_BUF 1024
#endif

/** @brief Maximum GPIO pins the mapper reports (BSS table). */
#ifndef PROTOCORE_GPIO_MAX
#define PROTOCORE_GPIO_MAX 40
#endif

/** @brief Stack buffer for the GPIO-map JSON (bytes). */
#ifndef PROTOCORE_GPIO_JSON_BUF
#define PROTOCORE_GPIO_JSON_BUF 1024
#endif

/** @brief Stack buffer for one telemetry line (bytes). */
#ifndef PROTOCORE_UDP_TELEMETRY_BUF
#define PROTOCORE_UDP_TELEMETRY_BUF 256
#endif

/** @brief Default StatsD collector UDP port (StatsD/Graphite standard). */
#ifndef PROTOCORE_STATSD_PORT
#define PROTOCORE_STATSD_PORT 8125
#endif

/** @brief Stack buffer for one StatsD line (bytes; caps metric name + value + tags). */
#ifndef PROTOCORE_STATSD_LINE_MAX
#define PROTOCORE_STATSD_LINE_MAX 256
#endif

/** @brief Free-heap floor (bytes); below this trips the heap guardrail. */
#ifndef PROTOCORE_GUARDRAIL_HEAP_MIN
#define PROTOCORE_GUARDRAIL_HEAP_MIN 8192
#endif

/** @brief Largest-free-block floor (bytes); below this trips the fragmentation guardrail. */
#ifndef PROTOCORE_GUARDRAIL_FRAG_MIN_BLOCK
#define PROTOCORE_GUARDRAIL_FRAG_MIN_BLOCK 4096
#endif

/** @brief Task remaining-stack floor (bytes); below this trips the stack guardrail. */
#ifndef PROTOCORE_GUARDRAIL_STACK_MIN
#define PROTOCORE_GUARDRAIL_STACK_MIN 512
#endif

/** @brief Max monitored lifelines in the fail-safe registry (static, zero-heap). */
#ifndef PROTOCORE_FAILSAFE_MAX_LIFELINES
#define PROTOCORE_FAILSAFE_MAX_LIFELINES 8
#endif

/** @brief CPU clock (MHz) when there is work to do. */
#ifndef PROTOCORE_POWER_MHZ_MAX
#define PROTOCORE_POWER_MHZ_MAX 240
#endif

/** @brief CPU clock (MHz) when idle, under a thermal throttle, or in recovery from a brownout. */
#ifndef PROTOCORE_POWER_MHZ_MIN
#define PROTOCORE_POWER_MHZ_MIN 80
#endif

/** @brief Load percentage at/above which the governor uses the ceiling clock. */
#ifndef PROTOCORE_POWER_BUSY_PCT
#define PROTOCORE_POWER_BUSY_PCT 40
#endif

/** @brief Die temperature (C) at/above which the governor throttles the clock. */
#ifndef PROTOCORE_POWER_TEMP_HOT_C
#define PROTOCORE_POWER_TEMP_HOT_C 80
#endif

/**
 * @brief Die temperature (C) at/below which the governor releases the throttle.
 *
 * Deliberately below PROTOCORE_POWER_TEMP_HOT_C. With a single threshold, a part exactly at the limit flaps between
 * ceiling and floor on each tick. That is worse than each of the two states.
 *
 * The gap must be wider than the temperature swing that the clock change *itself* causes. If not, the governor
 * oscillates, also with correct hysteresis. On an ESP32-S3, a drop from 240 to 80 MHz cools the die about 2 C within
 * one 500 ms tick. The change back up heats it by the same amount. A band narrower than that swing keeps itself in
 * motion, because the effect of the throttle carries the die back across the release threshold. The 10 C default clears
 * it with room to spare.
 */
#ifndef PROTOCORE_POWER_TEMP_COOL_C
#define PROTOCORE_POWER_TEMP_COOL_C 70
#endif

/** @brief How long (ms) to keep the floor clock after a brownout reset, before the clock goes back up. */
#ifndef PROTOCORE_POWER_RECOVER_MS
#define PROTOCORE_POWER_RECOVER_MS 10000
#endif

/**
 * @brief Consecutive I/O failures that declare a removable volume gone.
 *
 * Not 1. A single failed write is not proof that a card left, because a transient bus error or a full volume also fails
 * a write. A teardown of a working mount for one error is a bug. Each success resets the run.
 */
#ifndef PROTOCORE_HOTSWAP_FAIL_THRESHOLD
#define PROTOCORE_HOTSWAP_FAIL_THRESHOLD 3
#endif

/** @brief Minimum gap between remount attempts while a volume is absent or faulted (ms). */
#ifndef PROTOCORE_HOTSWAP_PROBE_MS
#define PROTOCORE_HOTSWAP_PROBE_MS 2000
#endif

/**
 * @brief MTConnect sample ring size (PROTOCORE_ENABLE_MTCONNECT).
 *
 * The agent keeps the most recent ::PROTOCORE_MTC_SAMPLE_BUFFER observations in a fixed ring. Thus a subscriber can
 * replay them with the `sample` from/count long-poll cursor (MTC1.4 §6.7). A request asks for observations from a
 * sequence number. The response header reports firstSequence / lastSequence / nextSequence. Thus the client knows what
 * it received, and where to continue.
 *
 * Each kept observation stores its type / dataItemId / timestamp / value in fixed char fields. When the ring is full,
 * the oldest goes out, and firstSequence advances. Zero heap, and a compile-time size. The buffer costs
 * ~PROTOCORE_MTC_SAMPLE_BUFFER * (48 + the four string caps) bytes, only where a protocore_mtc_sample_buffer is in use.
 */
#ifndef PROTOCORE_MTC_SAMPLE_BUFFER
#define PROTOCORE_MTC_SAMPLE_BUFFER 32 // observations retained for `sample` replay
#endif

#ifndef PROTOCORE_MTC_STR_MAX
#define PROTOCORE_MTC_STR_MAX 24 // max stored type / dataItemId length (excl NUL)
#endif
#ifndef PROTOCORE_MTC_TS_MAX
#define PROTOCORE_MTC_TS_MAX 32 // max stored ISO-8601 timestamp length (excl NUL)
#endif
#ifndef PROTOCORE_MTC_VAL_MAX
#define PROTOCORE_MTC_VAL_MAX 32 // max stored observation value length (excl NUL)
#endif

/**
 * @brief The bytes an MTConnect document runs out of: the running context and the observation ring.
 *
 * One kept observation is its four strings, its sequence and its category. The slack covers the compiler padding
 * between them, and the context in front of the ring. mtconnect.c owns the exact layout. That translation unit includes
 * both, and proves that this covers it. PROTOCORE_SSH_SLOT_BYTES has the same arrangement with the SSH offsets.
 */
#ifndef PROTOCORE_MTCONNECT_BORROW
#define PROTOCORE_MTCONNECT_BORROW                                                                                     \
    ((size_t)PROTOCORE_MTC_SAMPLE_BUFFER *                                                                             \
         (2u * (PROTOCORE_MTC_STR_MAX + 1u) + (PROTOCORE_MTC_TS_MAX + 1u) + (PROTOCORE_MTC_VAL_MAX + 1u) + 16u) +      \
     128u)
#endif

/**
 * @brief Largest G-code block (one line) the DNC decoder reassembles (PROTOCORE_ENABLE_DNC).
 *
 * A block longer than this overflows the fixed line buffer of the decoder. The decoder drops the whole block
 * (::DNC_EV_OVERFLOW), and does not truncate it. The size fits a normal G-code line. Raise it only for unusually long
 * blocks (many parameters). Zero heap - this is the static per-decoder buffer.
 */
#ifndef PROTOCORE_DNC_LINE_MAX
#define PROTOCORE_DNC_LINE_MAX 128
#endif

/**
 * @brief Default leader/trailer runout length for the DNC encoder (PROTOCORE_ENABLE_DNC).
 *
 * The number of NUL runout bytes ::protocore_dnc_encode_leader emits before the program (and can emit after
 * it). The reader skips them until the first `%`. Traditional tape leaders were a few inches of
 * blank feed; 32 bytes is a serial-link equivalent. Overridable per call via DncCfg::leader_len.
 */
#ifndef PROTOCORE_DNC_LEADER_LEN
#define PROTOCORE_DNC_LEADER_LEN 32
#endif

/**
 * @brief Safety cap on the polls of the reverse channel while an XOFF pauses the DNC stream engine. After the cap, the
 *        engine stops with an I/O error (PROTOCORE_ENABLE_DNC).
 *
 * `dnc_stream` pauses on XOFF, and polls `recv` for the XON that resumes it. A correct transport paces `recv`, and
 * blocks for a short time when idle. Thus this cap is only a backstop against a `recv` that returns no data forever.
 * Raise it if a slow controller legitimately holds XOFF for a long time.
 */
#ifndef PROTOCORE_DNC_XOFF_MAX_POLLS
#define PROTOCORE_DNC_XOFF_MAX_POLLS 200000
#endif

/** @brief Max concurrent address:port -> bus rules (server/net/iface_bridge). */
#ifndef PROTOCORE_BRIDGE_MAX_RULES
#define PROTOCORE_BRIDGE_MAX_RULES 8
#endif

/**
 * @brief Max write / read payload (bytes) per TRANSACTION frame (server/net/iface_bridge).
 *
 * Bounds the per-transaction stack scratch used to clock an SPI/I2C write-then-read, and rejects a frame whose
 * write_len or read_len exceeds it. Device-server transactions are small register accesses. Thus the default is modest;
 * a frame over the cap closes the connection (protocol error). Keep it well under the transport RX ring. Thus a whole
 * frame can buffer before the parse.
 */
#ifndef PROTOCORE_BRIDGE_TXN_MAX
#define PROTOCORE_BRIDGE_TXN_MAX 256
#endif

/** @brief STREAM (UART) pipe chunk size (bytes) for server/net/iface_bridge - one socket<->UART hop. */
#ifndef PROTOCORE_BRIDGE_STREAM_CHUNK
#define PROTOCORE_BRIDGE_STREAM_CHUNK 256
#endif

/** @brief Chunks that a STREAM target moves on each poll before it yields. This bounds the UART drain loop. */
#ifndef PROTOCORE_BRIDGE_MAX_DRAIN
#define PROTOCORE_BRIDGE_MAX_DRAIN 8
#endif

/** @brief UART TRANSACTION read window (ms): how long a write-then-read waits for the read_len reply. */
#ifndef PROTOCORE_BRIDGE_UART_TXN_MS
#define PROTOCORE_BRIDGE_UART_TXN_MS 50
#endif

/** @brief Max concurrent rover connections a caster serves corrections to (services/timing_position/gnss). */
#ifndef PROTOCORE_NTRIP_MAX_ROVERS
#define PROTOCORE_NTRIP_MAX_ROVERS 4
#endif

// The base surveys in from the receiver's GGA fixes. Thus the NTRIP caster needs the NMEA 0183 codec.
#define PROTOCORE_ENABLE_NTRIP_CASTER_NEEDS_NMEA0183 PROTOCORE_ENABLE_NMEA0183
#if PROTOCORE_ENABLE_NTRIP_CASTER && !PROTOCORE_ENABLE_NTRIP_CASTER_NEEDS_NMEA0183
#error "ProtoCore: PROTOCORE_ENABLE_NTRIP_CASTER needs PROTOCORE_ENABLE_NMEA0183"
#endif

/** @brief Max length (incl. NUL) of an NTRIP mountpoint name the caster serves. */
#ifndef PROTOCORE_NTRIP_MOUNT_MAX
#define PROTOCORE_NTRIP_MOUNT_MAX 32
#endif

/** @brief Max NTRIP client request size (bytes) the caster buffers while reading the request headers. */
#ifndef PROTOCORE_NTRIP_REQ_MAX
#define PROTOCORE_NTRIP_REQ_MAX 512
#endif

/** @brief Max distinct mountpoints a single caster serves (each = one RTCM stream). */
#ifndef PROTOCORE_NTRIP_MAX_MOUNTS
#define PROTOCORE_NTRIP_MAX_MOUNTS 2
#endif

/**
 * @brief Per-direction buffer size (bytes) of the port forward in `server/net/relay` (PROTOCORE_ENABLE_RELAY).
 *
 * Each active forward holds two buffers of this size, one for each direction. They hold the bytes from one peer that
 * the other peer did not accept yet (backpressure carry). Larger buffers raise the throughput of each step, with
 * fewer cross-thread Tcp.conn->send marshals for each KB. They cost RAM for each concurrent forward: 2 *
 * PROTOCORE_RELAY_BUF * PROTOCORE_RELAY_MAX_CONNS bytes.
 */
#ifndef PROTOCORE_RELAY_BUF
#define PROTOCORE_RELAY_BUF 2048
#endif

/**
 * @brief Max protocore_relay_step passes on each poll of the forward listener (PROTOCORE_ENABLE_RELAY).
 *
 * One poll drains up to this many PROTOCORE_RELAY_BUF chunks per direction. Thus a single event forwards the
 * whole buffered origin RX ring (PROTOCORE_CLIENT_RX_BUF) instead of one chunk - the difference between a
 * ~0.4 Mbps and a multi-Mbps port-forward. Bounded so one busy bridge cannot starve the others.
 */
#ifndef PROTOCORE_RELAY_DRAIN_MAX
#define PROTOCORE_RELAY_DRAIN_MAX 8
#endif

/**
 * @brief Max published forward ports (bind table size) of the forward listener (PROTOCORE_ENABLE_RELAY).
 *
 * Each protocore_relay_publish() call binds one listener port to one origin `host:port`. This caps how
 * many distinct ports the device can front at once.
 */
#ifndef PROTOCORE_RELAY_MAX_PUBLISH
#define PROTOCORE_RELAY_MAX_PUBLISH 4
#endif

/**
 * @brief Max concurrent forward connections (bridge table size) of the forward listener (PROTOCORE_ENABLE_RELAY). Each
 *        holds a `protocore_relay` (two PROTOCORE_RELAY_BUF buffers) + an origin connection.
 */
#ifndef PROTOCORE_RELAY_MAX_CONNS
#define PROTOCORE_RELAY_MAX_CONNS 4
#endif

/** @brief Max origin hostname length (bytes, incl. NUL) for each published forward port. */
#ifndef PROTOCORE_RELAY_HOST_MAX
#define PROTOCORE_RELAY_HOST_MAX 64
#endif

/** @brief Connect timeout (ms) of the blocking dial to the origin, when the forward listener gets a new inbound. */
#ifndef PROTOCORE_RELAY_CONNECT_MS
#define PROTOCORE_RELAY_CONNECT_MS 5000
#endif

/**
 * @brief Suggested FTP control-command buffer size (PROTOCORE_ENABLE_FTP).
 *
 * A convenience cap for callers sizing the buffer they hand `protocore_ftp_build_command`; the builders
 * are all length-checked against the caller's `cap`. Thus this is only a sensible default. Large
 * enough for a RETR / STOR with a long path.
 */
#ifndef PROTOCORE_FTP_CMD_MAX
#define PROTOCORE_FTP_CMD_MAX 256
#endif

/**
 * @brief Control-reply accumulator for the FTP session driver (PROTOCORE_ENABLE_FTP_SESSION).
 *
 * The module services/ftp_session buffers a whole control reply here, before the parse. Multiline greetings and FEAT
 * lists are the large cases. The client treats a reply that does not fit as malformed, and does not wait for it
 * forever.
 */
#ifndef PROTOCORE_FTP_REPLY_BUF
#define PROTOCORE_FTP_REPLY_BUF 512
#endif

/** @brief Bytes staged per data-channel write when the session driver streams a payload. */
#ifndef PROTOCORE_FTP_CHUNK
#define PROTOCORE_FTP_CHUNK 512
#endif

/** @brief Per-step timeout for the FTP session driver: connect, and each control reply. */
#ifndef PROTOCORE_FTP_TIMEOUT_MS
#define PROTOCORE_FTP_TIMEOUT_MS 8000
#endif

/** @brief Worst-case serialized L2 entry (edge_sd_serialize). */
#define PROTOCORE_EDGE_SD_VALUE_MAX                                                                                    \
    (1 /*version*/ + 2 /*status*/ + 2 /*body_len*/ + 8u * 2u /*str lengths*/ + PROTOCORE_EDGE_KEY_MAX +                \
     PROTOCORE_EDGE_CTYPE_MAX + PROTOCORE_EDGE_ETAG_MAX + PROTOCORE_EDGE_LASTMOD_MAX + PROTOCORE_EDGE_CENC_MAX +       \
     PROTOCORE_EDGE_VARY_MAX + PROTOCORE_EDGE_VARY_MAX + PROTOCORE_EDGE_CCTL_MAX + PROTOCORE_EDGE_BODY_MAX)

/** @brief Fixed timing trailer prepended to a mesh entry frame (age propagation). */
#define PROTOCORE_EDGE_MESH_TRAILER (8 /*date*/ + 8 /*expires*/ + 4 /*lifetime_s*/ + 4 /*age_hdr*/ + 4 /*age*/)

/** @brief Worst-case mesh entry frame (trailer + a full serialized entry). */
#define PROTOCORE_EDGE_MESH_ENTRY_MAX (PROTOCORE_EDGE_MESH_TRAILER + PROTOCORE_EDGE_SD_VALUE_MAX)

/** @brief Worst-case mesh response frame (header + entry on a HIT). */
#define PROTOCORE_EDGE_MESH_RESP_MAX (2 + 1 + 1 + 2 + PROTOCORE_EDGE_MESH_ENTRY_MAX)

/** @brief Worst-case mesh request frame (bounded request-header snapshot for Vary matching). */
#define PROTOCORE_EDGE_MESH_REQ_MAX (2 + 1 + 1 + 32 + 2 + PROTOCORE_EDGE_KEY_MAX + 2 + PROTOCORE_MESH_HDRS_MAX)

/* A fetch entry uses its origin buffer again for the mesh query, because the two phases never overlap. Thus, with the
 * mesh on, the buffer must also hold a mesh response. This file derives the floor here. Thus PROTOCORE_ENABLE_EDGE_MESH
 * works with no other change, and compiles. */
#if PROTOCORE_ENABLE_EDGE_MESH
#define PROTOCORE_EDGE_FETCH_BUF_MIN ((PROTOCORE_EDGE_MESH_RESP_MAX) > 2560 ? (PROTOCORE_EDGE_MESH_RESP_MAX) : 2560)
#else
#define PROTOCORE_EDGE_FETCH_BUF_MIN 2560
#endif

// PROTOCORE_EDGE_CACHE_SLOTS and PROTOCORE_EDGE_BODY_MAX come from src/ports/board_profiles/ (classic floor, raised
// per chip/PSRAM by board_profile.h above); override with -D as usual.
#ifndef PROTOCORE_EDGE_KEY_MAX
#define PROTOCORE_EDGE_KEY_MAX 128 // largest canonical cache key (method\nhost\npath[\nquery])
#endif
#ifndef PROTOCORE_EDGE_VARY_MAX
#define PROTOCORE_EDGE_VARY_MAX 64 // stored Vary field-name list / captured request values (each)
#endif

/** @brief Stored Content-Type to replay. */
#ifndef PROTOCORE_EDGE_CTYPE_MAX
#define PROTOCORE_EDGE_CTYPE_MAX 64
#endif

/** @brief Stored validator (ETag, quotes included). */
#ifndef PROTOCORE_EDGE_ETAG_MAX
#define PROTOCORE_EDGE_ETAG_MAX 64
#endif

/** @brief Stored Last-Modified (RFC 1123 date). */
#ifndef PROTOCORE_EDGE_LASTMOD_MAX
#define PROTOCORE_EDGE_LASTMOD_MAX 40
#endif

/** @brief Stored Content-Encoding to replay (e.g. gzip). */
#ifndef PROTOCORE_EDGE_CENC_MAX
#define PROTOCORE_EDGE_CENC_MAX 32
#endif

/** @brief Stored Cache-Control to replay. The cache does not store an answer with a longer one. */
#ifndef PROTOCORE_EDGE_CCTL_MAX
#define PROTOCORE_EDGE_CCTL_MAX 96
#endif
#ifndef PROTOCORE_EDGE_MAP_MAX
#define PROTOCORE_EDGE_MAP_MAX 4 // path-prefix -> origin route mappings
#endif
#ifndef PROTOCORE_EDGE_ORIGIN_URL_MAX
#define PROTOCORE_EDGE_ORIGIN_URL_MAX 128 // largest origin base URL in a route mapping
#endif
// PROTOCORE_EDGE_FETCH_SLOTS comes from src/ports/board_profiles/ (classic floor, raised per chip/PSRAM).
#ifndef PROTOCORE_EDGE_FETCH_BUF
#define PROTOCORE_EDGE_FETCH_BUF PROTOCORE_EDGE_FETCH_BUF_MIN // per-fetch origin-response accumulation buffer
#endif
#ifndef PROTOCORE_EDGE_FETCH_TIMEOUT_MS
#define PROTOCORE_EDGE_FETCH_TIMEOUT_MS 8000 // origin fetch deadline before fail-open
#endif
#ifndef PROTOCORE_EDGE_DEFAULT_TTL_S
#define PROTOCORE_EDGE_DEFAULT_TTL_S 60 // fallback freshness when no directive and no wall clock
#endif
// L2 (SD) tier: with PROTOCORE_ENABLE_DBM also on, the edge cache spills evicted entries to a dbm store
// (edge_cache_sd). Thus the cached set survives a reboot. Each entry serializes to ~ its body plus ~570 B of response
// metadata; for a full-body spill, PROTOCORE_DBM_VAL_MAX must be >= that size (>= PROTOCORE_EDGE_BODY_MAX
// + ~570). Entries that do not fit simply stay L1-only. Thus a small PROTOCORE_DBM_VAL_MAX is safe but persists
// less. The L2 key is the 32-byte cache-key digest. Thus PROTOCORE_DBM_KEY_MAX must be >= 32 (its default).

/**
 * @brief SMB2 client work-buffer size (bytes) for smb_client's request/response framing.
 *
 * Two buffers of this size live on the stack during a call, plus a few half-size scratch buffers for
 * the NTLM auth tokens. Thus the engine needs roughly 4x this in stack. 1024 covers the NEGOTIATE ->
 * SESSION_SETUP -> TREE_CONNECT -> CREATE handshake; raise it if a server's SPNEGO/target-info token
 * or your share path is unusually large.
 */
#ifndef PROTOCORE_SMB_BUF
#define PROTOCORE_SMB_BUF 1024
#endif

/**
 * @brief Chunk size of the core-dump stream out of flash (PROTOCORE_EXC_COREDUMP_CHUNK).
 *
 * protocore_exc_coredump_save() copies the partition to a file this many bytes at a time from a stack
 * buffer. Thus a dump of any size costs no heap and never has to fit RAM.
 */
#ifndef PROTOCORE_EXC_COREDUMP_CHUNK
#define PROTOCORE_EXC_COREDUMP_CHUNK 512
#endif

/**
 * @brief Most asset paths a service-worker precache manifest may list (PROTOCORE_DELIVERY_PRECACHE_MAX).
 */
#ifndef PROTOCORE_DELIVERY_PRECACHE_MAX
#define PROTOCORE_DELIVERY_PRECACHE_MAX 16
#endif

/**
 * @brief Buffer for the build of the precache manifest JSON (PROTOCORE_DELIVERY_MANIFEST_BUF).
 *
 * Must hold `{"version":"..","precache":[..]}` for PROTOCORE_DELIVERY_PRECACHE_MAX paths; the manifest
 * route answers 500 and not truncating if it does not fit.
 */
#ifndef PROTOCORE_DELIVERY_MANIFEST_BUF
#define PROTOCORE_DELIVERY_MANIFEST_BUF 512
#endif

/**
 * @brief Channels tracked by the WiFi sniffer's per-channel survey (PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS).
 *
 * 14 covers the full 2.4 GHz channel plan (1-14); lower it to the channels actually swept to shrink
 * the survey table (each entry is 11 bytes).
 */
#ifndef PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS
#define PROTOCORE_WIFI_SNIFFER_MAX_CHANNELS 14
#endif

/** @brief I2C address of the FDC2214, set by the ADDR pin: 0x2A when it is low, 0x2B when it is high. */
#ifndef PROTOCORE_FDC2214_I2C_ADDR
#define PROTOCORE_FDC2214_I2C_ADDR 0x2A
#endif

/** @brief I2C address of the LDC1614, set by the ADDR pin: 0x2A when it is low, 0x2B when it is high. */
#ifndef PROTOCORE_LDC1614_I2C_ADDR
#define PROTOCORE_LDC1614_I2C_ADDR 0x2A
#endif

/** @brief I2C address of the VL53L0X. DS11555 gives the device address as 0x52, the 8-bit form with
 *         the R/W bit in it. On a 7-bit API that is 0x29. */
#ifndef PROTOCORE_VL53L0X_I2C_ADDR
#define PROTOCORE_VL53L0X_I2C_ADDR 0x29
#endif

/** @brief The longest part of a message in one TPM2_SequenceUpdate. A TPM gives its own limit as the property
 *         TPM_PT_INPUT_BUFFER (TPM 2.0 Part 2). Keep this at or below that limit. */
#ifndef PROTOCORE_TPM_BUFFER_MAX
#define PROTOCORE_TPM_BUFFER_MAX 1024u
#endif

/** @brief How long the TPM driver waits for a state of the TPM, in milliseconds. TIMEOUT_B of the PTP is 2000 ms,
 *         and an ML-DSA signature can take more time than that. */
#ifndef PROTOCORE_TPM_WAIT_MS
#define PROTOCORE_TPM_WAIT_MS 5000u
#endif

/** @brief How many wait states the TPM driver accepts in one SPI transfer before it stops (PTP sec 7.4.5). */
#ifndef PROTOCORE_TPM_WAIT_STATES
#define PROTOCORE_TPM_WAIT_STATES 1000u
#endif

/** @brief The time between two I2C transfers to a TPM, in microseconds. This is the GUARD_TIME that the PTP
 *         sec 8.1.10 gives when the driver does not read the I2C interface capability register. */
#ifndef PROTOCORE_TPM_I2C_GUARD_US
#define PROTOCORE_TPM_I2C_GUARD_US 250u
#endif

/** @brief Number of log lines retained in the ring. */
#ifndef PROTOCORE_LOG_LINES
#define PROTOCORE_LOG_LINES 32
#endif

/** @brief Maximum length of one stored log line (bytes, with the null). */
#ifndef PROTOCORE_LOG_LINE_LEN
#define PROTOCORE_LOG_LINE_LEN 96
#endif

/**
 * @brief Compile-time severity floor for the PROTOCORE_LOG* macros (shared/log/log.h).
 *
 * The values go from low to high, and match those of protocore_log_level. Thus a level is usable both in the
 * preprocessor (which cannot see a constexpr) and as the runtime argument. PROTOCORE_NONE sits above ERROR so that the
 * default discards everything.
 */
#define PROTOCORE_LOG_LEVEL_DEBUG 0
#define PROTOCORE_LOG_LEVEL_INFO 1
#define PROTOCORE_LOG_LEVEL_WARN 2
#define PROTOCORE_LOG_LEVEL_ERROR 3
#define PROTOCORE_LOG_LEVEL_NONE 4

/**
 * @brief Lowest severity the PROTOCORE_LOG* macros emit code for.
 *
 * The preprocessor discards a call below this floor. The build then has no call and no format work. Flash also has no
 * format string. The discarded form names its arguments only inside `sizeof`, an unevaluated context that still checks
 * their types. Thus instrumentation can stay in the source permanently, and it costs nothing in a build that does not
 * want it.
 *
 * Defaults to PROTOCORE_NONE: opt in per build (e.g. -DPROTOCORE_LOG_LEVEL=PROTOCORE_LOG_LEVEL_WARN).
 */
#ifndef PROTOCORE_LOG_LEVEL
#define PROTOCORE_LOG_LEVEL PROTOCORE_LOG_LEVEL_NONE
#endif

/** @brief Confirm window (ms): a pending image not confirmed within this rolls back. */
#ifndef PROTOCORE_OTA_CONFIRM_WINDOW_MS
#define PROTOCORE_OTA_CONFIRM_WINDOW_MS 30000
#endif

/** @brief WiFi modem-sleep mode: 0 = none (max perf), 1 = min modem, 2 = max modem. */
#ifndef PROTOCORE_RADIO_WIFI_PS
#define PROTOCORE_RADIO_WIFI_PS 0
#endif

/** @brief Max TX power cap in dBm (2..20); 0 = leave the platform default. */
#ifndef PROTOCORE_RADIO_MAX_TX_DBM
#define PROTOCORE_RADIO_MAX_TX_DBM 0
#endif

/**
 * @brief The name server that the resolver asks when the stack holds none.
 *
 * The stack holds the first server of each DHCPACK (RFC 2132 sec 3.8), and the last address that Resolver.server.ip
 * and Resolver.set_server gave. The resolver asks this one only before either of them.
 */
#ifndef PROTOCORE_DNS_SERVER
#define PROTOCORE_DNS_SERVER "9.9.9.9"
#endif

/**
 * @brief The questions that the resolver sends for one name before it reports a failure (RFC 1123 sec 6.1.3.3).
 *
 * The first question has 2 seconds for its answer, and each later one has two times longer. Thus 3 questions with no
 * answer end after 14 seconds.
 */
#ifndef PROTOCORE_DNS_TRIES
#define PROTOCORE_DNS_TRIES 3
#endif

// Ring depth and per-record message length are tunable in audit_log.h
// (PROTOCORE_AUDIT_LOG_ENTRIES, PROTOCORE_AUDIT_MSG_LEN); define them before include to
// override. The RAM cost is roughly PROTOCORE_AUDIT_LOG_ENTRIES * (PROTOCORE_AUDIT_MSG_LEN
// + 41) bytes.

/** @brief Max accepted OIDC ID-token length (also sizes the Authorization buffer). */
#ifndef PROTOCORE_OIDC_MAX_LEN
#define PROTOCORE_OIDC_MAX_LEN 1600
#endif

/** @brief NamespaceIndex the umati MachineTool nodes live at (default 1). */
#ifndef PROTOCORE_UMATI_NS
#define PROTOCORE_UMATI_NS 1
#endif

/** @brief NamespaceIndex the robotics MotionDeviceSystem nodes live at (default 1). */
#ifndef PROTOCORE_ROBOTICS_NS
#define PROTOCORE_ROBOTICS_NS 1
#endif

/** @brief Number of Axes the robotics MotionDevice exposes (default 6). */
#ifndef PROTOCORE_ROBOTICS_AXES
#define PROTOCORE_ROBOTICS_AXES 6
#endif

/** @brief NamespaceIndex the EUROMAP 77 IMM_MES_Interface nodes live at (default 1). */
#ifndef PROTOCORE_EM77_NS
#define PROTOCORE_EM77_NS 1
#endif

// The header derived_sizing.h sets the RX-ring feature floors: a stream needs a full TCP window, and SSH/TLS a full
// first flight. The header protocore_config.h includes it after this file, when each feature flag has its value. That
// is the job of the size layer, and not of this file.

/** @brief Maximum formatted syslog datagram length in bytes (RFC 5424 line). */
#ifndef PROTOCORE_SYSLOG_MSG_MAX
#define PROTOCORE_SYSLOG_MSG_MAX 256
#endif

/** @brief Maximum syslog HOSTNAME / APP-NAME field length (with the NUL). */
#ifndef PROTOCORE_SYSLOG_FIELD_MAX
#define PROTOCORE_SYSLOG_FIELD_MAX 32
#endif

/** @brief Default syslog collector UDP port (RFC 5426 well-known 514; overridable at runtime
 *  via Syslog.collector.port + Syslog.init and here for a non-standard collector). */
#ifndef PROTOCORE_SYSLOG_DEFAULT_PORT
#define PROTOCORE_SYSLOG_DEFAULT_PORT 514
#endif

/** @brief Maximum accepted JWT length in bytes (header.payload.signature). */
#ifndef PROTOCORE_JWT_MAX_LEN
#define PROTOCORE_JWT_MAX_LEN 512
#endif

/** @brief Receive buffer (and max response size) for the outbound HTTP client, bytes. */
#ifndef PROTOCORE_HTTP_CLIENT_BUF_SIZE
#define PROTOCORE_HTTP_CLIENT_BUF_SIZE 2048
#endif

/** @brief Outbound HTTP client connect/response timeout in milliseconds. */
#ifndef PROTOCORE_HTTP_CLIENT_TIMEOUT_MS
#define PROTOCORE_HTTP_CLIENT_TIMEOUT_MS 8000
#endif

/** @brief Max length of one SMTP command / address line (bytes, incl. CRLF). */
#ifndef PROTOCORE_SMTP_LINE_MAX
#define PROTOCORE_SMTP_LINE_MAX 256
#endif

/** @brief Max size of the assembled DATA payload (headers + dot-stuffed body), bytes. */
#ifndef PROTOCORE_SMTP_MSG_MAX
#define PROTOCORE_SMTP_MSG_MAX 2048
#endif

/** @brief Max size of one server reply, which can have more than one line, during the parse, in bytes. */
#ifndef PROTOCORE_SMTP_REPLY_MAX
#define PROTOCORE_SMTP_REPLY_MAX 512
#endif

/** @brief SMTP connect / per-reply timeout in milliseconds. */
#ifndef PROTOCORE_SMTP_TIMEOUT_MS
#define PROTOCORE_SMTP_TIMEOUT_MS 10000
#endif

/** @brief Ciphertext receive ring size for SMTPS, in bytes, only for a TLS message. */
#ifndef PROTOCORE_SMTP_CT_BUF_SIZE
#define PROTOCORE_SMTP_CT_BUF_SIZE 4096
#endif

/**
 * @brief MQTT packet buffer size in bytes (bounds one outbound or inbound packet).
 *
 * The client borrows three times this from the persistent end of the secure pool, and splits it. One part has the bytes
 * that come in. One part is the queue of the packets that go out. The third part keeps each QoS 1 and QoS 2 PUBLISH
 * until its acknowledgement.
 *
 * Each part must hold the largest packet (topic + payload + a few header bytes). The queue
 * keeps six bytes of its part for an acknowledgement and a DISCONNECT. A larger inbound packet closes the connection.
 */
#ifndef PROTOCORE_MQTT_BUF_SIZE
#define PROTOCORE_MQTT_BUF_SIZE 1024
#endif

/**
 * @brief The time for the whole MQTT connect, in milliseconds.
 *
 * Covers the transport start, the TLS handshake for mqtts, and the CONNACK. Mqtt.connect returns immediately, and
 * Mqtt.loop stops the Network Connection after this time. One budget and not one per stage, because a Server slow in
 * any of them is slow to the caller either way.
 */
#ifndef PROTOCORE_MQTT_CONNECT_MS
#define PROTOCORE_MQTT_CONNECT_MS 8000
#endif

/** @brief Default MQTT keep-alive interval in seconds (PINGREQ cadence / CONNECT field). */
#ifndef PROTOCORE_MQTT_KEEPALIVE_S
#define PROTOCORE_MQTT_KEEPALIVE_S 30
#endif

/** @brief Ciphertext receive ring size for MQTTS. The ring drains, and must be larger than one TCP_MSS. */
#ifndef PROTOCORE_MQTT_CT_BUF_SIZE
#define PROTOCORE_MQTT_CT_BUF_SIZE 4096
#endif

/** @brief Maximum inbound MQTT topic length (with the NUL) for the callback. */
#ifndef PROTOCORE_MQTT_MAX_TOPIC
#define PROTOCORE_MQTT_MAX_TOPIC 128
#endif

/**
 * @brief Outbound QoS 1/2 in-flight entries: exchanges that wait for their acknowledgement.
 *
 * An entry records the packet identifier, the progress of the exchange, and the time of the last send. The packets of
 * all entries share one part of PROTOCORE_MQTT_BUF_SIZE bytes. A retransmit puts a copy with DUP into the send queue.
 * The client refuses a publish when all entries are busy, or when that part is full. Each entry costs a few bytes.
 */
#ifndef PROTOCORE_MQTT_MAX_INFLIGHT
#define PROTOCORE_MQTT_MAX_INFLIGHT 4
#endif

/** @brief Retransmit timeout (ms) for an unacknowledged in-flight QoS 1/2 message. */
#ifndef PROTOCORE_MQTT_RETRANSMIT_MS
#define PROTOCORE_MQTT_RETRANSMIT_MS 5000
#endif

/** @brief Inbound QoS 2 packet-id de-duplication ring depth: PUBREC sent, and the wait for PUBREL. */
#ifndef PROTOCORE_MQTT_RX_QOS2_SLOTS
#define PROTOCORE_MQTT_RX_QOS2_SLOTS 8
#endif

/** @brief WebSocket client send/receive buffer size in bytes (bounds one frame). */
#ifndef PROTOCORE_WS_CLIENT_BUF_SIZE
#define PROTOCORE_WS_CLIENT_BUF_SIZE 1024
#endif

/** @brief Ciphertext receive ring size for wss://. The ring drains, and must be larger than one TCP_MSS. */
#ifndef PROTOCORE_WS_CLIENT_CT_BUF_SIZE
#define PROTOCORE_WS_CLIENT_CT_BUF_SIZE 4096
#endif

// Each feature that dials out goes through the single TCP client, and has no private copy of the connect-and-drain
// pattern. Thus each of these features needs that client in the build.

#define PROTOCORE_ENABLE_HTTP_CLIENT_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
#if PROTOCORE_ENABLE_HTTP_CLIENT && !PROTOCORE_ENABLE_HTTP_CLIENT_NEEDS_TCP_CLIENT
#error "ProtoCore: PROTOCORE_ENABLE_HTTP_CLIENT needs PROTOCORE_ENABLE_TCP_CLIENT"
#endif

#define PROTOCORE_ENABLE_MQTT_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
#if PROTOCORE_ENABLE_MQTT && !PROTOCORE_ENABLE_MQTT_NEEDS_TCP_CLIENT
#error "ProtoCore: PROTOCORE_ENABLE_MQTT needs PROTOCORE_ENABLE_TCP_CLIENT"
#endif

#define PROTOCORE_ENABLE_WS_CLIENT_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
#if PROTOCORE_ENABLE_WS_CLIENT && !PROTOCORE_ENABLE_WS_CLIENT_NEEDS_TCP_CLIENT
#error "ProtoCore: PROTOCORE_ENABLE_WS_CLIENT needs PROTOCORE_ENABLE_TCP_CLIENT"
#endif

#define PROTOCORE_ENABLE_RELAY_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
#if PROTOCORE_ENABLE_RELAY && !PROTOCORE_ENABLE_RELAY_NEEDS_TCP_CLIENT
#error "ProtoCore: PROTOCORE_ENABLE_RELAY needs PROTOCORE_ENABLE_TCP_CLIENT"
#endif

#define PROTOCORE_ENABLE_SMTP_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
#if PROTOCORE_ENABLE_SMTP && !PROTOCORE_ENABLE_SMTP_NEEDS_TCP_CLIENT
#error "ProtoCore: PROTOCORE_ENABLE_SMTP needs PROTOCORE_ENABLE_TCP_CLIENT"
#endif

#define PROTOCORE_ENABLE_SMB_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
#if PROTOCORE_ENABLE_SMB && !PROTOCORE_ENABLE_SMB_NEEDS_TCP_CLIENT
#error "ProtoCore: PROTOCORE_ENABLE_SMB needs PROTOCORE_ENABLE_TCP_CLIENT"
#endif

#define PROTOCORE_ENABLE_DNC_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
#if PROTOCORE_ENABLE_DNC && !PROTOCORE_ENABLE_DNC_NEEDS_TCP_CLIENT
#error "ProtoCore: PROTOCORE_ENABLE_DNC needs PROTOCORE_ENABLE_TCP_CLIENT"
#endif

#define PROTOCORE_ENABLE_FTP_SESSION_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
#if PROTOCORE_ENABLE_FTP_SESSION && !PROTOCORE_ENABLE_FTP_SESSION_NEEDS_TCP_CLIENT
#error "ProtoCore: PROTOCORE_ENABLE_FTP_SESSION needs PROTOCORE_ENABLE_TCP_CLIENT"
#endif

#define PROTOCORE_ENABLE_SSH_CLIENT_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
#if PROTOCORE_ENABLE_SSH_CLIENT && !PROTOCORE_ENABLE_SSH_CLIENT_NEEDS_TCP_CLIENT
#error "ProtoCore: PROTOCORE_ENABLE_SSH_CLIENT needs PROTOCORE_ENABLE_TCP_CLIENT"
#endif

// The client dials by name. Thus it needs the resolver: one owner of the hostname marshal
// instead of a private copy per client.

// The SSH port forward dials the forwarded destination. Thus it is on the same list. Its flag has no ENABLE_ infix.
// Thus this file states it here, and the generator does not make it with the rest.
#define PROTOCORE_SSH_PORT_FORWARD_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
#if PROTOCORE_SSH_PORT_FORWARD && !PROTOCORE_SSH_PORT_FORWARD_NEEDS_TCP_CLIENT
#error "ProtoCore: PROTOCORE_SSH_PORT_FORWARD needs PROTOCORE_ENABLE_TCP_CLIENT"
#endif

#define PROTOCORE_ENABLE_TCP_CLIENT_NEEDS_DNS_RESOLVER PROTOCORE_ENABLE_DNS_RESOLVER
#if PROTOCORE_ENABLE_TCP_CLIENT && !PROTOCORE_ENABLE_TCP_CLIENT_NEEDS_DNS_RESOLVER
#error "ProtoCore: PROTOCORE_ENABLE_TCP_CLIENT needs PROTOCORE_ENABLE_DNS_RESOLVER"
#endif

// The rings of the datagram transport move only when Session.tick() drains them. Thus a feature that binds a UDP port
// or sends a datagram needs the transport in the image.

// The portable mDNS responder joins its group and answers over the UDP listener. A port with its own responder sends
// no datagram of its own. Thus only the portable responder needs the transport.
#define PROTOCORE_ENABLE_MDNS_NEEDS_UDP (PROTOCORE_ENABLE_UDP || PROTOCORE_HAS_VENDOR_MDNS)
#if PROTOCORE_ENABLE_MDNS && !PROTOCORE_ENABLE_MDNS_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_MDNS needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_COAP_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_COAP && !PROTOCORE_ENABLE_COAP_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_COAP needs PROTOCORE_ENABLE_UDP"
#endif

// The SNTP client sends its request and reads the reply through a UDP listener.
#define PROTOCORE_ENABLE_NTP_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_NTP && !PROTOCORE_ENABLE_NTP_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_NTP needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_DTLS_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_DTLS && !PROTOCORE_ENABLE_DTLS_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_DTLS needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_STATSD_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_STATSD && !PROTOCORE_ENABLE_STATSD_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_STATSD needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_UDP_TELEMETRY_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_UDP_TELEMETRY && !PROTOCORE_ENABLE_UDP_TELEMETRY_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_UDP_TELEMETRY needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_SNMP_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_SNMP && !PROTOCORE_ENABLE_SNMP_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_SNMP needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_SNMP_TRAP_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_SNMP_TRAP && !PROTOCORE_ENABLE_SNMP_TRAP_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_SNMP_TRAP needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_SNMP_V3_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_SNMP_V3 && !PROTOCORE_ENABLE_SNMP_V3_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_SNMP_V3 needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_SYSLOG_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_SYSLOG && !PROTOCORE_ENABLE_SYSLOG_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_SYSLOG needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_FLOW_EXPORT_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_FLOW_EXPORT && !PROTOCORE_ENABLE_FLOW_EXPORT_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_FLOW_EXPORT needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_PROVISIONING_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_PROVISIONING && !PROTOCORE_ENABLE_PROVISIONING_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_PROVISIONING needs PROTOCORE_ENABLE_UDP"
#endif

// The provisioning page serves the form and the saved page that the web assets define.
#define PROTOCORE_ENABLE_PROVISIONING_NEEDS_WEB_ASSETS PROTOCORE_ENABLE_WEB_ASSETS
#if PROTOCORE_ENABLE_PROVISIONING && !PROTOCORE_ENABLE_PROVISIONING_NEEDS_WEB_ASSETS
#error "ProtoCore: PROTOCORE_ENABLE_PROVISIONING needs PROTOCORE_ENABLE_WEB_ASSETS"
#endif

#define PROTOCORE_ENABLE_NTP_SERVER_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_NTP_SERVER && !PROTOCORE_ENABLE_NTP_SERVER_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_NTP_SERVER needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_DNS_SERVER_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_DNS_SERVER && !PROTOCORE_ENABLE_DNS_SERVER_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_DNS_SERVER needs PROTOCORE_ENABLE_UDP"
#endif

#define PROTOCORE_ENABLE_HTTP3_NEEDS_UDP PROTOCORE_ENABLE_UDP
#if PROTOCORE_ENABLE_HTTP3 && !PROTOCORE_ENABLE_HTTP3_NEEDS_UDP
#error "ProtoCore: PROTOCORE_ENABLE_HTTP3 needs PROTOCORE_ENABLE_UDP"
#endif

// The dashboard reads the control messages with the JSON reader.
#define PROTOCORE_ENABLE_DASHBOARD_NEEDS_JSON PROTOCORE_ENABLE_JSON
#if PROTOCORE_ENABLE_DASHBOARD && !PROTOCORE_ENABLE_DASHBOARD_NEEDS_JSON
#error "ProtoCore: PROTOCORE_ENABLE_DASHBOARD needs PROTOCORE_ENABLE_JSON"
#endif

// ---------------------------------------------------------------------------
// Full Authorization-header capture (internal)
// ---------------------------------------------------------------------------
// Digest auth and JWT bearer tokens both carry an Authorization value far longer
// than MAX_VAL_LEN. Thus the parser captures the whole header into a dedicated
// per-request buffer (HttpReq::authorization) when one of the two features is on.

// The JWT verifier reads the JOSE header and the claims with the JSON reader.
#define PROTOCORE_ENABLE_JWT_NEEDS_JSON PROTOCORE_ENABLE_JSON
#if PROTOCORE_ENABLE_JWT && !PROTOCORE_ENABLE_JWT_NEEDS_JSON
#error "ProtoCore: PROTOCORE_ENABLE_JWT needs PROTOCORE_ENABLE_JSON"
#endif

/** @brief True when the parser must capture the full Authorization header value. */
#if PROTOCORE_ENABLE_AUTH || PROTOCORE_ENABLE_JWT || PROTOCORE_ENABLE_OIDC
#define PROTOCORE_CAPTURE_AUTH_HEADER 1
#else
#define PROTOCORE_CAPTURE_AUTH_HEADER 0
#endif

/**
 * @brief Capacity of HttpReq::authorization (full Authorization header value).
 *
 * Sized to the largest enabled consumer: a Digest header (DIGEST_AUTH_HDR_MAX), a
 * `Bearer <jwt>` HS256 token (PROTOCORE_JWT_MAX_LEN), or a `Bearer <id_token>` OIDC
 * RS256 token (PROTOCORE_OIDC_MAX_LEN), each plus the scheme.
 */
#if PROTOCORE_ENABLE_OIDC
#define PROTOCORE_AUTH_HDR_CAP_OIDC (PROTOCORE_OIDC_MAX_LEN + 16)
#else
#define PROTOCORE_AUTH_HDR_CAP_OIDC 0
#endif
#if PROTOCORE_ENABLE_JWT
#define PROTOCORE_AUTH_HDR_CAP_JWT (PROTOCORE_JWT_MAX_LEN + 16)
#else
#define PROTOCORE_AUTH_HDR_CAP_JWT 0
#endif
#define PROTOCORE_AUTH_HDR_CAP_M1                                                                                      \
    (PROTOCORE_AUTH_HDR_CAP_JWT > DIGEST_AUTH_HDR_MAX ? PROTOCORE_AUTH_HDR_CAP_JWT : DIGEST_AUTH_HDR_MAX)
#define PROTOCORE_AUTH_HDR_CAP                                                                                         \
    (PROTOCORE_AUTH_HDR_CAP_OIDC > PROTOCORE_AUTH_HDR_CAP_M1 ? PROTOCORE_AUTH_HDR_CAP_OIDC : PROTOCORE_AUTH_HDR_CAP_M1)

// ---------------------------------------------------------------------------
// Full Destination and If header capture (internal)
// ---------------------------------------------------------------------------
// A WebDAV client sends a URL in Destination and lock tokens in If. Both are longer than MAX_VAL_LEN. A cut Destination
// names another file. Thus the parser keeps the two values whole, and it refuses a request with a value that does not
// fit.

/** @brief True when the parser must capture the full Destination and If header values. */
#if PROTOCORE_ENABLE_WEBDAV
#define PROTOCORE_CAPTURE_DAV_HEADERS 1
#else
#define PROTOCORE_CAPTURE_DAV_HEADERS 0
#endif

/** @brief True when the parser captures one header or more past MAX_VAL_LEN. */
#define PROTOCORE_CAPTURE_LONG_HEADERS (PROTOCORE_CAPTURE_AUTH_HEADER || PROTOCORE_CAPTURE_DAV_HEADERS)

/** @brief Capacity of HttpReq::destination, the URL of a COPY or MOVE target (RFC 4918 sec 10.3), with the NUL. */
#ifndef PROTOCORE_DAV_DESTINATION_CAP
#define PROTOCORE_DAV_DESTINATION_CAP 256
#endif

/** @brief Capacity of HttpReq::if_header, the lock tokens of a WebDAV request (RFC 4918 sec 10.4), with the NUL. */
#ifndef PROTOCORE_DAV_IF_CAP
#define PROTOCORE_DAV_IF_CAP 256
#endif

/**
 * @brief Stack scratch for the line build of protocore_web_terminal_println().
 *
 * One formatted terminal line must fit in this many bytes, and the call truncates a longer line. It is on the stack
 * only during the call, and has no persistent RAM cost.
 */
#ifndef TERM_TX_BUF_SIZE
#define TERM_TX_BUF_SIZE 256
#endif

/**
 * @brief Maximum requests on one keep-alive connection, before the server closes it.
 *
 * A fairness bound. Thus a single client cannot keep a connection forever with a steady request stream. After this many
 * responses, the server sends `Connection: close`, and drops the link. The client then connects again. It has an effect
 * only with PROTOCORE_ENABLE_KEEPALIVE on.
 */
#ifndef PROTOCORE_KEEPALIVE_MAX_REQUESTS
#define PROTOCORE_KEEPALIVE_MAX_REQUESTS 100
#endif

/**
 * @brief Per-connection HPACK dynamic-table size in bytes (our decoder; advertised to the peer
 * as SETTINGS_HEADER_TABLE_SIZE). RFC 7541's default is 4096; lower it to save per-connection
 * RAM (each active HTTP/2 connection holds one table).
 */
#ifndef PROTOCORE_HPACK_TABLE_BYTES
#define PROTOCORE_HPACK_TABLE_BYTES 4096
#endif

/** @brief Max HPACK dynamic-table entries (>= PROTOCORE_HPACK_TABLE_BYTES / 32, the min entry size). */
#ifndef PROTOCORE_HPACK_MAX_ENTRIES
#define PROTOCORE_HPACK_MAX_ENTRIES 128
#endif

/**
 * @brief Largest HTTP/2 frame that the server accepts, in bytes (advertised as
 * SETTINGS_MAX_FRAME_SIZE). RFC 9113 requires a server to accept at least 16384. The server buffers a
 * whole frame for reassembly. Thus this, with the HPACK table, sets the RAM of each HTTP/2
 * connection. Range: [16384, 16777215].
 */
#ifndef PROTOCORE_H2_MAX_FRAME
#define PROTOCORE_H2_MAX_FRAME 16384
#endif

/**
 * @brief Streams that a client can have open on one HTTP/2 connection (advertised as MAX_CONCURRENT_STREAMS).
 *
 * The server has one request for each connection. Thus the server module requires 1. A client then sends its next
 * request after the answer. A stream that comes too early gets REFUSED_STREAM, and the client can try it again (RFC
 * 9113 sec 8.7). A program that uses the engine alone can set more.
 */
#ifndef PROTOCORE_H2_MAX_STREAMS
#define PROTOCORE_H2_MAX_STREAMS 1
#endif

/**
 * @brief Header-block reassembly buffer for HTTP/2 requests that span HEADERS + CONTINUATION
 * frames (a single END_HEADERS frame decodes in place and needs no copy). Caps the compressed
 * request-header size. The server rejects a larger block (RFC 9113 sec 6.10).
 */
#ifndef PROTOCORE_H2_HDR_BLOCK
#define PROTOCORE_H2_HDR_BLOCK 4096
#endif

/**
 * @brief CONTINUATION frames one header block may span (RFC 9113 sec 6.10).
 *
 * PROTOCORE_H2_HDR_BLOCK bounds the bytes of a block, but an empty CONTINUATION adds no bytes. Thus a peer can send
 * them without end, and never get to that bound. This also bounds the frame count. Thus each block ends.
 */
#ifndef PROTOCORE_H2_MAX_CONTINUATION
#define PROTOCORE_H2_MAX_CONTINUATION 8
#endif

/**
 * @brief Largest datagram a DTLS handshake flight will put on the wire, before a connection
 * overrides it (RFC 9147 sec 4.3).
 *
 * The server splits a handshake message longer than this into fragments, and each fragment fits one datagram. The
 * default is the IPv6 minimum MTU less the worst-case IPv6 and UDP headers. No path can be smaller than that. A
 * connection that knows its own path sets DtlsServerConfig::pmtu.
 */
#ifndef PROTOCORE_DTLS_PMTU_DEFAULT
#define PROTOCORE_DTLS_PMTU_DEFAULT 1232
#endif

/**
 * @brief Place the HTTP/2 connection-engine pool in external PSRAM (ESP32).
 *
 * Each HTTP/2 connection needs a ~28 KB engine. Thus the pool (MAX_CONNS of them) does not fit the
 * ~122 KB internal DRAM alongside a TLS server - HTTP/2 therefore requires PSRAM. Set this to 1
 * on a PSRAM board (S3 / P4 / WROVER) to move the pool to external RAM via `EXT_RAM_BSS_ATTR`.
 * Like PROTOCORE_TLS_ARENA_IN_PSRAM it needs a framework built with
 * `CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y` (tools/psram/README.md). The default is PROTOCORE_POOLS_IN_PSRAM
 * (src/ports/board_profiles/pool_placement.h). A compile-time guard rejects PROTOCORE_ENABLE_HTTP2 without this on
 * ARDUINO.
 */
#ifndef PROTOCORE_H2_POOL_IN_PSRAM
#define PROTOCORE_H2_POOL_IN_PSRAM PROTOCORE_POOLS_IN_PSRAM
#endif

/**
 * @brief Place the span of the outbound TCP client pool in external PSRAM (ESP32).
 *
 * The span holds the receive ring of each client entry. A build that opens client connections seldom, as a port
 * forward does, can give the internal DRAM to the hot pools. The span is then a ParsMemoriaeExternum of MMgr. It
 * needs a framework built with `CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y` (tools/psram/README.md).
 */
#ifndef PROTOCORE_TCP_CLIENT_IN_PSRAM
#define PROTOCORE_TCP_CLIENT_IN_PSRAM PROTOCORE_POOLS_IN_PSRAM
#endif

// Internal request-dispatch entries after the connection pool, for transports that are not TCP. HTTP/3 runs over
// QUIC/UDP, and has no TCP connection from an accept. But it uses the same request pipeline (match_and_execute + send),
// and a connection-pool index addresses that pipeline. One reserved entry at index MAX_CONNS lets an HTTP/3 request run
// through that pipeline.
//
// The TCP accept path only scans [0, MAX_CONNS). The HTTP/3 poll on the worker thread drives this entry synchronously.
// Thus there is no accept race. CONN_POOL_SLOTS sets the size of conn_pool, http_pool and the response-header buffer of
// each entry. Each TCP loop still bounds itself with MAX_CONNS.
#if PROTOCORE_ENABLE_HTTP3
#define PROTOCORE_INTERNAL_SLOTS 1
#define PROTOCORE_H3_DISPATCH_SLOT MAX_CONNS ///< reserved conn-pool entry for the dispatch of an HTTP/3 request
#else
#define PROTOCORE_INTERNAL_SLOTS 0
#endif
#define CONN_POOL_SLOTS (MAX_CONNS + PROTOCORE_INTERNAL_SLOTS)

/** @brief UDP port the HTTP/3 (QUIC) server binds by default (used by protocore_h3_cert). */
#ifndef PROTOCORE_HTTP3_PORT
#define PROTOCORE_HTTP3_PORT 443
#endif

/**
 * @brief Maximum bytes of one QUIC/TLS handshake CRYPTO flight (RFC 9001).
 *
 * The server assembles its whole second flight, EncryptedExtensions + Certificate + CertificateVerify + Finished. It
 * then splits it into CRYPTO frames across Handshake packets. The Certificate (a DER X.509 chain) dominates the size.
 * Thus this bounds the certificate the server can present. The default fits a single Ed25519 leaf certificate
 * comfortably; raise it for a chain.
 */
#ifndef PROTOCORE_H3_CRYPTO_BUF
#define PROTOCORE_H3_CRYPTO_BUF 2048
#endif

/**
 * @brief Maximum concurrent request streams per HTTP/3 connection.
 *
 * Bounds the per-connection QUIC stream table (client-initiated bidirectional request streams plus the handful of
 * unidirectional control / QPACK streams). Each entry is small.
 */
#ifndef PROTOCORE_H3_MAX_STREAMS
#define PROTOCORE_H3_MAX_STREAMS 8
#endif

/** @brief Simultaneous HTTP/3 connections. Each is a QuicConn plus an H3Conn. */
#ifndef PROTOCORE_QUIC_MAX_CONNS
#define PROTOCORE_QUIC_MAX_CONNS 2
#endif

/** @brief Datagrams buffered from the stack task until the server poll drains them. */
#ifndef PROTOCORE_QUIC_INGEST_RING
#define PROTOCORE_QUIC_INGEST_RING 8
#endif

/** @brief Largest UDP payload the QUIC transport sends or accepts (conservative, under a 1500 MTU). */
#ifndef PROTOCORE_QUIC_MAX_DATAGRAM
#define PROTOCORE_QUIC_MAX_DATAGRAM 1350
#endif

// The frames of one HTTP/3 request, until its end. A request that does not fit gets a 413 or a 431. The size is a power
// of two. Thus a stream gets to its own bytes with a shift.
#ifndef PROTOCORE_H3_STREAM_BUF
#define PROTOCORE_H3_STREAM_BUF 2048 ///< per-request-stream reassembly buffer (HEADERS + DATA)
#endif
/**
 * @brief The decode buffer of one QPACK field, its name and its value.
 *
 * It has room for the largest field that the stream buffer can have. A Huffman code has 5 bits at least, and thus a
 * field decodes to 8/5 of its bytes at most. The 64 bytes are for a name of the static table.
 */
#ifndef PROTOCORE_H3_QPACK_SCRATCH
#define PROTOCORE_H3_QPACK_SCRATCH ((size_t)PROTOCORE_H3_STREAM_BUF * 8u / 5u + 64u)
#endif
/** @brief Bytes of the QPACK field section of a response. It holds the fields of the largest response head. */
#ifndef PROTOCORE_H3_QPACK_BLOCK
#define PROTOCORE_H3_QPACK_BLOCK RESP_HDR_BUF_SIZE
#endif
// What the QUIC transport under HTTP/3 holds per connection: the bytes owed to each stream, and the
// in-order CRYPTO window per packet-number space. Both are powers of two. Thus a stream and a space
// reach their own bytes with a shift.
#ifndef PROTOCORE_QUIC_STREAM_TX
#define PROTOCORE_QUIC_STREAM_TX 2048 ///< per-stream outbound buffer (drained into STREAM frames)
#endif
#ifndef PROTOCORE_QUIC_CRYPTO_RX
#define PROTOCORE_QUIC_CRYPTO_RX 2048 ///< per-level inbound CRYPTO reassembly window (ClientHello, Finished)
#endif
/** @brief QUIC packets in flight for each number space. RFC 9002 sec 7.2 recommends an initial window of ten. */
#ifndef PROTOCORE_QUIC_INFLIGHT
#define PROTOCORE_QUIC_INFLIGHT 10
#endif
#ifndef PROTOCORE_QUIC_MAX_STREAMS
#define PROTOCORE_QUIC_MAX_STREAMS PROTOCORE_H3_MAX_STREAMS ///< tracked streams (request + control/QPACK)
#endif

/**
 * @brief Enforce the RFC 7230 §5.4 Host-header requirement (default on).
 *
 * When 1, the server rejects an HTTP/1.1 request with no Host header, or with more than one, with 400 Bad Request. When
 * 0, the server does not require the Host header. That is useful for constrained clients, or for test harnesses that
 * send bare request lines. The multiple-Host rule and the Content-Length validation always apply, for each value of
 * this flag.
 */
#ifndef PROTOCORE_ENFORCE_HOST_HEADER
#define PROTOCORE_ENFORCE_HOST_HEADER 1
#endif

/**
 * @brief Allow SSH password authentication (default on).
 *
 * Set to 0 to limit the SSH server to publickey authentication (RFC 4252 §7). The server then refuses the "password"
 * method, and does not put it in the USERAUTH_FAILURE method list. Publickey auth is always available, for each value
 * of this flag.
 */
#ifndef PROTOCORE_SSH_ALLOW_PASSWORD
#define PROTOCORE_SSH_ALLOW_PASSWORD 1
#endif

/**
 * @brief Maximum failed SSH authentication attempts per connection.
 *
 * RFC 4252 §4 permits the server to disconnect after a small bounded number of
 * failed USERAUTH_REQUESTs. After this many SSH_MSG_USERAUTH_FAILURE responses
 * on one connection the server sends SSH_MSG_DISCONNECT and drops the link.
 * (The publickey "would-be-accepted" probe and a SUCCESS do not count.)
 */
#ifndef SSH_MAX_AUTH_ATTEMPTS
#define SSH_MAX_AUTH_ATTEMPTS 6
#endif

// Minimum spacing between password-change attempts (RFC 4252 sec 8). A change runs the caller's storage write. Thus the
// server answers a request inside this window as a failure (busy), and does not run it.
#ifndef PROTOCORE_SSH_PW_CHANGE_COOLDOWN_MS
#define PROTOCORE_SSH_PW_CHANGE_COOLDOWN_MS 60000u
#endif

/**
 * @brief The storage place of the SSH RSA host private key: the NVS namespace and the item in it.
 *
 * The server reads a DER-encoded PKCS#1/PKCS#8 blob from here at startup. Provisioning writes it
 * once per device (docs/SSH.md). Both names are within the 15-character NVS limit.
 */
#ifndef PROTOCORE_SSH_HOST_KEY_NS
#define PROTOCORE_SSH_HOST_KEY_NS "ssh_host_key"
#endif
#ifndef PROTOCORE_SSH_HOST_KEY_ITEM
#define PROTOCORE_SSH_HOST_KEY_ITEM "priv_der"
#endif

// ---------------------------------------------------------------------------
// Listener pool
// ---------------------------------------------------------------------------

/** @brief Maximum number of simultaneously active listener ports. */
#ifndef MAX_LISTENERS
#define MAX_LISTENERS 3
#endif

/**
 * @brief Maximum simultaneously bound UDP ports (transport-layer UDP service).
 *
 * Sets the size of the fixed pool of the UDP server. One entry for each bound port, e.g. SNMP (:161) and the
 * captive-portal DNS responder (:53). Costs only a few pointers of BSS each.
 */
#ifndef PROTOCORE_MAX_UDP_LISTENERS
#define PROTOCORE_MAX_UDP_LISTENERS 2
#endif

/**
 * @brief Largest UDP datagram a bound port accepts, in bytes.
 *
 * Bounds one datagram, in both directions. The receive trampoline drops a longer inbound datagram, and
 * the transport refuses a longer send. It sets the size of the staging buffer of each entry, which the drain gives to
 * the handler. Must hold the largest datagram any UDP service expects (SNMP messages are the largest user).
 */
#ifndef PROTOCORE_UDP_RX_BUF_SIZE
#define PROTOCORE_UDP_RX_BUF_SIZE 1472
#endif

/**
 * @brief UDP receive ring of each port, in bytes.
 *
 * Backs one bound port's receive ring. The stack's trampoline frames each datagram into it and the drain reads them
 * out. Thus this is how many bytes of datagram, plus a header each, may wait between two poll() calls. The trampoline
 * drops a datagram that does not fit the free space.
 */
#ifndef PROTOCORE_UDP_RX_RING
#define PROTOCORE_UDP_RX_RING 2048
#endif

/** @brief Max accepted connections per throttle window (see PROTOCORE_ENABLE_ACCEPT_THROTTLE). */
#ifndef PROTOCORE_ACCEPT_THROTTLE_MAX
#define PROTOCORE_ACCEPT_THROTTLE_MAX 20
#endif

/** @brief Throttle window length in milliseconds (see PROTOCORE_ENABLE_ACCEPT_THROTTLE). */
#ifndef PROTOCORE_ACCEPT_THROTTLE_WINDOW_MS
#define PROTOCORE_ACCEPT_THROTTLE_WINDOW_MS 1000
#endif

/** @brief Number of source IPv4 addresses tracked by the per-IP throttle (BSS bucket table). */
#ifndef PROTOCORE_PER_IP_THROTTLE_SLOTS
#define PROTOCORE_PER_IP_THROTTLE_SLOTS 16
#endif

/** @brief Max accepted connections per window from one source IP (see PROTOCORE_ENABLE_PER_IP_THROTTLE). */
#ifndef PROTOCORE_PER_IP_THROTTLE_MAX
#define PROTOCORE_PER_IP_THROTTLE_MAX 10
#endif

/** @brief Per-IP throttle window length in milliseconds (see PROTOCORE_ENABLE_PER_IP_THROTTLE). */
#ifndef PROTOCORE_PER_IP_THROTTLE_WINDOW_MS
#define PROTOCORE_PER_IP_THROTTLE_WINDOW_MS 10000
#endif

// ---------------------------------------------------------------------------
// Source-IP allowlist  (accept-time firewall; PROTOCORE_ENABLE_IP_ALLOWLIST)
// ---------------------------------------------------------------------------

/** @brief Number of CIDR rules the source-IP allowlist can hold (BSS table). */
#ifndef PROTOCORE_IP_ALLOWLIST_SLOTS
#define PROTOCORE_IP_ALLOWLIST_SLOTS 8
#endif

// ---------------------------------------------------------------------------
// Trusted reverse-proxy forwarded-client resolution  (PROTOCORE_ENABLE_FORWARDED_TRUST)
// ---------------------------------------------------------------------------

/** @brief Number of trusted-upstream CIDR rules the forwarded-client resolver holds (BSS table). */
#ifndef PROTOCORE_TRUSTED_PROXY_MAX
#define PROTOCORE_TRUSTED_PROXY_MAX 2
#endif

// ---------------------------------------------------------------------------
// Brute-force auth lockout  (per-source-IP; PROTOCORE_ENABLE_AUTH_LOCKOUT)
// ---------------------------------------------------------------------------

/** @brief Number of source IPs the auth lockout tracks (BSS bucket table). */
#ifndef PROTOCORE_AUTH_LOCKOUT_SLOTS
#define PROTOCORE_AUTH_LOCKOUT_SLOTS 16
#endif

/** @brief Consecutive failed auths from one IP before the server locks it out. */
#ifndef PROTOCORE_AUTH_LOCKOUT_THRESHOLD
#define PROTOCORE_AUTH_LOCKOUT_THRESHOLD 5
#endif

/** @brief First lockout duration in ms; doubles on each further failure. */
#ifndef PROTOCORE_AUTH_LOCKOUT_BASE_MS
#define PROTOCORE_AUTH_LOCKOUT_BASE_MS 1000
#endif

/** @brief Maximum lockout duration in ms (the exponential backoff cap). */
#ifndef PROTOCORE_AUTH_LOCKOUT_MAX_MS
#define PROTOCORE_AUTH_LOCKOUT_MAX_MS 300000
#endif

// ---------------------------------------------------------------------------
// CSRF protection  (PROTOCORE_ENABLE_CSRF)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Telnet sizing constants  (PROTOCORE_ENABLE_TELNET must be 1)
// ---------------------------------------------------------------------------

/** @brief Maximum simultaneous Telnet connections. */
#ifndef MAX_TELNET_CONNS
#define MAX_TELNET_CONNS 2
#endif

/** @brief Stack buffer for one Telnet I/O chunk. */
#ifndef TELNET_BUF_SIZE
#define TELNET_BUF_SIZE 256
#endif

// ---------------------------------------------------------------------------
// SSH sizing constants  (PROTOCORE_ENABLE_SSH must be 1)
// ---------------------------------------------------------------------------

/** @brief Maximum simultaneous SSH connections. */
#ifndef MAX_SSH_CONNS
#define MAX_SSH_CONNS 1
#endif

/**
 * @brief The session channels that one connection can have at a time. An open past them gets a failure.
 *
 * Each one adds its window to PROTOCORE_SSH_HELD_CAP. The other channels of the connection are for tunnels.
 */
#ifndef PROTOCORE_SSH_MAX_SESSIONS
#define PROTOCORE_SSH_MAX_SESSIONS (PROTOCORE_SSH_MAX_CHANNELS > 1 ? 2u : 1u)
#endif

/**
 * @brief The receive window of a session channel, in bytes (RFC 4254 sec 5.2).
 *
 * The peer can have this much data on the way when a key exchange starts. The data then waits for the end of the
 * exchange. Thus a larger window makes PROTOCORE_SSH_HELD_CAP larger. The data of a tunnel goes to its socket in the
 * exchange, and SSH_CHAN_WINDOW is the bound of its window.
 */
#ifndef PROTOCORE_SSH_SESSION_WINDOW
#define PROTOCORE_SSH_SESSION_WINDOW (2u * SSH_PKT_BUF_SIZE)
#endif

/**
 * @brief The room for the requests and the channel opens that wait for the end of a key exchange, in bytes.
 *
 * A request that finds no room gets a failure after the exchange.
 */
#ifndef PROTOCORE_SSH_HELD_REQUESTS
#define PROTOCORE_SSH_HELD_REQUESTS 1024u
#endif

/**
 * @brief The room for the messages that wait for the end of a key exchange, in bytes, for each connection.
 *
 * A peer can send messages until it reads the KEXINIT of this end. This end must be ready for an arbitrary number of
 * them (RFC 4253 sec 7.1). Their answers can go out only after the NEWKEYS of this end. Thus these messages wait
 * here.
 *
 * The room has the window of each session, with the head of 11 bytes of each data message that it fills. It also has
 * the requests, and an EOF and a CLOSE of 7 bytes each for every channel. The rest of a message that a service cannot
 * take yet also waits here. The room is a multiple of 16, and the regions after it keep their alignment.
 */
#define PROTOCORE_SSH_HELD_DATA                                                                                        \
    (PROTOCORE_SSH_MAX_SESSIONS *                                                                                      \
     (PROTOCORE_SSH_SESSION_WINDOW + ((PROTOCORE_SSH_SESSION_WINDOW / SSH_CHAN_MAX_PACKET) + 2u) * 11u))
#define PROTOCORE_SSH_HELD_CAP                                                                                         \
    ((PROTOCORE_SSH_HELD_DATA + PROTOCORE_SSH_HELD_REQUESTS + (PROTOCORE_SSH_MAX_CHANNELS * 14u) + 15u) & ~15u)

/**
 * @brief The whole span of one connection: the wire, the session, the exchange, the packet and the rx regions, end to
 *        end. The file ssh.c gives out one such span at a time.
 *
 * This file states it as a number. The offsets that give the sum are in network_drivers/presentation/ssh/common.h, and
 * this file cannot see them. common.h includes both. Thus common.h proves this against the real SSH_SLOT_BORROW.
 * PROTOCORE_SSH_CPUB_MAX has the same arrangement with the PQC key sizes. The PQC span holds the ML-KEM-768 C_INIT of
 * the client in place of the 256 octets of a dh-group14 'e'. A build with sntrup761 also has a second digest of the
 * exchange, because its hash is SHA-512.
 *
 * A packet that is larger than the receive region passes in parts. With SSH compression, the region holds the packet
 * of 35000 octets of RFC 4253 sec 6.1. The largest packet of this end is then the bound of the compressor. Those two
 * make the span larger by 33424 octets.
 */
#ifndef PROTOCORE_SSH_SLOT_BYTES
#if PROTOCORE_ENABLE_SSH_SNTRUP761
#define PROTOCORE_SSH_SLOT_KEX 20704u
#elif PROTOCORE_ENABLE_PQC_KEX
#define PROTOCORE_SSH_SLOT_KEX 20240u
#else
#define PROTOCORE_SSH_SLOT_KEX 19280u
#endif
#if PROTOCORE_ENABLE_SSH_ZLIB
#define PROTOCORE_SSH_SLOT_ZLIB 33424u
#else
#define PROTOCORE_SSH_SLOT_ZLIB 0u
#endif
#define PROTOCORE_SSH_SLOT_BYTES (PROTOCORE_SSH_SLOT_KEX + PROTOCORE_SSH_SLOT_ZLIB + PROTOCORE_SSH_HELD_CAP)
#endif

/**
 * @brief The context of ssh.c: the base of the span of each connection. Each span has a cellblock of its own, of
 *        PROTOCORE_SSH_SLOT_BYTES.
 */
#ifndef PROTOCORE_SSH_BORROW
#define PROTOCORE_SSH_BORROW ((size_t)MAX_SSH_CONNS * sizeof(uint8_t *))
#endif

/**
 * @brief SSH TCP port forwarding (`direct-tcpip`, i.e. `ssh -L`). Default off.
 *
 * When set, the SSH server can open an outbound TCP connection to a host:port that the client names. It then bridges
 * bytes between that socket and the SSH channel. The `ssh_forward` owner does the I/O through the outbound client
 * transport (protocore_client). Thus it needs `PROTOCORE_CLIENT_CONNS >= PROTOCORE_SSH_FWD_MAX`, and a channel pool
 * (`PROTOCORE_SSH_MAX_CHANNELS > 1`). The forward is still opt-in at runtime, and nothing goes through until the
 * application calls `protocore_ssh_forward_begin()`. Off: the channel codec refuses every `direct-tcpip` open, and the
 * device is not an open forward.
 *
 * The SSH client (PROTOCORE_ENABLE_SSH_CLIENT) bridges each `forwarded-tcpip` channel of its reverse tunnel to a local
 * port through the same bridge (RFC 4254 sec 7.2). Thus the default is on in a build with the client, and off in each
 * other build. The server still refuses each `direct-tcpip` open until the application calls the begin above.
 */
#ifndef PROTOCORE_SSH_PORT_FORWARD
#define PROTOCORE_SSH_PORT_FORWARD PROTOCORE_ENABLE_SSH_CLIENT
#endif
#define PROTOCORE_ENABLE_SSH_CLIENT_NEEDS_SSH_PORT_FORWARD PROTOCORE_SSH_PORT_FORWARD
#if PROTOCORE_ENABLE_SSH_CLIENT && !PROTOCORE_ENABLE_SSH_CLIENT_NEEDS_SSH_PORT_FORWARD
#error "ProtoCore: PROTOCORE_ENABLE_SSH_CLIENT needs PROTOCORE_SSH_PORT_FORWARD (the bridge of its forwarded channels)"
#endif

/** @brief Maximum concurrent forwarded TCP connections (must be <= PROTOCORE_CLIENT_CONNS). */
#ifndef PROTOCORE_SSH_FWD_MAX
#define PROTOCORE_SSH_FWD_MAX 2
#endif

/** @brief Maximum forward target hostname length, with the null terminator. */
#ifndef PROTOCORE_SSH_FWD_HOST_MAX
#define PROTOCORE_SSH_FWD_HOST_MAX 64
#endif

/** @brief The time (ms) that the name of a forward target has to resolve, and then the time that its connect has. */
#ifndef PROTOCORE_SSH_FWD_CONNECT_MS
#define PROTOCORE_SSH_FWD_CONNECT_MS 3000
#endif

/**
 * @brief Idle limit (ms) of each connection that an SSH port accepts, and of each port that an ssh -R forward opens.
 *
 * RFC 4254 sets no idle limit, and a session is quiet while its user reads. CONN_TIMEOUT_MS suits a request and its
 * reply, and it would reset a quiet session. Thus an SSH port takes this limit in place of the default of the pool. A
 * client that sends keepalives (ServerAliveInterval) keeps its session for as long as it sends them. The pool has a
 * fixed size. Thus the limit also frees the entry of a peer that left with no FIN.
 */
#ifndef PROTOCORE_SSH_IDLE_MS
#define PROTOCORE_SSH_IDLE_MS 600000u
#endif

/** @brief Max bytes moved per forward channel per poll, target -> client (<= SSH_PKT_BUF_SIZE). */
#ifndef PROTOCORE_SSH_FWD_CHUNK
#define PROTOCORE_SSH_FWD_CHUNK 1024
#endif

/**
 * @brief Maximum concurrent remote-forward listeners (`ssh -R` / `tcpip-forward`).
 *
 * Each accepted client that requests remote forwarding can bind up to this many ports on the device. Each binding uses
 * one `listener_pool[]` entry, and two for the address `localhost`. Thus `MAX_LISTENERS` must have that much headroom
 * above the app's own listeners. A port below 1024 needs `SshConnection.set_privileged_port_cb()`. Remote forwarding
 * shares `PROTOCORE_SSH_PORT_FORWARD` (compiled in) and is inert until `protocore_ssh_forward_begin()`.
 */
#ifndef PROTOCORE_SSH_RFWD_MAX
#define PROTOCORE_SSH_RFWD_MAX 1
#endif

/**
 * @brief Maximum concurrent bridged connections across all remote forwards.
 *
 * Each connection on a forwarded port uses one transport `conn_pool` entry, and one SSH channel. Thus it needs
 * `PROTOCORE_SSH_MAX_CHANNELS` headroom. It also uses one entry here while the bridge back to the client is open.
 */
#ifndef PROTOCORE_SSH_RFWD_BRIDGE_MAX
#define PROTOCORE_SSH_RFWD_BRIDGE_MAX 2
#endif

/**
 * @brief The largest payload that this end sends in one SSH packet (bytes), and the channel data that it asks for.
 *
 * It does not bound the packets of the peer. RFC 4253 sec 6.1: every implementation MUST process an uncompressed
 * payload of 32768 bytes and a total packet of 35000. The reassembly region of each connection holds that packet.
 */
#ifndef SSH_PKT_BUF_SIZE
#define SSH_PKT_BUF_SIZE 2048
#endif

/** @brief Max concurrent open SFTP handles (files + dirs) per SSH connection. */
#ifndef PROTOCORE_SFTP_MAX_HANDLES
#define PROTOCORE_SFTP_MAX_HANDLES 4
#endif

/** @brief SFTP packet-assembly buffer per SFTP channel (bytes); bounds one non-streamed request/response. */
#ifndef PROTOCORE_SFTP_PKT_BUF
#define PROTOCORE_SFTP_PKT_BUF 2048
#endif

/**
 * @brief Largest PROTOCORE_SSH_FXP_DATA payload returned for one READ (a short read - the client re-requests). Kept
 *        within one SSH packet (SSH_PKT_BUF_SIZE minus framing). Thus bump SSH_PKT_BUF_SIZE too for throughput.
 */
#ifndef PROTOCORE_SFTP_MAX_READ
#define PROTOCORE_SFTP_MAX_READ 1024
#endif

/** @brief Largest absolute path the SFTP/SCP server resolves (mount root + request path). */
#ifndef PROTOCORE_FILESYSTEM_PATH_MAX
#define PROTOCORE_FILESYSTEM_PATH_MAX 256
#endif

/**
 * @brief Largest serialized SSH_FXP_NAME entry of one READDIR: filename, `ls -l` longname and attributes. The longname
 *        has the filename in it. Thus the entry has room for two of them. It sets the size of the per-handle stash for
 *        an entry that does not fit. That stash is a field of SftpHandle in session.h. Thus this file states it,
 *        and not the .c of the server.
 */
#ifndef PROTOCORE_SFTP_ENTRY_MAX
#define PROTOCORE_SFTP_ENTRY_MAX (2 * PROTOCORE_FILESYSTEM_PATH_MAX + 96)
#endif

/**
 * @brief Place the per-connection SSH compression state in external PSRAM (ESP32).
 *
 * Like PROTOCORE_H2_POOL_IN_PSRAM / PROTOCORE_TLS_ARENA_IN_PSRAM: moves the compressor pool
 * (MAX_SSH_CONNS of them) to external RAM via `EXT_RAM_BSS_ATTR`. Needs a framework built with
 * `CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y` (tools/psram/README.md).
 */
#ifndef PROTOCORE_SSH_ZLIB_IN_PSRAM
#define PROTOCORE_SSH_ZLIB_IN_PSRAM PROTOCORE_POOLS_IN_PSRAM
#endif

/**
 * @brief Acknowledge that the SSH compressor is in internal DRAM (no PSRAM).
 *
 * The per-connection compressor is ~48 KB. With MAX_SSH_CONNS=1 and no TLS server it fits internal DRAM on a roomy chip
 * (S3 / P4). This does not force PSRAM. It is the same as PROTOCORE_TLS_ACK_MULTI_CONN_DRAM: set it to 1 to accept the
 * internal-DRAM cost when PROTOCORE_SSH_ZLIB_IN_PSRAM is off. If not, the build fails fast on ARDUINO with guidance
 * (below), and not with a raw linker overflow.
 */
#ifndef PROTOCORE_SSH_ZLIB_ACK_DRAM
#define PROTOCORE_SSH_ZLIB_ACK_DRAM 0
#endif

/**
 * @brief SSH s2c DEFLATE sliding-window size in bytes (max back-reference distance). Power of two,
 * 256..32768. Larger = better ratio + more per-connection RAM (the compressor holds a window-sized
 * work buffer + a window-sized hash chain). The client always allocates a 32 KB inflate window. Thus
 * any value here interoperates; 8 KB is a good ratio/RAM balance for terminal + command output.
 */
#ifndef PROTOCORE_SSH_ZLIB_WINDOW
#define PROTOCORE_SSH_ZLIB_WINDOW 8192
#endif

/**
 * @brief Largest uncompressed payload that the s2c compressor accepts in one call (bytes).
 * SSH_PKT_BUF_SIZE bounds outbound SSH payloads. This sets the size of the history+input work buffer
 * of the compressor.
 */
#ifndef PROTOCORE_SSH_ZLIB_MAX_IN
#define PROTOCORE_SSH_ZLIB_MAX_IN 2048
#endif

/** @brief Maximum SSH username length, with the null terminator. */
#ifndef SSH_MAX_USERNAME_LEN
#define SSH_MAX_USERNAME_LEN 32
#endif

/** @brief Maximum SSH password length, with the null terminator. */
#ifndef SSH_MAX_PASSWORD_LEN
#define SSH_MAX_PASSWORD_LEN 64
#endif

// The session layer's per-protocol handler table, one pointer per registered ProtoHandler. Measured at 96 bytes for the
// default PROTO_MAX_HANDLERS of 12, and scales with it. ProtoRegistryNs reads the same table through the same borrow:
// the registry holds nothing of its own. No key material. Thus the plaintext end.
#ifndef PROTOCORE_SESSION_BORROW
#define PROTOCORE_SESSION_BORROW ((size_t)PROTO_MAX_HANDLERS * 8u + 32u)
#endif

// The link state of the signal layer, and the counters around it. Measured at 28 bytes. No key material. Thus the
// plaintext end.
#ifndef PROTOCORE_SIGNALING_BORROW
#define PROTOCORE_SIGNALING_BORROW 64u
#endif

// The trace ring one capture fills. Measured at 176 bytes. No key material. Thus the plaintext end.
#ifndef PROTOCORE_TRACE_CAPTURE_BORROW
#define PROTOCORE_TRACE_CAPTURE_BORROW 256u
#endif

// The power manager's current mode and the two flags around it. Measured at 3 bytes. No key material. Thus the
// plaintext end.
#ifndef PROTOCORE_POWER_MGMT_BORROW
#define PROTOCORE_POWER_MGMT_BORROW 8u
#endif

// The guardrail counters one pass trips against. Measured at 8 bytes. No key material. Thus the plaintext end.
#ifndef PROTOCORE_GUARDRAILS_BORROW
#define PROTOCORE_GUARDRAILS_BORROW 16u
#endif

// The failsafe's armed state and what it reverts to. Measured at 208 bytes. No key material. Thus the plaintext end.
#ifndef PROTOCORE_FAILSAFE_BORROW
#define PROTOCORE_FAILSAFE_BORROW 256u
#endif

// Every worker's task handle, its deferred-callback queue and that queue's storage, plus the pump
// each runs and the flag that stops them. Scales with both maxima: measured at 160 bytes for one
// worker and 1136 for eight, at the default queue depth of 8. No key material. Thus the plaintext end.
#ifndef PROTOCORE_WORKER_BORROW
#define PROTOCORE_WORKER_BORROW                                                                                        \
    ((size_t)PROTOCORE_WORKER_COUNT * ((size_t)PROTOCORE_DEFER_QUEUE_DEPTH * 16u + 64u) + 64u)
#endif

// The four lanes of the preempt queue. Each lane has its item storage, PROTOCORE_PQ_DEPTH items of
// PROTOCORE_PQ_ITEM_SIZE. It also has up to 128 bytes for its queue control block, task handle, handler, context,
// high-water mark and run flag. No key material. Thus the plaintext end.
#ifndef PROTOCORE_PREEMPT_QUEUE_BORROW
#define PROTOCORE_PREEMPT_QUEUE_BORROW (4u * ((size_t)PROTOCORE_PQ_DEPTH * (size_t)PROTOCORE_PQ_ITEM_SIZE + 128u) + 64u)
#endif

// The log ring: PROTOCORE_LOG_LINES lines of PROTOCORE_LOG_LINE_LEN, their severities, and the
// trap. Measured at 3120 bytes. No key material. Thus the plaintext end.
#ifndef PROTOCORE_LOGBUF_BORROW
#define PROTOCORE_LOGBUF_BORROW 3584u
#endif

// The cursor of the flow exporter into the datagram that it fills. Measured at 40 bytes. Flow records carry no key
// material. Thus the plaintext end.
#ifndef PROTOCORE_FLOW_EXPORT_BORROW
#define PROTOCORE_FLOW_EXPORT_BORROW 64u
#endif

// The syslog sender's collector address, facility and the one line it formats. Measured at 342
// bytes. No key material. Thus the plaintext end.
#ifndef PROTOCORE_SYSLOG_BORROW
#define PROTOCORE_SYSLOG_BORROW 512u
#endif

// The trap sender's request id and the PDU it builds. Measured at 1028 bytes. The USM keys sign a v3 trap, and can
// encrypt it. Thus the secure end.
#ifndef PROTOCORE_SNMP_NOTIFY_BORROW
#define PROTOCORE_SNMP_NOTIFY_BORROW 1536u
#endif

// The HTTP client's receive buffer, target and built request. Measured at 3060 bytes. A request
// line carries Authorization headers and a response its bodies. Thus the secure end.
#ifndef PROTOCORE_HTTP_CLIENT_BORROW
#define PROTOCORE_HTTP_CLIENT_BORROW 3584u
#endif

// The SMTP session's command and reply lines, with the base64 AUTH client response (RFC 4954 sec
// 4). Measured at 3104 bytes. That response is a credential. Thus the secure end.
#ifndef PROTOCORE_SMTP_BORROW
#define PROTOCORE_SMTP_BORROW 3584u
#endif

// The three rings of the WebSocket client: received octets, the assembled packet, and the queue to send. Measured at
// 4144 bytes. Over wss those rings hold the cleartext. Thus the secure end.
#ifndef PROTOCORE_WS_CLIENT_BORROW
#define PROTOCORE_WS_CLIENT_BORROW 4608u
#endif

// The USM engine: its engine id and boots, the user, and the auth and privacy keys derived for it
// (RFC 3414). Measured at 8680 bytes. Key material. Thus the secure end.
#ifndef PROTOCORE_SNMP_V3_BORROW
#define PROTOCORE_SNMP_V3_BORROW 9216u
#endif

// The agent's MIB table, its read and write community strings, and the varbinds one request walks.
// Measured at 12512 bytes. A community string is a credential. Thus the secure end.
#ifndef PROTOCORE_SNMP_AGENT_BORROW
#define PROTOCORE_SNMP_AGENT_BORROW 13312u
#endif

// The OAuth 2.0 request body and the token-endpoint reply. Measured at 3072 bytes. The body carries
// the RFC 6749 sec 2.3.1 client password and the reply the issued tokens. Thus the secure end. Only
// the transport calls own it, and those need PROTOCORE_ENABLE_HTTP_CLIENT.
#ifndef PROTOCORE_OAUTH2_BORROW
#define PROTOCORE_OAUTH2_BORROW 3072u
#endif

// The bound roots of the filesystem, and the two buffers for path resolution. Measured at 3296 bytes. Paths and mount
// names. Thus the plaintext end.
#ifndef PROTOCORE_FILESYSTEM_BORROW
#define PROTOCORE_FILESYSTEM_BORROW 3584u
#endif

// The southbound driver table: each driver's name, its point range and the callbacks that reach
// it. Measured at 72 bytes. Field device addresses. Thus the plaintext end.
#ifndef PROTOCORE_SOUTHBOUND_BORROW
#define PROTOCORE_SOUTHBOUND_BORROW 128u
#endif

/**
 * @brief The octets that one send of an SCP download reads from its file: at most one SSH packet of channel data.
 *
 * @note The control line of a download takes its frame in the same buffer. Thus it holds the longest name and its
 * fields.
 */
#ifndef PROTOCORE_SSH_SCP_CHUNK
#define PROTOCORE_SSH_SCP_CHUNK 1024u
#endif

// The SCP server's bound root, its registration flag, one control line's filename, and the buffer of one send of a
// download. File names and file bytes. Thus the plaintext end.
#ifndef PROTOCORE_SSH_SCP_BORROW
#define PROTOCORE_SSH_SCP_BORROW ((size_t)PROTOCORE_FILESYSTEM_PATH_MAX + (size_t)PROTOCORE_SSH_SCP_CHUNK + 16u)
#endif

/**
 * @brief One SSH connection's zlib@openssh.com compressor: both streams and their windows.
 *
 * This file states it as a number. It is the sum of a deflate window, its hash chain, the fixed Huffman tables, and a
 * 32 KB inflate context-takeover window. This file cannot see them, because they are in ssh/transport/comp/comp.c. That
 * translation unit includes both, and proves this against the real SshCompCtx. Same arrangement as
 * PROTOCORE_SSH_SLOT_BYTES.
 */
#ifndef PROTOCORE_SSH_COMP_SLOT_BYTES
#define PROTOCORE_SSH_COMP_SLOT_BYTES 113768u
#endif

/** @brief Every connection's compressor together: the bytes comp.c takes from the plaintext pool. */
#ifndef PROTOCORE_SSH_COMP_BORROW
#define PROTOCORE_SSH_COMP_BORROW ((size_t)MAX_SSH_CONNS * PROTOCORE_SSH_COMP_SLOT_BYTES)
#endif

// The bound root and the registration flag of the SFTP server, and its single response-build buffer. Also the READ
// scratch, two request paths, and one serialized READDIR entry with its longname and its own name. Also a handle on its
// way into a HANDLE response. Measured at 5072 bytes for the default SSH_PKT_BUF_SIZE, PROTOCORE_SFTP_MAX_READ and
// PROTOCORE_FILESYSTEM_PATH_MAX, and scales with all three. File bytes and paths, no key material. Thus the plaintext
// end.
#ifndef PROTOCORE_SSH_SFTP_BORROW
#define PROTOCORE_SSH_SFTP_BORROW                                                                                      \
    ((size_t)SSH_PKT_BUF_SIZE + PROTOCORE_SFTP_MAX_READ + 2u * PROTOCORE_SFTP_ENTRY_MAX +                              \
     3u * PROTOCORE_FILESYSTEM_PATH_MAX + 32u)
#endif

// The bound accessor root of the static file server. Measured at 4 bytes. The per-connection transfer state, which this
// pages out of, is in the session, and not here. A handle, no key material. Thus the plaintext end.
#ifndef PROTOCORE_FILE_SERVING_BORROW
#define PROTOCORE_FILE_SERVING_BORROW 16u
#endif

// The HTTP request parser's streaming-body hooks: the three callbacks an application installs to take a body as it
// arrives. Measured at 24 bytes. Function pointers, no key material. Thus the plaintext end. The per-connection request
// table is http_pool[], and it is not a borrow.
#ifndef PROTOCORE_HTTP_PARSER_BORROW
#define PROTOCORE_HTTP_PARSER_BORROW 32u
#endif

// The live state of the adaptive mDNS announcer. It has its config, the beacon interval, and the contention window. It
// also has the frame total that the promiscuous sink increments, and the channel of the capture. Measured at 80 bytes.
// Beacon timing, no key material. Thus the plaintext end.
#ifndef PROTOCORE_MDNS_ADAPTIVE_BORROW
#define PROTOCORE_MDNS_ADAPTIVE_BORROW 96u
#endif

// The in-flight transfer of the upload service: the sink that gets the streamed body, and the byte count of the last
// chunk. Measured at 32 bytes. Upload bookkeeping, no key material. Thus the plaintext end.
#ifndef PROTOCORE_UPLOAD_SERVICE_BORROW
#define PROTOCORE_UPLOAD_SERVICE_BORROW 48u
#endif

// The session of the SNTP client. It has the epoch of the last accepted reply, and the millisecond of its arrival,
// which the monotonic clock carries between syncs. It also has the cookie that the reply must echo, and the request
// span in flight. Measured at 48 bytes. A wall clock and an anti-spoof cookie, no key material. Thus the plaintext end.
#ifndef PROTOCORE_NTP_SERVICE_BORROW
#define PROTOCORE_NTP_SERVICE_BORROW 64u
#endif

// The rendered `Date` header value, kept between the render and the read of the caller. One IMF-fixdate plus its NUL.
// Thus it is exactly ::PROTOCORE_HTTP_DATE_MAX. The size comes from the fixed-width format of RFC 7231, and it is not a
// knob. A timestamp, no key material. Thus the plaintext end.
//
// The borrow occurs only where a build writes the header.
#ifndef PROTOCORE_HTTP_CLOCK_BORROW
#define PROTOCORE_HTTP_CLOCK_BORROW 32u
#endif

// The NTP server's advertised stratum and reference id. Measured at 8 bytes. Clock metadata, no
// key material. Thus the plaintext end.
#ifndef PROTOCORE_NTP_SERVER_BORROW
#define PROTOCORE_NTP_SERVER_BORROW 16u
#endif

// The mDNS responder's advertised host name, the services and TXT pairs it answers with, and the
// UDP binding it answers on. Measured at 304 bytes. Service names, no key material. Thus the
// plaintext end.
#ifndef PROTOCORE_MDNS_SERVICE_BORROW
#define PROTOCORE_MDNS_SERVICE_BORROW 320u
#endif

/** @brief Bytes that the Telnet console copies out of a receive ring at a time, for the IAC walk. */
#ifndef PROTOCORE_TELNET_RX_CHUNK
#define PROTOCORE_TELNET_RX_CHUNK 128
#endif

// The per-connection NVT table of the Telnet console, and the read scratch that holds one piece of a receive ring for
// the IAC walk. Also the command callback, and the row that a call binds to. Console lines, no key material. Thus the
// plaintext end.
#ifndef PROTOCORE_TELNET_BORROW
#define PROTOCORE_TELNET_BORROW                                                                                        \
    ((size_t)MAX_TELNET_CONNS * (TELNET_BUF_SIZE + 16u) + (size_t)PROTOCORE_TELNET_RX_CHUNK + 32u)
#endif

/** @brief Bytes that the HTTP step copies out of a receive ring at a time, for the parser. */
#ifndef PROTOCORE_HTTP_RX_CHUNK
#define PROTOCORE_HTTP_RX_CHUNK 256
#endif

// The read scratch of the HTTP connection glue, which holds one piece of a receive ring for the parser. Also the
// per-connection pump that the application installs. Request bytes, and no key material. Thus the plaintext end.
#ifndef PROTOCORE_HTTP_CONN_BORROW
#define PROTOCORE_HTTP_CONN_BORROW ((size_t)PROTOCORE_HTTP_RX_CHUNK + 32u)
#endif

// The registered handlers of the HTTP surface: the not-found handler, and the edge-cache fetch pump when the build has
// that capability. Measured at 8 bytes, 16 with PROTOCORE_ENABLE_EDGE_CACHE. Function pointers, no key material. Thus
// the plaintext end.
#ifndef PROTOCORE_HTTP_BORROW
#define PROTOCORE_HTTP_BORROW 32u
#endif

// The connection-to-stream map of the SSH network layer. It has the socket of each SSH connection, and the pool that
// the handle indexes. It also has the socket that each channel bridges, and the one-time init flag. Measured at 20
// bytes for the default MAX_SSH_CONNS of 1, 24 with PROTOCORE_SSH_MAX_CHANNELS at 4, and scales with both. Connection
// numbers and socket handles, no key material. Thus the plaintext end.
#ifndef PROTOCORE_SSH_NETWORK_BORROW
#define PROTOCORE_SSH_NETWORK_BORROW ((size_t)MAX_SSH_CONNS * (4u + 4u * PROTOCORE_SSH_MAX_CHANNELS) + 16u)
#endif

// The tunnels of the SSH port forward that wait for the name of their host. Each channel has a row for the name, the
// port and the start of the wait. The size scales with MAX_SSH_CONNS, PROTOCORE_SSH_MAX_CHANNELS and
// PROTOCORE_SSH_FWD_HOST_MAX. Host names, no key material. Thus the plaintext end.
#ifndef PROTOCORE_SSH_FORWARD_BORROW
#define PROTOCORE_SSH_FORWARD_BORROW                                                                                   \
    ((size_t)MAX_SSH_CONNS * PROTOCORE_SSH_MAX_CHANNELS * (PROTOCORE_SSH_FWD_HOST_MAX + 12u))
#endif

// The per-connection teardown flag of the SSH listen role, one octet for each connection. Measured at 1 byte for the
// default MAX_SSH_CONNS of 1, and scales with it. No key material. Thus the plaintext end.
#ifndef PROTOCORE_SSH_SERVER_BORROW
#define PROTOCORE_SSH_SERVER_BORROW ((size_t)MAX_SSH_CONNS + 8u)
#endif

// The RCWL-0516's debounce and hold state and the GPIO pin it samples. Measured at 28 bytes. A pin
// level. Thus the plaintext end.
#ifndef PROTOCORE_RCWL0516_BORROW
#define PROTOCORE_RCWL0516_BORROW 32u
#endif

// The SEN0192's motion state: the debounced level, its event count and when it last went active.
// Measured at 24 bytes. A pin level and a counter. Thus the plaintext end.
#ifndef PROTOCORE_SEN0192_BORROW
#define PROTOCORE_SEN0192_BORROW 32u
#endif

// The FTP client session: its two socket handles, the step it is on and the reply buffer it reads
// control lines into. Measured at 1320 bytes. A path and a reply line. Thus the plaintext end.
#ifndef PROTOCORE_FTP_SESSION_BORROW
#define PROTOCORE_FTP_SESSION_BORROW 1536u
#endif

// The StatsD client's collector address, its tag string, and the one line it formats at a time.
// Measured at 398 bytes. No key material. Thus the plaintext end.
#ifndef PROTOCORE_STATSD_BORROW
#define PROTOCORE_STATSD_BORROW 512u
#endif

// One parsed GraphQL document, and the execution that walks it. Measured at 4520 bytes. No key material. Thus the
// plaintext end.
#ifndef PROTOCORE_GRAPHQL_BORROW
#define PROTOCORE_GRAPHQL_BORROW 5120u
#endif

// The LwM2M TLV codec's two cursors, one per direction. Measured at 64 bytes. No key material. Thus the plaintext end.
#ifndef PROTOCORE_LWM2M_TLV_BORROW
#define PROTOCORE_LWM2M_TLV_BORROW 128u
#endif

// The resource table of the CoAP server, the path and query that it splits out, and its message buffers. The table, the
// path, the query and the deduplication cache take 2816 bytes. Add the payload buffer of the handler and the outbound
// datagram, at their configured sizes. Add the Block1 reassembly buffer with block-wise transfer on, and the observer
// list with Observe on. No key material, because the DTLS keys are in coaps_server. Thus the plaintext end.
#ifndef PROTOCORE_COAP_BORROW
#define PROTOCORE_COAP_BORROW                                                                                          \
    (2816u + (size_t)PROTOCORE_COAP_MAX_PAYLOAD + (size_t)PROTOCORE_COAP_MSG_BUF_SIZE +                                \
     (size_t)PROTOCORE_ENABLE_COAP_BLOCK * ((size_t)PROTOCORE_COAP_BLOCK1_MAX + (size_t)PROTOCORE_COAP_MAX_PATH +      \
                                            (size_t)PROTOCORE_COAP_MAX_QUERY + 80u) +                                  \
     (size_t)PROTOCORE_ENABLE_COAP_OBSERVE *                                                                           \
         ((size_t)PROTOCORE_COAP_MAX_OBSERVERS * ((size_t)PROTOCORE_COAP_MAX_QUERY + 96u) + 32u))
#endif

// The connection pool and the ingest ring of the DTLS CoAP server, with its Ed25519 seed and cookie key. Measured at
// 33664 bytes. Each entry has a whole DtlsConn, whose ks_store is PROTOCORE_TLS13_KS_BORROW. Thus the pool follows the
// width of the key schedule. Key material, and thus the secure end.
#ifndef PROTOCORE_COAPS_SERVER_BORROW
#define PROTOCORE_COAPS_SERVER_BORROW 34816u
#endif

// The MQTT session: its transport connection, keep-alive timers, inflight table and topic. Measured at 304 bytes. It is
// beside the wire buffers that this module already takes from the secure end. It uses the same end, because a retained
// topic and packet ids describe secured traffic.
#ifndef PROTOCORE_MQTT_BORROW
#define PROTOCORE_MQTT_BORROW 512u
#endif

// The writer and reader rows of the protobuf codec, one pair for each entry. Measured at 224 bytes. No key material.
// Thus the plaintext end.
#ifndef PROTOCORE_PROTOBUF_BORROW
#define PROTOCORE_PROTOBUF_BORROW 512u
#endif

// The one Sparkplug metric in the encode or the decode. Measured at 256 bytes. No key material. Thus the plaintext end.
#ifndef PROTOCORE_SPARKPLUG_BORROW
#define PROTOCORE_SPARKPLUG_BORROW 512u
#endif

// The collector address of the UDP telemetry sender, and the line that it builds. Measured at 56 bytes. No key
// material. Thus the plaintext end.
#ifndef PROTOCORE_UDP_TELEMETRY_BORROW
#define PROTOCORE_UDP_TELEMETRY_BORROW 128u
#endif

/**
 * @brief The bytes that one cell costs beyond its payload. MMgr adds two words and rounds the payload up to
 *        a word.
 */
#define PROTOCORE_CELL_COST (3u * sizeof(size_t))
/**
 * @brief The cellblock of one module span: the span and the cost of its cell, in whole MMGR_ALIGN_BYTES.
 *
 * @param[in] span_ The bytes of the span.
 * @note A module span has a cellblock of its own, apart from the arenas. Thus the size of one module does not change
 *       the room of the others, and a flag can place one span alone.
 */
#define PROTOCORE_CELLBLOCK_BYTES(span_)                                                                               \
    ((((size_t)(span_) + PROTOCORE_CELL_COST + MMGR_ALIGN_BYTES) - 1u) / MMGR_ALIGN_BYTES * MMGR_ALIGN_BYTES)

#include "src/ethernet/ethernet_defines.h" // IDEMIP_TOTAL_BORROW and the frame, header and address lengths
/**
 * @brief The cells of the stack module: 32 units that the interfaces share, and 11 units on each interface.
 */
#define PROTOCORE_STACK_CELLS (32u + (11u * IDEMIP_NETIF_COUNT))
/**
 * @brief The context of the stack module: one pointer for each cell, and the pointer and the descriptor of the
 *        reply buffer of each interface. 64 bytes hold the state and the padding.
 */
#ifndef PROTOCORE_STACK_BORROW
#define PROTOCORE_STACK_BORROW                                                                                         \
    ((PROTOCORE_STACK_CELLS * sizeof(uint8_t *)) + (IDEMIP_NETIF_COUNT * (sizeof(uint8_t *) + 1u)) + 64u)
#endif
/**
 * @brief The cellblock of the units of idemIP: each unit and the cost of its cell, in whole MMGR_ALIGN_BYTES.
 *
 * @note The units have a cellblock of their own, apart from the plaintext arena. Thus the stack always has the bytes
 *       that its units need.
 */
#define PROTOCORE_STACK_CELLBLOCK_BYTES                                                                                \
    IDEMIP_ROUND_UP(IDEMIP_TOTAL_BORROW + (PROTOCORE_STACK_CELLS * PROTOCORE_CELL_COST), MMGR_ALIGN_BYTES)

// The temporary borrows that one context can have at a time, one term for each module. Each term is the deepest nest of
// its module, with the cost of its cells. A static_assert in the module proves the term against the real borrows. A
// build without the module has a term of zero.

// One line of the console, and the values of a failed call.
#define PROTOCORE_PLAIN_WORK_CONSOLE (576u + (2u * PROTOCORE_CELL_COST))
// The document of diag(): each flag as "false", and each size with ten digits.
#define PROTOCORE_PLAIN_WORK_DIAG (975u + PROTOCORE_CELL_COST)
// One dispatch of the SSH server: its reply, and the parts of a public key login or the output of the compressor.
#if PROTOCORE_ENABLE_SSH
#define PROTOCORE_PLAIN_WORK_SSH ((2u * SSH_PKT_BUF_SIZE) + 512u + (8u * PROTOCORE_CELL_COST))
#else
#define PROTOCORE_PLAIN_WORK_SSH 0u
#endif
// One dispatch of the SSH client. It can run in another context at the same time as the server.
#if PROTOCORE_ENABLE_SSH_CLIENT
#define PROTOCORE_PLAIN_WORK_SSH_CLIENT ((2u * SSH_PKT_BUF_SIZE) + 512u + (8u * PROTOCORE_CELL_COST))
#else
#define PROTOCORE_PLAIN_WORK_SSH_CLIENT 0u
#endif
// The compressor of one WebSocket message: its state and its output. PROTOCORE_WS_DEFLATE_MAX bounds the message.
#if PROTOCORE_ENABLE_WEBSOCKET && PROTOCORE_ENABLE_WS_DEFLATE
#define PROTOCORE_PLAIN_WORK_WS_SEND                                                                                   \
    (4096u + PROTOCORE_WS_DEFLATE_MAX + (PROTOCORE_WS_DEFLATE_MAX / 8u) + 16u + (2u * PROTOCORE_CELL_COST))
#else
#define PROTOCORE_PLAIN_WORK_WS_SEND 0u
#endif
// The decompressor of one WebSocket message: the message with its marker, its output and the tables. They go back
// before the application gets the message.
#if PROTOCORE_ENABLE_WEBSOCKET && PROTOCORE_ENABLE_WS_DEFLATE
#define PROTOCORE_PLAIN_WORK_WS_RECV (1536u + (2u * WS_FRAME_SIZE) + 4u + (3u * PROTOCORE_CELL_COST))
#else
#define PROTOCORE_PLAIN_WORK_WS_RECV 0u
#endif
// The key of a control message, and the JSON that its callback can publish.
#if PROTOCORE_ENABLE_DASHBOARD
#define PROTOCORE_PLAIN_WORK_DASHBOARD (32u + PROTOCORE_DASHBOARD_JSON_BUF + MAX_PATH_LEN + (3u * PROTOCORE_CELL_COST))
#else
#define PROTOCORE_PLAIN_WORK_DASHBOARD 0u
#endif
// One line of the web terminal.
#if PROTOCORE_ENABLE_WEB_TERMINAL
#define PROTOCORE_PLAIN_WORK_TERMINAL (TERM_TX_BUF_SIZE + PROTOCORE_CELL_COST)
#else
#define PROTOCORE_PLAIN_WORK_TERMINAL 0u
#endif
// The path of a static request, and the head of the answer with its entity-tag and its date.
#if PROTOCORE_ENABLE_FILE_SERVING
#define PROTOCORE_PLAIN_WORK_FILE (MAX_PATH_LEN + RESP_HDR_BUF_SIZE + 72u + (2u * PROTOCORE_CELL_COST))
#else
#define PROTOCORE_PLAIN_WORK_FILE 0u
#endif
// The Cache-Control list of an answer of the origin.
#if PROTOCORE_ENABLE_EDGE_CACHE
#define PROTOCORE_PLAIN_WORK_EDGE_CACHE (128u + PROTOCORE_CELL_COST)
#else
#define PROTOCORE_PLAIN_WORK_EDGE_CACHE 0u
#endif
// The claims of a token, and its JOSE header with the value of `alg`.
#if PROTOCORE_ENABLE_JWT
#define PROTOCORE_PLAIN_WORK_JWT (PROTOCORE_JWT_MAX_LEN + 104u + (2u * PROTOCORE_CELL_COST))
#else
#define PROTOCORE_PLAIN_WORK_JWT 0u
#endif
// The decoded parts of an ID token, and one string of its payload after its decode.
#if PROTOCORE_ENABLE_OIDC
#define PROTOCORE_PLAIN_WORK_OIDC (1024u + (2u * PROTOCORE_OIDC_MAX_LEN) + 1u + (2u * PROTOCORE_CELL_COST))
#else
#define PROTOCORE_PLAIN_WORK_OIDC 0u
#endif
// The digits of one integer of WAMP.
#if PROTOCORE_ENABLE_WAMP
#define PROTOCORE_PLAIN_WORK_WAMP (24u + PROTOCORE_CELL_COST)
#else
#define PROTOCORE_PLAIN_WORK_WAMP 0u
#endif
// One frame of the Thread co-processor with no escapes.
#if PROTOCORE_ENABLE_THREAD
#define PROTOCORE_PLAIN_WORK_THREAD (PROTOCORE_THREAD_MAX_DATA + 2u + PROTOCORE_CELL_COST)
#else
#define PROTOCORE_PLAIN_WORK_THREAD 0u
#endif

/**
 * @brief The octets that the temporary borrows of one context take together, DERIVED.
 *
 * This is the sum of each term, and not the deepest nest. Thus it covers each nest of the modules, also one that a
 * callback of the application makes. The compressor and the decompressor of a WebSocket message do not nest.
 */
#define PROTOCORE_PLAINTEXT_SCRATCH                                                                                    \
    (PROTOCORE_PLAIN_WORK_CONSOLE + PROTOCORE_PLAIN_WORK_DIAG + PROTOCORE_PLAIN_WORK_SSH +                             \
     PROTOCORE_PLAIN_WORK_SSH_CLIENT +                                                                                 \
     (PROTOCORE_PLAIN_WORK_WS_SEND > PROTOCORE_PLAIN_WORK_WS_RECV ? PROTOCORE_PLAIN_WORK_WS_SEND                       \
                                                                  : PROTOCORE_PLAIN_WORK_WS_RECV) +                    \
     PROTOCORE_PLAIN_WORK_DASHBOARD + PROTOCORE_PLAIN_WORK_TERMINAL + PROTOCORE_PLAIN_WORK_FILE +                      \
     PROTOCORE_PLAIN_WORK_EDGE_CACHE + PROTOCORE_PLAIN_WORK_JWT + PROTOCORE_PLAIN_WORK_OIDC +                          \
     PROTOCORE_PLAIN_WORK_WAMP + PROTOCORE_PLAIN_WORK_THREAD)

/**
 * @brief The room for each body that waits for the send window of its connection, and for a DNS answer over TCP.
 *
 * A body with no room gives an error answer to its client. A body never takes the octets of
 * PROTOCORE_PLAINTEXT_SCRATCH.
 */
#ifndef PROTOCORE_PLAINTEXT_BODY_ROOM
#define PROTOCORE_PLAINTEXT_BODY_ROOM 10240
#endif

/**
 * @brief The octets of the plaintext arena of the library, DERIVED.
 *
 * Each worker with no arena of its own borrows from this one. Thus it has the scratch of each worker.
 */
#ifndef PROTOCORE_PLAINTEXT_ARENA_SIZE
#define PROTOCORE_PLAINTEXT_ARENA_SIZE                                                                                 \
    ((PROTOCORE_WORKER_COUNT * PROTOCORE_PLAINTEXT_SCRATCH) + PROTOCORE_PLAINTEXT_BODY_ROOM + 256u)
#endif

/**
 * @brief Compile the library's internal debug checks (default 0 = off).
 *
 * Deliberately NOT tied to NDEBUG. The toolchain that builds the library decides if it defines NDEBUG, and the Arduino
 * ESP32 core does not define it. Thus a switch on NDEBUG is a choice that no person makes. This is the switch that the
 * project controls.
 *
 * What it enables: the owner tripwire of the pools. It records the first execution context that touches each partition,
 * and asserts that every later borrow matches. That catches a borrow crossing tasks - the one way the lock-free
 * single-accessor invariant can break - and turns a silent cross-core race into an immediate failure.
 *
 * Measured cost on an ESP32-S3 at 240 MHz: ~52 cycles for each pool entry point, and a mark + alloc + release touches
 * three of them. Thus about 156 cycles on every borrow. Pay it while you find a memory bug, and do not ship it.
 */
#ifndef PROTOCORE_DEBUG_CHECKS
#define PROTOCORE_DEBUG_CHECKS 0
#endif

/**
 * @brief Bytes a worker's generator draws before it redraws its seed from the platform.
 *
 * The pace of the generator, and not of a caller. Nothing in crypto/rng/rng.h lets a consumer ask for a reseed. A
 * consumer that can ask sets the rate, and the module that asks most often then sets it for all. The generator answers
 * a draw from the keystream, and draws a new seed after it spends this budget.
 *
 * Lower spends more platform entropy for a shorter window per seed; higher does the reverse. The forward ratchet
 * already makes an earlier draw unrecoverable from the current state. Thus this bounds the other direction, the life of
 * one platform draw, and not backward secrecy.
 */
#ifndef PROTOCORE_RAND_RESEED_BYTES
#define PROTOCORE_RAND_RESEED_BYTES (1u << 20)
#endif

/**
 * @brief The requests of HMAC_DRBG between two reseeds (SP 800-90A sec 10.1.2.5, reseed_interval).
 *
 * The generate algorithm refuses a request after this many. The draw over the platform then takes new entropy input.
 * SP 800-90A Table 2 allows at most 2^48. A static_assert in hmac_drbg.c holds the value in [1, 2^48].
 */
#ifndef PROTOCORE_HMAC_DRBG_RESEED_INTERVAL
#define PROTOCORE_HMAC_DRBG_RESEED_INTERVAL (UINT64_C(1) << 16)
#endif

// ---------------------------------------------------------------------------
// One gate per crypto primitive
// ---------------------------------------------------------------------------
// Exactly one of these wraps each module under crypto/. Thus a build turns a primitive off by name. It does not
// need to know which consumer pulls it in. This file states them, and not the header of each module, because the six
// derived below read the feature flags. Those flags all have their values above.
//
// The six derived ones keep the expression of their consumer as it is. The rest stand at 1. Each one has an #ifndef
// guard. Thus -D on the command line wins.

// One IKE SA's crypto: the cookie hash, the prf+ chain, the AUTH MAC and the ECDSA / RSA signature,
// which run in sequence. The signature is the largest.
#ifndef PROTOCORE_IKE_BORROW
#define PROTOCORE_IKE_BORROW PROTOCORE_CRYPTO_BORROW_MAX
#endif

// The largest working set any single crypto operation takes. An owner that runs several in sequence out of one region
// sizes it by this, and does not state the comparison again.
#ifndef PROTOCORE_CRYPTO_BORROW_MAX
#define PROTOCORE_CRYPTO_BORROW_MAX PROTOCORE_HMAC_SHA512_BORROW
#endif

// QUIC packet keys: the HKDF's bytes, then the packet key and header-protection key it expands into
// before each becomes a keyed context.
#ifndef PROTOCORE_QUIC_KEYS_BORROW
#define PROTOCORE_QUIC_KEYS_BORROW (PROTOCORE_HKDF_BORROW + 32)
#endif

// ECDSA hashes the message with SHA-256, then the software path draws its nonce from an RFC 6979
// HMAC-DRBG. The two run in sequence; the sum is the bound either way.
#ifndef PROTOCORE_ECDSA_BORROW
#define PROTOCORE_ECDSA_BORROW (PROTOCORE_SHA256_BORROW + PROTOCORE_HMAC_SHA256_BORROW)
#endif

// The same at the width of SHA-384: one HMAC-SHA384, a 48-byte T(i) block, and the same 514-byte HkdfLabel region. The
// RFC 8446 sec 7.1 field widths set the cap of that region, and not the hash.
#ifndef PROTOCORE_HKDF_SHA384_BORROW
#define PROTOCORE_HKDF_SHA384_BORROW (PROTOCORE_HMAC_SHA384_BORROW + 48 + 514)
#endif

// HKDF drives one HMAC-SHA256 and holds the T(i) block and the HkdfLabel it builds.
#ifndef PROTOCORE_HKDF_BORROW
#define PROTOCORE_HKDF_BORROW (PROTOCORE_HMAC_SHA256_BORROW + 32 + 514)
#endif

// The RFC 4253 sec 7.2 KDF runs one exchange-hash digest and accumulates the K1 || K2 chain behind it. SSH_KDF_MAX
// (128) bounds the chain.
#ifndef PROTOCORE_SSH_KDF_BORROW
#define PROTOCORE_SSH_KDF_BORROW (PROTOCORE_SSH_KEXHASH_BORROW + 128)
#endif

// The two tables a module holds for the life of the program and not for the life of a call. They take the persistent
// end of the arena. This file states them for the same reason as each working set. The build declares the borrows, and
// the pool takes its size from them. The pool has no room for a borrow that the build does not declare.
#ifndef PROTOCORE_WORK_ROUTE_TABLE
#define PROTOCORE_WORK_ROUTE_TABLE (MAX_ROUTES * 104 + 16) // HttpRoute is 88 with every gated id compiled
#endif

/** @brief The route table's borrow: every entry plus the count. Proved in http_route.c. */
#ifndef PROTOCORE_HTTP_ROUTE_BORROW
#define PROTOCORE_HTTP_ROUTE_BORROW PROTOCORE_WORK_ROUTE_TABLE
#endif

// The routes are a gated module, and it is off by default. The term is the borrow only where the build has the table.
/**
 * @brief The HTTP auth borrow: the credential table, then the SHA-256 bytes behind it.
 *
 * Both regions of one span. The table lasts the life of the program, and the hash scratch does not. But the span holds
 * the worst case over the whole chain of an entry one time, and no call goes past it. Thus the digest nonce and the
 * Basic check run out of the same borrow the table sits in. Proved in http/auth.c.
 */
#ifndef PROTOCORE_HTTP_AUTH_BORROW
#define PROTOCORE_HTTP_AUTH_BORROW ((size_t)PROTOCORE_WORK_AUTH_TABLE + PROTOCORE_SHA256_BORROW)
#endif

#ifndef PROTOCORE_WORK_AUTH_TABLE
#define PROTOCORE_WORK_AUTH_TABLE (MAX_ROUTES * (3 * MAX_AUTH_LEN + 8) + 32) // AuthCred is 3*MAX_AUTH_LEN + 1
#endif
// The SSH host key on the software RSA backend. The private exponent comes from the persistent end, for the life of the
// program. The PKCS#8 DER is a borrow while protocore_ssh_rsa_load_pubkey walks it.
#ifndef PROTOCORE_WORK_SSH_HOST_KEY
#define PROTOCORE_WORK_SSH_HOST_KEY (256 + 1700 + 16) // PROTOCORE_RSA_KEY_BYTES + SSH_RSA_KEY_DER_MAX + alignment
#endif

#ifndef PROTOCORE_H2_SERVER_BORROW
#define PROTOCORE_H2_SERVER_BORROW ((size_t)MAX_CONNS * 16 + 64) // one pointer + one mask for each connection
#endif

// ---------------------------------------------------------------------------
// Static RAM (BSS) usage table
// ---------------------------------------------------------------------------
//
// All library memory is in BSS - allocated at link time, zero-initialized by
// the C runtime, never heap-allocated after begin(). The table below shows
// the contribution of every feature at its default constant values.
//
// Sizes are for ESP32 (32-bit pointers, int = 4 B). Where a size depends on a macro, the table gives the formula. Thus
// you can calculate the effect of each change.
//
// ```
// ┌──────────────────────────────┬──────────────────────────────────────────────────────────────┬──────────┐
// │ Symbol / pool                │ Size formula                                                 │ Default  │
// ├──────────────────────────────┼──────────────────────────────────────────────────────────────┼──────────┤
// │ TRANSPORT LAYER (always on)  │                                                              │          │
// │  conn_pool[MAX_CONNS]        │ MAX_CONNS × (RX_BUF_SIZE + 22)                              │  4 168 B │
// │  listener_pool[MAX_LISTENERS]│ MAX_LISTENERS × (StaticQueue_t≈48 + EVT_QUEUE_DEPTH×12 + 18)│    654 B │
// │  conn_timeout_ms             │ 4 B                                                          │      4 B │
// │  TRANSPORT SUBTOTAL          │                                                              │  4 826 B │
// ├──────────────────────────────┼──────────────────────────────────────────────────────────────┼──────────┤
// │ HTTP PRESENTATION (always on)│                                                              │          │
// │  http_pool[MAX_CONNS]        │ MAX_CONNS × (MAX_PATH_LEN + MAX_QUERY_LEN                   │          │
// │                              │   + MAX_HEADERS×(MAX_KEY_LEN+MAX_VAL_LEN)                   │          │
// │                              │   + MAX_QUERY_PARAMS×(QUERY_KEY_LEN+QUERY_VAL_LEN)          │          │
// │                              │   + BODY_BUF_SIZE + 50)                                     │  6 668 B │
// │  HTTP SUBTOTAL               │                                                              │  6 668 B │
// ├──────────────────────────────┼──────────────────────────────────────────────────────────────┼──────────┤
// │ WEBSOCKET (PROTOCORE_ENABLE_WEBSOCKET=1)                                                        │          │
// │  ws_pool[MAX_WS_CONNS]       │ MAX_WS_CONNS × (WS_FRAME_SIZE + 29)                         │  1 082 B │
// ├──────────────────────────────┼──────────────────────────────────────────────────────────────┼──────────┤
// │ SSE (PROTOCORE_ENABLE_SSE=1)     │                                                              │          │
// │  protocore_sse_pool[MAX_SSE_CONNS]     │ MAX_SSE_CONNS × (MAX_PATH_LEN + 3)                          │    134 B │
// ├──────────────────────────────┼──────────────────────────────────────────────────────────────┼──────────┤
// │ SSH (PROTOCORE_ENABLE_SSH=1)     │                                                              │          │
// │  ssh_pool[MAX_SSH_CONNS]     │ MAX_SSH_CONNS × (SSH_PKT_BUF_SIZE + 22)                     │  2 070 B │
// │  ssh_keys[MAX_SSH_CONNS]     │ MAX_SSH_CONNS × sizeof(SshKeyMat)                            │   1187 B │
// │   └─ SshKeyMat (all builds)  │   2×aes_key[32] + 2×aes_iv[16] + 2×mac_key[64]               │          │
// │                              │   + 2×chacha_key[64] + 3 flags = 355 B, plus the two keyed   │          │
// │                              │   GCM contexts 2×PROTOCORE_AESGCM_BORROW (832 B on a vendor AEAD).    │          │
// │                              │   The contexts buy ~9,200 cycles per packet - a FIXED cost   │          │
// │                              │   that dominates small interactive traffic (see aesgcm.h).   │          │
// │                              │   CTR still rebuilds its schedule in scratch per packet.     │          │
// │  ssh_dh[MAX_SSH_CONNS]       │ MAX_SSH_CONNS × (3×protocore_bignum[256] + H[32] + 1)              │    801 B │
// │  crypto_work[]               │ PROTOCORE_CRYPTO_WORK_SIZE (scratch, wiped after each use)         │  2 144 B │
// │  SSH SUBTOTAL                │                                                              │  5 370 B │
// ├──────────────────────────────┼──────────────────────────────────────────────────────────────┼──────────┤
// │ GRAND TOTAL (all features)   │                                                              │ ≈18 KB   │
// └──────────────────────────────┴──────────────────────────────────────────────────────────────┴──────────┘
// ```
//
// ESP32 has 320 KB of SRAM, and the library uses ~5–18 KB, by its features. Stack use is separate. The largest frame is
// in the SSH DH key exchange: ~256 B for the protocore_bignum private scalar on the call stack, until ssh_dh_finish()
// zeroes it.
//
// SSH KEY MATERIAL IS NOT IN THE TABLE ABOVE intentionally:
//   - No static array holds the RSA host private key. At sign time, the code
//     loads it from NVS into a local stack frame, and uses it one time. It then
//     zeroes it (volatile memset) before the function returns.
//   - AES session keys and HMAC keys are in ssh_keys[] (above). That is a BSS
//     symbol separate from ssh_pool[]. Thus a buffer overflow in the packet
//     receive path (ssh_pool[].pkt_buf) must cross a distinct linker symbol to
//     get to the key material. That is a significant barrier against heap/BSS
//     spray attacks.
//   - The DH ephemeral private scalar y is in ssh_dh[].y. The code zeroes it
//     immediately after it derives the shared secret K.
//   - mmgr_buf_zero() zeroes crypto_work[] after every use. Thus no bignum
//     intermediate stays in memory, and that also applies to the partial
//     products that hold key material.

// ---------------------------------------------------------------------------
// Protocol identifier
// ---------------------------------------------------------------------------

/**
 * @brief Application protocol of a listener port or connection.
 *
 * Stored in both Listener::proto and TcpConn::proto. The session layer uses
 * this to route events to the correct protocol handler without branching on
 * port numbers.
 *
 * All values are always present, for each set of feature flags, because the enum is a part of the listener API. Feature
 * flags gate the implementation, and not the identifier.
 */
EMBED_ENUM_BYTE(
    ProtoConn,
    PROTO_NONE = 0,     ///< Unassigned value.
    PROTO_HTTP = 1,     ///< HTTP/1.1 with optional WS and SSE upgrades.
    PROTO_TELNET = 2,   ///< Telnet (RFC 854).
    PROTO_SSH = 3,      ///< SSH (RFC 4253/4252/4254).
    PROTO_MODBUS = 4,   ///< Modbus TCP slave (Modbus Application Protocol).
    PROTO_OPCUA = 5,    ///< OPC UA Binary (UA-TCP) server.
    PROTO_SSH_RFWD = 6, ///< SSH remote-forward listener (ssh -R): accepts bridge to a forwarded-tcpip channel.
    PROTO_RELAY = 7,    ///< TCP port-forward / DNAT (PROTOCORE_ENABLE_RELAY): bridge to an origin client connection.
    PROTO_BRIDGE = 8,   ///< address:port -> hardware bus (PROTOCORE_ENABLE_IFACE_BRIDGE): UART/SPI/I2C device server.
    PROTO_NTRIP_CASTER = 9, ///< NTRIP caster (PROTOCORE_ENABLE_NTRIP_CASTER): serves RTCM3 corrections to rovers.
    PROTO_MESH =
        10,         ///< Edge-cache sibling link (PROTOCORE_ENABLE_EDGE_MESH): answers a peer's content-addressed query.
    PROTO_UDP = 11, ///< A bound datagram port. Each datagram carries its own peer, and the port does not hold one peer.
);

/**
 * @brief What an interface is, and the filter that selects one.
 *
 * One set of values for both jobs. A registered interface carries its kind, and layer 1 keeps the registry. A route or
 * a connection carries the same value as a filter, where PROTOCORE_IF_ANY means "no filter". At accept time, the server
 * stamps a connection with wifi or eth, from a compare of its local IP with the softAP IP. The application registers a
 * bus or radio interface, and the forward plane treats it as each other interface.
 */
EMBED_ENUM_BYTE(protocore_if_kind,
                PROTOCORE_IF_ANY = 0,      ///< unspecified kind, and the filter that matches any interface
                PROTOCORE_IF_WIFI_STA = 1, ///< station interface (joined to an AP / your LAN)
                PROTOCORE_IF_WIFI_AP = 2,  ///< softAP interface (clients joined to the device)
                PROTOCORE_IF_ETH = 3,      ///< wired Ethernet PHY
                PROTOCORE_IF_BUS = 4,      ///< a bus bridged onto the network (uart, spi, can)
                PROTOCORE_IF_RADIO = 5,    ///< a non-wifi radio
);

// --- feature dependency guards (centralized; see the BUILD-FLAG DEPENDENCY TREE
//     near the top of this file). A child feature requires its parent(s). ---

/** @brief Number of simultaneous outbound client connections (BSS pool size). */
#ifndef PROTOCORE_CLIENT_CONNS
#if PROTOCORE_ENABLE_SSH_CLIENT
// The reverse-SSH tunnel holds the connection to the remote server, plus one local bridge for each forwarded channel.
// Thus the pool must cover 1 + PROTOCORE_SSH_CLIENT_MAX_CHANNELS or channels past the pool fail to bridge.
#define PROTOCORE_CLIENT_CONNS (1 + PROTOCORE_SSH_CLIENT_MAX_CHANNELS)
#else
#define PROTOCORE_CLIENT_CONNS 2
#endif
#endif

/**
 * @brief Per-connection wire receive ring size (bytes).
 *
 * Holds plaintext (plain) or ciphertext (TLS). The transport ACKs on consume (TcpClient.read reopens the window). Thus
 * for a large inbound transfer to never stall the ring must hold a full TCP receive window: keep
 * PROTOCORE_CLIENT_RX_BUF >= TCP_WND (~5.7 KB). The 8192 default clears that, and a multi-KB TLS handshake flight. A
 * ring below TCP_WND can deadlock a sustained download, because the peer can then send more than the ring holds. Must
 * exceed one TCP segment (TCP_MSS).
 */
#ifndef PROTOCORE_CLIENT_RX_BUF
#define PROTOCORE_CLIENT_RX_BUF 8192
#endif

// -- SSH (network_drivers/presentation/ssh; the codec compiles when the build has the SSH
//    sources. Thus its knobs always have a definition) --
/** @brief The largest receive window of a tunnel channel (RFC 4254 §5.1). The room of its socket is the other bound. */
#ifndef SSH_CHAN_WINDOW
#define SSH_CHAN_WINDOW 32768u
#endif
/**
 * @brief Maximum SSH channel data payload the server advertises it can receive per message.
 *
 * This is the most that a peer can put in one SSH_MSG_CHANNEL_DATA. Thus it MUST fit one inbound SSH packet, because
 * the transport rejects a packet larger than SSH_PKT_BUF_SIZE. Do not advertise more than that, less the channel-data,
 * packet frame, MAC and padding. If not, a peer that sends a bigger message, e.g. an SFTP WRITE, trips the
 * packet-too-large check and drops the connection.
 *
 * It comes from SSH_PKT_BUF_SIZE. Thus it scales when that buffer grows, e.g. for higher SFTP throughput. Interactive
 * shells never get near it.
 */
#ifndef SSH_CHAN_MAX_PACKET
#define SSH_CHAN_MAX_PACKET (SSH_PKT_BUF_SIZE - 64u)
#endif
/**
 * @brief Re-key when either packet sequence number reaches this value.
 *
 * Two bounds apply to one key, and the tighter one applies. RFC 4253 sec 9 gives a gigabyte of transmitted data. RFC
 * 4344 sec 3.2 gives 2^32 blocks, which is 64 GiB at 16 bytes for each block. Thus divide the gigabyte by a packet.
 *
 * A wire packet is the payload buffer, the worst case of the compressor (an eighth), the frame, and the largest MAC
 * tag. That is under two times the buffer. Thus divide by two times the buffer. Both are powers of two, and so is the
 * quotient. Thus the sequence-number check is a compare against a shift, and never a divide.
 *
 * The code writes 2^30 / (2 * BUF) as 2^29 / BUF. That is far below SSH_SEQ_CLOSE_THRESHOLD. Thus a re-key always comes
 * before the wrap that repeats the CTR keystream.
 */
#ifndef SSH_REKEY_PACKET_THRESHOLD
#define SSH_REKEY_PACKET_THRESHOLD (0x20000000u / SSH_PKT_BUF_SIZE)
#endif
/**
 * @brief Elapsed-time re-key trigger in milliseconds (RFC 4253 §9: "after each hour"). Default 1 hour.
 *
 * A re-key from the server starts after this much time, or after SSH_REKEY_PACKET_THRESHOLD packets, from the last KEX.
 * The first of the two starts it. Set to 0 to disable the time trigger (packet-count only). Measured with the pluggable
 * clock (protocore_millis()).
 */
#ifndef SSH_REKEY_TIME_MS
#define SSH_REKEY_TIME_MS 3600000u
#endif
/**
 * @brief The pause in the inbound channel data after which a due re-key starts, in milliseconds.
 *
 * While a re-key is due, this end gives the peer no new window (RFC 4254 sec 5.2). Thus a peer that sends data without
 * a pause stops at the end of its window, and the re-key then starts.
 */
#ifndef PROTOCORE_SSH_REKEY_QUIET_MS
#define PROTOCORE_SSH_REKEY_QUIET_MS 1000u
#endif
/**
 * @brief How long a connection can stay unauthenticated, before the server disconnects it, in milliseconds.
 *
 * RFC 4252 sec 4 says that the server SHOULD have a timeout for authentication, and disconnect
 * after it. The RFC recommends 10 minutes. Set to 0 to disable. Measured with the pluggable clock
 * (protocore_millis()).
 */
#ifndef SSH_AUTH_TIMEOUT_MS
#define SSH_AUTH_TIMEOUT_MS 600000u
#endif
/** @brief Max stored user name (RFC 4252 imposes no limit; we cap for BSS). */
#ifndef SSH_AUTH_USER_MAX
#define SSH_AUTH_USER_MAX 32
#endif
/**
 * @brief Max stored TERM value from a pty-req (RFC 4254 sec 6.2).
 *
 * TERM is the value of an environment variable. Thus the RFC sets no bound. The server truncates a longer value, and
 * does not refuse it. "vt100", "xterm", "xterm-256color" and "screen-256color" all fit.
 */
#ifndef PROTOCORE_SSH_PTY_TERM_MAX
#define PROTOCORE_SSH_PTY_TERM_MAX 24
#endif
/** @brief Max stored password length. */
#ifndef SSH_AUTH_PASS_MAX
#define SSH_AUTH_PASS_MAX 64
#endif
/** @brief Max stored public-key algorithm name ("rsa-sha2-512", "ecdsa-sha2-nistp256", RFC 4253 sec 6.6). */
#ifndef SSH_AUTH_ALGO_MAX
#define SSH_AUTH_ALGO_MAX 20
#endif
#if PROTOCORE_ENABLE_AUDIT_LOG
// -- Audit log (server/security/audit_log) --
#ifndef PROTOCORE_AUDIT_LOG_ENTRIES
#define PROTOCORE_AUDIT_LOG_ENTRIES 32 ///< RAM ring depth (records retained for query/verify).
#endif
#ifndef PROTOCORE_AUDIT_MSG_LEN
#define PROTOCORE_AUDIT_MSG_LEN 48 ///< Max message bytes per record (truncated to fit).
#endif
/**
 * @brief Octets of each record's chain hash: the SHA-256 digest width.
 *
 * Not a knob. Each record hashes SHA-256(prev_hash || seq || ts || category || msg_len || msg). Thus
 * the width is the digest's and any other value breaks the chain a verify walks.
 */
#define PROTOCORE_AUDIT_HASH_LEN 32
#endif // PROTOCORE_ENABLE_AUDIT_LOG

#if PROTOCORE_ENABLE_DEVICENET
// -- DeviceNet (services/fieldbus/devicenet) --
#ifndef PROTOCORE_DEVICENET_MSG_MAX
#define PROTOCORE_DEVICENET_MSG_MAX 256 ///< max reassembled fragmented message
#endif
#endif // PROTOCORE_ENABLE_DEVICENET

#if PROTOCORE_ENABLE_ESPNOW
// -- ESP-NOW (services/radio/espnow) --
#ifndef PROTOCORE_ESPNOW_MAX_PEERS
#define PROTOCORE_ESPNOW_MAX_PEERS 8 ///< Bounded peer registry size.
#endif
#endif // PROTOCORE_ENABLE_ESPNOW

#if PROTOCORE_ENABLE_GRAPHQL
// -- GraphQL (services/iot/graphql) --
#ifndef PROTOCORE_GQL_MAX_NODES
#define PROTOCORE_GQL_MAX_NODES 48 ///< Max fields across the whole query.
#endif
#ifndef PROTOCORE_GQL_MAX_ARGS
#define PROTOCORE_GQL_MAX_ARGS 24 ///< Max arguments across the whole query.
#endif
#ifndef PROTOCORE_GQL_MAX_DEPTH
#define PROTOCORE_GQL_MAX_DEPTH 6 ///< Max depth of nested selection sets.
#endif
#ifndef PROTOCORE_GQL_NAME_MAX
#define PROTOCORE_GQL_NAME_MAX 32 ///< Max field / argument name length.
#endif
#ifndef PROTOCORE_GQL_PATH_MAX
#define PROTOCORE_GQL_PATH_MAX 96 ///< Max dotted path length passed to the resolver.
#endif
#ifndef PROTOCORE_GQL_STRBUF
#define PROTOCORE_GQL_STRBUF 256 ///< Pool for decoded string-argument bytes.
#endif
#endif // PROTOCORE_ENABLE_GRAPHQL

#if PROTOCORE_ENABLE_J1939
// -- J1939 (services/j1939; also in the build with NMEA 2000 on) --
#ifndef PROTOCORE_J1939_TP_MAX
#define PROTOCORE_J1939_TP_MAX 256 ///< max reassembled TP message (spec allows up to 1785); sized down for RAM
#endif
#endif // PROTOCORE_ENABLE_J1939

#if PROTOCORE_ENABLE_NMEA0183
// -- NMEA 0183 (services/timing_position/nmea0183) --
#ifndef PROTOCORE_NMEA0183_MAX_FIELDS
#define PROTOCORE_NMEA0183_MAX_FIELDS 26 ///< max comma-separated fields (incl. the address field)
#endif
#endif // PROTOCORE_ENABLE_NMEA0183

#if PROTOCORE_ENABLE_UBX
// -- UBX (services/timing_position/ubx) --
#ifndef PROTOCORE_UBX_MAX_PAYLOAD
#define PROTOCORE_UBX_MAX_PAYLOAD                                                                                      \
    256 ///< max UBX payload that the stream demux buffers (NAV-PVT is 92; the demux skips longer frames)
#endif
#endif // PROTOCORE_ENABLE_UBX

#if PROTOCORE_ENABLE_NMEA2000
// -- NMEA 2000 (services/timing_position/nmea2000) --
#ifndef PROTOCORE_N2K_FP_MAX
#define PROTOCORE_N2K_FP_MAX 223 ///< Fast Packet max payload (6 in frame 0 + 31 x 7)
#endif
#endif // PROTOCORE_ENABLE_NMEA2000

#if PROTOCORE_ENABLE_OAUTH2
// -- OAuth2 (services/security/oauth2) --
#ifndef PROTOCORE_OAUTH2_TOKEN_LEN
#define PROTOCORE_OAUTH2_TOKEN_LEN 768 ///< access_token / id_token buffer (JWTs are large).
#endif
#ifndef PROTOCORE_OAUTH2_RT_LEN
#define PROTOCORE_OAUTH2_RT_LEN 256 ///< refresh_token buffer.
#endif
#ifndef PROTOCORE_OAUTH2_BODY_BUF
#define PROTOCORE_OAUTH2_BODY_BUF 1024 ///< token-request body buffer.
#endif
#ifndef PROTOCORE_OAUTH2_RESP_BUF
#define PROTOCORE_OAUTH2_RESP_BUF 2048 ///< token-endpoint response buffer.
#endif
#endif // PROTOCORE_ENABLE_OAUTH2

#if PROTOCORE_ENABLE_OIDC
// -- OIDC (services/security/oidc) -- The declaration of PROTOCORE_OIDC_MAX_LEN is with PROTOCORE_ENABLE_OIDC above, on
// each path. PROTOCORE_AUTH_HDR_CAP sets the size of the Authorization buffer from it, and that runs before this block.
#ifndef PROTOCORE_OIDC_SUB_LEN
#define PROTOCORE_OIDC_SUB_LEN 64 ///< Captured `sub` claim buffer.
#endif
#ifndef PROTOCORE_OIDC_EMAIL_LEN
#define PROTOCORE_OIDC_EMAIL_LEN 96 ///< Captured `email` claim buffer.
#endif
#ifndef PROTOCORE_OIDC_KID_LEN
#define PROTOCORE_OIDC_KID_LEN 80 ///< Max `kid` length.
#endif
#ifndef PROTOCORE_OIDC_JWKS_MAX
#define PROTOCORE_OIDC_JWKS_MAX 16384 ///< Max JWKS document scanned; exceeds any real multi-key set, bounds the parse.
#endif
#endif // PROTOCORE_ENABLE_OIDC

#if PROTOCORE_ENABLE_PROVISIONING
// -- Wi-Fi provisioning credential store (server/core/provisioning_service) -- The NVS namespace and its keys. Each
// deployment can change them, e.g. to prevent an NVS-namespace collision with the store of the application.
#ifndef PROTOCORE_PROV_NVS_NAMESPACE
#define PROTOCORE_PROV_NVS_NAMESPACE "wifi_prov" ///< NVS namespace holding the saved credentials.
#endif
#ifndef PROTOCORE_PROV_KEY_SSID
#define PROTOCORE_PROV_KEY_SSID "ssid" ///< NVS key + HTML form field for the SSID.
#endif
#ifndef PROTOCORE_PROV_KEY_PSK
#define PROTOCORE_PROV_KEY_PSK "psk" ///< NVS key + HTML form field for the pre-shared key.
#endif
#endif // PROTOCORE_ENABLE_PROVISIONING

#if PROTOCORE_ENABLE_MNT
// -- Mounted storage (services/storage/mnt) --
#ifndef PROTOCORE_MNT_RAM_FILES
#define PROTOCORE_MNT_RAM_FILES 4 ///< RAM backend: number of files (a directory occupies one).
#endif
#ifndef PROTOCORE_MNT_RAM_FILE_SIZE
#define PROTOCORE_MNT_RAM_FILE_SIZE 1024 ///< RAM backend: max bytes per file.
#endif
#ifndef PROTOCORE_MNT_MAX_OPEN
#define PROTOCORE_MNT_MAX_OPEN 4 ///< Concurrent open handles, files and directory cursors together.
#endif
#ifndef PROTOCORE_MNT_NAME_MAX
#define PROTOCORE_MNT_NAME_MAX 48 ///< Max path length (RAM backend). Not a bound on any caller's buffer.
#endif
#endif // PROTOCORE_ENABLE_MNT

/** @brief SCPI error/event queue depth (entries). The SCPI status model requires a queue. When it
 *  overflows, the agent replaces the tail entry with -350 "Queue overflow", as the standard says. */
#ifndef PROTOCORE_SCPI_ERR_QUEUE
#define PROTOCORE_SCPI_ERR_QUEUE 8
#endif

#ifndef PROTOCORE_WAL_PAGE_SIZE
#define PROTOCORE_WAL_PAGE_SIZE 32768 // sequential write unit (the measured durable-throughput knee)
#endif

#ifndef PROTOCORE_WAL_MAX_RECORD
#define PROTOCORE_WAL_MAX_RECORD 4096 // largest single record payload
#endif

#ifndef PROTOCORE_DBM_SLOTS
#define PROTOCORE_DBM_SLOTS 256 // max live keys (in-RAM index capacity; open-addressed, keep load < ~0.7)
#endif

#ifndef PROTOCORE_DBM_KEY_MAX
#define PROTOCORE_DBM_KEY_MAX 32 // largest key in bytes
#endif

#ifndef PROTOCORE_DBM_VAL_MAX
#define PROTOCORE_DBM_VAL_MAX 256 // largest value in bytes
#endif

#ifndef PROTOCORE_DOCSTORE_FIELD_MAX
#define PROTOCORE_DOCSTORE_FIELD_MAX 128 // largest string field value a find can compare
#endif

// PROTOCORE_MESH_MAX_PEERS and PROTOCORE_MESH_MAX_CONNS come from src/ports/board_profiles/ (classic floor, raised
// per chip/PSRAM).
#ifndef PROTOCORE_MESH_QUERY_MS
#define PROTOCORE_MESH_QUERY_MS 300 // per-peer query deadline before moving on (miss) / to the origin
#endif

#ifndef PROTOCORE_MESH_HOST_MAX
#define PROTOCORE_MESH_HOST_MAX 64 // largest sibling peer host string
#endif

#ifndef PROTOCORE_MESH_HDRS_MAX
#define PROTOCORE_MESH_HDRS_MAX                                                                                        \
    384 // request-header snapshot for a peer, which matches Vary variants with it.
        // The snapshot drops the headers past the cap. At worst that is a safe mesh miss, and never wrong content.
#endif

#endif // PROTOCORE_BUFFER_SIZING_H
