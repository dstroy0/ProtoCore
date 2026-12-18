// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file feature_dependency_en.h
 * @brief The flags a build does not set: the ones another flag decides.
 *
 * Most features are independent, and protocore_config.h states them directly. These are the rest. A flag here takes its
 * value from another flag, or an enabled feature forces it on, because the feature needs it. The compiler gets here
 * after every flag stated directly has its value. Thus each reads final values.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DEPENDENCY_EN_H
#define PROTOCORE_DEPENDENCY_EN_H

#ifndef PROTOCORE_CONFIG_H
#error "include protocore_config.h instead of this file - it is the entry point that states the feature flags"
#endif
/**
 * @brief The NTRU Prime sntrup761x25519-sha512@openssh.com SSH KEX (default: follows ::PROTOCORE_ENABLE_PQC_KEX).
 *
 * A second PQ/T hybrid beside ML-KEM: sntrup761 crossed with X25519, with a SHA-512 exchange hash. The KEM sntrup761 is
 * a lattice KEM with a conservative security margin, and the old default of OpenSSH. On by default when the PQC hybrid
 * is on. Thus a PQC-capable peer gets an offer of both methods.
 *
 * It is heavier than ML-KEM on the worker stack. The server runs Encaps (~22 KB peak), and the reverse-SSH client runs
 * KeyGen+Decaps (the FO re-encrypt peaks ~32 KB). Thus a PQC build with a small footprint can set this to 0, for
 * example a classic ESP32 that wants only ML-KEM. That drops sntrup761, and keeps the lighter
 * ::PROTOCORE_WORKER_STACK_PQC_MIN floor. Requires ::PROTOCORE_ENABLE_PQC_KEX.
 */
#ifndef PROTOCORE_ENABLE_SSH_SNTRUP761
#define PROTOCORE_ENABLE_SSH_SNTRUP761 PROTOCORE_ENABLE_PQC_KEX
#endif

/**
 * @brief The SSH key exchange offers and accepts only the PQ/T hybrids (default 0).
 *
 * At 1, the kex_algorithms list of each KEXINIT holds mlkem768x25519-sha256, and sntrup761x25519-sha512@openssh.com
 * when ::PROTOCORE_ENABLE_SSH_SNTRUP761 is on. The negotiation refuses curve25519-sha256, ecdh-sha2-nistp256 and
 * diffie-hellman-group14-sha256. Thus a peer with no hybrid gets no session (RFC 4253 sec 7.1). Requires
 * ::PROTOCORE_ENABLE_PQC_KEX.
 */
#ifndef PROTOCORE_SSH_KEX_HYBRID_ONLY
#define PROTOCORE_SSH_KEX_HYBRID_ONLY 0
#endif

/**
 * @brief Modbus RTU framing (serial / RS-485) over the same data model + PDU dispatch.
 *
 * Default off; implies PROTOCORE_ENABLE_MODBUS. Adds the RTU ADU codec `Modbus.rtu_process_adu`. That is a `[slave
 * addr][PDU][CRC16]` frame (CRC16-Modbus, little-endian) around the current host-tested PDU dispatch. The codec drops a
 * CRC mismatch, or a unit address that does not match, with no reply, per the spec. It executes a broadcast (address 0)
 * with no reply.
 *
 * The codec is pure and host-tested. Feed it from a UART/RS-485 driver. The application owns the serial transport,
 * framed by the 3.5-char inter-frame idle.
 */
#ifndef PROTOCORE_ENABLE_MODBUS_RTU
#define PROTOCORE_ENABLE_MODBUS_RTU 0
#endif
// RTU is a frame format over the same PDU codec. Thus it needs Modbus in the build. Declared as a hard dependency. It
// does not join a second flag through an OR for the module to guard on, because the build cannot see a derived flag.
// The script gen_modules.py reads the gate of a module from its own source, and matches only PROTOCORE_ENABLE_\w+.
//
// Thus for CMake, a file in `#if PROTOCORE_NEED_MODBUS` has no gate, and goes into every target. The derived flag then
// defeats the purpose of the stated gate. A build that wants RTU also states Modbus.

/**
 * @brief NMEA 2000 codec (`services/nmea2000`).
 *
 * Default off; implies PROTOCORE_ENABLE_J1939 (NMEA 2000 is J1939 at the transport layer). A zero-heap codec for the
 * marine instrumentation network over CAN. It uses the J1939 29-bit identifier codec, and adds the NMEA-specific Fast
 * Packet transport. `protocore_n2k_fastpacket_build_frame` splits a 9..223-octet message across frames. Each frame has
 * a control octet of sequence + frame counter, and the first frame also has the total length.
 *
 * `protocore_n2k_fastpacket_feed` reassembles it, and `protocore_n2k_build_single` wraps a single-frame message. Pure
 * codec, host-tested. Drive it from the ESP32 TWAI peripheral, or an MCP2515 over SPI, to bridge an NMEA 2000 backbone
 * onto Wi-Fi.
 */
#ifndef PROTOCORE_ENABLE_NMEA2000
#define PROTOCORE_ENABLE_NMEA2000 0
#endif
// NMEA 2000 reuses the J1939 identifier codec. Thus it needs J1939 compiled in.

/**
 * @brief SenML (RFC 8428) measurement-pack builder (`services/senml`).
 *
 * Default off; implies PROTOCORE_ENABLE_CBOR (the SenML-CBOR form uses the CBOR writer). A zero-heap SenML-JSON +
 * SenML-CBOR encoder over the shipped JSON / CBOR codecs. The caller fills a `SenmlRecord` array (base name/time, name,
 * unit, one value, time). `Senml.json_build` / `Senml.binary_build` (each protocore_codec) write the whole Pack.
 *
 * The encoder writes integral numbers as integers, and thus timestamps keep their precision. It writes other numbers as
 * floats. The standard measure format for CoAP / LwM2M / HTTP telemetry. Pure codec, host-tested.
 */
#ifndef PROTOCORE_ENABLE_SENML
#define PROTOCORE_ENABLE_SENML 0
#endif
// SenML's binary form is CBOR. Thus it needs the CBOR codec compiled in.

/**
 * @brief Sparkplug B payload + topic codec (`services/sparkplug`).
 *
 * Default off; implies PROTOCORE_ENABLE_PROTOBUF (the payload is a Protobuf message). A zero-heap
 * builder for the Eclipse Sparkplug B industrial-IoT MQTT payload (`Sparkplug.build_payload` /
 * `Sparkplug.build_metric`, over the protobuf codec) and its topic namespace
 * (`Sparkplug.build_topic`, `spBv1.0/group/type/node[/device]`). Field numbers + datatype codes
 * verified against Sparkplug 3.0.0 sec 6.4.1. Pure codec, host-tested; publish it with the MQTT client.
 */
#ifndef PROTOCORE_ENABLE_SPARKPLUG
#define PROTOCORE_ENABLE_SPARKPLUG 0
#endif
// Sparkplug B payloads are protobuf messages. Thus it needs the protobuf codec compiled in.

// The NTP server answers from protocore_time_now(). Thus with the registry off, it has no clock, and drops every
// request. It does not serve a wrong time. That is a bind that never answers. Thus it fails here.

// The adaptive announcer re-applies a TXT record through the responder and counts contention
// through the promiscuous sink. Thus both are what it drives. Stated here so the module is one arm
// and not a capability test around half its own entries.

/**
 * @brief Opt-in CDN edge-cache tier (PROTOCORE_ENABLE_EDGE_CACHE, requires HTTP_CACHE).
 *
 * server/web/edge_cache is the reverse-proxy cache edge. network_drivers/presentation/http/httpcache is its origin-side
 * base. A device sits in front of a remote upstream origin. It fetches a response one time, and serves later hits from
 * a bounded local store.
 *
 * It obeys `Cache-Control` / `Expires` / `ETag` / `Last-Modified`. It revalidates stale entries with conditional
 * requests (`If-None-Match` / `If-Modified-Since` -> 304). It serves `Range` / `206` directly from the cache.
 *
 * A two-tier store: bounded RAM (L1, hot), plus an optional dbm/WAL-backed SD tier (L2, persistent, with
 * PROTOCORE_ENABLE_DBM on). Misses and revalidations fetch the origin asynchronously. The poll loop suspends and
 * continues the client request, and never stalls the worker. The fetch always fails open. Zero heap. Default off.
 */
#ifndef PROTOCORE_ENABLE_EDGE_CACHE
#define PROTOCORE_ENABLE_EDGE_CACHE 0
#endif
// Opt-in TLS upstream origins. When on, the cache fetches a mapped `https://` origin over the shared client-TLS session
// (protocore_tls_csess), and does not reject it. One outbound TLS origin fetch at a time, because the session is a
// singleton, shared with MQTTS/wss. The handshake blocks the worker for a short time at connect, as the MQTT/WS clients
// do. Needs the TLS engine + the ~48 KB arena. We recommend an S3 / PSRAM board.

// Derived sizes for the edge cache. Macros, and not constexpr. The default of PROTOCORE_EDGE_FETCH_BUF comes from
// PROTOCORE_EDGE_MESH_RESP_MAX below, and an #error enforces the requirement. The preprocessor can evaluate neither
// `constexpr` nor `sizeof`. SRCBANNED rule 18.

/**
 * @brief Opt-in mesh (sibling-cache) distribution for the edge cache (PROTOCORE_ENABLE_EDGE_MESH).
 *
 * Lets a fleet of edge nodes share one warm cache. On a full local miss, a node queries its configured sibling peers,
 * over a plaintext PROTO_MESH TCP link, before the origin. It pulls a new copy from the peer that has it. Thus the
 * fleet fetches from the origin one time, and not one time per node.
 *
 * Pull (read-through) only. It has no push and no invalidation protocol. It also has no consistency window. A stale
 * sibling copy expires by its own TTL, and the requester checks freshness again on arrival. The transfer carries the
 * object, plus its freshness/age (RFC 9111 age propagation). Thus a sibling-fresh object serves for the rest of its
 * lifetime, with zero origin contact.
 *
 * A node that serves answers only from its local store, in one hop. It never queries its own origin or peers again.
 * Thus the fleet cannot loop. Peers are a static list (protocore_edge_cache_add_peer). Zero heap. Default off.
 */
#ifndef PROTOCORE_ENABLE_EDGE_MESH
#define PROTOCORE_ENABLE_EDGE_MESH 0
#endif

/**
 * @brief Internal: the parser's streaming-body machinery (OTA, file upload, WebDAV PUT).
 *
 * Each streams the request body to a sink, and does not buffer it into body[]. They share the parser support, which is
 * in the build when one of these features is on. The sink is a single global hook. Thus only one stream consumer is
 * active per build, and the last to register wins. Do not combine OTA / upload / WebDAV streams in the same firmware.
 */
#if PROTOCORE_ENABLE_OTA || PROTOCORE_ENABLE_UPLOAD || PROTOCORE_ENABLE_WEBDAV
#define PROTOCORE_ENABLE_STREAM_BODY 1
#else
#define PROTOCORE_ENABLE_STREAM_BODY 0
#endif

/**
 * @brief Internal: the build has the client-side TLS engine (HTTPS client, MQTTS, wss client, and/or a TLS edge-cache
 * origin).
 *
 * Several clients share one body of code. They are the outbound HTTP client (one-shot exchange), the MQTT / WebSocket
 * clients, and the TLS origin fetch of the edge cache (persistent sessions). That is the client code of the TLS of
 * ProtoCore in protocore_tls: the CA/pin trust config, the BIO typedefs, and the session API. This flag gates it.
 */
// Derived: each flag below is an expression of the features that use it.
#ifndef PROTOCORE_ENABLE_AES128GCM
#define PROTOCORE_ENABLE_AES128GCM                                                                                     \
    (PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_SMB || PROTOCORE_ENABLE_TLS)
#endif
#ifndef PROTOCORE_ENABLE_AESCCM
#define PROTOCORE_ENABLE_AESCCM PROTOCORE_ENABLE_SMB
#endif
#ifndef PROTOCORE_ENABLE_HKDF
#define PROTOCORE_ENABLE_HKDF (PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS)
#endif
// The HPACK/QPACK integer and Huffman string primitives (RFC 7541 sec 5), read by the HTTP/2 header
// table and the HTTP/3 QPACK encoder.
#ifndef PROTOCORE_ENABLE_HPACK_PRIM
#define PROTOCORE_ENABLE_HPACK_PRIM (PROTOCORE_ENABLE_HTTP2 || PROTOCORE_ENABLE_HTTP3)
#endif
#ifndef PROTOCORE_ENABLE_SHA384
#define PROTOCORE_ENABLE_SHA384                                                                                        \
    (PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS || PROTOCORE_ENABLE_PQC_PREHASH)
#endif
#ifndef PROTOCORE_ENABLE_HMAC_SHA384
#define PROTOCORE_ENABLE_HMAC_SHA384 (PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS)
#endif
#ifndef PROTOCORE_ENABLE_HKDF_SHA384
#define PROTOCORE_ENABLE_HKDF_SHA384 (PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS)
#endif
/**
 * @brief The post-quantum signature modules (default: each follows ::PROTOCORE_ENABLE_PQC_SIG).
 *
 * LMS and HSS (RFC 8554, RFC 9858) and XMSS and XMSS^MT (RFC 8391) verify only. SP 800-208 sec 8.1 puts the signer of
 * a stateful scheme in a hardware cryptographic module. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) generate keys, sign
 * and verify. A build can take one of them and leave the others out.
 */
#ifndef PROTOCORE_ENABLE_LMS
#define PROTOCORE_ENABLE_LMS PROTOCORE_ENABLE_PQC_SIG
#endif
#ifndef PROTOCORE_ENABLE_XMSS
#define PROTOCORE_ENABLE_XMSS PROTOCORE_ENABLE_PQC_SIG
#endif
#ifndef PROTOCORE_ENABLE_MLDSA
#define PROTOCORE_ENABLE_MLDSA PROTOCORE_ENABLE_PQC_SIG
#endif
#ifndef PROTOCORE_ENABLE_SLHDSA
#define PROTOCORE_ENABLE_SLHDSA PROTOCORE_ENABLE_PQC_SIG
#endif
// The pre-hash of HashML-DSA and HashSLH-DSA. It reaches SHA-224 to SHA-512, SHA-512/t and SHA-3, and thus SHA-384.
#ifndef PROTOCORE_ENABLE_PQC_PREHASH
#define PROTOCORE_ENABLE_PQC_PREHASH (PROTOCORE_ENABLE_MLDSA || PROTOCORE_ENABLE_SLHDSA)
#endif
// The approved generator of SP 800-90A. ML-DSA and SLH-DSA draw their key seeds and their signature randomness from it.
#ifndef PROTOCORE_ENABLE_HMAC_DRBG
#define PROTOCORE_ENABLE_HMAC_DRBG (PROTOCORE_ENABLE_MLDSA || PROTOCORE_ENABLE_SLHDSA)
#endif
// The entropy source of SP 800-90B. It seeds and reseeds the approved generator (SP 800-90C sec 5).
#ifndef PROTOCORE_ENABLE_ENTROPY_SOURCE
#define PROTOCORE_ENABLE_ENTROPY_SOURCE PROTOCORE_ENABLE_HMAC_DRBG
#endif
#ifndef PROTOCORE_ENABLE_SHA3
#define PROTOCORE_ENABLE_SHA3                                                                                          \
    (PROTOCORE_ENABLE_PQC_KEX || PROTOCORE_ENABLE_LMS || PROTOCORE_ENABLE_XMSS || PROTOCORE_ENABLE_MLDSA ||            \
     PROTOCORE_ENABLE_SLHDSA)
#endif
#ifndef PROTOCORE_ENABLE_MLKEM
#define PROTOCORE_ENABLE_MLKEM PROTOCORE_ENABLE_PQC_KEX
#endif
#ifndef PROTOCORE_ENABLE_SNTRUP761
#define PROTOCORE_ENABLE_SNTRUP761 PROTOCORE_ENABLE_SSH_SNTRUP761
#endif

// The file-transfer servers and the file service all get to storage through the filesystem accessor. That accessor is
// the HAL, and points them at the current mount. No one of them needs the mount SERVICE. They need the seam, and the
// seam fails closed when nothing is behind it. A requirement of PROTOCORE_ENABLE_MNT pulls the pool of the RAM backend
// into every build that moves a file, only for a type.

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE && !PROTOCORE_SSH_ALLOW_PASSWORD
#error                                                                                                                 \
    "ProtoCore: PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE is password-backed - it verifies the response through the password callback, so PROTOCORE_SSH_ALLOW_PASSWORD must stay 1 (or drop keyboard-interactive for publickey-only)"
#endif

// SFTP and SCP need the channel layer to carry them, and the mount to store into (the code above requires
// PROTOCORE_ENABLE_MNT). They do NOT need FILE_SERVING. The fs::FS seam is with the vendor code in test/core_setup/,
// behind the mount backend.

#endif // PROTOCORE_DEPENDENCY_EN_H
