// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_tls.h
 * @brief TLS 1.3 server handshake state machine for QUIC (RFC 9001 / RFC 8446).
 *
 * The module drives the server side of the TLS 1.3 handshake that QUIC carries in CRYPTO frames. It joins the key
 * schedule (protocore_tls13_kdf), the handshake messages (protocore_tls13_msg) and the transport parameters (quic_tp).
 * It runs the transcript hash and reads the ClientHello of the client. It makes the server flight: the ServerHello at
 * the Initial level, and EncryptedExtensions, Certificate, CertificateVerify and Finished at the Handshake level. It
 * derives the Handshake and 1-RTT packet keys for both directions, and verifies the Finished of the client.
 *
 * The transport engine (protocore_quic_conn) owns the reassembly of the CRYPTO stream and the packet protection. This
 * module has no transport. It takes an in-order byte run, and protocore_quic_tls_recv_crypto returns the count of bytes
 * that it used. It gives the outbound flight for each encryption level (protocore_quic_tls_flight). Thus a host test
 * can give it a captured ClientHello, and then read the flight and the derived keys.
 *
 * Profile: TLS_AES_128_GCM_SHA256, X25519 (or the X25519MLKEM768 PQ/T hybrid when PROTOCORE_ENABLE_PQC_KEX),
 * Ed25519 certificate, no PSK / 0-RTT / client authentication. A client can offer X25519MLKEM768 and send only a
 * classical key_share. The server then sends a HelloRetryRequest (RFC 8446 sec 4.1.4). The client then retries with the
 * hybrid share, and the server does not fall back to X25519. The config holds the ephemeral X25519 private key and the
 * ServerHello random. The caller draws them from its RNG, or a test fixes them.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_QUIC_TLS_H
#define PROTOCORE_QUIC_TLS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_HTTP3

// QuicTls holds a QuicPacketKeys by value, and needs its complete type.
#include "network_drivers/presentation/http/http3/quic_crypto/quic_crypto.h"
// QuicTlsConfig and QuicTls hold a QuicTransportParams by value, and need its complete type.
#include "network_drivers/presentation/http/http3/quic_tp/quic_tp.h"
// QuicTls holds a Tls13KeySchedule by value, and needs its complete type.
#include "network_drivers/tls/key_schedule/key_schedule.h"

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief QUIC encryption levels (RFC 9001 sec 4). The module has no 0-RTT level. */
#define QUIC_ENC_INITIAL 0
#define QUIC_ENC_HANDSHAKE 1
#define QUIC_ENC_APP 2 ///< 1-RTT (application) keys

/** @brief Server handshake configuration (certificate, key, transport params, ephemeral inputs). */
typedef struct QuicTlsConfig
{
    const uint8_t *cert_der; ///< DER X.509 leaf certificate (Ed25519 public key)
    embed_word cert_len;
    uint8_t ed25519_seed[32];   ///< Ed25519 private seed matching the certificate
    QuicTransportParams params; ///< the server's transport parameters (caller sets the CIDs)
    const uint8_t *peer_scid;   ///< the Source Connection ID of the client's first Initial packet
    uint8_t peer_scid_len;      ///< its length
    uint8_t ephemeral_priv[32]; ///< server X25519 private key
    uint8_t random[32];         ///< ServerHello random
#if PROTOCORE_ENABLE_PQC_KEX
    RandomOctets draw; ///< the generator that ML-KEM-768 Encaps takes its message from (FIPS 203 sec 7.2)
#endif
} QuicTlsConfig;

/** @brief Handshake state. It is an internal state and never goes on the wire. */
EMBED_ENUM_BYTE(QtlsState,
                QTLS_START = 0,     ///< the server waits for the ClientHello
                QTLS_WAIT_FINISHED, ///< the server sent its flight and waits for the Finished of the client
                QTLS_DONE,          ///< client Finished verified
                QTLS_FAILED,        ///< a fatal handshake error (see alert)
);

/** @brief One server handshake's state (fixed storage, no heap). */
typedef struct
{
    QuicTlsConfig cfg;
    uint8_t *transcript; ///< running Transcript-Hash over the handshake messages
    Tls13KeySchedule ks; ///< TLS 1.3 key schedule, over @ref ks_store
    EMBED_ALIGN(IDEMIP_ALIGN)
    uint8_t ks_store[PROTOCORE_TLS13_KS_BORROW]; ///< the schedule's terms and its HKDF's bytes
    // The transcript hash and the one-off hashes taken beside it work out of these. Live and die with
    // this connection. Thus no hash on the handshake path touches a pool.
    EMBED_ALIGN(IDEMIP_ALIGN) uint8_t hash_work[PROTOCORE_TLS13_TRANSCRIPT_BORROW];
    EMBED_ALIGN(IDEMIP_ALIGN) uint8_t hash_work2[PROTOCORE_TLS13_TRANSCRIPT_BORROW];
    EMBED_ALIGN(IDEMIP_ALIGN)
    uint8_t sign_work[PROTOCORE_TLS_SIGN_BORROW]; ///< the CertificateVerify signature, and each X25519
    EMBED_ALIGN(IDEMIP_ALIGN)
    uint8_t keys_work[PROTOCORE_QUIC_KEYS_BORROW]; ///< the packet-key expansion at each encryption level

    QtlsState state;
    uint8_t alert; ///< TLS alert code (RFC 8446 sec 6) when state == QTLS_FAILED
#if PROTOCORE_ENABLE_PQC_KEX
    embed_bool hrr_sent; ///< the server sent a HelloRetryRequest (X25519MLKEM768), and a retry ClientHello follows
#endif
    embed_bool hs_keys_ready; ///< Handshake-level keys derived (after ServerHello)
    embed_bool ap_keys_ready; ///< 1-RTT keys derived (after the server Finished)
    embed_bool complete;      ///< client Finished verified

    QuicPacketKeys hs_client; ///< Handshake: opens client packets
    QuicPacketKeys hs_server; ///< Handshake: seals server packets
    QuicPacketKeys ap_client; ///< 1-RTT: opens client packets
    QuicPacketKeys ap_server; ///< 1-RTT: seals server packets

    uint8_t hs_finished_hash[TLS13_SECRET_MAX]; ///< H(ClientHello..server Finished), to verify client Finished

#if PROTOCORE_ENABLE_PQC_KEX
    uint8_t flight_initial[1400]; ///< outbound Initial CRYPTO (ServerHello; hybrid key_share is ~1.1 KB)
#else
    uint8_t flight_initial[256]; ///< outbound Initial CRYPTO (ServerHello)
#endif
    embed_word flight_initial_len;
    uint8_t flight_hs[PROTOCORE_H3_CRYPTO_BUF]; ///< outbound Handshake CRYPTO (EE..Finished)
    embed_word flight_hs_len;

    QuicTransportParams peer; ///< the client's parsed transport parameters
    embed_bool have_peer;
    embed_bool params_refused; ///< the failure is TRANSPORT_PARAMETER_ERROR (RFC 9000 sec 20.1), and no TLS alert
} QuicTls;

/** @brief What server_init takes: qt, cfg. */
typedef struct
{
    QuicTls *qt;
    const QuicTlsConfig *cfg;
} QuicTlsServerServerInitArgs;

/** @brief What recv_crypto takes: qt, level, data, len. */
typedef struct
{
    QuicTls *qt;
    int level;
    const uint8_t *data;
    embed_word len;
} QuicTlsServerRecvCryptoArgs;

/** @brief What flight takes: qt, level, len. */
typedef struct
{
    const QuicTls *qt;
    int level;
    embed_word *len;
} QuicTlsServerFlightArgs;

/** @brief What keys takes: qt, level, is_server. */
typedef struct
{
    QuicTls *qt;
    int level;
    embed_bool is_server;
} QuicTlsServerKeysArgs;

/** @brief What peer_params takes: qt. */
typedef struct
{
    const QuicTls *qt;
} QuicTlsServerPeerParamsArgs;

/**
 * @brief TLS 1.3 server handshake state machine for QUIC (RFC 9001 / RFC 8446).
 *
 * A caller sets the members that a call takes. It then makes the call through ::QuicTlsServer with the bytes that the
 * call uses. It reads the outcome from the same handle.
 *
 * @code{.c}
 *   QuicTlsServer.server_init_args.qt = ...;
 *   QuicTlsServer.server_init_args.cfg = ...;
 *   QuicTlsServer.server_init(work);
 * @endcode
 *
 * @var QuicTlsServerVars::server_init_args
 *                                           what server_init takes: qt, cfg
 * @var QuicTlsServerVars::recv_crypto_args
 *                                           what recv_crypto takes: qt, level, data, len
 * @var QuicTlsServerVars::flight_args
 *                                      what flight takes: qt, level, len
 * @var QuicTlsServerVars::keys_args
 *                                    what keys takes: qt, level, is_server
 * @var QuicTlsServerVars::peer_params_args
 *                                           what peer_params takes: qt
 * @var QuicTlsServerVars::ok
 *                             a call's true/false outcome
 * @var QuicTlsServerVars::n
 *                            the count a call reports
 * @var QuicTlsServerVars::bytes
 *                                a pointer to the flight bytes and its length via len (0 if none). ...
 * @var QuicTlsServerVars::pkt_keys
 *                                   what a call reports
 * @var QuicTlsServerVars::peer
 *                               what a call reports
 * @var QuicTlsServerNs::server_init
 *                                    initialize a server handshake with cfg (copied). Resets the ...
 * @var QuicTlsServerNs::recv_crypto
 *                                    feed in-order CRYPTO stream bytes for encryption level level. ...
 * @var QuicTlsServerNs::flight
 *                               the pending outbound CRYPTO flight for level (QUIC_ENC_INITIAL / ...
 * @var QuicTlsServerNs::keys
 *                             the packet-protection keys for level (QUIC_ENC_HANDSHAKE / ...
 * @var QuicTlsServerNs::peer_params
 *                                    the client's parsed transport parameters (valid once the ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    QuicTlsServerServerInitArgs server_init_args;
    QuicTlsServerRecvCryptoArgs recv_crypto_args;
    QuicTlsServerFlightArgs flight_args;
    QuicTlsServerKeysArgs keys_args;
    QuicTlsServerPeerParamsArgs peer_params_args;
    embed_bool ok;
    embed_word n;
    const uint8_t *bytes;
    QuicPacketKeys *pkt_keys;
    const QuicTransportParams *peer;
} QuicTlsServerVars;

/** @brief The operands and the outcome. */
extern QuicTlsServerVars QuicTlsServerV;

/** @brief The entries. */
typedef struct
{
    void (*const server_init)(const uint8_t *work);
    void (*const recv_crypto)(const uint8_t *work);
    void (*const flight)(const uint8_t *work);
    void (*const keys)(const uint8_t *work);
    void (*const peer_params)(const uint8_t *work);
} QuicTlsServerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in QuicTlsServerV, or a region of the borrow at a fixed offset.
void protocore_quic_tls_server_server_init(const uint8_t *work);
void protocore_quic_tls_server_recv_crypto(const uint8_t *work);
void protocore_quic_tls_server_flight(const uint8_t *work);
void protocore_quic_tls_server_keys(const uint8_t *work);
void protocore_quic_tls_server_peer_params(const uint8_t *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `QuicTlsServer.server_init(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const QuicTlsServerNs QuicTlsServer __attribute__((unused)) = {
    .server_init = protocore_quic_tls_server_server_init,
    .recv_crypto = protocore_quic_tls_server_recv_crypto,
    .flight = protocore_quic_tls_server_flight,
    .keys = protocore_quic_tls_server_keys,
    .peer_params = protocore_quic_tls_server_peer_params,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_QUIC_TLS_H
