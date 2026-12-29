// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dtls_conn.h
 * @brief DTLS 1.3 server handshake state machine (RFC 9147 §5-6).
 *
 * The transport-neutral core that drives one DTLS 1.3 server handshake: it consumes inbound
 * datagrams and produces the outbound flight, wiring the reused TLS 1.3 message builders and key
 * schedule (protocore_tls13_msg, protocore_tls13_kdf) through the DTLS record layer (protocore_dtls_record) and
 * handshake framing (protocore_dtls_handshake). Like Coap.process it has no sockets - the UDP glue (a
 * later CoAPs front-end) feeds it datagrams and sends whatever it emits.
 *
 * Profile: the single spec-valid suite the whole hand-rolled TLS 1.3 stack uses -
 * TLS_AES_128_GCM_SHA256, X25519 key exchange, an Ed25519 server certificate. The handshake is the
 * one-round-trip full handshake (no PSK, no 0-RTT, no client auth):
 *
 *   epoch 0  ClientHello ->
 *            <- ServerHello                                          (epoch 0, DTLSPlaintext)
 * @code{.c}
 *   epoch 2  <- EncryptedExtensions, Certificate, CertificateVerify, Finished  (DTLSCiphertext)
 * @endcode
 *   epoch 2  Finished ->
 *   epoch 3  application data (CoAP) protected with the app-traffic keys
 *
 * Each handshake message fits one record in this profile. When the client does not offer an X25519
 * key_share up front, the server answers the first ClientHello with a HelloRetryRequest carrying a
 * stateless, address-bound cookie and renegotiates the group to X25519 (RFC 9147 §5.1); the second
 * ClientHello must echo the cookie before any asymmetric crypto is spent. Full ACK/timeout
 * retransmission (§5.8, §7) beyond the Finished acknowledgement is a follow-on increment; the framing
 * it needs already exists in protocore_dtls_handshake.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DTLS_CONN_H
#define PROTOCORE_DTLS_CONN_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_DTLS

// DtlsConn embeds these by value: the reassembler and record numbers, the epoch key sets and the
// replay windows, and the key schedule the handshake runs through.
#include "network_drivers/presentation/security/dtls/dtls_handshake/dtls_handshake.h"
#include "network_drivers/presentation/security/dtls/dtls_record/dtls_record.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief Largest inbound handshake message body reassembled (ClientHello / client Finished). */
#define PROTOCORE_DTLS_CONN_REASM_CAP 1024

/** @brief Largest single outbound handshake message (Certificate-dominated; one record per message
 *         in this phase. Thus the certificate plus framing must fit one record). */
#define PROTOCORE_DTLS_CONN_MSG_CAP 1024

/** @brief Largest serialized peer address the HelloRetryRequest cookie binds (IPv6 16 + port 2). */
#define PROTOCORE_DTLS_PEER_ADDR_MAX 18

/** @brief Length of the connection id the server chooses for itself (RFC 9146 / RFC 9147 §9): the id the
 *         client must place in every record it sends. Thus the server can route by it across an address
 *         change. 4 bytes is ample per-connection entropy; must be <= @ref PROTOCORE_DTLS_CID_MAX. */
#define PROTOCORE_DTLS_CONN_LOCAL_CID_LEN 4

/** @brief Most handshake fragments in one outbound flight. A message longer than the connection's
 *         PMTU becomes several. Thus this is a fragment count, not a message count (§4.3, §5.5). */
#define PROTOCORE_DTLS_FLIGHT_MSGS 16

/** @brief Most a record adds around a handshake fragment: the unified header carrying a connection
 *         id, a 16-bit sequence and a length, plus the AEAD tag (§4). The plaintext form is smaller,
 *         so this bounds both. */
#define PROTOCORE_DTLS_REC_OVERHEAD_MAX (1 + PROTOCORE_DTLS_CID_MAX + 2 + 2 + PROTOCORE_DTLS_TAG_LEN)

/** @brief Buffer for the current flight's DTLS handshake fragments. Thus it can be retransmitted with
 *         fresh record sequence numbers. Sized for the Certificate-dominated server flight. */
#define PROTOCORE_DTLS_FLIGHT_CAP (PROTOCORE_DTLS_CONN_MSG_CAP + 512)

/** @brief Retransmission timer (RFC 9147 §5.8.1): initial PTO, its cap, and the retransmission ceiling
 *         after which the handshake is abandoned. Times are in the units of protocore_millis() (ms). */
#define PROTOCORE_DTLS_PTO_INITIAL_MS 1000u
#define PROTOCORE_DTLS_PTO_MAX_MS 60000u
#define PROTOCORE_DTLS_MAX_RETRANSMITS 8

/** @brief One buffered outbound handshake message: where its DTLS fragment sits in @ref DtlsConn.flight_buf
 *         and which epoch protects it. */
typedef struct
{
    embed_u16 off;  ///< byte offset of the fragment in flight_buf
    embed_u16 len;  ///< fragment length
    embed_u8 epoch; ///< 0 (DTLSPlaintext) or 2 (DTLSCiphertext)
} DtlsFlightMsg;

/** @brief Handshake progress. */
EMBED_ENUM_BYTE(DtlsConnState,
                DTLS_CONN_STATE_START,         ///< awaiting ClientHello
                DTLS_CONN_STATE_WAIT_FINISHED, ///< server flight sent; awaiting client Finished
                DTLS_CONN_STATE_DONE,          ///< handshake complete; application keys installed
                DTLS_CONN_STATE_FAILED         ///< fatal error (see @ref protocore_dtls_server_alert)
);

/**
 * @brief The server's long-lived identity plus this handshake's fresh randomness.
 *
 * @c cert_der / @c ed25519_seed are the server's certificate and matching signing key (long-lived).
 * @c ephemeral_priv and @c server_random must be freshly generated per connection by the caller
 * (from a CSPRNG); they are the X25519 ephemeral private key and the ServerHello random.
 */
typedef struct
{
    const embed_u8 *cert_der; ///< Ed25519 leaf certificate, DER
    embed_word cert_len;
    const embed_u8 *ed25519_seed;   ///< 32-byte Ed25519 signing seed (matches @c cert_der)
    const embed_u8 *ephemeral_priv; ///< 32-byte X25519 server ephemeral private key (fresh per handshake)
    const embed_u8 *server_random;  ///< 32-byte ServerHello random (fresh per handshake)
    const embed_u8 *cookie_key;     ///< 32-byte server-wide secret keying the HelloRetryRequest cookie MAC (§5.1)
    embed_u16 pmtu;                 ///< largest datagram this path takes; 0 uses PROTOCORE_DTLS_PMTU_DEFAULT (§4.3)
} DtlsServerConfig;

/** @brief The read side of one application epoch: its keys, its replay window, and the records that did not open. */
typedef struct
{
    DtlsRecordKeys keys;
    DtlsReplayWindow replay;
    embed_u64 failed; ///< the records that failed authentication under these keys (sec 4.5.3)
} DtlsAppRead;

/** @brief One DTLS 1.3 server handshake. Owns all per-connection state; no heap. */
typedef struct
{
    DtlsServerConfig cfg;
    DtlsConnState state;
    embed_u8 alert; ///< RFC 8446 §6 alert code when @c state is FAILED (0 otherwise)

    embed_u8 *transcript; ///< running Transcript-Hash over the TLS handshake messages
    Tls13KeySchedule ks;  ///< TLS 1.3 key schedule, over @ref ks_store
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 ks_store[PROTOCORE_TLS13_KS_BORROW]; ///< the schedule's terms and its HKDF's bytes
    // The transcript hash and the one-off hashes taken beside it work out of these. Live and die with
    // this connection. Thus no hash on the handshake path touches a pool.
    EMBED_ALIGN(IDEMIP_ALIGN) embed_u8 hash_work[PROTOCORE_TLS13_TRANSCRIPT_BORROW];
    EMBED_ALIGN(IDEMIP_ALIGN) embed_u8 hash_work2[PROTOCORE_TLS13_TRANSCRIPT_BORROW];
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 sign_work[PROTOCORE_TLS_SIGN_BORROW]; ///< the CertificateVerify signature, and each X25519
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 mac_work[IDEMIP_SHA256_STREAM_BYTES]; ///< the stateless HelloRetryRequest cookie's MAC
    DtlsRecordKeys ep2_srv;                        ///< epoch 2 server write keys (handshake traffic)
    DtlsRecordKeys ep2_cli;                        ///< epoch 2 client read keys
    DtlsRecordKeys app_write;                      ///< the write keys of the application epoch, 3 or later
    DtlsAppRead app_read[2]; ///< the read side of read_epoch and of the epoch before it, each at epoch & 1
    embed_u64 read_epoch;    ///< the epoch of the newest read keys (sec 8)
    embed_bool ep2_ready;    ///< epoch 2 keys installed
    embed_bool app_ready;    ///< the application keys are in place
    embed_u8 hs_finished_hash[TLS13_SECRET_MAX]; ///< Transcript-Hash(CH..server Finished)

    embed_u64 tx_seq_ep0;        ///< next outbound record sequence number, epoch 0
    embed_u64 tx_seq_ep2;        ///< next outbound record sequence number, epoch 2
    embed_u64 tx_seq_app;        ///< next outbound record sequence number, application epoch
    embed_u16 tx_msg_seq;        ///< next outbound handshake message_seq (advances across an optional HRR)
    embed_bool hrr_sent;         ///< a HelloRetryRequest was sent; the next ClientHello is the retry (§5.1)
    embed_u16 next_recv_msg_seq; ///< handshake message_seq expected next from the client
    DtlsReplayWindow replay_ep2; ///< anti-replay window for inbound epoch-2 records

    // The messages behind the handshake (sec 5.8.4). One message of this end is in flight at a time, on the timer of
    // the flight: a KeyUpdate, or the answer to a RequestConnectionId. An ACK of any copy of it ends the wait.
    DtlsRecordNumber ack_rn;                                ///< the record that the next ACK names
    embed_bool ack_due;                                     ///< this end owes that ACK
    embed_bool update_due;                                  ///< a KeyUpdate must go out
    embed_bool update_asks;                                 ///< that KeyUpdate asks for one of the client
    embed_bool cid_due;                                     ///< a NewConnectionId must go out
    embed_bool close_due;                                   ///< the client closed, and this end owes its close_notify
    embed_u8 post_type;                                     ///< the type of the message in flight
    embed_u16 post_msg_seq;                                 ///< its message_seq
    embed_u64 post_seq[PROTOCORE_DTLS_MAX_RETRANSMITS + 1]; ///< the record of each copy of it

    embed_u64 rx_ep2_seq;   ///< sequence number of the last inbound epoch-2 record (the client Finished)
    embed_bool hs_ack_sent; ///< the client Finished has been acknowledged (RFC 9147 §5.8.3 / §7)
    embed_u8 peer_addr[PROTOCORE_DTLS_PEER_ADDR_MAX]; ///< serialized peer address the HRR cookie is bound to (§5.1)
    embed_u8 peer_addr_len;                           ///< bytes of @ref peer_addr in use (0 = no address bound)

    // Connection ids (RFC 9146 / RFC 9147 §9), negotiated by the connection_id extension.
    embed_bool cid_negotiated;                 ///< the client offered connection_id and we accepted it
    embed_u8 peer_cid[PROTOCORE_DTLS_CID_MAX]; ///< the client's CID: placed in every record we send to the client (may
                                               ///< be empty)
    embed_u8 peer_cid_len;                     ///< bytes of @ref peer_cid in use
    embed_u8
        local_cid[PROTOCORE_DTLS_CID_MAX]; ///< the CID we chose: the client places it in every record it sends to us
    embed_u8 local_cid_len;                ///< bytes of @ref local_cid in use

    // Retransmission (RFC 9147 §5.8): the current outbound flight, buffered as fragments so it can be
    // re-sent with fresh record sequence numbers, plus the exponential-backoff timer state.
    DtlsFlightMsg flight_msgs[PROTOCORE_DTLS_FLIGHT_MSGS]; ///< the flight's messages (index into @ref flight_buf)
    DtlsRecordNumber
        flight_rec[PROTOCORE_DTLS_FLIGHT_MSGS]; ///< record numbers of each message's last transmission (for ACKs)
    embed_u8 flight_count;                      ///< messages in the current flight
    embed_u16 flight_len;                       ///< bytes used in @ref flight_buf
    embed_bool awaiting_reply;                  ///< a flight is outstanding and a peer reply is expected (timer runs)
    embed_u8 retransmits;                       ///< times the current flight has been retransmitted
    embed_u16 pmtu;                             ///< largest datagram this connection puts on the wire (sec 4.3)
    embed_u32 pto_ms;                           ///< current retransmission timeout (doubles each retransmit)
    embed_u32 flight_sent_ms;                   ///< protocore_millis() when the flight was last (re)transmitted

    DtlsHsReasm reasm;                                     ///< inbound handshake reassembler
    embed_u8 reasm_buf[4 + PROTOCORE_DTLS_CONN_REASM_CAP]; ///< TLS message = 4-byte header [0..3] + body [4..]
    embed_u8 msgbuf[PROTOCORE_DTLS_CONN_MSG_CAP];          ///< scratch for one outbound TLS message
    embed_u8
        flight_buf[PROTOCORE_DTLS_FLIGHT_CAP]; ///< the current flight's DTLS handshake fragments, for retransmission
} DtlsConn;

/** @brief What init takes: c, cfg, peer_addr, peer_addr_len. */
typedef struct
{
    DtlsConn *c;
    const DtlsServerConfig *cfg;
    const embed_u8 *peer_addr;
    embed_word peer_addr_len;
} DtlsServerInitArgs;

/** @brief What process takes: c, dgram, len, out, out_cap. */
typedef struct
{
    DtlsConn *c;
    const embed_u8 *dgram;
    embed_word len;
    embed_u8 *out;
    embed_word out_cap;
} DtlsServerProcessArgs;

/** @brief What timeout_ms takes: c. */
typedef struct
{
    const DtlsConn *c;
} DtlsServerTimeoutMsArgs;

/** @brief What on_timeout takes: c, out, out_cap. */
typedef struct
{
    DtlsConn *c;
    embed_u8 *out;
    embed_word out_cap;
} DtlsServerOnTimeoutArgs;

/** @brief What established takes: c. */
typedef struct
{
    const DtlsConn *c;
} DtlsServerEstablishedArgs;

/** @brief What alert takes: c. */
typedef struct
{
    const DtlsConn *c;
} DtlsServerAlertArgs;

/** @brief What app_write_keys takes: c. */
typedef struct
{
    DtlsConn *c;
} DtlsServerAppWriteKeysArgs;

/** @brief What app_read_keys takes: c. */
typedef struct
{
    DtlsConn *c;
} DtlsServerAppReadKeysArgs;

/** @brief What local_cid takes: c, out. */
typedef struct
{
    const DtlsConn *c;
    embed_u8 *out;
} DtlsServerLocalCidArgs;

/** @brief What open_app takes: c, rec, rec_len, out, out_cap, out_len. */
typedef struct
{
    DtlsConn *c;
    const embed_u8 *rec;
    embed_word rec_len;
    embed_u8 *out;
    embed_word out_cap;
    embed_word *out_len;
} DtlsServerOpenAppArgs;

/** @brief What is_app takes: c, first. */
typedef struct
{
    const DtlsConn *c;
    embed_u8 first; ///< the first octet of a record
} DtlsServerIsAppArgs;

/** @brief What control takes: c, out, out_cap. */
typedef struct
{
    DtlsConn *c;
    embed_u8 *out;
    embed_word out_cap;
} DtlsServerControlArgs;

/** @brief What seal_app takes: c, data, len, out, out_cap. */
typedef struct
{
    DtlsConn *c;
    const embed_u8 *data;
    embed_word len;
    embed_u8 *out;
    embed_word out_cap;
} DtlsServerSealAppArgs;

/**
 * @brief DTLS 1.3 server handshake state machine (RFC 9147 §5-6).
 *
 * A caller sets the members a call takes, invokes it through ::DtlsServer with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   DtlsServer.init_args.c = ...;
 *   DtlsServer.init_args.cfg = ...;
 *   DtlsServer.init_args.peer_addr = ...;
 *   DtlsServer.init_args.peer_addr_len = ...;
 *   DtlsServer.init(work);
 * @endcode
 *
 * @var DtlsServerVars::init_args
 *                             what init takes: c, cfg, peer_addr, peer_addr_len
 * @var DtlsServerVars::process_args
 *                                what process takes: c, dgram, len, out, out_cap
 * @var DtlsServerVars::timeout_ms_args
 *                                   what timeout_ms takes: c
 * @var DtlsServerVars::on_timeout_args
 *                                   what on_timeout takes: c, out, out_cap
 * @var DtlsServerVars::established_args
 *                                    what established takes: c
 * @var DtlsServerVars::alert_args
 *                              what alert takes: c
 * @var DtlsServerVars::app_write_keys_args
 *                                       what app_write_keys takes: c
 * @var DtlsServerVars::app_read_keys_args
 *                                      what app_read_keys takes: c
 * @var DtlsServerVars::local_cid_args
 *                                  what local_cid takes: c, out
 * @var DtlsServerVars::open_app_args
 *                                 what open_app takes: c, rec, rec_len, out, out_cap, out_len
 * @var DtlsServerVars::seal_app_args
 *                                 what seal_app takes: c, data, len, out, out_cap
 * @var DtlsServerVars::is_app_args
 *                               what is_app takes: c, first
 * @var DtlsServerVars::control_args
 *                                what control takes: c, out, out_cap
 * @var DtlsServerVars::ok
 *                      a call's true/false outcome
 * @var DtlsServerVars::n
 *                     the count a call reports
 * @var DtlsServerVars::value
 *                         the value a call reports
 * @var DtlsServerVars::ptr
 *                       the pointer a call reports
 * @var DtlsConnNs::init
 *                        bind a connection to its configuration and peer address
 * @var DtlsConnNs::process
 *                           turn one received datagram, writing whatever it owes back into out
 * @var DtlsConnNs::timeout_ms
 *                              milliseconds until the flight needs retransmitting
 * @var DtlsConnNs::on_timeout
 *                              retransmit the current flight once that timeout passed
 * @var DtlsConnNs::established
 *                               whether the handshake completed
 * @var DtlsConnNs::alert
 *                         the alert that ended the connection, or 0
 * @var DtlsConnNs::app_write_keys
 *                                  the application-epoch write keys
 * @var DtlsConnNs::app_read_keys
 *                                 the application-epoch read keys
 * @var DtlsConnNs::local_cid
 *                             this side's connection id, and its length
 * @var DtlsConnNs::open_app
 *                            open one record of an application epoch. @c ok is true for application data.
 *      @c n is the length of the record, thus the next record of the datagram starts there
 * @var DtlsConnNs::is_app
 *                          whether a record belongs to open_app. If not, it belongs to process
 * @var DtlsConnNs::control
 *                           write the records that open_app made due: an ACK, a KeyUpdate, a
 *      NewConnectionId or a close_notify. @c n is their length
 * @var DtlsConnNs::seal_app
 *                            seal application data into one record
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    DtlsServerInitArgs init_args;
    DtlsServerProcessArgs process_args;
    DtlsServerTimeoutMsArgs timeout_ms_args;
    DtlsServerOnTimeoutArgs on_timeout_args;
    DtlsServerEstablishedArgs established_args;
    DtlsServerAlertArgs alert_args;
    DtlsServerAppWriteKeysArgs app_write_keys_args;
    DtlsServerAppReadKeysArgs app_read_keys_args;
    DtlsServerLocalCidArgs local_cid_args;
    DtlsServerOpenAppArgs open_app_args;
    DtlsServerSealAppArgs seal_app_args;
    DtlsServerIsAppArgs is_app_args;
    DtlsServerControlArgs control_args;
    embed_bool ok;
    int n;
    embed_u8 value;
    DtlsRecordKeys *ptr;
} DtlsServerVars;

/** @brief The operands and the outcome. */
extern DtlsServerVars DtlsServerV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(const embed_u8 *work);
    void (*const process)(const embed_u8 *work);
    void (*const timeout_ms)(const embed_u8 *work);
    void (*const on_timeout)(const embed_u8 *work);
    void (*const established)(const embed_u8 *work);
    void (*const alert)(const embed_u8 *work);
    void (*const app_write_keys)(const embed_u8 *work);
    void (*const app_read_keys)(const embed_u8 *work);
    void (*const local_cid)(const embed_u8 *work);
    void (*const open_app)(const embed_u8 *work);
    void (*const seal_app)(const embed_u8 *work);
    void (*const is_app)(const embed_u8 *work);
    void (*const control)(const embed_u8 *work);
} DtlsConnNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in DtlsServerV, or a region of the borrow at a fixed offset.
void protocore_dtls_server_init(const embed_u8 *work);
void protocore_dtls_server_process(const embed_u8 *work);
void protocore_dtls_server_timeout_ms(const embed_u8 *work);
void protocore_dtls_server_on_timeout(const embed_u8 *work);
void protocore_dtls_server_established(const embed_u8 *work);
void protocore_dtls_server_alert(const embed_u8 *work);
void protocore_dtls_server_app_write_keys(const embed_u8 *work);
void protocore_dtls_server_app_read_keys(const embed_u8 *work);
void protocore_dtls_server_local_cid(const embed_u8 *work);
void protocore_dtls_server_open_app(const embed_u8 *work);
void protocore_dtls_server_seal_app(const embed_u8 *work);
void protocore_dtls_server_is_app(const embed_u8 *work);
void protocore_dtls_server_control(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `DtlsServer.init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const DtlsConnNs DtlsServer __attribute__((unused)) = {
    .init = protocore_dtls_server_init,
    .process = protocore_dtls_server_process,
    .timeout_ms = protocore_dtls_server_timeout_ms,
    .on_timeout = protocore_dtls_server_on_timeout,
    .established = protocore_dtls_server_established,
    .alert = protocore_dtls_server_alert,
    .app_write_keys = protocore_dtls_server_app_write_keys,
    .app_read_keys = protocore_dtls_server_app_read_keys,
    .local_cid = protocore_dtls_server_local_cid,
    .open_app = protocore_dtls_server_open_app,
    .seal_app = protocore_dtls_server_seal_app,
    .is_app = protocore_dtls_server_is_app,
    .control = protocore_dtls_server_control,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DTLS

#endif // PROTOCORE_DTLS_CONN_H
