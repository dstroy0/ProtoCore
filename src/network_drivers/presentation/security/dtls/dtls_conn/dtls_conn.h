// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dtls_conn.h
 * @brief DTLS 1.3 server handshake state machine (RFC 9147 §5-6).
 *
 * This file drives one DTLS 1.3 server handshake, for any transport. It takes the datagrams of the client and makes
 * those of the server. The TLS 1.3 message builders and the key schedule are those of the other TLS servers. The
 * records are in dtls_record, and the fragments are in dtls_handshake. As with Coap.process, there are no sockets here.
 * The CoAPs server gives the datagrams, and sends the answers.
 *
 * The profile has one suite: TLS_AES_128_GCM_SHA256, an X25519 key exchange, and an Ed25519 server certificate. The
 * handshake is the full one, with no PSK, no 0-RTT and no client authentication. Behind the cookie exchange it is:
 *
 *   epoch 0  ClientHello ->
 *            <- ServerHello                                          (epoch 0, DTLSPlaintext)
 * @code{.c}
 *   epoch 2  <- EncryptedExtensions, Certificate, CertificateVerify, Finished  (DTLSCiphertext)
 * @endcode
 *   epoch 2  Finished ->
 *   epoch 3  application data (CoAP) protected with the app-traffic keys
 *
 * Each new handshake starts with the cookie exchange of RFC 9147 §5.1. The first ClientHello gets a HelloRetryRequest
 * with a cookie. The cookie names the address of the client and has the hash of that ClientHello. Thus the server needs
 * no state between the two. The second ClientHello must have the cookie, and the key exchange of the server starts
 * after it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_DTLS_CONN_H
#define PROTOCORE_DTLS_CONN_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_DTLS

// DtlsConn has these by value: the reassembly, the record numbers, the keys of each epoch, the replay windows and the
// key schedule.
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

/** @brief Most fragments in one outbound flight. A message longer than one datagram of the path has more than one
 *         (sec 4.3, sec 5.5). */
#define PROTOCORE_DTLS_FLIGHT_MSGS 16

/** @brief Most records in one send of a flight (sec 5.8.3). */
#define PROTOCORE_DTLS_FLIGHT_RECORDS 10

/** @brief The datagram size after sends with no answer, on a path whose size nobody gave (sec 4.4). An IPv4 path has
 * 576 octets, and the headers of IPv4 and UDP take 28 of them. */
#define PROTOCORE_DTLS_PMTU_FLOOR 548

/** @brief The records of epoch 0 and of epoch 2 for which the connection knows the fragments. */
#define PROTOCORE_DTLS_FLIGHT_LOG0 16
#define PROTOCORE_DTLS_FLIGHT_LOG2 128

/** @brief The most that a record adds to a fragment (§4). The unified header has a connection ID, a sequence number of
 * 16 bits and a length. The AEAD tag is at the end. The plaintext form adds less. */
#define PROTOCORE_DTLS_REC_OVERHEAD_MAX (1 + PROTOCORE_DTLS_CID_MAX + 2 + 2 + PROTOCORE_DTLS_TAG_LEN)

/** @brief Room for the bodies of the messages of a flight. The Certificate has the most of it. */
#define PROTOCORE_DTLS_FLIGHT_CAP (PROTOCORE_DTLS_CONN_MSG_CAP + 512)

/** @brief The retransmission timer (sec 5.8.2), in milliseconds: its first value and its largest one. */
#define PROTOCORE_DTLS_PTO_INITIAL_MS 1000u
#define PROTOCORE_DTLS_PTO_MAX_MS 60000u

/** @brief The time after which a flight with no answer ends the connection: nine turns of the timer from its first
 *         value. */
#define PROTOCORE_DTLS_GIVE_UP_MS 243000u

/** @brief The most copies of a flight. The smallest timer is 2 ms, and it needs 17 of them to get to the end of
 *         @ref PROTOCORE_DTLS_GIVE_UP_MS. */
#define PROTOCORE_DTLS_MAX_RETRANSMITS 18

/** @brief One fragment of the outbound flight. Each one goes into a record of its own. */
typedef struct
{
    embed_u16 at;      ///< where its bytes start in flight_buf
    embed_u16 len;     ///< how many
    embed_u16 offset;  ///< its fragment_offset
    embed_u16 whole;   ///< the length of its message
    embed_u16 msg_seq; ///< the message_seq of its message
    embed_u8 msg_type; ///< the type of its message
    embed_u8 epoch;    ///< 0 (DTLSPlaintext) or 2 (DTLSCiphertext)
    embed_bool acked;  ///< the peer has it (sec 7.2)
} DtlsFlightPart;

/** @brief The fragments that one record had. A cut of the flight makes more than one out of one. */
typedef struct
{
    embed_u8 first; ///< the first of them
    embed_u8 count; ///< how many, or 0 for a record with no fragment of this flight
} DtlsFlightSent;

/** @brief What the cookie exchange works out of (sec 5.1). */
typedef struct
{
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 mac[IDEMIP_SHA256_STREAM_BYTES];   ///< the hash of a ClientHello, and then the MAC of the cookie
    embed_u8 payload[IDEMIP_SHA256_LEN + 1u];   ///< that hash, and if the HelloRetryRequest asks for a key share
    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX]; ///< the cookie that goes out
} DtlsCookieWork;

/** @brief What a datagram with a ClientHello is to the server (sec 5.1). */
EMBED_ENUM_BYTE(DtlsHello,
                DTLS_HELLO_NONE,     ///< no ClientHello starts the datagram
                DTLS_HELLO_PART,     ///< a fragment of one, thus a connection must put it together
                DTLS_HELLO_ANSWERED, ///< the answer is in the outbound datagram, and the server has no state for it
                DTLS_HELLO_PROVEN    ///< its cookie shows that the client receives at its address
);

/** @brief Handshake progress. */
EMBED_ENUM_BYTE(DtlsConnState,
                DTLS_CONN_STATE_START,         ///< no ClientHello with a good cookie arrived
                DTLS_CONN_STATE_WAIT_FINISHED, ///< the server sent its flight, and the Finished did not arrive
                DTLS_CONN_STATE_DONE,          ///< the handshake is complete, and the application keys are in place
                DTLS_CONN_STATE_FAILED         ///< fatal error (see @ref protocore_dtls_server_alert)
);

/**
 * @brief The server's long-lived identity plus this handshake's fresh randomness.
 *
 * The certificate @c cert_der and its signing key @c ed25519_seed live as long as the server does. The caller draws
 * @c ephemeral_priv and @c server_random from a CSPRNG for each connection. They are the X25519 private key and the
 * random of the ServerHello.
 */
typedef struct
{
    const embed_u8 *cert_der; ///< Ed25519 leaf certificate, DER
    embed_word cert_len;
    const embed_u8 *ed25519_seed;   ///< 32-byte Ed25519 signing seed (matches @c cert_der)
    const embed_u8 *ephemeral_priv; ///< 32-byte X25519 server ephemeral private key (fresh per handshake)
    const embed_u8 *server_random;  ///< 32-byte ServerHello random (fresh per handshake)
    const embed_u8 *cookie_key;     ///< 32-byte secret of the server for the MAC of each cookie (§5.1)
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
    embed_u8 alert;       ///< the alert of RFC 8446 §6 that ended the connection, or 0
    embed_bool alert_due; ///< the peer did not get that alert yet
    embed_u64 hello_ms;   ///< the time of the cookie that started this handshake: a later one is a new handshake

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
    DtlsCookieWork cookie_work;                    ///< the cookie of the HelloRetryRequest
    DtlsRecordKeys ep2_srv;                        ///< epoch 2 server write keys (handshake traffic)
    DtlsRecordKeys ep2_cli;                        ///< epoch 2 client read keys
    DtlsRecordKeys app_write;                      ///< the write keys of the application epoch, 3 or later
    DtlsAppRead app_read[2]; ///< the read side of read_epoch and of the epoch before it, each at epoch & 1
    embed_u64 read_epoch;    ///< the epoch of the newest read keys (sec 8)
    embed_bool ep2_ready;    ///< epoch 2 keys installed
    embed_bool app_ready;    ///< the application keys are in place
    embed_bool hs_done;      ///< the Finished of the client arrived
    embed_u8 hs_finished_hash[TLS13_SECRET_MAX]; ///< Transcript-Hash(CH..server Finished)

    embed_u64 tx_seq_ep0;        ///< next outbound record sequence number, epoch 0
    embed_u64 tx_seq_ep2;        ///< next outbound record sequence number, epoch 2
    embed_u64 tx_seq_app;        ///< next outbound record sequence number, application epoch
    embed_u16 tx_msg_seq;        ///< next outbound handshake message_seq (advances across an optional HRR)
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
    embed_u32 probe_copies; ///< a bit for each copy that went to a new address of the client (sec 11)
    embed_bool probe_acked; ///< the client acknowledged one of those copies
    embed_u32 newest;       ///< counts each record that opened and is newer than each one before it

    embed_u64 rx_ep2_seq;   ///< sequence number of the last inbound epoch-2 record (the client Finished)
    embed_bool hs_ack_sent; ///< the ACK of the client Finished went out (RFC 9147 §5.8.3 / §7)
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

    // The outbound flight (sec 5.8): its fragments, where the next record starts, and the records that had them.
    DtlsFlightPart flight_parts[PROTOCORE_DTLS_FLIGHT_MSGS]; ///< the fragments, in the order of the flight
    DtlsFlightSent flight_log0[PROTOCORE_DTLS_FLIGHT_LOG0];  ///< the records of epoch 0, each at its number
    DtlsFlightSent flight_log2[PROTOCORE_DTLS_FLIGHT_LOG2];  ///< the records of epoch 2, each at its number
    embed_u8 flight_count;                                   ///< the fragments of the flight
    embed_u8 flight_next;                                    ///< the fragment that goes out next
    embed_u8 flight_burst;                                   ///< the records of the send in progress (sec 5.8.3)
    embed_u16 flight_len;                                    ///< bytes used in @ref flight_buf
    embed_bool awaiting_reply; ///< a flight or a message needs an answer, and the timer runs
    embed_u8 retransmits;      ///< the copies of the flight or the message after the first one
    embed_u16 pmtu;            ///< largest datagram this connection puts on the wire (sec 4.3)
    embed_u32 pto_ms;          ///< current retransmission timeout (doubles each retransmit)
    embed_u32 flight_sent_ms;  ///< the clock at the last send of the flight
    embed_u32 flight_first_ms; ///< the clock at its first send

    DtlsHsReasm reasm;                                     ///< inbound handshake reassembler
    embed_u8 reasm_buf[4 + PROTOCORE_DTLS_CONN_REASM_CAP]; ///< TLS message = 4-byte header [0..3] + body [4..]
    embed_u8 msgbuf[PROTOCORE_DTLS_CONN_MSG_CAP + PROTOCORE_DTLS_HS_HDR_LEN]; ///< one message, or one fragment
    embed_u8 flight_buf[PROTOCORE_DTLS_FLIGHT_CAP];                           ///< the bodies of the flight
} DtlsConn;

/** @brief What init takes: c, cfg, peer_addr, peer_addr_len. */
typedef struct
{
    DtlsConn *c;
    const DtlsServerConfig *cfg;
    const embed_u8 *peer_addr;
    embed_word peer_addr_len;
} DtlsServerInitArgs;

/** @brief What greet takes: the secret of the cookies, the address of the peer, its datagram, and room for the answer.
 */
typedef struct
{
    const embed_u8 *cookie_key; ///< the 32 bytes of DtlsServerConfig::cookie_key
    const embed_u8 *peer_addr;  ///< the address that init gets for this peer
    embed_word peer_addr_len;
    const embed_u8 *dgram;
    embed_word len;
    embed_u8 *out;
    embed_word out_cap;
} DtlsServerGreetArgs;

/** @brief What probe takes: c, out, out_cap. */
typedef struct
{
    DtlsConn *c;
    embed_u8 *out;
    embed_word out_cap;
} DtlsServerProbeArgs;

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
 * A caller sets the operands of a call, makes the call through ::DtlsServer, and then reads the outcome.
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
 * @var DtlsServerVars::greet_args
 *                              what greet takes
 * @var DtlsServerVars::probe_args
 *                              what probe takes: c, out, out_cap
 * @var DtlsServerVars::hello
 *                         what greet found
 * @var DtlsServerVars::hello_ms
 *                            the time of the cookie that greet found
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
 *                           take one datagram, and write the answer into out
 * @var DtlsConnNs::timeout_ms
 *                              milliseconds until the next copy of the flight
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
 *                            open one record of an application epoch. For application data, @c ok is true.
 *      The length of the record is in @c n. The next record of the datagram starts there
 * @var DtlsConnNs::is_app
 *                          whether a record belongs to open_app. If not, it belongs to process
 * @var DtlsConnNs::control
 *                           write the next datagram that the connection owes: the rest of a flight, an ACK, a
 *      message, a close_notify or an alert. Its length is in @c n, and 0 is the end. A caller sends each one, after
 * each call of process, on_timeout and open_app
 * @var DtlsConnNs::greet
 *                         read a datagram of a peer with no connection (sec 5.1). The cookie exchange needs no state.
 *      @c hello tells what it was, and @c n is the length of the answer
 * @var DtlsConnNs::probe
 *                         write a message to a new address of the client, which must acknowledge it from there (sec 11)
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
    DtlsServerGreetArgs greet_args;
    DtlsServerProbeArgs probe_args;
    DtlsHello hello;
    embed_u64 hello_ms;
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
    void (*const greet)(const embed_u8 *work);
    void (*const probe)(const embed_u8 *work);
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
void protocore_dtls_server_greet(const embed_u8 *work);
void protocore_dtls_server_probe(const embed_u8 *work);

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
    .greet = protocore_dtls_server_greet,
    .probe = protocore_dtls_server_probe,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DTLS

#endif // PROTOCORE_DTLS_CONN_H
