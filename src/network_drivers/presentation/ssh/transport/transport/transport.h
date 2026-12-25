// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file transport.h
 * @brief RFC 4253 transport layer: identification exchange, algorithm negotiation, key exchange.
 */

#ifndef PROTOCORE_TRANSPORT_TRANSPORT_H
#define PROTOCORE_TRANSPORT_TRANSPORT_H

#include "crypto/aead/aesgcm/aesgcm.h"
#include "crypto/aead/chachapoly/chachapoly.h"
#include "crypto/asymmetric/bignum/bignum.h"
#include "crypto/cipher/aes256ctr/aes256ctr.h"
#include "crypto/hash/sha256/sha256.h"     // PROTOCORE_SHA256_DIGEST_LEN - the exchange hash and session id
#include "locus_carcerum/locus_carcerum.h" // mmgr_buf_zero (the canonical secure wipe)
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/transport/phase_machine/phase_machine.h" // SshPhase: the session's phase

#include "protocore_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief One direction's codec state, handed to the packet layer per call.
 *
 * RFC 4253 sec 6 is under sec 7. Thus the codec gets the keys to use, and does not read the session that negotiated
 * them. Each direction switches on its own SSH_MSG_NEWKEYS (sec 7.3).
 */
typedef struct
{
    embed_bool enc; ///< that direction's cipher/MAC is active
    uint8_t epoch;  ///< key epoch that it reads out of `ssh_keys[slot][]`
} SshDir;

/** @brief Negotiated key-exchange method. */
EMBED_ENUM_BYTE(SshKexAlg,
                SSH_KEX_DH_GROUP14 = 0,      ///< diffie-hellman-group14-sha256 (RFC 8268)
                SSH_KEX_CURVE25519 = 1,      ///< curve25519-sha256 (RFC 8731)
                SSH_KEX_MLKEM768_X25519 = 2, ///< mlkem768x25519-sha256
                SSH_KEX_ECDH_NISTP256 = 3,   ///< ecdh-sha2-nistp256 (RFC 5656 sec 4)
                SSH_KEX_SNTRUP761_X25519 = 4 ///< sntrup761x25519-sha512@openssh.com
);

/** @brief Negotiated host-key / signature algorithm. */
EMBED_ENUM_BYTE(SshHostkeyAlg,
                SSH_HOSTKEY_RSA_SHA256 = 0,    ///< rsa-sha2-256 (RFC 8332)
                SSH_HOSTKEY_ED25519 = 1,       ///< ssh-ed25519 (RFC 8709)
                SSH_HOSTKEY_RSA_SHA512 = 2,    ///< rsa-sha2-512 (RFC 8332)
                SSH_HOSTKEY_ECDSA_NISTP256 = 3 ///< ecdsa-sha2-nistp256 (RFC 5656)
);

/** @brief The longest name of an algorithm (RFC 4251 sec 6). */
#define PROTOCORE_SSH_NAME_MAX 64u
/** @brief The name-lists of a KEXINIT that this end negotiates: all but the two lists of languages. */
#define PROTOCORE_SSH_KEXINIT_PICKS 8u

/**
 * @brief The KEXINIT of the peer (RFC 4253 sec 7.1), read as its parts arrive. No part of the message stays.
 */
typedef struct
{
    uint32_t left;         ///< Octets of the field that did not come yet.
    uint8_t field;         ///< 0 is the number and the cookie, 1 to 10 are the name-lists, 11 is the rest.
    uint8_t length_octets; ///< Octets of the length of the list that came.
    uint8_t name_len;      ///< Octets in name. PROTOCORE_SSH_NAME_MAX + 1 is a name that is too long.
    uint8_t name[PROTOCORE_SSH_NAME_MAX];      ///< The name that arrives.
    uint8_t pick[PROTOCORE_SSH_KEXINIT_PICKS]; ///< For each list, the preference of the selected algorithm.
    uint8_t tag[PROTOCORE_SSH_KEXINIT_PICKS];  ///< For each list, the selected algorithm.
    embed_bool first;                          ///< The next name is the first one of its list.
    embed_bool ext_info;                       ///< The peer takes an SSH_MSG_EXT_INFO.
    embed_bool strict;                         ///< The peer offers the strict key exchange.
    embed_bool other_guess; ///< The first method or host key algorithm is not the first one of this end.
    embed_bool follows;     ///< first_kex_packet_follows.
} SshKexinitRead;

/**
 * @brief SSH transport/session state for one connection (BSS pool).
 *
 * Holds the handshake phase, plus the values that must persist across messages for the exchange hash H. Those are the
 * identification strings (V_C, V_S), and the two KEXINIT payloads (I_C, I_S). The session keeps the exchange hash of
 * the first KEX as the session id.
 */
typedef struct
{
    SshPhase phase; ///< Current handshake phase.

    SshKexAlg kex_alg;         ///< negotiated in KEXINIT.
    SshHostkeyAlg hostkey_alg; ///< negotiated in KEXINIT.
    // RFC 4253 sec 7.1 negotiates each direction's cipher and MAC from its own name-list. Thus the two
    // directions may differ and are kept apart from KEXINIT through to key install.
    uint8_t cipher_alg_c2s; ///< SSH_CIPHER_* client-to-server.
    uint8_t cipher_alg_s2c; ///< SSH_CIPHER_* server-to-client.
    uint8_t mac_alg_c2s;    ///< SSH_MAC_* client-to-server (aes cipher only; 0 = hmac-sha2-256).
    uint8_t mac_alg_s2c;    ///< SSH_MAC_* server-to-client (aes cipher only; 0 = hmac-sha2-256).

    // Every buffer below is the constants region of the connection's span, at its own named offset. Null until the
    // connection claims its index, and splits that borrow.
    uint8_t *ecdh_sk; ///< 32B: X25519 scalar / P-256 d, ephemeral private. Wiped by ssh_dh_wipe().
    uint8_t *ecdh_pk; ///< 32B: X25519 ephemeral public (curve25519 KEX only).

    char *v_c;        ///< SSH_VERSION_MAX: client identification string (no CR LF).
    uint16_t v_c_len; ///< Length of v_c.
    char *v_s;        ///< SSH_VERSION_MAX: server identification string (no CR LF).
    uint16_t v_s_len; ///< Length of v_s.

    uint8_t *ident_buf; ///< SSH_VERSION_MAX: accumulator for the inbound identification string.
    uint16_t ident_len; ///< Bytes buffered in ident_buf.

    uint8_t *own_kexinit;     ///< PROTOCORE_SSH_KEXINIT_S_MAX: the KEXINIT payload of this end (for H).
    uint16_t own_kexinit_len; ///< Length of own_kexinit.
    embed_bool own_ready;     ///< own_kexinit is complete, and it did not go out yet.
    uint8_t *kex_hash; ///< PROTOCORE_SSH_KEX_HASH_LEN: the digest of H, which runs from the KEXINIT of the peer on.
    SshKexinitRead kexinit; ///< The KEXINIT of the peer, as the parts of it that came.

    uint8_t *cpub;     ///< PROTOCORE_SSH_CPUB_MAX: exchange value the client sent - e, Q_C or C_INIT (for H).
    uint16_t cpub_len; ///< Length of cpub.

    uint8_t *session_id;        ///< SSH_KEXHASH_MAX_LEN: H from the first KEX (RFC 4253 sec 7.2).
    uint8_t session_id_len;     ///< Session id length (the first KEX's exchange-hash length).
    embed_bool have_session_id; ///< True once the first KEX completes.

    // RFC 4253 sec 6 is a layer under sec 7. Thus the codec gets one of these on each call, and does not read them.
    // Each switches on its own SSH_MSG_NEWKEYS (sec 7.3).
    SshDir out; ///< Our outbound direction: encrypted once we sent NEWKEYS, and the epoch it reads.
    SshDir in;  ///< Our inbound direction: encrypted once the peer's arrives.

    // The phase machine alone writes and reads the state of an exchange: phase, phase_before_kex, kex_active,
    // kexinit_sent and rekey_waits. Each other module asks it.
    embed_bool kex_active; ///< An exchange is running, from KEXINIT to NEWKEYS (sec 9).
    // RFC 4253 sec 7.1 limits the messages from the time that THIS end sends its KEXINIT until it sends its
    // NEWKEYS. That window is narrower than kex_active. An exchange already runs while this end has
    // not sent its own KEXINIT yet, and the code must not refuse that first one.
    embed_bool kexinit_sent; ///< This end sent its KEXINIT, and not its NEWKEYS yet (sec 7.1).
    // sec 9: the key exchange does not change the state of the higher-level protocols. Thus a
    // re-exchange has to put the connection back where it interrupted it. The phase alone cannot say
    // where that was - every exchange ends in SSH_PHASE_NEWKEYS however it started.
    SshPhase phase_before_kex;       ///< What to resume when this exchange completes (sec 9).
    embed_bool drop_guessed_kex_pkt; ///< The peer guessed a KEX that lost negotiation (sec 7.1).
    embed_bool strict_kex;           ///< Both ends offered the strict key exchange in their first KEXINIT.
    embed_bool ext_info_enabled;     ///< Peer offered its role's RFC 8308 sec 2.2 indicator.
    embed_bool ext_info_sent;        ///< EXT_INFO already went out; RFC 8308 sec 2.4 allows it once.
    embed_bool authed;               ///< True after successful user authentication.
    embed_bool rekey_waits;          ///< A re-key is due, and waits for a pause in the inbound data.
    uint32_t held_len;          ///< Bytes of the messages at PROTOCORE_SSH_OFF_HELD that wait for the end of a KEX.
    uint32_t failures_due;      ///< Global requests that found no room there. Each one gets a REQUEST_FAILURE.
    uint32_t last_data_ms;      ///< protocore_millis() when the last inbound channel data came.
    uint32_t last_kex_ms;       ///< protocore_millis() when the last KEX completed.
    uint32_t last_kex_seq_send; ///< The send sequence number when the last KEX completed.
    uint32_t last_kex_seq_recv; ///< The receive sequence number when the last KEX completed.
} SshSession;

/** @brief Static pool of SSH session state (BSS), one for each SSH connection. */
extern SshSession ssh_sess[MAX_SSH_CONNS];

/**
 * @brief Steer KEX and host-key negotiation toward RSA with DH-group14, or toward curve25519 with
 *        ed25519.
 *
 * This end advertises both suites for each value of this, and the value sets their order. Thus a peer that supports
 * only one still connects. Runtime-selectable, before the handshake.
 */
void ssh_kex_set_prefer_rsa(embed_bool prefer);

/** @brief Current negotiation preference (true = prefer RSA / DH). */
embed_bool ssh_kex_prefer_rsa(void);

/**
 * @brief The session identifier of connection @p i, or null before the first key exchange completes.
 *
 * RFC 4253 sec 10: when the service starts, it can get the session identifier from the key exchange. It is the hash H
 * of the first exchange (sec 7.2), and does not change on a re-exchange. Thus a service that binds to it stays bound.
 *
 * @param i    SSH connection index.
 * @param len  Set to the identifier's length: 32 for the SHA-256 methods, 64 for the SHA-512 one.
 */
const uint8_t *ssh_session_id(uint8_t i, size_t *len);

/**
 * @brief Latch the hash of the first exchange as the session identifier of connection @p i (RFC 4253 sec 7.2).
 *
 * The exchange hash H of the first key exchange is also the session identifier. Both roles calculate H in their own
 * half of sec 8, and give it here. This step ignores the second and later exchanges. Thus the identifier never moves
 * under a service that bound to it.
 */
void ssh_session_id_latch(uint8_t i, const uint8_t *h, size_t h_len);

/** @brief True when @p a hashes with SHA-512 and not SHA-256 (RFC 8268, RFC 8731). */
embed_bool ssh_kex_is_sha512(SshKexAlg a);

/**
 * @brief Verify the server's signature over the exchange hash with its host key (RFC 4253 sec 8).
 *
 * @param i       the SSH connection of the exchange
 * @param ks      the host key blob the server sent
 * @param ks_len  its length
 * @param sig     the signature blob
 * @param sig_len its length
 * @param h       the exchange hash that the signature covers
 * @param h_len   its length
 * @return true when the signature checks out under the blob's own algorithm.
 */
embed_bool ssh_hostkey_verify(uint8_t i, const uint8_t *ks, size_t ks_len, const uint8_t *sig, size_t sig_len,
                              const uint8_t *h, size_t h_len);

/** @brief RFC 4253 sec 6 binary packet: the bytes a receive consumes, and the body it carries. */
typedef struct
{
    const uint8_t *data;    ///< bytes a receive consumes
    const uint8_t *payload; ///< a KEXINIT or KEXDH payload
    size_t len;             ///< how many
    size_t consumed;        ///< bytes a receive took from data
} SshPacketArgs;

/** @brief Where a build or a send writes, and what it wrote. */
typedef struct
{
    uint8_t *out;   ///< where a build or a send writes
    size_t out_len; ///< what it wrote
    size_t cap;     ///< how much room it has
} SshTransportOut;

/** @brief RFC 4253 sec 8: every term that the exchange hash H covers, and the place that gets H. */
typedef struct
{
    embed_bool pub_is_string;          ///< the peer public value is a string, not an mpint
    const uint8_t *cpub;               ///< the client public value
    size_t cpub_len;                   ///< its length
    const uint8_t *spub;               ///< the server public value
    size_t spub_len;                   ///< its length
    const uint8_t *k_be;               ///< the shared secret, big-endian
    size_t k_len;                      ///< its length
    const uint8_t *ks;                 ///< the host key blob
    size_t ks_len;                     ///< its length
    embed_bool k_is_string;            ///< that secret is a string, not an mpint
    uint8_t hash[SSH_KEXHASH_MAX_LEN]; ///< where the exchange hash H lands
    size_t hash_len;                   ///< its length: 32 for the SHA-256 methods, 64 for the SHA-512 one
} SshKexHashArgs;

/** @brief RFC 4253 sec 9 key re-exchange: what passed since the last one, against its budget. */
typedef struct
{
    uint32_t seq_send;          ///< packets sent since the last exchange
    uint32_t seq_recv;          ///< packets received since it
    uint32_t elapsed_ms;        ///< time since it
    uint32_t pkt_threshold;     ///< the volume budget
    uint32_t time_threshold_ms; ///< the time budget
} SshRekeyArgs;

/**
 * @brief The RFC 4253 transport state machine, as the operations both roles consume.
 *
 * One member per rule the RFC states. Thus a section number resolves to exactly one implementation.
 * Role selects which half of a mirrored pair a caller sends - it does not select a second machine.
 *
 * @var SshTransportNs::recv_ident
 *                                       sec 4.2 receive the peer identification string
 * @var SshTransportNs::send_ident
 *                                       sec 4.2 send ours
 * @var SshTransportNs::kexinit_build
 *                                       sec 7.1 build the KEXINIT of this end, and keep a copy for H
 * @var SshTransportNs::kexinit_parse
 *                                       sec 7.1 parse the peer's and negotiate every list
 * @var SshTransportNs::kex_generate
 *                                       sec 8 generate this exchange's ephemeral
 * @var SshTransportNs::exchange_hash
 *                                       sec 8 the exchange hash H over the negotiated method's terms
 * @var SshTransportNs::kexdh_reply
 *                                       sec 8 the KEXDH half this role sends
 * @var SshTransportNs::newkeys_sent
 *                                       sec 7.3 our outbound switches when we send NEWKEYS
 * @var SshTransportNs::newkeys_complete
 *                                       sec 7.3 our inbound switches when the peer's arrives
 * @var SshTransportNs::rekey_due
 *                                       sec 9 the volume and time budget since the last exchange
 * @var SshTransportNs::begin_rekey
 *                                       sec 9 start a re-exchange, when none is in progress
 *
 * A caller sets the members a call takes, invokes it through ::SshTransport, and reads the outcome
 * off the same handle.
 *
 * @var SshTransportVars::slot
 *                                         the SSH connection of a call
 * @var SshTransportVars::pkt
 *                                         sec 6 the bytes one message occupies
 * @var SshTransportVars::out_args
 *                                         where a build or a send writes
 * @var SshTransportVars::kexhash
 *                                         sec 8 the terms that the exchange hash H covers
 * @var SshTransportVars::rekey
 *                                         sec 9 the volume and time budget since the last exchange
 * @var SshTransportVars::ok
 *                                         a call's true/false outcome
 * @var SshTransportVars::i32
 *                                         a call's signed outcome
 */

typedef struct
{
    uint8_t slot;             ///< the SSH connection of a call
    SshPacketArgs pkt;        ///< sec 6 the bytes one message occupies
    SshTransportOut out_args; ///< where a build or a send writes
    SshKexHashArgs kexhash;   ///< sec 8 the terms that the exchange hash H covers
    SshRekeyArgs rekey;       ///< sec 9 the volume and time budget since the last exchange
    embed_bool ok;
    int i32;
} SshTransportVars;

/** @brief The operands and the outcome. */
extern SshTransportVars SshTransportV;

/** @brief The entries. */
typedef struct
{
    void (*const recv_ident)(const uint8_t *work);
    void (*const send_ident)(const uint8_t *work);
    void (*const kexinit_build)(const uint8_t *work);
    void (*const kexinit_parse)(const uint8_t *work);
    void (*const kex_generate)(const uint8_t *work);
    void (*const exchange_hash)(const uint8_t *work);
    void (*const kexdh_reply)(const uint8_t *work);
    void (*const newkeys_sent)(const uint8_t *work);
    void (*const newkeys_complete)(const uint8_t *work);
    void (*const rekey_due)(const uint8_t *work);
    void (*const begin_rekey)(const uint8_t *work);
} SshTransportNs;

// What the table binds. The .c defines each one time, and each takes one parameter. All else that an entry needs is an
// operand in SshTransportV, or a region of the borrow at a fixed offset.
void protocore_ssh_transport_recv_ident(const uint8_t *work);
void protocore_ssh_transport_send_ident(const uint8_t *work);
void protocore_ssh_transport_kexinit_build(const uint8_t *work);
void protocore_ssh_transport_kexinit_parse(const uint8_t *work);
void protocore_ssh_transport_kex_generate(const uint8_t *work);
void protocore_ssh_transport_exchange_hash(const uint8_t *work);
void protocore_ssh_transport_kexdh_reply(const uint8_t *work);
void protocore_ssh_transport_newkeys_sent(const uint8_t *work);
void protocore_ssh_transport_newkeys_complete(const uint8_t *work);
void protocore_ssh_transport_rekey_due(const uint8_t *work);
void protocore_ssh_transport_begin_rekey(const uint8_t *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshTransport.recv_ident(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SshTransportNs SshTransport __attribute__((unused)) = {
    .recv_ident = protocore_ssh_transport_recv_ident,
    .send_ident = protocore_ssh_transport_send_ident,
    .kexinit_build = protocore_ssh_transport_kexinit_build,
    .kexinit_parse = protocore_ssh_transport_kexinit_parse,
    .kex_generate = protocore_ssh_transport_kex_generate,
    .exchange_hash = protocore_ssh_transport_exchange_hash,
    .kexdh_reply = protocore_ssh_transport_kexdh_reply,
    .newkeys_sent = protocore_ssh_transport_newkeys_sent,
    .newkeys_complete = protocore_ssh_transport_newkeys_complete,
    .rekey_due = protocore_ssh_transport_rekey_due,
    .begin_rekey = protocore_ssh_transport_begin_rekey,
};

/**
 * @brief The PROTOCORE_SSH_TRANSPORT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
uint8_t *protocore_ssh_transport_span(void);

/**
 * @brief Install the server's ssh-ed25519 host key (RFC 8709) from its 32-byte private seed.
 * @param seed the private seed. This derives its public key, and keeps both.
 */
void protocore_ssh_hostkey_ed25519_set(const uint8_t seed[32]);

/** @brief If this end has an installed ssh-ed25519 host key. */
embed_bool protocore_ssh_hostkey_ed25519_available(void);

/**
 * @brief Install the server's ecdsa-sha2-nistp256 host key (RFC 5656) from its private scalar.
 * @param priv the 32-byte scalar; an invalid one installs no key.
 */
void protocore_ssh_hostkey_ecdsa_set(const uint8_t *priv);

/** @brief If this end has an installed ecdsa-sha2-nistp256 host key. */
embed_bool protocore_ssh_hostkey_ecdsa_available(void);

/**
 * @brief Write a short message that has the outcome of a long one.
 *
 * This end acts on no message that is longer than SSH_PKT_BUF_SIZE. Its answer to such a request is a refusal, and that
 * answer needs only the head of the request. The short message draws the same answer.
 *
 * @param out     Receives the message, 32 octets or fewer. It can be @p msg.
 * @param msg     The head of the long message, from its message number.
 * @param have    The octets of the head.
 * @param out_len Receives the length.
 * @return EMBED_FALSE for a message with no refusal: data past the window, or a part of a key exchange. The connection
 *         must then end.
 */
embed_bool protocore_ssh_short_form(uint8_t *out, const uint8_t *msg, size_t have, size_t *out_len);

/** @brief Reader shorthand: SSH_TRANSPORT->kexinit_parse(...). */
#define SSH_TRANSPORT (&SshTransport)

#if PROTOCORE_SSH_KEX_BENCH
// Wall-clock KEX bench (perf / FEATURE_PERFORMANCE). One owned context holds the two device-side compute spans of a key
// exchange, in microseconds. The call ssh_kex_generate records the ephemeral-keygen span into last_kexgen_us. That is
// one X25519 base multiply for a curve25519 KEX.
//
// The call ssh_kexdh_handle records the reply span into last_kexreply_us, and increments kex_count. The reply span is
// the shared-secret X25519, the host-key sign, the exchange hash, the KDF and the reply assembly. The rig firmware
// watches kex_count, and prints both over its own serial. The build has none of this unless it defines
// PROTOCORE_SSH_KEX_BENCH (a rig-only measurement build).
typedef struct
{
    volatile long long last_kexgen_us;   ///< ssh_kex_generate: ephemeral X25519 base-multiply span.
    volatile long long last_kexreply_us; ///< ssh_kexdh_handle: reply span (shared secret + sign + hash + KDF).
    volatile unsigned kex_count;         ///< bumped after each completed KEX; the rig prints on change.
} SshKexBenchCtx;
extern SshKexBenchCtx protocore_ssh_kex_bench;
#endif

/** @brief Max bytes ssh_kdf_derive() can produce (4 SHA-256 blocks). */
#define SSH_KDF_MAX (4 * PROTOCORE_SHA256_DIGEST_LEN)

/**
 * @brief One key exchange's derivation inputs, passed by reference.
 *
 * Every value here stays the same for the whole KEX, and each of the six derivations reads it. Thus it travels as one
 * pointer. An argument list this wide spills past the register window. That costs time on every call, at the deepest
 * call depth in the library.
 */
typedef struct
{
    uint8_t *work;             ///< PROTOCORE_SSH_KDF_BORROW bytes: the hash context, then the K1 || K2 chain.
    const uint8_t *K_be;       ///< Shared secret K, big-endian, 256 bytes.
    const uint8_t *H;          ///< Current exchange hash.
    const uint8_t *session_id; ///< H of the first KEX; equals H until the first re-key.
    size_t h_len;              ///< Length of H.
    size_t sid_len;            ///< Length of session_id.
    embed_bool k_is_string;    ///< Encode K as a plain SSH string (hybrid KEX), not an mpint.
    embed_bool is512;          ///< Hash with SHA-512 instead of SHA-256.
} SshKdfInputs;

// ---------------------------------------------------------------------------
// Packet state per connection
// ---------------------------------------------------------------------------

#if PROTOCORE_SSH_LONG_PACKETS
/**
 * @brief One packet that is larger than the receive region (RFC 4253 sec 6.1), and passes in parts.
 *
 * Each part decrypts in place, and its ciphertext goes into the MAC. The first PROTOCORE_SSH_LONG_HEAD octets of the
 * plaintext stay at the start of rx_buf. The message acts only after the MAC of the whole packet matched.
 */
typedef struct
{
    embed_bool on;    ///< A packet passes now.
    uint8_t type;     ///< The message number.
    uint32_t pkt_len; ///< The packet_length field.
    uint32_t left;    ///< Octets of the encrypted part that did not pass yet.
    uint32_t at;      ///< Octets of the plaintext after the length field that passed.
    uint32_t payload; ///< The length of the payload.
    size_t head;      ///< Octets of the plaintext at the start of rx_buf.
} SshLongPacket;
#endif

/**
 * @brief Per-connection SSH binary packet state.
 *
 * The entry has the counters, the lengths, and pointers. Each octet of a packet is in the span of the connection, in
 * secure storage.
 */
typedef struct
{
    // RFC 4253 sec 6.4: incremented per packet and never reset, not even across a re-exchange. Thus
    // these stay with the codec and not moving to the session with the protocol flags.
    uint32_t seq_no_send; ///< Outbound sequence number.
    uint32_t seq_no_recv; ///< Inbound sequence number.

    // SSH keys have names by direction: client->server "c2s", and server->client "s2c". RFC 4253 §7.2 fixes them for
    // each role. A server sends s2c and receives c2s, and a client is the mirror. This flag selects the direction at
    // each cipher/MAC site. Thus one packet implementation serves both roles. Default false = server, and
    // ssh_pkt_set_client() changes it.
    embed_bool is_client;

    // Receive reassembly: this end can receive partial packets across TCP segments. The buffer rx_buf is all of the
    // data packet region of the span of the connection, at its own named offset.
    uint8_t *rx_buf; ///< SSH_RX_ASM_CAP bytes at SSH_OFF_RX_ASM. Null until claimed.
    size_t rx_len;   ///< Bytes currently in rx_buf.
#if PROTOCORE_SSH_LONG_PACKETS
    SshLongPacket lp; ///< The packet that passes in parts.
#endif

    // One finished packet, which waits for a worker to put it on the wire. The codec frames into tx_wire and raises
    // tx_ready; the worker sends from tx_off and lowers the flag when the last byte is out. The codec never reaches the
    // wire itself.
    //
    // tx_wire comes one time from the persistent end of the secure pool, the end that no mark walks. Every packet on
    // this connection uses it again. A release for each packet wipes the whole wire buffer each time. The mark end
    // cannot hold it in all cases, because mark/release is a bump discipline. Thus the release of one connection takes
    // back the borrow of another connection.
    uint8_t *tx_wire;    ///< The wire buffer of this connection. Null until the first packet.
    size_t tx_len;       ///< Bytes of the framed packet.
    size_t tx_off;       ///< Bytes already put on the wire.
    embed_bool tx_ready; ///< A packet has its frame, and waits for a worker.

    // The packet MAC and the key exchange work out of these, and they come from the same one borrow as tx_wire. They
    // stay for the life of the connection. Thus neither costs a borrow or a wipe on the packet path.
    uint8_t *mac_work; ///< PROTOCORE_HMAC_SHA512_BORROW bytes. Null until the first packet.
    // SSH_CIPHER_WORK_LEN bytes for the negotiated record cipher, in its own region. Thus a MAC and a cipher on the
    // same packet never touch the bytes of each other.
    uint8_t *cipher_work;
    // PROTOCORE_CRYPTO_BORROW_MAX bytes for the handshake's crypto: the exchange hash, the RFC 4253 sec 7.2 KDF,
    // the host-key signature and the userauth one. Those run in sequence, never at once. Thus they share. A packet that
    // passes in parts has its MAC here, and no exchange starts before its end.
    uint8_t *crypto_work;
} SshPacketState;

/** @brief The packet state, one entry for each SSH connection. */
extern SshPacketState ssh_pkt[MAX_SSH_CONNS];

/**
 * @brief Initialize the packet state of SSH connection @p i.
 *
 * Zeroes the sequence numbers and the transmit state, and keeps the storage pointers of the connection. The session
 * owns the protocol flags (transport.h), and ssh_transport_init() resets them.
 *
 * @param i  SSH connection index.
 */
void ssh_pkt_init(uint8_t i);

/**
 * @brief Bind the session state of SSH connection @p i to the storage of that connection.
 *
 * Zeroes the session. Then points each of its buffers and both key epochs at their offsets in the span of the
 * connection. Leaves the phase at SSH_PHASE_IDENT, with the first key exchange already running, and marks both epochs
 * inactive.
 *
 * @param i  SSH connection index.
 */
void ssh_transport_init(uint8_t i);

/**
 * @brief Take the one persistent borrow of the connection if it has none yet, and split it.
 *
 * Sets @ref SshPacketState::tx_wire, @ref SshPacketState::mac_work and @ref SshPacketState::crypto_work. Idempotent.
 * The cellblock of each connection holds exactly its span. Thus a connection in the pool always has one.
 */
void ssh_pkt_slot_storage(SshPacketState *s);

/**
 * @brief Mark connection @p i as the SSH client role (call one time, directly after ssh_pkt_init).
 *
 * Flips the send/receive key direction: the client encrypts with the c2s key set and decrypts with the s2c one, the
 * mirror of the server. Without this, a connection has the server role by default.
 */
void ssh_pkt_set_client(uint8_t i);

/**
 * @brief Frame the @p payload_len bytes already written at @p wire + @ref SSH_WIRE_PAYLOAD_OFF.
 *
 * The in-place form of ssh_pkt_send(). It does the same frame, padding, encryption and MAC. The payload is
 * already in place from the caller. @p wire holds the finished packet on return.
 *
 * @return 0 on success, -1 on overflow or sequence-number exhaustion.
 */
int ssh_pkt_send_at(uint8_t i, uint8_t *wire, size_t payload_len, size_t *out_len, size_t wire_cap, const SshDir *dir);

/**
 * @brief Frame @p payload of connection @p i into the secure pool, and raise the flag that a worker drains.
 *
 * Borrows the wire buffer itself, for a caller that already holds its message in a different place. That is handshake
 * and control traffic, which is small and infrequent. On return, the packet has its frame, and the step sets @ref
 * SshPacketState::tx_ready. A worker puts the bytes on the wire, and releases the borrow. This layer never reaches the
 * wire.
 *
 * @return 0 on success. -1 if a packet already waits, the pool has no space, or the frame step fails.
 */
int ssh_pkt_emit(uint8_t i, const uint8_t *payload, size_t len, const SshDir *dir);

/**
 * @brief Build and send one SSH binary packet.
 *
 * Frames @p payload as RFC 4253 §6 specifies:
 *   - Adds random padding to align to 16-byte boundary.
 *   - If encrypted: encrypts with AES-256-CTR, appends HMAC-SHA2-256 MAC.
 *   - Increments seq_no_send; closes connection if threshold reached.
 *
 * The step writes the serialized packet into @p out, and sets *@p out_len to
 * the number of bytes. The buffer @p out must be at least
 * (4 + 1 + payload_len + 16 + 32) bytes.
 *
 * @param i           SSH connection index.
 * @param payload     Plaintext SSH message payload.
 * @param payload_len Length of @p payload.
 * @param out         Output buffer for the wire packet.
 * @param out_len     Set to the number of bytes written into @p out.
 * @param out_cap     Capacity of @p out.
 * @param dir         the state of the send direction: whether its cipher and MAC are active, and its key epoch.
 * @return 0 on success, -1 on overflow or sequence-number exhaustion.
 */
int ssh_pkt_send(uint8_t i, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t *out_len, size_t out_cap,
                 const SshDir *dir);

/**
 * @brief Callback invoked once per complete, verified inbound SSH message.
 *
 * @param conn_index   SSH connection index of the message.
 * @param msg_type     First payload byte (SSH message number).
 * @param payload      Decrypted message payload (includes @p msg_type at [0]).
 * @param payload_len  Length of @p payload.
 */
typedef void (*ssh_msg_handler_t)(uint8_t conn_index, uint8_t msg_type, const uint8_t *payload, size_t payload_len);

/**
 * @brief Receive and process one or more SSH binary packets from @p data.
 *
 * Appends @p len bytes from @p data to the receive buffer of connection @p i, then extracts complete packets. For each
 * complete packet:
 *   - If encrypted: decrypts with AES-256-CTR, verifies HMAC-SHA2-256.
 *     Closes connection (returns -1) on MAC failure, and does not touch the payload.
 *   - Increments seq_no_recv; closes connection if threshold reached.
 *   - Calls `handler(conn_index, msg_type, payload, payload_len)` for the payload.
 *
 * @param i        SSH connection index.
 * @param data     Received bytes (from TCP).
 * @param len      Number of bytes in @p data.
 * @param handler  Callback invoked once per complete, verified packet.
 * @param dir      the state of the receive direction: whether its cipher and MAC are active, and its key epoch.
 * @return 0 on success, -1 on MAC failure or sequence-number exhaustion
 *         (caller must close the TCP connection).
 */
int ssh_pkt_recv(uint8_t i, const uint8_t *data, size_t len, ssh_msg_handler_t handler, const SshDir *dir);

/** @brief The bytes that the receive buffer of connection @p i, which is in the pool, takes now. */
size_t ssh_pkt_room(uint8_t i);

/**
 * @brief Append @p len bytes to the receive buffer of connection @p i, and process none of them.
 *
 * @return True on success. False when the buffer has less room, and it then keeps none of them.
 */
embed_bool ssh_pkt_append(uint8_t i, const uint8_t *data, size_t len);

/**
 * @brief Process the first complete packet of the receive buffer, as ::ssh_pkt_recv does it.
 *
 * A caller that must stop between two packets takes them one at a time. The bytes after the packet stay.
 *
 * @return 1 when it processed a packet, 0 when the packet is not complete, or -1 when the connection must close.
 */
int ssh_pkt_next(uint8_t i, ssh_msg_handler_t handler, const SshDir *dir);

/**
 * @brief Send SSH_MSG_DISCONNECT with reason @p reason_code.
 *
 * Sends the packet, then zeroes the packet state and key material of connection @p i.
 *
 * @param i            SSH connection index.
 * @param reason_code  One of SSH_DISCONNECT_* constants.
 * @param out          Output buffer for the wire packet.
 * @param out_len      Set to the number of bytes written.
 * @param out_cap      Capacity of @p out.
 * @param dir          the state of the send direction: whether its cipher and MAC are active, and its key epoch.
 * @return 0 on success, -1 on error.
 */
int ssh_pkt_disconnect(uint8_t i, uint32_t reason_code, uint8_t *out, size_t *out_len, size_t out_cap,
                       const SshDir *dir);

// ---------------------------------------------------------------------------
// RFC 4253 sec 11.4 - Reserved Messages
// ---------------------------------------------------------------------------

/** @brief Bytes in an SSH_MSG_UNIMPLEMENTED payload: the message number and one uint32. */
#define SSH_UNIMPLEMENTED_LEN 5u

/**
 * @brief Build the SSH_MSG_UNIMPLEMENTED payload for the last packet that connection @p i received.
 *
 * RFC 4253 sec 11.4: an implementation must answer each unrecognized message with an SSH_MSG_UNIMPLEMENTED, in the
 * order of receipt. Its sequence number is that of the receive counter, and this layer owns that counter. The caller
 * frames and sends the payload.
 *
 * @param i        SSH connection index.
 * @param out      Output buffer for the payload.
 * @param out_len  Set to SSH_UNIMPLEMENTED_LEN.
 * @param out_cap  Capacity of @p out.
 * @return 0 on success, -1 on a bad connection index or a buffer that is too small.
 */
int ssh_pkt_unimplemented(uint8_t i, uint8_t *out, size_t *out_len, size_t out_cap);

// ---------------------------------------------------------------------------
// RFC 4253 sec 7.2 - key material
// ---------------------------------------------------------------------------

// These two are anonymous enums, and the code names their constants. The negotiated value travels as a uint8_t through
// ssh_kex_install_keys, ssh_mac_is_etm and ssh_mac_len. It also goes through the per-direction cipher_mode_* /
// mac_mode_* session fields.

/** @brief Negotiated bulk cipher for a session. */
enum
{
    SSH_CIPHER_AES256CTR = 0,        ///< aes256-ctr + a separate HMAC (the fallback)
    SSH_CIPHER_CHACHA20POLY1305 = 1, ///< chacha20-poly1305@openssh.com (AEAD; no separate MAC)
    SSH_CIPHER_AES256GCM = 2,        ///< aes256-gcm@openssh.com (AEAD, RFC 5647; no separate MAC)
};

/** @brief Negotiated MAC for the aes256-ctr cipher (unused with the chacha AEAD). */
enum
{
    SSH_MAC_HMAC_SHA256 = 0,     ///< hmac-sha2-256 (encrypt-and-MAC, RFC 4253)
    SSH_MAC_HMAC_SHA512 = 1,     ///< hmac-sha2-512 (encrypt-and-MAC)
    SSH_MAC_HMAC_SHA256_ETM = 2, ///< hmac-sha2-256-etm@openssh.com (encrypt-then-MAC)
    SSH_MAC_HMAC_SHA512_ETM = 3, ///< hmac-sha2-512-etm@openssh.com (encrypt-then-MAC)
};

/** @brief True if @p mac_mode is an encrypt-then-MAC variant (length in the clear, MAC over ciphertext). */
static inline embed_bool ssh_mac_is_etm(uint8_t mac_mode)
{
    return mac_mode == SSH_MAC_HMAC_SHA256_ETM || mac_mode == SSH_MAC_HMAC_SHA512_ETM;
}
/** @brief MAC tag / key length in bytes for @p mac_mode (32 for SHA-256, 64 for SHA-512). */
static inline uint8_t ssh_mac_len(uint8_t mac_mode)
{
    return (mac_mode == SSH_MAC_HMAC_SHA512 || mac_mode == SSH_MAC_HMAC_SHA512_ETM) ? 64 : 32;
}

// Secure wipe: the canonical mmgr_buf_zero() lives in locus_carcerum/locus_carcerum.h (included above). Use it for each
// buffer with key material. It is a volatile store that the compiler must not remove, as it can remove a dead memset.

// ---------------------------------------------------------------------------
// Session key material  (one entry per SSH connection)
// ---------------------------------------------------------------------------

/**
 * @brief AES-256-CTR + HMAC-SHA2-256 session keys for one SSH connection.
 *
 * The struct has the modes, and pointers. Each key is in the kmt region of the span of the connection, in secure
 * storage, and ssh_conn_wipe() wipes that span when the connection ends.
 *
 * Key derivation follows RFC 4253 §7.2. After the DH exchange hash H and K are available, the step derives six values:
 *
 * ```
 *   IV_c2s  = SHA256(K || H || "A" || session_id)   [16 bytes]
 *   IV_s2c  = SHA256(K || H || "B" || session_id)   [16 bytes]
 *   key_c2s = SHA256(K || H || "C" || session_id)   [32 bytes]
 *   key_s2c = SHA256(K || H || "D" || session_id)   [32 bytes]
 *   mac_c2s = SHA256(K || H || "E" || session_id)   [32 bytes]
 *   mac_s2c = SHA256(K || H || "F" || session_id)   [32 bytes]
 * ```
 *
 * aes_key/aes_ctr C→S are the client-to-server key + counter (server decrypts inbound); S→C are the
 * reverse (server encrypts outbound).
 */
typedef struct
{
    // aes256-ctr stores the raw 32-byte key and the 16-byte IV per direction and rebuilds its key schedule
    // per packet in the shared crypto scratch. Thus no expanded CTR key lingers here. The IV is the running
    // 128-bit counter (see aes256ctr.h).
    //
    // aes256-gcm@openssh.com shares aes_iv_* (the modes are mutually exclusive) but NOT aes_key_* - see the keyed
    // contexts below. Every key buffer below is one epoch of the kmt region of the connection's span, at its own named
    // offset. Null until the connection claims its index, and splits its borrow.
    uint8_t *aes_key_c2s; ///< PROTOCORE_AES256CTR_KEY_LEN: AES key C→S (server decrypts inbound).
    uint8_t *aes_key_s2c; ///< PROTOCORE_AES256CTR_KEY_LEN: AES key S→C (server encrypts outbound).
    uint8_t *aes_iv_c2s;  ///< PROTOCORE_AES256CTR_CTR_LEN: AES IV C→S (CTR counter / GCM nonce); advances per packet.
    uint8_t *aes_iv_s2c;  ///< PROTOCORE_AES256CTR_CTR_LEN: AES IV S→C (CTR counter / GCM nonce); advances per packet.

    uint8_t *mac_key_c2s; ///< 64B: HMAC key, client-to-server (aes mode); 32 bytes for SHA-256, 64 for SHA-512.
    uint8_t *mac_key_s2c; ///< 64B: HMAC key, server-to-client (aes mode).
    // RFC 4253 sec 7.1 negotiates the cipher and the MAC for each direction. Thus the session keeps each for
    // each direction, and can run different ones each way (0 = aes256-ctr / hmac-sha2-256 E&M).
    uint8_t mac_mode_c2s;    ///< SSH_MAC_* client-to-server (aes256-ctr only).
    uint8_t mac_mode_s2c;    ///< SSH_MAC_* server-to-client (aes256-ctr only).
    uint8_t cipher_mode_c2s; ///< SSH_CIPHER_* client-to-server.
    uint8_t cipher_mode_s2c; ///< SSH_CIPHER_* server-to-client.
    // chacha20-poly1305@openssh.com: 512-bit key per direction (K_main || K_header); no IV, no MAC key.
    uint8_t *chacha_key_c2s; ///< PROTOCORE_CHACHAPOLY_KEY_LEN: client-to-server, used only in chacha mode.
    uint8_t *chacha_key_s2c; ///< PROTOCORE_CHACHAPOLY_KEY_LEN: server-to-client, used only in chacha mode.

    // aes256-gcm@openssh.com (RFC 5647) reuses aes_iv_* above (mode-exclusive with CTR): the low 12 bytes
    // are the nonce, advanced per packet by AesGcm.iv_increment. No separate MAC key.
    //
    // It does NOT use aes_key_*. A GCM key becomes a keyed context at install time, and the install step wipes the raw
    // key. Thus, in this mode, the expanded schedule is the only key material in memory, which is less than CTR mode
    // keeps. The context stays for the life of the key. A new context costs ~9,200 cycles on an ESP32-S3, for each
    // packet, and that is the largest cost of small interactive traffic (see aesgcm.h).
    //
    // A rekey wipes it, and ssh_keymat_wipe() wipes it on close. These two open the kmt epoch. Thus the 8-alignment of
    // the region is the start of the epoch.
    uint8_t *gcm_ctx_c2s; ///< PROTOCORE_AESGCM_BORROW: keyed GCM context C→S (server opens inbound).
    uint8_t *gcm_ctx_s2c; ///< PROTOCORE_AESGCM_BORROW: keyed GCM context S→C (server seals outbound).

    embed_bool active; ///< True after the install of the keys, after a successful KEX.
} SshKeyMat;

/**
 * @brief Pool of session key material, two epochs per MAX_SSH_CONNS.
 *
 * RFC 4253 sec 7.3 switches each direction on its own NEWKEYS. Thus a re-key derives into the epoch that no direction
 * reads, and each direction moves to it when its NEWKEYS crosses. The SshDir that the codec gets selects the epoch of
 * that site. ssh_keymat_wipe() zeroes it on connection close.
 */
extern SshKeyMat ssh_keys[MAX_SSH_CONNS][2];

// ---------------------------------------------------------------------------
// DH ephemeral state  (one entry per SSH connection, zeroed after KEX)
// ---------------------------------------------------------------------------

/**
 * @brief Ephemeral Diffie-Hellman state for one SSH connection.
 *
 * The three protocore_bignum fields (y, f, K) together hold 768 bytes of sensitive material. The call ssh_dh_wipe()
 * wipes the whole struct immediately after the derivation of the session keys from K.
 *
 * FIELD LIFETIME:
 *   - y: ssh_dh_generate() makes it, and ssh_dh_wipe() zeroes it.
 *   - f: ssh_dh_generate() calculates it as g^y mod p, and sends it in KEXDH_REPLY. ssh_dh_wipe() zeroes it.
 *   - K: ssh_dh_finish() calculates it as e^y mod p, for the key derivation. ssh_dh_wipe() zeroes it AFTER the
 *     install of the keys.
 */
// All three sit in the kmt region of the connection's span, each at its own named offset, after the two key epochs.
// Null until the connection claims its index, and splits its borrow.
typedef struct
{
    protocore_bignum *y; ///< Server ephemeral private DH scalar (SENSITIVE - wiped after KEX).
    protocore_bignum *f; ///< Server DH public value = g^y mod p (sent to client).
    protocore_bignum *K; ///< Shared DH secret = e^y mod p (SENSITIVE - wiped after key derivation).
} SshDhState;

/** @brief Pool of ephemeral DH state, one entry per MAX_SSH_CONNS. */
extern SshDhState ssh_dh[MAX_SSH_CONNS];

/**
 * @brief Generate the DH ephemeral of connection @p i: a random y, and f = g^y mod p (RFC 4253 sec 8).
 * @return 0 on success, -1 if the connection has no storage.
 */
int ssh_dh_generate(uint8_t i);

/**
 * @brief Derive the RFC 4253 sec 7.2 keys from K, H and the session id into the epoch of connection @p i, one letter
 *        for each direction.
 */
/**
 * @brief One RFC 4253 sec 7.2 derivation: @p out_len bytes of the key @p label names.
 *
 * RFC 4253 sec 7.2: each encryption key is a HASH of a known value and K. K1 = HASH(K || H || X || session_id), with X
 * the label byte. For more bytes than one hash gives, the key grows with a HASH of K, H and the whole key up to that
 * point. Thus K2 = HASH(K || H || K1), K3 = HASH(K || H || K1 || K2), and key = K1 || K2 || K3.
 *
 * @param in       the inputs of the key derivation (RFC 4253 sec 7.2): the shared secret K, the exchange hash H and the
 * session identifier.
 * @param label    'A'..'F', the six keys sec 7.2 lists in order.
 * @param out      the destination of the derived key.
 * @param out_len  Bytes wanted, clamped to SSH_KDF_MAX.
 */
void ssh_kdf_derive(const SshKdfInputs *in, char label, uint8_t *out, size_t out_len);

void ssh_kex_install_keys(uint8_t i, const SshKdfInputs *in);

// ---------------------------------------------------------------------------
// Wipe helpers
// ---------------------------------------------------------------------------

/**
 * @brief Zero all key material of connection @p i on disconnect or KEX failure.
 *
 * The step wipes each buffer through its pointer, at its own declared length. The bytes are those of the connection. A
 * zero of the struct clears the bindings, and leaves the keys in the span.
 */
static inline void ssh_keymat_wipe(uint8_t i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    for (uint8_t e = 0; e < 2u; e++)
    {
        SshKeyMat *km = &ssh_keys[i][e];
        if (km->gcm_ctx_c2s != NULL)
        {
            // A keyed GCM context can hold what the accelerator arm attached. Thus a zero of the bytes alone leaks it,
            // one time for each closed connection. Release first, then wipe. Each direction owns its context, and only
            // the direction that negotiated GCM has one.
            if (km->active && km->cipher_mode_c2s == SSH_CIPHER_AES256GCM)
            {
                AesGcm.key_wipe(km->gcm_ctx_c2s);
            }
            if (km->active && km->cipher_mode_s2c == SSH_CIPHER_AES256GCM)
            {
                AesGcm.key_wipe(km->gcm_ctx_s2c);
            }
            mmgr_buf_zero(km->gcm_ctx_c2s, PROTOCORE_AESGCM_BORROW);
            mmgr_buf_zero(km->gcm_ctx_s2c, PROTOCORE_AESGCM_BORROW);
            mmgr_buf_zero(km->chacha_key_c2s, PROTOCORE_CHACHAPOLY_KEY_LEN);
            mmgr_buf_zero(km->chacha_key_s2c, PROTOCORE_CHACHAPOLY_KEY_LEN);
            mmgr_buf_zero(km->mac_key_c2s, 64);
            mmgr_buf_zero(km->mac_key_s2c, 64);
            mmgr_buf_zero(km->aes_key_c2s, PROTOCORE_AES256CTR_KEY_LEN);
            mmgr_buf_zero(km->aes_key_s2c, PROTOCORE_AES256CTR_KEY_LEN);
            mmgr_buf_zero(km->aes_iv_c2s, PROTOCORE_AES256CTR_CTR_LEN);
            mmgr_buf_zero(km->aes_iv_s2c, PROTOCORE_AES256CTR_CTR_LEN);
            km->mac_mode_c2s = 0;
            km->mac_mode_s2c = 0;
            km->cipher_mode_c2s = 0;
            km->cipher_mode_s2c = 0;
            km->active = EMBED_FALSE;
        }
    }
}

/**
 * @brief Zero every ephemeral KEX private of connection @p i after the key derivation.
 *
 * The scalars are in the kmt region of the connection. Thus the wipe follows the pointers to the bytes. A zero of the
 * struct itself clears only the pointers, and leaves the scalars in the span. The X25519 / P-256 pair sits beside y, f
 * and K. Thus one call covers both of its members.
 */
static inline void ssh_dh_wipe(uint8_t i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    if (ssh_dh[i].y != NULL)
    {
        mmgr_buf_zero(ssh_dh[i].y, sizeof(protocore_bignum));
        mmgr_buf_zero(ssh_dh[i].f, sizeof(protocore_bignum));
        mmgr_buf_zero(ssh_dh[i].K, sizeof(protocore_bignum));
    }
    if (ssh_sess[i].ecdh_sk != NULL)
    {
        mmgr_buf_zero(ssh_sess[i].ecdh_sk, SSH_ECDH_PAIR_LEN);
    }
}

/**
 * @brief Wipe all that connection @p i has: its keys, its span, its session and its compression streams.
 *
 * The span holds each octet of its packets, of the messages that wait, and of its key exchange. The connection must
 * have its storage. The end of each connection calls this before it gives the entry back.
 */
void ssh_conn_wipe(uint8_t i);

/**
 * @brief Build an SSH_MSG_DISCONNECT payload (RFC 4253 sec 11.1).
 *
 * @param reason_code  One of SSH_DISCONNECT_* constants.
 * @param desc         Description bytes, sent as the message's first string.
 * @param desc_len     Length of @p desc.
 * @param out          Output buffer for the payload.
 * @param out_len      Set to the number of bytes written.
 * @param cap          Capacity of @p out.
 * @return 0 on success, -1 when @p cap cannot hold the whole message.
 */
int ssh_pkt_build_disconnect(uint32_t reason_code, const char *desc, size_t desc_len, uint8_t *out, size_t *out_len,
                             size_t cap);

/** @brief Dispatch one decrypted message; 50 and above go up to the authentication protocol. */
int ssh_transport_dispatch(uint8_t i, uint8_t msg_type, const uint8_t *payload, size_t len);

/** @brief Send a new KEXINIT for connection @p i, when it uses all of its volume or time budget. */
void ssh_transport_key_re_exchange(uint8_t i);

/**
 * @brief Handle SSH_MSG_SERVICE_REQUEST; emit SERVICE_ACCEPT for ssh-userauth (RFC 4253 sec 10).
 * @return 0 and writes SERVICE_ACCEPT to @p out, or -1 if the service is not "ssh-userauth" or the
 *         message is malformed.
 */
int ssh_transport_service_request(const uint8_t *payload, size_t len, uint8_t *out, size_t *out_len, size_t cap);

/**
 * @brief Take the peer identification string off @p buf (RFC 4253 sec 4.2).
 * @return 1 when the string is whole and the phase moves forward. 0 while the step needs more bytes, and -1 on a string
 *         that the section does not admit. The step leaves @p off at the first binary packet byte.
 */
int ssh_transport_version_exchange_recv(uint8_t i, const uint8_t *buf, size_t n, size_t *off);

// ---------------------------------------------------------------------------
// Public key algorithms (RFC 4253 sec 6.6)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// RFC 4253 sec 8 - the shared secret K, from the side of the role that starts the exchange
// ---------------------------------------------------------------------------

/**
 * @brief The ephemeral of the role that starts the exchange, as the sec 8 method needs to read it.
 *
 * @var SshKexEphemeral::alg
 *                                  the negotiated method, which selects every term below
 * @var SshKexEphemeral::priv
 *                                  32 bytes: X25519 scalar, P-256 d, or the DH exponent
 * @var SshKexEphemeral::hybrid_sk
 *                                  a PQ/T hybrid's decapsulation key, null for the classical methods
 * @var SshKexEphemeral::work
 *                                  crypto scratch, borrowed from the connection of the caller
 */
typedef struct
{
    SshKexAlg alg;
    const uint8_t *priv;
    const uint8_t *hybrid_sk;
    uint8_t *work;
} SshKexEphemeral;

/**
 * @brief Compute K from the peer's exchange value, for the role that sent the first message.
 *
 * One switch over the negotiated method, beside the responder half in this file. RFC 4253 sec 8 belongs to the
 * transport, for each end that runs it. The step writes K right-aligned into @p k_be, and sec 8 and sec 7.2 both read
 * it in that form. It is an mpint for the classical methods, and a fixed 32 or 64-byte string for the hybrids.
 *
 * @param e             This end's ephemeral for the exchange.
 * @param peer_pub      The peer's exchange value: Q_S, f, or ciphertext || Q_S for a hybrid.
 * @param peer_pub_len  Length of @p peer_pub; each method checks it against its own.
 * @param k_be          256 bytes, zeroed then filled from the right.
 * @return false on a wrong length, a rejected point (RFC 7748 sec 6.1), or an unsupported method.
 */
embed_bool ssh_kex_shared_secret(const SshKexEphemeral *e, const uint8_t *peer_pub, uint32_t peer_pub_len,
                                 uint8_t k_be[256]);

/** @brief True when @p blob holds a public key in one of the formats this build decodes. */
embed_bool ssh_pubkey_blob_valid(const uint8_t *blob, uint32_t blob_len);

/**
 * @brief True when @p pk_algo names an algorithm this end verifies, and @p blob is of its key type.
 *
 * RFC 4252 sec 7 lets a client offer each public key algorithm for authentication. A server that does not support the
 * algorithm must reject the request. The name arrives separately from the blob. Thus the step checks both against what
 * the blob parsers here accept. Each RSA signature name takes an "ssh-rsa" blob, and each of the other two takes a blob
 * with its own name.
 */
embed_bool ssh_pubkey_algo_supported(const char *pk_algo, const uint8_t *blob, uint32_t blob_len);

/**
 * @brief Verify @p sig over @p signed_data against the public key in @p blob, in connection @p i's
 * crypto_work. The key type comes from the blob; @p pk_algo steers the RSA signature hash (RFC 8332).
 */
embed_bool ssh_pubkey_verify(uint8_t i, const char *pk_algo, const uint8_t *blob, uint32_t blob_len, const uint8_t *sig,
                             uint32_t sig_len, const uint8_t *signed_data, size_t signed_len);

EMBED_END_DECLS

#endif // PROTOCORE_TRANSPORT_TRANSPORT_H
