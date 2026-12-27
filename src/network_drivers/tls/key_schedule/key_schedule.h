// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file key_schedule.h
 * @brief TLS 1.3 key schedule (RFC 8446 sec 7.1) for the TLS, DTLS and QUIC handshakes.
 *
 * ProtoCore does TLS itself, and QUIC runs TLS 1.3 as its handshake protocol (RFC 9001). This module is
 * the key schedule of those handshakes: the chain of HKDF-Extract
 * and Derive-Secret steps (RFC 8446 sec 7.1). The chain changes the (EC)DHE shared secret and the
 * running hash of the handshake transcript into the traffic secrets of each encryption level. It also
 * gives the Finished MAC of each message (sec 4.4.4).
 *
 * RFC 8446 sec 7.1 keys the whole schedule off the hash of the selected cipher suite. Thus a schedule
 * binds SHA-256 or SHA-384 at @ref Tls13KsNs::early, and every secret after that is 32 or 48 bytes.
 * The term layout has the width of the wider hash (@ref TLS13_SECRET_MAX). Thus the storage of a
 * connection does not depend on the suite. A caller reads the length in force from @ref
 * Tls13KsVars::len, and does not assume it.
 *
 * A transcript hash drives the schedule: each step takes a Transcript-Hash over the handshake messages
 * up to that point. Thus this module has no dependency on the message wire formats. The host tests
 * check it alone against the RFC 8448 sec 3 worked trace, which lists every intermediate secret and the
 * (EC)DHE input. RFC 8446 sec 4.4.1 runs that hash under the same suite hash as the schedule.
 *
 * Thus @ref Tls13KsNs::transcript_init and its two companions keep the hash here, in a borrow of the
 * caller. A driver never names a hash to keep a transcript. QuicCrypto.keys_from_secret then derives
 * the QUIC packet-protection keys ({key, iv, hp}) from these traffic secrets (RFC 9001 sec 5.1).
 *
 * Pure, zero heap, host-tested against RFC 8448 sec 3.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TLS_KEY_SCHEDULE_H
#define PROTOCORE_TLS_KEY_SCHEDULE_H
#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if (PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS)

EMBED_BEGIN_DECLS

// The HTTP/3 (QUIC) handshake and the DTLS 1.3 handshake share this module. Both run the same TLS 1.3
// key schedule. See tls13_msg.h for the matching guard on the message layer.

/** @brief Longest secret of the two schedule hashes (SHA-384). The term layout has this width. The
 *  length that a schedule derives is @ref Tls13KsVars::len. */
#define TLS13_SECRET_MAX PROTOCORE_TLS13_SECRET_MAX

/** @brief SHA-256 secret length: what a TLS_AES_128_GCM_SHA256 schedule binds. */
#define TLS13_SECRET_SHA256 32

/** @brief SHA-384 secret length: what a TLS_AES_256_GCM_SHA384 schedule binds. */
#define TLS13_SECRET_SHA384 48

/**
 * @brief The only difference between the TLS 1.3 and DTLS 1.3 key schedules: the
 * HKDF-Expand-Label prefix. It is "tls13 " for TLS/QUIC (RFC 8446 sec 7.1), and "dtls13" for DTLS 1.3
 * (RFC 9147 sec 5.9). A caller picks the variant one time (@ref TLS13_KDF or @ref DTLS13_KDF), and the
 * key schedule carries it. Thus no flag goes through the derivation steps on each call.
 */
typedef struct
{
    const char *label_prefix;
} Tls13Kdf;

/** @brief TLS 1.3 / QUIC variant ("tls13 " prefix, RFC 8446). */
extern const Tls13Kdf TLS13_KDF;
/** @brief DTLS 1.3 variant ("dtls13" prefix, RFC 9147 sec 5.9). */
extern const Tls13Kdf DTLS13_KDF;

/**
 * @brief The running key-schedule state for one handshake (server side).
 *
 * Three steps fill it as the handshake moves on:
 *   - @ref Tls13KsNs::early, before any (EC)DHE. It also binds the @ref Tls13Kdf variant.
 *   - @ref Tls13KsNs::handshake, after the hash of ClientHello..ServerHello, with the shared secret.
 *   - @ref Tls13KsNs::master, after the hash of ClientHello..server Finished.
 *
 * Each step also derives the client and server traffic secrets of that level. The record/packet keys
 * come from those secrets.
 */
// Offsets into Tls13KeySchedule::s. Each term is one TLS13_SECRET_MAX field. Thus a term sits at the
// same address for each hash of the schedule, and only the bytes inside it change.
#define TLS13_KS_EARLY 0                             ///< HKDF-Extract(0, PSK|0) - no-PSK: Extract(0, 0^L)
#define TLS13_KS_HANDSHAKE TLS13_SECRET_MAX          ///< HKDF-Extract(Derive(early,"derived"), (EC)DHE)
#define TLS13_KS_MASTER (2 * TLS13_SECRET_MAX)       ///< HKDF-Extract(Derive(handshake,"derived"), 0^L)
#define TLS13_KS_CLIENT_HS (3 * TLS13_SECRET_MAX)    ///< Derive-Secret(handshake, "c hs traffic", CH..SH)
#define TLS13_KS_SERVER_HS (4 * TLS13_SECRET_MAX)    ///< Derive-Secret(handshake, "s hs traffic", CH..SH)
#define TLS13_KS_CLIENT_AP (5 * TLS13_SECRET_MAX)    ///< Derive-Secret(master, "c ap traffic", CH..SFIN)
#define TLS13_KS_SERVER_AP (6 * TLS13_SECRET_MAX)    ///< Derive-Secret(master, "s ap traffic", CH..SFIN)
#define TLS13_KS_EMPTY_HASH (7 * TLS13_SECRET_MAX)   ///< Transcript-Hash("")
#define TLS13_KS_DERIVED (8 * TLS13_SECRET_MAX)      ///< Derive-Secret(X, "derived", "")
#define TLS13_KS_FINISHED_KEY (9 * TLS13_SECRET_MAX) ///< HKDF-Expand-Label(traffic, "finished", "", L)
#define TLS13_KS_ZEROS (10 * TLS13_SECRET_MAX)       ///< 0^Hash.length, never written: the borrow arrives zeroed
#define TLS13_KS_VERIFY (11 * TLS13_SECRET_MAX)      ///< the Finished verify_data this end built or expects
#define PROTOCORE_TLS13_KS_CAP ((embed_word)PROTOCORE_TLS13_KS_TERMS * TLS13_SECRET_MAX)
#define TLS13_KS_WORK PROTOCORE_TLS13_KS_CAP ///< past the terms: the bytes this schedule's HKDF works out of

typedef struct
{
    const Tls13Kdf *kdf; ///< variant (label prefix) bound by @ref Tls13KsNs::early
    embed_u8 *s;         ///< PROTOCORE_TLS13_KS_BORROW secure bytes: the terms, then the HKDF's own
    embed_word len;      ///< the bound hash's secret length, 32 or 48
    embed_bool is384;    ///< true when the suite's hash is SHA-384
} Tls13KeySchedule;

/** @brief The variant a call runs under, and the schedule it advances. */
typedef struct
{
    const Tls13Kdf *kdf;  ///< variant (label prefix) an early step binds
    Tls13KeySchedule *ks; ///< the schedule a step advances
    embed_u8 *s;          ///< PROTOCORE_TLS13_KS_BORROW secure bytes the schedule runs out of
    embed_bool is384;     ///< the negotiated suite's hash: true for SHA-384, false for SHA-256
} Tls13KsBind;

/** @brief RFC 8446 sec 7.1 HKDF-Expand-Label / Derive-Secret: one derivation's terms. */
typedef struct
{
    embed_u8 *work;                  ///< IDEMIP_HKDF_WORK_BYTES of the caller
    const embed_u8 *secret;          ///< a 32-byte PRK or traffic secret
    const char *label;               ///< short label without the prefix, e.g. "c hs traffic", "derived"
    const embed_u8 *transcript_hash; ///< Transcript-Hash of the relevant messages; H("") for "derived"
    embed_u8 *out;                   ///< where the derived bytes land
    embed_word out_len;              ///< how many
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // The length of @c transcript_hash when it is not Hash.length, as for a ticket_nonce (RFC 8446 sec
    // 4.6.1). A ticket_nonce can be empty. Thus a pointer gives the length, and EMBED_NULL gives Hash.length.
    // Derive-Secret reads it, and then sets it to EMBED_NULL.
    const embed_word *p_context_length; ///< the context length, or EMBED_NULL for Hash.length
#endif
} Tls13KsDeriveArgs;

/** @brief RFC 8446 sec 7.1 steps 2 and 3: the (EC)DHE input, and the transcript that keys each level. */
typedef struct
{
    const embed_u8 *ecdhe;        ///< the (EC)DHE shared secret
    embed_word ecdhe_len;         ///< 32 for X25519, 64 for the X25519MLKEM768 hybrid
    const embed_u8 *ch_sh_hash;   ///< Transcript-Hash of ClientHello..ServerHello
    const embed_u8 *ch_sfin_hash; ///< Transcript-Hash of ClientHello..server Finished
} Tls13KsStepArgs;

/** @brief RFC 8446 sec 4.4.4: the input of the Finished verify_data, and where it goes. */
typedef struct
{
    const embed_u8 *base_secret;     ///< the handshake traffic secret of the Finished sender
    const embed_u8 *transcript_hash; ///< the handshake up to this Finished, without it
    embed_u8 *out;                   ///< @ref Tls13KsVars::len bytes of verify_data
} Tls13FinishedArgs;

/** @brief RFC 8446 sec 4.4.1 Transcript-Hash: the bytes one update absorbs, and where a peek lands. */
typedef struct
{
    const embed_u8 *data; ///< the handshake message bytes absorbed, header included
    embed_word len;       ///< how many
    embed_u8 *out;        ///< where a peek writes @ref Tls13KsVars::len octets of digest
} Tls13TranscriptArgs;

/**
 * @brief The TLS 1.3 key schedule (RFC 8446 sec 7.1).
 *
 * A caller sets the members that a call takes, and calls it through ::Tls13Ks. The caller then reads
 * the outcome off the same handle. The schedule is the ::Tls13KeySchedule of the caller, named in
 * @ref Tls13KsVars::bind.
 *
 * @var Tls13KsVars::bind
 *                                   the variant a call runs under, and the schedule it advances
 * @var Tls13KsVars::derive_args
 *                                   one derivation's terms
 * @var Tls13KsVars::step
 *                                   the (EC)DHE input, and the transcript that keys each level
 * @var Tls13KsVars::finished_args
 *                                   the input of the Finished verify_data
 * @var Tls13KsVars::ok
 *                                   a call's true/false outcome
 * @var Tls13KsVars::len
 *                                   the bound hash's secret length, 32 or 48, from @ref Tls13KsNs::early
 * @var Tls13KsNs::expand_label
 *                                 HKDF-Expand-Label under the bound variant's prefix and hash
 * @var Tls13KsNs::derive_secret
 *                                 Derive-Secret: Expand-Label over a transcript hash, @c len bytes out
 * @var Tls13KsNs::early
 *                                 step 1: bind the variant, the hash and the borrow, then early_secret
 * @var Tls13KsNs::handshake
 *                                 step 2: handshake_secret and the handshake traffic secrets
 * @var Tls13KsNs::master
 *                                 step 3: master_secret and the application traffic secrets
 * @var Tls13KsNs::finished_mac
 *                                 the Finished verify_data (sec 4.4.4)
 * @var Tls13KsVars::transcript_args
 *                                    the bytes one update absorbs, and where a peek lands
 * @var Tls13KsNs::transcript_init
 *                                  start a Transcript-Hash under the bound hash, in @c work
 * @var Tls13KsNs::transcript_update
 *                                    absorb one handshake message into it
 * @var Tls13KsNs::transcript_peek
 *                                  the digest up to this point, with no change to the running context
 *
 * @ref Tls13KsBind::s is bytes the CONNECTION owns and holds for exactly as long as it lives. Thus the
 * schedule dies with it. It must arrive zeroed: TLS13_KS_ZEROS is the first extract's IKM and nothing
 * ever writes it. A null @c s leaves @ref Tls13KsNs::early false and every later step a no-op.
 *
 * No storage member: the steps read their operands and the schedule's own borrow, and hold nothing.
 */
typedef struct
{
    Tls13KsBind bind;
    Tls13KsDeriveArgs derive_args;
    Tls13KsStepArgs step;
    Tls13FinishedArgs finished_args;
    Tls13TranscriptArgs transcript_args;
    embed_bool ok;
    embed_word len;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // The PSK that the early step extracts (RFC 8446 sec 7.1), or EMBED_NULL for the step with no PSK. The early
    // step reads it, and then sets it to EMBED_NULL. Thus a later schedule of another protocol uses no PSK.
    const embed_u8 *psk; ///< the PSK, @c len bytes, or EMBED_NULL
#endif
} Tls13KsVars;

/** @brief The operands and the outcome. */
extern Tls13KsVars Tls13KsV;

/** @brief The entries. */
typedef struct
{
    void (*const expand_label)(const embed_u8 *work);
    void (*const derive_secret)(const embed_u8 *work);
    void (*const early)(const embed_u8 *work);
    void (*const handshake)(const embed_u8 *work);
    void (*const master)(const embed_u8 *work);
    void (*const finished_mac)(const embed_u8 *work);
    void (*const transcript_init)(embed_u8 *work);
    void (*const transcript_update)(embed_u8 *work);
    void (*const transcript_peek)(embed_u8 *work);
} Tls13KsNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Tls13KsV, or a region of the borrow at a fixed offset.
void protocore_tls13_ks_expand_label(const embed_u8 *work);
void protocore_tls13_ks_derive_secret(const embed_u8 *work);
void protocore_tls13_ks_early(const embed_u8 *work);
void protocore_tls13_ks_handshake(const embed_u8 *work);
void protocore_tls13_ks_master(const embed_u8 *work);
void protocore_tls13_ks_finished_mac(const embed_u8 *work);
void protocore_tls13_ks_transcript_init(embed_u8 *work);
void protocore_tls13_ks_transcript_update(embed_u8 *work);
void protocore_tls13_ks_transcript_peek(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Tls13Ks.expand_label(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const Tls13KsNs Tls13Ks __attribute__((unused)) = {
    .expand_label = protocore_tls13_ks_expand_label,
    .derive_secret = protocore_tls13_ks_derive_secret,
    .early = protocore_tls13_ks_early,
    .handshake = protocore_tls13_ks_handshake,
    .master = protocore_tls13_ks_master,
    .finished_mac = protocore_tls13_ks_finished_mac,
    .transcript_init = protocore_tls13_ks_transcript_init,
    .transcript_update = protocore_tls13_ks_transcript_update,
    .transcript_peek = protocore_tls13_ks_transcript_peek,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS

#endif // PROTOCORE_TLS_KEY_SCHEDULE_H
