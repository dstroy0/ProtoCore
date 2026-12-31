// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tls13_msg.h
 * @brief TLS 1.3 handshake messages (RFC 8446 sec 4), for the TLS, DTLS and QUIC handshakes.
 *
 * The wire formats of the handshake messages of a QUIC server. It parses the ClientHello of the
 * client, and builds its own flight: ServerHello, then the encrypted EncryptedExtensions,
 * Certificate, CertificateVerify and Finished. Each build writes the whole message, with the 4-byte
 * handshake header (msg_type + 24-bit length). The CRYPTO stream carries that form, and the
 * transcript hash covers it.
 *
 * This server has one spec-valid profile, by design. The cipher suite is TLS_AES_128_GCM_SHA256, the
 * key share is X25519, and the certificate is Ed25519. Ed25519 is the only signature scheme of this
 * end, because the in-tree crypto has no ECDSA P-256 or RSA-PSS. A ClientHello that offers none of
 * these is a handshake failure. The state machine that drives this module makes that decision. QUIC transport
 * parameters ride in the quic_transport_parameters extension (codepoint 0x39, RFC 9001 sec 8.2).
 *
 * Pure, zero heap, host-tested against the RFC 8448 sec 3 ServerHello / Certificate / Finished bytes
 * and by ClientHello field extraction + an Ed25519 CertificateVerify sign/verify round-trip.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TLS13_MSG_H
#define PROTOCORE_TLS13_MSG_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if (PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS)

EMBED_BEGIN_DECLS

// The HTTP/3 (QUIC) handshake and the DTLS 1.3 handshake share this module, because both carry the
// same TLS 1.3 messages. Thus this module compiles for either. The DTLS handshake uses the DTLS
// additions (HelloRetryRequest, the cookie extension, the sec 4.4.1 message_hash), and they are valid
// TLS 1.3. A Certificate can carry an RFC 7250 RawPublicKey credential in place of an X.509 chain. That
// credential belongs to tls13_rpk.
//
// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief TLS handshake message types (RFC 8446 sec 4). */
#define TLS_HS_CLIENT_HELLO 1
#define TLS_HS_SERVER_HELLO 2
#define PROTOCORE_TLS_HS_NEW_TICKET 4u ///< NewSessionTicket (RFC 8446 sec 4.6.1)
#define TLS_HS_ENCRYPTED_EXTENSIONS 8
#define PROTOCORE_DTLS_HS_REQUEST_CID 9u ///< RequestConnectionId (RFC 9147 sec 9)
#define PROTOCORE_DTLS_HS_NEW_CID 10u    ///< NewConnectionId (RFC 9147 sec 9)
#define TLS_HS_CERTIFICATE 11
#define TLS_HS_CERTIFICATE_VERIFY 15
#define TLS_HS_FINISHED 20
#define PROTOCORE_TLS_HS_KEY_UPDATE 24

// The two RFC 8446 sec B.4 mandatory-to-implement suites, as their IANA code points. These are the
// numbers on the wire; ::TlsCipher names the same two for the record layer and takes its values here.
#define PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256 0x1301 ///< AEAD_AES_128_GCM with a SHA-256 schedule
#define PROTOCORE_TLS_SUITE_AES_256_GCM_SHA384 0x1302 ///< AEAD_AES_256_GCM with a SHA-384 schedule
#define TLS_GROUP_X25519 0x001d                       ///< the classical key-exchange group we support
#define TLS_X25519_SHARE_LEN 32         ///< an X25519 key_share, and the shared secret it produces (RFC 7748 sec 6.1)
#define TLS_GROUP_X25519MLKEM768 0x11ec ///< PQ/T hybrid group (ML-KEM-768 + X25519), when PROTOCORE_ENABLE_PQC_KEX
#define TLS_SIG_ED25519 0x0807          ///< the one signature scheme we produce

// The SignatureScheme code points of RFC 8446 sec 4.2.3. A CertificateVerify can have the first two and Ed25519. It
// cannot have the RSASSA-PKCS1-v1_5 values. Sec 4.2.3 says they "refer solely to signatures which appear in
// certificates ... and are not defined for use in signed TLS handshake messages".
#define TLS_SIG_ECDSA_SECP256R1_SHA256 0x0403 ///< ECDSA over P-256 with SHA-256
#define TLS_SIG_RSA_PSS_RSAE_SHA256 0x0804    ///< RSASSA-PSS with an rsaEncryption key
#define PROTOCORE_TLS_PKCS1_SHA256 0x0401     ///< RSASSA-PKCS1-v1_5, for the signature in a certificate alone
#define PROTOCORE_TLS_PKCS1_SHA384 0x0501     ///< likewise, with SHA-384
#define PROTOCORE_TLS_PKCS1_SHA512 0x0601     ///< likewise, with SHA-512
#define TLS_CERT_TYPE_X509 0                  ///< RFC 7250 CertificateType: X.509 (IANA "TLS Certificate Types" 0)
#define TLS_CERT_TYPE_RAW_PUBLIC_KEY                                                                                   \
    2                          ///< RFC 7250 CertificateType: RawPublicKey (IANA 2), when PROTOCORE_ENABLE_TLS_RPK
#define TLS_VERSION_1_3 0x0304 ///< supported_versions selected value (TLS 1.3)
#define PROTOCORE_TLS_VERSION_DTLS_1_3 0xFEFC    ///< supported_versions selected value (DTLS 1.3, RFC 9147)
#define PROTOCORE_TLS_LEGACY_VERSION_DTLS 0xFEFD ///< legacy_version on the wire for DTLS (DTLS 1.2)
#define TLS_EXT_QUIC_TRANSPORT_PARAMS 0x0039     ///< quic_transport_parameters (RFC 9001 sec 8.2)

/** @brief What the state machine needs out of a parsed ClientHello (pointers alias the input). */
typedef struct
{
    const embed_u8 *session_id; ///< legacy_session_id (echoed back in ServerHello)
    embed_u8 session_id_len;
    embed_u8 client_x25519[32]; ///< the client's X25519 key_share (valid iff has_key_share)
    embed_bool has_key_share;
#if PROTOCORE_ENABLE_PQC_KEX
    embed_bool offers_x25519mlkem768;     ///< supported_groups contains X25519MLKEM768
    embed_bool has_hybrid_share;          ///< key_share carried an X25519MLKEM768 entry
    const embed_u8 *client_mlkem_ek;      ///< the client's ML-KEM-768 encapsulation key (1184 B, aliases input)
    const embed_u8 *client_hybrid_x25519; ///< the X25519 key after that key (32 B, aliases input)
#endif
    embed_bool offers_tls13;            ///< supported_versions contains 0x0304
    embed_bool offers_aes128gcm_sha256; ///< cipher_suites contains TLS_AES_128_GCM_SHA256
    embed_bool offers_aes256gcm_sha384; ///< cipher_suites contains TLS_AES_256_GCM_SHA384
    embed_bool offers_x25519;           ///< supported_groups contains x25519
    embed_bool offers_ed25519;          ///< signature_algorithms contains ed25519
    embed_bool has_server_cert_type;    ///< a server_certificate_type extension (RFC 7250) was present
    embed_bool offers_x509_server_cert; ///< that extension's list contained X509(0)
#if PROTOCORE_ENABLE_TLS_RPK
    embed_bool offers_rpk_server_cert; ///< server_certificate_type (RFC 7250) offered RawPublicKey(2)
#endif
    embed_bool offers_h3_alpn; ///< ALPN contains "h3"
    const embed_u8 *alpn_list; ///< the ProtocolNameList body (aliases input), or EMBED_NULL when absent
    embed_word alpn_list_len;  ///< how many bytes of it there are
    const embed_u8 *quic_tp;   ///< raw quic_transport_parameters extension body (or EMBED_NULL)
    embed_word quic_tp_len;
    const embed_u8 *sni; ///< first server_name host_name (or EMBED_NULL), not NUL-terminated
    embed_word sni_len;
    const embed_u8 *cookie; ///< cookie extension body echoed after a HelloRetryRequest (or EMBED_NULL); DTLS §5.1
    embed_word cookie_len;
    embed_bool has_signature_algorithms; ///< a signature_algorithms extension was present (RFC 8446 sec 4.2.3)
    embed_bool has_conn_id;              ///< the connection_id extension was present (RFC 9146 / RFC 9147 §9)
    const embed_u8 *conn_id; ///< the CID the client wants the server to use in records sent to it (may be empty)
    embed_word conn_id_len;  ///< length of @c conn_id (0..255; 0 = the client wants a zero-length CID)
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    embed_bool offers_psk_dhe_ke;   ///< psk_key_exchange_modes (RFC 8446 sec 4.2.9) lists psk_dhe_ke
    const embed_u8 *psk_identity;   ///< the first PskIdentity identity of pre_shared_key, a view into the message
    embed_word psk_identity_length; ///< its length, or 0 when the ClientHello offers no PSK
    embed_u32 psk_obfuscated_age;   ///< the obfuscated_ticket_age of that identity (RFC 8446 sec 4.2.11)
    const embed_u8 *psk_binder;     ///< the first PskBinderEntry, a view into the message
    embed_word psk_binder_length;   ///< its length
    embed_word psk_binders_offset;  ///< where the binders list starts in the message (RFC 8446 sec 4.2.11.2)
#endif
} Tls13ClientHello;

/** @brief A parsed ServerHello (RFC 8446 sec 4.1.3). Pointer fields alias the input, with no copy. */
typedef struct
{
    const embed_u8 *random;     ///< the 32-byte Random (aliases input)
    const embed_u8 *session_id; ///< legacy_session_id_echo (aliases input)
    embed_u8 session_id_len;
    embed_u16 cipher_suite;    ///< the suite the server selected
    embed_bool selected_tls13; ///< supported_versions carried the 1.3 code point
    embed_bool is_hrr;         ///< the Random is the fixed HelloRetryRequest value (sec 4.1.3)
    embed_bool has_key_share;  ///< a key_share extension was present
    embed_u16 group;           ///< its NamedGroup: the server's share, or a HelloRetryRequest's selected_group
    const embed_u8 *share;     ///< the server's key_exchange (aliases input); EMBED_NULL in a HelloRetryRequest
    embed_word share_len;
    const embed_u8 *cookie; ///< cookie to echo in the retried ClientHello (aliases input), or EMBED_NULL
    embed_word cookie_len;
    embed_bool has_conn_id;  ///< a connection_id extension was present (RFC 9146 / RFC 9147 §9)
    const embed_u8 *conn_id; ///< the CID to place in records sent to the server (aliases input)
    embed_word conn_id_len;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    embed_bool has_psk;              ///< the server selected a PSK (pre_shared_key, RFC 8446 sec 4.2.11)
    embed_u16 psk_selected_identity; ///< the index of that PSK in the identities of the ClientHello
#endif
} Tls13ServerHello;

/** @brief The alert codes of RFC 8446 sec 6 that the handshakes over TCP, DTLS and QUIC report. */
typedef enum
{
    TLS_ALERT_CLOSE_NOTIFY = 0,
    TLS_ALERT_UNEXPECTED_MESSAGE = 10,
    TLS_ALERT_BAD_RECORD_MAC = 20,
    TLS_ALERT_RECORD_OVERFLOW = 22,
    TLS_ALERT_HANDSHAKE_FAILURE = 40,
    TLS_ALERT_BAD_CERTIFICATE = 42,
    TLS_ALERT_UNSUPPORTED_CERTIFICATE = 43,
    TLS_ALERT_CERTIFICATE_EXPIRED = 45,
    TLS_ALERT_CERTIFICATE_UNKNOWN = 46,
    TLS_ALERT_ILLEGAL_PARAMETER = 47,
    TLS_ALERT_UNKNOWN_CA = 48,
    TLS_ALERT_DECODE_ERROR = 50,
    TLS_ALERT_DECRYPT_ERROR = 51,
    TLS_ALERT_PROTOCOL_VERSION = 70,
    TLS_ALERT_INTERNAL_ERROR = 80,
    TLS_ALERT_USER_CANCELED = 90,
    TLS_ALERT_MISSING_EXTENSION = 109,
    TLS_ALERT_UNSUPPORTED_EXTENSION = 110,
    TLS_ALERT_NO_APPLICATION_PROTOCOL = 120,
} TlsAlert;

/** @brief A parsed EncryptedExtensions (RFC 8446 sec 4.3.1). The name aliases the input, with no copy. */
typedef struct
{
    const embed_u8 *alpn;      ///< the protocol that the server selected (RFC 7301 sec 3.1), or EMBED_NULL
    embed_word alpn_len;       ///< its length
    embed_bool raw_public_key; ///< the server selected RawPublicKey for its certificate (RFC 7250)
} Tls13EncryptedExtensions;

/** @brief The fixed HelloRetryRequest random - SHA-256("HelloRetryRequest"), RFC 8446 §4.1.3. A
 *  ServerHello with this random _is_ a HelloRetryRequest. 32 bytes. */
extern const embed_u8 protocore_tls13_hrr_random[32];

/** @brief What parse_client_hello takes: msg, len, out, dtls. */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
    Tls13ClientHello *out;
    embed_bool dtls; ///< true for a DTLS ClientHello (RFC 9147 §5.3), which carries an extra legacy_cookie field ...
} Tls13MsgParseClientHelloArgs;

/** @brief What parse_server_hello takes: msg, len, out, dtls. */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
    Tls13ServerHello *out;
    embed_bool dtls; ///< true for DTLS, whose supported_versions selection is 0xFEFC (RFC 9147 §5.3)
} Tls13MsgParseServerHelloArgs;

/** @brief What parse_encrypted_extensions takes: msg, len, out. */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
    Tls13EncryptedExtensions *out;
} Tls13MsgParseEncryptedExtensionsArgs;

/** @brief What build_client_hello takes: out, cap, random, ... */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    const embed_u8 *random; ///< 32 bytes.
    const embed_u8 *session_id;
    embed_u8 session_id_len;
    const embed_u8 *share;
    embed_word share_len;
    embed_u16 group;
    embed_u16 suite; ///< the one cipher suite offered, as its IANA code point
    const char *sni;
    const char *alpn;
    const embed_u8 *cookie;
    embed_word cookie_len;
    embed_bool rpk_server_cert;
    embed_bool x509_server_cert; ///< the server can present an X.509 certificate of each key type of this build
    embed_bool dtls;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // A PSK to offer. When the caller gives one, the hello ends with psk_key_exchange_modes and
    // pre_shared_key (RFC 8446 sec 4.2.9, 4.2.11), and the binder is zero bytes that the caller fills. The
    // build reads this member and then sets it to EMBED_NULL. Thus a later build of another protocol does not offer
    // the PSK.
    const embed_u8 *psk_identity;   ///< the ticket to offer, or EMBED_NULL
    embed_word psk_identity_length; ///< its length
    embed_u32 psk_obfuscated_age;   ///< its obfuscated_ticket_age (RFC 8446 sec 4.2.11.1)
    embed_word psk_binder_length;   ///< the binder length: the Hash.length of the suite
#endif
} Tls13MsgBuildClientHelloArgs;

/** @brief What parse_certificate takes: msg, len, cert, cert_len. It gives rest and rest_len. */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
    const embed_u8 **cert;
    embed_word *cert_len;
    const embed_u8 *rest; ///< the CertificateEntry values behind the first one. Each of them is whole
    embed_word rest_len;  ///< their octets, 0 when the first one is alone
} Tls13MsgParseCertificateArgs;

/** @brief What parse_cert_verify takes: msg, len, scheme, sig, sig_len. */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
    embed_u16 *scheme;
    const embed_u8 **sig;
    embed_word *sig_len;
} Tls13MsgParseCertVerifyArgs;

/** @brief What parse_finished takes: msg, len, vd, verify_len. */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
    const embed_u8 **vd;
    embed_word verify_len; ///< the suite's Hash.length, which sec 4.4.4 makes the body's exact size
} Tls13MsgParseFinishedArgs;

/** @brief What build_server_hello takes: out, cap, random, ... */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    const embed_u8 *random;     ///< 32-byte server random 32 bytes.
    const embed_u8 *session_id; ///< legacy_session_id_echo (the client's, echoed verbatim; may be EMBED_NULL if len 0)
    embed_u8 session_id_len;    ///< echoed session-id length (0..32)
    const embed_u8
        *share; ///< the server's key_share (X25519 pub for the classical group, or the ciphertext || X25519 ...
    embed_word share_len; ///< length of share (32 for X25519, 1120 for the hybrid)
    embed_u16 group;      ///< the selected named group (TLS_GROUP_X25519 or TLS_GROUP_X25519MLKEM768)
    embed_u16 suite;      ///< the selected cipher suite, as its IANA code point
    embed_bool dtls;      ///< true to emit the DTLS 1.3 version codepoints (RFC 9147 §5.3), false for TLS 1.3
    const embed_u8
        *conn_id; ///< when non-EMBED_NULL, emit a connection_id extension (RFC 9146 / RFC 9147 §9) with this id
    embed_word conn_id_len; ///< length of conn_id (0..255)
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    // The build reads this member and then sets it to EMBED_FALSE. Thus a later build of another protocol
    // does not carry a pre_shared_key extension that it did not ask for.
    embed_bool psk_selected;         ///< emit pre_shared_key with @c psk_selected_identity (RFC 8446 sec 4.2.11)
    embed_u16 psk_selected_identity; ///< the index of the selected PSK in the identities of the ClientHello
#endif
} Tls13MsgBuildServerHelloArgs;

/** @brief What build_encrypted_extensions takes: out, cap, quic_tp, ... */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    const embed_u8 *quic_tp;
    embed_word quic_tp_len;
    embed_bool rpk_server_cert; ///< when true (PROTOCORE_ENABLE_TLS_RPK), also emit the negotiated
                                ///< server_certificate_type = ...
} Tls13MsgBuildEncryptedExtensionsArgs;

/**
 * @brief What build_certificate takes: out, cap, cert_der, cert_len.
 *
 * cert_der can have several DER certificates, one behind the other. Each of them gets an entry of the message.
 */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    const embed_u8 *cert_der;
    embed_word cert_len;
} Tls13MsgBuildCertificateArgs;

/** @brief What build_cert_verify takes: sign_work, out, cap, ... */
typedef struct
{
    embed_u8 *sign_work;
    embed_u8 *out;
    embed_word cap;
    const embed_u8 *transcript_hash; ///< Transcript-Hash through the Certificate message
    embed_word hash_len;             ///< its length: the suite's Hash.length, at most PROTOCORE_TLS13_SECRET_MAX
    const embed_u8 *seed;            ///< 32-byte Ed25519 private seed 32 bytes.
} Tls13MsgBuildCertVerifyArgs;

/** @brief What build_finished takes: out, cap, verify_data, verify_len. */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    const embed_u8 *verify_data;
    embed_word verify_len;
} Tls13MsgBuildFinishedArgs;

/** @brief What cert_verify_content takes: out, cap, transcript_hash, ... */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    const embed_u8 *transcript_hash;
    embed_word hash_len;
    embed_bool is_server;
} Tls13MsgCertVerifyContentArgs;

/** @brief What build_hello_retry_request takes: out, cap, session_id, ... */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    const embed_u8 *session_id; ///< legacy_session_id_echo (the client's, echoed verbatim; may be EMBED_NULL if len 0)
    embed_u8 session_id_len;
    embed_u16 selected_group; ///< the NamedGroup the server wants the client's key_share for
    embed_u16 suite; ///< the selected cipher suite, as its IANA code point; §4.1.4 makes the retried ServerHello ...
    const embed_u8 *cookie; ///< the return-routability cookie the client must echo (may be EMBED_NULL if len 0)
    embed_word cookie_len;
    embed_bool dtls; ///< true to emit the DTLS 1.3 version codepoints (0xFEFD / 0xFEFC, RFC 9147 §5.3); false for ...
} Tls13MsgBuildHelloRetryRequestArgs;

/** @brief What build_encrypted_extensions_empty takes: out, cap, ... */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    embed_bool rpk_server_cert;
    const char *alpn;
} Tls13MsgBuildEncryptedExtensionsEmptyArgs;

/** @brief What build_message_hash takes: out, cap, ch1_hash. */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
    const embed_u8 *ch1_hash; ///< 32 bytes.
} Tls13MsgBuildMessageHashArgs;

#if PROTOCORE_ENABLE_TLS_RESUMPTION
/** @brief A parsed NewSessionTicket (RFC 8446 sec 4.6.1). The pointer fields are views into the input. */
typedef struct
{
    embed_u32 lifetime_seconds; ///< ticket_lifetime
    embed_u32 age_add;          ///< ticket_age_add
    const embed_u8 *nonce;      ///< ticket_nonce, a view into the input
    embed_word nonce_length;    ///< its length, 0 to 255
    const embed_u8 *ticket;     ///< the opaque ticket, a view into the input
    embed_word ticket_length;   ///< its length, 1 to 65535
} Tls13NewSessionTicket;

/** @brief What parse_new_session_ticket takes: msg, len, out. */
typedef struct
{
    const embed_u8 *msg;        ///< the handshake message, header included
    embed_word len;             ///< its length
    Tls13NewSessionTicket *out; ///< where the fields go
} Tls13MsgParseNewSessionTicketArgs;

/** @brief What build_new_session_ticket takes: out, cap, and the fields of the ticket. */
typedef struct
{
    embed_u8 *out;              ///< where the message goes
    embed_word cap;             ///< its capacity
    embed_u32 lifetime_seconds; ///< ticket_lifetime
    embed_u32 age_add;          ///< ticket_age_add
    const embed_u8 *nonce;      ///< ticket_nonce
    embed_word nonce_length;    ///< its length, 0 to 255
    const embed_u8 *ticket;     ///< the opaque ticket
    embed_word ticket_length;   ///< its length, 1 to 65535
} Tls13MsgBuildNewSessionTicketArgs;
#endif

/**
 * @brief TLS 1.3 handshake messages (RFC 8446 sec 4), for the TLS, DTLS and QUIC handshakes.
 *
 * A caller sets the members that a call takes, and calls it through ::Tls13Msg with the bytes that
 * it runs out of. The caller then reads the outcome off the same handle.
 *
 * @code{.c}
 *   Tls13Msg.parse_client_hello_args.msg = ...;
 *   Tls13Msg.parse_client_hello_args.len = ...;
 *   Tls13Msg.parse_client_hello_args.out = ...;
 *   Tls13Msg.parse_client_hello_args.dtls = ...;
 *   Tls13Msg.parse_client_hello(work);
 *   // Result: Tls13Msg.ok
 * @endcode
 *
 * @var Tls13MsgVars::parse_client_hello_args
 *                                             what parse_client_hello takes: msg, len, out, dtls
 * @var Tls13MsgVars::parse_server_hello_args
 *                                             what parse_server_hello takes: msg, len, out, dtls
 * @var Tls13MsgVars::build_client_hello_args
 *                                             what build_client_hello takes: out, cap, random,
 * @var Tls13MsgVars::parse_certificate_args
 *                                            what parse_certificate takes: msg, len, cert, cert_len
 * @var Tls13MsgVars::parse_cert_verify_args
 *                                            what parse_cert_verify takes: msg, len, scheme, sig, sig_len
 * @var Tls13MsgVars::parse_finished_args
 *                                         what parse_finished takes: msg, len, vd, verify_len
 * @var Tls13MsgVars::build_server_hello_args
 *                                             what build_server_hello takes: out, cap, random,
 * @var Tls13MsgVars::build_encrypted_extensions_args
 *                                                     what build_encrypted_extensions takes: out, cap, quic_tp,
 * @var Tls13MsgVars::build_certificate_args
 *                                            what build_certificate takes: out, cap, cert_der, cert_len
 * @var Tls13MsgVars::build_cert_verify_args
 *                                            what build_cert_verify takes: sign_work, out, cap,
 * @var Tls13MsgVars::build_finished_args
 *                                         what build_finished takes: out, cap, verify_data, verify_len
 * @var Tls13MsgVars::cert_verify_content_args
 *                                              what cert_verify_content takes: out, cap, transcript_hash,
 * @var Tls13MsgVars::build_hello_retry_request_args
 *                                                    what build_hello_retry_request takes: out, cap, session_id,
 * @var Tls13MsgVars::build_encrypted_extensions_empty_args
 *                                                           what build_encrypted_extensions_empty takes: out, cap,
 * @var Tls13MsgVars::build_message_hash_args
 *                                             what build_message_hash takes: out, cap, ch1_hash
 * @var Tls13MsgVars::ok
 *                        false when a parse finds a malformed message, or a field that it does not
 *                        support
 * @var Tls13MsgVars::alert
 *                        the TLS_ALERT_* code for a message that parse_client_hello, parse_server_hello
 *                        or parse_encrypted_extensions refuses
 * @var Tls13MsgVars::n
 *                       bytes written, or 0 on overflow
 * @var Tls13MsgNs::parse_client_hello
 *                                      parse a ClientHello handshake message; msg starts with the 4-byte header
 * @var Tls13MsgNs::parse_server_hello
 *                                      parse a ServerHello handshake message; msg starts with the 4-byte header
 * @var Tls13MsgNs::parse_encrypted_extensions
 *                                      parse an EncryptedExtensions message (RFC 8446 sec 4.3.1)
 * @var Tls13MsgNs::build_client_hello
 *                                      build a ClientHello (RFC 8446 sec 4.1.2) that offers TLS 1.3, the suite,
 *                                      the key share and the ALPN
 * @var Tls13MsgNs::parse_certificate
 *                                     the cert_data of the first CertificateEntry in a Certificate message
 *                                     (RFC 8446 sec 4.4.2)
 * @var Tls13MsgNs::parse_cert_verify
 *                                     the algorithm and the signature of a CertificateVerify (RFC 8446 sec 4.4.3)
 * @var Tls13MsgNs::parse_finished
 *                                  the verify_data of a Finished (RFC 8446 sec 4.4.4). vd points into msg.
 * @var Tls13MsgNs::build_server_hello
 *                                      build a ServerHello (RFC 8446 sec 4.1.3) that selects TLS 1.3 or DTLS 1.3,
 *                                      the suite and the group
 * @var Tls13MsgNs::build_encrypted_extensions
 *                                              build EncryptedExtensions (RFC 8446 sec 4.3.1) with ALPN "h3" and
 *                                              the QUIC transport parameters
 * @var Tls13MsgNs::build_certificate
 *                                     build a Certificate message (RFC 8446 sec 4.4.2) with an empty request
 *                                     context and one CertificateEntry
 * @var Tls13MsgNs::build_cert_verify
 *                                     build a CertificateVerify (RFC 8446 sec 4.4.3) with an Ed25519 signature
 * @var Tls13MsgNs::build_finished
 *                                  build a Finished message (RFC 8446 sec 4.4.4) with its verify_data
 * @var Tls13MsgNs::cert_verify_content
 *                                       put the sec 4.4.3 signed content into out: 64 octets of 0x20, the
 *                                       context string, a zero octet, and the transcript hash
 * @var Tls13MsgNs::build_hello_retry_request
 *                                             build a HelloRetryRequest (RFC 8446 §4.1.4): a ServerHello with the
 *                                             fixed HelloRetryRequest random
 * @var Tls13MsgNs::build_encrypted_extensions_empty
 *                                                    build an EncryptedExtensions (RFC 8446 §4.3.1) for DTLS and TLS,
 *                                                    with no transport parameters
 * @var Tls13MsgNs::build_message_hash
 *                                      write the synthetic message_hash handshake message (RFC 8446 §4.4.1). It
 *                                      takes the place of the first ClientHello after a HelloRetryRequest.
 * @var Tls13MsgVars::parse_new_session_ticket_args
 *                                                   what parse_new_session_ticket takes: msg, len, out
 * @var Tls13MsgVars::build_new_session_ticket_args
 *                                                   what build_new_session_ticket takes: out, cap, the fields
 * @var Tls13MsgNs::parse_new_session_ticket
 *                                            the fields of a NewSessionTicket (RFC 8446 sec 4.6.1)
 * @var Tls13MsgNs::build_new_session_ticket
 *                                            build a NewSessionTicket with no extensions (RFC 8446 sec 4.6.1)
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    Tls13MsgParseClientHelloArgs parse_client_hello_args;
    Tls13MsgParseServerHelloArgs parse_server_hello_args;
    Tls13MsgParseEncryptedExtensionsArgs parse_encrypted_extensions_args;
    Tls13MsgBuildClientHelloArgs build_client_hello_args;
    Tls13MsgParseCertificateArgs parse_certificate_args;
    Tls13MsgParseCertVerifyArgs parse_cert_verify_args;
    Tls13MsgParseFinishedArgs parse_finished_args;
    Tls13MsgBuildServerHelloArgs build_server_hello_args;
    Tls13MsgBuildEncryptedExtensionsArgs build_encrypted_extensions_args;
    Tls13MsgBuildCertificateArgs build_certificate_args;
    Tls13MsgBuildCertVerifyArgs build_cert_verify_args;
    Tls13MsgBuildFinishedArgs build_finished_args;
    Tls13MsgCertVerifyContentArgs cert_verify_content_args;
    Tls13MsgBuildHelloRetryRequestArgs build_hello_retry_request_args;
    Tls13MsgBuildEncryptedExtensionsEmptyArgs build_encrypted_extensions_empty_args;
    Tls13MsgBuildMessageHashArgs build_message_hash_args;
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    Tls13MsgParseNewSessionTicketArgs parse_new_session_ticket_args;
    Tls13MsgBuildNewSessionTicketArgs build_new_session_ticket_args;
#endif
    embed_bool ok;
    embed_u8 alert;
    embed_word n;
} Tls13MsgVars;

/** @brief The operands and the outcome. */
extern Tls13MsgVars Tls13MsgV;

/** @brief The entries. */
typedef struct
{
    void (*const parse_client_hello)(const embed_u8 *work);
    void (*const parse_server_hello)(const embed_u8 *work);
    void (*const parse_encrypted_extensions)(const embed_u8 *work);
    void (*const build_client_hello)(const embed_u8 *work);
    void (*const parse_certificate)(const embed_u8 *work);
    void (*const parse_cert_verify)(const embed_u8 *work);
    void (*const parse_finished)(const embed_u8 *work);
    void (*const build_server_hello)(const embed_u8 *work);
    void (*const build_encrypted_extensions)(const embed_u8 *work);
    void (*const build_certificate)(const embed_u8 *work);
    void (*const build_cert_verify)(const embed_u8 *work);
    void (*const build_finished)(const embed_u8 *work);
    void (*const cert_verify_content)(const embed_u8 *work);
    void (*const build_hello_retry_request)(const embed_u8 *work);
    void (*const build_encrypted_extensions_empty)(const embed_u8 *work);
    void (*const build_message_hash)(const embed_u8 *work);
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    void (*const parse_new_session_ticket)(const embed_u8 *work);
    void (*const build_new_session_ticket)(const embed_u8 *work);
#endif
} Tls13MsgNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Tls13MsgV, or a region of the borrow at a fixed offset.
void protocore_tls13_msg_parse_client_hello(const embed_u8 *work);
void protocore_tls13_msg_parse_server_hello(const embed_u8 *work);
void protocore_tls13_msg_parse_encrypted_extensions(const embed_u8 *work);
void protocore_tls13_msg_build_client_hello(const embed_u8 *work);
void protocore_tls13_msg_parse_certificate(const embed_u8 *work);
void protocore_tls13_msg_parse_cert_verify(const embed_u8 *work);
void protocore_tls13_msg_parse_finished(const embed_u8 *work);
void protocore_tls13_msg_build_server_hello(const embed_u8 *work);
void protocore_tls13_msg_build_encrypted_extensions(const embed_u8 *work);
void protocore_tls13_msg_build_certificate(const embed_u8 *work);
void protocore_tls13_msg_build_cert_verify(const embed_u8 *work);
void protocore_tls13_msg_build_finished(const embed_u8 *work);
void protocore_tls13_msg_cert_verify_content(const embed_u8 *work);
void protocore_tls13_msg_build_hello_retry_request(const embed_u8 *work);
void protocore_tls13_msg_build_encrypted_extensions_empty(const embed_u8 *work);
void protocore_tls13_msg_build_message_hash(const embed_u8 *work);
#if PROTOCORE_ENABLE_TLS_RESUMPTION
void protocore_tls13_msg_parse_new_session_ticket(const embed_u8 *work);
void protocore_tls13_msg_build_new_session_ticket(const embed_u8 *work);
#endif

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Tls13Msg.parse_client_hello(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const Tls13MsgNs Tls13Msg EMBED_UNUSED = {
    .parse_client_hello = protocore_tls13_msg_parse_client_hello,
    .parse_server_hello = protocore_tls13_msg_parse_server_hello,
    .parse_encrypted_extensions = protocore_tls13_msg_parse_encrypted_extensions,
    .build_client_hello = protocore_tls13_msg_build_client_hello,
    .parse_certificate = protocore_tls13_msg_parse_certificate,
    .parse_cert_verify = protocore_tls13_msg_parse_cert_verify,
    .parse_finished = protocore_tls13_msg_parse_finished,
    .build_server_hello = protocore_tls13_msg_build_server_hello,
    .build_encrypted_extensions = protocore_tls13_msg_build_encrypted_extensions,
    .build_certificate = protocore_tls13_msg_build_certificate,
    .build_cert_verify = protocore_tls13_msg_build_cert_verify,
    .build_finished = protocore_tls13_msg_build_finished,
    .cert_verify_content = protocore_tls13_msg_cert_verify_content,
    .build_hello_retry_request = protocore_tls13_msg_build_hello_retry_request,
    .build_encrypted_extensions_empty = protocore_tls13_msg_build_encrypted_extensions_empty,
    .build_message_hash = protocore_tls13_msg_build_message_hash,
#if PROTOCORE_ENABLE_TLS_RESUMPTION
    .parse_new_session_ticket = protocore_tls13_msg_parse_new_session_ticket,
    .build_new_session_ticket = protocore_tls13_msg_build_new_session_ticket,
#endif
};

EMBED_END_DECLS

#endif // (PROTOCORE_ENABLE_HTTP3 || PROTOCORE_ENABLE_DTLS || PROTOCORE_ENABLE_TLS)

#endif // PROTOCORE_TLS13_MSG_H
