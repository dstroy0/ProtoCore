// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SMB2_H
#define PROTOCORE_SMB2_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file smb2.h
 * @brief SMB2 client wire codec (MS-SMB2), PROTOCORE_ENABLE_SMB.
 *
 * Windows-share program storage is a common CNC file path (Fanuc / Haas / Mazak / Heidenhain
 * expose one). Thus a device can read/write `.nc` files over SMB2. This is the pure wire layer:
 * build the little-endian SMB2 messages and parse the responses; the TCP socket is the
 * application's. All fields are little-endian (SMB2 is a little-endian protocol).
 *
 * A client speaks SMB2 over Direct TCP (port 445). Each message begins with a 4-byte transport header, which is
 * `0x00` and a 24-bit big-endian length. The 64-byte SMB2 sync header (MS-SMB2 §2.2.1.2) and the body of the
 * command follow. The exchange begins with NEGOTIATE (§2.2.3 request / §2.2.4 response). The client offers a
 * dialect list. The server selects one, and gives the first SPNEGO security token.
 *
 * The module has these parts:
 * - The NEGOTIATE exchange, and the negotiate contexts of SMB 3.1.1 (preauth integrity, signatures, encryption).
 * - The SESSION_SETUP messages, which carry the tokens of ntlmssp and spnego.
 * - The TREE_CONNECT, CREATE, CLOSE, READ and WRITE commands.
 * - The signatures: HMAC-SHA256 for SMB 2.x, and AES-128-CMAC for SMB 3.x.
 * - The keys of SMB 3.x, which come from the SP800-108 KDF. For 3.1.1, the preauth integrity hash over the
 *   NEGOTIATE and SESSION_SETUP messages goes into each key.
 * - The TRANSFORM_HEADER of an encrypted message.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// protocore_config.h gives PROTOCORE_SMB2_BORROW, the bytes that this module runs out of, and sums it into its arena.
// Its size and its offset are each a static_assert. Thus a feature combination that does not fit does not compile.

/** @brief Fixed SMB2 sync header size (MS-SMB2 §2.2.1). */
#define PROTOCORE_SMB2_HEADER_SIZE 64

/** @brief NEGOTIATE / SESSION_SETUP SecurityMode flags (MS-SMB2 §2.2.3). */
#define SMB2_NEGOTIATE_SIGNING_ENABLED 0x0001
#define SMB2_NEGOTIATE_SIGNING_REQUIRED 0x0002

/** @brief SMB2 header Flags field (MS-SMB2 §2.2.1.2). */
#define SMB2_FLAGS_SERVER_TO_REDIR 0x00000001 ///< set on a response (server -> client)
#define SMB2_FLAGS_SIGNED 0x00000008          ///< the message carries an HMAC signature

/** @brief SESSION_SETUP response SessionFlags (MS-SMB2 §2.2.6). */
#define SMB2_SESSION_FLAG_IS_GUEST 0x0001
#define SMB2_SESSION_FLAG_IS_NULL 0x0002
#define SMB2_SESSION_FLAG_ENCRYPT_DATA 0x0004

/** @brief NT status values seen in the SMB2 header during the SESSION_SETUP exchange. */
#define SMB2_STATUS_SUCCESS 0x00000000
#define PROTOCORE_SMB2_STATUS_PENDING 0x00000103        ///< the final response comes later
#define SMB2_STATUS_MORE_PROCESSING_REQUIRED 0xC0000016 ///< server wants the next round
#define SMB2_STATUS_END_OF_FILE 0xC0000011              ///< a READ at/past end of file

/** @brief TREE_CONNECT response ShareType (MS-SMB2 §2.2.10). */
#define SMB2_SHARE_TYPE_DISK 0x01
#define SMB2_SHARE_TYPE_PIPE 0x02
#define SMB2_SHARE_TYPE_PRINT 0x03

/** @brief CREATE DesiredAccess masks (MS-DTYP ACCESS_MASK; the common file rights). */
#define SMB2_FILE_READ_DATA 0x00000001
#define SMB2_FILE_WRITE_DATA 0x00000002
#define SMB2_FILE_APPEND_DATA 0x00000004
#define SMB2_FILE_READ_ATTRIBUTES 0x00000080
#define SMB2_FILE_GENERIC_READ 0x00120089  ///< RC|SYNC|READ_ATTR|READ_EA|READ_DATA
#define SMB2_FILE_GENERIC_WRITE 0x00120116 ///< RC|SYNC|WRITE_ATTR|WRITE_EA|APPEND|WRITE

/** @brief CREATE ShareAccess (MS-SMB2 §2.2.13). */
#define SMB2_FILE_SHARE_READ 0x01
#define SMB2_FILE_SHARE_WRITE 0x02
#define SMB2_FILE_SHARE_DELETE 0x04

/** @brief CREATE CreateDisposition (MS-SMB2 §2.2.13). */
#define SMB2_FILE_SUPERSEDE 0
#define SMB2_FILE_OPEN 1      ///< open a file, fail if absent
#define SMB2_FILE_CREATE 2    ///< create, fail if it exists
#define SMB2_FILE_OPEN_IF 3   ///< open, create if absent
#define SMB2_FILE_OVERWRITE 4 ///< open + truncate, fail if absent
#define SMB2_FILE_OVERWRITE_IF 5

/** @brief CREATE CreateOptions (MS-SMB2 §2.2.13; the two we set). */
#define SMB2_FILE_DIRECTORY_FILE 0x00000001
#define SMB2_FILE_NON_DIRECTORY_FILE 0x00000040

/** @brief SMB 3.1.1 negotiate-context types (MS-SMB2 §2.2.3.1). */
#define SMB2_PREAUTH_INTEGRITY_CAPABILITIES 0x0001
#define SMB2_ENCRYPTION_CAPABILITIES 0x0002
#define SMB2_COMPRESSION_CAPABILITIES 0x0003
#define SMB2_NETNAME_NEGOTIATE_CONTEXT_ID 0x0005
#define SMB2_TRANSPORT_CAPABILITIES 0x0006
#define SMB2_RDMA_TRANSFORM_CAPABILITIES 0x0007
#define SMB2_SIGNING_CAPABILITIES 0x0008

/** @brief Preauth-integrity hash algorithm IDs (MS-SMB2 §2.2.3.1.1). */
#define SMB2_PREAUTH_INTEGRITY_SHA512 0x0001

/** @brief Signing algorithm IDs (MS-SMB2 §2.2.3.1.7). */
#define SMB2_SIGNING_HMAC_SHA256 0x0000
#define SMB2_SIGNING_AES_CMAC 0x0001
#define SMB2_SIGNING_AES_GMAC 0x0002

/** @brief NEGOTIATE request/response Capabilities flags (MS-SMB2 §2.2.3 / §2.2.4). A client that supports
 *  transport encryption MUST advertise SMB2_GLOBAL_CAP_ENCRYPTION here (§3.2.4.2.2). Without it, a server that
 *  requires encryption negotiates no cipher and refuses the session. */
#define SMB2_GLOBAL_CAP_ENCRYPTION 0x00000040

/** @brief Encryption cipher IDs (MS-SMB2 §2.2.3.1.2). */
#define SMB2_ENCRYPTION_AES128_CCM 0x0001
#define SMB2_ENCRYPTION_AES128_GCM 0x0002
#define SMB2_ENCRYPTION_AES256_CCM 0x0003
#define SMB2_ENCRYPTION_AES256_GCM 0x0004

/** @brief Max encryption ciphers a NEGOTIATE request can advertise (the four SMB 3.1.1 ciphers). */
#define PROTOCORE_SMB2_MAX_OFFER_CIPHERS 4

/** @brief Length of the SMB 3.1.1 preauth-integrity hash (SHA-512 digest size). */
#define PROTOCORE_SMB2_PREAUTH_HASH_LEN 64

/** @brief TREE_CONNECT response ShareFlags of interest (MS-SMB2 §2.2.10). */
#define SMB2_SHAREFLAG_ENCRYPT_DATA 0x00008000 ///< the share mandates SMB3 encryption

/** @brief TRANSFORM_HEADER size: ProtocolId(4)+Signature(16)+Nonce(16)+OriginalMessageSize(4)+Reserved(2)+
 *         Flags(2)+SessionId(8) = 52 bytes (MS-SMB2 §2.2.41). */
#define PROTOCORE_SMB2_TRANSFORM_HDR_LEN 52

/** @brief TRANSFORM_HEADER ProtocolId 0xFD 'S' 'M' 'B' as a little-endian u32. */
#define PROTOCORE_SMB2_TRANSFORM_PROTOCOL_ID 0x424D53FDu

/** @brief The TRANSFORM_HEADER Nonce field width (MS-SMB2 §2.2.41). The AEAD uses the leading
 *         protocore_smb2_cipher_nonce_len() bytes; the rest are zero. */
#define PROTOCORE_SMB2_NONCE_FIELD_LEN 16

/** @brief AES-GCM nonce length used within the 16-byte Nonce field. */
#define PROTOCORE_SMB2_GCM_NONCE_LEN 12

/** @brief AES-CCM nonce length used within the 16-byte Nonce field (MS-SMB2 §3.1.4.3). */
#define PROTOCORE_SMB2_CCM_NONCE_LEN 11

/** @brief Largest cipher key length across the four SMB 3.1.1 ciphers (AES-256), for buffer sizing. */
#define PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN 32

/** @brief SMB2 command codes (MS-SMB2 §2.2.1.2). */
EMBED_ENUM_BYTE(Smb2Command, SMB2_NEGOTIATE = 0x0000, SMB2_SESSION_SETUP = 0x0001, SMB2_LOGOFF = 0x0002,
                SMB2_TREE_CONNECT = 0x0003, SMB2_TREE_DISCONNECT = 0x0004, SMB2_CREATE = 0x0005, SMB2_CLOSE = 0x0006,
                SMB2_READ = 0x0008, SMB2_WRITE = 0x0009, );

/** @brief SMB2 dialect revision numbers (MS-SMB2 §2.2.4). */
EMBED_ENUM_BYTE(Smb2Dialect,
                SMB2_DIALECT_0202 = 0x0202, ///< SMB 2.0.2
                SMB2_DIALECT_0210 = 0x0210, ///< SMB 2.1
                SMB2_DIALECT_0300 = 0x0300, ///< SMB 3.0
                SMB2_DIALECT_0302 = 0x0302, ///< SMB 3.0.2
                SMB2_DIALECT_0311 = 0x0311, ///< SMB 3.1.1
);

/** @brief Parsed SMB2 sync header. */
typedef struct
{
    Smb2Command command;
    embed_u32 status; ///< NT status (response); 0 = STATUS_SUCCESS
    embed_u32 flags;
    embed_u64 message_id;
    embed_u32 tree_id;
    embed_u64 session_id;
    embed_u16 credit_response;
} Smb2Header;

/** @brief Parsed SMB 3.1.1 NEGOTIATE-response negotiate contexts (MS-SMB2 §2.2.4 / §2.2.3.1). */
typedef struct
{
    embed_bool have_preauth;     ///< a PREAUTH_INTEGRITY_CAPABILITIES context was present
    embed_u16 hash_algorithm;    ///< the server's chosen preauth hash (expect SMB2_PREAUTH_INTEGRITY_SHA512)
    const embed_u8 *salt;        ///< the preauth-integrity salt (points into msg), or nullptr
    embed_u16 salt_len;          ///< length of @ref salt
    embed_bool have_signing;     ///< a SIGNING_CAPABILITIES context was present
    embed_u16 signing_algorithm; ///< the server's chosen signing algorithm
    embed_bool have_encryption;  ///< an ENCRYPTION_CAPABILITIES context was present
    embed_u16 cipher;            ///< the server's chosen cipher
} Smb2NegotiateContexts;

/** @brief Parsed NEGOTIATE response (MS-SMB2 §2.2.4). */
typedef struct
{
    embed_u16 security_mode;
    embed_u16 dialect; ///< the DialectRevision the server chose
    embed_u8 server_guid[16];
    embed_u32 capabilities;
    embed_u32 max_transact;
    embed_u32 max_read;
    embed_u32 max_write;
    const embed_u8 *sec_buf; ///< SPNEGO/NTLM security token (points into @p msg), or nullptr
    embed_u16 sec_buf_len;
} Smb2NegotiateResp;

/**
 * @brief The SMB 3.1.1 preauth-integrity hash value (MS-SMB2 §3.1.5.2): a running SHA-512 chained over
 *        every NEGOTIATE and SESSION_SETUP message of the handshake. Its final value binds the whole
 *        pre-authentication exchange and feeds the 3.1.1 signing / encryption key derivation.
 */
typedef struct
{
    embed_u8 hash[PROTOCORE_SMB2_PREAUTH_HASH_LEN];
} SmbPreauth;

/** @brief Parsed SESSION_SETUP response (MS-SMB2 §2.2.6). */
typedef struct
{
    embed_u16 session_flags;
    const embed_u8 *sec_buf; ///< the server's SPNEGO/NTLM token (points into @p msg), or nullptr
    embed_u16 sec_buf_len;
} Smb2SessionSetupResp;

/** @brief Parsed TREE_CONNECT response (MS-SMB2 §2.2.10). The TreeId is in the response header. */
typedef struct
{
    embed_u8 share_type;
    embed_u32 share_flags;
    embed_u32 capabilities;
    embed_u32 maximal_access;
} Smb2TreeConnectResp;

/** @brief Parsed CREATE response (MS-SMB2 §2.2.14). */
typedef struct
{
    embed_u8 file_id[16]; ///< the open handle (persistent 8 + volatile 8), for READ/WRITE/CLOSE
    embed_u64 end_of_file;
    embed_u32 create_action;
    embed_u32 file_attributes;
} Smb2CreateResp;

/** @brief Parsed CLOSE response (MS-SMB2 §2.2.16). */
typedef struct
{
    embed_u64 end_of_file;
    embed_u32 file_attributes;
} Smb2CloseResp;

/** @brief Parsed READ response (MS-SMB2 §2.2.20). */
typedef struct
{
    const embed_u8 *data; ///< the file bytes read (points into @p msg), or nullptr when DataLength is 0
    embed_u32 data_len;
} Smb2ReadResp;

/** @brief Parsed WRITE response (MS-SMB2 §2.2.22). */
typedef struct
{
    embed_u32 count; ///< bytes actually written
} Smb2WriteResp;

/** @brief The signature algorithm of a session, which the client selects from the negotiated dialect. */
EMBED_ENUM_BYTE(Smb2SignAlgo,
                SMB2_SIGN_ALGO_HMAC_SHA256 = 0, ///< SMB 2.0.2 / 2.1 (key = the NTLMv2 session key)
                SMB2_SIGN_ALGO_AES_CMAC = 1,    ///< SMB 3.0 / 3.0.2 / 3.1.1 (key = the SP800-108-derived signing key)
);

/** @brief AES key length in bytes for an SMB2 cipher id: 16 for the -128 ciphers, 32 for the -256 ciphers,
 *         0 if @p cipher is not a recognized cipher id. */
static inline embed_word protocore_smb2_cipher_key_len(embed_u16 cipher)
{
    switch (cipher)
    {
    case SMB2_ENCRYPTION_AES128_CCM:
    case SMB2_ENCRYPTION_AES128_GCM:
        return 16;
    case SMB2_ENCRYPTION_AES256_CCM:
    case SMB2_ENCRYPTION_AES256_GCM:
        return 32;
    default:
        return 0;
    }
}

/** @brief AEAD nonce length in bytes for an SMB2 cipher id: 12 for the GCM ciphers, 11 for the CCM ciphers
 *         (MS-SMB2 §3.1.4.3), 0 for any other id. The nonce goes into the 16-byte Nonce field of the
 *         TRANSFORM_HEADER, and the rest of the field is zero. */
static inline embed_word protocore_smb2_cipher_nonce_len(embed_u16 cipher)
{
    switch (cipher)
    {
    case SMB2_ENCRYPTION_AES128_GCM:
    case SMB2_ENCRYPTION_AES256_GCM:
        return 12;
    case SMB2_ENCRYPTION_AES128_CCM:
    case SMB2_ENCRYPTION_AES256_CCM:
        return 11;
    default:
        return 0;
    }
}

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*transport_frame)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *, embed_word);
    embed_u32 (*transport_len)(const embed_u8 *, const embed_u8 *, embed_word);
    embed_word (*build_header)(const embed_u8 *, embed_u8 *, embed_word, Smb2Command, embed_u16, embed_u64, embed_u32,
                               embed_u64);
    embed_bool (*parse_header)(const embed_u8 *, const embed_u8 *, embed_word, Smb2Header *);
    embed_word (*build_negotiate)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *, embed_u16);
    embed_bool (*parse_negotiate_response)(const embed_u8 *, const embed_u8 *, embed_word, Smb2NegotiateResp *);
    embed_word (*build_negotiate_311)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *, embed_u16,
                                      const embed_u8 *, embed_word, const embed_u16 *, embed_word);
    embed_bool (*parse_negotiate_contexts)(const embed_u8 *, const embed_u8 *, embed_word, Smb2NegotiateContexts *);
    void (*preauth_init)(const embed_u8 *, SmbPreauth *);
    void (*preauth_update)(const embed_u8 *, embed_u8 *, SmbPreauth *, const embed_u8 *, embed_word);
    embed_word (*build_session_setup)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64, embed_u8,
                                      const embed_u8 *, embed_word);
    embed_bool (*parse_session_setup_response)(const embed_u8 *, const embed_u8 *, embed_word, Smb2SessionSetupResp *);
    embed_word (*build_tree_connect)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64, const embed_u8 *,
                                     embed_word);
    embed_bool (*parse_tree_connect_response)(const embed_u8 *, const embed_u8 *, embed_word, Smb2TreeConnectResp *);
    embed_word (*build_create)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64, embed_u32, embed_u32,
                               embed_u32, embed_u32, embed_u32, const embed_u8 *, embed_word);
    embed_bool (*parse_create_response)(const embed_u8 *, const embed_u8 *, embed_word, Smb2CreateResp *);
    embed_word (*build_close)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64, embed_u32,
                              const embed_u8 *);
    embed_bool (*parse_close_response)(const embed_u8 *, const embed_u8 *, embed_word, Smb2CloseResp *);
    embed_word (*build_read)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64, embed_u32,
                             const embed_u8 *, embed_u32, embed_u64);
    embed_bool (*parse_read_response)(const embed_u8 *, const embed_u8 *, embed_word, Smb2ReadResp *);
    embed_word (*build_write)(const embed_u8 *, embed_u8 *, embed_word, embed_u64, embed_u64, embed_u32,
                              const embed_u8 *, const embed_u8 *, embed_word, embed_u64);
    embed_bool (*parse_write_response)(const embed_u8 *, const embed_u8 *, embed_word, Smb2WriteResp *);
    void (*sign)(const embed_u8 *, embed_u8 *, const embed_u8 *, embed_u8 *, embed_word);
    embed_bool (*verify)(const embed_u8 *, embed_u8 *, const embed_u8 *, embed_u8 *, embed_word);
    void (*sign_cmac)(const embed_u8 *, embed_u8 *, const embed_u8 *, embed_u8 *, embed_word);
    embed_bool (*verify_cmac)(const embed_u8 *, embed_u8 *, const embed_u8 *, embed_u8 *, embed_word);
    embed_bool (*derive_signing_key)(const embed_u8 *, const embed_u8 *, embed_u16, const embed_u8 *, embed_u8 *);
    embed_bool (*derive_encryption_keys)(const embed_u8 *, const embed_u8 *, embed_u16, const embed_u8 *, embed_word,
                                         embed_u8 *, embed_u8 *);
    embed_word (*encrypt)(const embed_u8 *, embed_u16, const embed_u8 *, const embed_u8 *, embed_u64, const embed_u8 *,
                          embed_word, embed_u8 *, embed_word);
    embed_word (*decrypt)(const embed_u8 *, embed_u16, const embed_u8 *, const embed_u8 *, embed_word, embed_u8 *,
                          embed_word);
} Smb2Ns;
PROTOCORE_NS_LAYOUT(Smb2Ns, transport_frame, transport_len, build_header, parse_header, build_negotiate,
                    parse_negotiate_response, build_negotiate_311, parse_negotiate_contexts, preauth_init,
                    preauth_update, build_session_setup, parse_session_setup_response, build_tree_connect,
                    parse_tree_connect_response, build_create, parse_create_response, build_close, parse_close_response,
                    build_read, parse_read_response, build_write, parse_write_response, sign, verify, sign_cmac,
                    verify_cmac, derive_signing_key, derive_encryption_keys, encrypt, decrypt);

/**
 * @brief Prefix an SMB2 message with the 4-byte Direct-TCP transport header (`0x00` + a 24-bit
 *        big-endian length) into @p out.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param msg Msg
 * @param msg_len Msg len
 * @return total bytes written (4 + @p msg_len), or 0 on overflow / a length that does not fit 24 bits.
 */
embed_word protocore_smb2_transport_frame(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u8 *msg,
                                          embed_word msg_len);
/**
 * @brief Read the Direct-TCP transport length prefix.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param len Len
 * @return the SMB2 message length that follows the 4-byte prefix, or 0 if @p len < 4 or the first
 *         byte is non-zero (an invalid Direct-TCP frame).
 */
embed_u32 protocore_smb2_transport_len(const embed_u8 *work, const embed_u8 *buf, embed_word len);
/**
 * @brief Build a 64-byte SMB2 sync header into buf.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param command Command
 * @param credit_request Credit request
 * @param message_id Message id
 * @param tree_id Tree id
 * @param session_id Session id
 * @return PROTOCORE_SMB2_HEADER_SIZE, or 0 if @p cap < 64.
 */
embed_word protocore_smb2_build_header(const embed_u8 *work, embed_u8 *buf, embed_word cap, Smb2Command command,
                                       embed_u16 credit_request, embed_u64 message_id, embed_u32 tree_id,
                                       embed_u64 session_id);
/**
 * @brief Parse a 64-byte SMB2 sync header (validates ProtocolId + StructureSize).
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_parse_header(const embed_u8 *work, const embed_u8 *buf, embed_word len, Smb2Header *out);
/**
 * @brief Build a NEGOTIATE request (header + body) that offers SMB 2.0.2 / 2.1 / 3.0 / 3.0.2.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param client_guid the 16-byte client GUID 16 bytes
 * @param security_mode SMB2_NEGOTIATE_SIGNING_ENABLED and/or _REQUIRED
 * @return total message bytes (no transport prefix), or 0 on overflow.
 */
embed_word protocore_smb2_build_negotiate(const embed_u8 *work, embed_u8 *buf, embed_word cap,
                                          const embed_u8 *client_guid, embed_u16 security_mode);
/**
 * @brief Parse a NEGOTIATE response message (the SMB2 header + §2.2.4 body).
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param msg the SMB2 message from its sync header on, without the transport header
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_parse_negotiate_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                                   Smb2NegotiateResp *out);
/**
 * @brief Build an SMB 3.1.1 NEGOTIATE request: the dialect list SMB 2.0.2 .. 3.1.1, then the
 *        mandatory PREAUTH_INTEGRITY_CAPABILITIES negotiate context (SHA-512 + @p salt). A
 *        SIGNING_CAPABILITIES context offers AES-CMAC. When the call offers encryption, an
 *        ENCRYPTION_CAPABILITIES context gives the ciphers in order of preference (§2.2.3.1.2).
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param client_guid 16 bytes
 * @param security_mode Security mode
 * @param salt the preauth-integrity salt (a fresh random blob the client keeps for the hash chain)
 * @param salt_len salt length in bytes (>= 1); a common choice is 32
 * @param ciphers cipher ids to offer, most-preferred first (a server picks the first it supports, in this
 * @param cipher_count number of entries in ciphers (0 .. PROTOCORE_SMB2_MAX_OFFER_CIPHERS)
 * @return total message bytes (no transport prefix), or 0 on overflow / bad args.
 */
embed_word protocore_smb2_build_negotiate_311(const embed_u8 *work, embed_u8 *buf, embed_word cap,
                                              const embed_u8 *client_guid, embed_u16 security_mode,
                                              const embed_u8 *salt, embed_word salt_len, const embed_u16 *ciphers,
                                              embed_word cipher_count);
/**
 * @brief Walk the negotiate-context list of a 3.1.1 NEGOTIATE response, and extract the preauth hash +
 *        salt, the signing algorithm and the cipher. NegotiateContextOffset / NegotiateContextCount in the
 *        §2.2.4 body give the list. The call checks each context header and its data against @p len.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param msg Msg
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_parse_negotiate_contexts(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                                   Smb2NegotiateContexts *out);
/**
 * @brief Seed the preauth-integrity hash with 64 zero bytes (the initial .
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param p P
 */
void protocore_smb2_preauth_init(const embed_u8 *work, SmbPreauth *p);
/**
 * @brief Fold one handshake message into the preauth-integrity hash: hash = .
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param crypto_work Crypto work
 * @param p P
 * @param msg Msg
 * @param len Len
 */
void protocore_smb2_preauth_update(const embed_u8 *work, embed_u8 *crypto_work, SmbPreauth *p, const embed_u8 *msg,
                                   embed_word len);
/**
 * @brief Build a SESSION_SETUP request (header + §2.2.5 body) with a security token.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param message_id the SMB2 MessageId (increments across the exchange)
 * @param session_id 0 on the first round; the server-assigned SessionId on the second
 * @param security_mode SMB2_NEGOTIATE_SIGNING_ENABLED and/or _REQUIRED (one byte on the wire)
 * @param sec_buf Sec buf
 * @param sec_len Sec len
 * @return total message bytes (no transport prefix), or 0 on overflow / empty token.
 */
embed_word protocore_smb2_build_session_setup(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                              embed_u64 session_id, embed_u8 security_mode, const embed_u8 *sec_buf,
                                              embed_word sec_len);
/**
 * @brief Parse a SESSION_SETUP response message (the SMB2 header + §2.2.6 body).
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param msg the SMB2 message from its sync header on, without the transport header
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_parse_session_setup_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                                       Smb2SessionSetupResp *out);
/**
 * @brief Build a TREE_CONNECT request (header + §2.2.9 body) for a share path.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param message_id Message id
 * @param session_id Session id
 * @param path_utf16 the UNC path `\\server\share` in UTF-16LE (no NUL); path_len its byte length
 * @param path_len Path len
 * @return total message bytes (no transport prefix), or 0 on overflow / empty path.
 */
embed_word protocore_smb2_build_tree_connect(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                             embed_u64 session_id, const embed_u8 *path_utf16, embed_word path_len);
/**
 * @brief Parse a TREE_CONNECT response message (validates command + StructureSize 16).
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param msg Msg
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_parse_tree_connect_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                                      Smb2TreeConnectResp *out);
/**
 * @brief Build a CREATE request (header + §2.2.13 body) to open/create a file on the tree.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param message_id Message id
 * @param session_id Session id
 * @param tree_id Tree id
 * @param desired_access e.g. SMB2_FILE_GENERIC_READ / _WRITE
 * @param share_access SMB2_FILE_SHARE_* bitmask
 * @param create_disposition SMB2_FILE_OPEN / _CREATE / _OPEN_IF /
 * @param create_options SMB2_FILE_NON_DIRECTORY_FILE for a regular file
 * @param name_utf16 the file name relative to the share root in UTF-16LE (no leading backslash, no NUL);
 * @param name_len Name len
 * @return total message bytes (no transport prefix), or 0 on overflow.
 */
embed_word protocore_smb2_build_create(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                       embed_u64 session_id, embed_u32 tree_id, embed_u32 desired_access,
                                       embed_u32 share_access, embed_u32 create_disposition, embed_u32 create_options,
                                       const embed_u8 *name_utf16, embed_word name_len);
/**
 * @brief Parse a CREATE response message (validates command + StructureSize 89, FileId in bounds).
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param msg Msg
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_parse_create_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                                Smb2CreateResp *out);
/**
 * @brief Build a CLOSE request (header + §2.2.15 body) for an open FileId.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param message_id Message id
 * @param session_id Session id
 * @param tree_id Tree id
 * @param file_id 16 bytes
 * @return total message bytes (no transport prefix), or 0 on overflow.
 */
embed_word protocore_smb2_build_close(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                      embed_u64 session_id, embed_u32 tree_id, const embed_u8 *file_id);
/**
 * @brief Parse a CLOSE response message (validates command + StructureSize 60).
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param msg Msg
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_parse_close_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                               Smb2CloseResp *out);
/**
 * @brief Build a READ request (header + §2.2.19 body) for length bytes at .
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param message_id Message id
 * @param session_id Session id
 * @param tree_id Tree id
 * @param file_id 16 bytes
 * @param length Length
 * @param offset Offset
 * @return total message bytes (no transport prefix), or 0 on overflow.
 */
embed_word protocore_smb2_build_read(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                     embed_u64 session_id, embed_u32 tree_id, const embed_u8 *file_id, embed_u32 length,
                                     embed_u64 offset);
/**
 * @brief Parse a READ response message (validates command + StructureSize 17, data within bounds).
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param msg Msg
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_parse_read_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                              Smb2ReadResp *out);
/**
 * @brief Build a WRITE request (header + §2.2.21 body) writing data at .
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param message_id Message id
 * @param session_id Session id
 * @param tree_id Tree id
 * @param file_id 16 bytes
 * @param data Data
 * @param data_len Data len
 * @param offset Offset
 * @return total message bytes (no transport prefix), or 0 on overflow / empty data.
 */
embed_word protocore_smb2_build_write(const embed_u8 *work, embed_u8 *buf, embed_word cap, embed_u64 message_id,
                                      embed_u64 session_id, embed_u32 tree_id, const embed_u8 *file_id,
                                      const embed_u8 *data, embed_word data_len, embed_u64 offset);
/**
 * @brief Parse a WRITE response message (validates command + StructureSize 17).
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param msg Msg
 * @param len Len
 * @param out Out
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_parse_write_response(const embed_u8 *work, const embed_u8 *msg, embed_word len,
                                               Smb2WriteResp *out);
/**
 * @brief Sign an SMB2 message in place (MS-SMB2 §3.1.4.1, SMB 2.x). It sets SMB2_FLAGS_SIGNED in the
 *        Flags field and zeroes the 16-byte Signature. Then it computes HMAC-SHA256 over the whole message
 *        with the 16-byte session signing @p key. It writes the first 16 octets of the MAC into the
 *        Signature field.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param crypto_work Crypto work
 * @param key the session signing key (16 octets; the NTLMv2 session key for SMB 2.x) 16 bytes
 * @param msg the full message (header + body), modified in place; must be at least a 64-byte header
 * @param msg_len total message length. The call does not change a message shorter than the header.
 */
void protocore_smb2_sign(const embed_u8 *work, embed_u8 *crypto_work, const embed_u8 *key, embed_u8 *msg,
                         embed_word msg_len);
/**
 * @brief Verify an SMB2 message's signature (MS-SMB2 §3.1.5.1). It computes the HMAC-SHA256 over @p msg
 *        again, with the Signature field zeroed. Then it compares the first 16 octets to the received
 *        Signature in constant time. Before it returns, it puts @p msg back to its first state.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param crypto_work Crypto work
 * @param key 16 bytes
 * @param msg Msg
 * @param msg_len Msg len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_verify(const embed_u8 *work, embed_u8 *crypto_work, const embed_u8 *key, embed_u8 *msg,
                                 embed_word msg_len);
/**
 * @brief Sign an SMB2 message in place with AES-128-CMAC (MS-SMB2 §3.1.4.1, SMB 3.x). The steps are
 *        those of ::protocore_smb2_sign. It sets SMB2_FLAGS_SIGNED, zeroes the Signature and computes a MAC
 *        over the whole message with the 16-byte SMB 3.x signing @p key. But the MAC is AES-CMAC, and its
 *        full 16-octet tag is the Signature. The call does not change a @p msg shorter than a 64-byte header.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param crypto_work Crypto work
 * @param key 16 bytes
 * @param msg Msg
 * @param msg_len Msg len
 */
void protocore_smb2_sign_cmac(const embed_u8 *work, embed_u8 *crypto_work, const embed_u8 *key, embed_u8 *msg,
                              embed_word msg_len);
/**
 * @brief Verify an AES-128-CMAC-signed SMB2 message (MS-SMB2 §3.1.5.1, SMB 3.x). It computes the CMAC
 *        again with the Signature zeroed, and compares it to the received Signature in constant time.
 *        Then it puts @p msg back to its first state.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param crypto_work Crypto work
 * @param key 16 bytes
 * @param msg Msg
 * @param msg_len Msg len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_verify_cmac(const embed_u8 *work, embed_u8 *crypto_work, const embed_u8 *key, embed_u8 *msg,
                                      embed_word msg_len);
/**
 * @brief Derive the 16-byte SMB 3.x signing key from the NTLM session key .
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param session_key the 16-byte NTLM ExportedSessionKey (SessionBaseKey for NTLMv2 with no key exch) 16 bytes
 * @param dialect the negotiated DialectRevision (only 3.1.1 vs pre-3.1.1 matters here)
 * @param preauth the 64-byte final preauth-integrity hash; required iff dialect == 3.1.1, else ignored
 * @param out_key receives the 16-byte signing key 16 bytes
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_derive_signing_key(const embed_u8 *work, const embed_u8 *session_key, embed_u16 dialect,
                                             const embed_u8 *preauth, embed_u8 *out_key);
/**
 * @brief Derive the two SMB 3.x cipher keys from the NTLM session key .
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param session_key 16 bytes
 * @param dialect Dialect
 * @param preauth Preauth
 * @param key_len Key len
 * @param out_c2s client->server key (ENCRYPTS our requests); out_s2c server->client key (DECRYPTS
 * @param out_s2c Out s2c
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_smb2_derive_encryption_keys(const embed_u8 *work, const embed_u8 *session_key, embed_u16 dialect,
                                                 const embed_u8 *preauth, embed_word key_len, embed_u8 *out_c2s,
                                                 embed_u8 *out_s2c);
/**
 * @brief Encrypt one SMB2 message into a blob with a TRANSFORM_HEADER (MS-SMB2 §3.1.4.3). The blob is a
 *        52-byte header and then the ciphertext. The header holds the ProtocolId, the AEAD tag in
 *        Signature, @p nonce, OriginalMessageSize, Flags=Encrypted and @p session_id. AAD is the header
 *        from the Nonce field to its end. The codec selects the algorithm from @p cipher (AES-128/256-GCM
 *        or AES-128/256-CCM).
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param cipher one of Smb2Cipher; selects the key length and AEAD nonce length
 * @param key cipher key (protocore_smb2_cipher_key_len(cipher) bytes, i.e. the C2S key)
 * @param nonce the 16-byte Nonce field; the leading nonce-length bytes must be UNIQUE per key (caller
 * @param session_id echoed into the header; out needs >= PROTOCORE_SMB2_TRANSFORM_HDR_LEN + msg_len
 * @param msg Msg
 * @param msg_len Msg len
 * @param out Out
 * @param out_cap Out cap
 * @return total encrypted length (52 + msg_len), or 0 on a bad cipher / null pointer / insufficient @p out_cap.
 */
embed_word protocore_smb2_encrypt(const embed_u8 *work, embed_u16 cipher, const embed_u8 *key, const embed_u8 *nonce,
                                  embed_u64 session_id, const embed_u8 *msg, embed_word msg_len, embed_u8 *out,
                                  embed_word out_cap);
/**
 * @brief Decrypt a TRANSFORM_HEADER-wrapped SMB2 message (MS-SMB2 §3.1.4.4). It validates the ProtocolId,
 *        and verifies the AEAD tag in constant time before it gives out any plaintext. It selects the
 *        algorithm from @p cipher.
 * @param work PROTOCORE_SMB2_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param cipher one of Smb2Cipher; key the S2C cipher key; out needs >= OriginalMessageSize
 * @param key Key
 * @param in In
 * @param in_len In len
 * @param out the plaintext: at @p in + PROTOCORE_SMB2_TRANSFORM_HDR_LEN, or in a buffer apart from @p in
 * @param out_cap Out cap
 * @return the plaintext length, or 0 on a short/invalid header, tag mismatch, or insufficient @p out_cap.
 */
embed_word protocore_smb2_decrypt(const embed_u8 *work, embed_u16 cipher, const embed_u8 *key, const embed_u8 *in,
                                  embed_word in_len, embed_u8 *out, embed_word out_cap);

/** @brief Module namespace. */
PROTOCORE_NS Smb2Ns Smb2 PROTOCORE_UNUSED = {.transport_frame = protocore_smb2_transport_frame,
                                             .transport_len = protocore_smb2_transport_len,
                                             .build_header = protocore_smb2_build_header,
                                             .parse_header = protocore_smb2_parse_header,
                                             .build_negotiate = protocore_smb2_build_negotiate,
                                             .parse_negotiate_response = protocore_smb2_parse_negotiate_response,
                                             .build_negotiate_311 = protocore_smb2_build_negotiate_311,
                                             .parse_negotiate_contexts = protocore_smb2_parse_negotiate_contexts,
                                             .preauth_init = protocore_smb2_preauth_init,
                                             .preauth_update = protocore_smb2_preauth_update,
                                             .build_session_setup = protocore_smb2_build_session_setup,
                                             .parse_session_setup_response =
                                                 protocore_smb2_parse_session_setup_response,
                                             .build_tree_connect = protocore_smb2_build_tree_connect,
                                             .parse_tree_connect_response = protocore_smb2_parse_tree_connect_response,
                                             .build_create = protocore_smb2_build_create,
                                             .parse_create_response = protocore_smb2_parse_create_response,
                                             .build_close = protocore_smb2_build_close,
                                             .parse_close_response = protocore_smb2_parse_close_response,
                                             .build_read = protocore_smb2_build_read,
                                             .parse_read_response = protocore_smb2_parse_read_response,
                                             .build_write = protocore_smb2_build_write,
                                             .parse_write_response = protocore_smb2_parse_write_response,
                                             .sign = protocore_smb2_sign,
                                             .verify = protocore_smb2_verify,
                                             .sign_cmac = protocore_smb2_sign_cmac,
                                             .verify_cmac = protocore_smb2_verify_cmac,
                                             .derive_signing_key = protocore_smb2_derive_signing_key,
                                             .derive_encryption_keys = protocore_smb2_derive_encryption_keys,
                                             .encrypt = protocore_smb2_encrypt,
                                             .decrypt = protocore_smb2_decrypt};

EMBED_END_DECLS

#endif // PROTOCORE_SMB2_H
