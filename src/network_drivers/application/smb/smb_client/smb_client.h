// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SMB_CLIENT_H
#define PROTOCORE_SMB_CLIENT_H

#include "network_drivers/application/smb/smb2/smb2.h" // the complete type a public struct below holds by value
#include "protocore_config.h"                          // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file smb_client.h
 * @brief SMB2 client dialogue engine (PROTOCORE_ENABLE_SMB) - drives the smb2 / ntlm / spnego wire
codecs through a real session to open a file on a Windows share.
 *
 * The wire codecs (smb2.h, ntlm.h, ntlmssp.h, spnego.h) build and parse messages. This module runs the exchange
 * with them. The steps are NEGOTIATE, the two rounds of the NTLMv2 SESSION_SETUP in SPNEGO, TREE_CONNECT to
 * `\\server\share`, and CREATE. The handle of the open file goes to smb_read, smb_write and smb_close. The module
 * works against a send/recv seam. Thus a host test with a scripted mock SMB2 server covers the whole exchange.
 *
 * This module adds the 4-byte length prefix of Direct TCP to each request. It reads each response until the whole
 * message is there, and takes the prefix away.
 *
 * @c work is PROTOCORE_SMB_CLIENT_BORROW bytes the CALLER took, at an address it knows. The call does not keep it
 * after it returns. This module alone sets the layout of those bytes, and this file never names it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief Result of an SMB client operation. 0 is success; each failure is a distinct code. */
EMBED_ENUM_BYTE(SmbResult, SMB_OK = 0,
                SMB_ERR_ARG = -1,      ///< a required field is null, or a text of the SmbConfig is not UTF-8
                SMB_ERR_IO = -2,       ///< a send/recv failed, timed out, or the peer closed mid-message
                SMB_ERR_PROTOCOL = -3, ///< a malformed response, or an unexpected NT status
                SMB_ERR_AUTH = -4,     ///< the server refuses the SESSION_SETUP (bad user/password/domain)
                SMB_ERR_OVERFLOW = -5, ///< a message did not fit the work buffer (PROTOCORE_SMB_BUF)
);

/**
 * @brief Transport seam: the engine moves raw bytes only through these. Thus it runs against a real
 *        socket (protocore_client) or a test mock.
 * @return send: bytes written (must equal @p len), else < 0. recv: bytes read (> 0), else <= 0 on
 *         close / error / timeout.
 */
typedef int (*SmbSendFn)(void *ctx, const embed_u8 *data, embed_word len);

typedef int (*SmbRecvFn)(void *ctx, embed_u8 *buf, embed_word cap);

/** @brief Server credentials + the file to open. Each text is UTF-8. The messages have it in UTF-16LE. */
typedef struct
{
    const char *user;         ///< account name
    const char *pass;         ///< password
    const char *domain;       ///< NTLM domain (null/empty for a local account)
    const char *workstation;  ///< client name to announce (null => none)
    const char *share;        ///< the tree path, UNC `\\server\share`
    const char *path;         ///< file name relative to the share root (e.g. `PROGRAMS\A.NC`)
    embed_u32 desired_access; ///< SMB2_FILE_GENERIC_READ and/or _WRITE
    embed_u32 disposition;    ///< SMB2_FILE_OPEN / _OPEN_IF / _OVERWRITE_IF / _CREATE
    embed_bool encrypt;       ///< request SMB 3.x transport encryption from the session on (client-forced, like
                              ///< smbclient -e): needed to reach a share whose server requires encryption, which
                              ///< rejects the unencrypted TREE_CONNECT before it can advertise the share flag.
                              ///< A server with no cipher, or a guest session, gives SMB_ERR_PROTOCOL. No
                              ///< request for the share then goes out.
    embed_u16 cipher_pref;    ///< preferred Smb2Cipher to negotiate (moved to the front of the offer); 0 = default
                              ///< order (AES-128-GCM, AES-256-GCM, AES-128-CCM, AES-256-CCM).
} SmbConfig;

/** @brief An open file on an authenticated session; the ids thread the follow-up requests. */
typedef struct
{
    embed_u64 session_id;
    embed_u32 tree_id;
    embed_u8 file_id[16];
    embed_u64 file_size;       ///< EndofFile from CREATE (the current size)
    embed_u64 next_message_id; ///< the MessageId for the next request on this handle
    embed_bool signing_active; ///< each message has a signature: SMB 3.1.1, or the server requires it; not guest/null
    Smb2SignAlgo signing_algo; ///< HMAC-SHA256 (SMB 2.x) or AES-CMAC (SMB 3.x), from the negotiated dialect
    embed_u8 signing_key[16];  ///< the session signing key when @ref signing_active (2.x: NTLMv2 key; 3.x: KDF-derived)
    embed_bool encrypt_active; ///< SMB 3.x transport encryption is in force (server session or share required it)
    embed_u16 enc_cipher;      ///< negotiated Smb2Cipher id (selects the key + nonce length) when @ref encrypt_active
    embed_u8 enc_c2s[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN]; ///< client->server cipher key (encrypts requests)
    embed_u8 enc_s2c[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN]; ///< server->client cipher key (decrypts responses)
    embed_u64 enc_nonce; ///< monotonic per-session AEAD nonce counter, persisted across read/write/close
} SmbHandle;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    SmbResult (*smb_open)(embed_u8 *, const SmbConfig *, SmbHandle *, SmbSendFn, SmbRecvFn, void *);
    SmbResult (*smb_close)(embed_u8 *, SmbHandle *, SmbSendFn, SmbRecvFn, void *);
    SmbResult (*smb_read)(embed_u8 *, SmbHandle *, embed_u64, embed_u8 *, embed_word, embed_word *, SmbSendFn,
                          SmbRecvFn, void *);
    SmbResult (*smb_write)(embed_u8 *, SmbHandle *, embed_u64, const embed_u8 *, embed_word, embed_word *, SmbSendFn,
                           SmbRecvFn, void *);
} SmbClientNs;
PROTOCORE_NS_LAYOUT(SmbClientNs, smb_open, smb_close, smb_read, smb_write);

/**
 * @brief Run NEGOTIATE -> NTLMv2 SESSION_SETUP -> TREE_CONNECT -> CREATE and .
 * @param work PROTOCORE_SMB_CLIENT_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param cfg Cfg
 * @param h H
 * @param send Send
 * @param recv Recv
 * @param ctx Ctx
 * @return The SmbResult.
 */
SmbResult protocore_smb_client_smb_open(embed_u8 *work, const SmbConfig *cfg, SmbHandle *h, SmbSendFn send,
                                        SmbRecvFn recv, void *ctx);
/**
 * @brief CLOSE the open handle (releases the server-side FileId).
 * @param work PROTOCORE_SMB_CLIENT_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param h H
 * @param send Send
 * @param recv Recv
 * @param ctx Ctx
 * @return The SmbResult.
 */
SmbResult protocore_smb_client_smb_close(embed_u8 *work, SmbHandle *h, SmbSendFn send, SmbRecvFn recv, void *ctx);
/**
 * @brief Read up to cap bytes from offset of the open handle, with as many READ commands as that takes.
 * @param work PROTOCORE_SMB_CLIENT_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param h H
 * @param offset Offset
 * @param out Out
 * @param cap Cap
 * @param out_len receives the number of bytes actually read (may be < cap at EOF)
 * @param send Send
 * @param recv Recv
 * @param ctx Ctx
 * @return The SmbResult.
 */
SmbResult protocore_smb_client_smb_read(embed_u8 *work, SmbHandle *h, embed_u64 offset, embed_u8 *out, embed_word cap,
                                        embed_word *out_len, SmbSendFn send, SmbRecvFn recv, void *ctx);
/**
 * @brief Write len bytes at offset of the open handle, with as many WRITE commands as that takes.
 * @param work PROTOCORE_SMB_CLIENT_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param h H
 * @param offset Offset
 * @param data Data
 * @param len Len
 * @param written receives the number of bytes written (equals len on success)
 * @param send Send
 * @param recv Recv
 * @param ctx Ctx
 * @return The SmbResult.
 */
SmbResult protocore_smb_client_smb_write(embed_u8 *work, SmbHandle *h, embed_u64 offset, const embed_u8 *data,
                                         embed_word len, embed_word *written, SmbSendFn send, SmbRecvFn recv,
                                         void *ctx);

/**
 * @brief Transport seam: the engine moves raw bytes only through these. Thus it runs against a real
 *        socket (protocore_client) or a test mock.
 * @return send: bytes written (must equal @p len), else < 0. recv: bytes read (> 0), else <= 0 on
 *         close / error / timeout.
 */
typedef int (*SmbSendFn)(void *ctx, const embed_u8 *data, embed_word len);
/**
 * @brief The PROTOCORE_SMB_CLIENT_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_smb_client_span(void);

/** @brief Module namespace. */
PROTOCORE_NS SmbClientNs SmbClient PROTOCORE_UNUSED = {.smb_open = protocore_smb_client_smb_open,
                                                       .smb_close = protocore_smb_client_smb_close,
                                                       .smb_read = protocore_smb_client_smb_read,
                                                       .smb_write = protocore_smb_client_smb_write};

EMBED_END_DECLS

#endif // PROTOCORE_SMB_CLIENT_H
