// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_TRANSPORT_COMP_H
#define PROTOCORE_TRANSPORT_COMP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file comp.h
 * @brief RFC 4253 sec 6.2 compression: the negotiated stream, both directions.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */

// PROTOCORE_COMP_BORROW - the bytes this module runs out of - has its value in protocore_config.h, which
// adds it to its arena. Its size and its offset are each a static_assert. Thus a feature combination
// that does not fit fails to compile, and does not overrun at run time.

/** @brief Negotiated compression algorithm, one for each direction. */
EMBED_ENUM_BYTE(SshCompAlg,
                SSH_COMP_NONE = 0,        ///< no compression
                SSH_COMP_ZLIB = 1,        ///< "zlib" (RFC 4253) - starts right after NEWKEYS
                SSH_COMP_ZLIB_DELAYED = 2 ///< "zlib@openssh.com" - starts after SSH_MSG_USERAUTH_SUCCESS
);

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*reset)(embed_u8 *, embed_u8);
    void (*set_s2c)(embed_u8 *, embed_u8, SshCompAlg);
    void (*newkeys_sent)(embed_u8 *, embed_u8);
    void (*newkeys_received)(embed_u8 *, embed_u8);
    void (*on_auth_success)(embed_u8 *, embed_u8);
    embed_bool (*s2c_active)(embed_u8 *, embed_u8);
    int (*s2c)(embed_u8 *, embed_u8, const embed_u8 *, embed_word, embed_u8 *, embed_word, embed_word *);
    void (*set_c2s)(embed_u8 *, embed_u8, SshCompAlg);
    embed_bool (*c2s_active)(embed_u8 *, embed_u8);
    int (*c2s)(embed_u8 *, embed_u8, const embed_u8 *, embed_word, embed_u8 **, embed_word *);
} CompNs;
PROTOCORE_NS_LAYOUT(CompNs, reset, set_s2c, newkeys_sent, newkeys_received, on_auth_success, s2c_active, s2c, set_c2s,
                    c2s_active, c2s);

/**
 * @brief Reset the compression state of connection i (a new connection). A re-key does NOT run it.
 * @param work PROTOCORE_COMP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i I
 */
void protocore_comp_reset(embed_u8 *work, embed_u8 i);
/**
 * @brief Record the s2c algorithm that KEXINIT selected (::SshCompAlg).
 * @param work PROTOCORE_COMP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i I
 * @param alg Alg
 */
void protocore_comp_set_s2c(embed_u8 *work, embed_u8 i, SshCompAlg alg);
/**
 * @brief SSH_MSG_NEWKEYS went out: the outbound stream starts again from an empty window.
 *
 * RFC 4253 sec 6.2 initializes the compression context after each key exchange. `zlib` starts here. `zlib@openssh.com`
 * starts here only after the login, thus at a key re-exchange. OpenSSH does the same.
 * @param work PROTOCORE_COMP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i The SSH connection.
 */
void protocore_comp_newkeys_sent(embed_u8 *work, embed_u8 i);
/**
 * @brief SSH_MSG_NEWKEYS arrived: the inbound stream starts again, by the rule of protocore_comp_newkeys_sent().
 *
 * The message itself still uses the state from before it (RFC 4253 sec 7.3).
 * @param work PROTOCORE_COMP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i The SSH connection.
 */
void protocore_comp_newkeys_received(embed_u8 *work, embed_u8 i);
/**
 * @brief SSH_MSG_USERAUTH_SUCCESS sent: start the stream if .
 * @param work PROTOCORE_COMP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i I
 */
void protocore_comp_on_auth_success(embed_u8 *work, embed_u8 i);
/**
 * @brief True once the s2c stream is active and outbound payloads must be .
 * @param work PROTOCORE_COMP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i I
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_comp_s2c_active(embed_u8 *work, embed_u8 i);
/**
 * @brief Compress one outbound payload into the zlib stream of the session.
 * @param work PROTOCORE_COMP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i I
 * @param src Src
 * @param src_len Src len
 * @param dst Dst
 * @param dst_cap Dst cap
 * @param out_len Out len
 * @return The int.
 */
int protocore_comp_s2c(embed_u8 *work, embed_u8 i, const embed_u8 *src, embed_word src_len, embed_u8 *dst,
                       embed_word dst_cap, embed_word *out_len);
/**
 * @brief Record the client-to-server algorithm negotiated in KEXINIT .
 * @param work PROTOCORE_COMP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i I
 * @param alg Alg
 */
void protocore_comp_set_c2s(embed_u8 *work, embed_u8 i, SshCompAlg alg);
/**
 * @brief True once the c2s stream is active and inbound payloads must be .
 * @param work PROTOCORE_COMP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i I
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_comp_c2s_active(embed_u8 *work, embed_u8 i);
/**
 * @brief Decompress one inbound payload from the zlib stream of the session.
 * @param work PROTOCORE_COMP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param i The SSH connection.
 * @param src The compressed payload.
 * @param src_len Its length.
 * @param text Receives the place of the payload, in the state of the connection. The next call writes over it.
 * @param text_len Receives its length, at most the 32768 octets of RFC 4253 sec 6.1.
 * @return 0, or -1 for a bad stream, a longer payload, or a stream that does not run.
 */
int protocore_comp_c2s(embed_u8 *work, embed_u8 i, const embed_u8 *src, embed_word src_len, embed_u8 **text,
                       embed_word *text_len);

/**
 * @brief The bytes every entry here runs out of: one compressor per SSH connection.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * The transport and the server both drive the same connection's streams. Thus the bytes belong to this module and not
 * to either caller. The bytes come one time from the end of the plaintext pool, which no mark and no release walks.
 * A zlib@openssh.com stream keeps its window from one packet to the next.
 *
 * @return the span.
 */
embed_u8 *protocore_ssh_comp_span(void);

/** @brief Module namespace. */
PROTOCORE_NS CompNs Comp PROTOCORE_UNUSED = {.reset = protocore_comp_reset,
                                             .set_s2c = protocore_comp_set_s2c,
                                             .newkeys_sent = protocore_comp_newkeys_sent,
                                             .newkeys_received = protocore_comp_newkeys_received,
                                             .on_auth_success = protocore_comp_on_auth_success,
                                             .s2c_active = protocore_comp_s2c_active,
                                             .s2c = protocore_comp_s2c,
                                             .set_c2s = protocore_comp_set_c2s,
                                             .c2s_active = protocore_comp_c2s_active,
                                             .c2s = protocore_comp_c2s};

EMBED_END_DECLS

#endif // PROTOCORE_TRANSPORT_COMP_H
