// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SPNEGO_H
#define PROTOCORE_SPNEGO_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file spnego.h
 * @brief SPNEGO (RFC 4178) GSS-API wrapping of the NTLMSSP tokens for the SMB2 client
(PROTOCORE_ENABLE_SMB).
 *
 * SMB2 SESSION_SETUP carries the NTLM handshake tokens inside a SPNEGO negotiation token. This is
 * the minimal ASN.1 DER layer that a client needs:
 * - the first client token is a GSS-API InitialContextToken: `[APPLICATION 0] { SPNEGO-OID,
 * NegTokenInit [0] { mechTypes [0] { NTLM-OID }, mechToken [2] OCTET STRING(NTLMSSP NEGOTIATE) } }`;
 * - the server replies with a bare NegTokenResp `[1] { ..., responseToken [2] OCTET STRING(NTLMSSP
 * CHALLENGE) }`, from which the client extracts the CHALLENGE;
 * - the client's second token is a NegTokenResp `[1] { responseToken [2] OCTET STRING(NTLMSSP
 * AUTHENTICATE) }`.
 *
 * Pure DER, zero heap, definite-length only. The NTLM tokens come from ntlmssp.h.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_SPNEGO_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*wrap_negotiate)(const embed_u8 *, const embed_u8 *, embed_word, embed_u8 *, embed_word);
    embed_bool (*parse_response)(const embed_u8 *, const embed_u8 *, embed_word, const embed_u8 **, embed_word *);
    embed_word (*wrap_authenticate)(const embed_u8 *, const embed_u8 *, embed_word, embed_u8 *, embed_word);
} SpnegoNs;
PROTOCORE_NS_LAYOUT(SpnegoNs, wrap_negotiate, parse_response, wrap_authenticate);

/**
 * @brief Wrap an NTLMSSP NEGOTIATE token in a SPNEGO GSS-API InitialContextToken (the first
 *        SESSION_SETUP security buffer).
 * @param work PROTOCORE_SPNEGO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param ntlm Ntlm
 * @param protocore_ntlm_len Protocore ntlm len
 * @param out Out
 * @param cap Cap
 * @return the token length written to @p out, or 0 on overflow.
 */
embed_word protocore_spnego_wrap_negotiate(const embed_u8 *work, const embed_u8 *ntlm, embed_word protocore_ntlm_len,
                                           embed_u8 *out, embed_word cap);
/**
 * @brief Extract the responseToken (the NTLMSSP CHALLENGE) from a server NegTokenResp.
 * @param work PROTOCORE_SPNEGO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param blob Blob
 * @param len Len
 * @param protocore_resp_token receives a pointer INTO blob; protocore_resp_len its length
 * @param protocore_resp_len Protocore resp len
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_spnego_parse_response(const embed_u8 *work, const embed_u8 *blob, embed_word len,
                                           const embed_u8 **protocore_resp_token, embed_word *protocore_resp_len);
/**
 * @brief Wrap an NTLMSSP AUTHENTICATE token in a SPNEGO NegTokenResp (the second SESSION_SETUP
 *        security buffer).
 * @param work PROTOCORE_SPNEGO_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param ntlm Ntlm
 * @param protocore_ntlm_len Protocore ntlm len
 * @param out Out
 * @param cap Cap
 * @return the token length written to @p out, or 0 on overflow.
 */
embed_word protocore_spnego_wrap_authenticate(const embed_u8 *work, const embed_u8 *ntlm, embed_word protocore_ntlm_len,
                                              embed_u8 *out, embed_word cap);

/** @brief Module namespace. */
PROTOCORE_NS SpnegoNs Spnego PROTOCORE_UNUSED = {.wrap_negotiate = protocore_spnego_wrap_negotiate,
                                                 .parse_response = protocore_spnego_parse_response,
                                                 .wrap_authenticate = protocore_spnego_wrap_authenticate};

EMBED_END_DECLS

#endif // PROTOCORE_SPNEGO_H
