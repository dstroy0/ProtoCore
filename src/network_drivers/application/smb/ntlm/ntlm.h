// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_NTLM_H
#define PROTOCORE_NTLM_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file ntlm.h
 * @brief NTLMv2 response computation (MS-NLMP §3.3.2) for the SMB2 client (PROTOCORE_ENABLE_SMB).
 *
 * The module takes the password of the user and the CHALLENGE of the server. It computes the NtChallengeResponse and
 * the session base key of the SESSION_SETUP. The suite test_ntlm has the worked example of MS-NLMP sec 4.2.
 *
 * @code
 * NThash              = MD4(UTF-16LE(password))
 * NTOWFv2             = HMAC-MD5(NThash, UTF-16LE(Uppercase(user) + domain))
 * temp                = 0x01 0x01 Z(6) Time(8) ClientChallenge(8) Z(4) TargetInfo Z(4)
 * NTProofStr          = HMAC-MD5(NTOWFv2, ServerChallenge(8) + temp)
 * NtChallengeResponse = NTProofStr(16) + temp
 * SessionBaseKey      = HMAC-MD5(NTOWFv2, NTProofStr)
 * @endcode
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*nt_hash)(const embed_u8 *, const char *, embed_u8 *);
    embed_bool (*ntowfv2)(const embed_u8 *, const embed_u8 *, const char *, const char *, embed_u8 *);
    embed_word (*v2_response)(const embed_u8 *, const embed_u8 *, const embed_u8 *, const embed_u8 *, const embed_u8 *,
                              const embed_u8 *, embed_word, embed_u8 *, embed_word, embed_u8 *);
    embed_word (*set_mic_flag)(const embed_u8 *, const embed_u8 *, embed_word, embed_u8 *, embed_word);
    void (*mic)(const embed_u8 *, const embed_u8 *, const embed_u8 *, embed_word, const embed_u8 *, embed_word,
                const embed_u8 *, embed_word, embed_u8 *);
} NtlmNs;
PROTOCORE_NS_LAYOUT(NtlmNs, nt_hash, ntowfv2, v2_response, set_mic_flag, mic);

/**
 * @brief The NT hash: MD4 of the password in UTF-16LE (MS-NLMP sec 3.3.1).
 * @param work PROTOCORE_NTLM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param password the password in UTF-8
 * @param nt_hash 16 bytes
 * @return EMBED_TRUE with the hash at @p nt_hash. EMBED_FALSE, with no octet written, for a password that is not UTF-8
 *         and for a full secure pool. The UTF-16LE form has PROTOCORE_NTLM_TEXT_MAX octets at most.
 */
embed_bool protocore_ntlm_nt_hash(const embed_u8 *work, const char *password, embed_u8 *nt_hash);
/**
 * @brief NTOWFv2 = HMAC-MD5(NThash, UTF-16LE(Uppercase(user) + domain)).
 * @param work PROTOCORE_NTLM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param nt_hash 16 bytes
 * @param user the account name in UTF-8. The call takes its capital letters, as Utf8.to_utf16le gives them.
 * @param domain the domain in UTF-8, with its letters as they are
 * @param owf 16 bytes
 * @return EMBED_TRUE with the key at @p owf. EMBED_FALSE, with no octet written, for a name that is not UTF-8 and for a
 *         full secure pool. The UTF-16LE form of the two names has PROTOCORE_NTLM_TEXT_MAX octets at most.
 */
embed_bool protocore_ntlm_ntowfv2(const embed_u8 *work, const embed_u8 *nt_hash, const char *user, const char *domain,
                                  embed_u8 *owf);
/**
 * @brief Compute the NTLMv2 NtChallengeResponse (NTProofStr + temp) and the session base key.
 * @param work PROTOCORE_NTLM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param owf NTOWFv2 (from protocore_ntlm_ntowfv2) 16 bytes
 * @param server_challenge the 8-byte challenge from the server's CHALLENGE_MESSAGE 8 bytes
 * @param client_challenge the 8-byte client-generated challenge 8 bytes
 * @param timestamp the 8-byte little-endian FILETIME (may be zero) 8 bytes
 * @param target_info the AV_PAIR blob from the CHALLENGE_MESSAGE
 * @param ti_len Ti len
 * @param out Out
 * @param out_cap Out cap
 * @param session_key receives the 16-byte SessionBaseKey (may be null) 16 bytes
 * @return the NtChallengeResponse length written to @p out (48 + @p ti_len), or 0 on overflow.
 */
embed_word protocore_ntlm_v2_response(const embed_u8 *work, const embed_u8 *owf, const embed_u8 *server_challenge,
                                      const embed_u8 *client_challenge, const embed_u8 *timestamp,
                                      const embed_u8 *target_info, embed_word ti_len, embed_u8 *out, embed_word out_cap,
                                      embed_u8 *session_key);
/**
 * @brief Copy the CHALLENGE target-info AV_PAIR list into out, and set bit 0x2 (MIC provided) of its MsvAvFlags pair.
 * @param work PROTOCORE_NTLM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param target_info Target info
 * @param ti_len Ti len
 * @param out Out
 * @param out_cap Out cap
 * @return the new target-info length in @p out: @p ti_len, or @p ti_len + 8 when the call adds the pair.
 *         0 on a null pointer, an overflow, a pair that ends past the list, or an MsvAvFlags pair that does not have
 *         four octets (MS-NLMP sec 2.2.2.1).
 */
embed_word protocore_ntlm_set_mic_flag(const embed_u8 *work, const embed_u8 *target_info, embed_word ti_len,
                                       embed_u8 *out, embed_word out_cap);
/**
 * @brief The NTLMSSP AUTHENTICATE MIC (MS-NLMP §3.1.5.1.2): HMAC-MD5 over the concatenation of the
 *        three NTLM messages. The key is the ExportedSessionKey. With no key exchange, that is the NTLMv2
 *        SessionBaseKey.
 * @param work PROTOCORE_NTLM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param session_key 16 bytes
 * @param neg Neg
 * @param neg_len Neg len
 * @param chal Chal
 * @param chal_len Chal len
 * @param auth Auth
 * @param auth_len Auth len
 * @param out 16 bytes
 */
void protocore_ntlm_mic(const embed_u8 *work, const embed_u8 *session_key, const embed_u8 *neg, embed_word neg_len,
                        const embed_u8 *chal, embed_word chal_len, const embed_u8 *auth, embed_word auth_len,
                        embed_u8 *out);

/** @brief Module namespace. */
PROTOCORE_NS NtlmNs Ntlm PROTOCORE_UNUSED = {.nt_hash = protocore_ntlm_nt_hash,
                                             .ntowfv2 = protocore_ntlm_ntowfv2,
                                             .v2_response = protocore_ntlm_v2_response,
                                             .set_mic_flag = protocore_ntlm_set_mic_flag,
                                             .mic = protocore_ntlm_mic};

EMBED_END_DECLS

#endif // PROTOCORE_NTLM_H
