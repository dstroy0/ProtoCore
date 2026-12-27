// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_TLS13_RPK_H
#define PROTOCORE_TLS13_RPK_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file tls13_rpk.h
 * @brief The RFC 7250 RawPublicKey credential a TLS 1.3 Certificate message carries.
 *
 * A RawPublicKey Certificate carries a bare DER SubjectPublicKeyInfo where an X.509 chain would go
 * (RFC 7250 sec 3). This module is that credential: the Ed25519 SubjectPublicKeyInfo of RFC 8410
 * sec 4 in both directions, and the Certificate message built over it. The messages themselves,
 * the server_certificate_type extension that selects this credential, and the handshake that
 * negotiates it are tls13_msg's.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_TLS13_RPK_BORROW - the bytes this module runs out of - has its value in protocore_config.h, which
// adds it to its arena. Its size and its offset are each a static_assert. Thus a feature combination
// that does not fit fails to compile, and does not overrun at run time.

#define PROTOCORE_TLS13_ED25519_SPKI_LEN 44 ///< DER SubjectPublicKeyInfo for an Ed25519 key (RFC 8410 sec 4)

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*ed25519_spki)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *);
    embed_bool (*ed25519_from_spki)(const embed_u8 *, const embed_u8 *, embed_word, const embed_u8 **);
    embed_word (*build_certificate)(const embed_u8 *, embed_u8 *, embed_word, const embed_u8 *);
} Tls13RpkNs;
PROTOCORE_NS_LAYOUT(Tls13RpkNs, ed25519_spki, ed25519_from_spki, build_certificate);

/**
 * @brief Write the 44-byte DER SubjectPublicKeyInfo for the Ed25519 key pub .
 * @param work PROTOCORE_TLS13_RPK_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param pub 32 bytes
 * @return The embed_word.
 */
embed_word protocore_tls13_rpk_ed25519_spki(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u8 *pub);
/**
 * @brief The 32-byte Ed25519 key inside a DER SubjectPublicKeyInfo (RFC 8410 .
 * @param work PROTOCORE_TLS13_RPK_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param spki Spki
 * @param len Len
 * @param pub Pub
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_tls13_rpk_ed25519_from_spki(const embed_u8 *work, const embed_u8 *spki, embed_word len,
                                                 const embed_u8 **pub);
/**
 * @brief Build a Certificate message (RFC 8446 sec 4.4.2) with an RFC 7250 RawPublicKey entry.
 * @param work PROTOCORE_TLS13_RPK_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out Out
 * @param cap Cap
 * @param ed25519_pub 32 bytes
 * @return The embed_word.
 */
embed_word protocore_tls13_rpk_build_certificate(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                 const embed_u8 *ed25519_pub);

/** @brief Module namespace. */
PROTOCORE_NS Tls13RpkNs Tls13Rpk PROTOCORE_UNUSED = {.ed25519_spki = protocore_tls13_rpk_ed25519_spki,
                                                     .ed25519_from_spki = protocore_tls13_rpk_ed25519_from_spki,
                                                     .build_certificate = protocore_tls13_rpk_build_certificate};

EMBED_END_DECLS

#endif // PROTOCORE_TLS13_RPK_H
