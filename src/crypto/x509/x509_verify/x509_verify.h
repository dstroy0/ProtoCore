// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file x509_verify.h
 * @brief Is this certificate signed by that one, and may that one sign it at all.
 *
 * RFC 5280 sec 6.1.3 (a): a certificate is checked against a working public key, a working issuer
 * name and the current time. This is that check for one link of a chain - the leaf against its
 * issuer - and the per-certificate conditions sec 6.1.4 (k), (l) and (n) put on an issuer before it
 * is allowed to have signed anything.
 *
 * Every check is separate and each reports its own verdict. Thus a caller that fails one knows which.
 * A link that passes ::X509VerifyNs::link has been checked on all of them; the individual entries
 * exist because a chain walk needs them at different points and a test needs them apart.
 *
 * The signature covers the TBSCertificate's own octets (sec 4.1.1.2), which ::X509Cert::tbs carries
 * unmodified. Thus nothing is re-encoded on the way to the verifier.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_X509_VERIFY_H
#define PROTOCORE_X509_VERIFY_H

#include "crypto/x509/x509_types/x509_types.h" // X509Cert: what a check is given

EMBED_BEGIN_DECLS

/** @brief Why a link was refused. A caller that only needs yes or no reads ::X509VerifyNs::ok. */
EMBED_ENUM_BYTE(protocore_x509_status,
                PROTOCORE_X509_OK = 0,              ///< the link holds
                PROTOCORE_X509_ERR_ARGS,            ///< a certificate was not supplied
                PROTOCORE_X509_ERR_ISSUER_NAME,     ///< sec 6.1.3 (a)(4): the issuer name is not the subject above it
                PROTOCORE_X509_ERR_NOT_YET_VALID,   ///< sec 6.1.3 (a)(2): the current time is before notBefore
                PROTOCORE_X509_ERR_EXPIRED,         ///< sec 6.1.3 (a)(2): the current time is after notAfter
                PROTOCORE_X509_ERR_NOT_A_CA,        ///< sec 6.1.4 (k): the issuer has no basicConstraints cA TRUE
                PROTOCORE_X509_ERR_NO_CERT_SIGN,    ///< sec 6.1.4 (n): the issuer's keyUsage omits keyCertSign
                PROTOCORE_X509_ERR_PATH_LEN,        ///< sec 6.1.4 (m): pathLenConstraint does not reach this far
                PROTOCORE_X509_ERR_ALG_UNSUPPORTED, ///< an algorithm this build does not verify
                PROTOCORE_X509_ERR_KEY_MALFORMED,   ///< the issuer's public key did not decode
                PROTOCORE_X509_ERR_SIG_MALFORMED,   ///< the signature did not decode
                PROTOCORE_X509_ERR_BAD_SIGNATURE,   ///< it decoded, and it does not verify
                PROTOCORE_X509_ERR_NO_DIGITAL_SIGNATURE, ///< RFC 8446 sec 4.4.2.2: keyUsage does not let the key sign
                PROTOCORE_X509_ERR_PURPOSE,              ///< sec 4.2.1.12: extKeyUsage does not have serverAuth
);

/** @brief What a signature check is given: the certificate, and the one whose key signed it. */
typedef struct
{
    const X509Cert *cert;   ///< the certificate being checked
    const X509Cert *issuer; ///< the certificate whose subjectPublicKey signed it
} X509LinkArgs;

/** @brief What a time check is given. */
typedef struct
{
    const X509Cert *cert; ///< the certificate being checked
    embed_u64 now;        ///< seconds since the POSIX epoch
} X509TimeArgs;

/** @brief What an issuer check is given: the candidate, and how far down the chain it sits. */
typedef struct
{
    const X509Cert *issuer; ///< the candidate issuer
    embed_u32 depth;        ///< certificates below it in the path, 0 for the one that signs a leaf
} X509IssuerArgs;

/** @brief What a message check is given: whose key verifies it, and the bytes it covers. */
typedef struct
{
    const X509Cert *signer;     ///< the certificate whose subjectPublicKey verifies
    protocore_x509_sig_alg alg; ///< the scheme the signature is in
    const embed_u8 *msg;        ///< the bytes signed
    embed_word msg_len;         ///< how many
    const embed_u8 *sig;        ///< the signature over them
    embed_word sig_len;         ///< its length
} X509MessageArgs;

/**
 * @brief One link of a certification path.
 *
 * A caller sets the members a call takes, invokes it through ::X509Verify, and reads the outcome
 * off the same handle.
 *
 * @var X509VerifyVars::link_args
 *                                   the certificate and its issuer
 * @var X509VerifyVars::time_args
 *                                   the certificate and the current time
 * @var X509VerifyVars::issuer_args
 *                                   the candidate issuer and its depth
 * @var X509VerifyVars::message_args
 *                                   whose key verifies a message, and the bytes it covers
 * @var X509VerifyVars::ok
 *                                   a call's true/false outcome
 * @var X509VerifyVars::status
 *                                   why, when it is false
 * @var X509VerifyNs::signature
 *                                 the signature over the TBS verifies under the issuer's key
 * @var X509VerifyNs::validity
 *                                 the current time is inside the certificate's validity period
 * @var X509VerifyNs::may_sign
 *                                 the issuer is allowed to have signed anything at this depth
 * @var X509VerifyNs::link
 *                                 all three, and the issuer-name match: one whole link
 * @var X509VerifyNs::message
 *                                 a signature over arbitrary bytes verifies under a certificate's
 *                                 key, which is what a TLS CertificateVerify is (RFC 8446 sec 4.4.3)
 *
 * @var X509VerifyNs::tls_server
 *                                 the certificate of @c link_args.cert is for a TLS server: its keyUsage has
 *                                 digitalSignature, and its extKeyUsage has serverAuth or any purpose. An
 *                                 extension that is absent sets no limit
 *
 * No storage member: the caller hands in the bytes a signature check needs.
 */
typedef struct
{
    X509LinkArgs link_args;
    X509TimeArgs time_args;
    X509IssuerArgs issuer_args;
    X509MessageArgs message_args;
    embed_bool ok;
    protocore_x509_status status;
} X509VerifyVars;

/** @brief The operands and the outcome. */
extern X509VerifyVars X509VerifyV;

/** @brief The entries. */
typedef struct
{
    void (*const signature)(embed_u8 *work);
    void (*const validity)(const embed_u8 *work);
    void (*const may_sign)(const embed_u8 *work);
    void (*const link)(embed_u8 *work);
    void (*const message)(embed_u8 *work);
    void (*const tls_server)(const embed_u8 *work);
} X509VerifyNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in X509VerifyV, or a region of the borrow at a fixed offset.
void protocore_x509_verify_signature(embed_u8 *work);
void protocore_x509_verify_validity(const embed_u8 *work);
void protocore_x509_verify_may_sign(const embed_u8 *work);
void protocore_x509_verify_link(embed_u8 *work);
void protocore_x509_verify_message(embed_u8 *work);
void protocore_x509_verify_tls_server(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `X509Verify.signature(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const X509VerifyNs X509Verify __attribute__((unused)) = {
    .signature = protocore_x509_verify_signature,
    .validity = protocore_x509_verify_validity,
    .may_sign = protocore_x509_verify_may_sign,
    .link = protocore_x509_verify_link,
    .message = protocore_x509_verify_message,
    .tls_server = protocore_x509_verify_tls_server,
};

/**
 * @brief The PROTOCORE_X509_VERIFY_BORROW bytes a signature check runs out of.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * RSA is what sizes it - a 2048-bit verification works over the modulus.
 *
 * @return the span.
 */
embed_u8 *protocore_x509_verify_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_X509_VERIFY_H
