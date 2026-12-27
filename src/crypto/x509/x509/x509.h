// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file x509.h
 * @brief RFC 5280 certificates in the DER of the caller (PROTOCORE_ENABLE_X509).
 *
 * A parse gives a view. Each field is a pointer into the bytes of the caller, and a length. Thus a
 * certificate costs only the struct below, and the encoding must stay longer than the view.
 *
 * The view has the bytes of the TBSCertificate too, because the signature covers them (sec 4.1.1.2).
 * A verifier hashes these octets with no change.
 *
 * This module reads and matches. It verifies nothing. A signature needs the key algorithms, and a
 * chain needs a trust anchor and a clock. The algorithm identifiers and @ref X509Cert are in
 * crypto/x509/x509_types. A build that authenticates by raw public key needs those types, and it
 * does not need this parser.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_X509_H
#define PROTOCORE_X509_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_X509

#include "crypto/x509/x509_types/x509_types.h" // X509Cert: what a parse fills in

EMBED_BEGIN_DECLS

/** @brief The encoding a parse reads. */
typedef struct
{
    const embed_u8 *der; ///< one Certificate, DER
    embed_word len;      ///< how many octets
} X509ParseArgs;

/** @brief What a name match judges: the presented certificate, and the name or the address asked for. */
typedef struct
{
    const X509Cert *cert; ///< the certificate presented
    const char *host;     ///< the name the caller asked for, NUL terminated
    embed_word host_len;  ///< its length, or 0 to measure it
    /// The octets of the IP address that the caller asked for, or EMBED_NULL when it asked for @c host.
    const embed_u8 *address;
    embed_word address_len; ///< 4 for IPv4, and 16 for IPv6
} X509MatchArgs;

/**
 * @brief Certificates: read one, and judge whether it speaks for a name.
 *
 * A caller sets the members a call takes, invokes it through ::X509, and reads the outcome off the
 * same handle.
 *
 * @var X509Vars::parse_args
 *                            the encoding a parse reads
 * @var X509Vars::match_args
 *                            the certificate and the name a match judges
 * @var X509Vars::cert
 *                            what a parse found
 * @var X509Vars::ok
 *                            a call's true/false outcome
 * @var X509Ns::parse
 *                          read one Certificate (sec 4.1). Refuses anything it cannot represent
 *                          and not reporting a partial view. A critical extension that it does
 *                          not know, and an extension that comes twice, end the parse (sec 4.2)
 * @var X509Ns::name_match
 *                          whether the certificate speaks for @c match_args.host, by RFC 9525
 *                          sec 6: the subjectAltName dNSName entries only, never the subject
 *                          common name. With @c match_args.address set, whether it speaks for that
 *                          address: the iPAddress entries only (RFC 9110 sec 4.3.5)
 *
 * No storage member: a parse works in the caller's encoding and reports on this handle.
 */
typedef struct
{
    X509ParseArgs parse_args;
    X509MatchArgs match_args;
    X509Cert cert;
    embed_bool ok;
} X509Vars;

/** @brief The operands and the outcome. */
extern X509Vars X509V;

/** @brief The entries. */
typedef struct
{
    void (*const parse)(const embed_u8 *work);
    void (*const name_match)(const embed_u8 *work);
} X509Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in X509V, or a region of the borrow at a fixed offset.
void protocore_x509_parse(const embed_u8 *work);
void protocore_x509_name_match(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `X509.parse(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const X509Ns X509 __attribute__((unused)) = {
    .parse = protocore_x509_parse,
    .name_match = protocore_x509_name_match,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_X509

#endif // PROTOCORE_X509_H
