// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snp.h
 * @brief GE Fanuc SNP (Series Ninety Protocol) serial frame codec (PROTOCORE_ENABLE_SNP).
 *
 * SNP is the GE Fanuc Series 90 (90-30 / 90-70) master-slave serial protocol over RS-485. A message is
 * a BCC-checked frame delimited by control characters:
 *
 *     [SOH-or-other-control][data...][checksum]
 *
 * SNP frames the payload with an ASCII/binary control byte, a length, the data, and the Block Check
 * Code of GE Fanuc GFK-0582D p. 7-62 (seed zero; per byte, XOR then rotate the accumulator left one
 * bit). This builds/validates that frame so a device can
 * read/write registers on a Series 90 PLC. The RS-485 UART transport (and the SNP-X session setup) is
 * the remaining device step. Pure, zero heap, no stdlib, host-testable.
 */

#ifndef PROTOCORE_SNP_H
#define PROTOCORE_SNP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SNP

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief SNP control bytes (subset). */
// SNP control bytes: wire values compared/emitted. Thus integer constants in a namespacing struct.
#define SNP_ENQ 0x05 ///< enquiry / attach.
#define SNP_ACK 0x06 ///< acknowledge.
#define SNP_NAK 0x15 ///< negative acknowledge.
#define SNP_SOH 0x01 ///< start of header (a request/response frame).
#define SNP_EOT 0x04 ///< end of transmission.

/** @brief A parsed SNP frame (data points into the input). */
typedef struct
{
    embed_u8 control;
    const embed_u8 *data;
    embed_word data_len;
} SnpFrame;

/** @brief What bcc takes: bytes, len. */
typedef struct
{
    const embed_u8 *bytes;
    embed_word len;
} SnpBccArgs;

/** @brief What build takes: control, data, data_len, out, cap. */
typedef struct
{
    embed_u8 control;
    const embed_u8 *data;
    embed_word data_len;
    embed_u8 *out;
    embed_word cap;
} SnpBuildArgs;

/** @brief What parse takes: frame, len, out. */
typedef struct
{
    const embed_u8 *frame;
    embed_word len;
    SnpFrame *out;
} SnpParseArgs;

/**
 * @brief GE Fanuc SNP (Series Ninety Protocol) serial frame codec (PROTOCORE_ENABLE_SNP).
 *
 * A caller sets the members a call takes, invokes it through ::Snp with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Snp.bcc_args.bytes = ...;
 *   Snp.bcc_args.len = ...;
 *   Snp.bcc(work);
 *   // Result: Snp.value
 * @endcode
 *
 * @var SnpVars::bcc_args
 *                         what bcc takes: bytes, len
 * @var SnpVars::build_args
 *                           what build takes: control, data, data_len, out, cap
 * @var SnpVars::parse_args
 *                           what parse takes: frame, len, out
 * @var SnpVars::ok
 *                   a call's true/false outcome
 * @var SnpVars::value
 *                      the value a call reports
 * @var SnpVars::n
 *                  the frame length (2 + data_len + 1), or 0 on overflow / bad args ...
 * @var SnpNs::bcc
 *                  block Check Code over len bytes (GFK-0582D p. 7-62). Seeded at ...
 * @var SnpNs::build
 *                    build an SNP frame: [control][length][data...][BCC]. length is the ...
 * @var SnpNs::parse
 *                    validate the BCC and parse an SNP frame. true if the BCC matches ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    SnpBccArgs bcc_args;
    SnpBuildArgs build_args;
    SnpParseArgs parse_args;
    embed_bool ok;
    embed_u8 value;
    embed_word n;
} SnpVars;

/** @brief The operands and the outcome. */
extern SnpVars SnpV;

/** @brief The entries. */
typedef struct
{
    void (*const bcc)(const embed_u8 *work);
    void (*const build)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
} SnpNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SnpV, or a region of the borrow at a fixed offset.
void protocore_snp_bcc(const embed_u8 *work);
void protocore_snp_build(const embed_u8 *work);
void protocore_snp_parse(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Snp.bcc(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const SnpNs Snp __attribute__((unused)) = {
    .bcc = protocore_snp_bcc,
    .build = protocore_snp_build,
    .parse = protocore_snp_parse,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNP

#endif // PROTOCORE_SNP_H
