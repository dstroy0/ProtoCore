// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file profibus.h
 * @brief PROFIBUS-DP FDL telegram codec (PROTOCORE_ENABLE_PROFIBUS).
 *
 * PROFIBUS-DP is the Siemens RS-485 master/slave fieldbus (the DP-V0 cyclic I/O exchange). Its FDL data
 * link uses fixed telegram formats delimited by a start byte (SD):
 *
 *  - **SD1 (0x10)**: no data - `SD1 DA SA FC FCS ED` (a request/status telegram).
 *  - **SD2 (0x68)**: variable data - `SD2 LE LEr SD2 DA SA FC [data...] FCS ED`, where LE = length of
 *    (DA + SA + FC + data), repeated as LEr for redundancy.
 *  - **SD3 (0xA2)**: fixed 8 data bytes (not built here).
 *
 * DA = destination, SA = source, FC = frame control. The FCS is the arithmetic sum (mod 256) of DA + SA
 * + FC + data. ED (end delimiter) is 0x16. This builds/validates the SD1 and SD2 telegrams a DP master
 * exchanges with slaves. The RS-485 UART timing + the DP-V0 state machine are the device step. Pure,
 * zero heap, no stdlib, host-testable.
 */

#ifndef PROTOCORE_PROFIBUS_H
#define PROTOCORE_PROFIBUS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_PROFIBUS

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

// PROFIBUS telegram delimiters + Frame Control values.
#define PB_SD1 0x10 ///< start delimiter: no data.
#define PB_SD2 0x68 ///< start delimiter: variable data.
#define PB_SD3 0xA2 ///< start delimiter: fixed 8 data.
#define PB_SD4 0xDC ///< token telegram.
#define PB_ED 0x16  ///< end delimiter.

// Frame Control (FC) common values.
#define PB_FC_REQUEST_FDL_STATUS 0x49 ///< request FDL status: function code 9, request frame, FCB 0, FCV 0.
#define PB_FC_SRD_LOW 0x6C            ///< Send and Request Data low: function code 12, request frame, FCB 1, FCV 0.
#define PB_FC_SRD_HIGH 0x7D           ///< Send and Request Data high: function code 13, request frame, FCB 1, FCV 1.

/** @brief A parsed PROFIBUS telegram (data points into the input, null for SD1). */
typedef struct
{
    embed_u8 sd; ///< the start delimiter (PB_SD1 / PB_SD2 / PB_SD3).
    embed_u8 da;
    embed_u8 sa;
    embed_u8 fc;
    const embed_u8 *data;
    embed_word data_len;
} PbTelegram;

/** @brief What fcs takes: bytes, len. */
typedef struct
{
    const embed_u8 *bytes;
    embed_word len;
} ProfibusFcsArgs;

/** @brief What build_sd1 takes: da, sa, fc, out, cap. */
typedef struct
{
    embed_u8 da;
    embed_u8 sa;
    embed_u8 fc;
    embed_u8 *out;
    embed_word cap;
} ProfibusBuildSd1Args;

/** @brief What build_sd2 takes: da, sa, fc, data, data_len, out, cap. */
typedef struct
{
    embed_u8 da;
    embed_u8 sa;
    embed_u8 fc;
    const embed_u8 *data; ///< the data unit
    embed_word data_len;  ///< 1..246 (the DP process data); SD1 carries a telegram with no data field
    embed_u8 *out;
    embed_word cap;
} ProfibusBuildSd2Args;

/** @brief What build_sd3 takes: da, sa, fc, data, out, cap. */
typedef struct
{
    embed_u8 da;
    embed_u8 sa;
    embed_u8 fc;
    const embed_u8 *data;
    embed_u8 *out;
    embed_word cap;
} ProfibusBuildSd3Args;

/** @brief What parse takes: frame, len, out. */
typedef struct
{
    const embed_u8 *frame;
    embed_word len;
    PbTelegram *out;
} ProfibusParseArgs;

/**
 * @brief PROFIBUS-DP FDL telegram codec (PROTOCORE_ENABLE_PROFIBUS).
 *
 * A caller sets the members a call takes, invokes it through ::Profibus with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Profibus.fcs_args.bytes = ...;
 *   Profibus.fcs_args.len = ...;
 *   Profibus.fcs(work);
 *   // Result: Profibus.value
 * @endcode
 *
 * @var ProfibusVars::fcs_args
 *                              what fcs takes: bytes, len
 * @var ProfibusVars::build_sd1_args
 *                                    what build_sd1 takes: da, sa, fc, out, cap
 * @var ProfibusVars::build_sd2_args
 *                                    what build_sd2 takes: da, sa, fc, data, data_len, out, cap
 * @var ProfibusVars::build_sd3_args
 *                                    what build_sd3 takes: da, sa, fc, data, out, cap
 * @var ProfibusVars::parse_args
 *                                what parse takes: frame, len, out
 * @var ProfibusVars::ok
 *                        a call's true/false outcome
 * @var ProfibusVars::value
 *                           the value a call reports
 * @var ProfibusVars::n
 *                       the telegram length (6 + 3 + data_len... = 9 + data_len), or 0 on ...
 * @var ProfibusNs::fcs
 *                       PROFIBUS FCS: arithmetic sum (mod 256) of len bytes (DA + SA + FC + ...
 * @var ProfibusNs::build_sd1
 *                             build an SD1 (no-data) telegram: SD1 DA SA FC FCS ED. 6, or 0 on ...
 * @var ProfibusNs::build_sd2
 *                             build an SD2 (variable-data) telegram: SD2 LE LEr SD2 DA SA FC data ...
 * @var ProfibusNs::build_sd3
 *                             build an SD3 (fixed 8-octet data) telegram: SD3 DA SA FC data[8] ...
 * @var ProfibusNs::parse
 *                         validate + parse an SD1 / SD2 / SD3 telegram (FCS + ED checked). ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    ProfibusFcsArgs fcs_args;
    ProfibusBuildSd1Args build_sd1_args;
    ProfibusBuildSd2Args build_sd2_args;
    ProfibusBuildSd3Args build_sd3_args;
    ProfibusParseArgs parse_args;
    embed_bool ok;
    embed_u8 value;
    embed_word n;
} ProfibusVars;

/** @brief The operands and the outcome. */
extern ProfibusVars ProfibusV;

/** @brief The entries. */
typedef struct
{
    void (*const fcs)(const embed_u8 *work);
    void (*const build_sd1)(const embed_u8 *work);
    void (*const build_sd2)(const embed_u8 *work);
    void (*const build_sd3)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
} ProfibusNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ProfibusV, or a region of the borrow at a fixed offset.
void protocore_profibus_fcs(const embed_u8 *work);
void protocore_profibus_build_sd1(const embed_u8 *work);
void protocore_profibus_build_sd2(const embed_u8 *work);
void protocore_profibus_build_sd3(const embed_u8 *work);
void protocore_profibus_parse(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Profibus.fcs(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const ProfibusNs Profibus __attribute__((unused)) = {
    .fcs = protocore_profibus_fcs,
    .build_sd1 = protocore_profibus_build_sd1,
    .build_sd2 = protocore_profibus_build_sd2,
    .build_sd3 = protocore_profibus_build_sd3,
    .parse = protocore_profibus_parse,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PROFIBUS

#endif // PROTOCORE_PROFIBUS_H
