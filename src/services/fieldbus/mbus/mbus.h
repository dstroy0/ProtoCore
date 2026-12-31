// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mbus.h
 * @brief Wired M-Bus (Meter-Bus, EN 13757-2/-3) frame codec (PROTOCORE_ENABLE_MBUS).
 *
 * A pure, zero-heap builder + parser for the M-Bus link-layer frames used by utility meters
 * (water / gas / heat / electricity), plus a walker for the EN 13757-3 variable-data records
 * (DIF / VIF). M-Bus has three frame formats:
 * @code
 *   single char : E5                                                  (ACK)
 *   short frame : 10 C A CS 16
 *   long frame  : 68 L L 68 C A CI [user data] CS 16   (L = 3 + data; CS = sum(C..data) mod 256)
 * @endcode
 * The control frame is just a long frame with no user data (L = 3). The checksum is the
 * 8-bit sum of every octet from C through the end of the user data.
 *
 * The wired bus is a powered two-wire pair: the ESP32 talks to it over a UART through an
 * M-Bus level converter (e.g. a TSS721-based master module). This codec is the framing +
 * record layer, including decoding a record's raw value (integer / BCD / real) into a number and its VIF
 * into a physical unit + decimal exponent; the UART transport is the application's. Bridge meters onto
 * Wi-Fi by polling REQ_UD2 and publishing the decoded records.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_MBUS_H
#define PROTOCORE_MBUS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_MBUS

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

#define MBUS_START_SHORT 0x10u ///< short-frame start octet
#define MBUS_START_LONG 0x68u  ///< long / control-frame start octet
#define MBUS_STOP 0x16u        ///< frame stop octet
#define MBUS_ACK 0xE5u         ///< single-character acknowledge

// Common control-field (C) values.
#define MBUS_C_SND_NKE 0x40u ///< initialize slave (link reset)
#define MBUS_C_REQ_UD2 0x5Bu ///< request class-2 user data (FCB=0); 0x7B with FCB=1
#define MBUS_C_REQ_UD1 0x5Au ///< request class-1 user data
#define MBUS_C_SND_UD 0x53u  ///< send user data to slave (FCB=0); 0x73 with FCB=1
#define MBUS_C_RSP_UD 0x08u  ///< response with user data (+ ACD/DFC bits)

// Common control-information (CI) values.
#define MBUS_CI_DATA_SEND 0x51u    ///< data send (master -> slave)
#define MBUS_CI_SELECT 0x52u       ///< selection of slaves
#define MBUS_CI_RSP_VARIABLE 0x72u ///< variable data response, long header (LSB first)
#define MBUS_CI_RSP_FIXED 0x73u    ///< fixed data response

#define MBUS_MAX_DATA 252u ///< max user-data octets (L is one octet; 255 - 3)

#define PROTOCORE_MBUS_DIF_MANUFACTURER 0x0Fu ///< the DIF of the manufacturer data, which ends the telegram
#define PROTOCORE_MBUS_DIF_MORE_FOLLOW 0x1Fu  ///< the same, and the next telegram has more records
#define MBUS_VAR_HEADER_LEN 12u ///< octets of the fixed header preceding the records in a CI=0x72 response

// Common medium / device-type codes (EN 13757-3 §6.4).
#define MBUS_MEDIUM_OTHER 0x00u
#define MBUS_MEDIUM_OIL 0x01u
#define MBUS_MEDIUM_ELECTRICITY 0x02u
#define MBUS_MEDIUM_GAS 0x03u
#define MBUS_MEDIUM_HEAT_OUTLET 0x04u
#define MBUS_MEDIUM_STEAM 0x05u
#define MBUS_MEDIUM_WARM_WATER 0x06u
#define MBUS_MEDIUM_WATER 0x07u
#define MBUS_MEDIUM_HEAT_COST 0x08u
#define MBUS_MEDIUM_HEAT_INLET 0x0Cu
#define MBUS_MEDIUM_HEAT_COOLING 0x0Du
#define MBUS_MEDIUM_COLD_WATER 0x16u

/** @brief M-Bus frame kinds. */
EMBED_ENUM_BYTE(MbusFrameType, MBUS_FRAME_NONE = 0,
                MBUS_FRAME_ACK,   ///< single 0xE5
                MBUS_FRAME_SHORT, ///< 10 C A CS 16
                MBUS_FRAME_LONG,  ///< 68 L L 68 C A CI ... CS 16 (control frame = long with no data)
);

/** @brief A parsed M-Bus frame (data points into the caller's buffer). */
typedef struct
{
    MbusFrameType type;
    embed_u8 c;           ///< control field (short / long)
    embed_u8 a;           ///< address field (short / long)
    embed_u8 ci;          ///< control-information field (long only)
    const embed_u8 *data; ///< user data (long only), or nullptr
    embed_u8 data_len;    ///< user-data length (long only)
} MbusFrame;

EMBED_ENUM_BYTE(MbusDifCoding,
                MBUS_DIF_NONE = 0x0,     ///< no data
                MBUS_DIF_INT8 = 0x1,     ///< 8-bit integer
                MBUS_DIF_INT16 = 0x2,    ///< 16-bit integer
                MBUS_DIF_INT24 = 0x3,    ///< 24-bit integer
                MBUS_DIF_INT32 = 0x4,    ///< 32-bit integer
                MBUS_DIF_REAL32 = 0x5,   ///< 32-bit IEEE-754 real
                MBUS_DIF_INT48 = 0x6,    ///< 48-bit integer
                MBUS_DIF_INT64 = 0x7,    ///< 64-bit integer
                MBUS_DIF_READOUT = 0x8,  ///< selection for readout (no data)
                MBUS_DIF_BCD2 = 0x9,     ///< 2-digit BCD (1 octet)
                MBUS_DIF_BCD4 = 0xA,     ///< 4-digit BCD (2 octets)
                MBUS_DIF_BCD6 = 0xB,     ///< 6-digit BCD (3 octets)
                MBUS_DIF_BCD8 = 0xC,     ///< 8-digit BCD (4 octets)
                MBUS_DIF_VARIABLE = 0xD, ///< variable length (LVAR octet precedes the data)
                MBUS_DIF_BCD12 = 0xE,    ///< 12-digit BCD (6 octets)
                MBUS_DIF_SPECIAL = 0xF,  ///< special functions (no data)
);

/** @brief One decoded EN 13757-3 data record. */
typedef struct
{
    embed_u8 dif;         ///< first data-information octet
    embed_u8 coding;      ///< DIF low nibble (see MbusDifCoding)
    embed_u8 vif;         ///< first value-information octet (0 if none)
    const embed_u8 *data; ///< value octets (points into the caller buffer)
    embed_u8 data_len;    ///< value length in octets
} MbusRecord;

/** @brief Physical unit a VIF decodes to (the common EN 13757-3 measurement ranges). */
EMBED_ENUM_BYTE(MbusUnit, MBUS_UNIT_UNKNOWN = 0,
                MBUS_UNIT_WH,       ///< energy, watt-hours
                MBUS_UNIT_J,        ///< energy, joules
                MBUS_UNIT_M3,       ///< volume, cubic metres
                MBUS_UNIT_KG,       ///< mass, kilograms
                MBUS_UNIT_W,        ///< power, watts
                MBUS_UNIT_J_PER_H,  ///< power, joules per hour
                MBUS_UNIT_M3_PER_H, ///< volume flow, cubic metres per hour
                MBUS_UNIT_CELSIUS,  ///< temperature, degrees Celsius
                MBUS_UNIT_K,        ///< temperature difference, kelvin
                MBUS_UNIT_BAR,      ///< pressure, bar
);

/** @brief The decoded EN 13757-3 variable-data-structure fixed header. */
typedef struct
{
    embed_u32 id;               ///< identification number (secondary-address serial), decoded from the 4-octet BCD
    char manufacturer[4];       ///< 3-letter manufacturer code + NUL (decoded from the 2-octet field)
    embed_u16 manufacturer_raw; ///< the raw 2-octet manufacturer value (FLAG code)
    embed_u8 version;           ///< device generation / version
    embed_u8 medium;            ///< medium / device type (MBUS_MEDIUM_*)
    embed_u8 access_no;         ///< access number (increments each readout)
    embed_u8 status;            ///< status octet (error / alarm bits)
    embed_u16 signature;        ///< signature word (usually 0)
} MbusVarHeader;

/** @brief What build_ack takes: buf, cap. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
} MbusBuildAckArgs;

/** @brief What build_short takes: buf, cap, c, a. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u8 c;
    embed_u8 a;
} MbusBuildShortArgs;

/** @brief What build_long takes: buf, cap, c, a, ci, data, data_len. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u8 c;
    embed_u8 a;
    embed_u8 ci;
    const embed_u8 *data;
    embed_u8 data_len;
} MbusBuildLongArgs;

/** @brief What build_snd_nke takes: buf, cap, a. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u8 a;
} MbusBuildSndNkeArgs;

/** @brief What build_req_ud2 takes: buf, cap, a, fcb. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u8 a;
    embed_bool fcb;
} MbusBuildReqUd2Args;

/** @brief What build_req_ud1 takes: buf, cap, a, fcb. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u8 a;
    embed_bool fcb;
} MbusBuildReqUd1Args;

/** @brief What parse takes: buf, len, out, consumed. */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    MbusFrame *out;
    embed_word *consumed;
} MbusParseArgs;

/** @brief What dif_data_len takes: coding. */
typedef struct
{
    embed_u8 coding;
} MbusDifDataLenArgs;

/** @brief What record_next takes: body, len, pos, out. */
typedef struct
{
    const embed_u8 *body;
    embed_word len;
    embed_word *pos;
    MbusRecord *out;
} MbusRecordNextArgs;

/** @brief What record_value_int takes: r, out. */
typedef struct
{
    const MbusRecord *r;
    embed_i64 *out;
} MbusRecordValueIntArgs;

/** @brief What record_value_real takes: r, out. */
typedef struct
{
    const MbusRecord *r;
    embed_u32 *out; ///< the 32 bits of the IEEE 754 single
} MbusRecordValueRealArgs;

/** @brief What vif_decode takes: vif, unit, exp10. */
typedef struct
{
    embed_u8 vif;
    MbusUnit *unit;
    embed_i8 *exp10;
} MbusVifDecodeArgs;

/** @brief What parse_var_header takes: body, len, out. */
typedef struct
{
    const embed_u8 *body;
    embed_word len;
    MbusVarHeader *out;
} MbusParseVarHeaderArgs;

/**
 * @brief Wired M-Bus (Meter-Bus, EN 13757-2/-3) frame codec (PROTOCORE_ENABLE_MBUS).
 *
 * A caller sets the members a call takes, invokes it through ::Mbus with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Mbus.build_ack_args.buf = ...;
 *   Mbus.build_ack_args.cap = ...;
 *   Mbus.build_ack(work);
 *   // Result: Mbus.n
 * @endcode
 *
 * @var MbusVars::build_ack_args
 *                                what build_ack takes: buf, cap
 * @var MbusVars::build_short_args
 *                                  what build_short takes: buf, cap, c, a
 * @var MbusVars::build_long_args
 *                                 what build_long takes: buf, cap, c, a, ci, data, data_len
 * @var MbusVars::build_snd_nke_args
 *                                    what build_snd_nke takes: buf, cap, a
 * @var MbusVars::build_req_ud2_args
 *                                    what build_req_ud2 takes: buf, cap, a, fcb
 * @var MbusVars::build_req_ud1_args
 *                                    what build_req_ud1 takes: buf, cap, a, fcb
 * @var MbusVars::parse_args
 *                            what parse takes: buf, len, out, consumed
 * @var MbusVars::dif_data_len_args
 *                                   what dif_data_len takes: coding
 * @var MbusVars::record_next_args
 *                                  what record_next takes: body, len, pos, out
 * @var MbusVars::record_value_int_args
 *                                       what record_value_int takes: r, out
 * @var MbusVars::record_value_real_args
 *                                        what record_value_real takes: r, out
 * @var MbusVars::vif_decode_args
 *                                 what vif_decode takes: vif, unit, exp10
 * @var MbusVars::parse_var_header_args
 *                                       what parse_var_header takes: body, len, out
 * @var MbusVars::ok
 *                    true for a decoded measurement VIF; false (unit UNKNOWN) for one ...
 * @var MbusVars::n
 *                   the count a call reports
 * @var MbusVars::value
 *                       the value a call reports
 * @var MbusNs::build_ack
 *                         single-character acknowledge (0xE5)
 * @var MbusNs::build_short
 *                           short frame: 10 C A CS 16
 * @var MbusNs::build_long
 *                          long frame: 68 L L 68 C A CI [data] CS 16. data_len 0 builds a ...
 * @var MbusNs::build_snd_nke
 *                             convenience: a SND_NKE (link reset) short frame to address a
 * @var MbusNs::build_req_ud2
 *                             convenience: a REQ_UD2 short frame to address a (fcb toggles the ...
 * @var MbusNs::build_req_ud1
 *                             convenience: a REQ_UD1 (class-1 / alarm data request) short frame ...
 * @var MbusNs::parse
 *                     parse one M-Bus frame from buf. Validates the start/stop octets, ...
 * @var MbusNs::dif_data_len
 *                            map a DIF low-nibble coding to its fixed data length (0 for ...
 * @var MbusNs::record_next
 *                           walk one data record at *pos within a long-frame body (the octets ...
 * @var MbusNs::record_value_int
 *                                decode a record's value as a signed 64-bit integer (the integer and ...
 * @var MbusNs::record_value_real
 *                                 read a record's value as the 32 bits of an IEEE-754 single (only the REAL32 DIF ...
 * @var MbusNs::vif_decode
 *                          decode a VIF octet into its unit and the base-10 exponent applied ...
 * @var MbusNs::parse_var_header
 *                                decode the 12-octet variable-data-structure fixed header (the ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    MbusBuildAckArgs build_ack_args;
    MbusBuildShortArgs build_short_args;
    MbusBuildLongArgs build_long_args;
    MbusBuildSndNkeArgs build_snd_nke_args;
    MbusBuildReqUd2Args build_req_ud2_args;
    MbusBuildReqUd1Args build_req_ud1_args;
    MbusParseArgs parse_args;
    MbusDifDataLenArgs dif_data_len_args;
    MbusRecordNextArgs record_next_args;
    MbusRecordValueIntArgs record_value_int_args;
    MbusRecordValueRealArgs record_value_real_args;
    MbusVifDecodeArgs vif_decode_args;
    MbusParseVarHeaderArgs parse_var_header_args;
    embed_bool ok;
    embed_word n;
    embed_u8 value;
} MbusVars;

/** @brief The operands and the outcome. */
extern MbusVars MbusV;

/** @brief The entries. */
typedef struct
{
    void (*const build_ack)(const embed_u8 *work);
    void (*const build_short)(const embed_u8 *work);
    void (*const build_long)(const embed_u8 *work);
    void (*const build_snd_nke)(const embed_u8 *work);
    void (*const build_req_ud2)(const embed_u8 *work);
    void (*const build_req_ud1)(const embed_u8 *work);
    void (*const parse)(const embed_u8 *work);
    void (*const dif_data_len)(const embed_u8 *work);
    void (*const record_next)(const embed_u8 *work);
    void (*const record_value_int)(const embed_u8 *work);
    void (*const record_value_real)(const embed_u8 *work);
    void (*const vif_decode)(const embed_u8 *work);
    void (*const parse_var_header)(const embed_u8 *work);
} MbusNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in MbusV, or a region of the borrow at a fixed offset.
void protocore_mbus_build_ack(const embed_u8 *work);
void protocore_mbus_build_short(const embed_u8 *work);
void protocore_mbus_build_long(const embed_u8 *work);
void protocore_mbus_build_snd_nke(const embed_u8 *work);
void protocore_mbus_build_req_ud2(const embed_u8 *work);
void protocore_mbus_build_req_ud1(const embed_u8 *work);
void protocore_mbus_parse(const embed_u8 *work);
void protocore_mbus_dif_data_len(const embed_u8 *work);
void protocore_mbus_record_next(const embed_u8 *work);
void protocore_mbus_record_value_int(const embed_u8 *work);
void protocore_mbus_record_value_real(const embed_u8 *work);
void protocore_mbus_vif_decode(const embed_u8 *work);
void protocore_mbus_parse_var_header(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Mbus.build_ack(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const MbusNs Mbus EMBED_UNUSED = {
    .build_ack = protocore_mbus_build_ack,
    .build_short = protocore_mbus_build_short,
    .build_long = protocore_mbus_build_long,
    .build_snd_nke = protocore_mbus_build_snd_nke,
    .build_req_ud2 = protocore_mbus_build_req_ud2,
    .build_req_ud1 = protocore_mbus_build_req_ud1,
    .parse = protocore_mbus_parse,
    .dif_data_len = protocore_mbus_dif_data_len,
    .record_next = protocore_mbus_record_next,
    .record_value_int = protocore_mbus_record_value_int,
    .record_value_real = protocore_mbus_record_value_real,
    .vif_decode = protocore_mbus_vif_decode,
    .parse_var_header = protocore_mbus_parse_var_header,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MBUS

#endif // PROTOCORE_MBUS_H
