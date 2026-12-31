// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sdi12.h
 * @brief SDI-12 sensor-bus command / response codec (PROTOCORE_ENABLE_SDI12).
 *
 * SDI-12 is the 1200-baud single-wire ASCII bus used by environmental / agricultural sensors
 * (soil moisture, water level, weather). A recorder addresses a sensor by a single character
 * (0-9, A-Z, a-z) and sends `<addr><command>!`; the sensor replies `<addr>...<CR><LF>`. This
 * codec builds the standard commands and splits the data values. It parses the measurement response
 * (`atttn`: the seconds until the data is ready, and the value count). It also does the SDI-12 CRC of
 * the `aMC!` and `aCC!` commands.
 *
 * The wire is a single 1200-baud 7E1 line with a 5 V break / marking convention. On an ESP32
 * it needs a small level / direction circuit, and the UART transport is the application's.
 * Pure codec, host-tested. To put a sensor string on Wi-Fi, send `aM!` and `aD0!`, and
 * publish the values.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SDI12_H
#define PROTOCORE_SDI12_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SDI12

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

#define SDI12_CRC_POLY 0xA001u ///< CRC-16 polynomial (reflected 0x8005), init 0x0000

#define SDI12_CRC_CHARS 3 ///< the CRC is 3 printable ASCII octets at the end

/** @brief A decoded identify (aI!) response. Each field is fixed-width per the SDI-12 spec and
 *  NUL-terminated (the spec pads short values with spaces, and the spaces stay). */
typedef struct
{
    char addr;              ///< sensor address
    char sdi_version[3];    ///< SDI-12 version "ll" (e.g. "14" = version 1.4) + NUL
    char vendor[9];         ///< 8-character vendor identification + NUL
    char model[7];          ///< 6-character sensor model number + NUL
    char sensor_version[4]; ///< 3-character sensor version + NUL
} Sdi12Identity;

/** @brief What build takes: buf, cap, addr, body. */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
    const char *body;
} Sdi12BuildArgs;

/** @brief What build_ack takes: buf, cap, addr. */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
} Sdi12BuildAckArgs;

/** @brief What build_identify takes: buf, cap, addr. */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
} Sdi12BuildIdentifyArgs;

/** @brief What build_measure takes: buf, cap, addr, with_crc. */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
    embed_bool with_crc;
} Sdi12BuildMeasureArgs;

/** @brief What build_concurrent takes: buf, cap, addr, with_crc. */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
    embed_bool with_crc;
} Sdi12BuildConcurrentArgs;

/** @brief What build_measure_additional takes: buf, cap, addr, ... */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
    embed_u8 m_index;
    embed_bool with_crc;
} Sdi12BuildMeasureAdditionalArgs;

/** @brief What build_concurrent_additional takes: buf, cap, addr, ... */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
    embed_u8 c_index;
    embed_bool with_crc;
} Sdi12BuildConcurrentAdditionalArgs;

/** @brief What build_continuous takes: buf, cap, addr, r_index, ... */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
    embed_u8 r_index;
    embed_bool with_crc;
} Sdi12BuildContinuousArgs;

/** @brief What build_verify takes: buf, cap, addr. */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
} Sdi12BuildVerifyArgs;

/** @brief What build_data takes: buf, cap, addr, d_index. */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
    embed_u8 d_index;
} Sdi12BuildDataArgs;

/** @brief What build_change_address takes: buf, cap, addr, new_addr. */
typedef struct
{
    char *buf;
    embed_word cap;
    char addr;
    char new_addr;
} Sdi12BuildChangeAddressArgs;

/** @brief What build_query_address takes: buf, cap. */
typedef struct
{
    char *buf;
    embed_word cap;
} Sdi12BuildQueryAddressArgs;

/** @brief What parse_measure takes: resp, len, addr, ready_sec, ... */
typedef struct
{
    const char *resp;
    embed_word len;
    char *addr;
    embed_u16 *ready_sec;
    embed_u8 *num_values;
} Sdi12ParseMeasureArgs;

/** @brief The most digits that parse_values takes in one value. 32 bits hold each such value. */
#define PROTOCORE_SDI12_VALUE_DIGITS 9u

/** @brief One data value, with no loss. It is all its digits as a whole number, and the count of the digits behind the
 * point. "+3.14" is 314 with 2 decimals. */
typedef struct
{
    embed_i32 digits;
    embed_u8 decimals;
} Sdi12Value;

/** @brief What parse_values takes: resp, len, out, max, n. A value with more digits than PROTOCORE_SDI12_VALUE_DIGITS
 * gives no result. */
typedef struct
{
    const char *resp;
    embed_word len;
    Sdi12Value *out;
    embed_word max;
    embed_word *n;
} Sdi12ParseValuesArgs;

/** @brief What parse_identify takes: resp, len, out. */
typedef struct
{
    const char *resp;
    embed_word len;
    Sdi12Identity *out;
} Sdi12ParseIdentifyArgs;

/** @brief What crc16 takes: data, len. */
typedef struct
{
    const embed_u8 *data;
    embed_word len;
} Sdi12Crc16Args;

/** @brief What crc_encode takes: crc, out. */
typedef struct
{
    embed_u16 crc;
    char *out; ///< SDI12_CRC_CHARS bytes.
} Sdi12CrcEncodeArgs;

/** @brief What check_crc takes: resp, len. */
typedef struct
{
    const char *resp;
    embed_word len;
} Sdi12CheckCrcArgs;

/**
 * @brief SDI-12 sensor-bus command / response codec (PROTOCORE_ENABLE_SDI12). SDI-12 is the 1200-baud single-wire ...
 *
 * A caller sets the members that a call takes, and invokes it through ::Sdi12 with its borrow. Then it reads the
 * outcome from the same handle.
 *
 * @code{.c}
 *   Sdi12.build_args.buf = ...;
 *   Sdi12.build_args.cap = ...;
 *   Sdi12.build_args.addr = ...;
 *   Sdi12.build_args.body = ...;
 *   Sdi12.build(work);
 *   // Result: Sdi12.n
 * @endcode
 *
 * @var Sdi12Vars::build_args
 *                             what build takes: buf, cap, addr, body
 * @var Sdi12Vars::build_ack_args
 *                                 what build_ack takes: buf, cap, addr
 * @var Sdi12Vars::build_identify_args
 *                                      what build_identify takes: buf, cap, addr
 * @var Sdi12Vars::build_measure_args
 *                                     what build_measure takes: buf, cap, addr, with_crc
 * @var Sdi12Vars::build_concurrent_args
 *                                        what build_concurrent takes: buf, cap, addr, with_crc
 * @var Sdi12Vars::build_measure_additional_args
 *                                                what build_measure_additional takes: buf, cap, addr,
 * @var Sdi12Vars::build_concurrent_additional_args
 *                                                   what build_concurrent_additional takes: buf, cap, addr,
 * @var Sdi12Vars::build_continuous_args
 *                                        what build_continuous takes: buf, cap, addr, r_index,
 * @var Sdi12Vars::build_verify_args
 *                                    what build_verify takes: buf, cap, addr
 * @var Sdi12Vars::build_data_args
 *                                  what build_data takes: buf, cap, addr, d_index
 * @var Sdi12Vars::build_change_address_args
 *                                            what build_change_address takes: buf, cap, addr, new_addr
 * @var Sdi12Vars::build_query_address_args
 *                                           what build_query_address takes: buf, cap
 * @var Sdi12Vars::parse_measure_args
 *                                     what parse_measure takes: resp, len, addr, ready_sec,
 * @var Sdi12Vars::parse_values_args
 *                                    what parse_values takes: resp, len, out, max, n
 * @var Sdi12Vars::parse_identify_args
 *                                      what parse_identify takes: resp, len, out
 * @var Sdi12Vars::crc16_args
 *                             what crc16 takes: data, len
 * @var Sdi12Vars::crc_encode_args
 *                                  what crc_encode takes: crc, out
 * @var Sdi12Vars::check_crc_args
 *                                 what check_crc takes: resp, len
 * @var Sdi12Vars::ok
 *                     true iff len covers the 20 fixed octets; false otherwise
 * @var Sdi12Vars::n
 *                    the count a call reports
 * @var Sdi12Vars::crc
 *                      what a call reports
 * @var Sdi12Ns::build
 *                      generic `<addr><body>!` command (body is the command letters, e.g. ...
 * @var Sdi12Ns::build_ack
 *                          acknowledge-active command `a!`
 * @var Sdi12Ns::build_identify
 *                               send-identification command `aI!`
 * @var Sdi12Ns::build_measure
 *                              start-measurement command `aM!` (or `aMC!` when with_crc)
 * @var Sdi12Ns::build_concurrent
 *                                 concurrent-measurement command `aC!` (or `aCC!` when with_crc)
 * @var Sdi12Ns::build_measure_additional
 *                                         additional-measurement command `aM<n>!` (or `aMC<n>!` when ...
 * @var Sdi12Ns::build_concurrent_additional
 *                                            additional-concurrent command `aC<n>!` (or `aCC<n>!` when ...
 * @var Sdi12Ns::build_continuous
 *                                 continuous-measurement command `aR<n>!` (or `aRC<n>!` when ...
 * @var Sdi12Ns::build_verify
 *                             start-verification command `aV!`; the response uses the same ...
 * @var Sdi12Ns::build_data
 *                           send-data command `aD<n>!` (d_index 0..9)
 * @var Sdi12Ns::build_change_address
 *                                     change-address command `aA<b>!` (new_addr is the new sensor address)
 * @var Sdi12Ns::build_query_address
 *                                    address-query command `?!` (asks the single connected sensor for ...
 * @var Sdi12Ns::parse_measure
 *                              parse a measurement response `atttn<CR><LF>`: ready_sec = seconds ...
 * @var Sdi12Ns::parse_values
 *                             split a data response `a<+/-value...><CR><LF>` into floats. Skips ...
 * @var Sdi12Ns::parse_identify
 *                               parse an identify (aI!) response: address + 2-char SDI-12 version + ...
 * @var Sdi12Ns::crc16
 *                      compute the SDI-12 CRC-16 over data
 * @var Sdi12Ns::crc_encode
 *                           encode a CRC into its 3 printable ASCII octets (out[0..2])
 * @var Sdi12Ns::check_crc
 *                          verify a CRC-protected response: the 3 octets before the <CR><LF> ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    Sdi12BuildArgs build_args;
    Sdi12BuildAckArgs build_ack_args;
    Sdi12BuildIdentifyArgs build_identify_args;
    Sdi12BuildMeasureArgs build_measure_args;
    Sdi12BuildConcurrentArgs build_concurrent_args;
    Sdi12BuildMeasureAdditionalArgs build_measure_additional_args;
    Sdi12BuildConcurrentAdditionalArgs build_concurrent_additional_args;
    Sdi12BuildContinuousArgs build_continuous_args;
    Sdi12BuildVerifyArgs build_verify_args;
    Sdi12BuildDataArgs build_data_args;
    Sdi12BuildChangeAddressArgs build_change_address_args;
    Sdi12BuildQueryAddressArgs build_query_address_args;
    Sdi12ParseMeasureArgs parse_measure_args;
    Sdi12ParseValuesArgs parse_values_args;
    Sdi12ParseIdentifyArgs parse_identify_args;
    Sdi12Crc16Args crc16_args;
    Sdi12CrcEncodeArgs crc_encode_args;
    Sdi12CheckCrcArgs check_crc_args;
    embed_bool ok;
    embed_word n;
    embed_u16 crc;
} Sdi12Vars;

/** @brief The operands and the outcome. */
extern Sdi12Vars Sdi12V;

/** @brief The entries. */
typedef struct
{
    void (*const build)(const embed_u8 *work);
    void (*const build_ack)(const embed_u8 *work);
    void (*const build_identify)(const embed_u8 *work);
    void (*const build_measure)(const embed_u8 *work);
    void (*const build_concurrent)(const embed_u8 *work);
    void (*const build_measure_additional)(const embed_u8 *work);
    void (*const build_concurrent_additional)(const embed_u8 *work);
    void (*const build_continuous)(const embed_u8 *work);
    void (*const build_verify)(const embed_u8 *work);
    void (*const build_data)(const embed_u8 *work);
    void (*const build_change_address)(const embed_u8 *work);
    void (*const build_query_address)(const embed_u8 *work);
    void (*const parse_measure)(const embed_u8 *work);
    void (*const parse_values)(const embed_u8 *work);
    void (*const parse_identify)(const embed_u8 *work);
    void (*const crc16)(const embed_u8 *work);
    void (*const crc_encode)(const embed_u8 *work);
    void (*const check_crc)(const embed_u8 *work);
} Sdi12Ns;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in Sdi12V, or a region of the borrow at a fixed offset.
void protocore_sdi12_build(const embed_u8 *work);
void protocore_sdi12_build_ack(const embed_u8 *work);
void protocore_sdi12_build_identify(const embed_u8 *work);
void protocore_sdi12_build_measure(const embed_u8 *work);
void protocore_sdi12_build_concurrent(const embed_u8 *work);
void protocore_sdi12_build_measure_additional(const embed_u8 *work);
void protocore_sdi12_build_concurrent_additional(const embed_u8 *work);
void protocore_sdi12_build_continuous(const embed_u8 *work);
void protocore_sdi12_build_verify(const embed_u8 *work);
void protocore_sdi12_build_data(const embed_u8 *work);
void protocore_sdi12_build_change_address(const embed_u8 *work);
void protocore_sdi12_build_query_address(const embed_u8 *work);
void protocore_sdi12_parse_measure(const embed_u8 *work);
void protocore_sdi12_parse_values(const embed_u8 *work);
void protocore_sdi12_parse_identify(const embed_u8 *work);
void protocore_sdi12_crc16(const embed_u8 *work);
void protocore_sdi12_crc_encode(const embed_u8 *work);
void protocore_sdi12_check_crc(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Sdi12.build(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const Sdi12Ns Sdi12 EMBED_UNUSED = {
    .build = protocore_sdi12_build,
    .build_ack = protocore_sdi12_build_ack,
    .build_identify = protocore_sdi12_build_identify,
    .build_measure = protocore_sdi12_build_measure,
    .build_concurrent = protocore_sdi12_build_concurrent,
    .build_measure_additional = protocore_sdi12_build_measure_additional,
    .build_concurrent_additional = protocore_sdi12_build_concurrent_additional,
    .build_continuous = protocore_sdi12_build_continuous,
    .build_verify = protocore_sdi12_build_verify,
    .build_data = protocore_sdi12_build_data,
    .build_change_address = protocore_sdi12_build_change_address,
    .build_query_address = protocore_sdi12_build_query_address,
    .parse_measure = protocore_sdi12_parse_measure,
    .parse_values = protocore_sdi12_parse_values,
    .parse_identify = protocore_sdi12_parse_identify,
    .crc16 = protocore_sdi12_crc16,
    .crc_encode = protocore_sdi12_crc_encode,
    .check_crc = protocore_sdi12_check_crc,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SDI12

#endif // PROTOCORE_SDI12_H
