// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file focas.h
 * @brief FANUC FOCAS Ethernet protocol codec (PROTOCORE_ENABLE_FOCAS) - zero-heap request builders +
 *        response parsers for FANUC CNCs over TCP 8193 (the machine-tool data protocol).
 *
 * FOCAS ("FANUC Open CNC API Specification") is normally a proprietary PC library (fwlib32); this
 * is a pure codec for its Ethernet wire protocol. Every multi-octet field is BIG-endian. A frame
 * is a 10-octet envelope + a payload:
 * @code
 *   envelope (10)
 *     A0 A0 A0 A0        frame magic
 *     version    (2)     = 1
 *     frame type (2)     0x0101 open req / 0x0102 open resp
 *                        0x2101 command (VAR) req / 0x2102 command resp
 *                        0x0201 close req / 0x0202 close resp
 *     length     (2)     octets of payload that follow
 *   payload (length)     type-specific (see below)
 * @endcode
 *
 * The session is: open (payload = FRAME_DST 0x0002) -> one or more commands -> close. A command
 * request payload is a 6-octet selector + five signed 32-bit arguments + optional extra data:
 * @code
 *   c1 c2 c3           three u16: the FOCAS function selector (e.g. 1/1/0x18 = SysInfo)
 *   v1 v2 v3 v4 v5     five i32: the function's integer arguments
 *   extra...           function-specific trailing bytes (none for the reads below)
 * @endcode
 * A command response payload echoes the 6-octet selector, then a 6-octet status (a signed-short
 * FOCAS return code in its first two octets, 0 = EW_OK), then a u16 data length, then the data.
 *
 * Frame layout, selector encoding, the open/close handshake, the SysInfo (`ODBSYS`) and alarm
 * (`>L`) response layouts, and the 8-octet value encoding (`data / base^exp`) were reverse-
 * engineered by and cross-checked against diohpix/pyfanuc. Function selectors are the verbatim
 * set documented there. Pure codec, host-tested - the caller owns the TCP connection
 * (`protocore_client_*`) and drives the open -> command -> close sequence.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_FOCAS_H
#define PROTOCORE_FOCAS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_FOCAS

EMBED_BEGIN_DECLS

#define FOCAS_TCP_PORT 8193    ///< FOCAS Ethernet listening port
#define FOCAS_FRAME_HDR_LEN 10 ///< magic(4) + version(2) + type(2) + length(2)
#define FOCAS_PROTO_VERSION 1  ///< envelope version field
#define FOCAS_FRAME_DST 0x0002 ///< open-request payload (FRAME_DST)
#define FOCAS_CMD_SEL_LEN 6    ///< the c1/c2/c3 selector (three u16)
#define FOCAS_CMD_ARGS_LEN 20  ///< v1..v5 (five i32)
#define FOCAS_REQ_BODY_LEN 26  ///< FOCAS_CMD_SEL_LEN + FOCAS_CMD_ARGS_LEN
#define FOCAS_RESP_HDR_LEN 14  ///< echoed selector(6) + status(6) + data length(2)
#define FOCAS_VALUE_LEN 8      ///< one FOCAS 8-octet numeric value
#define FOCAS_SYSINFO_LEN 18   ///< ODBSYS: addinfo+maxaxis+cnctype+mttype+series+version+axes

/// Frame types (envelope octets 6-7). Cast to/from the wire only at the byte boundary.
EMBED_ENUM_BYTE(FocasFrameType, FOCAS_FRAME_TYPE_INVALID = 0x0000, FOCAS_FRAME_TYPE_OPEN_REQ = 0x0101,
                FOCAS_FRAME_TYPE_OPEN_RESP = 0x0102, FOCAS_FRAME_TYPE_CLOSE_REQ = 0x0201,
                FOCAS_FRAME_TYPE_CLOSE_RESP = 0x0202,
                FOCAS_FRAME_TYPE_COMMAND_REQ = 0x2101, ///< FTYPE_VAR_REQU
                FOCAS_FRAME_TYPE_COMMAND_RESP = 0x2102 ///< FTYPE_VAR_RESP
);

/// A FOCAS function selector: three big-endian u16 (c1, c2, c3).
typedef struct
{
    embed_u16 c1;
    embed_u16 c2;
    embed_u16 c3;
} FocasCmd;

/// The documented FOCAS function selectors (verbatim from the pyfanuc protocol notes). Each is a
/// compound literal. Thus it passes by value wherever a FocasCmd argument is taken.
#define FOCAS_CMD_READ_CNC_PARAM ((FocasCmd){1, 1, 0x0e})  ///< cnc_rdparam
#define FOCAS_CMD_READ_MACRO ((FocasCmd){1, 1, 0x15})      ///< cnc_rdmacro
#define FOCAS_CMD_SET_MACRO ((FocasCmd){1, 1, 0x16})       ///< cnc_wrmacro
#define FOCAS_CMD_SYS_INFO ((FocasCmd){1, 1, 0x18})        ///< cnc_sysinfo (ODBSYS)
#define FOCAS_CMD_READ_ALARM ((FocasCmd){1, 1, 0x1a})      ///< cnc_alarm (u32 status word)
#define FOCAS_CMD_READ_PRG_NUM ((FocasCmd){1, 1, 0x1c})    ///< cnc_rdprgnum (main/running)
#define FOCAS_CMD_READ_SEQ_NUM ((FocasCmd){1, 1, 0x1d})    ///< cnc_rdseqnum
#define FOCAS_CMD_READ_ALARM_INFO ((FocasCmd){1, 1, 0x23}) ///< cnc_rdalminfo
#define FOCAS_CMD_READ_FEEDRATE ((FocasCmd){1, 1, 0x24})   ///< cnc_actf (actual feed)
#define FOCAS_CMD_READ_SPINDLE ((FocasCmd){1, 1, 0x25})    ///< cnc_acts (actual spindle speed)
#define FOCAS_CMD_READ_POSITION ((FocasCmd){1, 1, 0x26})   ///< cnc_rdposition / axis read
#define FOCAS_CMD_READ_DIAG ((FocasCmd){1, 1, 0x30})       ///< cnc_diagnoss
#define FOCAS_CMD_READ_SPINDLE2 ((FocasCmd){1, 1, 0x40})   ///< cnc_acts2 (speed + load)
#define FOCAS_CMD_READ_DATETIME ((FocasCmd){1, 1, 0x45})   ///< cnc_rdtimer (v1=0 date, 1 time)
#define FOCAS_CMD_READ_SERVO_LOAD ((FocasCmd){1, 1, 0x56}) ///< servo load, MAX_AXIS
#define FOCAS_CMD_READ_AXIS_NAMES ((FocasCmd){1, 1, 0x89}) ///< controlled-axis names
#define FOCAS_CMD_READ_SPINDLE_NAMES ((FocasCmd){1, 1, 0x8a})
#define FOCAS_CMD_READ_CNC_PARAM3 ((FocasCmd){1, 1, 0x8d}) ///< cnc_rdparam3
#define FOCAS_CMD_READ_MACRO_DBL ((FocasCmd){1, 1, 0xa7})  ///< cnc_rdmacror (double)
#define FOCAS_CMD_READ_PMC ((FocasCmd){2, 1, 0x8001})      ///< pmc_rdpmcrng

/// Position/axis read kinds (SysInfo 0x26 `v1`); the axis argument is `v2` (0 = all axes).
#define FOCAS_POS_MACHINE 1  ///< machine (reference) coordinate
#define FOCAS_POS_ABSOLUTE 4 ///< absolute (program) coordinate
#define FOCAS_POS_RELATIVE 6 ///< relative coordinate
#define FOCAS_POS_DISTANCE 7 ///< distance to go
#define FOCAS_POS_SKIP 8     ///< skip position

/// A parsed frame envelope; `payload`/`payload_len` point into the caller's buffer (no copy).
typedef struct
{
    FocasFrameType type;
    embed_u16 version;
    const embed_u8 *payload;
    embed_u16 payload_len;
} FocasFrame;

/// A parsed command response; `data`/`data_len` point into the caller's buffer (no copy).
typedef struct
{
    embed_u16 c1; ///< echoed selector
    embed_u16 c2;
    embed_u16 c3;
    embed_i16 status; ///< FOCAS return code (0 = EW_OK; negative = error)
    const embed_u8 *data;
    embed_u16 data_len;
} FocasResponse;

/// Parsed SysInfo (ODBSYS). The char fields are NUL-terminated copies of fixed-width ASCII fields.
typedef struct
{
    embed_u16 add_info;
    embed_u16 max_axis;
    char cnc_type[3]; ///< e.g. "30", "16", "0i"
    char mt_type[3];  ///< " M" milling / " T" turning
    char series[5];   ///< software series
    char version[5];  ///< software version
    char axes[3];     ///< controlled-axis count as ASCII
} FocasSysInfo;

/// One decoded FOCAS 8-octet numeric value. The scaled value is `data / base^exp`; `valid` is
/// false for the 0xFFFF sentinel or an unrecognized base (only 2 and 10 are decimal-scaled).
typedef struct
{
    embed_i32 data;
    embed_u8 base; ///< 2 or 10
    embed_u8 exp;  ///< decimal places
    embed_bool valid;
} FocasValue;

// ---------------------------------------------------------------------------------------------
// Request builders. Each writes a complete on-wire frame into `buf` and returns the total octet
// count, or 0 if `buf` is null or `cap` is too small.
// ---------------------------------------------------------------------------------------------

/// Open the session (payload = FRAME_DST). Send first; expect a 0x0102 response frame.
embed_word protocore_focas_build_open(embed_u8 *buf, embed_word cap);

/// Close the session (empty payload). Send last; expect a 0x0202 response frame.
embed_word protocore_focas_build_close(embed_u8 *buf, embed_word cap);

/// Generic command: selector + five i32 arguments + optional trailing `extra` bytes.
embed_word protocore_focas_build_request(embed_u8 *buf, embed_word cap, FocasCmd cmd, embed_i32 v1, embed_i32 v2,
                                         embed_i32 v3, embed_i32 v4, embed_i32 v5, const embed_u8 *extra,
                                         embed_word extra_len);

/// SysInfo (1/1/0x18): no arguments. Response = FocasSysInfo.
embed_word protocore_focas_build_sysinfo(embed_u8 *buf, embed_word cap);

/// Alarm status (1/1/0x1a): no arguments. Response = a big-endian u32 alarm bitmask.
embed_word protocore_focas_build_read_alarm(embed_u8 *buf, embed_word cap);

/// Read CNC parameter(s) (1/1/0x0e): parameter range [first, last], axis (0 = not axis-specific).
embed_word protocore_focas_build_read_param(embed_u8 *buf, embed_word cap, embed_i32 first, embed_i32 last,
                                            embed_i32 axis);

/// Read macro variables (1/1/0x15): variable range [first, last]. Response values are 8-octet.
embed_word protocore_focas_build_read_macro(embed_u8 *buf, embed_word cap, embed_i32 first, embed_i32 last);

/// Read position/axis data (1/1/0x26): `kind` (FocasPosKind), `axis` (0 = all). 8-octet values.
embed_word protocore_focas_build_read_position(embed_u8 *buf, embed_word cap, embed_i32 kind, embed_i32 axis);

/// Read actual feedrate (1/1/0x24): no arguments. Response = one 8-octet value.
embed_word protocore_focas_build_read_feedrate(embed_u8 *buf, embed_word cap);

/// Read actual spindle speed (1/1/0x25): no arguments. Response = one 8-octet value.
embed_word protocore_focas_build_read_spindle(embed_u8 *buf, embed_word cap);

// ---------------------------------------------------------------------------------------------
// Response parsers. Each returns false on a short/garbled buffer.
// ---------------------------------------------------------------------------------------------

/// Validate the 10-octet envelope (magic + version) and expose the payload (into `buf`).
embed_bool protocore_focas_parse_frame(const embed_u8 *buf, embed_word len, FocasFrame *out);

/// Decode a command-response payload (echoed selector + status + length + data) into `out`.
embed_bool protocore_focas_parse_response(const embed_u8 *payload, embed_word payload_len, FocasResponse *out);

/// Convenience: validate a whole command-response frame (type 0x2102) straight into `out`.
embed_bool protocore_focas_parse_command_frame(const embed_u8 *buf, embed_word len, FocasResponse *out);

/// SysInfo response data: ODBSYS (addinfo + maxaxis + cnctype + mttype + series + version + axes).
embed_bool protocore_focas_parse_sysinfo(const embed_u8 *data, embed_word data_len, FocasSysInfo *out);

/// Alarm response data: a single big-endian u32 alarm bitmask.
embed_bool protocore_focas_parse_alarm(const embed_u8 *data, embed_word data_len, embed_u32 *alarm_status);

/// Decode one FOCAS 8-octet value at `chunk`. Returns true only for a usable value (`out->valid`
/// is set the same way); false if fewer than 8 octets are available.
embed_bool protocore_focas_decode8(const embed_u8 *chunk, embed_word len, FocasValue *out);

/// The scaled value `data / base^exp` in millionths, cut toward zero (0 for an invalid value). A value with more
/// than 6 decimal places loses the rest here, and `data`, `base` and `exp` hold it whole.
embed_i64 protocore_focas_value_micro(const FocasValue *v);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FOCAS

#endif // PROTOCORE_FOCAS_H
