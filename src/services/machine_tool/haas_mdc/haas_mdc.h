// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file haas_mdc.h
 * @brief Haas Machine Data Collection (MDC) Q-command codec (PROTOCORE_ENABLE_HAAS_MDC), with no heap.
 *
 * The control of a Haas CNC mill or lathe answers the `?Q` queries of this protocol. The link is RS-232 (7-E-1,
 * XON/XOFF) or a TCP socket (Setting 143, default port 5051).
 *
 * The device sends `?Q###` queries, and the control answers with one frame of fields that have commas between
 * them. The calls @ref protocore_haas_mdc_build_q and @ref protocore_haas_mdc_build_var build the queries. The
 * second one reads a macro or system variable. The call @ref protocore_haas_mdc_parse splits a response into its
 * fields. Three calls read the typed forms: @ref protocore_haas_mdc_value, @ref protocore_haas_mdc_parse_status
 * and @ref protocore_haas_mdc_parse_macro. A G-code program can also push `DPRNT(...)` lines on the same link,
 * and @ref protocore_haas_mdc_dprnt_line reads them.
 *
 * A request is `?Q###` in upper case and an LF. The payload of an RS-232 response is between STX (0x02) and ETB
 * (0x17). A CR LF and the prompt `>` (0x3E) come after it. For example, `?Q100` gives this answer:
 * @code
 *   \x02SERIAL NUMBER, 1234567\x17\r\n>
 * @endcode
 * Q500 has two forms: `PROGRAM, Oxxxxx, <status>, PARTS, n` and `STATUS, BUSY`. The control answers `UNKNOWN` to
 * a command that it does not have.
 *
 * The source is the Haas Automation service manual "Machine Data Collection" (Setting 143), the table of the Q
 * commands and the DPRNT guide.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HAAS_MDC_H
#define PROTOCORE_HAAS_MDC_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_HAAS_MDC

EMBED_BEGIN_DECLS

/** @brief Default Haas MDC TCP port (Setting 143 "Machine Data Collect"). */
#define PROTOCORE_HAAS_MDC_TCP_PORT 5051
/** @brief Start-of-payload byte in an MDC response frame. */
#define PROTOCORE_HAAS_MDC_STX 0x02
/** @brief End-of-payload byte in an MDC response frame. */
#define PROTOCORE_HAAS_MDC_ETB 0x17
/** @brief The prompt byte that the control gives after a response. */
#define PROTOCORE_HAAS_MDC_PROMPT 0x3E
/** @brief Maximum comma-separated fields kept from a response payload (Q500 has 5). */
#define PROTOCORE_HAAS_MDC_MAX_FIELDS 8

/** @brief The Q queries that have a number, for @ref protocore_haas_mdc_build_q. The enum has no scope. Thus a value
 *  converts to the `embed_u16` command number without a cast. `?Q600` takes an argument, and thus it has its own call,
 *  @ref protocore_haas_mdc_build_var. */
enum HaasQ : embed_u16 // NOSONAR(cpp:S3642): the call accepts each Haas command number, and no other enum is here
{
    HAAS_Q_SERIAL = 100,         ///< machine serial number
    HAAS_Q_SOFTWARE = 101,       ///< control software version
    HAAS_Q_MODEL = 102,          ///< machine model number
    HAAS_Q_MODE = 104,           ///< mode (MDI / MEM / JOG / ZERORET / LIST PROG)
    HAAS_Q_TOOL_CHANGES = 200,   ///< total tool changes
    HAAS_Q_TOOL_IN_USE = 201,    ///< tool number in use
    HAAS_Q_POWERON_TIME = 300,   ///< total power-on time
    HAAS_Q_CUTTING_TIME = 301,   ///< total time of motion in a cut
    HAAS_Q_LAST_CYCLE = 303,     ///< last completed cycle time
    HAAS_Q_PREV_CYCLE = 304,     ///< previous cycle time
    HAAS_Q_M30_COUNTER_1 = 402,  ///< M30 parts counter #1
    HAAS_Q_M30_COUNTER_2 = 403,  ///< M30 parts counter #2
    HAAS_Q_PROGRAM_STATUS = 500, ///< active program + run status + parts counter (three-in-one)
};

/** @brief A parsed response: the fields of the payload, with no space at their ends. Each field points INTO the
 *  caller's buffer. Thus the buffer must outlive the struct. */
typedef struct
{
    const char *field[PROTOCORE_HAAS_MDC_MAX_FIELDS];
    embed_word field_len[PROTOCORE_HAAS_MDC_MAX_FIELDS];
    embed_u8 n_fields;
} HaasMdcResp;

/** @brief The decoded Q500 (program + run status + parts) response. */
typedef struct
{
    embed_bool busy;     ///< true when the control returned `STATUS, BUSY` (no program/parts available)
    const char *program; ///< selected program (`Oxxxxx` or a name); EMBED_NULL when @ref busy
    embed_word program_len;
    const char *status; ///< run-status token (IDLE / FEED HOLD / ALARM / ...); `BUSY` when @ref busy
    embed_word status_len;
    embed_u32 parts;        ///< parts counter (valid only when @ref parts_valid)
    embed_bool parts_valid; ///< false when @ref busy or the parts field was absent / non-numeric
} HaasMdcStatus;

/**
 * @brief Build a numbered query line: `?Q<qnum>` + LF (e.g. `protocore_haas_mdc_build_q(..., HAAS_Q_SERIAL)`
 *        -> `"?Q100\n"`). Pass a @ref HaasQ value or a raw command number.
 * @return characters written, without the NUL, or 0 on overflow / bad input.
 */
embed_word protocore_haas_mdc_build_q(char *buf, embed_word cap, embed_u16 qnum);

/**
 * @brief Build a macro/system-variable read: `?Q600 <var>` + LF (e.g. `protocore_haas_mdc_build_var(..., 100)`
 *        -> `"?Q600 100\n"`). Reads any readable macro (e.g. #1-999) or system variable.
 * @return characters written, without the NUL, or 0 on overflow / bad input.
 */
embed_word protocore_haas_mdc_build_var(char *buf, embed_word cap, embed_u32 var);

/**
 * @brief Parse a response frame. The call finds the payload between STX (0x02) and ETB (0x17), and splits it at
 *        each comma. Each field points into @p buf and has no space at its ends. The call ignores the CR/LF and
 *        the `>` prompt outside the frame.
 * @return true for a complete frame with at least one field. False tells the caller to collect more bytes.
 */
embed_bool protocore_haas_mdc_parse(const char *buf, embed_word len, HaasMdcResp *out);

/**
 * @brief Random-access a parsed field. @p p / @p l receive a pointer into the original buffer + length.
 * @return true if @p idx < n_fields.
 */
embed_bool protocore_haas_mdc_field(const HaasMdcResp *r, embed_word idx, const char **p, embed_word *l);

/**
 * @brief The value of a simple `LABEL, value` response - field[1] (e.g. the serial for Q100, the
 *        version for Q101, the mode token for Q104).
 * @return true if the response has at least two fields.
 */
embed_bool protocore_haas_mdc_value(const HaasMdcResp *r, const char **p, embed_word *l);

/**
 * @brief True if the response is the control's `UNKNOWN` error (an unsupported / lowercase command).
 */
embed_bool protocore_haas_mdc_is_error(const HaasMdcResp *r);

/**
 * @brief Decode a Q500 response into @ref HaasMdcStatus, handling both branches: `PROGRAM, Oxxxxx,
 *        <status>, PARTS, n` (sets program / status / parts) and `STATUS, BUSY` (sets @ref
 *        HaasMdcStatus::busy). All string members point into the parsed buffer.
 * @return true if the response is a recognizable Q500 form; false otherwise.
 */
embed_bool protocore_haas_mdc_parse_status(const HaasMdcResp *r, HaasMdcStatus *out);

/**
 * @brief Decode a Q600 response `MACRO, <var>, <value>`. The number of the variable goes into @p var. The
 *        text of the value, with no space at its ends, goes into @p value and @p value_len. The value stays a text.
 * Thus the caller has its full precision.
 * @return true on a well-formed `MACRO, ...` response with a numeric variable field.
 */
embed_bool protocore_haas_mdc_parse_macro(const HaasMdcResp *r, embed_u32 *var, const char **value,
                                          embed_word *value_len);

/**
 * @brief Read a `DPRNT(...)` line that a program pushes with no query. The line is ASCII text with NO STX and no
 *        ETB, and it ends in CR/LF. DC2 (POPEN, 0x12) can come in front of it, and DC4 (PCLOS, 0x14) after it.
 *        The call takes these control characters and the prompt off both ends. Each space inside the line stays,
 *        because a DPRNT `*` arrives as a space.
 * @return true for a line with text. False when @p buf has an STX, the start of a Q response, and when no text
 *         stays.
 */
embed_bool protocore_haas_mdc_dprnt_line(const char *buf, embed_word len, const char **text, embed_word *text_len);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HAAS_MDC

#endif // PROTOCORE_HAAS_MDC_H
