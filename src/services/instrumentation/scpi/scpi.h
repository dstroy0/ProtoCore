// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file scpi.h
 * @brief SCPI / IEEE 488.2 instrument-control codec (PROTOCORE_ENABLE_SCPI) - a zero-heap codec for the
 *        text command language nearly every modern bench instrument speaks (DMMs, oscilloscopes,
 *        power supplies, function/arbitrary generators, SMUs, spectrum/network analyzers, loads)
 *        over a raw TCP socket on port 5025 (also USBTMC / VXI-11 / HiSLIP / serial).
 *
 * The codec is symmetric - it serves both roles:
 *  - **Controller** (device drives an instrument): build command lines with a `:`-hierarchy header
 *    and comma-separated parameters (@ref protocore_scpi_build), and parse the instrument's replies -
 *    numeric NR1/NR2/NR3 (@ref protocore_scpi_parse_number), boolean (@ref protocore_scpi_parse_bool), quoted
 *    string (@ref protocore_scpi_parse_string), and the IEEE 488.2 arbitrary block `#<n><len><data>` used
 *    for waveform captures (@ref protocore_scpi_parse_block).
 *  - **Instrument** (device answers a controller): the IEEE 488.2 status model - the Status Byte,
 *    Standard Event Status Register + its enable mask, the Service Request Enable mask, and the SCPI
 *    error/event queue (@ref ScpiStatus) - plus a SCPI short/long-form header matcher
 *    (@ref protocore_scpi_match) to dispatch an incoming command against a pattern like `"SYSTem:ERRor?"`.
 *
 * Common commands (@ref protocore_scpi_common) return the IEEE 488.2 mnemonics (`*IDN?`, `*RST`, `*CLS`,
 * `*ESR?`, `*STB?`, ...). Pure codec, host-tested; the TCP/USB/serial transport is the app's.
 *
 * References:
 *  - IEEE Std 488.2-1992 (Codes, Formats, Protocols and Common Commands).
 *  - SCPI Consortium, "Standard Commands for Programmable Instruments", Vol. 1 Syntax & Style (1999).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SCPI_H
#define PROTOCORE_SCPI_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SCPI

EMBED_BEGIN_DECLS

/** @brief The default raw-socket ("SCPI-RAW") TCP port instruments listen on. */
#define PROTOCORE_SCPI_PORT 5025

// ── Standard Event Status Register (ESR) bits - read/cleared by *ESR? ──────────────────────────
#define SCPI_ESR_OPC 0x01 ///< bit 0: Operation Complete
#define SCPI_ESR_RQC 0x02 ///< bit 1: Request Control
#define SCPI_ESR_QYE 0x04 ///< bit 2: Query Error
#define SCPI_ESR_DDE 0x08 ///< bit 3: Device-Dependent Error
#define SCPI_ESR_EXE 0x10 ///< bit 4: Execution Error
#define SCPI_ESR_CME 0x20 ///< bit 5: Command Error
#define SCPI_ESR_URQ 0x40 ///< bit 6: User Request
#define SCPI_ESR_PON 0x80 ///< bit 7: Power On

// ── Status Byte Register (STB) bits - read by *STB? / serial poll (SCPI model) ─────────────────
#define SCPI_STB_EAV 0x04 ///< bit 2: Error/event queue not empty
#define SCPI_STB_QSB 0x08 ///< bit 3: QUEStionable status summary
#define SCPI_STB_MAV 0x10 ///< bit 4: Message Available (output queue not empty)
#define SCPI_STB_ESB 0x20 ///< bit 5: Standard Event status Summary (ESR & ESE)
#define SCPI_STB_MSS 0x40 ///< bit 6: Master Summary Status (RQS in a serial poll)
#define SCPI_STB_OSB 0x80 ///< bit 7: OPERation status summary

/** @brief The mandatory IEEE 488.2 common commands (`protocore_scpi_common` renders each). */
EMBED_ENUM_BYTE(ScpiCommon,
                SCPI_CLS,   ///< "*CLS"  clear status
                SCPI_ESE,   ///< "*ESE"  set event status enable
                SCPI_ESE_Q, ///< "*ESE?" query event status enable
                SCPI_ESR_Q, ///< "*ESR?" query + clear event status register
                SCPI_IDN_Q, ///< "*IDN?" identification query
                SCPI_OPC,   ///< "*OPC"  set operation-complete bit when done
                SCPI_OPC_Q, ///< "*OPC?" query operation complete (returns 1)
                SCPI_RST,   ///< "*RST"  reset
                SCPI_SRE,   ///< "*SRE"  set service request enable
                SCPI_SRE_Q, ///< "*SRE?" query service request enable
                SCPI_STB_Q, ///< "*STB?" query status byte
                SCPI_TST_Q, ///< "*TST?" self-test query
                SCPI_WAI,   ///< "*WAI"  wait to continue
);

/** @brief Render an IEEE 488.2 common command mnemonic (a static string, never null). */
const char *protocore_scpi_common(ScpiCommon c);

/**
 * @brief Build a SCPI command line: `header` + ' ' + comma-joined `args` + '\n'.
 *
 * With @p argc 0 the line is just `header` + '\n' (e.g. `"*RST\n"`, `"MEAS:VOLT:DC?\n"`).
 * @param buf    the destination buffer.
 * @param cap    the capacity of @p buf, in bytes.
 * @param header a full `:`-hierarchy header or a common command, e.g. `"SOURce:VOLTage"`, `"*IDN?"`.
 * @param args   already-formatted parameter strings (see @ref protocore_scpi_fmt_real to format a number).
 * @param argc   the number of strings in @p args.
 * @return characters written (excluding the NUL terminator), or 0 on overflow / bad input.
 * @note  The line is NUL-terminated so callers may treat @p buf as a C-string.
 */
embed_word protocore_scpi_build(char *buf, embed_word cap, const char *header, const char *const *args,
                                embed_word argc);

/**
 * @brief Format a real number as a SCPI parameter (NR2 fixed, or NR3 scientific for large/small
 *        magnitudes), trailing zeros trimmed. Handy for @ref protocore_scpi_build args.
 * @return characters written (excluding NUL), or 0 on overflow.
 */
embed_word protocore_scpi_fmt_real(char *buf, embed_word cap, double v);

/**
 * @brief Parse a SCPI numeric response (NR1 integer / NR2 fixed / NR3 scientific), hand-rolled
 *        (no stdlib). Recognizes the special values `9.9E37` (INFinity), `-9.9E37`, `9.91E37` (NaN).
 * @return true on a fully-consumed numeric field; false on malformed input.
 */
embed_bool protocore_scpi_parse_number(const char *s, embed_word len, double *out);

/**
 * @brief Parse a SCPI boolean response: `1`/`0` or `ON`/`OFF` (case-insensitive).
 * @return true on a recognized boolean; false otherwise.
 */
embed_bool protocore_scpi_parse_bool(const char *s, embed_word len, embed_bool *out);

/**
 * @brief Parse a SCPI string response: strip the surrounding single or double quotes and collapse a
 *        doubled quote (`""` or `''`) to one. Copies into @p out (NUL-terminated).
 * @return the unquoted length (excluding NUL), or 0 on a missing/mismatched quote or overflow.
 */
embed_word protocore_scpi_parse_string(const char *s, embed_word len, char *out, embed_word cap);

/**
 * @brief Parse an IEEE 488.2 arbitrary block: definite `#<n><n-length-digits><data>` or indefinite
 *        `#0<data>` (runs to the trailing newline). On success @p data points INTO @p buf.
 * @param buf       the destination buffer.
 * @param len       the number of bytes in @p buf.
 * @param data      receives a pointer to the first data byte.
 * @param data_len  receives the data byte count.
 * @param consumed  receives the total bytes the block occupied (header + data [+ the indefinite NL]).
 * @return true on a complete block; false if truncated or malformed.
 */
embed_bool protocore_scpi_parse_block(const embed_u8 *buf, embed_word len, const embed_u8 **data, embed_word *data_len,
                                      embed_word *consumed);

// ── IEEE 488.2 / SCPI status model (instrument side) ───────────────────────────────────────────

/** @brief One error/event queue entry. @ref msg points at a static or app-owned string. */
typedef struct
{
    embed_i16 number; ///< SCPI error number (negative = standard, positive = device-specific, 0 = no error)
    const char *msg;  ///< the description text (without the surrounding quotes)
} ScpiError;

/** @brief The IEEE 488.2 status registers + the SCPI error/event queue (one owned block). */
typedef struct
{
    embed_u8 esr;                              ///< Standard Event Status Register (latched events)
    embed_u8 ese;                              ///< Standard Event Status Enable mask (ESR -> ESB)
    embed_u8 sre;                              ///< Service Request Enable mask (STB -> MSS)
    embed_u8 summary;                          ///< app-set STB summary bits (QSB/MAV/OSB); merged into *STB?
    ScpiError queue[PROTOCORE_SCPI_ERR_QUEUE]; ///< the error/event queue (FIFO ring)
    embed_u8 head;                             ///< ring read index
    embed_u8 count;                            ///< entries currently queued
} ScpiStatus;

/** @brief Clear every register + the queue (power-on state). */
void protocore_scpi_status_init(ScpiStatus *s);

/** @brief Latch one or more ESR event bits (e.g. @ref SCPI_ESR_OPC). */
void protocore_scpi_event(ScpiStatus *s, embed_u8 esr_bits);

/**
 * @brief Enqueue an error/event and latch its ESR class bit (CME/EXE/DDE/QYE from the -1xx/-2xx/
 *        -3xx/-4xx number range). On overflow the tail entry becomes -350 "Queue overflow".
 * @param s    the status that holds the error queue and the ESR.
 * @param number the SCPI error number, for example -113 for an undefined header.
 * @param msg  the description; pass nullptr to use the standard text for a standard number.
 */
void protocore_scpi_push_error(ScpiStatus *s, embed_i16 number, const char *msg);

/**
 * @brief Pop the head error (the `SYSTem:ERRor?` action). When the queue is empty @p out becomes
 *        `0,"No error"`.
 * @return true if an error was dequeued; false if the queue was empty (out = the no-error entry).
 */
embed_bool protocore_scpi_pop_error(ScpiStatus *s, ScpiError *out);

/** @brief Compute the Status Byte: EAV (queue), ESB (esr & ese), the app summary bits, and MSS. */
embed_u8 protocore_scpi_stb(const ScpiStatus *s);

/** @brief The `*CLS` action: clear the ESR and empty the error/event queue (enables untouched). */
void protocore_scpi_cls(ScpiStatus *s);

/** @brief The standard SCPI message for a standard (negative) error number, or "" if unknown. */
const char *protocore_scpi_std_error(embed_i16 number);

/**
 * @brief Match an incoming command header against a SCPI short/long-form pattern.
 *
 * Case-insensitive. Each `:`-separated node in @p pattern has an uppercase run (the required short
 * form) followed by an optional lowercase tail (the long form); the input node must equal EITHER the
 * short form OR the whole long form (no other truncation). An optional numeric suffix is compared
 * with an omitted suffix defaulting to 1 (`OUTP` == `OUTPut1`). A trailing `?` in the pattern must
 * be matched by a `?` in the input. A `*`-prefixed pattern (common command) is matched whole,
 * case-insensitively. A leading `:` on the input (absolute path) is ignored.
 *
 * @return true if @p input (its header, up to the first space) matches @p pattern.
 */
embed_bool protocore_scpi_match(const char *input, embed_word input_len, const char *pattern);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SCPI

#endif // PROTOCORE_SCPI_H
