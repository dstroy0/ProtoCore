// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file lsv2.h
 * @brief Heidenhain LSV/2 telegram codec (PROTOCORE_ENABLE_LSV2) - a zero-heap codec for the LSV/2 protocol
 *        Heidenhain TNC controls (iTNC 530, TNC 320/620/640, ...) speak for DNC and data access over a
 *        serial link or, as implemented here, LSV/2-over-TCP (default port 19000). A CNC-native
 *        southbound source for the common European control, alongside `services/focas` (Fanuc) and
 *        `services/haas_mdc` (Haas).
 *
 * Wire framing (byte-exact, both directions): a telegram is a 4-byte big-endian payload-length prefix,
 * then a 4-character ASCII command / response mnemonic, then `payload-length` payload bytes. The length
 * counts ONLY the payload - the mnemonic is not included - so a telegram with no payload is exactly 8
 * bytes on the wire (e.g. a bare `T_OK` acknowledgement is `00 00 00 00 'T' '_' 'O' 'K'`). The command
 * mnemonics group into login / logout (`A_LG` / `A_LO`), file system (`C_*` write, `R_*` read), and
 * run / status inspection (`R_RI` / `R_ST` / `R_VR`). The control answers with a response mnemonic
 * (`T_OK` done, `T_FD` file-data finished, `S_*` a data reply, or `T_ER` / `T_BD` a two-byte
 * error-class + error-code).
 *
 * This codec owns the framing and the request builders: @ref protocore_lsv2_build frames an arbitrary
 * mnemonic + payload, @ref protocore_lsv2_parse slices one complete telegram off a byte stream (reporting how
 * many bytes it consumed so a caller can re-frame the rest), and the typed helpers build the common
 * requests (@ref protocore_lsv2_build_login, @ref protocore_lsv2_build_filename, @ref protocore_lsv2_build_run_info)
 * and read the response (@ref protocore_lsv2_is_ok, @ref protocore_lsv2_error). The TCP / serial link to the control is
 * the application's.
 *
 * Reference: the LSV/2 telegram framing + the command / response mnemonic set, cross-checked
 * byte-for-byte against the `pyLSV2` reference implementation (drunsinn/pyLSV2, the widely-used open
 * Python LSV/2 client) - the `!L` big-endian length prefix, the 4-character mnemonic, and the `!H`
 * big-endian run-info selector.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_LSV2_H
#define PROTOCORE_LSV2_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_LSV2

EMBED_BEGIN_DECLS

/** @brief Default LSV/2-over-TCP port a Heidenhain control listens on. */
#define PROTOCORE_LSV2_TCP_PORT 19000
/** @brief Every LSV/2 command / response mnemonic is exactly four ASCII characters. */
#define PROTOCORE_LSV2_MNEMONIC_LEN 4
/** @brief Fixed telegram header: a 4-byte length prefix + the 4-byte mnemonic (payload follows). */
#define PROTOCORE_LSV2_HEADER_LEN 8

// ── command mnemonics (CP -> control) ──────────────────────────────────────────────────────────
#define PROTOCORE_LSV2_CMD_LOGIN "A_LG"       ///< gain access to a privilege group (payload: login[+password])
#define PROTOCORE_LSV2_CMD_LOGOUT "A_LO"      ///< drop a privilege group (payload: optional login)
#define PROTOCORE_LSV2_CMD_FILE_LOAD "R_FL"   ///< read a file from the control (payload: filename)
#define PROTOCORE_LSV2_CMD_FILE_SEND "C_FL"   ///< send a file to the control (payload: filename)
#define PROTOCORE_LSV2_CMD_FILE_DELETE "C_FD" ///< delete a file (payload: filename)
#define PROTOCORE_LSV2_CMD_FILE_INFO "R_FI"   ///< read info about a file (payload: filename)
#define PROTOCORE_LSV2_CMD_DIR_CHANGE "C_DC"  ///< change the working directory (payload: path)
#define PROTOCORE_LSV2_CMD_DIR_MAKE "C_DM"    ///< create a directory (payload: path)
#define PROTOCORE_LSV2_CMD_DIR_DELETE "C_DD"  ///< delete a directory (payload: path)
#define PROTOCORE_LSV2_CMD_DIR_READ "R_DR"    ///< read directory contents
#define PROTOCORE_LSV2_CMD_DIR_INFO "R_DI"    ///< read info about the selected directory
#define PROTOCORE_LSV2_CMD_RUN_INFO "R_RI"    ///< read run info (payload: 2-byte big-endian selector)
#define PROTOCORE_LSV2_CMD_STATUS "R_ST"      ///< request remote status
#define PROTOCORE_LSV2_CMD_VERSION "R_VR"     ///< read control version / identity info
#define PROTOCORE_LSV2_CMD_PARAM "R_PR"       ///< read a parameter from the control

// ── response mnemonics (control -> CP) ─────────────────────────────────────────────────────────
#define PROTOCORE_LSV2_RSP_OK "T_OK"       ///< last transaction completed
#define PROTOCORE_LSV2_RSP_ERROR "T_ER"    ///< transaction error (payload: error-class, error-code)
#define PROTOCORE_LSV2_RSP_FIN "T_FD"      ///< all file data sent, transfer finished
#define PROTOCORE_LSV2_RSP_XFER_ERR "T_BD" ///< file-transfer error (payload: error-class, error-code)
#define PROTOCORE_LSV2_RSP_LONG "M_CC"     ///< a long-running operation completed
#define PROTOCORE_LSV2_RSP_RUN_INFO "S_RI" ///< run-info data reply
#define PROTOCORE_LSV2_RSP_STATUS "S_ST"   ///< status data reply
#define PROTOCORE_LSV2_RSP_VERSION "S_VR"  ///< version data reply
#define PROTOCORE_LSV2_RSP_FILE "S_FL"     ///< file-content data reply
#define PROTOCORE_LSV2_RSP_DIR "S_DR"      ///< directory-content data reply

// ── login privilege groups (payload for A_LG) ──────────────────────────────────────────────────
#define PROTOCORE_LSV2_LOGIN_INSPECT "INSPECT"   ///< read machine state / parameters
#define PROTOCORE_LSV2_LOGIN_FILE "FILE"         ///< file-system access
#define PROTOCORE_LSV2_LOGIN_DNC "DNC"           ///< DNC functions
#define PROTOCORE_LSV2_LOGIN_MONITOR "MONITOR"   ///< screen / keypad monitoring
#define PROTOCORE_LSV2_LOGIN_DIAG "DIAGNOSTICS"  ///< diagnostics
#define PROTOCORE_LSV2_LOGIN_PLCDEBUG "PLCDEBUG" ///< PLC debug

/** @brief Run-info selectors for @ref protocore_lsv2_build_run_info (the 2-byte `R_RI` argument). */
enum Lsv2RunInfo : embed_u16 // NOSONAR(cpp:S3642): unscoped so a selector converts to the 2-byte R_RI
                             // argument without a cast. No other enum in this header shares its value space
{
    LSV2_RI_EXEC_STATE = 23,   ///< program execution state (running / stopped / ...)
    LSV2_RI_SELECTED_PGM = 24, ///< currently selected program
    LSV2_RI_OVERRIDE = 25,     ///< feed / rapid / spindle override values
    LSV2_RI_PGM_STATE = 26,    ///< program status
};

/** @brief One parsed telegram: the 4-char mnemonic (NOT null-terminated) plus the payload slice, which
 *  points INTO the caller's buffer (zero-copy; the buffer must outlive the struct). */
typedef struct
{
    char mnemonic[PROTOCORE_LSV2_MNEMONIC_LEN];
    const embed_u8 *payload;
    embed_word payload_len;
} Lsv2Telegram;

/**
 * @brief Frame a telegram: a 4-byte big-endian @p payload_len, the 4-character @p mnemonic, then the
 *        payload. @p mnemonic must point at (at least) four characters. Exactly four are copied.
 * @return total bytes written (`PROTOCORE_LSV2_HEADER_LEN + payload_len`), or 0 on overflow / bad input.
 */
embed_word protocore_lsv2_build(embed_u8 *buf, embed_word cap, const char *mnemonic, const embed_u8 *payload,
                                embed_word payload_len);

/**
 * @brief Slice one complete telegram off @p buf: read the big-endian length prefix, and if the whole
 *        telegram (header + payload) is present, fill @p out and report the byte count via @p consumed
 *        (so the caller can advance past it and re-parse the remainder).
 * @return true if a complete telegram was found; false if fewer than `8 + payload_len` bytes are
 *         available yet (the caller should accumulate more).
 */
embed_bool protocore_lsv2_parse(const embed_u8 *buf, embed_word len, Lsv2Telegram *out, embed_word *consumed);

/**
 * @brief True if the parsed telegram's mnemonic equals the four characters at @p mnemonic4.
 */
embed_bool protocore_lsv2_is(const Lsv2Telegram *t, const char *mnemonic4);

/**
 * @brief Build a login telegram (`A_LG`): payload is the NUL-terminated privilege group (one of the
 *        `PROTOCORE_LSV2_LOGIN_*` strings), optionally followed by a NUL-terminated @p password.
 * @param buf      the destination buffer.
 * @param cap      the capacity of @p buf, in bytes.
 * @param login    the privilege group, one of the `PROTOCORE_LSV2_LOGIN_*` strings.
 * @param password pass nullptr for a group that needs no password.
 * @return total bytes written, or 0 on overflow / bad input.
 */
embed_word protocore_lsv2_build_login(embed_u8 *buf, embed_word cap, const char *login, const char *password);

/**
 * @brief Build a logout telegram (`A_LO`): payload is the NUL-terminated privilege group to drop, or
 *        empty when @p login is nullptr (log out of everything).
 * @return total bytes written, or 0 on overflow / bad input.
 */
embed_word protocore_lsv2_build_logout(embed_u8 *buf, embed_word cap, const char *login);

/**
 * @brief Build a filename-argument command: the 4-char @p mnemonic (`R_FL` / `C_FL` / `C_FD` / `C_DC` /
 *        `C_DM` / `C_DD` / `R_FI`) followed by the NUL-terminated @p filename as the payload.
 * @return total bytes written, or 0 on overflow / bad input.
 */
embed_word protocore_lsv2_build_filename(embed_u8 *buf, embed_word cap, const char *mnemonic, const char *filename);

/**
 * @brief Build a run-info request (`R_RI`) with @p info_code (an @ref Lsv2RunInfo selector) as a 2-byte
 *        big-endian payload.
 * @return total bytes written (always `PROTOCORE_LSV2_HEADER_LEN + 2` on success), or 0 on overflow.
 */
embed_word protocore_lsv2_build_run_info(embed_u8 *buf, embed_word cap, embed_u16 info_code);

/**
 * @brief True if the response is `T_OK` (transaction completed).
 */
embed_bool protocore_lsv2_is_ok(const Lsv2Telegram *t);

/**
 * @brief True if the response is an error mnemonic (`T_ER` transaction error or `T_BD` transfer error).
 */
embed_bool protocore_lsv2_is_error(const Lsv2Telegram *t);

/**
 * @brief Decode an error response's two-byte payload into @p err_class and @p err_code.
 * @return true on an error mnemonic (`T_ER` / `T_BD`) carrying exactly two payload bytes.
 */
embed_bool protocore_lsv2_error(const Lsv2Telegram *t, embed_u8 *err_class, embed_u8 *err_code);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LSV2

#endif // PROTOCORE_LSV2_H
