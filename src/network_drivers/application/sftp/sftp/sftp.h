// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sftp.h
 * @brief SFTP protocol v3 wire codec (SSH_FXP_*, draft-ietf-secsh-filexfer-02) - the pure, host-testable
 *        half of the SSH SFTP subsystem (PROTOCORE_ENABLE_SSH_SFTP).
 *
 * SFTP runs as an SSH "subsystem" over a session channel: length-prefixed packets, each `uint32 length ||
 * byte type || …`. This file parses request packets and builds response packets into caller buffers - no
 * filesystem, no SSH, no Arduino, zero heap. The fs::FS binding + the channel glue live in
 * network_drivers/application/sftp/ssh_sftp.
 *
 * Everything is big-endian (SSH wire order). A "string" is a `uint32 length || bytes` field (not
 * NUL-terminated). Version 3 is the de-facto standard (the OpenSSH sftp client's default).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SFTP_H
#define PROTOCORE_SFTP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SSH_SFTP

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

#define PROTOCORE_SFTP_VERSION 3

// --- request message types (client -> server) ---
#define PROTOCORE_SSH_FXP_INIT 1
#define PROTOCORE_SSH_FXP_OPEN 3
#define PROTOCORE_SSH_FXP_CLOSE 4
#define PROTOCORE_SSH_FXP_READ 5
#define PROTOCORE_SSH_FXP_WRITE 6
#define PROTOCORE_SSH_FXP_LSTAT 7
#define PROTOCORE_SSH_FXP_FSTAT 8
#define PROTOCORE_SSH_FXP_SETSTAT 9
#define PROTOCORE_SSH_FXP_FSETSTAT 10
#define PROTOCORE_SSH_FXP_OPENDIR 11
#define PROTOCORE_SSH_FXP_READDIR 12
#define PROTOCORE_SSH_FXP_REMOVE 13
#define PROTOCORE_SSH_FXP_MKDIR 14
#define PROTOCORE_SSH_FXP_RMDIR 15
#define PROTOCORE_SSH_FXP_REALPATH 16
#define PROTOCORE_SSH_FXP_STAT 17
#define PROTOCORE_SSH_FXP_RENAME 18

// --- response message types (server -> client) ---
#define PROTOCORE_SSH_FXP_VERSION 2
#define PROTOCORE_SSH_FXP_STATUS 101
#define PROTOCORE_SSH_FXP_HANDLE 102
#define PROTOCORE_SSH_FXP_DATA 103
#define PROTOCORE_SSH_FXP_NAME 104
#define PROTOCORE_SSH_FXP_ATTRS 105

// --- status / error codes (PROTOCORE_SSH_FXP_STATUS) ---
#define PROTOCORE_SSH_FX_OK 0
#define PROTOCORE_SSH_FX_EOF 1
#define PROTOCORE_SSH_FX_NO_SUCH_FILE 2
#define PROTOCORE_SSH_FX_PERMISSION_DENIED 3
#define PROTOCORE_SSH_FX_FAILURE 4
#define PROTOCORE_SSH_FX_BAD_MESSAGE 5
#define PROTOCORE_SSH_FX_OP_UNSUPPORTED 8

// --- PROTOCORE_SSH_FXP_OPEN pflags ---
#define PROTOCORE_SSH_FXF_READ 0x00000001
#define PROTOCORE_SSH_FXF_WRITE 0x00000002
#define PROTOCORE_SSH_FXF_APPEND 0x00000004
#define PROTOCORE_SSH_FXF_CREAT 0x00000008
#define PROTOCORE_SSH_FXF_TRUNC 0x00000010
#define PROTOCORE_SSH_FXF_EXCL 0x00000020

// --- ATTRS flag word ---
#define PROTOCORE_SSH_FILEXFER_ATTR_SIZE 0x00000001
#define PROTOCORE_SSH_FILEXFER_ATTR_UIDGID 0x00000002
#define PROTOCORE_SSH_FILEXFER_ATTR_PERMS 0x00000004
#define PROTOCORE_SSH_FILEXFER_ATTR_ACMODTIME 0x00000008
#define PROTOCORE_SSH_FILEXFER_ATTR_EXTENDED 0x80000000

// POSIX mode bits used in the permissions attr / longname (S_IFDIR / S_IFREG + rwx).
#define PROTOCORE_SFTP_S_IFDIR 0040000
#define PROTOCORE_SFTP_S_IFREG 0100000

/** @brief A decoded/encoded ATTRS blob (only the v3 fields the server sets/reads). */
typedef struct
{
    embed_u32 flags;       ///< which fields below are present (SSH_FILEXFER_ATTR_*)
    embed_u64 size;        ///< file size (ATTR_SIZE)
    embed_u32 permissions; ///< POSIX mode incl. S_IFDIR/S_IFREG (ATTR_PERMISSIONS)
    embed_u32 atime;       ///< access time, unix epoch (ATTR_ACMODTIME)
    embed_u32 mtime;       ///< modify time, unix epoch (ATTR_ACMODTIME)
} SftpAttrs;

typedef struct
{
    const embed_u8 *p;
    embed_word len;
    embed_word off;
    embed_bool ok; ///< false once any read ran past the end (all further reads are no-ops)
} SftpReader;

typedef struct
{
    embed_u8 *p;
    embed_word cap;
    embed_word off; ///< current write position (starts at 4, past the reserved length prefix)
    embed_bool ovf; ///< set once a write would exceed cap
} SftpWriter;

/** @brief What rd_init takes: r, payload, len. */
typedef struct
{
    SftpReader *r;
    const embed_u8 *payload;
    embed_word len;
} SftpRdInitArgs;

/** @brief What rd_u8 takes: r. */
typedef struct
{
    SftpReader *r;
} SftpRdU8Args;

/** @brief What rd_u32 takes: r. */
typedef struct
{
    SftpReader *r;
} SftpRdU32Args;

/** @brief What rd_u64 takes: r. */
typedef struct
{
    SftpReader *r;
} SftpRdU64Args;

/** @brief What rd_string takes: r, out, out_len. */
typedef struct
{
    SftpReader *r;
    const embed_u8 **out;
    embed_u32 *out_len;
} SftpRdStringArgs;

/** @brief What rd_attrs takes: r, a. */
typedef struct
{
    SftpReader *r;
    SftpAttrs *a;
} SftpRdAttrsArgs;

/** @brief What wr_init takes: w, out, cap. */
typedef struct
{
    SftpWriter *w;
    embed_u8 *out;
    embed_word cap;
} SftpWrInitArgs;

/** @brief What wr_u8 takes: w, v. */
typedef struct
{
    SftpWriter *w;
    embed_u8 v;
} SftpWrU8Args;

/** @brief What wr_u32 takes: w, v. */
typedef struct
{
    SftpWriter *w;
    embed_u32 v;
} SftpWrU32Args;

/** @brief What wr_u64 takes: w, v. */
typedef struct
{
    SftpWriter *w;
    embed_u64 v;
} SftpWrU64Args;

/** @brief What wr_bytes takes: w, b, n. */
typedef struct
{
    SftpWriter *w;
    const void *b;
    embed_word n;
} SftpWrBytesArgs;

/** @brief What wr_string takes: w, s, n. */
typedef struct
{
    SftpWriter *w;
    const void *s;
    embed_u32 n;
} SftpWrStringArgs;

/** @brief What wr_attrs takes: w, a. */
typedef struct
{
    SftpWriter *w;
    const SftpAttrs *a;
} SftpWrAttrsArgs;

/** @brief What wr_finish takes: w. */
typedef struct
{
    SftpWriter *w;
} SftpWrFinishArgs;

/** @brief What wr_pos takes: w. */
typedef struct
{
    const SftpWriter *w;
} SftpWrPosArgs;

/** @brief What wr_patch_u32 takes: w, at, v. */
typedef struct
{
    SftpWriter *w;
    embed_word at;
    embed_u32 v;
} SftpWrPatchU32Args;

/** @brief What frame_len takes: buf, have, max. */
typedef struct
{
    const embed_u8 *buf;
    embed_word have;
    embed_word max;
} SftpFrameLenArgs;

/** @brief What build_version takes: version, out, cap. */
typedef struct
{
    embed_u32 version; ///< the version of the session
    embed_u8 *out;
    embed_word cap;
} SftpBuildVersionArgs;

/** @brief What build_status takes: id, code, msg, no_text, out, cap. */
typedef struct
{
    embed_u32 id;
    embed_u32 code;
    const char *msg;
    embed_bool no_text; ///< true for a session below version 3, where a STATUS has no message and no language tag
    embed_u8 *out;
    embed_word cap;
} SftpBuildStatusArgs;

/** @brief What build_handle takes: id, handle, hlen, out, cap. */
typedef struct
{
    embed_u32 id;
    const void *handle;
    embed_u32 hlen;
    embed_u8 *out;
    embed_word cap;
} SftpBuildHandleArgs;

/** @brief What build_attrs takes: id, a, out, cap. */
typedef struct
{
    embed_u32 id;
    const SftpAttrs *a;
    embed_u8 *out;
    embed_word cap;
} SftpBuildAttrsArgs;

/** @brief The octets of a DATA packet in front of its data: the length, the type, the id and the count. */
#define PROTOCORE_SFTP_DATA_HEAD 13u

/** @brief What build_data takes: id, data, dlen, out, cap. With no @c data, the octets are in @c out already, behind
 * PROTOCORE_SFTP_DATA_HEAD octets. */
typedef struct
{
    embed_u32 id;
    const void *data;
    embed_u32 dlen;
    embed_u8 *out;
    embed_word cap;
} SftpBuildDataArgs;

/** @brief What build_name1 takes: id, name, longname, a, out, cap. */
typedef struct
{
    embed_u32 id;
    const char *name;
    const char *longname;
    const SftpAttrs *a;
    embed_u8 *out;
    embed_word cap;
} SftpBuildName1Args;

/** @brief What format_longname takes: is_dir, perms, size, mtime, ... */
typedef struct
{
    embed_bool is_dir;
    embed_u32 perms;
    embed_u64 size;
    embed_u32 mtime;
    const char *name;
    char *out;
    embed_word cap;
} SftpFormatLongnameArgs;

/**
 * @brief SFTP protocol v3 wire codec (SSH_FXP_*, draft-ietf-secsh-filexfer-02) - the pure, host-testable half of the
 * SSH SFTP subsystem (PROTOCORE_ENABLE_SSH_SFTP).
 *
 * A caller sets the members that a call takes, and calls it through ::Sftp with the bytes that
 * it runs out of. The caller then reads the outcome off the same handle.
 *
 * @code{.c}
 *   Sftp.rd_init_args.r = ...;
 *   Sftp.rd_init_args.payload = ...;
 *   Sftp.rd_init_args.len = ...;
 *   Sftp.rd_init(work);
 * @endcode
 *
 * @var SftpVars::rd_init_args
 *                              what rd_init takes: r, payload, len
 * @var SftpVars::rd_u8_args
 *                            what rd_u8 takes: r
 * @var SftpVars::rd_u32_args
 *                             what rd_u32 takes: r
 * @var SftpVars::rd_u64_args
 *                             what rd_u64 takes: r
 * @var SftpVars::rd_string_args
 *                                what rd_string takes: r, out, out_len
 * @var SftpVars::rd_attrs_args
 *                               what rd_attrs takes: r, a
 * @var SftpVars::wr_init_args
 *                              what wr_init takes: w, out, cap
 * @var SftpVars::wr_u8_args
 *                            what wr_u8 takes: w, v
 * @var SftpVars::wr_u32_args
 *                             what wr_u32 takes: w, v
 * @var SftpVars::wr_u64_args
 *                             what wr_u64 takes: w, v
 * @var SftpVars::wr_bytes_args
 *                               what wr_bytes takes: w, b, n
 * @var SftpVars::wr_string_args
 *                                what wr_string takes: w, s, n
 * @var SftpVars::wr_attrs_args
 *                               what wr_attrs takes: w, a
 * @var SftpVars::wr_finish_args
 *                                what wr_finish takes: w
 * @var SftpVars::wr_pos_args
 *                             what wr_pos takes: w
 * @var SftpVars::wr_patch_u32_args
 *                                   what wr_patch_u32 takes: w, at, v
 * @var SftpVars::frame_len_args
 *                                what frame_len takes: buf, have, max
 * @var SftpVars::build_version_args
 *                                    what build_version takes: version, out, cap
 * @var SftpVars::build_status_args
 *                                   what build_status takes: id, code, msg, no_text, out, cap
 * @var SftpVars::build_handle_args
 *                                   what build_handle takes: id, handle, hlen, out, cap
 * @var SftpVars::build_attrs_args
 *                                  what build_attrs takes: id, a, out, cap
 * @var SftpVars::build_data_args
 *                                 what build_data takes: id, data, dlen, out, cap
 * @var SftpVars::build_name1_args
 *                                  what build_name1 takes: id, name, longname, a, out, cap
 * @var SftpVars::format_longname_args
 *                                      what format_longname takes: is_dir, perms, size, mtime,
 * @var SftpVars::ok
 *                    a call's true/false outcome
 * @var SftpVars::value
 *                       the value a call reports
 * @var SftpVars::u32
 *                     what a call reports
 * @var SftpVars::u64
 *                     what a call reports
 * @var SftpVars::n
 *                   the length of the written string, without the NUL, clamped to cap-1
 * @var SftpNs::rd_init
 *                       rd_init
 * @var SftpNs::rd_u8
 *                     rd_u8
 * @var SftpNs::rd_u32
 *                      rd_u32
 * @var SftpNs::rd_u64
 *                      rd_u64
 * @var SftpNs::rd_string
 *                         read a `uint32 len || bytes` string as a pointer into the payload ...
 * @var SftpNs::rd_attrs
 *                        parse an ATTRS blob (only known fields kept; unknown/extended ...
 * @var SftpNs::wr_init
 *                       wr_init
 * @var SftpNs::wr_u8
 *                     wr_u8
 * @var SftpNs::wr_u32
 *                      wr_u32
 * @var SftpNs::wr_u64
 *                      wr_u64
 * @var SftpNs::wr_bytes
 *                        wr_bytes
 * @var SftpNs::wr_string
 *                         wr_string
 * @var SftpNs::wr_attrs
 *                        wr_attrs
 * @var SftpNs::wr_finish
 *                         backfill the length prefix (= off-4). @c n is the total packet length, or 0 on an
 *                         overflow
 * @var SftpNs::wr_pos
 *                      the position of the next byte that the writer puts. A caller keeps it for a later patch.
 * @var SftpNs::wr_patch_u32
 *                            overwrite a big-endian uint32 that the writer put at @c at. A patch past the cap
 *                            does nothing.
 * @var SftpNs::frame_len
 *                         the full length of the leading packet in buf (4-byte prefix + ...
 * @var SftpNs::build_version
 *                             build_version
 * @var SftpNs::build_status
 *                            build_status
 * @var SftpNs::build_handle
 *                            build_handle
 * @var SftpNs::build_attrs
 *                           build_attrs
 * @var SftpNs::build_data
 *                          PROTOCORE_SSH_FXP_DATA with data[0..dlen)
 * @var SftpNs::build_name1
 *                           PROTOCORE_SSH_FXP_NAME with one entry (filename + longname + attrs) ...
 * @var SftpNs::format_longname
 *                               format a Unix `ls -l`-style longname for a NAME entry, e.g. ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    SftpRdInitArgs rd_init_args;
    SftpRdU8Args rd_u8_args;
    SftpRdU32Args rd_u32_args;
    SftpRdU64Args rd_u64_args;
    SftpRdStringArgs rd_string_args;
    SftpRdAttrsArgs rd_attrs_args;
    SftpWrInitArgs wr_init_args;
    SftpWrU8Args wr_u8_args;
    SftpWrU32Args wr_u32_args;
    SftpWrU64Args wr_u64_args;
    SftpWrBytesArgs wr_bytes_args;
    SftpWrStringArgs wr_string_args;
    SftpWrAttrsArgs wr_attrs_args;
    SftpWrFinishArgs wr_finish_args;
    SftpWrPosArgs wr_pos_args;
    SftpWrPatchU32Args wr_patch_u32_args;
    SftpFrameLenArgs frame_len_args;
    SftpBuildVersionArgs build_version_args;
    SftpBuildStatusArgs build_status_args;
    SftpBuildHandleArgs build_handle_args;
    SftpBuildAttrsArgs build_attrs_args;
    SftpBuildDataArgs build_data_args;
    SftpBuildName1Args build_name1_args;
    SftpFormatLongnameArgs format_longname_args;
    embed_bool ok;
    embed_u8 value;
    embed_u32 u32;
    embed_u64 u64;
    embed_word n;
} SftpVars;

/** @brief The operands and the outcome. */
extern SftpVars SftpV;

/** @brief The entries. */
typedef struct
{
    void (*const rd_init)(const embed_u8 *work);
    void (*const rd_u8)(const embed_u8 *work);
    void (*const rd_u32)(const embed_u8 *work);
    void (*const rd_u64)(const embed_u8 *work);
    void (*const rd_string)(const embed_u8 *work);
    void (*const rd_attrs)(const embed_u8 *work);
    void (*const wr_init)(const embed_u8 *work);
    void (*const wr_u8)(const embed_u8 *work);
    void (*const wr_u32)(const embed_u8 *work);
    void (*const wr_u64)(const embed_u8 *work);
    void (*const wr_bytes)(const embed_u8 *work);
    void (*const wr_string)(const embed_u8 *work);
    void (*const wr_attrs)(const embed_u8 *work);
    void (*const wr_finish)(const embed_u8 *work);
    void (*const wr_pos)(const embed_u8 *work);
    void (*const wr_patch_u32)(const embed_u8 *work);
    void (*const frame_len)(const embed_u8 *work);
    void (*const build_version)(const embed_u8 *work);
    void (*const build_status)(const embed_u8 *work);
    void (*const build_handle)(const embed_u8 *work);
    void (*const build_attrs)(const embed_u8 *work);
    void (*const build_data)(const embed_u8 *work);
    void (*const build_name1)(const embed_u8 *work);
    void (*const format_longname)(const embed_u8 *work);
} SftpNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SftpV, or a region of the borrow at a fixed offset.
void protocore_sftp_rd_init(const embed_u8 *work);
void protocore_sftp_rd_u8(const embed_u8 *work);
void protocore_sftp_rd_u32(const embed_u8 *work);
void protocore_sftp_rd_u64(const embed_u8 *work);
void protocore_sftp_rd_string(const embed_u8 *work);
void protocore_sftp_rd_attrs(const embed_u8 *work);
void protocore_sftp_wr_init(const embed_u8 *work);
void protocore_sftp_wr_u8(const embed_u8 *work);
void protocore_sftp_wr_u32(const embed_u8 *work);
void protocore_sftp_wr_u64(const embed_u8 *work);
void protocore_sftp_wr_bytes(const embed_u8 *work);
void protocore_sftp_wr_string(const embed_u8 *work);
void protocore_sftp_wr_attrs(const embed_u8 *work);
void protocore_sftp_wr_finish(const embed_u8 *work);
void protocore_sftp_wr_pos(const embed_u8 *work);
void protocore_sftp_wr_patch_u32(const embed_u8 *work);
void protocore_sftp_frame_len(const embed_u8 *work);
void protocore_sftp_build_version(const embed_u8 *work);
void protocore_sftp_build_status(const embed_u8 *work);
void protocore_sftp_build_handle(const embed_u8 *work);
void protocore_sftp_build_attrs(const embed_u8 *work);
void protocore_sftp_build_data(const embed_u8 *work);
void protocore_sftp_build_name1(const embed_u8 *work);
void protocore_sftp_format_longname(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Sftp.rd_init(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const SftpNs Sftp EMBED_UNUSED = {
    .rd_init = protocore_sftp_rd_init,
    .rd_u8 = protocore_sftp_rd_u8,
    .rd_u32 = protocore_sftp_rd_u32,
    .rd_u64 = protocore_sftp_rd_u64,
    .rd_string = protocore_sftp_rd_string,
    .rd_attrs = protocore_sftp_rd_attrs,
    .wr_init = protocore_sftp_wr_init,
    .wr_u8 = protocore_sftp_wr_u8,
    .wr_u32 = protocore_sftp_wr_u32,
    .wr_u64 = protocore_sftp_wr_u64,
    .wr_bytes = protocore_sftp_wr_bytes,
    .wr_string = protocore_sftp_wr_string,
    .wr_attrs = protocore_sftp_wr_attrs,
    .wr_finish = protocore_sftp_wr_finish,
    .wr_pos = protocore_sftp_wr_pos,
    .wr_patch_u32 = protocore_sftp_wr_patch_u32,
    .frame_len = protocore_sftp_frame_len,
    .build_version = protocore_sftp_build_version,
    .build_status = protocore_sftp_build_status,
    .build_handle = protocore_sftp_build_handle,
    .build_attrs = protocore_sftp_build_attrs,
    .build_data = protocore_sftp_build_data,
    .build_name1 = protocore_sftp_build_name1,
    .format_longname = protocore_sftp_format_longname,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH_SFTP

#endif // PROTOCORE_SFTP_H
