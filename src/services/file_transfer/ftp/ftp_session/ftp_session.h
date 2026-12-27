// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ftp_session.h
 * @brief FTP client session driver: the two sockets the ftp.h codec deliberately does not own.
 *
 * ftp.h is pure bytes-on-the-wire. This is the other half: it drives a real control connection
 * (`protocore_client_*`) through the RFC 959 login -> TYPE I -> passive-mode -> transfer -> QUIT
 * sequence, opens the second (data) connection the server names, and streams a payload across it.
 *
 * The payload is **pulled**, not pushed: the caller supplies a `protocore_ftp_source` that fills a chunk at
 * a given offset. So the bytes can come from anywhere - a file, a sensor log, or the core-dump
 * partition (`protocore_exc_coredump_read`) - without this owner knowing about any of them, and nothing
 * ever has to fit in RAM at once.
 *
 * Non-blocking: a call advances the sequence as far as the sockets allow, then reports
 * ::PROTOCORE_FTP_BUSY. A reply is bounded by PROTOCORE_FTP_TIMEOUT_MS.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_FTP_SESSION_H
#define PROTOCORE_FTP_SESSION_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_FTP_SESSION

EMBED_BEGIN_DECLS

// PROTOCORE_FTP_SESSION_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

/** @brief Where a transfer stands. */
EMBED_ENUM_BYTE(protocore_ftp_state,
                PROTOCORE_FTP_READY = 0, ///< the server confirmed the completed transfer
                PROTOCORE_FTP_BUSY,      ///< the sockets have no more to give; ask again on the next tick
                PROTOCORE_FTP_FAILED,    ///< the sequence broke, or a reply passed its deadline
);

/** @brief Where to connect and who to log in as. */
typedef struct
{
    const char *host; ///< server hostname or dotted-quad
    embed_u16 port;   ///< control port, or 0 for the default 21
    const char *user; ///< username, or nullptr for "anonymous"
    const char *pass; ///< password, or nullptr for "" (anonymous)
} FtpTarget;

/**
 * @brief Fill up to @p cap bytes of the payload starting at @p offset.
 *
 * Called repeatedly with ascending offsets until the declared total is sent. Returning fewer than
 * @p cap bytes ends the transfer early and fails it. Thus a source that cannot satisfy a chunk should
 * return 0 and not pad.
 *
 * @return bytes written into @p buf.
 */
typedef embed_word (*protocore_ftp_source)(void *ctx, embed_word offset, embed_u8 *buf, embed_word cap);

/** @brief What store takes: target, remote_path, total, ... */
typedef struct
{
    const FtpTarget *target;
    const char *remote_path;
    embed_word total;
    protocore_ftp_source src;
    void *ctx;
} FtpSessionStoreArgs;

/**
 * @brief FTP client session driver: the two sockets the ftp.h codec deliberately does not own. ftp.h is pure
 * bytes-on-the-wire.
 *
 * A caller sets the members a call takes, invokes it through ::FtpSession with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   FtpSession.store_args.target = ...;
 *   FtpSession.store_args.remote_path = ...;
 *   FtpSession.store_args.total = ...;
 *   FtpSession.store_args.src = ...;
 *   FtpSession.store_args.ctx = ...;
 *   FtpSession.store(work);
 *   // Result: FtpSession.value
 * @endcode
 *
 * @var FtpSessionVars::store_args
 *                                  what store takes: target, remote_path, total,
 * @var FtpSessionVars::ok
 *                          a call's true/false outcome
 * @var FtpSessionVars::value
 *                             ::PROTOCORE_FTP_READY only if the server confirmed the completed ...
 * @var FtpSessionNs::store
 *                           upload total bytes pulled from src to remote_path (RFC 959 STOR). ...
 *
 * @c work is PROTOCORE_FTP_SESSION_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    FtpSessionStoreArgs store_args;
    embed_bool ok;
    protocore_ftp_state value;
} FtpSessionVars;

/** @brief The operands and the outcome. */
extern FtpSessionVars FtpSessionV;

/** @brief The entries. */
typedef struct
{
    void (*const store)(embed_u8 *work);
} FtpSessionNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in FtpSessionV, or a region of the borrow at a fixed offset.
void protocore_ftp_session_store(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `FtpSession.store(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const FtpSessionNs FtpSession __attribute__((unused)) = {
    .store = protocore_ftp_session_store,
};

/**
 * @brief The PROTOCORE_FTP_SESSION_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_ftp_session_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FTP_SESSION

#endif // PROTOCORE_FTP_SESSION_H
