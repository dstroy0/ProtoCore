// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file telnet.h
 * @brief Layer 6/7 - minimal RFC 854 Telnet server (PROTOCORE_ENABLE_TELNET).
 *
 * A zero-heap line-oriented Telnet console. The ProtoConn::PROTO_TELNET arms of the session
 * layer dispatch to it, as they dispatch SSH to ssh_conn. On connect it negotiates server-side
 * echo + suppress-go-ahead. Thus the client runs in character mode, and the server draws the
 * line.
 *
 * The console adds keystrokes to a line, and echoes them (with backspace). It gives each
 * completed line to a command callback. The application can push output to all connected clients.
 *
 * Telnet is plaintext - no authentication or encryption. Use it only on a
 * trusted network; prefer SSH or the WebSocket terminal otherwise.
 *
 * Usage:
 * @code
 *   server.listen(23, ProtoConn::PROTO_TELNET);     // open the Telnet port
 *   protocore_telnet_on_command(my_cmd_handler);   // void(const char *line, embed_u8 id)
 * @endcode
 */

#ifndef PROTOCORE_TELNET_H
#define PROTOCORE_TELNET_H

#include "numeros_scribo/numeros_scribo.h"
#include "protocore_config.h"

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_TELNET

/** @brief Called with each completed input line (NUL-terminated, no CR/LF) and its client id. */
typedef void (*TelnetCommandCb)(const char *line, embed_u8 conn_id);

struct ProtoHandler;

/** @brief RFC 854 NVT data: what a write puts on the terminal, as a line or as a field set. */
typedef struct
{
    const char *text;       ///< a line of NVT ASCII
    const mmgr_field *spec; ///< the field layout of a frame
    const mmgr_fval *val;   ///< the values that fill it
    embed_word nv;          ///< how many
} TelnetOutArgs;

/**
 * @brief The console an application drives, and the three arms the session layer turns.
 *
 * The first five are for the application. The session layer calls the three after them for a
 * ProtoConn::PROTO_TELNET connection, and an application does not call them.
 *
 * A caller sets the members a call takes, invokes it through ::Telnet, and reads the outcome off
 * the same handle.
 *
 * @var TelnetVars::slot
 *                                 the connection a call acts on
 * @var TelnetVars::cb
 *                                 the per-line command handler an install registers
 * @var TelnetVars::out
 *                                 what a write puts on the NVT: a line, or a field set
 * @var TelnetVars::u8
 *                                 a call's 8-bit outcome
 * @var TelnetVars::handler
 *                                 the ProtoHandler a lookup reports
 * @var TelnetNs::on_command
 *                               register the per-line command handler
 * @var TelnetNs::print
 *                               text to every connected client, with no newline after it
 * @var TelnetNs::println
 *                               text + CRLF to every connected client
 * @var TelnetNs::frame
 *                               build @c out.spec and broadcast it. The shape is a `static const
 *                               mmgr_field[]` that the caller declares. Thus a console line costs a
 *                               table walk, and not a parse of a format string. The frame drops a
 *                               line longer than TELNET_BUF_SIZE, and does not cut it in a word.
 * @var TelnetNs::client_count
 *                               connected clients
 * @var TelnetNs::accept
 *                               the listener accepted a connection on @c slot
 * @var TelnetNs::rx
 *                               process the received bytes for the connection on @c slot
 * @var TelnetNs::close
 *                               the connection on @c slot closed; release its state
 * @var TelnetNs::proto_handler
 *                               the ProtoHandler that the builtins list installs. Thus this module
 *                               has no dependency on the session layer.
 *
 * @code
 *   static const mmgr_field HEAP[] = {{MMGR_FK_LIT, 0, 11, "free heap: "}, MMGR_U32,
 *                                   {MMGR_FK_LIT, 0, 8, " bytes\r\n"}, MMGR_END};
 *   Telnet.out.spec = HEAP;
 *   Telnet.out.val  = (const mmgr_fval[]){MMGR_VU32(free_heap_bytes())};
 *   Telnet.out.nv   = 1;
 *   Telnet.frame(Telnet.internal);
 * @endcode
 */

typedef struct
{
    embed_u8 slot;      ///< the NVT every call names
    TelnetCommandCb cb; ///< the callback that gets a received command line
    TelnetOutArgs out;  ///< what a write puts on the NVT
    embed_u8 u8;
    const struct ProtoHandler *handler;
} TelnetVars;

/** @brief The operands and the outcome. */
extern TelnetVars TelnetV;

/** @brief The entries. */
typedef struct
{
    void (*const on_command)(embed_u8 *work);
    void (*const print)(embed_u8 *work);
    void (*const println)(embed_u8 *work);
    void (*const frame)(embed_u8 *work);
    void (*const client_count)(embed_u8 *work);
    void (*const accept)(embed_u8 *work);
    void (*const rx)(embed_u8 *work);
    void (*const close)(embed_u8 *work);
    void (*const proto_handler)(const embed_u8 *work);
} TelnetNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TelnetV, or a region of the borrow at a fixed offset.
void protocore_telnet_on_command(embed_u8 *work);
void protocore_telnet_print(embed_u8 *work);
void protocore_telnet_println(embed_u8 *work);
void protocore_telnet_frame(embed_u8 *work);
void protocore_telnet_client_count(embed_u8 *work);
void protocore_telnet_accept(embed_u8 *work);
void protocore_telnet_rx(embed_u8 *work);
void protocore_telnet_close(embed_u8 *work);
void protocore_telnet_proto_handler(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Telnet.on_command(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const TelnetNs Telnet __attribute__((unused)) = {
    .on_command = protocore_telnet_on_command,
    .print = protocore_telnet_print,
    .println = protocore_telnet_println,
    .frame = protocore_telnet_frame,
    .client_count = protocore_telnet_client_count,
    .accept = protocore_telnet_accept,
    .rx = protocore_telnet_rx,
    .close = protocore_telnet_close,
    .proto_handler = protocore_telnet_proto_handler,
};

/**
 * @brief The PROTOCORE_TELNET_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_telnet_span(void);

#endif // PROTOCORE_ENABLE_TELNET

EMBED_END_DECLS

#endif // PROTOCORE_TELNET_H
