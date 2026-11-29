// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file telnet.h
 * @brief Layer 6/7 - minimal RFC 854 Telnet server (PROTOCORE_ENABLE_TELNET).
 *
 * A zero-heap line-oriented Telnet console dispatched from the session layer's
 * ProtoConn::PROTO_TELNET arms (the same way SSH is dispatched to ssh_conn). On connect it
 * negotiates server-side echo + suppress-go-ahead (so the client runs in
 * character mode and the server draws the line), accumulates a line, echoes
 * keystrokes (with backspace handling), and hands each completed line to a
 * command callback. Output can be pushed to all connected clients.
 *
 * Telnet is plaintext - no authentication or encryption. Use it only on a
 * trusted network; prefer SSH or the WebSocket terminal otherwise.
 *
 * Usage:
 * @code
 *   server.listen(23, ProtoConn::PROTO_TELNET);     // open the Telnet port
 *   protocore_telnet_on_command(my_cmd_handler);   // void(const char *line, uint8_t id)
 * @endcode
 */

#ifndef PROTOCORE_TELNET_H
#define PROTOCORE_TELNET_H

#include "numeros_scribo/numeros_scribo.h"
#include "protocore_config.h"

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_TELNET

/** @brief Called with each completed input line (NUL-terminated, no CR/LF) and its client id. */
typedef void (*TelnetCommandCb)(const char *line, uint8_t conn_id);

struct ProtoHandler;

/** @brief RFC 854 NVT data: what a write puts on the terminal, as a line or as a field set. */
typedef struct
{
    const char *text;       ///< a line of NVT ASCII
    const mmgr_field *spec; ///< the field layout a frame is built from
    const mmgr_fval *val;   ///< the values that fill it
    size_t nv;              ///< how many
} TelnetOutArgs;

/**
 * @brief The console an application drives, and the three arms the session layer turns.
 *
 * The first five are the application's; the three after them are called for a
 * ProtoConn::PROTO_TELNET slot and are not an application's business.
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
 *                               text to every connected client, no trailing newline added
 * @var TelnetNs::println
 *                               text + CRLF to every connected client
 * @var TelnetNs::frame
 *                               build @c out.spec and broadcast it. The shape is a `static const
 *                               mmgr_field[]` the caller declares. Thus a console line costs a table
 *                               walk and not a format-string parse, and one longer than
 *                               TELNET_BUF_SIZE is dropped and not clipped mid-word
 * @var TelnetNs::client_count
 *                               connected clients
 * @var TelnetNs::accept
 *                               a connection was accepted on TCP slot @c slot
 * @var TelnetNs::rx
 *                               process the received bytes for the connection on @c slot
 * @var TelnetNs::close
 *                               the connection on @c slot closed; release its state
 * @var TelnetNs::proto_handler
 *                               the ProtoHandler the builtins list installs, which is what keeps
 *                               this module free of a dependency on the session layer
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
    uint8_t slot;       ///< the NVT every call names
    TelnetCommandCb cb; ///< what a received command line is dispatched to
    TelnetOutArgs out;  ///< what a write puts on the NVT
    uint8_t u8;
    const struct ProtoHandler *handler;
} TelnetVars;

/** @brief The operands and the outcome. */
extern TelnetVars TelnetV;

/** @brief The entries. */
typedef struct
{
    void (*const on_command)(uint8_t *work);
    void (*const print)(uint8_t *work);
    void (*const println)(uint8_t *work);
    void (*const frame)(uint8_t *work);
    void (*const client_count)(uint8_t *work);
    void (*const accept)(uint8_t *work);
    void (*const rx)(uint8_t *work);
    void (*const close)(uint8_t *work);
    void (*const proto_handler)(const uint8_t *work);
} TelnetNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in TelnetV, or a region of the borrow at a fixed offset.
void protocore_telnet_on_command(uint8_t *work);
void protocore_telnet_print(uint8_t *work);
void protocore_telnet_println(uint8_t *work);
void protocore_telnet_frame(uint8_t *work);
void protocore_telnet_client_count(uint8_t *work);
void protocore_telnet_accept(uint8_t *work);
void protocore_telnet_rx(uint8_t *work);
void protocore_telnet_close(uint8_t *work);
void protocore_telnet_proto_handler(const uint8_t *work);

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
uint8_t *protocore_telnet_span(void);

#endif // PROTOCORE_ENABLE_TELNET

EMBED_END_DECLS

#endif // PROTOCORE_TELNET_H
