// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file web_terminal.h
 * @brief Browser "web serial" terminal over WebSocket (PROTOCORE_ENABLE_WEB_TERMINAL).
 *
 * A zero-heap equivalent of the WebSerial-style remote serial monitor: it serves
 * a self-contained terminal web page and a WebSocket endpoint on the same path.
 * Device output is broadcast to every connected browser; each line a browser
 * sends is delivered to a command callback. Rides the library's existing
 * WebSocket layer (no extra connection state). Thus it is TLS-agnostic - the page
 * auto-selects ws:// or wss:// from the page's own scheme.
 *
 * A line is built with the frame engine and handed over as text. Thus the shape is a
 * `static const mmgr_field[]` in rodata and not a format string parsed per call.
 *
 * @code
 *   static const mmgr_field SAID[] = {{MMGR_FK_LIT, 0, 10, "you said: "}, MMGR_STR,
 *                                   {MMGR_FK_LIT, 0, 1, "\n"}, MMGR_END};
 *   void on_cmd(const char *line, embed_u8 client) {
 *     char out[64];
 *     EMBED_CALL(numer.build, NumerosCfg, .out = out, .cap = EMBED_SIZEOF(out), .spec = SAID, .vals = (const
 * mmgr_fval[]){MMGR_VSTR(line)}, .nvals = 1); protocore_web_terminal_print(out);
 *   }
 *   void setup() {
 *     // ... wifi + on_http(...) ...
 *     protocore_web_terminal_begin("/terminal");
 *     protocore_web_terminal_on_command(on_cmd);
 *     begin_http(80);
 *   }
 * @endcode
 *
 * No-op stubs when PROTOCORE_ENABLE_WEB_TERMINAL is 0.
 */

#ifndef PROTOCORE_WEB_TERMINAL_H
#define PROTOCORE_WEB_TERMINAL_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_WEB_TERMINAL

EMBED_BEGIN_DECLS

// PROTOCORE_WEB_TERMINAL_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

/**
 * @brief Callback for a line typed in a connected browser terminal.
 * @param line       Null-terminated command text (no trailing newline).
 * @param client_id  WebSocket client index that sent it (ws_pool[] slot).
 */
typedef void (*TermCommandCb)(const char *line, embed_u8 client_id);

typedef void (*TermCommandCb)(const char *line, embed_u8 client_id);

/** @brief What begin takes. */
typedef struct
{
    const char *path;
} WebTerminalBeginArgs;

/** @brief What on_command takes. */
typedef struct
{
    TermCommandCb cb;
} WebTerminalOnCommandArgs;

/** @brief What print takes. */
typedef struct
{
    const char *s;
} WebTerminalPrintArgs;

/** @brief What println takes. */
typedef struct
{
    const char *s;
} WebTerminalPrintlnArgs;
typedef struct
{
    WebTerminalBeginArgs begin_args;
    WebTerminalOnCommandArgs on_command_args;
    WebTerminalPrintArgs print_args;
    WebTerminalPrintlnArgs println_args;
    embed_bool ok;
    embed_u16 value;
} WebTerminalVars;

/** @brief The operands and the outcome. */
extern WebTerminalVars WebTerminalV;

/** @brief The entries. */
typedef struct
{
    void (*const begin)(embed_u8 *work);
    void (*const on_command)(embed_u8 *work);
    void (*const print)(embed_u8 *work);
    void (*const println)(embed_u8 *work);
    void (*const client_count)(embed_u8 *work);
} WebTerminalNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in WebTerminalV, or a region of the borrow at a fixed offset.
void protocore_web_terminal_begin(embed_u8 *work);
void protocore_web_terminal_on_command(embed_u8 *work);
void protocore_web_terminal_print(embed_u8 *work);
void protocore_web_terminal_println(embed_u8 *work);
void protocore_web_terminal_client_count(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `WebTerminal.begin(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const WebTerminalNs WebTerminal __attribute__((unused)) = {
    .begin = protocore_web_terminal_begin,
    .on_command = protocore_web_terminal_on_command,
    .print = protocore_web_terminal_print,
    .println = protocore_web_terminal_println,
    .client_count = protocore_web_terminal_client_count,
};

/**
 * @brief The PROTOCORE_WEB_TERMINAL_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_web_terminal_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WEB_TERMINAL

#endif // PROTOCORE_WEB_TERMINAL_H
