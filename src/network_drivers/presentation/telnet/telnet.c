// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file telnet.c
 * @brief Minimal RFC 854 Telnet server implementation.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_TELNET

#include "cellularum_laboro/cellularum_laboro.h" // str: the bounded-run walks
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/telnet/telnet.h"
#include "numeros_scribo/numeros_scribo.h" // numer.build: a console line is a spec, not a format string
#include "server/core/worker/worker.h"     // The persistent end that holds the state of this module.

#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the connection of a call
#include "server/core/proto_handler/proto_handler.h"

EMBED_BEGIN_DECLS

// Telnet protocol bytes (RFC 854 / 858 / 857).
#define T_SE 240
#define T_SB 250
#define T_WILL 251
#define T_WONT 252
#define T_DO 253
#define T_DONT 254
#define T_IAC 255
#define OPT_ECHO 1
#define OPT_SGA 3

// The IAC parser state of a connection. The states exclude each other, and none is a wire value.
EMBED_ENUM_BYTE(TelnetState, TN_NORMAL, TN_IAC, TN_OPT, TN_SB, TN_SB_IAC);

typedef struct
{
    embed_u8 slot;
    embed_bool used;
    TelnetState st;    // IAC parser state
    embed_u8 cmd;      // pending WILL/WONT/DO/DONT
    embed_bool saw_cr; // last data byte was CR: the next one completes CR LF or CR NUL
    embed_u16 len;     // bytes in line[]
    char line[TELNET_BUF_SIZE];
} Nvt;

/**
 * @brief The compile-time storage of the console: the connection table.
 *
 * All BSS. Thus a telnet client costs no heap.
 */
struct TelnetStorage
{
    Nvt tn[MAX_TELNET_CONNS];
    embed_u8 rx[PROTOCORE_TELNET_RX_CHUNK]; ///< one piece of the receive ring, for the IAC walk
    TelnetCommandCb cmd_cb;                 ///< the callback that gets a completed line
    Nvt *conn;                              ///< the row of the connection that a call names, or EMBED_NULL
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define TELNET_OFF_CTX 0u
EMBED_STATIC_ASSERT(TELNET_OFF_CTX + EMBED_SIZEOF(struct TelnetStorage) <= PROTOCORE_TELNET_BORROW,
                    "PROTOCORE_TELNET_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define TELNET_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct TelnetStorage *)(const void *)((w) + TELNET_OFF_CTX),                          \
        default: (struct TelnetStorage *)(void *)((w) + TELNET_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_TELNET_BORROW persistent bytes
} TelnetOwnCtx;
static TelnetOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(telnet_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_TELNET_BORROW));
LocusCarcerum(telnet_span_site, MMGR_MINIMUM_SECURITY(telnet_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_telnet_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span =
            (embed_u8 *)protocore_plain_persist_from(&telnet_span_site.telnet_span_cells, PROTOCORE_TELNET_BORROW);
    }
    return s_own.span;
}

// Point `TELNET_CTX(work)->conn` at the row of the connection `ns->slot`, or EMBED_NULL.
static void find_conn(embed_u8 *work)
{
    TELNET_CTX(work)->conn = EMBED_NULL;
    for (int i = 0; i < MAX_TELNET_CONNS; i++)
    {
        if (TELNET_CTX(work)->tn[i].used && TELNET_CTX(work)->tn[i].slot == TelnetV.slot)
        {
            TELNET_CTX(work)->conn = &TELNET_CTX(work)->tn[i];
            return;
        }
    }
}

static void command_send(embed_u8 slot, const void *data, embed_word n)
{
    ConnPoolV.slot = slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok ||
        // Each caller gives the fixed length of a literal, and that length is not zero.
        n == 0)
    {
        return;
    }
    ConnPoolV.io.data = data;
    ConnPoolV.io.len = (embed_u16)n;
    ConnPool.send(protocore_conn_pool_span());
    ConnPool.flush(protocore_conn_pool_span());
}

// Send Telnet *data* (echo + application output). The sender MUST double a literal IAC byte
// (0xFF), so that the client does not read it as the start of a command (RFC 854). This sends
// runs of other bytes directly, and "\xff\xff" for each IAC. Protocol commands (IAC WILL/DO/...)
// use command_send directly, because their IAC is a command.
static void data_send(embed_u8 slot, const void *data, embed_word n)
{
    ConnPoolV.slot = slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok || n == 0)
    {
        return;
    }
    const embed_u8 *b = (const embed_u8 *)data;
    embed_word start = 0;
    for (embed_word i = 0; i < n; i++)
    {
        if (b[i] == 0xFF)
        {
            if (i > start)
            {
                ConnPoolV.io.data = b + start;
                ConnPoolV.io.len = (embed_u16)(i - start);
                ConnPool.send(protocore_conn_pool_span());
            }
            ConnPoolV.io.data = "\xff\xff"; // doubled IAC
            ConnPoolV.io.len = 2;
            ConnPool.send(protocore_conn_pool_span());
            start = i + 1;
        }
    }
    if (n > start)
    {
        ConnPoolV.io.data = b + start;
        ConnPoolV.io.len = (embed_u16)(n - start);
        ConnPool.send(protocore_conn_pool_span());
    }
    ConnPool.flush(protocore_conn_pool_span());
}

// ---------------------------------------------------------------------------
// Connection lifecycle (called from the session layer)
// ---------------------------------------------------------------------------

void protocore_telnet_accept(embed_u8 *work)
{
    Nvt *t = EMBED_NULL;
    for (int i = 0; i < MAX_TELNET_CONNS; i++)
    {
        if (!TELNET_CTX(work)->tn[i].used)
        {
            t = &TELNET_CTX(work)->tn[i];
            break;
        }
    }
    if (!t)
    {
        // No Telnet capacity: drop the connection (transport owns the teardown).
        ConnPoolV.slot = TelnetV.slot;
        ConnPool.close(protocore_conn_pool_span());
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = t, .val = 0, .bytes = EMBED_SIZEOF(*t));
    t->used = EMBED_TRUE;
    t->slot = TelnetV.slot;
    t->st = TN_NORMAL;
    TELNET_CTX(work)->conn = t;

    // Server-side echo + character-at-a-time (suppress go-ahead).
    static const embed_u8 neg[] = {T_IAC, T_WILL, OPT_ECHO, T_IAC, T_WILL, OPT_SGA};
    command_send(TelnetV.slot, neg, EMBED_SIZEOF(neg));
    static const char greet[] = "PC Telnet ready\r\n> ";
    command_send(TelnetV.slot, greet, EMBED_SIZEOF(greet) - 1);
}

void protocore_telnet_close(embed_u8 *work)
{
    find_conn(work);
    if (TELNET_CTX(work)->conn)
    {
        TELNET_CTX(work)->conn->used = EMBED_FALSE;
    }
}

// Terminate the line, echo the newline, hand it to the application, and prompt again.
static void line_dispatch(embed_u8 slot, Nvt *t)
{
    t->line[t->len] = '\0';
    command_send(slot, "\r\n", 2);
    if (TELNET_CTX(protocore_telnet_span())->cmd_cb != EMBED_NULL)
    {
        TELNET_CTX(protocore_telnet_span())->cmd_cb(t->line, (embed_u8)(t - TELNET_CTX(protocore_telnet_span())->tn));
    }
    t->len = 0;
    command_send(slot, "> ", 2);
}

// Process one decoded data byte (not part of an IAC sequence).
static void nvt_data(embed_u8 slot, Nvt *t, embed_u8 b)
{
    // RFC 854: LF follows a CR for a new line, and NUL follows a CR for a carriage return alone.
    // Both pairs end the line. This arm takes the second byte of the pair. The control-byte arm
    // below would drop the NUL, and the line would not go to dispatch.
    if (t->saw_cr)
    {
        t->saw_cr = EMBED_FALSE;
        if (b == '\n' || b == 0)
        {
            line_dispatch(slot, t);
            return;
        }
    }
    if (b == '\r')
    {
        t->saw_cr = EMBED_TRUE;
        return;
    }
    if (b == '\n') // a bare LF ends the line too
    {
        line_dispatch(slot, t);
        return;
    }
    if (b == 0x08 || b == 0x7F) // backspace / delete
    {
        if (t->len > 0)
        {
            t->len--;
            command_send(slot, "\b \b", 3);
        }
        return;
    }
    if (b < 0x20) // ignore other control characters
    {
        return;
    }
    if (t->len < EMBED_SIZEOF(t->line) - 1)
    {
        t->line[t->len++] = (char)b;
        data_send(slot, &b, 1); // echo (doubles a literal IAC per RFC 854)
    }
}

// One octet through the IAC state machine.
static void iac_octet(embed_u8 slot, Nvt *t, embed_u8 b)
{
    switch (t->st)
    // Each state (TN_NORMAL/TN_IAC/TN_OPT/TN_SB/TN_SB_IAC) has a case below. No host input can
    // get to the "no case matched" branch of the compiler.
    {
    case TN_NORMAL:
        if (b == T_IAC)
        {
            t->st = TN_IAC;
        }
        else
        {
            nvt_data(slot, t, b);
        }
        break;
    case TN_IAC:
        if (b == T_SB)
        {
            t->st = TN_SB;
        }
        else if (b == T_WILL || b == T_WONT || b == T_DO || b == T_DONT)
        {
            t->cmd = b;
            t->st = TN_OPT;
        }
        else if (b == T_IAC)
        {
            nvt_data(slot, t, 0xFF); // escaped literal 0xFF
            t->st = TN_NORMAL;
        }
        else
        {
            t->st = TN_NORMAL; // other 2-byte command (GA, NOP, ...) - consume
        }
        break;
    case TN_OPT: {
        // Refuse what we don't actively support; stay quiet on options we
        // already offered (ECHO/SGA) to avoid negotiation loops.
        embed_u8 reply = 0;
        if (t->cmd == T_DO && b != OPT_ECHO && b != OPT_SGA)
        {
            reply = T_WONT;
        }
        else if (t->cmd == T_WILL)
        {
            reply = T_DONT;
        }
        if (reply)
        {
            embed_u8 resp[3] = {T_IAC, reply, b};
            command_send(slot, resp, 3);
        }
        t->st = TN_NORMAL;
        break;
    }
    case TN_SB:
        if (b == T_IAC)
        {
            t->st = TN_SB_IAC; // only IAC SE ends a subnegotiation (RFC 855); a bare 240 is data
        }
        break;
    case TN_SB_IAC:
        if (b == T_SE)
        {
            t->st = TN_NORMAL; // IAC SE closes the subnegotiation. This end ignores its contents.
        }
        else
        {
            t->st = TN_SB; // IAC IAC (doubled) or a stray IAC - stay in the subnegotiation
        }
        break;
    }
}

// The IAC state machine walks the bytes of the ring, one piece at a time. A command handler can call the pool, and it
// can close this connection. Thus the walk keeps its own count, and stops when the row is free.
void protocore_telnet_rx(embed_u8 *work)
{
    find_conn(work);
    if (!TELNET_CTX(work)->conn)
    {
        return;
    }
    const embed_u8 slot = TelnetV.slot;
    Nvt *t = TELNET_CTX(work)->conn;

    embed_word count = EMBED_SIZEOF(TELNET_CTX(work)->rx);
    while (count == EMBED_SIZEOF(TELNET_CTX(work)->rx) && t->used)
    {
        ConnPoolV.slot = slot;
        ConnPoolV.io.buf = TELNET_CTX(work)->rx;
        ConnPoolV.io.cap = EMBED_SIZEOF(TELNET_CTX(work)->rx);
        ConnPool.read(protocore_conn_pool_span());
        count = ConnPoolV.n;
        for (embed_word i = 0; i < count && t->used; i++)
        {
            iac_octet(slot, t, TELNET_CTX(work)->rx[i]);
        }
    }
}

// ---------------------------------------------------------------------------
// Application API
// ---------------------------------------------------------------------------

void protocore_telnet_on_command(embed_u8 *work)
{
    TELNET_CTX(work)->cmd_cb = TelnetV.cb;
}

// RFC 854: application output goes on the NVT data stream. Thus the send doubles a literal IAC.
static void broadcast(embed_u8 *work, const char *s, embed_word n)
{
    for (int i = 0; i < MAX_TELNET_CONNS; i++)
    {
        if (TELNET_CTX(work)->tn[i].used)
        {
            data_send(TELNET_CTX(work)->tn[i].slot, s, n);
        }
    }
}

void protocore_telnet_print(embed_u8 *work)
{
    if (TelnetV.out.text)
    {
        broadcast(work, TelnetV.out.text,
                  EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = TelnetV.out.text,
                             .cap = TELNET_BUF_SIZE)); // line-oriented console
    }
}

void protocore_telnet_println(embed_u8 *work)
{
    if (TelnetV.out.text)
    {
        broadcast(work, TelnetV.out.text,
                  EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = TelnetV.out.text, .cap = TELNET_BUF_SIZE));
    }
    broadcast(work, "\r\n", 2);
}

void protocore_telnet_frame(embed_u8 *work)
{
    char buf[TELNET_BUF_SIZE];
    embed_word n = EMBED_CALL(numer.build, NumerosCfg, .out = buf, .cap = EMBED_SIZEOF(buf), .spec = TelnetV.out.spec,
                              .vals = TelnetV.out.val, .nvals = TelnetV.out.nv);
    if (n > 0)
    {
        broadcast(work, buf, n);
    }
}

void protocore_telnet_client_count(embed_u8 *work)
{
    embed_u8 c = 0;
    for (int i = 0; i < MAX_TELNET_CONNS; i++)
    {
        if (TELNET_CTX(work)->tn[i].used)
        {
            c++;
        }
    }
    TelnetV.u8 = c;
}

// The seam of the session layer sets these shapes. Thus they stay as they are, and put the
// connection on the handle before the call that does the work.
static void evt_accept(embed_u8 slot)
{
    TelnetV.slot = slot;
    protocore_telnet_accept(protocore_telnet_span());
}
static void evt_rx(embed_u8 slot)
{
    TelnetV.slot = slot;
    protocore_telnet_rx(protocore_telnet_span());
}
static void evt_close(embed_u8 slot)
{
    TelnetV.slot = slot;
    protocore_telnet_close(protocore_telnet_span());
}

// The Telnet ProtoHandler (Layer 5 dispatch seam). The builtins list installs it through this
// accessor. Thus this module has no dependency on the session layer.
// The initializer names each member. Thus the position of a member in the struct does not decide
// what it binds to. on_abort and on_poll stay unset. A null on_abort falls back to on_close, and
// this protocol has no poll.
static const ProtoHandler s_telnet_handler = {.on_accept = evt_accept, .on_data = evt_rx, .on_close = evt_close};

void protocore_telnet_proto_handler(const embed_u8 *work)
{
    (void)work;
    TelnetV.handler = &s_telnet_handler;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
TelnetVars TelnetV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_TELNET
