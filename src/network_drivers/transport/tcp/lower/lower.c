// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file lower.c
 * @brief Layer 4 (Transport) - the TCP/lower-level interface. See lower.h.
 *
 * One switch, run in the stack's own context, holding every call this library makes into the
 * module below it.
 */

#include "lower.h"
#include "../protocol/protocol.h" // The call closing_check: the CLOSE_CHECK op finalizes a drained connection.
#include "config/platform/platform.h"
#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#if PROTOCORE_ENABLE_DIFFSERV
#include "../../diffserv/diffserv.h" // protocore_dscp_to_tos: the DS field byte the SET_TOS op stamps
#endif

/**
 * @brief One op, carried to the stack's context.
 *
 */
typedef struct protocore_tcp_call
{
    protocore_net_call base;
    uint8_t *work; ///< the borrow this op reads its region out of
    protocore_tcp_op op;
    uint8_t slot;
    protocore_pcb *pcb;
    const void *data;
    embed_u16 len;
    embed_bool flush;         ///< PROTOCORE_OP_SEND: also flush after a successful write (coalesced write+flush)
    protocore_net_err result; ///< outcome of the op (PROTOCORE_OP_SEND: true if the write went into the queue)
} protocore_tcp_call;

/**
 * @brief The op records, one for each connection.
 *
 */
struct TcpLowerStorage
{
    protocore_tcp_call call[CONN_POOL_SLOTS];
    uint8_t ttl; ///< RFC 9293 sec 3.9.2 MUST-49: the TTL outbound segments carry
};

// The field ttl starts at PROTOCORE_TCP_TTL, which RFC 9293 sec 3.9.2 MUST-49 makes configurable. A zero fill puts 0 in
// the TTL field of the DS byte, and every outbound segment dies at the first hop. The borrow of the caller, split: the
// context at its offset. One pointer arrives, and every region is that pointer plus a compile-time offset. Thus the
// assert below proves that the span covers them before code runs.
#define TCP_LOWER_OFF_CTX 0u
EMBED_STATIC_ASSERT(TCP_LOWER_OFF_CTX + sizeof(struct TcpLowerStorage) <= PROTOCORE_TCP_LOWER_BORROW,
                    "PROTOCORE_TCP_LOWER_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define TCP_LOWER_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const struct TcpLowerStorage *)(const void *)((w) + TCP_LOWER_OFF_CTX),                      \
        default: (struct TcpLowerStorage *)(void *)((w) + TCP_LOWER_OFF_CTX))

// True when the caller can run a raw stack op directly, and not through the mailbox. The platform knows the context
// of its stack. A raw callback, the accept callback among them, can run before any op goes through the mailbox.

// True if the control block of the op is still bound to a live connection. A marshalled send or output captures the
// block on the worker thread. When the op runs, the connection can already be absent. A write through a freed block
// trips the invalid-pcb assert of the stack. Check again here, in the context where the teardown also runs. RAWSEND
// carries no connection index, and thus must look the block up, and not read the connection.
static embed_bool pcb_bound(const protocore_pcb *pcb)
{
    if (pcb == NULL)
    {
        return EMBED_FALSE;
    }
    for (uint8_t i = 0; i < CONN_POOL_SLOTS; i++)
    {
        if (conn_pool[i].pcb == pcb)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static void tcp_do(protocore_tcp_call *k)
{
    k->result = PROTOCORE_NET_OK;
    switch (k->op)
    {
    case PROTOCORE_OP_RAWSEND:
        // RAWSEND (TLS BIO) carries only the pcb, and not its connection index. Thus the live check needs a pool
        // lookup. This is the cool TLS handshake / read-pump path, and not app data for each packet. CONN_POOL_SLOTS is
        // small and a compile-time constant. Thus -O2 unrolls the scan (see docs/ROADMAP: unroll loops to bitmask).
        if (!pcb_bound(k->pcb)) // stale pcb (connection torn down between capture and now)
        {
            k->result = PROTOCORE_NET_ERR_CLSD;
            break;
        }
        k->result = protocore_net_write(k->pcb, k->data, k->len, PROTOCORE_NET_WRITE_COPY);
        if (k->result == PROTOCORE_NET_OK)
        {
            protocore_net_output(k->pcb);
        }
        break;
    case PROTOCORE_OP_SEND:
        // Hot path: SEND carries the real connection index. Thus a stale pcb is only TcpLower.pcb != the live pcb of
        // the connection. O(1), no scan, because the send/flush pair runs on every HTTP response. The `TcpLower.pcb`
        // null test is necessary. A closed connection has pcb == null. Without the test, a compare of a captured null
        // against a live null (null == null) passes the guard, and calls protocore_net_write(null).
        if (!k->pcb || k->pcb != conn_pool[k->slot].pcb)
        {
            k->result = PROTOCORE_NET_ERR_CLSD; // connection torn down between capture and now; skip, do not assert
            break;
        }
#if PROTOCORE_ENABLE_TLS
        if (conn_pool[k->slot].tls)
        {
            // With no security layer, a TLS connection fails the send. It never sends the bytes in the clear.
            const TcpSecureLayer *const secure = protocore_tcp_secure_layer;
            k->result = (secure != NULL && secure->write(k->slot, k->data, k->len) >= 0) ? PROTOCORE_NET_OK
                                                                                         : PROTOCORE_NET_ERR_MEM;
            break;
        }
#endif
        k->result = protocore_net_write(k->pcb, k->data, k->len, PROTOCORE_NET_WRITE_COPY);
        if (k->flush && k->result == PROTOCORE_NET_OK)
        {
            protocore_net_output(k->pcb); // coalesced write+flush: one marshal for a terminal single-shot response
        }
        break;
    case PROTOCORE_OP_OUTPUT:
        // Hot path (O(1)): flush only if the connection still owns a LIVE pcb. If not, the connection closed. Skip, and
        // do not flush freed memory (the "invalid pcb" assert of the stack -> panic). The `TcpLower.pcb` null test is
        // necessary. protocore_conn_flush() marshals this op with `conn_pool[slot].pcb`, which is null for a closed
        // connection. Without the test, a captured null vs a live null (null == null) passes the guard. It then calls
        // protocore_net_output(null), and the stack panics.
        if (k->pcb && k->pcb == conn_pool[k->slot].pcb)
        {
            protocore_net_output(k->pcb);
        }
        else
        {
            k->result = PROTOCORE_NET_ERR_CLSD;
        }
        break;
    case PROTOCORE_OP_CLOSE:
#if PROTOCORE_ENABLE_TLS
        if (conn_pool[k->slot].tls && protocore_tcp_secure_layer != NULL)
        {
            protocore_tcp_secure_layer->conn_end(k->slot); // close_notify + free the TLS context
        }
#endif
        if (protocore_net_close(k->pcb) != PROTOCORE_NET_OK)
        {
            protocore_net_abort(k->pcb);
        }
        break;
    case PROTOCORE_OP_ABORT:
        protocore_net_abort(k->pcb);
        break;
    case PROTOCORE_OP_DETACH:
        protocore_net_arg(k->pcb, NULL);
        break;
    case PROTOCORE_OP_CLOSE_CHECK:
        (void)protocore_conn_pool_closing_check_at(k->slot, k->pcb); // safe pcb access: the stack task
        break;
    case PROTOCORE_OP_RECVED:
        // The same O(1) live guard as SEND/OUTPUT. The worker captured the pcb when it acknowledged consumed RX bytes.
        // The connection can close before this op runs, because a remote RST frees the pcb through the error callback.
        //
        // protocore_net_recved on a freed pcb goes into protocore_net_rcv_wnd_update (assert new_rcv_ann_wnd <=
        // 0xffff). It also goes into a window-update protocore_net_output ("invalid pcb"). That is a panic that a
        // remote peer can cause under connection churn. Skip if the connection no longer owns a live pcb. The null test
        // guards the case of a captured null vs a live null, as in SEND/OUTPUT.
        if (k->pcb && k->pcb == conn_pool[k->slot].pcb)
        {
            protocore_net_recved(k->pcb, k->len); // reopen the receive window by the consumed bytes
        }
        else
        {
            k->result = PROTOCORE_NET_ERR_CLSD;
        }
        break;
    case PROTOCORE_OP_SET_TTL:
        // RFC 9293 sec 3.9.2 MUST-49. The stamp goes on where the stack creates the control block, before it carries
        // data. Thus no segment of a connection goes out with a TTL different from its first.
        if (k->pcb)
        {
            k->pcb->ttl = (uint8_t)k->len;
        }
        break;
    }
}

// The marshal call of the stack gives back a record, and not the borrow. Every record in the store comes out of one
// borrow. Thus the borrow goes with the record, and this call gets it back.
static protocore_net_err dispatch_trampoline(protocore_net_call *c)
{
    tcp_do((protocore_tcp_call *)c);
    return PROTOCORE_NET_OK;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_TCP_LOWER_BORROW persistent bytes
} TcpLowerOwnCtx;
static TcpLowerOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(tcp_lower_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_TCP_LOWER_BORROW));
LocusCarcerum(tcp_lower_span_site, MMGR_MINIMUM_SECURITY(tcp_lower_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_tcp_lower_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&tcp_lower_span_site.tcp_lower_span_cells,
                                                             PROTOCORE_TCP_LOWER_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        TCP_LOWER_CTX(s_own.span)->ttl = PROTOCORE_TCP_TTL;
    }
    return s_own.span;
}

void protocore_tcp_lower_marshal(uint8_t *work)
{
    // Already in stack context (the teardown of a raw callback gets to a send or a close): run the op inline. A second
    // marshal calls into the mailbox from the thread that services it, and blocks forever. On another thread: marshal.
    // In both cases, the op leaves its answer in ns->result.
    //
    // The op runs on a copy of its operands in its own record. The stack task writes TcpLowerV in its callbacks, and
    // an op that read TcpLowerV when it ran could take the operands of the other task.
    protocore_tcp_call local;
    const embed_bool inline_op = protocore_net_in_stack_context();
    protocore_tcp_call *const k = inline_op ? &local : &TCP_LOWER_CTX(work)->call[TcpLowerV.slot];
    k->work = work;
    k->op = TcpLowerV.op;
    k->slot = TcpLowerV.slot;
    k->pcb = TcpLowerV.pcb;
    k->data = TcpLowerV.data;
    k->len = TcpLowerV.len;
    k->flush = TcpLowerV.flush;
    k->result = PROTOCORE_NET_OK;
    if (inline_op)
    {
        tcp_do(k);
    }
    else
    {
        protocore_net_call_marshal(dispatch_trampoline, &k->base);
    }
    TcpLowerV.result = k->result;
}

// Remove the connection from the stack callbacks of this control block before the free of the connection. Thus each
// late callback for it finds a null arg, and does nothing.
void protocore_tcp_lower_detach(uint8_t *work)
{
    TcpLowerV.op = PROTOCORE_OP_DETACH;
    protocore_tcp_lower_marshal(work);
}

// Hard reset (RST) for a fatal condition - no graceful FIN.
void protocore_tcp_lower_abort(uint8_t *work)
{
    TcpLowerV.op = PROTOCORE_OP_ABORT;
    protocore_tcp_lower_marshal(work);
}

// RFC 1122 sec 3.2.1.7: a datagram must leave with a non-zero TTL. Thus the call refuses zero, and does not store it or
// stamp it onto every later connection. The candidate arrives in len.
void protocore_tcp_lower_set_ttl(uint8_t *work)
{
    TcpLowerV.ok = EMBED_FALSE;
    if (TcpLowerV.len == 0 || TcpLowerV.len > 0xFFu)
    {
        return;
    }
    TCP_LOWER_CTX(work)->ttl = (uint8_t)TcpLowerV.len;
    TcpLowerV.ok = EMBED_TRUE;
}

void protocore_tcp_lower_stamp_ttl(protocore_pcb *pcb)
{
    pcb->ttl = TCP_LOWER_CTX(protocore_tcp_lower_span())->ttl;
}

// Stamp the control block the handle carries with the configured TTL.
void protocore_tcp_lower_apply_ttl(uint8_t *work)
{
    TcpLowerV.op = PROTOCORE_OP_SET_TTL;
    TcpLowerV.len = TCP_LOWER_CTX(work)->ttl;
    protocore_tcp_lower_marshal(work);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.

/** @brief The operands and the outcome. */
TcpLowerVars TcpLowerV;
