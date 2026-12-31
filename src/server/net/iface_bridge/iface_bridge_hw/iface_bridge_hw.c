// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file iface_bridge_hw.c
 * @brief ESP32 glue for the interface bridge (see iface_bridge_hw.h): the PROTO_BRIDGE connection handler
 *        and the UART / SPI / I2C transfers. The rule table and frame codec live in the pure core.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_IFACE_BRIDGE

#include "memoria_operor/memoria_operor.h" // memor.set: the zero fill of a short UART read
#include "server/core/worker/worker.h"     // The persistent end that holds the state of this module.
#include "server/net/iface_bridge/iface_bridge/iface_bridge.h"
#include "server/net/iface_bridge/iface_bridge_hw/iface_bridge_hw.h"
#include "shared/ip/ip.h"

#include "network_drivers/session/session.h"                 // Session.proto->add: the handler registration
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the accepted slot
#include "network_drivers/transport/tcp/tcp.h"
#include "server/clock/clock.h" // protocore_millis() pluggable monotonic clock
#include "server/core/proto_handler/proto_handler.h"

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_BUS
#include "server/peripherals/i2c/i2c.h"   // the shared I2C bus owner
#include "server/peripherals/spi/spi.h"   // the shared SPI bus owner, and chip select
#include "server/peripherals/uart/uart.h" // the shared UART owner
#endif

// One published listener -> hardware rule. Dispatch is by the listener id the transport stamps on each
// accepted slot (identical to server/net/relay). The rule pointer is stable for the life of the binding
// because rules live in the pure table's static storage.
typedef struct
{
    embed_bool active;
    embed_u8 listener_id;
    const BridgeRule *rule;
} BridgeBind;

// All of the glue's mutable state in one owned, feature-gated context (the owner-context guard requires
// the single file-scope mutable to be a `*Ctx` instance).
typedef struct
{
    BridgeBind binds[PROTOCORE_BRIDGE_MAX_RULES];
    embed_bool registered;                          ///< the PROTO_BRIDGE handler is installed
    embed_bool spi_begun;                           ///< the shared SPI bus has been brought up (once)
    embed_u8 stream[PROTOCORE_BRIDGE_STREAM_CHUNK]; ///< the chunk a STREAM target moves per pump
    embed_u8 txn_frame[PROTOCORE_BRIDGE_TXN_HDR + PROTOCORE_BRIDGE_TXN_MAX]; ///< one whole TRANSACTION frame, peeked
    embed_u8 txn_read[PROTOCORE_BRIDGE_TXN_MAX];                             ///< the bytes that the bus reads back
} BridgeGlueCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define IFACE_BRIDGE_HW_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    IFACE_BRIDGE_HW_OFF_CTX + EMBED_SIZEOF(BridgeGlueCtx) <= PROTOCORE_IFACE_BRIDGE_HW_BORROW,
    "PROTOCORE_IFACE_BRIDGE_HW_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(IFACE_BRIDGE_HW_OFF_CTX % EMBED_ALIGNOF(BridgeGlueCtx) == 0,
                    "IFACE_BRIDGE_HW_OFF_CTX is not a multiple of alignof(BridgeGlueCtx) - IFACE_BRIDGE_HW_CTX() would "
                    "return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define IFACE_BRIDGE_HW_CTX(w)                                                                                         \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const BridgeGlueCtx *)(const void *)((w) + IFACE_BRIDGE_HW_OFF_CTX),                        \
        default: (BridgeGlueCtx *)(void *)((w) + IFACE_BRIDGE_HW_OFF_CTX))

static const BridgeRule *rule_for_slot(embed_u8 *work, embed_u8 slot)
{
    ConnPoolV.slot = slot;
    ConnPool.listener_id(protocore_conn_pool_span());
    embed_u8 lid = ConnPoolV.u8;
    for (int i = 0; i < PROTOCORE_BRIDGE_MAX_RULES; i++)
    {
        if (IFACE_BRIDGE_HW_CTX(work)->binds[i].active && IFACE_BRIDGE_HW_CTX(work)->binds[i].listener_id == lid)
        {
            return IFACE_BRIDGE_HW_CTX(work)->binds[i].rule;
        }
    }
    return EMBED_NULL;
}

// ---------------------------------------------------------------------------------------------
// Bus I/O, compiled where a bus seam exists. With none these are stubs and the codec + rule table
// are host-tested.
// ---------------------------------------------------------------------------------------------

#if PROTOCORE_HAS_BUS

// Bring the target's bus up once at publish. UART opens at its baud on the unit's default pins;
// SPI parks the CS gpio high and starts the shared bus once; I2C uses the shared bus owner.
static void bus_begin(embed_u8 *work, const BridgeTarget *t)
{
    switch (t->bus)
    {
    case BRIDGE_BUS_UART: {
        embed_u32 baud = 115200u; // a rate of zero takes the common default
        if (t->rate != 0u)
        {
            baud = t->rate;
        }
        (void)protocore_uart_begin(t->unit, baud, -1, -1);
        break;
    }
    case BRIDGE_BUS_SPI:
        protocore_spi_cs_idle((embed_u8)(t->addr_cs));
        if (!IFACE_BRIDGE_HW_CTX(work)->spi_begun)
        {
            (void)protocore_spi_begin();
            IFACE_BRIDGE_HW_CTX(work)->spi_begun = EMBED_TRUE;
        }
        break;
    case BRIDGE_BUS_I2C:
        (void)protocore_i2c_begin();
        break;
    }
}

// One write-then-read transaction against the target's bus. Clocks @p wlen bytes out, reads @p rlen bytes
// back into @p rbuf (short reads are zero-padded). Returns false only on a bus-level failure.
static embed_bool bus_txn(const BridgeTarget *t, const embed_u8 *wbuf, embed_u16 wlen, embed_u8 *rbuf, embed_u16 rlen)
{
    switch (t->bus)
    {
    case BRIDGE_BUS_I2C:
        // A write followed by a read is one transaction joined by a repeated start, which is what
        // keeps the device's register pointer between the halves.
        if (wlen && rlen)
        {
            return protocore_i2c_write_read((embed_u8)t->addr_cs, wbuf, wlen, rbuf, rlen);
        }
        if (wlen)
        {
            return protocore_i2c_write((embed_u8)t->addr_cs, wbuf, wlen);
        }
        if (rlen)
        {
            return protocore_i2c_read((embed_u8)t->addr_cs, rbuf, rlen);
        }
        return EMBED_TRUE; // a frame with no write and no read asks for nothing

    case BRIDGE_BUS_SPI: {
        // The target names its own clock, bit order and mode. Thus the transfer carries them rather
        // than taking the bus owner's configured defaults. CS is held across both halves.
        embed_u8 order = PROTOCORE_SPI_MSBFIRST;
        if (t->bit_order)
        {
            order = PROTOCORE_SPI_LSBFIRST;
        }
        embed_u32 hz = PROTOCORE_SPI_HZ; // a rate of zero takes the clock of the bus owner
        if (t->rate != 0u)
        {
            hz = t->rate;
        }
        embed_bool ok = EMBED_TRUE;
        protocore_spi_cs_select((embed_u8)(t->addr_cs));
        if (wlen)
        {
            ok = protocore_spi_txn_at(hz, order, (embed_u8)(t->spi_mode & 0x3), wbuf, EMBED_NULL, wlen);
        }
        if (ok && rlen)
        {
            ok = protocore_spi_txn_at(hz, order, (embed_u8)(t->spi_mode & 0x3), EMBED_NULL, rbuf, rlen);
        }
        protocore_spi_cs_release((embed_u8)(t->addr_cs));
        return ok;
    }

    case BRIDGE_BUS_UART: {
        if (wlen && !protocore_uart_write(t->unit, wbuf, wlen))
        {
            return EMBED_FALSE;
        }
        // One bounded read for the whole reply, then zero-pad whatever did not arrive.
        embed_word got = 0u;
        if (rlen)
        {
            got = protocore_uart_read(t->unit, rbuf, rlen, PROTOCORE_BRIDGE_UART_TXN_MS);
        }
        if (got < rlen)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = rbuf + got, .val = 0u, .bytes = rlen - got);
        }
        return EMBED_TRUE;
    }
    }
    return EMBED_FALSE;
}

// STREAM: pipe socket RX -> UART (called from on_data).
static void stream_sock_to_uart(embed_u8 *work, embed_u8 slot, const BridgeTarget *t)
{
    for (;;)
    {
        ConnPoolV.slot = slot;
        ConnPoolV.io.buf = IFACE_BRIDGE_HW_CTX(work)->stream;
        ConnPoolV.io.cap = EMBED_SIZEOF(IFACE_BRIDGE_HW_CTX(work)->stream);
        ConnPool.read(protocore_conn_pool_span());
        const embed_word n = ConnPoolV.n;
        if (n == 0)
        {
            break;
        }
        (void)protocore_uart_write(t->unit, IFACE_BRIDGE_HW_CTX(work)->stream, n);
    }
}

// STREAM: pipe UART RX -> socket (called from on_poll).
static void stream_uart_to_sock(embed_u8 *work, embed_u8 slot, const BridgeTarget *t)
{
    // The driver ISR refills the UART ring independently of this loop. Thus the chunk count is what ends
    // the poll slice: at sustained line rate the available count never falls to zero on its own.
    for (embed_u8 i = 0; i < PROTOCORE_BRIDGE_MAX_DRAIN && protocore_uart_available(t->unit) > 0; i++)
    {
        embed_word n = protocore_uart_read(t->unit, IFACE_BRIDGE_HW_CTX(work)->stream,
                                           EMBED_SIZEOF(IFACE_BRIDGE_HW_CTX(work)->stream), 0);
        if (n == 0)
        {
            return;
        }
        ConnPoolV.slot = slot;
        ConnPool.active(protocore_conn_pool_span());
        if (ConnPoolV.ok)
        {
            ConnPoolV.slot = slot;
            ConnPoolV.io.data = IFACE_BRIDGE_HW_CTX(work)->stream;
            ConnPoolV.io.len = (embed_u16)n;
            ConnPool.send(protocore_conn_pool_span());
        }
    }
}

#else // no bus seam. The codec + rule table are host-tested elsewhere.

// These four stubs take the same signatures as the bus arm. If they do not, the file does not parse. Each host env sets
// PROTOCORE_PLATFORM_HAS_BUS to 1. Thus no host env builds this arm, and only a port with no bus seam compiles it.

static void bus_begin(embed_u8 *work, const BridgeTarget *t)
{
    (void)work;
    (void)t;
}
static embed_bool bus_txn(const BridgeTarget *t, const embed_u8 *wbuf, embed_u16 wlen, embed_u8 *rbuf, embed_u16 rlen)
{
    (void)t;
    (void)wbuf;
    (void)wlen;
    (void)rbuf;
    (void)rlen;
    return EMBED_FALSE;
}
static void stream_sock_to_uart(embed_u8 *work, embed_u8 slot, const BridgeTarget *t)
{
    (void)work;
    (void)slot;
    (void)t;
}
static void stream_uart_to_sock(embed_u8 *work, embed_u8 slot, const BridgeTarget *t)
{
    (void)work;
    (void)slot;
    (void)t;
}

#endif // PROTOCORE_HAS_BUS

// TRANSACTION: drain complete write-then-read frames out of the slot's RX ring, run each against the bus,
// and send the read bytes back. Peeks a whole frame into a linear scratch so the pure codec stays the one
// owner of the frame format; consumes only once a frame is fully buffered (partial frames wait for more).
static void service_txn(embed_u8 *work, embed_u8 slot, const BridgeTarget *t)
{
    embed_u8 *const frame = IFACE_BRIDGE_HW_CTX(work)->txn_frame;
    embed_u8 *const rbuf = IFACE_BRIDGE_HW_CTX(work)->txn_read;
    for (;;)
    {
        ConnPoolV.slot = slot;
        ConnPool.available(protocore_conn_pool_span());
        const embed_word avail = ConnPoolV.n;
        if (avail < PROTOCORE_BRIDGE_TXN_HDR)
        {
            return; // header not yet complete
        }
        // The header goes to the head of the frame buffer. The peek of the whole frame below writes it there again.
        const embed_u8 *const hdr = frame;
        ConnPoolV.slot = slot;
        ConnPoolV.io.off = 0;
        ConnPoolV.io.buf = frame;
        ConnPoolV.io.count = PROTOCORE_BRIDGE_TXN_HDR;
        ConnPool.peek(protocore_conn_pool_span());
        embed_u16 wlen = (embed_u16)((hdr[0] << 8) | hdr[1]);
        embed_u16 rlen = (embed_u16)((hdr[2] << 8) | hdr[3]);
        if (wlen > PROTOCORE_BRIDGE_TXN_MAX || rlen > PROTOCORE_BRIDGE_TXN_MAX)
        {
            ConnPoolV.slot = slot;
            ConnPool.close(protocore_conn_pool_span()); // frame exceeds the configured cap - protocol error
            return;
        }
        embed_word need = (embed_word)PROTOCORE_BRIDGE_TXN_HDR + wlen;
        if (avail < need)
        {
            return; // write payload not fully buffered yet
        }
        ConnPoolV.slot = slot;
        ConnPoolV.io.off = 0;
        ConnPoolV.io.buf = frame;
        ConnPoolV.io.count = need;
        ConnPool.peek(protocore_conn_pool_span());
        embed_u16 pw = 0;
        embed_u16 pr = 0;
        const embed_u8 *wd = EMBED_NULL;
        IfaceBridgeV.txn_parse_args.buf = frame;
        IfaceBridgeV.txn_parse_args.len = need;
        IfaceBridgeV.txn_parse_args.write_len = &pw;
        IfaceBridgeV.txn_parse_args.read_len = &pr;
        IfaceBridgeV.txn_parse_args.write_data = &wd;
        IfaceBridge.txn_parse(protocore_iface_bridge_span());
        if (IfaceBridgeV.n != need)
        {
            ConnPoolV.slot = slot;
            ConnPool.close(protocore_conn_pool_span()); // codec disagreed with the header - drop the connection
            return;
        }
        ConnPoolV.slot = slot;
        ConnPoolV.io.count = need;
        ConnPool.consume(protocore_conn_pool_span());
        if (!bus_txn(t, wd, pw, rbuf, pr))
        {
            ConnPoolV.slot = slot;
            ConnPool.close(protocore_conn_pool_span()); // bus fault
            return;
        }
        ConnPoolV.slot = slot;
        ConnPool.active(protocore_conn_pool_span());
        if (pr && ConnPoolV.ok)
        {
            ConnPoolV.slot = slot;
            ConnPoolV.io.data = rbuf;
            ConnPoolV.io.len = pr;
            ConnPool.send(protocore_conn_pool_span());
        }
    }
}

// ---------------------------------------------------------------------------------------------
// PROTO_BRIDGE connection handler.
// ---------------------------------------------------------------------------------------------

static void bridge_on_accept(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_iface_bridge_hw_span();

    if (!rule_for_slot(work, slot))
    {
        ConnPoolV.slot = slot;
        ConnPool.close(protocore_conn_pool_span()); // no rule published for this listener
    }
}

static void bridge_on_data(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_iface_bridge_hw_span();

    const BridgeRule *r = rule_for_slot(work, slot);
    if (!r)
    {
        ConnPoolV.slot = slot;
        ConnPool.close(protocore_conn_pool_span());
        return;
    }
    if (r->target.mode == BRIDGE_MODE_STREAM)
    {
        stream_sock_to_uart(work, slot, &r->target);
    }
    else
    {
        service_txn(work, slot, &r->target);
    }
}

static void bridge_on_poll(embed_u8 slot)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_iface_bridge_hw_span();

    ConnPoolV.slot = slot;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        return;
    }
    const BridgeRule *r = rule_for_slot(work, slot);
    if (!r || r->target.mode != BRIDGE_MODE_STREAM)
    {
        return; // transaction mode is request-driven; nothing to pump on poll
    }
    stream_uart_to_sock(work, slot, &r->target);
}

static void bridge_on_close(embed_u8 slot)
{
    (void)slot;
    // Per-connection is stateless (the rule is re-derived from the listener id each callback). Thus there is
    // nothing to free; the transport owns the closing slot.
}

// Designated. Thus a member's position in the struct does not decide what it binds to. on_abort is
// unset: a null one falls back to on_close.
static const ProtoHandler s_bridge_handler = {
    .on_accept = bridge_on_accept, .on_data = bridge_on_data, .on_close = bridge_on_close, .on_poll = bridge_on_poll};

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_IFACE_BRIDGE_HW_BORROW persistent bytes
} IfaceBridgeHwOwnCtx;
static IfaceBridgeHwOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(iface_bridge_hw_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_IFACE_BRIDGE_HW_BORROW));
LocusCarcerum(iface_bridge_hw_span_site, MMGR_MAXIMUM_SECURITY(iface_bridge_hw_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_iface_bridge_hw_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&iface_bridge_hw_span_site.iface_bridge_hw_span_cells,
                                                                 PROTOCORE_IFACE_BRIDGE_HW_BORROW);
    }
    return s_own.borrow;
}

void protocore_iface_bridge_hw_publish(embed_u8 *work)
{
    embed_u8 listener_id = IfaceBridgeHwV.publish_args.listener_id;
    embed_u16 port = IfaceBridgeHwV.publish_args.port;
    BridgeProto proto = IfaceBridgeHwV.publish_args.proto;
    const BridgeTarget *target = IfaceBridgeHwV.publish_args.target;

    if (!target)
    {
        IfaceBridgeHwV.ok = EMBED_FALSE;
        return;
    }
    IfaceBridgeV.map_args.ip = EMBED_NULL;
    IfaceBridgeV.map_args.port = port;
    IfaceBridgeV.map_args.proto = proto;
    IfaceBridgeV.map_args.target = target;
    IfaceBridge.map(protocore_iface_bridge_span());
    if (!IfaceBridgeV.ok) // store + validate + dedupe in the pure table
    {
        IfaceBridgeHwV.ok = EMBED_FALSE;
        return;
    }
    IfaceBridgeV.find_args.port = port;
    IfaceBridgeV.find_args.proto = proto;
    IfaceBridge.find(protocore_iface_bridge_span());
    const BridgeRule *rule = IfaceBridgeV.rule;
    if (!rule)
    {
        IfaceBridgeHwV.ok = EMBED_FALSE;
        return;
    }
    int idx = -1;
    for (int i = 0; i < PROTOCORE_BRIDGE_MAX_RULES; i++)
    {
        if (!IFACE_BRIDGE_HW_CTX(work)->binds[i].active)
        {
            idx = i;
            break;
        }
    }
    if (idx < 0)
    {
        IfaceBridgeHwV.ok = EMBED_FALSE;
        return;
    }
    IFACE_BRIDGE_HW_CTX(work)->binds[idx].active = EMBED_TRUE;
    IFACE_BRIDGE_HW_CTX(work)->binds[idx].listener_id = listener_id;
    IFACE_BRIDGE_HW_CTX(work)->binds[idx].rule = rule;
    bus_begin(work, &rule->target);
    if (!IFACE_BRIDGE_HW_CTX(work)->registered)
    {
        ProtocolsV.proto = PROTO_BRIDGE;
        ProtocolsV.h = &s_bridge_handler;
        Protocols.add(protocore_session_span());
        IFACE_BRIDGE_HW_CTX(work)->registered = EMBED_TRUE;
    }
    IfaceBridgeHwV.ok = EMBED_TRUE;
}

void protocore_iface_bridge_hw_reset(embed_u8 *work)
{
    for (int i = 0; i < PROTOCORE_BRIDGE_MAX_RULES; i++)
    {
        IFACE_BRIDGE_HW_CTX(work)->binds[i].active = EMBED_FALSE;
    }
    IfaceBridge.clear(protocore_iface_bridge_span());
}

/** @brief The operands and the outcome. */
IfaceBridgeHwVars IfaceBridgeHwV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_IFACE_BRIDGE
