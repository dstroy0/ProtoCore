// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the interface forwarding plane (services/net/forward), the v5
// bridge / router. protocore_forward_ingress() is the whole hot path: it runs the ingress ACL (fixed-
// offset byte pattern under a mask), the optional inspection hook, the policy routes, then the
// src->dst rule resolution (a DENY wins over an ALLOW, default-deny otherwise) and the per-rule
// rate cap, before handing the bytes to each destination's egress send callback. Everything above
// that callback is pure - static tables, zero heap - so every call here exercises the real
// production decision code.
//
// Deliberately out of scope: the egress itself. The plane is decoupled from its transports (the
// canonical wiring is DMA-complete -> FORWARD lane -> ingress -> egress DMA), and this rig has no
// NIC / radio / bus attached. Thus the send callbacks are stubs exactly as the host test stubs them
// (test/test_forward/test_forward.cpp's cap_send): a tiny function that accepts the bytes and
// returns true, never a real transaction. sink_send() only accumulates a byte count; stage_send()
// additionally memcpy's the frame into a static staging buffer, standing in for the egress
// DMA-descriptor staging a real interface would do - that one is used for the MTU-sized bulk
// figure so the MB/s number reflects a frame actually being moved, not just a pointer decision.
// The rate cap is left unlimited (cap 0) on every benched path: on device the window is driven by
// protocore_millis() (protocore_forward_test_set_now() is host-only). Thus a cap would start dropping frames
// mid-measurement and time the drop path instead of the forward path.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/forward -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/network/forward/forward.h"
#include "network_drivers/physical/physical/physical.h"

// --- egress stubs (no hardware; same shape as the host test's cap_send) ----------------------
static volatile embed_u32 g_egress_bytes = 0;

// Accepts and counts. Used wherever the decision cost, not the copy cost, is what is timed.
static embed_bool sink_send(embed_u8 iface, const embed_u8 *data, embed_u16 len, void *ctx)
{
    (void)iface;
    (void)data;
    (void)ctx;
    g_egress_bytes += len;
    return EMBED_TRUE;
}

static embed_u8 g_stage[1600];

// Accepts and stages the frame (stand-in for handing bytes to an egress DMA descriptor).
static embed_bool stage_send(embed_u8 iface, const embed_u8 *d, embed_u16 len, void *ctx)
{
    (void)iface;
    (void)ctx;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_stage), .src = (d),
               .bytes = ((len > EMBED_SIZEOF(g_stage)) ? EMBED_SIZEOF(g_stage) : len));
    return EMBED_TRUE;
}

#if PROTOCORE_FWD_INSPECT
// Realistic inspector: peek the EtherType and drop IPv6 (0x86DD), pass everything else.
static protocore_fwd_verdict inspect_ethertype(embed_u8 iface, const embed_u8 *d, embed_u16 n, void *ctx)
{
    (void)iface;
    (void)ctx;
    if (n >= 14 && d[12] == 0x86 && d[13] == 0xDD)
    {
        return PROTOCORE_FWD_INSPECT_DROP;
    }
    return PROTOCORE_FWD_INSPECT_PASS;
}
#endif

// A 64-byte Ethernet-II / IPv4 / UDP frame: dst+src MAC, EtherType 0x0800 at offset 12 (the field
// the ACL and the policy route below key on), a 20-byte IPv4 header, an 8-byte UDP header, payload.
static const embed_u8 frame64[64] = {
    0x02, 0x00, 0x00, 0x00, 0x00, 0x02,                         // dst MAC
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01,                         // src MAC
    0x08, 0x00,                                                 // EtherType = IPv4
    0x45, 0x00, 0x00, 0x32, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, // IPv4 hdr
    0x00, 0x00, 0xC0, 0xA8, 0x01, 0x0A, 0xC0, 0xA8, 0x01, 0x14, // .. 192.168.1.10 -> .20
    0x13, 0x88, 0x13, 0x89, 0x00, 0x1E, 0x00, 0x00,             // UDP 5000 -> 5001, len 30
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, // payload
    0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15};

static embed_u8 frame1500[1500]; // MTU-sized frame, same 14-byte L2 header

// EtherType IPv4 at offset 12, matched exactly - the ACL / policy-route pattern primitive.
static const embed_u8 pat_ipv4[2] = {0x08, 0x00};
static const embed_u8 msk_ff[2] = {0xFF, 0xFF};

// Register interfaces 1..n_if with `send` (ids are what the rules/routes below refer to).
static void add_ifaces(embed_u8 n_if, protocore_if_send_fn send)
{
    for (embed_u8 id = 1; id <= n_if; id++)
    {
        PhysicalV.iface.id = id;
        PhysicalV.iface.kind = PROTOCORE_IF_ETH;
        PhysicalV.iface.send = send;
        PhysicalV.iface.ctx = EMBED_NULL;
        Physical.iface_add(protocore_physical_span());
    }
}

static void allow(embed_u8 src_if, embed_u8 dst_if)
{
    ForwardV.src_if = src_if;
    ForwardV.rule.dst_if = dst_if;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());
}

// The match is on the EtherType of IPv4.
static void match_ipv4(void)
{
    ForwardV.match.offset = 12;
    ForwardV.match.pattern = pat_ipv4;
    ForwardV.match.pattern_mask = msk_ff;
    ForwardV.match.patlen = 2;
}

static embed_u8 ingress(const embed_u8 *frame, embed_u16 len)
{
    ForwardV.src_if = 1;
    ForwardV.frame.data = frame;
    ForwardV.frame.len = len;
    Forward.ingress(protocore_forward_span());
    return ForwardV.n;
}

void dbench_run(void)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (frame1500), .src = (frame64),
               .bytes = (14)); // L2 header, then a deterministic payload
    for (embed_word i = 14; i < EMBED_SIZEOF(frame1500); i++)
    {
        frame1500[i] = (embed_u8)(i * 31u);
    }

    volatile embed_u32 sink = 0;

    for (;;)
    {
        DBENCH_BANNER("forward");

        // 1) The bridge hot path: an ALLOW rule to each of two destinations. Thus one ingress frame
        //    fans out to both (never reflected to the source).
        Forward.reset(protocore_forward_span());
        add_ifaces(3, sink_send);
        allow(1, 2);
        allow(1, 3);
        DBENCH_OP("fwd ingress allow fanout x2", 20000, sink += ingress(frame64, EMBED_SIZEOF(frame64)));

        // 2) Default-deny: interfaces registered but no rule matches - pure rule-resolution cost.
        Forward.reset(protocore_forward_span());
        add_ifaces(3, sink_send);
        DBENCH_OP("fwd ingress default-deny", 50000, sink += ingress(frame64, EMBED_SIZEOF(frame64)));

        // 3) Ingress ACL: deny by EtherType at offset 12 (masked byte-pattern match), frame dropped
        //    before any forwarding rule runs.
        Forward.reset(protocore_forward_span());
        add_ifaces(2, sink_send);
        allow(1, 2);
        match_ipv4();
        ForwardV.src_if = 1;
        ForwardV.acl.action = PROTOCORE_FWD_DENY;
        Forward.acl_add(protocore_forward_span());
        DBENCH_OP("fwd ingress acl deny", 50000, sink += ingress(frame64, EMBED_SIZEOF(frame64)));

        // 4) Policy route: the same pattern primitive binds IPv4 traffic to egress if 3, taking
        //    precedence over the 1->2 fan-out rule.
        Forward.reset(protocore_forward_span());
        add_ifaces(3, sink_send);
        allow(1, 2);
        match_ipv4();
        ForwardV.src_if = PROTOCORE_FWD_IF_ANY;
        ForwardV.route.egress_if = 3;
        ForwardV.route.rate_cap_per_sec = 0;
        Forward.route_add(protocore_forward_span());
        DBENCH_OP("fwd ingress policy-routed", 20000, sink += ingress(frame64, EMBED_SIZEOF(frame64)));

#if PROTOCORE_FWD_INSPECT
        // 5) Inspection hook installed: ACL -> inspector (passes this frame) -> forward.
        Forward.reset(protocore_forward_span());
        add_ifaces(2, sink_send);
        allow(1, 2);
        ForwardV.inspect.fn = inspect_ethertype;
        ForwardV.inspect.ctx = EMBED_NULL;
        Forward.set_inspector(protocore_forward_span());
        DBENCH_OP("fwd ingress + inspector", 20000, sink += ingress(frame64, EMBED_SIZEOF(frame64)));
#endif

        // 6) MTU-sized frame across the plane with a staging egress - decision + one frame copy,
        //    i.e. the throughput a single-destination bridge hop can sustain.
        Forward.reset(protocore_forward_span());
        add_ifaces(2, stage_send);
        allow(1, 2);
        DBENCH_BULK("fwd ingress 1500B -> egress", 5000, EMBED_SIZEOF(frame1500),
                    sink += ingress(frame1500, (embed_u16)EMBED_SIZEOF(frame1500)));

        (void)sink;
        (void)g_egress_bytes;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("forward")
