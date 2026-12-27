// InterfaceForward - bridge frames between interfaces, DMA-driven.
//
// The full v5 ingest pipeline end to end: a frame arrives on interface A (a DMA channel
// RX completion), the DMA-complete callback posts it onto the internal FORWARD lane of
// the preempting queue, that lane's task calls the forwarding plane, and the plane applies
// the rules and hands the bytes to interface B's egress. So the device BRIDGES traffic
// between its interfaces instead of only terminating it.
//
//   interface A --DMA RX--> callback --post--> FORWARD lane --> Forward.ingress
//                                                                     |
//                                                    (rule A->B allow, rate-capped)
//                                                                     |
//                                                          interface B egress send
//
// The forwarding plane is default-deny and fail-closed. Here interface A is a DMA channel
// fed by the simulator (no wire needed) and interface B's "egress" just counts the bytes;
// a real build would send B out Wi-Fi / Ethernet / a bus (or another DMA channel).
//
// Build flags (whole build):
//
// ```
//   PROTOCORE_ENABLE_DMA=1 MMGR_ENABLE_DMA=1 PROTOCORE_ENABLE_PREEMPT_QUEUE=1 PROTOCORE_ENABLE_FORWARD=1 PROTOCORE_DMA_SIMULATE=1
// ```

#include "protocore.h" // discovers the library (adds src/ to the include path)
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/network/forward/forward.h"
#include "memoriam_praetereo/memoriam_praetereo.h"
#include "server/core/preempt_queue/preempt_queue.h"


static const embed_u8 IF_A = 0; // ingress interface (DMA channel 0)
static const embed_u8 IF_B = 1; // egress interface

static embed_u32 g_out_frames = 0; // frames sent out interface B
static embed_u32 g_out_bytes = 0;

// Interface B egress: a real build would send on Wi-Fi / Ethernet / a bus / a DMA channel.
static bool if_b_send(embed_u8, const embed_u8 *data, embed_u16 len, void *)
{
    g_out_frames++;
    g_out_bytes += len;
    Serial.printf("  -> IF_B egress %u bytes: %02X %02X ...\n", len, data[0], len > 1 ? data[1] : 0);
    return true;
}

// FORWARD-lane item: a self-contained copy of the frame (see DmaIngest for why we copy).
struct fwd_msg
{
    embed_u16 len;
    embed_u8 src;
    embed_u8 bytes[16];
};
union pq_item {
    fwd_msg msg;
    embed_u8 raw[PROTOCORE_PQ_ITEM_SIZE];
};

// Runs on the FORWARD lane (high priority): drive the forwarding plane off the "ISR".
static void on_forward(const void *item, void *)
{
    const fwd_msg *m = &((const pq_item *)item)->msg;
    ForwardV.src_if = m->src;
    ForwardV.frame.data = m->bytes;
    ForwardV.frame.len = m->len;
    Forward.ingress(protocore_forward_span());
}

// DMA-complete on interface A: copy the frame and post it onto the FORWARD lane.
// The direction a port reports for a completed receive, and the peripheral numbers it is opened on.
static const embed_u8 DMA_DIRECTION_RX = 0u;
static const embed_u8 DMA_PERIPHERAL_UART = 0u;
static const embed_u8 DMA_PERIPHERAL_SPI = 2u;

static void on_dma_complete(const mmgr_praet_event *ev, void *)
{
    if (ev->direction != DMA_DIRECTION_RX)
    {
        return;
    }
    pq_item it = {};
    it.msg.src = IF_A;
    it.msg.len = ev->bytes;
    embed_u16 n = (ev->bytes < EMBED_SIZEOF(it.msg.bytes)) ? ev->bytes : EMBED_SIZEOF(it.msg.bytes);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (it.msg.bytes), .src = (ev->data), .bytes = (n));
    PreemptQueueV.queue_lane = protocore_pq_lane::PROTOCORE_PQ_LANE_FORWARD;
    PreemptQueueV.post_args.item = &it;
    PreemptQueue.post_from_isr(protocore_preempt_queue_span());
}

void setup()
{
    Serial.begin(115200);
    delay(300);

    // FORWARD lane task (internal, high priority): runs the forwarding plane.
    protocore_pq_config fwd = {};
    fwd.handler = on_forward;
    fwd.priority = 0; // 0 -> the FORWARD lane default (above the user lane)
    fwd.core = 1;
    fwd.name = "forward";
    PreemptQueueV.queue_lane = protocore_pq_lane::PROTOCORE_PQ_LANE_FORWARD;
    PreemptQueueV.cfg = &fwd;
    PreemptQueue.start(protocore_preempt_queue_span());

    // Interface A ingress: a DMA channel fed by the simulator.
    // Looped back on itself. Thus a frame this sketch submits arrives as the receive a line would bring.
    static const PraetCallbackCfg dma_complete = {on_dma_complete, nullptr};
    const PraetCfg a = {IF_A, DMA_PERIPHERAL_UART, true, &dma_complete};
    praet.open(&a);

    // Forwarding rule: A -> B allowed (default-deny otherwise), no rate cap.
    Forward.reset(protocore_forward_span());
    PhysicalV.iface.id = IF_B;
    PhysicalV.iface.kind = PROTOCORE_IF_WIFI_STA;
    PhysicalV.iface.send = if_b_send;
    PhysicalV.iface.ctx = nullptr;
    Physical.iface_add(protocore_physical_span());
    ForwardV.src_if = IF_A;
    ForwardV.rule.dst_if = IF_B;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 0;
    Forward.add_rule(protocore_forward_span());

    // Ingress ACL: drop frames whose first byte is 0xFF (a "bad" marker) before forwarding.
    embed_u8 bad_pat[1] = {0xFF}, bad_mask[1] = {0xFF};
    ForwardV.src_if = IF_A;
    ForwardV.match.offset = 0;
    ForwardV.match.pattern = bad_pat;
    ForwardV.match.pattern_mask = bad_mask;
    ForwardV.match.patlen = 1;
    ForwardV.acl.action = PROTOCORE_FWD_DENY;
    Forward.acl_add(protocore_forward_span());

    Serial.println("forwarding: IF_A (DMA) -> FORWARD lane -> ACL + plane -> IF_B egress");
}

static embed_u8 g_seq = 0;

void loop()
{
    // A frame arrives on interface A. praet.poll completes the RX, which fires the
    // callback -> FORWARD lane -> forwarding plane -> IF_B egress. Every 5th frame is a
    // "bad" one (first byte 0xFF) that the ingress ACL should drop.
    embed_u8 frame[8] = {0xBB, g_seq, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    if ((g_seq % 5) == 4)
    {
        frame[0] = 0xFF;
    }
    const PraetTransferCfg frame_out = {IF_A, frame, EMBED_SIZEOF(frame)};
    praet.tx_submit(&frame_out);
    static const PraetCfg poll_all = {0u, 0u, false, nullptr};
    praet.poll(&poll_all);
    g_seq++;

    if ((g_seq & 0x07) == 0)
    {
        Forward.get_stats(protocore_forward_span());
        const protocore_forward_stats st = ForwardV.stats;
        Serial.printf("stats: in=%lu forwarded=%lu acl_denied=%lu (IF_B frames=%lu)\n", (unsigned long)st.frames_in,
                      (unsigned long)st.forwarded, (unsigned long)st.acl_denied, (unsigned long)g_out_frames);
    }
    delay(1000);
}
