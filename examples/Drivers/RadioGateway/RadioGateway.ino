// RadioGateway - bridge a southbound radio to the northbound stack (the capstone).
//
// The whole v5 pipeline as a wireless gateway: a radio (here a simulated LoRa module on a
// DMA channel) receives frames; the DMA-complete callback posts each onto the FORWARD lane;
// the lane's task runs a tiny per-radio codec (first two bytes are the source node address,
// the rest is the payload) and hands it to the gateway, which envelopes it (address / port /
// RSSI / seq) and PUBLISHES it northbound - wire that to MQTT / HTTP / WebSocket. A command
// runs the other way: protocore_gateway_downlink() transmits on the radio.
//
//   radio RX --DMA--> callback --post--> FORWARD lane --> codec --> protocore_gateway_uplink()
//                                                                        |
//                                                     envelope + topic <prefix>/<port>/<addr>
//                                                                        |
//                                                            northbound publish (MQTT/HTTP/WS)
//
// The radio TX and the northbound publish are callbacks. Thus this runs with no radio; a real
// build swaps the simulator feed for the module's SPI RX and the publish for an MQTT client.
//
// Build flags (whole build):
//
// ```
//   PROTOCORE_ENABLE_DMA=1 MMGR_ENABLE_DMA=1 PROTOCORE_ENABLE_PREEMPT_QUEUE=1 PROTOCORE_ENABLE_GATEWAY=1 PROTOCORE_DMA_SIMULATE=1
// ```

#include "protocore.h" // discovers the library (adds src/ to the include path)
#include "memoria_operor/memoria_operor.h"
#include "server/net/gateway/gateway.h"
#include "memoriam_praetereo/memoriam_praetereo.h"
#include "server/core/preempt_queue/preempt_queue.h"


static const embed_u8 RADIO_PORT = 0; // DMA channel 0 == the LoRa module

// Northbound publish: a real build calls mqtt.publish(topic, payload, len). We format the
// routing key and print it.
static bool northbound_publish(const protocore_gateway_msg *m, void *)
{
    char topic[48];
    Gateway.topic(protocore_gateway_span(), m, topic, EMBED_SIZEOF(topic));
    Serial.printf("  PUBLISH %s  (%u bytes, rssi %d, seq %u)\n", topic, m->len, m->rssi, (unsigned)m->seq);
    return true;
}

// Southbound transmit (downlink): a real build calls the radio's send(dst, payload).
static bool radio_tx(embed_u8 port, embed_u16 dst, const embed_u8 *, embed_u16 len, void *)
{
    Serial.printf("  TX port%u -> node %u (%u bytes)\n", port, dst, len);
    return true;
}

// FORWARD-lane item: a self-contained copy of the radio frame (DmaIngest explains why).
struct radio_frame
{
    embed_u16 len;
    embed_u8 port;
    embed_u8 bytes[24];
};
union pq_item {
    radio_frame f;
    embed_u8 raw[PROTOCORE_PQ_ITEM_SIZE];
};

// FORWARD lane task (high priority): the per-radio codec + the northbound bridge, off the
// "ISR". Frame layout: [addr_hi][addr_lo][payload...].
static void on_forward(const void *item, void *)
{
    const radio_frame *f = &((const pq_item *)item)->f;
    if (f->len < 2)
    {
        return; // need the 2-byte node address header
    }
    embed_u16 addr = ((embed_u16)f->bytes[0] << 8) | f->bytes[1];
    Gateway.uplink(protocore_gateway_span(), f->port, addr, f->bytes + 2, (embed_u16)(f->len - 2), /*rssi*/ -60);
}

// DMA-complete on the radio port: copy the frame and post it onto the FORWARD lane.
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
    it.f.port = RADIO_PORT;
    it.f.len = ev->bytes;
    embed_u16 n = (ev->bytes < EMBED_SIZEOF(it.f.bytes)) ? ev->bytes : EMBED_SIZEOF(it.f.bytes);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (it.f.bytes), .src = (ev->data), .bytes = (n));
    PreemptQueueV.queue_lane = protocore_pq_lane::PROTOCORE_PQ_LANE_FORWARD;
    PreemptQueueV.post_args.item = &it;
    PreemptQueue.post_from_isr(protocore_preempt_queue_span());
}

void setup()
{
    Serial.begin(115200);
    delay(300);

    protocore_pq_config fwd = {};
    fwd.handler = on_forward;
    fwd.priority = 0; // FORWARD lane default (above the user lane)
    fwd.core = 1;
    fwd.name = "gw_rx";
    PreemptQueueV.queue_lane = protocore_pq_lane::PROTOCORE_PQ_LANE_FORWARD;
    PreemptQueueV.cfg = &fwd;
    PreemptQueue.start(protocore_preempt_queue_span());

    // Looped back on itself. Thus a frame this sketch submits arrives as the receive a line would bring.
    static const PraetCallbackCfg dma_complete = {on_dma_complete, nullptr};
    const PraetCfg a = {RADIO_PORT, DMA_PERIPHERAL_SPI, true, &dma_complete};
    praet.open(&a);

    // The gateway: one LoRa port, publishing under "lora/<port>/<addr>".
    Gateway.reset(protocore_gateway_span());
    protocore_gateway_port_config p = {};
    p.port_id = RADIO_PORT;
    p.kind = protocore_gateway_kind::PROTOCORE_GW_LORA;
    p.tx = radio_tx;
    Gateway.add_port(protocore_gateway_span(), &p);
    Gateway.set_uplink_cb(protocore_gateway_span(), northbound_publish, nullptr);
    Gateway.set_topic_prefix(protocore_gateway_span(), "lora");

    Serial.println("gateway: LoRa RX -> DMA -> FORWARD lane -> codec -> publish (lora/port/addr)");
}

static embed_u8 g_seq = 0;

void loop()
{
    // A radio frame arrives from one of four nodes (0x40..0x43): [addr_hi][addr_lo][0xAB][seq].
    embed_u16 addr = 0x0040 + (g_seq & 0x03);
    embed_u8 frame[4] = {(embed_u8)(addr >> 8), (embed_u8)(addr & 0xFF), 0xAB, g_seq};
    const PraetTransferCfg frame_out = {RADIO_PORT, frame, EMBED_SIZEOF(frame)};
    praet.tx_submit(&frame_out);
    static const PraetCfg poll_all = {0u, 0u, false, nullptr};
    praet.poll(&poll_all); // completes RX -> FORWARD lane -> codec -> uplink publish
    g_seq++;

    if ((g_seq & 0x07) == 0)
    {
        embed_u8 cmd[2] = {0x01, g_seq};
        Gateway.downlink(protocore_gateway_span(), RADIO_PORT, 0x0040, cmd, EMBED_SIZEOF(cmd)); // command node 0x40
        protocore_gateway_stats st;
        Gateway.get_stats(protocore_gateway_span(), &st);
        Serial.printf("stats: up_in=%lu published=%lu down_sent=%lu\n", (unsigned long)st.up_in,
                      (unsigned long)st.up_published, (unsigned long)st.down_sent);
    }
    delay(1000);
}
