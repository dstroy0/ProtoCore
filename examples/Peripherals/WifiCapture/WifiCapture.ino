// WifiCapture - capture 802.11 frames on Wi-Fi and forward them out Ethernet.
//
// A wireless tap: put the radio in promiscuous mode (network_drivers/datalink/promisc), and hand every captured
// frame to the forwarding plane (network_drivers/network/forward), which bridges it to the Ethernet interface.
// The Ethernet egress here streams each frame as a libpcap record over UDP to a wired collector
// (run `tcpdump -i any -w -` style capture, or a tiny socket that writes a .pcap Wireshark opens
// as DLT_IEEE802_11). Capture is strictly passive; a rate cap protects the wired uplink.
//
// Data path:  Wi-Fi radio --protocore_promisc_begin--> sink --protocore_forward_ingress--> ETH send cb --UDP--> collector
//
// Build flags (whole build), Ethernet tuned here for a LAN8720 board:
//
// ```
//   PROTOCORE_ENABLE_PROMISC=1 PROTOCORE_ENABLE_FORWARD=1 PROTOCORE_ENABLE_ETHERNET=1
//   ETH_PHY_TYPE=ETH_PHY_LAN8720 ETH_PHY_ADDR=1 ETH_PHY_POWER=-1
//   ETH_PHY_MDC=23 ETH_PHY_MDIO=18 ETH_CLK_MODE=ETH_CLOCK_GPIO0_IN
// ```

#include "protocore.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/physical/physical/physical.h"
#include "shared/pcap/pcap.h"
#include "network_drivers/transport/udp/udp.h"
#include "network_drivers/network/forward/forward.h"
#include "network_drivers/datalink/promisc/promisc.h"

static embed_u8 pcap_work[16]; // the borrow an entry takes; Pcap never reads it


// Where to stream the captured frames on the wired side.
static const char *COLLECTOR_IP = "192.168.1.50";
static protocore_ip g_collector; // COLLECTOR_IP, parsed once in setup()
static const embed_u16 COLLECTOR_PORT = 5555;
static const embed_u8 CAPTURE_CHANNEL = 6;

// Forwarding-plane interface ids.
enum
{
    IF_WIFI = 1,
    IF_ETH = 2
};

// Ethernet egress: wrap the frame in a libpcap record (DLT_IEEE802_11) and UDP it to the
// collector. Udp.client->sendto() routes over the default interface, which is the wired uplink.
static bool eth_send(embed_u8, const embed_u8 *frame, embed_u16 len, void *)
{
    static embed_u8 buf[PROTOCORE_PCAP_REC_HDR_LEN + 2048];
    if (len > 2048)
    {
        len = 2048;
    }
    embed_u32 us = (embed_u32)micros();
    PcapV.args.out = buf;
    PcapV.args.cap = EMBED_SIZEOF(buf);
    PcapV.rec.ts_sec = us / 1000000u;
    PcapV.rec.ts_usec = us % 1000000u;
    PcapV.rec.caplen = len;
    PcapV.rec.origlen = len;
    Pcap.record_header(pcap_work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf + PROTOCORE_PCAP_REC_HDR_LEN), .src = (frame), .bytes = (len));
    UdpClientV.dst = &g_collector;
    UdpClientV.dst_port = COLLECTOR_PORT;
    UdpClientV.data = buf;
    UdpClientV.len = PROTOCORE_PCAP_REC_HDR_LEN + len;
    UdpClient.sendto(protocore_udp_client_span());
    return UdpClientV.ok;
}

// Wi-Fi is a source only - no rule forwards *to* it. Thus this is never called.
static bool wifi_send(embed_u8, const embed_u8 *, embed_u16, void *)
{
    return false;
}

// Capture sink: hand each frame to the forwarding plane. For high capture rates, post to the
// FORWARD lane of the preempting queue instead of calling ingress in the radio callback.
static void on_frame(const embed_u8 *frame, embed_u16 len, embed_i8, embed_u8)
{
    ForwardV.src_if = IF_WIFI;
    ForwardV.frame.data = frame;
    ForwardV.frame.len = len;
    Forward.ingress(protocore_forward_span());
}

void setup()
{
    IpV.args.text = COLLECTOR_IP; // the tag becomes an address once, here
    IpV.args.out = &g_collector;
    Ip.parse(pcap_work);
    Serial.begin(115200);

    // Wired uplink to the collector.
    Physical.eth_init(protocore_physical_span());
    Serial.print("Bringing up Ethernet");
    while (!protocore_physical_eth_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // Ethernet is the egress here: octet n is PhysicalV.ip[n]
    Serial.printf("\nEthernet IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    // Wi-Fi radio for capture (promiscuous; no association - promisc sets the capture channel).
    PhysicalV.wifi.channel = 0;
    Physical.wifi_radio_init(protocore_physical_span());

    // Forwarding plane: Wi-Fi -> Ethernet, capped so a busy channel can't swamp the uplink.
    Forward.reset(protocore_forward_span());
    PhysicalV.iface.id = IF_WIFI;
    PhysicalV.iface.kind = PROTOCORE_IF_WIFI_STA;
    PhysicalV.iface.send = wifi_send;
    PhysicalV.iface.ctx = nullptr;
    Physical.iface_add(protocore_physical_span());
    PhysicalV.iface.id = IF_ETH;
    PhysicalV.iface.kind = PROTOCORE_IF_ETH;
    PhysicalV.iface.send = eth_send;
    PhysicalV.iface.ctx = nullptr;
    Physical.iface_add(protocore_physical_span());
    ForwardV.src_if = IF_WIFI;
    ForwardV.rule.dst_if = IF_ETH;
    ForwardV.rule.action = PROTOCORE_FWD_ALLOW;
    ForwardV.rule.rate_cap_per_sec = 2000;
    Forward.add_rule(protocore_forward_span()); // <= 2000 frames/s to the wire

    Promisc.begin(protocore_promisc_span(), CAPTURE_CHANNEL, on_frame);
    Serial.printf("Capturing on channel %u -> forwarding to %s:%u (PCAP over UDP)\n", CAPTURE_CHANNEL, COLLECTOR_IP,
                  COLLECTOR_PORT);
}

void loop()
{
    static embed_u32 last = 0;
    if (millis() - last > 5000)
    {
        last = millis();
        Forward.get_stats(protocore_forward_span());
        const protocore_forward_stats s = ForwardV.stats;
        Serial.printf("captured %lu, forwarded %lu, rate-dropped %lu, send-fail %lu\n", (unsigned long)s.frames_in,
                      (unsigned long)s.forwarded, (unsigned long)s.rate_dropped, (unsigned long)s.send_fail);
    }
    delay(10);
}
