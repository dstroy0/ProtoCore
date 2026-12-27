// MdnsAdaptive - keep the device discoverable on a crowded 2.4 GHz channel without adding to the noise.
//
// An mDNS record lapses from network caches at its TTL. Thus a device has to re-announce to stay
// discoverable. But hammering announces on a busy channel just adds collisions. This ties three
// shipped pieces together so the announce cadence tracks the air:
//
// ```
//   promiscuous capture (network_drivers/datalink/promisc)  -> a live frame count = RF contention
//   beacon scheduler (network_drivers/application/mdns_adaptive) -> backs the interval off when busy, recovers when quiet
//   mDNS TXT re-apply (network_drivers/application/mdns_service) -> re-announces with no goodbye (a refresh, not an evict)
// ```
//
// The contention signal comes from promiscuous mode - a radio-layer callback pinned to the station's
// OWN channel - not from a second socket on UDP 5353. That distinction matters: a second 5353 bind
// turns the ESP-IDF responder announce-only (it appears in a browse but stops resolving). Promiscuous
// capture does not touch the responder's sockets. Thus the record keeps resolving while the count runs.
//
// GET /mdns  -> {"interval_ms":N,"contention":N,"announces":N,"channel":N}
//
// Watch it from a Linux box on the same LAN:
//
// ```
//   avahi-resolve -n adaptive.local            # the A record
//   avahi-browse -rt _http._tcp                # SRV + TXT still resolve while capture runs
// ```
//
// This owns promiscuous mode. Thus it cannot run alongside the wifi_sniffer live channel-hop binding.
//
// Build flags (whole build): PROTOCORE_ENABLE_MDNS=1 PROTOCORE_ENABLE_PROMISC=1 PROTOCORE_ENABLE_WIFI_SNIFFER=1
//                            PROTOCORE_ENABLE_MDNS_ADAPTIVE=1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/application/mdns_adaptive/mdns_adaptive.h"
#include "network_drivers/application/mdns_service/mdns_service.h"
#include "shared/mime/mime.h"

static const char *WIFI_SSID = "your-ssid";
static const char *WIFI_PASS = "your-password";


static void mdns_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    char json[128];
    MdnsAdaptive.interval_ms(protocore_mdns_adaptive_span());
    const unsigned long interval_ms = MdnsAdaptiveV.ms;
    MdnsAdaptive.contention(protocore_mdns_adaptive_span());
    const unsigned contention = MdnsAdaptiveV.value;
    MdnsAdaptive.announces(protocore_mdns_adaptive_span());
    const unsigned long announces = MdnsAdaptiveV.ms;
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"interval_ms\":") - 1u), "{\"interval_ms\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"contention\":") - 1u), ",\"contention\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"announces\":") - 1u), ",\"announces\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"channel\":") - 1u), ",\"channel\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(interval_ms)), MMGR_VU64((embed_u64)(contention)), MMGR_VU64((embed_u64)(announces)), MMGR_VU64((embed_u64)((unsigned)protocore_physical_channel()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(json), .cap = (embed_word)(EMBED_SIZEOF(json)), .spec = spec, .vals = values, .nvals = 4u); }());
    send_text(slot_id, 200, PROTOCORE_MIME_JSON, json);
}

void setup()
{
    Serial.begin(115200);
    delay(300);

    PhysicalV.wifi.ssid = WIFI_SSID;
    PhysicalV.wifi.password = WIFI_PASS;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }

    on_http("/mdns", HTTP_GET, mdns_handler);
    begin_http(80, EMBED_NULL);

    // Bring up the responder and seed the TXT record the refresher re-applies.
    MdnsServiceV.begin_args.hostname = "adaptive";
    MdnsServiceV.begin_args.http_port = 80;
    MdnsService.begin(protocore_mdns_service_span());
    if (MdnsServiceV.ok)
    {
        MdnsServiceV.txt_args.key = "role";
        MdnsServiceV.txt_args.value = "sensor";
        MdnsService.txt(protocore_mdns_service_span());
        Serial.println("mDNS up: adaptive.local");
    }

    // A short TTL (30 s) makes the refresher cadence easy to watch; production would use minutes.
    // The adaptive range is fundamentally [TTL/2, ~TTL): you cannot back off past the TTL without the
    // record lapsing from caches. Thus a short TTL is a narrow range. A longer TTL buys more room.
    MdnsAdaptiveCfg cfg;
    cfg.key = "role"; // an existing TXT key, re-applied unchanged to re-announce
    cfg.value = "sensor";
    cfg.ttl_s = 30;              // base cadence = TTL/2 = 15 s
    cfg.max_interval_ms = 25000; // back off toward 25 s (< the 30 s TTL. Thus the record never lapses)
    cfg.hi_contention = 40;      // >= 40 frames/window (1 s) counts as "busy"
    cfg.window_ms = 1000;

    MdnsAdaptiveV.begin_args.cfg = &cfg;
    MdnsAdaptive.begin(protocore_mdns_adaptive_span());
    if (MdnsAdaptiveV.ok)
    {
        Serial.printf("adaptive announcing on channel %u\n", (unsigned)protocore_physical_channel());
    }
    else
    {
        Serial.println("adaptive begin FAILED (not associated, or promiscuous unavailable)");
    }

    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("http://%u.%u.%u.%u/mdns  - resolve adaptive.local from the LAN\n", PhysicalV.ip[0], PhysicalV.ip[1],
                  PhysicalV.ip[2], PhysicalV.ip[3]);
}

void loop()
{
    handle();
    MdnsAdaptive.tick(protocore_mdns_adaptive_span()); // samples, adapts, re-announces when due - rate-limited internally

    static embed_u32 next = 0;
    if (millis() >= next)
    {
        next = millis() + 5000;
        MdnsAdaptive.interval_ms(protocore_mdns_adaptive_span());
        const unsigned long interval_ms = MdnsAdaptiveV.ms;
        MdnsAdaptive.contention(protocore_mdns_adaptive_span());
        const unsigned contention = MdnsAdaptiveV.value;
        MdnsAdaptive.announces(protocore_mdns_adaptive_span());
        const unsigned long announces = MdnsAdaptiveV.ms;
        Serial.printf("interval=%lums contention=%u announces=%lu ch=%u\n",
                      interval_ms, contention, announces, (unsigned)protocore_physical_channel());
    }
}
