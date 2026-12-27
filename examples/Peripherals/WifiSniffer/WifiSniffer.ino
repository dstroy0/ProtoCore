// WifiSniffer - 802.11 traffic analyzer with a channel hop, and a channel agility roam decision.
//
// A passive RF diagnostics panel. It goes across the 2.4 GHz channels, and decodes each 802.11 MAC
// header that the radio receives. It counts the frames by type, and holds a survey of the strongest
// AP on each channel. A channel agility roam uses that survey: "is another channel sufficiently
// stronger than mine to change to it?" (the RSSI hysteresis of WifiSniffer.should_roam).
//
//   Wi-Fi radio --protocore_promisc_begin--> sink --WifiSniffer.parse--> stats count
//                                                         \-> survey of each channel -> roam decision
//                     ^                                                                    |
//                     +----------------- WifiSniffer.tick() goes to the next channel ------+
//
// network_drivers/datalink/promisc owns the capture itself (one owner for the radio). services/radio/wifi_sniffer
// adds the decode, the count, the channel hop schedule and the survey. All parts other than the thin
// radio binding are pure, and the host test test_wifi_sniffer covers them.
//
// Only passive: no injection, no association. A capture of a network that you do not manage can be
// against the law where you are. Use it on your own network.
//
// Build flags (whole build): PROTOCORE_ENABLE_WIFI_SNIFFER=1 PROTOCORE_ENABLE_PROMISC=1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/radio/wifi_sniffer/wifi_sniffer.h"
#include "server/clock/clock.h"

static const embed_u8 CHAN_FIRST = 1; // sweep 1..11 (the US 2.4 GHz plan)
static const embed_u8 CHAN_LAST = 11;
static const embed_u16 DWELL_MS = 250; // per-channel dwell; a beacon interval is ~102 ms
static const embed_u8 ROAM_HYSTERESIS_DB = 8;

void setup()
{
    Serial.begin(115200);
    delay(300);

    // Radio up for capture only - promiscuous mode does not associate.
    PhysicalV.wifi.channel = 0;
    Physical.wifi_radio_init(protocore_physical_span());

    WifiSnifferV.begin_args.first_chan = CHAN_FIRST;
    WifiSnifferV.begin_args.last_chan = CHAN_LAST;
    WifiSnifferV.begin_args.dwell_ms = DWELL_MS;
    WifiSniffer.begin(protocore_wifi_sniffer_span());
    if (!WifiSnifferV.ok)
    {
        Serial.println("sniffer: failed to start promiscuous capture");
        return;
    }
    Serial.printf("Sniffing channels %u-%u, %u ms dwell\n", CHAN_FIRST, CHAN_LAST, DWELL_MS);
}

void loop()
{
    WifiSniffer.tick(protocore_wifi_sniffer_span()); // hops to the next channel when the dwell elapses

    static embed_u32 last_report = 0;
    if (millis() - last_report < 5000)
    {
        return;
    }
    last_report = millis();

    WifiSniffer.stats(protocore_wifi_sniffer_span());
    const WifiStats *st = WifiSnifferV.stats_out;
    WifiSniffer.survey(protocore_wifi_sniffer_span());
    const WifiSurvey *sv = WifiSnifferV.survey_out;
    WifiSniffer.scan(protocore_wifi_sniffer_span());
    const WifiScan *sc = WifiSnifferV.scan_out;

    Serial.printf("\n-- ch %u, sweep %lu -- frames %lu (mgmt %lu, ctrl %lu, data %lu, other %lu)\n", sc->channel,
                  (unsigned long)sc->sweeps, (unsigned long)st->total, (unsigned long)st->mgmt, (unsigned long)st->ctrl,
                  (unsigned long)st->data, (unsigned long)st->other);

    for (embed_u8 ch = CHAN_FIRST; ch <= CHAN_LAST; ch++)
    {
        WifiSnifferV.survey_get_args.s = sv;
        WifiSnifferV.survey_get_args.channel = ch;
        WifiSniffer.survey_get(protocore_wifi_sniffer_span());
        const WifiChannelSurvey *e = WifiSnifferV.ptr;
        if (!e || e->frames == 0)
        {
            continue;
        }
        Serial.printf("  ch %2u: %6lu frames, best %d dBm from %02X:%02X:%02X:%02X:%02X:%02X\n", ch,
                      (unsigned long)e->frames, (int)e->best_rssi, e->best_bssid[0], e->best_bssid[1], e->best_bssid[2],
                      e->best_bssid[3], e->best_bssid[4], e->best_bssid[5]);
    }

    // Channel-agility: is any other channel enough stronger than the one we are on?
    WifiSnifferV.survey_get_args.s = sv;
    WifiSnifferV.survey_get_args.channel = sc->channel;
    WifiSniffer.survey_get(protocore_wifi_sniffer_span());
    const WifiChannelSurvey *cur = WifiSnifferV.ptr;
    embed_u8 cand_ch = 0;
    embed_i8 cand_rssi = 0;
    WifiSnifferV.survey_best_args.s = sv;
    WifiSnifferV.survey_best_args.exclude_channel = sc->channel;
    WifiSnifferV.survey_best_args.out_channel = &cand_ch;
    WifiSnifferV.survey_best_args.out_rssi = &cand_rssi;
    WifiSniffer.survey_best(protocore_wifi_sniffer_span());
    if (cur && cur->best_rssi != PROTOCORE_WIFI_RSSI_NONE && WifiSnifferV.ok)
    {
        WifiSnifferV.should_roam_args.cur_rssi = cur->best_rssi;
        WifiSnifferV.should_roam_args.cand_rssi = cand_rssi;
        WifiSnifferV.should_roam_args.hysteresis_db = ROAM_HYSTERESIS_DB;
        WifiSniffer.should_roam(protocore_wifi_sniffer_span());
        bool roam = WifiSnifferV.ok;
        Serial.printf("  roam? ch %u (%d dBm) -> ch %u (%d dBm): %s\n", sc->channel, (int)cur->best_rssi, cand_ch,
                      (int)cand_rssi, roam ? "YES" : "no");
    }
}
