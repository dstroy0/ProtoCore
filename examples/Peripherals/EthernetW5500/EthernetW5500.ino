// EthernetW5500 - run the server over a W5500 SPI Ethernet module (ESP32-S3).
//
// The RMII path (example Ethernet) needs an ESP32 with an on-chip Ethernet MAC. The S3 has
// no RMII MAC. Thus a wired link there uses an SPI Ethernet controller - the WIZnet W5500 - over
// the HSPI bus. With PROTOCORE_ETH_W5500=1, Physical.eth_init calls the arduino-esp32 3.x ETH SPI
// API (ETH.begin(ETH_PHY_W5500, ...)); once the link has a DHCP IP the server accepts on it with
// no other change (the egress reporting classifies the wired route as protocore_if_kind::PROTOCORE_IF_ETH).
//
// W5500 SPI Ethernet is arduino-esp32 3.x only (the 2.x ETH library has no W5500). Build this
// with the arduino-cli / IDF-5.x core.
//
// Wiring (ESP32-S3-DevKitC, HSPI) - the PROTOCORE_ETH_W5500_* build flags in build_opt.h:
//
// ```
//   CS = GPIO7  RST = GPIO6  INT = GPIO5  SCLK = GPIO12  MOSI = GPIO11  MISO = GPIO13  (VCC 3V3, GND)
// ```

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"


static unsigned long request_count = 0;

void handle_root(embed_u8 slot_id, HttpReq *)
{
    request_count++;
    send_text(slot_id, 200, "text/plain", "Served over W5500 SPI Ethernet.");
}

void handle_status(embed_u8 slot_id, HttpReq *)
{
    request_count++;
    char body[128];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"link\":\"w5500\",\"count\":") - 1u), "{\"link\":\"w5500\",\"count\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"uptime_ms\":") - 1u), ",\"uptime_ms\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"free_heap\":") - 1u), ",\"free_heap\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(request_count)), MMGR_VU64((embed_u64)(millis())), MMGR_VU64((embed_u64)(ESP.getFreeHeap()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 3u); }());
    send_text(slot_id, 200, "application/json", body);
}

void setup()
{
    Serial.begin(115200);

    // Physical.eth_init installs the W5500 driver (ETH.begin with the PROTOCORE_ETH_W5500_* pins). It
    // clears PhysicalV.ok if the MAC never answered on SPI - check it before polling for a link, or a
    // never-installed driver reboot-loops the poll below.
    Physical.eth_init(protocore_physical_span());
    if (!PhysicalV.ok)
    {
        Serial.println("W5500 init failed: the MAC did not answer on SPI. Check 3V3 power and the SPI "
                       "wiring (CS/SCK/MISO/MOSI + RST/INT). Not polling for a link.");
        return;
    }
    Serial.print("Bringing up W5500 Ethernet");
    unsigned long t0 = millis();
    while (!protocore_physical_eth_up() && millis() - t0 < 15000)
    {
        delay(250);
        Serial.print('.');
    }
    if (!protocore_physical_eth_up())
    {
        Serial.println("\nW5500 link did not come up (check wiring / DHCP)");
        return;
    }
    Physical.egress_ip(protocore_physical_span()); // Ethernet is the egress here: octet n is PhysicalV.ip[n]
    Serial.printf("\nETH_IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/", HTTP_GET, handle_root);
    on_http("/api/status", HTTP_GET, handle_status);

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("Server started on :80 over W5500 Ethernet");
}

void loop()
{
    handle();
}
