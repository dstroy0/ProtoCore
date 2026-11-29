// Ethernet - run the server over a wired Ethernet PHY instead of Wi-Fi.
//
// Some deployments want a wired uplink (PoE cameras, panel-mount controllers, noisy RF
// environments). With PROTOCORE_ENABLE_ETHERNET the physical layer gains Physical.eth->init()
// alongside Physical.wifi->init() - a thin wrapper over the Arduino ETH library for an RMII
// PHY (LAN8720 / TLK110 / RTL8201 / DP83848). Once the link has an IP the server accepts on
// it with no other change: the egress reporting already classifies a wired route as
// protocore_if_kind::PROTOCORE_IF_ETH. Thus per-route interface filters and everything else just work.
//
// The PHY pins / type / clock come from the standard ETH_PHY_* build flags (below) - set
// them for your board. Needs an ESP32 with an Ethernet PHY to run.
//
// Build flags (whole build), tuned here for a LAN8720 board:
//
// ```
//   PROTOCORE_ENABLE_ETHERNET=1
//   ETH_PHY_TYPE=ETH_PHY_LAN8720 ETH_PHY_ADDR=1 ETH_PHY_POWER=-1
//   ETH_PHY_MDC=23 ETH_PHY_MDIO=18 ETH_CLK_MODE=ETH_CLOCK_GPIO0_IN
// ```

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"


static unsigned long request_count = 0;

void handle_root(uint8_t slot_id, HttpReq *)
{
    request_count++;
    send_text(slot_id, 200, "text/plain", "Served over wired Ethernet.");
}

void handle_status(uint8_t slot_id, HttpReq *)
{
    request_count++;
    char body[128];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("{\"link\":\"ethernet\",\"count\":") - 1u), "{\"link\":\"ethernet\",\"count\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(",\"uptime_ms\":") - 1u), ",\"uptime_ms\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(",\"free_heap\":") - 1u), ",\"free_heap\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((uint64_t)(request_count)), MMGR_VU64((uint64_t)(millis())), MMGR_VU64((uint64_t)(ESP.getFreeHeap()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (size_t)(sizeof(body)), .spec = spec, .vals = values, .nvals = 3u); }());
    send_text(slot_id, 200, "application/json", body);
}

void setup()
{
    Serial.begin(115200);

    // Physical.eth->init() brings up the RMII PHY (ETH.begin with the ETH_PHY_* flags). Check the return
    // before polling for a link - a PHY that never installed would spin this loop forever.
    Physical.eth_init(protocore_physical_span());
    if (!PhysicalV.ok)
    {
        Serial.println("Ethernet init failed: the PHY did not come up. Check the ETH_PHY_* pin / clock / "
                       "power flags for your board. Not polling for a link.");
        return;
    }
    Serial.print("Bringing up Ethernet");
    unsigned long t0 = millis();
    while (!protocore_physical_eth_up() && millis() - t0 < 15000)
    {
        delay(250);
        Serial.print('.');
    }
    if (!protocore_physical_eth_up())
    {
        Serial.println("\nEthernet link did not come up (cable / DHCP?)");
        return;
    }
    uint32_t ip = protocore_physical_egress_ipv4(); // Ethernet is the egress here
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    on_http("/", HTTP_GET, handle_root);
    on_http("/api/status", HTTP_GET, handle_status);

    int32_t result = begin_http(80, NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("Server started on :80 over Ethernet");
}

void loop()
{
    handle();
}
