// IPv6 - serve over IPv6 (dual-stack), alongside IPv4.
//
// The TCP and UDP listeners already bind IPADDR_TYPE_ANY. Thus the moment the interface has an
// IPv6 address the server answers over v6 with no extra work. PROTOCORE_ENABLE_IPV6 turns IPv6 on
// for the Wi-Fi netif (Physical.ip6->init() -> SLAAC: a link-local address, plus a global one
// if the network advertises a prefix). The protocore_ip address core
// (shared/ip/ip.h) parses, formats (RFC 5952 canonical), and classifies both
// families - used here to print and report the acquired address.
//
// Build flag (whole build, not just this sketch):
//
// ```
//   PROTOCORE_ENABLE_IPV6=1
// ```

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "shared/ip/ip.h"
#include "network_drivers/physical/physical/physical.h"

static embed_u8 ip_work[16]; // the borrow an entry takes; Ip never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static const char *scope_name(protocore_ip_scope s)
{
    switch (s)
    {
    case protocore_ip_scope::PROTOCORE_IP_SCOPE_LOOPBACK:
        return "loopback";
    case protocore_ip_scope::PROTOCORE_IP_SCOPE_LINK_LOCAL:
        return "link-local";
    case protocore_ip_scope::PROTOCORE_IP_SCOPE_PRIVATE:
        return "unique-local";
    case protocore_ip_scope::PROTOCORE_IP_SCOPE_MULTICAST:
        return "multicast";
    case protocore_ip_scope::PROTOCORE_IP_SCOPE_GLOBAL:
        return "global";
    default:
        return "unspecified";
    }
}

void handle_root(embed_u8 slot_id, HttpReq *)
{
    protocore_ip v6;
    char buf[160];
    PhysicalV.read.ip6 = &v6;
    Physical.ip6_global(protocore_physical_span());
    if (PhysicalV.ok)
    {
        char addr[PROTOCORE_IP_STR_MAX];
        IpV.args.ip = &v6;
        IpV.args.buf = addr;
        IpV.args.cap = EMBED_SIZEOF(addr);
        Ip.format(ip_work);
        Ip.classify(ip_work);
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("Served over IPv6. My global address is [") - 1u), "Served over IPv6. My global address is ["}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("] (") - 1u), "] ("}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(").") - 1u), ")."}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(addr)), MMGR_VSTR((const char *)(scope_name(IpV.scope)))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)), .spec = spec, .vals = values, .nvals = 2u); }());
    }
    else
    {
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("Served over IPv4 (no global IPv6 address yet).") - 1u), "Served over IPv4 (no global IPv6 address yet)."}, MMGR_END}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)), .spec = spec, .vals = nullptr, .nvals = 0u); }());
    }
    send_text(slot_id, 200, "text/plain", buf);
}

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.ip6_init(protocore_physical_span()); // enable IPv6 (SLAAC) on the Wi-Fi netif

    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("IPv4: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);
    Serial.print("Waiting for a global IPv6 address");
    for (int i = 0; i < 40; i++)
    {
        Physical.ip6_ready(protocore_physical_span());
        if (PhysicalV.ok)
        {
            break;
        }
        delay(250);
        Serial.print('.');
    }

    protocore_ip v6;
    PhysicalV.read.ip6 = &v6;
    Physical.ip6_global(protocore_physical_span());
    if (PhysicalV.ok)
    {
        char addr[PROTOCORE_IP_STR_MAX];
        IpV.args.ip = &v6;
        IpV.args.buf = addr;
        IpV.args.cap = EMBED_SIZEOF(addr);
        Ip.format(ip_work);
        Serial.printf("\nIPv6: %s\n", addr);
        Serial.printf("Try: curl -g 'http://[%s]/'\n", addr);
    }
    else
    {
        Serial.println("\nNo global IPv6 yet (the network may not advertise a prefix); link-local still works.");
    }

    on_http("/", HTTP_GET, handle_root);

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("Server started on :80 (dual-stack IPv4 + IPv6)");
}

void loop()
{
    handle();
}
