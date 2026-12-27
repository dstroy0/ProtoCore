// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file SnmpTrap.ino
 * @brief Outbound SNMP notifications: the agent pushes traps to a manager.
 *
 * Sends an SNMPv2c trap to a manager every few seconds carrying a custom
 * enterprise trap OID and a Gauge32 binding (free heap). Point MANAGER at your
 * trap receiver (e.g. snmptrapd on UDP/162):
 *     snmptrapd -f -Lo -c snmptrapd.conf   # with "authCommunity log,execute,net public"
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see; for PlatformIO enable it for the whole build, e.g.:
 *     build_flags = -DPROTOCORE_ENABLE_SNMP=1 -DPROTOCORE_ENABLE_SNMP_TRAP=1
 *     ; for SNMPv3 traps also: -DPROTOCORE_ENABLE_SNMP_V3=1 (then call protocore_snmp_trap_v3)
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_SNMP 1
#define PROTOCORE_ENABLE_SNMP_TRAP 1

#include "protocore.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/net/snmp/snmp_notify/snmp_notify.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const char *MANAGER = "192.168.1.100"; // your trap receiver
static const embed_u16 TRAP_PORT = 162;

// Enterprise trap OID under a private subtree (1.3.6.1.4.1.9999.x).
static const embed_u32 TRAP_OID[] = {1, 3, 6, 1, 4, 1, 9999, 1, 0, 1};
// The OID of the Gauge32 binding we attach (free-heap gauge).
static const embed_u32 HEAP_OID[] = {1, 3, 6, 1, 4, 1, 9999, 1, 1, 0};

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);
}

void loop()
{
    static embed_u32 last = 0;
    if (millis() - last >= 5000)
    {
        last = millis();

        SnmpVarbind vb;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (&vb), .bytes = (EMBED_SIZEOF(vb)), .val = (embed_u8)(0));
        vb.oid = HEAP_OID;
        vb.oid_len = EMBED_SIZEOF(HEAP_OID) / EMBED_SIZEOF(embed_u32);
        vb.type = (embed_u8)SNMP_VB_GAUGE32;
        vb.ival = (long)ESP.getFreeHeap();

        SnmpNotifyV.dst.dst_ip = MANAGER;
        SnmpNotifyV.dst.port = TRAP_PORT;
        SnmpNotifyV.dst.community = "public";
        SnmpNotifyV.pdu.trap_oid = TRAP_OID;
        SnmpNotifyV.pdu.trap_oid_len = EMBED_SIZEOF(TRAP_OID) / EMBED_SIZEOF(embed_u32);
        SnmpNotifyV.pdu.vbs = &vb;
        SnmpNotifyV.pdu.vb_count = 1;
        SnmpNotify.trap_v2c(protocore_snmp_notify_span());
        bool ok = SnmpNotifyV.ok;
        Serial.printf("trap -> %s : %s (heap=%ld)\n", MANAGER, ok ? "sent" : "failed", vb.ival);
    }
}
