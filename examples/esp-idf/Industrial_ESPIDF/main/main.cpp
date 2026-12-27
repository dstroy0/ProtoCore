// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// Industrial edge gateway on ProtoCore, built with the ESP-IDF CMake toolchain
// (idf.py) instead of Arduino/PlatformIO. One device exposes three industrial-facing services at once:
//
//   - Web dashboard   HTTP/80        a status page (uptime, heap, live Modbus register)
//   - Modbus TCP slave TCP/502       a small coil/register model a SCADA/PLC client reads + writes
//   - SNMP agent       UDP/161       MIB-II system group + a private free-heap gauge (v1/v2c)
//
// This is the shape of a real industrial edge device: a fieldbus face for the control network, an
// SNMP face for the NMS, and a small web face for humans. Every buffer is statically sized (no heap),
// so determinism holds with all three running.
//
// Feature flags: PROTOCORE_ENABLE_MODBUS and PROTOCORE_ENABLE_SNMP are turned on for the whole build by the
// project's top-level CMakeLists (add_compile_definitions, before project()) - the ESP-IDF way to set
// a PROTOCORE_ENABLE_* flag, since the guards live in the separately-compiled library sources. Do NOT
// #define them here too; the CMake definition already reaches every translation unit.
//
// Arduino autostart is enabled (CONFIG_AUTOSTART_ARDUINO=y in sdkconfig.defaults). Thus setup() runs once
// and loop() forever, the same shape as an .ino sketch. Set your Wi-Fi credentials below, then flash
// with `idf.py -p <PORT> flash monitor`.
//
// Modbus and SNMP have no authentication or encryption - run them only on a trusted control network.
#include "network_drivers/physical/physical/physical.h" // Physical: the Wi-Fi bring-up
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "services/fieldbus/modbus/modbus/modbus.h"
#include "services/net/snmp/snmp_agent/snmp_agent.h"
#include <Arduino.h>

static const char *WIFI_SSID = "YOUR_SSID";
static const char *WIFI_PASS = "YOUR_PASSWORD";

// Modbus data-model addresses (shared with the dashboard + SNMP so the three faces show one state).
static constexpr embed_u16 MB_UPTIME_INPUT_REG = 0;  // application-published: uptime seconds (read-only)
static constexpr embed_u16 MB_SETPOINT_HOLD_REG = 0; // client-writable: a setpoint the PLC pokes

// Private enterprise SNMP subtree 1.3.6.1.4.1.49374 - a read-only free-heap gauge.
static const embed_u32 OID_FREE_HEAP[] = {1, 3, 6, 1, 4, 1, 49374, 10, 0};

// SNMP dynamic read: report the current free heap as a Gauge32.
static bool get_free_heap(SnmpValue *out)
{
    out->type = (embed_u8)SNMP_TAG_SNMP_GAUGE32;
    out->uval = (embed_u32)ESP.getFreeHeap();
    return true;
}

// Notified whenever a Modbus client writes a coil or holding register.
static void on_modbus_write(embed_u8 fc, embed_u16 start, embed_u16 count)
{
    Serial.printf("modbus client write: fc=0x%02X start=%u count=%u\n", fc, start, count);
}

// Web dashboard: one status page that reflects the same state the fieldbus + NMS see.
static void handle_root(embed_u8 slot, HttpReq *)
{
    ModbusV.get_holding_reg_args.addr = MB_SETPOINT_HOLD_REG;
    Modbus.get_holding_reg(protocore_modbus_span());
    char body[512];
    int n = ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u,
             (embed_u16)(EMBED_SIZEOF("<!doctype html><meta name=viewport "
                                      "content='width=device-width,initial-scale=1'><title>PC "
                                      "Industrial Gateway</title><h1>Industrial edge gateway</h1><ul><li>uptime: ") -
                         1u),
             "<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><title>PC Industrial "
             "Gateway</title><h1>Industrial edge gateway</h1><ul><li>uptime: "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" s</li><li>free heap: ") - 1u), " s</li><li>free heap: "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" bytes</li><li>Modbus setpoint (holding reg ") - 1u),
             " bytes</li><li>Modbus setpoint (holding reg "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("): ") - 1u), "): "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u,
             (embed_u16)(EMBED_SIZEOF(
                             "</li></ul><p>Modbus TCP on :502 &middot; SNMP on UDP:161 &middot; HTTP on :80</p>") -
                         1u),
             "</li></ul><p>Modbus TCP on :502 &middot; SNMP on UDP:161 &middot; HTTP on :80</p>"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)(millis() / 1000))),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap())),
                                    MMGR_VU64((embed_u64)((unsigned)MB_SETPOINT_HOLD_REG)),
                                    MMGR_VU64((embed_u64)((unsigned)ModbusV.value))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)),
                               .spec = spec, .vals = values, .nvals = 4u);
    }());
    if (n < 0 || (embed_word)n >= EMBED_SIZEOF(body))
    {
        return send_text(slot, 500, "text/plain", "render error");
    }
    send_text(slot, 200, "text/html", body);
}

void setup()
{
    Serial.begin(115200);
    delay(200);

    PhysicalV.wifi.ssid = WIFI_SSID;
    PhysicalV.wifi.password = WIFI_PASS;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("WiFi connecting");
    embed_u32 t0 = millis();
    while (!protocore_physical_wifi_up() && millis() - t0 < 20000)
    {
        delay(250);
        Serial.print('.');
    }
    if (!protocore_physical_wifi_up())
    {
        Serial.println(" no WiFi");
        return;
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    // --- Fieldbus: Modbus TCP slave on :502 ---
    Modbus.server_init(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = MB_SETPOINT_HOLD_REG; // client-writable setpoint
    ModbusV.set_holding_reg_args.value = 0;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_input_reg_args.addr = MB_UPTIME_INPUT_REG; // application-published uptime (read-only)
    ModbusV.set_input_reg_args.value = 0;
    Modbus.set_input_reg(protocore_modbus_span());
    ModbusV.on_write_args.cb = on_modbus_write;
    Modbus.on_write(protocore_modbus_span());
    listen(502, PROTO_MODBUS);

    // --- Management: SNMP v1/v2c agent on UDP:161 ---
    SnmpAgentV.community.ro = "public";
    SnmpAgent.init(protocore_snmp_agent_span());
    SnmpAgentV.system.descr = "ProtoCore industrial gateway";
    SnmpAgentV.system.contact = "admin@example.com";
    SnmpAgentV.system.name = "esp32-pc-gw";
    SnmpAgentV.system.location = "plant floor";
    SnmpAgentV.system.services = 72;
    SnmpAgent.set_system(protocore_snmp_agent_span());
    SnmpAgentV.object.oid = OID_FREE_HEAP;
    SnmpAgentV.object.oid_len = 9;
    SnmpAgentV.object.type = (embed_u8)SNMP_TAG_SNMP_GAUGE32;
    SnmpAgentV.object.getter = get_free_heap;
    SnmpAgent.add_dynamic(protocore_snmp_agent_span());
    SnmpAgentV.port = 161;
    SnmpAgent.listen(protocore_snmp_agent_span());

    // --- Web dashboard + start the TCP server (HTTP/80 + the Modbus listener) ---
    on_http("/", HTTP_GET, handle_root);
    embed_i32 rc = begin_http(80, EMBED_NULL);
    if (rc < 0)
    {
        Serial.printf("begin_http() failed (error %ld)\n", (long)rc);
        return;
    }
    Serial.println("gateway ready: HTTP :80, Modbus TCP :502, SNMP UDP :161");
}

void loop()
{
    handle(); // drives HTTP + Modbus; UDP callbacks serve SNMP

    // Publish a live value the PLC can poll and the dashboard/SNMP reflect: uptime seconds.
    static embed_u32 last = 0;
    if (millis() - last >= 1000)
    {
        last = millis();
        ModbusV.set_input_reg_args.addr = MB_UPTIME_INPUT_REG;
        ModbusV.set_input_reg_args.value = (embed_u16)(millis() / 1000);
        Modbus.set_input_reg(protocore_modbus_span());
    }
}
