// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Umati.ino
 * @brief umati - OPC UA for Machine Tools (OPC 40501-1) MachineTool model (PROTOCORE_ENABLE_UMATI).
 *
 * Turns the board into a umati machine-tool server: it exposes the standard MachineTool information
 * model (Identification, Monitoring - MachineTool / Channel / Spindle / Axis_X..Z, Production,
 * Notification) over OPC UA on TCP/4840, served straight out of a UmatiMachineTool struct you refresh
 * in loop(). Any umati / OPC UA client (the umati dashboard, UaExpert, python asyncua) browses the
 * MachineTool and reads live values by their standard BrowseNames - the same shape across vendors.
 *
 *   protocore_umati_install(&mt)                    -> registers the OPC UA Browse + Read resolvers
 *   listen(4840, PROTO_OPCUA)      -> the OPC UA / umati endpoint
 *
 * Builds on example OpcUa (the OPC UA Binary server); umati is the machine-tool model on top. The
 * HTTP server on :80 runs alongside on the same event loop.
 *
 * NOTE: enable it for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_OPCUA=1 -DPROTOCORE_ENABLE_UMATI=1
 * (Arduino IDE: already set for you in the build_opt.h beside this sketch.)
 */

#define PROTOCORE_ENABLE_OPCUA 1
#define PROTOCORE_ENABLE_UMATI 1

#include "protocore.h"
#include "arith/arith.h" // arith_sin and arith_cos
#include "network_drivers/physical/physical/physical.h"
#include "services/opcua/models/umati/umati.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The MachineTool the umati server exposes. Own it statically and refresh its live fields each loop
// from your real machine I/O; the resolvers read straight out of it (no copy).
static UmatiMachineTool mt;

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
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    // --- Identification (static): OPC 40501-1 Identification ---
    mt.name = "PROTOCORE-CNC";
    mt.ident.manufacturer = "Acme Machines";
    mt.ident.model = "AX-500";
    mt.ident.serial_number = "SN-00042";
    mt.ident.software_revision = "1.0.0";
    mt.ident.product_instance_uri = "urn:acme:AX-500:SN-00042";
    mt.ident.year_of_construction = 2026;

    // --- Initial monitoring state ---
    mt.operation_mode = UMATI_OP_AUTOMATIC;
    mt.channel.state = UMATI_CH_RUNNING;
    mt.channel.feed_override = 100.0;
    mt.channel.rapid_override = 100.0;
    mt.channel.active_program = "PART_A.NC";
    mt.active_program = "PART_A.NC";
    mt.message_text = ""; // no active message
    mt.message_severity = 0;

    Umati.install(protocore_umati_span(), &mt); // bind + register the OPC UA Browse/Read resolvers
    on_http("/", HTTP_GET,
              [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/plain", "umati MachineTool on :4840"); });
    listen(4840, PROTO_OPCUA); // OPC UA / umati endpoint - before begin()
    begin_http(80, EMBED_NULL);
    Serial.println("umati (OPC UA for Machine Tools): opc.tcp://<ip>:4840  - browse MachineTool, read live values");
}

void loop()
{
    handle();

    // Simulate a running machine: refresh the live monitoring values a couple of times a second.
    static embed_u32 last = 0;
    embed_u32 now = millis();
    if (now - last >= 500)
    {
        last = now;
        double t = now / 1000.0;
        mt.power_on_duration_s = t;
        mt.spindle.rotation_speed = 1200.0 + 50.0 * arith_sin(t);
        mt.spindle.override_value = 90.0;
        mt.spindle.is_rotating = true;
        mt.axis_x.actual_position = 100.0 * arith_sin(t / 2.0);
        mt.axis_y.actual_position = 100.0 * arith_cos(t / 2.0);
        mt.axis_z.actual_position = 25.0;
        mt.produced_part_count = (embed_u32)(now / 10000); // a finished part every 10 s
    }
}
