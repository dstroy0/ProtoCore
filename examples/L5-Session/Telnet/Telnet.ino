// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file Telnet.ino
 * @brief Line-oriented Telnet console (RFC 854) on port 23 (PROTOCORE_ENABLE_TELNET).
 *
 * Opens a Telnet listener via listen(23, ProtoConn::PROTO_TELNET). The server
 * negotiates echo + character mode, edits the line for you (backspace works),
 * and delivers each completed line to the command callback; respond with
 * Telnet.print/println/printf.
 *
 * Telnet is PLAINTEXT - no auth, no encryption. Use only on a trusted LAN;
 * prefer SSH (SSH) or the WebSocket terminal (WebTerminal) otherwise.
 *
 * NOTE: this feature is compiled into the library only when PROTOCORE_ENABLE_TELNET
 * is set for the whole build (a .ino #define does not reach the separately
 * compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_TELNET=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 *
 * Flash, open Serial @ 115200 for the IP, then: telnet <ip> 23  (type "help").
 */

#define PROTOCORE_ENABLE_TELNET 1

#include "protocore.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/telnet/telnet.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// A table, declared once, gives the shape of each reply. The library walks the table to build it.
// Thus nothing parses a format string at run time, and no line can come out half written.
// The fields are {kind, width, literal length, literal}; a valued field takes one argument below.
static const mmgr_field REPLY_HEAP[] = {
    {MMGR_FK_LIT, 0, 11, "free heap: "}, MMGR_U32, {MMGR_FK_LIT, 0, 8, " bytes\r\n"}, MMGR_END};
static const mmgr_field REPLY_UPTIME[] = {{MMGR_FK_LIT, 0, 8, "uptime: "}, MMGR_U32, {MMGR_FK_LIT, 0, 5, " ms\r\n"}, MMGR_END};
static const mmgr_field REPLY_ECHO[] = {{MMGR_FK_LIT, 0, 6, "echo: "}, MMGR_STR, {MMGR_FK_LIT, 0, 2, "\r\n"}, MMGR_END};

void on_command(const char *line, uint8_t conn_id)
{
    (void)conn_id;
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("help"), .ci = EMBED_FALSE)) == 0)
    {
        TelnetV.out.text = "commands: help, heap, uptime, <echo>";
        Telnet.println(protocore_telnet_span());
    }
    else if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("heap"), .ci = EMBED_FALSE)) == 0)
    {
        const mmgr_fval heap[] = {MMGR_VU32((uint32_t)ESP.getFreeHeap())};
        TelnetV.out.spec = REPLY_HEAP;
        TelnetV.out.val = heap;
        TelnetV.out.nv = 1;
        Telnet.frame(protocore_telnet_span());
    }
    else if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX, .other = ("uptime"), .ci = EMBED_FALSE)) == 0)
    {
        const mmgr_fval uptime[] = {MMGR_VU32((uint32_t)millis())};
        TelnetV.out.spec = REPLY_UPTIME;
        TelnetV.out.val = uptime;
        TelnetV.out.nv = 1;
        Telnet.frame(protocore_telnet_span());
    }
    else if (line[0])
    {
        const mmgr_fval echo[] = {MMGR_VSTR(line)};
        TelnetV.out.spec = REPLY_ECHO;
        TelnetV.out.val = echo;
        TelnetV.out.nv = 1;
        Telnet.frame(protocore_telnet_span());
    }
}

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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    listen(23, PROTO_TELNET); // open the Telnet port
    TelnetV.cb = on_command;
    Telnet.on_command(protocore_telnet_span());

    begin_http(80, NULL); // also start HTTP (begin() activates all listeners)
    Serial.println("Telnet on port 23 (try: telnet <ip>)");
}

void loop()
{
    handle();
}
