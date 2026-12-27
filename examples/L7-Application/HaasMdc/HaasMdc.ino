// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file HaasMdc.ino
 * @brief Haas Machine Data Collection (MDC) collector - poll a Haas CNC control's `?Q` commands over
 *        its Ethernet port and decode the framed replies (PROTOCORE_ENABLE_HAAS_MDC).
 *
 * services/machine_tool/haas_mdc is a pure codec for the documented Haas MDC protocol; the sketch owns the TCP
 * socket to the control (raw socket on the Setting-143 port, default 5051). Each poll:
 *
 *   ?Q100  -> serial number      ?Q102 -> model        ?Q104 -> mode
 *   ?Q500  -> program + status + parts    (two branches: PROGRAM,... vs STATUS, BUSY)
 *   ?Q600 <var> -> a macro / system variable
 *
 * A reply's payload is framed between STX (0x02) and ETB (0x17), then CR LF and a `>` prompt; the
 * codec scans for those delimiters. Thus read_frame just accumulates bytes through the ETB. Point
 * HAAS_IP at a control with MDC enabled (Setting 143). See README.
 *
 * Build flags (platformio.ini):  build_flags = -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_HAAS_MDC=1
 */

#define PROTOCORE_ENABLE_HAAS_MDC 1
#define PROTOCORE_ENABLE_TCP_CLIENT 1
#define PROTOCORE_ENABLE_DNS_RESOLVER 1
#define PROTOCORE_ENABLE_UDP 1

#include "protocore.h" // library entry header (also sets the src/ include root)
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "services/machine_tool/haas_mdc/haas_mdc.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const char *HAAS_IP = "192.168.1.60"; // a Haas control with MDC (Setting 143) enabled

static char c_cmd[24];

// Accumulate one framed reply: read bytes until the ETB (0x17) closes the payload, or a timeout.
static embed_word read_frame(int cid, char *out, embed_word cap)
{
    embed_word o = 0;
    unsigned long deadline = millis() + 3000;
    while (o + 1 < cap && millis() < deadline)
    {
        TcpClientV.cid = cid;
        TcpClient.available(protocore_tcp_client_span());
        if (!TcpClientV.n)
        {
            continue;
        }
        embed_u8 ch = 0;
        TcpClientV.cid = cid;
        TcpClientV.io.buf = &ch;
        TcpClientV.io.cap = 1;
        TcpClient.read(protocore_tcp_client_span());
        if (TcpClientV.n != 1)
        {
            continue;
        }
        out[o++] = (char)ch;
        if (ch == (embed_u8)PROTOCORE_HAAS_MDC_ETB)
        {
            break;
        }
    }
    out[o] = '\0';
    return o;
}

// Send a query, parse its reply into r; return false on no-frame / UNKNOWN.
static bool poll(int cid, embed_word n, HaasMdcResp *r, const char *label)
{
    TcpClientV.cid = cid;
    TcpClientV.io.data = (const embed_u8 *)c_cmd;
    TcpClientV.io.len = n;
    TcpClient.send(protocore_tcp_client_span());
    char frame[192];
    embed_word fl = read_frame(cid, frame, EMBED_SIZEOF(frame));
    if (!protocore_haas_mdc_parse(frame, fl, r))
    {
        Serial.printf("[haas] %s: no response\n", label);
        return false;
    }
    if (protocore_haas_mdc_is_error(r))
    {
        Serial.printf("[haas] %s: UNKNOWN (unsupported)\n", label);
        return false;
    }
    return true;
}

static void query_value(int cid, embed_u16 q, const char *label)
{
    HaasMdcResp r;
    if (!poll(cid, protocore_haas_mdc_build_q(c_cmd, EMBED_SIZEOF(c_cmd), q), &r, label))
    {
        return;
    }
    const char *v = nullptr;
    embed_word vl = 0;
    if (protocore_haas_mdc_value(&r, &v, &vl))
    {
        Serial.printf("[haas] %s: %.*s\n", label, (int)vl, v);
    }
}

static void run_session(const char *host)
{
    DialV.dial.host = host;
    DialV.dial.port = PROTOCORE_HAAS_MDC_TCP_PORT;
    DialV.dial.timeout_ms = 8000;
    for (;;)
    {
        Dial.open(protocore_tcp_client_span());
        if (DialV.state != PROTOCORE_DNS_BUSY)
        {
            break;
        }
        delay(5); // a name resolves over a few calls, and a dotted quad needs one
    }
    int cid = DialV.i32;
    if (cid < 0)
    {
        Serial.println("[haas] connect failed");
        return;
    }

    query_value(cid, HAAS_Q_SERIAL, "serial");
    query_value(cid, HAAS_Q_MODEL, "model");
    query_value(cid, HAAS_Q_MODE, "mode");

    // Q500: program + run status + parts counter (two-branch response).
    HaasMdcResp r;
    if (poll(cid, protocore_haas_mdc_build_q(c_cmd, EMBED_SIZEOF(c_cmd), HAAS_Q_PROGRAM_STATUS), &r, "status"))
    {
        HaasMdcStatus s;
        if (protocore_haas_mdc_parse_status(&r, &s))
        {
            if (s.busy)
            {
                Serial.println("[haas] status: BUSY");
            }
            else
            {
                Serial.printf("[haas] program %.*s  status %.*s  parts %u\n", (int)s.program_len, s.program,
                              (int)s.status_len, s.status, (unsigned)s.parts);
            }
        }
    }

    // Q600: read macro variable #100.
    if (poll(cid, protocore_haas_mdc_build_var(c_cmd, EMBED_SIZEOF(c_cmd), 100), &r, "macro"))
    {
        embed_u32 var = 0;
        const char *val = nullptr;
        embed_word vl = 0;
        if (protocore_haas_mdc_parse_macro(&r, &var, &val, &vl))
        {
            Serial.printf("[haas] macro #%u = %.*s\n", (unsigned)var, (int)vl, val);
        }
    }

    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    Serial.println("[haas] done");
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
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);
}

void loop()
{
    static bool done = false;
    if (!done && millis() > 2000)
    {
        done = true;
        run_session(HAAS_IP); // Tcp.client->open resolves the dotted-quad host directly
    }
    delay(10);
}
