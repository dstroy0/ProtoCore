// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Scpi.ino
 * @brief SCPI / IEEE 488.2 instrument controller - drive a bench instrument over TCP 5025
 *        (PROTOCORE_ENABLE_SCPI).
 *
 * services/instrumentation/scpi is a transport-agnostic codec: it builds command lines and parses replies; the
 * app owns the socket. This sketch opens the library's outbound TCP client (protocore_client) to an
 * instrument's raw SCPI socket (port 5025 - DMMs, scopes, supplies, function generators, SMUs,
 * loads all speak it) and runs a small session:
 *
 *   *IDN?            -> manufacturer, model, serial, firmware (4 comma-separated fields)
 *   *CLS             -> clear the status byte + error queue
 *   MEAS:VOLT:DC?    -> a DC voltage reading, parsed as a number
 *   SYST:ERR?        -> pop the instrument's error/event queue (0,"No error" when clean)
 *
 * The parsed values print over Serial. Point INSTRUMENT_IP at a real instrument, a Python
 * `pyvisa` server, or any SCPI simulator listening on port 5025. See the README to fake one with
 * a two-line `socat` / netcat responder for a dry run.
 *
 * Build flag (platformio.ini):  build_flags = -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_SCPI=1
 */

#define PROTOCORE_ENABLE_SCPI 1
#define PROTOCORE_ENABLE_TCP_CLIENT 1
#define PROTOCORE_ENABLE_DNS_RESOLVER 1
#define PROTOCORE_ENABLE_UDP 1

#include "protocore.h" // library entry header (also sets the src/ include root)
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "services/instrumentation/scpi/scpi.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// --- the target instrument ---
static const char *INSTRUMENT_IP = "192.168.1.60"; // its raw SCPI socket host
// PROTOCORE_SCPI_PORT (5025) is the de-facto raw-socket port; override if your instrument differs.

static char c_cmd[128];
static char c_resp[256];

// Send one command, read one newline-terminated response line. Returns the response length
// (excluding the newline / NUL), or 0 on timeout. @p cmd must already be newline-terminated
// (protocore_scpi_build does this).
static embed_word scpi_exchange(int cid, const char *cmd, embed_word cmd_len)
{
    if (cmd_len == 0)
    {
        return 0;
    }
    TcpClientV.cid = cid;
    TcpClientV.io.data = cmd;
    TcpClientV.io.len = cmd_len;
    TcpClient.send(protocore_tcp_client_span());
    if (!TcpClientV.ok)
    {
        return 0;
    }
    embed_word got = 0;
    unsigned long deadline = millis() + 3000;
    while (got < EMBED_SIZEOF(c_resp) - 1 && millis() < deadline)
    {
        TcpClientV.cid = cid;
        TcpClient.available(protocore_tcp_client_span());
        if (!TcpClientV.n)
        {
            continue;
        }
        embed_u8 b = 0;
        TcpClientV.cid = cid;
        TcpClientV.io.buf = &b;
        TcpClientV.io.cap = 1;
        TcpClient.read(protocore_tcp_client_span());
        if (TcpClientV.n != 1)
        {
            continue;
        }
        char ch = (char)b;
        if (ch == '\n')
        {
            break;
        }
        if (ch != '\r')
        {
            c_resp[got++] = ch;
        }
    }
    c_resp[got] = '\0';
    return got;
}

static void run_session(const char *host)
{
    DialV.dial.host = host;
    DialV.dial.port = PROTOCORE_SCPI_PORT;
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
        Serial.println("[scpi] connect failed");
        return;
    }

    embed_word n;

    // 1) *IDN? - identify the instrument (4 comma-separated fields).
    n = protocore_scpi_build(c_cmd, EMBED_SIZEOF(c_cmd), protocore_scpi_common(SCPI_IDN_Q), nullptr, 0);
    if (scpi_exchange(cid, c_cmd, n))
    {
        Serial.printf("[scpi] *IDN? -> %s\n", c_resp);
    }
    else
    {
        Serial.println("[scpi] *IDN? no reply");
    }

    // 2) *CLS - clear status byte + error queue (no response).
    n = protocore_scpi_build(c_cmd, EMBED_SIZEOF(c_cmd), protocore_scpi_common(SCPI_CLS), nullptr, 0);
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_cmd;
    TcpClientV.io.len = n;
    TcpClient.send(protocore_tcp_client_span());

    // 3) MEAS:VOLT:DC? - take a DC voltage reading and parse it as a number.
    n = protocore_scpi_build(c_cmd, EMBED_SIZEOF(c_cmd), "MEASure:VOLTage:DC?", nullptr, 0);
    if (scpi_exchange(cid, c_cmd, n))
    {
        double volts = 0.0;
        if (protocore_scpi_parse_number(c_resp, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (c_resp), .cap = MMGR_CARCER_MAX), &volts))
        {
            Serial.printf("[scpi] DC voltage = %.6f V\n", volts);
        }
        else
        {
            Serial.printf("[scpi] unparseable reading: %s\n", c_resp);
        }
    }

    // 4) SYST:ERR? - read one entry off the instrument's error/event queue.
    n = protocore_scpi_build(c_cmd, EMBED_SIZEOF(c_cmd), "SYSTem:ERRor?", nullptr, 0);
    if (scpi_exchange(cid, c_cmd, n))
    {
        Serial.printf("[scpi] SYST:ERR? -> %s\n", c_resp);
    }

    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    Serial.println("[scpi] done");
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
        run_session(INSTRUMENT_IP); // Tcp.client->open resolves the dotted-quad host directly
    }
    delay(10);
}
