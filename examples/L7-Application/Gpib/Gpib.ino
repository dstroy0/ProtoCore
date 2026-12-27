// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Gpib.ino
 * @brief GPIB-over-LAN controller - drive a legacy IEEE-488 instrument through a Prologix
 *        GPIB-Ethernet adapter (PROTOCORE_ENABLE_GPIB), carrying SCPI.
 *
 * services/instrumentation/gpib is a pure codec for the Prologix `++` command set; the sketch owns the socket to
 * the adapter (raw TCP 1234). A line starting with `++` is a controller command; anything else is
 * data forwarded over GPIB to the addressed instrument. The session:
 *
 *   ++mode 1      (controller)     ++addr <N>   (the instrument's GPIB address)
 *   ++eos 2 (LF)  ++eoi 1  ++auto 0
 *   "*IDN?"  (escaped data)        ++read eoi   -> the identity string
 *   ++ver                         -> the adapter version
 *
 * Point ADAPTER_IP at a Prologix GPIB-Ethernet controller (or an AR488-Ethernet build). See README.
 *
 * Build flags (platformio.ini):  build_flags = -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_GPIB=1
 */

#define PROTOCORE_ENABLE_GPIB 1
#define PROTOCORE_ENABLE_TCP_CLIENT 1
#define PROTOCORE_ENABLE_DNS_RESOLVER 1
#define PROTOCORE_ENABLE_UDP 1

#include "protocore.h" // library entry header (also sets the src/ include root)
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "services/instrumentation/gpib/gpib.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const char *ADAPTER_IP = "192.168.1.70"; // a Prologix GPIB-Ethernet adapter
static const embed_u8 INSTRUMENT_ADDR = 9;       // the instrument's primary GPIB address

static char c_cmd[64];
static embed_u8 c_data[96];

// Read one newline-terminated line into out (CR stripped); return its length (0 on timeout).
static embed_word read_line(int cid, char *out, embed_word cap)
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
        if (ch == '\n')
        {
            break;
        }
        if (ch != '\r')
        {
            out[o++] = (char)ch;
        }
    }
    out[o] = '\0';
    return o;
}

static void run_session(const char *host)
{
    DialV.dial.host = host;
    DialV.dial.port = PROTOCORE_GPIB_PORT;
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
        Serial.println("[gpib] connect failed");
        return;
    }

    // Configure the adapter as the controller-in-charge, targeting the instrument.
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_cmd;
    TcpClientV.io.len = protocore_gpib_command(c_cmd, EMBED_SIZEOF(c_cmd), "mode 1");
    TcpClient.send(protocore_tcp_client_span());
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_cmd;
    TcpClientV.io.len = protocore_gpib_addr(c_cmd, EMBED_SIZEOF(c_cmd), INSTRUMENT_ADDR, -1);
    TcpClient.send(protocore_tcp_client_span());
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_cmd;
    TcpClientV.io.len = protocore_gpib_eos(c_cmd, EMBED_SIZEOF(c_cmd), GPIB_EOS_LF);
    TcpClient.send(protocore_tcp_client_span());
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_cmd;
    TcpClientV.io.len = protocore_gpib_command(c_cmd, EMBED_SIZEOF(c_cmd), "eoi 1");
    TcpClient.send(protocore_tcp_client_span());
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_cmd;
    TcpClientV.io.len = protocore_gpib_command(c_cmd, EMBED_SIZEOF(c_cmd), "auto 0");
    TcpClient.send(protocore_tcp_client_span());

    // Send "*IDN?" as (escaped) data, then request a read until EOI.
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_data;
    TcpClientV.io.len = protocore_gpib_build_data(c_data, EMBED_SIZEOF(c_data), (const embed_u8 *)"*IDN?", 5);
    TcpClient.send(protocore_tcp_client_span());
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_cmd;
    TcpClientV.io.len = protocore_gpib_read(c_cmd, EMBED_SIZEOF(c_cmd), UNTIL_EOI, 0);
    TcpClient.send(protocore_tcp_client_span());

    char resp[160];
    embed_word r = read_line(cid, resp, EMBED_SIZEOF(resp));
    if (r)
    {
        Serial.printf("[gpib] *IDN? -> %s\n", resp);
    }
    else
    {
        Serial.println("[gpib] no *IDN? response");
    }

    // Query the adapter's own version.
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_cmd;
    TcpClientV.io.len = protocore_gpib_command(c_cmd, EMBED_SIZEOF(c_cmd), "ver");
    TcpClient.send(protocore_tcp_client_span());
    r = read_line(cid, resp, EMBED_SIZEOF(resp));
    const char *ver = nullptr;
    embed_word vlen = 0;
    if (protocore_gpib_parse_version(resp, r, &ver, &vlen))
    {
        Serial.printf("[gpib] adapter version %.*s\n", (int)vlen, ver);
    }

    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    Serial.println("[gpib] done");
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
        run_session(ADAPTER_IP); // Tcp.client->open resolves the dotted-quad host directly
    }
    delay(10);
}
