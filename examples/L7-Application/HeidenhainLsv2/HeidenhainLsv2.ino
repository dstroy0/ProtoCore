// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file HeidenhainLsv2.ino
 * @brief Heidenhain LSV/2 collector - talk to a Heidenhain TNC control over LSV/2-over-TCP and read its
 *        run state (PROTOCORE_ENABLE_LSV2).
 *
 * services/machine_tool/lsv2 is a pure codec for the LSV/2 telegram protocol; the sketch owns the TCP socket to the
 * control (default port 19000). Each LSV/2 telegram is a 4-byte big-endian payload-length prefix, a
 * 4-character mnemonic, then the payload; the codec frames the requests and slices the replies. A
 * session here:
 *
 *   A_LG "INSPECT"          -> gain read access (control replies T_OK)
 *   R_RI <EXEC_STATE>       -> program execution state  (reply S_RI ... or T_ER)
 *   R_RI <SELECTED_PGM>     -> currently selected program
 *   A_LO                    -> drop all access rights
 *
 * Point TNC_IP at a Heidenhain control that has the LSV/2 / DNC interface enabled. See README.
 *
 * Build flags (platformio.ini):  build_flags = -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_LSV2=1
 */

#define PROTOCORE_ENABLE_LSV2 1
#define PROTOCORE_ENABLE_TCP_CLIENT 1
#define PROTOCORE_ENABLE_DNS_RESOLVER 1
#define PROTOCORE_ENABLE_UDP 1

#include "protocore.h" // library entry header (also sets the src/ include root)
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "services/machine_tool/lsv2/lsv2.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const char *TNC_IP = "192.168.1.50"; // a Heidenhain TNC with the LSV/2 interface enabled

static embed_u8 c_tx[128];
static embed_u8 c_rx[512];

// Read one LSV/2 response telegram: first the 8-byte header (length prefix + mnemonic), then the
// payload-length bytes the header declares (or a timeout).
static embed_word read_response(int cid, embed_u8 *out, embed_word cap)
{
    embed_word got = 0;
    unsigned long deadline = millis() + 3000;
    while (got < PROTOCORE_LSV2_HEADER_LEN && millis() < deadline)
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
        if (got < cap)
        {
            out[got] = ch;
        }
        got++;
    }
    if (got < PROTOCORE_LSV2_HEADER_LEN)
    {
        return got;
    }
    embed_u32 plen = ((embed_u32)out[0] << 24) | ((embed_u32)out[1] << 16) | ((embed_u32)out[2] << 8) | out[3];
    embed_word need = PROTOCORE_LSV2_HEADER_LEN + plen;
    while (got < need && got < cap && millis() < deadline)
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
        out[got++] = ch;
    }
    return got;
}

// Send a pre-built request (tx_len bytes in c_tx), parse the reply into r; false on build / no-frame.
static bool txrx(int cid, embed_word tx_len, Lsv2Telegram *r, const char *label)
{
    if (tx_len == 0)
    {
        Serial.printf("[lsv2] %s: request build failed\n", label);
        return false;
    }
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_tx;
    TcpClientV.io.len = tx_len;
    TcpClient.send(protocore_tcp_client_span());
    embed_word n = read_response(cid, c_rx, EMBED_SIZEOF(c_rx));
    embed_word consumed = 0;
    if (!protocore_lsv2_parse(c_rx, n, r, &consumed))
    {
        Serial.printf("[lsv2] %s: no / short response (%u bytes)\n", label, (unsigned)n);
        return false;
    }
    return true;
}

// Read one run-info selector and print the reply (S_RI payload, or the T_ER error class/code).
static void query_run_info(int cid, embed_u16 sel, const char *label)
{
    Lsv2Telegram r;
    if (!txrx(cid, protocore_lsv2_build_run_info(c_tx, EMBED_SIZEOF(c_tx), sel), &r, label))
    {
        return;
    }
    embed_u8 err_class = 0, err_code = 0;
    if (protocore_lsv2_error(&r, &err_class, &err_code))
    {
        Serial.printf("[lsv2] %s: error class %u code %u\n", label, (unsigned)err_class, (unsigned)err_code);
        return;
    }
    Serial.printf("[lsv2] %s: %.4s, %u payload bytes:", label, r.mnemonic, (unsigned)r.payload_len);
    for (embed_word i = 0; i < r.payload_len && i < 16; i++)
    {
        Serial.printf(" %02X", r.payload[i]);
    }
    Serial.println();
}

static void run_session(const char *host)
{
    DialV.dial.host = host;
    DialV.dial.port = PROTOCORE_LSV2_TCP_PORT;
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
        Serial.println("[lsv2] connect failed");
        return;
    }

    // gain INSPECT (read) access rights
    Lsv2Telegram r;
    if (!txrx(cid, protocore_lsv2_build_login(c_tx, EMBED_SIZEOF(c_tx), PROTOCORE_LSV2_LOGIN_INSPECT, nullptr), &r, "login") ||
        !protocore_lsv2_is_ok(&r))
    {
        Serial.println("[lsv2] login INSPECT failed");
        TcpClientV.cid = cid;
        TcpClient.close(protocore_tcp_client_span());
        return;
    }
    Serial.println("[lsv2] login INSPECT: T_OK");

    query_run_info(cid, LSV2_RI_EXEC_STATE, "exec-state");
    query_run_info(cid, LSV2_RI_SELECTED_PGM, "selected-pgm");
    query_run_info(cid, LSV2_RI_OVERRIDE, "override");

    // drop all access rights
    txrx(cid, protocore_lsv2_build_logout(c_tx, EMBED_SIZEOF(c_tx), nullptr), &r, "logout");
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    Serial.println("[lsv2] done");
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
        run_session(TNC_IP); // Tcp.client->open resolves the dotted-quad host directly
    }
    delay(10);
}
