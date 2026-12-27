// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Vxi11.ino
 * @brief VXI-11 instrument controller - drive an instrument over the legacy LXI transport
 *        (VXI-11 / ONC RPC) carrying SCPI (PROTOCORE_ENABLE_VXI11).
 *
 * VXI-11 rides on ONC RPC (Sun RPC) with XDR over TCP. services/instrumentation/vxi11 is a pure codec (it builds
 * RPC calls + parses replies); the sketch owns the sockets and runs the standard session:
 *
 *   portmap GETPORT(0x0607AF/1/TCP) on port 111  -> the dynamic DEVICE_CORE port
 *   connect there, create_link("inst0")          -> a link id
 *   device_write("*IDN?\n")                       -> ask for the identity
 *   device_read()                                 -> the identity string
 *   destroy_link()
 *
 * Point INSTRUMENT_IP at a real VXI-11 / LXI instrument (or a python-vxi11 server). See the README.
 *
 * Build flags (platformio.ini):  build_flags = -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_VXI11=1
 */

#define PROTOCORE_ENABLE_VXI11 1
#define PROTOCORE_ENABLE_TCP_CLIENT 1
#define PROTOCORE_ENABLE_DNS_RESOLVER 1
#define PROTOCORE_ENABLE_UDP 1

#include "protocore.h" // library entry header (also sets the src/ include root)
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "services/instrumentation/vxi11/vxi11.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const char *INSTRUMENT_IP = "192.168.1.60"; // a VXI-11 instrument

static embed_u8 c_req[256];
static embed_u8 c_resp[512];

// Write one record-marked RPC call, read one single-fragment RPC reply (the bytes after the record
// mark) into c_resp. Returns the reply length, or 0 on timeout / overflow.
static embed_word rpc_call(int cid, embed_word req_len)
{
    if (req_len == 0)
    {
        return 0;
    }
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_req;
    TcpClientV.io.len = req_len;
    TcpClient.send(protocore_tcp_client_span());
    if (!TcpClientV.ok)
    {
        return 0;
    }
    embed_u8 rm[4];
    embed_word got = 0;
    unsigned long deadline = millis() + 3000;
    while (got < 4 && millis() < deadline)
    {
        TcpClientV.cid = cid;
        TcpClient.available(protocore_tcp_client_span());
        if (TcpClientV.n)
        {
            TcpClientV.cid = cid;
            TcpClientV.io.buf = rm + got;
            TcpClientV.io.cap = 4 - got;
            TcpClient.read(protocore_tcp_client_span());
            got += TcpClientV.n;
        }
    }
    bool last = false;
    embed_u32 frag = 0;
    if (got < 4 || !protocore_rpc_parse_record_mark(rm, 4, &last, &frag) || frag > EMBED_SIZEOF(c_resp))
    {
        return 0;
    }
    got = 0;
    while (got < frag && millis() < deadline)
    {
        TcpClientV.cid = cid;
        TcpClient.available(protocore_tcp_client_span());
        if (TcpClientV.n)
        {
            TcpClientV.cid = cid;
            TcpClientV.io.buf = c_resp + got;
            TcpClientV.io.cap = frag - got;
            TcpClient.read(protocore_tcp_client_span());
            got += TcpClientV.n;
        }
    }
    return got == frag ? got : 0;
}

static void run_session(const char *host)
{
    // 1) Ask the portmapper (TCP 111) for the DEVICE_CORE port.
    DialV.dial.host = host;
    DialV.dial.port = PROTOCORE_RPC_PMAP_PORT;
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
    int pmap_cid = DialV.i32;
    if (pmap_cid < 0)
    {
        Serial.println("[vxi11] portmap connect failed");
        return;
    }
    embed_word n =
        protocore_vxi11_build_getport(c_req, EMBED_SIZEOF(c_req), 1, PROTOCORE_VXI11_CORE_PROG, PROTOCORE_VXI11_CORE_VERS, PROTOCORE_RPC_PROTO_TCP);
    embed_u32 core_port = 0;
    if (!protocore_vxi11_parse_getport_resp(c_resp, rpc_call(pmap_cid, n), &core_port) || core_port == 0)
    {
        Serial.println("[vxi11] GETPORT failed");
        TcpClientV.cid = pmap_cid;
        TcpClient.close(protocore_tcp_client_span());
        return;
    }
    TcpClientV.cid = pmap_cid;
    TcpClient.close(protocore_tcp_client_span());
    Serial.printf("[vxi11] DEVICE_CORE port = %u\n", core_port);

    // 2) Open the core channel and create a link to "inst0".
    DialV.dial.host = host;
    DialV.dial.port = (embed_u16)core_port;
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
    int core_cid = DialV.i32;
    if (core_cid < 0)
    {
        Serial.println("[vxi11] core connect failed");
        return;
    }
    n = protocore_vxi11_build_create_link(c_req, EMBED_SIZEOF(c_req), 2, 0x44575345 /* "PCE" */, false, 0, "inst0");
    Vxi11CreateLinkResp link;
    if (!protocore_vxi11_parse_create_link_resp(c_resp, rpc_call(core_cid, n), &link) || link.error != PROTOCORE_VXI11_ERR_NONE)
    {
        Serial.println("[vxi11] create_link failed");
        TcpClientV.cid = core_cid;
        TcpClient.close(protocore_tcp_client_span());
        return;
    }
    Serial.printf("[vxi11] link=%d maxRecv=%u\n", link.lid, link.max_recv_size);

    // 3) Write "*IDN?" (END-terminated), then read the identity back.
    n = protocore_vxi11_build_device_write(c_req, EMBED_SIZEOF(c_req), 3, link.lid, 10000, 0, PROTOCORE_VXI11_FLAG_END,
                                    (const embed_u8 *)"*IDN?\n", 6);
    Vxi11WriteResp wr;
    protocore_vxi11_parse_write_resp(c_resp, rpc_call(core_cid, n), &wr);

    n = protocore_vxi11_build_device_read(c_req, EMBED_SIZEOF(c_req), 4, link.lid, 1024, 10000, 0, 0, 0);
    Vxi11ReadResp rd;
    if (protocore_vxi11_parse_read_resp(c_resp, rpc_call(core_cid, n), &rd) && rd.error == PROTOCORE_VXI11_ERR_NONE)
    {
        Serial.printf("[vxi11] *IDN? -> %.*s\n", (int)rd.data_len, (const char *)rd.data);
    }
    else
    {
        Serial.println("[vxi11] device_read failed");
    }

    // 4) Close the link.
    n = protocore_vxi11_build_destroy_link(c_req, EMBED_SIZEOF(c_req), 5, link.lid);
    embed_i32 err = 0;
    protocore_vxi11_parse_error_resp(c_resp, rpc_call(core_cid, n), &err);
    TcpClientV.cid = core_cid;
    TcpClient.close(protocore_tcp_client_span());
    Serial.println("[vxi11] done");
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
