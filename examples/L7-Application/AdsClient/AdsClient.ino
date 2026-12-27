// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file AdsClient.ino
 * @brief Beckhoff ADS client - read a TwinCAT PLC over AMS/TCP (PROTOCORE_ENABLE_ADS).
 *
 * services/fieldbus/ads builds ADS/AMS requests and parses the responses; it is transport-
 * agnostic. Thus the app owns the socket. This sketch opens the library's outbound TCP client
 * (protocore_client) to a TwinCAT router on TCP 48898 and runs a small ADS sequence against it:
 *
 *   ReadDeviceInfo  -> the runtime name + version
 *   ReadState       -> RUN / STOP / CONFIG
 *   ReadWrite(0xF003, name) -> a handle for a PLC symbol by name
 *   Read(0xF005, handle)    -> the symbol's current value (an INT32 here)
 *   Write(0xF006, handle)   -> release the handle
 *
 * results are printed over Serial. Unlike an OPC UA server, an ADS target cannot be
 * self-hosted here. Thus point PLC_IP / PLC_NET_ID at a real TwinCAT router. First add
 * an AMS route on the PLC back to this device's AMSNetId (below) or the router will
 * reject the connection - see the README.
 *
 * Build flag (platformio.ini):  build_flags = -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_ADS=1
 */

#define PROTOCORE_ENABLE_ADS 1
#define PROTOCORE_ENABLE_TCP_CLIENT 1
#define PROTOCORE_ENABLE_DNS_RESOLVER 1
#define PROTOCORE_ENABLE_UDP 1

#include "protocore.h" // library entry header (also sets the src/ include root)
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h" // memor.cpy: the four octets of the AMSNetId
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "services/fieldbus/ads/ads.h"

static embed_u8 ads_work[16]; // the borrow an entry takes; Ads never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// --- the target TwinCAT router ---
static const char *PLC_IP = "192.168.1.50";       // the router's IP
static const char *PLC_NET_ID = "5.18.30.40.1.1"; // the PLC's AMSNetId
static const embed_u16 PLC_PORT = 851;             // 851 = first TC3 PLC runtime (801 for TC2)
static const char *SYMBOL = "MAIN.nCounter";      // an INT32 in the PLC to read

// This device's AMSNetId: by convention the WiFi IP with ".1.1" appended. Register this
// exact id as a route on the PLC. The source AMS port is caller-chosen.
static AdsAmsAddr g_source;
static embed_u16 g_invoke = 1;
static embed_u8 c_req[256];
static embed_u8 c_resp[512];

// Parse "a.b.c.d.e.f" into six octets. Returns false on a malformed id.
static bool parse_net_id(const char *s, embed_u8 out[ADS_NET_ID_LEN])
{
    const char *at = s;
    for (int i = 0; i < ADS_NET_ID_LEN; i++)
    {
        // Each octet is a decimal number, and a dot comes after each one but the last.
        const char *end = at;
        const embed_word v = EMBED_CALL(cellul.to_ulong, TransfiguroCfg, .src = at, .end = &end);
        if (end == at || v > 255u || (i + 1 < ADS_NET_ID_LEN && *end != '.'))
        {
            return false;
        }
        out[i] = (embed_u8)v;
        at = end + 1;
    }
    return true;
}

static AdsRequest next_request()
{
    AdsRequest r;
    parse_net_id(PLC_NET_ID, r.target.net_id);
    r.target.port = PLC_PORT;
    r.source = g_source;
    r.invoke_id = g_invoke++;
    return r;
}

// Send one framed request, read one AMS/TCP-framed reply. Returns the total reply length.
static embed_word exchange(int cid, embed_word reqlen)
{
    if (reqlen == 0)
    {
        return 0;
    }
    TcpClientV.cid = cid;
    TcpClientV.io.data = c_req;
    TcpClientV.io.len = reqlen;
    TcpClient.send(protocore_tcp_client_span());
    if (!TcpClientV.ok)
    {
        return 0;
    }
    embed_word got = 0;
    embed_u32 deadline = millis() + 3000;
    // Read the 6-octet AMS/TCP header first (reserved(2) + length(4)).
    while (got < ADS_AMSTCP_HDR_LEN && millis() < deadline)
    {
        TcpClientV.cid = cid;
        TcpClient.available(protocore_tcp_client_span());
        if (TcpClientV.n)
        {
            TcpClientV.cid = cid;
            TcpClientV.io.buf = c_resp + got;
            TcpClientV.io.cap = ADS_AMSTCP_HDR_LEN - got;
            TcpClient.read(protocore_tcp_client_span());
            got += TcpClientV.n;
        }
    }
    if (got < ADS_AMSTCP_HDR_LEN)
    {
        return 0;
    }
    embed_u32 frame =
        (embed_u32)c_resp[2] | ((embed_u32)c_resp[3] << 8) | ((embed_u32)c_resp[4] << 16) | ((embed_u32)c_resp[5] << 24);
    embed_word total = ADS_AMSTCP_HDR_LEN + frame;
    if (frame < ADS_AMS_HDR_LEN || total > EMBED_SIZEOF(c_resp))
    {
        return 0;
    }
    while (got < total && millis() < deadline)
    {
        TcpClientV.cid = cid;
        TcpClient.available(protocore_tcp_client_span());
        if (TcpClientV.n)
        {
            TcpClientV.cid = cid;
            TcpClientV.io.buf = c_resp + got;
            TcpClientV.io.cap = total - got;
            TcpClient.read(protocore_tcp_client_span());
            got += TcpClientV.n;
        }
    }
    return got == total ? total : 0;
}

static void run_client(const char *host)
{
    DialV.dial.host = host;
    DialV.dial.port = ADS_TCP_PORT;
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
        Serial.println("[ads] connect failed");
        return;
    }

    AdsRequest r;
    AdsAmsHeader h;
    embed_word n;

    // 1) ReadDeviceInfo.
    r = next_request();
    AdsV.build_read_device_info_args.buf = c_req;
    AdsV.build_read_device_info_args.cap = EMBED_SIZEOF(c_req);
    AdsV.build_read_device_info_args.r = &r;
    Ads.build_read_device_info(ads_work);
    n = exchange(cid, AdsV.n);
    AdsDeviceInfo di;
    bool di_parsed = false;
    if (n)
    {
        AdsV.parse_ams_header_args.buf = c_resp;
        AdsV.parse_ams_header_args.len = n;
        AdsV.parse_ams_header_args.out = &h;
        Ads.parse_ams_header(ads_work);
        if (AdsV.ok)
        {
            AdsV.parse_read_device_info_args.data = h.data;
            AdsV.parse_read_device_info_args.data_len = h.data_len;
            AdsV.parse_read_device_info_args.out = &di;
            Ads.parse_read_device_info(ads_work);
            di_parsed = AdsV.ok;
        }
    }
    if (di_parsed &&
        di.result == 0)
    {
        Serial.printf("[ads] device: %s v%u.%u build %u\n", di.device_name, di.version_major, di.version_minor,
                      di.version_build);
    }
    else
    {
        Serial.println("[ads] ReadDeviceInfo failed");
    }

    // 2) ReadState.
    r = next_request();
    AdsV.build_read_state_args.buf = c_req;
    AdsV.build_read_state_args.cap = EMBED_SIZEOF(c_req);
    AdsV.build_read_state_args.r = &r;
    Ads.build_read_state(ads_work);
    n = exchange(cid, AdsV.n);
    AdsReadStateResult st;
    bool st_parsed = false;
    if (n)
    {
        AdsV.parse_ams_header_args.buf = c_resp;
        AdsV.parse_ams_header_args.len = n;
        AdsV.parse_ams_header_args.out = &h;
        Ads.parse_ams_header(ads_work);
        if (AdsV.ok)
        {
            AdsV.parse_read_state_args.data = h.data;
            AdsV.parse_read_state_args.data_len = h.data_len;
            AdsV.parse_read_state_args.out = &st;
            Ads.parse_read_state(ads_work);
            st_parsed = AdsV.ok;
        }
    }
    if (st_parsed &&
        st.result == 0)
    {
        const char *name = st.protocore_ads_state == (embed_u16)ADS_STATE_RUN      ? "RUN"
                           : st.protocore_ads_state == (embed_u16)ADS_STATE_STOP   ? "STOP"
                           : st.protocore_ads_state == (embed_u16)ADS_STATE_CONFIG ? "CONFIG"
                                                                           : "?";
        Serial.printf("[ads] state: %s (%u)\n", name, st.protocore_ads_state);
    }
    else
    {
        Serial.println("[ads] ReadState failed");
    }

    // 3) ReadWrite: resolve the symbol name to a handle.
    r = next_request();
    AdsV.build_read_write_args.buf = c_req;
    AdsV.build_read_write_args.cap = EMBED_SIZEOF(c_req);
    AdsV.build_read_write_args.r = &r;
    AdsV.build_read_write_args.index_group = ADS_IGRP_SYM_HND_BY_NAME;
    AdsV.build_read_write_args.index_offset = 0;
    AdsV.build_read_write_args.read_len = 4;
    AdsV.build_read_write_args.write_data = (const embed_u8 *)SYMBOL;
    AdsV.build_read_write_args.write_len = (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (SYMBOL), .cap = MMGR_CARCER_MAX);
    Ads.build_read_write(ads_work);
    n = exchange(cid, AdsV.n);
    AdsReadResult rr;
    bool rr_parsed = false;
    if (n)
    {
        AdsV.parse_ams_header_args.buf = c_resp;
        AdsV.parse_ams_header_args.len = n;
        AdsV.parse_ams_header_args.out = &h;
        Ads.parse_ams_header(ads_work);
        if (AdsV.ok)
        {
            AdsV.parse_read_args.data = h.data;
            AdsV.parse_read_args.data_len = h.data_len;
            AdsV.parse_read_args.out = &rr;
            Ads.parse_read(ads_work);
            rr_parsed = AdsV.ok;
        }
    }
    if (!rr_parsed ||
        rr.result != 0 || rr.len < 4)
    {
        Serial.printf("[ads] handle for '%s' failed\n", SYMBOL);
        TcpClientV.cid = cid;
        TcpClient.close(protocore_tcp_client_span());
        return;
    }
    embed_u32 handle = (embed_u32)rr.data[0] | ((embed_u32)rr.data[1] << 8) | ((embed_u32)rr.data[2] << 16) |
                      ((embed_u32)rr.data[3] << 24);

    // 4) Read the symbol value (INT32) by handle.
    r = next_request();
    AdsV.build_read_args.buf = c_req;
    AdsV.build_read_args.cap = EMBED_SIZEOF(c_req);
    AdsV.build_read_args.r = &r;
    AdsV.build_read_args.index_group = ADS_IGRP_SYM_VAL_BY_HANDLE;
    AdsV.build_read_args.index_offset = handle;
    AdsV.build_read_args.read_len = 4;
    Ads.build_read(ads_work);
    n = exchange(cid, AdsV.n);
    rr_parsed = false;
    if (n)
    {
        AdsV.parse_ams_header_args.buf = c_resp;
        AdsV.parse_ams_header_args.len = n;
        AdsV.parse_ams_header_args.out = &h;
        Ads.parse_ams_header(ads_work);
        if (AdsV.ok)
        {
            AdsV.parse_read_args.data = h.data;
            AdsV.parse_read_args.data_len = h.data_len;
            AdsV.parse_read_args.out = &rr;
            Ads.parse_read(ads_work);
            rr_parsed = AdsV.ok;
        }
    }
    if (rr_parsed && rr.result == 0 &&
        rr.len >= 4)
    {
        embed_i32 val = (embed_i32)((embed_u32)rr.data[0] | ((embed_u32)rr.data[1] << 8) | ((embed_u32)rr.data[2] << 16) |
                                ((embed_u32)rr.data[3] << 24));
        Serial.printf("[ads] %s = %ld\n", SYMBOL, (long)val);
    }
    else
    {
        Serial.printf("[ads] read '%s' failed\n", SYMBOL);
    }

    // 5) Release the handle (Write the 4-octet handle to index group 0xF006).
    r = next_request();
    embed_u8 hb[4] = {(embed_u8)handle, (embed_u8)(handle >> 8), (embed_u8)(handle >> 16), (embed_u8)(handle >> 24)};
    AdsV.build_write_args.buf = c_req;
    AdsV.build_write_args.cap = EMBED_SIZEOF(c_req);
    AdsV.build_write_args.r = &r;
    AdsV.build_write_args.index_group = ADS_IGRP_SYM_RELEASE_HANDLE;
    AdsV.build_write_args.index_offset = 0;
    AdsV.build_write_args.data = hb;
    AdsV.build_write_args.len = 4;
    Ads.build_write(ads_work);
    exchange(cid, AdsV.n);

    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());
    Serial.println("[ads] done");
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
    Serial.printf("IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    // Build this device's AMSNetId from its IP (add this as a route on the PLC).
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_source.net_id, .src = PhysicalV.ip, .bytes = 4u);
    g_source.net_id[4] = 1;
    g_source.net_id[5] = 1;
    g_source.port = 32905; // arbitrary caller AMS port
    Serial.printf("This device AMSNetId: %u.%u.%u.%u.1.1  (add as a route on the PLC)\n", g_source.net_id[0],
                  g_source.net_id[1], g_source.net_id[2], g_source.net_id[3]);
}

void loop()
{
    static bool done = false;
    if (!done && millis() > 2000)
    {
        done = true;
        run_client(PLC_IP); // Tcp.client->open resolves the dotted-quad host directly
    }
    delay(10);
}
