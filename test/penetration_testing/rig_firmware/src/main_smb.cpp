// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main_smb.cpp
 * @brief Slim SMB2-client test-rig firmware (env:rig_s3_smb) - the target for the SMB2 interop peer +
 *        the malicious-SMB2-server attack in penetration_testing/pc_pentest.py.
 *
 * The device is the SMB2 *client*. The /smb/probe endpoint dials the server that the query names
 * (?host=&port=&user=&pass=&share=&path=) through Dial and TcpClient. Then it runs the SmbClient dialogue
 * (NEGOTIATE -> NTLMv2 SESSION_SETUP -> TREE_CONNECT -> CREATE -> READ -> CLOSE) and reports each step. Against a
 * real samba it is the interop oracle. Against the fake server of pc_pentest.py it drives the response parsers.
 *
 * The rig serves HTTP/80 and the one probe only. Thus it stays DRAM-light on the stock arduino-esp32 core. Only
 * env:rig_s3_smb builds it (build_src_filter). The WiFi settings come from RIG_WIFI_SSID / RIG_WIFI_PASS through the
 * WIFI_SSID / WIFI_PASS macros.
 */
#include "network_drivers/application/dns/dial/dial.h"             // Dial: name or dotted quad to a connection
#include "network_drivers/application/smb/smb2/smb2.h"             // Smb2Access / Smb2Disposition masks
#include "network_drivers/application/smb/smb_client/smb_client.h" // SmbClient: smb_open, smb_read and smb_close
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/http/http_parser/http_parser.h" // HttpParser.get_query
#include "network_drivers/transport/tcp/tcp.h"                         // TcpClient: send, read, close
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include <Arduino.h>

#ifndef WIFI_SSID
#define WIFI_SSID "YOUR_SSID"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS "YOUR_PASSWORD"
#endif

static const char *SSID = WIFI_SSID;
static const char *PASSWORD = WIFI_PASS;

// The SMB2 engine moves raw bytes only through these two. The context carries the connection id. The receive
// stops at a bounded time. Thus a stalled or malicious server cannot hold the probe.
static int smb_probe_send(void *ctx, const embed_u8 *data, embed_word len)
{
    TcpClientV.cid = (int)(intptr_t)ctx; // narrow: the context holds a connection id, and an id fits an int
    TcpClientV.io.data = data;
    TcpClientV.io.len = len;
    TcpClient.send(protocore_tcp_client_span());
    return TcpClientV.ok ? (int)len : -1; // narrow: the SMB2 engine sends one frame at a time, far below 2147483647
}

static int smb_probe_recv(void *ctx, embed_u8 *buf, embed_word cap)
{
    const int cid = (int)(intptr_t)ctx; // narrow: the context holds a connection id, and an id fits an int
    const embed_u32 start_ms = millis();
    while (millis() - start_ms < 4000u)
    {
        TcpClientV.cid = cid;
        TcpClientV.io.buf = buf;
        TcpClientV.io.cap = cap;
        TcpClient.read(protocore_tcp_client_span());
        const embed_word got = TcpClientV.n;
        if (got > 0u)
        {
            return (int)got; // narrow: one read gives at most cap bytes, and cap is a frame buffer
        }
        delay(5);
    }
    return -1; // the time ran out, and the engine reports SMB_ERR_IO
}

// Read the decimal value of a query parameter, or 0 when the parameter is not there.
static embed_u16 query_u16(const char *text)
{
    if (text == nullptr)
    {
        return 0u;
    }
    return (embed_u16)EMBED_CALL(cellul.to_ulong, TransfiguroCfg, .src = text); // narrow: a port or a cipher id
}

static const char *query_or(HttpReq *req, const char *key, const char *fallback)
{
    const char *const value = HttpParser.get_query(protocore_http_parser_span(), req, key);
    return value != nullptr ? value : fallback;
}

// SMB2 device-as-client probe: NEGOTIATE -> NTLMv2 SESSION_SETUP -> TREE_CONNECT -> CREATE -> READ -> CLOSE
// against ?host=&port=&user=&pass=&share=&path= . It reports each step. On a real samba it is the interop
// oracle. On the fake server of the pentest it drives the response parsers.
static void handle_smb_probe(embed_u8 slot_id, HttpReq *req)
{
    const char *const host = query_or(req, "host", nullptr);
    const char *const port_text = query_or(req, "port", nullptr);
    if (host == nullptr || port_text == nullptr)
    {
        send_text(slot_id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    const embed_u16 port = query_u16(port_text);
    const char *const user = query_or(req, "user", "pc");
    const char *const pass = query_or(req, "pass", "pc");
    const char *const share_name = query_or(req, "share", "share");
    const char *const path = query_or(req, "path", "test.txt");

    char unc[128];
    ([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\\\\") - 1u), "\\\\"},
                                          MMGR_STR,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\\") - 1u), "\\"},
                                          MMGR_STR,
                                          MMGR_END};
        const mmgr_fval values[] = {MMGR_VSTR((const char *)(host)), MMGR_VSTR((const char *)(share_name))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(unc), .cap = (embed_word)(EMBED_SIZEOF(unc)),
                               .spec = spec, .vals = values, .nvals = 2u);
    }());

    DialV.dial.host = host;
    DialV.dial.port = port;
    DialV.dial.timeout_ms = 4000u;
    for (;;)
    {
        Dial.open(protocore_tcp_client_span());
        if (DialV.state != PROTOCORE_DNS_BUSY)
        {
            break;
        }
        delay(5); // a name resolves over a few calls, and a dotted quad needs one
    }
    const int cid = DialV.i32;
    if (cid < 0)
    {
        send_text(slot_id, 200, "application/json", "{\"connected\":0}");
        return;
    }

    SmbConfig cfg = {};
    cfg.user = user;
    cfg.pass = pass;
    cfg.domain = nullptr;
    cfg.workstation = "PROTOCORE-RIG";
    cfg.share = unc;
    cfg.path = path;
    cfg.desired_access = SMB2_FILE_GENERIC_READ;
    cfg.disposition = SMB2_FILE_OPEN;
    // ?encrypt=1 turns on SMB 3.x transport encryption, which a share can require. ?cipher=<1..4> sets one
    // Smb2Cipher (1=AES128-CCM, 2=AES128-GCM, 3=AES256-CCM, 4=AES256-GCM). Thus each cipher runs against a real server.
    const char *const encrypt_text = query_or(req, "encrypt", nullptr);
    cfg.encrypt = (encrypt_text != nullptr && encrypt_text[0] == '1');
    cfg.cipher_pref = query_u16(query_or(req, "cipher", nullptr));

    void *const ctx = (void *)(intptr_t)cid;
    SmbHandle handle = {};
    const SmbResult open_result =
        SmbClient.smb_open(protocore_smb_client_span(), &cfg, &handle, smb_probe_send, smb_probe_recv, ctx);

    int read_len = 0;
    SmbResult read_result = SmbResult::SMB_OK;
    SmbResult close_result = SmbResult::SMB_OK;
    unsigned long long file_size = 0;
    embed_u32 fnv = 2166136261u; // FNV-1a of the read bytes: the peer computes it again to check the content
    if (open_result == SmbResult::SMB_OK)
    {
        static embed_u8 file_bytes[256];
        embed_word got = 0;
        read_result = SmbClient.smb_read(protocore_smb_client_span(), &handle, 0, file_bytes, EMBED_SIZEOF(file_bytes),
                                         &got, smb_probe_send, smb_probe_recv, ctx);
        read_len = (int)got; // narrow: got is at most sizeof(file_bytes)
        file_size = (unsigned long long)handle.file_size;
        for (embed_word index = 0; index < got; index++)
        {
            fnv = (fnv ^ file_bytes[index]) * 16777619u;
        }
        close_result = SmbClient.smb_close(protocore_smb_client_span(), &handle, smb_probe_send, smb_probe_recv, ctx);
    }
    TcpClientV.cid = cid;
    TcpClient.close(protocore_tcp_client_span());

    // (int) on the SmbResult members is the report boundary (JSON status out), and it silences no enum.
    char body[288];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"connected\":1,\"enc\":") - 1u), "{\"connected\":1,\"enc\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"cipher\":") - 1u), ",\"cipher\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"open\":") - 1u), ",\"open\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"read\":") - 1u), ",\"read\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"read_rc\":") - 1u), ",\"read_rc\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"size\":") - 1u), ",\"size\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"fnv\":") - 1u), ",\"fnv\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"close\":") - 1u), ",\"close\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)((int)handle.encrypt_active)),
                                    MMGR_VU64((embed_u64)((unsigned)handle.enc_cipher)),
                                    MMGR_VI64((embed_i64)((int)open_result)),
                                    MMGR_VI64((embed_i64)(read_len)),
                                    MMGR_VI64((embed_i64)((int)read_result)),
                                    MMGR_VU64((embed_u64)(file_size)),
                                    MMGR_VU64((embed_u64)((unsigned)fnv)),
                                    MMGR_VI64((embed_i64)((int)close_result)),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)),
                               .spec = spec, .vals = values, .nvals = 9u);
    }());
    send_text(slot_id, 200, "application/json", body);
}

static void handle_root(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "pc-s3-smb-rig");
}

// Free-heap JSON: the liveness and determinism oracle of the pentest tool reads this over HTTP/80.
static void handle_health(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    char body[64];
    ([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"heap\":") - 1u), "{\"heap\":"},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
                                          MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)),
                               .spec = spec, .vals = values, .nvals = 1u);
    }());
    send_text(slot_id, 200, "application/json", body);
}

void setup()
{
    Serial.begin(115200);
    delay(300);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    const embed_u32 start_ms = millis();
    while (!protocore_physical_wifi_up() && millis() - start_ms < 30000u)
    {
        delay(200);
    }
    (void)protocore_phy_ps_set(PROTOCORE_PHY_PS_NONE);
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("RIG_IP=%u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    set_cors("*");
    on_http("/", HTTP_GET, handle_root);
    on_http("/health", HTTP_GET, handle_health);
    on_http("/smb/probe", HTTP_GET, handle_smb_probe);
    on_http("/diag", HTTP_GET, [](embed_u8 slot_id, HttpReq *) { diag(slot_id); });

    const embed_i32 result = begin_http(80, EMBED_NULL);
    Serial.print("BEGIN=");
    Serial.println(result);
}

void loop()
{
    handle();
}
