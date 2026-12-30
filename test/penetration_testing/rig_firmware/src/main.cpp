// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.cpp
 * @brief ESP32-S3 test-rig firmware: the target for penetration_testing/pc_pentest.py, and for the JTAG performance
 *        profile harness.
 *
 * Gives a broad attack surface: auth, file service + range, websocket, SSE, CSRF, and accept throttle. It also gives
 * the oracle endpoints that the pentest tool needs. The /diag endpoint is a feature snapshot for auto-detection.
 * /health + /stats + /metrics are the free-heap sources for the determinism oracle. The build uses -Og -ggdb3 (see
 * platformio.ini). Thus openocd + xtensa-esp32s3-elf-gdb can PC-sample, and read the cycle counter over the built-in
 * USB-JTAG, for cycle-accurate tune work.
 *
 * WiFi credentials are NEVER committed: they come from the WIFI_SSID / WIFI_PASS build macros,
 * which platformio.ini fills from the RIG_WIFI_SSID / RIG_WIFI_PASS environment variables. See
 * penetration_testing/rig_firmware/README.md for the exact reproducible build + flash + profile recipe.
 */
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/ntp_server/ntp_server.h" // NTP/SNTP server (UDP/123) + ntp_server_build_response bench
#include "network_drivers/application/nts/nts.h"       // NTS (RFC 8915) framing codecs - nts_ke_parse device bench
#include "network_drivers/application/webdav/webdav.h" // webdav_ms_entry (207 Multi-Status hot op)
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/codec/base64/base64.h"           // base64_decode (Basic auth hot path)
#include "network_drivers/presentation/codec/deflate/deflate/deflate.h" // deflate_raw (permessage-deflate TX hot op)
#include "network_drivers/presentation/codec/inflate/inflate.h"         // inflate_raw (permessage-deflate RX hot op)
#include "network_drivers/presentation/http/sse/sse.h"                  // sse_format (SSE framing hot op)
#include "network_drivers/transport/client.h" // protocore_client_* (device-as-Redis-client probe)
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "services/energy/dnp3/dnp3.h"         // DNP3 (IEEE 1815) data-link codec: the dnp3_parse_frame device bench.
#include "services/energy/iec60870/iec60870.h" // IEC 60870-5-104 SCADA codec: the iec104_parse bench and fuzz.
#include "services/energy/openadr/openadr.h"   // OpenADR 3.0 JSON codec: the device-as-VEN event/report interop.
#include "services/energy/sep2/sep2.h"         // IEEE 2030.5 (SEP2) resource codec: the device-as-server XML interop.
#include "services/energy/sunspec/sunspec.h"   // SunSpec model codec: the Common model in the Modbus registers.

#include "services/fieldbus/bacnet/bacnet.h"        // BACnet/IP BVLC+NPDU codec: the npdu_parse bench and fuzz.
#include "services/fieldbus/modbus/modbus/modbus.h" // Modbus TCP slave (TCP/502) and the modbus_process_adu bench.
#include "services/fieldbus/opcua/opcua.h"          // OPC UA Binary server (TCP/4840) and the handshake bench.
#include "services/fieldbus/s7comm/s7comm.h"        // Siemens S7 codec: the s7_parse_header bench and fuzz.

#include "services/file_transfer/ftp/ftp/ftp.h" // FTP client wire codec (RFC 959): the device-as-FTP-client probe.
#include "services/iot/amqp/amqp.h"             // AMQP 0-9-1 frame/method codec: the device-as-AMQP-client probe.
#include "services/iot/coap/coap/coap.h"        // CoAP server (RFC 7252) and the coap_server_process bench.
#include "services/iot/graphql/graphql.h"       // GraphQL query engine: the device-as-server POST /graphql interop.
#include "services/iot/grpcweb/grpcweb.h"       // The gRPC-web frame format: the device-as-server POST /grpc interop.
#include "services/iot/mqtt/mqtt/mqtt.h"        // MQTT 3.1.1 client codec, and the mqtt_build_publish bench.

#include "services/iot/nats/nats.h"             // NATS pub/sub client codec: the device-as-NATS-client probe.
#include "services/iot/protobuf/protobuf.h"     // Protobuf wire codec: the gRPC-web message body (Greeter echo).
#include "services/iot/redis_resp/redis_resp.h" // RESP2/3 codec: the resp_parse fuzz and bench.
#include "services/iot/sparkplug/sparkplug.h"   // Sparkplug B payload/topic codec: the device-as-client NBIRTH publish.
#include "services/iot/statsd/statsd.h"         // StatsD metrics client (UDP): the device-as-statsd-client probe.
#include "services/iot/stomp/stomp.h"           // STOMP 1.2 frame codec: the device-as-STOMP-client probe.

#include "services/iot/wamp/wamp.h"                    // WAMP (wamp.2.json) message codec: the WAMP client probe.
#include "services/iot/xmpp/xmpp.h"                    // XMPP (RFC 6120) stanza codec: the XMPP client probe.
#include "services/machine_tool/mtconnect/mtconnect.h" // MTConnect agent (probe/current/sample XML).

#include "services/net/dns_server/dns_server.h" // Authoritative DNS server (UDP/53) and its response bench.
#include "services/net/smtp/smtp.h"             // SMTP client (RFC 5321): the SMTP client probe and smtp_run bench.
#include "services/net/snmp/snmp_agent/snmp_agent.h" // SNMP v1/v2c agent (UDP/161) and the snmp_agent_process bench.
#include "services/net/snmp/snmp_ber/snmp_ber.h"     // BER encoder for the SNMP request of /bench.
#include "services/net/syslog/syslog.h"              // RFC 5424 syslog client (UDP): the syslog client probe.
#include "services/net/ws_client/ws_client.h" // Outbound WebSocket client codec: the WAMP transport of the probe.

#include "ports/esp/esp_flash_fs.h"               // The store of the WebDAV share (internal flash, no SD card).
#include "server/clock/time_source/time_source.h" // The protocore_time_now registry, the NTP wall clock.
#include "services/security/jwt/jwt.h"            // JWT HS256 bearer-auth verify: the /jwt/verify route.
#include "shared/hex/hex.h"                       // `protocore_hex_encode`/decode (ETag / digest).
#include <Arduino.h>
#include <esp_random.h> // esp_random() - WAMP WebSocket client key + per-frame mask

#ifndef WIFI_SSID
#define WIFI_SSID "YOUR_SSID"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS "YOUR_PASSWORD"
#endif

static const char *SSID = WIFI_SSID;
static const char *PASSWORD = WIFI_PASS;

PC server;

// Shared HS256 secret for the /jwt/verify device-as-server route + the /bench op (the interop peer and the
// jwt_forgery attack sign/forge with the same value). A rig test secret, never a real credential.
static const embed_u8 JWT_RIG_SECRET[] = "pc-rig-jwt-secret-2026";

static void h_root(embed_u8 id, HttpReq *)
{
    server.send(id, 200, "text/plain", "pc-s3-rig");
}

// Free-heap JSON. The determinism oracle of the pentest tool samples this before and after each attack, and flags each
// drift. The core promise is "no heap allocation after begin()".
static void h_health(embed_u8 id, HttpReq *)
{
    char b[48];
    ([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"heap\":") - 1u), "{\"heap\":"},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
                                          MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 1u);
    }());
    server.send(id, 200, "application/json", b);
}

static void h_echo(embed_u8 id, HttpReq *r)
{
    server.send(id, 200, "text/plain", (const char *)r->body);
}

static void h_secure(embed_u8 id, HttpReq *)
{
    server.send(id, 200, "text/plain", "authed");
}

// Scripted in-memory transport for smtp_run(): recv() gives back canned server replies in sequence, and send() is a
// sink. Thus the full SMTP dialogue (reply parser + message builder) runs with no network, for the /bench op. The 7
// replies are the correct happy path: banner -> EHLO(multiline) -> MAIL FROM -> RCPT TO -> DATA -> body-ack -> QUIT.
struct SmtpScript
{
    const char *const *replies;
    embed_word count;
    embed_word idx;
};
static int smtp_script_send(void *, const embed_u8 *, embed_word len)
{
    return (int)len;
}
static int smtp_script_recv(void *ctx, embed_u8 *buf, embed_word cap)
{
    SmtpScript *s = (SmtpScript *)ctx;
    if (s->idx >= s->count)
    {
        return -1;
    }
    const char *r = s->replies[s->idx++];
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (r), .cap = MMGR_CARCER_MAX);
    if (n > cap)
    {
        n = cap;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (r), .bytes = (n));
    return (int)n;
}
static const char *const SMTP_HAPPY[] = {
    "220 mail.example.com ESMTP ready\r\n",
    "250-mail.example.com Hello [10.0.0.9]\r\n250 AUTH LOGIN\r\n", // multiline EHLO reply
    "250 2.1.0 Sender OK\r\n",
    "250 2.1.5 Recipient OK\r\n",
    "354 End data with <CR><LF>.<CR><LF>\r\n",
    "250 2.0.0 Ok: queued as ABC123\r\n",
    "221 2.0.0 Bye\r\n",
};

// Fixed DNS resolver for the /bench op: always resolves (192.168.1.5) so build_response takes the A-answer
// path (the heaviest). The live server uses dns_server_lookup against the seeded table instead.
static embed_u32 bench_dns_resolve(const char *)
{
    return 0xC0A80105u; // 192.168.1.5
}

// Cycle-accurate on-device microbench of hot pure ops, through the CPU cycle counter (CCOUNT). Thus the
// performance_benching tune work uses real device cycles/op + ns/op, and not a wall clock that the network controls.
// Each op runs N times warm. The volatile sinks keep the compiler from a move of the call out of the loop.
//
// Core request-path CCOUNT bench. Split the per-request parser cost into its two pieces. The first is
// http_parser_reset, the full HttpReq zero, one time for each request. The second is the per-byte state machine,
// http_parser_feed over a whole request. Reports cycles/op for reset, a 6-header GET, and a POST+JSON body. feed-only =
// total - reset.
static void h_bench_reqparse(embed_u8 id, HttpReq *)
{
    const int N = 20000;
    const embed_u32 mhz = getCpuFrequencyMhz();
    static const char GET_REQ[] = "GET /api/v1/status?verbose=1 HTTP/1.1\r\n"
                                  "Host: device.local\r\n"
                                  "User-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\n"
                                  "Accept: application/json,text/html\r\n"
                                  "Accept-Encoding: gzip, deflate\r\n"
                                  "Connection: keep-alive\r\n"
                                  "Cache-Control: no-cache\r\n"
                                  "\r\n";
    static const char POST_REQ[] = "POST /api/v1/config HTTP/1.1\r\n"
                                   "Host: device.local\r\n"
                                   "Content-Type: application/json\r\n"
                                   "Content-Length: 50\r\n"
                                   "\r\n"
                                   "{\"ssid\":\"lab-net\",\"port\":8080,\"tls\":true,\"chan\":6}";
    static HttpReq rp; // large struct; keep off-stack like the real pool
    const embed_word glen = EMBED_SIZEOF(GET_REQ) - 1;
    const embed_word plen = EMBED_SIZEOF(POST_REQ) - 1;
    volatile int sink = 0;

    // reset-only (the *req = {} zero of the whole HttpReq).
    embed_u32 c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        http_parser_reset(&rp);
        sink += (int)rp.parse_state;
    }
    embed_u32 resetcyc = (ESP.getCycleCount() - c0) / N;

    // GET (6 headers): reset + feed every byte.
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        http_parser_reset(&rp);
        for (embed_word k = 0; k < glen; k++)
        {
            http_parser_feed(&rp, (embed_u8)GET_REQ[k]);
        }
        sink += (int)rp.parse_state;
    }
    embed_u32 getcyc = (ESP.getCycleCount() - c0) / N;

    // POST + JSON body.
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        http_parser_reset(&rp);
        for (embed_word k = 0; k < plen; k++)
        {
            http_parser_feed(&rp, (embed_u8)POST_REQ[k]);
        }
        sink += (int)rp.parse_state;
    }
    embed_u32 postcyc = (ESP.getCycleCount() - c0) / N;
    (void)sink;

    char b[288];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"cpu_mhz\":") - 1u), "{\"cpu_mhz\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"n\":") - 1u), ",\"n\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"httpreq_bytes\":") - 1u), ",\"httpreq_bytes\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"reset\":{\"cyc\":") - 1u), ",\"reset\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"get6hdr\":{\"cyc\":") - 1u), "},\"get6hdr\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"bytes\":") - 1u), ",\"bytes\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"feed_cyc\":") - 1u), ",\"feed_cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"post_json\":{\"cyc\":") - 1u), "},\"post_json\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"bytes\":") - 1u), ",\"bytes\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"feed_cyc\":") - 1u), ",\"feed_cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}}") - 1u), "}}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)(mhz)),
                                    MMGR_VI64((embed_i64)(N)),
                                    MMGR_VU64((embed_u64)((unsigned)EMBED_SIZEOF(HttpReq))),
                                    MMGR_VU64((embed_u64)(resetcyc)),
                                    MMGR_VU64((embed_u64)(resetcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(getcyc)),
                                    MMGR_VU64((embed_u64)(getcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)((unsigned)glen)),
                                    MMGR_VU64((embed_u64)(getcyc > resetcyc ? getcyc - resetcyc : 0)),
                                    MMGR_VU64((embed_u64)(postcyc)),
                                    MMGR_VU64((embed_u64)(postcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)((unsigned)plen)),
                                    MMGR_VU64((embed_u64)(postcyc > resetcyc ? postcyc - resetcyc : 0))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 13u);
    }());
    server.send(id, 200, "application/json", b);
}

static void h_bench(embed_u8 id, HttpReq *)
{
    const int N = 20000;
    const embed_u32 mhz = getCpuFrequencyMhz();

    embed_u8 hin[16];
    for (int i = 0; i < 16; i++)
    {
        hin[i] = (embed_u8)(i * 7 + 1);
    }
    char hout[33];
    embed_u32 c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        protocore_hex_encode(hin, 16, hout);
    }
    embed_u32 hexenc = (ESP.getCycleCount() - c0) / N;

    embed_u8 hdout[16];
    volatile int hd = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        hd = protocore_hex_decode(hout, 32, hdout, EMBED_SIZEOF(hdout));
    }
    embed_u32 hexdec = (ESP.getCycleCount() - c0) / N;
    (void)hd;

    const char *b64 = "YWRtaW46YWRtaW4="; // "admin:admin"
    embed_u8 bout[24];
    volatile embed_word bn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        bn = base64_decode(b64, bout, EMBED_SIZEOF(bout));
    }
    embed_u32 b64dec = (ESP.getCycleCount() - c0) / N;
    (void)bn;

    // mime_type: the content-type lookup on every file response (request-path hot op).
    volatile const char *ms = nullptr;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        ms = PC::mime_type("/assets/app.bundle.min.js");
    }
    embed_u32 mimecyc = (ESP.getCycleCount() - c0) / N;
    (void)ms;

    // sse_format: the event-record framing on every sse_send()/sse_broadcast() (push hot op).
    char sbuf[SSE_BUF_SIZE];
    volatile int sn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        sn = sse_format(sbuf, EMBED_SIZEOF(sbuf), "sensor=21.4C rh=48%", "telemetry", "12345");
    }
    embed_u32 ssecyc = (ESP.getCycleCount() - c0) / N;
    (void)sn;

    // webdav_ms_entry: one <response> in the 207 Multi-Status body, built per directory child on
    // every PROPFIND (RFC 4918). Pure (no filesystem). Thus it benches like the other codec ops.
    static char dbuf[512];
    volatile embed_word dn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        dn = webdav_ms_entry(dbuf, EMBED_SIZEOF(dbuf), 0, "/dav/sensor-log.csv", false, 12800,
                             "Mon, 07 Jul 2026 12:00:00 GMT", "text/csv");
    }
    embed_u32 davcyc = (ESP.getCycleCount() - c0) / N;
    (void)dn;

    // coap_server_process: parse a CoAP request datagram + dispatch + encode the reply (RFC 7252).
    // CON GET /info: ver1 con tkl0, code 0.01 GET, MID, Uri-Path "info".
    static const embed_u8 creq[] = {0x40, 0x01, 0x12, 0x34, 0xB4, 'i', 'n', 'f', 'o'};
    static embed_u8 crsp[128];
    volatile embed_word cn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        cn = coap_server_process(creq, EMBED_SIZEOF(creq), crsp, EMBED_SIZEOF(crsp));
    }
    embed_u32 coapcyc = (ESP.getCycleCount() - c0) / N;
    (void)cn;

    // snmp_agent_process: BER-decode a v2c GET sysDescr.0, walk the MIB, and BER-encode the reply. The code builds the
    // request datagram one time, with no timer. The timer measures only the process call.
    static const embed_u32 oid_sysdescr[] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
    static embed_u8 sreq[96];
    BerEnc be;
    ber_enc_init(&be, sreq, EMBED_SIZEOF(sreq));
    embed_word smsg = ber_seq_begin(&be, (embed_u8)SnmpTag::BER_SEQUENCE);
    ber_put_integer(&be, 1); // v2c
    ber_put_octet_string(&be, (embed_u8)SnmpTag::BER_OCTET_STRING, (const embed_u8 *)"public", 6);
    embed_word spdu = ber_seq_begin(&be, (embed_u8)SnmpTag::SNMP_PDU_GET);
    ber_put_integer(&be, 0x0102);
    ber_put_integer(&be, 0);
    ber_put_integer(&be, 0);
    embed_word svbl = ber_seq_begin(&be, (embed_u8)SnmpTag::BER_SEQUENCE);
    embed_word svb = ber_seq_begin(&be, (embed_u8)SnmpTag::BER_SEQUENCE);
    ber_put_oid(&be, oid_sysdescr, 9);
    ber_put_null(&be);
    ber_seq_end(&be, svb);
    ber_seq_end(&be, svbl);
    ber_seq_end(&be, spdu);
    ber_seq_end(&be, smsg);
    embed_word sreqlen = be.ok ? be.len : 0;
    static embed_u8 srsp[256];
    volatile embed_word snn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        snn = snmp_agent_process(sreq, sreqlen, srsp, EMBED_SIZEOF(srsp));
    }
    embed_u32 snmpcyc = (ESP.getCycleCount() - c0) / N;
    (void)snn;

    // OPC UA handshake: parse a UACP HEL, negotiate + build the ACK (the connection-setup hot path).
    static embed_u8 hel[64];
    const char *ep = "opc.tcp://192.168.1.29:4840";
    int ul = (int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (ep), .cap = MMGR_CARCER_MAX);
    embed_u32 heltot = (embed_u32)(8 + 20 + 4 + ul);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (hel), .src = ("HELF"), .bytes = (4));
    embed_u32 hf[7] = {heltot, 0, 65535, 65535, 4u << 20, 5000, (embed_u32)ul};
    for (int k = 0; k < 7; k++)
    {
        hel[4 + k * 4 + 0] = hf[k] & 0xFF;
        hel[4 + k * 4 + 1] = (hf[k] >> 8) & 0xFF;
        hel[4 + k * 4 + 2] = (hf[k] >> 16) & 0xFF;
        hel[4 + k * 4 + 3] = (hf[k] >> 24) & 0xFF;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (hel + 32), .src = (ep), .bytes = ((embed_word)ul));
    OpcUaHello uahello;
    static embed_u8 uaack[64];
    volatile embed_word un = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        opcua_parse_hello(hel, heltot, &uahello);
        un = opcua_build_ack(&uahello, uaack, EMBED_SIZEOF(uaack));
    }
    embed_u32 opcuacyc = (ESP.getCycleCount() - c0) / N;
    (void)un;

    // modbus_process_adu: parse the MBAP header + PDU, dispatch the function code, build the reply.
    // Read Holding Registers (FC 0x03), 8 regs from addr 0 (the rig seeds 16 holding regs).
    static const embed_u8 madu[] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x08};
    static embed_u8 mrsp[260];
    volatile embed_word mn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        mn = modbus_process_adu(madu, EMBED_SIZEOF(madu), mrsp, EMBED_SIZEOF(mrsp));
    }
    embed_u32 modbuscyc = (ESP.getCycleCount() - c0) / N;
    (void)mn;

    // inflate_raw: permessage-deflate (RFC 7692) decompress - the RX hot op (and the deflate-bomb
    // defense). Deflate a JSON message once, append the 00 00 FF FF trailer, then time the inflate.
    static const char wmsg[] = "{\"type\":\"telemetry\",\"t\":21.4,\"h\":48,\"p\":1013,\"ok\":true,\"seq\":12345}";
    static embed_u8 wcomp[256];
    static embed_u8 wscr[DEFLATE_SCRATCH_SIZE > INFLATE_SCRATCH_SIZE ? DEFLATE_SCRATCH_SIZE : INFLATE_SCRATCH_SIZE];
    embed_word wclen = 0;
    deflate_raw((const embed_u8 *)wmsg, EMBED_SIZEOF(wmsg) - 1, wcomp, EMBED_SIZEOF(wcomp) - 4, &wclen, wscr,
                DEFLATE_SCRATCH_SIZE);
    wcomp[wclen] = 0x00;
    wcomp[wclen + 1] = 0x00;
    wcomp[wclen + 2] = 0xFF;
    wcomp[wclen + 3] = 0xFF;
    static embed_u8 wout[512];
    volatile int wr = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        embed_word wo = 0;
        wr = (int)inflate_raw(wcomp, wclen + 4, wout, EMBED_SIZEOF(wout), &wo, wscr, INFLATE_SCRATCH_SIZE);
    }
    embed_u32 inflcyc = (ESP.getCycleCount() - c0) / N;
    (void)wr;

    // mqtt_build_publish: the MQTT 3.1.1 client's PUBLISH encode (the device is a client; codec-only
    // here - no broker connection). QoS 1 to a typical telemetry topic.
    static const embed_u8 mqpl[] = "{\"v\":21.4,\"u\":\"C\",\"ts\":1720700000}";
    static embed_u8 mqpkt[128];
    volatile embed_word mqn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        mqn = mqtt_build_publish(mqpkt, EMBED_SIZEOF(mqpkt), "factory/line1/sensor/temp", mqpl, EMBED_SIZEOF(mqpl) - 1,
                                 1, 0x1234, false, false);
    }
    embed_u32 mqttcyc = (ESP.getCycleCount() - c0) / N;
    (void)mqn;

    // resp_parse: decode one RESP value (a Redis client's reply-decode hot op). Parse the array header.
    static const embed_u8 rrep[] = "*3\r\n$5\r\nhello\r\n:12345\r\n$-1\r\n";
    volatile int rn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        RespReply rr;
        embed_word ru = 0;
        rn = resp_parse(rrep, EMBED_SIZEOF(rrep) - 1, &rr, &ru) ? (int)ru : 0;
    }
    embed_u32 rediscyc = (ESP.getCycleCount() - c0) / N;
    (void)rn;

    // ftp_parse_reply: measure + validate a multiline control-channel reply (RFC 959 4.2), the
    // per-reply hot op of the FTP client dialog. A 3-line 211 FEAT block terminated by "211 End".
    static const char freq[] = "211-Features:\r\n PASV\r\n SIZE\r\n211 End\r\n";
    volatile int fn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        int fc = 0;
        embed_word fu = 0;
        fn = ftp_parse_reply(freq, EMBED_SIZEOF(freq) - 1, &fc, &fu) ? (int)fu : 0;
    }
    embed_u32 ftpcyc = (ESP.getCycleCount() - c0) / N;
    (void)fn;

    // smtp_run: the full RFC 5321 client dialogue from end to end, over the scripted in-memory transport. The steps are
    // banner/EHLO/MAIL/RCPT/DATA/message-build+ dot-stuff/QUIT. It is the hot path of the device for an alert email:
    // reply parser + message builder together, with no network. Fewer iterations, because each run snprintf-builds a
    // full message and parses 7 replies. Thus it is much heavier than a single codec op.
    static SmtpConfig smtpcfg = {"mail.example.com", 25, false, nullptr, nullptr, "rig@example.com", "esp32"};
    static SmtpMessage smtpmsg = {"ops@example.com", "pc rig alert", "temperature 84C over threshold\nheap low\n"};
    const int SN = 4000;
    volatile int smtpn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < SN; i++)
    {
        SmtpScript sc = {SMTP_HAPPY, 7, 0};
        smtpn = (int)smtp_run(&smtpcfg, &smtpmsg, smtp_script_send, smtp_script_recv, &sc);
    }
    embed_u32 smtpcyc = (ESP.getCycleCount() - c0) / SN;
    (void)smtpn;

    // syslog_format: build one RFC 5424 line (<PRI>1 - HOST APP - - - MSG) into a caller buffer - the
    // per-log-line hot op of the UDP syslog client (pure; no socket). A LOCAL0/INFO line with a typical msg.
    static char slbuf[PROTOCORE_SYSLOG_MSG_MAX];
    volatile embed_word sln = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        sln = syslog_format(slbuf, EMBED_SIZEOF(slbuf), SyslogFacility::SYSLOG_FAC_LOCAL0, SyslogSeverity::SYSLOG_INFO,
                            "pc-rig", "rig-app", "sensor=21.4C rh=48% link=up heap=131072");
    }
    embed_u32 syslogcyc = (ESP.getCycleCount() - c0) / N;
    (void)sln;

    // ntp_server_build_response: parse a 48-octet client request + stamp the mode-4 server reply (RFC 5905
    // server mode) - the per-query hot op of the UDP/123 NTP server (pure. No clock/socket).
    static const embed_u8 nreq[NTP_PACKET_LEN] = {0x23}; // LI 0, VN 4, mode 3 (client); rest zero
    static embed_u8 nrsp[NTP_PACKET_LEN];
    volatile embed_word nn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        nn = ntp_server_build_response(nreq, EMBED_SIZEOF(nreq), 2, NTP_REFID_LOCL, 0xE9A1B2C3u, 0x80000000u, nrsp,
                                       EMBED_SIZEOF(nrsp));
    }
    embed_u32 ntpcyc = (ESP.getCycleCount() - c0) / N;
    (void)nn;

    // dns_server_build_response: parse an A/IN query + append the compressed A answer (RFC 1035) - the
    // per-query hot op of the UDP/53 authoritative DNS server (pure). Query for "test.lan" A IN.
    static const embed_u8 dq[] = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
                                  't',  'e',  's',  't',  0x03, 'l',  'a',  'n',  0x00, 0x00, 0x01, 0x00, 0x01};
    static embed_u8 drsp[PROTOCORE_DNS_NAME_MAX + 32];
    volatile embed_word dnn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        dnn = dns_server_build_response(dq, EMBED_SIZEOF(dq), 60, bench_dns_resolve, drsp, EMBED_SIZEOF(drsp));
    }
    embed_u32 dnscyc = (ESP.getCycleCount() - c0) / N;
    (void)dnn;

    // nats_parse: decode one inbound MSG at the buffer head (the untrusted-input hot op a NATS client runs on
    // every server frame). A typical delivered message: MSG <subject> <sid> <len>\r\n<payload>\r\n.
    static const char nmsg[] = "MSG factory.line1.temp 1 34\r\n{\"v\":21.4,\"u\":\"C\",\"ts\":1720700000}\r\n";
    volatile int npn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        NatsMsg nm;
        embed_word nu = 0;
        npn = nats_parse(nmsg, EMBED_SIZEOF(nmsg) - 1, &nm, &nu) ? (int)nu : 0;
    }
    embed_u32 natscyc = (ESP.getCycleCount() - c0) / N;
    (void)npn;

    // stomp_parse_frame: parse one STOMP 1.2 frame (command + headers + content-length body) at the buffer
    // head - the untrusted-input hot op a STOMP client runs on every broker frame. A MESSAGE with a body.
    static const char sfr[] = "MESSAGE\ndestination:/topic/pc\nmessage-id:007\nsubscription:0\n"
                              "content-length:20\n\nhello-from-pc-rig";
    static const embed_word sfrlen = EMBED_SIZEOF(sfr); // include the NUL that ends the body
    volatile int spn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        StompFrame sf;
        embed_word su = 0;
        spn = stomp_parse_frame(sfr, sfrlen, &sf, &su) ? (int)su : 0;
    }
    embed_u32 stompcyc = (ESP.getCycleCount() - c0) / N;
    (void)spn;

    // statsd_format: build one StatsD line (name:value|type[|@rate][|#tags]) - the per-metric hot op of the
    // UDP StatsD client (pure; no socket). A sampled counter with DogStatsD tags.
    static char stbuf[PROTOCORE_STATSD_LINE_MAX];
    volatile embed_word stn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        stn = statsd_format(stbuf, EMBED_SIZEOF(stbuf), "api.requests", "1", StatsdType::STATSD_COUNTER, 0.1f,
                            "env:prod,host:pc-rig");
    }
    embed_u32 statsdcyc = (ESP.getCycleCount() - c0) / N;
    (void)stn;

    // jwt_verify_hs256: split the compact JWT, enforce alg==HS256, HMAC-SHA256 the signing input, base64url
    // the MAC, and constant-time compare - the per-request bearer-auth hot op (device-as-server). A well-formed
    // HS256 token so the full HMAC path runs (the signature need not match to time the work).
    static const char jtok[] = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                               "eyJzdWIiOiJyaWciLCJyb2xlIjoiYWRtaW4iLCJleHAiOjE5MDAwMDAwMDB9."
                               "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    volatile int jvn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        jvn = jwt_verify_hs256(jtok, EMBED_SIZEOF(jtok) - 1, JWT_RIG_SECRET, EMBED_SIZEOF(JWT_RIG_SECRET) - 1) ? 1 : 0;
    }
    embed_u32 jwtcyc = (ESP.getCycleCount() - c0) / N;
    (void)jvn;

    // nts_ke_parse: walk an NTS-KE server response (RFC 8915) to End-of-Message - the client's
    // key-establishment receive hot op. Build a 4-record response once (next-proto NTPv4, AES-SIV AEAD,
    // a 32-byte cookie, EOM), then parse it N times. Pure framing (no TLS/AEAD here).
    static embed_u8 ntsresp[256];
    embed_word ntsrl = 0;
    {
        const embed_u8 np[2] = {0, (embed_u8)Nts::NTS_NEXT_PROTO_NTPV4};
        const embed_u8 ad[2] = {0, (embed_u8)Nts::NTS_AEAD_AES_SIV_CMAC_256};
        embed_u8 ck[32];
        for (int i = 0; i < 32; i++)
        {
            ck[i] = (embed_u8)(i * 7 + 3);
        }
        ntsrl += protocore_nts_ke_record(true, Nts::NTS_KE_NEXT_PROTOCOL, np, 2, ntsresp + ntsrl,
                                         EMBED_SIZEOF(ntsresp) - ntsrl);
        ntsrl += protocore_nts_ke_record(true, Nts::NTS_KE_AEAD_ALGORITHM, ad, 2, ntsresp + ntsrl,
                                         EMBED_SIZEOF(ntsresp) - ntsrl);
        ntsrl +=
            protocore_nts_ke_record(false, Nts::NTS_KE_COOKIE, ck, 32, ntsresp + ntsrl, EMBED_SIZEOF(ntsresp) - ntsrl);
        ntsrl += protocore_nts_ke_record(true, Nts::NTS_KE_END_OF_MESSAGE, nullptr, 0, ntsresp + ntsrl,
                                         EMBED_SIZEOF(ntsresp) - ntsrl);
    }
    volatile int ntsn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        ntsn = protocore_nts_ke_parse(
                   ntsresp, ntsrl, [](bool, embed_u16, const embed_u8 *, embed_word, void *) {}, nullptr)
                   ? 1
                   : 0;
    }
    embed_u32 ntscyc = (ESP.getCycleCount() - c0) / N;
    (void)ntsn;

    // dnp3_parse_frame: parse + CRC-validate a DNP3 (IEEE 1815) data-link frame, and remove the block format from the
    // user data. It checks the header CRC and the CRC of each 16-octet block. Build a frame with 32 octets of user data
    // (header + 2 blocks) one time.
    static embed_u8 dnp3user[32];
    for (int i = 0; i < 32; i++)
    {
        dnp3user[i] = (embed_u8)(i * 5 + 1);
    }
    static embed_u8 dnp3frame[64];
    embed_word dnp3flen =
        dnp3_build_frame(dnp3frame, EMBED_SIZEOF(dnp3frame), 0x44, 0x0001, 0x0002, dnp3user, EMBED_SIZEOF(dnp3user));
    volatile embed_word dnp3n = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        Dnp3Frame df;
        embed_u8 du[64];
        embed_word dul = 0;
        dnp3n += dnp3_parse_frame(dnp3frame, dnp3flen, &df, du, EMBED_SIZEOF(du), &dul) ? dul : 0;
    }
    embed_u32 dnp3cyc = (ESP.getCycleCount() - c0) / N;
    (void)dnp3n;

    // bacnet npdu_parse: validate the NPDU version/control, walk the optional address fields, and slice the APDU (the
    // BACnet/IP network-layer receive op). Build an NPDU with dest address fields + hop count one time.
    static embed_u8 bacapdu[8];
    for (int i = 0; i < 8; i++)
    {
        bacapdu[i] = (embed_u8)(i * 9 + 2);
    }
    const embed_u8 bacdadr[2] = {0x01, 0x02};
    static embed_u8 bacnpdu[64];
    embed_word bacnpdulen =
        npdu_build(bacnpdu, EMBED_SIZEOF(bacnpdu), true, NPDU_PRIO_NORMAL, true, 100, bacdadr, 2, 255, bacapdu, 8);
    volatile embed_word bacn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        NpduInfo bi;
        bacn += npdu_parse(bacnpdu, bacnpdulen, &bi) ? bi.apdu_len : 0;
    }
    embed_u32 bacnetcyc = (ESP.getCycleCount() - c0) / N;
    (void)bacn;

    // s7_parse_header: validate the S7 protocol id + ROSCTR + param/data lengths and slice (the receive op).
    // Build a 3-item Read Var request once, then parse its header N times.
    static const S7ReadItem s7items[3] = {
        {S7_AREA_DB, 1, 0, S7_TS_BYTE, 16}, {S7_AREA_DB, 2, 4, S7_TS_WORD, 8}, {S7_AREA_FLAGS, 0, 0, S7_TS_BIT, 1}};
    static embed_u8 s7req[256];
    embed_word s7reqlen = s7_build_read_request(s7req, EMBED_SIZEOF(s7req), 0x0002, s7items, 3);
    volatile embed_word s7n = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        S7Header sh;
        s7n += s7_parse_header(s7req, s7reqlen, &sh) ? sh.header_len : 0;
    }
    embed_u32 s7cyc = (ESP.getCycleCount() - c0) / N;
    (void)s7n;

    // iec104_parse: validate the -104 APCI start(0x68)/length + decode the I/S/U format and slice the ASDU (the
    // SCADA telecontrol receive op). Build a spontaneous measured-value I-frame once, then parse it N times.
    IecAsduHeader iecah = {};
    iecah.type_id = IEC_TYPE_M_ME_NA_1;
    iecah.count = 1;
    iecah.cot = IEC_COT_SPONTANEOUS;
    iecah.common_addr = 1;
    static embed_u8 iecasdu[32];
    embed_word iecal = iec_asdu_build_header(iecasdu, EMBED_SIZEOF(iecasdu), &iecah);
    iecal += iec_put_ioa(iecasdu + iecal, EMBED_SIZEOF(iecasdu) - iecal, 100);
    iecasdu[iecal++] = 0x12; // normalized value LSB
    iecasdu[iecal++] = 0x34; // normalized value MSB
    iecasdu[iecal++] = 0x00; // quality descriptor
    static embed_u8 iecframe[64];
    embed_word iecflen = iec104_build_i(iecframe, EMBED_SIZEOF(iecframe), 0, 0, iecasdu, iecal);
    volatile embed_word iecn = 0;
    c0 = ESP.getCycleCount();
    for (int i = 0; i < N; i++)
    {
        Iec104Apci ia;
        embed_word iused = 0;
        iecn += iec104_parse(iecframe, iecflen, &ia, &iused) ? ia.asdu_len : 0;
    }
    embed_u32 iec104cyc = (ESP.getCycleCount() - c0) / N;
    (void)iecn;

    char b[1728];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"cpu_mhz\":") - 1u), "{\"cpu_mhz\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"n\":") - 1u), ",\"n\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"hex_encode16\":{\"cyc\":") - 1u),
             ",\"hex_encode16\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"hex_decode16\":{\"cyc\":") - 1u),
             "},\"hex_decode16\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"base64_decode11\":{\"cyc\":") - 1u),
             "},\"base64_decode11\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"mime_type\":{\"cyc\":") - 1u), "},\"mime_type\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"sse_format\":{\"cyc\":") - 1u),
             "},\"sse_format\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"webdav_ms_entry\":{\"cyc\":") - 1u),
             "},\"webdav_ms_entry\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"coap_process\":{\"cyc\":") - 1u),
             "},\"coap_process\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"snmp_process\":{\"cyc\":") - 1u),
             "},\"snmp_process\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"opcua_handshake\":{\"cyc\":") - 1u),
             "},\"opcua_handshake\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"modbus_process\":{\"cyc\":") - 1u),
             "},\"modbus_process\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"ws_inflate\":{\"cyc\":") - 1u),
             "},\"ws_inflate\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"mqtt_publish\":{\"cyc\":") - 1u),
             "},\"mqtt_publish\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"resp_parse\":{\"cyc\":") - 1u),
             "},\"resp_parse\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"ftp_parse_reply\":{\"cyc\":") - 1u),
             "},\"ftp_parse_reply\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"smtp_run\":{\"cyc\":") - 1u), "},\"smtp_run\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"syslog_format\":{\"cyc\":") - 1u),
             "},\"syslog_format\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"ntp_build_response\":{\"cyc\":") - 1u),
             "},\"ntp_build_response\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"dns_build_response\":{\"cyc\":") - 1u),
             "},\"dns_build_response\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"nats_parse\":{\"cyc\":") - 1u),
             "},\"nats_parse\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"stomp_parse_frame\":{\"cyc\":") - 1u),
             "},\"stomp_parse_frame\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"statsd_format\":{\"cyc\":") - 1u),
             "},\"statsd_format\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"nts_ke_parse\":{\"cyc\":") - 1u),
             "},\"nts_ke_parse\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"dnp3_parse_frame\":{\"cyc\":") - 1u),
             "},\"dnp3_parse_frame\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"bacnet_npdu_parse\":{\"cyc\":") - 1u),
             "},\"bacnet_npdu_parse\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"s7_parse_header\":{\"cyc\":") - 1u),
             "},\"s7_parse_header\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"iec104_parse\":{\"cyc\":") - 1u),
             "},\"iec104_parse\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("},\"jwt_verify_hs256\":{\"cyc\":") - 1u),
             "},\"jwt_verify_hs256\":{\"cyc\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ns\":") - 1u), ",\"ns\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}}") - 1u), "}}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)(mhz)),       MMGR_VI64((embed_i64)(N)),
                                    MMGR_VU64((embed_u64)(hexenc)),    MMGR_VU64((embed_u64)(hexenc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(hexdec)),    MMGR_VU64((embed_u64)(hexdec * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(b64dec)),    MMGR_VU64((embed_u64)(b64dec * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(mimecyc)),   MMGR_VU64((embed_u64)(mimecyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(ssecyc)),    MMGR_VU64((embed_u64)(ssecyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(davcyc)),    MMGR_VU64((embed_u64)(davcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(coapcyc)),   MMGR_VU64((embed_u64)(coapcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(snmpcyc)),   MMGR_VU64((embed_u64)(snmpcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(opcuacyc)),  MMGR_VU64((embed_u64)(opcuacyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(modbuscyc)), MMGR_VU64((embed_u64)(modbuscyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(inflcyc)),   MMGR_VU64((embed_u64)(inflcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(mqttcyc)),   MMGR_VU64((embed_u64)(mqttcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(rediscyc)),  MMGR_VU64((embed_u64)(rediscyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(ftpcyc)),    MMGR_VU64((embed_u64)(ftpcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(smtpcyc)),   MMGR_VU64((embed_u64)(smtpcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(syslogcyc)), MMGR_VU64((embed_u64)(syslogcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(ntpcyc)),    MMGR_VU64((embed_u64)(ntpcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(dnscyc)),    MMGR_VU64((embed_u64)(dnscyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(natscyc)),   MMGR_VU64((embed_u64)(natscyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(stompcyc)),  MMGR_VU64((embed_u64)(stompcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(statsdcyc)), MMGR_VU64((embed_u64)(statsdcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(ntscyc)),    MMGR_VU64((embed_u64)(ntscyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(dnp3cyc)),   MMGR_VU64((embed_u64)(dnp3cyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(bacnetcyc)), MMGR_VU64((embed_u64)(bacnetcyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(s7cyc)),     MMGR_VU64((embed_u64)(s7cyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(iec104cyc)), MMGR_VU64((embed_u64)(iec104cyc * 1000 / mhz)),
                                    MMGR_VU64((embed_u64)(jwtcyc)),    MMGR_VU64((embed_u64)(jwtcyc * 1000 / mhz))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 56u);
    }());
    server.send(id, 200, "application/json", b);
}

static void ws_open(embed_u8)
{
}
static void ws_msg(embed_u8)
{
}
static void ws_close_cb(embed_u8)
{
}
// Push an initial event burst on subscribe. Thus the interop peer (test/servers/peers/sse_peer.py) has real event
// records to parse (event/id/data frames). The exhaustion attack also has a live stream to hold. Covers the three field
// shapes: named+id+data, data-only, and named+id+data.
static void sse_open(embed_u8 sse_id)
{
    server.sse_send(sse_id, "connected", "welcome", "1");
    server.sse_send(sse_id, "hello world", nullptr, "2");
    server.sse_send(sse_id, "42", "tick", "3");
}

// CoAP resources (RFC 7252) on UDP/5683 - a live interop + attack surface for pc_pentest.py.
static void coap_info(const CoapRequest *, CoapResponse *resp)
{
    int n = ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"uptime_ms\":") - 1u), "{\"uptime_ms\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"free_heap\":") - 1u), ",\"free_heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)millis())),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)resp->payload),
                               .cap = (embed_word)(resp->payload_cap), .spec = spec, .vals = values, .nvals = 2u);
    }());
    resp->payload_len = (n < 0) ? 0 : (embed_word)n;
    resp->content_format = CoapContentFormat::COAP_CF_JSON;
    resp->code = (embed_u8)CoapResponseCode::COAP_RSP_CONTENT;
}

static void coap_hello(const CoapRequest *, CoapResponse *resp)
{
    static const char msg[] = "hello from the pc-s3 rig";
    embed_word n = EMBED_SIZEOF(msg) - 1;
    if (n > resp->payload_cap)
    {
        n = resp->payload_cap;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (resp->payload), .src = (msg), .bytes = (n));
    resp->payload_len = n;
    resp->content_format = CoapContentFormat::COAP_CF_TEXT;
    resp->code = (embed_u8)CoapResponseCode::COAP_RSP_CONTENT;
}

// POST/PUT /echo: echo the request payload back (a bounded write surface for block-wise + fuzz attacks).
static void coap_echo(const CoapRequest *req, CoapResponse *resp)
{
    embed_word n = req->payload_len;
    if (n > resp->payload_cap)
    {
        n = resp->payload_cap;
    }
    if (n && req->payload)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (resp->payload), .src = (req->payload), .bytes = (n));
    }
    resp->payload_len = n;
    resp->content_format = CoapContentFormat::COAP_CF_OCTET;
    resp->code = (embed_u8)CoapResponseCode::COAP_RSP_CHANGED;
}

// SNMP private object: free heap as a Gauge32 (a dynamic read for snmpget/snmpwalk + the attacks).
static const embed_u32 OID_FREE_HEAP[] = {1, 3, 6, 1, 4, 1, 49374, 10, 0};
static bool snmp_free_heap(SnmpValue *out)
{
    out->type = (embed_u8)SnmpTag::SNMP_GAUGE32;
    out->uval = (embed_u32)ESP.getFreeHeap();
    return true;
}

// OPC UA (TCP/4840) resolvers: a tiny ns=1 address space (uptime/heap/temp/setpoint), and a Browse of the Objects
// folder. For the attacks, it gives a live handshake + SecureChannel + Session + Read/Browse surface.
static embed_u32 opcua_setpoint = 100;
static bool opcua_read(embed_u16 ns, embed_u32 id, embed_u32 attribute, OpcUaVariant *out)
{
    if (ns != 1 || attribute != OPCUA_ATTR_VALUE)
    {
        return false;
    }
    switch (id)
    {
    case 1:
        out->type = OpcUaVariantType::OPCUA_VAR_UINT32;
        out->u32 = millis() / 1000;
        return true;
    case 2:
        out->type = OpcUaVariantType::OPCUA_VAR_UINT32;
        out->u32 = ESP.getFreeHeap();
        return true;
    case 3:
        out->type = OpcUaVariantType::OPCUA_VAR_DOUBLE;
        out->f64 = 23.5;
        return true;
    case 10:
        out->type = OpcUaVariantType::OPCUA_VAR_UINT32;
        out->u32 = opcua_setpoint;
        return true;
    default:
        return false;
    }
}
static embed_u32 opcua_write(embed_u16 ns, embed_u32 id, embed_u32 attribute, const OpcUaVariant *value)
{
    if (ns == 1 && id == 10 && attribute == OPCUA_ATTR_VALUE && value->type == OpcUaVariantType::OPCUA_VAR_UINT32)
    {
        opcua_setpoint = value->u32;
        return 0;
    }
    return (ns == 1 && id == 10) ? OPCUA_STATUS_BAD_NOT_WRITABLE : OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;
}
static embed_i32 opcua_browse(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window)
{
    if (ns != 0 || id != 85) // Objects folder
    {
        return -1;
    }
    static const char *names[3] = {"Uptime", "FreeHeap", "Temperature"};
    for (embed_u32 i = 0; i < 3; i++)
    {
        OpcUaReference *out = protocore_opcua_browse_entry(window, i);
        if (!out)
        {
            continue;
        }
        out->ref_type_id = OPCUA_REFTYPE_ORGANIZES;
        out->is_forward = true;
        out->target_ns = 1;
        out->target_id = i + 1;
        out->browse_name_ns = 1;
        out->browse_name = names[i];
        out->display_name = names[i];
        out->node_class = OPCUA_NODECLASS_VARIABLE;
        out->type_def_id = OPCUA_TYPEDEF_BASE_DATA_VARIABLE;
    }
    return 3;
}

// MQTT device-as-client probe: connect OUT to the broker named in the query (?host=&port=), subscribe +
// publish, then pump mqtt_loop() to receive whatever the broker sends. This drives the CLIENT parser
// (mqtt_parse_connack/publish/suback) against a broker run by pc_pentest.py - possibly a malicious one.
// mqtt_connect blocks up to 8 s (bounded). The whole probe returns to keep the server responsive.
static volatile int g_mqtt_rx = 0;
static void mqtt_msg_cb(const char *, const embed_u8 *, embed_word)
{
    g_mqtt_rx++;
}
static void h_mqtt_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }

    g_mqtt_rx = 0;
    mqtt_on_message(mqtt_msg_cb);
    MqttConnectOpts opts = {};
    opts.client_id = "pc-rig";
    opts.keepalive_s = 10;
    opts.clean_session = true;
    bool conn = mqtt_connect(host, port, false, &opts);
    bool sub = false, pub = false;
    if (conn)
    {
        sub = mqtt_subscribe("pc/rig/#", 0);
        pub = mqtt_publish("pc/rig/up", (const embed_u8 *)"1", 1, 0, false);
        for (int i = 0; i < 40 && mqtt_loop(); i++)
        {
            delay(2); // pump inbound (the broker's malformed packets) through the client parser
        }
        mqtt_disconnect();
    }
    char b[112];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"connected\":") - 1u), "{\"connected\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"sub\":") - 1u), ",\"sub\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"pub\":") - 1u), ",\"pub\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"rx\":") - 1u), ",\"rx\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(conn)), MMGR_VI64((embed_i64)(sub)),
                                    MMGR_VI64((embed_i64)(pub)), MMGR_VI64((embed_i64)(g_mqtt_rx)),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 5u);
    }());
    server.send(id, 200, "application/json", b);
}

#if PROTOCORE_ENABLE_SPARKPLUG
// Sparkplug B device-as-client. Connect to an MQTT broker (?host=&port=). Build an NBIRTH payload (the Tahu Payload
// protobuf) with a float / uint32 / string metric. Publish it to spBv1.0/<group>/NBIRTH/<node>. A real Sparkplug
// subscriber decodes + verifies the payload (interop). group/node have defaults, and a caller can override them.
static void h_sparkplug_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }
    const char *group = http_get_query(r, "group");
    if (!group)
    {
        group = "pc";
    }
    const char *node = http_get_query(r, "node");
    if (!node)
    {
        node = "rig";
    }

    SpbMetric m[3] = {};
    m[0].name = "Node Control/Temperature";
    m[0].datatype = SPB_DT_FLOAT;
    m[0].kind = SpbMetricKind::SPB_M_FLOAT;
    m[0].float_value = 23.5f;
    m[1].name = "Node Control/Uptime";
    m[1].datatype = SPB_DT_UINT32;
    m[1].kind = SpbMetricKind::SPB_M_INT;
    m[1].int_value = (embed_u32)(millis() / 1000);
    m[2].name = "Node Control/Firmware";
    m[2].datatype = SPB_DT_STRING;
    m[2].kind = SpbMetricKind::SPB_M_STRING;
    m[2].string_value = "pc-rig";

    static embed_u8 payload[256];
    embed_word plen = spb_build_payload(payload, EMBED_SIZEOF(payload), (embed_u64)millis(), 0 /*seq*/, m, 3);
    char topic[96];
    spb_build_topic(topic, EMBED_SIZEOF(topic), group, "NBIRTH", node, nullptr);

    MqttConnectOpts opts = {};
    opts.client_id = "pc-rig-spb";
    opts.keepalive_s = 10;
    opts.clean_session = true;
    bool conn = mqtt_connect(host, port, false, &opts);
    bool pub = false;
    if (conn)
    {
        pub = plen && mqtt_publish(topic, payload, plen, 0, false);
        for (int i = 0; i < 20 && mqtt_loop(); i++)
        {
            delay(2);
        }
        mqtt_disconnect();
    }
    char b[208];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"connected\":") - 1u), "{\"connected\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"published\":") - 1u), ",\"published\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"topic\":\"") - 1u), ",\"topic\":\""},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"len\":") - 1u), "\",\"len\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"metrics\":3,\"heap\":") - 1u), ",\"metrics\":3,\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(conn)), MMGR_VI64((embed_i64)(pub)),
                                    MMGR_VSTR((const char *)(topic)), MMGR_VU64((embed_u64)((unsigned)plen)),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 5u);
    }());
    server.send(id, 200, "application/json", b);
}
#endif

// MTConnect (ANSI/MTC1.4) agent: a read-only HTTP agent that answers probe/current/sample with XML. The device model
// and a ring sample buffer are static (zero heap). The from/count on /sample are the attack surface. The query must
// have a bound, and must never read past the ring.
static protocore_mtc_sample_buffer g_mtc;
static const embed_u64 g_mtc_instance = 1;

static void mtc_seed()
{
    protocore_mtc_sample_buffer_init(&g_mtc, 1);
    protocore_mtc_sample_buffer_add(&g_mtc, protocore_mtc_category::PROTOCORE_MTC_EVENT, "Availability", "avail",
                                    "2026-07-11T10:00:00Z", "AVAILABLE");
    protocore_mtc_sample_buffer_add(&g_mtc, protocore_mtc_category::PROTOCORE_MTC_SAMPLE, "Position", "xpos",
                                    "2026-07-11T10:00:01Z", "12.5");
    protocore_mtc_sample_buffer_add(&g_mtc, protocore_mtc_category::PROTOCORE_MTC_EVENT, "Execution", "exec",
                                    "2026-07-11T10:00:02Z", "ACTIVE");
    protocore_mtc_sample_buffer_add(&g_mtc, protocore_mtc_category::PROTOCORE_MTC_SAMPLE, "Position", "xpos",
                                    "2026-07-11T10:00:03Z", "13.0");
}

static embed_u64 mtc_parse_u64(const char *p)
{
    embed_u64 v = 0;
    for (; p && *p >= '0' && *p <= '9'; p++)
    {
        v = v * 10 + (embed_u64)(*p - '0');
    }
    return v;
}

static void h_mtc_probe(embed_u8 id, HttpReq *)
{
    static char buf[4096];
    protocore_mtc_streams s;
    protocore_mtc_devices_begin(&s, buf, EMBED_SIZEOF(buf), g_mtc_instance, "dev1", "pc-rig", "pc-rig-uuid");
    protocore_mtc_devices_add_item(&s, protocore_mtc_category::PROTOCORE_MTC_EVENT, "avail", "Availability", nullptr,
                                   nullptr);
    protocore_mtc_devices_add_item(&s, protocore_mtc_category::PROTOCORE_MTC_SAMPLE, "xpos", "Position", "Xpos",
                                   "MILLIMETER");
    protocore_mtc_devices_add_item(&s, protocore_mtc_category::PROTOCORE_MTC_EVENT, "exec", "Execution", nullptr,
                                   nullptr);
    protocore_mtc_devices_end(&s);
    server.send(id, s.ok ? 200 : 500, "application/xml", buf);
}

static void h_mtc_current(embed_u8 id, HttpReq *)
{
    static char buf[4096];
    protocore_mtc_streams s;
    protocore_mtc_streams_begin(&s, buf, EMBED_SIZEOF(buf), g_mtc_instance, g_mtc.next_seq, "pc-rig");
    protocore_mtc_streams_add(&s, protocore_mtc_category::PROTOCORE_MTC_EVENT, "Availability", "avail",
                              g_mtc.next_seq - 3, "2026-07-11T10:00:00Z", "AVAILABLE");
    protocore_mtc_streams_add(&s, protocore_mtc_category::PROTOCORE_MTC_SAMPLE, "Position", "xpos", g_mtc.next_seq - 1,
                              "2026-07-11T10:00:03Z", "13.0");
    protocore_mtc_streams_end(&s);
    server.send(id, s.ok ? 200 : 500, "application/xml", buf);
}

static void h_mtc_sample(embed_u8 id, HttpReq *r)
{
    const char *froms = http_get_query(r, "from");
    const char *counts = http_get_query(r, "count");
    embed_u64 from = froms ? mtc_parse_u64(froms) : g_mtc.first_seq;
    embed_u32 count = counts ? (embed_u32)mtc_parse_u64(counts) : 100;
    static char buf[4096];
    embed_word n = protocore_mtc_sample_query(&g_mtc, buf, EMBED_SIZEOF(buf), g_mtc_instance, "pc-rig", from, count);
    if (n == 0)
    {
        static char eb[512];
        embed_word en =
            protocore_mtc_error(g_mtc_instance, "OUT_OF_RANGE", "sample window did not fit", eb, EMBED_SIZEOF(eb));
        server.send(id, 400, "application/xml", en ? eb : "<MTConnectError/>");
        return;
    }
    server.send(id, 200, "application/xml", buf);
}

// Redis RESP parser fuzz surface. POST a raw RESP reply. The device runs resp_parse over it, as a Redis client decodes
// the reply of an untrusted server. It reports the count of decoded values, and if the parse stayed in its bound. The
// parser must never read past the end, or loop, on malformed input.
static void h_redis_parse(embed_u8 id, HttpReq *r)
{
    const embed_u8 *body = r->body;
    embed_word blen = r->body_len;
    int values = 0;
    bool clean = true;
    embed_word off = 0;
    while (off < blen && values < 2000)
    {
        RespReply rep;
        embed_word used = 0;
        if (!resp_parse(body + off, blen - off, &rep, &used) || used == 0)
        {
            clean = (off == blen); // a clean end is acceptable; a stop in the middle of the buffer is a rejected value
            break;
        }
        off += used;
        values++;
    }
    char b[112];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"values\":") - 1u), "{\"values\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"consumed\":") - 1u), ",\"consumed\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"len\":") - 1u), ",\"len\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"clean\":") - 1u), ",\"clean\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(values)), MMGR_VU64((embed_u64)((unsigned)off)),
                                    MMGR_VU64((embed_u64)((unsigned)blen)), MMGR_VI64((embed_i64)(clean ? 1 : 0)),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 5u);
    }());
    server.send(id, 200, "application/json", b);
}

// DNP3 (IEEE 1815) data-link parser fuzz surface. POST a raw frame. The device runs dnp3_parse_frame over it. That call
// validates the CRCs and removes the block format. It reports if the parse passed, and the count of user data bytes.
//
// The parser must reject a bad start word / LEN / header or block CRC / truncation. It must not read past the end, or
// loop.
static void h_dnp3_parse(embed_u8 id, HttpReq *r)
{
    Dnp3Frame f;
    static embed_u8 out[300];
    embed_word ul = 0;
    bool ok = dnp3_parse_frame(r->body, r->body_len, &f, out, EMBED_SIZEOF(out), &ul);
    char b[128];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"parsed\":") - 1u), "{\"parsed\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"user_len\":") - 1u), ",\"user_len\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"len\":") - 1u), ",\"len\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(ok ? 1 : 0)), MMGR_VU64((embed_u64)((unsigned)ul)),
                                    MMGR_VU64((embed_u64)((unsigned)r->body_len)),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 4u);
    }());
    server.send(id, 200, "application/json", b);
}

// BACnet/IP parser fuzz surface. POST a raw BVLC datagram. The device runs bvlc_parse, then npdu_parse (ASHRAE 135
// Annex J + Clause 6), over it. It reports what it validated and sliced. The parsers must reject a bad type/version, a
// length lie, or truncated address fields. They must not read past the end (BACnet has no CRC).
static void h_bacnet_parse(embed_u8 id, HttpReq *r)
{
    embed_u8 func = 0;
    const embed_u8 *np = nullptr;
    embed_word nl = 0;
    bool bvlc = bvlc_parse(r->body, r->body_len, &func, &np, &nl);
    NpduInfo info;
    bool npdu = bvlc && npdu_parse(np, nl, &info);
    char b[128];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"bvlc\":") - 1u), "{\"bvlc\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"npdu\":") - 1u), ",\"npdu\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"apdu_len\":") - 1u), ",\"apdu_len\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"len\":") - 1u), ",\"len\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(bvlc ? 1 : 0)), MMGR_VI64((embed_i64)(npdu ? 1 : 0)),
                                    MMGR_VU64((embed_u64)(npdu ? (unsigned)info.apdu_len : 0)),
                                    MMGR_VU64((embed_u64)((unsigned)r->body_len)),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 5u);
    }());
    server.send(id, 200, "application/json", b);
}

// S7comm (Siemens S7) parser fuzz surface. POST a raw S7 PDU. The device runs s7_parse_header over it, and reports what
// it validated. The parser must reject a bad protocol id / ROSCTR, a param/data length lie, or a truncated header (also
// the 12-octet Ack_Data form). It must not read past the end.
static void h_s7_parse(embed_u8 id, HttpReq *r)
{
    S7Header h;
    bool ok = s7_parse_header(r->body, r->body_len, &h);
    char b[128];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"parsed\":") - 1u), "{\"parsed\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"header_len\":") - 1u), ",\"header_len\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"rosctr\":") - 1u), ",\"rosctr\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"len\":") - 1u), ",\"len\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {
            MMGR_VI64((embed_i64)(ok ? 1 : 0)), MMGR_VU64((embed_u64)(ok ? (unsigned)h.header_len : 0)),
            MMGR_VU64((embed_u64)(ok ? (unsigned)h.rosctr : 0)), MMGR_VU64((embed_u64)((unsigned)r->body_len)),
            MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 5u);
    }());
    server.send(id, 200, "application/json", b);
}

// IEC 60870-5-104 (SCADA telecontrol over TCP) parser fuzz surface. POST a raw APDU. The device runs iec104_parse over
// it. On an I-frame, it also runs iec_asdu_parse_header over the sliced ASDU. The parser must reject a bad start octet
// (!= 0x68), a length lie, a truncated APCI, or bad I/S/U control bits. It must not read past the end.
static void h_iec104_parse(embed_u8 id, HttpReq *r)
{
    Iec104Apci a;
    embed_word used = 0;
    bool ok = iec104_parse(r->body, r->body_len, &a, &used);
    IecAsduHeader h;
    embed_word hused = 0;
    bool asdu =
        ok && a.format == Iec104Format::IEC104_I && a.asdu && iec_asdu_parse_header(a.asdu, a.asdu_len, &h, &hused);
    char b[160];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"parsed\":") - 1u), "{\"parsed\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"format\":") - 1u), ",\"format\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"asdu\":") - 1u), ",\"asdu\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"type\":") - 1u), ",\"type\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"len\":") - 1u), ",\"len\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(ok ? 1 : 0)),
                                    MMGR_VU64((embed_u64)(ok ? (unsigned)a.format : 0)),
                                    MMGR_VI64((embed_i64)(asdu ? 1 : 0)),
                                    MMGR_VU64((embed_u64)(asdu ? (unsigned)h.type_id : 0)),
                                    MMGR_VU64((embed_u64)((unsigned)r->body_len)),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 6u);
    }());
    server.send(id, 200, "application/json", b);
}

#if PROTOCORE_ENABLE_GRAPHQL
// GraphQL leaf resolver for the interop rig: a few device scalars, and a `sensor` path with an argument. Thus the peer
// can prove that arguments get to the leaf resolver. device.uptime/heap are live. sensor.value = id*10+1 encodes the
// `id` argument. Thus the peer can assert that it went through (`sensor(id: 2) { value }` -> 21).
static bool rig_gql_resolver(const char *path, const protocore_gql_args *args, protocore_gql_value *out)
{
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("device.name"),
                      .ci = EMBED_FALSE)))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_STR;
        out->s = "esp32-pc";
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("device.uptime"),
                      .ci = EMBED_FALSE)))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = (long long)(millis() / 1000);
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("device.heap"),
                      .ci = EMBED_FALSE)))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = (long long)ESP.getFreeHeap();
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("device.online"),
                      .ci = EMBED_FALSE)))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_BOOL;
        out->b = true;
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("sensor.id"),
                      .ci = EMBED_FALSE)))
    {
        long long sid = 0;
        protocore_gql_arg_int(args, "id", &sid);
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = sid;
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("sensor.value"),
                      .ci = EMBED_FALSE)))
    {
        long long sid = 0;
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = protocore_gql_arg_int(args, "id", &sid) ? sid * 10 + 1 : -1;
        return true;
    }
    return false; // unknown leaf -> JSON null
}

// POST /graphql: run the query body through the engine and return the {"data":...} / {"errors":...} JSON.
// The device-as-GraphQL-server interop surface: the peer picks the field shape, the response must mirror it.
static void h_graphql(embed_u8 id, HttpReq *r)
{
    static char out[512];
    out[0] = 0;
    protocore_gql_result rc =
        protocore_graphql_execute((const char *)r->body, r->body_len, rig_gql_resolver, out, EMBED_SIZEOF(out));
    server.send(id, rc == protocore_gql_result::PROTOCORE_GQL_OK ? 200 : 400, "application/json",
                out[0] ? out : "{\"errors\":[{\"message\":\"overflow\"}]}");
}
#endif

#if PROTOCORE_ENABLE_GRPC_WEB && PROTOCORE_ENABLE_PROTOBUF
// gRPC-web "Greeter/SayHello" echo: the request is one gRPC-web message frame ([flags][len BE32][body]) whose
// body is a HelloRequest protobuf { name = field 1, string }. Reply with a HelloReply { message = field 1 } =
// "hello, <name>" as a gRPC-web message frame followed by a trailers frame (grpc-status: 0). Exercises the
// grpcweb framing + protobuf codec + the binary (length-aware) send. Media type application/grpc-web+proto.
static void h_grpc(embed_u8 id, HttpReq *r)
{
    char name[64] = {0};
    GrpcWebFrame req;
    embed_word consumed = 0;
    if (grpcweb_parse(r->body, r->body_len, &req, &consumed) && !req.trailer && !req.compressed)
    {
        embed_word pos = 0;
        PbField f;
        while (pb_read_field(req.body, req.body_len, &pos, &f))
        {
            if (f.field_number == 1 && f.wire_type == 2) // HelloRequest.name (string)
            {
                embed_word n = f.len < EMBED_SIZEOF(name) - 1 ? f.len : EMBED_SIZEOF(name) - 1;
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (name), .src = (f.data), .bytes = (n));
                name[n] = 0;
            }
        }
    }
    if (!name[0])
    {
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .src = ("world"), .cap = MMGR_CARCER_MAX, .dst = (name));
    }

    char msg[96];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("hello, ") - 1u), "hello, "}, MMGR_STR, MMGR_END};
        const mmgr_fval values[] = {MMGR_VSTR((const char *)(name))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(msg), .cap = (embed_word)(EMBED_SIZEOF(msg)),
                               .spec = spec, .vals = values, .nvals = 1u);
    }());
    embed_u8 pbbody[128];
    PbWriter w;
    pb_writer_init(&w, pbbody, EMBED_SIZEOF(pbbody));
    pb_string(&w, 1, msg); // HelloReply.message
    embed_word blen = pb_writer_finish(&w);

    static embed_u8 out[256];
    embed_word off = grpcweb_frame_message(out, EMBED_SIZEOF(out), pbbody, blen, false);
    off += grpcweb_frame_trailer(out + off, EMBED_SIZEOF(out) - off, 0, nullptr); // grpc-status: 0 trailer
    server.send(id, 200, "application/grpc-web+proto", out, off);
}
#endif

// Redis device-as-client probe. Connect OUT to a Redis server (?host=&port=) with the shared outbound client transport
// (protocore_client_*). Run PING / SET / GET with the RESP codec, and report. Drives the full client round trip against
// a real redis-server (interop). When the server is malicious, it drives the reply parser, as the MQTT harness does.
static void h_redis_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }

    int cid = protocore_client_open(host, port, 4000);
    if (cid < 0)
    {
        server.send(id, 200, "application/json", "{\"connected\":0}");
        return;
    }

    static embed_u8 rx[512];
    embed_word rxlen = 0;
    auto read_reply = [&](RespReply *out) -> bool {
        embed_u32 t0 = millis();
        while (millis() - t0 < 2000)
        {
            embed_word used = 0;
            if (rxlen && resp_parse(rx, rxlen, out, &used) && used)
            {
                EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (rx), .src = (rx + used), .bytes = (rxlen - used));
                rxlen -= used;
                return true;
            }
            embed_word got = protocore_client_read(cid, rx + rxlen, EMBED_SIZEOF(rx) - rxlen);
            rxlen += got;
            if (got == 0)
            {
                delay(5);
            }
        }
        return false;
    };
    auto send_cmd = [&](const char *const *args, embed_word argc) -> bool {
        char cmd[256];
        embed_word n = resp_encode_command(cmd, EMBED_SIZEOF(cmd), args, nullptr, argc);
        return n > 0 && protocore_client_send(cid, cmd, n);
    };

    RespReply rep;
    const char *ping[] = {"PING"};
    bool pong = send_cmd(ping, 1) && read_reply(&rep) && rep.type == RespType::RESP_SIMPLE;
    const char *setc[] = {"SET", "pc:rig", "hello"};
    bool setok = send_cmd(setc, 3) && read_reply(&rep) && rep.type == RespType::RESP_SIMPLE;
    const char *getc[] = {"GET", "pc:rig"};
    bool getok = send_cmd(getc, 2) && read_reply(&rep) && rep.type == RespType::RESP_BULK && rep.str_len == 5;
    protocore_client_close(cid);

    char b[128];
    ([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u,
                                           (embed_u16)(EMBED_SIZEOF("{\"connected\":1,\"ping\":") - 1u),
                                           "{\"connected\":1,\"ping\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"set\":") - 1u), ",\"set\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"get\":") - 1u), ",\"get\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
                                          MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(pong)), MMGR_VI64((embed_i64)(setok)),
                                    MMGR_VI64((embed_i64)(getok)), MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 4u);
    }());
    server.send(id, 200, "application/json", b);
}

// FTP device-as-client probe. Connect OUT to an FTP server (?host=&port=&user=&pass=) over the shared outbound client
// transport (protocore_client_*). Run a passive-mode STOR round trip with the ftp.h wire codec, and report. The steps
// are USER/PASS -> TYPE I -> PASV -> data connect -> STOR -> data EOF -> 226 -> SIZE.
//
// Drives the full control+data client dialog against a real FTP server (interop). When the server is malicious, it
// tests the reply / PASV parsers. That is the malicious-FTP-server harness, as with the MQTT/Redis probes.
static const char FTP_UPLOAD[] = "pc-ftp-rig-upload\n"; // 21 bytes; the peer verifies this landed
static void h_ftp_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    const char *user = http_get_query(r, "user");
    const char *pass = http_get_query(r, "pass");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    if (!user)
    {
        user = "anonymous";
    }
    if (!pass)
    {
        pass = "pc@rig";
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }

    int cc = protocore_client_open(host, port, 4000);
    if (cc < 0)
    {
        server.send(id, 200, "application/json", "{\"connected\":0}");
        return;
    }

    static char rx[512];
    embed_word rxlen = 0;
    // Read one complete control-channel reply (single- or multi-line) with a 3s deadline; keep any
    // pipelined bytes for the next call. Returns the 3-digit code (0 on timeout / malformed head).
    auto read_reply = [&]() -> int {
        embed_u32 t0 = millis();
        while (millis() - t0 < 3000)
        {
            int code = 0;
            embed_word used = 0;
            if (rxlen && ftp_parse_reply(rx, rxlen, &code, &used) && used)
            {
                EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (rx), .src = (rx + used), .bytes = (rxlen - used));
                rxlen -= used;
                return code;
            }
            embed_word got = protocore_client_read(cc, (embed_u8 *)rx + rxlen, EMBED_SIZEOF(rx) - rxlen);
            rxlen += got;
            if (got == 0)
            {
                delay(5);
            }
        }
        return 0;
    };
    auto send_cmd = [&](const char *verb, const char *arg) -> bool {
        char cmd[128];
        embed_word n = ftp_build_command(cmd, EMBED_SIZEOF(cmd), verb, arg);
        return n > 0 && protocore_client_send(cc, cmd, n);
    };

    int greet = read_reply();                                                   // 220 service ready
    bool userok = send_cmd("USER", user) && ftp_reply_class(read_reply()) <= 3; // 331 need pass / 230 logged in
    bool passok = send_cmd("PASS", pass) && ftp_reply_ok(read_reply());         // 230 logged in
    bool typeok = send_cmd("TYPE", "I") && ftp_reply_ok(read_reply());          // 200 binary mode

    // Passive mode: parse the 227 (h1,h2,h3,h4,p1,p2) data address, then connect the data channel.
    embed_u8 dip[4] = {0, 0, 0, 0};
    embed_u16 dport = 0;
    bool pasvok = false;
    if (send_cmd("PASV", nullptr))
    {
        // Inline read, and not read_reply. Thus the code can capture the 227 line for the (h1..p2) tuple parse.
        char line[160];
        embed_u32 t0 = millis();
        embed_word ll = 0;
        while (millis() - t0 < 3000 && ll == 0)
        {
            int code = 0;
            embed_word used = 0;
            if (rxlen && ftp_parse_reply(rx, rxlen, &code, &used) && used)
            {
                ll = used < EMBED_SIZEOF(line) ? used : EMBED_SIZEOF(line) - 1;
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (line), .src = (rx), .bytes = (ll));
                line[ll] = 0;
                EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (rx), .src = (rx + used), .bytes = (rxlen - used));
                rxlen -= used;
                pasvok = (code == 227) && ftp_parse_pasv(line, ll, dip, &dport);
                break;
            }
            embed_word got = protocore_client_read(cc, (embed_u8 *)rx + rxlen, EMBED_SIZEOF(rx) - rxlen);
            rxlen += got;
            if (got == 0)
            {
                delay(5);
            }
        }
    }

    bool storok = false;
    int sent = 0;
    if (pasvok)
    {
        char dipstr[16];
        ([&]() -> int {
            static const mmgr_field spec[] = {MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."},
                                              MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."},
                                              MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."},
                                              MMGR_U64, MMGR_END};
            const mmgr_fval values[] = {MMGR_VU64((embed_u64)(dip[0])), MMGR_VU64((embed_u64)(dip[1])),
                                        MMGR_VU64((embed_u64)(dip[2])), MMGR_VU64((embed_u64)(dip[3]))};
            return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(dipstr),
                                   .cap = (embed_word)(EMBED_SIZEOF(dipstr)), .spec = spec, .vals = values,
                                   .nvals = 4u);
        }());
        int dc = protocore_client_open(dipstr, dport, 4000);
        if (dc >= 0)
        {
            bool stor = send_cmd("STOR", "protocore_rig.txt") && ftp_reply_class(read_reply()) == 1; // 150 opening
            if (stor && protocore_client_send(dc, FTP_UPLOAD, EMBED_SIZEOF(FTP_UPLOAD) - 1))
            {
                sent = (int)(EMBED_SIZEOF(FTP_UPLOAD) - 1);
            }
            protocore_client_close(dc);                  // EOF on the data channel -> server finalizes the transfer
            storok = stor && ftp_reply_ok(read_reply()); // 226 transfer complete
        }
    }

    // SIZE (RFC 3659) is an independent server-side existence check. A 213 for the file that we stored proves that the
    // STOR arrived. It is the same as the server-side GET-after-SET check of the redis probe.
    bool sizeok = send_cmd("SIZE", "protocore_rig.txt") && read_reply() == 213;
    send_cmd("QUIT", nullptr);
    read_reply();
    protocore_client_close(cc);

    char b[192];
    ([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u,
                                           (embed_u16)(EMBED_SIZEOF("{\"connected\":1,\"greet\":") - 1u),
                                           "{\"connected\":1,\"greet\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"user\":") - 1u), ",\"user\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"pass\":") - 1u), ",\"pass\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"type\":") - 1u), ",\"type\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"pasv\":") - 1u), ",\"pasv\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"stor\":") - 1u), ",\"stor\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"sent\":") - 1u), ",\"sent\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"size\":") - 1u), ",\"size\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
                                          MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(greet)),
                                    MMGR_VI64((embed_i64)(userok)),
                                    MMGR_VI64((embed_i64)(passok)),
                                    MMGR_VI64((embed_i64)(typeok)),
                                    MMGR_VI64((embed_i64)(pasvok)),
                                    MMGR_VI64((embed_i64)(storok)),
                                    MMGR_VI64((embed_i64)(sent)),
                                    MMGR_VI64((embed_i64)(sizeok)),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 9u);
    }());
    server.send(id, 200, "application/json", b);
}

// SMTP device-as-client probe. Send a plaintext alert email OUT to an SMTP server
// (?host=&port=&from=&to=[&user=&pass=&subject=]). It uses smtp_send() over the shared outbound client transport.
//
// Drives the full RFC 5321 dialogue against a real mail server (interop). The steps are
// banner/EHLO/[AUTH]/MAIL/RCPT/DATA/message/QUIT. When the server is malicious, it tests the reply parser, as the
// MQTT/Redis/FTP probes do. Returns the SmtpResult (0 = delivered; negative = a distinct failure code).
static void h_smtp_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    const char *from = http_get_query(r, "from");
    const char *to = http_get_query(r, "to");
    if (!host || !ports || !from || !to)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port+from+to required\"}");
        return;
    }
    const char *user = http_get_query(r, "user");
    const char *pass = http_get_query(r, "pass");
    const char *subject = http_get_query(r, "subject");
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }

    SmtpConfig cfg = {host, port, false, (user && user[0]) ? user : nullptr, pass, from, "pc-rig"};
    SmtpMessage msg = {to, subject ? subject : "pc rig alert",
                       "This is an automated alert from the pc-s3 rig.\nAll systems nominal.\n"};
    SmtpResult rc = smtp_send(&cfg, &msg);

    char b[96];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"result\":") - 1u), "{\"result\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"ok\":") - 1u), ",\"ok\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)((int)rc)),
                                    MMGR_VI64((embed_i64)(rc == SmtpResult::SMTP_OK ? 1 : 0)),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 3u);
    }());
    server.send(id, 200, "application/json", b);
}

// Percent-decode @p src into @p out (models an app that logs attacker-controlled bytes). Lets the syslog
// injection attack carry raw CR/LF/control bytes through a query param. Copies verbatim otherwise.
static void url_decode(const char *src, char *out, embed_word cap)
{
    embed_word o = 0;
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9')
        {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f')
        {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F')
        {
            return c - 'A' + 10;
        }
        return -1;
    };
    for (embed_word i = 0; src[i] && o + 1 < cap; i++)
    {
        if (src[i] == '%' && src[i + 1] && src[i + 2])
        {
            int hi = hex(src[i + 1]), lo = hex(src[i + 2]);
            if (hi >= 0 && lo >= 0)
            {
                out[o++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
        }
        out[o++] = (src[i] == '+') ? ' ' : src[i];
    }
    out[o] = '\0';
}

// Syslog device-as-client probe. Send one RFC 5424 log line OUT to a collector (?host=&port=&msg=&sev=) through the UDP
// syslog client. Drives syslog_init + syslog_log -> protocore_udp_sendto against a real collector (interop). With a
// percent-encoded msg, it tests the surface for forged log lines (embedded CR/LF/control).
static void h_syslog_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    const char *rawmsg = http_get_query(r, "msg");
    const char *sevs = http_get_query(r, "sev");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }
    embed_u8 sev = 6; // INFO
    if (sevs && sevs[0] >= '0' && sevs[0] <= '7')
    {
        sev = (embed_u8)(sevs[0] - '0');
    }

    static char msg[512]; // larger than PROTOCORE_SYSLOG_MSG_MAX so oversized inputs test the format bound
    url_decode(rawmsg ? rawmsg : "pc rig test message", msg, EMBED_SIZEOF(msg));

    syslog_init(host, port, "pc-rig", "rig-app");
    bool sent = syslog_log((SyslogSeverity)sev, msg);

    char b[96];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"sent\":") - 1u), "{\"sent\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"msglen\":") - 1u), ",\"msglen\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(sent ? 1 : 0)),
                                    MMGR_VU64((embed_u64)((unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg,
                                                                               .src = (msg), .cap = MMGR_CARCER_MAX))),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 3u);
    }());
    server.send(id, 200, "application/json", b);
}

// NATS device-as-client probe. Connect OUT to a NATS server (?host=&port=[&subject=]) over the shared outbound client
// transport. Run the pub/sub handshake with the nats.h codec, and report. The steps: read INFO -> CONNECT -> SUB -> PUB
// to our own subject -> read the routed MSG back.
//
// Drives the full client round trip against a real nats-server (interop). When the server is malicious, it drives the
// INFO/MSG parser, as the MQTT/FTP harnesses do.
static void h_nats_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    const char *subject = http_get_query(r, "subject");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    if (!subject || !subject[0])
    {
        subject = "pc.rig";
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }

    int cid = protocore_client_open(host, port, 4000);
    if (cid < 0)
    {
        server.send(id, 200, "application/json", "{\"connected\":0}");
        return;
    }

    static char rx[1024];
    embed_word rxlen = 0;
    // Read one complete inbound NATS message (control line + each MSG payload) with a deadline. Keep pipelined bytes.
    // Answers a server PING with PONG automatically. Thus the server does not drop the connection during the probe.
    auto read_msg = [&](NatsMsg *out) -> bool {
        embed_u32 t0 = millis();
        while (millis() - t0 < 3000)
        {
            embed_word used = 0;
            if (rxlen && nats_parse(rx, rxlen, out, &used) && used)
            {
                EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (rx), .src = (rx + used), .bytes = (rxlen - used));
                rxlen -= used;
                if (out->type == NatsMsgType::NATS_PING)
                {
                    char pg[8];
                    embed_word pn = nats_build_pong(pg, EMBED_SIZEOF(pg));
                    protocore_client_send(cid, pg, pn);
                    continue; // keep reading for the message we actually want
                }
                return true;
            }
            embed_word got = protocore_client_read(cid, (embed_u8 *)rx + rxlen, EMBED_SIZEOF(rx) - rxlen);
            rxlen += got;
            if (got == 0)
            {
                delay(5);
            }
        }
        return false;
    };

    char line[256];
    NatsMsg m;
    bool info = read_msg(&m) && m.type == NatsMsgType::NATS_INFO;
    embed_word n =
        nats_build_connect(line, EMBED_SIZEOF(line), "{\"verbose\":false,\"pedantic\":false,\"name\":\"pc-rig\"}");
    bool sent_connect = n > 0 && protocore_client_send(cid, line, n);
    n = nats_build_sub(line, EMBED_SIZEOF(line), subject, nullptr, "1");
    bool subd = n > 0 && protocore_client_send(cid, line, n);
    static const embed_u8 payload[] = "hello-from-pc-rig";
    n = nats_build_pub(line, EMBED_SIZEOF(line), subject, nullptr, payload, EMBED_SIZEOF(payload) - 1);
    bool pubd = n > 0 && protocore_client_send(cid, line, n);

    // The server routes our PUB back to our own SUB as a MSG; verify the payload round-trips.
    bool got_msg = read_msg(&m) && m.type == NatsMsgType::NATS_MSG;
    bool payload_ok = got_msg && m.payload_len == EMBED_SIZEOF(payload) - 1 &&
                      ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (m.payload), .other = (payload),
                                       .bytes = (EMBED_SIZEOF(payload) - 1))) == 0;
    protocore_client_close(cid);

    char b[160];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"connected\":1,\"info\":") - 1u),
             "{\"connected\":1,\"info\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"connect\":") - 1u), ",\"connect\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"sub\":") - 1u), ",\"sub\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"pub\":") - 1u), ",\"pub\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"msg\":") - 1u), ",\"msg\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {
            MMGR_VI64((embed_i64)(info)),       MMGR_VI64((embed_i64)(sent_connect && subd)),
            MMGR_VI64((embed_i64)(subd)),       MMGR_VI64((embed_i64)(pubd)),
            MMGR_VI64((embed_i64)(payload_ok)), MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 6u);
    }());
    server.send(id, 200, "application/json", b);
}

// STOMP device-as-client probe. Connect OUT to a STOMP broker (?host=&port=[&dest=]) over the shared client transport.
// Run the STOMP 1.2 handshake with the stomp.h codec, and report. The steps are CONNECT -> read CONNECTED -> SUBSCRIBE
// -> SEND to our own destination -> read the routed MESSAGE back.
//
// Drives the full frame round trip against a real broker (interop). When the broker is malicious, it drives the frame
// parser, as the NATS/MQTT harnesses do.
static void h_stomp_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    const char *dest = http_get_query(r, "dest");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    if (!dest || !dest[0])
    {
        dest = "/topic/pc";
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }

    int cid = protocore_client_open(host, port, 4000);
    if (cid < 0)
    {
        server.send(id, 200, "application/json", "{\"connected\":0}");
        return;
    }

    static char rx[1024];
    embed_word rxlen = 0;
    // Read the next complete STOMP frame with a deadline; keep any pipelined bytes for the next call.
    auto read_frame = [&](StompFrame *out) -> bool {
        embed_u32 t0 = millis();
        while (millis() - t0 < 3000)
        {
            embed_word used = 0;
            if (rxlen && stomp_parse_frame(rx, rxlen, out, &used) && used)
            {
                EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (rx), .src = (rx + used), .bytes = (rxlen - used));
                rxlen -= used;
                return true;
            }
            embed_word got = protocore_client_read(cid, (embed_u8 *)rx + rxlen, EMBED_SIZEOF(rx) - rxlen);
            rxlen += got;
            if (got == 0)
            {
                delay(5);
            }
        }
        return false;
    };
    auto send_frame = [&](const char *cmd, const char *const *k, const char *const *v, embed_word nh, const char *body,
                          embed_word blen) -> bool {
        char f[384];
        embed_word fn = stomp_build_frame(f, EMBED_SIZEOF(f), cmd, k, v, nh, body, blen);
        return fn > 0 && protocore_client_send(cid, f, fn); // fn includes the NUL at the end, which is on the wire
    };

    const char *ck[] = {"accept-version", "host", "heart-beat"};
    const char *cv[] = {"1.2,1.1,1.0", host, "0,0"};
    bool sent_connect = send_frame("CONNECT", ck, cv, 3, nullptr, 0);
    StompFrame fr;
    bool connected =
        sent_connect && read_frame(&fr) && fr.command_len == 9 &&
        ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (fr.command), .other = ("CONNECTED"), .bytes = (9))) == 0;

    const char *sk[] = {"destination", "id", "ack"};
    const char *sv[] = {dest, "0", "auto"};
    bool subd = send_frame("SUBSCRIBE", sk, sv, 3, nullptr, 0);

    static const char payload[] = "hello-from-pc-rig";
    const char *dk[] = {"destination", "content-length"};
    const char *dv[] = {dest, "20"};
    bool sent = send_frame("SEND", dk, dv, 2, payload, EMBED_SIZEOF(payload) - 1);

    // The broker routes our SEND back to our own SUBSCRIBE as a MESSAGE; verify the body round-trips.
    bool got_msg = false;
    for (int tries = 0; tries < 4 && !got_msg; tries++)
    {
        if (!read_frame(&fr))
        {
            break;
        }
        if (fr.command_len == 7 &&
            ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (fr.command), .other = ("MESSAGE"), .bytes = (7))) == 0)
        {
            got_msg = fr.body_len == EMBED_SIZEOF(payload) - 1 &&
                      ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (fr.body), .other = (payload),
                                       .bytes = (EMBED_SIZEOF(payload) - 1))) == 0;
        }
    }
    send_frame("DISCONNECT", nullptr, nullptr, 0, nullptr, 0);
    protocore_client_close(cid);

    char b[176];
    ([&]() -> int {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u,
                                           (embed_u16)(EMBED_SIZEOF("{\"connected\":1,\"stomp\":") - 1u),
                                           "{\"connected\":1,\"stomp\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"sub\":") - 1u), ",\"sub\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"send\":") - 1u), ",\"send\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"msg\":") - 1u), ",\"msg\":"},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
                                          MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(connected)), MMGR_VI64((embed_i64)(subd)),
                                    MMGR_VI64((embed_i64)(sent)), MMGR_VI64((embed_i64)(got_msg)),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 5u);
    }());
    server.send(id, 200, "application/json", b);
}

#if PROTOCORE_ENABLE_XMPP
// XMPP device-as-client probe. Connect OUT to an XMPP c2s server (?host=&port=&domain=&user=&pass=&to=) over the shared
// client transport. Run the full RFC 6120 client dialogue with the xmpp.h stanza codec. The steps are:
//
// stream open -> read <stream:features> -> SASL PLAIN <auth> -> read <success> -> stream restart. Then read features ->
// resource-bind <iq> -> read the <iq type='result'> JID -> <presence/> -> a <message><body>.
//
// Drives the stream/message/presence/iq builders against a real RFC 6120 c2s server (interop). XMPP is an XML stream
// with no frames. Thus reads scan for a marker substring with a deadline, as the reply-based probes do.
static void h_xmpp_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    const char *domain = http_get_query(r, "domain");
    const char *user = http_get_query(r, "user");
    const char *pass = http_get_query(r, "pass");
    const char *to = http_get_query(r, "to");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    if (!domain || !domain[0])
    {
        domain = "pc.local";
    }
    if (!user || !user[0])
    {
        user = "rig";
    }
    if (!pass || !pass[0])
    {
        pass = "s3cret";
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }

    int cid = protocore_client_open(host, port, 4000);
    if (cid < 0)
    {
        server.send(id, 200, "application/json", "{\"connected\":0}");
        return;
    }

    static char rx[1024];
    embed_word rxlen = 0;
    // Read the XML stream until @p marker appears, and take the bytes up to its end, with a 3 s deadline. The stream
    // has no frames. Thus the code scans a ring buffer. If the buffer fills with no hit, the code drops the older half.
    auto read_until = [&](const char *marker) -> bool {
        embed_word ml = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (marker), .cap = MMGR_CARCER_MAX);
        embed_u32 t0 = millis();
        while (millis() - t0 < 3000)
        {
            for (embed_word i = 0; ml && i + ml <= rxlen; i++)
            {
                if (((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (rx + i), .other = (marker), .bytes = (ml))) == 0)
                {
                    embed_word consumed = i + ml;
                    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (rx), .src = (rx + consumed),
                               .bytes = (rxlen - consumed));
                    rxlen -= consumed;
                    return true;
                }
            }
            embed_word got = protocore_client_read(cid, (embed_u8 *)rx + rxlen, EMBED_SIZEOF(rx) - 1 - rxlen);
            rxlen += got;
            if (got == 0)
            {
                delay(5);
            }
            if (rxlen >= EMBED_SIZEOF(rx) - 1) // keep the newest half; thus a marker across the cut survives
            {
                EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (rx), .src = (rx + rxlen / 2),
                           .bytes = (rxlen - rxlen / 2));
                rxlen -= rxlen / 2;
            }
        }
        return false;
    };

    char bufo[512];
    char jid[128];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("@") - 1u), "@"}, MMGR_STR, MMGR_END};
        const mmgr_fval values[] = {MMGR_VSTR((const char *)(user)), MMGR_VSTR((const char *)(domain))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(jid), .cap = (embed_word)(EMBED_SIZEOF(jid)),
                               .spec = spec, .vals = values, .nvals = 2u);
    }());

    // 1. open the stream (to=domain) and read the server's features (SASL mechanisms).
    embed_word n = protocore_xmpp_stream_open(jid, domain, bufo, EMBED_SIZEOF(bufo));
    protocore_client_send(cid, bufo, n);
    bool features = read_until("</stream:features>");

    // 2. SASL PLAIN: base64( authzid \0 authcid \0 passwd ). Built in app code (the codec is stanza-only).
    embed_u8 plain[192];
    embed_word pl = 0;
    plain[pl++] = 0;
    for (const char *u = user; *u && pl < EMBED_SIZEOF(plain); u++)
    {
        plain[pl++] = (embed_u8)*u;
    }
    plain[pl++] = 0;
    for (const char *p = pass; *p && pl < EMBED_SIZEOF(plain); p++)
    {
        plain[pl++] = (embed_u8)*p;
    }
    char b64[264];
    base64_encode(plain, pl, b64);
    int an = ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u,
             (embed_u16)(EMBED_SIZEOF("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>") - 1u),
             "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>"},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("</auth>") - 1u), "</auth>"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VSTR((const char *)(b64))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(bufo), .cap = (embed_word)(EMBED_SIZEOF(bufo)),
                               .spec = spec, .vals = values, .nvals = 1u);
    }());
    protocore_client_send(cid, bufo, an);
    bool auth = read_until("<success");

    // 3. restart the stream, read the bind feature, bind a resource, read the result JID.
    n = protocore_xmpp_stream_open(jid, domain, bufo, EMBED_SIZEOF(bufo));
    protocore_client_send(cid, bufo, n);
    bool restart = read_until("</stream:features>");
    n = protocore_xmpp_iq("set", "bind1",
                          "<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>rig</resource></bind>", bufo,
                          EMBED_SIZEOF(bufo));
    protocore_client_send(cid, bufo, n);
    bool bind = read_until("</iq>");

    // 4. presence, then a chat message the server captures + validates.
    n = protocore_xmpp_presence(nullptr, bufo, EMBED_SIZEOF(bufo));
    protocore_client_send(cid, bufo, n);
    n = protocore_xmpp_message(to && to[0] ? to : "sink@pc.local", nullptr, "chat", "hello-from-pc-rig", bufo,
                               EMBED_SIZEOF(bufo));
    bool message = n > 0 && protocore_client_send(cid, bufo, n);

    protocore_client_send(cid, "</stream:stream>", 16);
    protocore_client_close(cid);

    char b[192];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"connected\":1,\"features\":") - 1u),
             "{\"connected\":1,\"features\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"auth\":") - 1u), ",\"auth\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"restart\":") - 1u), ",\"restart\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"bind\":") - 1u), ",\"bind\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"message\":") - 1u), ",\"message\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {
            MMGR_VI64((embed_i64)(features)), MMGR_VI64((embed_i64)(auth)),
            MMGR_VI64((embed_i64)(restart)),  MMGR_VI64((embed_i64)(bind)),
            MMGR_VI64((embed_i64)(message)),  MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 6u);
    }());
    server.send(id, 200, "application/json", b);
}
#endif // PROTOCORE_ENABLE_XMPP

#if PROTOCORE_ENABLE_AMQP
// AMQP 0-9-1 argument encoders (field types). App code: the amqp.h codec frames these; the method arguments
// are the application's (per amqp.h). Big-endian per the AMQP 0-9-1 spec.
static embed_word amqp_put_u16(embed_u8 *b, embed_word n, embed_u16 v)
{
    b[n] = (embed_u8)(v >> 8);
    b[n + 1] = (embed_u8)v;
    return n + 2;
}
static embed_word amqp_put_u32(embed_u8 *b, embed_word n, embed_u32 v)
{
    b[n] = (embed_u8)(v >> 24);
    b[n + 1] = (embed_u8)(v >> 16);
    b[n + 2] = (embed_u8)(v >> 8);
    b[n + 3] = (embed_u8)v;
    return n + 4;
}
static embed_word amqp_put_shortstr(embed_u8 *b, embed_word n, const char *s)
{
    embed_word l = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX);
    b[n++] = (embed_u8)l;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b + n), .src = (s), .bytes = (l));
    return n + l;
}
static embed_word amqp_put_longstr(embed_u8 *b, embed_word n, const embed_u8 *s, embed_word l)
{
    n = amqp_put_u32(b, n, (embed_u32)l);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b + n), .src = (s), .bytes = (l));
    return n + l;
}

// AMQP device-as-client probe. Connect OUT to an AMQP 0-9-1 broker (?host=&port=&user=&pass=&rk=) over the shared
// client transport. Run the full client dialogue with the amqp.h frame/method codec. The steps are:
//
// protocol header -> read Connection.Start -> Start-Ok (SASL PLAIN) -> read Tune -> Tune-Ok -> Open -> read Open-Ok ->
// Channel.Open -> read Channel.Open-Ok -> Basic.Publish + content header + body
//
// Drives the frame builder + method encoder against a real broker (interop). The method-argument encoders are here (per
// amqp.h).
static void h_amqp_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    const char *user = http_get_query(r, "user");
    const char *pass = http_get_query(r, "pass");
    const char *rk = http_get_query(r, "rk");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    if (!user || !user[0])
    {
        user = "pc";
    }
    if (!pass || !pass[0])
    {
        pass = "s3cret";
    }
    if (!rk || !rk[0])
    {
        rk = "pc.q";
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }

    int cid = protocore_client_open(host, port, 4000);
    if (cid < 0)
    {
        server.send(id, 200, "application/json", "{\"connected\":0}");
        return;
    }

    static embed_u8 rx[1024];
    embed_word rxlen = 0;
    // Read the next complete frame and, if it is a METHOD, return its class/method. Parses BEFORE the memmove
    // (the AmqpFrame payload points into rx). Thus the returned ids stay valid.
    auto read_method = [&](embed_u16 *cls, embed_u16 *mth) -> bool {
        embed_u32 t0 = millis();
        while (millis() - t0 < 3000)
        {
            AmqpFrame f;
            embed_word consumed = 0;
            if (rxlen && amqp_parse_frame(rx, rxlen, &f, &consumed))
            {
                bool ok = false;
                if (f.type == AMQP_FRAME_METHOD)
                {
                    const embed_u8 *a = nullptr;
                    embed_word al = 0;
                    ok = amqp_parse_method(f.payload, f.payload_len, cls, mth, &a, &al);
                }
                EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (rx), .src = (rx + consumed),
                           .bytes = (rxlen - consumed));
                rxlen -= consumed;
                return ok;
            }
            embed_word got = protocore_client_read(cid, rx + rxlen, EMBED_SIZEOF(rx) - rxlen);
            rxlen += got;
            if (got == 0)
            {
                delay(5);
            }
        }
        return false;
    };

    embed_u8 frame[512], abuf[256];
    embed_u16 cls = 0, mth = 0;

    // 1. protocol header -> Connection.Start (10,10)
    embed_word hn = amqp_protocol_header(frame, EMBED_SIZEOF(frame));
    protocore_client_send(cid, frame, hn);
    bool start = read_method(&cls, &mth) && cls == 10 && mth == 10;

    // 2. Connection.Start-Ok (10,11): empty client-props table, mechanism PLAIN, response = \0user\0pass, en_US
    embed_word an = amqp_put_u32(abuf, 0, 0);
    an = amqp_put_shortstr(abuf, an, "PLAIN");
    embed_u8 resp[160];
    embed_word rn = 0;
    resp[rn++] = 0;
    for (const char *u = user; *u && rn < EMBED_SIZEOF(resp); u++)
    {
        resp[rn++] = (embed_u8)*u;
    }
    resp[rn++] = 0;
    for (const char *p = pass; *p && rn < EMBED_SIZEOF(resp); p++)
    {
        resp[rn++] = (embed_u8)*p;
    }
    an = amqp_put_longstr(abuf, an, resp, rn);
    an = amqp_put_shortstr(abuf, an, "en_US");
    embed_word fn = amqp_build_method(frame, EMBED_SIZEOF(frame), 0, 10, 11, abuf, an);
    protocore_client_send(cid, frame, fn);

    // 3. read Connection.Tune (10,30) -> Tune-Ok (10,31) -> Connection.Open (10,40) -> read Open-Ok (10,41)
    bool tune = read_method(&cls, &mth) && cls == 10 && mth == 30;
    an = amqp_put_u16(abuf, 0, 0);
    an = amqp_put_u32(abuf, an, 131072);
    an = amqp_put_u16(abuf, an, 0);
    fn = amqp_build_method(frame, EMBED_SIZEOF(frame), 0, 10, 31, abuf, an);
    protocore_client_send(cid, frame, fn);
    an = amqp_put_shortstr(abuf, 0, "/");
    an = amqp_put_shortstr(abuf, an, "");
    abuf[an++] = 0; // reserved-2 bit
    fn = amqp_build_method(frame, EMBED_SIZEOF(frame), 0, 10, 40, abuf, an);
    protocore_client_send(cid, frame, fn);
    bool openok = read_method(&cls, &mth) && cls == 10 && mth == 41;

    // 4. Channel.Open (20,10) on channel 1 -> read Channel.Open-Ok (20,11)
    an = amqp_put_shortstr(abuf, 0, "");
    fn = amqp_build_method(frame, EMBED_SIZEOF(frame), 1, 20, 10, abuf, an);
    protocore_client_send(cid, frame, fn);
    bool chanok = read_method(&cls, &mth) && cls == 20 && mth == 11;

    // 5. Basic.Publish (60,40) + content header + body on channel 1
    an = amqp_put_u16(abuf, 0, 0);        // reserved-1
    an = amqp_put_shortstr(abuf, an, ""); // exchange (default)
    an = amqp_put_shortstr(abuf, an, rk); // routing-key
    abuf[an++] = 0;                       // mandatory/immediate bits
    fn = amqp_build_method(frame, EMBED_SIZEOF(frame), 1, 60, 40, abuf, an);
    protocore_client_send(cid, frame, fn);
    static const char body[] = "hello-from-pc-rig";
    embed_word blen = EMBED_SIZEOF(body) - 1;
    an = amqp_put_u16(abuf, 0, 60);               // content class-id
    an = amqp_put_u16(abuf, an, 0);               // weight
    an = amqp_put_u32(abuf, an, 0);               // body-size (high 32 bits of the uint64)
    an = amqp_put_u32(abuf, an, (embed_u32)blen); // body-size (low 32)
    an = amqp_put_u16(abuf, an, 0);               // property-flags (none)
    fn = amqp_build_frame(frame, EMBED_SIZEOF(frame), AMQP_FRAME_HEADER, 1, abuf, an);
    protocore_client_send(cid, frame, fn);
    fn = amqp_build_frame(frame, EMBED_SIZEOF(frame), AMQP_FRAME_BODY, 1, (const embed_u8 *)body, blen);
    bool published = fn > 0 && protocore_client_send(cid, frame, fn);

    protocore_client_close(cid);

    char b[176];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"connected\":1,\"start\":") - 1u),
             "{\"connected\":1,\"start\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"tune\":") - 1u), ",\"tune\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"openok\":") - 1u), ",\"openok\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"chanok\":") - 1u), ",\"chanok\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"published\":") - 1u), ",\"published\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {
            MMGR_VI64((embed_i64)(start)),     MMGR_VI64((embed_i64)(tune)),
            MMGR_VI64((embed_i64)(openok)),    MMGR_VI64((embed_i64)(chanok)),
            MMGR_VI64((embed_i64)(published)), MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 6u);
    }());
    server.send(id, 200, "application/json", b);
}
#endif // PROTOCORE_ENABLE_AMQP

#if PROTOCORE_ENABLE_WAMP && PROTOCORE_ENABLE_WS_CLIENT
// WAMP device-as-client probe. Connect OUT to a WAMP-over-WebSocket router (?host=&port=&topic=). Do the WS client
// handshake, and ask for the `wamp.2.json` subprotocol (ws_client codec over the shared TCP transport). Then run the
// WAMP client dialogue with the wamp.h codec. The steps are:
//
// HELLO -> read WELCOME -> SUBSCRIBE -> read SUBSCRIBED -> PUBLISH (acknowledge, exclude_me=false) -> read PUBLISHED +
// the routed EVENT -> CALL -> read RESULT
//
// Drives the client builders and the router-reply parser against a real WAMP router (interop).
static void h_wamp_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    const char *topic = http_get_query(r, "topic");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    if (!topic || !topic[0])
    {
        topic = "com.pc.topic";
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }

    int cid = protocore_client_open(host, port, 4000);
    if (cid < 0)
    {
        server.send(id, 200, "application/json", "{\"connected\":0}");
        return;
    }

    static embed_u8 rx[1024];
    embed_word rxlen = 0;
    static char msgbuf[512];
    // Read one WAMP text message (unwrap the server's unmasked WS frame) with a deadline into msgbuf.
    auto read_wamp = [&]() -> bool {
        embed_u32 t0 = millis();
        while (millis() - t0 < 3000)
        {
            embed_u8 opcode = 0;
            bool fin = false;
            embed_word poff = 0, plen = 0, consumed = 0;
            if (rxlen && ws_client_parse_frame(rx, rxlen, &opcode, &fin, &poff, &plen, &consumed))
            {
                bool got = false;
                if (opcode == (embed_u8)WsClientOpcode::WSC_OP_TEXT && plen < EMBED_SIZEOF(msgbuf))
                {
                    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (msgbuf), .src = (rx + poff), .bytes = (plen));
                    msgbuf[plen] = '\0';
                    got = true;
                }
                EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (rx), .src = (rx + consumed),
                           .bytes = (rxlen - consumed));
                rxlen -= consumed;
                if (got)
                {
                    return true;
                }
                continue; // control frame (ping/pong/close) - keep reading
            }
            embed_word g = protocore_client_read(cid, rx + rxlen, EMBED_SIZEOF(rx) - rxlen);
            rxlen += g;
            if (g == 0)
            {
                delay(5);
            }
        }
        return false;
    };
    auto send_wamp = [&](const char *json, embed_word jlen) -> bool {
        embed_u8 mask[4];
        embed_u32 rnd = esp_random();
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (mask), .src = (&rnd), .bytes = (4));
        static embed_u8 fr[640];
        embed_word fn = ws_client_build_frame(fr, EMBED_SIZEOF(fr), WsClientOpcode::WSC_OP_TEXT, (const embed_u8 *)json,
                                              jlen, mask);
        return fn > 0 && protocore_client_send(cid, fr, fn);
    };

    // 1. WebSocket client handshake, with an offer of the wamp.2.json subprotocol.
    embed_u8 keyraw[16];
    for (int i = 0; i < 4; i++)
    {
        embed_u32 rr = esp_random();
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (keyraw + i * 4), .src = (&rr), .bytes = (4));
    }
    char key[25];
    base64_encode(keyraw, EMBED_SIZEOF(keyraw), key);
    char expect[32];
    ws_client_accept_for_key(key, expect, EMBED_SIZEOF(expect));
    static embed_u8 hs[256];
    embed_word hn = ws_client_build_handshake(hs, EMBED_SIZEOF(hs), host, "/ws", key, "wamp.2.json");
    protocore_client_send(cid, hs, hn);

    bool upgraded = false;
    embed_u32 t0 = millis();
    while (millis() - t0 < 3000)
    {
        embed_word g = protocore_client_read(cid, rx + rxlen, EMBED_SIZEOF(rx) - rxlen);
        rxlen += g;
        int hdr_end = -1;
        for (embed_word i = 0; i + 3 < rxlen; i++)
        {
            if (rx[i] == '\r' && rx[i + 1] == '\n' && rx[i + 2] == '\r' && rx[i + 3] == '\n')
            {
                hdr_end = (int)(i + 4);
                break;
            }
        }
        if (hdr_end >= 0)
        {
            upgraded = ws_client_check_response(rx, (embed_word)hdr_end, expect);
            EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (rx), .src = (rx + hdr_end),
                       .bytes = (rxlen - hdr_end)); // keep any pipelined WS frame bytes
            rxlen -= hdr_end;
            break;
        }
        if (g == 0)
        {
            delay(5);
        }
    }
    if (!upgraded)
    {
        protocore_client_close(cid);
        server.send(id, 200, "application/json", "{\"connected\":0}");
        return;
    }

    char buf[512];
    int ty = 0;

    // 2. HELLO -> WELCOME
    embed_word n = wamp_build_hello(buf, EMBED_SIZEOF(buf), "com.pc.realm",
                                    "{\"roles\":{\"subscriber\":{},\"publisher\":{},\"caller\":{}}}");
    send_wamp(buf, n);
    bool welcome = read_wamp() && wamp_get_type(msgbuf, &ty) && ty == WAMP_WELCOME;

    // 3. SUBSCRIBE -> SUBSCRIBED
    n = wamp_build_subscribe(buf, EMBED_SIZEOF(buf), 1, topic, nullptr);
    send_wamp(buf, n);
    bool subscribed = read_wamp() && wamp_get_type(msgbuf, &ty) && ty == WAMP_SUBSCRIBED;

    // 4. PUBLISH (acknowledge + exclude_me=false so the router routes the EVENT back) -> PUBLISHED + EVENT
    n = wamp_build_publish(buf, EMBED_SIZEOF(buf), 2, topic, "{\"acknowledge\":true,\"exclude_me\":false}",
                           "[\"hello-from-pc-rig\"]", nullptr);
    send_wamp(buf, n);
    bool published = false, event = false;
    for (int k = 0; k < 3 && (!published || !event); k++)
    {
        if (!read_wamp() || !wamp_get_type(msgbuf, &ty))
        {
            break;
        }
        if (ty == WAMP_PUBLISHED)
        {
            published = true;
        }
        else if (ty == WAMP_EVENT)
        {
            event = ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (msgbuf),
                                                       .cap = MMGR_CARCER_MAX, .other = ("hello-from-pc-rig"),
                                                       .other_cap = MMGR_CARCER_MAX)) != nullptr;
        }
    }

    // 5. CALL -> RESULT
    n = wamp_build_call(buf, EMBED_SIZEOF(buf), 3, "com.pc.echo", nullptr, "[42]", nullptr);
    send_wamp(buf, n);
    bool result = read_wamp() && wamp_get_type(msgbuf, &ty) && ty == WAMP_RESULT;

    n = wamp_build_goodbye(buf, EMBED_SIZEOF(buf), "wamp.close.normal", nullptr);
    send_wamp(buf, n);
    protocore_client_close(cid);

    char b[176];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"connected\":1,\"welcome\":") - 1u),
             "{\"connected\":1,\"welcome\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"subscribed\":") - 1u), ",\"subscribed\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"published\":") - 1u), ",\"published\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"event\":") - 1u), ",\"event\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"result\":") - 1u), ",\"result\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {
            MMGR_VI64((embed_i64)(welcome)),   MMGR_VI64((embed_i64)(subscribed)),
            MMGR_VI64((embed_i64)(published)), MMGR_VI64((embed_i64)(event)),
            MMGR_VI64((embed_i64)(result)),    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 6u);
    }());
    server.send(id, 200, "application/json", b);
}
#endif // PROTOCORE_ENABLE_WAMP && PROTOCORE_ENABLE_WS_CLIENT

#if PROTOCORE_ENABLE_SEP2
// IEEE 2030.5 (Smart Energy Profile 2.0) device-as-server: serve the core resource documents built by the
// sep2.h codec as `application/sep+xml`. GET /dcap is the DeviceCapability root (hrefs to the EndDevice list
// + DER-program list); GET /edev is the EndDevice registration (sFDI/lFDI identity); GET /derc is a DERControl
// event (interval + opModFixedW setpoint). A 2030.5 consumer walks /dcap -> the linked resources and validates
// the namespace + resource graph + values (interop). All served over plain HTTP here; production 2030.5 is
// over TLS with client certs.
static void h_sep2_dcap(embed_u8 id, HttpReq *)
{
    static char buf[512];
    embed_word n = protocore_sep2_device_capability(900, "/edev", "/derp", buf, EMBED_SIZEOF(buf));
    server.send(id, 200, "application/sep+xml", (const embed_u8 *)buf, n);
}
static void h_sep2_edev(embed_u8 id, HttpReq *)
{
    static char buf[512];
    embed_word n =
        protocore_sep2_end_device(123456789ULL, "3E4FA1B2C3D4E5F60718293A4B5C6D7E", "/edev/0", buf, EMBED_SIZEOF(buf));
    server.send(id, 200, "application/sep+xml", (const embed_u8 *)buf, n);
}
static void h_sep2_derc(embed_u8 id, HttpReq *)
{
    static char buf[512];
    embed_word n = protocore_sep2_der_control("A1B2C3D4E5F6", 1720000000u, 3600u, -1500, buf, EMBED_SIZEOF(buf));
    server.send(id, 200, "application/sep+xml", (const embed_u8 *)buf, n);
}
#endif // PROTOCORE_ENABLE_SEP2

#if PROTOCORE_ENABLE_OPENADR
// OpenADR 3.0 device-as-VEN: serve the two core JSON objects from the openadr.h codec. GET /openadr/event is a
// demand-response EVENT: a program, a named event, and an intervals array of typed payload points. GET /openadr/report
// is a VEN REPORT: a resource value that answers an event. An OpenADR 3.0 consumer validates the object model
// (objectType, programID, intervals/payloads, resources) against the 3.0 schema (interop).
static void h_openadr_event(embed_u8 id, HttpReq *)
{
    static const OpenAdrInterval iv[2] = {
        {1720000000u, 3600u, "SIMPLE", 1.0},
        {1720003600u, 3600u, "PRICE", 0.125},
    };
    static char buf[512];
    embed_word n = protocore_openadr_event("program-1", "pc-dr-event", iv, 2, buf, EMBED_SIZEOF(buf));
    server.send(id, 200, "application/json", (const embed_u8 *)buf, n);
}
static void h_openadr_report(embed_u8 id, HttpReq *)
{
    static char buf[512];
    embed_word n =
        protocore_openadr_report("program-1", "event-9", "meter-A", -2.5, 1720000000u, buf, EMBED_SIZEOF(buf));
    server.send(id, 200, "application/json", (const embed_u8 *)buf, n);
}
#endif // PROTOCORE_ENABLE_OPENADR

// StatsD device-as-client probe: push one metric OUT to a StatsD collector (?host=&port=&name=&value=&type=)
// via the UDP StatsD client. Drives statsd_begin + the emit helper -> protocore_udp_sendto against a real collector
// (interop) - and, with a percent-encoded name, exercises the metric-line-injection surface (embedded newline
// forges extra metrics. Embedded :/| corrupt the line - StatsD line hygiene is the caller's job).
static void h_statsd_probe(embed_u8 id, HttpReq *r)
{
    const char *host = http_get_query(r, "host");
    const char *ports = http_get_query(r, "port");
    const char *rawname = http_get_query(r, "name");
    const char *value = http_get_query(r, "value");
    const char *types = http_get_query(r, "type");
    if (!host || !ports)
    {
        server.send(id, 400, "application/json", "{\"err\":\"host+port required\"}");
        return;
    }
    embed_u16 port = 0;
    for (const char *p = ports; *p >= '0' && *p <= '9'; p++)
    {
        port = (embed_u16)(port * 10 + (*p - '0'));
    }
    if (!value || !value[0])
    {
        value = "1";
    }
    char tc = (types && types[0]) ? types[0] : 'c';

    static char name[512]; // larger than PROTOCORE_STATSD_LINE_MAX so oversized names test the format bound
    url_decode(rawname ? rawname : "pc.rig.metric", name, EMBED_SIZEOF(name));

    // Parse the value as a signed integer by hand (no stdlib in the library zone; this is app code but keep it
    // consistent). Sets use the raw string member instead.
    embed_i64 v = 0;
    bool neg = false;
    const char *vp = value;
    if (*vp == '-')
    {
        neg = true;
        vp++;
    }
    for (; *vp >= '0' && *vp <= '9'; vp++)
    {
        v = v * 10 + (*vp - '0');
    }
    if (neg)
    {
        v = -v;
    }

    statsd_begin(host, port, nullptr);
    StatsdType st = (tc == 'g')   ? StatsdType::STATSD_GAUGE
                    : (tc == 'm') ? StatsdType::STATSD_TIMING
                    : (tc == 's') ? StatsdType::STATSD_SET
                                  : StatsdType::STATSD_COUNTER;
    // A statsd_format preview tells us whether the line fits (the emit helper drops it silently if not).
    char preview[PROTOCORE_STATSD_LINE_MAX];
    embed_word plen = statsd_format(preview, EMBED_SIZEOF(preview), name, (st == StatsdType::STATSD_SET) ? name : value,
                                    st, 1.0f, nullptr);
    if (st == StatsdType::STATSD_GAUGE)
    {
        statsd_gauge(name, v);
    }
    else if (st == StatsdType::STATSD_TIMING)
    {
        statsd_timing(name, (embed_u32)(v < 0 ? 0 : v));
    }
    else if (st == StatsdType::STATSD_SET)
    {
        statsd_set(name, value);
    }
    else
    {
        statsd_count(name, v);
    }

    char b[112];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"sent\":") - 1u), "{\"sent\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"linelen\":") - 1u), ",\"linelen\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"namelen\":") - 1u), ",\"namelen\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(plen > 0 ? 1 : 0)), MMGR_VU64((embed_u64)((unsigned)plen)),
                                    MMGR_VU64((embed_u64)((unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg,
                                                                               .src = (name), .cap = MMGR_CARCER_MAX))),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 4u);
    }());
    server.send(id, 200, "application/json", b);
}

// JWT device-as-server verify: validate a `Authorization: Bearer <jwt>` HS256 token against the shared secret. The
// token is in the Authorization header, the full-length capture of the parser (PROTOCORE_AUTH_HDR_CAP). MAX_QUERY_LEN
// truncates a query param, and the header is also the real bearer-auth path.
//
// Reports the signature check separately from the full check. The signature check is jwt_bearer_valid. It enforces
// alg==HS256, and rejects alg=none / RS256 / HS384 before the HMAC. The full check is jwt_bearer_valid_at, which also
// enforces exp/nbf against the rig clock. Thus the jwt_forgery attack can tell a rejected forgery (sig=0) from an
// expired but signed token (sig=1,valid=0).
static void h_jwt_verify(embed_u8 id, HttpReq *r)
{
    const char *auth = r->authorization;
    if (!auth || !auth[0])
    {
        server.send(id, 400, "application/json", "{\"err\":\"Authorization: Bearer <jwt> required\"}");
        return;
    }
    long now = (long)protocore_time_now();
    bool sig = jwt_bearer_valid(auth, JWT_RIG_SECRET, EMBED_SIZEOF(JWT_RIG_SECRET) - 1);
    bool valid = jwt_bearer_valid_at(auth, JWT_RIG_SECRET, EMBED_SIZEOF(JWT_RIG_SECRET) - 1, now, 60);

    char b[128];
    ([&]() -> int {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"sig\":") - 1u), "{\"sig\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"valid\":") - 1u), ",\"valid\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"now\":") - 1u), ",\"now\":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"tlen\":") - 1u), ",\"tlen\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"heap\":") - 1u), ",\"heap\":"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(sig)), MMGR_VI64((embed_i64)(valid)),
                                    MMGR_VI64((embed_i64)(now)),
                                    MMGR_VU64((embed_u64)((unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg,
                                                                               .src = (auth), .cap = MMGR_CARCER_MAX))),
                                    MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))};
        return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)),
                               .spec = spec, .vals = values, .nvals = 5u);
    }());
    server.send(id, 200, "application/json", b);
}

// Synthetic wall clock for the NTP server: a fixed base epoch (2026-07-11) + device uptime. Thus the rig serves a
// deterministic, plausible time, with no need for the public NTP pool. Registered in the protocore_time_source
// registry, which the NTP server reads through protocore_time_now().
static const embed_u32 RIG_BASE_EPOCH = 1783900000u; // ~2026-07-11 00:00 UTC
static embed_u32 rig_time_source(void)
{
    return RIG_BASE_EPOCH + (embed_u32)(millis() / 1000u);
}

// Write a text file to the flash of the rig.
static void rig_file(const protocore_mnt_backend *flash, const char *path, const char *text)
{
    const int file = flash->open(path, PROTOCORE_MNT_WRITE);
    if (file >= 0)
    {
        flash->write(file, text, strlen(text));
        flash->close(file);
    }
}

void setup()
{
    Serial.begin(115200);
    delay(300);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    const embed_u32 t0 = millis();
    while (!protocore_physical_wifi_up() && millis() - t0 < 30000)
    {
        delay(200);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("RIG_IP=%u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    // WebDAV share (RFC 4918) on the internal flash - a live attack + interop surface.
    // Seed a small tree so PROPFIND has children and COPY/MOVE/DELETE have something to act on.
    const protocore_mnt_backend *const flash = protocore_esp_flash_fs_begin("spiffs", EMBED_TRUE);
    if (flash != EMBED_NULL)
    {
        flash->mkdir("/dav");
        flash->mkdir("/dav/logs");
        rig_file(flash, "/dav/hello.txt", "hello from the pc-s3 rig\n");
        rig_file(flash, "/dav/logs/sensor.csv", "t,temp,rh\n0,21.4,48\n1,21.5,47\n");
        dav("/dav", flash, "/dav");
        Serial.println("DAV=/dav");
    }
    else
    {
        Serial.println("DAV=mount-failed");
    }

    // CoAP server (RFC 7252) on UDP/5683, beside HTTP. It is callback-driven, with no work on each loop.
    coap_server_init();
    coap_server_add_resource("/info", CoapMethodMask::COAP_ALLOW_GET, coap_info);
    coap_server_add_resource("/hello", CoapMethodMask::COAP_ALLOW_GET, coap_hello);
    coap_server_add_resource("/echo", CoapMethodMask::COAP_ALLOW_POST | CoapMethodMask::COAP_ALLOW_PUT, coap_echo);
    coap_server_begin_udp(5683);
    Serial.println("COAP=udp/5683");

    // SNMP v1/v2c agent (RFC 1157/3416) on UDP/161 - MIB-II system group + a private free-heap gauge.
    snmp_agent_init("public");
    snmp_agent_set_rw_community("private");
    snmp_agent_set_system("pc-s3 rig SNMP agent", "admin@example.com", "esp32-pc-rig", "lab bench");
    snmp_agent_add_dynamic(OID_FREE_HEAP, 9, (embed_u8)SnmpTag::SNMP_GAUGE32, snmp_free_heap);
    snmp_agent_begin_udp(161);
    Serial.println("SNMP=udp/161");

    // OPC UA Binary server (IEC 62541) on TCP/4840: handshake + SecureChannel + Session + Read/Write/Browse. Register
    // the listener before server.begin(), because that call activates listeners.
    opcua_set_read_handler(opcua_read);
    opcua_set_write_handler(opcua_write);
    opcua_set_browse_handler(opcua_browse);
    opcua_set_endpoint_url("opc.tcp://192.168.1.29:4840");
    server.listen(4840, ProtoConn::PROTO_OPCUA);
    Serial.println("OPCUA=tcp/4840");

    // Modbus TCP slave (Modbus Application Protocol) on TCP/502 - a small holding/input register model.
    modbus_server_init();
    for (embed_u16 i = 0; i < 16; i++)
    {
        modbus_set_holding_reg(i, (embed_u16)(0x1000 + i));
    }
    modbus_set_input_reg(0, 0);
#if PROTOCORE_ENABLE_SUNSPEC
    // Seed a SunSpec device-information model into the holding registers at SUNSPEC_BASE (well clear of the
    // low regs the plain-Modbus interop uses). Thus a real SunSpec client (pysunspec2) can discover + read it
    // over Modbus TCP: "SunS" marker + Common model (ID 1, L=66) + end model.
    {
        static embed_u8 ssregs[160]; // (2 marker + 2 header + 66 body + 2 end) regs * 2 bytes = 144
        SunSpecWriter w;
        sunspec_writer_init(&w, ssregs, EMBED_SIZEOF(ssregs));
        sunspec_write_marker(&w);
        sunspec_write_model_header(&w, SUNSPEC_COMMON_MODEL, 66); // Common model, 66 body registers
        sunspec_write_string(&w, "PROTOCORE", 16);                // Mn (manufacturer)
        sunspec_write_string(&w, "RIG-S3", 16);                   // Md (model)
        sunspec_write_string(&w, "", 8);                          // Opt (options)
        sunspec_write_string(&w, "1.0.0", 8);                     // Vr (version)
        sunspec_write_string(&w, "SN-000001", 16);                // SN (serial number)
        sunspec_write_u16(&w, 1);                                 // DA (Modbus device address)
        sunspec_write_u16(&w, 0);                                 // pad
        sunspec_write_end_model(&w);
        embed_word n = sunspec_writer_finish(&w);
        for (embed_word i = 0; i + 1 < n; i += 2)
        {
            modbus_set_holding_reg((embed_u16)(SUNSPEC_BASE + i / 2), (embed_u16)((ssregs[i] << 8) | ssregs[i + 1]));
        }
        Serial.printf("SUNSPEC=modbus/502 base=%d regs=%u\n", SUNSPEC_BASE, (unsigned)(n / 2));
    }
#endif
    server.listen(502, ProtoConn::PROTO_MODBUS);
    Serial.println("MODBUS=tcp/502");

    // NTP/SNTP server (RFC 5905 server mode) on UDP/123. Give protocore_time_now() a deterministic synthetic clock
    // (base epoch + uptime). Thus the rig serves time with no need for the public pool. Advertise stratum 2, with an
    // undisciplined local-clock refid.
    protocore_time_source_add("rig", 10, rig_time_source);
    if (ntp_server_begin(2, NTP_REFID_LOCL))
    {
        Serial.println("NTP=udp/123");
    }
    else
    {
        Serial.println("NTP=bind-failed");
    }

    // Authoritative DNS server (RFC 1035) on UDP/53: resolve a few local names for an offline LAN. It is
    // authoritative-only, with NXDOMAIN for each name not in this table. Thus an attacker cannot use it as an open
    // resolver/reflector. The dns_server_abuse attack verifies that, and the no-amplification property.
    dns_server_add("rig.lan", 192, 168, 1, 29);
    dns_server_add("printer.lan", 192, 168, 1, 5);
    dns_server_add("gateway.lan", 192, 168, 1, 1);
    if (dns_server_begin())
    {
        Serial.println("DNS=udp/53");
    }
    else
    {
        Serial.println("DNS=bind-failed");
    }

    server.set_cors("*");
    server.on("/", HttpMethod::HTTP_GET, h_root);
    server.on("/health", HttpMethod::HTTP_GET, h_health);
    server.on("/api/echo", HttpMethod::HTTP_POST, h_echo);
    server.on("/diag", HttpMethod::HTTP_GET, [](embed_u8 id, HttpReq *) { server.diag(id); });
    server.on("/stats", HttpMethod::HTTP_GET, [](embed_u8 id, HttpReq *) { server.stats(id); });
    server.on("/metrics", HttpMethod::HTTP_GET, [](embed_u8 id, HttpReq *) { server.metrics(id); });
    server.on("/bench", HttpMethod::HTTP_GET, h_bench);
    server.on("/bench/reqparse", HttpMethod::HTTP_GET, h_bench_reqparse); // core request-path CCOUNT (reset + feed)
    server.on("/mqtt/probe", HttpMethod::HTTP_GET, h_mqtt_probe);         // device-as-client MQTT trigger
#if PROTOCORE_ENABLE_SPARKPLUG
    server.on("/sparkplug/probe", HttpMethod::HTTP_GET, h_sparkplug_probe); // device-as-Sparkplug-client NBIRTH
#endif
    mtc_seed();
    server.on("/probe", HttpMethod::HTTP_GET, h_mtc_probe);     // MTConnect device model.
    server.on("/current", HttpMethod::HTTP_GET, h_mtc_current); // MTConnect current values.
    server.on("/sample", HttpMethod::HTTP_GET, h_mtc_sample);   // MTConnect sample window (from/count).

    server.on("/redis/parse", HttpMethod::HTTP_POST, h_redis_parse);   // RESP reply-parser fuzz surface.
    server.on("/dnp3/parse", HttpMethod::HTTP_POST, h_dnp3_parse);     // DNP3 data-link parser fuzz surface.
    server.on("/bacnet/parse", HttpMethod::HTTP_POST, h_bacnet_parse); // BACnet/IP BVLC+NPDU parser fuzz surface.
    server.on("/s7/parse", HttpMethod::HTTP_POST, h_s7_parse);         // Siemens S7 header parser fuzz surface.
    server.on("/iec104/parse", HttpMethod::HTTP_POST, h_iec104_parse); // IEC 60870-5-104 APCI/ASDU parser fuzz surface.
#if PROTOCORE_ENABLE_GRAPHQL
    server.on("/graphql", HttpMethod::HTTP_POST, h_graphql); // device-as-GraphQL-server (interop + query-abuse)
#endif
#if PROTOCORE_ENABLE_GRPC_WEB && PROTOCORE_ENABLE_PROTOBUF
    server.on("/grpc", HttpMethod::HTTP_POST, h_grpc); // device-as-gRPC-web-server Greeter echo (interop)
#endif
    server.on("/redis/probe", HttpMethod::HTTP_GET, h_redis_probe);   // device-as-Redis-client (interop)
    server.on("/ftp/probe", HttpMethod::HTTP_GET, h_ftp_probe);       // device-as-FTP-client (interop)
    server.on("/smtp/probe", HttpMethod::HTTP_GET, h_smtp_probe);     // device-as-SMTP-client (interop)
    server.on("/syslog/probe", HttpMethod::HTTP_GET, h_syslog_probe); // device-as-syslog-client (interop)
    server.on("/nats/probe", HttpMethod::HTTP_GET, h_nats_probe);     // device-as-NATS-client (interop)
    server.on("/stomp/probe", HttpMethod::HTTP_GET, h_stomp_probe);   // device-as-STOMP-client (interop)
#if PROTOCORE_ENABLE_XMPP
    server.on("/xmpp/probe", HttpMethod::HTTP_GET, h_xmpp_probe); // device-as-XMPP-client (interop)
#endif
#if PROTOCORE_ENABLE_AMQP
    server.on("/amqp/probe", HttpMethod::HTTP_GET, h_amqp_probe); // device-as-AMQP-client (interop)
#endif
#if PROTOCORE_ENABLE_WAMP && PROTOCORE_ENABLE_WS_CLIENT
    server.on("/wamp/probe", HttpMethod::HTTP_GET, h_wamp_probe); // device-as-WAMP-client over WebSocket (interop)
#endif
#if PROTOCORE_ENABLE_SEP2
    server.on("/dcap", HttpMethod::HTTP_GET, h_sep2_dcap); // device-as-IEEE-2030.5-server (interop)
    server.on("/edev", HttpMethod::HTTP_GET, h_sep2_edev);
    server.on("/derc", HttpMethod::HTTP_GET, h_sep2_derc);
#endif
#if PROTOCORE_ENABLE_OPENADR
    server.on("/openadr/event", HttpMethod::HTTP_GET, h_openadr_event); // device-as-OpenADR-3.0-VEN (interop)
    server.on("/openadr/report", HttpMethod::HTTP_GET, h_openadr_report);
#endif
    server.on("/statsd/probe", HttpMethod::HTTP_GET, h_statsd_probe); // device-as-statsd-client (interop)
    server.on("/jwt/verify", HttpMethod::HTTP_GET, h_jwt_verify);     // device-as-server JWT HS256 auth (interop)
    server.on("/secure", HttpMethod::HTTP_GET, h_secure, "rig", "admin", "admin");
    server.on("/secure-digest", HttpMethod::HTTP_GET, h_secure, "rig-digest", "admin", "admin",
              true); // RFC 7616 Digest (stateless nonce) - target for digest_nonce_replay
    server.on_ws("/ws", ws_open, ws_msg, ws_close_cb);
    server.on_sse("/events", sse_open);

    embed_i32 rc = server.begin(80);
    Serial.print("BEGIN=");
    Serial.println(rc);
}

void loop()
{
    server.handle();
}
