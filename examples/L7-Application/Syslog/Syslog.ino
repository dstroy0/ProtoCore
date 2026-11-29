// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file Syslog.ino
 * @brief Remote logging to a syslog server (RFC 5424 over UDP).
 *
 * Ships device log lines to a central syslog server as RFC 5424 UDP datagrams -
 * a zero-heap structured-logging sink for a fleet of devices. Here it logs at
 * boot, once a second, and once per HTTP request via the access-log hook.
 *
 * Point SYSLOG_SERVER at your collector. Test with any syslog receiver, e.g.:
 *   # rsyslog/journald on :514, or a quick netcat-style listener:
 *   python -c "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);\
 *              s.bind(('0.0.0.0',5140));\
 *              [print(s.recvfrom(2048)[0].decode()) for _ in iter(int,1)]"
 * (then set SYSLOG_PORT to 5140 below)
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see; for PlatformIO enable it for the whole build, e.g.:
 *     build_flags = -DPROTOCORE_ENABLE_SYSLOG=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_SYSLOG 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/net/syslog/syslog.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const char *SYSLOG_SERVER = "192.168.1.10"; // your syslog collector
static const uint16_t SYSLOG_PORT = 514;           // 514 = IANA syslog; use 5140 for an unprivileged listener


// Per-request access log -> syslog.
static void access_log(const char *method, const char *path, int status, int len)
{
    char line[96];
    ([&]() -> int { static const mmgr_field spec[] = {MMGR_STR, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(" ") - 1u), " "}, MMGR_STR, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(" -> ") - 1u), " -> "}, MMGR_I64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(" (") - 1u), " ("}, MMGR_I64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(" bytes)") - 1u), " bytes)"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(method)), MMGR_VSTR((const char *)(path)), MMGR_VI64((int64_t)(status)), MMGR_VI64((int64_t)(len))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(line), .cap = (size_t)(sizeof(line)), .spec = spec, .vals = values, .nvals = 4u); }());
    SyslogV.record.severity = status >= 500   ? SYSLOG_ERR
                  : status >= 400 ? SYSLOG_WARNING
                                  : SYSLOG_INFO;
    SyslogV.record.msg = line;
    Syslog.log(protocore_syslog_span());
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

    SyslogV.collector.addr = SYSLOG_SERVER;
    SyslogV.collector.port = SYSLOG_PORT;
    SyslogV.header.hostname = "esp32-pc";
    SyslogV.header.app_name = "pc";
    SyslogV.header.facility = SYSLOG_FAC_LOCAL0;
    Syslog.init(protocore_syslog_span());
    SyslogV.record.severity = SYSLOG_NOTICE;
    SyslogV.record.msg = "device booted";
    Syslog.log(protocore_syslog_span());

    on_http("/", HTTP_GET, [](uint8_t id, HttpReq *) { send_text(id, 200, "text/plain", "ok"); });
    on_request_log(access_log); // every response is logged to syslog

    int32_t result = begin_http(80, NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
    }
    else
    {
        Serial.println("HTTP server on :80; logging to syslog");
    }
}

void loop()
{
    handle();

    static uint32_t last = 0;
    if (millis() - last >= 1000)
    {
        last = millis();
        char hb[48];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("heartbeat uptime=") - 1u), "heartbeat uptime="}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("s heap=") - 1u), "s heap="}, MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((uint64_t)((unsigned long)(millis() / 1000))), MMGR_VU64((uint64_t)((unsigned)ESP.getFreeHeap()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(hb), .cap = (size_t)(sizeof(hb)), .spec = spec, .vals = values, .nvals = 2u); }());
        SyslogV.record.severity = SYSLOG_INFO;
        SyslogV.record.msg = hb;
        Syslog.log(protocore_syslog_span());
    }
}
