# Syslog - remote logging to a syslog server (RFC 5424)

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_SYSLOG`

## What this example teaches

This sends the log lines of the device to a central syslog collector, each as an RFC 5424 UDP datagram.
That is a sink for structured logs with no heap, for a large set of devices. It writes a log line at boot,
once each second as a heartbeat, and once for each HTTP request through the access log hook.

**Initialize the sink, then log by severity.**

```cpp
SyslogV.collector.addr = SYSLOG_SERVER;
SyslogV.collector.port = SYSLOG_PORT;
SyslogV.header.hostname = "esp32-pc";
SyslogV.header.app_name = "pc";
SyslogV.header.facility = SYSLOG_FAC_LOCAL0;
Syslog.init(protocore_syslog_span());
SyslogV.record.severity = SYSLOG_NOTICE;
SyslogV.record.msg = "device booted";
Syslog.log(protocore_syslog_span());
```

`protocore_syslog_init(host, port, hostname, app_name, facility)` sets the UDP
destination, and the fields that go into each message. `protocore_syslog_log(severity, msg)` sends one
datagram, with a severity of `SYSLOG_ERR` / `SYSLOG_WARNING` / `SYSLOG_INFO` / `SYSLOG_NOTICE`, ....

**An access log line for each request, through a hook.** `on_request_log()` registers a callback that the
server calls for each response. Thus you can map the HTTP status to a syslog severity:

```cpp
static void access_log(const char *method, const char *path, int status, int len)
{
    char line[96];
    // numer.build writes the text here.
    SyslogV.record.severity = status >= 500   ? SYSLOG_ERR
                  : status >= 400 ? SYSLOG_WARNING
                                  : SYSLOG_INFO;
    SyslogV.record.msg = line;
    Syslog.log(protocore_syslog_span());
}

on_request_log(access_log); // every response is logged to syslog
```

Point `SYSLOG_SERVER` at your collector. Port 514 is the IANA syslog port. For a test, use a
port that needs no root, such as 5140, with a simple UDP listener.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SYSLOG=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Syslog/Syslog.ino
```

A quick UDP listener on port 5140 (set `SYSLOG_PORT` to 5140 to match):

```sh
python -c "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('0.0.0.0',5140));[print(s.recvfrom(2048)[0].decode()) for _ in iter(int,1)]"
```

## Annotated source

The complete sketch ([`Syslog.ino`](Syslog.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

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
static const embed_u16 SYSLOG_PORT = 514;           // 514 = IANA syslog; use 5140 for an unprivileged listener


// Per-request access log -> syslog.
static void access_log(const char *method, const char *path, int status, int len)
{
    char line[96];
    ([&]() -> int { static const mmgr_field spec[] = {MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" ") - 1u), " "}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" -> ") - 1u), " -> "}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" (") - 1u), " ("}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" bytes)") - 1u), " bytes)"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(method)), MMGR_VSTR((const char *)(path)), MMGR_VI64((embed_i64)(status)), MMGR_VI64((embed_i64)(len))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(line), .cap = (embed_word)(EMBED_SIZEOF(line)), .spec = spec, .vals = values, .nvals = 4u); }());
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
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    SyslogV.collector.addr = SYSLOG_SERVER;
    SyslogV.collector.port = SYSLOG_PORT;
    SyslogV.header.hostname = "esp32-pc";
    SyslogV.header.app_name = "pc";
    SyslogV.header.facility = SYSLOG_FAC_LOCAL0;
    Syslog.init(protocore_syslog_span());
    SyslogV.record.severity = SYSLOG_NOTICE;
    SyslogV.record.msg = "device booted";
    Syslog.log(protocore_syslog_span());

    on_http("/", HTTP_GET, [](embed_u8 id, HttpReq *) { send_text(id, 200, "text/plain", "ok"); });
    on_request_log(access_log); // every response is logged to syslog

    embed_i32 result = begin_http(80, EMBED_NULL);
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

    static embed_u32 last = 0;
    if (millis() - last >= 1000)
    {
        last = millis();
        char hb[48];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("heartbeat uptime=") - 1u), "heartbeat uptime="}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("s heap=") - 1u), "s heap="}, MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)(millis() / 1000))), MMGR_VU64((embed_u64)((unsigned)ESP.getFreeHeap()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(hb), .cap = (embed_word)(EMBED_SIZEOF(hb)), .spec = spec, .vals = values, .nvals = 2u); }());
        SyslogV.record.severity = SYSLOG_INFO;
        SyslogV.record.msg = hb;
        Syslog.log(protocore_syslog_span());
    }
}
```
