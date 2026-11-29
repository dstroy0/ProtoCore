# AuditLog - a tamper-evident, hash-chained audit log

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_AUDIT_LOG`

## What this example teaches

A security event (a login, a configuration change) needs a log that you can trust later. This writes each
event into a log that only adds records. Each record holds `SHA-256(prev_hash || fields)`, and that makes a
chain.

Thus a change to a record, or the removal of a record, breaks the chain. `/audit` reports the break with
`"intact":false` and the first broken sequence number. A sink sends each record to durable storage when the
log makes it, before the RAM ring can remove it.

**Reset the chain, register a sink, add events.**

```cpp
protocore_audit_reset();
protocore_audit_set_sink(audit_sink);                 // durable forwarding, runs per record
protocore_audit_append(protocore_audit_cat::PROTOCORE_AUDIT_SYSTEM, "boot");
```

Each event goes in with a category and a message. The library calculates the chain hash:

```cpp
bool ok = pass && strcmp(pass, "secret") == 0;
protocore_audit_append(ok ? protocore_audit_cat::PROTOCORE_AUDIT_AUTH : protocore_audit_cat::PROTOCORE_AUDIT_AUTH_FAIL, msg);
```

**The sink makes it durable.** It runs once for each record, when the log adds it. It receives the full
record with its chain hash. Thus the external copy has the same chain, which shows each change, also after
the ring in RAM goes around:

```cpp
static void audit_sink(const protocore_audit_entry *e) {
    char line[256];
    if (protocore_audit_format(e, line, sizeof(line)) > 0) {
        Serial.print("[AUDIT] "); Serial.println(line);
        // SD card:  File f = SD.open("/audit.log", FILE_APPEND); f.println(line); f.close();
        // Log svc:  protocore_webhook_post("http://logs.example/ingest", line);
    }
}
```

`protocore_audit_dump_json()` writes the chain and the integrity status as JSON for the `/audit` endpoint.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_AUDIT_LOG=1" \
  --lib="." examples/L7-Application/AuditLog/AuditLog.ino
```

```sh
curl "http://<ip>/login?user=alice&pass=secret"   # logs auth
curl "http://<ip>/config?http_port=8080"          # logs a config change
curl http://<ip>/audit                            # chain dump + {"intact":true}
```

## Annotated source

The complete sketch ([`AuditLog.ino`](AuditLog.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file AuditLog.ino
 * @brief Tamper-evident, hash-chained audit log (PROTOCORE_ENABLE_AUDIT_LOG).
 *
 * Records security-relevant events in an append-only log where each record
 * chains SHA-256(prev_hash || fields). Any tampering with a retained record
 * breaks the chain, which /audit reports via "intact":false + the first broken
 * sequence number.
 *
 *   GET /login?user=alice&pass=secret  -> logs auth / auth_fail
 *   GET /config?http_port=8080         -> logs a config change
 *   GET /audit                         -> JSON chain dump + integrity status
 *
 * A sink forwards every record - at the moment it is created, before the RAM
 * ring can ever evict it - to a durable / remote store. Here it just prints to
 * Serial; the commented lines show writing to an SD-card file or POSTing to a
 * log service. Because the sink gets the full record (including its chain hash),
 * the external copy keeps the same tamper-evident chain.
 *
 * NOTE: enable it for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_AUDIT_LOG=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_AUDIT_LOG 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/security/audit_log/audit_log.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// Durable forwarding: runs once per record at append time. Point it wherever you
// keep authoritative logs.
static void audit_sink(const protocore_audit_entry *e)
{
    char line[256];
    AuditLogV.format_args.entry = e;
    AuditLogV.format_args.out = line;
    AuditLogV.format_args.cap = sizeof(line);
    AuditLog.format(protocore_audit_log_span());
    if (AuditLogV.n > 0)
    {
        Serial.print("[AUDIT] ");
        Serial.println(line);
        // SD card:   File f = SD.open("/audit.log", FILE_APPEND); f.println(line); f.close();
        // Log svc:   protocore_webhook_post("http://logs.example/ingest", line);  // PROTOCORE_ENABLE_WEBHOOK
    }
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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    AuditLog.reset(protocore_audit_log_span());
    AuditLogV.set_sink_args.sink = audit_sink;
    AuditLog.set_sink(protocore_audit_log_span());
    AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
    AuditLogV.append_args.msg = "boot";
    AuditLog.append(protocore_audit_log_span());

    on_http("/login", HTTP_GET, [](uint8_t id, HttpReq *req) {
        const char *user = HttpParser.get_query(protocore_http_parser_span(), req, "user");
        const char *pass = HttpParser.get_query(protocore_http_parser_span(), req, "pass");
        char msg[PROTOCORE_AUDIT_MSG_LEN];
        bool ok = pass && strcmp(pass, "secret") == 0;
        snprintf(msg, sizeof(msg), "login %s", user ? user : "?");
        AuditLogV.append_args.category = ok ? PROTOCORE_AUDIT_AUTH : PROTOCORE_AUDIT_AUTH_FAIL;
        AuditLogV.append_args.msg = msg;
        AuditLog.append(protocore_audit_log_span());
        send_text(id, ok ? 200 : 401, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
    });

    on_http("/config", HTTP_GET, [](uint8_t id, HttpReq *req) {
        const char *port = HttpParser.get_query(protocore_http_parser_span(), req, "http_port");
        char msg[PROTOCORE_AUDIT_MSG_LEN];
        snprintf(msg, sizeof(msg), "set http_port=%s", port ? port : "?");
        AuditLogV.append_args.category = PROTOCORE_AUDIT_CONFIG;
        AuditLogV.append_args.msg = msg;
        AuditLog.append(protocore_audit_log_span());
        send_text(id, 200, "application/json", "{\"ok\":true}");
    });

    on_http("/audit", HTTP_GET, [](uint8_t id, HttpReq *) {
        char doc[2048];
        AuditLogV.dump_json_args.out = doc;
        AuditLogV.dump_json_args.cap = sizeof(doc);
        AuditLog.dump_json(protocore_audit_log_span());
        if (AuditLogV.n > 0)
        {
            send_text(id, 200, "application/json", doc);
        }
        else
        {
            send_text(id, 500, "application/json", "{\"error\":\"buffer\"}");
        }
    });

    begin_http(80, NULL);
}

void loop()
{
    handle();
}
```
