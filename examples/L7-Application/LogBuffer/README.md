# LogBuffer - a fixed-RAM rotating log buffer with severity traps

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_LOGBUF`

## What this example teaches

With no serial cable, you still want the last few log lines. This holds the most recent
`PROTOCORE_LOG_LINES` lines in a fixed RAM ring. On an overflow, it removes the oldest line. It serves the
lines at `GET /logs`.

It calls a trap callback on each WARN+ line. Here the callback only writes to the serial port. A real
application could send an SNMP trap ([SnmpTrap](../SnmpTrap)) or a webhook ([Webhook](../Webhook)).

**Set a severity trap, then log by level:**

```cpp
LogbufV.trap.threshold = PROTOCORE_LOG_WARN;
LogbufV.trap.cb = on_trap;
Logbuf.set_trap(protocore_logbuf_span()); // trap on WARN and ERROR
LogbufV.line.level = PROTOCORE_LOG_INFO;
LogbufV.line.msg = "boot complete";
Logbuf.put(protocore_logbuf_span());
```

The trap runs only for lines at or above the threshold. Thus the critical lines go out, and the routine
INFO lines only collect in the ring:

```cpp
static void on_trap(embed_u8 level, const char *line) {
    Serial.printf("[trap] %s\n", line); // forward criticals here (SNMP trap / webhook)
}
```

**Dump the ring on demand.** `protocore_logbuf_dump()` writes the whole buffer into an
array that the caller owns, with the size `PROTOCORE_LOG_LINES * PROTOCORE_LOG_LINE_LEN`:

```cpp
LogbufV.read.out = buf;
LogbufV.read.cap = EMBED_SIZEOF(buf);
Logbuf.dump(protocore_logbuf_span());
send_text(id, 200, "text/plain", buf);
```

The loop logs a heap and uptime line each five seconds. When the heap becomes low, the line goes up to
WARN, which starts the trap.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_LOGBUF=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/LogBuffer/LogBuffer.ino
```

```sh
curl http://<ip>/logs   # the last PROTOCORE_LOG_LINES lines, oldest first
```

## Annotated source

The complete sketch ([`LogBuffer.ino`](LogBuffer.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file LogBuffer.ino
 * @brief Fixed-RAM rotating log buffer with severity traps (PROTOCORE_ENABLE_LOGBUF).
 *
 * Keeps the last PROTOCORE_LOG_LINES log lines in RAM (oldest pruned on overflow),
 * serves them at GET /logs, and fires a trap on WARN+ lines (here it just prints,
 * but a real app could forward an SNMP trap or a webhook). Try: curl http://<ip>/logs
 *
 * NOTE: enable it for the whole build (a .ino #define does not reach the
 * separately compiled library). In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_LOGBUF=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_LOGBUF 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/core/logbuf/logbuf.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static void on_trap(embed_u8 level, const char *line)
{
    Serial.printf("[trap] %s\n", line); // forward criticals here (SNMP trap / webhook)
    (void)level;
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

    LogbufV.trap.threshold = PROTOCORE_LOG_WARN;
    LogbufV.trap.cb = on_trap;
    Logbuf.set_trap(protocore_logbuf_span()); // trap on WARN and ERROR
    LogbufV.line.level = PROTOCORE_LOG_INFO;
    LogbufV.line.msg = "boot complete";
    Logbuf.put(protocore_logbuf_span());

    on_http("/logs", HTTP_GET, [](embed_u8 id, HttpReq *) {
        char buf[PROTOCORE_LOG_LINES * PROTOCORE_LOG_LINE_LEN];
        LogbufV.read.out = buf;
        LogbufV.read.cap = EMBED_SIZEOF(buf);
        Logbuf.dump(protocore_logbuf_span());
        send_text(id, 200, "text/plain", buf);
    });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    static embed_u32 last = 0;
    if (millis() - last >= 5000)
    {
        last = millis();
        char msg[64];
        embed_u32 heap = ESP.getFreeHeap();
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("heap=") - 1u), "heap="}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" uptime=") - 1u), " uptime="}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("s") - 1u), "s"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)heap)), MMGR_VU64((embed_u64)(millis() / 1000))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(msg), .cap = (embed_word)(EMBED_SIZEOF(msg)), .spec = spec, .vals = values, .nvals = 2u); }());
        LogbufV.line.level = heap < 20000 ? PROTOCORE_LOG_WARN : PROTOCORE_LOG_INFO;
        LogbufV.line.msg = msg;
        Logbuf.put(protocore_logbuf_span());
    }
    handle();
}
```
