// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file TimeSourceFallback.ino
 * @brief Multi-source time fallback (PROTOCORE_ENABLE_TIME_SOURCE).
 *
 * Registers two time sources with priorities and lets the library fall back
 * automatically:
 *   - priority 0: NTP wall clock (returns 0 until the first SNTP sync)
 *   - priority 1: a battery-RTC stand-in that always has *a* time
 *
 * GET /time reports the current epoch and which source supplied it. At boot,
 * before NTP syncs, /time is served from the RTC; once NTP syncs it transparently
 * takes over (lower priority value wins). Swap the RTC stand-in for a real
 * DS3231/PCF8523 read, and add a GPS source the same way (return 0 with no fix).
 *
 * Flash, open Serial @ 115200 for the IP, then GET http://<ip>/time.
 */

#define PROTOCORE_ENABLE_NTP 1
#define PROTOCORE_ENABLE_TIME_SOURCE 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/application/ntp_service/ntp_service.h"
#include "server/clock/time_source/time_source.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// Priority 0: NTP - valid only once SNTP has synced (else 0 -> fall through).
static embed_u32 src_ntp()
{
    NtpService.synced(protocore_ntp_service_span());
    if (!NtpServiceV.ok)
    {
        return 0;
    }
    NtpService.epoch(protocore_ntp_service_span());
    return (embed_u32)NtpServiceV.value;
}

// Priority 1: a coarse battery-RTC stand-in. A real device reads a DS3231/PCF8523
// over I2C here; this simulation is seeded at build time and counts via millis(),
// so the device always has a last-resort time.
static const embed_u32 RTC_BASE = 1750000000u; // ~2025-06; replace with a real RTC read
static embed_u32 src_rtc()
{
    return RTC_BASE + (embed_u32)(millis() / 1000);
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

    NtpServiceV.begin_args.tz = EMBED_NULL;        // start SNTP (GMT, pool.ntp.org)
    NtpServiceV.begin_args.server1 = EMBED_NULL;
    NtpServiceV.begin_args.server2 = EMBED_NULL;
    NtpService.begin(protocore_ntp_service_span());
    protocore_time_source_add("ntp", 0, src_ntp); // preferred
    protocore_time_source_add("rtc", 1, src_rtc); // fallback

    on_http("/time", HTTP_GET, [](embed_u8 id, HttpReq *) {
        char body[96];
        embed_u32 epoch = protocore_time_now();
        const char *src = protocore_time_source_active();
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"epoch\":") - 1u), "{\"epoch\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"source\":\"") - 1u), ",\"source\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)epoch)), MMGR_VSTR((const char *)(src ? src : "none"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 2u); }());
        send_text(id, 200, "application/json", body);
    });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
