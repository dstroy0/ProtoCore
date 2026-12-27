// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Rtc.ino
 * @brief Keep accurate time with a DS3231/DS1307 RTC module (PROTOCORE_ENABLE_RTC).
 *
 * A real-time-clock chip has its own coin-cell battery. Thus it keeps time even when the ESP32
 * is unplugged - and needs no network. This reads it over I2C and plugs it into the
 * time-source chain, so `protocore_time_now()` has the correct time the instant the board boots,
 * offline. It also self-initializes: the first time the board reaches the internet it sets the
 * RTC from NTP. Thus from then on the RTC is the source of truth even with no network.
 *
 * Together with the GPS + NTP fallback (example 58), this is the middle of the chain:
 * GPS (best) -> RTC (offline, battery-backed) -> upstream NTP. Feed it to the NTP server to
 * hand accurate time to your whole LAN.
 *
 * Wiring (I2C): module SDA -> GPIO 21, SCL -> GPIO 22, VCC -> 3V3, GND -> GND (ESP32 default
 * I2C pins; change with Wire.begin(sda, scl) if yours differ).
 *
 * Build flags (PlatformIO): `-DPROTOCORE_ENABLE_RTC=1 -DPROTOCORE_ENABLE_TIME_SOURCE=1 -DPROTOCORE_ENABLE_NTP=1 -DPROTOCORE_ENABLE_UDP=1`
 */

#define PROTOCORE_ENABLE_RTC 1
#define PROTOCORE_ENABLE_TIME_SOURCE 1
#define PROTOCORE_ENABLE_NTP 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/peripherals/rtc/rtc.h"
#include "network_drivers/application/ntp_service/ntp_service.h"
#include "server/clock/time_source/time_source.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// Fallback used only to *set* the RTC the first time we reach the internet.
static embed_u32 protocore_ntp_source()
{
    NtpService.synced(protocore_ntp_service_span());
    if (!NtpServiceV.ok)
    {
        return 0;
    }
    NtpService.epoch(protocore_ntp_service_span());
    return (embed_u32)NtpServiceV.value;
}

void setup()
{
    Serial.begin(115200);
    Rtc.begin(protocore_rtc_span());

    // The RTC gives us time immediately - before WiFi, before anything - if it is set.
    embed_u32 boot = Rtc.read_epoch(protocore_rtc_span());
    Serial.printf("RTC at boot: %lu %s\n", (unsigned long)boot, boot ? "(battery-backed time!)" : "(not set yet)");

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

    // The RTC is the primary source; upstream NTP is only for setting it.
    protocore_time_source_add("rtc", 1, protocore_rtc_time_source);
    protocore_time_source_add("ntp", 2, protocore_ntp_source);
    NtpServiceV.begin_args.tz = EMBED_NULL;
    NtpServiceV.begin_args.server1 = EMBED_NULL;
    NtpServiceV.begin_args.server2 = EMBED_NULL;
    NtpService.begin(protocore_ntp_service_span());
}

void loop()
{
    handle(); // the service step of the library: it gives each datagram to its handler
    // Self-initialize: once we have accurate internet time and the RTC is unset/wrong, write it.
    static bool protocore_rtc_set = false;
    NtpService.synced(protocore_ntp_service_span());
    if (!protocore_rtc_set && NtpServiceV.ok)
    {
        embed_u32 protocore_rtc_now = Rtc.read_epoch(protocore_rtc_span());
        NtpService.epoch(protocore_ntp_service_span());
        embed_u32 protocore_ntp_now = (embed_u32)NtpServiceV.value;
        if (protocore_rtc_now == 0 || (protocore_ntp_now > protocore_rtc_now ? protocore_ntp_now - protocore_rtc_now : protocore_rtc_now - protocore_ntp_now) > 5)
        {
            if (Rtc.set_epoch(protocore_rtc_span(), protocore_ntp_now))
            {
                Serial.printf("RTC set from NTP: %lu\n", (unsigned long)protocore_ntp_now);
            }
        }
        protocore_rtc_set = true;
    }

    static embed_u32 last = 0;
    if (millis() - last > 5000)
    {
        last = millis();
        Serial.printf("[time] now=%lu source=%s\n", (unsigned long)protocore_time_now(),
                      protocore_time_source_active() ? protocore_time_source_active() : "none");
    }
}
