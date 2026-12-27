// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Slim SSH server rig (builds main_ssh.cpp only): an Ed25519 host key set directly from an embedded
// throwaway seed (no NVS provisioning), password auth admin/s3cret, and a channel that echoes bytes.
// Exists to exercise the SSH transport/KEX on the stock espressif32@6.13.0 (arduino 2.x)
// toolchain, alongside the arduino-cli / IDF-5.5 (core-locking) path. WiFi creds come from the env.
// Connect:  ssh -p 22 admin@<ip>   (password s3cret); the server echoes each line back.
#include <Arduino.h>

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/scp/ssh_scp/ssh_scp.h"
#include "network_drivers/application/sftp/ssh_sftp/ssh_sftp.h"
#include "network_drivers/application/ssh_forward/ssh_forward.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "ports/esp/esp_mnt_fs.h" // protocore_mnt_fs: the mount over an Arduino fs::FS
#include "protocore.h"
#include "server/storage/filesystem/filesystem.h"
#include <LittleFS.h> // the store of SFTP and SCP, on the internal flash
extern "C"
{
#include "ports/esp/esp_wifi_link.h" // the radio alone for the scan, and the join of the station
}
#include <esp_event.h> // esp_event_handler_register: the reason of each drop of the station
#include <esp_wifi.h>  // esp_wifi_scan_start, esp_wifi_scan_get_ap_records: the scan before the join

static const char *SSID = WIFI_SSID;
static const char *PASSWORD = WIFI_PASS;

// Throwaway Ed25519 host-key seed (32 bytes). DEMO ONLY - never a real key.
static const embed_u8 SSH_HOST_SEED[32] = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
};

static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

static bool ssh_password_auth(const char *user, const char *pass)
{
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (user), .cap = MMGR_CARCER_MAX, .other = ("admin"),
                        .ci = EMBED_FALSE)) == 0 &&
           (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (pass), .cap = MMGR_CARCER_MAX, .other = ("s3cret"),
                        .ci = EMBED_FALSE)) == 0;
}

// Echo each byte of a shell channel back on the same channel.
static void ssh_on_data(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.data = data;
    SshConnectionV.chan.len = len;
    SshConnection.channel_send_data(protocore_ssh_connection_span());
}

// The networks that one scan reports, at most.
#define RIG_SCAN_RECORDS 16u

// The record of each network that the scan found. The scan runs once, at the start. No other code holds the records.
static wifi_ap_record_t s_scan_records[RIG_SCAN_RECORDS];

// The reason of each drop of the station (IEEE 802.11 reason code).
static void rig_station_drop(void *handler_arg, esp_event_base_t base, embed_i32 id, void *event_data)
{
    (void)handler_arg;
    (void)base;
    (void)id;
    const wifi_event_sta_disconnected_t *const drop = (const wifi_event_sta_disconnected_t *)event_data;
    Serial.printf("WIFI DROP reason=%d\n", drop != EMBED_NULL ? (int)drop->reason : -1);
}

void setup()
{
    Serial.begin(115200);
    Serial.printf("RIG BOOT ssid_len=%u\n",
                  (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (SSID), .cap = MMGR_CARCER_MAX));

    // Print one scan of the networks before the join, and the reason of each drop of the station.
    embed_u16 found = RIG_SCAN_RECORDS;
    if (!protocore_esp_wifi_radio_start(0u) || esp_wifi_scan_start(EMBED_NULL, true) != ESP_OK ||
        esp_wifi_scan_get_ap_records(&found, s_scan_records) != ESP_OK)
    {
        found = 0u;
    }
    for (embed_u16 index = 0u; index < found; index++)
    {
        const wifi_ap_record_t *const record = &s_scan_records[index];
        Serial.printf("WIFI SCAN %s ch=%d rssi=%d auth=%d\n", (const char *)record->ssid, (int)record->primary,
                      (int)record->rssi, (int)record->authmode);
    }
    Serial.printf("WIFI SCAN done=%d\n", (int)found);
    (void)esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, rig_station_drop, EMBED_NULL);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.printf("WIFI INIT=%d\n", (int)PhysicalV.ok);
    // Print the station status each second while the link is down.
    embed_u32 waited = 0u;
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        waited++;
        if (waited % 4u == 0u)
        {
            Serial.printf("WIFI WAIT s=%u joined=%d\n", (unsigned)(waited / 4u), (int)protocore_esp_wifi_link_up());
        }
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("RIG_IP=%u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    Serial.printf("SSH HOSTKEY=%d\n", (int)protocore_ssh_hostkey_ed25519_set(SSH_HOST_SEED));
    SshAuthV.cbs.password_cb = ssh_password_auth;
    SshAuth.set_password_cb(protocore_ssh_auth_span());
    SshConnectionV.data_cb = ssh_on_data;
    SshConnection.set_data_cb(protocore_ssh_connection_span());

    listen(22, PROTO_SSH);
    const embed_i32 rc = proto_begin(EMBED_NULL);
    Serial.printf("SSH BEGIN=%ld  (port 22, admin/s3cret)\n", (long)rc);

    // SFTP and SCP serve LittleFS on the internal flash, formatted on the first run. The forward takes every target:
    // the rig is for interop, on a bench LAN.
    if (!LittleFS.begin(true))
    {
        Serial.println("LittleFS did not mount");
    }
    MntV.args.backend = protocore_mnt_fs(&LittleFS);
    Mnt.mount(mnt_work);
    SshSftp.begin(protocore_ssh_sftp_span());
    SshScp.begin(protocore_ssh_scp_span());
#if PROTOCORE_SSH_PORT_FORWARD
    SshForward.begin(EMBED_NULL);
    Serial.printf("SSH FORWARD=%d\n", (int)SshForwardV.ok);
#endif
}

void loop()
{
    handle();
#ifdef PROTOCORE_SSH_KEX_BENCH
    // Print the device-side compute spans of each completed KEX.
    static unsigned seen_kex = 0;
    if (protocore_ssh_kex_bench.kex_count != seen_kex)
    {
        seen_kex = protocore_ssh_kex_bench.kex_count;
        Serial.printf("KEXBENCH #%u  gen_us=%lld  reply_us=%lld  device_us=%lld\n", seen_kex,
                      protocore_ssh_kex_bench.last_kexgen_us, protocore_ssh_kex_bench.last_kexreply_us,
                      protocore_ssh_kex_bench.last_kexgen_us + protocore_ssh_kex_bench.last_kexreply_us);
    }
#endif
}
