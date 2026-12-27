// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file WebDav.ino
 * @brief WebDAV file share (RFC 4918) backed by LittleFS.
 *
 * Mounts the LittleFS subtree "/dav" as a WebDAV share at the URL "/dav". A
 * client can browse and edit the files over standard WebDAV methods:
 *     curl -X PROPFIND  -H "Depth: 1" http://<ip>/dav/
 *     curl -T file.txt  http://<ip>/dav/file.txt          # PUT
 *     curl -X MKCOL     http://<ip>/dav/sub               # make a collection
 *     curl -X MOVE -H "Destination: /dav/b.txt" http://<ip>/dav/file.txt
 *     curl -X DELETE    http://<ip>/dav/b.txt
 *     rclone lsd :webdav: --webdav-url http://<ip>/dav --webdav-vendor other
 *
 * Supported: OPTIONS, PROPFIND (Depth 0/1), PROPPATCH, GET, HEAD, PUT, DELETE,
 * MKCOL, COPY (files + collections), MOVE, and advisory LOCK/UNLOCK. PROPPATCH is answered 207
 * with each property refused 403 (read-only properties) - so Explorer/Finder,
 * which set a timestamp right after a PUT, do not error. PUT streams the body
 * straight to the file. Thus an upload is not bounded by BODY_BUF_SIZE; locks are
 * advisory. Add per-route auth + HTTPS (and the per-IP throttle) before exposing a
 * writable share.
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see; for PlatformIO enable it for the whole build, e.g.:
 *     build_flags = -DPROTOCORE_ENABLE_WEBDAV=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_WEBDAV 1
#define PROTOCORE_ENABLE_FILE_SERVING 1
#define PROTOCORE_ENABLE_MNT 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "ports/esp/esp_mnt_fs.h" // protocore_mnt_fs: the LittleFS backend that dav() takes
#include <LittleFS.h>

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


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

    if (!LittleFS.begin(true)) // format on first run
    {
        Serial.println("LittleFS mount failed");
        return;
    }
    LittleFS.mkdir("/dav");
    // Seed one file so a fresh share is not empty.
    File f = LittleFS.open("/dav/hello.txt", "w");
    if (f)
    {
        f.print("hello from ProtoCore\n");
        f.close();
    }

    dav("/dav", protocore_mnt_fs(&LittleFS), "/dav");
    begin_http(80, EMBED_NULL);
    Serial.println("WebDAV share at http://<ip>/dav");
}

void loop()
{
    handle();
}
