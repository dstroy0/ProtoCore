// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file WebDav.ino
 * @brief WebDAV file share (RFC 4918) on the flash of the board.
 *
 * Mounts the directory "/dav" of the flash as a WebDAV share at the URL "/dav". A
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
 *     build_flags = -DPROTOCORE_ENABLE_WEBDAV=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_LITTLE_FS=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_WEBDAV 1
#define PROTOCORE_ENABLE_FILE_SERVING 1
#define PROTOCORE_ENABLE_MNT 1
#define PROTOCORE_ENABLE_LITTLE_FS 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/storage/little_fs/little_fs.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The files are on the data partition with the name "spiffs", which each partition table of the Arduino core has.
static const protocore_mnt_backend *store = EMBED_NULL;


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

    store = protocore_little_fs_begin("spiffs", EMBED_FALSE); // an empty partition gets a new filesystem
    if (store == EMBED_NULL)
    {
        Serial.println("no data partition with the name spiffs");
        return;
    }
    store->mkdir("/dav");
    // Write one file, and a new share is not empty.
    static const char HELLO[] = "hello from ProtoCore\n";
    const int file = store->open("/dav/hello.txt", PROTOCORE_MNT_WRITE);
    if (file >= 0)
    {
        store->write(file, HELLO, EMBED_SIZEOF(HELLO) - 1u);
        store->close(file);
    }

    dav("/dav", store, "/dav");
    begin_http(80, EMBED_NULL);
    Serial.println("WebDAV share at http://<ip>/dav");
}

void loop()
{
    handle();
}
