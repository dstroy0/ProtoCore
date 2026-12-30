# WebDav - a WebDAV file share on the flash

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_WEBDAV`, `PROTOCORE_ENABLE_FILE_SERVING`

## What this example teaches

WebDAV (RFC 4918) adds file management methods to HTTP. Thus a remote client can mount the filesystem of
the device as a network drive, and change it. `dav(url_prefix, fs, fs_root)` mounts a directory of the flash
as a WebDAV share in one call. Here the server gives `/dav` on the disk at the URL `/dav`.

**One call mounts the share:**

```cpp
dav("/dav", protocore_esp_flash_fs_begin("spiffs", EMBED_TRUE), "/dav"); // URL "/dav" -> "/dav" on the flash
```

Supported methods: `OPTIONS`, `PROPFIND` (Depth 0/1), `PROPPATCH`, `GET`, `HEAD`,
`PUT`, `DELETE`, `MKCOL`, `COPY` (files + collections), `MOVE`, and `LOCK`/`UNLOCK`.

The server answers `PROPPATCH` with `207 Multi-Status`, and rejects each requested property with
`403 Forbidden`, because the properties are read-only. Windows Explorer and macOS Finder send a
`PROPPATCH` of a time stamp directly after a `PUT`. This answer stops an error on a `405` in them.

`PUT` streams the body directly to the file, and thus `BODY_BUF_SIZE` is not the limit of an upload. The
server enforces the locks. A change to a locked resource with no token, or with a wrong token, gets
`423 Locked`.

**Security note.** A share that clients can write is dangerous on an open network. Before you open it, add
auth for each route ([`Foundation/Sysadmin`](../../Foundation/Sysadmin)) and HTTPS
([`L4-Transport/HTTPS`](../../L4-Transport/HTTPS)). Also add the throttle for each IP
([`L4-Transport/PerIpThrottle`](../../L4-Transport/PerIpThrottle)). The sketch writes one file, and thus a
new share is not empty.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_WEBDAV=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_FLASH_FS=1 -DMAX_CONNS=3 -DMAX_WS_CONNS=1 -DMAX_SSE_CONNS=1 -DMAX_ROUTES=8 -DPROTOCORE_WEBDAV_MAX_ENTRIES=8 -DPROTOCORE_WEBDAV_BUF_SIZE=1024" \
  --lib="." examples/L7-Application/WebDav/WebDav.ino
```

```sh
curl -X PROPFIND -H "Depth: 1" http://<ip>/dav/        # list
curl -T file.txt http://<ip>/dav/file.txt              # upload (PUT)
curl -X PROPPATCH --data-binary @patch.xml http://<ip>/dav/file.txt  # 207 (props refused 403)
curl -X MKCOL http://<ip>/dav/sub                      # make a collection
curl -X MOVE -H "Destination: /dav/b.txt" http://<ip>/dav/file.txt
curl -X DELETE http://<ip>/dav/b.txt
rclone lsd :webdav: --webdav-url http://<ip>/dav --webdav-vendor other
```

## Annotated source

The complete sketch ([`WebDav.ino`](WebDav.ino)), the same as the file:

```cpp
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
 *     build_flags = -DPROTOCORE_ENABLE_WEBDAV=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_FLASH_FS=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_WEBDAV 1
#define PROTOCORE_ENABLE_FILE_SERVING 1
#define PROTOCORE_ENABLE_MNT 1
#define PROTOCORE_ENABLE_FLASH_FS 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "ports/esp/esp_flash_fs.h"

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

    store = protocore_esp_flash_fs_begin("spiffs", EMBED_TRUE); // a partition with no filesystem gets a new one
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
```
