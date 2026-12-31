# FileServing - serve a static site from the flash

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_FILE_SERVING`, `PROTOCORE_ENABLE_MNT`, `PROTOCORE_ENABLE_LITTLE_FS`

## What this example teaches

`serve_static(url_prefix, fs, fs_root)` mounts a part of the file system tree at a URL prefix. It serves
files from it, with the content type that the extension gives. It is the way to ship a web UI
(HTML/CSS/JS) from flash storage with one call.

**Mapping a URL tree to a directory.** A request for `/` maps to
`/www/index.html`, `/app.js` to `/www/app.js`, and so on:

```cpp
FileServingV.serve_static_args.url_prefix = "/"; // URL "/" -> "/www" on the flash
FileServingV.serve_static_args.file_sys = protocore_little_fs_begin("spiffs", EMBED_FALSE);
FileServingV.serve_static_args.fs_root = "/www";
FileServing.serve_static(protocore_file_serving_span());
set_cache_control("max-age=3600"); // sent with each static file
```

`set_cache_control()` adds a `Cache-Control` header to the served files, and thus browsers hold them in a
cache. With [ETag](../ETag), the next validation is a fast `304`. The server streams each file in parts of
`FILE_CHUNK_SIZE`, and thus also a large asset uses constant memory.

The sketch mounts the data partition with the name `spiffs`, and makes a new filesystem where the partition
has none. The first run writes one page to `/www/index.html`. Use [FileUpload](../FileUpload),
[WebDav](../WebDav) or [SSHSftp](../../L5-Session/SSHSftp) to put more files on the board.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_LITTLE_FS=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/FileServing/FileServing.ino
```

Flash, then browse to
`http://<ip>/`.

## Annotated source

The complete sketch ([`FileServing.ino`](FileServing.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file FileServing.ino
 * @brief Serve a static site from the flash with serve_static().
 *
 * serve_static(url_prefix, fs, fs_root) mounts a filesystem subtree at a URL
 * prefix: a request for "/" maps to "/www/index.html", "/app.js" to
 * "/www/app.js", and so on (content types inferred from the extension). File
 * serving needs PROTOCORE_ENABLE_FILE_SERVING. The filesystem on the flash of the board
 * needs PROTOCORE_ENABLE_MNT and PROTOCORE_ENABLE_LITTLE_FS.
 *
 * The first run writes one page. The examples FileUpload, WebDav and SSHSftp show three
 * ways to put more files on the board.
 *
 * Flash, open Serial @ 115200 for the IP, then browse to http://<ip>/.
 */

#define PROTOCORE_ENABLE_FILE_SERVING 1
#define PROTOCORE_ENABLE_MNT 1
#define PROTOCORE_ENABLE_LITTLE_FS 1

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/application/file_serving/file_serving.h"
#include "server/storage/little_fs/little_fs.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The files are on the data partition with the name "spiffs", which each partition table of the Arduino core has.
static const protocore_mnt_backend *store = EMBED_NULL;

// Write one page on the first run, and the server has something to serve.
static void make_first_page()
{
    static const char PAGE[] = "<!doctype html><title>ProtoCore</title><h1>Hello from the flash</h1>";
    if (store == EMBED_NULL || store->exists("/www/index.html"))
    {
        return;
    }
    store->mkdir("/www");
    const int file = store->open("/www/index.html", PROTOCORE_MNT_WRITE);
    if (file >= 0)
    {
        store->write(file, PAGE, EMBED_SIZEOF(PAGE) - 1u);
        store->close(file);
    }
}


void setup()
{
    Serial.begin(115200);
    store = protocore_little_fs_begin("spiffs", EMBED_FALSE); // an empty partition gets a new filesystem
    if (store == EMBED_NULL)
    {
        Serial.println("no data partition with the name spiffs");
    }
    make_first_page();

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

    // Map the URL tree "/" onto the "/www" directory of the flash.
    FileServingV.serve_static_args.url_prefix = "/";
    FileServingV.serve_static_args.file_sys = store;
    FileServingV.serve_static_args.fs_root = "/www";
    FileServing.serve_static(protocore_file_serving_span());
    // Cache assets for an hour; browsers still revalidate cheaply via the ETag.
    set_cache_control("max-age=3600");
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
