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
