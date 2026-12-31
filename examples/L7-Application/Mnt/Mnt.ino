// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Mnt.ino
 * @brief Mounted storage over a real filesystem (PROTOCORE_ENABLE_MNT).
 *
 * The same protocore_fs_* API drives a RAM pool in tests and a real filesystem on the
 * device. Here the mount is the flash of the board. Thus each write stays after a reboot:
 *
 *   GET /save?name=greeting&data=hello   -> stores /greeting on flash
 *   GET /load?name=greeting              -> returns its contents
 *   GET /size?name=greeting              -> byte count (-1 if absent)
 *   GET /rm?name=greeting                -> deletes it
 *
 * Note what the handlers do NOT do: they never build a path. protocore_fs_begin() binds
 * the root once and hands back a handle; every call below passes that handle, an
 * empty dir, and the client's name straight through - the accessor joins the three
 * and refuses any `..` before storage is touched. A query of `name=../../secret`
 * is rejected without this sketch containing a single line about it.
 *
 * To run entirely in RAM instead (no flash, deterministic), mount the built-in
 * backend: `protocore_mnt_mount(protocore_mnt_ram());` - every endpoint below is unchanged.
 * That is the purpose: each feature uses one API, and the application selects the
 * medium.
 *
 * NOTE: enable it for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_LITTLE_FS=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_MNT 1
#define PROTOCORE_ENABLE_LITTLE_FS 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "server/storage/little_fs/little_fs.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/storage/filesystem/filesystem.h"
#include "server/storage/mnt/mnt.h"

static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The files are on the data partition with the name "spiffs", which each partition table of the Arduino core has.
static const protocore_mnt_backend *store = EMBED_NULL;

// The root Fs.begin binds, at file scope because the handlers below are captureless lambdas.
static int s_root = -1;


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

    store = protocore_little_fs_begin("spiffs", EMBED_FALSE); // an empty partition gets a new filesystem
    MntV.args.backend = store;
    Mnt.mount(mnt_work);
    Fs.mount = "/"; // every name below is resolved against this root
    Fs.begin(protocore_filesystem_span());
    s_root = Fs.i32;

    on_http("/save", HTTP_GET, [](embed_u8 id, HttpReq *req) {
        const char *name = HttpParser.get_query(protocore_http_parser_span(), req, "name");
        const char *data = HttpParser.get_query(protocore_http_parser_span(), req, "data");
        if (!name || !*name || !data)
        {
            send_text(id, 400, "application/json", "{\"error\":\"name+data\"}");
            return;
        }
        Fs.path.root = s_root;
        Fs.path.dir = "";
        Fs.path.name = name;
        Fs.io.wbuf = data;
        Fs.io.n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (data), .cap = MMGR_CARCER_MAX);
        Fs.write_file(protocore_filesystem_span());
        bool ok = Fs.ok;
        send_text(id, ok ? 200 : 500, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
    });

    on_http("/load", HTTP_GET, [](embed_u8 id, HttpReq *req) {
        const char *name = HttpParser.get_query(protocore_http_parser_span(), req, "name");
        if (!name || !*name)
        {
            send_text(id, 400, "text/plain", "name?");
            return;
        }
        char buf[512];
        Fs.path.root = s_root;
        Fs.path.dir = "";
        Fs.path.name = name;
        Fs.io.buf = buf;
        Fs.io.n = EMBED_SIZEOF(buf) - 1;
        Fs.read_file(protocore_filesystem_span());
        long n = Fs.len;
        if (n < 0)
        {
            send_text(id, 404, "text/plain", "not found");
            return;
        }
        buf[n] = '\0';
        send_text(id, 200, "text/plain", buf);
    });

    on_http("/size", HTTP_GET, [](embed_u8 id, HttpReq *req) {
        const char *name = HttpParser.get_query(protocore_http_parser_span(), req, "name");
        long n = -1;
        if (name && *name)
        {
            Fs.path.root = s_root;
            Fs.path.dir = "";
            Fs.path.name = name;
            Fs.size(protocore_filesystem_span());
            n = Fs.len;
        }
        char b[24];
        ([&]() -> int { static const mmgr_field spec[] = {MMGR_I64, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)(n))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 1u); }());
        send_text(id, 200, "text/plain", b);
    });

    on_http("/rm", HTTP_GET, [](embed_u8 id, HttpReq *req) {
        const char *name = HttpParser.get_query(protocore_http_parser_span(), req, "name");
        bool ok = false;
        if (name && *name)
        {
            Fs.path.root = s_root;
            Fs.path.dir = "";
            Fs.path.name = name;
            Fs.remove(protocore_filesystem_span());
            ok = Fs.ok;
        }
        send_text(id, ok ? 200 : 404, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
    });

    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
