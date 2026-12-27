# ConfigExport - schema-driven config export / restore

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_CONFIG_STORE`, `PROTOCORE_ENABLE_CONFIG_IO`

## What this example teaches

A backup of many devices, or the setup of many devices, needs the stored settings of each device in a
portable form. This defines a schema of stored fields, and gives them as one text. `GET /config` writes
`key=value` lines for a backup or a migration. `POST /config` with that body puts them back into NVS. The
schema controls it, over the typed NVS configuration store. It is deterministic, and uses no heap.

**Define the schema once, with field types:**

```cpp
static const protocore_cfg_field SCHEMA[] = {
    {"hostname",  protocore_cfg_type::PROTOCORE_CFG_STR},
    {"http_port", protocore_cfg_type::PROTOCORE_CFG_U32},
    {"location",  protocore_cfg_type::PROTOCORE_CFG_STR},
};
```

**The export and the import use that schema.** The sketch opens the configuration store under a namespace
("app"), and writes first values. The export writes exactly the schema fields, and the import reads them
back:

```cpp
ConfigIoV.export_args.ns = "app";
ConfigIoV.export_args.fields = SCHEMA;
ConfigIoV.export_args.n = SCHEMA_N;
ConfigIoV.export_args.out = buf;
ConfigIoV.export_args.cap = EMBED_SIZEOF(buf);
ConfigIo.export_lines(config_io_work);

ConfigIoV.import_args.ns = "app";
ConfigIoV.import_args.fields = SCHEMA;
ConfigIoV.import_args.n = SCHEMA_N;
ConfigIoV.import_args.text = (const char *)req->body;
ConfigIoV.import_args.len = req->body_len;
ConfigIo.import_lines(config_io_work);
int n = ConfigIoV.n;
```

The two sides share the schema. Thus the import rejects an unknown key, or a key with the wrong type, and
does not write it with no signal.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_CONFIG_STORE=1 -DPROTOCORE_ENABLE_CONFIG_IO=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/ConfigExport/ConfigExport.ino
```

```sh
curl http://<ip>/config                       # back up: hostname=sensor-01 ...
curl -X POST http://<ip>/config --data-binary @config.txt   # restore into NVS
```

## Annotated source

The complete sketch ([`ConfigExport.ino`](ConfigExport.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ConfigExport.ino
 * @brief Schema-driven config export / restore (PROTOCORE_ENABLE_CONFIG_IO).
 *
 * Declares a schema of persisted fields and serves them as a portable text blob:
 *   GET  /config            -> dumps `key=value` lines (backup / migrate)
 *   POST /config (that body)-> restores them into NVS (bulk provisioning)
 * Schema-driven over the typed NVS config store - deterministic, zero-heap.
 *
 * NOTE: enable both flags for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_CONFIG_STORE=1 -DPROTOCORE_ENABLE_CONFIG_IO=1
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_CONFIG_STORE 1
#define PROTOCORE_ENABLE_CONFIG_IO 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/storage/config_io/config_io.h"
#include "server/storage/config_store/config_store.h"

static embed_u8 config_io_work[16]; // the borrow an entry takes; ConfigIo never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// The persisted fields to back up / restore.
static const protocore_cfg_field SCHEMA[] = {
    {"hostname", protocore_cfg_type::PROTOCORE_CFG_STR},
    {"http_port", protocore_cfg_type::PROTOCORE_CFG_U32},
    {"location", protocore_cfg_type::PROTOCORE_CFG_STR},
};
static const embed_word SCHEMA_N = EMBED_SIZEOF(SCHEMA) / EMBED_SIZEOF(SCHEMA[0]);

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

    // Seed a couple of values (normally set at provisioning).
    ConfigStoreV.begin_args.ns = "app";
    ConfigStore.begin(protocore_config_store_span());
    ConfigStoreV.set_str_args.key = "hostname";
    ConfigStoreV.set_str_args.val = "sensor-01";
    ConfigStore.set_str(protocore_config_store_span());
    ConfigStoreV.set_u32_args.key = "http_port";
    ConfigStoreV.set_u32_args.val = 80;
    ConfigStore.set_u32(protocore_config_store_span());
    ConfigStoreV.set_str_args.key = "location";
    ConfigStoreV.set_str_args.val = "lab";
    ConfigStore.set_str(protocore_config_store_span());

    on_http("/config", HTTP_GET, [](embed_u8 id, HttpReq *) {
        char buf[512];
        ConfigIoV.export_args.ns = "app";
        ConfigIoV.export_args.fields = SCHEMA;
        ConfigIoV.export_args.n = SCHEMA_N;
        ConfigIoV.export_args.out = buf;
        ConfigIoV.export_args.cap = EMBED_SIZEOF(buf);
        ConfigIo.export_lines(config_io_work);
        send_text(id, 200, "text/plain", buf);
    });
    on_http("/config", HTTP_POST, [](embed_u8 id, HttpReq *req) {
        ConfigIoV.import_args.ns = "app";
        ConfigIoV.import_args.fields = SCHEMA;
        ConfigIoV.import_args.n = SCHEMA_N;
        ConfigIoV.import_args.text = (const char *)req->body;
        ConfigIoV.import_args.len = req->body_len;
        ConfigIo.import_lines(config_io_work);
        int n = ConfigIoV.n;
        char msg[48];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("imported ") - 1u), "imported "}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" field(s)\n") - 1u), " field(s)\n"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)(n))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(msg), .cap = (embed_word)(EMBED_SIZEOF(msg)), .spec = spec, .vals = values, .nvals = 1u); }());
        send_text(id, 200, "text/plain", msg);
    });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
