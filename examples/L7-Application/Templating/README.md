# Templating - `{{name}}` placeholder substitution

**Layer:** L7 Application · **Build flags:** `MAX_CONNS` (core features only)

## What this example teaches

`send_template()` streams an HTML (or text) template. It puts a value from a resolver callback in place of
each `{{name}}` token. As the chunked writer, it never holds the whole body in a buffer. It reads the
template two times, once to get the size and once to write. Thus the memory use is constant, for each page
size.

**A resolver maps names to values.** Your callback receives a placeholder name and
returns the replacement (or `nullptr` for empty). Because the server calls it two times, it
must be deterministic. Values formatted into a `static` buffer must stay valid
across the two passes:

```cpp
static const char *resolver(const char *name) {
    static char buf[32];
    if (strcmp(name, "title") == 0) return "Templating Demo";
    if (strcmp(name, "uptime") == 0) { snprintf(buf, EMBED_SIZEOF(buf), "%lu", millis()); return buf; }
    return nullptr; // unknown -> empty
}
...
send_template(slot_id, 200, "text/html", page, resolver);
```

The writer sends an unknown placeholder, a placeholder that is too long, and a placeholder with no end, as
it is. Thus a template with an error still gives usable output, and does not make the output bad.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Templating/Templating.ino
```

```sh
curl http://<ip>/      # the {{...}} tokens are filled in
```

## Annotated source

The complete sketch ([`Templating.ino`](Templating.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Templating.ino
 * @brief Response templating with {{name}} placeholder substitution.
 *
 * send_template() streams a template, replacing each `{{name}}` token with the
 * value returned by a TemplateVar resolver (nullptr -> empty). The body is
 * walked twice (size, then write) so it is never buffered whole - memory use is
 * constant regardless of page size. Unknown / over-long / unterminated
 * placeholders are emitted literally.
 *
 * Flash, open Serial @ 115200 for the IP, then:
 *   curl http://<ip>/
 */

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static unsigned long hit_count = 0;

// Resolver: map a placeholder name to its replacement. Returned pointers must
// stay valid for the duration of the send_template() call; the resolver is
// invoked twice (sizing pass + write pass) so it must be deterministic.
static const char *resolver(const char *name)
{
    static char buf[32];
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .cap = MMGR_CARCER_MAX, .other = ("title"), .ci = EMBED_FALSE)) == 0)
    {
        return "Templating Demo";
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .cap = MMGR_CARCER_MAX, .other = ("uptime"), .ci = EMBED_FALSE)) == 0)
    {
        ([&]() -> int { static const mmgr_field spec[] = {MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(millis()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)), .spec = spec, .vals = values, .nvals = 1u); }());
        return buf;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .cap = MMGR_CARCER_MAX, .other = ("hits"), .ci = EMBED_FALSE)) == 0)
    {
        ([&]() -> int { static const mmgr_field spec[] = {MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(hit_count))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)), .spec = spec, .vals = values, .nvals = 1u); }());
        return buf;
    }
    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (name), .cap = MMGR_CARCER_MAX, .other = ("heap"), .ci = EMBED_FALSE)) == 0)
    {
        ([&]() -> int { static const mmgr_field spec[] = {MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(ESP.getFreeHeap()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(buf), .cap = (embed_word)(EMBED_SIZEOF(buf)), .spec = spec, .vals = values, .nvals = 1u); }());
        return buf;
    }
    return nullptr; // unknown -> empty
}

// GET / - render an HTML page from a template.
void handle_root(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    hit_count++;
    static const char page[] = "<!doctype html><html><body>"
                               "<h1>{{title}}</h1>"
                               "<p>uptime: {{uptime}} ms</p>"
                               "<p>hits: {{hits}}</p>"
                               "<p>free heap: {{heap}} bytes</p>"
                               "</body></html>";
    send_template(slot_id, 200, "text/html", page, resolver);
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

    on_http("/", HTTP_GET, handle_root);

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("Server started on port 80");
}

void loop()
{
    handle();
}
```
