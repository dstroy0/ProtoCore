# HttpDelivery - an app shell that loads instantly and refreshes in the background

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_HTTP_DELIVERY`, `PROTOCORE_ENABLE_FILE_SERVING`, `PROTOCORE_ENABLE_RANGE`, `PROTOCORE_ENABLE_MNT`, `PROTOCORE_ENABLE_WEB_ASSETS`

## What this example teaches

A small device is a **slow origin**. It can be busy with another client, it can have a throttle, or it
can be in sleep mode. Three standards make that acceptable to a browser, and this wires all three together.

**1. `stale-while-revalidate` (RFC 5861).** `set_cache_control_swr(60, 300)` sends
`Cache-Control: public, max-age=60, stale-while-revalidate=300` on each served file. For 60 s, the client
only uses its copy. For 300 s after that, it can use the old copy **and** get a new copy in the
background. The page never blocks to wait for this device.

The same `protocore_delivery_cache_control` core builds the header and gives the `protocore_delivery_swr`
decision. Thus the two cannot become different.

**2. A service worker.** `protocore_http_delivery_serve_sw()` registers two routes:

| HttpRoute        | Serves                                                         |
| ---------------- | -------------------------------------------------------------- |
| `/sw.js`         | the worker (flash-resident asset)                              |
| `/precache.json` | the versioned manifest from `protocore_delivery_sw_manifest()` |

The worker puts the listed shell in its cache first. Then it serves the shell with
`stale-while-revalidate` **on the client side**. Thus a second visit shows the page, and does not touch
the device at all. It also works while the device is offline or in sleep mode. The name of the cache is the
manifest `version`. Thus a new version makes the old shell not valid, exactly one time.

**3. Byte ranges (RFC 7233).** The file server already does this (`PROTOCORE_ENABLE_RANGE`). A client
gets only the new end of a log with `Range: bytes=N-`, and gets a `206`. This code is in
`network_drivers/application/http_range.h`, the one owner of the range math. The edge cache shares it.
`services/http_delivery` does **not** have a second parser, and that is the design.

## Verified on hardware

**Verified on hardware**, on an **ESP32-P4** (Waveshare, wired Ethernet), with real files from its **SD
card**. The file has 1000 bytes of `0123456789`, again and again:

```
GET /files/protocore_test.txt
  HTTP/1.1 200 OK
  Accept-Ranges: bytes
  Cache-Control: public, max-age=60, stale-while-revalidate=300

Range: bytes=10-19    -> 206, "0123456789", Content-Range: bytes 10-19/1000, Content-Length: 10
Range: bytes=-5       -> 206, "56789"          (suffix form, last N)
Range: bytes=995-     -> 206, "56789"          (open-ended tail)
Range: bytes=5000-6000-> 416 Range Not Satisfiable, Content-Range: bytes */1000

GET /precache.json -> {"version":"1.0.0","precache":["/","/index.html","/app.css"]}
GET /sw.js         -> 3350 bytes, Content-Type: application/javascript
```

Each range form returns exactly the expected bytes. The range that the server cannot satisfy returns 416
with the `bytes */size` form that RFC 7233 requires, and not a short 206.

## Bumping the shell

`SHELL_VERSION` is the cache key. When you change a file in the cache, **also** increase the version.
Else each client uses the old shell until its cache removes it:

```cpp
static const char *const SHELL[] = {"/", "/index.html", "/app.css"};
static const char *SHELL_VERSION = "1.0.0";   // bump when SHELL contents change
```

The server builds the manifest again for each request. Thus the list and the version can change at run
time, and no old copy stays. If it does not fit `PROTOCORE_DELIVERY_MANIFEST_BUF`, the route answers
**500**. It does not send cut JSON, which a worker cannot read.

## Tunables

| Flag                              | Default | Meaning                                |
| --------------------------------- | ------- | -------------------------------------- |
| `PROTOCORE_DELIVERY_PRECACHE_MAX` | 16      | most paths a manifest may list         |
| `PROTOCORE_DELIVERY_MANIFEST_BUF` | 512     | buffer the manifest JSON is built into |

## Build footprint

| Board    | Flash           | RAM |
| -------- | --------------- | --- |
| ESP32-S3 | 967,120 B (73%) | -   |
| ESP32-P4 | 740,230 B (56%) | -   |

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_WEB_ASSETS=1 -DPROTOCORE_ENABLE_HTTP_DELIVERY=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_RANGE=1 -DPROTOCORE_ENABLE_MNT=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/HttpDelivery/HttpDelivery.ino
```
