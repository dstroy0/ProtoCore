# EdgeCache - hold an upstream origin in a cache at the edge (CDN reverse proxy cache)

This sketch makes the board a **caching reverse proxy edge**. For a `GET`/`HEAD` under a mapped path prefix,
it gets the object from an upstream **origin** once, and holds it in RAM. It serves each later hit directly
from the board.

It obeys `Cache-Control` / `Expires` / `ETag` / `Last-Modified`. It validates each old entry again with a
conditional request. It **never stops the server**: the origin fetch runs async, while the client request
waits. It is the pattern "be a CDN edge, and not only an origin".

You can try it with no special hardware. Part 1 starts a temporary origin with one command.

## What occurs here? (the big picture)

The board maps a **prefix** (for example `/cdn/`) to an **origin** (for example a web server on
`192.168.1.60:8000`). A client requests `GET /cdn/logo.png`:

- **Miss** - the board gets `http://192.168.1.60:8000/cdn/logo.png` from the origin (async). It stores the
  object if the cache can hold it, and serves it with `X-Cache: MISS`.
- **Hit** - the board answers the next request for the same object from RAM, with `X-Cache: HIT`, and no
  origin round trip.
- **Stale** - after the fresh life of the object ends, the board validates it again with the origin
  (`If-None-Match` / `If-Modified-Since`). A `304` makes it fresh again in place (`X-Cache: REVALIDATED`),
  and a `200` replaces it.

The setup is two calls:

```cpp
EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", ORIGIN); // prefix -> origin
EdgeProxy.enable(protocore_edge_cache_proxy_span());              // install the cache
```

The usual `handle()` loop of the server drives the async origin fetch and the send from the cache, with no
extra task. For each request that the cache cannot serve, it **fails open** to the origin or to a `502`.
That is a response that the cache cannot hold, an origin error, or a path with no map.

**Security.** The cache gets objects from the origin that you map, and serves them to each client that can
get to the board. The cache never holds a request with `Authorization`. Map only trusted origins, and keep
the board away from networks that you do not trust.

## What you need

- An ESP32 board.
- A computer for the "origin" web server. Part 1 uses a PC or a Raspberry Pi.

## Part 1 - Try it with no special hardware

On a machine on your network (find its IP with `hostname -I` / `ipconfig`), serve a directory as the
origin:

```bash
python3 -m http.server 8000      # serves the current folder on port 8000
```

Point the `ORIGIN` of the sketch at it (see Part 2: `http://<that-IP>:8000`). Flash the board. Then request
an object **through the board** two times, and look at `X-Cache`:

```bash
curl -D - http://<BOARD_IP>/cdn/somefile.txt   # 1st: X-Cache: MISS (fetched from origin)
curl -D - http://<BOARD_IP>/cdn/somefile.txt   # 2nd: X-Cache: HIT  (served from RAM)
curl http://<BOARD_IP>/cache/stats             # {"hits":1,"misses":1,...}
curl -X POST http://<BOARD_IP>/cache/purge     # {"purged":N}  -> next request misses again
```

The second request never touches the origin. Stop the Python server after the first request. The second
request still works from the cache, until the object becomes old.

## Part 2 - Configure the sketch

Open `EdgeCache.ino`, and change the lines marked **CHANGE ME**:

| Line       | Set it to                                                 |
| ---------- | --------------------------------------------------------- |
| `SSID`     | your WiFi network name                                    |
| `PASSWORD` | your WiFi password                                        |
| `ORIGIN`   | the upstream base URL, `http://<host>:<port>` (plaintext) |

Flash, and open the Serial Monitor at **115200**. You see:

```
IP: 192.168.1.77
edge cache in front of http://192.168.1.60:8000
GET http://192.168.1.77/cdn/<path> - X-Cache: MISS then HIT
GET /cache/stats for counters; POST /cache/purge to invalidate /cdn/
```

## Troubleshooting

- **Each request is a MISS.** The cache cannot hold the response. The origin sent
  `Cache-Control: no-store`/`private`, `Vary: *`, a status that is not `200`, or a body larger than
  `PROTOCORE_EDGE_BODY_MAX`. The proxy sends each such response through, and does not hold it.
- **`502 Bad Gateway`.** The board could not get to the origin, or the origin had a timeout
  (`PROTOCORE_EDGE_FETCH_TIMEOUT_MS`). Or the response was larger than the fetch buffer
  (`PROTOCORE_EDGE_FETCH_BUF`). Check `ORIGIN`, and check that the origin runs.
- **`EdgeProxy.map` returned false.** The map table is full (`PROTOCORE_EDGE_MAP_MAX`). Or you gave an
  `https://` origin, and the cache accepts only plaintext origins.

## Going further

- **The cache size.** The default values are small, to fit a classic ESP32: `PROTOCORE_EDGE_CACHE_SLOTS`
  entries of up to `PROTOCORE_EDGE_BODY_MAX` bytes each. On an S3 / PSRAM board, increase both for a larger,
  more useful cache.
- **`Vary`.** The cache holds each response that does `Vary` on request headers (for example
  `Accept-Encoding`) as a separate variant, and matches it for each request. It does not hold `Vary: *`.
- **Origins are plaintext `http://`.** The library has no TLS engine for a client. Thus the cache cannot get
  an `https://` origin, and it rejects it, and does not get it as plaintext.
- **Range / `206`.** Build with `-DPROTOCORE_ENABLE_RANGE=1`. Then an object in the cache serves a
  `Range: bytes=...` request as `206 Partial Content`, with a `Content-Range` header, and streams only the
  requested window. Each full hit then sends `Accept-Ranges: bytes`. A range that the cache cannot satisfy
  gets `416`. It supports only one range, and a request with more than one range gets a full `200`, as
  RFC 7233 §3.1 allows.

    ```bash
    curl -r 10-40  http://<board>/cdn/test.txt   # -> 206, Content-Range: bytes 10-40/<len>
    curl -r 999999- http://<board>/cdn/test.txt  # -> 416 Range Not Satisfiable
    ```

- **Persistence (SD).** Build with `-DPROTOCORE_ENABLE_DBM=1 -DPROTOCORE_ENABLE_WAL=1`. Then the sketch
  mounts a dbm store with a WAL on an SD card, and binds it as an **L2 tier**. When the RAM (L1) tier
  removes an entry, the entry goes to SD. After a reboot, the store reads its log again, and the set of entries
  stays.

    The cache serves a stored entry after one new validation (a low cost conditional GET → `304`), and does
    not download it again. The reason is that its freshness is not reliable across a reboot. Only entries
    with a validator (`ETag` / `Last-Modified`) go to SD. Those are exactly the entries that a `304` can make
    fresh.

    Increase `PROTOCORE_DBM_VAL_MAX` toward `PROTOCORE_EDGE_BODY_MAX + ~470`, and thus full size bodies fit in
    one SD record. A larger entry stays only in L1. Watch `l2_spills` / `l2_promotes` in `GET /cache/stats`.

    The dbm index is fixed RAM (`PROTOCORE_DBM_SLOTS` keys). On a classic ESP32, the default of 256 does not
    fit with the cache and the SD driver. Make it smaller (for example `-DPROTOCORE_DBM_SLOTS=32`), or use an
    S3 / PSRAM board.

## Build and run (PlatformIO)

The cache is in the library. Thus the flags must get to the whole build:

```bash
pio ci examples/L7-Application/EdgeCache \
  --board esp32dev \
  --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_DBM=1 -DPROTOCORE_ENABLE_WAL=1 -DPROTOCORE_ENABLE_EDGE_CACHE=1 -DPROTOCORE_ENABLE_HTTP_CACHE=1 -DPROTOCORE_ENABLE_HTTP_CLIENT=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1"
```

(The Arduino IDE reads the flags from the `build_opt.h` beside the sketch, by itself.)

---

## How it works inside (for the curious)

`EdgeProxy.enable()` registers a **middleware** step that runs before the route match. It also puts an
async fetch **poll hook** in the HTTP slot pump.

For a request under a mapped prefix, the middleware calculates a canonical cache key (method + host + path,
as a SHA-256 digest), and looks for it. It serves a fresh hit immediately, with the chunked send pump of
constant memory.

A miss or an old entry opens a `protocore_client` connection to the origin, and sends the (conditional)
request. Then it **holds** the client request, and returns with no response. On each `handle()` tick,
the poll hook reads the origin response into a bounded buffer.

When the response is complete, the cache stores the entry (or the 304 makes the old copy fresh again). It
then streams the body from the cache to the client that waits. The freshness, validator, key and store logic is a
pure engine, and the host test `native_edge_cache` covers it. This code binds its interfaces to the server
and to `protocore_client`.
