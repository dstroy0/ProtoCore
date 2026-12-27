# MeshCache - share a warm edge cache across many boards (mesh sibling cache)

This sketch adds to the edge cache ([EdgeCache](../EdgeCache/)). With it, **a group of boards shares one
warm cache**. On a local miss, a node first asks the **sibling peers** in its list, before it goes to the
origin. It gets a fresh copy from the peer that already has the object. Thus **the group gets each object
from the origin once, and not once for each node**. It is the classic "sibling cache" (Squid ICP / HTCP)
pattern, on ESP32 boards.

You need two boards, but no other special hardware. Part 1 starts a temporary origin with one command.

## What occurs here? (the big picture)

Each board holds the same origin in its cache, under the same prefix (for example `/cdn/`), and lists the
other board as a peer. A client asks node **B** for `GET /cdn/logo.png`, and B has never seen it:

- **B has a local miss.** Thus before it touches the origin, it sends a small query, with the content key,
  to node **A** over the sibling link.
- If **A has a fresh copy**, it returns the object _and its `freshness/age_`. B stores it, and serves it
  with **`X-Cache: MESH`**. **The origin never sees B.** The age goes with the object (RFC 9111 age
  propagation). Thus B serves it as fresh for the rest of its life, with no validation round trip.
- If **no peer has it**, B gets it from the origin as usual (`X-Cache: MISS`), exactly as the cache of one
  node does.

A node that answers the query of a peer serves **only from its own local cache**. It never asks its origin
or its own peers again. That rule of one hop stops loops in the group.

The setup is the edge cache setup, with three more calls:

```cpp
EdgeProxy.map(protocore_edge_cache_proxy_span(), "/cdn/", ORIGIN); // prefix -> origin
EdgeProxy.enable(protocore_edge_cache_proxy_span());              // install the cache
listen(MESH_PORT, PROTO_MESH);                                    // open the sibling port
EdgeProxy.mesh_serve(protocore_edge_cache_proxy_span());          // answer peers from the local cache
EdgeProxy.add_peer(protocore_edge_cache_proxy_span(), PEER_IP, MESH_PORT); // a sibling to ask on a miss
```

**Pull only.** Nodes never push objects or removal messages to each other. A node only pulls, when it needs an
object, on a miss. An old sibling copy becomes old at the end of its own TTL. The node that pulls it checks
the freshness again when it arrives. Thus there is no time window of different copies across nodes to
manage.

**Security.** The sibling link is **plaintext**, and you trust each peer in your list to serve you cache
objects. Run the group on a trusted LAN. Do not list a peer that you do not control. The cache never holds
or shares a request with `Authorization`.

## What you need

- **Two** ESP32 boards (node A and node B).
- A computer for the "origin" web server. Part 1 uses a PC or a Raspberry Pi.

## Part 1 - Try it with no special hardware

On a machine on your network (find its IP with `hostname -I` / `ipconfig`), serve a directory as the
origin, and make a file to get:

```bash
echo "hello from the origin" > logo.txt
python3 -m http.server 8000      # serves the current folder on port 8000
```

Flash **both** boards (see Part 2), and write down the IP of each board from Serial. Then:

```bash
# 1) Warm node A: A fetches the origin once and caches it.
curl -D - http://<A_IP>/cdn/logo.txt        # X-Cache: MISS

# 2) Ask node B for the SAME object. B has never seen it. Thus B pulls it from A.
curl -D - http://<B_IP>/cdn/logo.txt        # X-Cache: MESH   <-- served from the peer!

# The origin's terminal shows exactly ONE request (from A). B never hit it.
curl http://<B_IP>/cache/stats              # {"...","mesh_hits":1,"mesh_misses":0,...}
```

Stop the Python origin after step 1, and step 2 **still works**. That proves that B got the object from A,
and not from the origin. Ask B for an object that neither node has. Then `mesh_misses` goes up, and B goes
to the origin (`X-Cache: MISS`).

## Part 2 - Configure the sketch

Open `MeshCache.ino`, and change the lines marked **CHANGE ME**. Flash the **same sketch to the two
boards**. Give each board the IP of the _other_ board as `PEER_IP`:

| Line       | Node A                 | Node B                 |
| ---------- | ---------------------- | ---------------------- |
| `SSID`     | your WiFi name         | your WiFi name         |
| `PASSWORD` | your WiFi password     | your WiFi password     |
| `ORIGIN`   | `http://<host>:<port>` | `http://<host>:<port>` |
| `PEER_IP`  | **node B's IP**        | **node A's IP**        |

`MESH_PORT` (default `7645`) must be the same on the two boards. Open the Serial Monitor at **115200**.
Each board writes its IP and `mesh edge cache in front of ... (peer ...)`.

Static IPs (or DHCP reservations) make this easy. Else check the IP of each board again after it joins,
and change the `PEER_IP` of the other board.

## Troubleshooting

- **B always goes to the origin with a MISS, and never gives MESH.** Check three items. First, A must
  already have the object in its cache (`GET /cache/stats` on A shows `hits`/`stores`). Second, the
  `PEER_IP` of B must be the current IP of A, and `MESH_PORT` must match. Third, the cache must be able to
  hold the object. The cache never shares a `no-store` / `Vary: *` response, or a response that is not
  `200`.
- **`mesh_misses` goes up, but `mesh_hits` stays 0.** B got to the peer, but the peer did not have a fresh
  matching variant. Warm the peer first. Or the object can `Vary` on a request header that did not fit in
  the snapshot (`PROTOCORE_MESH_HDRS_MAX`). Then B goes to the origin, which is safe.
- **`EdgeProxy.add_peer` returned false.** The peer table is full (`PROTOCORE_MESH_MAX_PEERS`), or the host
  string is empty or too long (`PROTOCORE_MESH_HOST_MAX`).
- **A miss with an empty cache is slow.** A miss tries each peer (one after the other, and the first hit
  wins) before the origin. `PROTOCORE_MESH_QUERY_MS` is the limit for each peer. On a fast LAN, keep the peer
  list short and the timeout small.

## Going further

- **More than two nodes.** Call `EdgeProxy.add_peer()` once for each sibling (up to
  `PROTOCORE_MESH_MAX_PEERS`). A miss asks them in order, and the first hit wins. Increase
  `PROTOCORE_MESH_MAX_CONNS` if a node must answer several peers at the same time.
- **`Vary`.** The node that pulls sends a snapshot of its request headers. Thus the peer matches the correct
  variant (for example `Vary: Accept-Encoding`). The snapshot drops a header past
  `PROTOCORE_MESH_HDRS_MAX`. Then the result is a safe miss, and never wrong content.
- **Bigger cache / S3.** The mesh uses the origin buffer of each fetch slot for the peer response, and adds
  no buffer for each slot. But on a classic ESP32, the cache size is still small, for safety. Increase
  `PROTOCORE_EDGE_CACHE_SLOTS` / `PROTOCORE_EDGE_BODY_MAX` on an S3 / PSRAM board.
- **Limits.** The sibling link is plaintext, with no TLS. The peer list is static, with no automatic UDP
  broadcast discovery. Nodes only pull, and do not push a copy or a removal.

## Build and run (PlatformIO)

The cache and the mesh are in the library. Thus the flags must get to the whole build:

```bash
pio ci examples/L7-Application/MeshCache \
  --board esp32dev \
  --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_EDGE_CACHE=1 -DPROTOCORE_ENABLE_HTTP_CACHE=1 -DPROTOCORE_ENABLE_HTTP_CLIENT=1 -DPROTOCORE_ENABLE_EDGE_MESH=1 -DPROTOCORE_EDGE_CACHE_SLOTS=2 -DPROTOCORE_EDGE_FETCH_SLOTS=1 -DPROTOCORE_MESH_MAX_PEERS=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flags from the `build_opt.h` beside the sketch, by itself.)

The size flags make the cache smaller, to fit the smaller DRAM of the classic ESP32. The default values are
4 slots / 2 fetch slots / 4 peers. Remove those flags, or increase the counts, on an S3 / PSRAM board.

---

## How it works inside (for the curious)

On a full local miss, the cache does not go directly to the origin. It builds a mesh request with the
content key: the SHA-256 key of the object, and a snapshot of the request headers for the `Vary` match.
That is a **phase before the origin, in the same async fetch slot**. It asks each peer in turn, over a
`protocore_client` connection to its `PROTO_MESH` port.

The handler of the peer looks for the key only in its **local** store. If it finds a fresh variant, it
writes the entry and streams it back. The entry is the response metadata and the body, with the same codec
as the SD/L2 tier. It also has a small trailer with the freshness and the current age of the object.

The node that pulls puts that into a fresh L1 entry. It sets the age of the entry to the received age. Thus
`edge_current_age()` continues to count from the value of the peer. It verifies that the entry is still
fresh, and serves it with `X-Cache: MESH`.

A peer `MISS`, or the end of the peer list, moves the same slot to the usual origin fetch. `handle()`
drives all of it, and thus a sibling query never stops the worker. The wire codec and the state machine of
the peer query are a pure engine, and the host test `native_edge_mesh` covers them. This code binds their
interfaces to the server, to `protocore_client` and to the cache store.
