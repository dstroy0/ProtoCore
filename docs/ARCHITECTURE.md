# Architecture & internal data piping

This document shows how bytes and control flow move between the OSI-style layers, and which
module owns each concern that crosses a layer. The rule is **one owner for each concern that
crosses a layer, behind a clean API**. No layer reaches into the internal state of another layer.
A function that needs a resource asks the owner of that resource for it. The data axis gives the
owner of RX, TX, the window, the events, the memory, the stream bodies and the client I/O. The
dispatch axis gives how each protocol connects, and each protocol uses the same single interface,
with no special case.

## Layers

```
src/network_drivers/
  physical/     WiFi / Ethernet bring-up, link state
  datalink/     L2 framing concerns
  network/      IPv4 / interface tagging (protocore_if_kind: STA vs AP)
  transport/    lwIP raw-API callbacks, the per-connection RX ring, the TcpEvt
                event queue, and the ConnPool I/O API. OWNS all socket I/O.
  tls/          the TLS 1.3 engine (record + handshake, BIO on the transport) - plaintext <-> ciphertext
  session/      worker task(s), event dispatch (server_tick), deferred-callback
                queues, the ProtoHandler dispatch table
  presentation/ http_parser, websocket, telnet, ssh, sse - turn a byte stream
                into requests/frames
  application/  routes, handlers, serve_file / send_chunked pumps,
                WebDAV
src/services/         mqtt, modbus, opcua, snmp, coap, ... (protocol features)
include/MMgr/   the memory manager: the two pools every borrow comes from
                (plaintext, secure), the arena mechanism under both, the byte
                region that carries its own bound (span), and every operation
                that moves a byte (memor, cellul, scrut, endian, anularis, verba,
                frame). See "mmgr" below.
src/shared/  layer-agnostic primitives shared across the tree so
                logic is never duplicated: crc.h (one parameterized CRC engine),
                hex.h (base-16), mime.h (the Content-Type vocabulary), utf8.h
                (RFC 3629 validation), http_date.h (IMF-fixdate), ip.h (a
                family-tagged IP address), can.h, pcap.h, log.h, speed_opt.h and
                time_compat.h. src/protocore_types.h (the only place <stdint.h>
                appears) sits at the top of src/, not here. Two more shared
                concerns live in their natural module instead of here: base64url
                (base64 module, used by JWT + OIDC) and host->IP resolution
                (network_drivers/application/dns/dns_resolver, used by the
                server-adjacent code AND the TCP client; a client has one DNS owner).
test/core_setup/     NOT under src/: board profiles (per-die sizing and capability
                macros), the crypto HAL, and the protocore_platform selector.
```

## Two threads, two boundaries

The server is a 2-thread system, and each hazard between layers lives on one of two
boundaries:

1. **tcpip_thread (Core 0, producer)** runs the lwIP callback functions.
   `lowlevel_recv_cb` copies an inbound segment into the RX ring of the connection.
   Then it puts a `TcpEvt` on the queue. `lowlevel_sent_cb` wakes the owner worker.
   `listener_accept_cb` assigns an owner worker to a new slot.
2. **worker task(s) (Core 1, consumer)** run `service_once()` -> `server_tick()`.
   It reads the event queue through `dispatch_event` -> `ProtoHandler::on_data`.
   Then each slot runs its pump: `on_poll`, the HTTP/WS/SSE inline pump and the
   file and chunk send pumps.

Synchronization primitives between the threads (no lock on the hot path):

- `_Atomic` (acquire/release) on `TcpConn.state`, `rx_head`, `rx_tail`.
- The FreeRTOS `TcpEvt` queue (producer -> owner worker).
- `tcpip_api_call` moves each call from the application to lwIP onto tcpip_thread (see TX below).

## TX path - clean, single owner (transport)

Every layer that sends bytes calls the transport API; nobody calls lwIP `tcp_*`
directly:

```
app / presentation  -->  ConnPool.send / ConnPool.flush / ConnPool.sndbuf
                         (TLS slots route through protocore_tls_write)
                              |
                         protocore_net_call_marshal (PROTOCORE_OP_*)  -->  tcpip_thread: tcp_write / tcp_output
```

The **same rule covers each raw lwIP call, not only application data**. These modules send
each `tcp_*` and `udp_*` call through `tcpip_api_call`: the TCP listener start
(`TcpListener.add` / `TcpListener.stop`), the UDP transport (`protocore_udp_*`) and the
outbound client (`TcpClient`) and the DNS resolver. SNMP, CoAP, the captive DNS,
syslog and telemetry use the UDP transport. This rule is mandatory on arduino-esp32 3.x.
There, the core lock of lwIP asserts on a raw call from each task but `tcpip_thread` (see
`docs/BUGS.md`). This layer exists only to keep raw lwIP out of the application and worker tasks.

## RX path - one owner for the window and the drain

Inbound:

```
tcpip_thread: recv_cb  -->  copy into TcpConn.rx_buffer (advance rx_head)  -->  post EVT_DATA
worker:       server_tick -> dispatch_event -> on_data  -->  drain the ring (advance rx_tail)
```

**Flow control of the receive window: one owner (transport).** `recv_cb` does not send an
ACK on copy. The worker calls `ConnPool.ack_consumed` once for each slot on each loop. Then
the transport opens the TCP window again by the exact count of bytes that the worker read
since the last ACK. This is ACK on consume, and `tcp_recved` goes through `tcpip_api_call`.
So the window follows the ring occupancy, and a slow consumer cannot overflow the ring.

**TCP requirement:** `RX_BUF_SIZE >= TCP_WND`, because a window larger than the buffer is not
possible to offer. See the RX deadlock of flow control in `docs/BUGS.md`.

**Read API of the RX ring: one owner (transport).** A consumer does not index `rx_buffer` or
move `rx_tail`. It reads through the transport read API: `ConnPool.available` /
`ConnPool.read_byte` / `ConnPool.read` / `ConnPool.peek` / `ConnPool.consume`.
`transport/tcp/protocol/protocol.h` has their prototypes, with one consumer for each slot.

These modules use the API: `presentation.c` (HTTP and the TLS pump), `websocket.c`,
`telnet.c`, `src/network_drivers/presentation/ssh/network/network.c` (the SSH socket
interface) and the ring services `modbus.c` / `opcua.c`. Their `ring_peek/consume/avail`
functions are thin adapter functions over the API. The read functions only consume. The
single `ConnPool.ack_consumed` call of the worker on each loop opens the window again. So
one place moves the ring indices to read, and one place sends the ACK.

## Outbound clients - the unified client transport (TcpClient)

The clients of the device (`http_client`, `mqtt`, `ws_client`) do not each own a raw lwIP
stack. They share **`TcpClient`** (`network_drivers/transport/tcp/client/client.*`), the
client peer of the server transport. It is a small fixed pool of outbound connections with
the same rules. Each raw `tcp_*()` call goes to tcpip_thread, each connection has a wire ring,
and the window opens on consume. `TcpClient.read` opens the window again as the caller reads,
and `PROTOCORE_CLIENT_RX_BUF >= TCP_WND`. So the client and the server share one model of flow
control.

A TLS client puts `protocore_tls_client_session_*` on top, and points the BIO at
`TcpClient.send` / `TcpClient.read`. The ring carries ciphertext.

The `rx` ring in `mqtt.c` / `ws_client.c` is a separate **plaintext frame buffer**. For TLS,
it holds the bytes after decryption, and the protocol parser reads it as its assembly buffer.
Only that module owns it. It is the client mirror of the `http body[]` of the server, beside
the `conn_pool` wire ring. It does not cross a layer, and it is correct as it is.

The two transport layers use ONE shared primitive for the whole ring: the `anularis` table of
`memoria_anularis` in MMgr. It holds the SPSC index state, the drain math
(`anularis.available / read_byte / read / peek / consume`) AND the fill math
(`anularis.vacant / put`). The server (`ConnPool` + `recv_cb`) and the client (`TcpClient`)
are thin wrapper layers over it. So the ring invariants live in one place, and no layer writes
them by hand: the wrap, the order and the lossless flow control. Each of the two receive
callback functions puts each `pbuf` span into the ring with one `anularis.put` call. One
producer moves `head` and one consumer moves `tail`, and thus the acquire/release order is
correct between Core 0 and Core 1.

## Streaming-body hooks - slot-aware

The three hooks of `http_parser_set_stream_hooks(begin, data, abort)` are global, with one set
for the build. The last call to register them wins, and thus OTA, upload and WebDAV stream bodies
are mutually exclusive in a build. Each of the three takes `HttpReq*`, and thus a sink can keep a
state for each connection. WebDAV holds a PUT state for each slot (`s_davput.put[MAX_CONNS]` in
`src/server/io/webdav_handler/webdav_handler.c`), and each connection streams to its own file.
So two concurrent PUT requests do not write over each other (`docs/BUGS.md`). On the hardware,
4 parallel PUT requests with distinct payloads all arrive with each byte correct.

## Ownership: current vs target

| Concern              | Owner (target)              | Status                                             |
| -------------------- | --------------------------- | -------------------------------------------------- |
| Socket TX            | transport `ConnPool`        | DONE                                               |
| RX receive window    | transport                   | DONE (`ConnPool.ack_consumed`, ack-on-consume)     |
| RX ring read/drain   | transport (read API)        | DONE (`ConnPool.read*`; consumers off the ring)    |
| Streaming sink state | per-slot, slot-aware        | DONE (`s_davput.put[MAX_CONNS]`, slot-aware hooks) |
| Event routing        | session (owner queue)       | DONE                                               |
| Working memory       | mmgr `plain` (per slot)     | DONE (worker resets it per dispatch)               |
| Key material         | mmgr `secure` (per slot)    | DONE (disjoint region; reclaiming wipes)           |
| Byte moves / parsing | mmgr (`mem`, `str`, `swar`) | DONE (one owner per operation)                     |
| Outbound client I/O  | transport (`TcpClient`)     | DONE (pooled, ack-on-consume; all clients use it)  |

## Protocol dispatch (Layer 5) - how every protocol plugs into the core

The data axis above gives the owner of RX, TX, the window and the events. This section gives
the _other_ axis: how each application protocol connects to that data path. The rule is the
same: one interface for each protocol. Item 5 below gives the one exception.

**The interface: `ProtoHandler` (`server/core/proto_handler.h`).** A connection-oriented (TCP)
protocol is a table of four callback functions, each of which can be `NULL`, with `ProtoConn`
as the key:

```c
struct ProtoHandler { on_accept; on_data; on_close; on_poll; }; // all take a slot index
```

`dispatch_event()` sends each `TcpEvt` from the queue to `on_{accept,data,close}` by
`conn_pool[slot].proto`. `handle()` calls `on_poll` for each active slot.

Each handler reads its bytes through the transport RX API, and never through the internal
state of the ring. `ConnPool.read` gives a copy, and `ConnPool.peek`+`ConnPool.consume` gives
the bytes with no copy. Each handler writes through `ConnPool.send`/`ConnPool.flush`. So
Telnet, SSH (+ `PROTO_SSH_RFWD`), Modbus and OPC UA all have one shape. Each is a module that
exposes a `ProtoHandler`, and it touches the core only through those two APIs.

**Connectionless (UDP) services** (SNMP, CoAP, DNS, syslog, flow export) connect through a
_different_ interface, which is separate by design: `UdpListener.listen` (port, handler,
handler_ctx). It is one callback function, with one datagram in and one datagram out. This
difference is correct, and it is not a defect. UDP has no accept, close or slot lifecycle. So the slot table of `ProtoHandler` does not fit it. Two transport models have two matched
interfaces.

**The request and response core does not depend on the protocol or its version.** Each
version (HTTP/1.1, HTTP/2 and HTTP/3) becomes the shared `HttpReq`, and each goes to one
`match_and_execute` / route / `Handler`. The response goes back through the symmetric **TX
interface**: a `protocore_resp_sink_fn` function pointer for each connection
(`http_resp_sink[slot]`, `session.h`). HTTP/2 sets it at ALPN, and HTTP/3 sets it at dispatch.
Where it has a value, `send_text()` / `send_empty()` call
`http_resp_sink[slot](slot, code, content_type, payload, body_len)`. `h2` frames the reply as
HEADERS+DATA on the stream, and `h3` sends an HTTP/3 response on its QUIC stream.

Where it has no value, they build the HTTP/1.1 message. So the response methods name no
protocol. It is the TX side of the RX `ProtoHandler` interface: the request decode and the
response encode both sit behind one interface for each connection.

### The request lifecycle in full

This chart is the full form of the simple chart in the README. It has the same waterfall from
top to bottom, and it shows each public API method, each registered protocol and each Layer-6
module on disk.

<!-- BEGIN GENERATED API FLOW DETAIL (tools/ci_tooling/generate/gen_api_flow.py) -->

<!-- prettier-ignore-start -->

> `tools/ci_tooling/generate/gen_api_flow.py` writes this block from the public API, `protocore_builtins.c` and `presentation/`. Do not change it by hand. This is the full form of the simple request chart in the [README](../README.md). It has the same waterfall from top to bottom, and it shows each public method, each registered protocol and each Layer-6 module on disk. The color is the OSI layer, and the green path is the response. Mermaid source: [`diagrams/api_flow_detail.mmd`](diagrams/api_flow_detail.mmd).

<img alt="Full request lifecycle with every method, protocol, and module" src="diagrams/api_flow_detail.svg">

<!-- prettier-ignore-end -->

<!-- END GENERATED API FLOW DETAIL -->

### How each protocol plugs in

1. **`session.c` (L5) does not depend on a protocol.** The dispatch code owns only the mechanism
   (register / look up / route / drain), and it names no protocol. The handler of each
   protocol lives in its own module. A pure function gives it (`HttpConn.proto_handler` in
   presentation, `ssh_protocore_handler()` in ssh/server, ...). That function has no
   dependency on the session layer. The single policy file `protocore_builtins.c`
   (`src/server/`) maps each built-in protocol to its function behind its feature flag.
   `proto_get()` calls `protocore_register_builtins()` once, on first use. So the native
   harness works before `proto_begin()`. To add a protocol, write its module and one guarded
   line in `protocore_builtins.c`. Do not change the dispatch code. The SSH listener for remote
   forward registers itself from its own optional `protocore_ssh_forward_begin()`.

2. **The HTTP TLS/h2/ws data pump is in L6.** `presentation.c` (Layer 6, the HTTP connection
   glue) owns the HTTP `ProtoHandler`. It holds `http_evt_{accept,data,close}` and `tls_data`.
   `tls_data` holds the TLS handshake pump and the ALPN "h2" detection. It also holds the
   WebSocket upgrade check before the HTTP/1.1 parser. L5 does not include TLS, http2,
   WebSocket or http_parser.

3. **The poll of HTTP uses the same `on_poll` interface.** The HTTP poll holds the file and
   chunk send pumps and the WebSocket and SSE drain. It also holds the parse of the next request
   on a persistent connection, and the request dispatch. It is bound to an instance, because it
   sends work into the route table. `protocore_http_on_poll()` holds it, as the `on_poll` of
   the HTTP `ProtoHandler`. `HttpConn.set_poll` sets it, in the same way as the
   `http_resp_sink` TX interface. `service_once()` sets it at its top. The worker dispatch
   loop calls `on_poll` the same way for **each** protocol, and HTTP too. The loop names no
   protocol and has no special case. The singleton poll functions (`ssh`, `rfwd`) gate on
   `CONN_ACTIVE` in their own `on_poll`.

4. **The response path is behind one TX interface.** `send_text()` / `send_empty()` do not
   branch on `conn->h2` / `conn->h3`. A protocol that frames its own response sets a
   `http_resp_sink[slot]` function pointer: h2 at ALPN, h3 at dispatch. The response methods
   go through it. So the L7 response functions name no protocol. This is the TX side of the
   RX `ProtoHandler` interface. To add a protocol that frames its own response, set one
   `http_resp_sink`. Do not change the response functions.

5. **TLS is an inline transform in the HTTP handler**, not a wrapper that other protocols can
   use. So only HTTP can have TLS around it. This is acceptable and part of the design. SSH
   carries its own crypto, and Telnet, Modbus and OPC UA are plaintext by definition.

In sum, L5 is pure dispatch. Each protocol, HTTP too, lives behind the same interface through
its own module. The request decode goes through the `ProtoHandler` interface (accept / data /
close / **poll**), and the response encode goes through `http_resp_sink`. The worker dispatch
loop names no protocol and has no special case. HTTP plugs in the same way as SSH, Telnet,
Modbus or OPC UA. The one exception is item 5: TLS is an inline transform for HTTP only.

## mmgr - the memory manager (`include/MMgr/`)

One module owns each byte that the library gives out, and each operation that moves a byte.
No code under `src/` has working storage of its own. A caller takes bytes from a pool. Only
the pool knows where the bytes are, how many there are and who can reach them.

This is the general rule, applied to memory: **a function that needs a resource asks the
owner of that resource for it.** It does not reach past the owner, it does not keep a private
copy, and it does not decide where the bytes live. For memory, the owner is MMgr, the answer is
the plaintext pool or the secure pool, and the request is a call.

```
include/MMgr/src/
  locus_carcerum/                 the double-ended allocator under both guards; reclaiming a maximum-security cell wipes
  spatium/                        mmgr_span / mmgr_cspan - a byte region that carries its own bound
  octetus_introitus_exitus/       the byte verbs: append into a span, take out of a cspan
  endian/                         a fixed width moved between an integer and the bytes at a pointer
  bitorum_introitus_exitus/       LSB-first bit writer (DEFLATE, ssh zlib)
  proximus_operor/                the raw load and store
  verbum_scrutor/                 lane math - one word treated as its byte lanes, branchless
  memoria_operor/                 the span walks (`memor`): cpy, move_down, move_up, cmp, chr, set
  cellularum_laboro/              the bounded-run walks (`cellul`): len, diff, eq, starts, find, copy, to_*
  verba_scribo/                   bounded no-heap builder into bytes the caller already owns
  numeros_scribo/                 declarative frame builder: a frame is a static table of typed fields
  fractio/                        a double read as the three fields it is
  memoria_anularis/               the SPSC byte ring, the segment ring, and the loculi
  memoria_externa/                DRAM-vs-PSRAM placement policy
  memoriam_praetereo/             DMA channel ingest / egress (MMGR_ENABLE_DMA)
```

### Two pools, one mechanism

`LocusCarcerum` is the mechanism, and there is exactly one of it. It is one contiguous region
with two allocation ends that grow toward each other, and the free space floats in the middle.

```
[ persistent  --grows up-->        | free |        <--grows down--  scratch ]
  low addr                    (floating boundary)                   high addr
```

The **persistent** end is a free list with first fit. A block goes free in each order, two
free blocks side by side join, the top block shrinks, and the bytes come back zeroed. The
**scratch** end is a bump with O(1) reset and mark/release save points, aligned up to
`MMGR_CARCER_ALIGN` (the machine word). The side that needs room takes it, and both ends fail
closed (NULL) before they can cross.

`protocore_arena_set` chains a DRAM base and a PSRAM extension. A borrow takes the first region
that fits, and a free goes to the owner region by its address. It uses no heap and no stdlib,
and all its state is in `LocusCarcerum` with no global. So the host tests run it.

`MinimumSecurityGuard` and `MaxSecurityGuard` are **not** a second allocation mechanism. Each is
an access layer that builds that one mechanism over its own storage, with a size
fixed at compile time. It decides who can reach it. `server/core/worker` is the only module in
`src/` that names `LocusCarcerum`.

|                    | plaintext (`plain`)                 | secure (`secure`)                                              |
| ------------------ | ----------------------------------- | -------------------------------------------------------------- |
| holds              | anything whose bytes are not secret | key material only                                              |
| hand-out           | uninitialized                       | uninitialized                                                  |
| reclaim            | release the cell                    | **wipe, then** release the cell                                |
| who reclaims       | the borrower, one release per cell  | the borrower, one release per cell                             |
| long-lived storage | the persistent tier                 | `secure.persist_span()`, the persistent tier                   |
| per-slot size      | `PROTOCORE_PLAINTEXT_ARENA_SIZE`    | `PROTOCORE_SECURE_ARENA_SIZE`, derived from the enabled crypto |

Only one thing selects the pool: whether the contents are secret. Lifetime is not the axis,
because the plaintext pool and the secure pool each carry borrow cells of long and of short life. These are plaintext:
the public point of a peer, a ciphertext on its way out and a buffer that holds an outbound
frame. In the secure pool, they only make the room for real secrets smaller.

### One slot per worker, and a borrow needs no lock

Each pool has one arena for each slot: one for each server worker (`PROTOCORE_WORKER_COUNT`),
and the **ghost** at `PROTOCORE_GHOST_WORKER_SLOT`, the slot of the library. A borrow
gets its slot from `protocore_worker_self()`, and never takes one as an argument. A borrow
cannot cross workers, and the bump needs no lock. A caller that is not a server worker goes to
the ghost, not to worker 0. Under `PROTOCORE_DEBUG_CHECKS`, each slot records the first
execution context that touches it, and asserts on a second one. Thus a mistake between Core 0 and
Core 1 becomes an immediate visible failure.

That identity lives in `arena.h`, with the thing that it indexes. MMgr controls access to the
memory. So it owns the identity that the access control uses as its key. To start, wake and
stop those workers is scheduling, and that stays in `server/core/worker.h`.

### Who reclaims what

- **Plaintext: the function that takes the borrow.** The function that takes a cell with `temporary_buf_alloc()` gives it
  back with `protocore_plain_guard()->persistent_buf_release(cell, protocore_plain_owner())`. It does
  this on each path out of the function. The order of the releases is not important. A plaintext
  release does not set the cell to zero. Use `mmgr_zero_buf()` before the release if the cell must be zero.
- **Secure: the function that takes the borrow, and the release does the wipe.**
  `protocore_secure_guard()->persistent_buf_release()` sets the cell to zero **before** the cell
  block takes it back. So the bytes are already zero at the instant that they become free again.
  No window exists in which the next borrow gets the key material of the previous owner. The
  wipe is part of the structure, and thus no return path has to remember it. `mmgr_zero_buf()` is the
  same primitive for storage that was never in a pool.
- **Secrets with a long life: the persistent end.** `secure.persist_span(n)` takes the end that
  no mark walks. A credential table or a key schedule, bound once at setup, survives each
  release and each reset, and it comes back zeroed.

### Ownership is an address range

The plaintext pool and the secure pool are separate regions, and thus the pointer alone gives the
owner.
`protocore_plain_guard()->who_owns_buf()` and `protocore_secure_guard()->who_owns_buf()` each do
one subtraction and one compare against an extent fixed at compile time. They use no loop, no
comparison for each slot and no metadata for each allocation. By construction, the two are
mutually exclusive: a secret can never go where plaintext must go, or the reverse. A pointer
below the base has a very large offset after the subtraction, and it fails the same bound as a
pointer past the end. Thus an overrun cannot test as inside.

`slot_of()` gives the slot. An assert can check that a borrow that comes back belongs to the
worker that calls.

`high_water()` reports the peak that a slot reached, and that is the number for the arena size.
Only `bind()` names the storage of each pool, on the allocation path. So `--gc-sections`
removes the whole block from firmware that never takes a borrow. For this reason, `reset()`
must not bind.

### Every TU declares its own worst case

A pool size is not a number that someone selects. Each translation unit states the bytes of the
worst case that it takes in a single call. That is a `PROTOCORE_WORK_*` constant in
`protocore_config.h`. The module that owns the working set proves it where its structure lives:

```c
static_assert(sizeof(ChachapolyWork) <= PROTOCORE_WORK_CHACHAPOLY, "...");
```

`PROTOCORE_SECURE_ARENA_SIZE` is then the **sum** of the terms of the modules in the build,
each behind its feature flag. A build pays only for the code that it has. The sum is a strict
upper bound, however those working sets go one inside another. A figure from the deepest call
path is only correct while the call graph stays as it is. The sum gives certainty for a little
slack.

Thus a module whose working set grows past its constant **fails the build, and the error names
the module**. It does not use all of the pool at run time on a part that no one watches. These
are sizes and not positions. So nothing couples one module to another. The order is not
important, and a new module moves no other module.

### The only memory outside the pools, and how bytes cross it

The RX rings are the one exception: `TcpConn::rx_buffer[]` in the static `conn_pool`, and the
UDP datagram rings. The producer is not a worker, because `tcpip_thread` fills them. So they
cannot be a borrow from the slot of a worker. The owner worker reads its ring into a pool
borrow, and from there on, each byte is in a pool:

```
tcpip_thread  -->  rx ring (conn_pool / udp)          the only memory outside the pools
worker        -->  drain into a plain or secure borrow
handler       -->  parse, decrypt, build, all in pool bytes
worker (TX)   -->  drain the borrow straight to the wire
```

TX is the mirror. The send functions read out of a plaintext or a secure borrow on the owner
worker, and they write to the wire. On the way out, no byte goes into a third buffer.

### The byte layer

The borrow and the move live in the same library, because both are about memory that the
library owns. Each operation below acts on a pool borrow, and each one has one definition. Thus
a fix goes into one place, and each codec gets it.

- **`mmgr_span` / `mmgr_cspan`** (`spatium`, the `spat` table): a span is a region and a cursor
  into it. `mmgr_span` is a buffer under fill. It holds the bytes, how far the writer went and
  a sticky `overflow` flag. `mmgr_cspan` is a buffer under read, with a sticky `err` flag.
  `spat.ok` tells whether a span has storage and has no overflow.
- **`memor`** (`memoria_operor`): the span walks `cpy`, `move_down`, `move_up`, `cmp`, `chr`
  and `set`. They move whole words first, then the rest of the bytes one at a time.
  `memor.cmp` is not constant time. Thus a secret comparison uses `protocore_ct_eq`
  (`src/crypto/ct_eq/ct_eq.h`).
- **`cellul`** (`cellularum_laboro`): the bounded string walks, such as `len`, `diff`, `eq`,
  `starts`, `find`, `copy` and the `to_*` number parse. A cap from the caller bounds each walk.
- **`lane` / `mask` / `word`** (`verbum_scrutor`): the SWAR byte tests under the walks. One
  machine word holds one lane for each byte, and one test covers the whole word. Byte order
  enters only through `EMBED_BIG_ENDIAN` in its tables. Nothing in it walks a buffer.
- **`proxim`** (`proximus_operor`): the typed load and store calls. `load16` through `put64`,
  `load`, `put` and `read` take each address. The four `al_` entries need an address aligned
  for their type.
- **`verba_*`** (`verba_scribo`) and **`numer`** (`numeros_scribo`) write into bytes that the
  caller already owns, and they never take memory from a pool. Each `verba_*` write returns the position after
  what it wrote. So the calls chain. An entry that does not fit returns `cap`, and each later
  entry then sees no room. A `numer` spec is a static `mmgr_field` array that ends in
  `MMGR_FK_END`, and one engine walks it.
- **`anularis`** (`memoria_anularis`) holds the SPSC byte ring that the two transport layers
  share (see the RX path above). It also holds a segment view over the ring and the `loculus`
  records.

## Multi-vendor portability (ESP / STM / RP / TI ...)

The library is already OSI-layered, and the code prefix (`protocore_` / `PROTOCORE_`) is neutral
to the vendor. But three layers still hold ESP details: the board profiles,
the crypto accelerator HAL and the physical layer (EMAC, PHY, register access, lwIP glue).
The goal is to **move the neutral majority into common areas, and let the preprocessor pull in
exactly one vendor backend for each build**. Then STM32 (then TI Sitara / CC32xx, RP2350 and
others) needs a new directory and a selector change, not a fork. We target a broad board
matrix. So we must design each interface once, correctly, before the work starts.

**Layout: common by default, with a thin directory for each vendor, for what is specific to the
silicon:**

```
vendor/board_profiles/
  board_profile.h            # common: derives (vendor, die, sizes) from build macros
  derived_sizing.h           # common (vendor-agnostic)
  esp/ { s3_defaults.h, p4_defaults.h, c6_defaults.h, ... }   # move existing here
  stm/ { stm32h7_defaults.h, ... }
  rp/  { rp2350_defaults.h, ... }
  ti/  { ... }
test/core_setup/hal/                     # the accelerator HAL - it is ONLY a HAL, partitioned by vendor
  esp/ { esp_crypto_hal.h/.c }   # move existing here (RSA/MPI direct-register, 7 dies)
  stm/ { stm_crypto_hal.* }        # STM32 PKA / CRYP / HASH, direct-register
  rp/  { ... }                     # RP2350 SHA-256 block etc, else the crypto/ software path
  ti/  { ... }
src/crypto/                  # stays vendor-AGNOSTIC: portable algorithms only, no move. The HW field/modmul
  <chacha20, poly1305, sha*, ed25519, x25519, rsa/bignum>   # win is pulled in via the HAL's PROTOCORE_RSA_MODMUL_HW
                                                            # capability macro (already how it works today)
src/network_drivers/physical/
  physical.h                 # common PHY/link API
  esp/ { emac + eth_phy + lwIP raw-register glue }             # move existing here
  stm/ { STM32 ETH MAC + PHY }
  rp/  { PIO-eth / CYW43 / native MAC }
  ti/  { ... }
```

**Selector (the only new common interface):** a single `protocore_platform.h` maps the target
macro of the toolchain onto two axes. No other file pulls in vendor details:

- vendor: `PROTOCORE_VENDOR_ESP` (from `CONFIG_IDF_TARGET_*`), `PROTOCORE_VENDOR_STM` (from
  `STM32*` / CMSIS device), `PROTOCORE_VENDOR_RP` (`PICO_RP2350` ...), `PROTOCORE_VENDOR_TI`.
- die/board: the current discriminator of each vendor, in the style of `CONFIG_IDF_TARGET_*`.

A **common selector point** then resolves the backend once for each layer:
`#if PROTOCORE_VENDOR_ESP` -> `#include "esp/..."` `#elif PROTOCORE_VENDOR_STM` -> `stm/...`,
and else the portable software path. `board_profile.h` uses this method to select the die
profile.

The crypto layer already stays neutral to the vendor without a dispatch layer. `crypto/` is
portable C, and each TU reads the capability macro of the HAL (`PROTOCORE_RSA_MODMUL_HW`). The
selected `test/core_setup/hal/<vendor>/` backend defines that macro. So `crypto/` never moves
and never names a vendor. Common code sees an API or a macro, not a vendor directory.

**Principles (the ESP crypto HAL already proved them):**

- **The HAL API is total.** Each backend maps each operation to hardware, or to the portable
  software code in `crypto/`. A new vendor with no accelerator still links and runs from the
  first day. The accelerator code comes in steps.
- **No vendor SDK symbol in a HAL backend.** A backend uses direct register access and our own
  `PROTOCORE_` register map, with no `HAL_*` / `esp_*` / vendor structure. This is the
  `esp_crypto_hal` rule, applied to each vendor. An STM32 backend writes the CRYP/HASH/PKA
  registers directly.
- **Verify each backend against the headers of its vendor.** The `static_assert` check of
  the register map does this: `penetration_testing/rig_firmware/hal_verify` for the ESP SoC
  macros, and a CMSIS variant for STM. Thus a map is correct even for silicon that we have no
  board for. Where a board exists, a KAT on the device also runs.
- **lwIP stays the common L3+ core** _for portability_. Only L1/L2 (MAC + PHY) and the crypto
  accelerator have a part for each vendor. The structure of the data link, network, transport,
  session, presentation and application layers does not move. **Performance exception:** the
  hot data path moves out of lwIP into a network HAL with direct register and DMA access. See
  the network HAL of the data path under Concurrency / performance below. The lwIP stack stays as the
  portable fallback and the stack for the cold path, not the fast path.
- **One RTOS interface.** ESP is FreeRTOS, and STM/RP can be FreeRTOS or bare metal. Put the
  few primitives that we use behind a thin `services/protocore_rtos`: mutex, critical section,
  task spawn and the `server/clock/clock.h` time. Then a vendor selects its RTOS, and no caller
  changes.
- **MISRA C / AUTOSAR C++ apply to each backend** (global directive), and `src/` uses no
  `stdlib`.

**Work items (sized):**

- Move each ESP backend into an `esp/` directory, and add the `protocore_platform.h` selector,
  with **no behavior change on ESP32**. This is a pure move and an include change, and CI gates
  it. (M)
- Second vendor: the **STM32** board profile, the STM crypto HAL (PKA/CRYP/HASH) and the STM ETH
  MAC/PHY physical backend. Verify each against CMSIS, and run its KAT on an STM32 development
  board when one is on the bench. (L)
- The RP2350 backend and the TI backend, as boards arrive. The software crypto fallback lets them boot
  before an accelerator backend exists. (L each)

### Polled hardware modexp - CRT RSA / DH on our own HAL (L, performance + portability)

The big integer `modexp` (DH-2048, RSA sign/verify) already goes through mbedTLS with
`CONFIG_MBEDTLS_HARDWARE_MPI=y` on each die. So the firmware takes **no software fallback in
error**. But the mbedTLS path uses `CONFIG_MBEDTLS_MPI_USE_INTERRUPT=y`. It waits on the
interrupt at the end of the RSA operation for **each** modular multiply. That round trip for
each operation, not the accelerator, sets the time.

Our own HAL `fe_mul` makes one polled `protocore_rsa_modmul` call. Its time is similar on
each die: S3 1403, P4 1896 and C6 1695 cycles for a 256-bit MODMULT. But the
2048-bit DH `modexp` of mbedTLS spreads by ~7.5x. On P4, it takes ~20.7k cycles for each 2048-bit
modular multiply, but a raw modular multiply costs only a few thousand. So the overhead is the
interrupt and driver layer, not the silicon.

**Opportunity:** build a polled `modexp` on the `protocore_rsa_modmul` call of the crypto HAL. It
uses Montgomery multiplication, CRT for the RSA sign and an exponent loop in constant time. Then
RSA/DH run at the real throughput of the accelerator, and not at the rate of the interrupt round
trip. This is _also_ a portability gain. It gives the library a **hardware `modexp` that is
neutral to the vendor**, on the same HAL API as the STM PKA and others. Then RSA/DH do not depend
on the mbedTLS port of each vendor.

**Measure the tradeoff, and do not assume it** (run the experiment). A poll holds the worker busy
for the full `modexp`, but the interrupt mode yields the processor. For the deterministic model
with one owner, a bounded block of some tens of milliseconds is probably acceptable. But check it
against the `PROTOCORE_WORKER_COUNT` scheduling before the default changes. Keep mbedTLS as the
fallback where the HAL has no MODMULT (classic ESP32), or where its interrupt path is faster
(measure C6). Legacy DH over a finite field has a lower priority than the RSA sign, and
modern KEX is already curve25519/ECDH.

### Network data-path HAL - replace lwIP hot paths with direct MAC/DMA register calls (L, performance + portability)

The lwIP stack is a good portable reference stack. But it is slow in the places that are
important for a deterministic server with one owner. Some of its costs come from its structure,
and thus no setting removes them. Do the same as the crypto HAL in `test/core_setup/hal/`: direct
registers, our own `PROTOCORE_` register map, **no** `soc/` or vendor symbol, and a
`static_assert` check against the vendor headers. Move the network **data path** out of lwIP into
a HAL with direct register and DMA access under `network_drivers/physical/<vendor>/`. Keep lwIP
only as the portable fallback, and as the L3+ stack of the cold path where throughput is not
important.

**Problems of lwIP (measure each one, and fix the ones that pay):**

- **`pbuf` traffic and copies.** RX/TX goes through the `pbuf` pool, with a copy for each
  segment. A DMA descriptor ring with no copy removes the copy, and the stall when a pool is
  empty. For this, the HAL owns each EMAC / WiFi RX/TX descriptor.
- **The move to `tcpip_thread`.** Each socket/PCB call goes onto the single `tcpip` task through
  `tcpip_api_call`. Our transport layer already pays this cost: an overhead on each operation,
  and one point where the calls go in series. A direct data path does not make this trip.
- **TIME_WAIT PCB memory.** Each closed active connection holds a ~224 B `tcp_pcb` in TIME_WAIT
  for ~1 min. On the SMB test bench, the free heap falls by one PCB for each fast outbound probe.
  It comes back when the PCB timer ends. A small connection table with our own reuse
  policy gets the memory back at once for the trusted deterministic case.
- **The socket, `netconn` and raw PCB APIs.** Each of the three layers adds copies and locks. The
  hot path can use the raw PCB or a lower level.
- **Coarse timer values, and a conservative window and retry logic.** On a fast local link, they do not
  use all of the throughput.

**Opportunity:** a `protocore_net` HAL for the data path, with RX/TX descriptor rings and a
minimal, deterministic fast path for TCP. It runs the common case at the speed of the wire and
the DMA. The lwIP stack stays for ARP, ICMP, DHCP and the edge cases. It is also the portability
floor for a new vendor before its HAL exists. It has the shape of the crypto HAL: a neutral API,
a register backend for each die and a check against the vendor headers.

**Measure each tradeoff, and do not assume it** (run the experiment): a TCP fast path of our
own must stay correct to the RFC. So verify the interoperability against real peers again,
because a test of a stack against itself proves only that it agrees with itself. Plan the work
for each problem. First do the DMA ring with no copy and the early release of TIME_WAIT memory, which have the
highest value and the lowest risk. Do a full TCP fast path only after a
measurement, and keep each change behind the `network_drivers/physical/<vendor>/` interface. Thus
a vendor with only lwIP can still boot.

## Architecture-agnostic core

The vendor section above gives _where_ the code for one type of silicon goes. This section gives
the harder problems of one core for many architectures, and the decisions on them. Targets:
**Xtensa, RISC-V, Arm, TI C2000**.

### The problems

#### 1. `uint8_t` is not an octet

This is the deepest portability problem in the library, and it is not a problem of names. TI C28x
has no 8-bit addressable memory: `CHAR_BIT == 16`, and thus `uint8_t` is 16 bits wide and
`sizeof` counts 16-bit words. ProtoCore is mostly one large byte machine for wire protocols. Each
`uint8_t buf[]`, each `memcpy` into a frame, each wire length, each crypto block and each `sizeof`
that gives a wire length depend on the octet. There, an array of 100 `uint8_t` is 100 words of 16
bits, and a 1500-byte frame does not have the layout that the code assumes. Next to this, the
choice of C or C++ is not important.

#### 2. Control law is reviewed as C

On C2000 parts, engineers write and review the control law code as C. An API that needs a C++
compiler for a call is not usable exactly where the library must be usable.

#### 3. Vendor code leaks upward

The ESP-IDF component build needs `arduino-esp32`, because the core calls Arduino APIs (`WiFi`,
`ESP`, `millis`, `Serial`). Each such call stops a port to each other architecture.

#### 4. Guarantees have to survive a compiler

Deterministic behavior and constant time are claims about the instructions that the compiler
emits. A statement in a comment does not keep them true after a toolchain upgrade.

### The decisions

**The API and the implementation are both C11.** Flat `protocore_` / `PROTOCORE_` names at global
scope, with no namespace. A C caller can reach each name. [SYMBOLS.md](SYMBOLS.md) gives the full
naming law and the designs that we did not use. `src/` has no `.cpp` file.
[SYMBOLS.md](SYMBOLS.md) lists the three vendor wrapper exceptions under `test/core_setup/`.

**One octet abstraction, packed everywhere.**

```
protocore_octet_ptr   // byte-addressable targets: a plain uint8_t*, the macros compile to nothing
               // C28x:                     word address + lane selector, asm accessors
```

A native C28x pointer cannot name an octet, but a pointer that we define can. It has zero cost on
Xtensa / RISC-V / Arm, where the whole abstraction goes away at compile time. We do not use a
variant with one octet in each word (2x RAM). It is not necessary, because the packed form costs
little in most places:

- **Constant positions** (`hdr[3]`, the codec for each fixed header and frame, and most of the
  wire code). The lane is a constant at compile time, and the mask and shift fold away. The access
  becomes a word load and an immediate AND. So its cost goes away.
- **Sequential positions at run time** (payload copy, hash, checksum). The loop moves one word at
  a time, and the lane selector leaves the inner loop. This is often _faster_ than one byte at a
  time on a machine with byte addresses, because each access moves 16 bits.
- **TLV and the parse of fields with a variable length.** The only quantity at run time is the
  record base. The protocol grammar sets the field positions in a record, and they are already
  constants at compile time. An access is `base + CONSTANT`, with no index at run time. That
  leaves one bit of uncertainty for each record. A record base aligned to a word removes it, or
  one test of the base parity at the record entry.

These points are still open:

- Which lane is octet 0. It must be the same on each target, and **not** the word byte order of
  the machine. Otherwise, the same frame has a different byte form on each platform.
- The operation that turns the octet pointer into a native pointer for the DMA/MAC handoff, and
  its alignment precondition.
- `sizeof` is not a wire length on C28x. Thus an octet count expression must replace it. A tool can
  check this.

**No vendor language or vendor code in the core.** Vendor registers reach the library only
through a HAL that sets its configuration from the **variant capability**, never through a chip
check. This applies the pattern of `test/core_setup/hal/` to each subsystem: direct registers, our
own register map and zero vendor symbols. The build system can stop its dependency on
`arduino-esp32` only after this.

**Guarantees are proven at the binary.** Where the library promises a behavior, we check the
promise against the emitted instructions. The record has this form: claim -> machine code -> why.

These claims get this treatment: crypto in constant time, no heap after `begin()`, and bounded ISR
and critical section paths. In the crypto, no branch or memory access depends on a secret. For the heap, no
allocation function is reachable in the related `.text`. For the ISR paths, the worst case is a
count, not an estimate. The octet abstraction gets a fourth claim: it costs nothing on targets
with byte addresses, and it becomes word moves on C28x. We measure each claim.
