# PortForward - publish an internal service through the ESP32 (TCP relay / DNAT)

This sketch makes the board a **reverse port forwarder**. The relay sends each connection to the ESP32 on a
selected front port to an internal `host:port` that the board can get to. Each reply comes back by itself.
It is the DNAT / "publish a service" pattern. Use it to give access to a device on a segment that you can
get to only through the board.

You can try it with no special hardware: Part 1 starts a temporary origin service
and a client, with one command each.

## What is going on here? (the big picture)

The board listens on a **front port** (say 8080). When a client connects there,
the relay opens a second connection out to the **origin** (for example an internal web server on
`192.168.1.60:80`). It moves bytes between the two, in the two directions, until one side closes. The
client thinks that it talks to the board, but it really talks to the origin behind it.

Wiring is two calls:

```cpp
embed_i32 li = listen(8080, PROTO_RELAY);   // open the front port
protocore_relay_publish((embed_u8)li, "192.168.1.60", 80); // bind it to the origin
```

The usual `handle()` loop of the server drives the relay, with no extra task.

> **Security.** The relay forwards to whatever origin you publish and does not
> authenticate the inbound side. So it is an open door to that origin for anyone
> who can reach the front port. Only publish trusted internal targets, and keep
> the front port off untrusted networks (put an ACL or VPN in front if needed).

## What you will need

- An ESP32 board.
- Something to be the "origin" service, and something to connect as a client.
  Part 1 uses any PC / Raspberry Pi for both.

## Part 1 - Try it with no special hardware

On a machine on your network (note its IP with `hostname -I` / `ipconfig`), run a
tiny origin web server:

```bash
python3 -m http.server 8000      # serves the current folder on port 8000
```

Point the origin of the sketch at it: set `ORIGIN_HOST` to the IP of that machine, and
`ORIGIN_PORT` to `8000` (see Part 2). Flash the board, then from any machine
connect **to the board** on the front port and you reach that web server:

```bash
curl http://<BOARD_IP>:8080/      # goes ESP32:8080 -> origin:8000
```

You get the directory list that the Python server serves, through the ESP32.

## Part 2 - Configure the sketch

Open `PortForward.ino`, and change the lines marked **CHANGE ME**:

| Line          | Set it to                                                 |
| ------------- | --------------------------------------------------------- |
| `SSID`        | your WiFi network name                                    |
| `PASSWORD`    | your WiFi password                                        |
| `FRONT_PORT`  | the port to open on the board (e.g. `8080`)               |
| `ORIGIN_HOST` | the internal host to forward to (the Part 1 machine's IP) |
| `ORIGIN_PORT` | that service's port (e.g. `8000`)                         |

Flash and open Serial Monitor @ **115200**; you should see:

```
IP: 192.168.1.77
relaying 192.168.1.77:8080  ->  192.168.1.60:8000
connect to this board on port 8080 and you reach the origin
```

## Troubleshooting

- **The connection stops, or closes immediately.** The board cannot get to the origin (wrong
  `ORIGIN_HOST`/`ORIGIN_PORT`, or a firewall). The board connects to the origin when the inbound connection
  arrives. If that fails, it drops the inbound connection.
- **"relay publish failed".** The front port did not open (it is already in use), or there are more than
  `PROTOCORE_RELAY_MAX_PUBLISH` published ports.
- **Only a few connections work at the same time.** `PROTOCORE_RELAY_MAX_CONNS` is the cap of the number of
  relay connections at the same time (increase it in `protocore_config.h`).

## Going further

- **Publish several ports.** Call `listen` + `RelayListener.publish` once per
  port (up to `PROTOCORE_RELAY_MAX_PUBLISH`), each to a different origin.
- **Throughput.** Each relay carries up to `PROTOCORE_RELAY_BUF` bytes in each pump step. Increase it for
  bulk transfers, at the cost of RAM for each connection.
- **Verified on hardware**, on an ESP32-S3 over a W5500 wired link. A 1 MB file through the front port comes back with each
  byte correct (the SHA256 matches the origin).
  Expect ~44 KB/s on a **relay with one NIC**. Each byte goes over the one interface two times (origin to
  board, board to client), and the round trip latency limits the rate. Thus the relay is good for the
  publish of a service or small control files, and not for bulk transfer.

## Build and run (PlatformIO)

The relay lives inside the library. Thus the flag must reach the whole build:

```bash
pio ci examples/L7-Application/PortForward \
  --board esp32dev \
  --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_RELAY=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

---

## How it works under the hood (for the curious)

`listen(port, PROTO_RELAY)` registers a listener. The `ProtoHandler` of the relay takes each connection
that it accepts. On accept, it connects to the origin through `protocore_client` (the shared outbound TCP
transport). It holds the two sockets together in a `protocore_relay`.

Each `handle()` tick calls `Relay.step`. That moves the bytes that are ready in each direction. It holds
the bytes that the far side cannot accept yet (backpressure). When one side closes, the relay closes the
other.

The byte pump engine works with each transport, and has its own unit test. This listener is the thin code
that binds its interfaces to the inbound connection of the server and to an outbound `protocore_client`.
