# EthernetDnc - drip-feed a G-code program to a CNC controller over TCP

This sketch streams a machine tool program to a CNC controller in the classic "DNC" way. It sends one
block (line) at a time, with XON/XOFF flow control. But it does this over an Ethernet TCP connection, and not over an
RS-232 cable. Many controllers have a raw TCP "program port" that accepts exactly this stream.

You do not need a CNC machine to try it. Part 1 shows how to capture the stream with a listener of one
line, on each PC or Raspberry Pi. Then you confirm that the complete program arrived.

## What is going on here? (the big picture)

**DNC** (Distributed Numerical Control) is the way to send a program that is too large for the memory of
a controller, while it runs. The sender sends a block, and the controller runs it or holds it in its buffer.

When its small input buffer is full, it sends **XOFF** (`Ctrl-S`, byte `0x13`) to say "pause". When there
is space again, it sends **XON** (`Ctrl-Q`, byte `0x11`) to say "continue". A `%` "rewind stop" mark is at
the start and at the end of the program.

`dnc_stream()` does all of that for you. It sends the leader, the `%` start mark, each line of your program
as a block, the `%` end mark, and the trailer. It stops when the controller sends XOFF, and continues on
XON.

It **works with each transport**. It moves bytes only through a send and receive interface. Thus the same
engine works over TCP (this example) or a UART (classic RS-232). This sketch gives the connection code:
`cl_send` / `cl_recv` over `protocore_client`, the shared outbound TCP transport of the library.

The engine supports two "tape codes", to match what the controller expects:

- `DNC_CODE_ISO` - ISO 7-bit / ASCII (the common modern default).
- `DNC_CODE_EIA` - the older EIA RS-244 paper tape code (only capital letters).

## What you will need

- An ESP32 board.
- Either a CNC controller with a raw TCP program port, **or** any PC / Raspberry
  Pi to play the part of one (Part 1).

## Part 1 - Stand in for a controller (test without a machine)

On a PC or Raspberry Pi on the same network, listen on a port and capture what
the board sends:

```bash
# netcat: accept one connection on port 5000 and save the stream to a file
nc -l 5000 > received.nc
```

(On some systems the flag is `nc -l -p 5000`.) Write down the IP address of that
machine, from `hostname -I` (Linux) or `ipconfig` (Windows). Let the listener run. It stops when the board
closes the connection, and `received.nc` stays.

## Part 2 - Tell the ESP32 where to send

Open `EthernetDnc.ino`, and change the lines marked **CHANGE ME**:

| Line       | Set it to                                                 |
| ---------- | --------------------------------------------------------- |
| `SSID`     | your WiFi network name                                    |
| `PASSWORD` | your WiFi password                                        |
| `CNC_HOST` | the controller's (or listener's) IP address               |
| `CNC_PORT` | the raw program port (`5000` to match the listener above) |

If your controller uses the EIA tape code, change `cfg.code` to `DNC_CODE_EIA`.
`cfg.crlf` sends CR before each LF (common); `cfg.leader_len` is the length of
the blank leader and trailer.

## Part 3 - Flash it and watch

Flash the sketch and open Serial Monitor @ **115200**. You should see:

```
Connecting to WiFi....
IP: 192.168.1.77
program sent - the controller has the full drip-feed
```

Then look at `received.nc` on the listener machine - it holds the framed
program, `%` markers and all:

```
%
O0001 (DEMO)
N10 G21 G90
N20 G0 X0 Y0
N30 G1 X10 Y5 F100
N40 M30
%
```

The blank bytes at the start and at the end are NUL bytes, which you cannot see.

**Verified on hardware**, on an ESP32-S3 over a W5500 wired Ethernet link. The stream to a TCP capture
sink is **the same, byte for byte,** as a reference from a separate calculation. The reference is a 16-NUL
leader, `%`CRLF, each block with CR before LF, `%`CRLF and a 16-NUL trailer.

The flow control holds. While the sink holds XOFF for 3 s, the board sends **no** program bytes. When the
sink sends XON, the full program arrives immediately, with no change.

## Troubleshooting

The sketch writes `DncStreamResult` codes.

| Code | Name                    | Likely cause                                                                                                                                     |
| ---- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `-1` | `DNC_STREAM_ERR_ARG`    | a null argument - check `PROGRAM` is set                                                                                                         |
| `-2` | `DNC_STREAM_ERR_IO`     | the connection dropped, or the controller held XOFF too long                                                                                     |
| `-3` | `DNC_STREAM_ERR_ENCODE` | a character can't be sent in the chosen tape code (e.g. a lowercase letter in `DNC_CODE_EIA`), or a line is longer than `PROTOCORE_DNC_LINE_MAX` |

"connect failed" (before a result code) means that the TCP connection never opened. The host or port is
wrong, or the listener or controller does not accept connections.

## Going further

- **Stream a real file.** Pull the program from an SD card, HTTP, or an SMB share
  (see `SmbFileClient`) into a buffer and pass it to `dnc_stream`.
- **EIA controllers.** Set `cfg.code = DNC_CODE_EIA` - the engine translates every
  character to the EIA RS-244 tape code on the fly.
- **Slow controllers.** If a controller holds XOFF for a long time, raise
  `PROTOCORE_DNC_XOFF_MAX_POLLS` in `protocore_config.h`.

## Build and run (PlatformIO)

DNC lives inside the library. Thus the flag must reach the whole build:

```bash
pio ci examples/L7-Application/EthernetDnc \
  --board esp32dev \
  --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNC=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

---

## How it works under the hood (for the curious)

`dnc_stream` never touches a socket directly. It calls the two functions that you give. `cl_send` writes
each byte with `Tcp.client->send`.

`cl_recv` reads the reverse channel, and does not block. It returns each XON/XOFF byte immediately. When no
byte waits, it returns `0` after a 1 ms delay. Thus the XOFF pause loop of the engine does not use the CPU
all the time. It returns `-1` if the controller closed the link.

The engine puts each value that `cl_recv` returns into its flow control state (`DncFlow`). Thus a `0x13`
byte in the middle of your G-code is never read as XOFF. The engine reads flow control only from the
reverse channel, and never from the program that you send. Point the same engine at the read and write of
a UART, and you have classic RS-232 DNC with no other changes.
