# SimaticSerial - Siemens 3964R + RK512 point-to-point link

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_SIMATIC`

## What this example teaches

Before PROFINET, Siemens controls talked to computers over a serial point-to-point link. The link
protocol is **3964R**, the byte-oriented link protocol on the S5/S7 PtP CP modules (CP 341 / CP 441 / CP
524 / CP 525). It carries **RK512** computer link telegram frames. `services/fieldbus/simatic` is a codec
for both, with no heap. The application usually owns the RS-232 / RS-485 UART.

**3964R** puts a block in the frame `STX <payload, DLE bytes doubled> DLE ETX [BCC]`, with an
_interactive_ handshake. The sender sends `STX`, and waits for the connect `DLE` of the receiver. It sends
the block, and waits for the end `DLE`/`NAK`. It tries again on a timeout. When the two stations send `STX`
at the same time, the receiver uses the station priority to select one.

The BCC of the "R" variant is the longitudinal **XOR** of the block (a doubled DLE pair cancels). **RK512**
goes inside as a **SEND** (write words) / **FETCH** (read words) telegram with a fixed header. That
telegram has the address of a DB / flag / I-O area, with big-endian words. A reaction telegram answers it.

```cpp
SimaticV.init_3964r_args.ctx = &sta_a;
SimaticV.init_3964r_args.high_priority = /*high_priority=*/true;
SimaticV.init_3964r_args.with_bcc = /*with_bcc=*/true;
SimaticV.init_3964r_args.tx = a_tx;
SimaticV.init_3964r_args.rx = a_on_rx;
SimaticV.init_3964r_args.user = nullptr;
Simatic.init_3964r(protocore_simatic_span());

SimaticV.build_fetch_rk512_args.buf = fetch;
SimaticV.build_fetch_rk512_args.cap = EMBED_SIZEOF(fetch);
SimaticV.build_fetch_rk512_args.area = RK512_AREA_DB;
SimaticV.build_fetch_rk512_args.dbnr = 5;
SimaticV.build_fetch_rk512_args.addr = 0x0000;
SimaticV.build_fetch_rk512_args.wcount = 2;
Simatic.build_fetch_rk512(protocore_simatic_span());
embed_word fn = SimaticV.n;
SimaticV.send_3964r_args.ctx = &sta_a;
SimaticV.send_3964r_args.data = fetch;
SimaticV.send_3964r_args.len = fn;
SimaticV.send_3964r_args.now_ms = now;
Simatic.send_3964r(protocore_simatic_span());

SimaticV.rx_byte_3964r_args.ctx = &sta_a;
SimaticV.rx_byte_3964r_args.b = b;
SimaticV.rx_byte_3964r_args.now_ms = now;
Simatic.rx_byte_3964r(protocore_simatic_span());

SimaticV.tick_3964r_args.ctx = &sta_a;
SimaticV.tick_3964r_args.now_ms = now;
Simatic.tick_3964r(protocore_simatic_span());
```

## Run it (no second device needed)

The sketch runs **two** link stations on one board: A (high priority) and B (low priority). It
connects the byte sink of each to the other. So it drives the whole 3964R handshake + an RK512 FETCH round-trip against
itself. A completed round increments a counter served at `GET /simatic`:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SIMATIC=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/SimaticSerial/SimaticSerial.ino
```

```
$ curl http://192.168.1.42/simatic
{"rounds":37,"lastFetchTelegram":"0100010500000002","lastReactionTelegram":"020000"}
```

On a real installation, station A is this device, and station B is a Siemens PtP CP over an
RS-232/RS-485 UART. Give the received bytes of the UART to `protocore_3964r_rx_byte`. Let the TX sink of
the state machine write the UART.

## Annotated source

The complete sketch is [`SimaticSerial.ino`](SimaticSerial.ino). The codec is in
[`src/services/fieldbus/simatic/simatic.h`](../../../src/services/fieldbus/simatic/simatic.h). The 3964R
handshake, the XOR-BCC, the QVZ/ZVZ timeouts and the RK512 header obey the Siemens CP module manual
"3964(R) transmission protocol". They also obey the manual "RK 512 computer link".

A check against an independent Python reference peer (`test/servers/peers/simatic_peer.py`) gives the
same bytes. Use it with the [HaasMdc](../HaasMdc/README.md) machine tool example. The MELSEC and FANUC
FOCAS codec services are in the library (`src/services/fieldbus/melsec`, `src/services/machine_tool/focas`),
and they have no example.
