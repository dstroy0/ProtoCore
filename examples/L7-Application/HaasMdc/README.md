# HaasMdc - collect machine data from a Haas CNC control

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_HAAS_MDC`, `PROTOCORE_ENABLE_TCP_CLIENT`, `PROTOCORE_ENABLE_DNS_RESOLVER`, `PROTOCORE_ENABLE_UDP`

## What this example teaches

Each Haas CNC mill and lathe answers a small **Machine Data Collection (MDC)** query set, with full
documentation: the `?Q` commands. They answer over RS-232 or a raw TCP socket (**Setting 143** turns it
on, default port **5051**).

It is the least expensive way to get the live machine status with no vendor middleware. The status is the
serial number, the model, the mode, the active program, the run status, the part counter, and each macro
or system variable. `services/machine_tool/haas_mdc` is a pure codec for it, and the sketch owns the
socket.

You send a `?Q###` line in capital letters. The control answers with a payload of fields with commas
between them, between **STX (0x02)** and **ETB (0x17)**. Then come CR LF and a `>` prompt:

```
?Q100\r   ->  <STX>SERIAL NUMBER, 1234567<ETB>\r\n>
?Q500\r   ->  <STX>PROGRAM, O00010, Simatic3964State::IDLE, PARTS, 42<ETB>\r\n>   (or  <STX>STATUS, BUSY<ETB>\r\n>)
?Q600 100 ->  <STX>MACRO, 100, 0.000000<ETB>\r\n>
```

The codec builds the queries and reads each reply. It finds the STX/ETB marks, and never uses fixed
positions. Thus `read_frame` only collects bytes up to the ETB:

```cpp
protocore_haas_mdc_build_q(cmd, EMBED_SIZEOF(cmd), HAAS_Q_SERIAL);   // "?Q100\r"
protocore_haas_mdc_build_var(cmd, EMBED_SIZEOF(cmd), 100);           // "?Q600 100\r"
HaasMdcResp r;  protocore_haas_mdc_parse(frame, len, &r);      // payload -> trimmed CSV fields
protocore_haas_mdc_value(&r, &v, &vl);                         // simple "LABEL, value" reply
protocore_haas_mdc_parse_status(&r, &s);                       // Q500: PROGRAM,... vs STATUS, BUSY
protocore_haas_mdc_parse_macro(&r, &var, &val, &vl);           // Q600: MACRO, <var>, <value>
```

`Q500` has two forms (run or idle, and `STATUS, BUSY`). A command that the control does not support, or a
command in small letters, returns `UNKNOWN` (`protocore_haas_mdc_is_error`). A G-code program that runs can also push `DPRNT(...)`
lines on the same link. They are raw CRLF text with no STX/ETB. `protocore_haas_mdc_dprnt_line` tells them
apart from the framed Q answers.

## Prerequisites (a Haas control, or a simulator)

Point `HAAS_IP` at a Haas control with MDC enabled (**Setting 143** on, note its port). No machine
handy? A small socket server that echoes the `<STX>...<ETB>\r\n>` frames for each `?Q` (the vectors
above) works for a dry run.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_HAAS_MDC=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/HaasMdc/HaasMdc.ino
```

Flash and watch Serial @ 115200:

```
IP: 192.168.1.42
[haas] serial: 1234567
[haas] model: VF-2
[haas] mode: MEM
[haas] program O00010  status Simatic3964State::IDLE  parts 42
[haas] macro #100 = 0.000000
[haas] done
```

## Annotated source

The complete sketch is [`HaasMdc.ino`](HaasMdc.ino). The codec itself is in
[`src/services/machine_tool/haas_mdc/haas_mdc.h`](../../../src/services/machine_tool/haas_mdc/haas_mdc.h).
A check against the Haas MDC service manual (Setting 143) verifies the request frame and the STX/ETB
response wrapper. It also verifies the Q100/Q104/Q500/Q600 field layouts. A check against a production Haas serial adapter gives
the same bytes. Use it with the [Umati](../Umati/README.md) and Fanuc FOCAS machine tool examples.
