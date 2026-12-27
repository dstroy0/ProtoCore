# Gpib - drive a legacy GPIB instrument through a Prologix adapter

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_GPIB`, `PROTOCORE_ENABLE_TCP_CLIENT`, `PROTOCORE_ENABLE_DNS_RESOLVER`, `PROTOCORE_ENABLE_UDP`

## What this example teaches

A very large number of bench instruments use only **IEEE-488 (GPIB)**, and never use SCPI over TCP
directly. A **Prologix GPIB-Ethernet** adapter is a bridge from them to the LAN. You open a raw TCP socket
(port 1234), and use the Prologix `++` command language. `services/instrumentation/gpib` is a pure codec
for that command set, and the sketch owns the socket.

A line that starts with `++` is a controller command. Each other line is data, which the adapter sends
over GPIB to the addressed instrument. Configure the adapter, then send SCPI as data:

```cpp
protocore_gpib_command(cmd, EMBED_SIZEOF(cmd), "mode 1");            // controller-in-charge
protocore_gpib_addr(cmd, EMBED_SIZEOF(cmd), 9, -1);                  // ++addr 9  (instrument address)
protocore_gpib_eos(cmd, EMBED_SIZEOF(cmd), GpibEos::LF);             // ++eos 2   (append LF over GPIB)
protocore_gpib_command(cmd, EMBED_SIZEOF(cmd), "eoi 1");             // assert EOI on the last byte
protocore_gpib_build_data(data, EMBED_SIZEOF(data), (const embed_u8 *)"*IDN?", 5);  // send SCPI as data
protocore_gpib_read(cmd, EMBED_SIZEOF(cmd), GpibRead::UNTIL_EOI, 0); // ++read eoi -> read the reply
```

The escape of the data is the difficult part. An ESC (27) goes before each CR / LF / ESC / `+` byte in
the payload. Thus the adapter does not read it as the end of a line, or as a command. A check against the
binary example of the Prologix manual gives the same bytes.

The response parse functions cover the serial poll status byte (`protocore_gpib_parse_decimal` after
`++spoll`), the address and the `++ver` string.

## Prerequisites (a Prologix adapter)

Point `ADAPTER_IP` at a Prologix GPIB-Ethernet controller (or an
[AR488](https://github.com/Twilight-Logic/AR488)-Ethernet build) with a GPIB instrument at
`INSTRUMENT_ADDR`. With no adapter, use a socket server on a host that acts as a Prologix adapter, for a
test.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_GPIB=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Gpib/Gpib.ino
```

Flash and watch Serial @ 115200:

```
IP: 192.168.1.42
[gpib] *IDN? -> HEWLETT-PACKARD,34401A,0,11-5-2
[gpib] adapter version 1.6.6.0
[gpib] done
```

## Annotated source

The complete sketch is [`Gpib.ino`](Gpib.ino). The codec itself is in
[`src/services/instrumentation/gpib/gpib.h`](../../../src/services/instrumentation/gpib/gpib.h). A check
against the Prologix GPIB-Ethernet and GPIB-USB controller manual verifies the command set and the `++eos`
map. It also verifies the escape rule of the data and the TCP port. A check against AR488 gives the same result.
