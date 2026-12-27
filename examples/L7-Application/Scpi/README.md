# Scpi - drive a bench instrument over SCPI / IEEE 488.2

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_SCPI`, `PROTOCORE_ENABLE_TCP_CLIENT`, `PROTOCORE_ENABLE_DNS_RESOLVER`, `PROTOCORE_ENABLE_UDP`

## What this example teaches

SCPI (Standard Commands for Programmable Instruments) is the text command language of almost each modern
bench instrument. Examples are a DMM, an oscilloscope, a power supply, a function or arbitrary generator, an
SMU, a spectrum or network analyzer, and an electronic load. They use it over a raw TCP socket on **port
5025** (`PROTOCORE_SCPI_PORT`).

`services/instrumentation/scpi` is a pure codec that works with each transport. It builds command lines,
and reads each reply. The sketch owns the socket (the outbound TCP client of the library, `TcpClient`).
It runs a small session against a real instrument.

`protocore_scpi_build` joins a `:`-hierarchy header with comma-separated parameters and the
newline terminator, and `protocore_scpi_common` renders the 13 mandatory IEEE 488.2 common
commands:

```cpp
embed_word n = protocore_scpi_build(cmd, EMBED_SIZEOF(cmd),
                          protocore_scpi_common(ScpiCommon::SCPI_IDN_Q), nullptr, 0); // "*IDN?\n"
n = protocore_scpi_build(cmd, EMBED_SIZEOF(cmd), "MEASure:VOLTage:DC?", nullptr, 0);        // "MEASure:VOLTage:DC?\n"
const char *args[] = {"1.5"};
n = protocore_scpi_build(cmd, EMBED_SIZEOF(cmd), "SOURce:VOLTage", args, 1);                // "SOURce:VOLTage 1.5\n"
```

The parse of each reply uses no standard library: `protocore_scpi_parse_number` (NR1/NR2/NR3),
`protocore_scpi_parse_bool` (`1`/`0`/`ON`/`OFF`), `protocore_scpi_parse_string` (it removes the quotes),
and `protocore_scpi_parse_block` (the arbitrary block `#<n><len><data>` of a waveform capture):

```cpp
double volts = 0.0;
if (protocore_scpi_parse_number(c_resp, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (c_resp), .cap = MMGR_CARCER_MAX), &volts))
{
    Serial.printf("[scpi] DC voltage = %.6f V\n", volts);
}
```

The codec is symmetric, and it also has the **instrument** side. That side has the IEEE 488.2 status model
(`ScpiStatus`). The model has the Status Byte, the Standard Event Status Register with its enable masks,
and the FIFO error and event queue (`protocore_scpi_push_error` / `protocore_scpi_pop_error` /
`protocore_scpi_stb`).

It also has `protocore_scpi_match`. That function matches the header of a received command against a
pattern such as `"SYSTem:ERRor?"`. It knows the short and long forms, and a number at the end. That side makes the
device a SCPI instrument itself. This sketch shows the controller side.

## Prerequisites (an instrument or a simulator)

Point `INSTRUMENT_IP` at anything that answers SCPI on TCP 5025. For a test with no
hardware, simulate one on a host with a responder that gives fixed answers:

```sh
# a trivial SCPI stub: answers *IDN? and a voltage query, then closes
while true; do printf 'PC,SIM,0,1.0\n1.234567\n0,"No error"\n' | nc -l -p 5025 -q1; done
```

or use a Python `pyvisa` sim / any vendor SCPI simulator.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_SCPI=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Scpi/Scpi.ino
```

Flash and watch Serial @ 115200:

```
IP: 192.168.1.42
[scpi] *IDN? -> KEYSIGHT TECHNOLOGIES,34470A,MY12345678,A.02.16
[scpi] DC voltage = 1.234567 V
[scpi] SYST:ERR? -> 0,"No error"
[scpi] done
```

## Annotated source

The complete sketch is [`Scpi.ino`](Scpi.ino). The codec itself is in
[`src/services/instrumentation/scpi/scpi.h`](../../../src/services/instrumentation/scpi/scpi.h). A check
against the SCPI-1999 standard and IEEE 488.2-1992 verifies the register bits, the classes of the error
numbers, and the exact standard error strings.
