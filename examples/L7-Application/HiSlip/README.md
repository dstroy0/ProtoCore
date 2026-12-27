# HiSlip - drive an instrument over HiSLIP (the modern LXI transport)

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_HISLIP`, `PROTOCORE_ENABLE_TCP_CLIENT`, `PROTOCORE_ENABLE_DNS_RESOLVER`, `PROTOCORE_ENABLE_UDP`

## What this example teaches

HiSLIP (High-Speed LAN Instrument Protocol, IVI-6.1) came after VXI-11, with a higher throughput, and it is
the current LXI transport for LAN test instruments. It carries SCPI over **two TCP connections to port
4880**. One is a synchronous channel: the SCPI command and response stream, in order. The other is an
asynchronous channel for control out of band: lock, status/SRQ, device clear.

A 16-bit **SessionID** from the handshake connects the two. `services/instrumentation/hislip` is a pure
codec: it builds and reads the fixed 16-byte message header, and the handshake and data messages. The
sketch owns the two sockets.

Every message is a 16-byte header (`"HS"` + message type + control code + 32-bit
MessageParameter + 64-bit PayloadLength, all big-endian) optionally followed by a payload:

```cpp
// Initialize the session (sync channel): offer v1.1, a vendor id, sub-address "hislip0"
embed_word n = protocore_hislip_build_initialize(buf, EMBED_SIZEOF(buf), PROTOCORE_HISLIP_VERSION_1_1, 0x4457, "hislip0");
// ...write, read the reply, parse it...
HislipInitializeResponse ir;
protocore_hislip_parse_initialize_response(resp, PROTOCORE_HISLIP_HEADER_LEN, &ir);   // ir.session_id
```

The second channel binds to the same session, then SCPI flows as Data / DataEND messages
keyed by a MessageID:

```cpp
protocore_hislip_build_async_initialize(buf, EMBED_SIZEOF(buf), ir.session_id);        // bind async channel
embed_u32 id = PROTOCORE_HISLIP_MESSAGE_ID_INIT;                                  // 0xFFFFFF00
protocore_hislip_build_data(buf, EMBED_SIZEOF(buf), /*is_end=*/true, 0, id, (const embed_u8 *)"*IDN?\n", 6);
id = protocore_hislip_next_message_id(id);                                       // += 2
```

A check against IVI-6.1 verifies the full `HislipMsg` message type `enum` (0-38, with the HiSLIP 2.0 TLS /
SASL types), the header byte layout and the MessageID rule. Pair with
`PROTOCORE_ENABLE_SCPI` to build / parse the SCPI payloads themselves (see the `Scpi` example).

## Prerequisites (an instrument or a simulator)

Point `INSTRUMENT_IP` at a device that uses HiSLIP on TCP 4880. That can be a real LXI instrument, or a
Python `pyvisa` setup with a HiSLIP server. For a test with no instrument, use the
[`PyHiSLIP`](https://github.com/llemish/PyHiSLIP) reference server.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_HISLIP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/HiSlip/HiSlip.ino
```

Flash and watch Serial @ 115200:

```
IP: 192.168.1.42
[hislip] session=1 server-version=0x0101 overlap=0
[hislip] *IDN? -> KEYSIGHT TECHNOLOGIES,34470A,MY12345678,A.02.16
[hislip] done
```

## Annotated source

The complete sketch is [`HiSlip.ino`](HiSlip.ino). The codec itself is in
[`src/services/instrumentation/hislip/hislip.h`](../../../src/services/instrumentation/hislip/hislip.h). A
check against the IVI-6.1 HiSLIP 2.0 specification verifies the header layout, the message type codes and
the handshake vectors. A check against the Wireshark decoder, MSL-equipment and PyHiSLIP gives the same
result.
