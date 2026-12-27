# ThreadGateway - an OpenThread RCP bridged to the gateway

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_THREAD`, `PROTOCORE_ENABLE_GATEWAY`

## What this example teaches

A **Thread** mesh connected to the [gateway](../RadioGateway/README.md), through an OpenThread **radio
co-processor** (RCP: an nRF52840 / EFR32). The RCP uses **spinel** over **HDLC-lite** frames on a UART.
This reads the HDLC frames, and sends each spinel payload through the bridge to the network side. That is
the base of a Thread / Matter border router.

```
Thread RCP --UART--> protocore_spinel_frame_decode() --> spinel payload -> protocore_gateway_uplink()
                                                                      |
                                               envelope + topic  thread/0/<tid>
                                                                      |
                                                       northbound publish (MQTT/HTTP/WS)
```

HDLC-lite puts an **FCS** (CRC-16/X-25) on each spinel frame. It does the stuffing of the reserved bytes,
and ends with a Flag `0x7E`. `services/radio/thread` does the frame format:

```cpp
embed_u8 payload[256]; embed_u16 plen;
int n = protocore_spinel_frame_decode(buf, len, payload, sizeof(payload), &plen);  // >0 / need-more / -1
if (n > 0)
    protocore_gateway_uplink(0, tid, payload, plen, 0);
```

`Thread.spinel_frame_encode()` builds a frame in the same way (this sketch sends a spinel RESET at boot).
The FCS is CRC-16/**X-25** (reflected, final XOR), with the low byte first. That is different from the
ASH CRC of Zigbee. The host test `native_radio_thread` checks the codec against the X-25 catalog check
value (`0x906E`) and the byte stuffing.

## Reading the spinel command inside a frame

`services/radio/thread` also does the spinel **command** layer and the **property registry and value
semantics**. Thus the sketch reads what each frame means, and not only its bytes. The payload of a frame is
`header | command | property | value`. `Thread.spinel_command_parse()` splits it, and the registry names
the property. A typed cursor reads the value by the data type of the property:

```cpp
embed_u8 hdr; embed_u32 cmd, prop; const embed_u8 *val; embed_u16 vlen;
protocore_thread_spinel_command_parse(payload, plen, &hdr, &cmd, &prop, &val, &vlen);
if (cmd == SpinelCmd::SPINEL_CMD_PROP_VALUE_IS && prop == SpinelProp::SPINEL_PROP_NCP_VERSION) {
    SpinelReader r; protocore_spinel_reader_init(&r, val, vlen);
    const char *s; embed_u16 slen;
    if (protocore_spinel_get_utf8(&r, &s, &slen))       // "OPENTHREAD/... ; ESP32C6; ..."
        Serial.printf("%s = %.*s\n", protocore_spinel_prop_name(prop), (int)slen, s);
}
```

The cursor has a read function for each spinel data type (`get_bool` / `get_u8` / `get_i8` / `get_u16` /
`get_u32` / `get_uint` (packed) / `get_eui64` / `get_ipv6` / `get_utf8` / `get_data` / `get_data_wlen`). It
has a matching `put_*` function for each. A read out of bounds sets an error flag that stays set. Check it
once with `Thread.spinel_reader_ok()`.

At boot, this sketch sends a GET for `PROTOCOL_VERSION`, `NCP_VERSION` and `HWADDR`. It writes each inbound
`PROP_VALUE_IS` by name. `Thread.spinel_status_name()` maps a `LAST_STATUS` code to text (for example a
reset cause `0x70` -> `RESET`).

## Wiring (ESP32 host <-> Thread RCP)

| RCP | ESP32        |
| --- | ------------ |
| TX  | GPIO 16 (RX) |
| RX  | GPIO 17 (TX) |
| VCC | 3V3          |
| GND | GND          |

460800 8N1 (the OpenThread RCP default). The RCP is each spinel radio co-processor. It can be an
nRF52840 dongle with the OpenThread RCP firmware, an EFR32, or an **ESP32-C6 with the `ot_rcp` of
ESP-IDF**. The C6 has a native 802.15.4 radio, and thus that path needs no external module. The host UART
connects to the RCP UART pins of the C6.

## Verified on real hardware (ESP32-C6 RCP)

**Verified on hardware**, against a real **ESP32-C6 that runs the `ot_rcp` of ESP-IDF**. That is real
OpenThread RCP firmware on a native 802.15.4 radio. The codec of the library builds each sent byte, and
does the decode of each received byte. It uses `Thread.spinel_frame_encode`/`_decode`,
`Thread.spinel_command_build`/`_parse`, the property registry and the typed read functions. No other code
makes HDLC or spinel by hand:

```
-- reset --
  LAST_STATUS        = PackMlCommand::RESET (114)   [tid 0]
-- properties --
  PROTOCOL_VERSION   = 4.3
  INTERFACE_TYPE     = 3 (3 = Thread)
  NCP_VERSION        = openthread-esp32/8c750b08-ec2b0d487; esp32c6;  2026-07-19 22:46:33 UTC
  CAPS               = 5 12 24 34 513 64 65   (7 caps)
  HWADDR             = ACEBE6FFFEC1DE00
  PHY_CHAN           = 11
  MAC_15_4_PANID     = 0xFFFF
  MAC_15_4_LADDR     = 0000000000000000
== 8/8 properties decoded by the PC codec ==
```

`HWADDR` is the real factory EUI64 of that chip. `CAPS` has `513`, which is correct only if the reader of
packed integers reads a value of more than one byte correctly. `MAC_15_4_LADDR` is all zeros, because the
radio is not on yet. The RCP answers correctly, and the codec reports exactly that.

**Transport note (important):** the usual `ot_rcp` puts spinel on the **GPIO pins of UART0**. On a
development board whose only host link is the native USB-Serial-JTAG, those pins need external wires. Else
a host write to that port has a timeout.

For this test, the RCP build points its spinel fd at `/dev/usbserjtag`, and thus the stream goes over USB.
That changes only the **transport** of the RCP firmware. The spinel/HDLC bytes on the wire do not change,
and this codec checks those bytes.

## Also verified against the OpenThread reference RCP

For the conformance against the reference implementation, a test drives the same codec over a raw
terminal against the `ot-rcp` of OpenThread itself (POSIX/simulation build). It reads each of the 7
properties, with `NCP_VERSION` `OPENTHREAD/5808cb4; SIMULATION; ...` and `HWADDR` `18B4300000000001`.

That peer is the implementation of OpenThread itself, and not a new encode of our own bytes. Thus it is a
real conformance check, and not a round trip in our own code. See the `## Thread` section of
[`FEATURES.md`](../../../docs/FEATURES.md).

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_THREAD=1 -DPROTOCORE_ENABLE_GATEWAY=1 -DMAX_CONNS=2" \
  --lib="." examples/Drivers/ThreadGateway/ThreadGateway.ino
```
