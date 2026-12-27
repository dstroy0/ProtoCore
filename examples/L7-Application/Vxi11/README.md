# Vxi11 - drive an instrument over VXI-11 (ONC RPC / XDR)

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_VXI11`, `PROTOCORE_ENABLE_TCP_CLIENT`, `PROTOCORE_ENABLE_DNS_RESOLVER`, `PROTOCORE_ENABLE_UDP`

## What this example teaches

VXI-11 is the LAN eXtensions for Instrumentation transport that came before HiSLIP. It is still the
fallback for a large number of LAN instruments. It goes on **ONC RPC (Sun RPC)**, with **XDR** encoding over
TCP. `services/instrumentation/vxi11` is a pure codec: it builds the RPC calls and reads each reply. The
sketch owns the sockets, and runs the standard session.

The instrument channel is on a **dynamic** port. Thus you first ask the portmapper (TCP 111):

```cpp
embed_word n = protocore_vxi11_build_getport(req, EMBED_SIZEOF(req), 1,
                                   PROTOCORE_VXI11_CORE_PROG, PROTOCORE_VXI11_CORE_VERS, PROTOCORE_RPC_PROTO_TCP);
// ...send, read the reply...
embed_u32 core_port;
protocore_vxi11_parse_getport_resp(resp, resp_len, &core_port);
```

Then open a link, write a SCPI command, and read the reply - each call is XDR over an ONC-RPC
record mark:

```cpp
protocore_vxi11_build_create_link(req, EMBED_SIZEOF(req), 2, clientId, /*lock=*/false, 0, "inst0");   // -> lid
protocore_vxi11_build_device_write(req, EMBED_SIZEOF(req), 3, lid, 10000, 0, PROTOCORE_VXI11_FLAG_END,
                             (const embed_u8 *)"*IDN?\n", 6);
protocore_vxi11_build_device_read (req, EMBED_SIZEOF(req), 4, lid, 1024, 10000, 0, 0, 0);             // -> data
protocore_vxi11_build_destroy_link(req, EMBED_SIZEOF(req), 5, lid);
```

The ONC RPC frame code (`protocore_rpc_record_mark`, `protocore_rpc_parse_reply`) is for other code too. A
check against the VXI-11 specification and RFC 5531 / 4506 / 1833 verifies it, and the XDR layout
(big-endian, 4-byte alignment, opaque/string with a length prefix). A `create_link` vector matches, byte
for byte. Pair with `PROTOCORE_ENABLE_SCPI` to
build / parse the SCPI payloads themselves (see the `Scpi` example).

## Prerequisites (an instrument or a simulator)

Point `INSTRUMENT_IP` at a real VXI-11 / LXI instrument, or run a
[`python-vxi11`](https://github.com/python-ivi/python-vxi11) server for a dry run (it registers with
the `rpcbind`/portmapper of the host on 111).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_VXI11=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Vxi11/Vxi11.ino
```

Flash and watch Serial @ 115200:

```
IP: 192.168.1.42
[vxi11] DEVICE_CORE port = 1024
[vxi11] link=0 maxRecv=1048576
[vxi11] *IDN? -> KEYSIGHT TECHNOLOGIES,34470A,MY12345678,A.02.16
[vxi11] done
```

## Annotated source

The complete sketch is [`Vxi11.ino`](Vxi11.ino). The codec itself is in
[`src/services/instrumentation/vxi11/vxi11.h`](../../../src/services/instrumentation/vxi11/vxi11.h). A check
against the VXI-11 specification and RFC 5531 / 4506 / 1833 verifies the XDR structure layouts, the
procedure numbers and the ONC RPC call and reply headers. A check against `python-vxi11` and the Wireshark
decoder gives the same result.
