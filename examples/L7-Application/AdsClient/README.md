# AdsClient - read a TwinCAT PLC over Beckhoff ADS

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_ADS`, `PROTOCORE_ENABLE_TCP_CLIENT`, `PROTOCORE_ENABLE_DNS_RESOLVER`, `PROTOCORE_ENABLE_UDP`

## What this example teaches

ADS (Automation Device Specification) is the protocol of the Beckhoff TwinCAT control, which runs on a PC.
It is the most common way to read and write a Beckhoff PLC over the network. It goes on AMS (Automation
Message Specification) over TCP port 48898. `services/fieldbus/ads` is a pure codec. `protocore_ads_build_*`
make complete frames for the wire (AMS/TCP header + 32-octet AMS header + the command payload), and
`protocore_ads_parse_*` decode each reply. The sketch owns the socket (the outbound TCP client of the
library, `TcpClient`), and runs a small sequence against a real router:

```cpp
AdsRequest r = next_request();                 // target/source AMSNetId + invoke id
embed_word n = protocore_ads_build_read_state(c_req, sizeof(c_req), &r);
// ...write c_req, read the AMS/TCP-framed reply into c_resp...
AdsAmsHeader h;
AdsReadStateResult st;
protocore_ads_parse_ams_header(c_resp, n, &h);
protocore_ads_parse_read_state(h.data, h.data_len, &st); // st.protocore_ads_state == 5 -> RUN
```

**Read a symbol by its name** in the usual two ADS steps. First, `ReadWrite` the symbol name to index group
`0xF003`, to get a 4-octet handle. Then `Read` the value from index group `0xF005` at that handle. To
release the handle, `Write` it back to `0xF006`:

```cpp
protocore_ads_build_read_write(c_req, sizeof(c_req), &r, ADS_IGRP_SYM_HND_BY_NAME,
                     0, 4, (const embed_u8 *)"MAIN.nCounter", 13); // name -> handle
protocore_ads_build_read(c_req, sizeof(c_req), &r, ADS_IGRP_SYM_VAL_BY_HANDLE, handle, 4);
```

The codec also covers `ReadDeviceInfo`, `Write`, `WriteControl`, and the device
notification (`protocore_ads_build_add_notification` / `protocore_ads_parse_notification`). Use them to
subscribe to a symbol, and to read each sample that the PLC pushes.

## Prerequisites (real TwinCAT router)

This library cannot be an ADS target itself. Thus this example talks to a real
PLC. Before it will connect:

1. Set `PLC_IP` and `PLC_NET_ID` (the AMSNetId of the router, e.g. `5.18.30.40.1.1`) and
   `PLC_PORT` (851 for the first TwinCAT 3 PLC runtime, 801 for TwinCAT 2).
2. At boot, the device writes its own AMSNetId: its WiFi IP, with `.1.1` at the end. **Add that AMSNetId
   as a static route on the PLC.** In TwinCAT, use _Router -> `Edit Routes` -> Add_, or
   `Tc3AmsRemoteMgr`. The router drops each connection from an unknown AMSNetId.
3. Set `SYMBOL` to an `INT` / `DINT` variable that exists in the PLC (`MAIN.nCounter`).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_ADS=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/AdsClient/AdsClient.ino
```

Flash and watch Serial @ 115200:

```
IP: 192.168.1.42
This device AMSNetId: 192.168.1.42.1.1  (add as a route on the PLC)
[ads] device: CX-1234 v3.1 build 4052
[ads] state: RUN (5)
[ads] MAIN.nCounter = 1387
[ads] done
```

## Annotated source

The complete sketch is [`AdsClient.ino`](AdsClient.ino). The codec itself is in
[`src/services/fieldbus/ads/ads.h`](../../../src/services/fieldbus/ads/ads.h). A check against the Beckhoff
InfoSys specification verifies the AMS/ADS wire layout, the command ids and the state flags.
