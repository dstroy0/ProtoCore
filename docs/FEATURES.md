# Feature reference

Every optional feature is a compile-time flag (default off unless noted); enable it in `platformio.ini` `build_flags` or in `protocore_config.h`. The feature table in the [README](../README.md#features) links to each entry here, and the description shows on hover. Core HTTP/1.1 parsing, routing, the middleware pipeline, JSON, templates and chunked responses are always on.

## Accept Throttle

`PROTOCORE_ENABLE_ACCEPT_THROTTLE`

An optional global throttle on the accept rate, as a defense against a connection flood. Default off, with zero cost and no change of behavior. When set to 1, the accept callback rejects new connections after more than PROTOCORE_ACCEPT_THROTTLE_MAX accepts in a fixed window of PROTOCORE_ACCEPT_THROTTLE_WINDOW_MS. The limit is global across all listener ports, with two static counters and no table for each IP.

This limits the connection churn, for example a brute force of new connections. It adds to the bounded connection pool and the authentication limits of each connection. Stop the attacks of a finer grain, or of one IP, at the network layer.

## AD9238

`PROTOCORE_ENABLE_AD9238`

The SPI codec of the configuration port of the AD9238, and of the Analog Devices high speed ADC register map that it shares. Default off. The AD9238 (12-bit, 20/40/65 MSPS dual ADC) has two interfaces, and they are different. The **sample data path** is a parallel CMOS/LVDS bus. It is much faster than an MCU can drive by software, and thus it is out of scope here.

See `test/reverse_engineering/` for the architecture that holds the burst in an FPGA/CPLD buffer. The other interface is the low speed 3-wire **SPI configuration port** (SCLK / SDIO / CSB, MSB first). It controls the power down, the output data format, the output test patterns and the offset adjustment.

`server/peripherals/ad9238` is the codec of that control port. `protocore_ad9238_build_*` make the frame of the 16-bit instruction word (R/W + 2-bit byte count + 13-bit address). They also make the shadow register "device update" transfer that all of this ADI high speed ADC family shares. The SPI Register Map of the AD9238 Rev. D data sheet gives that transfer.

The input checks fail closed. They reject a null buffer, a cap that is too small, a byte count of zero or too large, and an address out of range. It is a pure codec, and it builds and reads byte sequences. The SPI clock and the use of the bits of each register belong to the application and to the data sheet.

That is the same contract as `services/instrumentation/scpi` and `services/instrumentation/gpib`. Host test: `native_ad9238`. See `src/server/peripherals/ad9238/ad9238.h`.

## Adaptive mDNS

`PROTOCORE_ENABLE_MDNS_ADAPTIVE`

An optional adaptive schedule for the mDNS beacon. It makes pure schedule decisions on top of the mDNS service. `protocore_mdns_beacon_adapt` moves the announce interval up to a ceiling under RF contention, and moves it back down when the air is quiet. `protocore_mdns_refresh_interval` gives the TTL/2 rate of the continuous refresh. `protocore_mdns_beacon_due` tells when an announce is due.

`protocore_mdns_beacon_presleep_due` tells whether to announce before a sleep window, and thus the record does not expire during the sleep. The time math is safe across a wrap, and it uses no heap and no stdlib.

**The device binding** (`protocore_mdns_adaptive_begin/_tick/_end`) needs `PROTOCORE_ENABLE_MDNS` and `PROTOCORE_ENABLE_PROMISC`. It connects the three parts. A promiscuous capture on the channel of the station gives a live frame count. `protocore_mdns_contention_sample` turns that running total into a contention value for each window. The host tests cover it, with the wrap of the counter and of the clock and the uint16 saturation.

The beacon schedule turns that value into an interval. The announce is a new TXT record on the running responder. It announces again on each PCB, with no goodbye and no new probe: a refresh, and not an eviction.

The contention signal is a **callback of the radio layer, and not a second socket on UDP 5353**. A second bind on 5353 makes the ESP-IDF responder announce only: it can browse, but it stops the resolve. The promiscuous capture never touches the sockets of the responder. The backoff ceiling stays at about 7/8 of the TTL, for each requested `max_interval_ms`. An announce slower than the TTL lets the record expire. Thus the adaptive range is `[TTL/2, ~TTL)`, and a longer TTL gives more room.

Host test: `native_mdns_adaptive`, 14 cases. **Verified on ESP32-S3 hardware** against avahi. The record continued to resolve (A + SRV + TXT) during the capture, and that is the exact case that the 5353 method broke. Real frames from the air moved the interval up from its base, and it stopped at the safe ceiling below the TTL. The refresh announced again on the adaptive schedule.

The feature owns the promiscuous mode. Thus it cannot run with the live channel hop binding of `wifi_sniffer`. Example: MdnsAdaptive. Default off.

## ADS (Beckhoff)

`PROTOCORE_ENABLE_ADS`

The Beckhoff ADS / AMS protocol codec, for TwinCAT PC-based control over TCP 48898. Default off. `services/fieldbus/ads` builds and reads the AMS/TCP and AMS header frames that the TwinCAT router uses. They are little-endian, with the target before the source in the AMSNetId+port address. Each has a command id, state flags, `cbData` and an invoke id.

`protocore_ads_build_*` make complete request frames for ReadDeviceInfo, Read, Write, ReadWrite, ReadState, WriteControl and Add/DeleteDeviceNotification. `protocore_ads_parse_*` decode the matching responses, and that includes the DeviceNotification stream of time values and samples. `protocore_ads_parse_notification` walks each sample through a callback. ReadWrite gives access to a symbol by its name. Write the name to index group 0xF003 to get a handle, then read or write the value through 0xF005.

A check against the Beckhoff InfoSys AMS/ADS specification verifies the field order of the AMS header, the command ids and the state flag bits. A check against the open-source ADS library of Beckhoff, `pyads` and Apache PLC4X verifies the payload layouts. It is a pure codec, with the host test `native_ads`. The caller owns the TCP socket and the AMS route on the target router.

It is the most used protocol for PC-based control, and a data source for machine tools through TwinCAT NC/CNC. See `src/services/fieldbus/ads/ads.h`.

## ADS1115

`PROTOCORE_ENABLE_ADS1115`

The TI ADS1115, a 4-channel 16-bit ADC with programmable gain (I2C). Default off. `server/peripherals/ads1115` builds the 16-bit word of the configuration register for one single-ended reading in single shot mode. `protocore_ads1115_config_single` sets the OS start bit, the channel multiplexer, the programmable gain, the single shot mode, the data rate and the disabled comparator. Thus `ch0, ±4.096 V, 128 SPS` is `0xC383`, and a field out of range goes back to a safe value. `protocore_ads1115_raw_to_uv` converts the signed 16-bit sample to µV for the full scale range of the selected gain: 125 µV/count at ±4.096 V.

The configuration encoder and the conversion are pure, and the host test `native_ads1115` covers them. Only the configuration write and the conversion read touch I2C. It is a breakout board of low cost, for a measurement of batteries, potentiometer values and analog sensors. It has much more resolution than the ADC of the ESP32. The example Ads1115 reads a potentiometer. See `src/server/peripherals/ads1115/ads1115.h`.

## AMQP

`PROTOCORE_ENABLE_AMQP`

The AMQP 0-9-1 frame codec, the wire protocol of RabbitMQ. Default off. With `services/iot/amqp`, a device can be an AMQP client over the outbound client transport. `protocore_amqp_protocol_header` writes the `"AMQP" 0 0 9 1` protocol header. `protocore_amqp_build_frame` / `protocore_amqp_parse_frame` build and check a frame: the type, the channel, a 4-octet size, the payload and the mandatory `0xCE` frame end. `protocore_amqp_build_method` / `protocore_amqp_parse_method` handle the class id, the method id and the arguments of a METHOD frame.

`protocore_amqp_build_content_header` makes the content HEADER frame that comes after a Basic.Publish. It holds the class id, the weight, the 8-octet body size, the property flags and an optional property list. A device uses it to publish a message body. `protocore_amqp_build_heartbeat` sends a keep-alive.

It is pure, and a host test covers it. The field encoding of the method arguments and the connection state belong to the application. See `src/services/iot/amqp/amqp.h`.

## ATC

`PROTOCORE_ENABLE_ATC`

An optional field I/O snapshot for interoperability with an ATC (Advanced Traffic Controller). When set, `services/machine_tool/atc` gives the field I/O of this device to an ATC Linux engine, over the current HTTP interface. The field I/O is a fixed table of named input and output points, which the device already gets through the NTCIP / NEMA-TS2 / gpio services. `protocore_atc_snapshot_json` writes the FIO map as JSON, and `protocore_atc_set_output` drives an output point from an ATC command. It is a pure codec for interoperability, because ATC is a platform specification and not a wire protocol. Default off.

## Audit Log

`PROTOCORE_ENABLE_AUDIT_LOG`

A security log that shows each change. Default off. `server/security/audit_log` holds a security log that only adds records at its end, with a hash chain. Each record carries SHA-256(prev_hash || fields).

Thus a change, a removal or a new order of a stored record breaks the chain, and `protocore_audit_verify()` finds it. The storage is a fixed RAM ring of PROTOCORE_AUDIT_LOG_ENTRIES records, with no heap. When the ring goes back to its start, a moving anchor holds the stored window verifiable.

Install a sink (`protocore_audit_set_sink`) to send each record, when the code makes it, to a permanent or remote store. That can be a file on an SD card, a syslog or HTTP log service, or the serial console. The same chain then also exists off the device. It is pure, and a host test covers it.

## Auth

`PROTOCORE_ENABLE_AUTH`

HTTP Basic Authentication for each route.

## Auth Lockout

`PROTOCORE_ENABLE_AUTH_LOCKOUT`

An optional lockout of a source IP after brute-force attempts on HTTP authentication. It needs AUTH. Default off, with zero cost and no change of behavior. When set, the authentication gate counts the failed attempts in a row for each source IPv4, in a fixed BSS table. After PROTOCORE_AUTH_LOCKOUT_THRESHOLD failures, the address stays locked for PROTOCORE_AUTH_LOCKOUT_BASE_MS. Each new failure doubles that time, up to PROTOCORE_AUTH_LOCKOUT_MAX_MS.

A locked address gets 429 (Retry-After), with no credential check. A good authentication removes the lock. The memory has a bound, and the code uses no heap. When the table is full, it removes an idle address first, and then the address with the oldest use.

## BACnet

`PROTOCORE_ENABLE_BACNET`

The BACnet/IP BVLC + NPDU codec: the ASHRAE 135 network frame for automation and control systems, over
UDP (47808).
Default off. `services/fieldbus/bacnet` gives `protocore_bacnet_bvlc_build` / `protocore_bacnet_bvlc_parse`
for the BACnet/IP virtual link envelope: type 0x81, a function such as Original-Unicast-NPDU 0x0A /
Original-Broadcast-NPDU 0x0B, and a length of 2 bytes. `protocore_bacnet_npdu_build` /
`protocore_bacnet_npdu_parse` handle the network layer: version 0x01, the NPCI control octet, the
optional DNET/DLEN/DADR destination address and the hop count. They cut out the APDU.

`protocore_bacnet_apdu_parse` then turns the APDU header into a `BacnetApdu`. That holds the PDU type: a
confirmed request, a request with no confirmation, or a simple or complex ACK. It also holds the segmentation flags, the invoke id and the
service choice. It also cuts out the service parameters. A segmented request jumps over the sequence
number and window bytes. An application selects its action on the BACnet service.

For the request side, `protocore_bacnet_apdu_build_who_is` makes a Who-Is APDU, a request with no
confirmation (service choice 8). It is the 2-byte form with no range, which each device answers. Or it has
a search range of device instances, with the low and high limits at its end. Those limits are integers
with no sign, of minimal length, with context tags 0 and 1. A device finds the other devices on the network this way.

`protocore_bacnet_apdu_build_i_am` makes the matching I-Am answer (service choice 0). It carries the
device object identifier and the maximum APDU length that the device accepts. It also carries the
enumeration of segmentation support and the vendor id, as values with application tags.

`protocore_bacnet_apdu_build_read_property` makes a ReadProperty APDU, a confirmed request (service
choice 12). A client sends this most often, to read one property of one object. It has the confirmed
request header: the invoke id and the octet for the maximum segments and maximum APDU length. Then come
the object identifier as context tag 0 and the property identifier as context tag 1. Named constants
give the object types (`BACNET_OBJ_*`) and the property identifiers (`BACNET_PROP_*`). Thus a master
reads the present value of an analog input, and it does not pack the tags by hand.

A check against ASHRAE 135 Annex J / Clause 6 / Clause 15 / Clause 20 verifies the layout. It is pure,
and a host test covers it. The other service parameters go on top: the value that a ReadProperty-ACK
returns, and the other confirmed services, as ASN.1 tagged data. See
`src/services/fieldbus/bacnet/bacnet.h`.

## BLE GATT

`PROTOCORE_ENABLE_BLE_GATT`

An optional codec of the Bluetooth ATT protocol, and a bridge for GATT characteristics. ATT is the wire
protocol under GATT. This feature connects the BLE radio of the chip to the web. `services/radio/ble_gatt`
builds and reads the common ATT PDUs: read, write, notification and error (Bluetooth Core Vol 3 Part F).
It also writes a GATT characteristic table as JSON for the web stack. The calls are `att_read_req`,
`att_write_req`, `att_notify`, `att_error_rsp`, `att_parse` and `protocore_gatt_char_json`.

The BLE stack owns the radio, and this feature owns the ATT bytes and the JSON for the north side. It is
pure, with no heap and no stdlib. Default off.

## Bus Capture

`PROTOCORE_ENABLE_BUS_CAPTURE`

A capture of a wired field bus that only listens. It is the wired counterpart of the Wi-Fi promiscuous
capture. Default off. `bus_capture_begin(tx, rx, bitrate, sink)` puts the ESP32 CAN (TWAI) controller
into the mode where it only listens. It receives each frame on the bus and does the decode, but it never sends
an ACK or a frame. Thus the other nodes cannot see it.

The code gives each `CanFrame` to a sink after the decode, and `bus_capture_poll()` reads the RX queue from
`loop()`.

Connect the sink to the forward plane (`PROTOCORE_ENABLE_FORWARD`) to send the captured CAN frames to
another interface. For example, send them as a stream to a wired collector over Ethernet.
`can_to_socketcan()` (pure) writes a frame as a 16-byte Linux SocketCAN frame: a big-endian `can_id` with
the EFF / RTR flags. With the libpcap `DLT_CAN_SOCKETCAN` link type, that is a capture that Wireshark
reads.

The SocketCAN frame code is pure, and the host test `native_bus_capture` covers it. The TWAI start is for
the ESP32 only, and it needs a CAN transceiver. Example: CanCapture.

## C37.118

`PROTOCORE_ENABLE_C37118`

The IEEE C37.118.2 frame codec for synchronized phasor measurements. Default off.
`services/energy/c37118` builds and reads the frames of the wide area measurement wire protocol of the PMU
and the PDC, with no heap. `protocore_c37118_build_frame` makes a `SYNC FRAMESIZE IDCODE SOC FRACSEC DATA CHK` frame
(CHK = CRC-CCITT) for each payload. `protocore_c37118_build_command` makes the fixed Command frame.
`protocore_c37118_parse_frame` checks the CRC, and reports the frame type, the id, the time and the
payload slice (with `protocore_c37118_parse_command`).

`protocore_c37118_decode_stat` turns the 16-bit STAT word at the start of each data frame (IEEE
C37.118.2-2011 Table 6) into a `C37118Stat`. That holds the data valid and PMU error flags, and the bits
for UTC synchronization, data sort, trigger, configuration change and data change. It also holds the PMU
time quality, the code for time with no lock and the trigger reason, with named constants. Thus a consumer knows whether a
measurement is correct and in synchronization before it uses it.

A check against the standard CRC-CCITT-FALSE check value verifies the CRC. It is pure, and a host test
covers it. The fixed phasor configuration and data model on top of the frame are for a later version. See
`src/services/energy/c37118/c37118.h`.

## CANopen

`PROTOCORE_ENABLE_CANOPEN`

The CANopen (CiA 301) message codec. Default off. `services/fieldbus/canopen` builds and reads the
CANopen message set over classic CAN frames (`shared/can/can.h`), with no heap. It covers NMT node
control, SYNC, TIME, the heartbeat and boot message (NMT error control), EMCY and PDO process data. It
also covers the expedited SDO read, write and `abort`.

The 11-bit COB-ID is a 4-bit function code and a 7-bit node id. Thus `protocore_canopen_build_*`
calculate it, and `protocore_canopen_parse` puts a received frame back into its function and node.
`protocore_canopen_parse_sdo_response` gives the expedited upload value, the download acknowledge or
the `abort` code of a server.

`protocore_canopen_build_time` / `protocore_canopen_parse_time` carry the TIME message of CiA 301
§7.2.6 as a `CanopenTime`. That is the TIME_OF_DAY structure: 28 bits of milliseconds after the start of
the day, and the days since the CANopen epoch of January 1, 1984. Both the build and the parse mask off the
reserved top 4 bits of the millisecond field.

**Segmented SDO** (CiA 301 §7.2.4.3) covers each object larger than the expedited limit of 4 bytes.
`protocore_canopen_build_sdo_download_init` names the object and the total size.
`protocore_canopen_build_sdo_download_segment` / `protocore_canopen_build_sdo_upload_segment_req` carry
or request the 7-byte segments, with the `toggle` bit that changes on each segment and the last segment
flag. `protocore_canopen_parse_sdo_segment` reads a segment in each direction. `CanopenSdoReasm` puts
the segments of an upload together in a buffer of the caller, and checks the `toggle` sequence and the
buffer bound.

The object dictionary belongs to the application, and this feature does not cover block SDO. A check
against CiA 301 verifies the identifier allocation, and a host test covers the segmented transfer in
both directions. It is pure. Drive it from the TWAI peripheral of the ESP32, or from an MCP2515 over SPI,
to connect a CANopen field bus to Wi-Fi. See `src/services/fieldbus/canopen/canopen.h`.

## CBOR

`PROTOCORE_ENABLE_CBOR`

A CBOR (RFC 8949) encoder with no heap, for compact binary payloads. Default off. When set,
`network_drivers/presentation/codec/cbor/cbor.h` gives a writer. It writes integers, strings, byte
strings, arrays, maps, boolean values, null and float32 into a buffer of the caller. It is a compact
binary alternative to the JSON writer for telemetry. It is pure, with no heap, and a host test checks it
against the RFC 8949 vectors.

## CC-Link

`PROTOCORE_ENABLE_CCLINK`

An optional frame codec for the CC-Link (CLPA) cyclic field bus. When set, `services/fieldbus/cclink`
builds and checks the CC-Link cyclic frame: [station][command][RX/RY bit data][RWr/RWw word data][sum
checksum]. A CC-Link master from Mitsubishi and the remote stations send this frame to each other over
RS-485. The feature also gives get and set functions for the bits and words of the process image. It is
a pure codec, and the RS-485 timing and the CC-Link IE Field PHY need hardware. Default off.

## CC1101

`PROTOCORE_ENABLE_CC1101`

An optional driver for the CC1101 radio, below 1 GHz. It is a gateway radio plugin for the TI CC1101
transceiver for 300-928 MHz over SPI. `services/radio/cc1101` drives the SPI header protocol of the chip:
the configuration registers, the command registers, the status registers and the TX/RX FIFO.
`protocore_cc1101_init` does a reset, applies a SmartRF register table, sets the channel and checks
VERSION. `protocore_cc1101_send` sends a packet of variable length.

The driver also does a poll for the end of the TX, and goes into RX. It reads a packet with the RSSI/LQI
at its end (`protocore_cc1101_recv`). It also turns the RSSI into dBm. The large modem configuration is a
register table from the caller. A host test against a mock covers it, and the RF link needs the module.
Default off.

## Chunked Responses

Responses of unbounded length, sent in parts in constant memory through `send_chunked()`. Always on.

## CiA 402

`PROTOCORE_ENABLE_CIA402`

The CiA 402 / IEC 61800-7-201 drive and motion profile over CANopen. Default off, and it needs CANOPEN.
`services/fieldbus/cia402` is the standard profile for a servo or stepper drive. `protocore_cia402_state`
reads the power state machine from the `Statusword`, through the mask and value table of CiA 402. The
states are Not ready to switch on, Switch on disabled, Ready to switch on and Switched on. They are also
Operation enabled, Quick stop active, Fault reaction active and Fault.

`protocore_cia402_controlword` and `protocore_cia402_enable_sequence` make the `Controlword` commands:
Shutdown 0x06, Switch on 0x07, Enable operation 0x0F, Quick stop 0x02 and Fault reset 0x80. They move an
axis to Operation Enabled. The `protocore_cia402_sdo_set_*`, `protocore_cia402_pack_command` and
`protocore_cia402_unpack_status` helper functions write the `Controlword` and the Modes of Operation (PP /
PV / PT / HM / IP / CSP / CSV / CST).

They also write the target and actual objects for position, speed and torque, through the CANopen SDO /
PDO codec. The objects are 0x6040 / 0x6041 / 0x6060 / 0x607A / 0x60FF / 0x6071 / 0x6064 / ... A check against IEC
61800-7-201 and the tables of more than one drive vendor verifies the state masks, the command values and
the object indices. It is pure, with the host test `native_cia402`.

It makes the ESP32 CAN stack (TWAI or MCP2515) into a motion master. Close the loop with a PID from
`services/system/control`. See `src/services/fieldbus/cia402/cia402.h`.

## CIP

`PROTOCORE_ENABLE_CIP`

The CIP (Common Industrial Protocol) message codec. CIP is the message inside an EtherNet/IP Unconnected
Data item (PROTOCORE_ENABLE_ENIP). Default off. `services/fieldbus/cip` builds the request.
`protocore_cip_build_epath` makes a class/instance/attribute EPATH from logical segments
(`0x20 | type | format`, with 8-bit or 16-bit ids).

`protocore_cip_build_get_attr_single` / `protocore_cip_build_set_attr_single` are the read and the write
(service 0x0E / 0x10). The write adds the bytes of the attribute value at its end.
`protocore_cip_build_get_attr_all` is Get_Attributes_All (service 0x01). It is a class/instance request
with no attribute segment. It reads all the attributes of an object at once, for example the whole
Identity object. `protocore_cip_build_get_attr_all` and `protocore_cip_build_request` put the service
code and the path size first.

`protocore_cip_parse_response` splits a reply into the service, the general status, the additional
status and the data. A check against the CIP decoder of Wireshark verifies the service codes and the
segment encoding. It is pure, and a host test covers it. Wrap the request with
`protocore_enip_build_send_rr_data` for a working CIP read and write path. See
`src/services/fieldbus/cip/cip.h`.

## CloudEvents

`PROTOCORE_ENABLE_CLOUDEVENTS`

The CloudEvents v1.0 (CNCF) event envelope. Default off. With `services/iot/cloudevents`, the events of a device can go to cloud function and event mesh consumers. `protocore_cloud_events_build_structured()` writes a structured `application/cloudevents+json` envelope over the JSON writer.

It has the mandatory `id`, `source` and `type`, and the optional `subject`, `datacontenttype` and `data`. `protocore_cloud_events_read_binary()` reads the `ce-*` headers of an inbound event in binary mode, and a host test covers this pure code. See `src/services/iot/cloudevents/cloudevents.h`.

## CoAP

`PROTOCORE_ENABLE_COAP`

A CoAP server (RFC 7252) over UDP/5683. It is a Constrained Application Protocol endpoint with no heap. A
fixed resource table gets each request by its Uri-Path. The message codec (parse and build) is pure, and
a host test can cover it. On the ESP32, it binds to UDP through the UDP service of the transport layer.

**The server removes duplicate messages (RFC 7252 sec 4.5).** When a Confirmable request comes again,
the server sends the old answer again from a small cache, and does _not_ run its handler again. The cache
key is the full source endpoint and Message-ID, and never a hash, and thus two peers cannot collide.
Thus a CON retransmission from a client cannot run a request that is not idempotent (POST/PUT/DELETE)
two times.

`PROTOCORE_COAP_DEDUP_ENTRIES` sets the cache size (default 4), and `PROTOCORE_COAP_DEDUP_LIFETIME_MS`
sets the time that an entry stays valid (EXCHANGE_LIFETIME). Set the entries to 0 to remove the cache from the build.

The cache also has the Non-confirmable requests. A repeated one runs no handler and gets no second answer.

The server takes the Uri-Host and Uri-Port options. The Accept option names the one format that the client takes, and
the handler reads it in `CoapRequest.accept`. A body in another format becomes a 4.06. The server is no proxy, and it
answers Proxy-Uri and Proxy-Scheme with 5.05.

Separate responses and CON retransmission are not in the design. The server answers inline:
it serves a request before its handler returns. It sends each notification as Non-confirmable. Thus it
never sends a Confirmable message that it must send again. Default off. A unit test covers the codec
alone (`env:native_coap`).

## CoAP Block

`PROTOCORE_ENABLE_COAP_BLOCK`

CoAP block-wise transfer, RFC 7959. It needs COAP. Default off. When set, the server knows the Block2
option (descriptive, for responses) and the Block1 option (control, for upload requests).

- Block2: the server serves a representation larger than one block, or each GET with a Block2 option,
  one block at a time. A constrained client requests a small block size (SZX), and walks the pages with
  block numbers that increase. The server makes the (idempotent) resource again, and cuts out the block
  that the client asked for. It sets the More bit until the last block.
- Block1: the server puts a POST/PUT payload larger than one block together in a single BSS buffer.

The server sends 2.31 Continue for each block before the last one. The last block runs the
handler with the whole payload.

The server does one block-wise transfer at a time, with one buffer, and
thus it is deterministic. The buffer belongs to one client, one method and one path with its query. Thus the blocks
of two clients never mix. A block out of order, or a block that is too large, gives 4.08 / 4.13. The
Size1/Size2 options and the `/.well-known/core` list are out of scope.

## CoAP Observe

`PROTOCORE_ENABLE_COAP_OBSERVE`

CoAP resource observation, RFC 7641. It needs COAP. Default off. When set, a client GET with the Observe option registers the client as an observer of a resource.

The application calls `protocore_coap_notify(path)` to send the current representation of the resource to each observer. That is a CoAP notification from the server port, with an Observe sequence that increases. The server removes an observer on a GET that ends the registration, on an RST from the client, or on a send failure. A resource that answers with an error also ends the observation.

Each notification has its own Message ID, and an RST ends only the observation that it names. A notification has the query and the Accept of its client.

## Config IO

`PROTOCORE_ENABLE_CONFIG_IO`

An optional export and restore of the configuration from a schema. Default off, and it needs CONFIG_STORE. The application has a fixed schema (key + type). `server/storage/config_io` writes the current values to a portable `key=value` text blob, for a backup or a move to another device.

It also reads such a blob back into the store, for a restore or a bulk template. The schema sets the work, and thus it stays deterministic and uses no heap. A host test covers the write and the read.

## Config Store

`PROTOCORE_ENABLE_CONFIG_STORE`

A typed NVS configuration store (WiFi credentials, IP configuration and others, as blobs). When set,
`src/server/storage/config_store/config_store.h` gives a typed key/value API (string / u32 / blob). It
puts the core settings into the native NVS partition of the ESP32 through the `nvs_*` calls of ESP-IDF, and not
into a JSON file. NVS stays correct when the file system has damage; thus it is the safe store for credentials. On host builds, a fixed table in memory takes its place, and thus a unit test
can cover the typed contract. Default off.

## Control

`PROTOCORE_ENABLE_CONTROL`

A closed-loop control law: a PID controller with no heap that uses the FPU. Default off.
`services/system/control` gives a PID in single precision float (`pid_init` / `pid_update`). It has the
corrections that are important on real hardware:

- The derivative acts on the measurement, and thus a setpoint step gives no derivative kick. An optional
  low-pass filter with a single pole is on it.
- The output has a clamp.
- Anti-windup by conditional integration: the integrator freezes while the output is in saturation, and
  it does not wind up. A hard clamp is also on the integral.
- A feed-forward term.

It also gives inline control law primitives: `control_clamp`, `control_deadband`, `control_slew` and
`control_lpf`.

The math is in single precision from end to end. Thus it runs on the FPU of the ESP32 / ESP32-S3, with
the `madd.s` multiply and add instruction, and never on the soft float double path. `pid_update` has an
`inline` definition, and thus the compiler puts the whole law into the caller.

The `/dt` of the derivative is the only divide. On the ESP32-S3, it is ~58 of the ~166 CCOUNT cycles of
each `pid_update`, because the LX7 FPU has no divide instruction (`a/b` becomes a `__divsf3` call). For a
loop at a fixed rate, `pid_set_rate(p, dt)` holds `1/dt` in a cache. Then `pid_update_fixed()` runs the
hot path with no divide at all: **97.4 cycles, ~41% faster**. When dt is a constant at compile time,
the compiler also removes the divide.

`pid_update_n` runs a batch of axes from one control tick. It is pure math, and the host test
`native_system_control` covers it. See `docs/FEATURE_PERFORMANCE.md` for the cycle counts of the bare
operations and of the PID. Use it with a plant that it can command: a `services/fieldbus/cia402` drive, a
DShot ESC or the PWM of a heater. Tune the gains offline: give the run log of the device to
`tools/pid_tune.py` again. See `src/services/system/control/control.h`.

## CORS

CORS, with an automatic answer to each preflight request. Always on.

## COTP

`PROTOCORE_ENABLE_COTP`

The TPKT (RFC 1006) + COTP (ISO 8073 / X.224 class 0) frame codec: the base of ISO transport on TCP,
under S7comm and IEC 61850 MMS. Default off. `services/fieldbus/cotp` gives `protocore_cotp_tpkt_build` /
`protocore_cotp_tpkt_parse` for the 4-byte TPKT envelope: version 3 and a 16-bit length.
`protocore_cotp_build_dt` makes a Data TPDU (`LI 0xF0 EOT|NR` + user data).

`protocore_cotp_build_cr` makes a Connection Request: the destination and source references, class 0,
the TPDU size parameter and the TSAP parameters of the caller. `protocore_cotp_build_cc` makes the
Connection Confirm that the server sends for a CR. It uses the source reference of the peer as the
destination reference.

`protocore_cotp_parse` reports the TPDU type, and the user data of a DT or the references of a CR/CC.
Thus the device can accept an inbound COTP connection, and not only start one. A check against RFC 1006
/ ISO 8073 verifies the layout. It is pure, and a host test covers it. See
`src/services/fieldbus/cotp/cotp.h`.

## CSRF

`PROTOCORE_ENABLE_CSRF`

Optional CSRF protection for HTTP requests that change the state. Default off, with zero cost and no
change of behavior. When set, each POST / PUT / PATCH / DELETE must carry a valid `X-CSRF-Token` header,
which is a stateless token with an HMAC signature. A request without one gets 403 Forbidden. GET / HEAD /
OPTIONS do not need it, because they do not change the state.

A client gets a token from the built-in `GET /csrf` endpoint, which also sets it as the `csrf` cookie.
The server stores no session. The token checks itself against an HMAC secret, which the hardware RNG
gives at `begin()`. It does not depend on AUTH.

## Dashboard

`PROTOCORE_ENABLE_DASHBOARD`

A real-time SVG dashboard. It needs SSE. Default off. It serves a SVG dashboard page that holds all that
it needs, written by hand. A fixed `protocore_widget` table, set at compile time, has the widget list,
with no heap, and thus it is deterministic.

The page gets the widget layout as JSON, and it does a subscribe to an SSE stream of live values.
`protocore_dashboard_set()` and `protocore_dashboard_publish()` send the current values. A host test can
cover the functions that turn the widget table into JSON. WebSocket controls are for a later version.

## DBM Key-Value Store

`PROTOCORE_ENABLE_DBM`

An optional key-value store with a hash index, on the write-ahead log (`services/storage/dbm`). It needs WAL.
Default off. It is a store in the style of Bitcask. Each put or removal adds one WAL record at the end of
the log. Thus each write is one of the fast sequential writes of the WAL, and never a slow durable random
write.

An open addressed hash index in RAM maps each live key to the position of its value in the log. It is a fixed BSS array
of `PROTOCORE_DBM_SLOTS` entries, with no heap. A get reads the value directly from the log again. An open makes the
index again: it reads the WAL, and does a replay of each put and removal in order. Thus the live key set is the set that
stayed after the last mount.

PROTOCORE_DBM_KEY_MAX limits the keys, and PROTOCORE_DBM_VAL_MAX limits the values. The writes go in a
batch, and a checkpoint (`protocore_dbm_sync`) makes them durable. It is pure. Host tests cover it over a
device in RAM. They cover an overwrite, a key that comes back after a tombstone and the data across a new
mount, with and without a checkpoint. They also cover collisions, a full index that fails closed, the
bounds, and the maximum value in both directions.

## DDS-RTPS

`PROTOCORE_ENABLE_DDS`

An optional codec of the DDS / RTPS wire protocol. When set, `services/iot/dds` gives the RTPS (DDSI-RTPS)
message frames, with their parts. It has the 20-byte header (magic / version / vendor / `guidPrefix`) and
the typed parts of the message (INFO_TS, DATA, HEARTBEAT, ACKNACK, ...), with the endianness flag.
`protocore_rtps_header` / `_submessage` build them, and `protocore_rtps_parse` walks them. It is only the
frame code: the CDR payloads and the SPDP/SEDP discovery layer go on top. Default off.

## Deflate RFC 1951 Tables

`PROTOCORE_ENABLE_DEFLATE_RFC1951`

The length and distance tables of RFC 1951 sec 3.2.5, and the fixed Huffman encoder over them (`network_drivers/presentation/codec/deflate/rfc1951`). Default off. A feature that compresses turns it on. The four tables have one definition, and the code reads them through one namespace.

Thus the DEFLATE encoder and decoder and the SSH `zlib@openssh.com` stream codec share a single copy. Each does not carry its own. It is pure and `const`, and a host test checks it against the table values of the RFC. See `src/network_drivers/presentation/codec/deflate/rfc1951/rfc1951.h`.

## Device ID

`PROTOCORE_ENABLE_DEVICE_ID`

A stable device UUID from the MAC of the chip (RFC 4122 v5). When set,
`src/server/signaling/device_id/device_id.h` derives a deterministic v5 UUID from a MAC, through the SHA-1 of the
library. It is a stable identity with no storage, for mDNS host names, MQTT client IDs and others. A host
test can cover the MAC->UUID core. `protocore_device_uuid()` reads the factory MAC of the ESP32. Default
off.

## DeviceNet

`PROTOCORE_ENABLE_DEVICENET`

The DeviceNet codec of the link adaptation layer. Default off. `services/fieldbus/devicenet` is the CAN
layer of "CIP over CAN". `protocore_devicenet_encode_id` / `protocore_devicenet_decode_id` pack and read
the 11-bit DeviceNet identifier. It is a Message Group (1..4), a Message ID and a MAC ID, in four
identifier ranges: 0x000-0x3FF / 0x400-0x5FF / 0x600-0x7BF / 0x7C0-0x7EF.

`protocore_devicenet_msg_header` / `protocore_devicenet_frag_octet` build the header of an explicit
message and the fragmentation byte. `protocore_devicenet_build_explicit` makes an explicit message in a
single frame. `protocore_devicenet_build_fragment` makes one fragment of a longer message: the header,
the fragmentation byte and up to 6 data bytes, as a first, middle or last fragment. That is the
complement of the receive side.

`protocore_devicenet_frag_feed` puts a body together from its fragments (first / middle / last, with a
modulo-64 count), up to `PROTOCORE_DEVICENET_MSG_MAX` bytes. The CIP application layer (services /
EPATH / data) is the same one that EtherNet/IP uses. Thus build the message body with the current CIP
codec (`PROTOCORE_ENABLE_CIP`).

A check against the ODVA DeviceNet specification verifies the identifier allocation and the
fragmentation. It is pure, and a host test covers it. Drive it from the TWAI peripheral of the ESP32,
or from an MCP2515 over SPI, to connect a DeviceNet segment to Wi-Fi. See
`src/services/fieldbus/devicenet/devicenet.h`.

## DF1

`PROTOCORE_ENABLE_DF1`

The Allen-Bradley DF1 full duplex frame codec. Default off. `services/fieldbus/df1` is a codec with no
heap for the serial PLC data link layer of Rockwell (pub. 1770-6.5.16). It does the frame, the DLE byte
stuffing and the BCC/CRC. `protocore_df1_build_frame` puts application data in
`DLE STX ... DLE ETX`, and a data byte equal to DLE/0x10 goes on the wire two times.

The check is a BCC (the 2's complement of the modulo-256 data sum) or a CRC-16/ARC. The CRC-16/ARC has
the polynomial 0x8005 and the start value 0, covers the data and the ETX, and goes low byte first.
`protocore_df1_parse_frame` checks the BCC or the CRC, and removes the stuffing from the data.

A check against the manual verifies the vectors (BCC 0x20->0xE0, CRC "123456789"->0xBB3D). It is pure,
and a host test covers it. The PCCC application header lives inside the data. See
`src/services/fieldbus/df1/df1.h`.

## Diag

`PROTOCORE_ENABLE_DIAG`

A diagnostic JSON endpoint through `diag(slot_id)`. It reports which features are on, and the size of each
buffer. Default off, because it shows the configuration of the build (buffer sizes, feature flags), and
that can help an attacker. Turn it on only in development, or behind a route with authentication.

The document is a frame spec (`DIAG_DOC` in `src/protocore.c`). Each feature flag shows as `true` or
`false`, and each size constant as a decimal number. Thus each value in the report is a constant at
compile time, and it cannot drift from the build.

`diag()` takes the worst case of 975 bytes from the plaintext arena as a borrow. It fills the spec with
`frame.build()`, sends the result as `application/json`, and releases the borrow. A failed borrow or
build gives 503 with an empty body. Thus no partial document reaches the wire. Host test: `native_diag`.
See `src/protocore.c`.

## DiffServ QoS Marking

`PROTOCORE_ENABLE_DIFFSERV`

DiffServ QoS marks (RFC 2474). The code puts the 6-bit DSCP into the DS field of outbound traffic: the
high 6 bits of the IPv4 TOS / IPv6 Traffic Class byte. A network with QoS can then give safety and real-time packets priority
over best-effort traffic. The 802.11e WMM access category map of the Wi-Fi driver can do the same. Default off, with zero cost: the build removes the mark code and the DSCP state.

`network_drivers/transport/diffserv/diffserv.h` gives three levels of control, from coarse to fine.
`DiffServ.set_default()` marks each outbound TCP connection (accepted + client).
`Tcp.listener->set_dscp(port, dscp)` replaces that value for the connections of one listener.
`Tcp.conn->set_dscp(slot, dscp)` gives one live connection a new DSCP. That is real QoS for each flow,
or a free choice of marks for network tests. `DiffServ.set_udp()` marks each outbound UDP datagram.

Named code points exist: `PROTOCORE_DSCP_EF` 46 for expedited forwarding, `PROTOCORE_DSCP_CS6` 48 for
network control, and `PROTOCORE_DSCP_AF41`/`AF31`. The code accepts each value from 0 to 63, and 0 is
best-effort.

The code writes the DSCP to the TOS field of the pcb on the stack task. That occurs at the accept or the connect of
the connection, or for each outbound UDP datagram. Thus the hot send path gets no new work. The mark applies from the
first data segment of the connection.

The SYN-ACK stays best-effort, because the stack sends it before each callback of the application.

Host test: `native_diffserv`. **Verified on ESP32-P4 hardware**, read directly off the wire with tcpdump. The server default marked the HTTP response of `:80` as Expedited Forwarding (tos 0xb8). A listener value on `:8080` marked its responses AF41 (tos 0x88). A connection value marked its flow as Class Selector 6 (tos 0xc0).

Each outbound UDP datagram had the CS6 mark, through the same `pcb->tos` path as the verified TCP mark. Example: DiffServ. See `src/network_drivers/transport/diffserv/diffserv.h`.

## DirectNET

`PROTOCORE_ENABLE_DIRECTNET`

An optional serial frame codec for AutomationDirect / Koyo DirectNET. When set, `services/fieldbus/directnet` builds and checks the DirectNET master and slave serial frames. The header is SOH, the slave, type, address and blocks in ASCII hexadecimal, ETB and LRC. The data frame is STX, the data, ETX and LRC.

They read and write `V-memory` on an AutomationDirect DirectLOGIC PLC. It is a pure codec, and the UART transport and the ACK/NAK handshake are the step of the device. Default off.

## DMA Peripheral Ingest

`PROTOCORE_ENABLE_DMA`

An optional DMA path for ingest and egress (v5 of the plan). Default off. `test/core_setup/hal/host/protocore_dma_host` moves the bytes of a
peripheral (UART / I2C / SPI) between the wire and a static buffer while the CPU is free. Then a DMA
complete event carries the result up. It is the field bus ingest path with high throughput: RS-485 UART,
CAN over SPI, IO-Link.

RX uses a pair of buffer areas in turn. The code gives the full buffer to a callback while the engine fills the
other one. The standard callback puts the bytes into the preempting work queue. A task with high
priority processes them off the interrupt (see Preempting Work Queue).

It uses no heap: PROTOCORE_DMA_CHANNELS static channels, each with a buffer of PROTOCORE_DMA_BUF_SIZE. It fails
closed: one TX in flight for each channel, and the code rejects a feed past the capacity of the staging
buffer. PROTOCORE_DMA_SIMULATE (default on) sends the transfers through a simulator in memory, for
ingress and egress. It takes bytes in, captures bytes out, and has an optional TX->RX loopback.

Thus the whole pipeline runs with no physical loopback wire, on the host bench and on the device. When
the flag is off, a real silicon driver goes into the `protocore_dma_hw_*` hooks. A host test covers it
(`test/core_setup/hal/host/protocore_dma_host`). **Verified on DevKitV1 hardware**: 2.2M+ frames came in with zero integrity errors. An HTTP
server on the same core was under stress load at the same time, and the heap did not grow. See `test/core_setup/hal/host/protocore_dma_host.h`.

## DMX512

`PROTOCORE_ENABLE_DMX`

The DMX512 + RDM (ANSI E1.20) light control codec. Default off. `server/peripherals/dmx` covers stage lights and the
lights of a structure over RS-485. `protocore_dmx_build` and `protocore_dmx_get_channel` make and read the DMX512
packet, which works by position. It is a start code (0x00 for dimmer data) and up to 512 channel bytes, with no
checksum and no address in the frame.

The RDM (Remote Device Management) functions build and read the management packet with an address,
which uses the same wire. `protocore_dmx_rdm_build` / `protocore_dmx_rdm_parse` carry the 48-bit source
and destination UIDs (`protocore_dmx_rdm_uid`), a transaction number, a command class (GET / SET /
DISCOVERY) and a parameter id. They also carry optional parameter data and the 16-bit additive checksum
(`protocore_dmx_rdm_checksum`). Named constants give the command classes, the response types and the
PIDs.

`protocore_dmx_rdm_decode_disc_response` reads the DISC_UNIQUE_BRANCH discovery reply. That reply is not
a normal RDM packet. It is `0xFE` start bytes and a `0xAA` mark byte, then the 6 UID bytes and the checksum.
Each of those bytes goes as two copies, one OR'd with `0xAA` and one with `0x55`. The call gets each byte
back as the AND of its two copies, and checks the checksum. Thus the controller learns the UID of a
responder during device discovery.

`protocore_dmx_rdm_build_disc_response` makes that same reply from the UID of a responder, the complement
of the encoding. A device on the bus answers a discovery branch with it.
`protocore_dmx_rdm_build_device_info` / `protocore_dmx_rdm_parse_device_info` pack and read the
DEVICE_INFO (PID 0x0060) parameter block. That is the 19-byte big-endian descriptor that each RDM
responder must answer.

It holds the RDM protocol version, the device model, the product category and the software version. It
also holds the DMX footprint, personality and start address, and the sub-device and sensor counts. A
controller finds and patches a device with it, and does not pack the E1.20 Table A-15 fields by hand.

A check against ANSI E1.20 verifies the RDM packet layout, the checksum, the discovery encoding and the
field order of DEVICE_INFO. A check against the RDM decoder of Wireshark gives the same result. It is pure, and a
host test covers it. Drive a transceiver of the MAX485 class on a UART (250000 bit/s, 8N2), and the
break belongs to the application. Thus a light system can connect to Wi-Fi. See `src/server/peripherals/dmx/dmx.h`.

## DNC (CNC drip-feed)

`PROTOCORE_ENABLE_DNC`

The CNC RS-232 DNC (Distributed Numerical Control) codec, which sends a program to a machine line by
line. Default off. `services/machine_tool/dnc` is the frame and tape code layer, and it works on each
transport. It sends a G-code program (RS-274 / ISO 6983) as a stream to a machine tool controller, over
RS-232 or a socket.

It carries the two old tape codes. The first is ISO 7-bit / ASCII (RS-358): End-of-Block is LF, the
program marker is `%`, and an optional even parity is in bit 7. The second is the EIA RS-244 paper tape
code. That is a distinct 8-track code with odd parity in channel 5 and End-of-Block = 0x80. Its rewind
stop maps to EIA End-of-Record 0x0B, and it has capital letters only.

`protocore_dnc_iso_to_eia` / `protocore_dnc_eia_to_iso` translate a character in each direction. They
fail closed on a character that the other code cannot show. `protocore_dnc_encode_block` makes the frame
of one G-code line (the characters + End-of-Block). `protocore_dnc_encode_marker` writes the `%` start or
end of the program, and `protocore_dnc_encode_leader` writes the NUL lead bytes.

`DncDecoder` puts the blocks together one byte at a time. It removes the parity, translates, passes over
the NUL lead bytes and reports the `%` program markers. It gives each block as an ASCII line. It fails
closed, and it drops a block that is too long as a whole.

`DncFlow` follows the XON/XOFF (DC1/DC3) software flow control on the reverse channel. Thus the send pump
stops when the buffer of the controller is full. It stays separate from the forward stream, because the
EIA data byte for `3` is 0x13 (DC3). A host check of odd parity and of an exact inverse validates the EIA
table. A full encode and decode of a program passes in both directions for both codes.

On top of the codec, **`dnc_stream`** (`src/services/machine_tool/dnc/dnc_stream`) is the engine that
sends the program. It sends the whole program: the leader, the `%` start marker, one block for each
source line, the `%` end marker and the trailer. It uses a send and receive interface. It stops on an XOFF on the
reverse channel, and it waits for XON before the next write.

The interface is a pair of function pointer values, and thus the engine works on each transport. The same engine
sends a program over a raw TCP socket ("Ethernet DNC") or a UART. A host test covers it from end to end,
with a mock controller that has a script. The mock turns the program back into lines, and it runs the
XOFF/XON stop and start path (`native_dnc`, 22 cases). It is pure, and you own the UART or the socket.
See `src/services/machine_tool/dnc/dnc/dnc.h` and `dnc_stream.h`.

## DNP3

`PROTOCORE_ENABLE_DNP3`

The DNP3 (IEEE 1815) data link frame codec. Default off. `services/energy/dnp3` builds and reads the data link layer of a SCADA or utility outstation, with no heap and with a CRC check. `protocore_dnp3_build_frame` makes the `0x0564 LEN CTRL DEST SRC CRC` header block, and the 16-byte user data blocks, each with its CRC.

`protocore_dnp3_parse_frame` checks the header and the CRC of each block, and takes the user data out of the blocks. The CRC is CRC-16/DNP, and a check against the standard check value 0xEA82 verifies it. The addresses are little-endian.

On top of the link layer, the **transport function** (IEEE 1815 §8.2) puts the application fragments
together. `protocore_dnp3_build_transport_segment` puts the 1-byte transport header (the FIR / FIN flags
and a 6-bit sequence) before up to 249 application bytes. `Dnp3TransportRx` and
`protocore_dnp3_transport_feed` collect a fragment across segments. They start on a FIR, check that the
sequence increases, and finish on a FIN. They reject a segment out of sequence, and a buffer overflow.

On top of that, the **application layer** (IEEE 1815 §4.2.2) makes the header of the complete fragment.
`protocore_dnp3_app_control` makes the Application Control byte: FIR / FIN / CON / UNS and a 4-bit
sequence. `protocore_dnp3_build_app_request` writes an Application Control byte, a function code and the
object bytes. `protocore_dnp3_build_app_response` adds the two little-endian Internal Indication (IIN)
bytes that a response carries.

`protocore_dnp3_parse_app_header` reads a fragment header into a `Dnp3AppHeader`. That holds the control
flags and the sequence, and the function code. For a RESPONSE / UNSOLICITED_RESPONSE, it also holds the
16-bit IIN and a pointer to the object bytes after it. Named constants give the function codes and each
IIN bit.

`protocore_dnp3_parse_object_header` then reads an object header (IEEE 1815 §4.3) into a `Dnp3ObjectHeader`. That holds the object group and variation, and the qualifier, with its index size or prefix code and its range code apart. It also holds the range. That is the start and stop indexes of a start-stop range (the 1/2/4-byte forms), or the object count of a count range (1/2/4-byte).

It can also be the form for all objects with no range. A pointer to the object data after it comes with it. Thus a consumer knows which points a request or a response refers to.

For the request side, `protocore_dnp3_build_object_header_range` makes the header of a start-stop object.
It selects the smallest of the 1/2/4-byte range forms that holds the stop index.
`protocore_dnp3_build_object_header_all` makes the header for all objects (qualifier 0x06). Thus a master
builds a Class-0 poll, or a read of a contiguous point range, and does not put the qualifier together by
hand.

`protocore_dnp3_build_crob` makes a CROB, the `Control Relay Output Block` of DNP3 (group 12 variation 1). That is the
11-byte control object that a SELECT / OPERATE carries to command a binary output. It holds the control code, the count,
the on and off time in milliseconds (little-endian) and the status byte. The control code holds the operation type
(pulse or `LATCH` on or off), the clear bit and the trip or close code. Thus a master builds a CROB, and does not pack
the bits of the control code by hand.

`protocore_dnp3_build_aob32` and `protocore_dnp3_build_aob_float` make the analog counterpart, an Analog
Output Block. It is group 41 variation 1 for a signed 32-bit value, and variation 3 for a 32-bit float.
That is the setpoint object that a SELECT / OPERATE carries to command an analog output: the value
(little-endian) and then a status byte. A master commands an analog point with it, such as a valve
position or the setpoint of a control loop. It is a pure codec, and a host test covers it. See
`src/services/energy/dnp3/dnp3.h`.

## Dns Resolver

`PROTOCORE_ENABLE_DNS_RESOLVER`

An optional DNS resolver that checks each answer. Default off. `network_drivers/application/dns/dns_resolver`
resolves a host name to an IPv4 address through the DNS client of the network stack. The resolver can reject a suspicious
answer: 0.0.0.0, a broadcast, a loopback or a multicast address.

Each of those is an indicator of spoofing or DNS rebinding for a remote host. Each query has a random ID and a random port,
and the answer must match the query. The resolve never blocks: the first call sends the query, and a later call gets the
address. A host test covers all of it.

## DNS Wire Codec

`PROTOCORE_ENABLE_DNS`

The DNS message codec that both halves of DNS use for their encoding
(`network_drivers/application/dns/dns_wire`). Default off. A feature that needs to resolve or answer a name
turns it on. The code writes and reads the names of RFC 1035 sec 3.1 as labels. A label is a length byte,
then that count of bytes, and the zero byte of the root is at the end. It follows each compression pointer
of sec 4.1.4 when it reads, and the two high bits of a length byte tell the two forms apart.

It has a bound, and it is pure. The decode puts a name into a buffer of the caller, with no allocation.
It refuses a malformed length or a pointer loop, and nothing here touches a socket.

The resolver (PROTOCORE_ENABLE_DNS_RESOLVER) and the server (PROTOCORE_ENABLE_DNS_SERVER) both sit on
it. Thus the codec has its own flag: a build with one, the other or both builds the codec once. See
`src/network_drivers/application/dns/dns_wire/dns_wire.h`.

## DNS Server

`PROTOCORE_ENABLE_DNS_SERVER`

An authoritative DNS server on UDP/53. Default off. `network_drivers/application/dns/dns_server` answers
A/IN queries from a small fixed table of `name -> IPv4` records, which you register with
`protocore_dns_server_add()`. Thus the devices on an offline or isolated LAN can use names
(`printer.lan`) and not raw IP addresses. It goes well with the NTP server for infrastructure that you
host yourself.

It reads the question, and it looks up the name with no difference between capital and small letters.
On a hit, it adds one answer record with DNS name compression: a 2-byte pointer back to the question. An
unknown name gets NXDOMAIN, and a query that is not A gets no answer. The response build function
(`protocore_dns_server_build_response`) is pure, and a host test checks it against the wire format. The
binding is the UDP service of the transport.

It uses no heap. This is a general resolver, and it is different from the DNS of the provisioning captive
portal, which points each name at the soft AP. Do not turn on both. Example: DnsServer. See
`src/network_drivers/application/dns/dns_server/dns_server.h`.

## Document Store

`PROTOCORE_ENABLE_DOCSTORE`

A local JSON document store on the write-ahead log (`services/storage/docstore`). It needs DBM and WAL. Default off. It is a small NoSQL document store: JSON documents with an id as the address, durable on the WAL.

It is a thin layer over dbm. The id is the key, and the JSON body is the value. Thus it gets the index of dbm with no heap, the WAL storage and the crash recovery.

It adds the document capability: queries on the fields at the top level.
`protocore_docstore_find_str` / `_find_int` / `_find_bool` read the live documents. They find the
documents whose JSON field equals a value, as a small `find({field: value})` does. They use the JSON
reader with no heap. A put, a get or a removal goes to dbm. The writes go in a batch, and a checkpoint
makes them durable.

PROTOCORE_DBM_KEY_MAX limits the ids, and PROTOCORE_DBM_VAL_MAX limits the bodies. It is pure, and host
tests cover it over a device in RAM. They cover put, get and removal, and the string, integer and
boolean field queries. They also cover the data and the queries across a new mount, and an early stop. See
`src/services/storage/docstore/docstore.h`.

## DShot

`PROTOCORE_ENABLE_DSHOT`

An optional codec for the DShot ESC throttle protocol. When set, `server/peripherals/dshot` gives
`protocore_dshot_encode()` / `_decode()`. They cover the 16-bit DShot frame: an 11-bit throttle or
command, a telemetry bit and a 4-bit CRC. They also cover the bidirectional and extended variant with an
inverted CRC, and the bit timing of each rate for an RMT driver. It is a pure codec, and the application
sends the bits out through RMT. Default off.

## DTLS 1.3

`PROTOCORE_ENABLE_DTLS`

DTLS 1.3 (RFC 9147) datagram security for the UDP transport. It is the secure datagram counterpart of the
TLS 1.3 that HTTP/3 already uses, for CoAP over DTLS and for the telemetry of constrained devices. Default
off.

**The record layer** (`network_drivers/presentation/security/dtls/dtls_record`). It has the
DTLSPlaintext classic header (the first flight and the alert messages), and the DTLSCiphertext unified header
with an AEAD for each record (AEAD_AES_128_GCM). It has the sequence number encryption of RFC 9147
§4.2.3 (an AES-ECB mask over the ciphertext sample) and the reconstruction of §4.2.2. It also has the
TLS 1.3 AEAD nonce and the anti-replay sliding window of §4.5.1.

The record code and the key derivation come from the TLS 1.3 stack of this library, which it wrote
itself: `protocore_quic_hkdf` (HKDF-Expand-Label) and `protocore_quic_aead` (AES-128-GCM). Thus this flag
also builds those primitives, which are behind HTTP/3 if not. The record layer gives the same bytes as a
separate HKDF + AES-128-GCM + AES-ECB reconstruction. Host test: `native_dtls`.

**The handshake frame and reliability layer**
(`network_drivers/presentation/security/dtls/dtls_handshake`, RFC 9147 §5 + §7). It has the
12-byte DTLS handshake header, the reassembly of messages with overlap (§5.4) and the ACK message
(content type 26, §7). It also has the stateless HelloRetryRequest cookie (§5.1), which binds the client
address into an HMAC-SHA256 for return routability. Its cookie wire format gives the same bytes as a
separate HMAC-SHA256 in the Python stdlib. Host test: `native_dtls_hs`.

**The state machine of the server handshake**
(`network_drivers/presentation/security/dtls/dtls_conn`, RFC 9147 §5-6). It is the full
handshake in one round trip (TLS_AES_128_GCM_SHA256 / X25519 / Ed25519, with no PSK, no 0-RTT and no
client authentication). It does not depend on the transport, as `protocore_coap_server_process` does not.
The ClientHello comes in. Then the ServerHello (epoch 0) and the encrypted flight (epoch 2) go out:
EncryptedExtensions, Certificate, CertificateVerify and Finished. The server verifies the Finished of the
client, and the keys move from epoch 0 to 2 to 3.

It uses the TLS 1.3 messages and the key schedule again (`protocore_tls13_msg`, `protocore_tls13_kdf`),
with guards that now open for HTTP/3 or DTLS. The host test `native_dtls_conn` proves it from end to end.
Most important, a test **against a real reference implementation** proves it. The wolfSSL DTLS 1.3
client completes a full handshake and a round trip of application data with the server
(`test/servers/protocore_dtls_wolfssl`). It does this both with a direct X25519 offer, and through a
HelloRetryRequest with a new negotiation of the group.

DTLS 1.3 derives each secret and record key with the `dtls13` HKDF-Expand-Label prefix of RFC 9147 §5.9,
and not with the `tls13 ` prefix of TLS 1.3. The code has it as a `Tls13Kdf` variant, bound once into the
key schedule.

**HelloRetryRequest.** A client can offer X25519 in supported_groups, but send no X25519 key_share. Then
the server does a new negotiation of the group with a **HelloRetryRequest**. That carries a stateless cookie,
bound to the address (§5.1). The server starts the transcript again with the message_hash of §4.4.1,
before it spends asymmetric crypto.

**Retransmission.** A **retransmission timer** (§5.8), which the caller drives, gets back a lost flight.
`protocore_dtls_conn_timeout_ms` / `protocore_dtls_conn_on_timeout` send the whole flight again with new
record sequence numbers, on an exponential backoff. The backoff has a ceiling, and a retransmission limit
stops a dead handshake. An inbound ACK cancels it. When the ACK of a client Finished does not arrive and the
client sends its Finished again, the server sends the ACK again.

**The CoAP over DTLS front end** (`services/iot/coap`, when PROTOCORE_ENABLE_COAP is also on). It makes
CoAP over UDP secure from end to end. The bridge (`services/iot/coap/coaps`) drives the DtlsConn
handshake. Then it opens each application record of epoch 3, answers it with
`protocore_coap_server_process()`, and puts the response in a record again. The host test `native_coaps` proves it,
with the drop of a replay.

`coaps_server` binds UDP 5684 (`coaps://`) to a pool of DtlsConn, one for each peer. It sends each datagram to its connection by the peer address. It drives each handshake and the retransmission timer from a single `protocore_coaps_server_poll()`, and it removes idle connections. The host test `native_coaps_server` covers the peer routes, the retransmission from the poll and the idle removal.

Example: CoapSecure. It is pure, it uses no heap, and it is separate from the TCP TLS engine. See `src/network_drivers/presentation/security/dtls/dtls_conn/dtls_conn.h`.

## Edge Cache

`PROTOCORE_ENABLE_EDGE_CACHE`

An optional CDN edge cache tier. It needs HTTP Cache. Default off. `server/web/edge_cache` is the reverse
proxy edge with a cache, and `network_drivers/presentation/http/httpcache` is its base on the origin side.
The device sits in front of a remote upstream origin. It gets a response once, and it serves each later
hit from a bounded local store.

It obeys `Cache-Control` / `Expires` / `ETag` / `Last-Modified`. It validates stale entries again with
conditional requests (`If-None-Match` / `If-Modified-Since` -> 304). It serves `Range` / `206 Partial
Content` directly from the cache, with the current send pump in constant memory.

The store has two tiers. The first is RAM with a bound (L1, hot, LRU + TTL). The second is an optional SD tier on dbm/WAL (L2, persistent across a reboot, when DBM is on). A miss, or a new validation of a stale entry, gets the origin with no wait.

The client request waits, and it continues from the poll loop of the server. Thus the worker never stops. When the pool has no place for a fetch, the request goes to the routes of the server.

The client gets the `Cache-Control`, `Vary`, `Location` and `Content-Encoding` fields of the origin. An origin that is down gives the last good copy, or a 502 when there is none. An answer larger than the fetch buffer (`PROTOCORE_EDGE_FETCH_BUF`) or the cache entry (`PROTOCORE_EDGE_BODY_MAX`) also gives a 502. The cache never sends a part of an answer.

The cache key is deterministic: the method, the host and the path (and the optional query). The L2 key
is a SHA-256 digest of it, and `Vary` gives a second key. An explicit purge (single, or by prefix or
wildcard) and the statistics complete it. Register it as a middleware through
`protocore_edge_cache_enable(server)` and `protocore_edge_cache_map(prefix, origin)`. It uses no heap,
and each buffer has a fixed size.

The logic of freshness, of each validator, of the keys and of the store is pure, and the host test `native_edge_cache`
covers it. A hardware test against a real origin verifies the asynchronous origin request and the serve.
Host tests over a RAM `WalDev` (`native_edge_cache_sd`) cover the L2 SD tier through
`protocore_edge_cache_bind_sd`. They cover the serialization of an entry, the spill to L2 and the move back to
L1, the data after a reboot, and the purge.

When `PROTOCORE_ENABLE_RANGE` is on, an object in the cache also answers a single range `Range` request. It
answers with `206 Partial Content` + `Content-Range` (or `416`), and it gives `Accept-Ranges: bytes`. It
sends only the window, through the same shared parser (`network_drivers/application/http_range`) that the file server uses.

## Edge Cache Mesh

`PROTOCORE_ENABLE_EDGE_MESH`

An optional mesh of sibling cache nodes for the edge cache. It needs Edge Cache. Default off. With it, a group of edge nodes share one warm cache.

On a full local miss, a node queries its configured sibling peers before it goes to the origin. It uses a plaintext `ProtoConn::PROTO_MESH` TCP link. It pulls a fresh copy from the peer that has it. Thus the group gets the origin once, and not once for each node.

It only pulls, on a read. It has no push and no invalidation protocol, and no window of consistency across
nodes. An old copy on a sibling ends at its own TTL, and the requester checks the freshness again when the copy arrives.
The transfer carries the object and its freshness and age (the age propagation of RFC 9111 §4.2.3). It uses the same
`edge_current_age()` math as the serve of a single node. An object that is fresh on a sibling serves for the rest of its
lifetime with zero contact with the origin.

The wire frame uses the shared `edge_sd` entry serialization and a small timing trailer. The requester
sends a bounded snapshot of its request headers. Thus the peer runs the exact `Vary` match of
`edge_store_find` again. A header past `PROTOCORE_MESH_HDRS_MAX` gives a safe miss, and never the wrong
content.

A node that serves (`protocore_edge_cache_mesh_serve`, after `server.listen(port, ProtoConn::PROTO_MESH)`) answers only
from its LOCAL cache. That is one hop. It never queries its own origin or peers again, and thus the group cannot loop.
The peer query runs as a phase before the origin, in the same asynchronous request entry. It uses the origin buffer of
that entry again, and thus each entry needs no more memory.

The poll loop of the server drives the peer query, and thus the worker never stops. A peer MISS, or the end of the peer
list, moves the entry to the normal origin request. The peers are a static list (`protocore_edge_cache_add_peer(host,
port)`, up to `PROTOCORE_MESH_MAX_PEERS`). The node tries them in series, and the first hit wins.

The wire codec and the state machine of the peer query are pure. The host test `native_edge_mesh` covers
them: the frame in both directions, the age propagation, and HIT/MISS/timeout/close. A hardware test on
ESP32-S3 boards (example 80) verifies the integration of two nodes. Later work: a TLS sibling link, the
automatic discovery of peers through UDP broadcast, and push replication with invalidation.

## EnOcean

`PROTOCORE_ENABLE_ENOCEAN`

The EnOcean ESP3 serial codec (v5 gateway plugin). Default off. `services/radio/enocean` is the UART
telegram codec for the EnOcean Serial Protocol 3. Each USB or serial EnOcean gateway module (TCM 310 /
USB 300) uses that frame format, for 868 MHz switches and sensors with energy harvesting. A telegram is
`0x55 | data-len(2) | opt-len(1) | packet-type(1) | CRC8H | data | opt | CRC8D`.

`protocore_esp3_parse` takes the frame of one telegram out of a byte stream. It returns the length that it
used, 0 when it needs more bytes, or -1 to drop a byte and find the next frame start. It checks both
CRC-8 values (polynomial 0x07). `protocore_esp3_build` makes one telegram, and `protocore_esp3_crc8` is
the shared checksum.

On top of the serial frame, `protocore_enocean_erp1_parse` reads the ERP1 radio telegram from the data
field of a RADIO_ERP1 packet into a `protocore_erp1`. That holds the RORG (the telegram type, named
`PROTOCORE_ERP_RORG_RPS` / `_1BS` / `_4BS` / `_VLD` and others), the payload slice of that RORG, the 4-byte
big-endian sender id and the status byte. An application selects its action on the switch or sensor that
sent it.

`protocore_enocean_erp1_build` makes the same telegram, the inverse of the parse: RORG, payload, the
4-byte sender id and the status. It gives the data field for a RADIO_ERP1 packet. Thus a device can also
send a switch or actuator command, and not only receive. This is the radio half of a bridge from EnOcean
to the web. Take the sender id and the payload out of a RADIO_ERP1 telegram, and send it to the north side
with `protocore_gateway_uplink()`.

It is pure: you give it the UART bytes, and the module does the RF. Host tests cover it fully. They cover
the CRC-8 known answer values with the 0xF4 check, and a build and parse in both directions. They also
cover a malformed frame and the search for the next frame start. The example EnOceanGateway reads a real module over
UART. See `src/services/radio/enocean/enocean.h`.

## ESP-NOW

`PROTOCORE_ENABLE_ESPNOW`

ESP-NOW peer messages. Default off. `services/radio/espnow` puts the connectionless peer-to-peer radio
messages of ESP-NOW in a 3-byte typed envelope: magic, type and length. Thus a receiver can demux them by
message type, and reject a short frame. It also has a bounded peer registry (PROTOCORE_ESPNOW_MAX_PEERS,
with no heap).

The envelope codec and the registry are pure, and a host test covers them. The radio path is for the
ESP32 only. It does begin, add a peer, send and broadcast over `esp_now`, and gives each frame to a
callback after the decode. It can connect to WebSocket/SSE. It uses no stdlib.

## ETag

`PROTOCORE_ENABLE_ETAG`

A conditional GET through ETag for the files that the server serves. When set, `serve_file()` and
`serve_static()` send a strong `ETag`, derived from the file size and the last change time. They answer a
matching `If-None-Match` with `304 Not Modified`. That saves bandwidth when a client gets the same static
asset again.

An `If-Modified-Since` with a date in one of the three forms of RFC 9110 sec 5.6.7 does the same, when the
request has no `If-None-Match`. The gzip form of a file has an `ETag` of its own.

## Ethernet

`PROTOCORE_ENABLE_ETHERNET`

The start of wired Ethernet. Default off, and the ETH library does not link. When set, the physical layer
gets `Physical.eth_init` / `Physical.eth_ready` beside `Physical.wifi_init`. That is a thin
wrapper over the Arduino ETH library for an RMII PHY (LAN8720 / TLK110 / RTL8201 / DP83848). Thus the
server runs over a wired uplink (PoE, a panel mount, a site with RF noise), in place of Wi-Fi or with it.
The standard `ETH_PHY_*` build flags of your board give the PHY pins, address, type and clock.

Nothing else changes. The egress report already puts a wired default route in the class
PROTOCORE_IF_ETH (`protocore_net_egress`, with a host test of the classifier). Thus the STA/AP/ETH
interface filter of each route, and each protocol, work over the link at the moment that it has an IP.
Wi-Fi and Ethernet can both run, dual-homed, and the stack selects the default route.

The start is for the ESP32 only. A host test covers the classifier, and the PHY needs the hardware.
Example: Ethernet. See `src/network_drivers/physical/physical/physical.h`.

## EtherNet/IP

`PROTOCORE_ENABLE_ENIP`

The EtherNet/IP encapsulation codec: the ODVA EtherNet/IP transport (TCP/UDP 44818) that carries CIP.
Default off. `services/fieldbus/enip` gives `protocore_enip_build` / `protocore_enip_parse` for the
24-byte encapsulation header. It is little-endian, and it holds the command, the length, the session
handle, the status, the sender context and the options.

`protocore_enip_build_register_session` opens a session, and `protocore_enip_build_unregister_session`
closes it. Each has the session handle in the header, and no command data.
`protocore_enip_build_send_rr_data` / `protocore_enip_parse_send_rr_data` wrap and unwrap a CIP message
as an unconnected message, through the Common Packet Format. That is a Null Address item and an
Unconnected Data item.

`protocore_enip_build_list_identity` / `protocore_enip_parse_list_identity` are for device discovery.
The first is the ListIdentity request with a header only, which an originator sends as a broadcast. The
second reads the List Identity response item. It takes out the vendor id, the device type, the product
code and the revision of the device. It also takes out the status, the serial number, the product name
and the state.

It passes over the 16-byte CIP socket address, whose fields are in network order and not
little-endian as the encapsulation is. A check against the ENIP decoder of Wireshark verifies the
commands and the CPF item types. It is pure, and a host test covers it. The CIP object model inside the
Unconnected Data item goes on top. See `src/services/fieldbus/enip/enip.h`.

## Exception Decoder

`PROTOCORE_ENABLE_EXC_DECODER`

An optional ESP32 decoder of a crash or an exception, for a live diagnostic panel, and the recovery of
a core dump. Default off. `server/core/exc_decoder` reads a captured crash dump (the ESP-IDF `Guru Meditation`
report) into a structured `ExcInfo`. That holds the cause, the PC and EXCVADDR registers, and the PC:SP frames of the
backtrace. It writes the result as JSON for a `/exception` panel.

The browser or a build server resolves the PC values to file:line against the firmware ELF, because
`addr2line` lives off the device. That decoder is pure, with no heap and no stdlib.

**Recovery of the core dump partition** closes a gap: after a crash, the device does a reboot, and the
console goes with it. ESP-IDF also writes a core dump to flash, which stays. Thus the next boot gets it back.
`protocore_exc_coredump_present` reports a stored image, after a checksum check, with its size and
address. `protocore_exc_coredump_summary` fills the _same_ `ExcInfo`. Thus a crash from flash shows in
the same panel as a live capture.

`protocore_exc_coredump_save(fs, path)` copies the image to a file of a store, an SD card for example. It goes in
parts of `PROTOCORE_EXC_COREDUMP_CHUNK`, with no heap, for each dump size. `protocore_exc_coredump_erase`
does an erase of the partition when the copy is safe.

The copy out of the device **works on each transport**. `protocore_exc_coredump_read(offset, buf, len)`
is the interface that each consumer uses, and it refuses a range past the end of the image. Thus the same
image goes to a file system, up an FTP data connection (`PROTOCORE_ENABLE_FTP_SESSION`) or into an HTTP
body. This owner knows about none of them. That is important: a dump that only gets to the SD card of
the device goes away when the device goes away.

The summary is **honest about the architecture**. The register window ABI of Xtensa gives a real backtrace
on the device. RISC-V (C3/C6/H2/P4) carries only a stack dump, and thus there `frame_count` is 0, and the
code reports the trap cause and value. For this reason, the raw copy is important on those parts.

The saved file is the raw IDF flash image: a 24-byte header, then an ET_CORE ELF at offset 24, then a checksum.
`esp-coredump ... -t raw` reads it. **Verified on ESP32-P4 hardware**, with a save to SD. An intentional null
dereference came back after the reboot as
`{"cause":"protocore_worker","pc":"0x4000004e","excvaddr":"0x00000000","backtrace":[]}`. The fault address is the null
pointer. A 12100-byte image went to the card, and a clean boot after that returned `{}`, which proves the erase.

**Also verified on ESP32-S3 hardware** (the Xtensa arm, and the FTP transport). The summary had a real
backtrace of 10 frames. `addr2line` resolves its PC values to the true crash path: `crash_handler` ->
`dispatch_matched_route` -> `match_and_execute` -> `http_poll_slot`. The device sent the 21540-byte image
as a stream to a live FTP server.

Then `esp-coredump info_corefile -t raw` of Espressif read that file, and it reported these values:
`exccause 0x1d (StoreProhibitedCause)`, `excvaddr 0x0`, `pc <crash_handler(embed_u8, HttpReq*)+33>` and
the task of the crash, `'protocore_worker'`. That is a separate check of both the image format and the task
name that this decoder reports. Example: CoreDump. See `src/server/core/exc_decoder/exc_decoder.h`.

## Failsafe Watchdog

`PROTOCORE_ENABLE_FAILSAFE`

An optional software watchdog: deadlock detection and a safe state on failure. When set, `server/core/failsafe` gives a fixed registry of tasks to watch. Each is a task, a worker or a control loop that must check in before its deadline. `protocore_failsafe_check()` finds one that stopped its check, which is a hang or a deadlock.

It calls a breach callback once for each event, and thus the application can go into a known safe state. The application defines each entry, and the registry is on top of the hardware task watchdog. The core is pure, with no heap. Default off.

## FANUC FOCAS

`PROTOCORE_ENABLE_FOCAS`

The FANUC FOCAS Ethernet protocol codec: FANUC CNC data over TCP 8193. Default off.
`services/machine_tool/focas` builds and reads the FOCAS wire frames that a FANUC control uses. They are
big-endian, with a 10-byte magic/version/type/length envelope and a payload.
`protocore_focas_build_open`/`_close` drive the session handshake (FRAME_DST open, empty close).
`protocore_focas_build_request` makes the general command frame: a 6-byte function selector, five signed
32-bit arguments and optional data at the end.

Typed wrapper functions cover SysInfo, the alarm status, the CNC parameters and the macro variables.
They also cover the position and axis data, and the actual feedrate and spindle speed. `protocore_focas_parse_frame` checks
the envelope. `protocore_focas_parse_response` reads the selector that comes back, the FOCAS return code
and the data. `protocore_focas_parse_sysinfo` reads ODBSYS, and `protocore_focas_parse_alarm` reads the
alarm bitmask.

`protocore_focas_decode8` reads the 8-byte FANUC `data / base^exp` numeric encoding, and
`protocore_focas_value_micro` gives that value in millionths. Positions, feeds and macros use it.

The frame layout, the selector encoding, the SysInfo and alarm response layouts and the value encoding
come from `diohpix/pyfanuc`. That project did the reverse engineering, and a check against it gives
the same result. FANUC does not publish
the FOCAS wire protocol, and the code does not need or use the proprietary `fwlib32` library. It is a
pure codec, with the host test `native_focas`. The caller owns the TCP socket, and drives the sequence:
open, command, close.

FANUC is the CNC control on the most machines, and thus this is a direct data source for machine
tools. See `src/services/machine_tool/focas/focas.h`.

## FANUC Stream Motion (J519)

`PROTOCORE_ENABLE_FANUC_J519`

The FANUC Stream Motion (option J519) UDP codec. It is the robot counterpart of [FOCAS](#fanuc-focas),
which goes to FANUC CNCs. Default off. Stream Motion is the real-time external motion interface of the
R-30iB / R-30iA robot controllers.

An external controller sends a stream of joint (or Cartesian) setpoint values over UDP 60015, at the
interpolation rate of the controller (usually 125 / 250 Hz). The robot answers each command with its
measured state. Thus a device can close a motion loop around a FANUC arm, or only log it at that rate.
`services/machine_tool/fanuc_j519` is a symmetric codec for that wire protocol, with no heap.

**The frame.** Each packet starts with an 8-byte header: a `u32` packet type and a `u32` version.
FOCAS is big-endian, but here **each field of more than one byte is little-endian**. Each real value
field is IEEE-754 binary32.

**PC -> robot.** `protocore_j519_build_start` / `_build_stop` make the 8-byte start and stop delimiter packets. `protocore_j519_build_motion` makes the 64-byte Motion Command. It holds the sequence number and the last data flag.

It also holds the read and write I/O selector fields, with their port class, index, mask and value. The data style and the 9 setpoint values come next. `protocore_j519_build_request` makes the 16-byte Request for a motion limit table.

**Robot -> PC.** `protocore_j519_parse_status` reads the 132-byte Robot Status. It holds the sequence
number that comes back, and the READY / command received / SYSRDY / motion status bits. It also holds
the I/O value that the robot read back and the time of the controller. Three 9-axis binary32 blocks
follow: the Cartesian pose, the joint pose and the motor current of each axis.

`protocore_j519_parse_ack` reads the 184-byte Ack. It holds the axis number, the threshold type and the
maximum Cartesian speed. It also holds the two threshold tables of 20 entries, at no load and at maximum
load.

The mirror half is also there: `protocore_j519_build_status` / `_build_ack` and
`protocore_j519_parse_motion` / `_parse_request`. Thus the device can act as a robot simulator for bench
work, and each build -> parse in both directions is exact.

**A note on the type word.** Each direction uses the same type word for a different packet. Type 0 is
_Start_ from the PC, but _Robot Status_ from the robot. Type 3 is _Request_ from the PC, but _Ack_ from the
robot. Thus the name of the function holds the direction, and there is no flag at run time. Each parser
accepts only the exact length of its packet (8 or 132, 16 or 184), and that tells the two apart.

The field positions, the packet sizes and the type codes come from the public Wireshark decoder. The
I/O type and threshold type codes and the status bit assignments come from it too. That decoder is
`fanuc-stream-motion/packet-fanuc-stream-motion-j519`. That is the same class of public reference as the
one for the FOCAS check. The code does not need or use a FANUC source, header or option document.

It is a pure codec, with the host test `native_fanuc_j519` (13 cases). The test checks each field
position byte by byte, each symmetric build and parse in both directions, and the length and type guards.
The caller owns the UDP socket and the real-time rate. No hardware test against a real controller exists
yet. See `src/services/machine_tool/fanuc_j519/fanuc_j519.h`.

## FDC2214

`PROTOCORE_ENABLE_FDC2214`

An optional FDC2114/2214 field sensor, from capacitance to a digital value. It is a sensor peripheral
for the change of a field. A shift of the capacitance moves the frequency of the LC tank. That gives a
sensor for proximity, the level of a liquid or a material, with no contact.
`server/peripherals/fdc2214` reads the 28-bit conversion result of the FDC2x14.

`protocore_fdc2214_data` puts the register pair together, and `protocore_fdc2214_error` takes out the
flags. `protocore_fdc2214_sensor_freq_hz` scales the value to a frequency.
`protocore_fdc2214_build_config` makes the start configuration for a single channel. The ESP32 binding
writes it, and reads the channel over I2C. It is a pure codec, and a host test covers it. Default off.

## File Serving

`PROTOCORE_ENABLE_FILE_SERVING`

The server serves static files from the mount: the flash filesystem, an SD card or the RAM backend.

- `serve_static()` gives `<path>.gz` to a client whose `Accept-Encoding` takes gzip, when that file exists.
  A weight of 0 refuses it. Each answer has `Vary: Accept-Encoding`.
- Each answer has the headers that the handler added, the CORS block and the `Date`.
- A file that ends before its `Content-Length` closes the connection. Thus the client sees that the body is
  not complete.

## FINS

`PROTOCORE_ENABLE_FINS`

The Omron FINS frame codec. Default off. `services/fieldbus/fins` builds and reads the commands and the
responses of the Factory Interface Network Service (FINS/UDP), with no heap.
`protocore_fins_build_command`, `protocore_fins_build_memory_area_read` and
`protocore_fins_build_memory_area_write` make the 10-byte route header. That holds ICF/RSV/GCT, the
destination and source `net/node/unit`, and SID, and then the MRC/SRC command code and the parameters.
The write command adds its data words after the same area, address and count parameters as the read.

`protocore_fins_build_run` / `protocore_fins_build_stop` make the commands for the operation mode. RUN
(0401) goes into MONITOR or RUN mode, and STOP (0402) goes into PROGRAM mode. Thus a device can start or
stop the PLC. `protocore_fins_parse_command` / `protocore_fins_parse_response` read them back, with the
MRES/SRES end code of the response.

It goes to an Omron PLC over the UDP transport of this library (`Udp.client->sendto`). A check against
the FINS specification verifies the header layout. It is pure, and a host test covers it. See
`src/services/fieldbus/fins/fins.h`.

## LittleFS Filesystem

`PROTOCORE_ENABLE_LITTLE_FS`

A filesystem for the flash of the device, as a mount backend (`server/storage/little_fs`). It reads and writes the LittleFS
format, version 2. Thus a partition that another LittleFS writer made mounts with its files. It has files, directories,
rename, and writes at each place of a file. A loss of power leaves each file as its last `sync` or `close` left it.

The code is C11 on MMgr, with no library and no heap. The device is three calls: read, program and erase. Thus it runs on each
board. `protocore_little_fs_begin()` mounts a data partition on an ESP32, and an image file on a host. An erased flash gets a
new filesystem.

[LITTLE_FS.md](LITTLE_FS.md) has the format, the limits and the tests. It needs MNT. Default off.

## Flow Export

`PROTOCORE_ENABLE_FLOW_EXPORT`

A codec for the export of flow records. Default off. `services/net/flow_export` is a codec for the
exporter side, with no heap, for the flow accounts of the device in three formats. The first is NetFlow v5:
the fixed 24-byte header and the 48-byte record, through `flow_v5_write_header` / `flow_v5_write_record`.
The other two are NetFlow v9 (RFC 3954) and IPFIX (RFC 7011).

The v9 / IPFIX side is a small cursor (`FlowWriter`). Begin the message (`flow_ipfix_begin` /
`flow_v9_begin`), and write a Template (`flow_export_template`). Open a matching Data Set and add records
(`flow_export_data_begin` / `flow_export_data_record` / `flow_export_data_end`). Then
`flow_export_finish()` sets the IPFIX message length or the NetFlow v9 record count. It also pads each v9
FlowSet to a 4-byte boundary.

A check against RFC 7011, RFC 3954 and the published v5 layout verifies the field positions. It is pure,
and a host test covers it. The flow cache (the 5-tuple and the counters) and the UDP send
(`Udp.client->sendto`) belong to the application. See `src/services/net/flow_export/flow_export.h`.

## Forwarded Trust

`PROTOCORE_ENABLE_FORWARDED_TRUST`

The resolution of the forwarded client address through a trusted reverse proxy. It needs AUTH_LOCKOUT. Default off. A client can spoof a `Forwarded` (RFC 7239) / `X-Forwarded-For` header.

Thus behind a reverse proxy, the authentication lockout of each IP uses the original client address from the proxy ONLY under one condition. The real TCP peer of the request must match a trusted upstream CIDR. Register that CIDR with `protocore_forwarded_trust_add_cidr("10.0.0.0/8")`.

The code ignores the header from a direct or untrusted peer. A malformed, obfuscated or unspecified token
goes back to the real TCP peer. Thus one bad client behind a proxy cannot lock out each client that shares
the address of the proxy. Also, no client can spoof its way out of a lockout, or put another address into
one.

The throttle at accept time and the IP allowlist stay on the real TCP source, by design. The table of
trusted CIDRs is a fixed BSS array of PROTOCORE_TRUSTED_PROXY_MAX entries, with no heap. The resolver is
pure, with the host test `native_forwarded_trust`. **Verified on ESP32-S3 hardware**: the lockout of a
forwarded client is separate from the TCP source and from the other forwarded clients. See
`src/server/security/forwarded_trust/forwarded_trust.h`.

## FTP client

`PROTOCORE_ENABLE_FTP`

The wire codec of an FTP client (RFC 959 + RFC 2428). Default off. `services/file_transfer/ftp` is the
pure protocol layer of an FTP client. A device can push and pull files with it. For example, it can send
a `.nc` program to the FTP program store of a CNC controller, and Fanuc, Haas, Mazak and Heidenhain all
have one. It can also get a configuration, or put a log in an archive.

`protocore_ftp_build_command` makes the frame of each command of the control channel: `VERB` or
`VERB arg` and CRLF (USER / PASS / TYPE / CWD / RETR / STOR / LIST / SIZE / DELE / PASV / EPSV / QUIT /
...). `protocore_ftp_build_port` and `protocore_ftp_build_eprt` build the data address commands of the
active mode, with RFC 2428 EPRT for IPv4 and IPv6.

`protocore_ftp_parse_reply` finds a complete reply at the head of the control buffer. That is a single
line `NNN<SP>text`, or a block of more than one line `NNN-...` that ends with the same code and a space.
It reports the 3-digit code and the count of bytes that it used, and thus each pipelined reply moves on
cleanly. `protocore_ftp_parse_pasv` reads the passive address of `227 ...(h1,h2,h3,h4,p1,p2)`, and
`protocore_ftp_parse_epsv` reads the extended passive port of `229 ...(|||port|)`.

A check against real strings from a live FTP server verifies the reply, PASV and EPSV formats. It is pure,
and a host test covers it. The control socket and the data socket belong to the application. See
`src/services/file_transfer/ftp/ftp/ftp.h`.

## FTP client session

`PROTOCORE_ENABLE_FTP_SESSION` (requires `PROTOCORE_ENABLE_FTP`)

An optional session driver for the FTP client: the two sockets that the codec does not own, by design.
Default off. It has a separate gate from the codec, because it pulls in the outbound TCP client and the
DNS resolver. A build that wants only the pure protocol layer must not pay for them.

`protocore_ftp_store(target, remote_path, total, src, ctx)` drives a real control connection through the sequence of RFC 959. First the welcome text, then `USER`/`PASS` (331, or a direct 230). Then `TYPE I`, which stops a CRLF change in a binary payload. Then a passive data port: `EPSV` first, as RFC 2428 says, because it carries only a port and thus works through NAT.

If that fails, it uses `PASV`. Then `STOR`, and then `QUIT`. It sends the payload as a stream across the data connection that it opened.

The code **pulls the payload, and does not push it**. The caller gives a `protocore_ftp_source` that
fills a part at a given offset. Thus the bytes can come from a file, a log or the core dump partition
(`protocore_exc_coredump_read`), and this owner knows about none of them. Also, nothing must fit in RAM.

A success means that the server sent `226` (transfer complete). A socket that only accepted the bytes
does not count as a stored file. The code closes the data connection before it reads that reply, because
for `STOR` the close _is_ the end of the file.

It needs `PROTOCORE_CLIENT_CONNS >= 2` (control + data), and a check at compile time enforces this. It
blocks and it is synchronous, and `PROTOCORE_FTP_TIMEOUT_MS` limits each step. Thus a copy off the device
runs at boot or from a maintenance route, and not on the hot path of a request.

**Verified on ESP32-S3 hardware** against a live `pyftpdlib` server, with the upload of a recovered
21540-byte core dump: `220 / USER 331 / PASS 230 / TYPE 200 / EPSV 229 / STOR 150 / 226 / QUIT`. The
server reported `completed=1 bytes=21540`. Then `esp-coredump` of Espressif read the uploaded file (see
Exception Decoder). Example: CoreDump. See `src/services/file_transfer/ftp/ftp_session/ftp_session.h`.

## GOOSE

`PROTOCORE_ENABLE_GOOSE`

An optional publisher and subscriber codec for IEC 61850 GOOSE. When set, `services/energy/goose` builds
the IECGoosePdu in BER encoding: `gocbRef` / `timeAllowedToLive` / `datSet` / `goID` / `t` / `stNum` /
`sqNum` / `simulation` / `confRev` / `ndsCom` / `numDatSetEntries` / `allData`. It puts the PDU in the
8-byte GOOSE header and an Ethernet frame (ethertype 0x88B8). That is for the fast publish of a
substation event on raw L2.

On the receive side, `protocore_goose_parse_frame` acts as the subscriber. It checks the ethertype, and it
walks the BER definite-length TLVs of the IECGoosePdu. It takes each field into a `protocore_goose_rx`.
That holds the numeric `stNum` / `sqNum` / `timeAllowedToLive` / `confRev` / `numDatSetEntries` and
the boolean values. It also holds the `gocbRef` / `datSet` / `goID` strings (with no copy), the 8-byte
UtcTime and the `allData` slice. It
passes over unknown or later tags.

Thus a device acts on a protection trip, and does not only publish one. It is a pure codec. The caller
makes `allData` as a BER blob, and the raw L2 send and receive are the step of the device. Default off.

## GPIB

`PROTOCORE_ENABLE_GPIB`

A command codec for a GPIB controller over the LAN, in the style of Prologix. Default off.
`services/instrumentation/gpib` is a codec with no heap for the `++` command set that is compatible with
Prologix. That command set drives a bench of legacy IEEE-488 (GPIB) instruments, through a Prologix
GPIB-Ethernet / GPIB-USB adapter (a raw socket on TCP 1234). It is the bridge to old test equipment that
never uses SCPI over TCP directly.

It builds the control commands: `protocore_gpib_command` for the general form, and the typed
`protocore_gpib_addr` / `protocore_gpib_read` / `protocore_gpib_spoll` / `protocore_gpib_eos` helper
functions. The `++eos` map is 0=CR+LF / 1=CR / 2=LF / 3=None.

`protocore_gpib_build_data` builds a data line with escapes: an ESC before each CR / LF / ESC / `+` byte
in the payload, then a newline with no escape. It gives the same bytes as the binary example of the
manual. `protocore_gpib_is_command` puts a line in the class of command or data. The parse functions read
the responses: `protocore_gpib_parse_decimal` for the serial poll status byte, the SRQ or the address,
then `protocore_gpib_parse_addr` and `protocore_gpib_parse_version`.

A check against the manual of each Prologix GPIB-Ethernet / GPIB-USB controller verifies the command
set, the escapes and the port. A check against AR488 gives the same result. It carries SCPI
([PROTOCORE_ENABLE_SCPI](#scpi)) to the instrument as data. It is a pure codec, and a host test covers
it. The socket or serial link to the adapter belongs to the application. See
`src/services/instrumentation/gpib/gpib.h`.

## GPIO Map

`PROTOCORE_ENABLE_GPIO_MAP`

An optional GPIO pin map and diagnostic endpoint for the browser. Default off. When set, `server/signaling/gpio_map` serves a table of GPIO pins, fixed at compile time, as JSON for a diagnostic panel in the browser. Each pin has a number, a label, a direction and a live level.

It also accepts a control POST (`pin`, `level`) to drive an output. The live read and write use the Arduino digital API on the ESP32. The JSON writer and the control parser are pure, and a host test can cover them.

## GraphQL

`PROTOCORE_ENABLE_GRAPHQL`

A subset of GraphQL queries. Default off. `services/iot/graphql` reads a GraphQL query into a fixed pool of AST nodes (no heap). It writes a `{"data":{...}}` response with exactly the shape of the requested selection.

It needs no schema. A field with a sub-selection is an object, and the engine goes into it. A leaf field calls your single resolver, and the resolver gets the arguments from the path.

It supports nested selections, field arguments, and the anonymous and `query` forms. Mutations,
subscriptions, fragments and variables are out of scope. It is pure, and a host test covers it. The bounds
have their values at compile time (`PROTOCORE_GQL_*` in `protocore_config.h`). Serve it from a `POST /graphql`
route.

## gRPC-Web

`PROTOCORE_ENABLE_GRPC_WEB`

The message frame of gRPC-Web. Default off. `services/iot/grpcweb` builds and reads the frames of gRPC-Web, each with a length prefix, and with no heap. The gRPC-Web protocol is the subset of gRPC that HTTP/1.1 can reach.

The gRPC protocol itself needs HTTP/2. `protocore_grpc_web_frame_message` puts a Protobuf message in the 5-byte `[flags][length BE32]` prefix. `protocore_grpc_web_frame_trailers` writes the 0x80 trailer frame (`grpc-status` / `grpc-message`).

`protocore_grpc_web_parse` reads one frame back. `protocore_grpc_web_trailers_status` and
`protocore_grpc_web_trailers_message` take the status code and the error text out of a trailer frame. Thus
a client can see why a call failed. It sits on the Protobuf codec (PROTOCORE_ENABLE_PROTOBUF), and it uses
the HTTP/1.1 server and client of this library. It is pure, and a host test covers it. See
`src/services/iot/grpcweb/grpcweb.h`.

## Guardrails

`PROTOCORE_ENABLE_GUARDRAILS`

Optional heap and stack guard limits at run time. Default off. When set, `server/core/guardrails` takes samples of the free heap, the low water mark of the heap and the largest free block (the fragmentation). It also takes a sample of the rest of the stack of the task that calls it.

It calls a callback when one of them crosses its threshold. That is an active hook for a safe failure, more than the passive numbers in `/metrics`. The threshold check and the JSON writer are pure, and a host test covers them. On the ESP32, the sample reads `esp_*` and the stack high water mark of FreeRTOS.

## Haas MDC

`PROTOCORE_ENABLE_HAAS_MDC`

The Haas Machine Data Collection (MDC) Q command codec. Default off. `services/machine_tool/haas_mdc` is a
codec with no heap for the documented Haas Automation MDC protocol. That is the `?Q` query set that the control of a Haas
CNC mill or lathe answers. The link is RS-232 (7-E-1, XON/XOFF) or a raw TCP socket (Setting 143, default
port 5051).

A device becomes a CNC data collector with fixed BSS, and it sends the machine status into HTTP / MQTT. It
works beside the other machine tool codec families: Fanuc [FOCAS](#fanuc-focas), [MELSEC](#melsec),
[S7comm](#s7comm) and [DNC](#dnc-cnc-drip-feed). As the collector, it builds the numbered queries.
`protocore_haas_mdc_build_q` makes `?Q100` serial / `?Q101` software version / `?Q102` model / `?Q104` mode
/ `?Q300` power-on time / `?Q500` program+status+parts / ..., from a `HaasQ` value or a raw command number.
`protocore_haas_mdc_build_var` makes the read of a macro or system variable (`?Q600 <var>`).

Then it reads the reply. `protocore_haas_mdc_parse` finds the CSV payload between STX (0x02) and ETB
(0x17), by a scan and never by an offset. It splits the payload into fields with no space at the ends.
Typed decode functions sit on top:

- `protocore_haas_mdc_value`: the value of a simple `LABEL, value` reply, such as Q100/Q104.
- `protocore_haas_mdc_parse_status`: the two forms of Q500. It is `PROGRAM, Oxxxxx, <status>, PARTS, n`
  when idle or running, and `STATUS, BUSY` during an operation.
- `protocore_haas_mdc_parse_macro`: `MACRO, <var>, <value>`.
- `protocore_haas_mdc_is_error`: the `UNKNOWN` reply to a command that the control does not support, or to
  a command in small letters.

It also separates the `DPRNT(...)` lines that a running G-code program pushes on the same link, with no
request (`protocore_haas_mdc_dprnt_line`). Those are raw CRLF text with no STX/ETB, optionally between DC2
(POPEN) and DC4 (PCLOS).

A check against the Haas MDC service manual (Setting 143) and the Q command table verifies the request
frame and the STX/ETB response wrapper. It also verifies the field layouts of Q100/Q104/Q500/Q600. A check against a Haas
serial adapter from production gives the same bytes. It is a pure codec, with the host test
`native_haas_mdc` (10 cases). The serial or TCP link to the control belongs to the application. See
`src/services/machine_tool/haas_mdc/haas_mdc.h`.

## Happy Eyeballs

`PROTOCORE_ENABLE_HAPPY_EYEBALLS`

An optional destination selection for dual stack connections, as the Happy Eyeballs method of RFC 8305 gives it. It is the IPv6/IPv4 fallback decision of the client side, on top of `protocore_ip`. `protocore_he_pref` gives a destination a score (RFC 6724 scope + family). `protocore_he_order` sorts a candidate list, and it puts the address families in turn (RFC 8305). Thus the connection attempts go v6 and v4 in turn.

`protocore_he_attempt_due` holds the next attempt for the Connection Attempt Delay. The result is fast IPv6 when it works, and a fast fallback to IPv4 when it does not. It needs PROTOCORE_ENABLE_IPV6 to have an effect. It uses no heap and no stdlib. Default off.

## Hardware Health

`PROTOCORE_ENABLE_HW_HEALTH`

Optional diagnostics of the hardware health. They are four pure decision functions, and the application
gives them samples that it reads from the hardware:

- A log of voltage drops on a power rail. `protocore_hwhealth_rail_sample` records the worst drop, and
  counts each drop below the limit and each brownout.
- A CRC audit of an SPI bus, with a clock backoff that has hysteresis. `protocore_hwhealth_spi_result` sets
  the clock to half on a run of failures, and to double on a run of good results.
- A test of a GPIO for a short circuit. `protocore_hwhealth_gpio_short` compares the driven level with the
  level that it reads back.
- A diagnostic of capacitor leakage. `protocore_hwhealth_cap_leak` compares the measured RC decay with the
  expected one.

It uses no heap and no stdlib. Default off.

## Hot-Swap Storage

`PROTOCORE_ENABLE_HOTSWAP`

Optional safety for removable storage that can go away during a write. Default off. An SD card is a
connector, and when it goes, the failure has no signal. The driver still reports a mounted volume, and
each write fails into nothing. Code that does not check the return continues, as if it has storage.

`server/storage/hotswap` runs one state machine for each volume. `ABSENT` means that no volume has a mount,
and no file system call is safe. `READY` is the normal state. `FAULTED` means that the volume had a mount
and the I/O fails. The code did an unmount, and the volume waits for a remount probe.

`protocore_hotswap_ready()` is the **gate that fails closed**, and a caller checks it before each file
system call. `protocore_hotswap_io(ok)` reports each result. After `PROTOCORE_HOTSWAP_FAIL_THRESHOLD`
failures in a row (default 3), the code states that the medium is not there. It does an unmount at once, and
thus nothing can write through an old handle. A probe on each `PROTOCORE_HOTSWAP_PROBE_MS` mounts a card again
when it comes back.

The threshold is intentional. A single failed write does not prove a removal: it can be a short bus error, or a full
volume. A teardown of a working mount on one error is a bug of its own. Thus each success sets the run back to zero, and
occasional noise never adds up to a false removal.

A volume starts ABSENT. An assumption that storage exists because the code compiled is how silent data loss
occurs at boot. A card that is present but does not mount stays ABSENT, because a card that does not mount
is not storage. The failure counter stops at its maximum, and it does not wrap. The probe interval is safe
when `millis()` goes back to zero.

The core is pure, and it takes an explicit `now`. Thus a host test with a synthetic clock covers the whole
machine (`native_hotswap`, 20 cases). The mount is three callback functions of the application (mount, unmount and
an optional card detect), because the application decides how a volume mounts.

**Verified on ESP32-P4 hardware** with a real SD card. Three good writes left it at `ready`/`faults:0`. An
unmount under the application made the next three writes fail for real, and the **third** put it in the
fault state (`{"storage":"faulted","mounts":1,"faults":1}`). The code **rejected** the next write with
`storage not ready`. Then the probe mounted the card again by itself
(`{"storage":"ready","mounts":2,"faults":1}`).

The state goes out as `{"storage":..,"mounts":N,"faults":N}` for a `/health` panel. Example:
HotSwapStorage. See `src/server/storage/hotswap/hotswap.h`.

## HART

`PROTOCORE_ENABLE_HART`

An optional codec of the HART / HART-IP protocol for process instruments. When set, `services/fieldbus/hart`
gives the codec of the HART command frame. It builds and reads the frame with the longitudinal XOR
checksum, with short and long addresses. It also gives the 8-byte HART-IP message header, in both
directions.

`protocore_hartip_build_header` makes the frame of a request, a response or a publish.
`protocore_hartip_parse_header` reads a received message: the version, the type, the id, the status, the
sequence and the byte count. It gives access to its payload slice, for example the PDU of the token pass.
It rejects a short message whose length field is past the buffer.

A device uses HART over UDP/TCP 5094 with no front end. With a HART FSK modem, it uses HART over the
4-20 mA loop. It is pure, and a host test covers it. Default off.

## HiSLIP

`PROTOCORE_ENABLE_HISLIP`

The HiSLIP (High-Speed LAN Instrument Protocol, IVI-6.1) message codec. Default off.
`services/instrumentation/hislip` is a codec with no heap for the modern LXI instrument transport of the
IVI Foundation on TCP port 4880. It comes after VXI-11, and it carries SCPI
([PROTOCORE_ENABLE_SCPI](#scpi)) at a higher throughput over two TCP channels.

One channel is a synchronous stream of SCPI commands and responses. The other is an asynchronous control
channel out of band. A 16-bit SessionID connects the two. `protocore_hislip_build_header` /
`protocore_hislip_parse_header` make the frame of the fixed 16-byte header. That is the `"HS"` prefix,
the message type, the control code, a 32-bit MessageParameter and a 64-bit PayloadLength, all big-endian.

`protocore_hislip_build_initialize` / `_initialize_response` / `_async_initialize` /
`_async_initialize_response`, and the matching parse functions, drive the handshake of the two channels.
The MessageParameter carries `(protocol version << 16) | vendor id`, and then the version from the
negotiation and the SessionID.

`protocore_hislip_build_data` makes the frame of a Data / DataEND message. It carries a SCPI payload with a
MessageID as its key. `protocore_hislip_next_message_id` uses the rule: start at `0xFFFFFF00`, and add 2
each time.

A check against IVI-6.1 verifies the full `HislipMsg` message type `enum` (0-38, with the TLS / SASL
additions of HiSLIP 2.0). It also verifies the byte layout of the header and the handshake vectors. A check against the
Wireshark decoder, MSL-equipment and PyHiSLIP gives the same result. It is a pure codec, and a host test
covers it. The two TCP connections belong to the application. See
`src/services/instrumentation/hislip/hislip.h`.

## HMMD

`PROTOCORE_ENABLE_HMMD`

The Waveshare HMMD 24 GHz radar (`mmWave`) for small human motion (UART). Default off. The HMMD is the FMCW
module of Waveshare for small motion, on the S3KM1110 / SXKMxxx0 radar SoC. It is a close relative of the
[LD2410](#ld2410), and it shares its frame format exactly.

A report frame is `F4 F3 F2 F1 | len(2) | ... | F8 F7 F6 F5`. A command frame is
`FD FC FB FA | len(2) | word(2) | [value] | 04 03 02 01`. Each field of more than one byte is
little-endian.

The LD2410 splits the energy of motion and of a still target across 9 range gates. The HMMD reports a
single detection flag, one target distance, and the energy of each of **16** gates. Thus it is a detector
of small motion. The detector exists for a person who is still, with only the small motion of the chest.

A report payload is a fixed 35 bytes: detection 1, distance 2 and 16 gates x 2. That makes a whole frame of
45 bytes. That value agrees exactly with the `kMaxFrameLength` of the reference library, and that is a
useful check on the layout.

The LD2410 has a head and tail marker and a check byte in the payload, but the HMMD does not. Thus the
header, the tail bytes, and a length that agrees with the buffer are the validation.
`protocore_hmmd_parse_report` reads one frame. `HmmdStream` puts frames together byte by byte from the
UART. It finds the frame start again after dropped bytes or noise (a fixed buffer, with no heap).

It mirrors `Ld2410Stream`, with the same guard that makes the length wider before the compare. That guard
stops an absurd length field from a wrap of the bounds check.

The command encode functions cover the open and the close of the command mode (word 0x00FF with value 0x0001, and
0x00FE). They also cover the reads of the firmware version (0x0000), the serial number (0x0011), the
parameter configuration (0x0008) and a register (0x0002). They use a public `protocore_hmmd_cmd_build`,
because the register and parameter maps of the module are larger than the few entries with a name here.

The register selector payload goes through as it is, because the reference does not give that map, and a
new map is only a guess. `protocore_hmmd_parse_ack` reads each reply, and it gives back the whole payload.
It does not split off a status word. The reference only shows that the ACK sends back the command byte of
the request, and `protocore_hmmd_ack_matches` tests that. The bare GPIO **OUT** pin of the module carries
no protocol.

Give it to the `PresenceCore` of [RCWL-0516](#rcwl-0516) for the same presence, with debounce and a hold
time.
That is a choice of the application, and thus this service has no dependency on that one. The frame format,
the payload layout, the command words and the open and close encoding come from the public
`2Grey/s3km1110` reference library. The code does not need or use a vendor SDK.

It is a pure codec, with the host test `native_hmmd` (11 cases). Only the UART read and write touch the
hardware, and no test on a physical module verified it yet. See `src/server/peripherals/hmmd/hmmd.h`.

## Host Link

`PROTOCORE_ENABLE_HOSTLINK`

The Omron Host Link frame codec (C mode). Default off. `services/fieldbus/hostlink` is an ASCII codec for
the commands and the responses of the serial host link protocol of Omron, with no heap. It is the
RS-232/485 sibling of FINS. `protocore_hostlink_build` writes `@UU`, the 2-character header code, the text,
the FCS, and `*`CR. `protocore_hostlink_parse` checks the FCS and splits a frame, and
`protocore_hostlink_end_code` reads the end code of a response.

For the most common operations, `protocore_hostlink_build_read` makes the frame of an RD command (a read
of the DM area). It takes a start word address and a word count, and it writes the two 4-digit decimal
fields. `protocore_hostlink_read_word` takes a word value (4 hexadecimal digits after the end code) out of
the RD response. Thus an application reads a PLC register, and does not write the ASCII by hand.

`protocore_hostlink_build_write` makes the frame of the matching WR command (a write of the DM area). That
is a 4-digit start word address, and then one value of 4 hexadecimal characters for each word. Its
response is only an end code, which `protocore_hostlink_end_code` reads.

The FCS is the 8-bit XOR from `@` through the text, as two hexadecimal digits. A check against the
example `@00RD00000010` -> `57` verifies it. It is pure, and a host test covers it. The UART transport
belongs to the application. See `src/services/fieldbus/hostlink/hostlink.h`.

## HTTP Cache

`PROTOCORE_ENABLE_HTTP_CACHE`

Helper functions for the HTTP `Cache-Control` directives (RFC 9111 + RFC 8246 + RFC 5861). Default off.
`network_drivers/presentation/http/httpcache` is the origin side of the edge cache. With it, the routes of
an application send correct responses that an edge can keep in a cache. It is the base of the CDN plan, and
the cache tier itself is a separate part.

`cache_control_build` writes a `protocore_cache_control` structure as the standard directive string. Give
that string to `set_cache_control()`. It gives a form for each common case:

- `cache_immutable_asset`: `public, max-age=..., immutable`.
- `cache_shared`: a different TTL for the browser and for a shared cache, through `s-maxage`.
- `cache_revalidatable`: `stale-while-revalidate`.
- `cache_no_store`.

`cache_control_parse` is a reader that accepts small variations. Names can have capital or small letters,
`delta-seconds` can be bare or in quotes, and the reader ignores unknown directives. It covers the response directives, and
`no-cache` / `must-revalidate` / `proxy-revalidate` / `must-understand` and the extensions. It also covers
the request directives: `only-if-cached` / `max-stale` / `min-fresh`.

`cache_freshness_lifetime` uses the order of RFC 9111 sec 4.2.1, where the first match wins: `s-maxage` for a shared
cache, then `max-age`, then `Expires` minus `Date`. A check against RFC 9111 verifies the directive set and
the freshness order. It is pure, and a host test covers it with a build and a parse in both directions.
See `src/network_drivers/presentation/http/httpcache/httpcache.h`.

## HTTP Clock

`PROTOCORE_ENABLE_HTTP_CLOCK`

The `Date` header, and the clock that gives its time. Default off. When set, each dynamic response carries
`Date: <IMF-fixdate>`, but only when a real time exists. RFC 9110 sec 5.6.7 tells a server with no clock to
leave the header out, and thus a boot with no clock sends none.

The epoch comes from the registry of time sources (each NTP / GPS / RTC / ... source that is on, by
priority), when `PROTOCORE_ENABLE_TIME_SOURCE` is on. It comes from the NTP client when only
`PROTOCORE_ENABLE_NTP` is on, and from nothing when neither is on.

`server/io/http_clock` makes that decision, in one place. It takes `PROTOCORE_HTTP_CLOCK_BORROW` from the
plaintext arena, to hold the value from the time that it writes it, until the caller copies it into the
header. Host test: `native_http_clock`. The test includes the example of RFC 9110 itself, which a registered
source gives byte for byte. See `src/server/io/http_clock/http_clock.h`.

## HTTP Client

`PROTOCORE_ENABLE_HTTP_CLIENT`

An outbound HTTP client. Default off. When set, `src/services/net/http_client/http_client.h` can send a GET or
a POST to a remote server, and the call blocks. It resolves the host (DNS), opens a TCP connection, sends the
request, and returns the status and the body in a buffer of the caller.

It supports `http://`, and `https://` with `PROTOCORE_ENABLE_TLS_CLIENT`. An `https://` request needs a server
that you trust (see [TLS Client](#tls-client)). Without that trust, the client gives
`HTTP_CLIENT_ERR_TLS` and sends nothing. It is for a webhook, a telemetry push or a REST call from the device.

A connection can end early, the time can run out, and a response can be larger than the buffer. Then the
body has only its start, and `HttpClientV.incomplete` is true. Read it before you use the body.
Host tests cover the request build function, the response parser, and whole exchanges over the host network
stack.

## HTTP Delivery

`PROTOCORE_ENABLE_HTTP_DELIVERY`

Optional HTTP delivery steps that make a slow origin acceptable to a browser. Default off.

**The `stale-while-revalidate` directive (RFC 5861).** `protocore_delivery_swr` gives FRESH, serve stale and validate
again, or EXPIRED, from an age against `max-age` and `stale-while-revalidate`.
`protocore_delivery_cache_control` builds the matching header. `PC::set_cache_control_swr(max_age_s, swr_s)`
connects it to the file server. Thus each `serve_file` / `serve_static` response carries
`public, max-age=N, stale-while-revalidate=M`, and the header can never drift from the decision.

**Service worker.** `protocore_delivery_sw_manifest` writes the document with a version,
`{"version":..,"precache":[..]}`. `protocore_http_delivery_serve_sw(srv, paths, n, version)` registers
`/sw.js` and `/precache.json`. The `/sw.js` worker lives in flash, and the web asset pipeline ships it.

The worker puts the shell in its cache first, and then serves it with `stale-while-revalidate` on the
client side.
It names its cache after the version. Thus a new version makes the old shell invalid exactly once. The
manifest route answers 500 if the document does not fit `PROTOCORE_DELIVERY_MANIFEST_BUF`
(`PROTOCORE_DELIVERY_PRECACHE_MAX` paths). The route never serves a short JSON.

**Byte ranges are NOT in this service.** `network_drivers/application/http_range/http_range.h`
(`http_parse_byte_range`, `PROTOCORE_ENABLE_RANGE`) is the single owner of the range math of RFC 7233. The
static file server and the edge cache already use it. It sends `Accept-Ranges`, the 206 `Content-Range` and
a 416 `bytes */size`.

The pure core functions have the host test `native_http_delivery`. **Verified on ESP32-P4 hardware, with files on
SD.** `bytes=10-19`, `bytes=-5` and `bytes=995-` each returned the correct 206 payload, byte for byte, with
the correct `Content-Range`. A request out of range returned 416 `bytes */1000`, and the served files
carried the SWR header. Example: HttpDelivery. See `src/services/file_transfer/http_delivery/http_delivery.h`.

## HTTP Route Table

`PROTOCORE_ENABLE_HTTP_ROUTE`

The route table that a request matches against (`network_drivers/presentation/http/route`). Default off,
and each HTTP server build turns it on. A row names a path pattern, a method, the handler to run, and the
WebSocket / SSE / mount / credential id that the request needs. Thus the interface gate of each route and
the handler lookup are one decision in one place.

It sits under the HTTP root, because each of those fields is HTTP. The network layer routes each
datagram. It has a fixed capacity, and it uses no heap. See
`src/network_drivers/presentation/http/route/http_route/http_route.h`.

## HTTP/1.1 Parser

The RFC 7230 request parser. It checks the method, the path and the names and values of the headers, byte
by byte, before it stores anything. Always on.

## HTTP/2

`PROTOCORE_ENABLE_HTTP2`

HTTP/2 (RFC 9113) over the request and response core, which works for each HTTP version. Default off. TLS
ALPN selects it ("h2", with "http/1.1" as the fallback). An h2 connection uses the binary frame format
and HPACK header compression, on top of the same route and handler functions as HTTP/1.1. The response writer
selects its path on the protocol of the connection.

The three layers are pure, and host tests check them against the RFCs:

- **HPACK** (RFC 7541): the static and dynamic table, and the prefix integer, string and canonical Huffman
  coding. `native_hpack` checks it against the vectors of Appendix C.
- **The frame layer** (RFC 9113 sec 4/6): the 9-byte header, and SETTINGS / WINDOW_UPDATE / RST_STREAM /
  GOAWAY / PING / HEADERS / DATA. Host test: `native_h2_frame_rfc`.
- **The connection and stream engine**: the preface, the SETTINGS exchange, and HEADERS to a request for
  each stream. It also covers DATA and flow control, PING/RST/GOAWAY and reassembly. `native_h2conn` drives a full
  request and response.

The engine of a connection is ~28 KB, and thus it does not fit the internal DRAM beside TLS. **HTTP/2
needs PSRAM.** Set `PROTOCORE_H2_POOL_IN_PSRAM=1` on an S3 / P4 / WROVER, and a guard at compile time
enforces it. See `src/network_drivers/presentation/http/http2/`.

## HTTP/3

`PROTOCORE_ENABLE_HTTP3`

HTTP/3 (RFC 9114) over QUIC (RFC 9000). It is complete, and a host test covers it from end to end. Default
off. HTTP/3 runs over QUIC, a reliable transport over UDP, with QPACK (RFC 9204) header compression and
its own binary frame format.

The full stack is in place, and a host test runs it from end to end. A QUIC client completes the TLS 1.3
handshake in QUIC, sends an HTTP/3 GET with QPACK encoding, and checks the 1-RTT response. That covers
the QUIC integer of variable length (RFC 9000 sec 16), the packet protection and frames, and the TLS 1.3
handshake. It also covers the transport connection engine, and the HTTP/3 and QPACK codec code.

A hardware test on the device (ESP32) and an example do not exist yet. As HTTP/2 is, this is a feature of
the PSRAM class.

## ICCP

`PROTOCORE_ENABLE_ICCP`

An optional ICCP / TASE.2 (IEC 60870-6) codec for telemetry between control centers. When set, `services/energy/iccp` builds the BER structures of the TASE.2 Data_Value. StateQ is a discrete state with a quality, and RealQ is a scaled real value with a quality. Each has an optional time value.

These are the indication points that a control center sends as MMS Reads, on `services/energy/mms` and `services/fieldbus/cotp`. It is a pure BER codec. Default off.

## idemIP

The idemIP stack, under the transport. `src/ports/idemip`
runs the units of idemIP over each interface. idemIP runs each TCP connection.
A connection has the timer of RFC 6298, the loss recovery of RFC 6675 and the congestion control of RFC 9438. The port answers each `protocore_net_*` call of
the transport: TCP listen,
accept, connect, write and close, UDP bind, receive and send, and IGMP join and leave.

The first call that needs the stack starts the task that runs it. The counts
that idemIP reads are in `src/ports/board_profiles/stack_profile.h`. See
`src/ports/idemip/idemip_answers.h`.

## IEC 60870

`PROTOCORE_ENABLE_IEC60870`

The IEC 60870-5-101 / -104 telecontrol (SCADA) codec. Default off. `services/energy/iec60870` covers the
SCADA protocol of utilities on each of its two transport layers.

- **The -104 APCI over TCP.** `protocore_iec104_build_i` / `_s` / `_u` and `protocore_iec104_parse` cover
  the I / S / U formats. They cover the numbered information transfer with 15-bit send and receive
  sequence numbers, the supervisory acknowledge, and the STARTDT / STOPDT / TESTFR commands with no
  number.
- **The shared ASDU header.** `protocore_iec_asdu_build_header` / `protocore_iec_asdu_parse_header` cover
  the type id, the variable structure qualifier, the cause of transmission and the common address. The
  3-byte Information Object Address goes through `protocore_iec_put_ioa` / `protocore_iec_get_ioa`.
- **The -101 FT1.2 serial link frames.** `protocore_iec101_build_fixed` / `_variable` and
  `protocore_iec101_parse` cover them, with an 8-bit sum checksum.

Named constants give the type ids and the causes of transmission. Typed information objects cover the
common type ids:

- `protocore_iec_io_build_sp` / `_parse_sp`: single point M_SP_NA_1 (IOA + SPI + quality).
- `protocore_iec_io_build_float` / `_parse_float`: the short float measured value M_ME_NC_1 (IOA +
  the 32 bits of an IEEE-754 float + QDS).
- `protocore_iec_io_build_scaled` / `_parse_scaled`: the scaled measured value M_ME_NB_1 (IOA + a signed
  16-bit value + QDS). It is the integer range counterpart of the short float.
- `protocore_iec_io_build_normalized` / `_parse_normalized`: the normalized measured value M_ME_NA_1 (IOA +
  a signed 16-bit NVA + QDS). The API gives it in steps of 1/32768. It is the fixed
  point counterpart, and it completes the three forms of a measured value.
- `protocore_iec_io_build_counter` / `_parse_counter`: the integrated total M_IT_NA_1 (IOA + a Binary
  Counter Reading). That is a signed 32-bit counter value, then a sequence byte with the 5-bit sequence
  number and the carry / counter adjusted / invalid flags. It is for the meter total of energy or of
  pulses.
- `protocore_iec_io_build_sc` / `_parse_sc`: the single command C_SC_NA_1 (IOA + SCS + select/execute).
- `protocore_iec_io_build_dp` / `_parse_dp`: the double point information M_DP_NA_1 (IOA + the 2-bit DPI
  value + quality).
- `protocore_iec_io_build_dc` / `_parse_dc`: the double command C_DC_NA_1 (IOA + the 2-bit DCS state + the
  5-bit qualifier + select/execute).

The other elements of each type belong to the application. A check against IEC 60870-5-101/-104 verifies
the frame, APCI and ASDU layout, and a host test covers each information object in both directions. It is
pure. Run -104 over the TCP stack of this library, or -101 over a UART / RS-485 transceiver. Thus an RTU
or an outstation can connect to Wi-Fi. See `src/services/energy/iec60870/iec60870.h`.

## IKEv2

`PROTOCORE_ENABLE_IKEV2`

The IKEv2 (RFC 7296) message and payload codec. Default off. `services/security/ikev2` builds and reads the
wire format of the Internet Key Exchange v2, with no heap. That protocol does the negotiation of IPsec
security associations over UDP 500 / 4500 (NAT-T).

It is **tier 1 (the pure frame code)** of an IKEv2 / IPsec stack, for a secure machine bridge over a network
with no trust. The later tiers are the Diffie-Hellman math, the SKEYSEED / SK\_\* key derivation, the SK
AEAD and the IKE_SA_INIT -> IKE_AUTH state machine. They use the crypto that the library already ships.

It builds and reads the **28-byte IKE header** (`protocore_ike_hdr_build` / `_parse`). That holds the
initiator and responder SPIs, the next payload, the version, the exchange type, the flags, the message id
and the length. `protocore_ike_set_length` writes the length of the whole message after the build. It
walks the **general payload chain** (`protocore_ike_payload_iter_init` / `protocore_ike_payload_next`),
through the next payload field of each payload. `protocore_ike_payload_build` makes a raw payload.

Typed build and parse functions cover the payload set of IKE_SA_INIT / IKE_AUTH:

- **SA**: `protocore_ike_sa_build` writes one proposal with its transforms (ENCR / PRF / INTEG / D-H / ESN),
  with the encoding of the key length attribute. `protocore_ike_sa_first_proposal`,
  `protocore_ike_transform_iter_init` and `protocore_ike_transform_next` read the tree of the proposal and
  its transforms back, with the key length attribute.
- **KE**: `protocore_ike_ke_build` / `_parse`, the D-H group and the key data.
- **Nonce**: Ni / Nr.
- **IDi / IDr**: `protocore_ike_id_build` / `_parse`.
- **CERT / CERTREQ**: `protocore_ike_cert_build`.
- **AUTH**: `protocore_ike_auth_build` / `_parse`, with the PSK / RSA / digital signature methods.
- **N notification**: `protocore_ike_notify_build` / `_parse`, with the protocol, an optional SPI, a 16-bit type
  and the data.
- **D removal**: `protocore_ike_delete_build` / `_parse`.
- **TSi / TSr traffic selector**: `protocore_ike_ts_build` / `protocore_ike_ts_count` /
  `protocore_ike_ts_get`, with IPv4 / IPv6 address ranges and port ranges.
- **The SK envelope of encrypted payloads**: `protocore_ike_sk_build` / `_parse` make the frame of the IV,
  the ciphertext and the ICV. A later tier puts the AEAD in.

Each parse function checks the bounds, and fails closed on a malformed length. A check against RFC 7296 and
the IANA registry verifies the layouts of the header, the payload and the SA / proposal / transform. That
includes the key length transform attribute. A check against the IKEv2 codec of scapy gives the same
bytes. It is a
pure codec, with the host test `native_ikev2` (16 cases). The UDP transport, the crypto and the SA state
machine belong to the application or to the later tiers.

Each protocol constant set has its own `enum` type (`EMBED_ENUM_BYTE`), and the types go through the API.
`IkePayloadType`, `IkeExchange`, `IkeProtocol`, `IkeIdType`, `IkeAuthMethod`, `IkeTransformType` and
`IkeTsType` are on the structure fields and on the signatures. The code has a cast only where it writes a
byte to the wire or reads one from it.

That is important. RFC 7296 numbers the exchange and the payload registries into the same range. Thus
`IKE_SA_INIT` (34) has the same value as `IKE_PL_KE` (34), `IKE_AUTH` (35) the same as `IKE_PL_IDI` (35),
and so on for each exchange value. A value from the wrong set gives a message with a valid structure, and a
peer reads it with the wrong sense. The type of each signature tells which set a value comes from, and a
compiler with `-Wenum-conversion` can warn on a value from the wrong set. See
`src/services/security/ikev2/ikev2/ikev2.h`.

## INA219

`PROTOCORE_ENABLE_INA219`

The TI INA219 high side current and power monitor (I2C). Default off. `server/peripherals/ina219` reads the
bus voltage register (`protocore_ina219_bus_mv`: the value in bits [15:3], with an LSB of 4 mV). It reads
the shunt voltage register (`protocore_ina219_shunt_uv`: signed, with an LSB of 10 µV).

`protocore_ina219_calibration` calculates the calibration register from the current LSB and the shunt
resistance: `40960000 / (current_lsb_ua * shunt_mohm)`. Thus 100 µA and 0.1 Ω give 4096.
`protocore_ina219_current_ua` and `protocore_ina219_power_uw` scale the raw current and power registers to
µA and µW, and the power LSB is 20x the current LSB.

All the decode, calibration and scale math is pure, and the host test `native_ina219` covers it. Only the
register read and write touch I2C. It is a breakout board of low cost, for a measurement of the current and
power that a circuit uses. The example Ina219 is a live power meter. See `src/server/peripherals/ina219/ina219.h`.

## INTERBUS

`PROTOCORE_ENABLE_INTERBUS`

An optional codec for the summation frame of the INTERBUS field bus. When set, `services/fieldbus/interbus`
puts together and takes apart the INTERBUS summation frame. That frame is the loopback word, a 16-bit
process image slice for each device, and the CRC-16/CCITT FCS. INTERBUS is the ring field bus of Phoenix Contact, where each
device is a shift register slice of one frame that goes around the ring. It is a pure codec, and the clock
of the physical ring needs hardware. Default off.

## Interface Bridge

`PROTOCORE_ENABLE_IFACE_BRIDGE`

An optional bridge from an address:port to a hardware bus that the user defines: a "device server" that you
configure. The application registers rules. Each rule maps a listen `x.x.x.x:nnnn` (TCP/UDP) to a UART, an
SPI chip select or an I2C address (`protocore_iface_bridge_map(ip, port, proto, target)`).

A network client on that port connects to the bus through the bridge, and the client sees no difference.
For a UART, the bridge is a raw stream in both directions, as a serial device server in the style of
`ser2net` is. For each SPI and I2C bus, where the master starts each transaction, the bridge does framed
transactions, a write and then a read: `uint16 write_len || uint16 read_len || write_bytes`, big-endian. The target
of the rule gives the bus address, the chip select, the clock and the mode.

The rule table has a fixed capacity. Its key is the port and the protocol, and it carries the full
`protocore_ip` bind address, and never a flat one. The rule table and the codec of the transaction frame
are a pure core with no heap, and a host test covers them (`server/net/iface_bridge`).

The bus I/O (Serial / SPI / Wire) and the PROTO_BRIDGE connection handler are the ESP32 step
(`iface_bridge_hw`). Two calls connect them: `server.listen(port, ProtoConn::PROTO_BRIDGE)`, then
`protocore_iface_bridge_publish(listener_id, port, proto, target)`.

The UART stream mode is a raw pipe in the style of `ser2net`, and the poll loop of the server drives it.
The SPI/I2C transaction mode takes a copy of a whole frame from the connection ring. It sends the frame
on the bus (I2C uses a read with a repeated start), and returns the read bytes. Default off. See
`src/server/net/iface_bridge/iface_bridge_hw/iface_bridge_hw.h` and `examples/L7-Application/InterfaceBridge`.

## Interface Forwarding

`PROTOCORE_ENABLE_FORWARD`

An optional forward plane (v5 of the plan). Default off. `network_drivers/network/forward` makes the device
into a bridge or a router. Register the interfaces (Wi-Fi STA / AP, Ethernet, a peripheral bus, a radio),
each with an egress send callback. Then add the rules for each pair
(`protocore_forward_add_rule(src, dst, ALLOW/DENY, rate_cap)`).

A frame that arrives on one interface goes to `protocore_forward_ingress()`. The standard connection is a
DMA complete event, which goes onto the internal FORWARD lane of the preempting queue. The plane forwards
the frame to each allowed destination, through the send callback of that destination. Thus the device acts
as a bridge or a router between its interfaces, and it is not only an end point of traffic.

The default is deny. A pair forwards only with an ALLOW rule and no DENY rule, and a DENY always wins. The plane never sends a frame back to its source. It fails closed.

When a rate limit is past its cap, or a send callback returns false, the plane drops the frame and counts it in `protocore_forward_get_stats()`. It never blocks. More than one ALLOW rule for one source sends the frame to more than one destination, as a hub does. A single ALLOW gives a route from one point to one point.

An optional ingress **ACL** filters the frames by content before each forward rule runs. Its entries are
in order (`protocore_forward_acl_add()`). Each matches on the source interface (or
PROTOCORE_FWD_IF_ANY), and on a byte pattern under a mask at an offset. The first match wins. A default
action (`protocore_forward_acl_set_default()`) completes it: permit by default for a deny list, or deny by
default for an allow list.

**Policy routes** (a route by tag) add a path selection on top. `protocore_forward_route_add()` matches a
frame by the same byte pattern primitive. Thus it can use each field at a known position: the EtherType, the
IP protocol, a port or an address prefix. It binds the match to a single **egress interface**, before the
`src->dst` fan-out, and the first matching route wins. Thus tagged traffic leaves on the NIC or radio that you
select. The same rate limit, no reflection and fail closed rules apply, and the plane counts
`policy_routed`.

An optional **inspection hook** runs a callback of the application on each ingress frame, after the ACL
and before the route. A build flag turns it on (`PROTOCORE_FWD_INSPECT`, off by default, for cost and
privacy), and `protocore_forward_set_inspector()` sets it at run time. The hook can parse, observe or
meter a frame, and it can drop it (counted as `inspect_dropped`). It adds flexibility beside the fast ACL
at fixed positions.

The tables are static, with no heap: PROTOCORE_FWD_MAX_IFACES interfaces, PROTOCORE_FWD_MAX_RULES rules,
PROTOCORE_FWD_MAX_ACL ACL entries and PROTOCORE_FWD_MAX_ROUTES policy routes. A host test covers it
(`network_drivers/network/forward`).

**Verified on DevKitV1 hardware**: 800k+ frames came in over DMA and went through the ACL filter. The
plane forwarded them, with exact accounts (forwarded + acl_denied == frames_in). There was zero loss and
zero integrity errors. An HTTP server on the same core was under stress load at the same time. This is the
general data path under each wireless gateway bridge after v5. See
`src/network_drivers/network/forward/forward.h`.

## IO-Link

`PROTOCORE_ENABLE_IOLINK`

The IO-Link (SDCI, IEC 61131-9) codec of the data link messages. Default off. `services/fieldbus/iolink`
is the data link message layer of the point-to-point link to a smart sensor. `protocore_iolink_mc` (with
the matching decode functions) builds the `M-sequence` Control byte: read or write, the communication
channel and the address.

`protocore_iolink_ckt` builds the checksum and `M-sequence` type byte of a master message.
`protocore_iolink_cks` builds the checksum and status byte of a device reply, with the Event and PD-valid
flags. `protocore_iolink_checksum6` / `protocore_iolink_finalize` / `protocore_iolink_verify` calculate the
SDCI message checksum directly from Annex A.1.6 of the IO-Link Interface and System Specification v1.1.4.

The method is a 0x52 seed, XORed byte by byte, with the checksum bits of the check byte set to zero. Then
the 8-to-6-bit compression of equation A.1 follows. A check against a vector, calculated by hand from the
formula of the specification, verifies the checksum.

Lay out the `M-sequence` and ISDU bytes of each type as your device profile says. Then complete them and
verify them with this codec. It is pure, and a host test covers it. The wire is a UART through an IO-Link
transceiver (MAX14819 / L6360 class). Thus the sensor data can go to Wi-Fi. See
`src/services/fieldbus/iolink/iolink.h`.

## IP Allowlist

`PROTOCORE_ENABLE_IP_ALLOWLIST`

An optional allowlist of source IPs: a firewall at accept time, with the source IPv4 as its key. Default
off, with zero cost and no change of behavior. When set, the accept callback drops each connection whose
source address does not match a configured CIDR rule (see `Tcp.listener->ip_allow_add()`). An empty
allowlist allows all addresses. Thus when you turn the feature on before you add rules, the device does
not lock you out.

The rules live in a fixed BSS table of PROTOCORE_IP_ALLOWLIST_SLOTS entries, with no heap. This is a
coarse first filter, and a false source address can still pass it. Thus use it with the accept throttle
and the filters of the network layer.

## IPv6

`PROTOCORE_ENABLE_IPV6`

Dual stack IPv6. Default off. The TCP and UDP listener ports already bind the address of any. Thus the server answers
over IPv6 at the moment that the interface has a v6 address.

`PROTOCORE_ENABLE_IPV6` turns IPv6 on for the Wi-Fi `netif`. `Physical.ip6->init()` starts SLAAC: a `fe80::`
link-local address, and a global address if a router offers a prefix. `Physical.ip6->global_addr()` reads the global
address from idemIP.

The `protocore_ip` address core (`shared/ip/ip.h`) is one type, with a family tag, for both v4 and v6. It
reads text as RFC 4291 gives it: the `::` zero compression, and the `::ffff:a.b.c.d` form with an IPv4
address in it. It writes the canonical form of RFC 5952. It puts each address in a scope class: loopback,
link-local, private ULA, multicast or global.

The address core is pure, with the host test `native_ip`. The start of the `netif` is for the ESP32 only.
Example: IPv6.

**Verified on ESP32-S3 hardware** (2026-07-19). SLAAC made a link-local address, a ULA address and a global
address from a router. The dual stack `:80` listener answered real HTTP `GET` requests over IPv6 from a host
on the same link.

## J1939

`PROTOCORE_ENABLE_J1939`

The SAE J1939 codec. Default off. `services/fieldbus/j1939` is a codec with no heap for the higher layer CAN
protocol of heavy road and farm machines, marine use and generator sets. It works over 29-bit extended
frames (`shared/can/can.h`).

`protocore_j1939_encode_id` / `protocore_j1939_decode_id` pack and read the identifier: the priority, the
PGN, the source and the destination. They cover both the PDU1 peer-to-peer form and the PDU2 broadcast
form. `protocore_j1939_build_message` makes single frames. `protocore_j1939_build_request` and
`protocore_j1939_build_address_claim` make the Request PGN and Address Claimed messages, and
`protocore_j1939_build_name` makes the 64-bit NAME.

The Transport Protocol (BAM announce + TP.DT data packets) puts messages of more than one packet together,
up to `PROTOCORE_J1939_TP_MAX` bytes, through `protocore_j1939_tp_feed`. Typed decode functions take the
standard engine PGNs into engineering units (SAE J1939-71). Each applies the SPN scale and offset. It
sets a validity flag to zero for a raw value in the range that means "not available".

- `protocore_j1939_decode_eec1`: EEC1 / PGN 61444. The engine speed at 0.125 rpm/bit, and the torque that
  the driver asks for and the actual torque, in percent, with the -125 offset.
- `protocore_j1939_decode_et1`: ET1 / PGN 65262. The coolant, fuel and oil temperature.
- `protocore_j1939_decode_lfe`: LFE / PGN 65266. The engine fuel rate at 0.05 L/h/bit, the instantaneous
  and average fuel economy at 1/512 km/L, and the throttle position.
- `protocore_j1939_decode_amb`: AMB / PGN 65269. The barometric pressure at 0.5 `kPa`/bit, and the
  temperatures of the cab, the ambient air, the air inlet and the road surface.
- `protocore_j1939_decode_ic1`: IC1 / PGN 65270. The pressures of the particulate trap inlet, the boost,
  the air inlet, the air filter and the coolant filter. Also the intake manifold temperature, and the
  exhaust gas temperature at 0.03125 °C/bit.
- `protocore_j1939_decode_vd`: VD / PGN 65248. The trip and total vehicle distance at 0.125 km/bit. A
  double holds it, and thus a full 32-bit distance holds its precision.
- `protocore_j1939_decode_ccvs`: CCVS / PGN 65265. The speed of the vehicle from the wheels at 1/256 km/h
  per bit, and the 2-bit state of the cruise control. It reads only the two signals whose bit positions
  agree across more than one source. The many discrete switches of this PGN belong to the caller.

`protocore_j1939_decode_dm1` reads DM1 (PGN 65226, the Active Diagnostic Trouble Codes of J1939-73). It
gives the four lamp states (malfunction / red stop / amber warning / protect) and the list of active DTCs.
Each DTC is a suspect parameter number, a failure mode identifier and an occurrence count. SPN conversion
method 4 takes them apart.

It takes the raw body. Thus it works on a single frame, or on a buffer that the Transport Protocol put
together. It passes over the placeholder of all zeros, which means "no active fault".

A check against SAE J1939-21 / -81 verifies the identifier layout, the bit fields of the NAME and the TP
control bytes. A check against worked examples (1500 rpm, coolant at 90 °C) verifies the EEC1/ET1 decode
functions. It is pure, and a host test covers it. Drive it from the TWAI peripheral of the ESP32, or from
an MCP2515 over SPI, to connect a J1939 bus to Wi-Fi. See `src/services/fieldbus/j1939/j1939.h`.

## J2735

`PROTOCORE_ENABLE_J2735`

An optional SAE J2735 V2X codec. When set, `services/transportation/j2735` gives the primitive codec of
ASN.1 UPER (`Unaligned` Packed Encoding Rules) at the bit level: a constrained INTEGER, a BOOLEAN and bit
fields. On top of it, it does the encode and the decode of the J2735 BSMcore safety message block:
`msgCnt` / `id` / `secMark` / `lat` / `long` / `elev` / `speed` / `heading`. It is for the messages of
connected vehicle systems. It is a pure codec, and the
DSRC / C-V2X radio is an external module. Default off.

## JSON

A JSON writer and reader with no heap (`json.h`), for request bodies and responses. Always on.

## JWT

`PROTOCORE_ENABLE_JWT`

Bearer token authentication with a JWT (HS256). Default off. When set, `src/services/security/jwt/jwt.h`
verifies `Authorization: Bearer <jwt>` tokens with a HMAC-SHA-256 signature, through the SSH crypto layer.
It can read integer claims (for example `exp`). A handler or a middleware can protect a route with a
stateless token. The signature check takes constant time.

## JSON

`PROTOCORE_ENABLE_JSON`

A JSON writer and top level reader with a bound and no heap (`network_drivers/presentation/codec/json`). Default off. It
is small by design. It covers the shapes that IoT payloads have. That is an object that is almost flat, with strings,
numbers and boolean values, and a limit on the depth.

It does not cover the whole grammar. The writer formats into a buffer that the caller gives, and it
reports a cut value. It does not make the buffer larger.

The reader works in place, and it gives back views into the bytes of the caller. A document costs only
the bytes that it came in. It is pure, and a host test covers it. See
`src/network_drivers/presentation/codec/json/json.h`.

## Keep-Alive

`PROTOCORE_ENABLE_KEEPALIVE`

HTTP/1.1 persistent connections (keep-alive). Default on. A request with a clean parse gets an answer with `Connection:
keep-alive`, and the connection takes the next request on the same socket. HTTP/1.1 holds the connection open unless the
client sends `Connection: close`. HTTP/1.0 closes unless the client sends `Connection: keep-alive`.

Set `PROTOCORE_ENABLE_KEEPALIVE=0` for the legacy behavior: each response carries `Connection: close`, and
the connection closes after one request. The default connection pool is `MAX_CONNS=8`. That gives a load
of persistent connections room above its peak concurrency.

An error response (400/413/414, and each path that is not PARSE_COMPLETE) always closes, because the server does not
know the start of the next request. The current `conn_timeout` sweep still takes back each idle keep-alive connection.
Each connection serves PROTOCORE_KEEPALIVE_MAX_REQUESTS requests at most, and then the server closes it by design.

## LD2410

`PROTOCORE_ENABLE_LD2410`

The HLK-LD2410 24 GHz radar (`mmWave`) for presence and motion (UART). Default off. `server/peripherals/ld2410` finds the frames in the serial output of the module (256000 baud: the header `F4 F3 F2 F1`, a little-endian length, the payload and the tail `F8 F7 F6 F5`). It reads the target report.

That holds the presence state (none / moving / still / both), and the total detection distance. It also holds the distance (cm) and energy (0-100) of the moving target and of the still target. In engineering mode, it also holds the energy of each of the nine range gates.

It also does the encode of the configuration commands: enter or exit the configuration, turn engineering mode on or
off, and restart. A PIR sensor does not detect a person who is fully still, but this radar does, from the
small motion of the chest. It does this in the dark, and through thin walls. The `Ld2410Stream` function
puts the frames together byte by byte, with a fixed buffer and no heap. It finds the frame start again
cleanly after dropped bytes or noise.

The host test `native_ld2410` covers the frame decode, the reassembly and the command encode, and only the
UART read and write touch the hardware. `protocore_ld2410_parse_ack` reads each reply to a command. The ACK
sends back the request word with `0x0100` set, and then a 2-byte status. `protocore_ld2410_ack_ok` and
`protocore_ld2410_ack_mac` sit on top.

**The same driver supports the HLK-LD2410B.** That is the build of the same radar from HiLink with BLE, and
it uses this same `FD FC FB FA` protocol. Thus the report path does not change, and the code sends the
commands for the B model only over the wired UART. The first is Bluetooth on or off
(`protocore_ld2410_cmd_bluetooth`, word 0x00A4). The others are the MAC query
(`protocore_ld2410_cmd_get_mac`, 0x00A5) and the Bluetooth password (`protocore_ld2410_cmd_set_bt_password`, 0x00A9, 6 bytes, with the factory default
of the ASCII "HiLink").

The code does not have "Obtain Bluetooth access" (0x00A8), by decision. The protocol document states that the module answers it only over Bluetooth, and not on the serial port. The BLE control channel is out of scope for this wired driver. The frames for the B model match the worked examples of the LD2410B Serial communication protocol V1.07, byte for byte.

No test on physical B hardware verified them. The example Ld2410 turns on the LED of the board on presence. See `src/server/peripherals/ld2410/ld2410.h`.

## RCWL-0516

`PROTOCORE_ENABLE_RCWL0516`

The RCWL-0516 microwave Doppler presence sensor, and the shared presence layer for one GPIO. Default off.
The RCWL-0516 has an RCWL-9196 controller, an MMBR941M RF amplifier and ~3.18 GHz Doppler. It has no data
protocol at all. It has a single 3.3 V **OUT** pin, which goes HIGH on a moving reflector. The pin goes LOW
again when the retrigger window of the module ends.

Thus the whole problem is time, and not bytes. A bare `digitalRead()` is wrong in two ways, and this
feature fixes both.

**Chatter.** A comparator drives the pin. Thus around the detection threshold it changes quickly, and one person
who walks past gives a burst of presence events. For this reason, a level must hold for
`PROTOCORE_RCWL0516_DEBOUNCE_MS` (default 50) before the code accepts it.

**Gaps.** The module drops OUT between retriggers. A person who is present but still for a short time reads
as absent for a moment. Thus the presence holds for `PROTOCORE_RCWL0516_HOLD_MS` (default 2000, the ~2 s
retrigger window of the module) after the last accepted HIGH sample. That turns a stream of retriggers into
one continuous span of presence, and not a boolean that flaps.

`protocore_presence_core_update` takes one sample and returns the presence that results.
`protocore_presence_core_get` reads it with no sample. `protocore_rcwl0516_presence_take_event` takes a
change flag exactly once for each transition. A caller publishes one event for each edge.

The core works on the level. Thus a missed poll makes a transition late, and does not lose it. The core
starts **absent**, and it reports presence only after it sees it. It is pure, and it takes an explicit
`now`, as [Hot-Swap Storage](#hot-swap-storage) does. Thus a host test with a synthetic clock covers the
whole machine, with no GPIO and no real time (`native_rcwl0516`, 10 cases).

The cases include the rejection of chatter, the bridge across a retrigger gap, and `millis()` when it goes
back to zero. Each test of elapsed time is a difference of `unsigned` values, and its wrap is safe.

`PresenceCore` does not depend on a sensor, by design. The RCWL-0516 is only its first user, through
`protocore_rcwl0516_core_init`. An HMMD OUT pin, a PIR or an HB100 can use the same core with their own two
constants. No test on a physical module verified it. See `src/server/peripherals/rcwl0516/rcwl0516.h`.

## SEN0192

`PROTOCORE_ENABLE_SEN0192`

The DFRobot SEN0192 10.525 GHz microwave Doppler motion sensor, with a single digital OUT line. Default
off. A PIR does not, but it senses motion through a thin enclosure that is not metal, and ambient light or
temperature do not affect it. The LD2410 has a protocol, but this sensor has none: only one digital line.

Thus `server/peripherals/sen0192` reads that line as a presence signal with debounce. Presence starts on
an active sample, and it holds for `PROTOCORE_SEN0192_HOLD_MS` after the last active sample. Thus short
gaps between Doppler returns do not make the presence flap. Presence then ends, and the code counts each
edge from no presence to presence.

The presence state machine (`Sen0192Motion`) is pure. It takes a sampled level and a time value, and it
needs no clock and no GPIO. The host test `native_sen0192` covers it.

The ESP32 binding reads `PROTOCORE_SEN0192_PIN` on each poll, through `protocore_millis()`, and only that
read touches the hardware. The OUT pin, the hold window and the polarity are ServerConfig values
(`PROTOCORE_SEN0192_PIN` / `PROTOCORE_SEN0192_HOLD_MS` / `PROTOCORE_SEN0192_ACTIVE_HIGH`). The example
Sen0192 turns on the LED of the board on motion. See `src/server/peripherals/sen0192/sen0192.h`.

## LDC1614

`PROTOCORE_ENABLE_LDC1614`

An optional LDC1614 field sensor, from inductance to a digital value. It is a sensor peripheral for the
change of a field. A conductor near the coil changes its inductance through eddy currents. That gives a
sensor for metal proximity, displacement or an EM field, with no contact. `server/peripherals/ldc1614`
reads the 28-bit conversion result of the LDC1614.

`protocore_ldc1614_data` puts the register pair together, and `protocore_ldc1614_error` takes out the
flags. `protocore_ldc1614_sensor_freq_hz` scales the value to a frequency. `protocore_ldc1614_build_config`
makes the start configuration for a single channel. The ESP32 binding writes it, and reads the channel over
I2C. It is a pure codec, and a host test covers it. Default off.

## Link Manager

`PROTOCORE_ENABLE_LINK_MANAGER`

An optional policy for the egress selection and the failover across more than one interface. It selects
the interface for the traffic when a device has more than one, for example a wired Ethernet PHY beside WiFi
STA / soft AP. `server/signaling/link_manager` holds a small table of interfaces (kind, priority, up or
down).

It selects the best link that is up, in a deterministic way. It moves to an interface with a higher
priority when that interface comes up, and it does a failover when the interface drops. It reports only
real transitions, and thus the application changes the `netif` configuration only once. The start of the PHY
(`esp_eth`) stays with the application. It uses no heap and no stdlib. Default off.

## Log-Buffer

`PROTOCORE_ENABLE_LOGBUF`

An optional log buffer in fixed RAM that turns over, with a severity trap. Default off. When set,
`server/core/logbuf` holds the last PROTOCORE_LOG_LINES log lines in a fixed ring. On an overflow, it removes the
oldest line, and thus it uses no heap and has a bound. It gives the lines, the oldest first, for a `/logs`
endpoint.

It calls a trap callback when a line has a severity at or above a threshold. Use that callback to send
critical lines as an SNMP trap or a webhook. The ring and trap logic is pure, and a host test covers it.

## Logging macros

`PROTOCORE_LOG_LEVEL`

Abstract log macros, with zero cost for each level that is off. Instrumentation is only worth a permanent place in the
source if a build that does not want it pays nothing for it. That means that the level adds no branch and no call. It
also puts no format string in flash. A run-time `if (level >= threshold)` still links each message.

Thus the preprocessor is the filter. `PROTOCORE_LOGD` / `PROTOCORE_LOGI` / `PROTOCORE_LOGW` /
`PROTOCORE_LOGE` below `PROTOCORE_LOG_LEVEL` expand to a form that names its arguments only inside
`sizeof(...)`. The compiler does not evaluate that context, and thus it makes no code and no string literal.
But the compiler still runs its `printf` format check over the arguments, and marks them as used. Thus a variable
that only a log reads does not give a warning. Turn the level on, and the same line starts to log, with no
change to the source.

The default is `PROTOCORE_LOG_LEVEL_NONE`, and thus each build selects it
(`-DPROTOCORE_LOG_LEVEL=PROTOCORE_LOG_LEVEL_WARN`). At NONE, the compiler makes nothing at all from the code: it defines
no symbols and no BSS. The code formats a line that goes out once, into a stack buffer of
`PROTOCORE_LOG_LINE_LEN`. It gives the line to the ring of `server/core/logbuf` (when `PROTOCORE_ENABLE_LOGBUF`
is on), and to a sink that `protocore_log_set_sink()` registers (Serial, syslog, a WebSocket console).

**Measured.** A translation unit with four discarded log statements gives the same bytes as the same
function with none (7 bytes of `.text`, 87 total in both). `-Wformat` still finds a bad format at a level
that is off, and a discarded call never does an evaluation of its arguments. Host test: `native_log_frames`.
`services/file_transfer/ftp/ftp_session` uses it, and its `PROTOCORE_LOGD` trace found a real transport gate bug on the
hardware. See `src/shared/log/log.h`.

## LonWorks

`PROTOCORE_ENABLE_LONWORKS`

An optional LonWorks / LON-IP (ISO/IEC 14908) codec for network variables. When set,
`services/fieldbus/lonworks` builds and reads the LonTalk network variable PDU
(`[msg-code][14-bit selector][value]`) that a device for the automation of buildings sends and receives. It goes over
LON/IP (14908-4) UDP, and thus the device needs no Neuron chip. It also covers the common SNVT scalar
encoding of `SNVT_temp` and `SNVT_switch`. It is a pure codec, and the UDP layer of this library is the
transport. Default off.

## LoRa

`PROTOCORE_ENABLE_LORA`

An optional LoRa radio codec and driver (a gateway plugin of v5). Default off. `services/radio/lora` is the
radio half of a bridge from LoRa to the web (see Radio Gateway). It has two layers.

**Codec.** `protocore_lora_frame_parse` / `protocore_lora_frame_build` read and write the 4-byte header
that RadioHead uses (`to` / `from` / `id` / `flags`). Almost each small sensor LoRa system puts this
header on the LoRa PHY, and that PHY has no header of its own.

**Driver.** The register protocol of the Semtech SX127x (SX1276-79 / RFM95-96):

- `protocore_lora_init` verifies the chip id and sets LoRa mode. It sets the carrier frequency, the
  spreading factor, the bandwidth, the coding rate, the sync word and the PA power.
- `protocore_lora_send` / `protocore_lora_tx_done` and `protocore_lora_set_rx`.
- `protocore_lora_recv` reads the FIFO and the packet RSSI on RxDone, and drops the packet on a CRC error.

All of them use a register access bus that the caller gives: two callback functions that read and write
a chip register. Thus the SPI and chip select connections belong to the integration, and the register sequence is
portable. Send the received frames to the network side with `protocore_gateway_uplink()`.

A host test checks the codec and the full register protocol against a mock SX127x. The mock is a register
file and a FIFO, with the address pointer of the chip that increments by itself. The RF link itself needs
the module. The example LoRaGateway drives a real RFM95 over SPI. See `src/services/radio/lora/lora.h`.

## LSV/2

`PROTOCORE_ENABLE_LSV2`

The Heidenhain LSV/2 telegram codec. Default off. `services/machine_tool/lsv2` is a codec with no heap for
the LSV/2 protocol of the Heidenhain TNC controls (`iTNC 530`, TNC 320 / 620 / 640, ...). They use it for DNC
and data access over a serial link, or over TCP (default port 19000). This code uses the TCP
form.

A device becomes a data collector with fixed BSS for this common European CNC control. It works beside
the other machine tool codec families: Fanuc [FOCAS](#fanuc-focas), [Haas MDC](#haas-mdc),
[MELSEC](#melsec), [S7comm](#s7comm) and [DNC](#dnc-cnc-drip-feed).

**Frame format** (exact to the byte, in both directions). A telegram is a 4-byte big-endian length of the
payload, a 4-character ASCII command or response mnemonic, and then the payload. The length counts only
the payload, and not the mnemonic. A telegram with no payload is exactly 8 bytes on the wire. A bare
`T_OK` acknowledge is `00 00 00 00 'T' '_' 'O' 'K'`.

`protocore_lsv2_build` makes the frame of a mnemonic and a payload. `protocore_lsv2_parse` takes one
complete telegram from a byte stream. It reports the count of bytes that it used, and thus the caller can
find the frame of the rest.

**Typed build functions** cover the common requests:

- `protocore_lsv2_build_login` / `protocore_lsv2_build_logout`: the `A_LG` / `A_LO` access to a privilege
  group. The groups are `INSPECT` / `FILE` / `DNC` / `MONITOR` / `DIAGNOSTICS` / `PLCDEBUG`, with an
  optional password.
- `protocore_lsv2_build_filename`: the file commands, each with a file name that ends in a null byte.
  They are `R_FL` load, `C_FL` send, `C_FD` remove, `C_DC` change directory, and `C_DM` / `C_DD` make or
  remove a directory.
- `protocore_lsv2_build_run_info`: `R_RI` with a 2-byte big-endian selector of the run information. It
  selects the execution state, the selected program, the `override` values or the program state.

**Response readers** read the mnemonic of the reply. `protocore_lsv2_is_ok` tests for `T_OK`, and
`protocore_lsv2_is_error` tests for the `T_ER` / `T_BD` errors. `protocore_lsv2_error` gives their
two-byte error class and error code, and `protocore_lsv2_is` tests for each `S_*` data reply.

A check against the pyLSV2 reference (`drunsinn/pyLSV2`) gives the same bytes for the telegram frames and
the mnemonic set. It also gives the same payload layouts for the login, the file name and the run
information. It is a pure codec,
with the host test `native_lsv2` (12 cases). The serial or TCP link to the control belongs to the
application. See `src/services/machine_tool/lsv2/lsv2.h`.

## LwM2M

`PROTOCORE_ENABLE_LWM2M`

The OMA LwM2M TLV codec. Default off. `services/iot/lwm2m` is a writer and a cursor reader with no heap,
for the LwM2M resource encoding `application/vnd.oma.lwm2m+tlv`. That encoding goes over the CoAP service
of this library, for device management.

`protocore_lwm2m_tlv_write` writes an entry. Typed helper functions sit on it:
`protocore_lwm2m_tlv_write_int` (the shortest form), `protocore_lwm2m_tlv_write_bool`,
`protocore_lwm2m_tlv_write_string` and `protocore_lwm2m_tlv_write_float`. `protocore_lwm2m_tlv_read` and
`protocore_lwm2m_tlv_value_int` read them back.

It covers 8-bit and 16-bit identifiers, and inline, 8-bit, 16-bit and 24-bit lengths. It covers the
Object Instance, Resource, Multiple Resource and Resource Instance kinds. A check against the LwM2M
specification verifies the layout of the type byte.

It is pure, and a host test covers it. The registration interface and the standard object model are
layers on top of it. See `src/services/iot/lwm2m/lwm2m_tlv/lwm2m_tlv.h`.

## M-Bus

`PROTOCORE_ENABLE_MBUS`

The frame codec for wired M-Bus (Meter-Bus, EN 13757). Default off. `services/fieldbus/mbus` builds and
reads the M-Bus link layer frames of utility meters (water / gas / heat / electricity), with no heap.

- `protocore_mbus_build_ack`: the single character 0xE5.
- `protocore_mbus_build_short`: `10 C A CS 16`.
- `protocore_mbus_build_long`: `68 L L 68 C A CI ... CS 16`. Short forms sit on it:
  `protocore_mbus_build_snd_nke`, `protocore_mbus_build_req_ud2` and `protocore_mbus_build_req_ud1`.
  REQ_UD1 asks for the class 1 alarm data, and REQ_UD2 asks for the routine class 2 data.
- `protocore_mbus_parse`: it checks the start and stop bytes, the length that the frame sends twice, and
  the 8-bit sum checksum.

`protocore_mbus_parse_var_header` reads the 12-byte fixed header at the start of a variable data response
(CI 0x72) into an `MbusVarHeader`. That holds the serial number of the meter (from the 4-byte BCD), and
the 3-letter manufacturer code (from the 2-byte FLAG value). It also holds the version, the medium or
device type (with the named `MBUS_MEDIUM_*` codes), and the access number, status and signature. Thus an
application can identify the meter before it reads its records.

`protocore_mbus_record_next` walks the EN 13757-3 variable data records that come after the header. It
passes over the DIFE / VIFE extension chains, and gets the data length from the DIF code, with the LVAR
variable form. Then the value of each record becomes a number and a unit:

- `protocore_mbus_record_value_int` reads the integer code (little-endian, with sign extension) and the
  BCD code (with the 0xF nibble for a negative sign) into an `int64`.
- `protocore_mbus_record_value_real` reads the 32 bits of the REAL32 code.
- `protocore_mbus_vif_decode` maps a VIF byte to its physical unit (Wh / J / m³ / kg / W / m³·h⁻¹ / °C / K /
  bar), and to the base 10 exponent to apply.

Thus an application gets 12345 × 10⁻³ m³. A check against EN 13757-2 verifies the frame formats and the
checksum. A check against worked examples verifies the decode of the value and of the VIF. It is pure, and
a host test covers it.

Connect to the powered two-wire bus over a UART, through an M-Bus level converter (a master on a TSS721).
Thus the meter values can go to Wi-Fi. See `src/services/fieldbus/mbus/mbus.h`.

## MDNS

`PROTOCORE_ENABLE_MDNS`

The mDNS / DNS-SD responder (`name.local` + `_http._tcp`), in `network_drivers/application/mdns_service`. It gives
the A, SRV, TXT and PTR records of the device to the multicast group. A simple resolver sends its query from a
port other than 5353. It gets a conventional unicast answer, with its query ID and its question (RFC 6762 sec
6.7). The host test is `native_mdns_service`.

## MELSEC

`PROTOCORE_ENABLE_MELSEC`

The codec of the Mitsubishi MELSEC MC protocol (binary 3E frame). Default off. `services/fieldbus/melsec`
builds and reads the binary 3E frames, which are compatible with QnA, for MELSEC PLCs over TCP/UDP.

`protocore_melsec_build_read` makes a batch read request in word units. Its fields are little-endian: the
request subheader 0x5000, the command 0x0401 and a device code (D 0xA8 / M 0x90 / X / Y / R / ...). Then a
24-bit head device number and a point count follow.

`protocore_melsec_build_write` makes the matching batch write (command 0x1401). It has the same device,
head and point parameters, and then the data words to write. Each point has two little-endian bytes, and
the request length field includes them.

`protocore_melsec_parse_response` checks the 0xD000 response, and reports the end code (0x0000 = success)
and the read data. A check against an MC implementation from a third party verifies the frame layout and
the device codes. It is pure, and a host test covers it.

It completes the PLC read set for the major vendors, beside FINS / Host Link (Omron), DF1 (Allen-Bradley)
and S7comm (Siemens). See `src/services/fieldbus/melsec/melsec.h`.

## MessagePack

`PROTOCORE_ENABLE_MSGPACK`

A MessagePack encoder and decoder with no heap, for compact binary payloads. Default off. When set,
`network_drivers/presentation/codec/msgpack/msgpack.h` gives a writer. It writes integers, strings, byte
strings, arrays, maps, boolean values, nil and float32 values into a buffer that the caller gives.

It also gives a cursor decoder over a buffer of the caller (`MsgPack.peek` / `MsgPack.get_*`). The strings
are views, and not copies. It is the MessagePack counterpart of the CBOR and JSON reader and writer code. It
is pure, with no heap, and a host test checks it against each encoding of the specification, in both
directions.

## Metrics

`PROTOCORE_ENABLE_METRICS`

The Prometheus `/metrics` endpoint (text exposition format 0.0.4). Default off, and it needs STATS for the
counters under it. When set, `PC::metrics()` sends the run time statistics as Prometheus metrics:
`protocore_uptime_seconds`, `protocore_http_requests_total`, `protocore_http_responses_total{class=...}`,
`protocore_active_connections`, `protocore_free_heap_bytes`, and more. A Prometheus server can scrape the
device.

## Middleware

A `use()` pipeline of steps that you can put together, with a rate limiter on a fixed window. Always on.

## MMS

`PROTOCORE_ENABLE_MMS`

An optional IEC 61850 MMS PDU codec. When set, `services/energy/mms` builds and reads the confirmed Read request and response PDUs of MMS (ISO 9506). They have BER encoding, and they are the ACSI client and server core of IEC 61850. `protocore_mms_read_request` builds a Read of a named Data Object, and `protocore_mms_read_response` builds the data reply.

They go over ISO-on-TCP on port 102: TPKT, and COTP through `services/fieldbus/cotp`. It is a pure BER codec. Default off.

## MNT

`PROTOCORE_ENABLE_MNT`

The RAM file system backend of this library (`server/storage/mnt_ram`). Default off. This flag does NOT
control the mount itself. `server/storage/mnt` tells _what has a mount_. It is a backend `vtable` that you
can change: `open`/`read`/`write`/`close`/`seek`, `exists`/`size`/`remove`/`rename`, `mkdir`/`rmdir`/`stat`
and `opendir`/`readdir`.

A feature gets to it through the file system access layer (`server/storage/filesystem/filesystem.h`). Thus a feature can
use storage, and it does not need to know the medium. That registry is one pointer and a table of routes.
The build always includes it, because the access layer calls it on each operation. The access layer owns
the mount root and the resolved path, and it rejects `..`. A protocol server never builds a path of its own.

This flag builds a backend to put behind it: a RAM disk with no heap. It is a fixed BSS pool, which is
deterministic and the same as on the host. It is for temporary files and for tests, and it lets the file
transfer servers run under a native test.

The other backend of this library is the Arduino FS backend (the board layer, `src/ports/esp`).
It holds an Arduino `fs::FS` of an SD card, and it needs no flag here. Mount one at
the start. For the RAM disk, that is
`MntRam.backend(w); MntV.args.backend = MntRamV.backend; Mnt.mount(w);`. If there is no mount, the API
fails closed. The pool sizes are in `protocore_config.h` (PROTOCORE_MNT_RAM_FILES, \_RAM_FILE_SIZE,
\_MAX_OPEN, \_NAME_MAX).

## Modbus

`PROTOCORE_ENABLE_MODBUS`

A Modbus TCP slave and server (Modbus Application Protocol v1.1b3) on TCP/502. Default off. When set,
`listen(502, PROTO_MODBUS)` serves a fixed data model over Modbus TCP. The model has coils, discrete
inputs, holding registers and input registers, all in BSS. It covers these function codes:

- Read and write coils (FC 1/5/15).
- Read discrete inputs (FC 2).
- Read and write holding registers (FC 3/6/16).
- Read input registers (FC 4).

The codec (the MBAP frame and the PDU dispatch) is pure, and a host test covers it. The TCP transport is
for the ESP32 only. The application reads and writes the model with the access functions.
`protocore_modbus_on_write()` tells the application about each write from a client. Modbus has no
authentication and no encryption. Thus use it only on a control network that you trust.

## Modbus Master

`PROTOCORE_ENABLE_MODBUS_MASTER`

An optional Modbus master codec and register scan. Default off. `services/fieldbus/modbus/modbus_master` builds the Modbus TCP ADUs of read requests, and reads the responses (the register values or an exception). Thus an application can poll the registers of a slave, or find them by itself.

It is pure. A host test covers it in both directions against the slave codec (`protocore_modbus_process_adu`). The real send belongs to the TCP code of the application.

## Modbus Plus

`PROTOCORE_ENABLE_MBPLUS`

An optional frame codec for the Modbus Plus HDLC token bus. When set, `services/fieldbus/mbplus` builds and checks the Modbus Plus HDLC frame (`7E addr ctrl payload CRC-16/X-25 7E`). That is the frame that the peer bus of Schneider sends, with a token that goes from station to station. It also has a helper function for the token rotation, which gives the next station in the logical ring.

It uses the Modbus PDU model of this library for the data. It is a pure codec, and the 1 Mbit/s bus needs hardware. Default off.

## Modbus RTU

`PROTOCORE_ENABLE_MODBUS_RTU`

The Modbus RTU frame format (serial / RS-485). Default off, and it turns on MODBUS. It adds the RTU ADU
codec `protocore_modbus_rtu_process_adu()`. That is a `[slave addr][PDU][CRC16]` frame (CRC16-Modbus,
little-endian) around the PDU dispatch, which a host test already covers.

The code drops a frame with a bad CRC, or with a unit address that does not match. It sends no reply, as the specification says. It processes a broadcast (address 0), and sends no reply. It is pure, and a host test covers it.

Give it the frames from a UART/RS-485 driver. The serial transport belongs to the application, and an idle time of 3.5 characters between frames separates them. See `src/services/fieldbus/modbus/modbus/modbus.h`.

## MPR121

`PROTOCORE_ENABLE_MPR121`

The NXP MPR121 capacitive touch controller with 12 channels (I2C). Default off.
`server/peripherals/mpr121` reads the touch status word. `protocore_mpr121_touched` takes the 12 electrode
bits out of the 16-bit status. That status also carries the proximity electrode at bit 12, and the over
current flag at bit 15.

`protocore_mpr121_word10` reads the 10-bit filtered data and the baseline data of each electrode.
`protocore_mpr121_build_init` builds the whole register start sequence as `(register, value)` byte pairs.
That is a soft reset, and the default rise, fall and touch filter values of NXP AN3944. It also has the
touch and release threshold of each electrode, CONFIG1/2, and the electrode configuration register. That
last register starts the chip, with baseline tracking.

The decode and the build of the start sequence are pure, with the host test `native_mpr121`. Only the
register read and write touch I2C. It is a breakout board of low cost, for a touch button or a slider. The
example Mpr121 writes the pad that you touch to the serial port. See `src/server/peripherals/mpr121/mpr121.h`.

## MQTT

`PROTOCORE_ENABLE_MQTT`

An MQTT 3.1.1 client for publish and subscribe, over TCP or TLS. Default off. When set,
`src/services/iot/mqtt/mqtt/mqtt.h` gives a persistent outbound client. It connects to a broker.

It sends a PUBLISH (QoS 0/1/2), and it does a SUBSCRIBE to topics. It gets the messages that come in through a callback, and it sends a keep-alive ping at an interval. This is the most common IoT message pattern, for a telemetry push and for remote commands.

Nothing blocks. `protocore_mqtt_connect()` returns at once, when the connect starts.
`protocore_mqtt_loop()` moves the link one step at a time (the transport, then
CONNACK), against `PROTOCORE_MQTT_CONNECT_MS`. Thus the caller does a poll of `protocore_mqtt_connected()`.

Each packet goes into a send queue, and `protocore_mqtt_loop()` moves the bytes. The host tests cover the packet
codec, and a full session over the host network stack. With `MqttV.server.use_tls`, the session runs over TLS
(`mqtts://`). That needs `PROTOCORE_ENABLE_TLS_CLIENT` and a broker that you trust (see
[TLS Client](#tls-client)). Without them, the client refuses the connect and sends no password.

It supports the full QoS 0/1/2 and the Last Will. The client holds each QoS 1 and QoS 2 packet until its
acknowledgement. It sends a copy with DUP after `PROTOCORE_MQTT_RETRANSMIT_MS`. It also sends the copies again on
the next connection, when the session is not a clean one. For QoS 2 on the inbound side, it removes each duplicate by
the packet id.

`protocore_mqtt_disconnect()` sends the queue and the DISCONNECT first, then it closes the
connection. Thus the broker does not publish the Last Will.

## MQTT SN

`PROTOCORE_ENABLE_MQTT_SN`

The MQTT-SN v1.2 wire codec. Default off. `services/iot/mqtt/mqtt_sn` is a codec with no heap for MQTT for
Sensor Networks. That is the form of MQTT for UDP and other links that are not TCP, which have limits and
can lose packets. It uses numeric topic IDs in place of strings, and it has gateway discovery and
keep-alive for a client in sleep mode.

It has build functions for CONNECT / REGISTER / PUBLISH / SUBSCRIBE (by name or by a predefined id) /
PINGREQ / DISCONNECT / SEARCHGW. `protocore_mqttsn_parse_header()` reads the 1-byte and 3-byte Length
forms, and the big-endian fields. Typed parse functions cover CONNACK / REGACK / PUBACK / SUBACK / PUBLISH /
REGISTER. The helper function `protocore_mqttsn_make_flags()` sets DUP / QoS / retain / will / clean /
TopicIdType.

A check against the specification and the Eclipse Paho reference verifies the wire bytes. It is pure, and
a host test covers it. The datagram send (`Udp.client->sendto`), the registry of topic IDs, and the sleep
and retransmission state belong to the application. See `src/services/iot/mqtt/mqtt_sn/mqtt_sn.h`.

## MTConnect

`PROTOCORE_ENABLE_MTCONNECT`

An optional codec for the responses of an MTConnect agent. When set, `services/machine_tool/mtconnect`
builds the MTConnectStreams (current/sample) and MTConnectError XML response documents (ANSI/MTC1.4) into
a buffer of the caller. A document has a header with `instanceId` and `nextSequence`, and then the
Samples, Events and Condition observations of each DataItem. Thus the web server is an MTConnect agent
over the HTTP stack of this library. It is a pure text format, and the code escapes the values for XML.
Default off.

## Multipart

`PROTOCORE_ENABLE_MULTIPART`

The parser of a `multipart/form-data` body.

## NATS

`PROTOCORE_ENABLE_NATS`

The NATS client protocol codec, for the text protocol of NATS publish and subscribe. Default off.
`services/iot/nats` lets a device be a NATS client over the outbound client transport.

It has build functions for these commands:

- `CONNECT`.
- `PUB`, with an optional `reply-to` subject.
- `HPUB`, a publish of NATS 2.2+ that carries a header block.
- `SUB`, with an optional queue group.
- `UNSUB`, `PING` and `PONG`.

`protocore_nats_parse` reads an inbound `MSG` / `HMSG` / `INFO` / `PING` / `PONG` / `+OK` / `-ERR`. A MSG
gives the subject, the sid, the `reply-to` subject and the payload. An HMSG also gives its header block, through
the two length fields.

The protocol works line by line (CRLF), and a space separates the fields. Only PUB / HPUB / MSG / HMSG
carry a payload. It is pure, and a host test covers it. The connection state and the subscribe state belong to
the application. See `src/services/iot/nats/nats.h`.

## NEMA TS2

`PROTOCORE_ENABLE_NEMA_TS2`

An optional SDLC frame codec for the NEMA TS 2 traffic cabinet. When set, `services/transportation/nema_ts2`
builds and checks the TS 2 SDLC bus frames (`[address][control][frame-type] [data][CRC-16/X-25]`). These
frames connect a traffic signal controller to the MMU, the BIUs and each detector rack. It is a pure
codec, and the synchronous serial PHY and the BIU time sequence need hardware. Default off.

## Network Adaptation

`PROTOCORE_ENABLE_NETADAPT`

Optional decisions that adapt the network settings. When set, `server/net/netadapt` gives two pure decisions. `protocore_netadapt_window()` sets the size of the TCP receive window from the free heap. The window is larger when there is much RAM, and smaller when there is little.

`protocore_netadapt_dhcp_fallback()` decides when to stop DHCP and use a static IP. The application applies the
results (the TCP window and the `netif` configuration). Default off.

## NMEA 0183

`PROTOCORE_ENABLE_NMEA0183`

The NMEA 0183 sentence codec. Default off. `services/timing_position/nmea0183` is a codec with no heap for
the marine and GPS ASCII protocol, with sentences such as `$GPGGA,123519,4807.038,N,...*47`.

- `protocore_nmea0183_build` writes a sentence. It adds the `$`, the XOR checksum and CR/LF.
- `protocore_nmea0183_checksum` calculates the XOR check.
- `protocore_nmea0183_parse` checks the `*HH` checksum, and splits the fields that commas separate. It
  gets the talker id and the sentence type from the address field.
- `protocore_nmea0183_field_fixed` / `protocore_nmea0183_field_int` read the field values. A decimal number
  becomes a whole count, for example of thousandths. Thus each digit stays.

Typed decode functions put a sentence, after the parse, into a position structure:

- `protocore_nmea0183_parse_gga`: the fix data. That is the time, the latitude and longitude (signed
  counts of 1e-7 degrees), the fix quality, the satellite count, the HDOP and the MSL
  altitude.
- `protocore_nmea0183_parse_rmc`: the recommended minimum. That is the A/V validity, the time and date,
  the position, the speed over ground in knots, and the course.
- `protocore_nmea0183_parse_gsv`: the GSV of variable length (satellites in view). That is the header
  with the sentence count, the index and the total in view. Then up to four records follow, one for each
  satellite: the PRN, the elevation, the azimuth, and the SNR with a valid flag. A blank field sets that
  flag to zero. That is a satellite in view that the receiver does not track.
- `protocore_nmea0183_parse_zda`: the ZDA (time and date). That is the UTC time, the calendar day and
  month, and the full year with four digits, which RMC does not have. It also has the optional hours and minutes
  of the local zone offset, which read back as 0 when the receiver leaves them blank. Thus ZDA is the
  sentence to read for the time of the wall clock.
- `protocore_nmea0183_parse_vtg`: the VTG (track made good and ground speed). That is the course over
  ground in true and magnetic degrees, and the speed over ground in knots and in km/h. It also has the
  optional mode indicator of NMEA 2.3+, which reads back as `\0` on an older receiver. It is the sentence
  for heading and speed.
- `protocore_nmea0183_parse_gsa`: the GSA (DOP and active satellites). That is the manual or automatic selection mode,
  the 2D/3D fix type, and the list of satellite PRNs that the solution uses. The code passes over blank fields. It also
  has all three dilution of precision values (PDOP / HDOP / VDOP). It gives the geometry of the fix, and GSV gives the
  satellites in view.
- `protocore_nmea0183_parse_mwv`: the MWV (wind speed and angle). That is the wind angle, the relative or
  true reference, and the A/V status. It also has the wind speed, with its units (km/h / m/s / knots). It is the
  standard sentence of a wind instrument, and the ASCII counterpart of the NMEA 2000 wind PGN.
- `protocore_nmea0183_parse_dpt`: the DPT (depth of water). That is the depth from the transducer, and the
  transducer offset. The offset is positive to the waterline and negative to the keel. Thus the
  application can report the depth below the surface or below the keel. It also has the optional field of
  the maximum range scale. It is the ASCII counterpart of the NMEA 2000 water depth PGN.
- `protocore_nmea0183_parse_hdg`: the HDG (heading, deviation and variation). That is the magnetic sensor
  heading, the deviation and the variation. Each becomes a signed value, with East positive and West
  negative. Thus the true heading = heading + deviation + variation. It is the compass sentence, and it is
  different from the GPS course over ground of VTG.
- `protocore_nmea0183_parse_gll`: the GLL (geographic position, latitude and longitude). That is the
  position in signed counts of 1e-7 degrees, the UTC time and the A/V validity. It also has the optional FAA mode
  indicator of NMEA 2.3+, which reads back as `\0` on an older receiver. It is the minimum position
  report. GGA adds the fix quality, and RMC adds the velocity.
- `protocore_nmea0183_parse_vhw`: the VHW (water speed and heading). That is the heading of the vessel
  in true and magnetic degrees, and its speed through the water in knots and in km/h. It is the sentence
  of the log or paddle wheel, and it is different from the GPS speed over ground of VTG. The difference
  between the two is the current and the leeway.
- `protocore_nmea0183_parse_vlw`: the VLW (distance through the water). That is the total distance and
  the trip distance since the last reset, in nautical miles. It is the marine distance log, and the
  counterpart of the VHW speed.

A check against the NMEA 0183 standard verifies the sentence frame and the checksum. The standard GGA
example gives the checksum 0x47. A check against the textbook example of 48.1173 N / 11.5167 E verifies
the GGA/RMC decode functions. It is pure, and a host test covers it.

GPS and marine receivers are UART breakout boards of low cost. Thus this is a plain HardwareSerial link.
The position, wind and depth data can then go to Wi-Fi. See
`src/services/timing_position/nmea0183/nmea0183.h`.

## NMEA 2000

`PROTOCORE_ENABLE_NMEA2000`

The NMEA 2000 codec. Default off, and it turns on J1939, because NMEA 2000 is J1939 at the transport
layer. `services/timing_position/nmea2000` is a codec with no heap for the marine instrument network over
CAN. It uses the J1939 codec of the 29-bit identifier, and it adds the Fast Packet transport of NMEA.

- `protocore_n2k_fastpacket_num_frames` gives the frame count of a transfer.
- `protocore_n2k_fastpacket_build_frame` makes frame N of a message of 9..223 bytes. Each frame starts
  with a control byte, which holds the sequence counter and the frame counter. The first frame carries the
  total length and 6 data bytes, and each frame after it carries 7.
- `protocore_n2k_fastpacket_feed` puts a sequence together. It matches the source, the PGN and the
  sequence counter. It rejects frames out of order, and ignores the frames of other sequences that come
  between them.
- `protocore_n2k_build_single` makes a message of a single frame.

Typed decode functions take the common PGNs into engineering units. Each sets a validity flag to zero for a
raw value that means "not available". That raw value is 0x7FFFFFFF for the signed position and pressure,
and 0x7F for the signed tilt and trim. It is all ones for a course, speed, engine, wind, depth or heading
field.

- `protocore_n2k_decode_position_rapid`: PGN 129025. The latitude and longitude, as signed counts
  of 1e-7 degree.
- `protocore_n2k_decode_cog_sog_rapid`: PGN 129026. The course over ground at 0.0001 radian, the speed over
  ground at 0.01 m/s, and the true or magnetic course reference.
- `protocore_n2k_decode_engine_rapid`: PGN 127488. The engine instance, the engine speed at 0.25 rpm/bit,
  the boost pressure at 100 Pa/bit, and the signed tilt and trim percent.
- `protocore_n2k_decode_engine_dynamic`: PGN 127489, the Fast Packet record of the engine monitor. The
  code reads it from the body after the reassembly. It holds the oil pressure and temperature, the coolant
  temperature and pressure, the alternator voltage and the fuel rate. It also holds the total engine
  hours, the fuel pressure, the two discrete status bit fields, and the signed engine load and torque
  percent.
- `protocore_n2k_decode_wind_data`: PGN 130306. The wind speed at 0.01 m/s, the angle at 0.0001 radian, and
  the reference.
- `protocore_n2k_decode_water_depth`: PGN 128267. The depth below the transducer at 0.01 m, and the
  transducer offset at 0.001 m.
- `protocore_n2k_decode_vessel_heading`: PGN 127250. The heading, deviation and variation at 0.0001 radian,
  and the true or magnetic reference.
- `protocore_n2k_decode_rudder`: PGN 127245. The rudder instance, the direction order, the angle that the
  order gives and the actual position, at 0.0001 radian/bit.
- `protocore_n2k_decode_attitude`: PGN 127257. The yaw, pitch and roll of the vessel, each signed at
  0.0001 radian/bit.
- `protocore_n2k_decode_speed`: PGN 128259. The speed through the water and over the ground at 0.01 m/s,
  and the sensor type of the water speed.
- `protocore_n2k_decode_temperature`: PGN 130312. The instance, the source, and the actual and set
  temperatures. The wire carries them in kelvin at 0.01 K/bit, and the API gives them in degrees Celsius.
- `protocore_n2k_decode_battery_status`: PGN 127508. The instance of a battery bank, the voltage at
  0.01 V/bit, and the signed current at 0.1 A/bit. It also has the temperature, which the wire carries in
  kelvin and the API gives in degrees Celsius.
- `protocore_n2k_decode_fluid_level`: PGN 127505. The instance and fluid type of a tank, in one byte. The
  fill level as a percentage at 0.004 %/bit, and the total capacity in liter at 0.1 L/bit.
- `protocore_n2k_decode_actual_pressure`: PGN 130314. The instance of a measured pressure, and its source
  (atmospheric / water / oil / fuel / ...). The value is in pascal at 0.1 Pa/bit, and signed.

A check against the NMEA 2000 / J1939 layout verifies the Fast Packet frames. A check against worked
examples verifies the PGN decode functions. It is pure, and a host test covers it. Drive it from the TWAI
peripheral of the ESP32, or from an MCP2515 over SPI. Thus an NMEA 2000 backbone (the GPS, wind, depth and
engine PGNs) can connect to Wi-Fi. See `src/services/timing_position/nmea2000/nmea2000.h`.

## nRF24

`PROTOCORE_ENABLE_NRF24`

An optional nRF24L01+ radio driver (a gateway plugin of v5). Default off. `services/radio/nrf24` is a
driver for the Nordic nRF24L01+ 2.4 GHz module. That module gives sensor links of low cost, from one point
to many points, and this driver connects them to the web stack.

The SX127x uses plain register reads and writes. The nRF24 uses an SPI command protocol: each transaction
is a command byte and data, and the STATUS register comes out first. It also needs a separate CE pin.
Thus the driver runs over an `nrf_bus`, which carries a full duplex SPI transfer and a callback that sets
CE. That bus is the only code for a specific board.

`protocore_nrf24_init` verifies the chip, with a register read back. It sets the channel, the data rate,
the power, the 5-byte address and the static payload width. The other calls are
`protocore_nrf24_send` (with zero bytes to the width), `protocore_nrf24_tx_done`,
`protocore_nrf24_set_rx` and `protocore_nrf24_recv` (which reports the pipe that received the frame).

The hardware of the chip uses pipe addresses, and thus the pipe number is the source of a received frame. There is no codec in the payload. Send it to the network side with `protocore_gateway_uplink(port, pipe, ...)`. A host test checks the command protocol against a mock chip.

That chip has a register file, a payload buffer, and STATUS bits that a write of 1 sets to zero. The RF link itself needs the module. The example Nrf24Gateway drives a real module over SPI. See `src/services/radio/nrf24/nrf24.h`.

## NTCIP

`PROTOCORE_ENABLE_NTCIP`

Optional object identifiers for NTCIP transportation devices. When set, `services/transportation/ntcip` gives the object OID definitions of NTCIP (National Transportation Communications for ITS Protocol) for the common device classes. These are NTCIP 1202 (the actuated signal controller: phases, time values and live states) and 1203 (the dynamic message sign). It also gives an OID build function.

An application gives them access through the SNMP agent of this library (`services/net/snmp`). It is pure OID data. Default off.

## NTP

`PROTOCORE_ENABLE_NTP`

The time of the wall clock from SNTP, through the SNTP client of ESP-IDF.

## NTP Server

`PROTOCORE_ENABLE_NTP_SERVER`

An NTP/SNTP time server (the server mode of RFC 5905 / RFC 4330) on UDP/123. Default off.
`network_drivers/application/ntp_server` makes the device into a local time source. It answers the NTP
requests of clients from its own clock. Thus a LAN that is offline, or that has an air gap, can hold the
time of its devices the same. It does not need the public pool.

The build of the 48-byte response (`protocore_ntp_server_build_response`) is pure. It sends back the
protocol version of the request. It copies the transmit time of the client into the origin field, and thus
the client can calculate the delay of the round trip. It writes the reference, receive and transmit
times. A host test checks it against the wire format.

`protocore_ntp_server_begin(stratum, refid)` binds the port through the UDP service of the transport. It
gets the time from `protocore_time_now()` (seconds), and a fraction of a second from `protocore_millis()`.

While the device has no time, it sends nothing. It does not serve a wrong clock. Use it with a GPS receiver, which the NMEA 0183 codec reads into a stratum 1 time source. Add a fallback to an upstream NTP server.

That gives a time server that you control, and that works offline. Example: NtpServer. See `src/network_drivers/application/ntp_server/ntp_server.h`.

## NTRIP Caster

`PROTOCORE_ENABLE_NTRIP_CASTER`

An optional GNSS RTK base station and NTRIP caster (`services/timing_position/gnss`). Default off, and it
turns on `PROTOCORE_ENABLE_NMEA0183`. It makes the device into a source of differential GNSS corrections.
It does a survey of a fixed antenna position, and it serves RTCM 3.x corrections to each rover over the
network, with the NTRIP protocol. A rover applies the corrections for RTK / DGPS accuracy, and it gets
more than the ~2.5 m of a bare receiver.

It has three pure core parts with no heap, which host tests cover, and a ProtoConn listener.

1. **The RTCM3 codec** (`services/timing_position/gnss/rtcm3`). It covers the transport frame: the 0xD3
   preamble, 6 reserved bits and a 10-bit length, the payload and the 24-bit CRC-24Q. It covers bit I/O
   with the MSB first. It covers the Stationary Antenna Reference Point messages 1005 (with no height) and
   1006 (with the antenna height). These messages give the ECEF position of the base from its survey.
   That position is 38-bit signed coordinates at a resolution of 0.0001 m. A check against pyrtcm gives the same bytes.
2. **The survey core** (`services/timing_position/gnss/gnss_survey`). It has the exact WGS84
   transform from geodetic coordinates to ECEF and back. A check against pyproj gives the same values.
   It has a position average with a shifted origin and a 3-D accuracy estimate. A gate stops the survey at
   a minimum count of observations and an accuracy limit. It also takes a GGA fix in, where the
   ellipsoidal height = MSL + geoid separation.
3. **The NTRIP caster protocol** (`services/timing_position/gnss/ntrip_caster`). It reads the
   request of a rover: the mountpoint, the NTRIP 1.0 / 2.0 version and an optional HTTP Basic auth. It
   gives the stream accept, error and 401 responses, and the RTCM source table (STR records and
   ENDSOURCETABLE).

The `ProtoConn::PROTO_NTRIP_CASTER` listener (`services/timing_position/gnss/ntrip_caster_listener`) answers each rover.
It sends the RTCM corrections to each subscriber. You publish it as you publish the TCP forward: `server.listen(2101,
ProtoConn::PROTO_NTRIP_CASTER)`, then `protocore_ntrip_caster_add_mount()` / `protocore_ntrip_caster_broadcast()`.

The example NtripCaster runs a base (survey and caster) and a rover on two boards. The rover is an NTRIP
client that checks the CRC and reads the 1005.

The RTCM3 _observation_ messages are the MSM sets 1074/1077/1084/.... With them, a rover can fix the
carrier phase ambiguities for RTK at the centimeter level. To make them, the code needs a receiver that
gives raw measurements (u-blox RXM-RAWX: the F9P / M8T class). A module with no raw data (NEO-6/7, GT-U7)
can still do the survey, and serve the reference point and the source table. See
`src/services/timing_position/gnss/ntrip_caster_listener/ntrip_caster_listener.h`.

## NTS

`PROTOCORE_ENABLE_NTS`

An optional wire codec for Network Time Security (NTS, RFC 8915). When set, `network_drivers/application/nts` gives the NTS-KE record codec. It builds and reads the TLV records: the next protocol, the AEAD, the cookies, and the server and port. It also gives the frame format of the NTS NTP extension fields (Unique Identifier, Cookie, Authenticator).

It is a pure frame codec. The AES-SIV-CMAC-256 AEAD and the key derivation from the TLS exporter are the crypto integration on top. Default off.

## OAuth2

`PROTOCORE_ENABLE_OAUTH2`

An OAuth2 client for the token endpoint. Default off. `services/security/oauth2` gets tokens, and it is the
counterpart of the OIDC ID token check. It builds the form body, with percent encoding, for the
`authorization_code` and `refresh_token` grant types (RFC 6749).

It supports a confidential client (`client_secret`), or a public client with PKCE (`code_verifier`,
RFC 7636). It reads the JSON token response, through the JSON reader with no heap. The build and parse
core is pure, and a host test covers it. The POST to the token endpoint uses the HTTP(S) client, and thus
it needs HTTP_CLIENT. It uses no heap and no stdlib.

## Observability

`PROTOCORE_ENABLE_OBSERVABILITY`

Observability of the transport layer: a hook for connection events, and counters. Default off. When it is off,
it has zero cost, and the notification points compile to nothing.

When set, the transport (L4) calls a callback of the application on each transition of a connection state:
`Tcp.conn->on_event(slot, old_state, new_state, reason)`. It also holds counters with no lock. They count
accepts, closes by reason, idle timeouts, RX flow control events, and events that waited in the queue and
dropped. A gauge gives the live CONN_CLOSING count. `Tcp.conn->counters_get()` reads them.

It is the only trace of state transitions that the L4/L5 core gives. Use it with STATS for the metrics of
each request.

## OCIT

`PROTOCORE_ENABLE_OCIT`

An optional message codec for OCIT-Outstations. When set, `services/transportation/ocit` builds and reads the OCIT object messages (`[msg-type][object-type][instance][data-type][value]`). OCIT is the road traffic control standard of DE/AT/CH. The messages go between the central traffic computers and the field controllers and detectors.

They carry typed values (`bool` / `byte` / `u16` / `u32` / `octets`). It is a pure codec, and the transport of this library is the OCIT transport. Default off.

## OIDC

`PROTOCORE_ENABLE_OIDC`

The check of an OpenID Connect ID token, with RS256. Default off. `services/security/oidc` verifies an OIDC ID token (JWT) as the party that relies on it (the RP of OIDC). It requires the alg RS256, and it selects the issuer key by `kid` from a JWKS.

It verifies the RSASSA-PKCS1-v1.5 SHA-256 signature. The RSA math is real `modexp` through `ssh_rsa`, and the RSA block of the ESP32 makes it faster. It checks `iss` / `aud` / `exp` / `nbf`, and it gets `sub` / `email`.

It is pure, and a host test covers it. The caller gets the JWKS over HTTPS and holds it in a cache, away
from the hot path of the request. It gives the JSON to the check. It uses the SSH RSA primitive, and
not the HS256 JWT module (`services/security/jwt`). Thus the two do not depend on each other.

## OPC-UA

`PROTOCORE_ENABLE_OPCUA`

The OPC UA Binary server. Default off. `services/opcua` gives an OPC UA (IEC 62541) Binary server.
It has these parts:

- The codec of the little-endian built-in types. It includes NodeId / ExtensionObject / DateTime /
  Variant / DataValue / ReferenceDescription.
- The UA-TCP (UACP) message frame format.
- The Hello/Acknowledge handshake. It has an `ERR` message at the transport level
  (`protocore_opcua_build_error`), which the server can send before it closes. That occurs when a Hello is
  malformed, or when a buffer size is not acceptable. The message carries an OPC UA StatusCode and a
  reason string.
- The SecureChannel (OpenSecureChannel, SecurityPolicy None) and the Session (CreateSession +
  ActivateSession).
- GetEndpoints, and the Read, Write and Browse services. Registered resolver functions map a NodeId to a
  value, accept a written value, or list the child references.
- CloseSession and CloseSecureChannel, and a ServiceFault for the services that it does not support.

It serves on TCP through PROTO_OPCUA (`listen(4840, PROTO_OPCUA)`). The MSG frame format follows the
specification exactly, with the SecureChannelId. Thus standard clients can connect to it. A test with
python `asyncua` verified this: connect, browse, read, and a write with a read back. All parts are pure,
and host tests cover them. It uses no heap and no stdlib.

## OPC-UA Client

`PROTOCORE_ENABLE_OPCUA_CLIENT`

The OPC UA Binary client. Default off, and it needs OPC-UA, because it shares the codec.
`services/opcua/opcua_client` builds the requests of the client side: Hello, OpenSecureChannel,
CreateSession, ActivateSession, Read, Browse, CloseSession and CloseSecureChannel. It reads the responses of
the server, through the `opcua.h` codec. It works with each transport, and the application gives the
outbound socket (for example an Arduino `WiFiClient`). It uses no heap and no stdlib.

## umati (OPC UA for Machine Tools)

`PROTOCORE_ENABLE_UMATI`

The umati / OPC UA for Machine Tools information model (OPC 40501-1). Default off, and it needs OPC-UA.
`services/opcua/models/umati` gives a fixed MachineTool node tree. The tree has Identification,
`Monitoring` (MachineTool / Channel / Spindle / Axis_X..Z), Production and Notification. The OPC UA Browse
and Read resolver functions serve it.

The values come from a `UmatiMachineTool` structure that the caller owns, and that you update on each
loop. The BrowseNames follow OPC 40501-1 exactly (namespace `http://opcfoundation.org/UA/MachineTool/`).
It is a model of monitor values that you can only read. Each umati or OPC UA client can browse it, and read
it by BrowseName. It uses no heap and no stdlib.

## OPC UA Robotics (MotionDevice)

`PROTOCORE_ENABLE_ROBOTICS`

The OPC UA for Robotics information model (OPC 40010-1). Default off, and it needs OPC-UA.
`services/opcua/models/robotics` gives a fixed MotionDeviceSystem node tree:

- MotionDevices (MotionDevice / ParameterSet / Axes, with a count that you set).
- Controllers (Controller / Software).
- SafetyStates (SafetyState / ParameterSet).

The OPC UA Browse and Read resolver functions serve it. The values come from a
`RoboticsMotionDeviceSystem` structure that the caller owns, and that you update on each loop. You set the
axis count (`PROTOCORE_ROBOTICS_AXES`, default 6). Each bound axis becomes an `Axis_k` object with
ActualPosition / ActualSpeed / ActualAcceleration / MotionProfile.

The BrowseNames follow OPC 40010-1 exactly (namespace `http://opcfoundation.org/UA/Robotics/`). It is a
model of monitor values that you can only read. Each OPC UA client can browse it, and read it by
BrowseName. It is the counterpart of umati for robots. It uses no heap and no stdlib.

## EUROMAP 77 (OPC UA for injection moulding)

`PROTOCORE_ENABLE_EUROMAP77`

The EUROMAP 77 / OPC 40077 IMM_MES_Interface information model. That is OPC UA between an injection
mold machine (IMM) and an MES, with the `enum` values of EUROMAP 83 / OPC 40083. Default off, and it needs
OPC-UA. `services/opcua/models/euromap77` gives a fixed IMM_MES_Interface node tree:

- MachineInformation.
- MachineStatus.
- Jobs: ActiveJob and ActiveJobValues, with the UInt64 production counters JobCycleCounter /
  \*PartsCounter / MachineCycleCounter.

The OPC UA Browse and Read resolver functions serve it. The values come from an `EmImm` structure that the
caller owns, and that you update on each loop. The BrowseNames follow the EUROMAP 77 NodeSet exactly
(namespace `http://www.euromap.org/euromap77/`). The counters are 64-bit, and thus this feature adds
Int64/UInt64 to the OPC UA Variant codec.

It is a model of monitor values that you can only read. Each OPC UA or MES client can browse it, and read it
by BrowseName. It is the counterpart of umati and robotics for the plastics industry. It uses no heap and
no stdlib.

## OpenADR

`PROTOCORE_ENABLE_OPENADR`

An optional JSON codec for OpenADR 3.0 (Automated Demand Response). When set, `services/energy/openadr` builds the JSON objects of OpenADR 3.0 into a buffer of the caller. An event is a demand response signal: the `programID`, the `eventName` and the interval payload points. A report is a value that a VEN sends back to the VTN.

They go over the HTTP client and server of this library, and OAuth2. It is a pure JSON format. Default off.

## OTA

`PROTOCORE_ENABLE_OTA`

An authenticated OTA firmware update (a POST stream to the Update API of the ESP32).

## OTA Rollback

`PROTOCORE_ENABLE_OTA_ROLLBACK`

An optional protection for an OTA rollback, which stops a soft brick. Default off. After an OTA update,
the new image starts in PENDING_VERIFY. This service marks the image as valid (`esp_ota_mark_app_valid`)
when a self-test passes. It goes back to the previous image if the self-test fails, or if the confirm window
ends with no success.

Thus a bad update corrects itself, and the device does not become a soft brick. The decision logic is
pure, and a host test covers it. The commit and the rollback use `esp_ota_ops`. It needs the app rollback
support of the bootloader (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`).

## PackML

`PROTOCORE_ENABLE_PACKML`

The PackML / OMAC state model of a packaging machine. Default off. `services/machine_tool/packml` is the
PackML state model of ISA-TR88.00.02 (ISBN 978-1-64331-224-8, "Machine and Unit States: An Implementation
Example of ISA-88"), with no heap. Packaging and process machines give this model. Thus a line
controller, usually over OPC UA, can command them and observe them in the same way. It has two layers.

**The pure state engine.**

- `protocore_packml_command(state, cmd)` applies a control command (`Reset` / `Start` / `Stop` / `Hold` /
  `Unhold` / `Suspend` / `Unsuspend` / `Abort` / `Clear`). It returns the state that results, across the
  model of 17 states. `Stop` and `Abort` are the transitions from almost each state to the stop and fault
  branches.
- The wait states are `Stopped` / `Idle` / `Execute` / `Held` / `Suspended` / `Complete` / `Aborted`. The
  short action states are `Starting` / `Resetting` / `Holding` / `Unholding` / `Suspending` /
  `Unsuspending` / `Completing` / `Stopping` / `Aborting` / `Clearing`.
- `protocore_packml_state_complete(state)` moves an action state to its target when its action ends
  (`Starting` -> `Execute`, `Aborting` -> `Aborted`, ...).
- `protocore_packml_execute_complete(state)` ends a production run (`Execute` -> `Completing`).
- `protocore_packml_command_valid` / `protocore_packml_is_acting` / `protocore_packml_state_name` /
  `protocore_packml_command_name` give the class and the label.

The value under the `PackMlState` `enum` is the StateCurrent wire number of ISA-TR88.00.02 (`Stopped=2`,
`Execute=6`, `Aborted=9`, `Complete=17`, ...). Thus a PackTags `Status.StateCurrent` needs no translation.

**The owned service** (`protocore_packml_svc_*`) puts the PackTags on top:

- It holds the current state and the unit mode (`Producing` / `Maintenance` / `Manual`). It moves on a
  command, or when a state completes.
- It counts the `ProdProcessedCount` / `ProdDefectiveCount` production counters, only in `Execute`.
- It enforces the rule for a unit mode change. The code allows the change only in a stable state that
  does not produce.
- It gives the `MachSpeed` command value as `MachSpeedActual` while in `Execute`.
- It reports the `StateCurrentTime` / `AccTimeSinceReset` time values from the clock that you can change.

It is pure, with the host test `native_packml` (16 cases). The cases cover the full transition graph, the
command validity, the counters, the mode rules, the speed and the time values.

**Verified on ESP32-P4 hardware.** The test used the HTTP routes of the example, live. The test covered the
whole state graph, the fault branch (`Abort` -> `Aborted` -> `Clear` -> `Stopped`) and the production
counters. It also covered the rejection of an illegal command (HTTP 409, with no change of state). The
OPC UA or tag transport belongs to the application. See `src/services/machine_tool/packml/packml.h`.

## Partition Monitor

`PROTOCORE_ENABLE_PARTITION_MONITOR`

An optional endpoint that monitors the flash partition map. Default off. When set, `server/storage/partition_monitor`
reports the flash partition table of the device as JSON. The table holds the label, the kind, the type and the
`subtype`, the offset, the size, and the app partition that runs.

It is for diagnostics and for an OTA status page. The partition walk uses `esp_partition` / `esp_ota_ops`. The JSON writer and the kind classifier are pure, and a host test can cover them.

## PCA9685

`PROTOCORE_ENABLE_PCA9685`

The NXP PCA9685 PWM and servo driver with 16 channels and 12 bits (I2C). Default off.
`server/peripherals/pca9685` turns the two I2C wires of the ESP32 into sixteen hardware PWM outputs.

- `protocore_pca9685_prescale` calculates the PRESCALE register for a PWM frequency from the 25 MHz
  oscillator: `round(25e6 / (4096*freq)) - 1`, with a limit of 3..255. Thus 50 Hz gives 121.
- `protocore_pca9685_channel_reg` gives the register base of a channel (`0x06 + 4*channel`).
- `protocore_pca9685_us_to_count` changes a servo pulse width (µs) to a 12-bit OFF count at the configured
  frequency.
- `protocore_pca9685_set_pwm_bytes` puts together the 5-byte write of a channel: the 12-bit ON/OFF values,
  little-endian, with the full on and full off flag kept.

The `PRESCALE` and count math and the register encode are pure, with the host test `native_pca9685`. Only
the register writes touch I2C. It is a breakout board of low cost, for up to 16 servo motors or LEDs. The
example Pca9685 moves a servo from one end to the other. See `src/server/peripherals/pca9685/pca9685.h`.

## Per IP Throttle

`PROTOCORE_ENABLE_PER_IP_THROTTLE`

An optional throttle of the accept rate for each IP: a defense against a connection flood, with the
source IPv4 as its key. Default off, with zero cost and no change of behavior. It adds to the global accept
throttle.

The accept callback rejects a new connection after one source IPv4 address opens more than
PROTOCORE_PER_IP_THROTTLE_MAX connections in a fixed window of PROTOCORE_PER_IP_THROTTLE_WINDOW_MS. A
fixed BSS table of PROTOCORE_PER_IP_THROTTLE_SLOTS entries tracks the source addresses of the most recent
connections. When a new address arrives and the table is full, the code uses an entry whose window ended,
or the entry that started longest ago. Thus the memory has a bound, with no heap.

This puts a bound on the quick connections again and again, and the brute force attempts, of a single
host. The global
throttle cannot tell one noisy client from many, and this feature closes that gap. It does what it can,
but it is not complete. An attacker who uses many source addresses can still fill the connection pool.
Thus use it with the global throttle and the filters of the network layer.

## PMBus

`PROTOCORE_ENABLE_PMBUS`

The PMBus 1.3 power management command set over SMBus. Default off. `server/peripherals/pmbus` adds the
standard command codes, and the three numeric encoding forms that a part uses for its values:

- **LINEAR11** for most telemetry: a 5-bit signed exponent and an 11-bit signed mantissa, packed into one
  word.
- **LINEAR16** for the output voltage: a 16-bit unsigned mantissa, scaled by an exponent. The part reports
  that exponent separately, in VOUT_MODE.
- **DIRECT**: the `(Y / 10^R - b) / m` form, with coefficients from the data sheet.

`protocore_pmbus_read_linear11` and `protocore_pmbus_read_linear16` send a command code, and decode the
word of the answer. `protocore_pmbus_write_linear16` does the encode of an output voltage command against
the exponent that the part reports. `protocore_pmbus_set_page` selects one rail of a converter with more than
one rail, and a later read has a sense only after it. `protocore_pmbus_clear_faults` is the send byte
form, with no data after the command.

The values are micro units in an `int32`. A word whose exponent puts it out of that range gives
`PROTOCORE_PMBUS_INVALID`, and a DIRECT slope of zero does the same. Neither value goes past the range.

These functions read the input voltage, the output current, the temperature and the fault status of a
digital point-of-load converter. It needs PROTOCORE_ENABLE_SMBUS. The encode and decode functions are pure, with the host
test `native_pmbus`. The test also checks the byte count and the byte order of each command on the wire,
through the host bus harness. The commands use the SMBus transaction shapes. See
`src/server/peripherals/pmbus/pmbus.h`.

## PN532

`PROTOCORE_ENABLE_PN532`

The PN532 NFC frame codec (a gateway plugin of v5). Default off. `server/peripherals/pn532` is the command
frame protocol of the NXP PN532. That is the most common NFC / RFID reader, on I2C / SPI / HSU breakout
boards. A tag read or write becomes an HTTP / MQTT event.

The host and the chip send normal information frames, `00 00 FF | LEN | LCS | TFI | PData | DCS | 00`. TFI
is 0xD4 (host) or 0xD5 (chip). LCS is the length checksum, and DCS is the data checksum. There is also a
6-byte ACK frame.

`protocore_pn532_build_frame` puts a command together. The PData of each command (GetFirmwareVersion,
InListPassiveTarget, InDataExchange) belongs to the application. `protocore_pn532_parse_frame` finds and
verifies a response. It returns the length that it used, a signal for more bytes, or a signal to find the
frame start again. `protocore_pn532_is_ack` / `protocore_pn532_build_ack` cover the ACK.

It is pure, and you carry the bytes over your I2C / SPI / UART. A host test checks it against the
documented GetFirmwareVersion command and response frames, with their LCS / DCS. The example NfcGateway
reads a real PN532 over I2C, and sends each tag UID to the network side. See
`src/server/peripherals/pn532/pn532.h`.

## POWERLINK

`PROTOCORE_ENABLE_POWERLINK`

An optional codec for the basic frames of Ethernet POWERLINK (EPSG). When set, `services/fieldbus/powerlink`
builds and reads the EPL basic frames (`[messageType][dest][source][payload]`) of the isochronous cycle of
a managed node:

- SoC (start of cycle).
- PReq (poll request).
- PRes (poll response, with process data).
- SoA (start of the asynchronous phase, `protocore_powerlink_soa`).
- ASnd (asynchronous send, `protocore_powerlink_asnd`, to one node or to all).

They go over raw L2 (EtherType 0x88AB), on `services/fieldbus/rawl2`. It is a pure codec. The raw L2
transmission and the isochronous time sequence are the device step. Default off.

## Post-Quantum Hybrid KEX

`PROTOCORE_ENABLE_PQC_KEX`

A hybrid key exchange, post-quantum and classical: ML-KEM-768 (FIPS 203) together with X25519. It closes
the gap where an attacker records traffic now and does the decrypt later. OpenSSH 9.9+ and current browsers use
a hybrid group by DEFAULT. Without this feature, the negotiation of the device goes DOWN to classical
X25519.

When set, and when SSH is on, the server puts `mlkem768x25519-sha256` (`draft-ietf-sshm-mlkem-hybrid-kex`)
first in its SSH KEX list. When the client selects it, the server does ML-KEM Encaps to the key of the
client, and X25519. It combines them as `K = SHA256(K_PQ || K_CL)`, with the concatenation combiner of
RFC 9370.

As a server, the device is the KEM responder (Encaps). As a reverse SSH CLIENT
(`PROTOCORE_ENABLE_SSH_CLIENT`), it is the KEM initiator. Thus KeyGen and Decaps also ship. Decaps has the
full Fujisaki-Okamoto transform in constant time (FIPS 203 sec 6.3). It encrypts `m'` again under the
embedded `ek`. A ciphertext compare in constant time then selects the real key or the implicit reject key
`J(z || ct)`.

The ML-KEM core of idemIP (`crypto/pqc/ml_kem.h`) is a software NTT over q=3329, with Montgomery
reduction. It also has a `Keccak`/SHA-3/SHAKE sponge (FIPS 202). It uses no heap. It needs a worker stack of
~7 KB (Encaps) to ~9 KB (Decaps) at its peak. Set `PROTOCORE_WORKER_TASK_STACK` to
`PROTOCORE_WORKER_STACK_PQC_MIN` = 16384 or more.

KeyGen, Encaps and Decaps all give the same bytes as the FIPS 203 reference (kyber-py). The checks are
keygen `(d,z)->(ek,dk)`, encaps `(ek,m)->(ct,ss)`, decaps `(dk,ct)->ss`, the initiator and responder in both
directions, and the FO implicit reject.

The same core goes into both transport paths:

- The SSH key exchange (`PROTOCORE_ENABLE_SSH`, `mlkem768x25519-sha256`, `K = SHA256(K_PQ || K_CL)`, with
  K as an RFC 4251 string).
- The TLS 1.3 handshake of HTTP/3 QUIC (`PROTOCORE_ENABLE_HTTP3`). That uses the **X25519MLKEM768** group
  (IANA 0x11ec), with the ML-KEM share first for the client and the server. A 64-byte secret of
  ML-KEM || X25519 goes into the key schedule.

A peer with PQC support (OpenSSH 9.9+, current browsers) selects the hybrid in the negotiation. Other peers go back to
classical X25519. Default off.

`PROTOCORE_ENABLE_SSH_SNTRUP761`

A second SSH PQ/T hybrid beside ML-KEM: `sntrup761x25519-sha512@openssh.com`. That is `Streamlined NTRU Prime`
sntrup761 together with X25519, with a SHA-512 exchange hash. Sntrup761 is a lattice KEM with a
conservative security margin, and OpenSSH uses it as its default. This flag follows
`PROTOCORE_ENABLE_PQC_KEX`, and thus it is on where the hybrid is on.

The server offers a peer with PQC support both `mlkem768x25519-sha256` and
`sntrup761x25519-sha512@openssh.com`. ML-KEM is first, in the same order as OpenSSH.

As a server, the device is the KEM responder (Encaps). As a reverse SSH CLIENT
(`PROTOCORE_ENABLE_SSH_CLIENT`), it is the initiator. Thus KeyGen and Decaps also ship. Decaps has the full
Fujisaki-Okamoto transform in constant time. It encrypts again under the embedded public key. A ciphertext
compare in constant time then selects the real key or the implicit reject key `rho`.

The combined secret is `K = SHA512(K_PQ || K_CL)`, a 64-byte RFC 4251 string. The `-sha512` at the end of the
method name (RFC 4253 sec 8) means that the exchange hash and the key derivation of RFC 4253 sec 7.2 use
SHA-512. The shared exchange hash and KDF path of the library selects SHA-256 or SHA-512 by the method
from the negotiation. Thus the classical and ML-KEM methods do not change.

The sntrup761 core of idemIP (`crypto/pqc/sntrup761.h`) is a software KEM with no heap, over
`Z_q[x]/(x^761-x-1)` (q=4591, w=286). It runs in constant time for each width. KeyGen uses a recursive base
conversion for Encode/Decode, and the GCD inversions `R3_recip`/`Rq_recip3`. It gives the same bytes, in
both directions, as the public domain OpenSSH/Bernstein reference.

It needs more worker stack than ML-KEM. The server Encaps needs ~22 KB at its peak, and the client
KeyGen+Decaps needs ~32 KB. The FO encryption step holds the largest data set. Thus
`PROTOCORE_WORKER_TASK_STACK` must be `PROTOCORE_WORKER_STACK_SNTRUP_MIN` or more (32768 for the server,
40960 for the reverse SSH client).

A PQC build with a tight memory limit can set this flag to 0. An example is a classic ESP32 that only
wants ML-KEM. That removes sntrup761, and holds the lower minimum of 16384. It needs
`PROTOCORE_ENABLE_PQC_KEX`, and its default follows the hybrid.

**Verified on ESP32-P4 hardware** (wired Ethernet) against OpenSSH 10. The negotiation selects
`sntrup761x25519-sha512@openssh.com`. It signs the SHA-512 exchange hash with its `ssh-ed25519` host key,
gets to `SSH2_MSG_NEWKEYS`, and does the authentication. It sends the channel bytes back, byte for byte. The whole
handshake completes on the 32 KB worker stack, with no overflow.

The reverse SSH client direction (KeyGen+Decaps as the initiator) is correct by construction. The KEM gives the same
bytes in both directions as the OpenSSH reference. It also uses the same shared SHA-512 exchange hash and KDF path that
the hardware test verified. No test of its tunnel through a remote server against other software exists yet.

## Post-Quantum Signatures

`PROTOCORE_ENABLE_PQC_SIG`

The post-quantum signatures. They are ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and the stateful hash-based schemes of
NIST SP 800-208. The library idemIP has ML-DSA, SLH-DSA, LMS and HSS, and each build can call them. This flag turns on
XMSS. Default off.

`ml_dsa` of idemIP makes keys, signs and verifies with ML-DSA-44, ML-DSA-65 and ML-DSA-87. It takes the message
in the pure form, the form of HashML-DSA, the internal form, or as the message representative mu. The hash of HashML-DSA
must give at least lambda bits of strength: 128, 192 or 256 for the three sets. Each entry refuses a weaker hash. A
caller can make mu from the public key alone, as RFC 9881 Appendix D does. A key check makes the public key from an
expanded private key, and refuses a key whose parts disagree (RFC 9881 sec 8.2).

`slh_dsa` of idemIP makes keys, signs and verifies with the 12 sets of SLH-DSA (FIPS 205). The sets are SHA2 and
SHAKE at 128, 192 and 256 bits, each in the small form and the fast form. It takes the message in the pure form, the form of
HashSLH-DSA, or the internal form. The hash of HashSLH-DSA must give at least 8n bits of strength, and each entry refuses
a weaker hash. The deterministic variant of the internal form signs with PK.seed in place of the randomness (FIPS 205
sec 9.2).

The key generation and the signature take their seed and randomness from an approved generator (FIPS 204 sec 3.6.1).
That generator is `hmac_drbg` of idemIP, HMAC_DRBG with SHA-512 of SP 800-90A at a strength of 256 bits.
Thus each signature takes new randomness.

The generator and its entropy source make the RBG2(P) construction of SP 800-90C sec 5:

- Before the first output, the generator runs the test of SP 800-90A sec 11.3, which compares its output with a known
  answer. A wrong answer puts it in the error state of sec 11.4.2, and it gives no more output.
- It takes 384 bits of min-entropy to seed, and 256 bits for each new seed after that.
- It takes a new seed after 2^17 bits of output.
- The entropy source, `entropy_source` of idemIP, runs the Repetition Count Test and the Adaptive Proportion Test
  of SP 800-90B sec 4.4 on each raw sample. Each test has a false positive rate of 2^-40. The source runs a startup
  test over 1024 samples before its first output. After a failed test it gives no output until its on-demand test
  passes.

The raw samples come from the platform function `protocore_platform_noise_fill`. A port states `PROTOCORE_HAS_VENDOR_NOISE_SOURCE`
and the assessed min-entropy of one sample, `PROTOCORE_NOISE_SOURCE_MIN_ENTROPY`, in eighths of a bit. A port with no
noise source states 0. Then key generation and signature refuse. The ESP port states 0, because the IDF gives no raw
samples and the RNG has no SP 800-90B assessment.

The internal forms take the seed and the randomness from the caller, for a key from a stored seed and for the NIST
vectors.

ML-DSA uses no heap. A key generation or a signature takes `IDEMIP_ML_DSA_WORK_BYTES` from the caller, and a
verification takes `IDEMIP_ML_DSA_VERIFY_WORK_BYTES`. The module holds no matrix, and samples each entry
of A when a product needs it.

SLH-DSA uses no heap. A key generation, a signature or a verification takes `IDEMIP_SLH_DSA_WORK_BYTES`. The module holds no tree. A root comes from one stack of nodes.

The tests of these modules are in idemIP. They run each case of the NIST ACVP vectors of ML-DSA, SLH-DSA and
HMAC_DRBG, the CAVP DRBG vectors, and the examples of RFC 9881 Appendix C.

`lms` of idemIP verifies LMS and HSS signatures (RFC 8554, RFC 9858). It knows each LMS and LM-OTS type of
SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192. An HSS key has one to eight levels.

`PROTOCORE_ENABLE_XMSS` verifies XMSS and XMSS^MT signatures (RFC 8391). It knows each parameter set of SP 800-208
sec 5, with SHA2 or SHAKE256 at 192 or 256 bits.

Neither module makes keys. SP 800-208 sec 8.1 puts the key generation and the signature of a stateful scheme in a
hardware cryptographic module. Thus a device that verifies a firmware image or a certificate needs the verifier only.

A platform with such a module states `PROTOCORE_HAS_VENDOR_XMSS_SIGN` 1 and supplies the three seams of
`hw_caps_prototypes.h`. The module holds each key and its index, and the XMSS module signs through it. The sign entry
verifies each signature under the public key of the key before it gives the signature out. It writes zeros over a
signature that does not verify. Where the platform states 0, the sign entries refuse.

Each module uses no heap. The caller gives it `IDEMIP_LMS_WORK_BYTES` or
`PROTOCORE_XMSS_BORROW` (2,864 bytes).

The LMS tests use the RFC 8554 Appendix F and RFC 9858 Appendix A test cases, and the NIST ACVP signature verification
vectors. The XMSS tests use the XMSS KAT files and signatures from the RFC 8391 reference implementation. Each suite also
changes one field of a valid signature, and the verifier must refuse each change. A host model of the hardware module
signs with the seeds and indexes of the reference signatures, and each signature must equal the reference.

## Power Governor

`PROTOCORE_ENABLE_POWER_MGMT`

An optional power governor for the SoC. Default off. `network_drivers/physical/radio_power` owns the radio,
and `server/core/sleep_sched` decides how _long_ to sleep, but neither of them owns the SoC. The SoC uses the
rest of the power budget.

`protocore_power_decide()` decides the CPU clock on each tick, from three inputs, in a fixed order of
priority. **A brownout wins over heat, and heat wins over load.** A board that cannot hold its supply must
not get a higher clock only because it is busy, and neither must a hot board.

- **Scale.** An idle server drops to `PROTOCORE_POWER_MHZ_MIN`. It does not run a 240 MHz core to poll a
  quiet socket.
- **Thermal throttle.** A hot die gets a lower clock. The restore threshold is lower than the throttle
  threshold. The caller gives the `throttled` flag of the previous tick back in, and that gives the
  hysteresis.
- **Recovery after a brownout.** After an `ESP_RST_BROWNOUT` reset (the code reads it once at boot and
  holds it), the part holds the minimum clock for `PROTOCORE_POWER_RECOVER_MS`. It does not go back at
  once to the load that made the rail fall, and thus it does not go into a boot loop.
- **Power gate.** `protocore_power_gate_bt()` turns off the power domain of the Bluetooth controller, and
  releases it, on a build that never uses BT. That domain uses current, also when no device has a connection.

A part with no internal sensor that it can use (the classic ESP32) reports `(-32767 - 1)`, and the code reads
that as "no value". It is not a temperature. Thus it does not cause a throttle, and it does not release
one with no signal.

It is a pure decision core that takes each input explicitly. A host test covers it (`native_power_mgmt`,
19 cases). One case is a feedback loop of 20 ticks, which asserts exactly one throttle transition.

**Verified on ESP32-S3 hardware**, with its real die sensor. The code released the Bluetooth domain. An
idle server set its own clock from 240 to 80 MHz. `GET /busy` took it to 240 MHz, and the die went from
36 to 38 °C and back. With each threshold in a band that the die can reach, the throttle started exactly at
`temp_hot_c` and ended exactly at `temp_cool_c`.

That test gives a rule for the settings, and the flag documents it. **The hysteresis band must be wider
than the change of temperature that the clock change itself causes.** That change is ~2 °C for 240 to
80 MHz on an S3, in one tick of 500 ms. If the band is narrower, the effect of the throttle takes the die
back across the release threshold. The cycle then continues by itself, also when the compare is correct.

Thus the default band is 10 °C. Example: PowerGovernor. See `src/server/core/power_mgmt/power_mgmt.h`.

## Preempting Work Queue

`PROTOCORE_ENABLE_PREEMPT_QUEUE`

An optional primitive for real time input (v5 of the plan). Default off. It has one queue for each lane, with a fixed capacity. Each queue gives its items to one task on a fixed core.

A producer puts an item of fixed size in a queue. It can post from a task, to the back or to the urgent front, each with a wait time limit. It can also post from an ISR, with no risk, through `xQueueSendFromISR` and `portYIELD_FROM_ISR`.

The scheduler then does a preempt directly to the task that processes the item. Thus the work runs at once, and
not on the next tick. It is the clean path from an ISR to "process now" for DMA complete, GPIO and bus
events.

It has a lane for each kind of work, each with a name. One USER lane is for the application, and the `protocore_pq_*` API with no lane
argument drives it. The internal DMA / FORWARD / DEVICE lane is each for the real time work of the library
itself.

Each internal lane runs above the user lane (base PROTOCORE_PQ_INTERNAL_PRIORITY, with DMA the highest).
They run below the stack task of idemIP and the WiFi tasks. Thus internal input can always preempt user work, and
the network tasks still get time. `protocore_preempt_queue_priority()` reports the order.

It uses no heap. Each lane has static FreeRTOS queue storage, with the compile time values
PROTOCORE_PQ_DEPTH / PROTOCORE_PQ_ITEM_SIZE / PROTOCORE_PQ_STACK. The code makes the task stack of a lane
only when the lane starts. Thus a lane that you do not use costs only its queue storage.

It fails closed on a full queue. The hot path has no locks, and thus the latency has a bound.
`protocore_preempt_queue_high_water()` reports the peak depth, for the size decision.

**Verified on DevKitV1 hardware**: ~12 µs from the ISR to the handler. The DMA and USER lane each ran
continuously with zero errors under an HTTP flood. A host test covers the ring core of each lane
(`server/core/preempt_queue`). See `src/server/core/preempt_queue/preempt_queue.h`.

## PROFIBUS

`PROTOCORE_ENABLE_PROFIBUS`

An optional codec for the PROFIBUS-DP FDL telegram. When set, `services/fieldbus/profibus` builds and
checks each PROFIBUS-DP FDL telegram. A Siemens DP master sends them to each slave over RS-485, for the
DP-V0 cyclic I/O exchange.

- SD1, with no data: `SD1 DA SA FC FCS ED`.
- SD2, with variable data: `SD2 LE LEr SD2 DA SA FC data FCS ED`, with an arithmetic sum FCS.
- SD3, with 8 bytes of fixed data: `SD3 DA SA FC data[8] FCS ED`.

It is a pure codec. The RS-485 time sequence and the DP state machine are the device step. Default off.

## PROFINET

`PROTOCORE_ENABLE_PROFINET`

An optional frame codec for PROFINET DCP (Discovery and Configuration Protocol). When set, `services/fieldbus/profinet` builds and reads the DCP frames: a 10-byte header, and option and suboption blocks. PROFINET uses them to find IO-Devices and give them names, over raw L2 (EtherType 0x8892). It covers the Identify request and response, and Set (to assign the NameOfStation or the IP).

It is a pure codec. The raw L2 transmission, through `services/fieldbus/rawl2` and `esp_eth`, is the device step. Default off.

## Protobuf

`PROTOCORE_ENABLE_PROTOBUF`

The wire codec of `Protocol Buffers`. Default off. `services/iot/protobuf` is a Protobuf stream encoder and
cursor reader with no heap, over a buffer of the caller. It has the same shape as the CBOR and MessagePack
codec code.

The writer covers varint, ZigZag, fixed32, fixed64 and length-delimited fields:
`protocore_protobuf_write_uint64`, `protocore_protobuf_write_sint64`, `protocore_protobuf_write_fixed32`,
`protocore_protobuf_write_fixed64`, `protocore_protobuf_write_float`, `protocore_protobuf_write_double`,
`protocore_protobuf_write_bytes` and `protocore_protobuf_write_string`. Build an embedded message into a
second buffer, and add it with `protocore_protobuf_write_bytes`.

The reader (`protocore_pb_read_field`) reads one field at the head of the buffer, and reports the bytes
that it used. It has decode functions for ZigZag, float and double values. A host test checks it against
the vectors of the specification. This is the Protobuf part with no dependency on another part. gRPC (framed Protobuf over
HTTP/2) waits for the HTTP/2 item of the plan. See `src/services/iot/protobuf/protobuf.h`.

## Provisioning

`PROTOCORE_ENABLE_PROVISIONING`

The WiFi provisioning at the first boot: a soft AP, and a credentials form on a captive portal.

## Proxy Protocol

`PROTOCORE_ENABLE_PROXY_PROTOCOL`

The codec of the HAProxy PROXY protocol. It gets the real IPv4 of the client back when the server is
behind a load balancer or a reverse proxy. That proxy puts a PROXY header first. Default off.

`network_drivers/transport/proxy_protocol` gives `proxy_parse`. It finds and reads a v1 text header
(`PROXY TCP4 ...\r\n`), or a v2 binary header. The v2 header is a 12-byte signature, and the `ver_cmd` /
family / address block. It reports the bytes to skip before the real stream. `proxy_v1_build` /
`proxy_v2_build` make a TCP/IPv4 header.

It covers the IPv4 family of the library. It reads the length of an IPv6 / UNIX / LOCAL header, but it
gives no addresses for them. The format follows the specification of the HAProxy PROXY protocol. It is
pure, and a host test covers it. See `src/network_drivers/transport/proxy_protocol/proxy_protocol.h`.

## PSRAM Pool

`PROTOCORE_ENABLE_PSRAM_POOL`

An optional policy for buffer placement (DRAM or PSRAM), and a ping-pong manager for SPI DMA. These are
pure buffer decisions for an ESP32 with PSRAM.

`protocore_psram_place` selects DRAM or PSRAM for a buffer, by its size, its DMA need and the free heap.
A large or cold buffer goes to PSRAM. A small or hot buffer, and a DMA buffer, go to DRAM. It always leaves a
reserve of internal DRAM.

`protocore_pingpong_*` holds the records of the classic double buffer for SPI DMA. The CPU fills one
buffer while DMA takes the data from the other, and a swap changes their roles. The real `heap_caps_calloc` belongs to
the application. It uses no heap and no stdlib. Default off.

## PTP

`PROTOCORE_ENABLE_PTP`

The PTP / IEEE 1588-2008 (PTPv2) message codec, and the slave math of an ordinary clock. Default off. The
Precision Time Protocol holds the LAN clocks to an accuracy of less than a microsecond, with messages that
carry a time stamp. `network_drivers/application/ptp` is a codec with no heap for the PTPv2 wire format.

- `protocore_ptp_build_header` / `protocore_ptp_parse_header` make the frame of the 34-byte common
  header. All fields of more than one byte are big-endian.
- `protocore_ptp_ts_write` / `protocore_ptp_ts_read` cover the 10-byte time stamp (48 bits of seconds and
  32 bits of nanosecond values).
- `protocore_ptp_build_sync` / `_delay_req` / `_follow_up` / `_delay_resp`, and
  `protocore_ptp_parse_timestamp_msg` / `_parse_delay_resp` / `_parse_announce`, build and read the five
  messages of an ordinary clock with two steps. Each build function sets the `messageType`, `control` and
  `messageLength` of its type for you.
- `protocore_ptp_compute` calculates the `offsetFromMaster` and the `meanPathDelay` of the slave from the
  four transfer time values t1..t4: `offset = ((t2-t1) - (t4-t3)) / 2`, `delay = ((t2-t1) + (t4-t3)) / 2`.

It also supports the **P2P peer delay method** (IEEE 1588-2008 §11.4). `protocore_ptp_build_pdelay_req` /
`_pdelay_resp` / `_pdelay_resp_follow_up`, and their parse functions, build and read the Pdelay_Req /
Pdelay_Resp / Pdelay_Resp_Follow_Up messages. `protocore_ptp_compute_link_delay` calculates the
`meanLinkDelay` of each link (`((t4-t1) - (t3-t2)) / 2`). A transparent or boundary clock measures that delay
to each neighbor, with no dependency on the master offset.

A check against clause 13 of IEEE 1588-2008 verifies the order of the header fields, the time stamp layout
and the message bodies. A check against the PTP decoder of Wireshark gives the same result. That decoder
reads each built message (`Announce/Sync/Follow_Up/Delay_Req/Delay_Resp`) with the correct type, length,
clock identity and grandmaster quality fields. It is pure, with the host test `native_ptp_wire`.

**Verified against linuxptp `ptp4l`** over a LAN. An ESP32-S3 on Wi-Fi ran the full
`Announce/Sync/Follow_Up/Delay_Req/Delay_Resp` exchange with a real grandmaster. It read the Announce, and
it calculated the offset and the path delay on each cycle.

It supports both roles: the **slave** of an ordinary clock, and a **grandmaster**.
`protocore_ptp_build_announce` sends the `clockClass` and the `timeSource`. Thus the device can give time from
a GPS or an RTC source. The UDP transport (event port 319, general port 320, multicast 224.0.1.129) and the
local time stamp belong to the application. The example Ptp is the slave of an ordinary clock, and
`PTP_MASTER 1` makes it a grandmaster. See `src/network_drivers/application/ptp/ptp.h`.

## Radio Gateway

`PROTOCORE_ENABLE_GATEWAY`

An optional bridge for a radio or wireless gateway (v5 of the plan). Default off. `server/net/gateway` is
the general bridge from the radio side to the network side. It connects the hardware input pipeline to the
web stack. A radio (LoRa / nRF24 / CC1101 / Zigbee / Z-Wave / ..., over SPI / I2C / UART) is a **port**.

When the radio receives a frame, the data ready ISR reads it over DMA (`test/core_setup/hal/host/protocore_dma_host`). It puts the frame
onto the FORWARD lane (`server/core/preempt_queue`). The codec of the radio gets the source node
address and the payload. Then you call `protocore_gateway_uplink()`.

The gateway puts the frame in an envelope (the source address, the port, the RSSI and the sequence). It
publishes it to the network side through the uplink callback, which you connect to MQTT / HTTP /
WebSocket / UDP. A command goes the other way, through `protocore_gateway_downlink()`, to the transmit
callback of the port (the SPI / UART write of the radio).

`protocore_gateway_topic()` formats a route key, `<prefix>/<port>/<addr>`. Each port has a rate limit on
its uplink. The bridge fails closed and drops a frame when there is no sink, an unknown port, a rate past
its limit, or a rejection. `protocore_gateway_get_stats()` counts each drop. Thus the bridge has a bound.

The radio transmit and the publish to the network are callback functions. A real radio driver or protocol binding
connects there. Thus a host test or a device test can cover the bridge with no radio. It uses static tables with no heap
(PROTOCORE_GW_MAX_PORTS). A host test covers it (`server/net/gateway`).

**Verified on DevKitV1 hardware**: 690k+ radio frames went to the network side over DMA and the FORWARD
lane. The accounts were exact (up_in == published), with zero payload integrity errors. An HTTP server on
the same core was under stress load at the same time. This is the framework for the gateway of each radio
in the plan (LoRa, Zigbee, ...). See `src/server/net/gateway/gateway.h`.

## Radio Power

`PROTOCORE_ENABLE_RADIO_POWER`

Optional radio power controls. Default off. `network_drivers/physical/radio_power` applies the WiFi modem
sleep mode, and an optional cap on the maximum TX power, in one call (`esp_wifi_set_ps` /
`esp_wifi_set_max_tx_power`). It gives less average power on a battery device, for a cost in throughput
and latency. A host test covers the mode names, and the apply step is for the ESP32 only.

## Radio Sniffer

`PROTOCORE_ENABLE_RADIO_SNIFF`

An optional radio channel sniffer, receive only, to pcap. The RF gateway driver of each radio (CC1101 / LoRa /
802.15.4) takes frames from the air in receive only mode. This feature gives them to the capture
pipeline. `services/radio/radio_sniff` puts each 802.15.4 MAC frame in the Wireshark TAP pseudo-header,
which carries the RSSI and the channel of each frame. It then puts it in a pcap record. Thus the stream
that goes out is a valid `.pcap`.

`protocore_radiosniff_global` writes the DLT-TAP global header, and `protocore_radiosniff_tap_record`
writes one record. It is a pure frame format, with no heap and no stdlib. The radio driver owns the
receive. Default off.

## Range

`PROTOCORE_ENABLE_RANGE`

HTTP Range requests and 206 Partial Content for served files. Default off. When set (it needs
FILE_SERVING), `serve_file()` / `serve_static()` obey a request header `Range: bytes=...` with a single
range.

- They answer `206 Partial Content` with a `Content-Range` header. They stream only the requested bytes,
  and move the file position to the start offset first.
- They send `Accept-Ranges: bytes` on each full response.
- They answer a range that they cannot satisfy with `416 Range Not Satisfiable`.
- They compare `If-Range` with the `ETag` and with the date of the file. When neither one matches, the
  whole file goes out with a 200. This needs `PROTOCORE_ENABLE_ETAG`.
- They ignore `Range` on a HEAD request.

This lets a download continue after a stop, and lets a media player move in a file. The server does not
support a request with more than one range (`multipart/byteranges`). For that request it sends a full 200
response, which RFC 7233 §3.1 allows.

## Raw L2

`PROTOCORE_ENABLE_RAWL2`

An optional codec for raw Layer 2 Ethernet frames. When set, `services/fieldbus/rawl2` builds and reads
Ethernet II and 802.1Q VLAN frames. They have no FCS, because the MAC adds it. `protocore_eth_fcs` is
there for the cases that need it.

Thus the application can send and receive each kind of L2 frame through `esp_eth_transmit` /
`esp_wifi_80211_tx`. It is the base of the raw L2 industrial protocols (PROFINET DCP, GOOSE, POWERLINK). It
is a pure codec, and a host test covers it. Default off.

## Redis

`PROTOCORE_ENABLE_REDIS`

The Redis RESP2/RESP3 wire codec. Default off. `services/iot/redis_resp` lets a device drive a Redis
server, over the outbound client transport of this library.

`protocore_resp_encode_command` builds a command: a RESP array of bulk strings. It is safe for binary data, because each
argument has an explicit length. `protocore_resp_parse_reply` is a stream decoder of the reply, with a cursor. It covers
RESP2 (simple / error / integer / bulk / array / nil), and the RESP3 additions (null / boolean / double / big number /
bulk error / verbatim / map / set / push).

An aggregate reply reports a child count, and the caller walks each child. Thus the decode of a reply inside a reply needs no heap. It is pure. A host test checks it against the vectors of the Redis specification.

A live test against a real `redis-server` verified it, with SET/GET, arrays, and a RESP3 map from HELLO 3. The connection belongs to the application. See `src/services/iot/redis_resp/redis_resp.h`.

## TCP forward (DNAT)

`PROTOCORE_ENABLE_RELAY`

A TCP forward, for DNAT port forwarding. Default off. `server/net/relay` publishes an internal `host:port` through the
server. It sends an inbound accepted connection on to an origin, which is an outbound `protocore_client` connection to
the internal service. It moves the bytes in both directions. Thus the device is the front of a service that lives behind
it.

`protocore_relay_step` is a pure byte pump that does not block, over two `send`/`recv` interfaces. The
application calls it on each poll tick until it returns `PROTOCORE_RELAY_DONE`, and then closes both
sockets.

- It controls **backpressure**. When a `send` function accepts only part of a write, the rest stays in a buffer for that
  direction. The forward tries again before it reads more.
- It controls **a half-close in each direction separately**. Each direction ends when its source gets EOF, and its
  buffer is empty. The forward then calls the optional `shutdown` function of the other peer once, to send the FIN. The
  forward stops only when both directions end.

It uses no heap, and each active forward owns one buffer of `PROTOCORE_RELAY_BUF` for each direction. A transport that
reports a close out of band (an `on_close` event in place of a short read, for example `protocore_conn` of the server)
calls `protocore_relay_note_eof`. That ends a direction cleanly.

A host test with two mock sockets covers it (`native_relay`, 6 cases). The cases are a transfer in both
directions, the backpressure carry, and a half-close that sends the shutdown. They also include a large
transfer in many steps with exact bytes, an error of the `send`/`recv` interface, and the EOF path out of
band.

The listener of the server side (`src/server/net/relay/relay_listener`) connects it. After
`server.listen(port, PROTO_RELAY)`, you call `protocore_relay_publish(listener_id, origin_host, origin_port)`.
A `PROTO_RELAY` connection handler connects to the origin through `protocore_client` on each inbound accept.
It runs `protocore_relay_step` from the poll loop of the server, and it closes both sockets at the end.

Thus the application publishes an internal service in two calls. The bind and bridge table has a fixed size,
and it is static, with no heap. You turn it on two times: the default build does not include it, and it does nothing
until you publish. The `PortForward` example builds for the ESP32. See `src/server/net/relay/relay/relay.h` and
`relay_listener.h`.

## Routing

Routes with exact paths, a wildcard (`/*`) and `:param` path parameters. Regex routes with a bound and no
allocation. Route filters for each interface, STA or soft AP. Always on.

## RTC

`PROTOCORE_ENABLE_RTC`

The I2C real time clock driver (DS1307 / DS3231). Default off. `server/peripherals/rtc` reads and sets an
RTC with a battery, over I2C (Wire, address 0x68). Thus the device knows the correct time of the wall clock
at the moment that it starts. That is true offline and across a power loss, with no network.

It is the best middle part of a chain of time sources (GPS -> RTC -> upstream NTP). It gives the time to
`protocore_time_now()` and to the NTP server. `protocore_rtc_time_source()` goes directly into
`protocore_time_source_add()`.

The code converts the seven time registers from BCD to Unix epoch time and back. That covers the 12/24 hour forms, leap years, the bit masks of the clock halt and the century, and the range check. The conversion is pure. A host test covers it in both directions across the 2000-2099 range of the chip. That range includes the dates past 2038, where a 32-bit value has an overflow.

Only the register read and write touch I2C. It uses no heap. Example: Rtc. See `src/server/peripherals/rtc/rtc.h`.

## Safety SCL (IEC 61784-3)

`PROTOCORE_ENABLE_SAFETY_SCL`

The primitives of the IEC 61784-3 black channel Safety Communication Layer. Default off. The functional
safety profiles all work in the same way: PROFIsafe (IEC 61784-3-3), CIP Safety (-3-2), FSoE (-3-12) and
IO-Link Safety. They treat the field bus under them as a "black channel" with no trust. They put their own
end-to-end checks on top.

Thus the transport can damage, lose, duplicate or delay frames, or change their order, and the safety
function still works. Three methods do that work, and each profile has them:

- A **CRC signature** over the safety payload.
- A **monitor counter**, a consecutive number.
- A **receive watchdog**.

`services/machine_tool/safety_scl` gives the counter state machine and the watchdog. It also gives the
fail-safe state machine, which combines them with the signature result of the caller. Thus the codec of
each profile uses these parts, and does not write them again.

`protocore_scl_on_frame` accepts a frame only when the signature is good **and** the counter is the
expected next value. One compare covers four different failure modes. A lost or added frame puts the
counter ahead, a duplicate repeats it, and a pair in the wrong order sends it back.

`protocore_scl_poll` runs the receive watchdog on each cycle, also on a cycle with no frame, because a
silent channel is itself a fault. It does not start until the code accepts the first frame. A connection
that has never received anything is at its start, and not at a time limit.

**The fail-safe state holds.** Each failure puts the connection in `FAILSAFE`, and it stays there until an explicit `protocore_scl_reset`. If a safety layer corrected itself with no signal, an intermittent fault could look like a working link. A SIL level exists to stop that.

Thus a good frame after the fault must not bring it back. The code holds the first fault, and the counts of accepted and rejected frames stay after a reset. Thus a link that fails and comes back again and again stays visible.

`protocore_scl_next_counter` is there for the sender. Thus both ends wrap a narrow consecutive number in
the same way. A counter written by hand most often goes out of step after its first wrap.

**This module does not calculate the CRC, by design.** Each profile has its own polynomial, width and seed, and its own order for the payload, the counter and the connection identifier. Those constants are in standards that cost money. A guessed CRC in a safety layer looks correct.

But it can fail to detect the corruption that it exists to catch, and give no signal. Thus the caller calculates the CRC of its profile, and gives the result as `signature_ok`. This module owns the consequence, and the consequence is the same for each profile.

It is pure, and it takes an explicit `now`, as [Hot-Swap Storage](#hot-swap-storage) does. Thus a host test with a synthetic clock covers the whole machine (`native_safety_scl`, 16 cases). The cases include all four failure modes of the black channel, and `millis()` when it goes back to zero. They also include the fail-safe state that does not correct itself.

Each test of elapsed time is a difference of `unsigned` values, and its wrap is safe. It uses no heap and no stdlib. See `src/services/machine_tool/safety_scl/safety_scl.h`.

## S7comm

`PROTOCORE_ENABLE_S7COMM`

The Siemens S7comm PDU codec. Default off. `services/fieldbus/s7comm` builds and reads the communication
PDUs of the S7-300/400. They go inside a COTP Data TPDU (PROTOCORE_ENABLE_COTP), over ISO-on-TCP (port 102).

- `protocore_s7comm_build_setup`: Setup Communication.
- `protocore_s7comm_build_read_request`: Read Var with S7-ANY items, over the DB / I / Q / M areas. It
  writes the byte address as a 24-bit bit address.
- `protocore_s7comm_build_write_request`: Write Var. It has the same S7-ANY item specifications, and a
  data section. For each item, that section carries a return code, a data transport size and the value
  bytes. It uses the same rules as the response reader for a length in bits and for the pad of an even
  item.
- `protocore_s7comm_parse_header`.
- `protocore_s7comm_read_next_item`: it walks the data items of the response. It obeys the transport sizes
  that give a length in bits (BIT/BYTE/INT), and the pad of an even item.

A check against the S7comm decoder of Wireshark verifies all constants: the protocol id 0x32, ROSCTR, and
the function, area and transport codes. It is pure, and a host test covers it. Put the PDU in a frame with
`protocore_cotp_build_dt` and `protocore_cotp_tpkt_build`. See `src/services/fieldbus/s7comm/s7comm.h`.

## SCPI

`PROTOCORE_ENABLE_SCPI`

The SCPI / IEEE 488.2 codec for instrument control. Default off. `services/instrumentation/scpi` is a codec
with no heap for the text command language of almost each modern bench instrument. Examples are a DMM,
an oscilloscope, a power supply, a function or arbitrary generator, an SMU, a spectrum or network analyzer,
and an electronic load. It goes over a raw TCP socket on port 5025, and also over USBTMC / VXI-11 / HiSLIP /
serial.

The codec works in both directions. As a **controller**, it builds command lines and reads each reply:

- `protocore_scpi_build` makes a line: a header with the `:` tree, the parameters with commas between
  them, and a newline.
- `protocore_scpi_common` makes the 13 mandatory IEEE 488.2 commands (`*IDN?` / `*RST` / `*CLS` /
  `*ESR?` / `*STB?` / ...).
- `protocore_scpi_parse_number` reads NR1/NR2/NR3. The code is its own, with no stdlib.
- `_parse_bool` reads `1`/`0`/`ON`/`OFF`.
- `_parse_string` removes the quotes, and changes each doubled quote to one quote.
- `_parse_block` reads the arbitrary block, in the definite form `#<n><len><data>` and the indefinite form
  `#0<data>`. Waveform captures use it.

As an **instrument**, it carries the status model of IEEE 488.2. `ScpiStatus` holds the Status Byte, and the
Standard Event Status Register with its enable mask. It also holds the Service Request Enable mask, and the
FIFO queue of errors and events.

- `protocore_scpi_push_error` sets the ESR class bit (CME/EXE/DDE/QYE/...) from the range of the error
  number. When the queue is full, it puts -350 "Queue overflow" in place of the last entry.
- `protocore_scpi_pop_error` is the `SYSTem:ERRor?` action, with `0,"No error"` when the queue is empty.
- `protocore_scpi_stb` calculates EAV/ESB/MSS.
- `protocore_scpi_cls` is `*CLS`.

`protocore_scpi_match` matches a header. It knows the SCPI short and long forms, and the number at the end of a
header. It is for the dispatch of a received command against a pattern such as `"SYSTem:ERRor?"`.

A check against the SCPI-1999 standard and IEEE 488.2-1992 verifies the register bits, the classes of the
error numbers, and the exact standard error strings. It is a pure codec, and a host test covers it. The
TCP/USB/serial transport belongs to the application. See `src/services/instrumentation/scpi/scpi.h`.

## SDI-12

`PROTOCORE_ENABLE_SDI12`

The SDI-12 sensor bus codec. Default off. `server/peripherals/sdi12` is a command and response codec with
no heap, for the ASCII bus at 1200 baud on a single wire. Sensors for the environment and for farm use have it:
soil moisture, water level and weather.

`protocore_sdi12_build` and its helper functions make the standard `<addr><command>!` requests. The helper
functions are `protocore_sdi12_build_measure` / `_measure_additional` / `_concurrent` /
`_concurrent_additional` / `_continuous` / `_verify` / `_data` / `_identify` / `_ack` / `_change_address` /
`_query_address`.

- `_measure_additional` / `_concurrent_additional` make the `aM<n>!` / `aC<n>!` frames. These ask for the
  second measurement sets (1..9) that a sensor with many parameters gives, after the primary `aM!` /
  `aC!`.
- `_continuous` makes the `aR<n>!` / `aRC<n>!` command for continuous measurement. The sensor then returns
  values with no service request delay.
- `_verify` makes the `aV!` command, which starts a verification.

The parse functions read the responses:

- `protocore_sdi12_parse_measure` reads the `atttn` measurement response: the seconds until ready, and
  the value count. It reads both the 1-digit `aM!` form and the 2-digit `aC!` form.
- `protocore_sdi12_parse_values` splits a data response into `float` values.
- `protocore_sdi12_parse_identify` reads the `aI!` identify response into an `Sdi12Identity`. That holds
  the fixed width fields of the SDI-12 version, the vendor, the model and the sensor version. Thus a bus
  scan can report what each sensor is.

`protocore_sdi12_crc16` / `protocore_sdi12_crc_encode` / `protocore_sdi12_check_crc` calculate the SDI-12
CRC (polynomial 0xA001, encoded as 3 printable bytes). It is for the `aMC!` / `aCC!` forms, which have CRC
protection.

A check against the SDI-12 specification verifies the command set and the CRC. It is pure, and a host test
covers it. Drive the single 1200 baud line over a UART. Thus the sensor values can go to Wi-Fi. See
`src/server/peripherals/sdi12/sdi12.h`.

## SenML

`PROTOCORE_ENABLE_SENML`

The build of a SenML (RFC 8428) measurement pack. Default off, and it turns on CBOR. `services/iot/senml`
is a SenML-JSON and SenML-CBOR encoder with no heap, over the JSON and CBOR writer code of this library.

The caller fills a `SenmlRecord` array. Each record has an optional base name and base time, a name and a
unit. It also has one value (a number, a string or a boolean) and an optional time.
`protocore_senml_json_build` / `protocore_senml_binary_build` write the whole pack.

SenML-JSON uses the text labels (`bn`/`n`/`u`/`v`/`vs`/`vb`/`t`). SenML-CBOR uses the integer labels
(`n`=0, `u`=1, `v`=2, ..., `bn`=-2, `bt`=-3). The code writes each number that has no fraction as an
integer. Thus a time value holds its full precision.

On the receive side, `protocore_senml_resolve` (RFC 8428 §4.6) applies the base name and the base time
across a pack, into `SenmlResolved` records. Each has the full name, put together, and the absolute time
(base + record). The base fields go forward until a later record replaces them. Thus a receiver gets
measurements that are complete by themselves.

It is the standard measurement format for CoAP / LwM2M / HTTP telemetry. A check against the example of
the RFC verifies it. A host test covers the resolver against a pack with a base name and a base time. See
`src/services/iot/senml/senml.h`.

## SEP2

`PROTOCORE_ENABLE_SEP2`

An optional resource codec for IEEE 2030.5 (Smart Energy Profile 2.0). When set, `services/energy/sep2`
builds the core 2030.5 XML resource documents (DeviceCapability, EndDevice, DERControl), in the
`urn:ieee:std:2030.5:ns` namespace. Thus the web server is a 2030.5 smart grid server or client over the
HTTP stack of this library, for DER dispatch and curtailment. It is a pure text format. Default off.

## SERCOS III

`PROTOCORE_ENABLE_SERCOS`

An optional telegram codec for the SERCOS III motion bus. When set, `services/fieldbus/sercos` builds and
reads each SERCOS III MDT/AT telegram: the type, the phase, the cycle and the cyclic device data. The real
time drive and motion bus sends them over raw L2 (EtherType 0x88CD), on `services/fieldbus/rawl2`. It also
covers the encode and decode of the IDN (IDentification Number), for the address of a drive parameter. It
is a pure codec, and the isochronous time sequence and the ring topology need hardware. Default off.

## SHT3x

`PROTOCORE_ENABLE_SHT3X`

The Sensirion SHT3x (SHT30/31/35) temperature and humidity sensor (I2C). Default off.
`server/peripherals/sht3x` sends the single shot measurement command (`0x2400`). It then verifies the CRC-8
on each 16-bit word that comes back, before it uses the word.

`protocore_sht3x_crc8` uses the polynomial `0x31` and the start value `0xFF`. The check value of the Sensirion
data sheet, `0xBEEF` -> `0x92`, is a unit test. The code converts the raw counts with the linear map
(`T = -45 + 175*raw/65535`, `RH = 100*raw/65535`). The result is a signed integer in thousandths: thousandths of a degree C, and
thousandths of a percent RH. Thus it needs no heap and no `printf` of a `float`. `protocore_sht3x_parse` rejects the whole
6-byte value on each CRC mismatch.

The CRC, the conversion and the parse are pure, with the host test `native_sht3x`. Only the command write
and the data read touch I2C. It is a breakout board of low cost (GY-SHT31), for environment telemetry. The
example Sht3x writes the temperature and the humidity to the serial port. See
`src/server/peripherals/sht3x/sht3x.h`.

## Sigfox

`PROTOCORE_ENABLE_SIGFOX`

The AT command codec of a Sigfox modem (a gateway plugin of v5). Default off. `services/radio/sigfox` is the half of a bridge from Sigfox to the web that sends a small uplink. AT commands over UART drive a Wisol (SFM10R) or Murata Sigfox modem.

It is for telemetry at very low power, over the Sigfox 0G network. A message has a limit of 12 bytes, and of ~140 each day. Thus each uplink is rare and small.

`protocore_sigfox_build_uplink` formats an `AT$SF=<hex>` command, with the payload in capital hexadecimal.
`protocore_sigfox_parse_response` puts the reply of the modem in a class: OK, ERROR, or not complete yet.

It supports the uplink only. That is the common Sigfox use: a device sends its values up, and nothing sends
to it. It is a pure text codec, and you carry the bytes over your UART. A host test covers the AT$SF
encoding, its limits of 12 bytes and of the output buffer, and the class of the response. The example
SigfoxUplink sends a value from a real modem. See `src/services/radio/sigfox/sigfox.h`.

## SIMATIC Serial

`PROTOCORE_ENABLE_SIMATIC`

The Siemens SIMATIC serial codec, from one point to one point (3964R + RK512). Default off.
`services/fieldbus/simatic` is the Siemens point-to-point link from before Ethernet, with no heap. The
S5/S7 PtP CP modules use it (CP 341 / CP 441 / CP 524 / CP 525).

A device becomes a data collector or agent with fixed BSS for old Siemens controls. It works beside the
other machine tool codec families: Fanuc [FOCAS](#fanuc-focas), [Haas MDC](#haas-mdc), [MELSEC](#melsec),
[S7comm](#s7comm) and [DNC](#dnc-cnc-drip-feed). It has two layers.

**3964R**, the link protocol, byte by byte and half duplex:

- `protocore_simatic_build_block_3964r` makes the frame of a block. That is the payload with each DLE
  doubled, then `DLE ETX`, then the BCC on the "R" form. The BCC is the longitudinal **XOR** (even
  parity) over the data after the DLE stuffing, and over the `DLE ETX`. It is not the 2's complement sum of DF1. A doubled DLE
  pair cancels (`0x10 ^ 0x10 = 0`).
- `protocore_simatic_parse_block_3964r` removes the doubled DLE bytes and checks the block. It fails
  closed on a bad frame, a single DLE, no end, a BCC mismatch or an overflow.

On top, an owned link state machine (`Simatic3964Ctx`, with no mutable data at file scope) drives the
handshake:

- The sender sends `STX`, and waits for the connect `DLE` of the receiver within **QVZ**. It sends the
  block, and waits for the end `DLE` or a `NAK`. On a `NAK` or a time limit, it sends the block again up to
  6 times, and then starts the connection again up to 6 times.
- The receiver sends `DLE` as its reply to an `STX` of the partner. It gets the block, with the **ZVZ** time limit
  between characters. It answers `DLE` (good) or `NAK` (bad).
- When both stations send `STX` at the same time, the station with the **low priority** stops and
  receives. Each context has a priority bit.

Each timer runs from the `protocore_millis()` clock that you can change, and a host test can give its own
clock. The code does not use `delay()`.

**RK512**, the telegram of the computer link, which goes in the 3964R block payload:

- `protocore_simatic_build_send_rk512` / `protocore_simatic_build_fetch_rk512` build the fixed header:
  the command, the coordination byte, the area code, the DB number, the big-endian start address and the
  word count. SEND then has the big-endian data words.
- `protocore_simatic_parse_header_rk512` / `protocore_simatic_parse_reaction_rk512` read a request header
  and a reaction telegram. A status word of 0 is good, and a FETCH also returns words.

The 3964R handshake with control characters, the QVZ/ZVZ time limits, the priority rule and the XOR BCC
follow the Siemens manual "3964(R) transmission protocol". The field order of the RK512 header and the
big-endian words follow the manual "RK 512 computer link". The document of each CP module gives the exact
byte values of the area and command codes.

The two layers are cleanly separate. RK512 never touches DLE/STX, and 3964R never reads the telegram. It is
a pure codec with one owned link context. The host test `native_simatic` (14 cases) covers the frames, the
link state machine and RK512. A separate python 3964R+RK512 reference (`test/servers/peers/simatic_peer.py`)
gives the same bytes. The RS-232 / RS-485 UART belongs to the application.

MPI (the network layer of the token bus) and the general PtP IF are a separate, larger part of the plan.
See `src/services/fieldbus/simatic/simatic.h`.

## Sleep Scheduler

`PROTOCORE_ENABLE_SLEEP_SCHED`

An optional scheduler for a sleep cycle that changes. When set, `server/core/sleep_sched` gives
`protocore_sleep_sched_next()`. From the time since the last activity, it returns how long a low power device
must sleep (0 = do not sleep). The window gets longer, from a minimum up to a maximum, as the idle time
continues.

It is a pure decision core, and the application applies the window with light, modem or deep sleep. It
adds to `network_drivers/physical/radio_power`. Default off.

## SMB

`PROTOCORE_ENABLE_SMB`

The SMB2 client wire codec (MS-SMB2). Default off. `network_drivers/application/smb` is the pure protocol
layer of an SMB2 client. A device can read and write files on a Windows share. An example is the `.nc`
program store of a CNC controller, which Fanuc, Haas, Mazak and Heidenhain controls give.

The exchange to read or write a file on a share is NEGOTIATE -> SESSION_SETUP (NTLMv2 over SPNEGO) ->
TREE_CONNECT -> CREATE -> READ / WRITE -> CLOSE. All fields are little-endian, and you own the TCP socket.

**The SMB2 frame layer.**

- `protocore_smb2_transport_frame` / `protocore_smb2_transport_len` cover the Direct-TCP transport header:
  `0x00` and a 24-bit big-endian length, on port 445.
- `protocore_smb2_build_header` / `protocore_smb2_parse_header` build and check the 64-byte little-endian
  SMB2 sync header. That is the ProtocolId `FE 53 4D 42` and the StructureSize 64. It gives the command,
  the status, the MessageId, the TreeId and the SessionId.
- `protocore_smb2_build_negotiate` offers the dialect list (SMB 2.0.2 / 2.1 / 3.0 / 3.0.2) with the GUID
  of the client. `protocore_smb2_parse_negotiate_response` gets the selected dialect, the GUID of the
  server, the maximum transact, read and write sizes, and the SPNEGO/NTLM security token. It checks each
  bound against the message.
- `protocore_smb2_build_session_setup` builds the SESSION_SETUP request (MS-SMB2 §2.2.5/§2.2.6). That is
  the SecurityMode, the PreviousSessionId, and the SPNEGO security buffer at offset 88. On the second
  round, it sends back the SessionId of the server. `protocore_smb2_parse_session_setup_response` reads
  the response: the StructureSize 9, the SessionFlags and the security buffer of the server, with a bound
  check. The caller reads the SessionId and the `STATUS_MORE_PROCESSING_REQUIRED` / `SUCCESS` status from
  the header.
- `protocore_smb2_build_tree_connect` / `protocore_smb2_parse_tree_connect_response` connect to a
  `\\server\share` UNC path (MS-SMB2 §2.2.9-§2.2.16). The TreeId comes back in the response header, and
  the ShareType tells a disk, a pipe or a printer.
- `protocore_smb2_build_create` / `protocore_smb2_parse_create_response` open or make a file, with a set
  of DesiredAccess / ShareAccess / CreateDisposition / CreateOptions values. They return the 16-byte
  FileId handle and the EndofFile size. `protocore_smb2_build_close` / `protocore_smb2_parse_close_response`
  release the handle.
- `protocore_smb2_build_read` / `protocore_smb2_parse_read_response` read a length of bytes at a file
  offset (MS-SMB2 §2.2.19-§2.2.22). The response data comes back as a pointer into the message, with a
  bound check. `protocore_smb2_build_write` / `protocore_smb2_parse_write_response` write a data buffer at
  an offset, and the response reports the byte count.

A check against MS-SMB2 §2.2.1.2 / §2.2.3 / §2.2.4 and the request and response structures verifies the
field layout.

**The NTLM digests** (`md4` and `md5` of idemIP). They are MD4 (RFC 1320, the NT hash primitive,
`MD4(UTF-16LE(password))`), MD5 (RFC 1321) and HMAC-MD5 (RFC 2104, the NTLMv2 MAC). They work as a stream,
with no heap. A known answer test checks them against the RFC test vectors, and the known NT hash of
"password". MD4 and MD5 are broken as cryptography. The library includes them only because NTLM needs
them on the wire.

**The NTLMv2 response** (`src/network_drivers/application/smb/ntlm`, MS-NLMP §3.3.2).

- `protocore_ntlm_nt_hash` calculates `MD4(UTF-16LE(password))`.
- `protocore_ntlm_ntowfv2` calculates `HMAC-MD5(NThash, UTF-16LE(Uppercase(user)+domain))`.
- `protocore_ntlm_v2_response` builds `temp`: the version, the time stamp, the client challenge and the
  target-info AV_PAIRs of the server. From the server challenge, it calculates the NTProofStr, the
  NtChallengeResponse and the SessionBaseKey.

The worked example of MS-NLMP §4.2 gives the same bytes.

**The NTLMSSP message codec** (`src/network_drivers/application/smb/ntlmssp`, MS-NLMP §2.2.1).

- `protocore_ntlmssp_build_negotiate` makes type 1.
- `protocore_ntlmssp_parse_challenge` reads type 2. It gets the flags, the 8-byte server challenge, and the
  target-info AV_PAIRs, with a bound check.
- `protocore_ntlmssp_build_authenticate` makes type 3. It puts the LM/NT responses and the domain,
  user and workstation in the little-endian Len/MaxLen/Offset payload fields.

A test from end to end reads a CHALLENGE, calculates the NTLMv2 response, and makes sure that the
AUTHENTICATE carries it.

**The SPNEGO GSS-API wrapper** (`src/network_drivers/application/smb/spnego`, RFC 4178). It is a DER codec
of definite length, with no heap. It puts the NTLMSSP NEGOTIATE token in a GSS-API `InitialContextToken`.
That holds `[APPLICATION 0]`, the SPNEGO OID `1.3.6.1.5.5.2`, and a `NegTokenInit` that offers the NTLM `mech`
OID `1.3.6.1.4.1.311.2.2.10`.

It gets the CHALLENGE from the `NegTokenResp` of the server, and passes over `negState` /
`supportedMech`. It puts the AUTHENTICATE in a reply `NegTokenResp`. These are the tokens that the SMB2
SESSION_SETUP carries. A vector calculated by hand gives the same bytes, a test in both directions passes,
and `openssl asn1parse` gives the same structure.

A test from end to end sends a full authentication round through the frame layer. It puts an NTLMSSP
NEGOTIATE in SPNEGO, and makes its frame. It then takes a server response back through the frame layer,
SPNEGO and NTLMSSP, and gets the server challenge back with no change.

**The exchange engine.** `smb_client` (`src/network_drivers/application/smb/smb_client`) runs the
exchange on top of the codec layers. `smb_open` drives these steps:

- NEGOTIATE.
- The two passes of the NTLMv2 SESSION_SETUP. It builds the NTLMSSP tokens, puts them in SPNEGO, and sends
  back the SessionId of the server. It gets the MsvAvTimestamp of the server for the NTLMv2 response.
- TREE_CONNECT to `\\server\share`.
- CREATE. It returns an `SmbHandle` (the session, tree and file id, and the file size).

`smb_close` releases the handle. `smb_read` and `smb_write` then move the file bytes on that handle. They
send the READ / WRITE commands in a loop, in parts of the size of `PROTOCORE_SMB_BUF`. A read stops at a
short read or at STATUS_END_OF_FILE, and a write makes the file size in the handle larger. Thus a device gets a
small open/read/write/close interface, as POSIX has.

An SMB 3.1.1 session has a signature on each message, also when the server does not require one (MS-SMB2
§3.2.4.2.4). The client takes the last SESSION_SETUP response of a 3.1.1 server only with a correct
signature. That shows a change to an earlier message on the way. An older dialect has signatures when the
server requires them, and a guest session has none.

The session or the share can turn on the encryption of SMB 3.1.1. `SmbConfig::encrypt` turns it on from
TREE_CONNECT. A server with no cipher and a guest session then give `SMB_ERR_PROTOCOL`, and no request for
the share goes out. When the server sends `STATUS_PENDING`, the client reads the final response after it.

It works against a `send`/`recv` interface, and it does the Direct-TCP frame format itself. Thus a host test
with a scripted mock SMB2 server covers the whole exchange from end to end: the handshake and the file
transfer. That is `native_smb`. One case is a write and then a read of the same bytes. On
the device, it runs over `protocore_client`.

**SMB 2.x message signatures.** SHA-256 and its HMAC (FIPS 180-4 + RFC 2104) come from idemIP. A known answer test checks them against the FIPS and RFC 4231 vectors.
`protocore_smb2_sign` / `protocore_smb2_verify` (MS-SMB2 §3.1.4.1/§3.1.5.1) set the `SMB2_FLAGS_SIGNED`
flag. They calculate the HMAC-SHA256 of the message, with its 16-byte Signature field set to zero. They
write the first 16 bytes of the MAC, or verify them in constant time.

A reference signature from the `hmac` and `hashlib` modules of Python verifies them. The tests also reject
a changed message, a wrong key and a short message.

`smb_open` reads the SecurityMode of the server in the NEGOTIATE. When the server requires signatures, it
derives the SMB 2.x session key (the NTLMv2 SessionBaseKey). It signs the SESSION_SETUP of the second
round, and marks the `SmbHandle` as signed, unless the session is GUEST/EMBED_NULL (MS-SMB2 §3.2.5.3.1).

Each later request (TREE_CONNECT / CREATE / READ / WRITE / CLOSE) then has an HMAC-SHA256 signature, and
the client verifies each response. It fails closed when a signature is not there or is wrong. A host test covers this
from end to end, and the mock server derives the same key as a reference peer. The cases are a full
signed read/write/close round, and the rejection of a changed response. They also include an unsigned session when the
server does not require signatures.

**SMB 3.1.1 negotiation contexts** (`src/network_drivers/application/smb/smb2`, MS-SMB2 §2.2.3 /
§2.2.3.1 / §2.2.4).

- `protocore_smb2_build_negotiate_311` offers the list of each dialect up to 0x0311. It adds the mandatory
  PREAUTH_INTEGRITY_CAPABILITIES context (SHA-512 and a client salt), and a SIGNING_CAPABILITIES context
  that offers HMAC-SHA256. Each context has an 8-byte alignment.
- `protocore_smb2_parse_negotiate_contexts` walks the NegotiateContextList of the response, which
  NegotiateContextOffset / NegotiateContextCount find. It gets the preauth hash and salt, the signature
  algorithm and the cipher that the negotiation selected. It checks the bounds of each context header and
  its data (`test_smb2`).

**The SP800-108 KDF in counter mode** (`kdf_counter` of idemIP). It uses
HMAC-SHA256 as the PRF, with a 32-bit counter before the fixed input (NIST SP800-108 §5.1). SMB 3.x uses
this primitive to derive its signature and encryption keys (MS-SMB2 §3.1.4.2).

The caller gives the fixed input, `Label || 0x00 || Context || [L]`, put together. Thus the primitive does
not depend on the label of each key. A check against the NIST CAVP KBKDF (KDFCTR) vectors verifies it. One
case has two blocks, and it tests the counter loop and the cut to length.

**SHA-512** (`sha512` of idemIP, FIPS 180-4). It has the stream calls `begin`, `take` and `finish`. The preauth integrity chain of SMB 3.1.1 runs
this hash over the handshake messages. A known answer test checks it against the FIPS 180-4 vectors, with
the 112-byte example of two blocks.

The full 3.1.1 flow puts these primitives together. It has the preauth integrity hash chain over the
NEGOTIATE / SESSION_SETUP messages, one after the other. It puts the label and context of each key together
for the KDF, and signs with AES-CMAC. It also has the NTLMSSP MIC. A test against a real Samba server
verified it.

**SMB 3.x transport encryption** (MS-SMB2 §2.2.41 / §3.1.4.3-4). It has all four SMB 3.1.1 cipher types:
AES-128-GCM / AES-256-GCM (`aes_gcm` of idemIP) and AES-128-CCM / AES-256-CCM
(`aes_ccm`, NIST SP800-38C). They connect to these parts:

- The TRANSFORM_HEADER codec. `protocore_smb2_encrypt` / `protocore_smb2_decrypt` select the cipher from
  the negotiation. That selects the 16-byte or 32-byte key, and the 12-byte GCM or 11-byte CCM nonce.
- The ENCRYPTION_CAPABILITIES negotiation context of §2.2.3.1.2. It offers all four, and it sends
  SMB2_GLOBAL_CAP_ENCRYPTION. Thus a server that requires encryption can select a cipher.
- The SP800-108 derivation of the cipher keys (SMBC2SCipherKey / SMBS2CCipherKey, [L]=128 or 256).

`smb_client` derives the keys at SESSION_SETUP. From TREE_CONNECT on, it encrypts each request, and it does the
decrypt of each response. A nonce for each session that only goes up drives this. The code never uses a
nonce again, and thus a replay cannot occur. A mode that the client forces (`SmbConfig.encrypt`, as
`smbclient -e` does) gets to a share whose server requires encryption.

A known answer test checks the CCM and 256-bit GCM primitives against `pyca/cryptography`. A test against
a real Samba share with `smb encrypt = required` verified the whole path. Each cipher read the bytes
exactly. See `src/network_drivers/application/smb/smb_client/smb_client.h`.

## SMBus

`PROTOCORE_ENABLE_SMBUS`

The SMBus 3.1 transaction shapes, over the shared I2C bus. Default off. `server/peripherals/smbus` adds the
named transaction forms that SMBus defines on top of I2C. They are the quick command, the send and receive
byte, and the write and read byte and word. They also include the block write and read, and the two
process calls.

A part with SMBus answers this fixed set, for example a battery gauge, a fan controller or a power
sequencer. Thus you write a driver against the shapes, and not against the part. Each shape puts its own
byte count on the wire.

The count makes the shapes different. A send byte carries no command code, and a write byte carries one. A
write word carries a command and two data bytes, with the low byte first. A block write puts the payload
count between the command and the payload.

The Packet Error Code is a CRC-8 over each byte of the transaction, with the address bytes and their R/W
direction bits. It comes from the shared CRC engine (`PROTOCORE_CRC8_SMBUS`). It stays off until
`protocore_smbus_set_pec` turns it on, because a part with no PEC gives a NACK on the extra byte.

`protocore_smbus_pec_write` covers the write address byte and the payload. `protocore_smbus_pec_read`
covers both halves of a read: the write address, the command, the read address after the repeated START,
and then the data.

The PEC calculation is pure, with the host test `native_smbus`. The test checks each vector directly
against `protocore_crc_compute` with `PROTOCORE_CRC8_SMBUS`, and not against a second implementation. The
host bus harness checks the byte count of each shape on the wire. Only the transfers touch I2C. See
`src/server/peripherals/smbus/smbus.h`.

## SMTP

`PROTOCORE_ENABLE_SMTP`

An outbound SMTP client (RFC 5321) for an email alert from the device. Default off. `services/net/smtp` sends
one message with a call that blocks, over the shared outbound client transport (`protocore_client`). It
reads the `greeting` of the server and sends EHLO. It does an optional AUTH LOGIN, with the user name and password in
base64. Then it sends MAIL FROM / RCPT TO / DATA with the message, and QUIT.

The body has dot stuffing (RFC 5321 sec 4.5.2), and the code makes each line end in CRLF. Thus the body can
never end too early. The whole exchange uses no heap (a fixed buffer for each PROTOCORE_SMTP_* value).

`SmtpV.session.security` names the three shapes of RFC 8314. They are plaintext, implicit TLS (`submissions`,
port 465) and STARTTLS (RFC 3207, submission port 587). The two encrypted shapes need
`PROTOCORE_ENABLE_TLS_CLIENT` and a server that you trust (see [TLS Client](#tls-client)). Without them,
the send fails with `SMTP_ERR_TLS` or `SMTP_ERR_NO_STARTTLS`. It never goes back to plaintext.

The exchange engine works against a `send`/`recv` interface, with a hook that does an upgrade of the
link in place. The
TLS client connects through that hook. A host test with a scripted mock server covers the exchange
(`env:native_smtp`). It covers the reply codes, AUTH, the dot stuffing, the end dot, and the rejection of
STARTTLS.

A fallback to SMS needs no more code: use the email to SMS gateway address of a carrier. The example
SmtpAlert ships a guide for a new user, from the start, with the setup of a Postfix server. See
`src/services/net/smtp/smtp.h`.

## SNMP

`PROTOCORE_ENABLE_SNMP`

The SNMP agent (v1/v2c, and v3 USM with SNMP_V3), over UDP. It has an ASN.1 BER codec with no heap,
and a fixed MIB table on UDP/161. Default off. This flag controls the BER codec. Its own unit test runs it
separately (`env:native_snmp`).

## SNMP Trap

`PROTOCORE_ENABLE_SNMP_TRAP`

Outbound SNMP notification messages: the trap and the inform. It needs SNMP. Default off. When set, `src/services/net/snmp/snmp_notify/snmp_notify.h` sends SNMPv2c Trap / InformRequest PDUs to a manager over UDP, and SNMPv3 USM with SNMP_V3.

Thus the agent can push an alert, and not only answer a poll. It uses the BER codec and the UDP service of the transport layer. A host test can cover the PDU build function.

## SNMP V3

`PROTOCORE_ENABLE_SNMP_V3`

It adds SNMPv3 USM: authentication through HMAC-SHA, and privacy through AES-128-CFB. Default off.

## SNP

`PROTOCORE_ENABLE_SNP`

An optional serial frame codec for GE Fanuc SNP (Series Ninety Protocol). When set, `services/fieldbus/snp`
builds and checks the SNP serial frame between master and slave
(`[control][length][data] [arithmetic-sum BCC]`). It reads and writes registers on a GE Fanuc Series 90 (90-30/90-70) PLC over RS-485. It is a pure
codec, and the UART transport and the SNP-X session are the device step. Default off.

## Socket Pool

`PROTOCORE_ENABLE_SOCKPOOL`

An optional pool that uses sockets again: an LRU pool of connection entries. It is the transport pool half of the
adaptive network work. `server/net/sockpool` holds a fixed table of connection entries. When the table is full, it gives
the least recently used entry to a new peer. `protocore_sockpool_acquire` returns the id of the old connection, and thus
the transport closes it. It also has touch, release and find.

The application owns the real sockets. This feature owns the entry of each connection, and selects the entry to take
back when the pool is full. It uses no heap and no stdlib. Default off.

## Southbound

`PROTOCORE_ENABLE_SOUTHBOUND`

An optional framework for each field device driver. It is a single interface, and each field device
driver connects to it. Thus the application does a poll of each field device, and drives it, through one
layer. An example of a field device is a Modbus slave, a BACnet controller, or a raw sensor over
SPI/I2C/UART.

Register a `SouthboundDriver`: a `read/write/read_block/write_block` `vtable` and its transport context.
Then give the address of a point by the driver name, through `protocore_southbound_read` / `_write` /
`_read_block` / `_write_block`. The block calls are the atomic path for many points at once, as a register
matrix.

The registry has a bound (PROTOCORE_SOUTHBOUND_MAX_DRIVERS, default 8), and it uses no heap. The Modbus
master is the only driver of this kind. Default off.

## SPA Router

`PROTOCORE_ENABLE_SPA_ROUTER`

An optional route decision for a single page application. When set, `server/web/spa_router` gives
`protocore_spa_router_route()`. From a request path, it tells what to do:

- Serve a real asset file.
- Serve the SPA shell (`index.html`) for a route on the client side.
- Pass the request to a handler of the application, under an API prefix.

Thus the client routes of a single page UI work. It is a pure decision core, and the caller connects the
result to `serve_static` or to the router.

**Fallback HMI.** On a device that controls a machine, the SPA is a convenience, and not the contract.
`protocore_spa_router_route_ex()` takes a `protocore_spa_ctx`: is the shell there, can the client run
scripts, and is the device in a degraded state? When the SPA cannot serve a client route, the function
gives `PROTOCORE_SPA_SERVE_FALLBACK`. That is a plain control page that the server makes, with no
JavaScript and no asset files.

Two rules make that useful:

- The API prefix **still passes through** in fallback mode. The controls of the page post to those
  endpoints. If the API stopped, an operator could not operate anything.
- The code never changes an asset request. It does not send HTML when the browser asked for CSS.

**Conditional UI stream.** That page is a table of fragments, and each entry has a predicate.
`protocore_spa_router_ui_stream_next()` writes it into a buffer of each size, and it continues in the
middle of a fragment. Thus a page much larger than the buffer goes out in parts.

Each predicate runs when the stream gets to its fragment. Thus a long render shows the state at the time
that it gets there. A host test covers it (`native_spa_router`, 16 cases). The cases include the same
bytes of output for each part size from 1 to 40.

**Verified on ESP32-S3 hardware.** The routes of a device in good condition served the shell. `?nojs=1`, a shell asset that was not there, and a degraded device each served the fallback. In fallback mode, an action through the live API changed two of the predicate values in opposite directions on the next render.

`ALARM ACTIVE` came into view, and `Status: normal` went out of view. That result was possible only because the API still worked when the SPA did not. Example: SpaFallback. Default off.

## Sparkplug

`PROTOCORE_ENABLE_SPARKPLUG`

The Sparkplug B payload and topic codec, for the Eclipse Sparkplug B industrial IoT format over MQTT.
Default off, and it turns on PROTOBUF, because the payload is a Protobuf message.

`services/iot/sparkplug` builds the topic (`protocore_sparkplug_build_topic` ->
`spBv1.0/group/type/node[/device]`). It writes the payload through the protobuf codec.
`protocore_sparkplug_build_metric` makes one Tahu Metric: the name, the alias, the time stamp, the
`datatype` and a value (int / long / float / double / boolean / string). `protocore_sparkplug_build_payload`
puts the time stamp, the metrics and the `seq` around it.

On the subscriber side, `protocore_sparkplug_parse_payload` reads the time stamp and the sequence number of
a received payload. `protocore_sparkplug_next_metric` walks its metric messages.
`protocore_sparkplug_parse_metric` reads each into an `SpbMetricDecoded`: the name, the alias, the time
stamp, the `datatype` and the value `oneof`.

Thus a device can also take NDATA / DDATA from a broker, and not only publish. A check against the Eclipse
Tahu `sparkplug_b.proto` verifies the field numbers and the `datatype` codes. A host test covers a build and
a decode in both directions. It is pure. Publish or subscribe the payload with the MQTT client. See
`src/services/iot/sparkplug/sparkplug.h`.

## SQLite

`PROTOCORE_ENABLE_SQLITE`

An optional reader of the SQLite3 file format on disk (`services/storage/sqlite`). Default off. This is
access to the file format, and not the SQLite library. The code reads the documented SQLite3 database
file structure by itself. That is the 100-byte database header, the b-tree page header, the record varint,
and the record serial types.

A device can read a SQLite file (from `protocore_wal_fs` / `fs::FS`) with no SQLite amalgamation. The
amalgamation needs a heap and `stdio`, and it does not agree with the model of no stdlib and no heap.

It reads rows:

- The pointer of each cell.
- The leaf table cell: the rowid, the payload, and the detection of overflow.
- A record cursor that gives the serial type and the value bytes of each column, with `int` and `float`
  decode functions.
- A table cursor across many pages. It walks an interior b-tree over the `rootpage` of a table, in rowid
  order. It uses a descent stack with a bound, and a buffer for each of two pages.

It gets the pages through a reader callback. Thus it works over a RAM image, `protocore_wal_fs` or
`fs::FS`. It only reads for now. A writer with a bound, and chains of overflow pages, are later steps of
the plan. It is pure: you give it the page bytes, and it does no I/O.

A host test checks it against real databases from the `sqlite3` CLI. The test reads the actual
`protocore_sqlite_schema` row column by column, and scans a b-tree of 40 rows on two levels. It also
checks the vectors of the specification for the varint and the serial types.

## SSE

`PROTOCORE_ENABLE_SSE`

The push support for Server-Sent Events.

## SSH

`PROTOCORE_ENABLE_SSH`

The SSH server (RFC 4253/4252/4254). Each connection can carry more than one channel
(`PROTOCORE_SSH_MAX_CHANNELS`, default 1). The recipient id of each channel routes it, and each channel
has its own flow control window.

In addition to `session` channels, the code reads `direct-tcpip` (the local forward request of `ssh -L`).
It routes it through a normalized forward interface. The codec gets the target `host:port` and routes the
channel data, but it does no TCP I/O itself.

With `PROTOCORE_SSH_PORT_FORWARD` set, the `ssh_forward` owner connects to that interface and does the
I/O. It opens the outbound TCP through the client transport (`protocore_client`), and moves the bytes in
both directions. It has an optional callback for the target policy. On each poll, a pump from the target
to the client moves the bytes, with the channel window as its bound. It also sends EOF and CLOSE on to the
other side.

You turn the forward on two times: the default build does not include it, and it does nothing until the application
calls `protocore_ssh_forward_begin()`. If it did not have this control, each authenticated client could get to each
host. With it off, the server refuses each `direct-tcpip` open, and thus it is not an open proxy.

## SSH Keyboard-Interactive

`PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE`

The `keyboard-interactive` user authentication (RFC 4256), beside password and `publickey`. When set, and
when SSH is on, the server offers the `keyboard-interactive` method in the method list of `USERAUTH_FAILURE`. When
the client selects it, the server sends one `SSH_MSG_USERAUTH_INFO_REQUEST`, with a single `Password:`
prompt that does not echo.

It verifies the `SSH_MSG_USERAUTH_INFO_RESPONSE` of the client through the same
`protocore_ssh_auth_set_password_cb` callback. Thus it is the challenge and response form of the password
authentication, and not a second credential store. That is the common case of OpenSSH
`-o PreferredAuthentications=keyboard-interactive`, and of a PAM password.

The exchange state of each connection lives in the auth owner. The server refuses an `INFO_RESPONSE` when no exchange is
open, and a response that comes again. The code sets the response on the stack to zero after each attempt. It uses the
password, and thus it needs `PROTOCORE_SSH_ALLOW_PASSWORD`. Default off.

**Verified on ESP32-P4 hardware** against OpenSSH 10. The client did the authentication through
`keyboard-interactive`, and the channel sent the bytes back exactly.

## SSH Compression

`PROTOCORE_ENABLE_SSH_ZLIB`

The SSH `zlib@openssh.com` / `zlib` compression (RFC 4253 sec 6.2), in **both directions**. When set, and
when SSH is on, the server offers `zlib@openssh.com` (delayed, the default of OpenSSH) and `zlib`. It
offers them in the lists for both directions, and the negotiation selects each direction separately.

**Server to client.** The code compresses each outbound payload through a single DEFLATE stream with
context takeover (`network_drivers/presentation/ssh/transport/zlib`). That stream has a persistent
sliding window across packets. It does a sync flush on each packet, and it is in the zlib stream format. A
standard `inflate()`, as in OpenSSH, does the decode of it.

**Client to server.** The code does the decompression of each inbound payload through the matching inflate, which can
stop and continue (`network_drivers/presentation/ssh/transport/inflate`). OpenSSH compresses its
outbound data with `Z_PARTIAL_FLUSH`. Those DEFLATE blocks end in the middle of a byte, and they continue
into the next packet.

Thus the decoder carries the bit position and a 32 KB window with context takeover across packets. It
does a commit of whole blocks only. It holds the tail of a flush block that it has not read yet, and reads
it again with the next packet. Thus no Huffman or symbol state stays from the middle of a block.

`zlib@openssh.com` starts each direction after `SSH_MSG_USERAUTH_SUCCESS`, and plain `zlib` starts at
NEWKEYS. One owner holds both directions (`network_drivers/presentation/ssh/transport/comp`). The packet
layer asks it on each packet: compress on a send, and decompress on a receive. The inbound decompression
has a cap at the limit of the uncompressed payload. Thus a decompression bomb fails closed.

It is a feature of the PSRAM class (~80 KB for each connection, with the 32 KB inflate window). On the
ESP32, set `PROTOCORE_SSH_ZLIB_IN_PSRAM=1` on a board with PSRAM. Or set `PROTOCORE_SSH_ZLIB_ACK_DRAM=1`
to accept the cost in internal DRAM. Default off.

A hardware test against OpenSSH 10.3 (`ssh -o Compression=yes`) verified the stream from the server to
the client. Golden vectors from real zlib verified the inflate from the client to the server, byte for
byte. Those vectors use `windowBits` 15 and `Z_PARTIAL_FLUSH` on each packet
(`tools/gen_ssh_inflate_vectors.py`). No hardware test against OpenSSH covers that direction yet.

## SSH SFTP

`PROTOCORE_ENABLE_SSH_SFTP`

The SFTP v3 server subsystem over SSH (`draft-ietf-secsh-filexfer-02`). It needs SSH and `Mnt`. Default off.
A `subsystem "sftp"` request of a client opens an SFTP session. The device serves files from the mounted
file system: `protocore_mnt_mount` + `protocore_fs_begin(root)`, with the RAM backend, the
flash filesystem, or an SD card through `protocore_mnt_fs`. `protocore_ssh_sftp_begin()` starts it.

It is the path of the standards to put files on the device securely, for example NC or G-code programs. It
goes over the single authenticated SSH port. The channel layer finds the subsystem request, puts a tag on
the channel, and routes its bytes to the binding.

The binding collects the `SSH_FXP_*` request packets from the byte stream of the channel. It runs each
against the file system, with the same file operations that WebDAV and the static file server use:

- OPEN/CLOSE.
- READ. A short DATA is a sign for the client to ask again.
- WRITE. The data goes directly to the file as the parts arrive, and the code never holds it whole.
- `OPENDIR`/`READDIR`, with long names in the style of `ls -l`.
- `STAT`/`LSTAT`/`FSTAT`, `MKDIR`/`RMDIR`/`REMOVE`/`RENAME` and `REALPATH`.
- SETSTAT. The code accepts it, and does what it can.

The handle table is a fixed BSS table (`PROTOCORE_SFTP_MAX_HANDLES`), with 4-byte indices. A request path
never gets to storage as a string that the server built. It goes to `server/storage/filesystem/filesystem.h`. That
layer owns the mount root, makes the whole path once, and rejects `..` before each file system call. It
uses no heap, other than the file handle table of the backend itself.

The wire codec (`network_drivers/application/sftp`) is pure. The host test `native_ssh_sftp` covers it:
frames in both directions, ATTRS and the age of each field, the length frame and the long name.

**Verified on ESP32-S3 hardware** with an SD card, against the OpenSSH `sftp` client. The test did `mkdir`,
`put`, `ls`, `get`, `rename` and `rm`, and a 60 KB file came back byte for byte.

A `READ` returns at most one SSH packet of data (`PROTOCORE_SFTP_MAX_READ`, which stays within
`SSH_PKT_BUF_SIZE`). Make both larger for more throughput. The plan includes the SCP SOURCE (download)
direction, and a clean `SSH_MSG_DISCONNECT` at teardown.

## SSH SCP

`PROTOCORE_ENABLE_SSH_SCP`

An SCP server over SSH. That is the old rcp protocol, through `exec "scp -t <path>"`. It needs SSH and `Mnt`. Default off.

`scp localfile admin@device:/path` puts a file on the mounted file system (`protocore_mnt_mount` + `protocore_fs_begin(root)`). `protocore_ssh_scp_begin()` starts the server. This is the SINK direction (client -> device).

The binding drives the rcp handshake over the exec channel:

1. Send a ready acknowledge.
2. Read the `C<mode> <size> <name>` control line, and acknowledge it.
3. Stream the data directly to the file.
4. Read the end of record byte, and send the last acknowledge.

It gets to storage through the same file system access layer that SFTP uses. Thus the mount root and the
guard against `..` are the same. The error and acknowledge bytes go on the main channel, with no
CHANNEL_EXTENDED_DATA.

It sends one file for each transfer, with no `-r`. The rcp codec (`network_drivers/application/scp`) is
pure. The host test `native_scp` covers the parse and build of the command and of the control line, and
the rejection of malformed input.

**Verified on ESP32-S3 hardware** with an SD card, against the OpenSSH `scp` client. A 60 KB upload came in
byte for byte.

The plan includes the SOURCE direction (`scp device:/path localfile`, device -> client). Until then, use
`sftp get`. It also includes transfers of a directory tree, and the clean teardown that SSH SFTP gives
above.

## SSH Reverse Tunnel

`PROTOCORE_ENABLE_SSH_CLIENT`

An outbound SSH client and a reverse tunnel, the mirror of the SSH server. The device connects OUT to a remote server
with a public address, and does the authentication. It asks for a remote forward (`tcpip-forward`, RFC 4254 sec 7.1, the
interface of `ssh -R`). A connection to the forwarded port of the remote server goes back through the tunnel to a local
service on the device.

Thus a device behind NAT or a firewall stays reachable, over one authenticated SSH port. For example, it can serve its
web UI to the world through a cloud server. Default off.

The client does the negotiation of the FULL modern suite, and it works with each current SSH server, in
the order of RFC 4253 sec 7.1:

- **KEX**: `mlkem768x25519-sha256` (the PQ/T hybrid, with `PROTOCORE_ENABLE_PQC_KEX`), and
  `sntrup761x25519-sha512@openssh.com` (the PQ/T hybrid, with `PROTOCORE_ENABLE_SSH_SNTRUP761`). As the KEM
  initiator, it runs the sntrup761 KeyGen+Decaps and derives over SHA-512. Then `curve25519-sha256`,
  `ecdh-sha2-nistp256` and `diffie-hellman-group14-sha256`.
- **Host keys**: `ssh-ed25519` / `ecdsa-sha2-nistp256` / `rsa-sha2-512` / `rsa-sha2-256`. The client verifies each
  against a pin that the caller gives: the SHA-256 of the host key blob of the remote server. That works for each key
  type, and it has no trust on first use.
- **Cipher list**: `chacha20-poly1305@openssh.com` / `aes256-gcm@openssh.com` / `aes256-ctr`, with
  `hmac-sha2-256/512`, ETM and E&M.
- **Client key**: the device does the authentication with its own `ssh-ed25519` key (`publickey`).

It uses the transport crypto of the server, through a packet layer that knows its role. An `is_client`
flag changes the direction of the send and receive keys. The KDF letters of RFC 4253 sec 7.2 do not depend
on the role. Thus this file is only the state machine of the client, and not a second crypto stack.

A channel POOL is the bridge for the forwarded connections (`PROTOCORE_SSH_CLIENT_MAX_CHANNELS`, with a default for
each variant). Thus requests at the same time, or one quickly after another, each get a channel. Each
channel opens one local bridge connection. Thus the outbound pool sets itself to
`PROTOCORE_CLIENT_CONNS >= 1 + PROTOCORE_SSH_CLIENT_MAX_CHANNELS`.

The tunnel runs in the task of the caller, and it owns a pool partition for itself (`PROTOCORE_GHOST_WORKER_SLOT`).
Drive `protocore_ssh_tunnel_begin()/poll()/end()` from one task, with enough stack for the KEX that the negotiation
selects:

- curve25519/ed25519: ~10.5 KB.
- The ML-KEM hybrid: ~16 KB.
- The sntrup761 hybrid: ~32 KB.

Thus use a task of 40 KB for itself when sntrup761 is on, and else 20 KB. Do not use the 8 KB of `loop()`.

**Verified on ESP32-S3 hardware** against OpenSSH 10.0. The test used the curve25519 KEX, the ed25519 pin
and authentication, `tcpip-forward`, and the `forwarded-tcpip` bridge to `:80` of the device. Requests at
the same time, and one quickly after another, each returned the response of the device byte for byte.

## Stats

`PROTOCORE_ENABLE_STATS`

The run time statistics endpoint: the uptime, the request and error counts, the pool use and the heap.

## StatsD

`PROTOCORE_ENABLE_STATSD`

The StatsD metrics client. It pushes each counter, gauge, time value and set to a StatsD collector. Default
off. `services/iot/statsd` sends metrics in the StatsD wire format (`name:value|type`, for example
`api.hits:1|c`). They go over UDP through `Udp.client->sendto`, to each backend that uses StatsD
(Graphite/StatsD, Telegraf, Datadog, InfluxDB).

It covers these metric types:

- Counter (`c`).
- Gauge (`g`), as an absolute value or a signed `+`/`-` change.
- Time value (`ms`).
- Set (`s`).

It also has an optional sample rate (`|@0.1`) and DogStatsD tags (`|#env:prod`). It is the push
counterpart of the Prometheus `/metrics` endpoint, which a server must pull. It is useful behind NAT or a
firewall, where nothing can get in to scrape the device.

The code writes the value and the rate with no `printf` of a `float` or 64-bit value. The line build function
(`protocore_statsd_format`) is pure, and a host test covers it. A host test also covers the send helper
functions, through the UDP capture interface of the transport. It uses no heap. Example: StatsdMetrics. See
`src/services/iot/statsd/statsd.h`.

## Stomp

`PROTOCORE_ENABLE_STOMP`

The STOMP 1.2 frame codec. Default off. `services/iot/stomp` is a codec with no heap for the
Simple/Streaming Text Oriented Messaging Protocol.

- `protocore_stomp_build()` writes a frame. That is a command, escaped `key:value` headers, a blank line
  and a body that ends with NUL. A CONNECT frame has no escapes, thus the call refuses a line end in its headers.
- `protocore_stomp_parse()` is a cursor that does not change the data. It reports the command, the key and
  value slices of the headers, and the body. It obeys `content-length`, accepts `\r\n` line ends, and passes
  over each `heart-beat` of the broker.
- `protocore_stomp_header()` finds a header, and `protocore_stomp_unescape()` removes the header escapes
  (`\r` `\n` `\c` `\\`).

It drives CONNECT / SEND / SUBSCRIBE / MESSAGE / ACK against a broker (ActiveMQ / RabbitMQ / Artemis). It
does this over the outbound client transport of this library, or as STOMP over WebSocket through the WS
client. It is pure, and a host test covers it. The connection state and the subscribe state belong to the
application. See `src/services/iot/stomp/stomp.h`.

## Streaming Request Body

`PROTOCORE_ENABLE_STREAM_BODY`

An optional stream delivery of a large request body. Default off. Usually, the code holds a request body
whole in a buffer, and gives it to the route when it is complete. With this flag, the HTTP/1.1 parser
drives stream hooks for each part (`begin` / `data` / `abort`), as the body bytes arrive.

Thus a very large upload goes directly to its destination (flash, a file) as it streams. Examples are a
firmware image, a WebDAV `PUT`, or a large multipart part. The code never holds the whole body in RAM.

This holds the contract of no heap and of bound memory, also for an upload that is larger than each fixed
buffer. The memory use is one `RX_BUF_SIZE` window, for each body size. The standard user is a WebDAV
`PUT` under a DAV mount. The `dav_stream_put_begin` / `dav_stream_put_data` / `abort` functions connect the
parser hook to the file. The OTA update path uses the same interface.

The code never holds the whole body, and thus it sets a higher minimum `RX_BUF_SIZE` (see
`derived_sizing.h`). The host test `native_ota` covers the stream hook of the parser. A hardware test
verified the WebDAV PUT path on a file system. See
`src/network_drivers/presentation/http/http_parser/http_parser.c`.

## SunSpec

`PROTOCORE_ENABLE_SUNSPEC`

The codec of the SunSpec Modbus device information model. Default off. `services/energy/sunspec` is a codec
with no heap for the register maps of the SunSpec Alliance, which sit on the holding register model.

- **A walk of the model chain.** `protocore_sunspec_check_marker` / `protocore_sunspec_begin` /
  `protocore_sunspec_next_model` verify the `SunS` 0x53756E53 marker. Then they go through the id, the
  length and the body of each model, to the `0xFFFF` end model.
- **Typed point readers.** `protocore_sunspec_u16`, `protocore_sunspec_i16`, `protocore_sunspec_u32`,
  `protocore_sunspec_i32` and `protocore_sunspec_string`.
- **A map writer**, for a device that gives its own map. `protocore_sunspec_write_marker`,
  `protocore_sunspec_write_model_header`, the point write functions and `protocore_sunspec_write_end_model`.

Thus a solar inverter, a meter or a battery can work with other devices. A check against the SunSpec
specification verifies the marker and the header format. It is pure, and a host test covers it. Use it with
the Modbus service. See `src/services/energy/sunspec/sunspec.h`.

## Syslog

`PROTOCORE_ENABLE_SYSLOG`

The syslog client (RFC 5424 over UDP). Default off. When set, the device can send log lines to a remote
syslog server (for example rsyslog, journald or a SIEM). It sends each as an RFC 5424 UDP datagram, through
the UDP service of the transport layer. It is a sink for structured logs with no heap, for a large set of
small devices. See `src/services/net/syslog/syslog.h`.

## Telemetry

`PROTOCORE_ENABLE_TELEMETRY`

Math helper functions for telemetry: statistics over a moving window, the rate of change, and a totalizer.
Default off. When set, `src/services/iot/telemetry/telemetry.h` gives pure calculation functions with no
heap, over storage that the caller gives:

- An accumulator of statistics over a moving window (mean / variance / `stddev` / min / max).
- A tracker of the derivative, the rate of change.
- A totalizer of the run time, with the trapezoid rule.

It has no ESP32 dependency, and thus a host test can cover the whole set. It gives data to a dashboard,
an alert trigger, or a counter of total distance.

## TCP

`PROTOCORE_ENABLE_TCP`

The TCP interface: the shared connection state that each TCP role uses. It has the pool of accepted
connections, and the records of the life and the time limit of each connection. It also has the event
callback functions that the stack drives. Default off.

A build that binds a port or connects out turns it on. The listener (`PROTOCORE_ENABLE_TCP` and a server
feature) and the client (`PROTOCORE_ENABLE_TCP_CLIENT`) both get to their connection state through it. See
`src/network_drivers/transport/tcp/tcp.h`.

## TCP Client

`PROTOCORE_ENABLE_TCP_CLIENT`

The outbound connection: the only TCP client, and each outbound feature connects through it. No feature
has a private copy of the pattern that connects, and then reads until the socket is empty. Default off.

**`HTTP_CLIENT`, `MQTT`, `WS_CLIENT`, `RELAY`, `SMTP`, `SMB`, `DNC`, `FTP_SESSION`, `SSH_CLIENT` and `SSH_PORT_FORWARD`
need it.** Each of them states the dependency. A build that turns one of them on without this flag stops at an `#error`
that names both flags. It connects by name, and thus it also needs `PROTOCORE_ENABLE_DNS_RESOLVER`.

The flag is explicit, and thus CMake can read it. The build includes the client only where a build asks for
it. See `src/network_drivers/transport/tcp/client/client.h`.

## Telnet

`PROTOCORE_ENABLE_TELNET`

The Telnet server (RFC 854, with IAC option negotiation).

## Templating

The `{{var}}` templates of a response, through `send_template()`. Always on.

## Themes

`PROTOCORE_ENABLE_THEMES`

It embeds the theme stylesheet library as blobs that you can select at run time. Default off. The theme insert at build
time (`<!--#theme NAME-->`) has no extra cost. But to embed the whole library for a change at run time links the CSS of
each theme into flash (~1 KB each).

When set, `application/binary_asset_blobs.{h,c}` gives `protocore_theme_css(name)` and the registry
`PROTOCORE_THEME_BLOBS`. A route (for example `/themes/<name>.css`) or a picker can change the theme live.
After you add a theme, make the blobs again with `src/web_assets/wizard/gen_theme_blobs.py`.

## Thread

`PROTOCORE_ENABLE_THREAD`

The Thread spinel / HDLC-lite frame codec (a gateway plugin of v5). Default off. `services/radio/thread` is
the HDLC-lite data link layer. It carries spinel frames to an OpenThread radio co-processor (an nRF52840 /
EFR32 RCP) over UART. Thus an 802.15.4 / Thread mesh connects to IP and the web. That is the base of a
Thread / Matter border router.

HDLC-lite adds an FCS, and does the stuffing of the reserved bytes (Flag 0x7E, Escape 0x7D, XON, XOFF). The Flag ends the
frame. The FCS is the HDLC frame check sequence: CRC-16/X-25 (polynomial 0x1021 reflected, start value
`0xFFFF`, reflected in and out, final XOR `0xFFFF`). It goes on the wire with the low byte first, and it is
different from the ASH CRC of Zigbee.

**The frame layer.**

- `protocore_thread_spinel_frame_encode` puts a payload in a frame.
- `protocore_thread_spinel_frame_decode` finds the flag, removes the stuffing, and verifies the FCS. It
  returns the bytes that it used, a signal for more bytes, or a signal to find the frame start again.
- `protocore_thread_spinel_fcs` is the shared checksum.

**The spinel command layer**, on top of the frame layer.

- `protocore_thread_spinel_pack_uint` / `protocore_thread_spinel_unpack_uint` cover the packed unsigned
  integer encoding of spinel: 7 bits in each byte, little-endian, with a continuation bit.
- `protocore_thread_spinel_command_build` / `protocore_thread_spinel_command_parse` put together and split
  a property command (`header | CMD | PROP | value`).

Thus you can send a `PROP_VALUE_GET`/`SET`, or read a `PROP_VALUE_IS` update, and not only move opaque
frames.

**The property registry and the value meanings**, on top of the command layer.

- `SpinelProp` / `SpinelStatus` name the property ids and the status codes that a gateway acts on.
- `protocore_thread_spinel_prop_lookup` / `protocore_thread_spinel_prop_name` /
  `protocore_thread_spinel_status_name` give the name and the primary data type of an id.
- A typed cursor (`SpinelReader` / `SpinelWriter`) has an access function for each spinel data type. That
  is `get`/`put` for bool, uint8/int8, uint16/int16, uint32/int32, packed `uint`, EUI64, IPv6, a UTF8 string,
  raw data, and data with a length prefix. It reads or builds a property value field by field. A read out
  of bounds sets an error that holds, and you check it once.

Thus `NCP_VERSION` gives its version string, and `PROTOCOL_VERSION` gives its two packed integers.
`HWADDR` / `MAC_15_4_LADDR` give an EUI64, `MAC_15_4_PANID` gives a `uint16`, and `LAST_STATUS` gives a
named status.

It is pure, and you carry the bytes over your UART. Host tests cover these:

- The CRC-16/X-25 check value of the catalog (`0x906E`).
- The byte stuffing in both directions.
- The packed integer values (127 -> `7F`, 128 -> `80 01`, 1337 -> `B9 0A`).
- The full stack: command -> frame -> decode -> parse.
- The typed values in both directions, and each registry lookup.

The example ThreadGateway reads named properties, and connects a real RCP.

**Verified on real hardware**, against an **ESP32-C6 that runs ESP-IDF `ot_rcp`**, a native 802.15.4 radio.
The codec sent a spinel RESET, and read 8 of 8 properties from the wire:

- `NCP_VERSION` (`openthread-esp32/...; esp32c6; ...`).
- `PROTOCOL_VERSION` 4.3.
- `INTERFACE_TYPE` 3.
- `CAPS`, with 7 entries, and one is a packed 513 of more than one byte.
- The factory `HWADDR` EUI64.
- `PHY_CHAN` 11, `PANID` and `MAC_15_4_LADDR`.

**Verified against the OpenThread reference RCP** (the `ot-rcp` of OpenThread over a pseudo terminal, `pty`), for the
conformance of the protocol to the reference implementation. See `src/services/radio/thread/thread.h`.

## Time Source

`PROTOCORE_ENABLE_TIME_SOURCE`

A time fallback across more than one source (NTP / RTC / GPS /..., by priority). When set,
`src/server/clock/time_source/time_source.h` gives a small registry of time sources that the
user defines. Each is a callback that returns Unix epoch seconds, or 0 when that source has no valid time.

`protocore_time_now()` asks them in the order of priority (the lowest value first), and returns the first
valid result. Thus the device goes to the next clock by itself when its first clock is not available. It is
pure, with no heap (a fixed source table), and a host test can cover it. Default off.

## TLS

`PROTOCORE_ENABLE_TLS`

TLS (HTTPS/WSS) through the TLS 1.3 engine of this library (`src/network_drivers/tls/`). Default off.
When set, the server can accept TLS connections. The engine uses the cipher suite `TLS_AES_128_GCM_SHA256`
or `TLS_AES_256_GCM_SHA384`, with X25519 for the key exchange.

The server credential is an Ed25519 raw public key (RFC 7250): a 32-byte public key and the 32-byte seed
that matches it. `tls_cert()` gives them to the engine. A CA between the server and the root of the clients has a
certificate too. Its DER goes behind that of the server, in one buffer. The engine uses no heap, and its state comes from the
secure pool and the plaintext pool. Host tests cover the record layer, the connection and the key schedule (`native_tls_record`,
`native_tls_conn`, `native_tls13_kdf`).

## TLS Client

`PROTOCORE_ENABLE_TLS_CLIENT`

The client role of the TLS 1.3 engine. Default off. It needs `PROTOCORE_ENABLE_TLS`. When set, the engine
sends a ClientHello, and reads the ServerHello and the flight of the server. It checks the CertificateVerify
against the key of the server: RSA, P-256 or Ed25519. A build without it refuses a connection in the client role,
and holds no key of a peer.

`IDEMIP_RSA_BITS_MAX` is the largest RSA modulus, 2048 by default.

With `PROTOCORE_ENABLE_TCP_CLIENT`, `network_drivers/tls/tls_client` puts TLS under the connections that the
device opens. One call to `TlsClient.trust` states the trust of the device:

- `trust.ca_der` is the DER certificate of one CA, and `trust.unix_time` gives the time. The certificate of the
  server must speak for the name of the dial, and for the time. This needs `PROTOCORE_ENABLE_X509`. Up to
  `PROTOCORE_X509_PATH_MAX` other CAs can be between that CA and the server. The server sends their certificates,
  in any order. One search makes `PROTOCORE_X509_PATH_CHECKS` signature checks at most.
- `trust.peer_pub` is the raw Ed25519 public key of one server (RFC 7250).

The HTTP client, the WebSocket client, the MQTT client and the mail client then use TLS when a URL or an option
asks for it. A device with no trust opens no such connection, and nothing goes out in the clear in its place.
`TlsClient.alert` gives the reason when the device does not take a server:

| Alert | Reason                                |
| ----- | ------------------------------------- |
| 42    | The signature is wrong                |
| 43    | This build cannot use the certificate |
| 45    | The certificate is out of its time    |
| 46    | The name or the key is another one    |
| 48    | The CA is unknown                     |

The build verifies no P-384 signature. Trust a CA that signs with P-256, RSA or Ed25519. A root with an RSA-4096
key needs `IDEMIP_RSA_BITS_MAX=4096`. In its place, trust the CA below that root.

Each connection takes one of the `MAX_TLS_CONNS` connections of the engine. A server and a client at the same time
need two. `PROTOCORE_TLS_CLIENT_SESSIONS` is the count of the client connections. The host test is
`native_tls_client`, and the example is `examples/L7-Application/HttpsClient`. The host example
`examples/host/HttpsClient` gets a page from OpenSSL servers with ECDSA, RSA and Ed25519 certificates.

## TLS Policy

`PROTOCORE_ENABLE_TLS_POLICY`

An optional policy for the TLS version negotiation, and a fixed cipher suite policy. It is a layer of pure
decisions, which an application can use with a TLS configuration.

`server/security/tls_policy` sets the version to an audited [min,max] range, and makes the version from
the negotiation visible (`protocore_tls_negotiate_version` / `protocore_tls_version_name`). It sets each
cipher suite to an audited allowlist, which the preference of the server selects from
(`protocore_tls_select_cipher`). It has an AEAD only classifier (`protocore_tls_is_aead`) for a hardened
profile. It is pure, with the host test `native_tls_policy`. Default off.

## TLS Raw Public Keys

`PROTOCORE_ENABLE_TLS_RPK`

Raw Public Keys (RFC 7250) for the TLS 1.3 stack of this library. It needs DTLS or HTTP/3. Default off. It
is a TLS credential with no certificate.

When a client offers the `server_certificate_type` extension (IANA 20) with `RawPublicKey`(2), the server
answers with that certificate type in EncryptedExtensions. It then sends a Certificate message whose entry
is a bare DER `SubjectPublicKeyInfo`: the 44-byte Ed25519 SPKI of RFC 8410, in place of an X.509 chain.

The same Ed25519 key still signs CertificateVerify, and thus the security does not become lower. The
handshake is only smaller, with no certificate to parse. That is a good fit for a large set of provisioned ESP32
devices, each with a pin on its key. It is also the CoAP over DTLS RawPublicKey profile of RFC 7252 §9.

It only adds to the server side. A client that does not offer the extension still gets the X.509
certificate, and the handshake never asks for a client certificate.

It is in the DTLS 1.3 handshake (`protocore_dtls_conn`). The shared TLS 1.3 codec (`protocore_tls13_msg`)
also carries it, for a later use in HTTP/3. The SPKI encoder, the RawPublicKey Certificate, the
`server_certificate_type` EncryptedExtensions and the ClientHello parse are pure. The host test
`native_dtls_tls13_rfc` covers them.

A DTLS 1.3 handshake from end to end completes, with the raw key from the server. The client verifies
CertificateVerify against that key (`native_dtls_conn`).

**Verified against two separate reference implementations.** One is the wolfSSL DTLS 1.3 client in the
mode with only RawPublicKey (`--rpk`), which rejects an X.509 answer. The other is the CycloneSSL DTLS 1.3
client, whose RFC 7250 verify callback runs only on a real RawPublicKey. Each completes a full handshake
and a round of application data with the server (`test/servers/protocore_dtls_wolfssl`,
`test/servers/cyclone_dtls`).

That proves that the `SubjectPublicKeyInfo` agrees with the wire format, and not only with this code
itself. It is pure, with no heap. See `src/network_drivers/tls/tls13_msg/tls13_msg.h`.

## TLS Resumption

`PROTOCORE_ENABLE_TLS_RESUMPTION`

TLS 1.3 session resumption from a ticket (RFC 8446 sec 4.6.1). Default off. After a full handshake, the
server sends one NewSessionTicket. A client that offers the ticket again gets a handshake from its PSK and
a new X25519 exchange (`psk_dhe_ke`). That handshake has no Certificate and no CertificateVerify.

Each ticket is stateless. AES-256-GCM encrypts the PSK of the session into the ticket, and the server holds
two ticket keys and nothing for each session. The key changes once in each
`PROTOCORE_TLS_TICKET_LIFETIME_S`, and the key before it still opens each ticket of its period. The client
side holds a ticket in a `TlsTicket` and offers it with its binder (sec 4.2.11). The host test
`native_tls_resumption` checks the key schedule and the binder against the traces of RFC 8448 sec 4.

## TOTP

`PROTOCORE_ENABLE_TOTP`

An optional TOTP two factor authentication (RFC 6238). Default off. `services/security/totp` calculates and
verifies time-based one-time passwords. It uses HMAC-SHA1 over the SHA-1 of this library, and it works
with Google Authenticator. It reads base32 shared secrets. It is a second factor on top of the password
or JWT authentication.

It is pure. A host test checks it against the vectors of RFC 6238. The verifier checks a window of +/- one
step for a clock difference.

## Trace Capture

`PROTOCORE_ENABLE_TRACE_CAPTURE`

A function that puts together a sample window, before and after a trigger. It is the primitive for fast
acquisition after `test/core_setup/hal/host/protocore_dma_host`, on a sample front end. Default off.

Call `protocore_tc_feed()` with each batch of samples as it arrives, usually from a DMA complete handler.
It writes them into a **pre-trigger ring** that runs all the time, and that always holds the most recent
`pretrigger_samples`.

`protocore_tc_trigger()` comes from a GPIO ISR, a software threshold detector, or the trigger line of an
external front end. Then the current contents of the ring become the pre-trigger half of the window that
goes out. The next feeds fill the post-trigger half.

Thus the window goes across the trigger time exactly, as the pre-trigger and post-trigger split of a bench
oscilloscope does. That is true also when the code detects the trigger only after the pre-trigger samples
went past.

It takes one capture at a time, and it fails closed. When a trigger comes while a window still fills, the
code rejects it and counts it (`triggers_dropped`). It never puts it in a queue, and it never writes over
the window. That is the same deterministic contract as the rule of `test/core_setup/hal/host/protocore_dma_host` for one TX at a time.

It uses static storage, with no heap. The usual source is an external ADC front end (an AD9226/AD9238 over
SPI or UART DMA), or the digitizer of a scope. The host test `native_trace_capture` covers it. See
`src/server/signaling/trace_capture/trace_capture.h`.

## UBX (u-blox binary)

`PROTOCORE_ENABLE_UBX`

The codec of the u-blox UBX binary GNSS protocol. It is the binary counterpart of NMEA 0183, and u-blox
receivers send it on the same UART. Default off. `services/timing_position/ubx` is a codec with no heap for
the UBX frame `B5 62 <class> <id> <len-LE> <payload> <CK_A> <CK_B>`.

- `protocore_ubx_build` writes a frame. It adds the sync characters, the little-endian length and the
  8-bit Fletcher checksum.
- `protocore_ubx_build_poll` writes the poll request of zero length, which asks a receiver to send a
  message.
- `protocore_ubx_parse` checks one frame: the sync characters, the length field against the buffer, and
  the checksum. It gives its class, id and payload.
- `protocore_ubx_ack` reads UBX-ACK-ACK / -NAK.
- `protocore_ubx_u16` / `protocore_ubx_u32` / `protocore_ubx_i32` read the little-endian payload fields.

**The navigation messages.**

- `protocore_ubx_parse_nav_pvt` reads the UBX-NAV-PVT navigation solution, which has all values in one
  message, into a `protocore_ubx_nav_pvt`. Most applications read this message. It holds the GPS/UTC time
  with validity and accuracy, the `fixType`, `gnssFixOK` and the satellite count. It also holds the
  latitude and longitude (1e-7 degree), and the ellipsoid and MSL height with the horizontal and vertical
  accuracy. It also holds the NED and ground velocity with the heading, and the `pDOP`. A u-blox 8 reference frame
  verified it, field by field.
- `protocore_ubx_parse_nav_sat` and `protocore_ubx_nav_sat_get` read the UBX-NAV-SAT of variable length
  (the signal and use of each satellite). The header gives the satellite count. Then each block gives the
  GNSS/SV id, the carrier to noise ratio (`dB-Hz`), the elevation and azimuth, and the pseudorange residual.
  It also gives the flags: the signal quality indicator, and the bit for use in the solution. The code
  checks the length field against the block count.
- `protocore_ubx_parse_nav_timeutc` reads UBX-NAV-TIMEUTC, the validated UTC time solution of the
  receiver, into a `protocore_ubx_nav_time_utc`. It holds the `iTOW`, the estimated time accuracy (ns), and the
  correction of the fraction of a second in ns. It also holds the UTC year, month, day, hour, minute and
  second. It
  also holds the validity byte (`validTOW` / `validWKN` / `validUTC`). The `validUTC` bit means that the
  receiver knows the leap second count, and thus the clock fields are correct. A PTP grandmaster or an SNTP source
  reads this message to set its clock.

**The receiver configuration.**

- `protocore_ubx_build_cfg_msg` writes a CFG-MSG, which sets how often the receiver sends a given message.
  A rate of 0 turns it off, and N sends it on each Nth solution.
- `protocore_ubx_build_cfg_rate` writes a CFG-RATE. It sets the measurement period, the navigation rate
  (for example 200 ms / 5 Hz) and the time reference.

Thus an application turns on NAV-PVT / NAV-SAT, sets the update rate, and then reads what it asked for.

A u-blox module sends UBX and ASCII NMEA on one link. Thus `protocore_ubx_stream_feed` separates them,
byte by byte. It takes the complete UBX frames with a valid checksum out of the stream. It gives each byte
that is not UBX back to the caller, for an NMEA line function. Thus one UART carries both. A guard against
a frame that is too long has the bound PROTOCORE_UBX_MAX_PAYLOAD.

A check against the published u-blox poll frames verifies the frame format and the Fletcher checksum
(UBX-MON-VER `B5 62 0A 04 00 00 0E 34`, UBX-CFG-PRT `... 06 18`). It is pure, with the host test
`native_ubx_codec`.

GNSS receivers are UART breakout boards of low cost. Thus this is a plain HardwareSerial link. Send the
configuration and each poll as UBX, and read the fixes as UBX or NMEA. Use it with `services/timing_position/nmea0183`.
Example: UbloxGnss. See `src/services/timing_position/ubx/ubx.h`.

## UDP

`PROTOCORE_ENABLE_UDP`

The UDP interface: the shared socket state that the datagram client and the listener of a bound port use.
It also has the receive and send rings that `Session.tick()` reads. Default off.

**COAP, DTLS, STATSD, UDP_TELEMETRY, SNMP, SNMP_TRAP, SNMP_V3, SYSLOG, FLOW_EXPORT, PROVISIONING,
NTP_SERVER, DNS_SERVER and HTTP3 need it.** Each of them states the dependency. A build that turns one of
them on without this flag stops at an `#error` that names both flags.

A feature that needs UDP and does not have it can compile and link. It then fills its rings, and sends
nothing on the wire. The explicit dependency stops that. See `src/network_drivers/transport/udp/udp.h`.

## UDP Telemetry

`PROTOCORE_ENABLE_UDP_TELEMETRY`

An optional UDP telemetry send, with no answer. Default off. When set, `services/iot/udp_telemetry` sends metric lines (the InfluxDB line protocol: `measurement field=val,field2=val2`) to a configured collector over UDP, through `Udp.client->sendto`. It uses no heap, and it waits for nothing: there is no ACK and no retry.

It is a good fit to send device metrics to Telegraf, InfluxDB or a log sink. The line build function is pure, and a host test covers it. Only the send touches the network.

## Upload

`PROTOCORE_ENABLE_UPLOAD`

A file upload as a stream: a POST of a body directly to a file on the file system. Default off. When set,
`src/network_drivers/application/upload_service/upload_service.h` registers a POST route. That route streams the request body directly into
a file of the mounted store. Thus the upload never has to fit in RAM. It uses the same
stream hook of the parser as OTA.

When you turn on upload (or OTA / WebDAV), RX_BUF_SIZE goes up to the stream minimum of 8192 by itself.
That occurs in `derived_sizing.h`, also when a board profile sets a smaller value. It is well above a full
TCP receive window.

The transport refuses a segment that does not fit the receive ring, and gets it again later. That is
backpressure with no loss. A ring smaller than one window would stop. Set RX_BUF_SIZE higher for very
large windows. The base value of 1024 is for usual requests, and not for an upload.

## UTMC

`PROTOCORE_ENABLE_UTMC`

An optional codec for the common database of UTMC (Urban Traffic Management and Control). When set, `services/transportation/utmc` builds and reads the HTTP+XML messages of the UTMC common database. A UTMCRequest asks for an object id. A UTMCResponse carries the object value, a data quality flag and a time stamp.

UTMC is the modular framework of the UK, to share traffic data across the systems of a city. It goes over the HTTP server of this library. It is a pure text format. Default off.

## TPM

`PROTOCORE_ENABLE_TPM`

An optional driver for a TPM 2.0 on SPI or I2C. `server/peripherals/tpm` speaks the FIFO interface of the TCG PC
Client Platform TPM Profile 1.06. It moves each command and response through the FIFO in the bursts that the TPM
gives. On SPI it waits through the wait states of the part. On I2C it waits for the guard time between transfers.

- `Tpm.startup` sends `TPM2_Startup`.
- `Tpm.mldsa_primary` makes an ML-DSA key with `TPM2_CreatePrimary`, and `Tpm.mldsa_public` reads it back with
  `TPM2_ReadPublic`.
- `Tpm.sign_begin`, `Tpm.sign_feed` and `Tpm.mldsa_sign_end` sign a message in parts with the sign sequence of
  TPM 2.0 Library v185.
- `Tpm.flush` removes a key or a sequence with `TPM2_FlushContext`.

The private key stays in the TPM. A host test drives a model of a TPM on SPI and on I2C, and compares each signature
with the ML-DSA of this library. Default off.

## VL53L0X

`PROTOCORE_ENABLE_VL53L0X`

An optional VL53L0X optical time-of-flight range sensor. It is a sensor peripheral for the change of a
field, for distance or gesture with no contact. `server/peripherals/vl53l0x` reads the range registers of
the ST VL53L0X.

- `protocore_vl53l0x_range_mm` puts the range byte pair together.
- `protocore_vl53l0x_data_ready` reads the interrupt status byte.
- `protocore_vl53l0x_range_valid` checks the range status field of the device.

The ESP32 binding verifies the model id, starts the continuous range measurement, and reads the distance
over I2C. The range measurement uses the default settings, and the code does not apply the setting blob of
ST. It is a pure codec, and a host test covers it. Default off.

## WAMP

`PROTOCORE_ENABLE_WAMP`

The WAMP message codec. Default off. `services/iot/wamp` is a codec with no heap for the Web Application
Messaging Protocol. That is RPC and PubSub together over WebSocket, with the subprotocol `wamp.2.json`.

It has build functions for HELLO / SUBSCRIBE / UNSUBSCRIBE / PUBLISH / CALL / REGISTER / UNREGISTER /
YIELD / GOODBYE. They write JSON arrays through the shared `JsonWriter`. Options and Details are `{}` by
default, and you give Arguments / ArgumentsKw as JSON literal values.

It also has a positional parser that knows the depth of each element: `protocore_wamp_get_type`,
`protocore_wamp_get_uint`, `protocore_wamp_get_uri` and `protocore_wamp_element`. It gets the message type,
the ids and the URIs out of an inbound WELCOME / SUBSCRIBED / EVENT / RESULT / INVOCATION / ERROR.

A check against the WAMP specification verifies the message codes. It is pure, and a host test covers it.
It runs on the WebSocket layer of this library. The session, subscribe and registration tables belong to
the application. See `src/services/iot/wamp/wamp.h`.

## WAVE

`PROTOCORE_ENABLE_WAVE`

An optional codec for IEEE 1609 WAVE (WSMP and the 1609.2 envelope). When set, `services/transportation/wave` builds and reads the IEEE 1609 frame format of vehicle radio that carries J2735. That is the 1609.3 WSMP header (the version, the `P-encoded` PSID, the length and the payload). It is also the 1609.2 header of the secured message envelope (the version and the content type).

Use it with `services/transportation/j2735`. It is a pure codec, and the DSRC / C-V2X radio is an external module. Default off.

## Wear Leveling

`PROTOCORE_ENABLE_WEARLEVEL`

An optional flash sector selector for wear leveling. When set, `server/storage/wearlevel` gives
`protocore_wearlevel_pick()`. From the write count of each sector, it returns the sector with the least wear, for the
next write. Thus repeated flash and NVS writes go evenly across the region.

The region becomes old evenly, and one block does not wear out first. It is a pure core, and the application owns the
sectors and the stored counts. Default off.

## Web Terminal

`PROTOCORE_ENABLE_WEB_TERMINAL`

A browser terminal in the style of "web serial", over WebSocket (`src/server/web/web_terminal`). It serves
a terminal page that needs nothing else, and a WebSocket endpoint. The output of the device goes to all
connected browsers. The input of a browser goes to a command callback. It needs WEBSOCKET. Default off.

## Web Assets

`PROTOCORE_ENABLE_WEB_ASSETS`

The dashboard, the provisioning form and the captive portal pages of this library, compiled in from flash
(`network_drivers/application/web_assets`). Default off. Each document under `src/web_assets/input/`
becomes one `const` array, and its base name becomes the C symbol. On the ESP32, these arrays live in DROM,
and the server serves them directly from flash.

Thus a device ships a working UI without a file system, a mount or a heap. Change the sources under
`src/web_assets/input/`, and run `src/web_assets/wizard/build_assets.py` again to make the arrays. See
`src/network_drivers/application/web_assets/web_assets.h`.

## WebDAV

`PROTOCORE_ENABLE_WEBDAV`

A WebDAV server (RFC 4918, class 1 and class 2 locks) over the file system. Default off. When set (it needs
FILE_SERVING), `dav()` mounts a part of the FS tree. That part answers the WebDAV methods: OPTIONS, PROPFIND
(Depth 0/1), PROPPATCH, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE and LOCK/UNLOCK. A client (rclone,
cadaver, curl, or a mounted network drive) can browse and change files.

PROPFIND returns a 207 Multi-Status document, which goes out as a stream. A Depth-1 list has each member of
the collection, and one entry at a time is in the memory (PROTOCORE_WEBDAV_BUF_SIZE).

PROPPATCH returns a 207, and each requested property gets 403 Forbidden. The live properties are for read
access only, and there is no store for dead properties. Explorer and Finder send a PROPPATCH of a time stamp
directly after a PUT. With this answer, they do not show an error on a 405.

PUT streams the request body directly to the file, through the shared stream body sink. Thus
BODY_BUF_SIZE does not put a bound on an upload.

A small fixed lock table (PROTOCORE_DAV_LOCK_MAX) enforces the locks. LOCK stores an exclusive or a shared
token (Depth 0 or infinity). A write is a PUT, DELETE, MKCOL, COPY or MOVE. The server refuses a write to a resource with a lock
when its If header does not have the matching token. The answer has the status 423 (`Locked`). UNLOCK needs the token.

Each lock has a Second-3600 time limit, and the code removes it when that time ends. A LOCK with the token in
its If header makes the time limit new again. Read `docs/SECURITY.md` before you give access to it.

## VXI-11

`PROTOCORE_ENABLE_VXI11`

The VXI-11 (TCP/IP Instrument Protocol) codec, over ONC RPC / XDR. Default off.
`services/instrumentation/vxi11` is a codec with no heap for the older LXI instrument transport, which came
before HiSLIP ([PROTOCORE_ENABLE_HISLIP](#hislip)). VXI-11 goes on ONC RPC (Sun RPC, RFC 5531), with XDR
(RFC 4506) over TCP, and it carries SCPI ([PROTOCORE_ENABLE_SCPI](#scpi)).

It gives the ONC RPC frame code, which other code can use:

- `protocore_rpc_record_mark` / `protocore_rpc_parse_record_mark`: the TCP record mark header.
- `protocore_rpc_parse_reply`: the header of an accepted reply, with AUTH_NONE.

This works over XDR, which is big-endian, with a 4-byte alignment and a length prefix. XDR puts no type
smaller than a word on the wire.

It also gives the DEVICE_CORE procedures, with their response parse functions: `protocore_vxi11_build_create_link`
/ `_device_write` / `_device_read` / `_device_readstb` / `_device_clear` / `_device_trigger` /
`_destroy_link` (program `0x0607AF` v1). `_device_clear` removes the data from each I/O buffer of the instrument, and
`_device_trigger` is the `*TRG` of the protocol level. The portmapper call `protocore_vxi11_build_getport`
maps the program to its dynamic TCP port, because the instrument channel is not on a fixed port.

It covers the Device_Flags (`waitlock` / `end` / `termchrset`), the `reason` bits of a read (REQCNT / CHR /
END) and the Device_ErrorCode set. `protocore_vxi11_error_str` gives the name of an error.

A check against the VXI-11 specification and RFC 5531 / 4506 / 1833 verifies the XDR structure layouts,
the procedure numbers and the RPC headers. A check against `python-vxi11` and the Wireshark decoder gives
the same result, with a `create_link` vector that matches byte for byte. It is a pure codec, and a host
test covers it. The TCP connection belongs to the application. See
`src/services/instrumentation/vxi11/vxi11.h`.

## Webhook

`PROTOCORE_ENABLE_WEBHOOK`

An optional outbound webhook, and IFTTT. Default off. It needs HTTP_CLIENT. `services/net/webhook` builds an
`IFTTT Maker` URL and a `value1`/`value2`/`value3` JSON payload, and a host test covers that pure part. It
sends them, or each JSON to each URL, through the outbound `http_client` (POST). Use it to push an event
from the device to IFTTT, a Slack/Discord hook or your own API.

## WebSocket

`PROTOCORE_ENABLE_WEBSOCKET`

The WebSocket support: the frame format of RFC 6455, and the SHA-1/base64 handshake.

`set_ws_origin()` states the origins whose pages can open a WebSocket (RFC 6455 sec 10.2). A handshake from a page
of another site then gets 403. Without this call, the server takes each origin.

## Wi-Fi Capture

`PROTOCORE_ENABLE_PROMISC`

A passive 802.11 capture in promiscuous (monitor) mode. Default off. `protocore_promisc_begin(channel, sink)`
puts the radio in promiscuous mode (`esp_wifi_set_promiscuous`). It gives each frame, with the RSSI and the
channel, to a sink. The capture is strictly passive, with no injection.

Connect the sink to the forward plane (`PROTOCORE_ENABLE_FORWARD`) to send the captured Wi-Fi frames to
another interface. For example, stream them to a wired collector over Ethernet ("capture on Wi-Fi, forward
to Ethernet").

It ships a pure 802.11 MAC header parser (`wifi_frame_parse`). The parser gives the type and subtype, the
`src`/`dst`/`bssid` layout from the `To DS` and `From DS` bits, QoS, the WDS form with 4 addresses, and the
sequence number. It also ships the libpcap frame format (`DLT_IEEE802_11`). Thus a forwarded frame is a
valid PCAP, which a wired Wireshark or tcpdump can read.

The parser and the PCAP frame format are pure, with the host test `native_promisc_dot11`. The start of the
radio is for the ESP32 only. Example: WifiCapture.

## Wi-Fi Roaming

`PROTOCORE_ENABLE_ROAMING`

The decision layer of Wi-Fi roaming. Default off. `network_drivers/datalink/roaming` is the pure policy with
no state that decides if and where to roam, to a better access point. It combines three inputs into one
decision:

- The RSSI of the current link.
- A list of neighbor candidates, from an 802.11k neighbor report or a scan.
- An optional 802.11v BSS Transition Management (BTM) hint from the network.

`protocore_roam_decide` returns a roam or stay decision, with a target BSSID and channel, and a reason. It
uses this order of priority:

1. A BTM with the disassociation imminent flag forces a roam. The target is the preferred candidate of the
   network if the list has it, and else the strongest candidate.
2. Without that flag, a BTM hint wins only if its preferred AP is not weaker than the current link.
3. Else, the code selects the strongest candidate, when the current RSSI is at or below the
   threshold of the caller. That candidate must be stronger than the current link by the hysteresis margin, at least.
   The code never selects the current AP.

This is the layer that combines the inputs. It sits above the simpler RSSI hysteresis helper for two APs
(`protocore_wifi_should_roam`) in the sniffer. It adds the 802.11v steering path, the selection from the
candidate list, and the reason codes.

`protocore_roam_parse_neighbor_report` reads the 802.11k Neighbor Report elements (id 52) that an AP
returns, into that candidate list. It gives the BSSID and the operating channel of each element. It leaves
the RSSI unknown, and the caller fills it after a measurement. Thus a real neighbor report goes directly
into `protocore_roam_decide`.

`protocore_roam_parse_btm_request` reads an 802.11v BSS Transition Management Request action frame into
the BTM hint. It gives the disassociation imminent flag of the Request Mode. When the frame has a list of
preferred candidates, it also gives the BSSID of the target with the top preference. The code finds that
target after the optional BSS Termination Duration and Session Information URL fields.

Thus the two parse functions turn real 802.11k/v frames into the inputs of the decision layer. It is pure,
with the host test `native_roaming`. The scan, the neighbor report request and the 802.11r fast transition
that does the decision live in the Wi-Fi supplicant. See `src/network_drivers/datalink/roaming/roaming.h`.

## Wi-Fi Sniffer

`PROTOCORE_ENABLE_WIFI_SNIFFER`

An optional 802.11 sniffer and traffic analyzer, with roaming that moves across channels. Default off.

- `protocore_wifi_parse` reads an 802.11 MAC header: the type and subtype of the frame control, the flags,
  and the addresses, whose roles depend on ToDS/FromDS.
- `protocore_wifi_stats_*` counts the frames by type, for a traffic panel.
- `protocore_wifi_should_roam` decides when a candidate AP is enough stronger (RSSI hysteresis) to roam
  to it.
- `protocore_wifi_scan_*` is the **dwell schedule of the channel changes**. It sweeps a channel range, and it
  counts the sweeps. It is safe when `protocore_millis()` goes back to zero.
- `protocore_wifi_survey_*` is the **RSSI survey of each channel**. For each channel, it holds the frames
  that it heard, the strongest RSSI, and the BSSID that sent it.
- `protocore_wifi_sniffer_survey_best` returns the strongest _other_ channel. That is the roam candidate
  for `protocore_wifi_should_roam`.

With `PROTOCORE_ENABLE_PROMISC` also set, the live binding (`protocore_wifi_sniffer_begin` / `_tick` /
`_end` + `_stats` / `_survey` / `_scan`) drives the owner of the promiscuous capture (`network_drivers/datalink/promisc`). It
does not install a second radio callback. Its sink reads and counts each captured frame, and adds it to the survey, and
`_tick()` changes the channel on the dwell.

The statistics and the survey have no lock, by design. They use whole word counters, which the radio
callback updates. Thus a reader never stops the capture. A report is a live snapshot, and not a cut at one
instant.

The schedule, the survey, the decode and the decision are pure, with the host test
`native_radio_wifi_sniffer`. Only the radio binding is for the ESP32 only.

**Verified on ESP32-S3 hardware** against live 2.4 GHz traffic. It read 490 frames across 10 channel
sweeps, and did a survey of nine channels with real APs. The roam decision correctly selected the channel at
-31 dBm over the channel at -66 dBm, where it was. Example: WifiSniffer.

## Wi-SUN

`PROTOCORE_ENABLE_WISUN`

An optional connector to a Wi-SUN FAN border router. Wi-SUN FAN is an IPv6/UDP/CoAP mesh that ends at a
border router. Thus the connector uses the IP stack of this library.

`services/radio/wisun` holds a table of the FAN nodes behind the border router: their `protocore_ip`
addresses and their join state. It builds the CoAP client requests to their resources.
`protocore_wisun_build_coap` makes an RFC 7252 header, the Uri-Path options and a payload. The CoAP service
of this library ships only a server. `protocore_wisun_nodes_json` gives the mesh to the web.

The application sends the built PDU over `protocore_udp`. The selected development board only sets the
border router that you use. It is pure, with no heap and no stdlib. Default off.

## Write-Ahead Log

`PROTOCORE_ENABLE_WAL`

An optional write-ahead store for atomic storage from a buffer to flash. It is the base for data stores on
the device (`dbm` / `sqlite` / `nosql`).

`services/storage/wal` puts a CRC-32 on each record (`protocore_wal_record_encode`). At mount,
`protocore_wal_replay` walks a journal image. It stops at the first record with a bad magic, a failed CRC,
or a short tail. That is the torn write that a power loss leaves. Thus a crash costs at most the last
record after the last checkpoint.

On top of that codec, `protocore_wal_store` adds a durable log that you can mount, over a block device
interface. That interface (`WalDev`) has a function pointer for each of three operations, and thus it binds to each `fs::FS`: an SD
card or the flash filesystem.

The store adds the records one after the other. `protocore_wal_store_checkpoint` does the commit of them together. It
changes an A/B superblock, and that is the single durable pointer move. At mount, the store selects the
most recent valid superblock, and does a replay of the tail after it. Thus it still gets back the records
that it added after the last checkpoint. A torn superblock goes back to the other copy.

Its design follows the measured limits of SD over SPI in `docs/FEATURE_PERFORMANCE.md`. Add the records one
after the other, in pages of ~32 KiB, and do a checkpoint each ~128-256 KiB. Never write small durable
parts at random positions.

It is pure. A host test covers the CRC-32 check vector, and the recovery of a torn or short tail. It also
covers the durability of a checkpoint, and the fallback of the superblock. `protocore_wal_fs.h` binds the interface to
a real `fs::FS` file. That file has its size set first, and the code uses random access over `File::seek`
and `File::flush`.

**Verified on hardware**, on an SD card over SPI, for the whole path. The checkpoint recovery, the drop of a
torn tail, and the storage of the payload byte for byte all pass. The data also stays across a reset
of the chip. It uses no heap. Default off.

## WS Client

`PROTOCORE_ENABLE_WS_CLIENT`

An outbound WebSocket client (RFC 6455). Default off. When set, `src/services/net/ws_client/ws_client.h`
connects to a remote `ws://` WebSocket endpoint. With `WsClientV.handshake.secure`, it connects to a `wss://`
endpoint. That needs `PROTOCORE_ENABLE_TLS_CLIENT` and a server that you trust (see
[TLS Client](#tls-client)).

It does the client handshake of RFC 6455 (Sec-WebSocket-Key/Accept). It sends masked text and binary
frames, and it gets the frames of the server through a callback. `WsClient.close` sends a Close frame. The loop
then waits for the server to close the connection, for `PROTOCORE_WS_CLIENT_CLOSE_MS` at most. The client is for
a stream to a cloud dashboard, or for control in both directions. A host test can cover the frame and handshake codec.

## WS Deflate

`PROTOCORE_ENABLE_WS_DEFLATE`

The WebSocket `permessage-deflate` extension (RFC 7692): compression in both directions. When set, and when
WEBSOCKET is on, the server accepts the `permessage-deflate` extension in the negotiation.

It does the decompression of the inbound compressed (RSV1) messages through an INFLATE with a bound
(`network_drivers/presentation/codec/inflate`). It compresses the outbound data frames through a DEFLATE with a
bound (`network_drivers/presentation/codec/deflate`). Both take their table memory from the shared arena of
each dispatch.

The negotiation uses `{client,server}_no_context_takeover`, and thus each message has its own compression.
No window goes from one message to the next. The code sends an outbound frame uncompressed when the
compression does not make it smaller, and the RSV1 flag of each message allows this. Default off.

## X.509

`PROTOCORE_ENABLE_X509`

The parse of RFC 5280 certificates, for a TLS connection that does the authentication by a certificate
chain. Default off. `crypto/x509/x509` reads one Certificate from the DER of the caller, and reports it as
a VIEW. Each field is a pointer into the encoding of the caller, and a length. A certificate costs only the
structure, and the encoding must stay longer than the view.

It reports the bytes of the TBSCertificate with no change, because the signature covers them (sec
4.1.1.2). It does the name match of RFC 9525 sec 6 only from the `dNSName` entries of the
`subjectAltName`, and never from the common name of the subject.

It verifies nothing itself. The chain checks and the signature check are in `crypto/x509/x509_verify`. The
algorithm identifiers and the view from the parse are in `crypto/x509/x509_types`. A raw public key build needs
those types, and it does not need this parser.

The portable TLS 1.3 code selects the credential for each connection. Give `ca_der` in the
`TlsConnConfig`, and the code reads the chain of the peer, verifies it to that anchor and matches the
name. Leave it null, and the peer does the authentication by its raw public key of RFC 7250
(PROTOCORE_ENABLE_TLS_RPK).

With this flag off, the code REFUSES a connection that gives `ca_der`. It does not go quietly to the raw
public key path. It is pure, and a host test covers it. It uses no RAM of its own.

## XMPP

`PROTOCORE_ENABLE_XMPP`

An optional XMPP (RFC 6120) stanza codec. When set, `services/iot/xmpp` builds each stanza
`<stream:stream>` / `<message>` / `<presence>` / `<iq>`, with correct XML escapes, into a buffer of the
caller. It reads the element name of a stanza, and an attribute value, from a received stanza. Thus a
device is an IoT XMPP client.

It is a pure text format. TLS and SASL use the TLS path of the client, and the IoT XEPs are layers inside
`<iq>`. Default off.

## Z-Wave

`PROTOCORE_ENABLE_ZWAVE`

The frame codec of the Z-Wave Serial API (a gateway plugin of v5). Default off. `services/radio/zwave` is
the Serial API of the host side, for a Silicon Labs 500 / 700 series Z-Wave controller over UART. Thus a
Z-Wave mesh connects to the web.

A data frame is `SOF (0x01) | LEN | Type | Command | Data | Checksum`. LEN counts the bytes from Type to
Checksum. Type is 0x00 (REQ) or 0x01 (RES). The checksum is `0xFF`, with an XOR of each byte from LEN to the
last data byte. Single byte frames give the flow control: ACK (0x06), NAK (0x15) and CAN (0x18).

`protocore_zwave_build_frame` puts a function command together (GetVersion, SendData, AddNodeToNetwork,
...). `protocore_zwave_parse_frame` finds and verifies a response. It returns the length, a signal for more
bytes, or a signal to find the frame start again. `protocore_zwave_is_ack` / `_nak` / `_can` /
`protocore_zwave_build_ack` cover the control bytes. The payload of each command belongs to the
application.

Get the source node id and the payload from an ApplicationCommandHandler report. Then send them to the
network side with `protocore_gateway_uplink()`. It is pure, and you carry the bytes over your UART. A host
test checks it against the documented GetVersion frame (`01 03 00 15 E9`) and its XOR checksum. The
example ZWaveGateway connects a real controller. See `src/services/radio/zwave/zwave.h`.

## Zigbee

`PROTOCORE_ENABLE_ZIGBEE`

The Zigbee EZSP / ASH frame codec (a gateway plugin of v5). Default off. `services/radio/zigbee` is the ASH
(Asynchronous Serial Host, UG101) data link layer. It carries EZSP frames to a Silicon Labs EmberZNet
network co-processor over UART. Thus a Zigbee network connects to the web.

Each ASH frame is `[control | payload | CRC-16/CCITT]`. The code does the stuffing of the reserved control
bytes (Flag 0x7E, Escape 0x7D, XON/XOFF, Substitute, Cancel). Thus they never occur in the body. The
Flag byte ends the frame.

`protocore_ash_frame_encode` puts a control byte and a payload into a frame, with the stuffing and the CRC.
`protocore_ash_frame_decode` finds the flag, removes the stuffing, and verifies the CRC. It returns the
bytes that it used, a signal for more bytes, or a signal to find the frame start again.
`protocore_ash_crc16` is the shared checksum.

Send the EZSP payload of a DATA frame with a received message to the network side, with
`protocore_gateway_uplink()`. The decode of the EZSP command itself belongs to the application. It is
pure, and you carry the bytes over your UART. A host test checks it against the documented ASH RST frame
(`C0 38 BC 7E`), the CRC-16 (`0x38BC`), and the byte stuffing in both directions. The example
ZigbeeGateway connects a real NCP. See `src/services/radio/zigbee/zigbee.h`.
