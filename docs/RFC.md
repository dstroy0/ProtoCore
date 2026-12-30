# RFC Compliance

This document gives the standards conformance of ProtoCore for these parts:

- HTTP/1.1: the request parse, the response build, keep-alive and Range.
- Authentication: Basic, Digest and JWT.
- WebSocket (server and client), TLS, CoAP, SNMP, Modbus TCP, OPC UA and syslog.
- The outbound HTTP and MQTT clients, and the behavior on errors.

The SSH conformance is in [SSH.md](SSH.md), and the TLS posture is in [SECURITY.md](SECURITY.md).
[STANDARDS.md](STANDARDS.md) tracks HTTP/2 (RFC 9113 / HPACK) and the HTTP/3 stack (QUIC RFC 9000,
QUIC-TLS RFC 9001, HTTP/3 RFC 9114, QPACK RFC 9204).

## HTTP/1.1 request parsing (RFC 7230)

The parser enforces these rules, byte by byte, while it reads the request:

<details>
<summary><b>HTTP/1.1 Parsing Conformance Table</b></summary>

| Field              | Allowed characters                                                   | RFC reference | Violation response                  |
| ------------------ | -------------------------------------------------------------------- | ------------- | ----------------------------------- |
| Method             | `tchar` (`` ALPHA DIGIT ! # $ % & ' * + - . ^ _ ` \| ~ ``)              | §3.1.1        | 400                                 |
| Path / Query       | `VCHAR` (%x21–7E)                                                    | RFC 3986 §3.3 | 400                                 |
| Header field-name  | `tchar`                                                              | §3.2          | 400                                 |
| Header field-value | `VCHAR`, SP, HTAB, obs-text (%x80–FF)                                | §3.2          | 400                                 |
| Request target     | `/path`, `*` or `http(s)://host/path`; the host replaces `Host`      | RFC 9112 §3.2 | 400                                 |
| Path length        | ≤ `MAX_PATH_LEN − 1` bytes                                           | §3.1.1        | 414                                 |
| Body size          | ≤ [`BODY_BUF_SIZE`](@ref BODY_BUF_SIZE) bytes (via `Content-Length`) | §3.3.2        | 413                                 |
| Content-Length     | Must be `1*DIGIT`; conflicting duplicates rejected                   | §3.3.2        | 400                                 |
| Host header | Required for HTTP/1.1; more than one always rejected; the value is a host with an optional port | RFC 9112 §3.2 | 400 |
| Transfer-Encoding  | `chunked`, one time and last; not with `Content-Length` or HTTP/1.0 | §6.1, §6.3 | 400 |
| Other coding | A coding such as `gzip` before `chunked` | §6.1 | 501 |
| Chunk extras | ≤ `PROTOCORE_HTTP_CHUNK_EXTRA_MAX` bytes of extensions and trailer fields | §7.1.1 | 400 |
| Query length | ≤ `MAX_QUERY_LEN − 1` bytes | §3 | 414 |
| HTTP version | `HTTP/1.x`; a minor version above 1 counts as 1. Another form gets 400 | RFC 9112 §2.3 | 505 for another major version |

</details>

Additional behaviors:

- A CR in the middle of a header `field-name` → 400
- The parser removes a leading SP/HTAB in a header value, as the OWS rules say (§3.2.3).
- The parser reads and drops each header after [`MAX_HEADERS`](@ref MAX_HEADERS), and it does not
  reject the request.
- The parser ignores an empty line in front of the request line (RFC 9112 §2.2).
- A client that sends `Expect: 100-continue` gets a `100 Continue` before its body, on HTTP/1.1, HTTP/2 and
  HTTP/3 (RFC 9110 §10.1.1).
- The parser reads a chunked request body, and `content_length` then has the length of the body. It drops the
  chunk extensions and the trailer fields. A handler for a file or an image gets the data of the body only.
- [`PROTOCORE_ENFORCE_HOST_HEADER`](@ref PROTOCORE_ENFORCE_HOST_HEADER) (default `1`) controls the Host
  rule. Set it to `0` to accept HTTP/1.1 requests with no Host header. The rules for more than one Host
  and for Content-Length are always on. The detection of `Host` does not depend on the `MAX_HEADERS`
  storage cap.

## HTTP/1.1 response generation (RFC 7230 §3.3, §4.1)

**HTTP keep-alive** ([`PROTOCORE_ENABLE_KEEPALIVE`](@ref PROTOCORE_ENABLE_KEEPALIVE), default on)
answers a request with a clean parse with `Connection: keep-alive`. It uses the connection again for the
next request (persistent connections, RFC 7230 §6.3).

- HTTP/1.1 stays open unless the client sends `Connection: close`.
- HTTP/1.0 closes unless the client sends `Connection: keep-alive`.
- An error or a parse that does not complete (400/413/414) always closes, because the server does not know the start
  of the next request.

Each connection serves [`PROTOCORE_KEEPALIVE_MAX_REQUESTS`](@ref PROTOCORE_KEEPALIVE_MAX_REQUESTS)
requests at most, as a fairness bound. The time limit sweep still takes back each idle connection. The
server reads the pipelined requests that are already in the buffer, in order.

<details>
<summary><b>Response Conformance Table</b></summary>

| Behavior                                  | RFC reference | Notes                                                                                                                                                                                       |
| ----------------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Content-Length` on fixed-size responses  | 7230 §3.3.2   | `send_text()` / `send_bin()` / `send_empty()` / `redirect()` / `send_template()` |
| Chunked transfer-encoding (streamed body) | 7230 §4.1     | `send_chunked()`: `Transfer-Encoding: chunked`, `<hexlen>\r\n<data>\r\n` chunks, `0\r\n\r\n` terminator                                                  |
| `HEAD` suppresses body, keeps headers     | 7231 §4.3.2   | applies to chunked too (the `Transfer-Encoding` header is sent, but no chunks)                                                                                                              |

</details>

The two directions have the chunked coding. The parser reads it in a **request**, and
`send_chunked()` sends a **response** with it.

## HTTP authentication (RFC 7235)

A route with credentials answers each request with no authentication with `401 Unauthorized`,
`WWW-Authenticate` and `Connection: close`. Thus a client gets exactly one guess for each TCP connection,
which is a bound against brute force.

<details>
<summary><b>Authentication Conformance Table</b></summary>

| Scheme | RFC  | Challenge / verification                                                                                                                                                                                                                 |
| ------ | ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Basic  | 7617 | `WWW-Authenticate: Basic realm="…"`; the base64 `user:pass` is decoded with an output-capacity guard before comparison.                                                                                                                  |
| Digest | 7616 | `Digest` with `algorithm=SHA-256`, `qop="auth"`. `HA1=SHA256(user:realm:pass)`, `HA2=SHA256(method:uri)`, `response=SHA256(HA1:nonce:nc:cnonce:qop:HA2)`. The server nonce is regenerated each `begin()` from the ESP32 hardware CSPRNG. |

</details>

The code does not track the Digest nonce count (`nc`) against a replay. That needs a state for each
client, which does not agree with the single shared server nonce on a device with 1-2 clients. The new
nonce at each `begin()` puts a bound on the replay window.

## WebSocket framing (RFC 6455)

<details>
<summary><b>WebSocket Framing Conformance Table</b></summary>

| Rule                                            | Section | Behavior                                    |
| ----------------------------------------------- | ------- | ------------------------------------------- |
| Client→server frames must be masked             | §5.1    | Unmasked frame → Close 1002, fail           |
| Reserved opcodes rejected                       | §5.2    | Opcode ∉ {0,1,2,8,9,A} → Close 1002         |
| RSV2/RSV3 must be zero                          | §5.2    | RSV2/RSV3 set → Close 1002                  |
| RSV1 reserved unless deflate negotiated         | §5.2    | RSV1 set without permessage-deflate → 1002  |
| Control frames ≤ 125 bytes                      | §5.5    | Oversized control frame → Close 1002        |
| Control frames must not be fragmented           | §5.5    | Control frame with FIN=0 → Close 1002       |
| Payload ≤ [`WS_FRAME_SIZE`](@ref WS_FRAME_SIZE) | §5.2    | Oversized / 64-bit length → Close 1009      |
| Handshake version negotiation                   | §4.2.1  | Missing/≠ `13` → 426 with supported version |

</details>

The server puts the fragments of a data message (continuation frames, §5.4) together in the buffer of the
connection. It delivers the message when the FIN frame arrives. Control frames can come between the
fragments. The complete message must fit in `WS_FRAME_SIZE`, or the server sends Close 1009.

### permessage-deflate (RFC 7692)

Optional message compression ([`PROTOCORE_ENABLE_WS_DEFLATE`](@ref PROTOCORE_ENABLE_WS_DEFLATE), default
off). When the client offers `permessage-deflate`, the server accepts it with
`client_no_context_takeover; server_no_context_takeover`. Thus each message has its own compression.

The server does the decompression of a compressed message (RSV1 set on its first frame) before delivery.
It uses an RFC 1951 decompression function with a bound, whose tables come from the shared work arena of each dispatch. The
code adds the `0x00 0x00 0xff 0xff` marker (§7.2.2) itself.

The compressed input and the decompressed output must both fit `WS_FRAME_SIZE`, or the server sends Close
1009. A malformed stream closes with 1002. An outbound frame goes uncompressed when the compression does
not make it smaller (§6 allows this).

## Transport security - TLS (RFC 5246 / 8446)

Optional HTTPS ([`PROTOCORE_ENABLE_TLS`](@ref PROTOCORE_ENABLE_TLS), default off), with no heap. The TLS
engine of this library (`src/network_drivers/tls/`) does TLS 1.3 (RFC 8446). Its cipher suite is
`TLS_AES_128_GCM_SHA256` or `TLS_AES_256_GCM_SHA384`, with X25519 for the key exchange.

The server credential is an Ed25519 raw public key (RFC 7250): a 32-byte public key and the 32-byte seed
that matches it. `begin_tls()` / `tls_cert()` load them.
When TLS is on, `wss://` and the Server-Sent Events over TLS use the same TLS record layer. The
TLS layer encrypts the WebSocket upgrade and each frame or event after it, and the handler code sees no
difference. The server does not ask for a client certificate.

**Session resumption**: with [`PROTOCORE_ENABLE_TLS_RESUMPTION`](@ref PROTOCORE_ENABLE_TLS_RESUMPTION),
the server sends one NewSessionTicket after each full handshake (RFC 8446 sec 4.6.1). A client that offers
the ticket again gets a handshake from its PSK and a new X25519 exchange (`psk_dhe_ke`, sec 4.2.9), with no
certificate. A binder that does not verify ends the handshake with `decrypt_error`.

## SNMP agent (RFC 1157 / 1901 / 3416 / 2578 / 1213)

The optional SNMP agent ([`PROTOCORE_ENABLE_SNMP`](@ref PROTOCORE_ENABLE_SNMP), default off) is on UDP
port 161, through the UDP service of the transport layer. It has an ASN.1 BER codec with no heap, and a
fixed MIB table. Conformance:

- **Message format (RFC 1157 §3 / RFC 1901):** the `SNMPv1` (version 0) and `SNMPv2c` (version 1)
  messages, with a community: `SEQUENCE { version, community, PDU }`. The agent drops a request with no
  signal when its community matches neither the read-only community nor the read-write community.
- **SNMPv3 / USM (RFC 3412 / 3414, optional `PROTOCORE_ENABLE_SNMP_V3`):**
    - The v3 message format (`msgGlobalData` + `msgSecurityParameters` + `scopedPDU`).
    - The engine discovery (Report `usmStatsUnknownEngineIDs`), and the time window (`engineBoots` /
      `engineTime`).
    - The authentication `usmHMAC192SHA256` (HMAC-SHA-256, RFC 7860) and the privacy `usmAesCfb128`
      (AES-128-CFB, RFC 3826), with the key localization of RFC 3414 §2.6.
    - The agent sends the inner PDU, after the authentication and the decrypt, through the same MIB core
      as v1/v2c.
- **ASN.1 BER (X.690 / RFC 2578 types):** the TLV encoding of definite length for `INTEGER`,
  `OCTET STRING`, `EMBED_NULL`, `OBJECT IDENTIFIER` and `SEQUENCE`. In an `OBJECT IDENTIFIER`, the first two
  arcs pack as `40·a+b`, and each `sub-identifier` is in base 128.
- It also covers the SMI application types `Counter32` / `Gauge32` / `TimeTicks` / `IpAddress` /
  `Opaque`. Integers use the minimal `two's complement` form. An unsigned application type adds a leading
  `0x00` when the high bit is 1.
- **PDU operations (RFC 1157 §4 / RFC 3416 §4):** `GetRequest`, `GetNextRequest`, `GetBulkRequest`
  (v2c) and `SetRequest`. The agent answers each with a `GetResponse` that sends back the request id.
    - A v2c read reports an exception for each varbind (`noSuchObject` / `endOfMibView`). A v1 read
      reports `error-status` / `error-index` (`noSuchName`).
    - The read-write community gives the authorization for `Set`. It uses `error-status` (`noAccess` /
      `notWritable` / `wrongType`) in both versions.
    - `GetBulk` obeys `non-repeaters` / `max-repetitions`, with a limit so that the response is never
      more than `SNMP_MAX_VARBINDS`. A response that is too large becomes `tooBig`.
- **Notification messages (RFC 3416 §4.2.6, optional `PROTOCORE_ENABLE_SNMP_TRAP`):** the outbound
  `SNMPv2-Trap` and `InformRequest` PDUs. Each starts with `sysUpTime.0` (TimeTicks) and `snmpTrapOID.0`
  (the trap OID), and then each `varbind` of the caller follows.
- SNMPv2c uses the community envelope. An SNMPv3 trap is USM `authPriv`, built from the engine ID and
  the localized keys of the agent. That is the same message construction as for v3 responses.
- **MIB (RFC 1213):** the standard `system` group (`1.3.6.1.2.1.1`): `sysDescr`, `sysObjectID`,
  `sysUpTime` (`TimeTicks`), `sysContact`, `sysName`, `sysLocation` and `sysServices`. It also has each
  application object registered under a private enterprise `subtree`. `GetNext` / `GetBulk` walk the objects
  in lexical OID order.

The decode, dispatch and encode core ([`protocore_snmp_agent_process()`](@ref protocore_snmp_agent_process))
does not depend on the transport, and a host test covers it. Only the UDP socket is for the ESP32 only. For
the security properties of SNMP (community strings as plaintext, no v1/v2c authentication), see
[SECURITY.md](SECURITY.md).

## HTTP Range requests (RFC 7233)

Optional ([`PROTOCORE_ENABLE_RANGE`](@ref PROTOCORE_ENABLE_RANGE), default off, and it needs the file
server). A served file sends `Accept-Ranges: bytes`.

The server answers a request with one range (`Range: bytes=A-B`, `bytes=A-` or `bytes=-N`) with
`206 Partial Content` and `Content-Range: bytes A-B/size`. It moves to the position in the file, and
streams only the requested bytes. Thus a download can continue after a stop, and a media player can move
in the file.

A range that the server cannot satisfy gets `416 Range Not Satisfiable`, with
`Content-Range: bytes */size`. A request with more than one range (separated by commas) gets a full `200`
response, which RFC 7233 §3.1 explicitly allows. A malformed `Range`, or no `Range`, also gets a full
`200`.

## WebDAV (RFC 4918)

Optional ([`PROTOCORE_ENABLE_WEBDAV`](@ref PROTOCORE_ENABLE_WEBDAV), default off, and it needs the file
server). `dav()` mounts a part of the file system tree that answers the WebDAV methods. They add to HTTP,
and thus a client can manage files:

- **OPTIONS** sends `DAV: 1, 2` and the supported `Allow` set.
- **PROPFIND** (Depth `0` or `1`) returns `207 Multi-Status`, with one `<D:response>` for each resource.
  Each has `resourcetype` (collection or empty), `getcontentlength`, `getcontenttype`, and an RFC 1123
  `getlastmodified`.
- A Depth-1 list has each member of the collection (sec 9.1). It goes out as a stream, with one entry at a time in a
  buffer of `PROTOCORE_WEBDAV_BUF_SIZE`. A host test covers the build function and the XML escapes.
- **PROPPATCH** returns a `207`, and each requested property gets `403 Forbidden`. The live properties are
  for read access only, and there is no store for dead properties.
- **GET / HEAD** stream a file, through the file server path.
- **PUT** streams the request body directly to the file, as it arrives (`201 Created` /
  `204 No Content`). Thus `BODY_BUF_SIZE` does not put a bound on an upload.
- **DELETE** removes a file, or a collection with all that it contains (`204`). **MKCOL** adds a
  collection.
- **COPY** (files and collections, with all that they contain, and with `Depth: 0`/`infinity`) and
  **MOVE** obey `Destination` and `Overwrite`. `F` gives `412 Precondition Failed`.
- **LOCK / UNLOCK** use a small fixed lock table (`PROTOCORE_DAV_LOCK_MAX`). LOCK stores an exclusive or a
  shared token (Depth `0` or `infinity`). The server refuses a write to a resource with a lock when the
  If header does not have the matching token, and the answer is `423 Locked`. UNLOCK needs the token.
- Each lock has a `Second-3600` time limit, and the code removes it when that time ends. A LOCK with the
  token in its If header makes the time limit new again.

PROPFIND rejects `Depth: infinity` with `403` and the `propfind-finite-depth` precondition (RFC 4918 §9.1.1).
Thus a client never reads a list of one level as complete. A destination outside the mount gives
`502 Bad Gateway`. Use a
share that a client can write with route authentication, HTTPS and the accept throttle.

## Modbus TCP slave (Modbus Application Protocol v1.1b3)

The optional Modbus TCP server ([`PROTOCORE_ENABLE_MODBUS`](@ref PROTOCORE_ENABLE_MODBUS), default off), on
port 502. The server checks the MBAP header (Transaction Id, Protocol Id = 0, Length, Unit Id), and sends
it back. It sends the PDU to a fixed BSS data model of coils, discrete inputs, holding registers and input
registers.

The supported function codes are:

- 0x01 Read Coils, 0x02 Read Discrete Inputs, 0x03 Read Holding Registers, 0x04 Read Input Registers.
- 0x05 Write Single Coil, 0x06 Write Single Register, 0x0F Write Multiple Coils, 0x10 Write Multiple
  Registers.

A function that the server does not support returns the exception 0x01 (Illegal Function). An address out of range returns
0x02 (Illegal Data Address), and a bad quantity or value returns 0x03 (Illegal Data Value).

The codec ([`protocore_modbus_process_adu()`](@ref protocore_modbus_process_adu)) does not depend on the
transport, and a host test covers it. The PROTO_MODBUS connection handler does the TCP frame format: one
ADU for each MBAP length, pipelined out of the RX ring.

The application reads and writes the model with the access functions.
[`protocore_modbus_on_write()`](@ref protocore_modbus_on_write) tells it about each write of a client.
Modbus has no authentication and no encryption. Thus run it only on a control network that you trust.

## CoAP server (RFC 7252)

The optional Constrained Application Protocol endpoint
([`PROTOCORE_ENABLE_COAP`](@ref PROTOCORE_ENABLE_COAP), default off), with no heap, on UDP/5683.

The message layer:

- A Confirmable (CON) request gets a `piggybacked` ACK.
- A Non-confirmable (NON) request gets a NON response.
- A malformed or empty CON gets a Reset (RST).

The parser reads the 4-byte header and the token (≤ 8 bytes), the options with delta encoding (Uri-Path,
Uri-Query, Uri-Host, Uri-Port, Content-Format, Accept), and the `0xFF` payload marker. It then sends GET/POST/PUT/DELETE to a fixed
resource table, by the Uri-Path that it puts together again. The codec (`protocore_coap_server_process()`)
does not depend on the transport, and a host test covers it. Only the UDP socket is for the ESP32 only.

**Resource discovery (RFC 6690):** a GET to `/.well-known/core` returns the registered resources in CoRE
Link Format (`application/link-format`, Content-Format 40), for example `</hello>,</time>`. A large list
goes in pages, with Block2. A request to it that is not a GET gets `4.05 Method Not Allowed`.

**Resource observation (RFC 7641, optional
[`PROTOCORE_ENABLE_COAP_OBSERVE`](@ref PROTOCORE_ENABLE_COAP_OBSERVE)):** a GET with the Observe option
(value 0) registers the client as an observer. The registration response, and each notification after it,
carry the Observe option with a sequence that only goes up.

[`protocore_coap_notify()`](@ref protocore_coap_notify) makes the resource again, and pushes a NON
notification to each observer from the port of the server. Thus the client matches it by the token and
the endpoint. A GET with Observe (1), a Reset, a failed send, or an error of the resource removes an observer.

**Block-wise transfer (RFC 7959, optional
[`PROTOCORE_ENABLE_COAP_BLOCK`](@ref PROTOCORE_ENABLE_COAP_BLOCK)):** the Block2 (descriptive) and Block1
(control) options carry each transfer that is larger than one datagram.

- **Response.** The server serves a representation larger than its maximum block size one block at a
  time. It does the same for each request with a Block2 option. It makes the idempotent resource again,
  and takes out the requested block number. It limits a block size of the client that is too large to its
  own maximum, and sets the More bit until the last block.
- **Request.** The server puts a chunked POST/PUT payload together in a single buffer. It sends the
  acknowledgment `2.31 Continue` for each block before the last one. The last block sends the whole payload to the
  handler.
- It puts together one transfer at a time. A block out of order gives `4.08 Request Entity Incomplete`,
  and a block that is too large gives `4.13 Request Entity Too Large`. The server does not send
  Size1/Size2.

## OPC UA Binary server (IEC 62541 / OPC UA Part 4 + Part 6)

The optional OPC UA Binary server ([`PROTOCORE_ENABLE_OPCUA`](@ref PROTOCORE_ENABLE_OPCUA), default off),
with no heap, on TCP/4840 (`listen(4840, PROTO_OPCUA)`). The transport is UA-TCP /
UA-SecureConversation (Part 6). Each message is `MessageType + chunk + MessageSize`.

A secure message carries `SecureChannelId + SymmetricSecurityHeader(TokenId) +
SequenceHeader(SequenceNumber, RequestId)` before the body. The SecureChannelId field is mandatory, and
a compliant client rejects a message with no SecureChannelId. The supported flow:

- **Discovery / transport:** the `HEL`/`ACK` handshake (the negotiation of the buffer size), `OPN`
  OpenSecureChannel (the server gives a SecureChannelId and a security token), and `GetEndpoints`, which
  offers one endpoint.
- **Session (Part 4 §5.6):** `CreateSession` (it gives a SessionId and an AuthenticationToken, and returns
  ServerEndpoints) and `ActivateSession`.
- **Attribute / view services:** `Read` (Part 4 §5.10) and `Write` read and write the scalar
  `Variant`/`DataValue` (Boolean, Int32, UInt32, Float, Double, String). `Browse` (Part 4 §5.8.2) returns
  each `ReferenceDescription`.
- The application gives the address space through registered resolver functions
  ([`protocore_opcua_set_read_handler`](@ref protocore_opcua_set_read_handler) /
  [`protocore_opcua_set_write_handler`](@ref protocore_opcua_set_write_handler) /
  [`protocore_opcua_set_browse_handler`](@ref protocore_opcua_set_browse_handler)). An unknown NodeId gives
  `BadNodeIdUnknown`.
- **Teardown / errors:** `CloseSession`, `CLO` CloseSecureChannel (which closes the socket), and a
  `ServiceFault` (`BadServiceUnsupported`) for each service that it does not support. Thus a client does not stop and
  wait.

The codec of the built-in types, the frame format, and the build function of each service message do not
depend on the transport. Host tests cover them. Only
[`protocore_opcua_rx()`](@ref protocore_opcua_rx) (the PROTO_OPCUA data handler) is for the ESP32 only.

A client from a third party (Python `asyncua`) verified the interoperability. It connected (handshake →
secure channel → session → activate), did a browse of the Objects directory, and read and wrote live
values. An
optional matching **client** ([`PROTOCORE_ENABLE_OPCUA_CLIENT`](@ref PROTOCORE_ENABLE_OPCUA_CLIENT),
`services/opcua/opcua_client`) builds the requests and reads the responses, for each transport.

**Security properties:** the SecurityPolicy is `None`. The messages have no signature and no encryption,
and the user identity is Anonymous. Thus, as for SNMP v1/v2c, run the OPC UA endpoint only on a network
that you trust, or behind a separate security layer. The code does not have the
Sign / SignAndEncrypt policies.

## Remote logging - syslog (RFC 5424)

The optional syslog client ([`PROTOCORE_ENABLE_SYSLOG`](@ref PROTOCORE_ENABLE_SYSLOG), default off), over
UDP. Each line is `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG`. There,
`PRI = facility*8 + severity`, and TIMESTAMP / PROCID / MSGID / STRUCTURED-DATA are the NILVALUE `-`,
because the device has no wall clock and no PID.

The client sends and does not wait for an answer. A host test covers the format function
([`protocore_syslog_format()`](@ref protocore_syslog_format)), and the UDP service of the transport layer
sends the datagram.

## JWT bearer tokens (RFC 7519 / 7515 / 7518)

Optional ([`PROTOCORE_ENABLE_JWT`](@ref PROTOCORE_ENABLE_JWT), default off). It verifies a JSON Web Token
(RFC 7519) in the compact JWS form (RFC 7515):
`base64url(header).base64url(payload).base64url(signature)`, with `alg=HS256` (HMAC-SHA-256, RFC 7518).

The code calculates the signature over `header.payload` again, and compares it in constant time
([`Jwt.verify_bearer()`](@ref JwtNs::verify_bearer)). The handler can read integer claims such as `exp`
through [`Jwt.claim_int()`](@ref JwtNs::claim_int), and enforce them. The parser holds the full
`Authorization` header, because a bearer token is longer than the usual cap of a header value. For the
warning about the shared secret, see [SECURITY.md](SECURITY.md).

## MQTT 3.1.1 client (OASIS)

The optional persistent client for publish and subscribe
([`PROTOCORE_ENABLE_MQTT`](@ref PROTOCORE_ENABLE_MQTT), default off). The conformance to the OASIS MQTT
3.1.1 specification:

- **Packet frames (§2):** the header with the 2-bit flags and the `Remaining Length` field, which is an
  integer of variable length. Also the UTF-8 strings with a length prefix.
- All the control packets: CONNECT/CONNACK, PUBLISH, PUBACK/PUBREC/PUBREL/PUBCOMP, SUBSCRIBE/SUBACK,
  UNSUBSCRIBE/UNSUBACK, PINGREQ/PINGRESP and DISCONNECT.
- **CONNECT (§3.1):** protocol level 4, Clean Session, keep-alive, an optional user name and password,
  and an optional Last Will (topic / message / QoS / retain).
- **Quality of Service (§4.3):** QoS 0 (at most once), and QoS 1 (PUBLISH/PUBACK, with an outbound DUP
  retransmission until the acknowledgment). Also QoS 2: the exchange of four packets
  PUBLISH/PUBREC/PUBREL/PUBCOMP in both directions, and the removal of each inbound duplicate by the
  packet id. A pool with a bound holds each outbound QoS 1/2 message that waits for its acknowledgment.
- **Keep-alive (§3.1.2.10):** the client sends a PINGREQ when the link is idle. It drops the connection if
  no PINGRESP comes back in the keep-alive window.
- `mqtts://` runs over the TLS client ([`PROTOCORE_ENABLE_TLS_CLIENT`](@ref PROTOCORE_ENABLE_TLS_CLIENT)). Without
  that feature, or with no broker that you trust, the client refuses the connect. It does not use
  plaintext in its place.
- The inbound QoS 2 flow uses method A: delivery on PUBLISH, and the removal of each duplicate by id until
  PUBREL. The packet codec does not depend on the transport, and a host test covers it
  (`env:native_mqtt`).

## WebSocket client (RFC 6455)

Optional ([`PROTOCORE_ENABLE_WS_CLIENT`](@ref PROTOCORE_ENABLE_WS_CLIENT), default off)
outbound client. The device is a WebSocket client of a remote endpoint:

- **Opening handshake (§4.1-4.2):** it sends an HTTP/1.1 Upgrade GET with a random `Sec-WebSocket-Key`
  and `Sec-WebSocket-Version: 13`. It verifies the `Sec-WebSocket-Accept` of the `101` response:
  `base64(SHA-1(key + GUID))`.
- **Frames (§5):** each frame from the client to the server has a mask with a new random key (§5.3). The
  client reads the frames of the server with no mask. It covers the text, binary, ping, pong and close
  opcode values, and payload lengths of 7, 16 and 64 bits. It puts continuation frames together into one
  message. It answers a Ping with a Pong, and sends a Close back.
- `wss://` runs over the TLS client ([`PROTOCORE_ENABLE_TLS_CLIENT`](@ref PROTOCORE_ENABLE_TLS_CLIENT)), which
  checks the identity of the server first (`env:native_tls_client`). A host test covers the handshake and frame
  codec (`env:native_ws_client`), with the accept example of RFC 6455 §4.2.2.

## Outbound HTTP(S) client (RFC 7230)

Optional ([`PROTOCORE_ENABLE_HTTP_CLIENT`](@ref PROTOCORE_ENABLE_HTTP_CLIENT), default
off). It builds RFC 7230 request messages ([`HttpClient.get()`](@ref HttpClientNs::get) /
[`HttpClient.post()`](@ref HttpClientNs::post)). It reads responses that `Content-Length`,
`Transfer-Encoding: chunked` (with the decode in place) or the close of the connection ends.

An `https://` request runs over the TLS client
([`PROTOCORE_ENABLE_TLS_CLIENT`](@ref PROTOCORE_ENABLE_TLS_CLIENT)). The server must prove its identity (RFC 9110
§4.3.4). If it does not, or if the build has no TLS client, the client gives `HTTP_CLIENT_ERR_TLS` and sends no
request. A close with no `close_notify` leaves a message with no `Content-Length` incomplete (RFC 9112 §9.8). See
[SECURITY.md](SECURITY.md).

## Automatic error responses

`handle()` sends these before it gives the request to a route handler:

<details>
<summary><b>Parser State Errors Table</b></summary>

| Parser state                                            | Response              | Trigger                                            |
| ------------------------------------------------------- | --------------------- | -------------------------------------------------- |
| [`PARSE_ERROR`](@ref PARSE_ERROR)                       | 400 Bad Request       | Any RFC 7230 character violation or malformed CRLF |
| [`PARSE_ENTITY_TOO_LARGE`](@ref PARSE_ENTITY_TOO_LARGE) | 413 Payload Too Large | The body has more than `BODY_BUF_SIZE` bytes                 |
| [`PARSE_URI_TOO_LONG`](@ref PARSE_URI_TOO_LONG)         | 414 URI Too Long      | The path or the query is too long              |
| [`PARSE_NOT_IMPLEMENTED`](@ref PARSE_NOT_IMPLEMENTED) | 501 Not Implemented | A method that is too long, or an unknown transfer coding |
| [`PARSE_BAD_VERSION`](@ref PARSE_BAD_VERSION) | 505 HTTP Version Not Supported | A major version other than 1 |

</details>

`handle()` also sends these during the dispatch:

<details>
<summary><b>Dispatch Condition Errors Table</b></summary>

| Condition                                    | Response                                     | RFC reference |
| -------------------------------------------- | -------------------------------------------- | ------------- |
| A transfer coding other than `chunked` | 501 Not Implemented | 9112 §6.1 |
| Unrecognized request method                  | 501 Not Implemented                          | 7231 §6.5.2   |
| Path matches a route but the method does not | 405 Method Not Allowed (with `Allow` header) | 7231 §6.5.5   |
| No matching route, no `on_not_found` handler | 404 Not Found                                | 7231 §6.5.4   |
| WebSocket upgrade on a non-WS route          | 400 Bad Request                              | 6455 §4.2.1   |
| Unsupported `Sec-WebSocket-Version`          | 426 Upgrade Required                         | 6455 §4.2.1   |
| WebSocket or SSE pool full                   | 503 Service Unavailable                      | -             |

</details>

The matching `GET` route serves a `HEAD` request, with no body (RFC 7231 §4.3.2). Each `GET` route offers
`HEAD` in the `Allow` header.
