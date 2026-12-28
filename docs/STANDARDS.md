# Standards & specifications

Each standard that this library implements or uses, with a link to the authoritative text. This is the
conformance map. Before you change a subsystem, read its standard first. The repository also holds the
full text of the specification locally while work continues. The RFC links go to the RFC Editor, and the
other links go to the body that publishes the standard.

**[AUDIT.md](AUDIT.md)** has the **conformance audit** of each standard: the MUST/SHOULD result, and the
evidence for each entry below.

## The specs are cached locally - read them, do not recall them

Search these with `grep` before you go to the network. They are plain text, and you can search them.

| what               | where                                    | holds                                                                     |
| ------------------ | ---------------------------------------- | ------------------------------------------------------------------------- |
| RFC text           | `docs/learn/rfc/text/rfcNNNN.txt`        | the RFCs that `src/` cites. A text that is not here is in the next folder |
| RFC text of idemIP | `deps/idemIP/docs/learn/RFC/rfcNNNN.txt` | the RFCs of the network stack and of the crypto                           |
| Part datasheets    | `docs/learn/datasheets/<part>.txt`       | register maps, field widths, LSB weights, conversion formulas             |

`docs/learn/datasheets/README.md` indexes each part, says what the suite needs it for, and links the
vendor page. A part marked NOT CACHED there is one the vendor would not serve to a script. Get it
yourself or fall back to properties that hold regardless of the register map, and say which you did.

A test expectation comes from one of exactly three sources:

1. A value that the standard publishes, word for word.
2. Arithmetic from a definition, with the steps written in the comment.
3. A property that must be true for each implementation.

Never take it from a run of the code under test. That makes the current behavior the rule, with its bugs,
and then the test proves nothing.

Status legend:

- **`impl`**: the library implements it.
- **`roadmap`**: it is in the plan (see [ROADMAP.md](ROADMAP.md)).
- **`ref`**: a reference for correctness, which a newer entry here replaces.

## HTTP core

- [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) - HTTP Semantics - **`impl`** (methods, status, headers, conditional requests, ranges).
- [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112) - HTTP/1.1 Messaging - **`impl`** (request/response framing, Content-Length, chunked request and response bodies).
- [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111) - HTTP Caching - **`impl`** (ETag / Last-Modified / conditional GET; the structured `Cache-Control` build and parse functions, and the order of the freshness lifetime, in `network_drivers/presentation/http/httpcache`).
- [RFC 8246](https://www.rfc-editor.org/rfc/rfc8246) - HTTP Immutable Responses - **`impl`** (the `immutable` Cache-Control directive).
- [RFC 5861](https://www.rfc-editor.org/rfc/rfc5861) - HTTP Cache-Control Extensions for Stale Content - **`impl`** (`stale-while-revalidate` / `stale-if-error`).
- [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) - URI Generic Syntax - **`impl`** (the parse of the path and the query, and the percent decode).
- [RFC 5234](https://www.rfc-editor.org/rfc/rfc5234) - ABNF - **`ref`** (the grammar notation of the HTTP specifications).
- [RFC 1123](https://www.rfc-editor.org/rfc/rfc1123) - Host Requirements - **`impl`** (the IMF-fixdate / HTTP-date format for Last-Modified / If-Modified-Since).
- [RFC 7230](https://www.rfc-editor.org/rfc/rfc7230) / [7231](https://www.rfc-editor.org/rfc/rfc7231) / [7233](https://www.rfc-editor.org/rfc/rfc7233) - HTTP/1.1 (messaging / semantics / range) - **`ref`** (9110 / 9112 replace them. The code gives them where it is older than the new numbers).
- [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265) - HTTP State Management (Cookies) - **`impl`** (cookie get/set).
- [RFC 7239](https://www.rfc-editor.org/rfc/rfc7239) - Forwarded HTTP Extension - **`impl`** (client ip/scheme parsing).

## HTTP/2 & HTTP/3

- [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113) - HTTP/2 - **`impl`** (the frame format, the streams on one connection, `h2` ALPN; it needs PSRAM).
- [RFC 7541](https://www.rfc-editor.org/rfc/rfc7541) - HPACK (HTTP/2 header compression) - **`impl`** (static + dynamic table, canonical Huffman).
- [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204) - QPACK (HTTP/3 header compression) - **`impl`** (the field section codec of the static table).
- [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000) - QUIC transport - **`impl`**. It has the varint, packet and frame codec code, and the codec of the transport parameters (sec 18). It also has the v1 server connection engine with state: AEAD for each level, CRYPTO / STREAM reassembly, ACKs, and packets combined in one datagram. Loss recovery and congestion control are **`roadmap`**.
- [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) - `Using TLS to Secure QUIC` - **`impl`**. It has the Initial / Handshake / 1-RTT packet protection, the header protection and the Retry integrity tag. It also has the TLS 1.3 handshake of this library, in CRYPTO frames.
- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) - TLS 1.3 - **`impl` for QUIC**. It is a server handshake for HTTP/3, written from zero: TLS_AES_128_GCM_SHA256 + X25519 + Ed25519, the key schedule of sec 7.1 and the messages of sec 4. The traces of RFC 8448 check it. TLS over TCP uses the TLS engine of
  this library (see [TLS](#tls)).
- [RFC 9147](https://www.rfc-editor.org/rfc/rfc9147) - DTLS 1.3 - **`impl` (record layer + server
  handshake)**, with `PROTOCORE_ENABLE_DTLS`.
    - The record layer of sec 4: DTLSPlaintext and DTLSCiphertext, the unified header, AEAD_AES_128_GCM,
      the sequence number encryption of sec 4.2.3 with the reconstruction of sec 4.2.2, and the
      anti-replay of sec 4.5.1.
    - The handshake frames and reliability of sec 5 and 7: the 12-byte handshake header, a reassembly
      that accepts overlap, the ACK message and the stateless HelloRetryRequest cookie.
    - The **server handshake state machine** of sec 5-6: the full handshake in one round trip,
      TLS_AES_128_GCM_SHA256 / X25519 / Ed25519, and the epoch transitions 0→2→3. It uses the TLS 1.3
      messages and key schedule again, with the `dtls13` HKDF label prefix of sec 5.9.
    - It **works with two separate reference stacks, the wolfSSL and the CycloneSSL DTLS 1.3 clients**.
      Each completes a full handshake and a round of application data. Both offer X25519 directly, and
      wolfSSL also uses a **HelloRetryRequest** group change (sec 5.1) with a cookie bound to the address
      (`test/servers/dtls_wolfssl`, `test/servers/cyclone_dtls`).
    - A retransmission timer of sec 5.8, with exponential backoff, recovers a lost flight, and an inbound
      ACK cancels the timer. A CoAP over DTLS front end is **`roadmap`**.
- [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250) - Raw Public Keys in TLS/DTLS - **`impl` (server
  side)**, with `PROTOCORE_ENABLE_TLS_RPK`.
    - The DTLS 1.3 server accepts the `server_certificate_type` extension (IANA 20) in the negotiation.
      When the client offers RawPublicKey(2), the server gives its Ed25519 `SubjectPublicKeyInfo` as the
      Certificate, in place of an X.509 chain. The same key signs CertificateVerify.
    - It only adds to the server. The shared TLS 1.3 codec carries it, for a later use in HTTP/3.
    - **It works with the wolfSSL DTLS 1.3 client in `--rpk` mode (RawPublicKey only), and with the
      CycloneSSL DTLS 1.3 client (the RPK verify callback of RFC 7250).**
- [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410) - Algorithm Identifiers for Ed25519 in X.509/SPKI -
  **`impl`** (the 44-byte Ed25519 `SubjectPublicKeyInfo` DER of the RFC 7250 RawPublicKey path).
- [RFC 8448](https://www.rfc-editor.org/rfc/rfc8448) - Example TLS 1.3 Handshake Traces - **test
  vectors**. Sec 3 sets the exact bytes of the QUIC TLS 1.3 key schedule and of ServerHello / Certificate
  / Finished.
- [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114) - HTTP/3 - **`impl`**. It is the application engine over QUIC streams: the control and QPACK streams, SETTINGS, and the request stream -> response. A host test covers it from end to end, and a hardware test verified it.

## HTTP authentication & authorization

- [RFC 7617](https://www.rfc-editor.org/rfc/rfc7617) - HTTP Basic auth - **`impl`**.
- [RFC 7616](https://www.rfc-editor.org/rfc/rfc7616) - HTTP Digest auth (SHA-256, `qop=auth`) - **`impl`**.
- [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) - JSON Web Token (JWT) - **`impl`** (HS256 verify + claims).
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) - JSON Web Signature (JWS) - **`impl`** (JWT/OIDC signature structure).
- [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) - JSON Web Algorithms (JWA) - **`impl`** (HS256 / RS256).
- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) - OAuth 2.0 - **`impl`** (the client of the token endpoint).
- [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636) - PKCE - **`impl`** (the hardening of the OAuth2 code exchange).
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) - **`impl`** (OIDC ID-token RS256 verification).

## Content types & serialization

- [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) - Base16 / Base32 / Base64 (and base64url) - **`impl`**.
- [RFC 7578](https://www.rfc-editor.org/rfc/rfc7578) - `multipart/form-data` - **`impl`** (upload parser).
- [RFC 2046](https://www.rfc-editor.org/rfc/rfc2046) - MIME Part 2 (Media Types) - **`ref`** (multipart boundary semantics).
- [RFC 1951](https://www.rfc-editor.org/rfc/rfc1951) - DEFLATE - **`impl`** (the inflate and `deflate` codec code, and the WS `permessage-deflate`).
- [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) - CBOR - **`impl`** (encoder + decoder).
- [MessagePack spec](https://github.com/msgpack/msgpack/blob/master/spec.md) - **`impl`** (encoder + decoder).
- [GraphQL spec](https://spec.graphql.org/) - **`impl`** (bounded query subset).
- [WHATWG HTML - Server-Sent Events](https://html.spec.whatwg.org/multipage/server-sent-events.html) - **`impl`** (SSE / EventSource stream format).

## WebSocket

- [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455) - The WebSocket Protocol - **`impl`**.
- [RFC 7692](https://www.rfc-editor.org/rfc/rfc7692) - `permessage-deflate` extension - **`impl`**.

## IoT / industrial messaging

- [RFC 7252](https://www.rfc-editor.org/rfc/rfc7252) - CoAP - **`impl`**.
- [RFC 7959](https://www.rfc-editor.org/rfc/rfc7959) - CoAP Block-Wise Transfers - **`impl`**.
- [RFC 7641](https://www.rfc-editor.org/rfc/rfc7641) - CoAP Observe - **`impl`** (`PROTOCORE_ENABLE_COAP_OBSERVE`).
- [OASIS MQTT 3.1.1](https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/mqtt-v3.1.1.html) / [MQTT 5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html) - **`impl`** (client).
- [Modbus Application Protocol v1.1b3](https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf) / [Modbus Messaging over TCP/IP](https://www.modbus.org/docs/Modbus_Messaging_Implementation_Guide_V1_0b.pdf) - **`impl`** (TCP slave + master).
- [OPC UA (IEC 62541) - reference](https://reference.opcfoundation.org/) - **`impl`** (Binary codec + UACP, increment 1).

## Network management (SNMP)

- [RFC 1157](https://www.rfc-editor.org/rfc/rfc1157) - SNMPv1 - **`impl`**.
- [RFC 3411](https://www.rfc-editor.org/rfc/rfc3411) - SNMP architecture - **`impl`** (v3).
- [RFC 3412](https://www.rfc-editor.org/rfc/rfc3412) - `Message Processing and Dispatching for SNMP` - **`impl`** (v3).
- [RFC 3414](https://www.rfc-editor.org/rfc/rfc3414) - User-based Security Model (USM) - **`impl`** (v3 `authPriv`).
- [RFC 3416](https://www.rfc-editor.org/rfc/rfc3416) - SNMPv2 PDU operations - **`impl`** (v2c / v3).
- [RFC 3826](https://www.rfc-editor.org/rfc/rfc3826) - AES Cipher in the USM - **`impl`** (v3 privacy).
- [RFC 7860](https://www.rfc-editor.org/rfc/rfc7860) - HMAC-SHA-2 auth in the USM - **`impl`** (v3 auth).
- [RFC 2578](https://www.rfc-editor.org/rfc/rfc2578) - SMIv2 - **`ref`** (MIB / OID structure).
- [ITU-T X.690](https://www.itu.int/rec/T-REC-X.690) - ASN.1 BER/DER - **`impl`** (the SNMP / OIDC BER codec).

## SSH & Telnet

- [RFC 4251](https://www.rfc-editor.org/rfc/rfc4251) - SSH architecture - **`impl`**.
- [RFC 4252](https://www.rfc-editor.org/rfc/rfc4252) - SSH authentication - **`impl`**.
- [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253) - SSH transport layer - **`impl`**. The algorithm negotiation follows the **client preference** of §7.1. It **works with two separate SSH implementations, OpenSSH and `Oryx CycloneSSH`**. Each completes a full KEX, authentication and channel exchange with this server (`test/servers/peers/ssh_peer.py` + `test/servers/cyclone_ssh`). The CycloneSSH peer covers the case where the preference of the server is not the same as that of the client ([BUGS.md](BUGS.md)).
- [RFC 4254](https://www.rfc-editor.org/rfc/rfc4254) - SSH connection protocol - **`impl`**.
- [RFC 4250](https://www.rfc-editor.org/rfc/rfc4250) - SSH assigned numbers - **`impl`**.
- [RFC 4344](https://www.rfc-editor.org/rfc/rfc4344) - SSH transport encryption modes (CTR) - **`impl`**.
- [RFC 5647](https://www.rfc-editor.org/rfc/rfc5647) - AES-GCM for SSH (aes256-gcm@openssh.com) - **`impl`**.
- [RFC 6668](https://www.rfc-editor.org/rfc/rfc6668) - `SHA-2 Data Integrity Verification` (HMAC) for SSH - **`impl`**.
- [RFC 8268](https://www.rfc-editor.org/rfc/rfc8268) - More MODP DH groups for SSH - **`impl`**.
- [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332) - RSA SHA-2 (rsa-sha2-256/512) for SSH - **`impl`**.
- [RFC 5656](https://www.rfc-editor.org/rfc/rfc5656) - ECC algorithms for SSH (ecdsa-sha2-nistp256 host key + ecdh-sha2-nistp256 KEX) - **`impl`**.
- [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979) - Deterministic ECDSA (native ECDSA nonce; KAT source) - **`impl`**.
- [RFC 5903](https://www.rfc-editor.org/rfc/rfc5903) - ECP groups for IKE/IKEv2 (the source of the KAT for the P-256 ECDH shared secret) - **`impl`**.
- [RFC 3526](https://www.rfc-editor.org/rfc/rfc3526) - MODP Diffie-Hellman groups - **`impl`** (SSH KEX).
- [RFC 8731](https://www.rfc-editor.org/rfc/rfc8731) - curve25519-sha256 key exchange for SSH - **`impl`**.
- [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709) - Ed25519/Ed448 public keys for SSH (ssh-ed25519) - **`impl`**.
- [RFC 8308](https://www.rfc-editor.org/rfc/rfc8308) - SSH extension negotiation (`ext-info-c`, `server-sig-algs`) - **`impl`**.
- [RFC 854](https://www.rfc-editor.org/rfc/rfc854) - Telnet Protocol - **`impl`**.

## Cryptographic primitives

- [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) - Secure Hash Standard (SHA-2) - **`impl`**.
- [RFC 3174](https://www.rfc-editor.org/rfc/rfc3174) - SHA-1 - **`impl`** (WebSocket handshake only).
- [RFC 1320](https://www.rfc-editor.org/rfc/rfc1320) - MD4 - **`impl`** (SMB/NTLM only: the NT hash; legacy, KAT-verified).
- [RFC 1321](https://www.rfc-editor.org/rfc/rfc1321) - MD5 - **`impl`** (SMB/NTLM only: HMAC-MD5 base; legacy, KAT-verified).
- [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) - AES - **`impl`** (SNMP privacy, TLS, SSH, and the QUIC AES-128 block and header protection).
- [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) - GCM (Galois/Counter Mode) - **`impl`** (QUIC packet protection AEAD_AES_128_GCM; software GHASH).
- [FIPS 198-1](https://csrc.nist.gov/pubs/fips/198-1/final) / [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) - HMAC - **`impl`**.
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) - HKDF - **`impl`** (TLS 1.3 HKDF-Expand-Label; QUIC Initial key schedule).
- [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) - PKCS#1 (RSA) - **`impl`** (RS256 verify, and the SSH host key).
- [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) - Elliptic curves for security (X25519) - **`impl`** (SSH KEX; field inversion on the ESP32 MPI accelerator).
- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) - EdDSA (Ed25519) - **`impl`** (SSH host key + client auth).
- [RFC 5754](https://www.rfc-editor.org/rfc/rfc5754) - SHA-2 algorithm identifiers - **`ref`** (RS256 DigestInfo).
- [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) - TOTP - **`impl`**.
- [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226) - HOTP - **`impl`** (TOTP base).
- [RFC 4122](https://www.rfc-editor.org/rfc/rfc4122) - UUID - **`impl`** (the device id).

## Files, logging, naming, transport

- [RFC 4918](https://www.rfc-editor.org/rfc/rfc4918) - WebDAV - **`impl`**.
- [RFC 959](https://www.rfc-editor.org/rfc/rfc959) - File Transfer Protocol (FTP) - **`impl`** (the client codec: the command build functions, the reply parser for one line or more, and the PASV address).
- [RFC 2428](https://www.rfc-editor.org/rfc/rfc2428) - FTP Extensions for IPv6 and NATs (EPSV / EPRT) - **`impl`** (the client codec: the EPRT build function and the EPSV port parser).
- [MS-SMB2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2) - SMB2 (Server Message Block 2) - **`impl`**. It is the full client wire codec, to read and write a file. It has the sync header, NEGOTIATE, and SESSION_SETUP with the SPNEGO tokens (§2.2.5/§2.2.6). It also has TREE_CONNECT / CREATE / CLOSE / READ / WRITE (§2.2.9-§2.2.22).
- [MS-NLMP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp) - NTLM Authentication - **`impl`** (the NTLMv2 response: NThash / NTOWFv2 / NTProofStr / SessionBaseKey, §3.3.2, verified vs the §4.2 worked example; plus the NTLMSSP message codec, §2.2.1: NEGOTIATE / CHALLENGE / AUTHENTICATE).
- [RFC 4178](https://www.rfc-editor.org/rfc/rfc4178) - SPNEGO (GSS-API negotiation) - **`impl`**, for SMB/NTLM only. It is the DER InitialContextToken / NegTokenResp wrapper of the NTLMSSP tokens. A check gives the same bytes, and `openssl asn1parse` gives the same structure.
- [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) - Syslog Protocol - **`impl`**.
- [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) - Domain Names (DNS) - **`impl`** (the resolver and the responder of the captive portal).
- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/7028/) - Wireless LAN MAC/PHY - **`impl`** (Wi-Fi link; raw-L2 frame TX path).
- [RFC 2474](https://www.rfc-editor.org/rfc/rfc2474) - Definition of the Differentiated Services Field (DS Field) - **`impl`**, with `PROTOCORE_ENABLE_DIFFSERV`. The code writes the 6-bit DSCP into the outbound IPv4 TOS / IPv6 Traffic-Class byte. You set it as a server default, or for a listener, a connection or a UDP datagram. A hardware test on an ESP32-P4 verified it on the wire.

## TLS

- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) - TLS 1.3 - **`impl`** (server). The TLS engine of this
  library (`src/network_drivers/tls/`) does the TLS 1.3 server handshake, with `TLS_AES_128_GCM_SHA256` or
  `TLS_AES_256_GCM_SHA384`, X25519, and an Ed25519 raw public key (RFC 7250). The engine also drives the
  client side of a handshake (`TLS_ROLE_CLIENT`). `tls.c` runs the server, and `tls_client.c` runs the
  connections that the device opens. With
  `PROTOCORE_ENABLE_TLS_RESUMPTION`, the engine does session resumption from a ticket: the NewSessionTicket
  of sec 4.6.1, the `pre_shared_key` and its binder of sec 4.2.11, and the `psk_dhe_ke` mode of sec 4.2.9.
- [RFC 5246](https://www.rfc-editor.org/rfc/rfc5246) - TLS 1.2 - **`ref`**. The TLS engine of this library
  does TLS 1.3 only.
- [RFC 5077](https://www.rfc-editor.org/rfc/rfc5077) - TLS session resumption (with a ticket) - **`ref`**.
  It is the ticket of TLS 1.2. The TLS 1.3 engine does session resumption through RFC 8446 sec 4.6.1, as
  above.
