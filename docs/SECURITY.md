# Security Documentation

This document covers the security posture of the whole library. Each section names the files that
implement or enforce the property that it describes. Where the source code documents a security decision,
this document links to it and explains the larger context.

---

## 0. Security Posture at a Glance {#security-posture}

An honest assessment of the current state of the library. ✅ = solid, ⚠️ = acceptable with warnings, ❌ =
a real weakness that you must know about.

### Strong (✅) {#strong-areas}

<details>
<summary><b>Show Strong Security Areas Table</b></summary>

| Area                   | Why it's solid                                                                                                                                                                                                                                                 |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Deterministic memory   | No heap after `begin()`. Each buffer has a fixed size and a bound check. No use after free, no fragmentation, no allocation failure paths.                                                                                                                      |
| HTTP input validation  | The RFC 7230 parser checks each byte. It rejects a malformed method, path or header, enforces Host and Content-Length, and refuses Transfer-Encoding (no request smuggling surface).                                                                            |
| WebSocket framing      | It enforces the client mask, the checks of reserved opcode values and RSV bits, the size of control frames, and the fragment rules.                                                                                                                            |
| SSH crypto correctness | NIST and RFC vectors check SHA-256/HMAC/AES-CTR/DH. An openssl KAT checks the RSA verification, and a sign→verify round trip with a real 2048-bit private exponent checks the native RSA signature. The MAC is verified before use, and compared in constant time. |
| Secret hygiene         | The RSA private key is never in static memory (a secure pool borrow, or a private mbedTLS context on the ESP32). The code sets session keys, DH secrets and work buffers to zero after use. The key pools are separate linker symbols.                          |
| SSH hardening option   | `PROTOCORE_SSH_ALLOW_PASSWORD=0` removes the password authentication from the build completely, for a `publickey` only deployment.                                                                                                                              |

</details>

### Acceptable, with caveats (⚠️) {#acceptable-areas}

<details>
<summary><b>Show Acceptable Areas Table</b></summary>

| Area                        | Caveat                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Transport encryption (HTTP) | Optional **HTTPS** ([`PROTOCORE_ENABLE_TLS`](@ref PROTOCORE_ENABLE_TLS)), through the TLS 1.3 engine of this library, with no heap (§6). The cipher suite is `TLS_AES_128_GCM_SHA256` or `TLS_AES_256_GCM_SHA384`, with X25519. Default off (plain HTTP). The server authenticates itself with an RFC 7250 raw public key (Ed25519), and does not ask for a client certificate. `wss://` and SSE over TLS use the same record layer. Session resumption is not available: [`PROTOCORE_ENABLE_TLS_RESUMPTION`](@ref PROTOCORE_ENABLE_TLS_RESUMPTION) has no code in `src/`. Caveat: one TLS connection at a time (`MAX_TLS_CONNS`=1). On a LAN that you trust, plain HTTP is fine, and the SSH layer is also an encrypted channel. |
| SSH timing side-channels    | The DH-2048 modexp and the RSA sign are constant time in the secret exponent. On a vendor profile with `PROTOCORE_HAS_HW_BIGNUM`, the DH-2048 modexp runs on the MODEXP of the Espressif RSA accelerator with its constant-time option on (`src/ports/esp/esp_bignum.c`). Elsewhere it is a masked square-and-multiply in software. The software AES path is **not constant time**.                                                                                                                                                        |
| `Date` response header      | The server sends `Date` only when a real time source exists ([`PROTOCORE_ENABLE_HTTP_CLOCK`](@ref PROTOCORE_ENABLE_HTTP_CLOCK)). With no clock, it sends no `Date`, which RFC 9110 sec 5.6.7 allows for a server with no clock.                                                                                                                                                                                                                |
| Single SSH channel          | [`PROTOCORE_SSH_MAX_CHANNELS`](@ref PROTOCORE_SSH_MAX_CHANNELS) channels for each connection (default 1). You turn on the port forward (`ssh -L` / `ssh -R`) with [`PROTOCORE_SSH_PORT_FORWARD`](@ref PROTOCORE_SSH_PORT_FORWARD) (default off). There is no X11 forward. The attack surface is smaller, but it is a functional limit.                                                                                                                                                        |
| Diagnostic endpoint         | [`PROTOCORE_ENABLE_DIAG`](@ref PROTOCORE_ENABLE_DIAG) shows the build configuration. It is off by default, and it must stay off in production.                                                                                                                                                                                                                                                                                                |
| SNMP agent (v1/v2c)         | Optional ([`PROTOCORE_ENABLE_SNMP`](@ref PROTOCORE_ENABLE_SNMP), default off). Access is by community string only. The community goes **as plaintext**, and it is not real authentication (§10). It is read only by default, and the agent refuses `Set` unless you configure a separate read-write community. Run it only on a management network that you trust, and change the default `public`/`private` communities. For authenticated and encrypted access, turn on **SNMPv3 / USM** ([`PROTOCORE_ENABLE_SNMP_V3`](@ref PROTOCORE_ENABLE_SNMP_V3): HMAC-SHA-256 authentication and AES-128 privacy). |
| JWT bearer auth             | Optional ([`PROTOCORE_ENABLE_JWT`](@ref PROTOCORE_ENABLE_JWT), default off). HS256 only: a single shared secret signs and verifies. Thus each holder of the secret can make tokens, and you must keep it on the server. The signature compare takes constant time. The verifier checks the signature and can read integer claims (for example `exp`), but it does not enforce the expiry itself. Check the claim in your handler. Send tokens only over HTTPS, because a bearer token is a password. |
| Outbound HTTP client        | **No TLS.** The library ships no TLS engine for the client side. The client refuses an `https://` target URI with `HTTP_CLIENT_ERR_TLS`, and never sends it as plaintext. All that an `http://` request carries (URL, headers, body, and each credential in them) goes as plaintext. Use it only on a segment that you trust, or keep the secret out of the outbound request. |
| MQTT client                 | Optional ([`PROTOCORE_ENABLE_MQTT`](@ref PROTOCORE_ENABLE_MQTT), default off). Plain MQTT sends the user name and password of the broker, and all payloads, **as plaintext**. Use it only on a segment that you trust. `mqtts://` is not available, because the library ships no TLS engine for the client side. The client refuses a connection that asks for it, and does not use plaintext in its place. On a segment with no trust, get to the broker in another way (an SSH tunnel, a VPN, or a local broker that forms a bridge outward). |
| WebDAV share                | Optional ([`PROTOCORE_ENABLE_WEBDAV`](@ref PROTOCORE_ENABLE_WEBDAV), default off). A `dav()` mount gives **read and write** access to the file system (PUT/DELETE/MKCOL/COPY/MOVE), with **no authentication of its own**. A mount with no protection lets each person on the network read, overwrite and delete files. Protect the mount with route authentication, serve it over HTTPS, and put the accept throttle in front of it. The lock table enforces locks: a write with no matching token gets `423 Locked`. The `..` guard keeps each request inside the mount root. |
| Modbus TCP slave            | Optional ([`PROTOCORE_ENABLE_MODBUS`](@ref PROTOCORE_ENABLE_MODBUS), default off). Modbus has **no authentication and no encryption**. Each client that gets to port 502 can read and write the whole data model (coils and holding registers). This is part of the protocol. Run it only on a separate control network that you trust (or behind a VPN), and put the accept throttle of each IP in front of it. Do not let logic that is critical for safety depend only on register values from a client. The reads and writes have bound checks against the configured table sizes (out of range -> exception 0x02). |
| OPC UA Binary server        | Optional ([`PROTOCORE_ENABLE_OPCUA`](@ref PROTOCORE_ENABLE_OPCUA), default off). It runs **SecurityPolicy None**, with an Anonymous user identity. The messages on TCP/4840 have no signature and no encryption. Thus each client that gets to the port can read, write and browse what the registered resolver functions give. There is no Sign / SignAndEncrypt. Run it only on a separate control network that you trust (or behind a VPN), put the accept throttle of each IP in front of it, and control the writes in the write resolver (return a Bad StatusCode to refuse). |

</details>

### Weak / not implemented (❌) {#weak-areas}

<details>
<summary><b>Show Weak / Not Implemented Areas Table</b></summary>

| Area                          | Status                                                                                                                                                                                                                                                                                                                                                                       |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Connection-rate throttling    | SSH puts a bound on the failed authentication attempts of each connection ([`SSH_MAX_AUTH_ATTEMPTS`](@ref SSH_MAX_AUTH_ATTEMPTS), then [`SSH_MSG_DISCONNECT`](@ref SSH_MSG_DISCONNECT)). HTTP closes the socket on each 401 (one guess for each connection). Across connections, two optional accept throttles put a bound on quick reconnects and brute force: a global fixed window limit ([`PROTOCORE_ENABLE_ACCEPT_THROTTLE`](@ref PROTOCORE_ENABLE_ACCEPT_THROTTLE)), and a fixed window limit for each source IPv4 ([`PROTOCORE_ENABLE_PER_IP_THROTTLE`](@ref PROTOCORE_ENABLE_PER_IP_THROTTLE), a BSS table with a bound, and thus one noisy client gets the throttle and others do not). Both do what they can, and both use the IPv4 as the key. An attacker who uses many source addresses can still fill the pool. Thus also filter at the network layer. |
| Replay/DoS on the accept path | A flood of connections uses all of the fixed pool (by design, because there is no heap), and the server returns 503. The accept throttles above reduce the churn. The optional source allowlist ([`PROTOCORE_ENABLE_IP_ALLOWLIST`](@ref PROTOCORE_ENABLE_IP_ALLOWLIST)) drops each address outside its CIDR rules, but a false source address can pass it. There is no equivalent of SYN cookies.                                                                                                                                                                                                                                        |
| Formal audit                  | Vectors test the crypto and protocol code, and reviews check it. But it has **not** had an independent security audit. Treat it with care for a deployment of high value.                                                                                                                                                                                                                 |

</details>

The other sections document each property in depth.

---

## Table of Contents

- [0. Security Posture at a Glance](#security-posture)
  - [Strong (✅)](#strong-areas)
  - [Acceptable, with warnings (⚠️)](#acceptable-areas)
  - [Weak / not implemented (❌)](#weak-areas)
- [1. Threat Model](#threat-model)
- [2. Memory Safety - HTTP / Core Stack](#memory-safety)
  - [Static Allocation](#core-static)
  - [Buffer Overflow Containment](#core-overflow)
  - [Compile-Time Safety Checks](#core-checks)
- [3. Input Validation - RFC 7230 Parser](#input-validation)
  - [Character-Class Validation](#parser-validation)
  - [Length Limits](#parser-limits)
  - [CR-Injection Defense](#parser-cr)
  - [Transfer-Encoding Rejection](#parser-transfer)
- [4. WebSocket Security](#websocket-security)
  - [Handshake Verification](#ws-handshake)
  - [Frame Validation](#ws-frame)
  - [No Origin Validation by Default](#ws-origin)
- [5. Authentication (HTTP Basic Auth)](#auth-security)
  - [Implementation](#auth-implementation)
  - [Credentials in Flash](#auth-flash)
- [6. TLS / Transport Encryption](#tls-security)
- [7. SSH Cryptographic Layer](#ssh-security)
  - [7.1 Key Exchange - DH-group14-SHA256](#ssh-kex)
  - [7.2 Symmetric Encryption - AES-256-CTR](#ssh-aes)
  - [7.3 Integrity - HMAC-SHA2-256](#ssh-hmac)
  - [7.4 Host Authentication - RSA-SHA2-256](#ssh-host-auth)
  - [7.5 Key Derivation - RFC 4253 §7.2](#ssh-kdf)
  - [7.6 Private Key Lifetime](#ssh-pkey-lifetime)
  - [7.7 Memory layout protection](#ssh-memory-defenses)
  - [7.8 Sequence Number Overflow Guard](#ssh-seq-overflow)
  - [7.9 Secure Wipe](#ssh-wipe)
  - [7.10 Random Number Generation](#ssh-rng)
- [8. Diagnostic Endpoint](#diagnostic-endpoint)
- [9. Known Limitations and Non-Goals](#security-known-limitations)
- [10. SNMP Agent Security](#snmp-security)
- [11. Hardening Checklist](#hardening-checklist)
  - [General](#general-hardening)
  - [Authentication](#auth-hardening)
  - [SSH](#ssh-hardening)
  - [SNMP](#snmp-hardening)
  - [Build Hardening](#build-hardening)

---

## 1. Threat Model {#threat-model}

**In scope (attacks that this library protects against):**

- **A buffer overflow that leaks keys or state.** An attacker can cause a read or write out of bounds in a
  packet receive buffer. That attacker must not get to the cryptographic key material in a single stride.
- **Heap spray and heap `grooming`.** The library allocates all of its state statically, in BSS. There is no
  heap for an attacker to spray or arrange.
- **The injection of a malformed HTTP request.** The parser checks each byte of the method, the path, the
  header `field-name` and the header `field-value` against the RFC 7230 character classes, before it stores
  them.
- **Padding oracle attacks (SSH).** The code verifies the HMAC before it acts on a plaintext byte. It
  closes the connection on a MAC failure, and sends nothing back.
- **DH attacks with a small `subgroup`.** The code checks the received DH public value `e` (`1 < e < p-1`) before
  each calculation.
- **A private key that stays in RAM.** The RSA host private key is a borrow from the secure pool, or it is
  in a private mbedTLS context on the ESP32. It never touches static memory or the heap.
- **The repeat of the CTR key stream at the wrap of the 32-bit sequence number.** The server closes the
  connection when the sequence number comes near 2^32.

**Out of scope (this library does not protect against these):**

- A timing leak in the software AES path, which is not constant time.
- Physical attacks (fault injection, power analysis, electromagnetic side channels).
- Vulnerabilities in the ESP-IDF / mbedTLS / FreeRTOS libraries below it. This library depends on
  their correctness.
- The check of the host key on the client side. The SSH client must verify the host key. This library gives
  its host key, and signs the KEX hash.

---

## 2. Memory Safety - HTTP / Core Stack {#memory-safety}

**Files:** `src/network_drivers/transport/tcp/tcp.c`,
`src/network_drivers/presentation/presentation.c`,
[`src/protocore_config.h`](@ref protocore_config.h)

### Static Allocation {#core-static}

Each buffer that can hold data from a user is an array in BSS, with a fixed size that the compile time
configuration sets:

| Buffer                         | Symbol                   | Size                                        |
| ------------------------------ | ------------------------ | ------------------------------------------- |
| TCP ring buffer per connection | `conn_pool[i].rx_buffer` | [`RX_BUF_SIZE`](@ref RX_BUF_SIZE) bytes     |
| HTTP request body              | `http_pool[i].body`      | `BODY_BUF_SIZE + 1` bytes                   |
| WebSocket frame payload        | `ws_pool[i].buf`         | [`WS_FRAME_SIZE`](@ref WS_FRAME_SIZE) bytes |
| SSH packet receive             | `ssh_pkt[i].rx_buf`      | `SSH_RX_BUF_SIZE` bytes                     |

After `begin()`, none of these paths calls `malloc`, `new` or `pvPortMalloc`. The total footprint is a
compile time constant. There is no fragmentation, no use after free, and no surface for a heap spray.

### Buffer Overflow Containment {#core-overflow}

Each buffer has its own name in BSS. An overflow inside the ring buffer of one connection must cross the
whole `conn_pool[]` symbol to get to the data of another connection. It must then also cross the next
item that the linker puts there. It cannot get to the SSH key store in a single linear stride (see §7.7).

### Compile-Time Safety Checks {#core-checks}

The `#error` guards that stop impossible combinations at build time are in
`src/config/features/feature_en_error.h`, which `src/protocore_config.h` includes:

```cpp
#if PROTOCORE_ENABLE_WEBSOCKET && PROTOCORE_ENABLE_SSE
#if MAX_WS_CONNS + MAX_SSE_CONNS > MAX_CONNS
#error "ProtoCore: MAX_WS_CONNS + MAX_SSE_CONNS must not exceed MAX_CONNS"
#endif
#elif PROTOCORE_ENABLE_WEBSOCKET
#if MAX_WS_CONNS > MAX_CONNS
#error "ProtoCore: MAX_WS_CONNS must not exceed MAX_CONNS"
#endif
#elif PROTOCORE_ENABLE_SSE
#if MAX_SSE_CONNS > MAX_CONNS
#error "ProtoCore: MAX_SSE_CONNS must not exceed MAX_CONNS"
#endif
#endif

#if BODY_BUF_SIZE > RX_BUF_SIZE
#error "ProtoCore: BODY_BUF_SIZE must not exceed RX_BUF_SIZE (parser reads from the ring buffer)"
#endif
```

This prevents a common embedded mistake: a body buffer larger than the transport ring buffer. With that
mistake, the body parser would think that it holds data that nothing wrote.

---

## 3. Input Validation - RFC 7230 Parser {#input-validation}

**Files:** `src/network_drivers/presentation/http/http_parser/http_parser.c`,
[`src/network_drivers/presentation/http/http_parser/http_parser.h`](@ref http_parser.h)

### Character-Class Validation {#parser-validation}

The parser checks each byte of each field that a user controls, before it stores the field or acts on
it. This is one more layer of defense. If a buffer overflow were possible, the parser still rejects a
payload with a control character, or a character that does not print. It does that before the payload
goes into a buffer.

| Field              | Allowed characters                                      | RFC reference   | Violation response |
| ------------------ | ------------------------------------------------------- | --------------- | ------------------ |
| Method             | `tchar` (`` ALPHA DIGIT ! # $ % & ' * + - . ^ _ ` \| ~ ``) | RFC 7230 §3.1.1 | 400                |
| Path               | `VCHAR` (%x21–7E)                                       | RFC 3986 §3.3   | 400                |
| Query              | `VCHAR` (%x21–7E)                                       | RFC 3986 §3.4   | 400                |
| Header field-name  | `tchar`                                                 | RFC 7230 §3.2   | 400                |
| Header field-value | `VCHAR`, SP, HTAB, obs-text (%x80–FF)                   | RFC 7230 §3.2   | 400                |

### Length Limits {#parser-limits}

| Field              | Limit                                       | Violation response    |
| ------------------ | ------------------------------------------- | --------------------- |
| Path               | `MAX_PATH_LEN - 1` bytes                    | 414 URI Too Long      |
| Body               | [`BODY_BUF_SIZE`](@ref BODY_BUF_SIZE) bytes | 413 Payload Too Large |
| Header field-name  | [`MAX_KEY_LEN`](@ref MAX_KEY_LEN) bytes     | silently truncated    |
| Header field-value | [`MAX_VAL_LEN`](@ref MAX_VAL_LEN) bytes     | silently truncated    |

The parser detects a path or a body that is too large before it writes a byte to the destination buffer.
It sends an error response at once.

### CR-Injection Defense {#parser-cr}

A bare CR (`\r`) inside a header `field-name` puts the parser in an error state (400). This prevents HTTP
response splitting, and CRLF injection through header values made to contain `\r\n`.

### Transfer-Encoding Rejection {#parser-transfer}

The server does not support a chunked request body. It rejects each request with a `Transfer-Encoding`
header with 501 Not Implemented. On the server side, this closes the class of attack where chunked
encoding and `Content-Length` do not agree, and an attacker hides one request inside another.

---

## 4. WebSocket Security {#websocket-security}

**Files:** `src/network_drivers/presentation/http/websocket/websocket.c`,
[`src/network_drivers/presentation/http/websocket/websocket.h`](@ref websocket.h)

### Handshake Verification {#ws-handshake}

The WebSocket upgrade handshake needs:

1. An HTTP `GET` request. The server rejects each other method with 400.
2. A `Connection: Upgrade` header (the match ignores the case of letters).
3. An `Upgrade: WebSocket` header, as `Upgrade: websocket` (the match ignores the case of letters).
4. A `Sec-WebSocket-Key` header with a base64 value of 24 characters (16 bytes after the decode).

The accept key is SHA-1(`client_key + WS_GUID`). A vendor profile with `PROTOCORE_HAS_HW_SHA` uses the SHA
hardware for it (`src/crypto/hash/sha1/sha1.c`). RFC 6455 §1.3 defines the GUID
(`258EAFA5-E914-47DA-95CA-C5AB0DC85B11`). It prevents an attack across protocols, where an HTTP server
treats a request as a WebSocket request, but it is not one.

### Frame Validation {#ws-frame}

- Each client frame must have a mask (RFC 6455 §5.1 requires a mask from the client to the server). The
  server rejects a frame with no mask, and closes the connection.
- The server puts the fragments of a message together in the buffer of the connection, and delivers the
  message when the FIN frame arrives. The complete message must fit in `WS_FRAME_SIZE`, or the server sends
  Close 1009.
- The server manages the control frames (Close, Ping, Pong) itself. It answers a Ping with a Pong, and
  does not give the Ping to the application handler.

### No Origin Validation by Default {#ws-origin}

By default, the library does not check the `Origin` header. For a deployment that the internet can
reach, check `HttpParser.get_header(protocore_http_parser_span(), req, "Origin")` in the WebSocket route handler. Reject each origin that is
not in an allowlist.

---

## 5. Authentication (HTTP Basic Auth) {#auth-security}

**Files:** `src/network_drivers/presentation/http/auth/auth.c`,
[`src/protocore_config.h`](@ref protocore_config.h)

### Implementation {#auth-implementation}

The code compares the HTTP Basic Auth credentials after it does the base64 decode of the `Authorization`
header value. It compares both fields with a compare in constant time with a length bound (`protocore_ct_eq`),
and never with `strcmp`. Thus an embedded NUL in the value cannot cut the compare short.

The credential goes in base64 over HTTP, and that is plaintext in practice. If the deployment needs true
authentication security, use TLS (or SSH) at the transport layer.

### Credentials in Flash {#auth-flash}

`on_http_auth(path, method, handler, realm, user, pass, digest)` copies the realm, the user name and the
password into the credential table of the library. That table is a borrow from the secure pool, and the
release of that pool sets it to zero. An attacker who can read the RAM can read the table. Thus keep the
device physically secure, and use Flash Encryption for the copy in flash
([SECURE_BOOT.md](SECURE_BOOT.md)).

---

## 6. TLS / Transport Encryption (HTTPS) {#tls-security}

HTTPS is an optional layer (`PROTOCORE_ENABLE_TLS`, default off). It uses the TLS 1.3 engine of this
library (`src/network_drivers/tls/`), and it holds the guarantees of no heap and deterministic behavior.
With it off, the build includes no TLS code, and the build does not change.

### Static memory - no heap {#tls-static}

Each TLS 1.3 handshake is one borrow from the secure pool, in three regions (`tls.h`). The release of that
borrow sets it to zero. The ephemeral X25519 private key and the Hello random are new on each handshake,
from the one random generator (`Rng.fill`). `protocore_tls_conn_end()` ends a connection, and sets each
key generation that it installed to zero.

[`protocore_tls_arena_peak()`](@ref protocore_tls_arena_peak) gives the high water mark of the pool that
the connections of the engine come from. Host tests cover the record layer, the connection, the key
schedule and the policy (`native_tls_record`, `native_tls_conn`, `native_tls13_kdf`, `native_tls_policy`).

### Cryptography {#tls-crypto}

- **Protocol:** TLS 1.3 (RFC 8446) only.
- **Cipher:** `TLS_AES_128_GCM_SHA256` or `TLS_AES_256_GCM_SHA384`, with X25519 for the key exchange.
  Each handshake has its own ephemeral key, and thus forward secrecy.
- **Server credential:** an Ed25519 raw public key (RFC 7250). `begin_tls()` / `tls_cert()` take a 32-byte
  public key and the 32-byte seed that matches it, and the engine holds them for the life of the device.
  The engine does not use an X.509 chain for its own credential.

### Limitations / caveats (⚠️) {#tls-caveats}

- **One TLS connection at a time** by default (`MAX_TLS_CONNS` = 1).
- **The server does not authenticate clients through TLS.** It gives its own RFC 7250 raw public key, and
  never asks for a client certificate. For the identity of a client, use the HTTP Basic/Digest/JWT
  authentication, or the public key authentication of the SSH layer.
- **Session resumption is a build option.** With
  [`PROTOCORE_ENABLE_TLS_RESUMPTION`](@ref PROTOCORE_ENABLE_TLS_RESUMPTION), a client that offers a ticket gets
  a handshake from the PSK of the ticket and a new X25519 exchange (`psk_dhe_ke`). Thus each session still has
  forward secrecy. The server takes no 0-RTT early data. A ticket key is in RAM only, and thus a restart
  makes each ticket under that key useless.
- **`wss://` and the Server-Sent Events over TLS use the record layer** when TLS is on. The TLS layer encrypts a
  WebSocket or SSE upgrade on a TLS connection, frame by frame, and the handler code sees no difference. Plain
  `ws://`/SSE on a listener with no TLS does not change.
- The example in `examples/L4-Transport/HTTPS` uses a **public key that anybody can read**. Make your own
  key, and keep its seed secret.

### When to use what {#tls-guidance}

- **A LAN that you trust:** plain HTTP is often fine, because WPA2/WPA3 protects the segment. It is also
  the fastest path.
- **A device that the internet can reach:** turn on HTTPS on the device as above. Or put a reverse proxy
  that ends TLS (`nginx`, HAProxy) in front of it, or use the SSH transport (§7). With HTTPS on the device,
  the device is complete by itself, with one connection at a time.

---

## 7. SSH Cryptographic Layer {#ssh-security}

**Files:**

- [`src/network_drivers/presentation/ssh/transport/transport/transport.h`](@ref transport.h) / `.c`: the key
  material types, the DH-group14-SHA256 KEX, the KDF and the binary packet protocol.
- [`src/crypto/asymmetric/bignum/bignum.h`](@ref bignum.h) / `.c`: the 2048-bit Montgomery math (a shared
  primitive of the library).
- [`src/crypto/hash/sha256/sha256.h`](@ref sha256.h) / `.c`: SHA-256 (a shared primitive).
- [`src/crypto/mac/hmac_sha256/hmac_sha256.h`](@ref hmac_sha256.h) / `.c`: HMAC-SHA2-256 (a shared
  primitive).
- [`src/crypto/cipher/aes256ctr/aes256ctr.h`](@ref aes256ctr.h) / `.c`: AES-256-CTR (a shared primitive).
- [`src/crypto/asymmetric/rsa/rsa.h`](@ref rsa.h) / `.c`: the RSA-2048 PKCS#1 v1.5 verify and the software
  sign (a shared primitive).
- [`src/network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h`](@ref ssh_rsa.h) / `.c`: the SSH RSA
  host key layer (the NVS key, the signature, the `ssh-rsa` blob).

The negotiation offers more than the suite below: curve25519, ECDH P-256, each PQ/T hybrid method, AES-GCM
and ChaCha20-Poly1305. [SSH.md](SSH.md) lists all of them. This section gives the details of the classic
DH-group14 / AES-256-CTR / HMAC-SHA2-256 / RSA path.

---

### 7.1 Key Exchange - DH-group14-SHA256 {#ssh-kex}

<details>
<summary><b>Expand 7.1 Key Exchange - DH-group14-SHA256 Details</b></summary>

**RFCs:** RFC 3526 §3 (MODP group 14), RFC 8268 §3 (SHA-256 with group14)

The SSH key exchange uses Diffie-Hellman with the 2048-bit MODP group 14 prime (p) and the generator g=2.
The exchange hash uses SHA-256.

**Why group14?**

Group14 (2048-bit) gives approximately 112 bits of security (the NIST SP 800-131A equivalent), which is
the minimum recommendation for a new deployment. Most current SSH clients support it. Group16 (4096-bit)
gives ~140 bits, but it is 4× slower on the ESP32. The hardware path makes group14 fast enough.

**Protocol flow**

```
Client                              Server
──────                              ──────
SSH_MSG_KEXDH_INIT ──── e ──────►  (1) y = Rng.fill(2048 bits)
                                    (2) f = 2^y mod p         [ssh_dh_generate()]
                                    (3) validate e: 1 < e < p-1
                                    (4) K = e^y mod p          [ssh_dh_finish()]
                                    (5) H = SHA256(V_C||V_S||I_C||I_S||K_S||e||f||K)
                                    (6) sig = RSA-SHA2-256(host_key, H)
                    ◄── K_S,f,sig ─ SSH_MSG_KEXDH_REPLY
                                    (7) y wiped; K → key derivation; K wiped
```

**Client value validation**

`Bignum.dh_validate` checks the received public value `e` of the client against 1 and p-1, before each
calculation. With a value of 1, K = 1^y = 1, which is a fixed value. With a value of p-1, K is 1 or p-1,
by the parity of y, which is also a fixed value. RFC 4253 §8 gives both of these attacks, which use a small `subgroup`.

**Private scalar generation**

[`ssh_dh_generate()`](@ref ssh_dh_generate) takes the private scalar `y` of the server from the random
generator (`Rng.fill`, see §7.10). It sets the top two bits to zero to keep y < p. It sets bit 1 of the
lowest `limb` (word of the number), and thus y is never 0 or 1. Each connection gets a new `y`.

**The code never uses y again for another connection.** If the code used y with two different client values,
an attacker could get information about y. `ssh_dh_generate()` always takes new random bytes, and there is
no cache.

</details>

---

### 7.2 Symmetric Encryption - AES-256-CTR {#ssh-aes}

<details>
<summary><b>Expand 7.2 Symmetric Encryption - AES-256-CTR Details</b></summary>

**RFC:** RFC 4344 §4

AES-256-CTR is a stream cipher mode. It makes the key stream from a 128-bit counter encrypted with AES-256,
and does an XOR of that key stream with the plaintext.

**Why CTR mode?**

- It needs no padding (it is a stream cipher).
- Encryption and decryption are the same operation.
- It can run in parallel (the hardware accelerator of the ESP32).
- It has no "padding oracle" class of vulnerability (unlike CBC).

**Counter management**

The counter starts at IV_c2s or IV_s2c (from the KEX, see §7.5). After each 16-byte block, it goes up as a
big-endian 128-bit integer. The counter never repeats in a connection:

- The IV is unique for each connection, because it comes from a unique K and H.
- The sequence number guard (§7.8) closes the connection long before the 2^128 counter space can repeat.

**The implementation of each platform**

- **A vendor profile with `PROTOCORE_HAS_HW_AES`:** the AES accelerator of the chip. The code puts the key
  into the key bank of the accelerator for each block.
- **The other builds (the host tests):** software AES-256, with the standard `S-box` and the MixColumns
  polynomial (FIPS 197). It does NOT run in constant time.

`PROTOCORE_HAS_HW_AES` selects the path in `aes256ctr.c`.

</details>

---

### 7.3 Integrity - HMAC-SHA2-256 {#ssh-hmac}

<details>
<summary><b>Expand 7.3 Integrity - HMAC-SHA2-256 Details</b></summary>

**RFC:** RFC 2104 (HMAC), RFC 6668 §2 (hmac-sha2-256 for SSH)

Each SSH binary packet carries a 32-byte HMAC-SHA2-256 MAC over:

    HMAC-SHA256(mac_key, seq_no_be32 || packet_length || padding_length || payload || padding)

There, `seq_no_be32` is the 32-bit packet sequence number in big-endian encoding.

**MAC key size**

The MAC keys (`mac_key_c2s`, `mac_key_s2c`) are 32 bytes each, from the key exchange (§7.5). The block
length of HMAC-SHA256 is 64 bytes. A 32-byte key is shorter than the block, and the code pads it with zeros
to 64 bytes. That is correct for RFC 2104 §2.

**Verify before use**

The code verifies the MAC **before** it gives a payload byte to a protocol handler. The check is a compare
of 32 bytes in constant time ([`protocore_ct_eq()`](@ref protocore_ct_eq) in [ct_eq.h](@ref ct_eq.h)). It
collects the XOR differences, with no branch for an early exit. Thus an attacker cannot measure how many
bytes of the MAC matched.

When the MAC check fails:

1. The code sets the decrypted payload buffer to zero.
2. It sets the receive buffer to zero.
3. [`ssh_pkt_recv()`](@ref ssh_pkt_recv) returns -1.
4. The caller (the SSH session layer) closes the TCP connection at once.
5. The code acts on no byte of the payload.

</details>

---

### 7.4 Host Authentication - RSA-SHA2-256 {#ssh-host-auth}

<details>
<summary><b>Expand 7.4 Host Authentication - RSA-SHA2-256 Details</b></summary>

**RFC:** RFC 8332 §3 (rsa-sha2-256 / rsa-sha2-512), RFC 8017 §8.2 (PKCS#1 v1.5 signature)

The server proves its identity to the client. It signs the exchange hash H with its RSA-2048 private key,
with PKCS#1 v1.5 and SHA-256 (or SHA-512 for `rsa-sha2-512`).

**Why PKCS#1 v1.5 and not RSA-PSS?**

The SSH protocol defines `rsa-sha2-256` (RFC 8332) as PKCS#1 v1.5 with SHA-256, as RFC 8017 §8.2 gives it.
RSA-PSS is a different scheme, which would need a separate algorithm identifier. All major SSH clients
(OpenSSH ≥ 7.2) support `rsa-sha2-256`. This library implements the algorithm that the RFC requires.

**Signature construction**

1. Calculate `digest = SHA-256(H)`.
2. Build the PKCS#1 v1.5 DigestInfo:
    ```
    0x30 0x31                   SEQUENCE (49 bytes)
    0x30 0x0d                   SEQUENCE (AlgorithmIdentifier, 13 bytes)
    0x06 0x09 60 86 48 01 65 03 04 02 01  OID 2.16.840.1.101.3.4.2.1 (SHA-256)
    0x05 0x00                   NULL (parameters)
    0x04 0x20                   OCTET STRING (32 bytes, digest follows)
    <digest[32]>
    ```
3. Pad to 256 bytes (RSA-2048):
    ```
    0x00 0x01 [202 × 0xFF] 0x00 <DigestInfo[51]>
    ```
4. Calculate `sig = pad^d mod n` (the RSA private key operation).

The 256-byte signature goes in SSH_MSG_KEXDH_REPLY.

**Key storage and load**

- **NVS namespace:** `"ssh_host_key"`, key `"priv_der"`.
- **Format:** a PKCS#1 or PKCS#8 blob in DER encoding.
- You must provision the host key before the server accepts the first connection. The library does not
  make a key. [SSH.md](SSH.md) gives the steps.
- Encrypt the NVS partition (turn on NVS encryption in the ESP-IDF `menuconfig`), to protect the stored key.

For the life of the private key in RAM, see §7.6.

</details>

---

### 7.5 Key Derivation - RFC 4253 §7.2 {#ssh-kdf}

<details>
<summary><b>Expand 7.5 Key Derivation - RFC 4253 §7.2 Details</b></summary>

`ssh_kdf_derive()` makes six values from the shared secret K and the exchange hash H:

| Label | Use                                        | Size           |
| ----- | ------------------------------------------ | -------------- |
| `'A'` | IV_c2s (AES-CTR IV, client→server)         | first 16 bytes |
| `'B'` | IV_s2c (AES-CTR IV, server→client)         | first 16 bytes |
| `'C'` | key_c2s (AES-256 key, client→server)       | 32 bytes       |
| `'D'` | key_s2c (AES-256 key, server→client)       | 32 bytes       |
| `'E'` | mac_c2s (HMAC-SHA2-256 key, client→server) | 32 bytes       |
| `'F'` | mac_s2c (HMAC-SHA2-256 key, server→client) | 32 bytes       |

Each value is:

    K1 = HASH(K || H || label || session_id),  K(i+1) = HASH(K || H || K1 || ... || Ki)

For the first KEX, `session_id = H`. On a re-key, `session_id` stays the H of the first KEX. The hash is
SHA-256, or SHA-512 for a method with a `-sha512` name.

`K` has the SSH `mpint` encoding. That is a 4-byte big-endian length, then an optional `0x00` byte, and then
the big-endian value of K. The `0x00` byte is necessary when the MSB of K is 1, to show a positive integer. For a hybrid KEX, K is a
string of one hash length.

The cipher key, the IV and both MAC keys go through one accumulator. `ssh_kdf_derive()` sets it to zero
with `mmgr_buf_zero()` before it returns.

</details>

---

### 7.6 Private Key Lifetime {#ssh-pkey-lifetime}

<details>
<summary><b>Expand 7.6 Private Key Lifetime Details</b></summary>

This is the most important security decision of the SSH implementation. The top of
[ssh_rsa.h](@ref ssh_rsa.h) states the same rule.

**Why the private key must never be in static memory**

Think of the RSA-2048 private key (`d`, `p`, `q`, `dp`, `dq`, `qinv`) in a global or static array:

1. **A linear overflow attack.** Think of a buffer overflow in one direction, in a receive path. It could
   get to the private key and leak it. Static variables are all in BSS/data, which is one
   flat region. No hardware barrier separates `conn_pool[i].rx_buffer` from a `rsa_private_key[256]` in
   BSS.
2. **A cold boot read.** The SRAM of the ESP32 holds data for a short time after a power loss. A copy of
   SRAM at that time could contain a key in static memory.
3. **A read through an old pointer.** A bug that reads an old pointer into BSS could return key bytes,
   and the application would not know.

**The lifetime**

- `protocore_ssh_rsa_load_pubkey()` reads the DER from NVS once, at boot. It gets n, e and d from it.
- The private exponent is a borrow from the secure pool (`mmgr/secure.h`) on the software backend, or it
  is in a private mbedTLS context on the ESP32. Neither is static memory.
- The load sets the DER that it read to zero before it returns. The sign function sets its own temporary
  values to zero.
- The release of the secure pool borrow sets the key to zero.

**NVS encryption recommendation**

Encrypt the NVS partition with the NVS encryption feature of ESP-IDF (turn on `CONFIG_NVS_ENCRYPTION` in
`menuconfig`, and provision the NVS encryption key). Without NVS encryption, the private key is plaintext in
flash, and each person with physical access to the device can read it.

</details>

---

### 7.7 Memory Layout Defenses {#ssh-memory-defenses}

<details>
<summary><b>Expand 7.7 Memory Layout Defenses Details</b></summary>

**Source:** [transport.h](@ref transport.h)

Three separate BSS symbols hold the SSH state:

```
ssh_pkt[MAX_SSH_CONNS]        ← packet state + receive buffers
ssh_keys[MAX_SSH_CONNS][2]    ← AES keys + IV/counters + MAC keys, one set per epoch  (separate symbol)
ssh_dh[MAX_SSH_CONNS]         ← DH scalars y, f, K        (separate symbol)
```

The linker gives each symbol its own address. Think of an overflow that starts inside `ssh_pkt[i].rx_buf`
and continues in a line. It first writes over the other [`SshPacketState`](@ref SshPacketState) fields.
Then it goes past the end of `ssh_pkt[]`. Then it must cross the items that the linker put between
`ssh_pkt` and `ssh_keys`, before it gets to a byte of `ssh_keys`.

This is not obscurity. A hardware security module uses the same principle, when it separates key memory
physically from memory that a bus can get to. Here the method is the isolation of linker symbols. It makes
an attack more difficult, and it needs no hardware security feature.

**The other design:** think of all SSH state in a single `SshConn` structure, with the fields in the order
`rx_buf, aes_key, protocore_hmac_key`. Then an overflow of one byte past `rx_buf` gets to `aes_key` at
once. The layout with separate symbols removes that risk.

</details>

---

### 7.8 Sequence Number Overflow Guard {#ssh-seq-overflow}

<details>
<summary><b>Expand 7.8 Sequence Number Overflow Guard Details</b></summary>

**Source:** [transport.h](@ref transport.h), `transport.c`

SSH sequence numbers are 32-bit unsigned integers (RFC 4253 §6.4), and they wrap at 2^32. A re-key puts
new keys in place, but it does not set the sequence numbers back to zero. A wrap gives two problems:

1. **The MAC input repeats.** After a wrap, packet N + 2^32 has the same sequence number in its MAC input as
   packet N. With the same MAC key, that can help a chosen plaintext or chosen ciphertext attack.
2. **RFC 4253 §9 tells you to re-key long before the wrap.** It does not allow the wrap with the same
   keys.

**Policy:** when `seq_no_send` or `seq_no_recv` gets to
[`SSH_SEQ_CLOSE_THRESHOLD`](@ref SSH_SEQ_CLOSE_THRESHOLD) (0xFFFFFFF0, 16 below the 32-bit maximum), the
library closes the connection. [`ssh_pkt_send()`](@ref ssh_pkt_send) returns -1 at that point. The caller
closes the TCP connection and tells the client.

</details>

---

### 7.9 Secure Wipe {#ssh-wipe}

<details>
<summary><b>Expand 7.9 Secure Wipe Details</b></summary>

**Source:** [MMgr `locus_carcerum.h`](https://github.com/dstroy0/MMgr/blob/main/src/locus_carcerum/locus_carcerum.h)

```c
/**
 * @brief Zeroes size bytes at prisoner and releases nothing.
 *
 * @param[in,out] prisoner First byte to clear [BORROWS].
 * @param[in]     size     Bytes to clear.
 * @note The stores are volatile: the compiler cannot drop a clear of bytes nothing reads afterwards
 *       as dead work. The middle goes a word at a time, the two edges a byte at a time.
 * @note The extent is the caller's to state. A release that zeroes takes it from the cell's own word.
 * @warning prisoner must be writable for size bytes.
 */
void mmgr_buf_zero(void *prisoner, size_t size);
```

**Why not `memset`?**

The C standard lets the compiler remove a `memset` call whose result nothing reads, before the memory goes out
of scope or gets new data. These compiler versions often do that:

- GCC with `-O2` or higher (it removes dead code).
- `clang` with `-O1` or higher (the same analysis).
- The ESP-IDF toolchain (Xtensa GCC) with its default `-Os` level.

A `memset` that the compiler removes leaves key bytes in memory, with no sign. The `volatile` stores make
each store get to SRAM, because the `as-if` rule does not apply to `volatile` access, and the compiler
cannot remove them.

**Where the SSH transport uses `mmgr_buf_zero`** (`network_drivers/presentation/ssh/transport/transport/transport.c`)

| What is wiped                                       | When                                           |
| --------------------------------------------------- | ---------------------------------------------- |
| The KDF accumulator (cipher key, IV, both MAC keys) | Before `ssh_kdf_derive()` returns              |
| The shared secret `K` and its big-endian copy       | After the key derivation                       |
| The PQ and classical secrets of a hybrid KEX        | After they combine into K                      |
| The expected MAC                                    | After each MAC compare                         |
| The receive buffer                                  | After a packet, and on each MAC or parse error |
| The key material of the old epoch                   | When a re-key installs the new epoch           |

The release of each secure pool borrow also sets the borrow to zero ([TUNING.md](TUNING.md)).

</details>

---

### 7.10 Random Number Generation {#ssh-rng}

<details>
<summary><b>Expand 7.10 Random Number Generation Details</b></summary>

**Source:** [`src/crypto/rng/rng.h`](@ref rng.h)

The DH private scalar `y` of the server, the random padding and the other values that no specification
fixes come from `Rng.fill`. Each worker has its own generator, and thus the draw path has no lock.

- **The expansion:** the ChaCha20 key stream (RFC 8439) under a seed. After each draw, 32 new key stream
  bytes replace the seed. Thus the state that made a value no longer exists before the value returns, and a later
  leak does not give an earlier draw.
- **The reseed:** after `PROTOCORE_RAND_RESEED_BYTES`, the generator gets a new seed from the platform
  (`protocore_platform_rand_fill`).
- **On the ESP32:** `src/ports/esp/esp_answers.h` maps `protocore_platform_rand_fill` to `esp_fill_random()`.
  ESP-IDF reads that from the hardware RNG peripheral, and it is suitable for crypto when the RF subsystem
  (WiFi or Bluetooth) is on. That is always true when the web server runs.

An algorithm whose specification sets how it expands its randomness does not use this generator. ECDSA
makes its nonce with the HMAC-SHA256 DRBG of RFC 6979, and ML-KEM takes its random values from its caller.

**Native test environment**

On the host, `protocore_platform_rand_fill` is a deterministic `xorshift` generator in
`test/core_setup/hal/host/protocore_net_host.h`. `protocore_rand_host_seed()` makes a run repeat from a
chosen point.

**This is NOT cryptographically secure.** It is only for the unit tests of the structure of the DH, RSA and
packet code. Those tests use known inputs where they can (small exponents, fixed test keys). They do not
depend on output that an attacker cannot predict. Only the host build has `test/core_setup/hal/host` on
its include path.

</details>

---

## 8. Diagnostic Endpoint {#diagnostic-endpoint}

The optional `PROTOCORE_ENABLE_DIAG` build flag turns on a JSON endpoint, which `diag()` serves. It returns
all active feature flags and configuration constants.

**This endpoint shows details of the build configuration. They can help an attacker to identify the
firmware and to calculate the buffer sizes.** It is off by default (`PROTOCORE_ENABLE_DIAG = 0`). Do not
turn it on in production.

If you turn it on during development, protect it with HTTP Basic Auth (`PROTOCORE_ENABLE_AUTH`):

```c
void handle_diag(uint8_t slot_id, HttpReq *req)
{
    diag(slot_id);
}

on_http_auth("/diag", HTTP_GET, handle_diag, "Admin", "admin", "secretpassword", 0);
```

---

## 9. Known Limitations and Non-Goals {#security-known-limitations}

| Limitation                                   | Impact                                                                                      | Workaround                                                                                                      |
| -------------------------------------------- | ------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| SSH sequence number wrap                     | The server closes the connection at seq ≈ 2^32 (≈ 4 billion packets)                        | Reconnect                                                                                                       |
| Software AES/bignum/RSA paths                | They do not run in constant time                                                            | Use a vendor profile with `PROTOCORE_HAS_HW_AES` / `PROTOCORE_HAS_HW_BIGNUM`                                    |
| Outbound HTTP client has no TLS              | All that an `http://` request carries goes as plaintext, and an `https://` URI is refused  | Use it only on a segment that you trust, or carry the secret in another way                                    |
| No HSTS, CSP or other HTTP security headers  | The application must add the headers itself                                                 | Call `send_text()` / `send_bin()` with the correct headers                                                      |
| WebSocket Origin not validated               | The server accepts WebSocket requests from other origins                                    | Check Origin in the `ws_connect` handler                                                                        |
| NVS not encrypted by default                 | Each person with the flash can read the RSA private key                                     | Turn on `CONFIG_NVS_ENCRYPTION`                                                                                 |
| SNMP v1/v2c community is plaintext           | Each person who can read UDP/161 learns the community                                       | A management VLAN that you trust, new community names, SNMPv3 USM authPriv (`PROTOCORE_ENABLE_SNMP_V3`), or a tunnel |
| TLS session resumption is off by default     | Each TLS connection does a full handshake                                                   | Set `PROTOCORE_ENABLE_TLS_RESUMPTION`                                                                           |

---

## 10. SNMP Agent Security {#snmp-security}

The optional SNMP agent ([`PROTOCORE_ENABLE_SNMP`](@ref PROTOCORE_ENABLE_SNMP), default off) implements
**SNMP v1 and v2c**. Their security model is the community string, which is in practice a shared password,
sent **as plaintext** in each datagram. It is useful to monitor a network that you trust, but it is
**not** a method for authentication or confidentiality.

For authenticated and encrypted access, turn on **SNMPv3 / USM**
([`PROTOCORE_ENABLE_SNMP_V3`](@ref PROTOCORE_ENABLE_SNMP_V3), default off). It has a single `authPriv` user
with `usmHMAC192SHA256` authentication (HMAC-SHA-256) and `usmAesCfb128` privacy (AES-128-CFB). It also has
the engine discovery, and the time window of RFC 3414 against a replay.

- The agent rejects each request that has no authentication and is not a discovery. It verifies the HMAC
  before it acts on a byte.
- It answers an unknown user, a wrong digest or a time outside the window with the standard USM Report
  PDUs.
- It derives the keys once from the passwords (the localization of RFC 3414 §2.6). Thus it does not
  calculate password material again for each request.

**Operational notes:**

- Each password must have 8 characters or more.
- Store `engineBoots` in NVS and make it go up at each start
  ([`protocore_snmp_v3_set_boots()`](@ref protocore_snmp_v3_set_boots)). Thus the time window stays
  correct after a reboot.
- Give each device a unique engine ID (derive it from the MAC).

**What the agent does enforce**

- **Two communities, with the least privilege by default.** The read-only community (default `public`)
  gives access only to `Get` / `GetNext` / `GetBulk`. The agent refuses `Set` (`noAccess`) unless you
  configure a different read-write community through
  [`protocore_snmp_agent_set_rw_community()`](@ref protocore_snmp_agent_set_rw_community). If you set none,
  the agent gives read access only. An object that a client can write must also have a set callback. Each other
  object answers `notWritable`.
- **An unknown community gets no answer.** The agent sends nothing for a datagram whose community matches
  neither configured value. Thus it is not an oracle, and it gives no amplification.
- **No heap, and work with a bound.** The request and the response share a pair of fixed BSS areas
  ([`SNMP_MSG_BUF_SIZE`](@ref SNMP_MSG_BUF_SIZE)), and the MIB is a fixed table. The BER decoder checks
  each bound, and drops a malformed or short message.
- `GetBulk` has a limit of [`SNMP_MAX_VARBINDS`](@ref SNMP_MAX_VARBINDS), and a response that is too large
  becomes `tooBig`. Thus one request gives at most one datagram with a bound, and no amplification with no
  bound.
- **No reflection greater than 1:1.** The agent sends its reply only to the source of a request with a
  valid community, as a single response datagram.

**What it does not provide**

- **No encryption or message authentication (v1/v2c).** Each person who can read UDP/161 sees the community
  string and all the `varbind` data. Treat the community as an access token of low value, and not as a
  secret.
- **No rate limit for each source.** Stop a flood of queries at the network layer: put a firewall on the port,
  for your management host or VLAN only.

See [RFC.md](RFC.md) for the details of the protocol conformance.

---

## 11. Hardening Checklist {#hardening-checklist}

Use this checklist before you deploy to a production environment.

### General {#general-hardening}

- [ ] Turn off `PROTOCORE_ENABLE_DIAG`. The default is off, but make sure that it is
      `#define PROTOCORE_ENABLE_DIAG 0`.
- [ ] Set [`CONN_TIMEOUT_MS`](@ref CONN_TIMEOUT_MS) correctly (default 5000 ms), to limit `slowloris`
      attacks.
- [ ] Set [`MAX_CONNS`](@ref MAX_CONNS) no higher than necessary, to limit resource exhaustion.
- [ ] Review each route handler for user input with no check (query parameters, body content, header
      values).
- [ ] Check the `Origin` header in each WebSocket upgrade handler, if networks with no trust can get to the
      device.

### Authentication {#auth-hardening}

- [ ] Each sensitive route has at least Basic Auth.
- [ ] The credentials come from your configuration, and not from user input.
- [ ] If you use HTTP (and not SSH or HTTPS), accept that the Basic Auth credentials go as plaintext. Base64
      is not encryption.

### SSH {#ssh-hardening}

- [ ] The RSA host key is in NVS (`"ssh_host_key"` / `"priv_der"`).
- [ ] NVS encryption is on in the ESP-IDF `menuconfig` (`CONFIG_NVS_ENCRYPTION`).
- [ ] The NVS encryption key (the `nvs_keys` partition) is in eFuse or in secure flash.
- [ ] A firewall limits the SSH listener port to known clients, if possible.
- [ ] The SSH client enforces the check of the host key (openssh `known_hosts`).
- [ ] [`MAX_SSH_CONNS`](@ref MAX_SSH_CONNS) is the minimum number of sessions that you need at the same time.

### SNMP {#snmp-hardening}

- [ ] SNMP stays off unless you need it ([`PROTOCORE_ENABLE_SNMP`](@ref PROTOCORE_ENABLE_SNMP), default off).
- [ ] The default communities `public` / `private` have new names that nobody can guess.
- [ ] Configure no read-write community unless you actually need `Set`.
- [ ] A firewall limits UDP/161 to the management host or VLAN (v1/v2c communities are plaintext).
- [ ] For authenticated and encrypted access, use SNMPv3 `authPriv`
      ([`PROTOCORE_ENABLE_SNMP_V3`](@ref PROTOCORE_ENABLE_SNMP_V3)). v1/v2c give no encryption and no real
      authentication.
- [ ] SNMPv3: each device has a unique engine ID, and stores `engineBoots` in NVS and makes it go up. The
      authentication and privacy passwords have 8 characters or more, and they are not the defaults.

### Build Hardening {#build-hardening}

- [ ] Build with `-Os` (the default in ESP-IDF). Do not turn off optimization. It is not necessary for
      security, and `mmgr_buf_zero` already uses `volatile` stores.
- [ ] Make sure that the firmware build does not have `test/core_setup/hal/host` on its include path. Only
      the host build uses the test PRNG.
- [ ] Run `python test/harness.py run native_ssh` to make sure that all SSH crypto test vectors pass before
      the deployment.
