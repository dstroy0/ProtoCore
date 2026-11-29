# DTLS 1.3 interop: protocore_dtls_conn ⇄ CycloneSSL

A conformance test with a real peer, for the DTLS 1.3 server of the library
(`network_drivers/presentation/security/dtls`), against a **second, independent** reference stack:
[`Oryx` Embedded **CycloneSSL**](https://github.com/Oryx-Embedded/CycloneSSL).

It adds to the [wolfSSL harness](../dtls_wolfssl/README.md). Two DTLS 1.3 implementations, each written
separately, complete a handshake against our server. That proves the wire format much more strongly than
one of them alone. It is also stronger than a KAT that checks the code against itself.

Here a [CycloneSSL DTLS 1.3 client](cyclone_dtls_client.c), built from the `Oryx` sources, drives the
same `dtls_interop_server` harness as the wolfSSL test. That harness puts the `protocore_dtls_conn` state
machine, which is the same for each transport, in a very small UDP server.

## Run it

Linux only (POSIX UDP socket + native `gcc`/`g++`). On the first run, one command gets a clone of
`Cyclone`. It builds all the parts, and runs the exchange two times:

```sh
test/servers/cyclone_dtls/run_interop.sh
```

Expected output:

```
>> running interop [plain X.509] on udp/11160
HANDSHAKE OK
APPDATA RX 15 bytes: hello cyclone!
APPDATA echoed 15 bytes; INTEROP OK
[client] DTLS 1.3 handshake OK
[client] negotiated peer cert format = X.509
ECHO(15): hello cyclone!
>> PASS [plain X.509]
>> running interop [Raw Public Keys (--rpk)] on udp/11160
HANDSHAKE OK
APPDATA RX 15 bytes: hello cyclone!
APPDATA echoed 15 bytes; INTEROP OK
[client] server presented a RawPublicKey (RFC 7250), 44 bytes SPKI
[client] negotiated peer cert format = RawPublicKey (RFC 7250)
ECHO(15): hello cyclone!
>> PASS [Raw Public Keys (--rpk)]
>> ALL PASS
```

Two runs:

- **plain X.509** - the DTLS 1.3 full handshake with one round trip (`TLS_AES_128_GCM_SHA256` / X25519 /
  Ed25519); the server presents its self-signed Ed25519 certificate.
- **Raw Public Keys (`--rpk`)** - the client registers a RawPublicKey verify callback. Thus CycloneSSL
  sends `server_certificate_type = RawPublicKey` (RFC 7250) in its ClientHello. Its callback runs **only**
  when the peer actually sends a bare `SubjectPublicKeyInfo`. Thus this run proves that our
  `PROTOCORE_ENABLE_TLS_RPK` server credential (the 44-byte Ed25519 SPKI) works with CycloneSSL.

Environment variables can change: `CYCLONE_SSL_VERSION` (default `v2.6.4`), `CYCLONE_INTEROP_PORT`,
`CYCLONE_INTEROP_WORK`.

## Layout

- [`cyclone_dtls_client.c`](cyclone_dtls_client.c) - the DTLS 1.3 client. It is a connected UDP socket,
  connected to CycloneSSL through `tlsSetSocketCallbacks` and `tlsSetTransportProtocol(DATAGRAM)`. It fixes
  DTLS 1.3, and has an HMAC-DRBG PRNG and a callback for the certificate check and the RPK check. Then it
  calls `tlsConnect` / `tlsWrite` / `tlsRead`.
- `tls_config.h`, `crypto_config.h`, `os_port_config.h` - the small `Cyclone` build configuration: DTLS 1.3
  client, X25519, Ed25519 sign, AES-128-GCM/SHA-256, HKDF, HMAC-DRBG and `TLS_RAW_PUBLIC_KEY_SUPPORT`.
- `run_interop.sh` - gets a clone of `Cyclone` (GPL, into `.work/`, never in a commit). It builds the
  client and the `protocore_dtls_conn` harness, and runs the two forms of the test.

The repository does **not hold a copy** of the `Oryx` `Cyclone` sources. `run_interop.sh` gets them at
run time (GPLv2). The repository holds only our client, the configuration and the script.
