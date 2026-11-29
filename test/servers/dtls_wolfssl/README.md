# DTLS 1.3 interop: protocore_dtls_conn ⇄ wolfSSL

A conformance test with a real peer, for the DTLS 1.3 server of the library
(`network_drivers/presentation/security/dtls`). [`dtls_interop_server.c`](dtls_interop_server.c) puts the
`protocore_dtls_conn` state machine, which is the same for each transport, in a very small UDP server. The
example DTLS 1.3 client of [wolfSSL](https://github.com/wolfSSL/wolfssl) drives a full handshake **and** a
round trip of application data against it.

This is the strongest proof that the wire format is correct. It is a handshake against the reference
implementation, and not only a round trip in our own code. It checks three DTLS-vs-TLS conformance rules
that a host test, which checks the code against itself, cannot check (see below).

## Run it

Linux only (needs a POSIX UDP socket and a native `g++`). One command builds everything and runs it:

```sh
test/servers/protocore_dtls_wolfssl/run_interop.sh
```

Expected output:

```
>> running interop [HRR (default groups)] on udp/11150
HANDSHAKE OK (via HelloRetryRequest)
APPDATA RX 14 bytes: hello wolfssl!
APPDATA echoed 14 bytes; INTEROP OK
>> PASS [HRR (default groups)]
>> running interop [direct X25519 (-t)] on udp/11150
HANDSHAKE OK
APPDATA RX 14 bytes: hello wolfssl!
APPDATA echoed 14 bytes; INTEROP OK
>> PASS [direct X25519 (-t)]
>> ALL PASS
```

The client runs two times. The first run uses the default groups of wolfSSL. It starts with a `key_share`
that is not X25519. Thus the server answers with a HelloRetryRequest, and the group changes to X25519. The
second run uses `-t` (X25519 offered first), for the path with one round trip.

On the first run, the script builds wolfSSL, and makes a temporary Ed25519 certificate. It builds the
harness, and runs the exchange. Environment variables can change: `WOLFSSL_VERSION`, `DTLS_INTEROP_PORT`,
`DTLS_INTEROP_WORK`.

## Building wolfSSL with DTLS 1.3 (what the script does)

A GitHub release of wolfSSL has only the `.tar.gz.asc` signature as an asset. Thus build from the git tag
(which needs `autotools`):

```sh
sudo apt-get install -y autoconf automake libtool   # if missing
git clone --depth 1 -b v5.9.2-stable https://github.com/wolfSSL/wolfssl.git
cd wolfssl
./autogen.sh
./configure --enable-dtls --enable-dtls13 --enable-ed25519 --enable-curve25519 --enable-aesgcm --disable-shared
make -j"$(nproc)"
# -> examples/client/client
```

The client flags: `-u` (DTLS over UDP), `-v 4` (DTLS 1.3), and `-d`. `-d` stops the chain check of the
temporary self-signed certificate. The client still checks the CertificateVerify signature against the
public key of the certificate.

Only the second run, with one round trip, uses `-t` (offer an X25519 `key_share` first). The first run does
not use it. Thus wolfSSL starts with its default group, and the server changes to X25519 with a
HelloRetryRequest (RFC 9147 §5.1).

## What this checks

The record and handshake host KATs match an _independent Python implementation of the same primitives_.
That agrees with itself, but it has the same assumptions as our code. The interop against a real peer
checks three DTLS-vs-TLS differences that those KATs cannot check:

1. **ClientHello `legacy_cookie`** (RFC 9147 §5.3). The DTLS ClientHello has an extra `legacy_cookie`
   field between `legacy_session_id` and `cipher_suites`. The TLS ClientHello does not have it. The
   shared parser must read `cipher_suites` after that field.
2. **Version code points** (RFC 9147 §5.3). DTLS 1.3 sends `0xFEFC` in `supported_versions` (not
   `0x0304`), and uses `legacy_version` `0xFEFD` in the ServerHello.
3. **HKDF-Expand-Label prefix** (RFC 9147 §5.9). DTLS 1.3 uses the label prefix **`dtls13`**, not
   `tls13 `. It applies to each derived secret **and** to the record `key`/`iv`/`sn`. To find an error
   here, compare our handshake traffic secret to the `SSLKEYLOGFILE` of wolfSSL. Then find the first
   difference between the transcript and the key schedule.
