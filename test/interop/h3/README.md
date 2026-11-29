# HTTP/3 real-client interop harness

`h3_server.cpp` runs the `quic_server` of the library as a real HTTP/3 server on a network, on Linux. Thus
a client from a third party (`curl --http3`, ngtcp2, `quiche`) can complete a full QUIC + TLS 1.3 +
HTTP/3 exchange against the actual code.

It drives `quic_server` through the same host interface that the unit tests use (`quic_server_ingest` and
the output sink), connected to a POSIX UDP socket. On an ESP32, the same `quic_server` binds UDP through
`protocore_udp`. This is the desktop program that checks the wire format, with no flash of a board.

This is the faithful third-party proof required by the HTTP/3 profile: our server is
TLS_AES_128_GCM_SHA256 + X25519 + an **Ed25519** certificate, which curl / OpenSSL / nghttp3 accept.

## Generate a certificate + key

The server sends an Ed25519 certificate and signs the TLS 1.3 CertificateVerify with the matching
seed. Thus the two must come from the same key:

```sh
openssl genpkey -algorithm ed25519 -out key.pem
openssl req -x509 -key key.pem -out cert.pem -days 30 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
openssl x509 -in cert.pem -outform DER -out cert.der   # the DER leaf the server sends
openssl pkey -in key.pem -outform DER | tail -c 32 > seed.bin   # the raw 32-byte Ed25519 seed
```

## Build + run

```sh
R=../../src ; H=$R/network_drivers/presentation/http3 ; S=$R/network_drivers/tls
g++ -std=c++17 -O2 -I "$R" -DPROTOCORE_ENABLE_HTTP3=1 h3_server.cpp \
  $H/quic_server.cpp $H/quic_conn.cpp $H/quic_tls.cpp $S/tls13_kdf.c $H/tls13_msg.cpp \
  $H/quic_tp.cpp $H/quic_crypto.cpp $H/quic_aead.cpp $H/quic_hkdf.cpp $H/quic_packet.cpp \
  $H/quic_frame.cpp $H/quic_varint.cpp $H/h3_conn.cpp $H/h3_frame.cpp $H/qpack.cpp \
  $R/network_drivers/presentation/hpack_prim/hpack_prim.cpp \
  $S/ssh_sha256.cpp $S/ssh_hmac_sha256.cpp $S/ssh_sha512.cpp $S/ssh_curve25519.cpp $S/ssh_ed25519.cpp \
  -o h3_server
./h3_server 4433 cert.der seed.bin
```

## Interop with curl

```sh
curl --http3-only -k -v https://127.0.0.1:4433/hello
```

Expected: `using HTTP/3`, `Certificate level 0: ... ED25519, signed using ED25519`, `< HTTP/3 200`,
and the response body. `-k` stops the chain and host name checks, but curl still verifies the Ed25519 CertificateVerify. Thus a
`cert.der` / `seed.bin` pair that does not match fails the handshake.

Verified: curl 8.14.1 (OpenSSL 3.5.6 QUIC + nghttp3 1.8.0) completes the handshake and GET/POST at
~14 ms per request. The hardware crypto path on the ESP32-S3 gives the same bytes (see the self-test on the device). Thus this
interop test of the software path, and the same result on the device, cover both paths.
