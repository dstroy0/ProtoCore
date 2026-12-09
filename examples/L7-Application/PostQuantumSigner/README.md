# PostQuantumSigner - a signature service with ML-DSA and SLH-DSA

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_PQC_SIG`, `PROTOCORE_ENABLE_RNG`,
`BODY_BUF_SIZE`, `RX_BUF_SIZE`, `MAX_CONNS`

## What this example teaches

This starts an HTTP service on port 80 that signs and verifies with two post-quantum signature schemes. A
quantum computer can forge an Ed25519 or ECDSA signature. It cannot forge one of these:

| Set               | Standard | Category | Public key | Signature   | Based on       |
| ----------------- | -------- | -------- | ---------- | ----------- | -------------- |
| ML-DSA-65         | FIPS 204 | 3        | 1952 bytes | 3309 bytes  | module lattice |
| SLH-DSA-SHA2-128f | FIPS 205 | 1        | 32 bytes   | 17088 bytes | hash functions |

**The routes.** The service code is in [`pq_signer.c`](pq_signer.c), and [`pq_signer.h`](pq_signer.h)
gives the contract:

| Route                 | Body                               | Answer                                     |
| --------------------- | ---------------------------------- | ------------------------------------------ |
| `GET /mldsa/pk`       | none                               | the raw public key                         |
| `GET /slhdsa/pk`      | none                               | the raw public key                         |
| `POST /mldsa/sign`    | the message                        | the signature                              |
| `POST /slhdsa/sign`   | the message                        | the signature                              |
| `POST /mldsa/verify`  | public key, signature, the message | 200 when it verifies, 403 when it does not |
| `POST /slhdsa/verify` | public key, signature, the message | 200 when it verifies, 403 when it does not |

Each signature has the pure form and an empty context. Each one also mixes fresh randomness with the
private key (FIPS 204 sec 3.4, FIPS 205 sec 10.2). A verify body too short for a key and a signature
gets 400.

**Keys that stay.** At the first boot the sketch draws 80 bytes of seed from the generator of the library,
and puts them in NVS. No module of PQC_SIG uses the generator, and so the sketch sets `PROTOCORE_ENABLE_RNG`. Each later
boot reads the same seeds, and makes the same two key pairs. The seeds sit in a cell of the secure
pool, and the release of that cell sets each byte to zero.

**The memory.** A verify body of SLH-DSA holds a key, a signature and a message, more than 17 KB. Thus
`BODY_BUF_SIZE` is 18432. The parser reads the body from the receive ring of the connection, and the ring
index uses a mask. Thus `RX_BUF_SIZE` is the next power of two, 32768. The library holds one ring and one body
for each connection, and `MAX_CONNS` is 1.

The static RAM of the classic ESP32 does not hold them beside WiFi. Thus the sketch runs on an ESP32-S3 with
PSRAM, and each pool goes to PSRAM. That needs a core that lets `.bss` sit in PSRAM. Build the core again as
[`tools/psram`](../../../tools/psram/README.md) shows. The standard core builds the sketch, but it puts each
pool in the internal RAM of the S3. Then the heap is too small, and the start stops before `setup()`.

A signature is larger than the send storage of a connection. Thus `send_chunked` sends it in pages across the
next loops.

## Build and run

The flags must reach the library build. Thus pass them as build flags. The Arduino IDE reads them from
`build_opt.h`. In the Arduino IDE, select the board `ESP32S3 Dev Module`, and set PSRAM to `OPI PSRAM`:

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PQC_SIG=1 -DPROTOCORE_ENABLE_RNG=1 -DBODY_BUF_SIZE=18432 -DRX_BUF_SIZE=32768 -DMAX_CONNS=1" \
  --lib="." examples/L7-Application/PostQuantumSigner/PostQuantumSigner.ino \
  examples/L7-Application/PostQuantumSigner/pq_signer.c examples/L7-Application/PostQuantumSigner/pq_signer.h
```

Then sign a file with the board, and verify the signature with OpenSSL 3.5 or later. OpenSSL reads a
public key as a SubjectPublicKeyInfo. For ML-DSA-65 that is a fixed prefix of 22 bytes, then the raw key
(RFC 9881):

```sh
curl -s http://<ip>/mldsa/pk -o mldsa.pk
curl -s --data-binary @firmware.bin http://<ip>/mldsa/sign -o firmware.sig
openssl genpkey -algorithm ML-DSA-65 -out any.pem
openssl pkey -in any.pem -pubout -outform DER | head -c 22 > mldsa.der
cat mldsa.pk >> mldsa.der
openssl dgst -verify mldsa.der -keyform DER -signature firmware.sig firmware.bin
```

The other direction: sign with OpenSSL, then ask the board to verify.

```sh
openssl pkey -in any.pem -pubout -outform DER | tail -c 1952 > any.pk
openssl pkeyutl -sign -inkey any.pem -rawin -in firmware.bin -out any.sig
cat any.pk any.sig firmware.bin | curl -s --data-binary @- http://<ip>/mldsa/verify
```

The host twin of this sketch is [`examples/host/PostQuantumSigner`](../../host/PostQuantumSigner/main.c).
It builds the same `pq_signer.c`. The Host Examples CI job runs these commands against it for each
set, both ways. It also sends a signature with one bit changed, which gets 403.

## Source

The complete sketch is [`PostQuantumSigner.ino`](PostQuantumSigner.ino).
