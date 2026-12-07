# TpmSigner - a signature service with an ML-DSA key in a TPM

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_TPM`, `BODY_BUF_SIZE`, `RX_BUF_SIZE`, `MAX_CONNS`

## What this example teaches

This starts an HTTP service on port 80 that signs with ML-DSA-65 (FIPS 204). The private key is in a TPM 2.0, and
it never leaves the TPM. The board sends each message to the TPM, and the TPM gives back the signature.

| Route            | Body        | Answer                              |
| ---------------- | ----------- | ----------------------------------- |
| `GET /tpm/pk`    | none        | the raw public key of 1952 bytes    |
| `POST /tpm/sign` | the message | the signature of 3309 bytes, or 502 |

Each signature has the pure form and an empty context. When the TPM refuses, the answer is 502.

**The TPM.** The TPM must implement ML-DSA of TPM 2.0 Library v185. The driver in
[`server/peripherals/tpm`](../../../src/server/peripherals/tpm/tpm.h) speaks the FIFO interface of the TCG PC Client
Platform TPM Profile, on SPI or on I2C:

| Step  | TPM command                                                                  |
| ----- | ---------------------------------------------------------------------------- |
| start | `TPM2_Startup`                                                               |
| key   | `TPM2_CreatePrimary` in the storage hierarchy, with an ML-DSA-65 template    |
| sign  | `TPM2_SignSequenceStart`, `TPM2_SequenceUpdate`, `TPM2_SignSequenceComplete` |

A primary key comes from the seed of its hierarchy and the template. Thus the same TPM gives the same key at each
boot, and the board stores no key. The driver sends a message in parts of at most 1024 bytes. Thus a message can be
longer than one command of the TPM.

**The memory.** The signer holds the public key and one signature for the life of the program. A signature is larger than
the send storage of a connection. Thus `send_chunked` sends it in pages across the next loops. The signer has one
reply, and so `MAX_CONNS` is 1. A message is the body of one request, up to 4096 bytes.

## Wiring

The sketch puts the TPM on the SPI bus of the library, behind chip select 5. For a TPM on I2C, set `link.bus` to
`PROTOCORE_TPM_BUS_I2C`. The driver then uses the I2C bus of the library at address 0x2E.

## Build and run

The flags must reach the library build. Thus pass them as build flags. The Arduino IDE reads them from
`build_opt.h`:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_TPM=1 -DBODY_BUF_SIZE=4096 -DRX_BUF_SIZE=8192 -DMAX_CONNS=1" \
  --lib="." examples/L7-Application/TpmSigner/TpmSigner.ino \
  examples/L7-Application/TpmSigner/tpm_signer.c examples/L7-Application/TpmSigner/tpm_signer.h
```

Then sign a file with the TPM, and verify the signature with OpenSSL 3.5 or later. OpenSSL reads a public key as a
SubjectPublicKeyInfo. For ML-DSA-65 that is a fixed prefix of 22 bytes, then the raw key (RFC 9881):

```sh
curl -s http://<ip>/tpm/pk -o tpm.pk
curl -s --data-binary @firmware.bin http://<ip>/tpm/sign -o firmware.sig
openssl genpkey -algorithm ML-DSA-65 -out any.pem
openssl pkey -in any.pem -pubout -outform DER | head -c 22 > tpm.der
cat tpm.pk >> tpm.der
openssl pkeyutl -verify -pubin -inkey tpm.der -keyform DER -rawin -in firmware.bin -sigfile firmware.sig
```

The host twin of this sketch is [`examples/host/TpmSigner`](../../host/TpmSigner/main.c). It builds the same
`tpm_signer.c`, and puts the TPM model of
[`test/core_setup/hal/host/devices/tpm_device.h`](../../../test/core_setup/hal/host/devices/tpm_device.h) on the bus
calls of the host. The Host Examples CI job runs these commands against it, with a short message, a message of 3000
bytes and an empty message.

## Source

The complete sketch is [`TpmSigner.ino`](TpmSigner.ino).
