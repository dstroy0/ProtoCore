# PostQuantumUpdateCheck - the check of an update image with HSS and XMSS

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_LMS`, `PROTOCORE_ENABLE_XMSS`, `BODY_BUF_SIZE`,
`RX_BUF_SIZE`, `MAX_CONNS`

## What this example teaches

This starts an HTTP service on port 80 that checks the signature of an update image under a fixed public
key. Each of the two schemes rests on a hash function, and has a key state. A quantum computer cannot
forge their signatures, and NIST SP 800-208 approves both for firmware:

| Route               | Scheme | Standard | Fixed key                                       |
| ------------------- | ------ | -------- | ----------------------------------------------- |
| `POST /update/hss`  | HSS    | RFC 8554 | the key of Appendix F, Test Case 1              |
| `POST /update/xmss` | XMSS   | RFC 8391 | the XMSS-SHA2_10_256 key of the KAT set of XMSS |

The body is the length of the signature in 4 bytes of network order, then the signature, then the image.
The answer is 200 when the image verifies under the fixed key, and 403 when it does not. A body too short
for its signature gets 400.

**Verify only.** The signer of a stateful scheme must not use one key state two times. Thus SP 800-208
sec 8.1 puts the key generation and the signature in a hardware cryptographic module. That module is with
the vendor. The device holds the public key only, and the library has no LMS signer.

**Keys from published vectors.** The fixed keys are those of published vectors. Thus a reader can check
each answer of the device by hand. A product puts the public key of its vendor at the same place, in
[`update_check.c`](update_check.c).

**The memory.** The work of the verifier is a temporary cell of a pool with minimum security, because each
input is public. The HSS signature of Test Case 1 is 2644 bytes, and so `BODY_BUF_SIZE` is 4096. The
parser reads the body from the receive ring, and so `RX_BUF_SIZE` is 4096 too. An image larger than that
needs the OTA service, which reads the body in parts.

## Build and run

The flags must reach the library build. Thus pass them as build flags. The Arduino IDE reads them from
`build_opt.h`:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_LMS=1 -DPROTOCORE_ENABLE_XMSS=1 -DBODY_BUF_SIZE=4096 -DRX_BUF_SIZE=4096 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/PostQuantumUpdateCheck/PostQuantumUpdateCheck.ino \
  examples/L7-Application/PostQuantumUpdateCheck/update_check.c examples/L7-Application/PostQuantumUpdateCheck/update_check.h
```

Then send the signature and the message of RFC 8554 Test Case 1. With the signature in `tc1.sig` and the
message in `tc1.msg`:

```sh
printf '\x00\x00\x0a\x54' > body.bin
cat tc1.sig tc1.msg >> body.bin
curl -s --data-binary @body.bin http://<ip>/update/hss
```

The 4 bytes `00 00 0a 54` are 2644, the length of the signature.

The host twin of this sketch is [`examples/host/PostQuantumUpdateCheck`](../../host/PostQuantumUpdateCheck/main.c).
It builds the same `update_check.c`. The Host Examples CI job sends it the published vectors. These are
Test Case 1 and Test Case 2 of RFC 8554, and the ten cases of XMSS-SHA2_10_256. Each gets the answer that
its source expects. An image or a signature with one bit changed gets 403.

## Source

The complete sketch is [`PostQuantumUpdateCheck.ino`](PostQuantumUpdateCheck.ino).
