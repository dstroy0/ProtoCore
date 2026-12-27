# IKEv2 - frame an IKE_SA_INIT and walk an IKEv2 message

**Layer:** L5 Session · **Build flags:** `PROTOCORE_ENABLE_IKEV2`

## What this example teaches

**IKEv2** (RFC 7296) is the key exchange protocol for the negotiation of **IPsec** security associations.
It is the standard way to build a secure tunnel to a machine over a network that you do not trust, over
UDP 500 / 4500.

`services/security/ikev2` is **tier 1** of that stack: the pure wire codec. It builds and reads the
28-octet IKE header and the payload chain, with no heap. The payloads are SA, KE, Nonce, IDi/IDr, AUTH,
`Notify`, `Delete`, `Traffic Selectors` and the SK encrypted envelope. They go into a fixed buffer of the
caller.

**Scope.** This tier does **only the frame format**. It does not do the Diffie-Hellman math, the SKEYSEED /
SK\_\* key derivation, the SK AEAD or the IKE_SA_INIT -> IKE_AUTH state machine. Those parts can use the
curve25519 / AES-GCM / HMAC code of the library.

Thus the KE public value and the nonce in this sketch are **values that only fill the place**. The sketch
sends an IKE_SA_INIT with a valid structure, and can read each IKEv2 message. But it does not complete a
handshake.

An IKEv2 message is a fixed header, then a chain of payloads. Each payload points to the next, and has a
4-byte generic header (next payload + critical bit + length):

```cpp
IkeHeader h = { .next_payload = IkePayloadType::IKE_PL_SA, .version = PROTOCORE_IKE_VERSION, .exchange = IkeExchange::IKE_SA_INIT, ... };
embed_word off  = protocore_ike_hdr_build(buf, cap, &h);
IkeTransform tr[] = { {IkeTransformType::IKE_TRANSFORM_ENCR, IKE_ENCR_AES_CBC, 256}, {IkeTransformType::IKE_TRANSFORM_DH, IKE_DH_MODP2048, -1}, ... };
off += protocore_ike_sa_build(buf + off, cap - off, IkePayloadType::IKE_PL_KE, 1, IkeProtocol::IKE_PROTO_IKE, nullptr, 0, tr, 4);
off += protocore_ike_ke_build(buf + off, cap - off, IkePayloadType::IKE_PL_NONCE, IKE_DH_MODP2048, ke_pub, ke_len);
off += protocore_ike_nonce_build(buf + off, cap - off, IkePayloadType::IKE_PL_NONE, nonce, nonce_len);
protocore_ike_set_length(buf, cap, off);   // backfill the whole-message length

// walk any incoming message
IkePayloadIter it;  protocore_ike_payload_iter_init(&it, h.next_payload, buf + PROTOCORE_IKE_HDR_LEN, off - PROTOCORE_IKE_HDR_LEN);
IkePayload pl;  while (protocore_ike_payload_next(&it, &pl)) { /* pl.type, pl.body, pl.body_len */ }
```

The sketch builds an IKE_SA_INIT, writes it in hexadecimal, and reads its own payload chain. If you set
`GATEWAY_IP`, it also sends the message to that gateway on UDP 500, and reads the answer.

A real gateway usually answers an IKE_SA_INIT with a correct form but no complete crypto. It sends an
`INVALID_KE_PAYLOAD` or `COOKIE` **`Notify`**. The codec reads it and writes it. That proves that the parser
reads the frames of a real peer correctly.

## Prerequisites

The build, and the output of the parse of its own message, need nothing. To see a real reply, point
`GATEWAY_IP` at an IKEv2 responder on UDP 500. That can be a `strongSwan` / `libreswan` host, or the IPsec
endpoint of a router.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_IKEV2=1 -DMAX_CONNS=2" \
  --lib="." examples/L5-Session/IKEv2/IKEv2.ino
```

Flash and watch Serial @ 115200:

```
IP: 192.168.1.42
[ike] built IkeExchange::IKE_SA_INIT, 92 bytes:
11 22 ...
[ike] self: exch=34 flags=0x08 msgid=0 len=92
[ike]   payload type=33 body=... (SA proposal 1, 4 transforms)
[ike]   payload type=34 body=... (KE group 14, 32 bytes)
[ike]   payload type=40 body=16
[ike] no GATEWAY_IP set - build + self-parse only
[ike] done
```

## Annotated source

The complete sketch is [`IKEv2.ino`](IKEv2.ino). The codec itself is in
[`src/services/security/ikev2/ikev2/ikev2.h`](../../../src/services/security/ikev2/ikev2/ikev2.h). A check
against RFC 7296 and the IANA registry verifies the header, the payload chain, and the SA -> proposal ->
transform tree (with the key length attribute). A check against the IKEv2 codec of `scapy` gives the same
bytes.
