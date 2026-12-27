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
IkeV.hdr.next_payload = IKE_PL_SA;
IkeV.hdr.version = PROTOCORE_IKE_VERSION;
IkeV.hdr.exchange = IKE_SA_INIT;
IkeV.hdr.flags = PROTOCORE_IKE_FLAG_INITIATOR;
IkeV.hdr.message_id = 0;
IkeV.hdr.length = 0; // patched below
IkeV.out.buf = buf;
IkeV.out.cap = cap;
Ike.hdr_build(ike_work);
embed_word off = IkeV.n;

static const IkeTransform tr[4] = {
    {IKE_TRANSFORM_ENCR, IKE_ENCR_AES_CBC, 256},
    {IKE_TRANSFORM_PRF, IKE_PRF_HMAC_SHA2_256, -1},
    {IKE_TRANSFORM_INTEG, IKE_INTEG_HMAC_SHA2_256_128, -1},
    {IKE_TRANSFORM_DH, IKE_DH_MODP2048, -1},
};
IkeV.out.buf = buf + off;
IkeV.out.cap = cap - off;
IkeV.pl.next_payload = IKE_PL_KE;
IkeV.prop.proposal_num = 1;
IkeV.prop.protocol_id = IKE_PROTO_IKE;
IkeV.prop.spi = nullptr;
IkeV.prop.spi_size = 0;
IkeV.prop.transforms = tr;
IkeV.prop.num_transforms = 4;
Ike.sa_build(ike_work);
off += IkeV.n;

// placeholder DH public value + nonce (a real client fills these from the crypto tier)
embed_u8 ke_data[32], nonce[16];
EMBED_CALL(memor.set, MemoriaCfg, .dst = (ke_data), .bytes = (EMBED_SIZEOF(ke_data)), .val = (embed_u8)(0xAB));
for (embed_word i = 0; i < EMBED_SIZEOF(nonce); i++)
{
    nonce[i] = (embed_u8)(0x5A ^ i);
}
IkeV.out.buf = buf + off;
IkeV.out.cap = cap - off;
IkeV.pl.next_payload = IKE_PL_NONCE;
IkeV.ke.dh_group = IKE_DH_MODP2048;
IkeV.pl.data = ke_data;
IkeV.pl.data_len = EMBED_SIZEOF(ke_data);
Ike.ke_build(ike_work);
off += IkeV.n;
IkeV.out.buf = buf + off;
IkeV.out.cap = cap - off;
IkeV.pl.next_payload = IKE_PL_NONE;
IkeV.pl.data = nonce;
IkeV.pl.data_len = EMBED_SIZEOF(nonce);
Ike.nonce_build(ike_work);
off += IkeV.n;

IkeV.out.buf = buf;
IkeV.out.cap = cap;
IkeV.msg.length = (embed_u32)off;
Ike.set_length(ike_work);

IkeV.walk.chain = &it;
IkeV.walk.first_type = (IkePayloadType)h.next_payload;
IkeV.wire.msg = buf + PROTOCORE_IKE_HDR_LEN;
IkeV.wire.len = len - PROTOCORE_IKE_HDR_LEN;
Ike.payload_iter_init(ike_work);

for (;;)
{
    IkeV.walk.chain = &it;
    Ike.payload_next(ike_work);
    if (!IkeV.ok)
    {
        break;
    }
    const IkePayload pl = IkeV.payload;
}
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
