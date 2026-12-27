# CoapSecure - CoAP over DTLS 1.3 (CoAPs)

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_COAP`, `PROTOCORE_ENABLE_DTLS`

## What this example teaches

This is [CoAP](../CoAP) **secured**. CoAP normally runs as plaintext UDP; on
the open Internet you want `coaps://` - CoAP inside a DTLS 1.3 session (RFC 7252
§9), the datagram counterpart to HTTPS. The server gives the same resources (`/info`,
`/led`, `/hello`), but each request and response goes encrypted and authenticated.

**The resource table is the same for each transport.** You register resources exactly
once with `protocore_coap_add_resource()`; the plaintext server (`protocore_coap_server_begin`)
and this secure front-end both dispatch against the same table. Here we bind only
the secure one:

```cpp
Coap.reset(protocore_coap_span());

CoapV.resource.path = "/info";
CoapV.resource.methods = COAP_ALLOW_GET;
CoapV.resource.handler = coap_info;
Coap.add_resource(protocore_coap_span());
CoapV.resource.path = "/led";
CoapV.resource.methods = COAP_ALLOW_GET | COAP_ALLOW_PUT;
CoapV.resource.handler = coap_led;
Coap.add_resource(protocore_coap_span());
CoapV.resource.path = "/hello";
CoapV.resource.methods = COAP_ALLOW_GET;
CoapV.resource.handler = coap_hello;
Coap.add_resource(protocore_coap_span());

CoapsServerV.identity.cert_der = COAPS_CERT_DER;
CoapsServerV.identity.cert_len = EMBED_SIZEOF(COAPS_CERT_DER);
EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (CoapsServerV.identity.ed25519_seed), .src = (COAPS_ED25519_SEED), .bytes = (EMBED_SIZEOF(CoapsServerV.identity.ed25519_seed)));
// A fresh HelloRetryRequest cookie secret per boot.
esp_fill_random(CoapsServerV.identity.cookie_key, EMBED_SIZEOF(CoapsServerV.identity.cookie_key));
CoapsServerV.identity.rng = coaps_rng;
CoapsServerV.bind.port = PROTOCORE_COAPS_PORT;
CoapsServer.begin(protocore_coaps_server_span());
```

**One poll drives everything.** `coaps_server` owns a small pool of DTLS
connections, with the peer address as the key. Call `protocore_coaps_server_poll()` on each loop. It sends
each datagram in the queue to its connection. There it runs the handshake, or it does the decryption of a
CoAP request, answers it and encrypts the answer. It runs the DTLS **retransmission timer**, and thus it
sends a lost handshake flight again (RFC 9147 §5.8).

It also removes idle connections:

```cpp
void loop()
{
    CoapsServer.poll(protocore_coaps_server_span()); // drive DTLS handshakes, the retransmission timer, and idle-connection reaping
    handle();        // the TCP server (CoAPs itself runs off UDP callbacks + this poll)
}
```

The profile is `TLS_AES_128_GCM_SHA256` + X25519 + an Ed25519 server certificate. The
server answers a client that does not offer an X25519 `key_share` first with a **HelloRetryRequest**. That
has a cookie for the address of the client, and the client then selects the group again. Thus each DTLS
1.3 client that obeys the standard works with it.

**The certificate in the sketch is a public test key. Make your own before you use this for real work.** The
header comment in [`CoapSecure.ino`](CoapSecure.ino) has the exact `openssl` commands
(`genpkey -algorithm ed25519` → raw seed + a self-signed DER leaf certificate).

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_COAP=1 -DPROTOCORE_ENABLE_DTLS=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=1" \
  --lib="." examples/L7-Application/CoapSecure/CoapSecure.ino
```

`MAX_CONNS=1` sets the number of TCP connections. This example uses UDP alone, and thus the memory goes to DTLS.

Then, from a host with a DTLS 1.3 CoAP client (accept the test certificate):

```sh
coap-client -m get coaps://<ip>/info      # libcoap built with DTLS 1.3
coap-client -m put -e 1 coaps://<ip>/led
aiocoap-client coaps://<ip>/hello         # aiocoap with a DTLS backend
```

The verified reference client is the wolfSSL harness in
[`test/servers/dtls_wolfssl`](../../../test/servers/dtls_wolfssl), which completes
the handshake and a round trip of application data against this same server core.

See also [CoAP](../CoAP) (plaintext), [CoapObserve](../CoapObserve)
(server push), and [CoapBlock](../CoapBlock) (large transfers).
