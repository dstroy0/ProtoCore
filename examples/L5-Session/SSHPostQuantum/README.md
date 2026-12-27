# SSHPostQuantum - an SSH server with a post-quantum key exchange

**Layer:** L5 Session · **Build flags:** `PROTOCORE_ENABLE_SSH`, `PROTOCORE_ENABLE_PQC_KEX`,
`PROTOCORE_SSH_KEX_HYBRID_ONLY`

## What this example teaches

This starts an SSH 2.0 server (RFC 4253/4252/4254) on port 22 whose key exchange is post-quantum, and only
post-quantum. An attacker can record a session today and break its classical key exchange with a quantum
computer later. A PQ/T hybrid stops that attack: the session key holds while one of its two halves holds.

**Two hybrid key exchanges.** `PROTOCORE_ENABLE_PQC_KEX` adds two key exchanges to the offer of the server, ahead of
the classical ones:

| Name                                 | Post-quantum half     | Classical half | Client         |
| ------------------------------------ | --------------------- | -------------- | -------------- |
| `mlkem768x25519-sha256`              | ML-KEM-768 (FIPS 203) | X25519         | OpenSSH 9.9 on |
| `sntrup761x25519-sha512@openssh.com` | sntrup761             | X25519         | OpenSSH 8.5 on |

**Hybrid key exchanges only.** `PROTOCORE_SSH_KEX_HYBRID_ONLY` takes `curve25519-sha256`, `ecdh-sha2-nistp256` and
`diffie-hellman-group14-sha256` out of the offer, and out of the negotiation. A client with no hybrid has
no method in common with the server. The server then sends `SSH_MSG_DISCONNECT` with reason 3, "key
exchange failed" (RFC 4253 sec 7.1, RFC 4250 sec 4.2.2), and the client sees:

```text
Received disconnect from <ip> port 22:3: key exchange failed
```

**A host key that stays.** The host key is ssh-ed25519 (RFC 8709). At the first boot the sketch draws a
seed and puts it in NVS. Each later boot reads the same seed. Thus a client sees one host key for each
board:

```cpp
embed_u8 seed[32];
if (protocore_nvs_get_blob(HOST_KEY_NS, HOST_KEY_ITEM, seed, EMBED_SIZEOF(seed)) != EMBED_SIZEOF(seed))
{
    RngV.fill_args.out = seed;
    RngV.fill_args.len = EMBED_SIZEOF(seed);
    Rng.fill(protocore_rng_span());
    protocore_nvs_put_blob(HOST_KEY_NS, HOST_KEY_ITEM, seed, EMBED_SIZEOF(seed));
}
protocore_ssh_hostkey_ed25519_set(seed);
```

**The stack of the worker.** The sntrup761 encapsulation peaks near 22 KB of stack. With these flags the
library sets `PROTOCORE_WORKER_TASK_STACK` to 32 KB. A build that sets
`PROTOCORE_ENABLE_SSH_SNTRUP761=0` holds ML-KEM only, and a 16 KB stack.

## Build and run

The flags must reach the library build. Thus pass them as build flags. The Arduino IDE reads them from
`build_opt.h`:

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SSH=1 -DPROTOCORE_ENABLE_PQC_KEX=1 -DPROTOCORE_SSH_KEX_HYBRID_ONLY=1 -DMAX_CONNS=4" \
  --lib="." examples/L5-Session/SSHPostQuantum/SSHPostQuantum.ino
```

`MAX_CONNS=4` sets the number of TCP connections. Each sketch gives its own
number, and a build with no number stops.

Then:

```sh
ssh -o KexAlgorithms=mlkem768x25519-sha256 admin@<ip>                # password: s3cret
ssh -o KexAlgorithms=sntrup761x25519-sha512@openssh.com admin@<ip>
ssh -o KexAlgorithms=curve25519-sha256 admin@<ip>                    # refused: key exchange failed
```

`ssh -v` shows the method of the session on the line `kex: algorithm:`.

The host twin of this sketch is [`examples/host/SSHPostQuantum`](../../host/SSHPostQuantum/main.c). The
Host Examples CI job runs it against the OpenSSH client with each hybrid, and with each classical method
alone.

## Source

The complete sketch is [`SSHPostQuantum.ino`](SSHPostQuantum.ino).
