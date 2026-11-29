# SSH-2 interop: pc SSH server ⇄ CycloneSSH

A conformance test with a real peer, for the SSH server of the library, against a **second, independent**
SSH stack: [`Oryx` Embedded **CycloneSSH**](https://github.com/Oryx-Embedded/CycloneSSH). It adds to the
OpenSSH peer ([`test/servers/peers/ssh_peer.py`](../peers/ssh_peer.py)). Two SSH implementations, each
written separately, complete a full handshake, auth and channel exchange with our server. That is much
stronger proof than one of them alone.

**The rule that this peer tests.** RFC 4253 §7.1 says that the **client preference** selects each
algorithm, and the server obeys it. CycloneSSH has a different order from the server. OpenSSH has the
same PQC/curve order as the server, and thus it cannot test this rule. When the two sides select
different algorithms, the KEX init sizes do not agree, and the server sends a reset on the connection
after `KEX_ECDH_INIT`. See [`docs/BUGS.md`](../../../docs/BUGS.md).

## What it is

[`cyclone_ssh_client.c`](cyclone_ssh_client.c) is a CycloneSSH SSH-2 client. CycloneSSH binds to the
socket type of CycloneTCP, and has no callback interface as CycloneSSL has. Thus a small **POSIX socket
shim** drives it ([`socket.c`](socket.c) + [`shim/core/net.h`](shim/core/net.h)).

The shim gives the CycloneTCP socket surface (`socketOpenEx`/`socketConnect`/`socketSend`/`socketReceive`/
`socketSetTimeout`/`socketPoll`/`socketClose`) over BSD sockets. Thus the build links no TCP/IP stack. The
client does the negotiation of curve25519-sha256 + ssh-ed25519 + chacha20-poly1305 (or aes256-gcm). It does
the authentication (public key or password), opens a session channel, and sends a token over it and back.

## Run it

Linux only. The script gets the `Oryx` `Cyclone` sources (GPLv2) at run time into `.work/`. The repository
never holds a copy of them.

**Self-test (default) - localhost OpenSSH `sshd`, proves the client is functional:**

```sh
test/servers/cyclone_ssh/run_interop.sh
# >> PASS [public key]
# >> ALL PASS
```

**Against our SSH server on a device rig (the real interop):**

```sh
CYCLONE_SSH_RIG_HOST=<device-ip> CYCLONE_SSH_RIG_USER=admin CYCLONE_SSH_RIG_PASS=s3cret \
  test/servers/cyclone_ssh/run_interop.sh
```

Our server echoes channel data (it does not execute commands). Thus the client uses `--echo` (write a
token, read it back).

## HW-verified

Verified on an **ESP32-P4** that runs the SSH server of the library (Ethernet, port 22, ssh-ed25519 host
key, password `admin`/`s3cret`, echo channel). The CycloneSSH client completes:

```
Selected kex algo = curve25519-sha256
Selected server host key algo = ssh-ed25519
Selected client enc algo = chacha20-poly1305@openssh.com
SSH_MSG_KEX_ECDH_REPLY message received (179 bytes)...
[client] server host key presented (51 bytes) -- accepted (interop)
SSH_MSG_USERAUTH_SUCCESS message received (1 bytes)...
[client] SSH connection established (KEX + auth OK)
[client] writing token over the channel: cyclone-interop-...
[client] interop OK: got expected token over the SSH channel
```

That is a full KEX, the verification of the host key and password auth, on real silicon. It is also a
**round trip on the encrypted channel, with each byte correct**. OpenSSH also completes the same exchange.
