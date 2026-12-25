# SSH Support

ProtoCore has a **complete SSH-2.0 server protocol**. It has the identification string exchange, the
algorithm negotiation, the Diffie-Hellman key exchange, and the user authentication (password **and**
`publickey`). It also has the connection and channel protocol. All of it uses primitives with constant
memory, which give attention to side channels.

A single dispatch function drives the message state machine, and it does not depend on the transport
([`server/server.c`](../src/network_drivers/presentation/ssh/server/server.c)). It takes the decrypted
message payloads, and sends the responses through a callback. Thus a unit test can cover all of it, off
the target.

The TCP layer ([`network/network.c`](../src/network_drivers/presentation/ssh/network/network.c)) binds a
[`PROTO_SSH`](@ref PROTO_SSH) connection to a session slot. It moves the bytes of the ring buffer through
the banner exchange and the binary packet layer. It writes the responses back to the socket.

**Handshake:** the banner exchange → the `KEXINIT` negotiation → `KEXDH` → `NEWKEYS` → `ssh-userauth`
(`publickey` or password) → the `ssh-connection` session channel. Each re-key occurs in the session, and the
session continues.

## Feature summary

<details>
<summary><b>Expand Feature Summary List</b></summary>

- **Key exchange that does not depend on one crypto method.** The negotiation selects the KEX method and
  the host key type, and neither has a fixed value. The server offers each suite of the two, in an order of preference that
  you can select at run time (`ssh_kex_set_prefer_rsa()`, default RSA/DH). It selects the first suite that
  both sides support and that it has a key for. A standard `ssh` client gets modern crypto. A device that
  wants the accelerated path of the ESP32 forces RSA/DH.
- **curve25519-sha256 key exchange** (RFC 8731 + RFC 7748): X25519 ECDH. The field math is in software,
  with radix 2^16. The field inversion goes to the MPI/RSA hardware accelerator of the ESP32, which is the
  same modexp engine that RSA and DH use.
- **ecdh-sha2-nistp256 key exchange** (RFC 5656 §4): ECDH over NIST P-256 (SHA-256). The shared secret is
  the X coordinate of `d_S * Q_C`, hashed as an mpint, with `Q_C`/`Q_S` as 65-byte point strings. The
  ESP32 uses mbedTLS (`mbedtls_ecdh_compute_shared`, with hardware acceleration and side channel
  hardening). The native test path uses the same software P-256 as the host key, and the shared secret
  vectors of RFC 5903 §8.1 check it.
- **DH-group14-SHA256 key exchange** (RFC 3526 + RFC 8268): 2048-bit MODP, g=2, with the full exchange
  hash and the host key signature. This is the path with hardware acceleration on the ESP32.
- **`chacha20-poly1305@openssh.com` encryption**: the default AEAD cipher of OpenSSH, and the first
  preference of the negotiation. It is ChaCha20 (RFC 8439) and Poly1305, with the length field encrypted
  under a separate key. The RFC 8439 vectors verify it, and a check against OpenSSL gives the same bytes.
  A standard `ssh` client selects it. A hardware test against OpenSSH on an ESP32-S3 verified it.
- **`aes256-gcm@openssh.com` encryption** (RFC 5647): AES-256-GCM AEAD, the second preference of the
  negotiation. The 4-byte packet length goes as plaintext, as additional authenticated data. The code
  encrypts the packet body, and the invocation counter of the 96-bit nonce goes up on each packet.
- On the ESP32, mbedTLS gives hardware acceleration for the AES block, and GHASH is in software. The native
  tests use software AES-256. Test Case 16 of NIST/McGrew AES-256-GCM verifies the seal and the open, byte
  for byte.
- **AES-256-CTR encryption** (RFC 4344): the fallback cipher. On the ESP32, mbedTLS gives hardware
  acceleration, and the native tests use a software fallback.
- **HMAC-SHA2-256 / HMAC-SHA2-512 integrity** (RFC 6668). This includes the `encrypt-then-MAC` forms
  **`hmac-sha2-256-etm@openssh.com`** / **`hmac-sha2-512-etm@openssh.com`**, which OpenSSH prefers for the
  AES cipher. The MAC covers the length as plaintext, and the code verifies the MAC before each decrypt.
- The rule is to verify the MAC before use. The chacha20-poly1305 AEAD carries its own implicit MAC. A
  hardware test against OpenSSH on an ESP32-S3 verified all of these.
- **ssh-ed25519 host key** (RFC 8709 + RFC 8032): an Ed25519 signature over the exchange hash. You
  install it from a 32-byte seed through `protocore_ssh_hostkey_ed25519_set()`, beside the RSA host key or
  in place of it.
- **RSA-SHA2-512 / RSA-SHA2-256 host key** (RFC 8332): a PKCS#1 v1.5 signature over the exchange hash.
  The one `ssh-rsa` key supports both hashes, and the negotiation treats them as separate
  `server_host_key_algorithms` (rsa-sha2-512 first). It is real on both platforms: mbedTLS on the ESP32,
  and a modexp of full width on native. The ESP32 has hardware acceleration.
- **ECDSA-SHA2-nistp256 host key** (RFC 5656): ECDSA over NIST P-256 (SHA-256). You install it from a
  32-byte private scalar through `protocore_ssh_hostkey_ecdsa_set()`. The ESP32 uses mbedTLS, with hardware
  acceleration and side channel hardening.
- The native test path is a software P-256 with no dependencies, and it signs with the deterministic method of
  RFC 6979. The vectors of RFC 6979 A.2.5 (P-256/SHA-256) give the same bytes.
- **`publickey` authentication** (RFC 4252 §7). The code verifies the client signatures `rsa-sha2-512`,
  `rsa-sha2-256`, `ecdsa-sha2-nistp256` **and** `ssh-ed25519` for real, on both platforms. The name of the
  signature algorithm of the client selects the RSA hash. A callback of the application gives the
  authorization for the keys of each user.
- **Password authentication** (RFC 4252 §8). A callback of the application checks the credentials, and
  the code sets the password on the stack to zero after each attempt. Remove it from the build with
  `PROTOCORE_SSH_ALLOW_PASSWORD=0`, and thus allow only `publickey`.
- **`keyboard-interactive` authentication** (RFC 4256). Turn it on with
  `PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE`. The server sends one `Password:` prompt that does not echo
  (`USERAUTH_INFO_REQUEST`). It verifies the `USERAUTH_INFO_RESPONSE` through the same password callback.
- Thus it is the challenge and response form of the password authentication. That is the common case of
  `ssh -o PreferredAuthentications=keyboard-interactive`, and of a PAM password. The code sets the
  response on the stack to zero, and refuses a response when no exchange is open.
- A hardware test against OpenSSH 10 on an ESP32-P4 verified it: the authentication passed, and the
  channel sent the bytes back exactly.
- **Session channel** (RFC 4254). The server accepts `shell`/`exec`/`pty-req`. It gives the inbound channel
  data to the application as a raw byte stream, with the window flow control of RFC 4254 §5.2.
- **TCP port forward** (`direct-tcpip`, the local forward of `ssh -L`). Turn it on with
  `PROTOCORE_SSH_PORT_FORWARD`. The `ssh_forward` owner opens the outbound connection through the client
  transport, and moves the bytes in both directions. It has an optional callback for the policy of the
  allowed targets.
- **Remote port forward** (`forwarded-tcpip`, the remote forward of `ssh -R`, RFC 4254 §7). The same
  `PROTOCORE_SSH_PORT_FORWARD` flag controls it. The `tcpip-forward` global request of the client makes the
  device open a listener. The address in the request says who can connect: `localhost`, which `ssh -R` sends
  by default, accepts only the device itself, and `*` accepts each host. A port below 1024 needs a callback
  that allows it (`SshConnection.set_privileged_port_cb`). For port 0, the device selects a free port.
- The device sends each inbound connection back to the client, over a `forwarded-tcpip` channel that the
  server opens (`protocore_ssh_conn_open_forwarded`). The same policy callback controls it.
- A hardware test on an ESP32-P4 verified it. A standard OpenSSH `ssh -R` through the device gave a
  reverse round trip, byte for byte. The library does not support X11 forward, by decision.
- **OpenSSH interoperability.** It works with a standard `ssh` client, with no algorithm changes. The RX
  ring and the KEXINIT store hold a full modern client KEXINIT.
- The server sends **`ext-info` / `server-sig-algs`** (RFC 8308), with `rsa-sha2-512`, `rsa-sha2-256`,
  `ecdsa-sha2-nistp256` and `ssh-ed25519`, in order of preference. Thus the client selects a key type that
  it can offer.
- Both roles offer the **strict key exchange** (`kex-strict-c-v00@openssh.com`,
  `kex-strict-s-v00@openssh.com`), the answer to CVE-2023-48795. When the peer offers it too, each packet
  that is not part of the first exchange ends the connection. Each NEWKEYS sets the sequence numbers to
  zero.
- The preference of the server selects each suite. The client gets `curve25519-sha256` + `ssh-ed25519`
  (the default choice of a modern client), or `diffie-hellman-group14-sha256` + `rsa-sha2-512`.
- A hardware test on an ESP32-S3, with a standard OpenSSH client, verified each of the two suite types (curve25519/ed25519
  and DH/RSA). That includes a client key that is only ed25519.
- **Re-key in the session** (RFC 4253 §9). The client or the server can start it. The session id stays
  fixed at the first exchange hash, across each re-key.
- **Static allocation only.** The code allocates all SSH state before use, in BSS. There is no heap after
  `begin()`. The one exception is the mbedTLS RSA operation during the KEX, once for each connection, and
  the code releases it at once.
- **The RSA private key is never in static memory.** It is in a private mbedTLS context on the ESP32, or a borrow from the secure pool
  (`mmgr/secure.h`) on the software backend. The code sets the DER that it came from to zero before the load returns. The sign
  function also sets its own temporary values to zero.
- **A guard against sequence number overflow.** The server closes the connection before the 32-bit
  number goes past its maximum. Thus the CTR key stream never repeats.

</details>

## RFC / FIPS compliance

<details>
<summary><b>Expand RFC / FIPS Compliance Table</b></summary>

| Component                     | Standard                   | Status                                                                                                                                              |
| ----------------------------- | -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| SHA-256                       | FIPS 180-4                 | Implemented; HW-accelerated on ESP32 (mbedtls streaming + one-shot), software on native                                                             |
| HMAC-SHA2-256                 | RFC 2104, RFC 6668         | Implemented; verify-before-use, constant-time MAC compare                                                                                           |
| AES-256-CTR                   | FIPS 197, RFC 4344         | Implemented (HW via mbedTLS on ESP32; software AES on native)                                                                                       |
| AES-256-GCM (`@openssh.com`)  | FIPS 197, RFC 5647, SP 800-38D | Implemented AEAD (length-in-clear as AAD, per-packet invocation counter); AES HW via mbedTLS on ESP32, GHASH in software; KAT vs NIST/McGrew Test Case 16 |
| DH group14 (modexp)           | RFC 3526, RFC 8268         | Implemented (HW `mbedtls_mpi` on ESP32; software Montgomery on native)                                                                              |
| curve25519-sha256 KEX (X25519)| RFC 8731, RFC 7748         | Implemented - software radix-2^16 field math; field inversion on the ESP32 MPI accelerator (`mbedtls_mpi_exp_mod`), software Fermat on native       |
| ecdh-sha2-nistp256 KEX        | RFC 5656 §4, RFC 5903      | Implemented - P-256 ECDH shared secret (mpint), on-curve peer-point check; ESP32 mbedTLS (HW), native software P-256. Byte-exact vs RFC 5903 §8.1 vectors |
| X25519 low-order point reject | RFC 7748 §6.1              | Implemented (rejects an all-zero shared secret)                                                                                                     |
| DH public-value validation    | RFC 4253 §8                | Implemented (rejects `e`/`f` outside `1 < v < p-1`)                                                                                                 |
| ssh-ed25519 host key + sign   | RFC 8709, RFC 8032         | Implemented - deterministic Ed25519 over the exchange hash; SHA-512 HW on ESP32 / software on native                                                |
| Ed25519 client-auth verify    | RFC 8709, RFC 8032 §5.1.7  | Implemented - `ssh-ed25519` client signatures verified for real on both platforms (KAT + tamper-reject tested)                                      |
| ecdsa-sha2-nistp256 host key  | RFC 5656, FIPS 186-4       | Implemented - ECDSA P-256 (SHA-256) over the exchange hash; ESP32 mbedTLS (HW), native software P-256. Sign byte-exact vs RFC 6979 A.2.5 vectors    |
| ECDSA P-256 client-auth verify| RFC 5656 §3.1.2, RFC 6979  | Implemented - `ecdsa-sha2-nistp256` client signatures (mpint r,s) verified on both platforms (KAT + e2e + genuine client-auth tested)               |
| Session key derivation        | RFC 4253 §7.2              | Implemented (six A–F keys from `K`, `H`, session_id)                                                                                                |
| Binary packet protocol        | RFC 4253 §6                | Implemented - framing, ≥4-byte padding to 16-byte multiple, encrypt-then-MAC over `seq‖plaintext`, CTR length-peek with snapshot/restore            |
| RSA public-key blob           | RFC 4253 §6.6, RFC 8332 §3 | Implemented - blob type string is `ssh-rsa` for both rsa-sha2-256 and rsa-sha2-512                                                                  |
| RSA-SHA2-512 / -256 signing   | RFC 8332, RFC 8017 §8.2    | **Real on both platforms** - ESP32 `mbedtls_pk_sign` (SHA-512/256 DigestInfo); native full-width `m^d mod n`. SHA-512 KAT byte-exact vs openssl; hash bound into the signature |
| RSA-SHA2-512 / -256 verification | RFC 8332, RFC 8017 §8.2 | **Real on both platforms** (small public exponent); hash chosen from the signature-algorithm name; validated against openssl-generated KATs        |
| Version / KEXINIT negotiation | RFC 4253 §4.2, §7.1        | Implemented - banner exchange + crypto-agnostic negotiation (KEX method, host-key type, cipher [chacha/aes-gcm/aes-ctr], MAC, and s2c compression all negotiated to a runtime preference)      |
| ext-info / server-sig-algs    | RFC 8308                   | Implemented - advertises accepted client-sig algorithms (`rsa-sha2-512`, `rsa-sha2-256`, `ecdsa-sha2-nistp256`, `ssh-ed25519`) after NEWKEYS         |
| Strict key exchange           | OpenSSH PROTOCOL           | Implemented - both roles offer it, and use it when the peer offers it too (CVE-2023-48795)         |
| Exchange hash + NEWKEYS       | RFC 4253 §7.2, §8; RFC 8731 | Implemented - H over `V_C,V_S,I_C,I_S,K_S,` then `e,f` (DH mpints) or `Q_C,Q_S` (curve strings) then `K`; keys activate on NEWKEYS                    |
| User authentication           | RFC 4252 §5, §7, §8; RFC 4256 | Implemented - `publickey` (`rsa-sha2-512`, `rsa-sha2-256`, `ecdsa-sha2-nistp256`, `ssh-ed25519`), `password`, and (opt-in `PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE`) `keyboard-interactive` methods                              |
| Connection / channel          | RFC 4254 §5, §6            | Implemented - single `session` channel, data stream, window flow control                                                                            |
| Re-keying                     | RFC 4253 §9                | Implemented - packet-count threshold; session id preserved across re-keys                                                                           |

</details>

## Authentication and hardening

The server offers `publickey` and password, and `keyboard-interactive` when that flag is on. The
application sets each callback function:

```cpp
protocore_ssh_auth_set_pubkey_cb([](const char *user, const uint8_t *blob, size_t len) {
    return is_authorized_key(user, blob, len); // compare against your authorized_keys
});
protocore_ssh_auth_set_password_cb([](const char *user, const char *pass) {
    return check_password(user, pass);
});
```

For `publickey`, the server first answers the probe with no signature with `USERAUTH_PK_OK`. Then it
verifies the signature of the client over the session id and the request, before it gives access. The
signature can be `rsa-sha2-512`, `rsa-sha2-256`, `ecdsa-sha2-nistp256` or `ssh-ed25519`.

**Hardening:** define `PROTOCORE_SSH_ALLOW_PASSWORD=0` to remove the password authentication from the
build completely. Then the server refuses the `password` method, and does not offer it in the
`USERAUTH_FAILURE` method list. Only `publickey` stays.

## Host key provisioning

The server reads its RSA-2048 private key from NVS (namespace `ssh_host_key`, key `priv_der`), as a
PKCS#1/PKCS#8 blob in DER encoding. Make it and store it once for each device:

1. **Make a 2048-bit key and export DER (PKCS#8) on your workstation.** The generator of this library
   does both, and writes the matching `.pub`:

    ```sh
    python3 tools/crypto/gen_ssh_host_key.py --type rsa --out-dir ./keys
    # -> keys/ssh_host_key.der (store in NVS) and keys/ssh_host_key.pub (known_hosts)
    ```

    Or do it by hand with the same tools:

    ```sh
    openssl genrsa -out ssh_host.pem 2048
    openssl pkcs8 -topk8 -nocrypt -in ssh_host.pem -outform DER -out ssh_host.der
    ```

    `ssh_host.der` must be ≤ [`SSH_RSA_KEY_DER_MAX`](@ref SSH_RSA_KEY_DER_MAX) bytes (~1.2 KB for
    RSA-2048). For a worked guide through both provisioning paths, from start to end, see the
    [`SSHHostKey`](../examples/L5-Session/SSHHostKey/README.md) example.

2. **Write the DER blob into NVS**, from a provisioning sketch that you run one time:

    ```cpp
    #include <Preferences.h>
    extern const uint8_t der[] /* = { ...contents of ssh_host.der... } */;
    extern const size_t der_len;

    Preferences p;
    p.begin("ssh_host_key", false);          // read-write
    p.putBytes("priv_der", der, der_len);     // key name MUST be "priv_der"
    p.end();
    ```

    Put `ssh_host.der` in the sketch as a byte array (for example with `xxd -i ssh_host.der`). Flash the
    provisioning sketch once, and then flash your real firmware.

3. **At boot**, call [`protocore_ssh_rsa_load_pubkey()`](@ref protocore_ssh_rsa_load_pubkey) once, before
   the server accepts SSH. Thus the public half (n, e) is available for the host key blob.
    - The same call reads the private half, and holds it for the life of the server, as an SSH host key
      usually stays.
    - On the ESP32, it is in a private mbedTLS context. On the software backend, it is a borrow from the
      secure pool (`mmgr/secure.h`), and the release of that borrow sets it to zero.
    - Neither form holds it in static memory. The call sets the DER that it read to zero before it
      returns.

The matching public key for the `known_hosts` of the clients comes from the same DER
(`ssh-keygen -y -f ssh_host.pem`).

### Known test key (testing only)

For hardware and interop tests, the repository has a **public, insecure** key at
[`test/fixtures/ssh_test_host_key/`](../test/fixtures/ssh_test_host_key/). It has the DER as a byte array
that you can include (`ssh_test_host_key.h` -> `PROTOCORE_SSH_TEST_HOST_KEY_DER`), and its `.pub`.
Provision it in one step from a sketch:

```cpp
#include "ssh_test_host_key.h"
Preferences p;
p.begin("ssh_host_key", false);
p.putBytes("priv_der", PROTOCORE_SSH_TEST_HOST_KEY_DER, PROTOCORE_SSH_TEST_HOST_KEY_DER_LEN);
p.end();
```

Its private half is in the repository, and thus it proves nothing. **Never use it in a product.** Each
deployment must make its own key with the steps above, and keep it secret.

## Limitations

- Each connection has `PROTOCORE_SSH_MAX_CHANNELS` channels (default 1). The port forward (`ssh -L` /
  `ssh -R`, `PROTOCORE_SSH_PORT_FORWARD`), the **SFTP** subsystem (`PROTOCORE_ENABLE_SSH_SFTP`) and the
  **SCP** upload (`PROTOCORE_ENABLE_SSH_SCP`) are all available, when you turn them on. The X11 forward is
  not available.
- SCP serves only the SINK (upload) direction. Use SFTP `get` to download.
- At the teardown of a connection, the server closes the TCP with no clean `SSH_MSG_DISCONNECT`. A client
  can print a "broken pipe" at the very end of a session that is otherwise successful. A plain
  `ssh <host> exit` also shows it. The data transfer has no problem. A clean disconnect is in the plan.
- The software RSA/AES/bignum paths of the native build do not run in constant time. The firmware build
  does not include them (`#ifndef ARDUINO`), and they are only for host tests. On the ESP32, the code uses
  the hardware and mbedTLS paths.
- The native RSA _signature_ and _verification_ are both mathematically complete. A sign→verify round
  trip and an openssl KAT validate them.

## Memory footprint

All numbers use the default configuration values.

<details>
<summary><b>Expand Memory Footprint Details Table</b></summary>

| Symbol                       | Type | Notes                                            |
| ---------------------------- | ---- | ------------------------------------------------ |
| `ssh_pkt[MAX_SSH_CONNS]`     | BSS  | Packet state + RX reassembly buffers             |
| `ssh_keys[MAX_SSH_CONNS][2]` | BSS  | One key set for each of two epochs: AES keys, IV/counters and MAC keys (raw bytes; the key schedule is rebuilt per packet in `crypto_work`, never stored here) |
| `ssh_dh[MAX_SSH_CONNS]`      | BSS  | DH scalars y, f, K (wiped post-KEX) + H          |
| `ssh_sess[MAX_SSH_CONNS]`    | BSS  | Handshake phase, V_C/I_C/I_S, session id         |
| `crypto_work[2144]`          | BSS  | Shared crypto scratch (bignum / AES / HMAC / cipher state); wiped after each use |
| `group14_p`, `group14_g`     | BSS  | RFC 3526 prime + generator (constants)           |
| `ssh_host_pubkey`            | BSS  | RSA-2048 public key (n + e); no secret material  |

</details>

**Key material has its own symbols, by design.** The AES-256 keys, the HMAC keys and the DH shared secret K
are in `ssh_keys[]` / `ssh_dh[]`. The RSA private key is never in static memory. It is in a private
mbedTLS context on the ESP32, or a borrow from the secure pool on the software backend.

The BSS symbols (`ssh_pkt`, `ssh_keys`, `ssh_dh`) are separate linker symbols. A linear buffer overflow
from `ssh_pkt[i].rx_buf` cannot get to `ssh_keys` in a single stride.

See [SECURITY.md](SECURITY.md) for the full security treatment.
