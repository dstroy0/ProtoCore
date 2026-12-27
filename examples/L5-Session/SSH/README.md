# SSH - an SSH server with no heap

**Layer:** L5 Session · **Build flags:** `PROTOCORE_ENABLE_SSH`

## What this example teaches

This starts a real SSH 2.0 server (RFC 4253/4252/4254) on port 22. It reads an RSA host key from NVS, and
does the authentication of each client by password or public key, or both. It sends the channel data back
to the client. On a part with a SHA, an AES or an RSA block,
the crypto uses it. No connection state uses the heap.

**Listen on a protocol that is not HTTP.** The same server can have other L5 protocols. Open an SSH
listener with `listen(port, PROTO_SSH)`, and then call `proto_begin()`:

```cpp
listen(22, PROTO_SSH);
embed_i32 result = proto_begin(EMBED_NULL);
```

**The host key is in NVS.** `SshRsa.load_pubkey()` reads the DER key from NVS once, at startup. It reads
the DER into a borrow from the secure pool, and the release of that borrow sets it to zero. It holds the
private exponent in the secure pool, and not in a static buffer. Store the DER key one time on each device
(namespace `ssh_host_key`, key `priv_der`). See `docs/SSH.md`:

```cpp
SshRsa.load_pubkey(protocore_ssh_rsa_span());
if (SshRsaV.n != 0)
{
    Serial.println("No SSH host key in NVS - see docs/SSH.md (Host key provisioning)");
    return;
}
```

**Auth through callback functions.** You decide who gets in. Set a password callback and a public key
callback before `proto_begin()`. The server verifies the signature of the client itself, after your public
key callback accepts the key:

```cpp
SshAuthV.cbs.password_cb = ssh_password_auth; // return true to accept user/pass
SshAuth.set_password_cb(protocore_ssh_auth_span());
SshAuthV.cbs.pubkey_cb = ssh_pubkey_auth;     // return true to accept (user, key blob)
SshAuth.set_pubkey_cb(protocore_ssh_auth_span());
SshConnectionV.data_cb = ssh_on_data;         // bytes from the client
SshConnection.set_data_cb(protocore_ssh_connection_span());
```

**Channel echo.** The data callback receives the id of the channel that the bytes arrived on. It sends
them back with `SshConnection.channel_send_data()`. That is the base of a remote console. With
`PROTOCORE_SSH_MAX_CHANNELS > 1`, the client can open several channels over one connection, and each
channel has its id.

**TCP port forwarding (`ssh -L`, `ssh -R`).** Define `PROTOCORE_SSH_PORT_FORWARD`, and give it space in
the channel pool and the client pool. Then the board can be a tunnel. When a client opens a `direct-tcpip`
channel, the `ssh_forward` owner opens the outbound TCP connection through the client transport. It then
sends the bytes in the two directions.

Two steps turn it on. The build has no forward code by default, and the code does nothing until you call
`SshForward.begin()`. Else each authenticated client could make the board connect to each
host, as an open proxy. Put a limit on the targets with a policy callback:

```cpp
static bool protocore_ssh_forward_policy(const char *host, embed_u16 port)
{
    return port == 80 || port == 443; // allow only outbound web
}
SshConnectionV.forward_policy_cb = protocore_ssh_forward_policy;
SshConnection.set_forward_policy_cb(protocore_ssh_connection_span());
SshForward.begin(EMBED_NULL);
```

Then `ssh -L 8080:example.com:80 admin@<ip>` and `curl localhost:8080` get to `example.com` through the
board.

A remote forward opens a port on the board. `ssh -R '*:8080:localhost:9000' admin@<ip>` opens port 8080 on
each address of the board. With no `*:`, the port accepts only a connection from the board itself (RFC 4254
sec 7.1). The server refuses a port below 1024. To let one user open such a port, set a callback with
`SshConnection.set_privileged_port_cb()`, and compare the name that `SshAuth.user_of()` gives.

**Hardening.** Define `PROTOCORE_SSH_ALLOW_PASSWORD 0` to remove password auth from the build (public key
only). `SSH_MAX_AUTH_ATTEMPTS` is the limit of failed attempts. In production, use a constant time compare
and real credential storage. The `strcmp` of this example only shows the shape.

## Build and run

`PROTOCORE_ENABLE_SSH` must reach the library build. Thus pass it as a build flag:

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SSH=1 -DMAX_CONNS=4" \
  --lib="." examples/L5-Session/SSH/SSH.ino
```

`MAX_CONNS=4` sets the number of TCP connections. Each sketch gives its own
number, and a build with no number stops.

To build with port forwarding, add the forwarding flags:

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SSH=1 -DMAX_CONNS=4 -DPROTOCORE_SSH_PORT_FORWARD=1 -DPROTOCORE_SSH_MAX_CHANNELS=4 -DPROTOCORE_CLIENT_CONNS=3 -DPROTOCORE_SSH_FWD_MAX=3" \
  --lib="." examples/L5-Session/SSH/SSH.ino
```

Provision a host key first (see `docs/SSH.md`), then:

```sh
ssh -p 22 admin@<ip>     # password: s3cret  (type; the server echoes it back)

# with forwarding built in:
ssh -L 8080:example.com:80 admin@<ip>   # then in another shell:
curl http://localhost:8080/             # reaches example.com:80 through the board
```

## Annotated source

The complete sketch ([`SSH.ino`](SSH.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file SSH.ino
 * @brief SSH server example: host key from NVS, auth callbacks, channel echo.
 *
 * Demonstrates the SSH server stack (RFC 4253/4252/4254):
 *   - Enabling SSH (PROTOCORE_ENABLE_SSH) and listening on ProtoConn::PROTO_SSH
 *   - Loading the RSA-2048 host key from NVS (see docs/SSH.md "Host key
 *     provisioning" - you must store a DER key under namespace "ssh_host_key",
 *     key "priv_der" once per device before this runs)
 *   - Password auth (protocore_ssh_auth_set_password_cb) and publickey auth
 *     (protocore_ssh_auth_set_pubkey_cb)
 *   - A channel data callback that echoes received bytes back to the client
 *     with protocore_ssh_conn_send()
 *   - Optional TCP port forwarding via the ssh_forward owner, gated by
 *     PROTOCORE_SSH_PORT_FORWARD (off here; see the block below to enable it):
 *     local (ssh -L, outbound) AND remote (ssh -R, a listener on the device that
 *     tunnels back to the client) - protocore_ssh_forward_begin() enables both.
 *
 * Hardening: define PROTOCORE_SSH_ALLOW_PASSWORD 0 to compile password auth out and
 * accept publickey only. Failed attempts are bounded by SSH_MAX_AUTH_ATTEMPTS.
 *
 * Connect with:  ssh -p 22 admin@<ip>      (password below)
 * Then type; the server echoes each line back over the channel.
 * ssh -L (local):   ssh -L 8080:example.com:80 admin@<ip>   then curl localhost:8080
 * ssh -R (remote):  ssh -R '*:8080:localhost:9000' admin@<ip>   then a connection to
 *                   <ip>:8080 tunnels back to your local :9000. With no "*:", only
 *                   the board itself can connect to the port.
 */

// Enable the SSH stack for this sketch (overrides the default-off config).
#define PROTOCORE_ENABLE_SSH 1

// To demonstrate TCP port forwarding (ssh -L), uncomment these: the channel pool
// must hold the shell + the tunnel(s), and the outbound client pool must cover the
// concurrent forwards (PROTOCORE_CLIENT_CONNS >= PROTOCORE_SSH_FWD_MAX).
// #define PROTOCORE_SSH_MAX_CHANNELS 4
// #define PROTOCORE_SSH_PORT_FORWARD 1
// #define PROTOCORE_CLIENT_CONNS 3
// #define PROTOCORE_SSH_FWD_MAX 3

#include "protocore.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/application/ssh_forward/ssh_forward.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// --- Authentication callbacks ----------------------------------------------

// Return true to accept the username/password. Use a constant-time compare and
// real credential storage in production; this is illustrative only.
static bool ssh_password_auth(const char *user, const char *pass)
{
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (user), .cap = MMGR_CARCER_MAX, .other = ("admin"), .ci = EMBED_FALSE)) == 0 && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (pass), .cap = MMGR_CARCER_MAX, .other = ("s3cret"), .ci = EMBED_FALSE)) == 0;
}

// Return true if (user, public-key blob) is authorized. Compare the raw blob
// against your authorized_keys (the server verifies the client's signature
// itself once you accept the key here).
static bool ssh_pubkey_auth(const char *user, const embed_u8 *blob, embed_word blob_len)
{
    (void)blob;
    (void)blob_len;
    // e.g. return user_key_matches(user, blob, blob_len);
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (user), .cap = MMGR_CARCER_MAX, .other = ("admin"), .ci = EMBED_FALSE)) == 0; // accept any key for "admin" in this demo
}

// --- Channel data: echo received bytes back to the client -------------------

static void ssh_on_data(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    SshConnectionV.chan.slot = slot; // echo back on the same channel
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.data = data;
    SshConnectionV.chan.len = len;
    SshConnection.channel_send_data(protocore_ssh_connection_span());
}

#if PROTOCORE_SSH_PORT_FORWARD
// --- Forward policy: which ssh -L targets are allowed --------------------------
// Any authenticated client can otherwise ask the board to connect anywhere (an
// open proxy). Return true to permit a target; restrict it to what you intend.
static bool protocore_ssh_forward_policy(const char *host, embed_u16 port)
{
    return port == 80 || port == 443; // demo: allow only outbound web
}
#endif

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    // Load the RSA host key from NVS once. The DER goes into a borrow from the secure pool, and the
    // release sets it to zero. The private exponent stays in the secure pool.
    SshRsa.load_pubkey(protocore_ssh_rsa_span());
    if (SshRsaV.n != 0)
    {
        Serial.println("No SSH host key in NVS - see docs/SSH.md (Host key provisioning)");
        return;
    }

    // Install SSH callbacks before begin().
    SshAuthV.cbs.password_cb = ssh_password_auth;
    SshAuth.set_password_cb(protocore_ssh_auth_span());
    SshAuthV.cbs.pubkey_cb = ssh_pubkey_auth;
    SshAuth.set_pubkey_cb(protocore_ssh_auth_span());
    SshConnectionV.data_cb = ssh_on_data;
    SshConnection.set_data_cb(protocore_ssh_connection_span());

    // Listen for SSH on port 22 (and, optionally, HTTP on 80 alongside it).
    listen(22, PROTO_SSH);
    embed_i32 result = proto_begin(EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }

#if PROTOCORE_SSH_PORT_FORWARD
    // Enable forwarding (opt-in; nothing is forwarded until this runs). This turns on
    // BOTH local (ssh -L, gated by the policy below) and remote (ssh -R, a listener the
    // client asks the device to open). For ssh -R also raise PROTOCORE_SSH_MAX_CHANNELS and,
    // if you expect concurrent tunnels, PROTOCORE_SSH_RFWD_MAX / PROTOCORE_SSH_RFWD_BRIDGE_MAX.
    SshConnectionV.forward_policy_cb = protocore_ssh_forward_policy;
    SshConnection.set_forward_policy_cb(protocore_ssh_connection_span());
    SshForward.begin(EMBED_NULL);
    Serial.println("SSH port forwarding enabled (ssh -L to 80/443; ssh -R listeners)");
#endif

    Serial.println("SSH server started on port 22");
}

void loop()
{
    // Drives accept/rx for every listener, including the ProtoConn::PROTO_SSH handshake,
    // user-auth, and channel data pumping.
    handle();
}
```
