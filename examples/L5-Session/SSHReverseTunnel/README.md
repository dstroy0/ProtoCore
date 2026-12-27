# SSHReverseTunnel - reach a device behind NAT over a public relay

**Layer:** L5 Session · **Build flags:** `PROTOCORE_ENABLE_SSH`, `PROTOCORE_ENABLE_SSH_CLIENT`

## What this example teaches

This is the reverse of the SSH _server_. The device does not accept inbound SSH. It is the SSH **client**.
It connects OUT to a relay with a public address (each OpenSSH host), and does the authentication with its
own ed25519 key. It asks the relay to forward a port back to it (`tcpip-forward`, RFC 4254 §7.1: the
`ssh -R` interface).

A connection to the forwarded port of the relay goes through the tunnel to a local service on the device.
Thus you can get to a device on a home LAN, behind CGNAT, or behind a firewall, from each place. It needs
no public IP, and no open inbound port.

Here the local service is the web server of the device itself, on `:80`. On the relay:

```sh
curl http://127.0.0.1:8022/      # -> the device's web server, over the tunnel
```

## Run the tunnel in its own task (important)

The field math of the handshake runs in the task of the caller, and needs real stack. Curve25519/ed25519
needs up to ~10.5 KB, and the ML-KEM hybrid (`PROTOCORE_ENABLE_PQC_KEX`) ~16 KB. The default 8 KB of the
Arduino `loop()` task is **not sufficient**. Create a dedicated task, and drive `SshClient.begin()` /
`SshClient.poll()` from it. A build guard enforces the matching minimum stack of the worker:

```cpp
static void tunnel_task(void *)
{
    protocore_ssh_client_cfg cfg = {};
    cfg.ipv4 = relay_ipv4();
    cfg.port = 22;
    cfg.user = RELAY_USER;
    cfg.auth_seed = AUTH_SEED;
    cfg.host_pin = HOST_PIN;
    cfg.bind_addr = "";   // the server binds the forward on localhost (GatewayPorts no)
    cfg.bind_port = 8022; // the server listens here; connections tunnel back to us
    cfg.local_port = 80;  // bridged to our own web server
    SshClient.cfg = &cfg;
    SshClient.begin(protocore_ssh_client_span());
    for (;;)
    {
        SshClient.poll(protocore_ssh_client_span());
        // Reconnect with a backoff if the server drops us or the pin/auth fails.
        SshAppClient.state_get(ssh_app_client_work);
        if (SshAppClientV.state == PROTOCORE_SSH_CLIENT_FAILED)
        {
            delay(5000);
            cfg.ipv4 = relay_ipv4(); // the address of the relay can change while it is down
            SshClient.cfg = &cfg;
            SshClient.begin(protocore_ssh_client_span());
        }
        delay(5);
    }
}
```

## The relay's host key is pinned

There is no trust on first use. You give `host_pin`: the SHA-256 of the host key blob of the relay. The
handshake stops if the relay gives a different key. It works with each key type of the relay (ed25519,
ECDSA or RSA). Get it:

```sh
awk '{print $2}' /etc/ssh/ssh_host_ed25519_key.pub | base64 -d | sha256sum
```

## Provisioning

1. Set `WIFI_SSID`/`WIFI_PASS`, `RELAY_HOST`, `RELAY_USER`, and `HOST_PIN`.
2. Make 32 random bytes for `AUTH_SEED` (the private ed25519 seed of the device).
3. Build, flash, and open the serial monitor. It writes the public key of the device. Add the matching
   `ssh-ed25519 ...` line to the `~/.ssh/authorized_keys` of the relay.
4. Use `curl` on the forwarded port of the relay, and you get to the device.

## Build

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SSH=1 -DPROTOCORE_ENABLE_SSH_CLIENT=1 -DPROTOCORE_SSH_CLIENT_MAX_CHANNELS=2 -DPROTOCORE_CLIENT_RX_BUF=2048 -DMAX_CONNS=4 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1" \
  --lib="." examples/L5-Session/SSHReverseTunnel/SSHReverseTunnel.ino
```

The classic ESP32 refuses SSH. Build this example for another die, such as the S3. The reverse client holds a
relay connection, and one bridge for each channel.

A board with PSRAM or a large SRAM uses the larger default values of the variant, from its board profile.
For the ML-KEM hybrid, add `-DPROTOCORE_ENABLE_PQC_KEX=1`, and run the tunnel task with a >= 20 KB stack,
as above.

## What it negotiates

The client offers the full modern suite, and works with each current SSH server. The KEX methods are
`mlkem768x25519-sha256` (when the build has PQC), `curve25519-sha256`, `ecdh-sha2-nistp256` and
`diffie-hellman-group14-sha256`. The host keys are ed25519 / ECDSA / RSA, each checked against the pin. The
cipher set is chacha20-poly1305 / aes256-gcm / aes256-ctr.

Each forwarded connection goes through a channel pool (`PROTOCORE_SSH_CLIENT_MAX_CHANNELS`). Thus each
request at the same time gets its own channel.

Verified on hardware against OpenSSH 10.0 on an ESP32-S3: the handshake, the ed25519 auth,
`tcpip-forward` and the `forwarded-tcpip` bridge to `:80`. Requests at the same time, and fast requests one
after the other, each return the response of the device byte for byte.
