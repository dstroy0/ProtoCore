// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file SSHReverseTunnel.ino
 * @brief Reverse-SSH tunnel: reach a device behind NAT over a public relay.
 *
 * The mirror of the SSH server. The device dials OUT to a relay with a public
 * address (any OpenSSH host), authenticates with its own ed25519 key, and asks
 * the relay to forward a port back (tcpip-forward, RFC 4254 sec 7.1 - the `ssh -R`
 * seam). A connection to the relay's forwarded port is tunnelled to a local
 * service on the device - here its own web server on :80. So the device stays
 * reachable from anywhere without a public IP or an inbound firewall hole.
 *
 * On the relay (a normal OpenSSH server), after adding the device's key below:
 *     curl http://127.0.0.1:8022/        # -> the device's web server, over the tunnel
 *
 * KEY POINT - run the tunnel in its OWN task with enough stack. The handshake's
 * field arithmetic (curve25519/ed25519, and ML-KEM if PROTOCORE_ENABLE_PQC_KEX) runs
 * in the caller's task and peaks at ~10.5 KB (classical) or ~16 KB (hybrid).
 * loop()'s default 8 KB is NOT enough - create a dedicated >= 20 KB task and call
 * begin()+poll() from it (begin() also claims a private scratch arena for that
 * task. Thus poll() must run in the same task).
 *
 * Provision once: build, open the serial monitor, copy the printed
 * "ssh-ed25519 ..." public key into the relay's ~/.ssh/authorized_keys, and set
 * RELAY_HOST / HOST_PIN below. Get the pin (SHA-256 of the relay's host-key blob):
 *     awk '{print $2}' /etc/ssh/ssh_host_ed25519_key.pub | base64 -d | sha256sum
 */

#include "protocore.h"
#include "network_drivers/application/dns/dns_resolver/dns_resolver.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/ssh/app/client/client.h"
#include "network_drivers/presentation/ssh/client/client.h"
#include "shared/mime/mime.h"

static embed_u8 ssh_app_client_work[16]; // the borrow an entry takes; SshAppClient never reads it

// ---- Provisioning: replace these for your network + relay ----
static const char *WIFI_SSID = "your-ssid";
static const char *WIFI_PASS = "your-pass";
static const char *RELAY_HOST = "relay.example.com"; // your public OpenSSH relay
static const char *RELAY_USER = "tunnel";

// The device's ssh-ed25519 private seed (32 bytes). Generate 32 random bytes, keep
// them secret, and add the public key (printed at boot) to the relay's
// authorized_keys. The zeros below are a placeholder - the tunnel will not
// authenticate until you replace them.
static const embed_u8 AUTH_SEED[32] = {0};

// The relay's host-key pin: SHA-256 of its host-key blob (see the command above).
// The handshake aborts if the relay presents any other key (no trust-on-first-use).
static const embed_u8 HOST_PIN[32] = {0};


static void root(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_text(slot, 200, PROTOCORE_MIME_TEXT_PLAIN, "hello from the device behind NAT, over the reverse SSH tunnel\n");
}

// The SSH client dials an address. Thus the name of the relay resolves first. Zero is a name that did not resolve.
static embed_u32 relay_ipv4(void)
{
    for (;;)
    {
        ResolverV.query.host = RELAY_HOST;
        Resolver.resolve(protocore_dns_resolver_span());
        if (ResolverV.state == PROTOCORE_DNS_READY)
        {
            return ResolverV.u32;
        }
        if (ResolverV.state == PROTOCORE_DNS_FAILED)
        {
            return 0;
        }
        delay(5);
    }
}

// Dedicated task: enough stack for the KEX, and the same task owns begin()+poll().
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

void setup()
{
    Serial.begin(115200);
    delay(300);
    PhysicalV.wifi.ssid = WIFI_SSID;
    PhysicalV.wifi.password = WIFI_PASS;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(200);
    }

    // Print our public key so you can add it to the relay's authorized_keys.
    embed_u8 pub[32];
    SshAppClientV.seed = AUTH_SEED;
    SshAppClientV.pub = pub;
    SshAppClient.pubkey(ssh_app_client_work);
    Serial.print("device ssh-ed25519 raw pubkey (add to relay authorized_keys): ");
    for (int i = 0; i < 32; i++)
    {
        Serial.printf("%02x", pub[i]);
    }
    Serial.println();

    on_http("/", HTTP_GET, root);
    begin_http(80, EMBED_NULL);

    // 20 KB stack covers the ML-KEM hybrid handshake; pin to core 0 (off the loop).
    xTaskCreatePinnedToCore(tunnel_task, "protocore_ssh_tun", 20480, nullptr, 5, nullptr, 0);
}

void loop()
{
    handle();
    SshAppClient.up(ssh_app_client_work);
    if (SshAppClientV.ok)
    {
        static bool announced = false;
        if (!announced)
        {
            Serial.println("reverse tunnel up - curl the relay's forwarded port to reach this device");
            announced = true;
        }
    }
    delay(2);
}
