// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file SSHPostQuantum.ino
 * @brief An SSH server with a post-quantum key exchange, and no classical one.
 *
 * The key exchange is a PQ/T hybrid. mlkem768x25519-sha256 crosses ML-KEM-768 (FIPS 203) with X25519.
 * sntrup761x25519-sha512@openssh.com crosses the sntrup761 KEM with X25519. Each session key holds while one of
 * the two halves holds. Thus a session that an attacker records today stays secret against a quantum computer later.
 *
 * PROTOCORE_SSH_KEX_HYBRID_ONLY removes curve25519-sha256, ecdh-sha2-nistp256 and diffie-hellman-group14-sha256 from
 * the offer. A client with no hybrid gets SSH_MSG_DISCONNECT with the reason "key exchange failed" (RFC 4253 sec 7.1).
 * OpenSSH 8.5 and later implement sntrup761x25519, and OpenSSH 9.9 and later implement mlkem768x25519.
 *
 * The host key is ssh-ed25519 (RFC 8709). At the first boot the sketch draws a seed from the generator of the library
 * and puts it in NVS. Each later boot loads the same seed. Thus a client sees one host key for each board.
 *
 * The build flags are in build_opt.h. They also raise the worker stack to 32 KB, because the sntrup761 encapsulation
 * peaks near 22 KB.
 *
 * Connect with:  ssh -o KexAlgorithms=mlkem768x25519-sha256 admin@<ip>      (password: s3cret)
 * Then type. The server sends each line back over the channel.
 */

#include "protocore.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "crypto/rng/rng.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "ports/nvs.h"

#if !PROTOCORE_ENABLE_PQC_KEX || !PROTOCORE_SSH_KEX_HYBRID_ONLY
#error "SSHPostQuantum needs the flags of its build_opt.h: PROTOCORE_ENABLE_PQC_KEX and PROTOCORE_SSH_KEX_HYBRID_ONLY"
#endif

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The NVS item of the ed25519 seed of the host key.
static const char *HOST_KEY_NS = "ssh_pq";
static const char *HOST_KEY_ITEM = "ed25519";

// Return true to accept the user name and the password. Use a constant-time compare and real credential storage in
// production. This one only shows the shape.
static bool ssh_password_auth(const char *user, const char *pass)
{
    return EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = user, .cap = MMGR_CARCER_MAX, .other = "admin",
                      .ci = EMBED_FALSE) &&
           EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = pass, .cap = MMGR_CARCER_MAX, .other = "s3cret",
                      .ci = EMBED_FALSE);
}

// Send each byte that the client puts on a channel back on the same channel (RFC 4254 sec 5.2).
static void ssh_on_data(embed_u8 slot_id, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    SshConnectionV.chan.slot = slot_id;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.data = data;
    SshConnectionV.chan.len = len;
    SshConnection.channel_send_data(protocore_ssh_connection_span());
}

// Load the seed of the host key from NVS. At the first boot, draw a seed and put it in NVS. Install the key, and wipe
// the copy on the stack. Returns false when NVS refuses the seed.
static bool install_host_key()
{
    embed_u8 seed[32];
    if (protocore_nvs_get_blob(HOST_KEY_NS, HOST_KEY_ITEM, seed, EMBED_SIZEOF(seed)) != EMBED_SIZEOF(seed))
    {
        RngV.fill_args.out = seed;
        RngV.fill_args.len = EMBED_SIZEOF(seed);
        Rng.fill(protocore_rng_span());
        if (!protocore_nvs_put_blob(HOST_KEY_NS, HOST_KEY_ITEM, seed, EMBED_SIZEOF(seed)))
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = seed, .bytes = EMBED_SIZEOF(seed), .val = 0);
            return false;
        }
        Serial.println("Host key: drew a new ssh-ed25519 seed, and put it in NVS");
    }
    protocore_ssh_hostkey_ed25519_set(seed);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = seed, .bytes = EMBED_SIZEOF(seed), .val = 0);
    return protocore_ssh_hostkey_ed25519_available();
}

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

    if (!install_host_key())
    {
        Serial.println("Host key: NVS refused the seed");
        return;
    }

    SshAuthV.cbs.password_cb = ssh_password_auth;
    SshAuth.set_password_cb(protocore_ssh_auth_span());
    SshConnectionV.data_cb = ssh_on_data;
    SshConnection.set_data_cb(protocore_ssh_connection_span());

    listen(22, PROTO_SSH);
    embed_i32 result = proto_begin(EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("SSH server started on port 22: mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com only");
}

void loop()
{
    handle();
}
