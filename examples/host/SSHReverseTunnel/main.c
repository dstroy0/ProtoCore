// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief A reverse SSH tunnel to an OpenSSH server on the host, as a program of the host on a TAP device.
 *
 * This program is the twin of examples/L5-Session/SSHReverseTunnel.
 *
 * The program connects to an OpenSSH server at 10.77.0.1:2222, the host side of the TAP device. It authenticates
 * with its ssh-ed25519 key (RFC 4252 sec 7, RFC 8709). Then it asks the server to forward port 8022 back
 * (tcpip-forward, RFC 4254 sec 7.1). The server binds that port on its loopback address. A connection to it comes back
 * through the tunnel to the web server of the program on port 80. Thus `curl http://127.0.0.1:8022/` on the host
 * reads the page of the program.
 *
 *     PROTOCORE_TUNNEL_SEED=<64 hex digits> SSHReverseTunnel <TAP device> <user> <host-key pin>
 *
 * The seed is the private ssh-ed25519 seed of the program. It comes from the environment, and so it does not show in
 * the list of processes. The program writes its public key at the start. Add that key to the authorized_keys of the
 * user on the server. The pin is the SHA-256 of the host key blob of the server, in 64 hex digits:
 *
 *     awk '{print $2}' /etc/ssh/ssh_host_ed25519_key.pub | base64 -d | sha256sum
 *
 * The handshake stops when the server gives a different host key. The server listens on port 2222, and so it does not
 * take port 22 from the usual SSH server of the host. When the tunnel fails, the program connects again after 5
 * seconds. The
 * sketch waits in a task of its own. The program has one thread, and so it measures the 5 seconds and runs the stack
 * in the meantime.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#if defined(__linux__)
#include <time.h> // The monotonic clock and the sleep of POSIX: clock_gettime and nanosleep.
#endif
#include <stdlib.h> // The seed of the device key: getenv.

#include <Arduino.h> // The clock of the stack on the host: millis and set_millis.

#include "cellularum_laboro/cellularum_laboro.h" // The text lengths: cellul.len.
#include "ports/host/host_os.h"                  // The console of the program.
#include "ports/idemip/idemip_net.h"             // The address and the pass of the stack.
#include "shared/hex/hex.h"                      // The seed and the pin in, and the public key out: Hex.

#include "network_drivers/presentation/ssh/app/client/client.h" // SshAppClient: the public key and the state.
#include "network_drivers/presentation/ssh/client/client.h"     // SshClient: the tunnel.

#include "protocore.h" // The server: on_http, begin_http, handle and send_text.

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define TUNNEL_HOST_ADDRESS 0x0A4D0002u
#define TUNNEL_HOST_MASK 0xFFFFFF00u
/** @brief The OpenSSH server: the host side of the TAP device, 10.77.0.1, and its SSH port. */
#define TUNNEL_RELAY_ADDRESS 0x0A4D0001u
#define TUNNEL_RELAY_PORT 2222u
/** @brief The port that the server binds on its loopback address, and the port of the web server of the program. */
#define TUNNEL_BIND_PORT 8022u
#define TUNNEL_LOCAL_PORT 80u
/** @brief The wait before the program dials again after a failure, in milliseconds. */
#define TUNNEL_RETRY_MS 5000u
/** @brief The hex digits of a 32-byte value. */
#define TUNNEL_HEX_DIGITS 64u

static uint8_t tunnel_borrow[16]; // The borrow that an entry of SshAppClient and of Hex takes. Neither entry reads it.
static uint8_t tunnel_seed[32];   // The private ssh-ed25519 seed of the program.
static uint8_t tunnel_pin[32];    // The SHA-256 of the host key blob of the server.
static uint8_t tunnel_pub[32];    // the public ssh-ed25519 key of the program
static char tunnel_pub_hex[TUNNEL_HEX_DIGITS + 1u];

// Writes @p text to the output of the program.
static void tunnel_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t tunnel_now_ms(void)
{
#if defined(_WIN32)
    // Explicit cast keeps the low 32 bits of the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)GetTickCount64();
#else
    struct timespec now = {0};
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    // Explicit casts keep the low 32 bits. Unsigned arithmetic is modulo 2^32, and so the sum has the low 32 bits of
    // the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)now.tv_sec * 1000u + (uint32_t)(now.tv_nsec / 1000000L);
#endif
}

// Waits about one millisecond, the gap between two loops.
static void tunnel_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

// Reads 64 hex digits into the 32 bytes at @p out. False when @p text is absent, has a different length, or holds a
// character that is not a hex digit.
static embed_bool tunnel_hex32(const char *text, uint8_t *out)
{
    if (text == NULL ||
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = TUNNEL_HEX_DIGITS + 1u) != TUNNEL_HEX_DIGITS)
    {
        return EMBED_FALSE;
    }
    HexV.io.text = text;
    HexV.io.n = TUNNEL_HEX_DIGITS;
    HexV.io.bytes = out;
    HexV.io.cap = 32u;
    Hex.decode(tunnel_borrow);
    return (embed_bool)(HexV.i32 == 32);
}

// The page that the OpenSSH server forwards back.
static void tunnel_root(uint8_t slot, HttpReq *request)
{
    (void)request;
    send_text(slot, 200, "text/plain", "hello from the device behind NAT, over the reverse SSH tunnel\n");
}

// Writes the public key of the program. Thus an operator can add it to authorized_keys on the server.
static void tunnel_say_pubkey(void)
{
    SshAppClientV.seed = tunnel_seed;
    SshAppClientV.pub = tunnel_pub;
    SshAppClient.pubkey(tunnel_borrow);
    HexV.io.in = tunnel_pub;
    HexV.io.n = sizeof(tunnel_pub);
    HexV.io.out = tunnel_pub_hex;
    Hex.encode(tunnel_borrow);
    tunnel_say("tunnel: device ssh-ed25519 public key (raw, hex): ");
    tunnel_say(tunnel_pub_hex);
    tunnel_say("\n");
}

int main(int argc, char **argv)
{
    if (argc < 4 || !tunnel_hex32(getenv("PROTOCORE_TUNNEL_SEED"), tunnel_seed) || !tunnel_hex32(argv[3], tunnel_pin))
    {
        tunnel_say("usage: PROTOCORE_TUNNEL_SEED=<64 hex digits> SSHReverseTunnel <TAP device> <user> <pin>\n");
        return 2;
    }
    tunnel_say_pubkey();

    set_millis(tunnel_now_ms());
    if (!protocore_tap_link_open(argv[1]))
    {
        tunnel_say("tunnel: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(TUNNEL_HOST_ADDRESS, TUNNEL_HOST_MASK, 0u);

    on_http("/", HTTP_GET, tunnel_root);
    if (begin_http(TUNNEL_LOCAL_PORT, NULL) < 0)
    {
        tunnel_say("tunnel: the web server did not start\n");
        return 1;
    }

    const protocore_ssh_client_cfg cfg = {
        .ipv4 = TUNNEL_RELAY_ADDRESS,
        .port = TUNNEL_RELAY_PORT,
        .user = argv[2],
        .auth_seed = tunnel_seed,
        .host_pin = tunnel_pin,
        .bind_addr = "",
        .bind_port = TUNNEL_BIND_PORT,
        .local_port = TUNNEL_LOCAL_PORT,
    };
    SshClient.cfg = &cfg;
    SshClient.begin(protocore_ssh_client_span());
    // A begin that does not start, or a tunnel that fails, waits TUNNEL_RETRY_MS from this time, then dials again.
    embed_bool waiting = (embed_bool)!SshClient.ok;
    uint32_t waited_from = tunnel_now_ms();
    embed_bool announced = EMBED_FALSE;
    tunnel_say("tunnel: dialing the relay at 10.77.0.1:2222\n");

    for (;;)
    {
        const uint32_t now = tunnel_now_ms();
        set_millis(now);
        protocore_net_pass();
        handle();
        SshClient.poll(protocore_ssh_client_span());
        SshAppClient.state_get(tunnel_borrow);
        if (!waiting && SshAppClientV.state == PROTOCORE_SSH_CLIENT_FAILED)
        {
            tunnel_say("tunnel: the tunnel failed, and the program dials again in 5 s\n");
            waiting = EMBED_TRUE;
            waited_from = now;
            announced = EMBED_FALSE;
        }
        if (waiting && now - waited_from >= TUNNEL_RETRY_MS)
        {
            SshClient.cfg = &cfg;
            SshClient.begin(protocore_ssh_client_span());
            waiting = (embed_bool)!SshClient.ok;
            waited_from = now;
        }
        SshAppClient.up(tunnel_borrow);
        if (SshAppClientV.ok && !announced)
        {
            tunnel_say("tunnel: reverse tunnel up, and the relay forwards 127.0.0.1:8022 to port 80\n");
            announced = EMBED_TRUE;
        }
        tunnel_gap();
    }
}

#endif // __linux__ || _WIN32
