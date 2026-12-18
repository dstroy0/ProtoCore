// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief An SSH server with a post-quantum key exchange, as a program of the host on a TAP device.
 *
 * This program is the twin of examples/L5-Session/SSHPostQuantum.
 *
 * Each key exchange is a PQ/T hybrid. mlkem768x25519-sha256 crosses ML-KEM-768 (FIPS 203) with X25519
 * (draft-ietf-sshm-mlkem-hybrid-kex). sntrup761x25519-sha512@openssh.com crosses the sntrup761 KEM with X25519.
 * The build sets PROTOCORE_SSH_KEX_HYBRID_ONLY. Thus a client that offers only curve25519-sha256, ecdh-sha2-nistp256
 * or diffie-hellman-group14-sha256 gets no session (RFC 4253 sec 7.1). A recorded session stays secret while one of
 * the two halves of the hybrid holds.
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24. At each start it draws a new ssh-ed25519 host key (RFC 8709) from the generator of the
 * library. The password check accepts admin / s3cret. Change it before the program serves a network that you do not
 * control. The data callback sends each CHANNEL_DATA back on the same channel:
 *
 *     ssh -o KexAlgorithms=mlkem768x25519-sha256 admin@10.77.0.2
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#if defined(__linux__)
#include <time.h> // The monotonic clock and the sleep of POSIX: clock_gettime and nanosleep.
#endif

#include <Arduino.h> // The clock of the stack on the host: millis and set_millis.

#include "cellularum_laboro/cellularum_laboro.h" // The text compares and lengths: cellul.eq and cellul.len.
#include "config/mmgr_config.h"                  // MMGR_CARCER_MAX: the read bound of a text with no length of its own.
#include "crypto/rng/rng.h"                      // The host key seed: Rng.fill.

#include "memoria_operor/memoria_operor.h" // The wipe of the seed: memor.set.
#include "ports/host/host_os.h"            // The console of the program.
#include "ports/idemip/idemip_net.h"       // The address and the pass of the stack.

#include "network_drivers/presentation/ssh/auth/auth.h"                     // SshAuth: the password check.
#include "network_drivers/presentation/ssh/connection/connection.h"         // SshConnection: the channel echo.
#include "network_drivers/presentation/ssh/transport/transport/transport.h" // The host key.

#include "protocore.h" // The server: listen, proto_begin, handle.

#if !PROTOCORE_ENABLE_PQC_KEX || !PROTOCORE_ENABLE_SSH_SNTRUP761 || !PROTOCORE_SSH_KEX_HYBRID_ONLY
#error "SSHPostQuantum needs PROTOCORE_ENABLE_PQC_KEX, PROTOCORE_ENABLE_SSH_SNTRUP761 and PROTOCORE_SSH_KEX_HYBRID_ONLY"
#endif

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define SSH_PQ_ADDRESS 0x0A4D0002u
#define SSH_PQ_MASK 0xFFFFFF00u

// Writes @p text to the output of the program.
static void ssh_pq_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t ssh_pq_now_ms(void)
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
static void ssh_pq_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

// The password check of the example: admin / s3cret.
static embed_bool ssh_pq_password(const char *user, const char *password)
{
    return EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = user, .cap = MMGR_CARCER_MAX, .other = "admin",
                      .ci = EMBED_FALSE) &&
           EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = password, .cap = MMGR_CARCER_MAX, .other = "s3cret",
                      .ci = EMBED_FALSE);
}

// Sends each byte that the client puts on a channel back on the same channel (RFC 4254 sec 5.2).
static void ssh_pq_echo(uint8_t slot_id, uint32_t channel, const uint8_t *data, size_t len)
{
    SshConnectionV.chan.slot = slot_id;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.data = data;
    SshConnectionV.chan.len = len;
    SshConnection.channel_send_data(protocore_ssh_connection_span());
}

// Draws a new ssh-ed25519 seed, installs the host key, and wipes the seed.
static void ssh_pq_key(void)
{
    uint8_t seed[32];
    RngV.fill_args.out = seed;
    RngV.fill_args.len = sizeof(seed);
    Rng.fill(protocore_rng_span());
    protocore_ssh_hostkey_ed25519_set(seed);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = seed, .val = 0, .bytes = sizeof(seed));
}

int main(int argc, char **argv)
{
    const char *const name = argc > 1 ? argv[1] : "pctap0";
    set_millis(ssh_pq_now_ms());
    if (!protocore_tap_link_open(name))
    {
        ssh_pq_say("ssh-pq: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(SSH_PQ_ADDRESS, SSH_PQ_MASK, 0u);

    // --- SSH: the host key, the password check, the echo, and the listener on :22 ---
    ssh_pq_key();
    if (!protocore_ssh_hostkey_ed25519_available())
    {
        ssh_pq_say("ssh-pq: the host key did not install\n");
        return 1;
    }
    SshAuthV.cbs.password_cb = ssh_pq_password;
    SshAuth.set_password_cb(protocore_ssh_auth_span());
    SshConnectionV.data_cb = ssh_pq_echo;
    SshConnection.set_data_cb(protocore_ssh_connection_span());
    listen(22u, PROTO_SSH);
    if (proto_begin(NULL) < 0)
    {
        ssh_pq_say("ssh-pq: the server did not start\n");
        return 1;
    }
    ssh_pq_say("ssh-pq: SSH echo ready on 10.77.0.2:22 (admin / s3cret), key exchange "
               "mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com only\n");

    for (;;)
    {
        set_millis(ssh_pq_now_ms());
        protocore_net_pass();
        handle();
        ssh_pq_gap();
    }
}

#endif // __linux__ || _WIN32
