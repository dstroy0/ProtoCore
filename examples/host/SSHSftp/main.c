// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief An SFTP and SCP file server over SSH, as a program of the host on a TAP device: the twin of
 *        examples/L5-Session/SSHSftp.
 *
 * One SSH port (TCP/22) carries two file services. A client's `sftp` session opens the SFTP version 3 subsystem
 * (draft-ietf-secsh-filexfer-02), and `scp` runs as an exec channel. Both reach the files through the filesystem
 * accessor, over a RAM mount. The sketch has a LittleFS partition at that place.
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24. At each start it draws a new ssh-ed25519 host key (RFC 8709) from the generator of the
 * library. Thus the program holds no published private key. A client then sees a new host key at each start.
 *
 * The password check accepts admin / s3cret. Change it before the program serves a network that you do not control.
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
#include "memoria_operor/memoria_operor.h"       // The wipe of the seed: memor.set.
#include "ports/host/host_os.h"                  // The console of the program.
#include "ports/idemip/idemip_net.h"             // The address and the pass of the stack.

#include "network_drivers/application/scp/ssh_scp/ssh_scp.h"                // SshScp: the SCP server.
#include "network_drivers/application/sftp/ssh_sftp/ssh_sftp.h"             // SshSftp: the SFTP server.
#include "network_drivers/presentation/ssh/auth/auth.h"                     // SshAuth: the password check.
#include "network_drivers/presentation/ssh/transport/transport/transport.h" // The ssh-ed25519 host key.

#include "protocore.h"                            // The server: listen, proto_begin, handle.
#include "server/storage/filesystem/filesystem.h" // Fs: the root of the file services.
#include "server/storage/mnt_ram/mnt_ram.h"       // MntRam: the store of the files.

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define SSHSFTP_ADDRESS 0x0A4D0002u
#define SSHSFTP_MASK 0xFFFFFF00u

static uint8_t mnt_work[16]; // the borrow an entry takes; Mnt never reads it

// Writes @p text to the output of the program.
static void sshsftp_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t sshsftp_now_ms(void)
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
static void sshsftp_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

// The password check of the example: admin / s3cret.
static embed_bool sshsftp_password(const char *user, const char *password)
{
    return EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = user, .cap = MMGR_CARCER_MAX, .other = "admin",
                      .ci = EMBED_FALSE) &&
           EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = password, .cap = MMGR_CARCER_MAX, .other = "s3cret",
                      .ci = EMBED_FALSE);
}

// Draws a new ssh-ed25519 seed, installs the host key, and wipes the seed.
static void sshsftp_host_key(void)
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
    set_millis(sshsftp_now_ms());
    if (!protocore_tap_link_open(name))
    {
        sshsftp_say("sshsftp: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(SSHSFTP_ADDRESS, SSHSFTP_MASK, 0u);

    // --- SSH: the host key, the password check, and the listener on :22 ---
    sshsftp_host_key();
    if (!protocore_ssh_hostkey_ed25519_available())
    {
        sshsftp_say("sshsftp: the host key did not install\n");
        return 1;
    }
    SshAuthV.cbs.password_cb = sshsftp_password;
    SshAuth.set_password_cb(protocore_ssh_auth_span());
    listen(22u, PROTO_SSH);
    if (proto_begin(NULL) < 0)
    {
        sshsftp_say("sshsftp: the server did not start\n");
        return 1;
    }

    // --- The files: the RAM mount, the root of the services, and the two servers ---
    MntV.args.backend = MntRam.backend(mnt_work);
    Mnt.mount(mnt_work);
    MntRam.format(mnt_work);
    Fs.mount = "/";
    Fs.begin(protocore_filesystem_span());
    SshSftp.begin(protocore_ssh_sftp_span());
    SshScp.begin(protocore_ssh_scp_span());
    sshsftp_say("sshsftp: SFTP and SCP ready on 10.77.0.2:22 (admin / s3cret)\n");

    for (;;)
    {
        set_millis(sshsftp_now_ms());
        protocore_net_pass();
        handle();
        sshsftp_gap();
    }
}

#endif // __linux__ || _WIN32
