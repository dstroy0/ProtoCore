// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief An SSH server that echoes each byte of a session channel, as a program of the host on a TAP device.
 *
 * This program is the twin of examples/L5-Session/SSH.
 *
 * The server runs the SSH transport, the password and publickey methods of the user authentication, and the
 * connection protocol (RFC 4253, RFC 4252, RFC 4254). The data callback sends each CHANNEL_DATA back on the same
 * channel. Thus a client that types a line reads the same line back.
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24. At each start it draws a new ssh-ed25519 host key (RFC 8709) and a new
 * ecdsa-sha2-nistp256 host key (RFC 5656) from the generator of the library. A client sees new host keys at each start.
 *
 * The variable PROTOCORE_SSH_RSA_KEY names a file that holds the DER of an RSA-2048 private key, PKCS#1 or PKCS#8. The
 * program puts the DER in NVS and loads it as the sketch does. Then the server offers rsa-sha2-512 and rsa-sha2-256
 * (RFC 8332) too. With no variable, the server offers no RSA host key:
 *
 *     ssh-keygen -q -t rsa -b 2048 -m PKCS8 -N "" -f rsa_host
 *     openssl pkey -in rsa_host -outform DER -out rsa_host.der
 *
 * The password check accepts admin / s3cret. Change it before the program serves a network that you do not control.
 * The publickey check accepts admin with a key whose blob has a pinned SHA-256. The variable PROTOCORE_SSH_KEY_PINS
 * holds the pins, 64 hex digits for each, with nothing between them, in ascending order:
 *
 *     awk '{print $2}' ~/.ssh/id_ed25519.pub | base64 -d | sha256sum
 *
 * With no variable, the program has no pins and refuses each public key. The sketch accepts each public key for admin.
 *
 * The program turns on the port forward of RFC 4254 sec 7, which the sketch keeps off. A local forward (ssh -L) can
 * reach only a target on 10.77.0.1, the host side of the TAP device. A remote forward (ssh -R) opens a listener on the
 * program.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#include <Arduino.h> // The clock of the stack on the host: millis and set_millis.

#include "cellularum_laboro/cellularum_laboro.h" // The text compares and lengths: cellul.eq and cellul.len.
#include "config/mmgr_config.h"                  // MMGR_CARCER_MAX: the read bound of a text with no length of its own.
#include "crypto/rng/rng.h"                      // The host key seeds: Rng.fill.
#include "src/sha256.h"                          // The digest of a public key blob: sha256.

#include "memoria_operor/memoria_operor.h" // The wipe of a seed and the compare of a pin: memor.
#include "ports/host/host_os.h"            // The console of the program.
#include "ports/idemip/idemip_net.h"       // The address and the pass of the stack.
#include "ports/nvs.h"                     // The RSA host key in NVS: protocore_nvs_put_blob.
#include "shared/hex/hex.h"                // The pins in: Hex.decode.

#include "network_drivers/application/ssh_forward/ssh_forward.h"            // SshForward: ssh -L and ssh -R.
#include "network_drivers/presentation/ssh/auth/auth.h"                     // SshAuth: the password and key checks.
#include "network_drivers/presentation/ssh/connection/connection.h"         // SshConnection: the channel echo.
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h"     // SshRsa: the load of the RSA host key.
#include "network_drivers/presentation/ssh/transport/transport/transport.h" // The host keys.

#include "protocore.h" // The server: listen, proto_begin, handle.

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define SSH_HOST_ADDRESS 0x0A4D0002u
#define SSH_HOST_MASK 0xFFFFFF00u

/** @brief The most public keys that PROTOCORE_SSH_KEY_PINS can pin. */
#define SSH_HOST_PINS 4u
/** @brief The octets of one pin: the SHA-256 of a public key blob. */
#define SSH_HOST_PIN_BYTES 32u
/** @brief The hex digits of one pin. */
#define SSH_HOST_PIN_DIGITS (2u * SSH_HOST_PIN_BYTES)
/** @brief The most draws of a P-256 scalar. A draw at or past the order of the curve installs no key. */
#define SSH_HOST_ECDSA_DRAWS 4u

static embed_u8 ssh_host_pins[SSH_HOST_PINS][SSH_HOST_PIN_BYTES]; // The pins, in ascending order.
static embed_word ssh_host_pin_count;                             // The count of pins in ssh_host_pins.
EMBED_ALIGN(IDEMIP_ALIGN)
static embed_u8 ssh_host_sha_work[IDEMIP_SHA256_STREAM_BYTES]; // The region of the digest of a key blob.
static embed_u8 ssh_host_borrow[16]; // The borrow that an entry of Hex takes. The entry does not read it.

// The DER of the RSA host key, and one octet more. A file that fills the buffer is too long.
static embed_u8 ssh_host_rsa_der[SSH_RSA_KEY_DER_MAX + 1u];

// Writes @p text to the output of the program.
static void ssh_host_say(const char *text)
{
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (embed_u32)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static embed_u32 ssh_host_now_ms(void)
{
    return protocore_platform_monotonic_ms();
}

// Waits about one millisecond, the gap between two loops.
static void ssh_host_gap(void)
{
    protocore_platform_wait_ms(1u);
}

// The password check of the example: admin / s3cret.
static embed_bool ssh_host_password(const char *user, const char *password)
{
    return EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = user, .cap = MMGR_CARCER_MAX, .other = "admin",
                      .ci = EMBED_FALSE) &&
           EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = password, .cap = MMGR_CARCER_MAX, .other = "s3cret",
                      .ci = EMBED_FALSE);
}

// Reads the pins of @p text: SSH_HOST_PIN_DIGITS hex digits for each pin, with nothing between them. A null text gives
// no pins. The result is false for a length that is not a whole count of pins, or for more than SSH_HOST_PINS pins. It
// is false for a character that is not a hex digit, or for pins that do not ascend.
static embed_bool ssh_host_read_pins(const char *text)
{
    ssh_host_pin_count = 0u;
    if (text == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    const embed_word len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = SSH_HOST_PINS * SSH_HOST_PIN_DIGITS + 1u);
    if ((len % SSH_HOST_PIN_DIGITS) != 0u || len > SSH_HOST_PINS * SSH_HOST_PIN_DIGITS)
    {
        return EMBED_FALSE;
    }
    HexV.io.text = text;
    HexV.io.n = len;
    HexV.io.bytes = &ssh_host_pins[0][0];
    HexV.io.cap = EMBED_SIZEOF(ssh_host_pins);
    Hex.decode(ssh_host_borrow);
    // Explicit cast widens the count of bytes, which the bound of 4 pins holds far below the range of embed_i32
    if (HexV.i32 != (embed_i32)(len / 2u))
    {
        return EMBED_FALSE;
    }
    const embed_word count = len / SSH_HOST_PIN_DIGITS;
    for (embed_word k = 1u; k < count; k++)
    {
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = ssh_host_pins[k - 1u], .other = ssh_host_pins[k],
                       .bytes = SSH_HOST_PIN_BYTES) >= 0)
        {
            return EMBED_FALSE;
        }
    }
    ssh_host_pin_count = count;
    return EMBED_TRUE;
}

// The publickey check of the example: admin, with a key blob whose SHA-256 is a pin. The pins ascend. Thus the check
// is a binary search.
static embed_bool ssh_host_publickey(const char *user, const embed_u8 *blob, embed_word blob_len)
{
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = user, .cap = MMGR_CARCER_MAX, .other = "admin",
                    .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    sha256.begin(ssh_host_sha_work);
    sha256.take(ssh_host_sha_work, blob, blob_len);
    const embed_u8 *const digest = sha256.finish(ssh_host_sha_work);
    embed_word low = 0u;
    embed_word high = ssh_host_pin_count;
    while (low < high)
    {
        const embed_word middle = low + (high - low) / 2u;
        const int order = EMBED_CALL(memor.cmp, MemoriaCfg, .src = digest, .other = ssh_host_pins[middle],
                                     .bytes = SSH_HOST_PIN_BYTES);
        if (order == 0)
        {
            return EMBED_TRUE;
        }
        if (order < 0)
        {
            high = middle;
        }
        else
        {
            low = middle + 1u;
        }
    }
    return EMBED_FALSE;
}

// The policy of a local forward (ssh -L, RFC 4254 sec 7.2): only a target on the host side of the TAP device. Thus an
// authenticated client cannot use the program as an open proxy to another network.
static embed_bool ssh_host_forward_policy(const char *host, embed_u16 port)
{
    (void)port;
    return EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = host, .cap = MMGR_CARCER_MAX, .other = "10.77.0.1",
                      .ci = EMBED_FALSE);
}

// Sends each byte that the client puts on a channel back on the same channel (RFC 4254 sec 5.2).
static void ssh_host_echo(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.data = data;
    SshConnectionV.chan.len = len;
    SshConnection.channel_send_data(protocore_ssh_connection_span());
}

// Draws a new ssh-ed25519 seed and a new P-256 scalar, installs the two host keys, and wipes the seeds. A scalar at or
// past the order of the curve installs no key. Thus the scalar draws again, SSH_HOST_ECDSA_DRAWS times at most.
static void ssh_host_key(void)
{
    embed_u8 seed[32];
    RngV.fill_args.out = seed;
    RngV.fill_args.len = EMBED_SIZEOF(seed);
    Rng.fill(protocore_rng_span());
    protocore_ssh_hostkey_ed25519_set(seed);
    for (embed_u32 draw = 0u; (draw < SSH_HOST_ECDSA_DRAWS) && !protocore_ssh_hostkey_ecdsa_available(); draw++)
    {
        Rng.fill(protocore_rng_span());
        protocore_ssh_hostkey_ecdsa_set(seed);
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = seed, .val = 0, .bytes = EMBED_SIZEOF(seed));
}

// Reads the DER of an RSA host key from the file that @p path names, puts it in NVS, and loads it. A null path loads
// no key. The result is false for a file that does not open, or for an empty file. It is false for a file longer than
// SSH_RSA_KEY_DER_MAX octets, or for a key that does not load. The function wipes the buffer of the DER on each path.
static embed_bool ssh_host_rsa_key(const char *path)
{
    if (path == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    const embed_i64 file = protocore_platform_file_open(path, PROTOCORE_FILE_READ);
    if (file == -1)
    {
        return EMBED_FALSE;
    }
    embed_word len = 0u;
    embed_i32 got = 1;
    while (got > 0 && len < EMBED_SIZEOF(ssh_host_rsa_der))
    {
        // Explicit cast narrows the room, which the buffer above holds far below 4 GiB
        got = protocore_platform_file_read(file, ssh_host_rsa_der + len,
                                           (embed_u32)(EMBED_SIZEOF(ssh_host_rsa_der) - len));
        len += got > 0 ? (embed_word)got : 0u;
    }
    protocore_platform_file_close(file);
    embed_bool stored = EMBED_FALSE;
    if (len > 0u && len <= SSH_RSA_KEY_DER_MAX)
    {
        stored = protocore_nvs_put_blob(PROTOCORE_SSH_HOST_KEY_NS, PROTOCORE_SSH_HOST_KEY_ITEM, ssh_host_rsa_der, len);
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ssh_host_rsa_der, .val = 0, .bytes = EMBED_SIZEOF(ssh_host_rsa_der));
    if (!stored)
    {
        return EMBED_FALSE;
    }
    SshRsa.load_pubkey(protocore_ssh_rsa_span());
    return SshRsaV.n == 0;
}

// The value of the environment variable @p name, or EMBED_NULL where the environment has none. The next call writes
// over it.
static const char *ssh_host_env(const char *name)
{
    static char value[4096];
    return protocore_platform_env_get(name, value, EMBED_SIZEOF(value)) ? value : EMBED_NULL;
}

int main(int argc, char **argv)
{
    const char *const name = argc > 1 ? argv[1] : "pctap0";
    set_millis(ssh_host_now_ms());
    if (!protocore_tap_link_open(name))
    {
        ssh_host_say("ssh: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(SSH_HOST_ADDRESS, SSH_HOST_MASK, 0u);

    // --- SSH: the host keys, the password and key checks, the echo, and the listener on :22 ---
    if (!ssh_host_read_pins(ssh_host_env("PROTOCORE_SSH_KEY_PINS")))
    {
        ssh_host_say("ssh: PROTOCORE_SSH_KEY_PINS needs up to 4 ascending pins of 64 hex digits each\n");
        return 1;
    }
    ssh_host_key();
    if (!protocore_ssh_hostkey_ed25519_available() || !protocore_ssh_hostkey_ecdsa_available())
    {
        ssh_host_say("ssh: a host key did not install\n");
        return 1;
    }
    if (!ssh_host_rsa_key(ssh_host_env("PROTOCORE_SSH_RSA_KEY")))
    {
        ssh_host_say("ssh: PROTOCORE_SSH_RSA_KEY needs a file with the DER of an RSA-2048 private key\n");
        return 1;
    }
    SshAuthV.cbs.password_cb = ssh_host_password;
    SshAuth.set_password_cb(protocore_ssh_auth_span());
    SshAuthV.cbs.pubkey_cb = ssh_host_publickey;
    SshAuth.set_pubkey_cb(protocore_ssh_auth_span());
    SshConnectionV.data_cb = ssh_host_echo;
    SshConnection.set_data_cb(protocore_ssh_connection_span());
    listen(22u, PROTO_SSH);
    if (proto_begin(EMBED_NULL) < 0)
    {
        ssh_host_say("ssh: the server did not start\n");
        return 1;
    }
    // The forward starts after the server: ssh -L to a target on 10.77.0.1, and ssh -R to a listener of the program.
    SshConnectionV.forward_policy_cb = ssh_host_forward_policy;
    SshConnection.set_forward_policy_cb(protocore_ssh_connection_span());
    SshForward.begin(EMBED_NULL);
    if (!SshForwardV.ok)
    {
        ssh_host_say("ssh: the port forward did not start\n");
        return 1;
    }
    ssh_host_say("ssh: SSH echo ready on 10.77.0.2:22 (admin / s3cret)\n");

    for (;;)
    {
        set_millis(ssh_host_now_ms());
        protocore_net_pass();
        handle();
        ssh_host_gap();
    }
}

#endif // __linux__ || _WIN32
