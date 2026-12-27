// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
// Test tooling only, NOT part of the library; builds against Oryx CycloneSSH/CycloneCRYPTO
// (GPLv2), fetched at run time by run_interop.sh - never vendored here.
// CycloneSSH SSH-2 interop client (host Linux).
//
// Completes a real SSH-2 handshake against a reference server (OpenSSH sshd): version exchange,
// curve25519-sha256 (or ecdh-sha2-nistp256) key exchange, ssh-ed25519 host-key verify,
// chacha20-poly1305 / aes*-gcm cipher, then user authentication (password or public key), then
// opens a "session" channel, writes a token over it and reads the echo (the test server echoes
// channel data). Exit 0 iff the expected token comes back over the encrypted channel.
//
// The heavy lifting is CycloneSSH's own shell client (shell/shell_client.c) driving the SSH
// engine; this file only seeds the PRNG, accepts the host key (interop, not a trust decision),
// supplies the credentials, and drives the shell-client FSM. All socket I/O goes through the
// POSIX socket shim in socket.c (core/net.h). Thus no CycloneTCP is linked.
//
//   usage: cyclone_ssh_client <host> <port> <user> <password> [--echo]
//          cyclone_ssh_client <host> <port> <user> --key <privkey_file> <pubkey_file>
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "numeros_scribo/numeros_scribo.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

#include "os_error.h" // os_error: the code of the OS call that failed
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>

#include <sys/socket.h>
#include <unistd.h>

#include "hash/sha256.h"
#include "rng/hmac_drbg.h"
#include "shell/shell_client.h"
#include "ssh/ssh.h"

// PRNG required by CycloneSSH (ephemeral KEX key, padding, etc.).
static HmacDrbgContext g_drbg;

// Credentials / auth material captured from argv.
static const char *g_user = EMBED_NULL;
static const char *g_password = EMBED_NULL; // non-EMBED_NULL => password auth
// The octets of a key file, at most. A key file that passes this is refused.
#define KEY_FILE_MAX 16384u
static char g_privkey_text[KEY_FILE_MAX + 1u];
static char g_pubkey_text[KEY_FILE_MAX + 1u];
static char *g_privkey = EMBED_NULL; // non-EMBED_NULL => public-key auth
static embed_word g_privkey_len = 0;
static char *g_pubkey = EMBED_NULL;
static int g_echo_mode = 0; // --echo: write a token + read the echo (our server) vs exec+read (OpenSSH)
static embed_word g_pubkey_len = 0;

// Accept whatever host key the server presents. This is an interop test, not a trust decision;
// the exchange-hash signature over the host key is still verified by CycloneSSH. Thus the peer is
// still cryptographically authenticated as the holder of that key.
static error_t host_key_verify_cb(SshConnection *connection, const embed_u8 *hostKey, embed_word hostKeyLen)
{
    (void)connection;
    (void)hostKey;
    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[client] server host key presented (") - 1u),
                              "[client] server host key presented ("},
                             MMGR_U64,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" bytes) -- accepted (interop)\n") - 1u),
                              " bytes) -- accepted (interop)\n"},
                             MMGR_END},
        (const mmgr_fval[]){MMGR_VU64((embed_u64)(hostKeyLen))}, 1u);
    return NO_ERROR;
}

// Invoked by shellClientOpenConnection right after sshInit, before the socket is opened. This is
// where the SSH context is wired up: PRNG, host-key policy, username, and credentials.
static error_t ssh_init_cb(ShellClientContext *context, SshContext *sshContext)
{
    error_t error;

    (void)context;

    error = sshSetPrng(sshContext, HMAC_DRBG_PRNG_ALGO, &g_drbg);
    if (error)
    {
        return error;
    }

    error = sshRegisterHostKeyVerifyCallback(sshContext, host_key_verify_cb);
    if (error)
    {
        return error;
    }

    error = sshSetUsername(sshContext, g_user);
    if (error)
    {
        return error;
    }

    if (g_password != EMBED_NULL)
    {
        // Password authentication.
        error = sshSetPassword(sshContext, g_password);
        if (error)
        {
            return error;
        }
    }
    else
    {
        // Public-key authentication: the client's key pair is loaded into the host-key store
        // (entry 0), which the client-side "publickey" method signs with.
        error = sshLoadHostKey(sshContext, 0, g_pubkey, g_pubkey_len, g_privkey, g_privkey_len, EMBED_NULL);
        if (error)
        {
            return error;
        }
    }

    return NO_ERROR;
}

static int seed_prng(void)
{
    embed_u8 seed[48];
    const intptr_t f = protocore_platform_file_open("/dev/urandom", PROTOCORE_FILE_READ);

    if (f == -1 || protocore_platform_file_read(f, seed, EMBED_SIZEOF(seed)) != (embed_i32)EMBED_SIZEOF(seed))
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("cannot read /dev/urandom\n") - 1u),
                                  "cannot read /dev/urandom\n"},
                                 MMGR_END},
            EMBED_NULL, 0u);
        if (f != -1)
        {
            protocore_platform_file_close(f);
        }
        return -1;
    }
    protocore_platform_file_close(f);

    if (hmacDrbgInit(&g_drbg, SHA256_HASH_ALGO) != NO_ERROR ||
        hmacDrbgSeed(&g_drbg, seed, EMBED_SIZEOF(seed)) != NO_ERROR)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("PRNG seed failed\n") - 1u), "PRNG seed failed\n"},
                MMGR_END},
            EMBED_NULL, 0u);
        return -1;
    }
    return 0;
}

// Read the whole file at @p path into @p buf, KEY_FILE_MAX octets at most, and terminate it. EMBED_NULL where the file
// does not open, does not read whole, or passes KEY_FILE_MAX.
static char *read_file(const char *path, char *buf, embed_word *len)
{
    const intptr_t f = protocore_platform_file_open(path, PROTOCORE_FILE_READ);
    if (f == -1)
    {
        return EMBED_NULL;
    }
    const embed_i64 sz = protocore_platform_file_size(f);
    if (sz < 0 || sz > (embed_i64)KEY_FILE_MAX || protocore_platform_file_read(f, buf, (embed_u32)sz) != (embed_i32)sz)
    {
        protocore_platform_file_close(f);
        return EMBED_NULL;
    }
    protocore_platform_file_close(f);
    buf[sz] = '\0';
    *len = (embed_word)sz;
    return buf;
}

// Resolve <host> to an IPv4 IpAddr (network byte order in ipv4Addr).
static int resolve_host(const char *host, IpAddr *addr)
{
    struct in_addr a;
    struct addrinfo hints;
    struct addrinfo *res = EMBED_NULL;

    if (inet_pton(AF_INET, host, &a) == 1)
    {
        addr->length = 4;
        addr->ipv4Addr = a.s_addr;
        return 0;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&hints), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(hints)));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, EMBED_NULL, &hints, &res) == 0 && res != EMBED_NULL)
    {
        struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
        addr->length = 4;
        addr->ipv4Addr = sin->sin_addr.s_addr;
        freeaddrinfo(res);
        return 0;
    }
    return -1;
}

int main(int argc, char **argv)
{
    ShellClientContext ctx;
    IpAddr serverIp;
    error_t error;
    int port;
    char cmd[128];
    char out[2048];
    embed_word total = 0;
    embed_i32 exitStatus;
    int ok;

    if (argc < 4)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("usage: ") - 1u), "usage: "},
                                 MMGR_STR,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" <host> <port> <user> <password>\n") - 1u),
                                  " <host> <port> <user> <password>\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VSTR((const char *)(argv[0]))}, 1u);
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("       ") - 1u), "       "},
                MMGR_STR,
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF(" <host> <port> <user> --key <privkey_file> <pubkey_file>\n") - 1u),
                 " <host> <port> <user> --key <privkey_file> <pubkey_file>\n"},
                MMGR_END},
            (const mmgr_fval[]){MMGR_VSTR((const char *)(argv[0]))}, 1u);
        return 2;
    }

    port = ((int)EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = (argv[2])));
    g_user = argv[3];
    for (int ai = 4; ai < argc; ai++)
    {
        if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (argv[ai]), .other = ("--echo"), .cap = MMGR_CARCER_MAX,
                         .ci = EMBED_FALSE)) == 0)
        {
            g_echo_mode = 1;
        }
    }

    if (argc >= 5 && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (argv[4]), .other = ("--key"),
                                  .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0)
    {
        if (argc < 7)
        {
            protocore_console_put(
                PROTOCORE_CONSOLE_ERR,
                (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                      (embed_u16)(EMBED_SIZEOF("--key requires <privkey_file> <pubkey_file>\n") - 1u),
                                      "--key requires <privkey_file> <pubkey_file>\n"},
                                     MMGR_END},
                EMBED_NULL, 0u);
            return 2;
        }
        g_privkey = read_file(argv[5], g_privkey_text, &g_privkey_len);
        g_pubkey = read_file(argv[6], g_pubkey_text, &g_pubkey_len);
        if (g_privkey == EMBED_NULL || g_pubkey == EMBED_NULL)
        {
            protocore_console_put(
                PROTOCORE_CONSOLE_ERR,
                (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("cannot read key files\n") - 1u),
                                      "cannot read key files\n"},
                                     MMGR_END},
                EMBED_NULL, 0u);
            return 2;
        }
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[client] auth method: public key (") - 1u),
                                  "[client] auth method: public key ("},
                                 MMGR_STR,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(")\n") - 1u), ")\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VSTR((const char *)(argv[6]))}, 1u);
    }
    else if (argc >= 5)
    {
        g_password = argv[4];
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[client] auth method: password\n") - 1u),
                                  "[client] auth method: password\n"},
                                 MMGR_END},
            EMBED_NULL, 0u);
    }
    else
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("no password or key supplied\n") - 1u),
                                  "no password or key supplied\n"},
                                 MMGR_END},
            EMBED_NULL, 0u);
        return 2;
    }

    if (resolve_host(argv[1], &serverIp) != 0)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("cannot resolve host ") - 1u), "cannot resolve host "},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                MMGR_END},
            (const mmgr_fval[]){MMGR_VSTR((const char *)(argv[1]))}, 1u);
        return 2;
    }

    if (seed_prng() != 0)
    {
        return 2;
    }

    // --- shell client setup ---
    error = shellClientInit(&ctx);
    if (error)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("shellClientInit failed: ") - 1u),
                                  "shellClientInit failed: "},
                                 MMGR_I64,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(error))}, 1u);
        return 2;
    }

    error = shellClientRegisterSshInitCallback(&ctx, ssh_init_cb);
    if (error)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                  (embed_u16)(EMBED_SIZEOF("shellClientRegisterSshInitCallback failed: ") - 1u),
                                  "shellClientRegisterSshInitCallback failed: "},
                                 MMGR_I64,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(error))}, 1u);
        return 2;
    }

    shellClientSetTimeout(&ctx, 15000);

    // --- connect: TCP connect + SSH KEX + user authentication ---
    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[client] connecting to ") - 1u), "[client] connecting to "},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(":") - 1u), ":"},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" as '") - 1u), " as '"},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("'\n") - 1u), "'\n"},
            MMGR_END},
        (const mmgr_fval[]){MMGR_VSTR((const char *)(argv[1])), MMGR_VI64((embed_i64)(port)),
                            MMGR_VSTR((const char *)(g_user))},
        3u);
    error = shellClientConnect(&ctx, &serverIp, (embed_u16)port);
    if (error)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                  (embed_u16)(EMBED_SIZEOF("[client] shellClientConnect FAILED: error=") - 1u),
                                  "[client] shellClientConnect FAILED: error="},
                                 MMGR_I64,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(error))}, 1u);
        shellClientDeinit(&ctx);
        return 1;
    }
    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                              (embed_u16)(EMBED_SIZEOF("[client] SSH connection established (KEX + auth OK)\n") - 1u),
                              "[client] SSH connection established (KEX + auth OK)\n"},
                             MMGR_END},
        EMBED_NULL, 0u);

    // --- open a session channel and run the exchange (mode-dependent) ---
    // default: exec "echo <token>" and read the command stdout (an OpenSSH sshd runs the command).
    // --echo : exec, then WRITE the token and read it back (our test server echoes channel DATA and
    //          does not execute commands).
    char token[64];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(token), .cap = (embed_word)(EMBED_SIZEOF(token)),
                     .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("cyclone-interop-") - 1u),
                                                   "cyclone-interop-"},
                                                  MMGR_I64,
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)((long)getpid()))}, .nvals = 1u));
    if (g_echo_mode)
    {
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(cmd), .cap = (embed_word)(EMBED_SIZEOF(cmd)),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("echo") - 1u), "echo"}, MMGR_END},
            .vals = EMBED_NULL, .nvals = 0u));
    }
    else
    {
        ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(cmd), .cap = (embed_word)(EMBED_SIZEOF(cmd)),
                         .spec =
                             (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("echo ") - 1u), "echo "},
                                                  MMGR_STR,
                                                  MMGR_END},
                         .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(token))}, .nvals = 1u));
    }
    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[client] exec: ") - 1u), "[client] exec: "},
                             MMGR_STR,
                             MMGR_STR,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                             MMGR_END},
        (const mmgr_fval[]){MMGR_VSTR((const char *)(cmd)),
                            MMGR_VSTR((const char *)(g_echo_mode ? " (echo mode: will write the token)" : ""))},
        2u);
    error = shellClientExecuteCommand(&ctx, cmd);
    if (error)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                  (embed_u16)(EMBED_SIZEOF("[client] shellClientExecuteCommand FAILED: error=") - 1u),
                                  "[client] shellClientExecuteCommand FAILED: error="},
                                 MMGR_I64,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(error))}, 1u);
        shellClientDisconnect(&ctx);
        shellClientDeinit(&ctx);
        return 1;
    }

    if (g_echo_mode)
    {
        embed_word written = 0;
        char line[80];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(line), .cap = (embed_word)(EMBED_SIZEOF(line)),
            .spec =
                (const mmgr_field[]){MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"}, MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(token))}, .nvals = 1u));
        error = shellClientWriteStream(
            &ctx, line, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX), &written, 0);
        if (error)
        {
            protocore_console_put(
                PROTOCORE_CONSOLE_ERR,
                (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                      (embed_u16)(EMBED_SIZEOF("[client] shellClientWriteStream FAILED: error=") - 1u),
                                      "[client] shellClientWriteStream FAILED: error="},
                                     MMGR_I64,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                     MMGR_END},
                (const mmgr_fval[]){MMGR_VI64((embed_i64)(error))}, 1u);
            shellClientDisconnect(&ctx);
            shellClientDeinit(&ctx);
            return 1;
        }
        shellClientFlushStream(&ctx);
    }

    // --- read the token back (echoed data, or the command stdout) ---
    out[0] = '\0';
    error = shellClientReadStream(&ctx, out, EMBED_SIZEOF(out) - 1, &total, 0);
    if (error != NO_ERROR && error != ERROR_END_OF_STREAM)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                                  (embed_u16)(EMBED_SIZEOF("[client] shellClientReadStream FAILED: error=") - 1u),
                                  "[client] shellClientReadStream FAILED: error="},
                                 MMGR_I64,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(error))}, 1u);
        shellClientDisconnect(&ctx);
        shellClientDeinit(&ctx);
        return 1;
    }
    out[total] = '\0';

    // --- drain remaining output + close the channel, then collect exit status ---
    shellClientCloseStream(&ctx);
    exitStatus = shellClientGetExitStatus(&ctx);

    // --- print the command output on stdout (the deliverable proof) ---
    protocore_console_put(PROTOCORE_CONSOLE_OUT, (const mmgr_field[]){MMGR_STR, MMGR_END},
                          (const mmgr_fval[]){MMGR_VSTR((const char *)(out))}, 1u);

    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[client] command exit status = ") - 1u),
                              "[client] command exit status = "},
                             MMGR_I64,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                             MMGR_END},
        (const mmgr_fval[]){MMGR_VI64((embed_i64)((int)exitStatus))}, 1u);

    // --- graceful disconnect ---
    shellClientDisconnect(&ctx);
    shellClientDeinit(&ctx);

    ok = (((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                             .other = ("cyclone-interop-"), .other_cap = MMGR_CARCER_MAX)) !=
          EMBED_NULL);
    if (!ok)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("[client] expected token NOT found in channel output\n") - 1u),
                 "[client] expected token NOT found in channel output\n"},
                MMGR_END},
            EMBED_NULL, 0u);
        return 1;
    }
    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){
            {MMGR_FK_LIT, 0u,
             (embed_u16)(EMBED_SIZEOF("[client] interop OK: got expected token over the SSH channel\n") - 1u),
             "[client] interop OK: got expected token over the SSH channel\n"},
            MMGR_END},
        EMBED_NULL, 0u);
    return 0;
}
