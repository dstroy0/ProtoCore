// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// CycloneSSL DTLS 1.3 interop client (host Linux). Test tooling only, NOT part of the library; it
// builds against Oryx CycloneSSL (GPLv2), fetched at run time by run_interop.sh - never vendored here.
//
// Completes a real DTLS 1.3 handshake (TLS_AES_128_GCM_SHA256 / X25519 / Ed25519) against the
// library's protocore_dtls_conn UDP test server, then does one application-data round trip: sends
// "hello cyclone!" and prints the echo. Exit 0 on a byte-exact round trip, non-zero otherwise.
//
//   usage: cyclone_dtls_client <host> <port> [--rpk]
//
// --rpk registers a RawPublicKey verify callback, which makes CycloneSSL advertise the
// server_certificate_type = RawPublicKey extension (RFC 7250) in the ClientHello.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

#include "os_error.h" // os_error: the code of the OS call that failed
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "core/crypto.h"
#include "hash/sha256.h"
#include "rng/hmac_drbg.h"
#include "tls.h"

// The connected UDP socket. connect(2) fixes the peer so plain send()/recv() work.
static int g_sock = -1;

// --- CycloneSSL socket callbacks (datagram backed) ---------------------------------------------

static error_t socket_send_cb(TlsSocketHandle handle, const void *data, embed_word length, embed_word *written,
                              uint_t flags)
{
    int fd = (int)(intptr_t)handle;
    (void)flags;
    ssize_t n = send(fd, data, length, 0);
    if (n < 0)
    {
        *written = 0;
        return ERROR_WRITE_FAILED;
    }
    *written = (embed_word)n;
    return NO_ERROR;
}

static error_t socket_recv_cb(TlsSocketHandle handle, void *data, embed_word size, embed_word *received, uint_t flags)
{
    int fd = (int)(intptr_t)handle;
    (void)flags;
    ssize_t n = recv(fd, data, size, 0);
    if (n < 0)
    {
        *received = 0;
        // SO_RCVTIMEO fired: report a timeout so the DTLS layer can retransmit its flight.
        if (os_error() == EAGAIN || os_error() == EWOULDBLOCK)
        {
            return ERROR_TIMEOUT;
        }
        return ERROR_READ_FAILED;
    }
    *received = (embed_word)n;
    return NO_ERROR;
}

// Accept any server certificate: this is an interop test, not a trust decision. The DTLS
// CertificateVerify signature is still checked by CycloneSSL. Thus the peer is still authenticated.
static error_t cert_verify_cb(TlsContext *context, const X509CertInfo *certInfo, uint_t pathLen, void *param)
{
    (void)context;
    (void)certInfo;
    (void)pathLen;
    (void)param;
    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){
            {MMGR_FK_LIT, 0u,
             (embed_u16)(EMBED_SIZEOF("[client] server presented an X.509 certificate (verify bypassed)\n") - 1u),
             "[client] server presented an X.509 certificate (verify bypassed)\n"},
            MMGR_END},
        EMBED_NULL, 0u);
    return NO_ERROR;
}

// Accept any raw public key (RFC 7250). Registering this also switches on the ServerCertType ext.
// This callback fires only when the peer actually sent a RawPublicKey (SubjectPublicKeyInfo).
static error_t rpk_verify_cb(TlsContext *context, const embed_u8 *rawPublicKey, embed_word rawPublicKeyLen)
{
    (void)context;
    (void)rawPublicKey;
    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                              (embed_u16)(EMBED_SIZEOF("[client] server presented a RawPublicKey (RFC 7250), ") - 1u),
                              "[client] server presented a RawPublicKey (RFC 7250), "},
                             MMGR_U64,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" bytes SPKI\n") - 1u), " bytes SPKI\n"},
                             MMGR_END},
        (const mmgr_fval[]){MMGR_VU64((embed_u64)(rawPublicKeyLen))}, 1u);
    return NO_ERROR;
}

static void seed_prng(HmacDrbgContext *drbg)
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
        protocore_platform_exit(2);
    }
    protocore_platform_file_close(f);
    if (hmacDrbgInit(drbg, SHA256_HASH_ALGO) != NO_ERROR || hmacDrbgSeed(drbg, seed, EMBED_SIZEOF(seed)) != NO_ERROR)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("PRNG seed failed\n") - 1u), "PRNG seed failed\n"},
                MMGR_END},
            EMBED_NULL, 0u);
        protocore_platform_exit(2);
    }
}

int main(int argc, char **argv)
{
    if (argc < 3)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("usage: ") - 1u), "usage: "},
                                 MMGR_STR,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" <host> <port> [--rpk]\n") - 1u),
                                  " <host> <port> [--rpk]\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VSTR((const char *)(argv[0]))}, 1u);
        return 2;
    }
    const char *host = argv[1];
    int port = ((int)EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = (argv[2])));
    int want_rpk = (argc > 3 && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (argv[3]), .other = ("--rpk"),
                                             .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0);

    // --- connected UDP socket ---
    g_sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_sock < 0)
    {
        protocore_console_fail("socket", os_error());
        return 2;
    }
    struct sockaddr_in sa;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&sa), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(sa)));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((embed_u16)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("bad host ") - 1u), "bad host "},
                                 MMGR_STR,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VSTR((const char *)(host))}, 1u);
        return 2;
    }
    if (connect(g_sock, (struct sockaddr *)&sa, EMBED_SIZEOF(sa)) < 0)
    {
        protocore_console_fail("connect", os_error());
        return 2;
    }
    // Bounded blocking recv so ERROR_TIMEOUT drives DTLS retransmission (DTLS_INIT_TIMEOUT=1000ms).
    struct timeval tv = {0, 200 * 1000};
    setsockopt(g_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, EMBED_SIZEOF(tv));

    // --- PRNG (required by CycloneSSL) ---
    HmacDrbgContext drbg;
    seed_prng(&drbg);

    // --- TLS context ---
    TlsContext *tls = tlsInit();
    if (tls == EMBED_NULL)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("tlsInit failed\n") - 1u), "tlsInit failed\n"}, MMGR_END},
            EMBED_NULL, 0u);
        return 2;
    }

    error_t e;
    e = tlsSetSocketCallbacks(tls, socket_send_cb, socket_recv_cb, (TlsSocketHandle)(intptr_t)g_sock);
    if (e)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("tlsSetSocketCallbacks: ") - 1u), "tlsSetSocketCallbacks: "},
                MMGR_I64,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(e))}, 1u);
        return 2;
    }

    e = tlsSetTransportProtocol(tls, TLS_TRANSPORT_PROTOCOL_DATAGRAM);
    if (e)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("tlsSetTransportProtocol: ") - 1u),
                                  "tlsSetTransportProtocol: "},
                                 MMGR_I64,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(e))}, 1u);
        return 2;
    }

    // Pin DTLS 1.3 (TLS 1.3 codepoint; DATAGRAM transport makes it DTLS on the wire).
    e = tlsSetVersion(tls, TLS_VERSION_1_3, TLS_VERSION_1_3);
    if (e)
    {
        protocore_console_put(PROTOCORE_CONSOLE_ERR,
                              (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("tlsSetVersion: ") - 1u),
                                                    "tlsSetVersion: "},
                                                   MMGR_I64,
                                                   {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                                   MMGR_END},
                              (const mmgr_fval[]){MMGR_VI64((embed_i64)(e))}, 1u);
        return 2;
    }

    e = tlsSetPrng(tls, HMAC_DRBG_PRNG_ALGO, &drbg);
    if (e)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("tlsSetPrng: ") - 1u), "tlsSetPrng: "},
                                 MMGR_I64,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(e))}, 1u);
        return 2;
    }

    // Overall handshake/read deadline so a dead peer does not hang forever.
    tlsSetTimeout(tls, 20000);

    // Disable chain verification (accept the throwaway self-signed Ed25519 cert).
    e = tlsSetCertificateVerifyCallback(tls, cert_verify_cb, EMBED_NULL);
    if (e)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("tlsSetCertificateVerifyCallback: ") - 1u),
                                  "tlsSetCertificateVerifyCallback: "},
                                 MMGR_I64,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(e))}, 1u);
        return 2;
    }

    if (want_rpk)
    {
        e = tlsSetRpkVerifyCallback(tls, rpk_verify_cb);
        if (e)
        {
            protocore_console_put(
                PROTOCORE_CONSOLE_ERR,
                (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("tlsSetRpkVerifyCallback: ") - 1u),
                                      "tlsSetRpkVerifyCallback: "},
                                     MMGR_I64,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                     MMGR_END},
                (const mmgr_fval[]){MMGR_VI64((embed_i64)(e))}, 1u);
            return 2;
        }
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("[client] requesting RawPublicKey server certificate (RFC 7250)\n") - 1u),
                 "[client] requesting RawPublicKey server certificate (RFC 7250)\n"},
                MMGR_END},
            EMBED_NULL, 0u);
    }

    // --- handshake ---
    e = tlsConnect(tls);
    if (e)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("tlsConnect FAILED: error=") - 1u),
                                  "tlsConnect FAILED: error="},
                                 MMGR_I64,
                                 {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                 MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(e))}, 1u);
        return 1;
    }
    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[client] DTLS 1.3 handshake OK\n") - 1u),
                              "[client] DTLS 1.3 handshake OK\n"},
                             MMGR_END},
        EMBED_NULL, 0u);
#if (TLS_RAW_PUBLIC_KEY_SUPPORT == ENABLED)
    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u,
                              (embed_u16)(EMBED_SIZEOF("[client] negotiated peer cert format = ") - 1u),
                              "[client] negotiated peer cert format = "},
                             MMGR_STR,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                             MMGR_END},
        (const mmgr_fval[]){
            MMGR_VSTR((const char *)(tls->peerCertFormat == TLS_CERT_FORMAT_RAW_PUBLIC_KEY ? "RawPublicKey (RFC 7250)"
                                                                                           : "X.509"))},
        1u);
#endif

    // --- application-data round trip ---
    static const char msg[] = "hello cyclone!\n";
    embed_word written = 0;
    e = tlsWrite(tls, msg, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (msg), .cap = MMGR_CARCER_MAX), &written, 0);
    if (e)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("tlsWrite FAILED: error=") - 1u), "tlsWrite FAILED: error="},
                MMGR_I64,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(e))}, 1u);
        return 1;
    }

    char buf[256];
    embed_word received = 0;
    e = tlsRead(tls, buf, EMBED_SIZEOF(buf) - 1, &received, 0);
    if (e)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("tlsRead FAILED: error=") - 1u), "tlsRead FAILED: error="},
                MMGR_I64,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                MMGR_END},
            (const mmgr_fval[]){MMGR_VI64((embed_i64)(e))}, 1u);
        return 1;
    }
    buf[received] = '\0';
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("ECHO(") - 1u), "ECHO("},
                                               MMGR_U64,
                                               {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("): ") - 1u), "): "},
                                               MMGR_STR,
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VU64((embed_u64)(received)), MMGR_VSTR((const char *)(buf))}, 2u);

    int ok = (received == EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (msg), .cap = MMGR_CARCER_MAX) &&
              ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (buf), .other = (msg), .bytes = (received))) == 0);

    tlsShutdown(tls);
    tlsFree(tls);
    close(g_sock);

    if (!ok)
    {
        protocore_console_put(
            PROTOCORE_CONSOLE_ERR,
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[client] echo MISMATCH\n") - 1u),
                                  "[client] echo MISMATCH\n"},
                                 MMGR_END},
            EMBED_NULL, 0u);
        return 1;
    }
    protocore_console_put(
        PROTOCORE_CONSOLE_ERR,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[client] byte-exact echo OK\n") - 1u),
                              "[client] byte-exact echo OK\n"},
                             MMGR_END},
        EMBED_NULL, 0u);
    return 0;
}
