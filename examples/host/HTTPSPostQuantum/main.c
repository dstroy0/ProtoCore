// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief An HTTPS server with the X25519MLKEM768 key exchange, as a program of the host on a TAP device.
 *
 * This program is the twin of examples/L4-Transport/HTTPSPostQuantum.
 *
 * The TLS 1.3 engine of the library (RFC 8446) answers on TCP port 443. A client that sends an X25519MLKEM768 key share
 * (IANA group 0x11ec, draft-ietf-tls-ecdhe-mlkem) gets that group. The shared secret is the ML-KEM-768 secret (FIPS
 * 203), then the X25519 secret. Thus a session stays secret while one of the two holds. A client with only X25519 gets
 * X25519.
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24. The variable PROTOCORE_TLS_CERT names a file with the DER of an X.509 certificate whose key
 * is Ed25519 (RFC 8410). The variable PROTOCORE_TLS_SEED names a file with the 32 octets of the private key of that
 * certificate. The last 32 octets of the PKCS#8 DER of an Ed25519 key are that seed. The file examples/host/README.md
 * gives the OpenSSL commands that make the two files.
 *
 * With no variables, the program draws a new seed at each start, and presents its raw public key (RFC 7250).
 *
 *     curl -k https://10.77.0.2/
 *     openssl s_client -connect 10.77.0.2:443 -groups X25519MLKEM768
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#if defined(__linux__)
#include <time.h> // The monotonic clock and the sleep of POSIX: clock_gettime and nanosleep.
#endif

#include <stdio.h>  // The files of the credential: fopen, fread and fclose.
#include <stdlib.h> // The names of the files of the credential: getenv.

#include <Arduino.h> // The clock of the stack on the host: millis and set_millis.

#include "cellularum_laboro/cellularum_laboro.h" // The length of a line of the console: cellul.len.
#include "crypto/asymmetric/ed25519/ed25519.h"   // The raw public key of a drawn seed: Ed25519.pubkey.
#include "crypto/rng/rng.h"                      // The drawn seed: Rng.fill.
#include "memoria_operor/memoria_operor.h"       // The wipe of the seed: memor.set.

#include "ports/host/host_os.h"      // The console of the program.
#include "ports/idemip/idemip_net.h" // The address and the pass of the stack.
#include "protocore.h"               // The server: on_http, begin_tls, handle and send_text.

#if !PROTOCORE_ENABLE_TLS || !PROTOCORE_ENABLE_PQC_KEX || !PROTOCORE_ENABLE_X509
#error "HTTPSPostQuantum needs PROTOCORE_ENABLE_TLS, PROTOCORE_ENABLE_PQC_KEX and PROTOCORE_ENABLE_X509"
#endif

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define HTTPS_PQ_ADDRESS 0x0A4D0002u
#define HTTPS_PQ_MASK 0xFFFFFF00u
/** @brief The most octets of the DER of the certificate. */
#define HTTPS_PQ_CERT_MAX 1024u
/** @brief The octets of an Ed25519 seed and of its public key (RFC 8032 sec 5.1.5). */
#define HTTPS_PQ_KEY_BYTES 32u

// The credential. The engine keeps a pointer to the DER of the certificate, and does not copy it. Thus the DER lives as
// long as the program. The engine copies the seed, and the program then wipes its own copy.
static uint8_t https_pq_cert[HTTPS_PQ_CERT_MAX + 1u];
static size_t https_pq_cert_len;
static uint8_t https_pq_seed[HTTPS_PQ_KEY_BYTES + 1u];
static uint8_t https_pq_ed_work[PROTOCORE_ED25519_BORROW]; // The work of the derive of a raw public key.

// Writes @p text to the output of the program.
static void https_pq_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t https_pq_now_ms(void)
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
static void https_pq_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

// Reads the file that @p path names into @p out, at most @p cap octets. The result is the count of octets, or 0 for a
// file that does not open, or a file of @p cap octets or more.
static size_t https_pq_read(const char *path, uint8_t *out, size_t cap)
{
    FILE *const file = fopen(path, "rb");
    if (file == NULL)
    {
        return 0u;
    }
    const size_t len = fread(out, 1u, cap, file);
    (void)fclose(file);
    if (len >= cap)
    {
        return 0u;
    }
    return len;
}

// GET /: one line of text.
static void https_pq_root(uint8_t slot, HttpReq *request)
{
    (void)request;
    send_text(slot, 200, "text/plain", "hello over TLS 1.3, with the X25519MLKEM768 key exchange\n");
}

// Loads the credential that PROTOCORE_TLS_CERT and PROTOCORE_TLS_SEED name. With neither, draws a seed and takes its
// raw public key. The result is false for one variable without the other, or for a file that does not read.
static embed_bool https_pq_credential(void)
{
    const char *const cert_path = getenv("PROTOCORE_TLS_CERT");
    const char *const seed_path = getenv("PROTOCORE_TLS_SEED");
    if (cert_path == NULL && seed_path == NULL)
    {
        RngV.fill_args.out = https_pq_seed;
        RngV.fill_args.len = HTTPS_PQ_KEY_BYTES;
        Rng.fill(protocore_rng_span());
        Ed25519.pubkey(https_pq_ed_work, https_pq_seed, https_pq_cert);
        https_pq_cert_len = HTTPS_PQ_KEY_BYTES;
        return EMBED_TRUE;
    }
    if (cert_path == NULL || seed_path == NULL)
    {
        return EMBED_FALSE;
    }
    https_pq_cert_len = https_pq_read(cert_path, https_pq_cert, sizeof(https_pq_cert));
    const size_t seed_len = https_pq_read(seed_path, https_pq_seed, sizeof(https_pq_seed));
    return https_pq_cert_len > HTTPS_PQ_KEY_BYTES && seed_len == HTTPS_PQ_KEY_BYTES;
}

int main(int argc, char **argv)
{
    const char *const name = argc > 1 ? argv[1] : "pctap0";
    set_millis(https_pq_now_ms());
    if (!protocore_tap_link_open(name))
    {
        https_pq_say("https-pq: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(HTTPS_PQ_ADDRESS, HTTPS_PQ_MASK, 0u);

    if (!https_pq_credential())
    {
        https_pq_say("https-pq: PROTOCORE_TLS_CERT and PROTOCORE_TLS_SEED need the DER of an Ed25519 certificate and "
                     "its 32-octet seed\n");
        return 1;
    }
    on_http("/", HTTP_GET, https_pq_root);
    const int32_t started = begin_tls(443u, https_pq_cert, https_pq_cert_len, https_pq_seed, HTTPS_PQ_KEY_BYTES, NULL);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = https_pq_seed, .val = 0u, .bytes = sizeof(https_pq_seed));
    if (started < 0)
    {
        https_pq_say("https-pq: the TLS listener did not start. A certificate must carry the key of the seed\n");
        return 1;
    }
    https_pq_say("https-pq: HTTPS ready on 10.77.0.2:443, key exchange X25519MLKEM768 or X25519\n");

    for (;;)
    {
        set_millis(https_pq_now_ms());
        protocore_net_pass();
        handle();
        https_pq_gap();
    }
}

#endif // __linux__ || _WIN32
