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

#include <Arduino.h> // The clock of the stack on the host: millis and set_millis.

#include "cellularum_laboro/cellularum_laboro.h" // The length of a line of the console: cellul.len.
#include "crypto/rng/rng.h"                      // The drawn seed: Rng.fill.
#include "memoria_operor/memoria_operor.h"       // The wipe of the seed: memor.set.
#include "src/crypto/asymmetric/ed25519.h"       // The raw public key of a drawn seed: ed25519.public_key.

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
static embed_u8 https_pq_cert[HTTPS_PQ_CERT_MAX + 1u];
static embed_word https_pq_cert_len;
static embed_u8 https_pq_seed[HTTPS_PQ_KEY_BYTES + 1u];
EMBED_ALIGN(IDEMIP_ALIGN)
static embed_u8 https_pq_ed_work[IDEMIP_ED25519_WORK_BYTES]; // The work of the derive of a raw public key.

// Writes @p text to the output of the program.
static void https_pq_say(const char *text)
{
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (embed_u32)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static embed_u32 https_pq_now_ms(void)
{
    return protocore_platform_monotonic_ms();
}

// Waits about one millisecond, the gap between two loops.
static void https_pq_gap(void)
{
    protocore_platform_wait_ms(1u);
}

/** @brief The longest value of an environment variable, with its terminator. */
#define HOST_VALUE_MAX 4096u

// Reads the file that @p path names into @p out, at most @p cap octets. The result is the count of octets, or 0 for a
// file that does not open, or a file of @p cap octets or more.
static embed_word https_pq_read(const char *path, embed_u8 *out, embed_word cap)
{
    const embed_i64 file = protocore_platform_file_open(path, PROTOCORE_FILE_READ);
    if (file == -1)
    {
        return 0u;
    }
    embed_word len = 0u;
    embed_i32 got = 1;
    while (got > 0 && len < cap)
    {
        // Explicit cast narrows the room, which the buffer above holds far below 4 GiB
        got = protocore_platform_file_read(file, out + len, (embed_u32)(cap - len));
        len += got > 0 ? (embed_word)got : 0u;
    }
    protocore_platform_file_close(file);
    if (len >= cap)
    {
        return 0u;
    }
    return len;
}

// GET /: one line of text.
static void https_pq_root(embed_u8 slot, HttpReq *request)
{
    (void)request;
    send_text(slot, 200, "text/plain", "hello over TLS 1.3, with the X25519MLKEM768 key exchange\n");
}

// Loads the credential that PROTOCORE_TLS_CERT and PROTOCORE_TLS_SEED name. With neither, draws a seed and takes its
// raw public key. The result is false for one variable without the other, or for a file that does not read.
static embed_bool https_pq_credential(void)
{
    static char cert_path[HOST_VALUE_MAX];
    static char seed_path[HOST_VALUE_MAX];
    const embed_bool has_cert = protocore_platform_env_get("PROTOCORE_TLS_CERT", cert_path, EMBED_SIZEOF(cert_path));
    const embed_bool has_seed = protocore_platform_env_get("PROTOCORE_TLS_SEED", seed_path, EMBED_SIZEOF(seed_path));
    if (!has_cert && !has_seed)
    {
        RngV.fill_args.out = https_pq_seed;
        RngV.fill_args.len = HTTPS_PQ_KEY_BYTES;
        Rng.fill(protocore_rng_span());
        ed25519.public_key(https_pq_ed_work, https_pq_seed, https_pq_cert);
        https_pq_cert_len = HTTPS_PQ_KEY_BYTES;
        return EMBED_TRUE;
    }
    if (!has_cert || !has_seed)
    {
        return EMBED_FALSE;
    }
    https_pq_cert_len = https_pq_read(cert_path, https_pq_cert, EMBED_SIZEOF(https_pq_cert));
    const embed_word seed_len = https_pq_read(seed_path, https_pq_seed, EMBED_SIZEOF(https_pq_seed));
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
    const embed_i32 started =
        begin_tls(443u, https_pq_cert, https_pq_cert_len, https_pq_seed, HTTPS_PQ_KEY_BYTES, EMBED_NULL);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = https_pq_seed, .val = 0u, .bytes = EMBED_SIZEOF(https_pq_seed));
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
