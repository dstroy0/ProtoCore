// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief Outbound https:// requests over TLS 1.3, with a CA that the user trusts, as a program of the host on a TAP
 * device.
 *
 * This program is the twin of examples/L7-Application/HttpsClient. That sketch trusts the key of one server. This
 * program trusts a CA, as a client of a server on the internet does.
 *
 * The program takes 10.77.0.2/24 on the TAP device that its first argument names. The second argument is the path of
 * the DER certificate of the CA. Each later argument is one URL. The program gets each URL one time:
 *
 *     HttpsClient pctap0 ca.der https://10.77.0.1:8443/
 *
 * GET /results on port 80 gives one line for each URL. The line has the status, the TLS alert of the program, and the
 * octets of the body. A status below 0 is an error of the client. An alert that is not 0 says why the program refused
 * the server (RFC 8446 sec 6.2).
 *
 *     curl http://10.77.0.2/results
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#include <Arduino.h> // The clock of the stack on the host: set_millis.

#include "cellularum_laboro/cellularum_laboro.h" // The length of a line of the console: cellul.len.
#include "numeros_scribo/numeros_scribo.h"       // The text of the results: numer.build.

#include "network_drivers/tls/tls_client/tls_client.h" // The trust of the program: TlsClient.trust.
#include "ports/host/host_os.h"                        // The console, the files and the clocks of the host.
#include "ports/idemip/idemip_net.h"                   // The address and the pass of the stack.
#include "protocore.h"                                 // The server: on_http, begin_http, handle and send_text.
#include "services/net/http_client/http_client.h"      // The client: HttpClient.get.

#if !PROTOCORE_ENABLE_TLS_CLIENT || !PROTOCORE_ENABLE_X509 || !PROTOCORE_ENABLE_HTTP_CLIENT
#error "HttpsClient needs PROTOCORE_ENABLE_TLS_CLIENT, PROTOCORE_ENABLE_X509 and PROTOCORE_ENABLE_HTTP_CLIENT"
#endif

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define HTTPS_CLIENT_ADDRESS 0x0A4D0002u
#define HTTPS_CLIENT_MASK 0xFFFFFF00u
/** @brief The most octets of the DER of the CA certificate. */
#define HTTPS_CLIENT_CA_MAX 2048u

// The library keeps a pointer to the certificate, and does not copy it. Thus it lives as long as the program.
static embed_u8 https_client_ca[HTTPS_CLIENT_CA_MAX];
static char https_client_results[1024];
static embed_word https_client_results_len;

// Writes @p text to the output of the program.
static void https_client_say(const char *text)
{
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (embed_u32)len);
}

// Reads the file that @p path names into the room for the CA. The result is the count of octets, or 0 for a file that
// does not open or does not fit.
static embed_word https_client_ca_read(const char *path)
{
    const embed_i64 file = protocore_platform_file_open(path, PROTOCORE_FILE_READ);
    if (file == -1)
    {
        return 0u;
    }
    // Explicit cast narrows the room, which is a small constant
    const embed_i32 got = protocore_platform_file_read(file, https_client_ca, (embed_u32)EMBED_SIZEOF(https_client_ca));
    protocore_platform_file_close(file);
    // Explicit casts keep a count that is above 0 and at most the room
    return (got > 0 && (embed_word)got < EMBED_SIZEOF(https_client_ca)) ? (embed_word)got : 0u;
}

// Gets @p url one time, and puts the line of its result behind the others.
static void https_client_get(const char *url)
{
    HttpClientV.target.url = url;
    HttpClient.get(protocore_http_client_span());
    const embed_i32 status = HttpClientV.status;
    const embed_word body = HttpClientV.body_len;
    TlsClient.alert(protocore_tls_client_span());
    static const mmgr_field spec[] = {
        {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("status ") - 1u), "status "}, MMGR_I64,
        {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" alert ") - 1u), " alert "}, MMGR_U64,
        {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" body ") - 1u), " body "},   MMGR_U64,
        {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},           MMGR_END};
    // The alert is of the last connection that failed. An answer has none.
    const embed_u8 alert = status < 0 ? TlsClientV.alert : 0u;
    const mmgr_fval values[] = {MMGR_VI64((embed_i64)status), MMGR_VU64((embed_u64)alert),
                                MMGR_VU64((embed_u64)(status < 0 ? 0u : body))};
    char *const line = https_client_results + https_client_results_len;
    https_client_results_len += EMBED_CALL(numer.build, NumerosCfg, .out = line,
                                           .cap = EMBED_SIZEOF(https_client_results) - https_client_results_len,
                                           .spec = spec, .vals = values, .nvals = 3u);
    https_client_say(line);
}

// GET /results: the line of each URL that the program got.
static void https_client_page(embed_u8 slot, HttpReq *request)
{
    (void)request;
    send_text(slot, 200, "text/plain", https_client_results);
}

// One pass of the stack at the time of the host, and a wait of about one millisecond. The program has one thread. Thus
// HttpClient.get, which waits for its answer, calls this through protocore_net_host_on_wait.
static void https_client_wait(void)
{
    set_millis(protocore_platform_monotonic_ms());
    protocore_net_pass();
    protocore_platform_wait_ms(1u);
}

static void https_client_pass(void)
{
    https_client_wait();
    handle();
}

int main(int argc, char **argv)
{
    if (argc < 4)
    {
        https_client_say("usage: HttpsClient DEVICE CA_DER URL...\n");
        return 1;
    }
    set_millis(protocore_platform_monotonic_ms());
    if (!protocore_tap_link_open(argv[1]))
    {
        https_client_say("https client: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(HTTPS_CLIENT_ADDRESS, HTTPS_CLIENT_MASK, 0u);

    TlsClientV.trust = (TlsTrustArgs){
        .ca_der = https_client_ca, .ca_len = https_client_ca_read(argv[2]), .unix_time = protocore_platform_unix_time};
    TlsClient.trust(protocore_tls_client_span());
    if (!TlsClientV.ok)
    {
        https_client_say("https client: the CA certificate does not read\n");
        return 1;
    }
    on_http("/results", HTTP_GET, https_client_page);
    if (begin_http(80, EMBED_NULL) < 0)
    {
        https_client_say("https client: the server did not start\n");
        return 1;
    }
    // The stack claims its address first (RFC 5227), and no connection opens before that.
    embed_u32 address = 0u;
    embed_u32 netmask = 0u;
    embed_u32 gateway = 0u;
    while (!protocore_net_get_addr4(&address, &netmask, &gateway))
    {
        https_client_pass();
    }
    protocore_net_host_on_wait = https_client_wait;
    for (int k = 3; k < argc; k++)
    {
        https_client_get(argv[k]);
    }
    for (;;)
    {
        https_client_pass();
    }
}

#endif // __linux__ || _WIN32
