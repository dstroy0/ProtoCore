// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Real-network HTTP/3 interop harness (Linux / POSIX). Runs the library's quic_server as an actual
// networked HTTP/3 server over a UDP socket. Thus a third-party client (curl --http3, ngtcp2, quiche)
// can complete a full QUIC + TLS 1.3 + HTTP/3 exchange against the real code. It is NOT firmware and
// NOT a unit test. It drives quic_server through the same host seam the unit tests use
// (quic_server_ingest + the output sink), wired to a real socket. See tools/interop/README.md.
//
// On ESP32 the same quic_server binds UDP through protocore_udp. This harness is the Linux stand-in that
// lets a real client validate the wire without flashing a board.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_server/quic_server.h"
#include "os_error.h"               // os_error: the code of the OS call that failed
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>

#include <sys/socket.h>
#include <unistd.h>

// Monotonic milliseconds for the server's idle clock (quic_server stays platform-agnostic).
static embed_u32 monotonic_ms(void)
{
    // Explicit cast narrows the milliseconds to the 32-bit clock of the server, which wraps by design
    return (embed_u32)(embed_u64)(protocore_platform_monotonic_ns() / 1e6);
}

static int g_sock;

// quic_server hands each outbound datagram here with the peer to reply to; send it on the socket.
static void out_sink(void *, const embed_u8 *dg, embed_word len, const char *ip, embed_u16 port)
{
    struct sockaddr_in d;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&d), .bytes = (EMBED_SIZEOF(d)), .val = (embed_u8)(0));
    d.sin_family = AF_INET;
    d.sin_port = htons(port);
    inet_pton(AF_INET, ip, &d.sin_addr);
    sendto(g_sock, dg, len, 0, (struct sockaddr *)&d, EMBED_SIZEOF(d));
}

// A completed HTTP/3 request: answer 200 (HEAD would need the body suppressed, which the real
// PC path does; this bare harness always sends a body).
static void on_request(void *, embed_u32 cid, embed_u64 sid, const char *method, const char *path,
                       const char *authority, const embed_u8 *, embed_word body_len)
{
    ([&]() -> embed_word {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[h3] ") - 1u), "[h3] "},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" ") - 1u), " "},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" authority=") - 1u), " authority="},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" body=") - 1u), " body="},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VSTR((const char *)(method)), MMGR_VSTR((const char *)(path)),
                                    MMGR_VSTR((const char *)(authority ? authority : "")),
                                    MMGR_VU64((embed_u64)(body_len))};
        return protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, values, 4u);
    }());
    const char *b = "hello from ProtoCore quic_server\n";
    quic_server_respond(cid, sid, 200, "text/plain", (const embed_u8 *)b,
                        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (b), .cap = MMGR_CARCER_MAX));
}

static void rng(embed_u8 *out, embed_word n)
{
    static int fd = -1;
    if (fd < 0)
    {
        fd = open("/dev/urandom", O_RDONLY);
    }
    if (read(fd, out, n) != (ssize_t)n)
    { /* best effort */
    }
}

static embed_word load(const char *path, embed_u8 *buf, embed_word cap)
{
    const intptr_t f = protocore_platform_file_open(path, PROTOCORE_FILE_READ);
    if (f == -1)
    {
        protocore_console_fail(path, os_error());
        protocore_platform_exit(1);
    }
    // The read goes to the end of a file or to the end of the buffer, whichever comes first.
    embed_word n = 0u;
    while (n < cap)
    {
        const embed_i32 got = protocore_platform_file_read(f, buf + n, (embed_u32)(cap - n));
        if (got <= 0)
        {
            break;
        }
        n += (embed_word)got;
    }
    protocore_platform_file_close(f);
    return n;
}

int main(int argc, char **argv)
{
    embed_u16 port = argc > 1 ? (embed_u16)((int)EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = (argv[1]))) : 4433;
    const char *cert_path = argc > 2 ? argv[2] : "cert.der";
    const char *seed_path = argc > 3 ? argv[3] : "seed.bin";

    static embed_u8 cert[4096];
    embed_word clen = load(cert_path, cert, EMBED_SIZEOF(cert));
    embed_u8 seed[32];
    load(seed_path, seed, EMBED_SIZEOF(seed));

    QuicServerConfig cfg;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cfg), .bytes = (EMBED_SIZEOF(cfg)), .val = (embed_u8)(0));
    cfg.cert_der = cert;
    cfg.cert_len = clen;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cfg.ed25519_seed), .src = (seed),
               .bytes = (EMBED_SIZEOF(cfg.ed25519_seed)));
    cfg.rng = rng;

    g_sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .bytes = (EMBED_SIZEOF(a)), .val = (embed_u8)(0));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(port);
    if (bind(g_sock, (struct sockaddr *)&a, EMBED_SIZEOF(a)) < 0)
    {
        protocore_console_fail("bind", os_error());
        return 1;
    }
    // A short receive timeout so the loop polls on a timer even when no datagram arrives - this is
    // what drives loss recovery (the PTO) on schedule, exactly as the ESP32 worker loop does.
    struct timeval rcv = {0, 50000}; // 50 ms
    setsockopt(g_sock, SOL_SOCKET, SO_RCVTIMEO, &rcv, EMBED_SIZEOF(rcv));

    quic_server_set_out_sink(out_sink, EMBED_NULL);
    if (!quic_server_begin(port, &cfg, on_request, EMBED_NULL))
    {
        ([&]() -> embed_word {
            static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u,
                                               (embed_u16)(EMBED_SIZEOF("quic_server_begin failed\n") - 1u),
                                               "quic_server_begin failed\n"},
                                              MMGR_END};
            return protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, nullptr, 0u);
        }());
        return 1;
    }
    ([&]() -> embed_word {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[h3] HTTP/3 listening on UDP ") - 1u),
             "[h3] HTTP/3 listening on UDP "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" (Ed25519 cert ") - 1u), " (Ed25519 cert "},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("B)\n") - 1u), "B)\n"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)(port)), MMGR_VU64((embed_u64)(clen))};
        return protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, values, 2u);
    }());

    embed_u8 buf[2048];
    for (;;)
    {
        struct sockaddr_in src;
        socklen_t sl = EMBED_SIZEOF(src);
        ssize_t n = recvfrom(g_sock, buf, EMBED_SIZEOF(buf), 0, (struct sockaddr *)&src, &sl);
        if (n > 0)
        {
            char ip[16];
            inet_ntop(AF_INET, &src.sin_addr, ip, EMBED_SIZEOF(ip));
            quic_server_ingest(buf, (embed_word)n, ip, ntohs(src.sin_port));
        }
        quic_server_poll(monotonic_ms()); // always poll (drives PTO retransmission on schedule)
    }
}
