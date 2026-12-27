// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// DTLS 1.3 real-peer interop harness: a tiny UDP server that wraps the library's transport-neutral
// protocore_dtls_conn state machine. So it can be driven by a reference DTLS 1.3 client (wolfSSL). It is a
// Linux test driver, NOT part of the library. See README.md for the wolfSSL build + run steps.
//
//   usage: protocore_dtls_interop_server <udp-port> <cert.der> <ed25519-seed-32.bin>
//
// It completes the DTLS 1.3 handshake against the peer, then decrypts inbound application records
// (epoch 3) and echoes them back, printing "INTEROP OK" once a full round trip happened.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_conn/dtls_conn.h"
#include "network_drivers/presentation/security/dtls/dtls_record/dtls_record.h"
#include "os_error.h"               // os_error: the code of the OS call that failed
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

static embed_u8 dtls_server_work[16]; // the borrow an entry takes; DtlsServer never reads it

static embed_word read_file(const char *path, embed_u8 *buf, embed_word cap)
{
    const intptr_t f = protocore_platform_file_open(path, PROTOCORE_FILE_READ);
    if (f == -1)
    {
        ([&]() -> embed_word {
            static const mmgr_field spec[] = {
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("cannot open ") - 1u), "cannot open "},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                MMGR_END};
            const mmgr_fval values[] = {MMGR_VSTR((const char *)(path))};
            return protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, values, 1u);
        }());
        protocore_platform_exit(2);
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

static void rand_bytes(embed_u8 *p, embed_word n)
{
    const intptr_t f = protocore_platform_file_open("/dev/urandom", PROTOCORE_FILE_READ);
    if (f == -1 || protocore_platform_file_read(f, p, (embed_u32)n) != (embed_i32)n)
    {
        protocore_platform_exit(2);
    }
    protocore_platform_file_close(f);
}

int main(int argc, char **argv)
{
    if (argc < 4)
    {
        ([&]() -> embed_word {
            static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("usage: ") - 1u), "usage: "},
                                              MMGR_STR,
                                              {MMGR_FK_LIT, 0u,
                                               (embed_u16)(EMBED_SIZEOF(" <port> <cert.der> <seed32.bin>\n") - 1u),
                                               " <port> <cert.der> <seed32.bin>\n"},
                                              MMGR_END};
            const mmgr_fval values[] = {MMGR_VSTR((const char *)(argv[0]))};
            return protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, values, 1u);
        }());
        return 2;
    }
    embed_u16 port = (embed_u16)((int)EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = (argv[1])));
    static embed_u8 cert[4096];
    embed_word cert_len = read_file(argv[2], cert, EMBED_SIZEOF(cert));
    embed_u8 seed[32];
    read_file(argv[3], seed, 32);
    embed_u8 eph[32], srand[32]; // fresh per connection, from the CSPRNG
    rand_bytes(eph, 32);
    rand_bytes(srand, 32);

    static const embed_u8 cookie_key[32] = {0}; // fixed HRR cookie secret is fine for a one-shot test peer
    DtlsServerConfig cfg;
    cfg.cert_der = cert;
    cfg.cert_len = cert_len;
    cfg.ed25519_seed = seed;
    cfg.ephemeral_priv = eph;
    cfg.server_random = srand;
    cfg.cookie_key = cookie_key;
    DtlsConn conn;
    embed_bool inited =
        EMBED_FALSE; // the HRR cookie binds the peer address. Thus init once the first datagram reveals it

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, EMBED_SIZEOF(one)); // don't wedge on a just-exited prior run
    sockaddr_in a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = INADDR_ANY;
    a.sin_port = htons(port);
    if (bind(fd, (sockaddr *)&a, EMBED_SIZEOF(a)) < 0)
    {
        protocore_console_fail("bind", os_error());
        return 2;
    }
    ([&]() -> embed_word {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("listening udp/") - 1u), "listening udp/"},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" cert_len=") - 1u), " cert_len="},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VU64((embed_u64)(port)), MMGR_VU64((embed_u64)(cert_len))};
        return protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, values, 2u);
    }());

    embed_u8 dgram[8192], out[8192];
    int pre_flights =
        0; // server flights sent before establishment; >= 2 means a HelloRetryRequest preceded ServerHello
    sockaddr_in peer;
    socklen_t plen;
    for (;;)
    {
        plen = EMBED_SIZEOF(peer);
        ssize_t n = recvfrom(fd, dgram, EMBED_SIZEOF(dgram), 0, (sockaddr *)&peer, &plen);
        if (n <= 0)
        {
            continue;
        }
        if (!inited)
        {
            // Bind the HRR cookie to this peer's IPv4 address + port.
            embed_u8 paddr[6];
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (paddr), .src = (&peer.sin_addr.s_addr), .bytes = (4));
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (paddr + 4), .src = (&peer.sin_port), .bytes = (2));
            DtlsServerV.init_args.c = &conn;
            DtlsServerV.init_args.cfg = &cfg;
            DtlsServerV.init_args.peer_addr = paddr;
            DtlsServerV.init_args.peer_addr_len = EMBED_SIZEOF(paddr);
            DtlsServer.init(dtls_server_work);
            inited = EMBED_TRUE;
        }
        DtlsServerV.established_args.c = &conn;
        DtlsServer.established(dtls_server_work);
        if (!DtlsServerV.ok)
        {
            DtlsServerV.process_args.c = &conn;
            DtlsServerV.process_args.dgram = dgram;
            DtlsServerV.process_args.len = (embed_word)n;
            DtlsServerV.process_args.out = out;
            DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
            DtlsServer.process(dtls_server_work);
            int r = DtlsServerV.n;
            if (r < 0)
            {
                DtlsServerV.alert_args.c = &conn;
                DtlsServer.alert(dtls_server_work);
                ([&]() -> embed_word {
                    static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u,
                                                       (embed_u16)(EMBED_SIZEOF("HANDSHAKE FAIL alert=") - 1u),
                                                       "HANDSHAKE FAIL alert="},
                                                      MMGR_U64,
                                                      {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"},
                                                      MMGR_END};
                    const mmgr_fval values[] = {MMGR_VU64((embed_u64)(DtlsServerV.value))};
                    return protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, values, 1u);
                }());
                return 1;
            }
            if (r > 0)
            {
                sendto(fd, out, (embed_word)r, 0, (sockaddr *)&peer, plen);
            }
            DtlsServerV.established_args.c = &conn;
            DtlsServer.established(dtls_server_work);
            if (DtlsServerV.ok)
            {
                embed_u8 cid[PROTOCORE_DTLS_CID_MAX];
                DtlsServerV.local_cid_args.c = &conn;
                DtlsServerV.local_cid_args.out = cid;
                DtlsServer.local_cid(dtls_server_work);
                embed_word cidlen = DtlsServerV.n;
                ([&]() -> embed_word {
                    static const mmgr_field spec[] = {
                        {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("HANDSHAKE OK") - 1u), "HANDSHAKE OK"},
                        MMGR_STR,
                        MMGR_STR,
                        MMGR_END};
                    const mmgr_fval values[] = {
                        MMGR_VSTR((const char *)(pre_flights >= 2 ? " (via HelloRetryRequest)" : "")),
                        MMGR_VSTR((const char *)(cidlen ? " (with connection ID, " : "\n"))};
                    return protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, values, 2u);
                }());
                if (cidlen)
                {
                    ([&]() -> embed_word {
                        static const mmgr_field spec[] = {
                            MMGR_U64,
                            {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" bytes)\n") - 1u), " bytes)\n"},
                            MMGR_END};
                        const mmgr_fval values[] = {MMGR_VU64((embed_u64)(cidlen))};
                        return protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, values, 1u);
                    }());
                }
            }
            else if (r > 0)
            {
                pre_flights++;
            }
        }
        else
        {
            // epoch-3 application data: decrypt and echo back, exercising the same seal/open helpers a
            // CoAP-over-DTLS front-end uses (DtlsServer.open_app / DtlsServer.seal_app - a shared epoch-3
            // send sequence. Thus the echo never collides with the handshake-completion ACK).
            embed_u8 inner[8192];
            embed_word plen_in = 0;
            DtlsServerV.open_app_args.c = &conn;
            DtlsServerV.open_app_args.rec = dgram;
            DtlsServerV.open_app_args.rec_len = (embed_word)n;
            DtlsServerV.open_app_args.out = inner;
            DtlsServerV.open_app_args.out_cap = EMBED_SIZEOF(inner);
            DtlsServerV.open_app_args.out_len = &plen_in;
            DtlsServer.open_app(dtls_server_work);
            if (DtlsServerV.ok)
            {
                // The text has a length and no terminator. Thus it goes out as a counted run.
                char line[PROTOCORE_CONSOLE_LINE_MAX];
                embed_word at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line),
                                           .text = "APPDATA RX ");
                at = EMBED_CALL(verba_numerus.u64, VerbaNumerusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at,
                                .val = plen_in);
                at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at,
                                .text = " bytes: ");
                const embed_word room = EMBED_SIZEOF(line) - 2u - at; // the newline and the terminator stay free
                at = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at,
                                .text = (const char *)inner, .text_len = plen_in < room ? plen_in : room);
                at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = line, .cap = EMBED_SIZEOF(line), .at = at,
                                .text = "\n");
                protocore_console_write(PROTOCORE_CONSOLE_ERR, line, at);
                embed_u8 rec[8192];
                DtlsServerV.seal_app_args.c = &conn;
                DtlsServerV.seal_app_args.data = inner;
                DtlsServerV.seal_app_args.len = plen_in;
                DtlsServerV.seal_app_args.out = rec;
                DtlsServerV.seal_app_args.out_cap = EMBED_SIZEOF(rec);
                DtlsServer.seal_app(dtls_server_work);
                embed_word rn = DtlsServerV.n;
                if (rn)
                {
                    sendto(fd, rec, rn, 0, (sockaddr *)&peer, plen);
                }
                ([&]() -> embed_word {
                    static const mmgr_field spec[] = {
                        {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("APPDATA echoed ") - 1u), "APPDATA echoed "},
                        MMGR_U64,
                        {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" bytes; INTEROP OK\n") - 1u),
                         " bytes; INTEROP OK\n"},
                        MMGR_END};
                    const mmgr_fval values[] = {MMGR_VU64((embed_u64)(plen_in))};
                    return protocore_console_put(PROTOCORE_CONSOLE_ERR, spec, values, 1u);
                }());
            }
        }
    }
}
