// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the FTP client wire codec (RFC 959 + RFC 2428). It covers protocore_ftp_build_command,
// where the device emits a control command. It covers protocore_ftp_parse_reply, which decodes the possibly-multiline
// 3-digit reply and is the untrusted-input hot op. It also covers protocore_ftp_parse_pasv, which decodes the 227
// passive-mode data address. All pure (no sockets, no heap). Thus they link standalone.
//
// The device number comes from the rig /bench endpoint; this host ns/op + MB/s is a relative baseline. Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_FTP=1 test/performance_benching/services/ftp/host.c
//   src/services/file_transfer/ftp/ftp.c src/memoria_operor/memoria_operor.h.c
//   src/cellularum_laboro/cellularum_laboro.h.c -o /tmp/bf && /tmp/bf
// ```

#define PROTOCORE_ENABLE_FTP 1
#include "services/file_transfer/ftp/ftp/ftp.h"

#include "host_bench.h"

static embed_u8 ftp_work[16]; // the borrow an entry takes; Ftp never reads it

int main(void)
{
    // A multiline FEAT reply (RFC 959 4.2): 211- head, continuation lines, 211<SP>End terminator.
    const char feat[] = "211-Features:\r\n PASV\r\n SIZE\r\n MDTM\r\n211 End\r\n";
    const embed_word featlen = EMBED_SIZEOF(feat) - 1;

    // A 227 passive-mode reply with the (h1,h2,h3,h4,p1,p2) data address.
    const char pasv[] = "227 Entering Passive Mode (192,168,1,223,201,54).\r\n";
    const embed_word pasvlen = EMBED_SIZEOF(pasv) - 1;

    char cmd[128];
    FtpV.build_command_args.buf = cmd;
    FtpV.build_command_args.cap = EMBED_SIZEOF(cmd);
    FtpV.build_command_args.verb = "STOR";
    FtpV.build_command_args.arg = "protocore_rig.txt";
    Ftp.build_command(ftp_work);
    embed_word clen = FtpV.n;

    hbench_header();

    // build a STOR command line.
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        FtpV.build_command_args.buf = cmd;
        FtpV.build_command_args.cap = EMBED_SIZEOF(cmd);
        FtpV.build_command_args.verb = "STOR";
        FtpV.build_command_args.arg = "protocore_rig.txt";
        Ftp.build_command(ftp_work);
        HBENCH_NS(2000000, sink += FtpV.n, ns);
        hbench_row("ftp", "build STOR command", ns, (double)clen);
        (void)sink;
    }
    // parse a multiline reply (scan to the NNN<SP> terminator - the per-reply hot op).
    {
        volatile int sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            2000000,
            {
                int code = 0;
                embed_word used = 0;
                FtpV.parse_reply_args.buf = feat;
                FtpV.parse_reply_args.len = featlen;
                FtpV.parse_reply_args.code = &code;
                FtpV.parse_reply_args.consumed = &used;
                Ftp.parse_reply(ftp_work);
                sink += FtpV.ok ? code : 0;
            },
            ns);
        hbench_row("ftp", "parse multiline reply", ns, (double)featlen);
        (void)sink;
    }
    // parse the 227 passive-mode data address tuple.
    {
        volatile int sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            2000000,
            {
                embed_u8 ip[4];
                embed_u16 port = 0;
                FtpV.parse_pasv_args.buf = pasv;
                FtpV.parse_pasv_args.len = pasvlen;
                FtpV.parse_pasv_args.ip = ip;
                FtpV.parse_pasv_args.port = &port;
                Ftp.parse_pasv(ftp_work);
                sink += FtpV.ok ? port : 0;
            },
            ns);
        hbench_row("ftp", "parse 227 PASV address", ns, (double)pasvlen);
        (void)sink;
    }

    return 0;
}
