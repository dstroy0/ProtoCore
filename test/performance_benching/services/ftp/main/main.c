// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the FTP client wire codec (services/file_transfer/ftp): the
// control-command builders (generic verb + PORT + EPRT), the single/multi-line 3-digit reply
// parser, and the PASV / EPSV data-address decoders. Pure (no heap, no stdlib, no sockets) - the
// two sockets (control + data) are entirely the application's. Thus every call here exercises the
// real production code path with no stubbing needed (contrast with performance_benching/device/ads1115, a
// peripheral driver where the bus transaction itself is stubbed). Reply/PASV/EPSV strings below
// are copied verbatim from test/test_ftp/test_ftp.cpp (authentic test.rebex.net server captures).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/ftp -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/file_transfer/ftp/ftp/ftp.h"

static embed_u8 ftp_work[16]; // the borrow an entry takes; Ftp never reads it

void dbench_run(void)
{
    static char cmdbuf[64];
    static char portbuf[64];
    static char eprtbuf[64];
    const embed_u8 ip[4] = {192, 168, 1, 50};

    // Real FEAT reply: many indented continuation lines, terminated by "211 End." (authentic
    // test.rebex.net capture, see test/test_ftp/test_ftp.cpp::test_reply_multiline_feat).
    static const char feat[] = "211-Supported extensions:\r\n"
                               " AUTH TLS;SSL;\r\n"
                               " EPSV\r\n"
                               " EPRT\r\n"
                               " PASV\r\n"
                               " PORT\r\n"
                               " REST STREAM\r\n"
                               " SIZE\r\n"
                               "211 End.\r\n";
    static const char pasv_reply[] = "227 Entering Passive Mode (194,108,117,16,4,6)\r\n";
    static const char epsv_reply[] = "229 Entering Extended Passive Mode (|||1050|)\r\n";

    for (;;)
    {
        DBENCH_BANNER("ftp");
        volatile embed_word sinkz = 0;
        volatile embed_bool sinkb = EMBED_FALSE;
        int code = 0;
        embed_word consumed = 0;
        embed_u8 out_ip[4] = {0, 0, 0, 0};
        embed_u16 out_port = 0;

        DBENCH_OP("Ftp.build_command", 100000, {
            FtpV.build_command_args.buf = cmdbuf;
            FtpV.build_command_args.cap = EMBED_SIZEOF(cmdbuf);
            FtpV.build_command_args.verb = "RETR";
            FtpV.build_command_args.arg = "/programs/O1234.nc";
            Ftp.build_command(ftp_work);
            sinkz += FtpV.n;
        });
        DBENCH_OP("Ftp.build_port", 100000, {
            FtpV.build_port_args.buf = portbuf;
            FtpV.build_port_args.cap = EMBED_SIZEOF(portbuf);
            FtpV.build_port_args.ip = ip;
            FtpV.build_port_args.port = 40000;
            Ftp.build_port(ftp_work);
            sinkz += FtpV.n;
        });
        DBENCH_OP("Ftp.build_eprt", 100000, {
            FtpV.build_eprt_args.buf = eprtbuf;
            FtpV.build_eprt_args.cap = EMBED_SIZEOF(eprtbuf);
            FtpV.build_eprt_args.ip_str = "132.235.1.2";
            FtpV.build_eprt_args.ipv6 = EMBED_FALSE;
            FtpV.build_eprt_args.port = 6275;
            Ftp.build_eprt(ftp_work);
            sinkz += FtpV.n;
        });
        DBENCH_OP("Ftp.parse_reply multiline", 50000, {
            FtpV.parse_reply_args.buf = feat;
            FtpV.parse_reply_args.len = EMBED_SIZEOF(feat) - 1;
            FtpV.parse_reply_args.code = &code;
            FtpV.parse_reply_args.consumed = &consumed;
            Ftp.parse_reply(ftp_work);
            sinkb = FtpV.ok;
        });
        DBENCH_OP("Ftp.parse_pasv", 100000, {
            FtpV.parse_pasv_args.buf = pasv_reply;
            FtpV.parse_pasv_args.len = EMBED_SIZEOF(pasv_reply) - 1;
            FtpV.parse_pasv_args.ip = out_ip;
            FtpV.parse_pasv_args.port = &out_port;
            Ftp.parse_pasv(ftp_work);
            sinkb = FtpV.ok;
        });
        DBENCH_OP("Ftp.parse_epsv", 100000, {
            FtpV.parse_epsv_args.buf = epsv_reply;
            FtpV.parse_epsv_args.len = EMBED_SIZEOF(epsv_reply) - 1;
            FtpV.parse_epsv_args.port = &out_port;
            Ftp.parse_epsv(ftp_work);
            sinkb = FtpV.ok;
        });
        (void)sinkz;
        (void)sinkb;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("ftp")
