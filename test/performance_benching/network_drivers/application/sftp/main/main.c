// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the SFTP v3 wire codec (network_drivers/application/sftp): the zero-heap reader
// (u32 / string) and writer (u32 / string / finish) used to parse SSH_FXP requests and build
// responses. Pure; the SSH channel is elsewhere.
//
// Build/flash:  idf.py -C test/performance_benching/sftp -t upload --upload-port COM7
#include "device_bench.h"
#include "network_drivers/application/sftp/sftp/sftp.h"

static embed_u8 sftp_work[16]; // the borrow an entry takes; Sftp never reads it

void dbench_run(void)
{
    // A representative PROTOCORE_SSH_FXP_OPEN-ish payload: id(u32) + filename(string) + pflags(u32).
    static const embed_u8 payload[] = {0x00, 0x00, 0x00, 0x2A, // id = 42
                                       0x00, 0x00, 0x00, 0x08, // string len = 8
                                       '/',  'l',  'o',  'g',  '.', 't', 'x', 't', 0x00, 0x00, 0x00, 0x01}; // pflags

    for (;;)
    {
        DBENCH_BANNER("sftp");
        volatile embed_word sink = 0;
        DBENCH_OP("protocore_sftp reader (u32+string+u32)", 200000, {
            SftpReader r;
            SftpV.rd_init_args.r = &r;
            SftpV.rd_init_args.payload = payload;
            SftpV.rd_init_args.len = EMBED_SIZEOF(payload);
            Sftp.rd_init(sftp_work);
            SftpV.rd_u32_args.r = &r;
            Sftp.rd_u32(sftp_work);
            embed_u32 id = SftpV.u32;
            const embed_u8 *nm;
            embed_u32 nl;
            SftpV.rd_string_args.r = &r;
            SftpV.rd_string_args.out = &nm;
            SftpV.rd_string_args.out_len = &nl;
            Sftp.rd_string(sftp_work);
            sink += id + nl;
        });
        static embed_u8 out[64];
        DBENCH_OP("protocore_sftp writer (u32+string+finish)", 200000, {
            SftpWriter w;
            SftpV.wr_init_args.w = &w;
            SftpV.wr_init_args.out = out;
            SftpV.wr_init_args.cap = EMBED_SIZEOF(out);
            Sftp.wr_init(sftp_work);
            SftpV.wr_u32_args.w = &w;
            SftpV.wr_u32_args.v = 42;
            Sftp.wr_u32(sftp_work);
            SftpV.wr_string_args.w = &w;
            SftpV.wr_string_args.s = "/log.txt";
            SftpV.wr_string_args.n = 8;
            Sftp.wr_string(sftp_work);
            SftpV.wr_finish_args.w = &w;
            Sftp.wr_finish(sftp_work);
            sink += SftpV.n;
        });
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("sftp")
