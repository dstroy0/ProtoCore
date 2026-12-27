// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the EtherNet/IP (CIP encapsulation over TCP/44818) codec. It covers the 24-octet
// encapsulation-header builder, and the header parser. The parser validates command/length/session and slices the data,
// and it is the fuzz-target receive op. It also covers the RegisterSession builder (the session handshake). Pure (no
// socket). Thus it links standalone.
//
// The device figure comes from the rig /bench op; this host ns/op + MB/s is a relative baseline. Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_ENIP=1 test/performance_benching/services/enip/host.c
//   src/services/fieldbus/enip/enip.c src/memoria_operor/memoria_operor.h.c src/cellularum_laboro/cellularum_laboro.h.c
//   -o /tmp/be && /tmp/be
// ```

#define PROTOCORE_ENABLE_ENIP 1
#include "services/fieldbus/enip/enip.h"

#include "host_bench.h"

static embed_u8 enip_work[16]; // the borrow an entry takes; Enip never reads it

int main(void)
{
    // A SendRRData frame with an 8-octet CIP message (a typical unconnected explicit request).
    const embed_u8 cip[8] = {0x54, 0x03, 0x20, 0x02, 0x24, 0x01, 0x00, 0x00};
    EipHeader h = {0};
    h.command = EIP_CMD_SEND_RR_DATA;
    h.length = EMBED_SIZEOF(cip);
    h.session_handle = 0x01020304;
    h.status = EIP_STATUS_SUCCESS;
    h.options = 0;
    embed_u8 frame[64];
    EnipV.build_args.buf = frame;
    EnipV.build_args.cap = EMBED_SIZEOF(frame);
    EnipV.build_args.h = &h;
    EnipV.build_args.data = cip;
    EnipV.build_args.data_len = EMBED_SIZEOF(cip);
    Enip.build(enip_work);
    embed_word frame_len = EnipV.n;

    embed_u8 rs[64];
    const embed_u8 ctx[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    EnipV.build_register_session_args.buf = rs;
    EnipV.build_register_session_args.cap = EMBED_SIZEOF(rs);
    EnipV.build_register_session_args.sender_context = ctx;
    Enip.build_register_session(enip_work);
    embed_word rs_len = EnipV.n;

    hbench_header();

    // Enip.build: lay down the 24-octet encapsulation header + command data (the transmit op).
    {
        embed_u8 buf[64];
        volatile embed_word sink = 0;
        double ns = 0.0;
        EnipV.build_args.buf = buf;
        EnipV.build_args.cap = EMBED_SIZEOF(buf);
        EnipV.build_args.h = &h;
        EnipV.build_args.data = cip;
        EnipV.build_args.data_len = EMBED_SIZEOF(cip);
        Enip.build(enip_work);
        HBENCH_NS(5000000, sink += EnipV.n, ns);
        hbench_row("enip", "Enip.build (encap)", ns, (double)frame_len);
        (void)sink;
    }

    // Enip.parse: validate the encapsulation header (command/length/status) + slice the command data (receive op). The
    // fuzz attack targets this parser. A length lie must not over-read past the 24-octet header.
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            10000000,
            {
                EipHeader out;
                const embed_u8 *data = EMBED_NULL;
                embed_word dlen = 0;
                EnipV.parse_args.buf = frame;
                EnipV.parse_args.len = frame_len;
                EnipV.parse_args.out = &out;
                EnipV.parse_args.data = &data;
                EnipV.parse_args.data_len = &dlen;
                Enip.parse(enip_work);
                if (EnipV.ok)
                {
                    sink += dlen + out.command;
                }
            },
            ns);
        hbench_row("enip", "Enip.parse (encap)", ns, (double)frame_len);
        (void)sink;
    }

    // Enip.build_register_session: the session-open handshake frame (fixed 28 octets).
    {
        embed_u8 buf[64];
        volatile embed_word sink = 0;
        double ns = 0.0;
        EnipV.build_register_session_args.buf = buf;
        EnipV.build_register_session_args.cap = EMBED_SIZEOF(buf);
        EnipV.build_register_session_args.sender_context = ctx;
        Enip.build_register_session(enip_work);
        HBENCH_NS(5000000, sink += EnipV.n, ns);
        hbench_row("enip", "register_session (build)", ns, (double)rs_len);
        (void)sink;
    }

    return 0;
}
