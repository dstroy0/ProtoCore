// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the IEC 60870-5-104 codec (SCADA telecontrol over TCP). It covers the APCI I-format
// builder + parser (68 LEN + 4 control octets), and the ASDU header parser (type/COT/common-address). Pure (no socket).
// Thus it links standalone. The device figure comes from the rig /bench op; this host ns/op + MB/s is a relative
// baseline. Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_IEC60870=1 test/performance_benching/services/iec60870/host.c
//   src/services/energy/iec60870/iec60870.c src/memoria_operor/memoria_operor.h.c
//   src/cellularum_laboro/cellularum_laboro.h.c -o /tmp/bi && /tmp/bi
// ```

#define PROTOCORE_ENABLE_IEC60870 1
#include "services/energy/iec60870/iec60870.h"

#include "host_bench.h"

int main(void)
{
    // A spontaneous measured-value ASDU (type 9, one info object at IOA 100) inside a 104 I-frame - a
    // typical outstation report.
    IecAsduHeader ah = {0};
    ah.type_id = IEC_TYPE_M_ME_NA_1;
    ah.count = 1;
    ah.cot = 3; // spontaneous
    ah.common_addr = 1;
    embed_u8 asdu[32];
    embed_word al = protocore_iec_asdu_build_header(asdu, EMBED_SIZEOF(asdu), &ah);
    al += protocore_iec_put_ioa(asdu + al, EMBED_SIZEOF(asdu) - al, 100);
    asdu[al++] = 0x12; // normalized value LSB
    asdu[al++] = 0x34; // normalized value MSB
    asdu[al++] = 0x00; // quality descriptor

    embed_u8 frame[64];
    embed_word frame_len = protocore_iec104_build_i(frame, EMBED_SIZEOF(frame), 0, 0, asdu, al);

    hbench_header();

    // protocore_iec104_build_i: frame an ASDU in an I-format APCI (start + length + Ns/Nr) - the transmit op.
    {
        embed_u8 buf[64];
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(5000000, sink += protocore_iec104_build_i(buf, EMBED_SIZEOF(buf), 0, 0, asdu, al), ns);
        hbench_row("iec60870", "build_i (104 I-frame)", ns, (double)frame_len);
        (void)sink;
    }

    // protocore_iec104_parse: validate the APCI start/length + decode the I/S/U format and slice the ASDU - receive op.
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            10000000,
            {
                Iec104Apci a;
                embed_word used = 0;
                if (protocore_iec104_parse(frame, frame_len, &a, &used))
                {
                    sink += a.asdu_len;
                }
            },
            ns);
        hbench_row("iec60870", "parse (104 APCI)", ns, (double)frame_len);
        (void)sink;
    }

    // protocore_iec_asdu_parse_header: decode the 6-octet ASDU header (type / SQ / count / COT / common address).
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            10000000,
            {
                IecAsduHeader h;
                embed_word used = 0;
                if (protocore_iec_asdu_parse_header(asdu, al, &h, &used))
                {
                    sink += used;
                }
            },
            ns);
        hbench_row("iec60870", "asdu_parse_header", ns, (double)al);
        (void)sink;
    }

    return 0;
}
