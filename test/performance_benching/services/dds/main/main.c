// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the DDS / RTPS framing codec (services/iot/dds):
// Rtps.header() and Rtps.submessage() build the 20-octet RTPS message header and the
// submessage TLV (id/flags/octetsToNextHeader, either endianness), and Rtps.parse() validates
// a header and walks a message's submessages via callback - all pure (no sockets, no multicast, no
// heap). Worked example for performance_benching/device/<service>/: a pure protocol codec with no hardware involved
// (contrast with performance_benching/device/ads1115, a peripheral driver where the bus transaction is stubbed). Thus
// every call here exercises the real production code path. The per-submessage payload codecs (CDR,
// discovery SPDP/SEDP, ACKNACK/HEARTBEAT bodies) that layer on top of this framing are out of scope.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/dds -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/iot/dds/dds.h"

static embed_u8 dds_work[16]; // the borrow an entry takes; Rtps never reads it

// Same fixtures as test/test_dds/test_dds.cpp (known-good, spec-conformant).
static const embed_u8 GUID[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
static const embed_u8 VENDOR[2] = {0x01, 0x03};

static volatile embed_u32 g_submessages_seen = 0;
static void count_submessage(embed_u8 id, embed_u8 flags, const embed_u8 *body, embed_word body_len, void *arg)
{
    (void)id;
    (void)flags;
    (void)body;
    (void)body_len;
    (void)arg;
    g_submessages_seen++;
}

void dbench_run(void)
{
    static embed_u8 hdr_out[24];
    static embed_u8 sm_out[16];
    static embed_u8 sm_body[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};

    // A full RTPS message: header + INFO_TS (8B, LE) + DATA (4B, LE) - mirrors test_parse_message.
    static embed_u8 msg[64];
    RtpsV.hdr.guid_prefix = GUID;
    RtpsV.hdr.vendor_id = VENDOR;
    RtpsV.out.buf = msg;
    RtpsV.out.cap = EMBED_SIZEOF(msg);
    Rtps.header(dds_work);
    embed_word msg_len = RtpsV.n;

    embed_u8 ts_body[8] = {0};
    RtpsV.sub.submessage_id = RTPS_SM_INFO_TS;
    RtpsV.sub.flags = RTPS_FLAG_ENDIAN;
    RtpsV.sub.contents = ts_body;
    RtpsV.sub.contents_len = 8;
    RtpsV.out.buf = msg + msg_len;
    RtpsV.out.cap = EMBED_SIZEOF(msg) - msg_len;
    Rtps.submessage(dds_work);
    msg_len += RtpsV.n;

    embed_u8 data_body[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    RtpsV.sub.submessage_id = RTPS_SM_DATA;
    RtpsV.sub.flags = RTPS_FLAG_ENDIAN;
    RtpsV.sub.contents = data_body;
    RtpsV.sub.contents_len = 4;
    RtpsV.out.buf = msg + msg_len;
    RtpsV.out.cap = EMBED_SIZEOF(msg) - msg_len;
    Rtps.submessage(dds_work);
    msg_len += RtpsV.n;

    for (;;)
    {
        DBENCH_BANNER("dds");
        volatile embed_word sink = 0;

        RtpsV.hdr.guid_prefix = GUID;
        RtpsV.hdr.vendor_id = VENDOR;
        RtpsV.out.buf = hdr_out;
        RtpsV.out.cap = EMBED_SIZEOF(hdr_out);
        DBENCH_OP("Rtps.header", 100000, Rtps.header(dds_work); sink += RtpsV.n);

        RtpsV.sub.submessage_id = RTPS_SM_INFO_TS;
        RtpsV.sub.flags = RTPS_FLAG_ENDIAN;
        RtpsV.sub.contents = sm_body;
        RtpsV.sub.contents_len = EMBED_SIZEOF(sm_body);
        RtpsV.out.buf = sm_out;
        RtpsV.out.cap = EMBED_SIZEOF(sm_out);
        DBENCH_OP("Rtps.submessage LE", 100000, Rtps.submessage(dds_work); sink += RtpsV.n);

        RtpsV.sub.submessage_id = RTPS_SM_DATA;
        RtpsV.sub.flags = 0x00;
        DBENCH_OP("Rtps.submessage BE", 100000, Rtps.submessage(dds_work); sink += RtpsV.n);

        RtpsV.msg.msg = msg;
        RtpsV.msg.len = msg_len;
        RtpsV.sink.on_submessage = count_submessage;
        RtpsV.sink.arg = EMBED_NULL;
        DBENCH_BULK("Rtps.parse", 50000, msg_len, Rtps.parse(dds_work); sink += RtpsV.ok ? 1 : 0);

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("dds")
