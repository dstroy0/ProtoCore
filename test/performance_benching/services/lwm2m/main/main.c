// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the OMA LwM2M TLV codec (services/iot/lwm2m): the zero-heap
// writer (raw + int/bool/string/float value helpers, 8-/16-bit ids, inline/8-/16-/24-bit lengths),
// the cursor reader (pc_lwm2m_tlv_read), and integer value decoding (pc_lwm2m_tlv_value_int).
// This is a pure `application/vnd.oma.lwm2m+tlv` byte codec. Thus - like performance_benching/device/modbus - every
// call here exercises the real production code path. Deliberately out of scope: the CoAP/DTLS
// transport that would actually carry these TLVs over the wire. This rig has no network attached
// and the codec itself never touches a socket, heap, or peripheral.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/lwm2m -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/iot/lwm2m/lwm2m_tlv/lwm2m_tlv.h"

// Build a small, realistic LwM2M Device-object (Object 3) instance payload: a resource integer
// (shortest-octet encode), a UTF-8 manufacturer string, a boolean, and an 8-octet IEEE-754 float -
// exercising every value-helper path of the writer. Returns bytes emitted (0 on overflow).
static embed_word lwm2m_encode_instance(embed_u8 *buf, embed_word cap)
{
    embed_u8 *const work = protocore_lwm2m_tlv_span();
    Lwm2mTlvV.sink.buf = buf;
    Lwm2mTlvV.sink.cap = cap;
    Lwm2mTlv.open(work);
    Lwm2mTlvV.hdr.id_type = LWM2M_TLV_RESOURCE_WITH_VALUE;
    Lwm2mTlvV.hdr.id = 0;
    Lwm2mTlvV.val.integer_value = 12345;
    Lwm2mTlv.write_integer(work);
    Lwm2mTlvV.hdr.id = 1;
    Lwm2mTlvV.val.string_value = "Open Mobile Alliance";
    Lwm2mTlv.write_string(work);
    Lwm2mTlvV.hdr.id = 2;
    Lwm2mTlvV.val.boolean_value = EMBED_TRUE;
    Lwm2mTlv.write_boolean(work);
    Lwm2mTlvV.hdr.id = 3;
    Lwm2mTlvV.val.float_value = 3.14159265358979;
    Lwm2mTlv.write_float(work);
    Lwm2mTlv.finish(work);
    return Lwm2mTlvV.n;
}

// One integer resource of 4 octets, from the open to the write.
static embed_bool lwm2m_write_one_int(embed_u8 *buf, embed_word cap)
{
    embed_u8 *const work = protocore_lwm2m_tlv_span();
    Lwm2mTlvV.sink.buf = buf;
    Lwm2mTlvV.sink.cap = cap;
    Lwm2mTlv.open(work);
    Lwm2mTlvV.hdr.id_type = LWM2M_TLV_RESOURCE_WITH_VALUE;
    Lwm2mTlvV.hdr.id = 3;
    Lwm2mTlvV.val.integer_value = -2000000000LL;
    Lwm2mTlv.write_integer(work);
    return Lwm2mTlvV.ok;
}

// Reads each TLV of the payload, and gives their count.
static embed_word lwm2m_decode_all(const embed_u8 *buf, embed_word len)
{
    embed_u8 *const work = protocore_lwm2m_tlv_span();
    embed_word count = 0;
    Lwm2mTlvV.source.buf = buf;
    Lwm2mTlvV.source.len = len;
    Lwm2mTlv.parse(work);
    Lwm2mTlv.next(work);
    while (Lwm2mTlvV.ok)
    {
        count++;
        Lwm2mTlv.next(work);
    }
    return count;
}

void dbench_run(void)
{
    static embed_u8 buf[256];
    // The read needs an instance, and this one is of the form of the standard.
    const embed_word encoded_len = lwm2m_encode_instance(buf, EMBED_SIZEOF(buf));

    // An integer value of 4 octets: 0x12345678, big-endian.
    static const embed_u8 int_val[4] = {0x12, 0x34, 0x56, 0x78};

    for (;;)
    {
        DBENCH_BANNER("lwm2m");
        volatile embed_word sink = 0;
        volatile embed_i64 isink = 0;

        DBENCH_OP("Lwm2mTlv instance", 50000, sink += lwm2m_encode_instance(buf, EMBED_SIZEOF(buf)));
        DBENCH_BULK("Lwm2mTlv.next (each TLV)", 50000, encoded_len, sink += lwm2m_decode_all(buf, encoded_len));
        Lwm2mTlvV.val.opaque = int_val;
        Lwm2mTlvV.val.len = EMBED_SIZEOF(int_val);
        DBENCH_OP("Lwm2mTlv.value_integer", 200000,
                  (Lwm2mTlv.value_integer(protocore_lwm2m_tlv_span()), isink += Lwm2mTlvV.val.integer_value));
        DBENCH_OP("Lwm2mTlv.write_integer", 200000, sink += lwm2m_write_one_int(buf, EMBED_SIZEOF(buf)));
        lwm2m_encode_instance(buf, EMBED_SIZEOF(buf));

        (void)sink;
        (void)isink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("lwm2m")
