// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Protocol Buffers wire codec (services/iot/protobuf): the
// zero-heap streaming writer (varint / ZigZag / fixed32 / fixed64 / length-delimited) encoding a
// mixed 5-field message into a caller buffer, and the cursor reader parsing that message back out -
// both pure (no heap, no sockets). Thus every call here exercises the real production code path. Like
// performance_benching/device/modbus, this is a pure protocol codec: there is no transport or peripheral to stub,
// the whole point of the service is deterministic in-buffer encode/decode. The gRPC framing (Protobuf
// over HTTP/2) is a separate roadmap item and is deliberately out of scope here.
//
// The sample message and its literal wire bytes are lifted straight from
// test/test_protobuf/test_protobuf.cpp (test_round_trip_reader / test_varint_and_overflow). Thus the
// data being encoded/decoded is already known-good and spec-conformant.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/protobuf -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/iot/protobuf/protobuf.h"

// The encoder and decoder rows this bench seats.
#define PB_WRITER_SLOT 0
#define PB_READER_SLOT 0

// Build the spec-vector 5-field message (uint64 / string / fixed32 / double / sint64) into `buf`;
// returns the encoded byte count (0 on overflow). Mirrors test_round_trip_reader.
static embed_word pb_encode_sample(embed_u8 *buf, embed_word cap)
{
    ProtobufV.slot = PB_WRITER_SLOT;
    ProtobufV.writer.buf = buf;
    ProtobufV.writer.cap = cap;
    Protobuf.writer_open(protocore_protobuf_span());

    ProtobufV.tag.field_number = 1;
    ProtobufV.value.u64 = 150;
    Protobuf.write_uint64(protocore_protobuf_span());

    ProtobufV.tag.field_number = 2;
    ProtobufV.value.text = "hi";
    Protobuf.write_string(protocore_protobuf_span());

    ProtobufV.tag.field_number = 3;
    ProtobufV.value.u32 = 0x01020304;
    Protobuf.write_fixed32(protocore_protobuf_span());

    ProtobufV.tag.field_number = 4;
    ProtobufV.value.f64 = 2.5;
    Protobuf.write_double(protocore_protobuf_span());

    ProtobufV.tag.field_number = 5;
    ProtobufV.value.i64 = -1234567;
    Protobuf.write_sint64(protocore_protobuf_span());

    Protobuf.writer_finish(protocore_protobuf_span());
    return ProtobufV.n;
}

// Cursor-read every field in `buf`; returns the field count (the reader stops at end-of-buffer).
static embed_word pb_decode_all(const embed_u8 *buf, embed_word len)
{
    ProtobufV.slot = PB_READER_SLOT;
    ProtobufV.source.buf = buf;
    ProtobufV.source.len = len;
    ProtobufV.source.pos = 0;
    Protobuf.reader_open(protocore_protobuf_span());

    embed_word count = 0;
    for (;;)
    {
        Protobuf.read_record(protocore_protobuf_span());
        if (!ProtobufV.ok)
        {
            return count;
        }
        count++;
    }
}

// Encode a single raw varint into `buf`; returns the byte count.
static embed_word pb_write_one_varint(embed_u8 *buf, embed_word cap, embed_u64 v)
{
    ProtobufV.slot = PB_WRITER_SLOT;
    ProtobufV.writer.buf = buf;
    ProtobufV.writer.cap = cap;
    Protobuf.writer_open(protocore_protobuf_span());
    ProtobufV.value.u64 = v;
    Protobuf.write_varint(protocore_protobuf_span());
    Protobuf.writer_finish(protocore_protobuf_span());
    return ProtobufV.n;
}

// Decode a single raw varint from `buf`; returns its value (0 on malformed).
static embed_u64 pb_read_one_varint(const embed_u8 *buf, embed_word len)
{
    ProtobufV.slot = PB_READER_SLOT;
    ProtobufV.source.buf = buf;
    ProtobufV.source.len = len;
    ProtobufV.source.pos = 0;
    Protobuf.reader_open(protocore_protobuf_span());
    Protobuf.read_varint(protocore_protobuf_span());
    return ProtobufV.u64;
}

// The sint64 the ZigZag varint `v` stands for.
static embed_i64 pb_zigzag64(embed_u64 v)
{
    ProtobufV.value.u64 = v;
    Protobuf.zigzag64(protocore_protobuf_span());
    return ProtobufV.i64;
}

void dbench_run(void)
{
    static embed_u8 enc[64]; // 5-field message encodes to ~25 bytes
    static embed_u8 vbuf[16];
    // 300 -> 0xAC 0x02 (test_varint_and_overflow), a known-good 2-byte varint on the wire.
    static const embed_u8 varint300[] = {0xAC, 0x02};

    // Warm build once so DBENCH_BULK can report ns/byte + MB/s against the real encoded length.
    const embed_word enc_len = pb_encode_sample(enc, EMBED_SIZEOF(enc));

    for (;;)
    {
        DBENCH_BANNER("protobuf");
        volatile embed_u64 sink = 0;

        // Encode the whole 5-field message (writer: tag + varint + ZigZag + fixed32 + fixed64 + LEN).
        DBENCH_BULK("Protobuf encode 5-field msg", 50000, enc_len, sink += pb_encode_sample(enc, EMBED_SIZEOF(enc)));
        // Cursor-parse the whole message back out (reader).
        DBENCH_BULK("Protobuf.read_record 5-field msg", 50000, enc_len, sink += pb_decode_all(enc, enc_len));
        // Cheap primitives on their own.
        DBENCH_OP("Protobuf.write_varint", 200000, sink += pb_write_one_varint(vbuf, EMBED_SIZEOF(vbuf), 300));
        DBENCH_OP("Protobuf.read_varint", 200000, sink += pb_read_one_varint(varint300, EMBED_SIZEOF(varint300)));
        DBENCH_OP("Protobuf.zigzag64", 200000, sink += (embed_u64)pb_zigzag64((embed_u64)sink | 1));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("protobuf")
