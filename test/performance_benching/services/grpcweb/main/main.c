// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the gRPC-Web message framing codec (services/iot/grpcweb):
// the 5-octet length-prefixed message frame builder (GrpcWeb.frame_message), the 0x80
// trailers frame builder (GrpcWeb.frame_trailers -> grpc-status/grpc-message), the frame
// parser (GrpcWeb.parse) and the trailers-body grpc-status extractor
// (GrpcWeb.trailers_status). All pure (no sockets, no heap, no HTTP transport): gRPC-Web
// rides the already-shipped HTTP/1.1 server, but that transport half is out of scope here - only
// the deterministic CPU-side framing/parsing is benched, exactly like performance_benching/device/modbus (a pure
// protocol codec, contrast performance_benching/device/ads1115 where the bus transaction is stubbed). Sample
// bytes are copied straight from test/test_grpcweb/test_grpcweb.cpp (already known-good).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/grpcweb -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/iot/grpcweb/grpcweb.h"

static embed_u8 grpcweb_work[16]; // the borrow an entry takes; GrpcWeb never reads it

/** @brief Frame @p body as a Length-Prefixed-Message into @p out; the octets written. */
static embed_word gw_frame_message(embed_u8 *out, embed_word cap, const embed_u8 *body, embed_word len,
                                   embed_bool compressed)
{
    GrpcWebV.out.buf = out;
    GrpcWebV.out.cap = cap;
    GrpcWebV.msg.body = body;
    GrpcWebV.msg.body_len = len;
    GrpcWebV.msg.compressed = compressed;
    GrpcWeb.frame_message(grpcweb_work);
    return GrpcWebV.n;
}

/** @brief Frame a trailer-section carrying @p status and @p message into @p out; the octets written. */
static embed_word gw_frame_trailers(embed_u8 *out, embed_word cap, embed_i32 status, const char *message)
{
    GrpcWebV.out.buf = out;
    GrpcWebV.out.cap = cap;
    GrpcWebV.trailers.status = status;
    GrpcWebV.trailers.message = message;
    GrpcWeb.frame_trailers(grpcweb_work);
    return GrpcWebV.n;
}

/** @brief Decode the frame at the head of @p data into @p f; whether one was there. */
static embed_bool gw_parse(GrpcWebFrame *f, const embed_u8 *data, embed_word len)
{
    GrpcWebV.in.data = data;
    GrpcWebV.in.len = len;
    GrpcWeb.parse(grpcweb_work);
    *f = GrpcWebV.parsed;
    return GrpcWebV.ok;
}

/** @brief Read "grpc-status" out of the trailer-section at @p data into @p status. */
static embed_bool gw_trailers_status(const embed_u8 *data, embed_word len, embed_i32 *status)
{
    GrpcWebV.in.data = data;
    GrpcWebV.in.len = len;
    GrpcWeb.trailers_status(grpcweb_work);
    *status = GrpcWebV.i32;
    return GrpcWebV.ok;
}

void dbench_run(void)
{
    // A small Protobuf message body (field 1 = 150), straight from test_grpcweb.cpp.
    static const embed_u8 msg[] = {0x08, 0x96, 0x01};
    static embed_u8 framebuf[64];
    static embed_u8 trailerbuf[64];
    // A larger message body (256 B) so the frame builder gets a throughput (MB/s) reading, since
    // framing is a 5-octet prefix write + a memcpy of the body.
    static embed_u8 bigbody[256];
    static embed_u8 bigframe[512];
    for (embed_word i = 0; i < EMBED_SIZEOF(bigbody); i++)
    {
        bigbody[i] = (embed_u8)(i * 31u + 7u);
    }

    // Pre-build one message frame and one trailers frame to feed the parser / status extractor.
    const embed_word msg_frame_len =
        gw_frame_message(framebuf, EMBED_SIZEOF(framebuf), msg, EMBED_SIZEOF(msg), EMBED_FALSE);
    const embed_word trailer_len = gw_frame_trailers(trailerbuf, EMBED_SIZEOF(trailerbuf), 0, "OK");

    // Parse the trailers frame once so the status extractor benches against its real body slice
    // (body points INTO trailerbuf, which is static and lives for the task's lifetime).
    GrpcWebFrame tf;
    gw_parse(&tf, trailerbuf, trailer_len);
    const embed_u8 *trailer_body = tf.body;
    const embed_word trailer_body_len = tf.body_len;

    for (;;)
    {
        DBENCH_BANNER("grpcweb");
        volatile embed_word sinksz = 0;
        volatile int sinki = 0;
        GrpcWebFrame f;
        embed_i32 status = 0;

        DBENCH_OP("GrpcWeb.frame_message", 200000,
                  sinksz += gw_frame_message(framebuf, EMBED_SIZEOF(framebuf), msg, EMBED_SIZEOF(msg), EMBED_FALSE));
        DBENCH_BULK("GrpcWeb.frame_message 256B", 50000, EMBED_SIZEOF(bigbody),
                    sinksz +=
                    gw_frame_message(bigframe, EMBED_SIZEOF(bigframe), bigbody, EMBED_SIZEOF(bigbody), EMBED_FALSE));
        DBENCH_OP("GrpcWeb.frame_trailers", 100000,
                  sinksz += gw_frame_trailers(trailerbuf, EMBED_SIZEOF(trailerbuf), 0, "OK"));
        DBENCH_OP("GrpcWeb.parse", 200000, sinksz += gw_parse(&f, framebuf, msg_frame_len) ? 1u : 0u);
        DBENCH_OP("GrpcWeb.trailers_status", 100000,
                  sinki += gw_trailers_status(trailer_body, trailer_body_len, &status) ? 1 : 0);

        (void)sinksz;
        (void)sinki;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("grpcweb")
