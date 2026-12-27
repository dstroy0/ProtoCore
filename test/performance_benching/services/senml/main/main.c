// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the SenML codec (services/iot/senml): building a SenML-JSON pack
// and a SenML-CBOR pack from a record array. Pure; no transport.
//
// Build/flash:  idf.py -C test/performance_benching/senml -t upload --upload-port COM7
#include "device_bench.h"
#include "network_drivers/presentation/codec/cbor/cbor.h"
#include "services/iot/senml/senml.h"

static embed_u8 senml_work[16]; // the borrow an entry takes; Senml never reads it

/** @brief Encode @p n Records as application/senml+json into @p out; the octets written. */
static embed_word senml_json(char *out, embed_word cap, const SenmlRecord *recs, embed_word n)
{
    SenmlV.pack.records = recs;
    SenmlV.pack.count = n;
    SenmlV.json.buf = out;
    SenmlV.json.cap = cap;
    Senml.json_build(senml_work);
    return SenmlV.n;
}

/** @brief Encode @p n Records through the CBOR codec into @p out; the octets written. */
static embed_word senml_cbor(embed_u8 *out, embed_word cap, const SenmlRecord *recs, embed_word n)
{
    SenmlV.pack.records = recs;
    SenmlV.pack.count = n;
    SenmlV.binary.codec = &Cbor;
    SenmlV.binary.buf = out;
    SenmlV.binary.cap = cap;
    Senml.binary_build(senml_work);
    return SenmlV.n;
}

void dbench_run(void)
{
    static const SenmlRecord recs[3] = {
        {"urn:dev:ow:10e2073a01080063:", EMBED_TRUE, 1720700000.0, "temp", "Cel", SENML_VALUE_NUMBER, 21.4, EMBED_NULL,
         EMBED_FALSE, EMBED_FALSE, 0},
        {EMBED_NULL, EMBED_FALSE, 0, "humidity", "%RH", SENML_VALUE_NUMBER, 48.0, EMBED_NULL, EMBED_FALSE, EMBED_TRUE,
         10.0},
        {EMBED_NULL, EMBED_FALSE, 0, "status", EMBED_NULL, SENML_VALUE_STRING, 0, "ok", EMBED_FALSE, EMBED_FALSE, 0},
    };

    for (;;)
    {
        DBENCH_BANNER("senml");
        volatile embed_word sink = 0;
        static char jbuf[512];
        static embed_u8 cbuf[512];
        DBENCH_OP("Senml.json_build (3 recs)", 200000, sink += senml_json(jbuf, EMBED_SIZEOF(jbuf), recs, 3));
        DBENCH_OP("Senml.binary_build CBOR (3 recs)", 200000, sink += senml_cbor(cbuf, EMBED_SIZEOF(cbuf), recs, 3));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("senml")
