// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the OPC UA Binary client codec (services/opcua/opcua_client). It times the
// request builders that a client sends (Hello, OpenSecureChannel, Read). It times the response parsers that a client
// runs too (ReadResponse to Variants, BrowseResponse to references). Each function works on a byte buffer of the
// caller, with no transport. Thus, as with modbus, this is a pure protocol codec with no hardware and no socket. Each
// call here is the real production code path.
//
// The bench makes the response buffers for the parsers once, before the timing loop. The server builders of
// services/opcua (protocore_opcua_build_read_response / _browse_response) make them from the sample data of
// test_opcua_client. The host test makes its replies in the same way. Thus each parse is a deterministic measurement
// with no outside state. Out of scope: protocore_opcua_rx() (the ESP32 TCP data handler) and all socket I/O. The
// transport is the work of the application, and not of this codec.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/opcua_client -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "services/opcua/opcua.h"
#include "services/opcua/opcua_client/opcua_client.h"

// Browse resolver the server-side builder calls to manufacture a realistic BrowseResponse (two
// forward references off the Objects folder) - copied verbatim from test/test_opcua_client.
static embed_i32 srv_browse(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window)
{
    if (ns == 0 && id == 85)
    {
        const char *names[2] = {"Uptime", "Temperature"};
        for (embed_u32 i = 0; i < 2u; i++)
        {
            OpcUaReference *const out = protocore_opcua_browse_entry(window, i);
            if (!out)
            {
                continue;
            }
            out->ref_type_id = OPCUA_REFTYPE_ORGANIZES;
            out->is_forward = EMBED_TRUE;
            out->target_ns = 1;
            out->target_id = i + 1u;
            out->browse_name_ns = 1;
            out->browse_name = names[i];
            out->display_name = names[i];
            out->node_class = OPCUA_NODECLASS_VARIABLE;
            out->type_def_id = OPCUA_TYPEDEF_BASE_DATA_VARIABLE;
        }
        return 2;
    }
    return -1;
}

void dbench_run(void)
{
    OpcUaClient c;
    protocore_opcua_client_init(&c);
    c.token_id = 88; // pretend a SecureChannel is open (the builders stamp it into each MSG)

    // Two nodes to read (ns=1 ids 1,2, the Value attribute) - the request the Read builder frames.
    static const OpcUaReadItem items[2] = {{1, 1, EMBED_TRUE, OPCUA_ATTR_VALUE}, {1, 2, EMBED_TRUE, OPCUA_ATTR_VALUE}};
    static embed_u8 reqbuf[256]; // scratch the builders write into

    // ---- Prepare a wire-accurate ReadResponse for the on_read parser (server builder, once) ----
    static embed_u8 read_resp[256];
    embed_word read_resp_len = 0;
    {
        embed_u8 rq[256];
        embed_word rn = protocore_opcua_client_read(&c, items, 2, rq, EMBED_SIZEOF(rq));
        OpcUaReadRequest rr;
        if (rn > 0 && protocore_opcua_parse_read(rq, rn, &rr))
        {
            OpcUaVariant sv[2];
            embed_u32 ss[2];
            EMBED_CALL(memor.set, MemoriaCfg, .dst = (sv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(sv)));
            sv[0].type = OPCUA_VAR_UINT32;
            sv[0].u32 = 4242;
            ss[0] = OPCUA_STATUS_GOOD;
            sv[1].type = OPCUA_VAR_DOUBLE;
            sv[1].f64 = 2.5;
            ss[1] = OPCUA_STATUS_GOOD;
            read_resp_len = protocore_opcua_build_read_response(&rr, sv, ss, 3, 0, read_resp, EMBED_SIZEOF(read_resp));
        }
    }

    // ---- Prepare a wire-accurate BrowseResponse for the on_browse parser (server builder, once) ----
    static embed_u8 browse_resp[512];
    embed_word browse_resp_len = 0;
    {
        embed_u8 bq[256];
        embed_word bn = protocore_opcua_client_browse(&c, 0, 85, bq, EMBED_SIZEOF(bq));
        OpcUaBrowseRequest br;
        if (bn > 0 && protocore_opcua_parse_browse(bq, bn, &br))
        {
            browse_resp_len = protocore_opcua_build_browse_response(&br, srv_browse, EMBED_NULL, 4, 0, browse_resp,
                                                                    EMBED_SIZEOF(browse_resp));
        }
    }

    for (;;)
    {
        DBENCH_BANNER("opcua_client");
        volatile embed_word sink = 0;
        volatile embed_i32 isink = 0;

        // Request builders (little-endian encode into a caller buffer, then patch the frame size).
        DBENCH_OP("protocore_opcua_client_hello", 20000,
                  sink += protocore_opcua_client_hello("opc.tcp://host:4840", reqbuf, EMBED_SIZEOF(reqbuf)));
        DBENCH_OP("protocore_opcua_client_open", 20000,
                  sink += protocore_opcua_client_open(&c, reqbuf, EMBED_SIZEOF(reqbuf)));
        DBENCH_OP("protocore_opcua_client_read x2", 20000,
                  sink += protocore_opcua_client_read(&c, items, 2, reqbuf, EMBED_SIZEOF(reqbuf)));

        // Response parsers (validate the UACP + MSG envelope, then decode the service body).
        OpcUaVariant cvals[2];
        embed_u32 csts[2];
        DBENCH_OP("protocore_opcua_client_on_read x2", 20000,
                  isink += protocore_opcua_client_on_read(read_resp, read_resp_len, cvals, csts, 2));
        OpcUaClientRef refs[4];
        DBENCH_OP("protocore_opcua_client_on_browse", 20000,
                  isink += protocore_opcua_client_on_browse(browse_resp, browse_resp_len, refs, 4));

        (void)sink;
        (void)isink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("opcua_client")
