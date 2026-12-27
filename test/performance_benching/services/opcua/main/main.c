// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the OPC UA Binary server codec (services/fieldbus/opcua): the pure,
// heap-free, stdlib-free UACP framing + built-in-type codec + service builders that OPC UA Part 6
// defines. Benched here are the six hottest pure paths a PROTO_OPCUA connection drives:
//   - protocore_opcua_parse_hello   : parse a client `HEL` (UACP header + the five negotiated sizes),
//   - protocore_opcua_build_ack     : negotiate buffer sizes down to PROTOCORE_OPCUA_BUF and emit the `ACK`,
//   - protocore_opcua_parse_open    : parse an `OPN` OpenSecureChannelRequest (SecurityPolicy None),
//   - protocore_opcua_build_open_response : build the OpenSecureChannelResponse (channel id + token),
//   - protocore_opcua_parse_read    : parse a `MSG` ReadRequest (envelope + NodesToRead),
//   - protocore_opcua_build_read_response : encode one Variant/DataValue per read node.
// Every call exercises the real production code path (contrast with performance_benching/device/ads1115, a
// peripheral driver where the bus transaction is stubbed). The input messages are assembled once at
// task start with the same UaWriter primitives test/test_opcua/test_opcua.cpp's build_hello /
// build_open / build_read helpers use. Thus the benched parses/builds run on spec-conformant,
// known-good bytes.
//
// Out of scope (deliberately not benched): the ESP32 TCP data handler protocore_opcua_rx() and its
// transport ring plumbing (protocore_conn_*) - that is real socket I/O this rig has no peer for; only the
// deterministic CPU-side codec/framing/builders are timed.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/opcua -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "services/opcua/opcua.h"

// Build a `HEL` Hello (mirrors test_opcua.cpp build_hello): UACP header + 5 x UInt32 + EndpointUrl.
static embed_word build_hello(embed_u8 *out, embed_word cap, embed_u32 recv, embed_u32 send, embed_u32 maxmsg)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    protocore_ua_w_u8(&w, 'H');
    protocore_ua_w_u8(&w, 'E');
    protocore_ua_w_u8(&w, 'L');
    protocore_ua_w_u8(&w, 'F');
    protocore_ua_w_u32(&w, 0); // size placeholder
    protocore_ua_w_u32(&w, 0); // ProtocolVersion
    protocore_ua_w_u32(&w, recv);
    protocore_ua_w_u32(&w, send);
    protocore_ua_w_u32(&w, maxmsg);
    protocore_ua_w_u32(&w, 0); // MaxChunkCount
    protocore_ua_w_string(&w, "opc.tcp://host:4840", 19);
    out[4] = (embed_u8)w.n;
    out[5] = (embed_u8)(w.n >> 8);
    out[6] = out[7] = 0;
    return w.n;
}

// Build a minimal `OPN` OpenSecureChannelRequest (mirrors test_opcua.cpp build_open, SecurityPolicy None).
static embed_word build_open(embed_u8 *out, embed_word cap, embed_u32 channel, embed_u32 seq, embed_u32 req_id,
                             embed_u32 handle, embed_u32 mode, embed_u32 lifetime)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    protocore_ua_w_u8(&w, 'O');
    protocore_ua_w_u8(&w, 'P');
    protocore_ua_w_u8(&w, 'N');
    protocore_ua_w_u8(&w, 'F');
    protocore_ua_w_u32(&w, 0); // size placeholder
    // Asymmetric security header.
    protocore_ua_w_u32(&w, channel);
    const char *pol = OPCUA_POLICY_NONE_URI;
    protocore_ua_w_string(&w, pol,
                          (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (pol), .cap = MMGR_CARCER_MAX));
    protocore_ua_w_string(&w, EMBED_NULL, -1); // SenderCertificate
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ReceiverCertificateThumbprint
    // Sequence header.
    protocore_ua_w_u32(&w, seq);
    protocore_ua_w_u32(&w, req_id);
    // Body TypeId.
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_OPEN_REQ);
    // RequestHeader.
    protocore_ua_w_nodeid_numeric(&w, 0, 0);   // AuthenticationToken (null)
    protocore_ua_w_u64(&w, 0);                 // Timestamp
    protocore_ua_w_u32(&w, handle);            // RequestHandle
    protocore_ua_w_u32(&w, 0);                 // ReturnDiagnostics
    protocore_ua_w_string(&w, EMBED_NULL, -1); // AuditEntryId
    protocore_ua_w_u32(&w, 0);                 // TimeoutHint
    protocore_ua_w_nodeid_numeric(&w, 0, 0);   // AdditionalHeader: null NodeId ...
    protocore_ua_w_u8(&w, 0x00);               // ... + no body
    // OpenSecureChannelRequest body.
    protocore_ua_w_u32(&w, 0);                 // ClientProtocolVersion
    protocore_ua_w_u32(&w, 0);                 // RequestType = Issue
    protocore_ua_w_u32(&w, mode);              // MessageSecurityMode
    protocore_ua_w_string(&w, EMBED_NULL, -1); // ClientNonce
    protocore_ua_w_u32(&w, lifetime);
    out[4] = (embed_u8)w.n;
    out[5] = (embed_u8)(w.n >> 8);
    out[6] = out[7] = 0;
    return w.n;
}

// Build a `MSG` ReadRequest reading ns=1 numeric ids at AttributeId=Value (mirrors test_opcua.cpp build_read).
static embed_word build_read(embed_u8 *out, embed_word cap, embed_u32 token, embed_u32 seq, embed_u32 req_id,
                             embed_u32 handle, const embed_u32 *ids, embed_u32 n)
{
    UaWriter w = {out, cap, 0, EMBED_TRUE};
    protocore_ua_w_u8(&w, 'M');
    protocore_ua_w_u8(&w, 'S');
    protocore_ua_w_u8(&w, 'G');
    protocore_ua_w_u8(&w, 'F');
    protocore_ua_w_u32(&w, 0);
    protocore_ua_w_u32(&w, 0); // SecureChannelId
    protocore_ua_w_u32(&w, token);
    protocore_ua_w_u32(&w, seq);
    protocore_ua_w_u32(&w, req_id);
    protocore_ua_w_nodeid_numeric(&w, 0, OPCUA_ID_READ_REQ);
    // RequestHeader
    protocore_ua_w_nodeid_numeric(&w, 0, 0);
    protocore_ua_w_u64(&w, 0);
    protocore_ua_w_u32(&w, handle);
    protocore_ua_w_u32(&w, 0);
    protocore_ua_w_string(&w, EMBED_NULL, -1);
    protocore_ua_w_u32(&w, 0);
    protocore_ua_w_nodeid_numeric(&w, 0, 0);
    protocore_ua_w_u8(&w, 0x00);
    // ReadRequest body
    protocore_ua_w_f64(&w, 0.0);          // MaxAge
    protocore_ua_w_u32(&w, 0);            // TimestampsToReturn
    protocore_ua_w_i32(&w, (embed_i32)n); // NodesToRead count
    for (embed_u32 i = 0; i < n; i++)
    {
        protocore_ua_w_nodeid_numeric(&w, 1, ids[i]); // NodeId (ns=1)
        protocore_ua_w_u32(&w, OPCUA_ATTR_VALUE);     // AttributeId
        protocore_ua_w_string(&w, EMBED_NULL, -1);    // IndexRange
        protocore_ua_w_u16(&w, 0);                    // DataEncoding QualifiedName.ns
        protocore_ua_w_string(&w, EMBED_NULL, -1);    // QualifiedName.name
    }
    out[4] = (embed_u8)w.n;
    out[5] = (embed_u8)(w.n >> 8);
    out[6] = out[7] = 0;
    return w.n;
}

void dbench_run(void)
{
    // ---- Inputs, assembled once from the known-good test encoders. ----
    static embed_u8 hel[128];
    const embed_word hel_n = build_hello(hel, EMBED_SIZEOF(hel), 65535, 65535, 0);
    OpcUaHello hello;
    protocore_opcua_parse_hello(hel, hel_n, &hello); // seed a Hello for the ACK builder

    static embed_u8 opn[256];
    const embed_word opn_n = build_open(opn, EMBED_SIZEOF(opn), 0, 1, 7, 42, 1, 600000);
    OpcUaOpenChannel oc;
    protocore_opcua_parse_open(opn, opn_n, &oc); // seed an OpenChannel request for the OPN response builder

    static const embed_u32 read_ids[2] = {1001, 1002};
    static embed_u8 rdreq[256];
    const embed_word rd_n = build_read(rdreq, EMBED_SIZEOF(rdreq), 7, 5, 200, 60, read_ids, 2);
    static OpcUaReadRequest rr;
    protocore_opcua_parse_read(rdreq, rd_n, &rr); // seed a parsed ReadRequest for the ReadResponse builder

    // Two DataValues: a Good Int32 and a BadNodeIdUnknown null (mirrors test_build_read_response).
    static OpcUaVariant vals[2];
    static embed_u32 sts[2];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (vals), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(vals)));
    vals[0].type = OPCUA_VAR_INT32;
    vals[0].i32 = 4242;
    sts[0] = OPCUA_STATUS_GOOD;
    vals[1].type = OPCUA_VAR_NULL;
    sts[1] = OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;

    // ---- Output scratch. ----
    static embed_u8 ack[64];
    static embed_u8 opnresp[256];
    static embed_u8 rdresp[256];
    const embed_i64 now = protocore_opcua_filetime_from_unix(1700000000LL);

    for (;;)
    {
        DBENCH_BANNER("opcua");
        volatile embed_word sink = 0;

        DBENCH_OP("protocore_opcua_parse_hello", 50000, sink += protocore_opcua_parse_hello(hel, hel_n, &hello));
        DBENCH_OP("protocore_opcua_build_ack", 50000,
                  sink += protocore_opcua_build_ack(&hello, ack, EMBED_SIZEOF(ack)));
        DBENCH_OP("protocore_opcua_parse_open", 30000, sink += protocore_opcua_parse_open(opn, opn_n, &oc));
        DBENCH_OP("protocore_opcua_build_open_response", 30000,
                  sink +=
                  protocore_opcua_build_open_response(&oc, 55, 99, 1, now, 600000, opnresp, EMBED_SIZEOF(opnresp)));
        DBENCH_OP("protocore_opcua_parse_read", 30000, sink += protocore_opcua_parse_read(rdreq, rd_n, &rr));
        DBENCH_OP("protocore_opcua_build_read_response", 30000,
                  sink += protocore_opcua_build_read_response(&rr, vals, sts, 9, now, rdresp, EMBED_SIZEOF(rdresp)));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("opcua")
