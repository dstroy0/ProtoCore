// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the EUROMAP 77 (OPC 40077) IMM_MES_Interface model
// (services/opcua/models/euromap77). It times three parts of the real production code path:
//
// - The Read resolver (em77_read) on a String leaf and on a UInt64 production counter of a bound EmImm.
// - The Browse resolver (em77_browse) on a container of 8 children and on the Organizes reference of the Objects
//   folder.
// - The OPC UA Binary Variant encoder of services/opcua (protocore_ua_w_variant) on a resolved UInt64 counter.
//
// Each call is a lookup of a struct field, a walk of a table or a pack of bytes, with no heap and no sockets. The
// modbus bench is the model: a pure protocol codec, where each bench runs production code. In the ads1115 bench, the
// hardware half is out of scope. This rig has no OPC UA client. The Library Dependency Finder compiles in the TCP
// transport half of services/opcua (protocore_opcua_rx), because euromap77.h includes opcua.h. No bench calls that
// half, and the benches call only the deterministic model and codec functions above.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/euromap77 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/opcua/models/euromap77/euromap77.h"
#include "services/opcua/opcua.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Node ids (must track the internal enum in euromap77.cpp / test_euromap77.cpp).
enum : uint32_t
{
    N_IMM = 7000,
    N_MACHINEINFO = 7100,
    N_MI_MANUFACTURER = 7101,
    N_AJV_JOBCYCLECOUNTER = 7321,
};

static EmImm g_imm;

void dbench_run(void)
{
    // Sample data mirrors test/test_euromap77/test_euromap77.cpp's setUp() (known-good, spec-conformant).
    g_imm.name = "IMM-1";
    g_imm.info.manufacturer = "Acme Plastics";
    g_imm.info.model = "IM-200";
    g_imm.info.serial_number = "SN-IMM-0042";
    g_imm.info.product_code = "IM200-STD";
    g_imm.info.hardware_revision = "H1";
    g_imm.info.software_revision = "3.4.0";
    g_imm.info.device_revision = "D2";
    g_imm.info.manufacturer_uri = "urn:acme:plastics";
    g_imm.status.is_present = true;
    g_imm.status.machine_mode = EM_MODE_AUTOMATIC;
    g_imm.active_job.job_name = "JOB-A";
    g_imm.active_job.job_description = "widget run";
    g_imm.active_job.material = "ABS";
    g_imm.active_job.product_name = "Widget";
    g_imm.active_job.mould_id = "MLD-9";
    g_imm.active_job.expected_cycle_time = 12.5;
    g_imm.active_job.num_cavities = 4;
    g_imm.active_job.nominal_parts = 100000ULL;
    g_imm.active_job_values.job_cycle_counter = 5000000001ULL; // > 2^32 to prove UInt64
    g_imm.active_job_values.machine_cycle_counter = 9000000002ULL;
    g_imm.active_job_values.last_cycle_time = 12.7;
    g_imm.active_job_values.average_cycle_time = 12.6;
    g_imm.active_job_values.job_parts_counter = 20000000004ULL;
    g_imm.active_job_values.job_good_parts_counter = 19000000003ULL;
    g_imm.active_job_values.job_bad_parts_counter = 1000000001ULL;
    g_imm.active_job_values.job_status = EM_JOB_IN_PRODUCTION;
    // Install and not bind: the resolvers answer the handler contract of the server. Thus the bench reaches them
    // the same way as the server.
    Euromap77V.install_args.imm = &g_imm;
    Euromap77.install(protocore_euromap77_span());
    const OpcUaReadHandler em77_read = protocore_opcua_read_handler();
    const OpcUaBrowseHandler em77_browse = protocore_opcua_browse_handler();

    static OpcUaReference refs[8];
    const OpcUaBrowseWindow window = {refs, 0u, 8u};
    static OpcUaVariant v;
    static uint8_t wire[16];
    static UaWriter w;

    for (;;)
    {
        DBENCH_BANNER("euromap77");
        volatile bool sinkb = false;
        volatile int32_t sinki = 0;

        DBENCH_OP("em77_read (string leaf)", 100000,
                  sinkb = em77_read(PROTOCORE_EM77_NS, N_MI_MANUFACTURER, OPCUA_ATTR_VALUE, &v));
        DBENCH_OP("em77_read (uint64 counter)", 100000,
                  sinkb = em77_read(PROTOCORE_EM77_NS, N_AJV_JOBCYCLECOUNTER, OPCUA_ATTR_VALUE, &v));
        DBENCH_OP("em77_browse (8-child obj)", 50000, sinki += em77_browse(PROTOCORE_EM77_NS, N_MACHINEINFO, &window));
        DBENCH_OP("em77_browse (Objects->IMM)", 100000, sinki += em77_browse(0, 85, &window));

        // Resolve the UInt64 counter again, then encode the Variant in `v` to wire bytes. The OPC UA Read Response
        // to a client does this same Read and Binary encode.
        em77_read(PROTOCORE_EM77_NS, N_AJV_JOBCYCLECOUNTER, OPCUA_ATTR_VALUE, &v);
        DBENCH_BULK("protocore_ua_w_variant (uint64)", 100000, 9,
                    (w = (UaWriter){wire, sizeof(wire), 0, true}, protocore_ua_w_variant(&w, &v)));

        (void)sinkb;
        (void)sinki;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("euromap77")
