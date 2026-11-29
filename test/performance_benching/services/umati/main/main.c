// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// On-device CCOUNT microbenchmark for the OPC UA umati (MachineTool) companion model
// (services/machine_tool/umati): the Read resolver (node id -> value over a bound UmatiMachineTool) and the Browse
// of the address space. Pure model-walk over an in-RAM machine-tool struct; the OPC UA transport is
// elsewhere.
//
// Build/flash:  idf.py -C test/performance_benching/umati -t upload --upload-port COM7
#include "memoria_operor/memoria_operor.h"
#include "device_bench.h"
#include "services/opcua/models/umati/umati.h"
#include "services/opcua/opcua.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static UmatiMachineTool g_mt;

void dbench_run(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_mt), .val = (uint8_t)(0), .bytes = (sizeof(g_mt)));
    g_mt.name = "CNC-1";
    g_mt.ident.manufacturer = "Acme Machines";
    g_mt.ident.model = "AX-500";
    g_mt.ident.serial_number = "SN-00042";
    g_mt.ident.software_revision = "2.7.1";
    g_mt.ident.product_instance_uri = "urn:acme:AX-500:SN-00042";
    g_mt.ident.year_of_construction = 2026;
    g_mt.operation_mode = UMATI_OP_AUTOMATIC;
    g_mt.power_on_duration_s = 12345.0;
    g_mt.channel.state = UMATI_CH_RUNNING;
    g_mt.channel.feed_override = 85.0;
    g_mt.channel.active_program = "PART_A.NC";
    g_mt.spindle.rotation_speed = 1200.0;
    g_mt.spindle.is_rotating = true;
    g_mt.axis_x.actual_position = 10.5;
    g_mt.axis_y.actual_position = -3.25;
    g_mt.axis_z.actual_position = 42.0;
    g_mt.active_program = "PART_A.NC";
    g_mt.produced_part_count = 7;
    Umati.bind(protocore_umati_span(), &g_mt);

    for (;;)
    {
        DBENCH_BANNER("umati");
        volatile int sink = 0;
        OpcUaVariant v;
        DBENCH_OP("protocore_umati_read manufacturer", 200000,
                  sink += protocore_umati_read(PROTOCORE_UMATI_NS, 5101 /*N_ID_MANUFACTURER*/, OPCUA_ATTR_VALUE, &v));
        DBENCH_OP("protocore_umati_read year", 200000,
                  sink += protocore_umati_read(PROTOCORE_UMATI_NS, 5104 /*N_ID_YEAR*/, OPCUA_ATTR_VALUE, &v));
        OpcUaReference refs[8];
        DBENCH_OP("protocore_umati_browse (ObjectsFolder)", 200000, sink += protocore_umati_browse(0, 85, refs, 8));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("umati")
