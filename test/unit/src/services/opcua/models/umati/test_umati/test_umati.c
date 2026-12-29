// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the umati / OPC UA for Machine Tools model (services/opcua/models/umati/umati.h).
//
// Two published sources anchor this file. The OPC UA base NodeIds come from OPC 10000-6 Annex A, in the
// Opc.Ua.NodeIds.csv of the OPC Foundation. They fix ObjectsFolder = 85, Organizes = 35, HasComponent = 47,
// BaseObjectType = 58 and BaseDataVariableType = 63. They also fix NodeClass Object = 1, NodeClass Variable = 2 and
// the Value attribute id = 13.
//
// The companion spec OPC 40501-1 fixes the BrowseNames, in the Opc.Ua.MachineTool.NodeIds.csv of the OPC Foundation.
// MachineToolType has Identification, `Monitoring`, Production and Notification. `Monitoring` has MachineTool with
// OperationMode and PowerOnDuration. The channel and spindle types of `Monitoring` have FeedOverride, ChannelState
// and IsRotating.
//
// test_objects_folder_organizes_the_machine_tool is the most important case: a client reaches this whole model from
// ns0 i=85. If that one reference has the wrong ReferenceType or the wrong NodeClass, no client can see the machine.
//
// OPC 40501-1 is behind a registration, and the published NodeIds file gives the OperationMode and ChannelState
// enumerations without their numeric values. Thus the cases check a round trip: a Read returns the bound value. They
// do not check published numbers.

// The .c. Thus the Read and Browse resolvers are reachable: they answer the OPC UA server's
// handler contract (Part 4 sec 5.9.2 / sec 5.11.2). So they are internal to the module and the
// env does not build this .c itself.
#include "memoria_operor/memoria_operor.h"
#include "services/opcua/models/umati/umati.c"
#include "services/opcua/opcua.h"

#include <unity.h>

#define REF_MAX 16

// The index that the server gave this model. The nodes of the model use it.
static embed_u16 model_ns(void)
{
    return protocore_opcua_namespace_index(UMATI_NS_URI);
}

static UmatiMachineTool g_mt;
static OpcUaReference g_ref[REF_MAX];

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_mt), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_mt)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_ref), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_ref)));
    g_mt.name = "VMC-1";
    g_mt.ident.manufacturer = "Acme";
    g_mt.ident.model = "VMC-500";
    g_mt.ident.serial_number = "SN-42";
    g_mt.ident.software_revision = "2.1.0";
    g_mt.ident.product_instance_uri = "urn:acme:vmc:42";
    g_mt.ident.year_of_construction = 2024;
    g_mt.operation_mode = UMATI_OP_AUTOMATIC;
    g_mt.power_on_duration_s = 1234.5;
    g_mt.channel.state = UMATI_CH_RUNNING;
    g_mt.channel.feed_override = 87.5;
    g_mt.channel.rapid_override = 50.0;
    g_mt.channel.active_program = "O1234.NC";
    g_mt.spindle.rotation_speed = 8000.0;
    g_mt.spindle.override_value = 100.0;
    g_mt.spindle.is_rotating = EMBED_TRUE;
    g_mt.axis_x.actual_position = 10.25;
    g_mt.axis_y.actual_position = -3.5;
    g_mt.axis_z.actual_position = 0.125;
    g_mt.active_program = "O1234.NC";
    g_mt.produced_part_count = 77;
    g_mt.message_text = "Tool life low";
    g_mt.message_severity = 500;
    Umati.bind(protocore_umati_span(), &g_mt);
}

void tearDown(void)
{
    Umati.bind(protocore_umati_span(), EMBED_NULL);
}

// Browses (ns, id) with a window from index 0 that holds @p capacity references, and gives the count of all of them.
static embed_i32 browse_first(embed_u16 ns, embed_u32 id, OpcUaReference *entries, embed_u32 capacity)
{
    const OpcUaBrowseWindow window = {entries, 0u, capacity};
    return umati_browse(ns, id, &window);
}

// Browse a node and require exactly @p want references back.
static embed_i32 browse(embed_u32 id, embed_i32 want)
{
    embed_i32 n = browse_first(model_ns(), id, g_ref, REF_MAX);
    TEST_ASSERT_EQUAL_INT32(want, n);
    return n;
}

// One reference: its BrowseName and NodeClass, and the reference and TypeDefinition that the NodeSet publishes for
// that edge. Everything under Identification has HasProperty to PropertyType. The leaves of the `Monitoring` types
// have HasComponent to BaseDataVariableType.
static void assert_ref_as(embed_i32 i, const char *name, embed_u32 node_class, embed_u32 ref_type, embed_u32 type_def)
{
    TEST_ASSERT_EQUAL_STRING_MESSAGE(name, g_ref[i].browse_name, name);
    TEST_ASSERT_EQUAL_STRING_MESSAGE(name, g_ref[i].display_name, name);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(node_class, g_ref[i].node_class, name);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(ref_type, g_ref[i].ref_type_id, name);
    TEST_ASSERT_TRUE_MESSAGE(g_ref[i].is_forward, name);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(model_ns(), g_ref[i].target_ns, name);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(type_def, g_ref[i].type_def_id, name);
}

// A property leaf, as MachineryItemIdentificationType reaches every one of its.
static void assert_prop(embed_i32 i, const char *name)
{
    assert_ref_as(i, name, OPCUA_NODECLASS_VARIABLE, OPCUA_REFTYPE_HAS_PROPERTY, OPCUA_TYPEDEF_PROPERTY);
}

// A component leaf, as the `Monitoring` types reach theirs.
static void assert_ref(embed_i32 i, const char *name, embed_u32 node_class)
{
    assert_ref_as(i, name, node_class, OPCUA_REFTYPE_HAS_COMPONENT,
                  node_class == OPCUA_NODECLASS_VARIABLE ? OPCUA_TYPEDEF_BASE_DATA_VARIABLE
                                                         : OPCUA_TYPEDEF_BASE_OBJECT);
}

// Unity's double assertions are off in this build; every value here is exactly representable in
// float. Thus the comparison is exact.
static void assert_f64(double want, double got)
{
    TEST_ASSERT_EQUAL_FLOAT((float)want, (float)got);
}

static OpcUaVariant read_ok(embed_u32 id)
{
    OpcUaVariant v;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&v), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(v)));
    TEST_ASSERT_TRUE(umati_read(model_ns(), id, OPCUA_ATTR_VALUE, &v));
    return v;
}

// ns0 i=85 is the Objects folder. It Organizes (35) the MachineTool, and a client finds the machine through it.
void test_objects_folder_organizes_the_machine_tool(void)
{
    TEST_ASSERT_EQUAL_INT32(1, browse_first(0, 85, g_ref, REF_MAX));
    TEST_ASSERT_EQUAL_UINT32(OPCUA_REFTYPE_ORGANIZES, g_ref[0].ref_type_id);
    TEST_ASSERT_TRUE(g_ref[0].is_forward);
    TEST_ASSERT_EQUAL_UINT32(OPCUA_NODECLASS_OBJECT, g_ref[0].node_class);
    TEST_ASSERT_EQUAL_UINT32(OPCUA_TYPEDEF_BASE_OBJECT, g_ref[0].type_def_id);
    TEST_ASSERT_EQUAL_STRING("VMC-1", g_ref[0].browse_name); // the bound machine's own name
    TEST_ASSERT_EQUAL_UINT16(model_ns(), g_ref[0].target_ns);

    // an unnamed machine still browses, under the type's own name
    g_mt.name = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT32(1, browse_first(0, 85, g_ref, REF_MAX));
    TEST_ASSERT_EQUAL_STRING("MachineTool", g_ref[0].browse_name);
}

// MachineToolType's four components, OPC 40501-1.
void test_machine_tool_components(void)
{
    TEST_ASSERT_EQUAL_INT32(1, browse_first(0, 85, g_ref, REF_MAX));
    embed_u32 root = g_ref[0].target_id; // whatever id the Objects folder pointed at

    browse(root, 4);
    TEST_ASSERT_EQUAL_STRING("Identification", g_ref[0].browse_name);
    TEST_ASSERT_EQUAL_STRING("Monitoring", g_ref[1].browse_name);
    TEST_ASSERT_EQUAL_STRING("Production", g_ref[2].browse_name);
    TEST_ASSERT_EQUAL_STRING("Notification", g_ref[3].browse_name);
    for (embed_i32 i = 0; i < 4; i++)
    {
        TEST_ASSERT_EQUAL_UINT32(OPCUA_NODECLASS_OBJECT, g_ref[i].node_class);
        // Identification is an add-in (Part 3), and Machinery and MachineTool both attach it as an add-in; the other
        // three are components. All four carry their own ObjectType.
        TEST_ASSERT_EQUAL_UINT32(i == 0 ? OPCUA_REFTYPE_HAS_ADDIN : OPCUA_REFTYPE_HAS_COMPONENT, g_ref[i].ref_type_id);
        TEST_ASSERT_EQUAL_UINT16(model_ns(), g_ref[i].type_def_ns);
        TEST_ASSERT_NOT_EQUAL_UINT32(OPCUA_TYPEDEF_BASE_OBJECT, g_ref[i].type_def_id);
    }
}

// Identification's six variables carry the Machinery / MachineTool BrowseNames.
void test_identification_variables(void)
{
    browse_first(0, 85, g_ref, REF_MAX);
    embed_u32 root = g_ref[0].target_id;
    browse(root, 4);
    embed_u32 ident = g_ref[0].target_id;

    browse(ident, 6);
    static const char *const NAMES[6] = {
        "Manufacturer", "Model", "SerialNumber", "YearOfConstruction", "SoftwareRevision", "ProductInstanceUri"};
    for (embed_i32 i = 0; i < 6; i++)
    {
        assert_prop(i, NAMES[i]);
    }

    // and each one reads back the bound value, in the type OPC UA carries it as
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_STRING, read_ok(g_ref[0].target_id).type);
    TEST_ASSERT_EQUAL_STRING("Acme", read_ok(g_ref[0].target_id).str);
    TEST_ASSERT_EQUAL_STRING("VMC-500", read_ok(g_ref[1].target_id).str);
    TEST_ASSERT_EQUAL_STRING("SN-42", read_ok(g_ref[2].target_id).str);
    OpcUaVariant year = read_ok(g_ref[3].target_id);
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_UINT32, year.type);
    TEST_ASSERT_EQUAL_UINT32(2024u, year.u32);
    TEST_ASSERT_EQUAL_STRING("2.1.0", read_ok(g_ref[4].target_id).str);
    TEST_ASSERT_EQUAL_STRING("urn:acme:vmc:42", read_ok(g_ref[5].target_id).str);
}

// Monitoring's sub-objects: the machine itself, one channel, one spindle, three linear axes.
void test_monitoring_sub_objects(void)
{
    browse_first(0, 85, g_ref, REF_MAX);
    embed_u32 root = g_ref[0].target_id;
    browse(root, 4);
    embed_u32 mon = g_ref[1].target_id;

    browse(mon, 6);
    static const char *const NAMES[6] = {"MachineTool", "Channel", "Spindle", "Axis_X", "Axis_Y", "Axis_Z"};
    embed_u32 ids[6];
    for (embed_i32 i = 0; i < 6; i++)
    {
        TEST_ASSERT_EQUAL_STRING(NAMES[i], g_ref[i].browse_name);
        TEST_ASSERT_EQUAL_UINT32(OPCUA_NODECLASS_OBJECT, g_ref[i].node_class);
        ids[i] = g_ref[i].target_id;
    }

    // `Monitoring`/MachineTool: OperationMode (Int32) and PowerOnDuration (Double)
    browse(ids[0], 2);
    TEST_ASSERT_EQUAL_STRING("OperationMode", g_ref[0].browse_name);
    TEST_ASSERT_EQUAL_STRING("PowerOnDuration", g_ref[1].browse_name);
    OpcUaVariant mode = read_ok(g_ref[0].target_id);
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_INT32, mode.type);
    TEST_ASSERT_EQUAL_INT32((embed_i32)UMATI_OP_AUTOMATIC, mode.i32);
    OpcUaVariant pod = read_ok(g_ref[1].target_id);
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_DOUBLE, pod.type);
    assert_f64(1234.5, pod.f64);

    // `Monitoring`/Channel
    browse(ids[1], 4);
    TEST_ASSERT_EQUAL_STRING("ChannelState", g_ref[0].browse_name);
    TEST_ASSERT_EQUAL_STRING("FeedOverride", g_ref[1].browse_name);
    TEST_ASSERT_EQUAL_STRING("RapidOverride", g_ref[2].browse_name);
    TEST_ASSERT_EQUAL_STRING("ActiveProgram", g_ref[3].browse_name);
    TEST_ASSERT_EQUAL_INT32((embed_i32)UMATI_CH_RUNNING, read_ok(g_ref[0].target_id).i32);
    assert_f64(87.5, read_ok(g_ref[1].target_id).f64);
    assert_f64(50.0, read_ok(g_ref[2].target_id).f64);
    TEST_ASSERT_EQUAL_STRING("O1234.NC", read_ok(g_ref[3].target_id).str);

    // `Monitoring`/Spindle
    browse(ids[2], 3);
    TEST_ASSERT_EQUAL_STRING("RotationSpeed", g_ref[0].browse_name);
    TEST_ASSERT_EQUAL_STRING("Override", g_ref[1].browse_name);
    TEST_ASSERT_EQUAL_STRING("IsRotating", g_ref[2].browse_name);
    assert_f64(8000.0, read_ok(g_ref[0].target_id).f64);
    OpcUaVariant rot = read_ok(g_ref[2].target_id);
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_BOOL, rot.type);
    TEST_ASSERT_TRUE(rot.b);
}

// Each axis object exposes exactly one ActualPosition, and each reads its own value.
void test_axes_expose_one_position_each(void)
{
    browse_first(0, 85, g_ref, REF_MAX);
    embed_u32 root = g_ref[0].target_id;
    browse(root, 4);
    embed_u32 mon = g_ref[1].target_id;
    browse(mon, 6);
    embed_u32 ax[3] = {g_ref[3].target_id, g_ref[4].target_id, g_ref[5].target_id};

    static const double WANT[3] = {10.25, -3.5, 0.125};
    for (int i = 0; i < 3; i++)
    {
        browse(ax[i], 1);
        TEST_ASSERT_EQUAL_STRING("ActualPosition", g_ref[0].browse_name);
        TEST_ASSERT_EQUAL_UINT32(OPCUA_NODECLASS_VARIABLE, g_ref[0].node_class);
        OpcUaVariant p = read_ok(g_ref[0].target_id);
        TEST_ASSERT_EQUAL_INT(OPCUA_VAR_DOUBLE, p.type);
        assert_f64(WANT[i], p.f64);
    }
}

// Production and Notification.
void test_production_and_notification(void)
{
    browse_first(0, 85, g_ref, REF_MAX);
    embed_u32 root = g_ref[0].target_id;
    browse(root, 4);
    embed_u32 prod = g_ref[2].target_id;
    embed_u32 notif = g_ref[3].target_id;

    // ProductionType has two Objects, and not two values: ActiveProgram is a ProductionActiveProgramType whose Name
    // carries the program, and the part counter is Statistics/PartsProducedInLifetime.
    browse(prod, 2);
    TEST_ASSERT_EQUAL_STRING("ActiveProgram", g_ref[0].browse_name);
    TEST_ASSERT_EQUAL_UINT32(OPCUA_NODECLASS_OBJECT, g_ref[0].node_class);
    TEST_ASSERT_EQUAL_STRING("Statistics", g_ref[1].browse_name);
    TEST_ASSERT_EQUAL_UINT32(OPCUA_NODECLASS_OBJECT, g_ref[1].node_class);
    embed_u32 active_program = g_ref[0].target_id;
    embed_u32 statistics = g_ref[1].target_id;

    browse(active_program, 1);
    TEST_ASSERT_EQUAL_STRING("Name", g_ref[0].browse_name);
    TEST_ASSERT_EQUAL_UINT32(OPCUA_REFTYPE_HAS_PROPERTY, g_ref[0].ref_type_id);
    TEST_ASSERT_EQUAL_STRING("O1234.NC", read_ok(g_ref[0].target_id).str);

    browse(statistics, 1);
    TEST_ASSERT_EQUAL_STRING("PartsProducedInLifetime", g_ref[0].browse_name);
    OpcUaVariant parts = read_ok(g_ref[0].target_id);
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_UINT32, parts.type);
    TEST_ASSERT_EQUAL_UINT32(77u, parts.u32);

    browse(notif, 2);
    TEST_ASSERT_EQUAL_STRING("ActiveMessage", g_ref[0].browse_name);
    TEST_ASSERT_EQUAL_STRING("Severity", g_ref[1].browse_name);
    TEST_ASSERT_EQUAL_STRING("Tool life low", read_ok(g_ref[0].target_id).str);
    TEST_ASSERT_EQUAL_UINT32(500u, read_ok(g_ref[1].target_id).u32);
}

// The server gives a null model string as an empty String, and never as a null pointer that a client follows.
void test_null_strings_read_as_empty(void)
{
    g_mt.ident.manufacturer = EMBED_NULL;
    browse_first(0, 85, g_ref, REF_MAX);
    embed_u32 root = g_ref[0].target_id;
    browse(root, 4);
    embed_u32 ident = g_ref[0].target_id;
    browse(ident, 6);

    OpcUaVariant v = read_ok(g_ref[0].target_id);
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_STRING, v.type);
    TEST_ASSERT_NOT_NULL(v.str);
    TEST_ASSERT_EQUAL_STRING("", v.str);
    TEST_ASSERT_EQUAL_INT32(0, v.str_len);
}

// A Read outside the model, in another namespace, or of another attribute is a clean miss. The server answers
// BadNodeIdUnknown, and it does not give a value of its own.
void test_reads_outside_the_model_are_refused(void)
{
    OpcUaVariant v;
    browse_first(0, 85, g_ref, REF_MAX);
    embed_u32 root = g_ref[0].target_id;

    TEST_ASSERT_FALSE(umati_read(model_ns(), 1u, OPCUA_ATTR_VALUE, &v));
    TEST_ASSERT_FALSE(umati_read(model_ns(), root, OPCUA_ATTR_VALUE, &v)); // an Object, not a value
    TEST_ASSERT_FALSE(umati_read((embed_u16)(model_ns() + 1), root + 101u, OPCUA_ATTR_VALUE, &v));
    TEST_ASSERT_FALSE(umati_read(model_ns(), root + 101u, OPCUA_ATTR_VALUE + 1u, &v));

    // a leaf Variable has no children, and an unknown node is not in the model
    TEST_ASSERT_EQUAL_INT32(-1, browse_first(model_ns(), root + 101u, g_ref, REF_MAX));
    TEST_ASSERT_EQUAL_INT32(-1, browse_first(model_ns(), 1u, g_ref, REF_MAX));
    TEST_ASSERT_EQUAL_INT32(-1, browse_first((embed_u16)(model_ns() + 1), root, g_ref, REF_MAX));
}

// Before a bind, the model serves nothing, and the Objects folder holds nothing of it.
void test_nothing_is_served_before_bind(void)
{
    OpcUaVariant v;
    browse_first(0, 85, g_ref, REF_MAX);
    embed_u32 root = g_ref[0].target_id;

    Umati.bind(protocore_umati_span(), EMBED_NULL);
    TEST_ASSERT_EQUAL_INT32(-1, browse_first(0, 85, g_ref, REF_MAX));
    TEST_ASSERT_EQUAL_INT32(-1, browse_first(model_ns(), root, g_ref, REF_MAX));
    TEST_ASSERT_FALSE(umati_read(model_ns(), root + 101u, OPCUA_ATTR_VALUE, &v));
}

// A Browse fills only the entries of its window, and it gives the count of all the references of the node.
void test_browse_respects_the_reference_cap(void)
{
    browse_first(0, 85, g_ref, REF_MAX);
    embed_u32 root = g_ref[0].target_id;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_ref, .val = 0, .bytes = EMBED_SIZEOF(g_ref));
    const OpcUaBrowseWindow front = {g_ref, 0u, 2u};
    TEST_ASSERT_EQUAL_INT32(4, umati_browse(model_ns(), root, &front));
    TEST_ASSERT_EQUAL_STRING("Identification", g_ref[0].browse_name);
    TEST_ASSERT_EQUAL_STRING("Monitoring", g_ref[1].browse_name);
    TEST_ASSERT_NULL(g_ref[2].browse_name);

    const OpcUaBrowseWindow back = {g_ref, 2u, 2u};
    TEST_ASSERT_EQUAL_INT32(4, umati_browse(model_ns(), root, &back));
    TEST_ASSERT_EQUAL_STRING("Production", g_ref[0].browse_name);
    TEST_ASSERT_EQUAL_STRING("Notification", g_ref[1].browse_name);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_ref, .val = 0, .bytes = EMBED_SIZEOF(g_ref));
    const OpcUaBrowseWindow empty = {g_ref, 0u, 0u};
    TEST_ASSERT_EQUAL_INT32(4, umati_browse(model_ns(), root, &empty));
    TEST_ASSERT_NULL(g_ref[0].browse_name);
}

// The whole model is reachable from ns0 i=85 with no dead reference: every Object browsed here
// yields children, and every Variable reads.
void test_every_reference_resolves(void)
{
    embed_u32 queue[64];
    embed_u32 head = 0;
    embed_u32 tail = 0;
    embed_u32 variables = 0;

    TEST_ASSERT_EQUAL_INT32(1, browse_first(0, 85, g_ref, REF_MAX));
    queue[tail++] = g_ref[0].target_id;

    while (head < tail)
    {
        embed_u32 id = queue[head++];
        embed_i32 n = browse_first(model_ns(), id, g_ref, REF_MAX);
        TEST_ASSERT_TRUE(n > 0);
        OpcUaReference kids[REF_MAX];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (kids), .src = (g_ref), .bytes = (EMBED_SIZEOF(kids)));
        for (embed_i32 i = 0; i < n; i++)
        {
            if (kids[i].node_class == OPCUA_NODECLASS_VARIABLE)
            {
                OpcUaVariant v;
                TEST_ASSERT_TRUE_MESSAGE(umati_read(model_ns(), kids[i].target_id, OPCUA_ATTR_VALUE, &v),
                                         kids[i].browse_name);
                variables++;
            }
            else
            {
                TEST_ASSERT_TRUE(tail < 64);
                queue[tail++] = kids[i].target_id;
            }
        }
    }
    // 6 Identification + 2 `Monitoring`/MachineTool + 4 Channel + 3 Spindle + 3 axes + 2 Production
    // + 2 Notification = 22
    TEST_ASSERT_EQUAL_UINT32(22u, variables);
}

void test_the_install_binds_the_model(void)
{
    Umati.bind(protocore_umati_span(), EMBED_NULL);
    Umati.install(protocore_umati_span(), &g_mt);
    TEST_ASSERT_EQUAL_INT32(1, browse_first(0, 85, g_ref, REF_MAX));
    TEST_ASSERT_EQUAL_INT32(-1, browse_first(0, 86, g_ref, REF_MAX));
}
