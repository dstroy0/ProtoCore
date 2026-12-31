// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the EUROMAP 77 / OPC 40077 IMM_MES_Interface model
// (services/opcua/models/euromap77/euromap77.h).
//
// Each model expectation here comes from the NodeSet of the companion specification, in OPCFoundation/UA-Nodeset:
//
// ```
//   PlasticsRubber/IMM2MES/1.01/Opc.Ua.PlasticsRubber.IMM2MES.NodeSet2.xml
//     (Model ModelUri="http://opcfoundation.org/UA/PlasticsRubber/IMM2MES/" Version="1.01"
//      PublicationDate="2020-06-01", line 38; IMM_MES_InterfaceType ns=1;i=1007, line 861)
//   PlasticsRubber/GeneralTypes/1.02/Opc.Ua.PlasticsRubber.GeneralTypes.NodeSet2.xml
//     (Model ModelUri="http://opcfoundation.org/UA/PlasticsRubber/GeneralTypes/" Version="1.02", line 37)
//   Schema/NodeIds.csv for the ns0 registry values used below (ObjectsFolder 85, Organizes 35,
//     HasProperty 46, HasComponent 47, BaseObjectType 58, BaseDataVariableType 63, PropertyType 68,
//     and the DataType ids Boolean 1, Int32 6, UInt32 7, UInt64 9, Double 11, String 12,
//     LocalizedText 21, Enumeration 29, Duration 290)
// ```
//
// The cases also rest on two texts of reference.opcfoundation.org. In OPC UA Part 3 sec 8.13, a Duration is a Double
// of milliseconds. In Part 6 sec 5.2.4, an Enumeration is an Int32 on the wire.
//
// Two cases hold the source to the NodeSet:
//
//   test_the_namespace_uris_are_the_published_model_uris - a client resolves the model by the NodeSet ModelUri
//   values above, and neither NodeSet names euromap.org. A server with another URI is in another namespace index.
//   Thus a client that conforms never matches the model.
//
//   test_each_leaf_carries_the_reference_type_the_nodeset_publishes - the NodeSet gives HasProperty (46) references
//   to PropertyType (68) nodes for the MachineInformation, MachineStatus and ActiveJob leaves.
//   ActiveJobValues.JobStatus is a HasProperty leaf too. Only the other seven ActiveJobValues leaves are HasComponent
//   (47) / BaseDataVariableType (63). Thus a client that follows HasProperty finds each property leaf.
//
// The cases do not check three published facts, because the shared Variant cannot carry them.
// MachineInformation.Manufacturer (ns=1;i=6004) and .Model (ns=1;i=6005) are LocalizedText. ActiveJob.Material
// (i=6039, ValueRank 1) and .ProductName (i=6088, ValueRank 1) are String arrays. The Variant of opcua.h has scalar
// built-ins only, with no LocalizedText and no array form. euromap77.h states the first ("all String").
//
// euromap77.h also gives ExpectedCycleTime as "Duration, seconds -> Double", but Part 3 sec 8.13 makes a Duration
// milliseconds. The module only carries the double of the caller. Thus no case can see the unit.
//
// The other cases check properties of the resolver. A Read returns the bound value, at the full published width. A
// node outside the model gets a refusal. A Browse fills only its window, and an unbound model serves nothing.

// The .c. Thus the Read and Browse resolvers are reachable: they answer the OPC UA server's handler
// contract (Part 4 sec 5.9.2 / sec 5.11.2). So they are internal to the module and the env does not
// build this .c itself.
#include "services/opcua/models/euromap77/euromap77.c"
#include "services/opcua/opcua.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// OPC UA Schema/NodeIds.csv.
#define UA_OBJECTS_FOLDER 85u
#define UA_ORGANIZES 35u
#define UA_HAS_PROPERTY 46u
#define UA_HAS_COMPONENT 47u
#define UA_BASE_OBJECT_TYPE 58u
#define UA_BASE_DATA_VARIABLE_TYPE 63u
#define UA_PROPERTY_TYPE 68u

// A DataType the scalar Variant cannot carry (LocalizedText, or a String array).
#define NOT_A_SCALAR (-1)

static EmImm g_imm;
static OpcUaReference g_refs[16];

static void bind_machine(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_imm), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(g_imm)));
    g_imm.name = "IMM_MES_Interface";
    g_imm.info.manufacturer = "ACME Machines";
    g_imm.info.model = "IMM-250";
    g_imm.info.serial_number = "SN-0001";
    g_imm.info.product_code = "PC-42";
    g_imm.info.hardware_revision = "HW1";
    g_imm.info.software_revision = "SW2";
    g_imm.info.device_revision = "DR3";
    g_imm.info.manufacturer_uri = "http://acme.example/";
    g_imm.status.is_present = EMBED_TRUE;
    g_imm.status.machine_mode = EM_MODE_AUTOMATIC;
    g_imm.active_job.job_name = "JOB-7";
    g_imm.active_job.job_description = "front bezel";
    g_imm.active_job.material = "PA66-GF30";
    g_imm.active_job.product_name = "bezel";
    g_imm.active_job.mould_id = "M-19";
    g_imm.active_job.expected_cycle_time = 12500.0;
    g_imm.active_job.num_cavities = 4;
    g_imm.active_job.nominal_parts = 100000;
    g_imm.active_job_values.job_cycle_counter = 1234;
    g_imm.active_job_values.machine_cycle_counter = 9876543210ull;
    g_imm.active_job_values.last_cycle_time = 12250.0;
    g_imm.active_job_values.average_cycle_time = 12750.0;
    g_imm.active_job_values.job_parts_counter = 4936;
    g_imm.active_job_values.job_good_parts_counter = 4900;
    g_imm.active_job_values.job_bad_parts_counter = 36;
    g_imm.active_job_values.job_status = EM_JOB_IN_PRODUCTION;
    Euromap77V.bind_args.imm = &g_imm;
    Euromap77.bind(protocore_euromap77_span());
}

static const OpcUaReference *child(const OpcUaReference *refs, embed_i32 n, const char *name)
{
    for (embed_i32 i = 0; i < n; i++)
    {
        if (refs[i].browse_name && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (refs[i].browse_name),
                                                .other = (name), .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0)
        {
            return &refs[i];
        }
    }
    return EMBED_NULL;
}

static embed_i32 browse(embed_u16 ns, embed_u32 id)
{
    const OpcUaBrowseWindow window = {g_refs, 0u, (embed_u32)(EMBED_SIZEOF(g_refs) / EMBED_SIZEOF(g_refs[0]))};
    return em77_browse(ns, id, &window);
}

static embed_u32 interface_id(void)
{
    const embed_i32 n = browse(0, UA_OBJECTS_FOLDER);
    TEST_ASSERT_EQUAL_INT32(1, n);
    return g_refs[0].target_id;
}

// Walk BrowseNames from the interface down and return the node the path names.
static embed_u32 node_at(const char *a, const char *b)
{
    embed_u32 id = interface_id();
    const char *const path[2] = {a, b};
    for (embed_word i = 0; i < 2 && path[i]; i++)
    {
        const embed_i32 n = browse(Euromap77V.ns, id);
        const OpcUaReference *r = child(g_refs, n, path[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(r, path[i]);
        id = r->target_id;
    }
    return id;
}

static embed_bool read_value(embed_u32 id, OpcUaVariant *out)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*out)));
    return em77_read(Euromap77V.ns, id, OPCUA_ATTR_VALUE, out);
}

// One Variable of the IMM_MES_Interface as OPC 40077 publishes it. It holds the parent of the Variable, its
// BrowseName and the Variant that its published DataType requires. It holds the ReferenceType and the TypeDefinition
// of the reference to it too.
struct PublishedLeaf
{
    const char *container;
    const char *sub;
    const char *name;
    int var_type;
    embed_u32 ref_type;
    embed_u32 type_def;
};

// MachineInformation (ns=1;i=5001, imm.xml:2418) reaches all eight by HasProperty. Manufacturer i=6004 and Model
// i=6005 are LocalizedText, and the other six are String. MachineStatus (i=5006, :2979) reaches IsPresent i=6007
// (Boolean) and MachineMode i=6008 (MachineModeEnumeration) by HasProperty.
//
// ActiveJob (i=5002, :917) reaches all eight by HasProperty. ExpectedCycleTime i=6175 is a Duration, NominalParts
// i=6003 is UInt64, and NumCavities i=6189 is UInt32. MouldId, JobName and JobDescription are String. Material i=6039
// and ProductName i=6088 are String arrays.
//
// ActiveJobValues (i=5013, :1371) reaches seven by HasComponent: the five UInt64 counters and the two Duration times.
// It reaches JobStatus i=6134 by HasProperty.
static const struct PublishedLeaf LEAF[] = {
    {"MachineInformation", EMBED_NULL, "Manufacturer", NOT_A_SCALAR, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"MachineInformation", EMBED_NULL, "Model", NOT_A_SCALAR, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"MachineInformation", EMBED_NULL, "SerialNumber", OPCUA_VAR_STRING, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"MachineInformation", EMBED_NULL, "ProductCode", OPCUA_VAR_STRING, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"MachineInformation", EMBED_NULL, "HardwareRevision", OPCUA_VAR_STRING, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"MachineInformation", EMBED_NULL, "SoftwareRevision", OPCUA_VAR_STRING, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"MachineInformation", EMBED_NULL, "DeviceRevision", OPCUA_VAR_STRING, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"MachineInformation", EMBED_NULL, "ManufacturerUri", OPCUA_VAR_STRING, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},

    {"MachineStatus", EMBED_NULL, "IsPresent", OPCUA_VAR_BOOL, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"MachineStatus", EMBED_NULL, "MachineMode", OPCUA_VAR_INT32, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},

    {"Jobs", "ActiveJob", "JobName", OPCUA_VAR_STRING, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"Jobs", "ActiveJob", "JobDescription", OPCUA_VAR_STRING, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"Jobs", "ActiveJob", "Material", NOT_A_SCALAR, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"Jobs", "ActiveJob", "ProductName", NOT_A_SCALAR, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"Jobs", "ActiveJob", "MouldId", OPCUA_VAR_STRING, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"Jobs", "ActiveJob", "ExpectedCycleTime", OPCUA_VAR_DOUBLE, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"Jobs", "ActiveJob", "NumCavities", OPCUA_VAR_UINT32, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
    {"Jobs", "ActiveJob", "NominalParts", OPCUA_VAR_UINT64, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},

    {"Jobs", "ActiveJobValues", "JobCycleCounter", OPCUA_VAR_UINT64, UA_HAS_COMPONENT, UA_BASE_DATA_VARIABLE_TYPE},
    {"Jobs", "ActiveJobValues", "MachineCycleCounter", OPCUA_VAR_UINT64, UA_HAS_COMPONENT, UA_BASE_DATA_VARIABLE_TYPE},
    {"Jobs", "ActiveJobValues", "LastCycleTime", OPCUA_VAR_DOUBLE, UA_HAS_COMPONENT, UA_BASE_DATA_VARIABLE_TYPE},
    {"Jobs", "ActiveJobValues", "AverageCycleTime", OPCUA_VAR_DOUBLE, UA_HAS_COMPONENT, UA_BASE_DATA_VARIABLE_TYPE},
    {"Jobs", "ActiveJobValues", "JobPartsCounter", OPCUA_VAR_UINT64, UA_HAS_COMPONENT, UA_BASE_DATA_VARIABLE_TYPE},
    {"Jobs", "ActiveJobValues", "JobGoodPartsCounter", OPCUA_VAR_UINT64, UA_HAS_COMPONENT, UA_BASE_DATA_VARIABLE_TYPE},
    {"Jobs", "ActiveJobValues", "JobBadPartsCounter", OPCUA_VAR_UINT64, UA_HAS_COMPONENT, UA_BASE_DATA_VARIABLE_TYPE},
    {"Jobs", "ActiveJobValues", "JobStatus", OPCUA_VAR_INT32, UA_HAS_PROPERTY, UA_PROPERTY_TYPE},
};
#define LEAF_N (EMBED_SIZEOF(LEAF) / EMBED_SIZEOF(LEAF[0]))

static const OpcUaReference *leaf_ref(const struct PublishedLeaf *l)
{
    const embed_i32 n = browse(Euromap77V.ns, node_at(l->container, l->sub));
    const OpcUaReference *r = child(g_refs, n, l->name);
    TEST_ASSERT_NOT_NULL_MESSAGE(r, l->name);
    return r;
}

// A client resolves the model by its namespace URI. The NodeSets publish these two ModelUri values, and neither
// NodeSet names euromap.org.
void test_the_namespace_uris_are_the_published_model_uris(void)
{
    TEST_ASSERT_EQUAL_STRING("http://opcfoundation.org/UA/PlasticsRubber/IMM2MES/", EUROMAP77_NS_URI);
    TEST_ASSERT_EQUAL_STRING("http://opcfoundation.org/UA/PlasticsRubber/GeneralTypes/", EUROMAP83_NS_URI);
}

// The two URIs name different models. Thus nothing may collapse them into one.
void test_the_two_namespace_uris_differ(void)
{
    TEST_ASSERT_TRUE((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (EUROMAP77_NS_URI), .other = (EUROMAP83_NS_URI),
                                  .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) != 0);
}

// GeneralTypes MachineModeEnumeration (ns=1;i=3011, gt.xml:1162): the Definition publishes six
// Fields - OTHER 0, AUTOMATIC 1, SEMI_AUTOMATIC 2, MANUAL 3, SETUP 4, SLEEP 5 - and its EnumValues
// Property (i=6181) carries ArrayDimensions="6". Thus five is the largest value the type defines.
void test_the_machine_mode_enumeration_is_the_published_one(void)
{
    TEST_ASSERT_EQUAL_INT(0, EM_MODE_OTHER);
    TEST_ASSERT_EQUAL_INT(1, EM_MODE_AUTOMATIC);
    TEST_ASSERT_EQUAL_INT(2, EM_MODE_SEMI_AUTOMATIC);
    TEST_ASSERT_EQUAL_INT(3, EM_MODE_MANUAL);
    TEST_ASSERT_EQUAL_INT(4, EM_MODE_SETUP);
    TEST_ASSERT_EQUAL_INT(5, EM_MODE_SLEEP);
}

// GeneralTypes JobStatusEnumeration (ns=1;i=3017, gt.xml:681): twelve Fields - OTHER 0,
// TRANSFERRED_ASSIGNED 1, SET_UP_ACTIVE 2, SET_UP_INTERRUPTED 3, SET_UP_FINISHED 4,
// START_UP_ACTIVE 5, JOB_IN_PRODUCTION 6, JOB_INTERRUPTED 7, JOB_FINISHED 8, TEAR_DOWN_ACTIVE 9,
// TEAR_DOWN_INTERRUPTED 10, TEAR_DOWN_FINISHED 11 - and EnumValues (i=6264) ArrayDimensions="12".
void test_the_job_status_enumeration_is_the_published_one(void)
{
    TEST_ASSERT_EQUAL_INT(0, EM_JOB_OTHER);
    TEST_ASSERT_EQUAL_INT(1, EM_JOB_TRANSFERRED_ASSIGNED);
    TEST_ASSERT_EQUAL_INT(2, EM_JOB_SET_UP_ACTIVE);
    TEST_ASSERT_EQUAL_INT(3, EM_JOB_SET_UP_INTERRUPTED);
    TEST_ASSERT_EQUAL_INT(4, EM_JOB_SET_UP_FINISHED);
    TEST_ASSERT_EQUAL_INT(5, EM_JOB_START_UP_ACTIVE);
    TEST_ASSERT_EQUAL_INT(6, EM_JOB_IN_PRODUCTION);
    TEST_ASSERT_EQUAL_INT(7, EM_JOB_INTERRUPTED);
    TEST_ASSERT_EQUAL_INT(8, EM_JOB_FINISHED);
    TEST_ASSERT_EQUAL_INT(9, EM_JOB_TEAR_DOWN_ACTIVE);
    TEST_ASSERT_EQUAL_INT(10, EM_JOB_TEAR_DOWN_INTERRUPTED);
    TEST_ASSERT_EQUAL_INT(11, EM_JOB_TEAR_DOWN_FINISHED);
}

// IMM_MES_InterfaceType (i=1007) reaches MachineInformation, MachineStatus and Jobs by HasComponent,
// and Jobs reaches ActiveJob (i=5002) and ActiveJobValues (i=5013) the same way. Each BrowseName below matches
// the NodeSet, and the counts are the subset that euromap77.h documents.
void test_the_browse_hierarchy_carries_the_published_browsenames(void)
{
    bind_machine();

    embed_i32 n = browse(Euromap77V.ns, interface_id());
    TEST_ASSERT_EQUAL_INT32(3, n);
    TEST_ASSERT_NOT_NULL(child(g_refs, n, "MachineInformation"));
    TEST_ASSERT_NOT_NULL(child(g_refs, n, "MachineStatus"));
    TEST_ASSERT_NOT_NULL(child(g_refs, n, "Jobs"));

    n = browse(Euromap77V.ns, node_at("Jobs", EMBED_NULL));
    TEST_ASSERT_EQUAL_INT32(2, n);
    TEST_ASSERT_NOT_NULL(child(g_refs, n, "ActiveJob"));
    TEST_ASSERT_NOT_NULL(child(g_refs, n, "ActiveJobValues"));

    TEST_ASSERT_EQUAL_INT32(8, browse(Euromap77V.ns, node_at("MachineInformation", EMBED_NULL)));
    TEST_ASSERT_EQUAL_INT32(2, browse(Euromap77V.ns, node_at("MachineStatus", EMBED_NULL)));
    TEST_ASSERT_EQUAL_INT32(8, browse(Euromap77V.ns, node_at("Jobs", "ActiveJob")));
    TEST_ASSERT_EQUAL_INT32(8, browse(Euromap77V.ns, node_at("Jobs", "ActiveJobValues")));

    for (embed_word i = 0; i < LEAF_N; i++)
    {
        (void)leaf_ref(&LEAF[i]);
    }
}

// The NodeSet declares the six containers UAObject and all 26 leaves UAVariable.
void test_the_containers_are_objects_and_the_leaves_are_variables(void)
{
    bind_machine();

    static const char *const CONTAINER[3] = {"MachineInformation", "MachineStatus", "Jobs"};
    const embed_i32 n = browse(Euromap77V.ns, interface_id());
    for (embed_word i = 0; i < 3; i++)
    {
        const OpcUaReference *r = child(g_refs, n, CONTAINER[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(r, CONTAINER[i]);
        TEST_ASSERT_EQUAL_UINT32(OPCUA_NODECLASS_OBJECT, r->node_class);
        TEST_ASSERT_EQUAL_UINT32(UA_HAS_COMPONENT, r->ref_type_id);
        TEST_ASSERT_EQUAL_UINT32(UA_BASE_OBJECT_TYPE, r->type_def_id);
    }

    const embed_i32 jn = browse(Euromap77V.ns, node_at("Jobs", EMBED_NULL));
    static const char *const JOB_CONTAINER[2] = {"ActiveJob", "ActiveJobValues"};
    for (embed_word i = 0; i < 2; i++)
    {
        const OpcUaReference *r = child(g_refs, jn, JOB_CONTAINER[i]);
        TEST_ASSERT_NOT_NULL_MESSAGE(r, JOB_CONTAINER[i]);
        TEST_ASSERT_EQUAL_UINT32(OPCUA_NODECLASS_OBJECT, r->node_class);
        TEST_ASSERT_EQUAL_UINT32(UA_HAS_COMPONENT, r->ref_type_id);
    }

    for (embed_word i = 0; i < LEAF_N; i++)
    {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(OPCUA_NODECLASS_VARIABLE, leaf_ref(&LEAF[i])->node_class, LEAF[i].name);
    }
}

// Per the NodeSet, 19 of the 26 leaves are HasProperty (46) references to PropertyType (68) nodes
// and only the seven HasComponent ones under ActiveJobValues are BaseDataVariableType (63).
void test_each_leaf_carries_the_reference_type_the_nodeset_publishes(void)
{
    bind_machine();
    for (embed_word i = 0; i < LEAF_N; i++)
    {
        const OpcUaReference *r = leaf_ref(&LEAF[i]);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(LEAF[i].ref_type, r->ref_type_id, LEAF[i].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(LEAF[i].type_def, r->type_def_id, LEAF[i].name);
    }
}

// The published DataType of each leaf fixes its Variant. UInt64 is for the five job counters and NominalParts, and
// UInt32 is for NumCavities. Double is for the three Durations (Part 3 sec 8.13), and Int32 is for the two
// enumerations (Part 6 sec 5.2.4). Boolean is for IsPresent, and String is for the rest.
void test_each_leaf_serves_the_variant_its_published_datatype_requires(void)
{
    bind_machine();
    for (embed_word i = 0; i < LEAF_N; i++)
    {
        if (LEAF[i].var_type == NOT_A_SCALAR)
        {
            continue;
        }
        OpcUaVariant v;
        TEST_ASSERT_TRUE_MESSAGE(read_value(leaf_ref(&LEAF[i])->target_id, &v), LEAF[i].name);
        TEST_ASSERT_EQUAL_INT_MESSAGE(LEAF[i].var_type, v.type, LEAF[i].name);
    }
}

// Every Read returns what the bound model holds, for each leaf the model can carry.
void test_every_value_comes_from_the_bound_model(void)
{
    bind_machine();

    struct
    {
        const char *container;
        const char *sub;
        const char *name;
        const char *want;
    } static const STR[] = {
        {"MachineInformation", EMBED_NULL, "Manufacturer", "ACME Machines"},
        {"MachineInformation", EMBED_NULL, "Model", "IMM-250"},
        {"MachineInformation", EMBED_NULL, "SerialNumber", "SN-0001"},
        {"MachineInformation", EMBED_NULL, "ProductCode", "PC-42"},
        {"MachineInformation", EMBED_NULL, "HardwareRevision", "HW1"},
        {"MachineInformation", EMBED_NULL, "SoftwareRevision", "SW2"},
        {"MachineInformation", EMBED_NULL, "DeviceRevision", "DR3"},
        {"MachineInformation", EMBED_NULL, "ManufacturerUri", "http://acme.example/"},
        {"Jobs", "ActiveJob", "JobName", "JOB-7"},
        {"Jobs", "ActiveJob", "JobDescription", "front bezel"},
        {"Jobs", "ActiveJob", "Material", "PA66-GF30"},
        {"Jobs", "ActiveJob", "ProductName", "bezel"},
        {"Jobs", "ActiveJob", "MouldId", "M-19"},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(STR) / EMBED_SIZEOF(STR[0]); i++)
    {
        const embed_i32 n = browse(Euromap77V.ns, node_at(STR[i].container, STR[i].sub));
        const OpcUaReference *r = child(g_refs, n, STR[i].name);
        TEST_ASSERT_NOT_NULL_MESSAGE(r, STR[i].name);
        OpcUaVariant v;
        TEST_ASSERT_TRUE_MESSAGE(read_value(r->target_id, &v), STR[i].name);
        TEST_ASSERT_EQUAL_INT32_MESSAGE(
            (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (STR[i].want), .cap = MMGR_CARCER_MAX), v.str_len,
            STR[i].name);
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(STR[i].want, v.str, (embed_word)v.str_len, STR[i].name);
    }

    struct
    {
        const char *sub;
        const char *name;
        embed_u64 want;
    } static const U64[] = {
        {"ActiveJob", "NominalParts", 100000ull},
        {"ActiveJobValues", "JobCycleCounter", 1234ull},
        {"ActiveJobValues", "MachineCycleCounter", 9876543210ull},
        {"ActiveJobValues", "JobPartsCounter", 4936ull},
        {"ActiveJobValues", "JobGoodPartsCounter", 4900ull},
        {"ActiveJobValues", "JobBadPartsCounter", 36ull},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(U64) / EMBED_SIZEOF(U64[0]); i++)
    {
        const embed_i32 n = browse(Euromap77V.ns, node_at("Jobs", U64[i].sub));
        const OpcUaReference *r = child(g_refs, n, U64[i].name);
        TEST_ASSERT_NOT_NULL_MESSAGE(r, U64[i].name);
        OpcUaVariant v;
        TEST_ASSERT_TRUE_MESSAGE(read_value(r->target_id, &v), U64[i].name);
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(U64[i].want, v.u64, U64[i].name);
    }

    struct
    {
        const char *sub;
        const char *name;
        double want;
    } static const F64[] = {
        {"ActiveJob", "ExpectedCycleTime", 12500.0},
        {"ActiveJobValues", "LastCycleTime", 12250.0},
        {"ActiveJobValues", "AverageCycleTime", 12750.0},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(F64) / EMBED_SIZEOF(F64[0]); i++)
    {
        const embed_i32 n = browse(Euromap77V.ns, node_at("Jobs", F64[i].sub));
        const OpcUaReference *r = child(g_refs, n, F64[i].name);
        TEST_ASSERT_NOT_NULL_MESSAGE(r, F64[i].name);
        OpcUaVariant v;
        TEST_ASSERT_TRUE_MESSAGE(read_value(r->target_id, &v), F64[i].name);
        // The value goes through with no conversion. Thus the bits are equal.
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(&F64[i].want, &v.f64, EMBED_SIZEOF(v.f64), F64[i].name);
    }

    OpcUaVariant v;
    const embed_i32 sn = browse(Euromap77V.ns, node_at("MachineStatus", EMBED_NULL));
    TEST_ASSERT_TRUE(read_value(child(g_refs, sn, "MachineMode")->target_id, &v));
    TEST_ASSERT_EQUAL_INT32((embed_i32)EM_MODE_AUTOMATIC, v.i32);
    TEST_ASSERT_TRUE(read_value(child(g_refs, sn, "IsPresent")->target_id, &v));
    TEST_ASSERT_TRUE(v.b);

    const embed_i32 an = browse(Euromap77V.ns, node_at("Jobs", "ActiveJob"));
    TEST_ASSERT_TRUE(read_value(child(g_refs, an, "NumCavities")->target_id, &v));
    TEST_ASSERT_EQUAL_UINT32(4u, v.u32);

    const embed_i32 vn = browse(Euromap77V.ns, node_at("Jobs", "ActiveJobValues"));
    TEST_ASSERT_TRUE(read_value(child(g_refs, vn, "JobStatus")->target_id, &v));
    TEST_ASSERT_EQUAL_INT32((embed_i32)EM_JOB_IN_PRODUCTION, v.i32);
}

// The counters are UInt64. Thus every one of the 64 bits has to survive the read: 2^64-1 truncated to
// 32 bits reads 4294967295, and 2^32 reads 0.
void test_the_counters_keep_the_full_published_uint64_width(void)
{
    static const embed_u64 WIDE[] = {0ull, 4294967295ull, 4294967296ull, 18446744073709551615ull};
    for (embed_word w = 0; w < EMBED_SIZEOF(WIDE) / EMBED_SIZEOF(WIDE[0]); w++)
    {
        bind_machine();
        g_imm.active_job_values.machine_cycle_counter = WIDE[w];
        g_imm.active_job.nominal_parts = WIDE[w];

        OpcUaVariant v;
        const embed_i32 vn = browse(Euromap77V.ns, node_at("Jobs", "ActiveJobValues"));
        TEST_ASSERT_TRUE(read_value(child(g_refs, vn, "MachineCycleCounter")->target_id, &v));
        TEST_ASSERT_EQUAL_UINT64(WIDE[w], v.u64);

        const embed_i32 an = browse(Euromap77V.ns, node_at("Jobs", "ActiveJob"));
        TEST_ASSERT_TRUE(read_value(child(g_refs, an, "NominalParts")->target_id, &v));
        TEST_ASSERT_EQUAL_UINT64(WIDE[w], v.u64);
    }
}

// euromap77.h:142-145: the resolvers read straight out of the caller's struct. Thus a value changed
// after the bind is the value the next Read returns, with no rebind.
void test_a_read_follows_the_model_without_a_rebind(void)
{
    bind_machine();
    const embed_i32 vn = browse(Euromap77V.ns, node_at("Jobs", "ActiveJobValues"));
    const embed_u32 cycles = child(g_refs, vn, "JobCycleCounter")->target_id;

    OpcUaVariant v;
    TEST_ASSERT_TRUE(read_value(cycles, &v));
    TEST_ASSERT_EQUAL_UINT64(1234ull, v.u64);

    g_imm.active_job_values.job_cycle_counter = 1235ull;
    TEST_ASSERT_TRUE(read_value(cycles, &v));
    TEST_ASSERT_EQUAL_UINT64(1235ull, v.u64);
}

// euromap77.h:145: "String fields may be null (served as an empty String)" - an empty String, not a
// null pointer a caller would dereference.
void test_absent_strings_read_as_empty(void)
{
    bind_machine();
    g_imm.info.model = EMBED_NULL;
    g_imm.active_job.job_name = EMBED_NULL;

    const embed_i32 n = browse(Euromap77V.ns, node_at("MachineInformation", EMBED_NULL));
    OpcUaVariant v;
    TEST_ASSERT_TRUE(read_value(child(g_refs, n, "Model")->target_id, &v));
    TEST_ASSERT_EQUAL_INT(OPCUA_VAR_STRING, v.type);
    TEST_ASSERT_EQUAL_INT32(0, v.str_len);
    TEST_ASSERT_NOT_NULL(v.str);

    const embed_i32 an = browse(Euromap77V.ns, node_at("Jobs", "ActiveJob"));
    TEST_ASSERT_TRUE(read_value(child(g_refs, an, "JobName")->target_id, &v));
    TEST_ASSERT_EQUAL_INT32(0, v.str_len);
    TEST_ASSERT_NOT_NULL(v.str);
}

// euromap77.h:148: name is the "IMM_MES_Interface BrowseName / DisplayName". Thus the bound name is
// what a Browse of the Objects folder reports, and a null one falls back to the type's own name.
void test_the_interface_name_comes_from_the_bound_model(void)
{
    bind_machine();
    g_imm.name = "IMM-250 line 3";
    TEST_ASSERT_EQUAL_INT32(1, browse(0, UA_OBJECTS_FOLDER));
    TEST_ASSERT_EQUAL_STRING("IMM-250 line 3", g_refs[0].browse_name);
    TEST_ASSERT_EQUAL_STRING(g_refs[0].browse_name, g_refs[0].display_name);

    g_imm.name = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT32(1, browse(0, UA_OBJECTS_FOLDER));
    TEST_ASSERT_EQUAL_STRING("IMM_MES_Interface", g_refs[0].browse_name);
}

// The Objects folder is ns0 i=85, and Organizes is i=35. A client that starts at the root reaches the interface
// only through that one reference.
void test_the_objects_folder_organizes_the_interface(void)
{
    bind_machine();
    TEST_ASSERT_EQUAL_INT32(1, browse(0, UA_OBJECTS_FOLDER));
    TEST_ASSERT_EQUAL_UINT32(UA_ORGANIZES, g_refs[0].ref_type_id);
    TEST_ASSERT_EQUAL_UINT32(OPCUA_NODECLASS_OBJECT, g_refs[0].node_class);
    TEST_ASSERT_TRUE(g_refs[0].is_forward);
    TEST_ASSERT_EQUAL_UINT(Euromap77V.ns, g_refs[0].target_ns);
}

// Every reference the model hands out points forward into the model's own namespace, and names its
// target the same way twice.
void test_every_reference_is_forward_and_in_the_models_namespace(void)
{
    bind_machine();
    const embed_u32 container[] = {
        interface_id(),
        node_at("MachineInformation", EMBED_NULL),
        node_at("MachineStatus", EMBED_NULL),
        node_at("Jobs", EMBED_NULL),
        node_at("Jobs", "ActiveJob"),
        node_at("Jobs", "ActiveJobValues"),
    };
    for (embed_word c = 0; c < EMBED_SIZEOF(container) / EMBED_SIZEOF(container[0]); c++)
    {
        const embed_i32 n = browse(Euromap77V.ns, container[c]);
        TEST_ASSERT_TRUE(n > 0);
        for (embed_i32 i = 0; i < n; i++)
        {
            TEST_ASSERT_TRUE(g_refs[i].is_forward);
            TEST_ASSERT_EQUAL_UINT(Euromap77V.ns, g_refs[i].target_ns);
            TEST_ASSERT_EQUAL_UINT(Euromap77V.ns, g_refs[i].browse_name_ns);
            TEST_ASSERT_EQUAL_STRING(g_refs[i].browse_name, g_refs[i].display_name);
        }
    }
}

// euromap77.h:161-166: a node outside the model returns false. Thus the server answers
// BadNodeIdUnknown instead of a value that belongs to something else.
void test_reads_outside_the_model_are_refused(void)
{
    bind_machine();
    const embed_u32 root = interface_id();
    const embed_i32 n = browse(Euromap77V.ns, node_at("MachineInformation", EMBED_NULL));
    const embed_u32 manufacturer = child(g_refs, n, "Manufacturer")->target_id;
    OpcUaVariant v;

    TEST_ASSERT_FALSE(em77_read(Euromap77V.ns, 1u, OPCUA_ATTR_VALUE, &v));
    TEST_ASSERT_FALSE(em77_read(Euromap77V.ns, root, OPCUA_ATTR_VALUE, &v));
    TEST_ASSERT_FALSE(em77_read((embed_u16)(Euromap77V.ns + 1u), manufacturer, OPCUA_ATTR_VALUE, &v));
    TEST_ASSERT_FALSE(em77_read(Euromap77V.ns, manufacturer, OPCUA_ATTR_VALUE + 1u, &v));
}

// euromap77.h:168-174: a node outside the model browses to -1, which is not the 0 a childless node
// in the model would report.
void test_browse_outside_the_model_is_refused(void)
{
    bind_machine();
    const embed_u32 root = interface_id();
    const embed_i32 n = browse(Euromap77V.ns, node_at("MachineInformation", EMBED_NULL));
    const embed_u32 manufacturer = child(g_refs, n, "Manufacturer")->target_id;

    TEST_ASSERT_EQUAL_INT32(-1, browse(Euromap77V.ns, manufacturer));
    TEST_ASSERT_EQUAL_INT32(-1, browse(Euromap77V.ns, 1u));
    TEST_ASSERT_EQUAL_INT32(-1, browse((embed_u16)(Euromap77V.ns + 1u), root));
}

// euromap77.c:64-66: a Read or Browse before the bind is a clean miss. Thus the server never
// dereferences a model that is not there.
void test_an_unbound_model_serves_nothing(void)
{
    Euromap77V.bind_args.imm = EMBED_NULL;
    Euromap77.bind(protocore_euromap77_span());
    OpcUaVariant v;
    TEST_ASSERT_FALSE(em77_read(Euromap77V.ns, 7101u, OPCUA_ATTR_VALUE, &v));
    TEST_ASSERT_EQUAL_INT32(-1, browse(0, UA_OBJECTS_FOLDER));
    TEST_ASSERT_EQUAL_INT32(-1, browse(Euromap77V.ns, 7000u));
    bind_machine();
}

// The window decides which references the handler writes: a short one at index 3 holds the fourth to the sixth, and
// an empty one holds none. Each call gives the count of all eight.
void test_browse_respects_the_caller_bound(void)
{
    bind_machine();
    const embed_u32 info = node_at("MachineInformation", EMBED_NULL);
    TEST_ASSERT_EQUAL_INT32(8, browse(Euromap77V.ns, info));

    OpcUaReference few[3];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (few), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(few)));
    const OpcUaBrowseWindow middle = {few, 3u, 3u};
    TEST_ASSERT_EQUAL_INT32(8, em77_browse(Euromap77V.ns, info, &middle));
    for (embed_u32 i = 0; i < 3u; i++)
    {
        TEST_ASSERT_EQUAL_STRING(g_refs[3u + i].browse_name, few[i].browse_name);
        TEST_ASSERT_EQUAL_UINT32(g_refs[3u + i].target_id, few[i].target_id);
    }

    OpcUaReference one[1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (one), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(one)));
    const OpcUaBrowseWindow empty = {one, 0u, 0u};
    TEST_ASSERT_EQUAL_INT32(8, em77_browse(Euromap77V.ns, info, &empty));
    TEST_ASSERT_NULL(one[0].browse_name);
}

// An install with no model serves nothing, and one with a model serves it.
void test_the_install_binds_the_model(void)
{
    Euromap77V.install_args.imm = EMBED_NULL;
    Euromap77.install(protocore_euromap77_span());
    TEST_ASSERT_EQUAL_INT32(-1, browse(0, 85));
    Euromap77V.install_args.imm = &g_imm;
    Euromap77.install(protocore_euromap77_span());
    TEST_ASSERT_TRUE(Euromap77V.ok);
    TEST_ASSERT_EQUAL_INT32(1, browse(0, 85));
    TEST_ASSERT_EQUAL_INT32(-1, browse(0, 86));
}
