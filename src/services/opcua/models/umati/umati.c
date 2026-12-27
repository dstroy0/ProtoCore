// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file umati.c
 * @brief umati (OPC UA for Machine Tools, OPC 40501-1) MachineTool model - resolver implementation.
 *
 * A fixed node table, with no heap. Each container node answers a Browse with the ReferenceDescriptions of its
 * children: MachineTool, Identification, `Monitoring` and its objects, Production and Notification. Each leaf
 * Variable answers a Read from the bound UmatiMachineTool struct. The Objects folder (ns0 i=85) organizes the
 * MachineTool. Thus a client finds it from the root.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_UMATI

#include "cellularum_laboro/cellularum_laboro.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "services/opcua/models/umati/umati.h"
#include "services/opcua/opcua.h"

// ---------------------------------------------------------------------------
// Node identifiers
// ---------------------------------------------------------------------------
// The nodes are in namespace PROTOCORE_UMATI_NS. The id of an Object ends in 0, and the ids of its variables count
// up from it.
enum : embed_u32 // NOSONAR(cpp:S3642): the node ids are bare embed_u32 values in arithmetic and in wire compares.
                 // An enum class would force a cast at each use.
{
    MACHINETOOL = 5000,

    IDENTIFICATION = 5100,
    ID_MANUFACTURER = 5101,
    ID_MODEL = 5102,
    ID_SERIAL = 5103,
    ID_YEAR = 5104,
    ID_SWREV = 5105,
    ID_PRODURI = 5106,

    MONITORING = 5200,
    MON_MACHINE = 5210,
    MON_OPMODE = 5211,
    MON_POWERON = 5212,
    MON_CHANNEL = 5220,
    CH_STATE = 5221,
    CH_FEEDOVR = 5222,
    CH_RAPIDOVR = 5223,
    CH_ACTIVEPROG = 5224,
    MON_SPINDLE = 5230,
    SP_SPEED = 5231,
    SP_OVERRIDE = 5232,
    SP_ROTATING = 5233,
    MON_AXIS_X = 5240,
    AX_X_POS = 5241,
    MON_AXIS_Y = 5250,
    AX_Y_POS = 5251,
    MON_AXIS_Z = 5260,
    AX_Z_POS = 5261,

    PRODUCTION = 5300,
    PROD_ACTIVEPROG = 5301,      // an Object (ProductionActiveProgramType), not a value
    PROD_ACTIVEPROG_NAME = 5303, // its Name property, which is where the program string lives
    PROD_STATISTICS = 5310,      // ProductionStatisticsType, which owns the part counter
    PROD_PARTCOUNT = 5311,       // published as PartsProducedInLifetime

    NOTIFICATION = 5400,
    NOTIF_MESSAGE = 5401,
    NOTIF_SEVERITY = 5402,
};

// The ObjectTypes that Opc.Ua.MachineTool.NodeSet2.xml publishes for the containers above, at their ids in the
// MachineTool namespace. The <MonitoredElement> placeholder of MonitoringType has the type ElementMonitoringType.
// It is the nearest published base for an axis.
enum : embed_u32 // NOSONAR(cpp:S3642): as above, node ids used as bare embed_u32
{
    MT_NOTIFICATION_TYPE = 7,
    MT_IDENTIFICATION_TYPE = 11,
    MT_MONITORING_TYPE = 14,
    MT_CHANNEL_MONITORING_TYPE = 16,
    MT_PRODUCTION_STATISTICS_TYPE = 20,
    MT_PRODUCTION_TYPE = 21,
    MT_SPINDLE_MONITORING_TYPE = 22,
    MT_ELEMENT_MONITORING_TYPE = 23,
    MT_MACHINE_OPERATION_MONITORING_TYPE = 26,
    MT_PRODUCTION_ACTIVE_PROGRAM_TYPE = 32,
};

// All MachineTool model state, owned by one instance (internal linkage): the bound machine-data
// pointer the resolvers read from. Null until protocore_umati_bind(); a Read/Browse before binding is a clean
// miss (BadNodeIdUnknown). Thus the server never dereferences a null model.
typedef struct
{
    const UmatiMachineTool *mt;
    embed_u16 ns; // the index the server gave UMATI_NS_URI
} UmatiCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define UMATI_OFF_CTX 0u
EMBED_STATIC_ASSERT(UMATI_OFF_CTX + EMBED_SIZEOF(UmatiCtx) <= PROTOCORE_UMATI_BORROW,
                    "PROTOCORE_UMATI_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(UMATI_OFF_CTX % EMBED_ALIGNOF(UmatiCtx) == 0,
                    "UMATI_OFF_CTX is not a multiple of alignof(UmatiCtx) - UMATI_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define UMATI_CTX(w)                                                                                                   \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const UmatiCtx *)(const void *)((w) + UMATI_OFF_CTX),                                       \
        default: (UmatiCtx *)(void *)((w) + UMATI_OFF_CTX))

// --- Variant fillers (leaf values) -----------------------------------------
static void set_str(OpcUaVariant *o, const char *s)
{
    o->type = OPCUA_VAR_STRING;
    o->str = s ? s : "";
    o->str_len = (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = o->str,
                                       .cap = 0xFFFF); // bound the scan: a model string is a caller-owned C string
}
static void set_u32(OpcUaVariant *o, embed_u32 v)
{
    o->type = OPCUA_VAR_UINT32;
    o->u32 = v;
}
static void set_i32(OpcUaVariant *o, embed_i32 v)
{
    o->type = OPCUA_VAR_INT32;
    o->i32 = v;
}
static void set_f64(OpcUaVariant *o, double v)
{
    o->type = OPCUA_VAR_DOUBLE;
    o->f64 = v;
}
static void set_bool(OpcUaVariant *o, embed_bool v)
{
    o->type = OPCUA_VAR_BOOL;
    o->b = v;
}

// --- Browse helpers --------------------------------------------------------
// Lists the ReferenceDescription at index @p n in @p window when the index is inside it, and gives the next index.
// BrowseName + DisplayName share @p name; every reference is a forward HasComponent (containment) unless @p organizes
// (the Objects->MachineTool link).
static embed_i32 add_ref(const UmatiCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 target_id,
                         const char *name, embed_u32 node_class, embed_u32 ref_type, embed_u16 type_ns,
                         embed_u32 type_def)
{
    // Explicit cast: the index of a reference is not negative
    OpcUaReference *const r = protocore_opcua_browse_entry(window, (embed_u32)n);
    if (!r)
    {
        return n + 1;
    }
    r->ref_type_id = ref_type;
    r->is_forward = EMBED_TRUE;
    r->target_ns = c->ns;
    r->target_id = target_id;
    r->browse_name_ns = c->ns;
    r->browse_name = name;
    r->display_name = name;
    r->node_class = node_class;
    r->type_def_ns = type_ns;
    r->type_def_id = type_def;
    return n + 1;
}
// A container MachineTool gives a type of its own, at that type's id in this model's namespace.
static embed_i32 add_typed_obj(const UmatiCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                               const char *name, embed_u32 type_id)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_OBJECT, OPCUA_REFTYPE_HAS_COMPONENT, c->ns, type_id);
}
// Identification is an add-in, and not a component. Machinery and MachineTool both put it on the machine by
// HasAddIn (Part 3). Thus a client that follows HasComponent never reaches it.
static embed_i32 add_addin(const UmatiCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                           const char *name, embed_u32 type_id)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_OBJECT, OPCUA_REFTYPE_HAS_ADDIN, c->ns, type_id);
}
// A nameplate leaf: MachineryItemIdentificationType reaches every one of its by HasProperty.
static embed_i32 add_prop(const UmatiCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                          const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_VARIABLE, OPCUA_REFTYPE_HAS_PROPERTY, 0,
                   OPCUA_TYPEDEF_PROPERTY);
}
static embed_i32 add_obj(const UmatiCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                         const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_OBJECT, OPCUA_REFTYPE_HAS_COMPONENT, 0,
                   OPCUA_TYPEDEF_BASE_OBJECT);
}
static embed_i32 add_var(const UmatiCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                         const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_VARIABLE, OPCUA_REFTYPE_HAS_COMPONENT, 0,
                   OPCUA_TYPEDEF_BASE_DATA_VARIABLE);
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_UMATI_BORROW persistent bytes
} UmatiOwnCtx;
static UmatiOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(umati_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_UMATI_BORROW));
LocusCarcerum(umati_span_site, MMGR_MINIMUM_SECURITY(umati_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_umati_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span =
            (embed_u8 *)protocore_plain_persist_from(&umati_span_site.umati_span_cells, PROTOCORE_UMATI_BORROW);
    }
    return s_own.span;
}

void protocore_umati_bind(embed_u8 *work, const UmatiMachineTool *mt)
{

    UMATI_CTX(work)->mt = mt;
    // The server owns the NamespaceArray (Part 3 sec 8.2.2). Thus the nodes use the index that the server gave to
    // the URI of the model, and not a number of the model.
    UMATI_CTX(work)->ns = protocore_opcua_namespace_index(UMATI_NS_URI);
}

// OPC UA Part 4 sec 5.11.2: Read is a Server service over the Server's AddressSpace. Thus this is the
// server's OpcUaReadHandler contract and not an entry of this module's own.
static embed_bool umati_read(embed_u16 ns, embed_u32 id, embed_u32 attribute, OpcUaVariant *out)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    embed_u8 *work = protocore_umati_span();
    const UmatiMachineTool *mt = UMATI_CTX(work)->mt;
    if (!mt || ns != UMATI_CTX(work)->ns || attribute != OPCUA_ATTR_VALUE)
    {
        return EMBED_FALSE;
    }
    switch (id)
    {
    // Identification
    case ID_MANUFACTURER:
        set_str(out, mt->ident.manufacturer);
        return EMBED_TRUE;
    case ID_MODEL:
        set_str(out, mt->ident.model);
        return EMBED_TRUE;
    case ID_SERIAL:
        set_str(out, mt->ident.serial_number);
        return EMBED_TRUE;
    case ID_YEAR:
        set_u32(out, mt->ident.year_of_construction);
        return EMBED_TRUE;
    case ID_SWREV:
        set_str(out, mt->ident.software_revision);
        return EMBED_TRUE;
    case ID_PRODURI:
        set_str(out, mt->ident.product_instance_uri);
        return EMBED_TRUE;
    // `Monitoring` / MachineTool
    case MON_OPMODE:
        set_i32(out, (embed_i32)mt->operation_mode);
        return EMBED_TRUE;
    case MON_POWERON:
        set_f64(out, mt->power_on_duration_s);
        return EMBED_TRUE;
    // `Monitoring` / Channel
    case CH_STATE:
        set_i32(out, (embed_i32)mt->channel.state);
        return EMBED_TRUE;
    case CH_FEEDOVR:
        set_f64(out, mt->channel.feed_override);
        return EMBED_TRUE;
    case CH_RAPIDOVR:
        set_f64(out, mt->channel.rapid_override);
        return EMBED_TRUE;
    case CH_ACTIVEPROG:
        set_str(out, mt->channel.active_program);
        return EMBED_TRUE;
    // `Monitoring` / Spindle
    case SP_SPEED:
        set_f64(out, mt->spindle.rotation_speed);
        return EMBED_TRUE;
    case SP_OVERRIDE:
        set_f64(out, mt->spindle.override_value);
        return EMBED_TRUE;
    case SP_ROTATING:
        set_bool(out, mt->spindle.is_rotating);
        return EMBED_TRUE;
    // `Monitoring` / Axes
    case AX_X_POS:
        set_f64(out, mt->axis_x.actual_position);
        return EMBED_TRUE;
    case AX_Y_POS:
        set_f64(out, mt->axis_y.actual_position);
        return EMBED_TRUE;
    case AX_Z_POS:
        set_f64(out, mt->axis_z.actual_position);
        return EMBED_TRUE;
    // Production. ActiveProgram is an Object. Thus it has no value of its own: the program string is
    // its Name property, which is where ProductionActiveProgramType puts it.
    case PROD_ACTIVEPROG_NAME:
        set_str(out, mt->active_program);
        return EMBED_TRUE;
    case PROD_PARTCOUNT:
        set_u32(out, mt->produced_part_count);
        return EMBED_TRUE;
    // Notification
    case NOTIF_MESSAGE:
        set_str(out, mt->message_text);
        return EMBED_TRUE;
    case NOTIF_SEVERITY:
        set_u32(out, mt->message_severity);
        return EMBED_TRUE;
    default:
        return EMBED_FALSE;
    }
}

// OPC UA Part 4 sec 5.9.2: Browse is a Server service that discovers a Node's References. Thus this is
// the server's OpcUaBrowseHandler contract and not an entry of this module's own.
static embed_i32 umati_browse(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    embed_u8 *work = protocore_umati_span();
    const UmatiCtx *c = UMATI_CTX(work);
    const UmatiMachineTool *mt = c->mt;
    if (!mt)
    {
        return -1;
    }

    // The Objects folder (ns0 i=85) organizes the MachineTool. Thus a client finds it from the root.
    if (ns == 0 && id == 85)
    {
        return add_ref(c, window, 0, MACHINETOOL, mt->name ? mt->name : "MachineTool", OPCUA_NODECLASS_OBJECT,
                       OPCUA_REFTYPE_ORGANIZES, 0, OPCUA_TYPEDEF_BASE_OBJECT);
    }

    if (ns != UMATI_CTX(work)->ns)
    {
        return -1;
    }

    embed_i32 n = 0;
    switch (id)
    {
    case MACHINETOOL:
        n = add_addin(c, window, n, IDENTIFICATION, "Identification", MT_IDENTIFICATION_TYPE);
        n = add_typed_obj(c, window, n, MONITORING, "Monitoring", MT_MONITORING_TYPE);
        n = add_typed_obj(c, window, n, PRODUCTION, "Production", MT_PRODUCTION_TYPE);
        n = add_typed_obj(c, window, n, NOTIFICATION, "Notification", MT_NOTIFICATION_TYPE);
        return n;
    case IDENTIFICATION:
        n = add_prop(c, window, n, ID_MANUFACTURER, "Manufacturer");
        n = add_prop(c, window, n, ID_MODEL, "Model");
        n = add_prop(c, window, n, ID_SERIAL, "SerialNumber");
        n = add_prop(c, window, n, ID_YEAR, "YearOfConstruction");
        n = add_prop(c, window, n, ID_SWREV, "SoftwareRevision");
        n = add_prop(c, window, n, ID_PRODURI, "ProductInstanceUri");
        return n;
    case MONITORING:
        n = add_typed_obj(c, window, n, MON_MACHINE, "MachineTool", MT_MACHINE_OPERATION_MONITORING_TYPE);
        n = add_typed_obj(c, window, n, MON_CHANNEL, "Channel", MT_CHANNEL_MONITORING_TYPE);
        n = add_typed_obj(c, window, n, MON_SPINDLE, "Spindle", MT_SPINDLE_MONITORING_TYPE);
        n = add_typed_obj(c, window, n, MON_AXIS_X, "Axis_X", MT_ELEMENT_MONITORING_TYPE);
        n = add_typed_obj(c, window, n, MON_AXIS_Y, "Axis_Y", MT_ELEMENT_MONITORING_TYPE);
        n = add_typed_obj(c, window, n, MON_AXIS_Z, "Axis_Z", MT_ELEMENT_MONITORING_TYPE);
        return n;
    case MON_MACHINE:
        n = add_var(c, window, n, MON_OPMODE, "OperationMode");
        n = add_var(c, window, n, MON_POWERON, "PowerOnDuration");
        return n;
    case MON_CHANNEL:
        n = add_var(c, window, n, CH_STATE, "ChannelState");
        n = add_var(c, window, n, CH_FEEDOVR, "FeedOverride");
        n = add_var(c, window, n, CH_RAPIDOVR, "RapidOverride");
        n = add_var(c, window, n, CH_ACTIVEPROG, "ActiveProgram");
        return n;
    case MON_SPINDLE:
        n = add_var(c, window, n, SP_SPEED, "RotationSpeed");
        n = add_var(c, window, n, SP_OVERRIDE, "Override");
        n = add_var(c, window, n, SP_ROTATING, "IsRotating");
        return n;
    case MON_AXIS_X:
        return add_var(c, window, 0, AX_X_POS, "ActualPosition");
    case MON_AXIS_Y:
        return add_var(c, window, 0, AX_Y_POS, "ActualPosition");
    case MON_AXIS_Z:
        return add_var(c, window, 0, AX_Z_POS, "ActualPosition");
    case PRODUCTION:
        // ProductionType reaches an ActiveProgram object and a Statistics object. The name of the program and the
        // part counter are on those two objects, and not on Production.
        n = add_typed_obj(c, window, n, PROD_ACTIVEPROG, "ActiveProgram", MT_PRODUCTION_ACTIVE_PROGRAM_TYPE);
        n = add_typed_obj(c, window, n, PROD_STATISTICS, "Statistics", MT_PRODUCTION_STATISTICS_TYPE);
        return n;
    case PROD_ACTIVEPROG:
        return add_prop(c, window, 0, PROD_ACTIVEPROG_NAME, "Name");
    case PROD_STATISTICS:
        n = add_var(c, window, n, PROD_PARTCOUNT, "PartsProducedInLifetime");
        return n;
    case NOTIFICATION:
        n = add_var(c, window, n, NOTIF_MESSAGE, "ActiveMessage");
        n = add_var(c, window, n, NOTIF_SEVERITY, "Severity");
        return n;
    default:
        return -1; // a leaf Variable (no children) or an unknown node
    }
}

void protocore_umati_install(embed_u8 *work, const UmatiMachineTool *mt)
{

    Umati.bind(work, mt);
    protocore_opcua_set_read_handler(umati_read);
    protocore_opcua_set_browse_handler(umati_browse);
}

#endif // PROTOCORE_ENABLE_UMATI
