// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file robotics.c
 * @brief OPC UA for Robotics (OPC 40010-1) MotionDeviceSystem model - resolver implementation.
 *
 * A fixed node table, with no heap. Each container node answers a Browse with the ReferenceDescriptions of its
 * children. The containers are MotionDeviceSystem, the MotionDevices, Controllers and SafetyStates folders,
 * MotionDevice, ParameterSet, Axes, each Axis_k, Controller, Software and SafetyState. Each leaf Variable answers a
 * Read from the bound RoboticsMotionDeviceSystem struct. The Objects folder (ns0 i=85) organizes the
 * MotionDeviceSystem, where a client finds it from the root. The axes are parametric: Axis_k is at
 * AXIS_BASE + k*10 (k = 1..axis_count), and its four variables are at +1..+4.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_ROBOTICS

#include "cellularum_laboro/cellularum_laboro.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "services/opcua/models/robotics/robotics.h"
#include "services/opcua/opcua.h"

// ---------------------------------------------------------------------------
// Node identifiers
// ---------------------------------------------------------------------------
// The nodes are in namespace PROTOCORE_ROBOTICS_NS. The id of an Object ends in 0, and the ids of its variables count
// up from it.
enum : embed_u32 // NOSONAR(cpp:S3642): the node ids are bare embed_u32 values in arithmetic and in wire compares.
                 // An enum class would force a cast at each use.
{
    MOTIONDEVICESYSTEM = 6000,

    MOTIONDEVICES = 6100, // Folder

    MOTIONDEVICE = 6200,
    MD_MANUFACTURER = 6201,
    MD_MODEL = 6202,
    MD_PRODUCTCODE = 6203,
    MD_SERIAL = 6204,
    MD_CATEGORY = 6205,
    MD_PARAMSET = 6210,
    MDP_ONPATH = 6211,
    MDP_INCONTROL = 6212,
    MDP_SPEEDOVERRIDE = 6213,
    MD_AXES = 6300, // Folder

    // Axes: Axis_k object = AXIS_BASE + k*10 (k = 1..axis_count); its vars at +1..+4.
    AXIS_BASE = 6400,

    CONTROLLERS = 6600, // Folder
    CONTROLLER = 6610,
    CT_MANUFACTURER = 6611,
    CT_MODEL = 6612,
    CT_PRODUCTCODE = 6613,
    CT_SERIAL = 6614,
    CT_SOFTWARE = 6620,
    SW_MANUFACTURER = 6621,
    SW_MODEL = 6622,
    SW_REVISION = 6623,

    SAFETYSTATES = 6700, // Folder
    SAFETYSTATE = 6710,
    SS_PARAMSET = 6720,
    SSP_OPMODE = 6721,
    SSP_ESTOP = 6722,
    SSP_PSTOP = 6723,
};

// Axis variable sub-ids (offset from the Axis_k object id).
enum : embed_u32 // NOSONAR(cpp:S3642): anonymous table of OPC-UA sub-ids used as bare embed_u32 offsets; enum
                 // class would force a cast at every use
{
    AXVAR_POSITION = 1,
    AXVAR_SPEED = 2,
    AXVAR_ACCEL = 3,
    AXVAR_PROFILE = 4,
};

// All the state of the robotics model, in one owner of internal linkage. It holds the pointer to the bound system,
// which the resolvers read. It holds the BrowseName of each axis too: bind fills them, and Browse points to them.
// Null until protocore_robotics_bind(); a Read/Browse before binding is a clean miss (BadNodeIdUnknown). Thus
// the server never dereferences a null model.
typedef struct
{
    const RoboticsMotionDeviceSystem *mds;
    char axis_name[PROTOCORE_ROBOTICS_AXES][12]; // "Axis_" + up to 2 digits + null
    embed_u16 ns;                                // the index the server gave ROBOTICS_NS_URI
} RoboticsCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define ROBOTICS_OFF_CTX 0u
EMBED_STATIC_ASSERT(ROBOTICS_OFF_CTX + EMBED_SIZEOF(RoboticsCtx) <= PROTOCORE_ROBOTICS_BORROW,
                    "PROTOCORE_ROBOTICS_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    ROBOTICS_OFF_CTX % EMBED_ALIGNOF(RoboticsCtx) == 0,
    "ROBOTICS_OFF_CTX is not a multiple of alignof(RoboticsCtx) - ROBOTICS_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define ROBOTICS_CTX(w)                                                                                                \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const RoboticsCtx *)(const void *)((w) + ROBOTICS_OFF_CTX),                                 \
        default: (RoboticsCtx *)(void *)((w) + ROBOTICS_OFF_CTX))

// Fill "Axis_k" (k = 1..PROTOCORE_ROBOTICS_AXES) into the owned name table (no snprintf: a tiny fixed render).
static void build_axis_names(RoboticsCtx *c)
{
    for (embed_u32 k = 0; k < PROTOCORE_ROBOTICS_AXES; k++)
    {
        char *b = c->axis_name[k];
        embed_u32 idx = k + 1; // 1-based BrowseName index
        b[0] = 'A';
        b[1] = 'x';
        b[2] = 'i';
        b[3] = 's';
        b[4] = '_';
        embed_word o = 5;
        if (idx >= 10)
        {
            b[o++] = (char)('0' + (idx / 10));
        }
        b[o++] = (char)('0' + (idx % 10));
        b[o] = '\0';
    }
}

// Decode an axis node id: ids AXIS_BASE + k*10 + sub, k = 1.., sub = 0 (the Axis object) / 1..4 (a var).
// Returns true (with k 1-based + sub) only when k is within the bound axis_count. Sub is the caller's to
// range-check (0 for a Browse of the Axis object, 1..4 for a Read of an axis variable).
static embed_bool decode_axis(embed_u32 id, embed_u32 axis_count, embed_u32 *k_out, embed_u32 *sub_out)
{
    if (id <= AXIS_BASE)
    {
        return EMBED_FALSE;
    }
    embed_u32 rel = id - AXIS_BASE;
    embed_u32 k = rel / 10;
    embed_u32 sub = rel % 10;
    if (k < 1 || k > axis_count)
    {
        return EMBED_FALSE;
    }
    *k_out = k;
    *sub_out = sub;
    return EMBED_TRUE;
}

// --- Variant fillers (leaf values) -----------------------------------------
static void set_str(OpcUaVariant *o, const char *s)
{
    o->type = OPCUA_VAR_STRING;
    o->str = s ? s : "";
    o->str_len = (embed_i32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = o->str,
                                       .cap = 0xFFFF); // bound the scan: a model string is a caller-owned C string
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
// BrowseName and DisplayName share @p name. @p ref_type and @p type_def are the pair that Opc.Ua.Robotics.NodeSet2.xml
// publishes for the link. Organizes goes to a folder member, and HasComponent goes to BaseObjectType or
// BaseDataVariableType. HasComponent goes to FolderType for the containers. HasProperty goes to PropertyType for each
// nameplate of MotionDeviceType and ControllerType.
static embed_i32 add_ref(const RoboticsCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 target_id,
                         const char *name, embed_u32 node_class, embed_u32 ref_type, embed_u32 type_def)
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
    r->type_def_ns = 0; // every type this model names is a core one
    r->type_def_id = type_def;
    return n + 1;
}
static embed_i32 add_obj(const RoboticsCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                         const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_OBJECT, OPCUA_REFTYPE_HAS_COMPONENT,
                   OPCUA_TYPEDEF_BASE_OBJECT);
}
// A container the NodeSet types FolderType: MotionDevices, Controllers, SafetyStates, Axes, Software.
static embed_i32 add_folder(const RoboticsCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                            const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_OBJECT, OPCUA_REFTYPE_HAS_COMPONENT, OPCUA_TYPEDEF_FOLDER);
}
static embed_i32 add_folder_member(const RoboticsCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                                   const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_OBJECT, OPCUA_REFTYPE_ORGANIZES, OPCUA_TYPEDEF_BASE_OBJECT);
}
// A nameplate leaf: MotionDeviceType and ControllerType reach every one of theirs by HasProperty.
static embed_i32 add_prop(const RoboticsCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                          const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_VARIABLE, OPCUA_REFTYPE_HAS_PROPERTY,
                   OPCUA_TYPEDEF_PROPERTY);
}
// A ParameterSet leaf: those the NodeSet does reach by HasComponent.
static embed_i32 add_var(const RoboticsCtx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                         const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_VARIABLE, OPCUA_REFTYPE_HAS_COMPONENT,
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
    embed_u8 *span; ///< PROTOCORE_ROBOTICS_BORROW persistent bytes
} RoboticsOwnCtx;
static RoboticsOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(robotics_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_ROBOTICS_BORROW));
LocusCarcerum(robotics_span_site, MMGR_MINIMUM_SECURITY(robotics_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_robotics_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&robotics_span_site.robotics_span_cells,
                                                              PROTOCORE_ROBOTICS_BORROW);
    }
    return s_own.span;
}

void protocore_robotics_bind(embed_u8 *work, const RoboticsMotionDeviceSystem *mds)
{

    ROBOTICS_CTX(work)->mds = mds;
    build_axis_names(ROBOTICS_CTX(work));
    // The server owns the NamespaceArray (Part 3 sec 8.2.2). Thus the nodes use the index that the server gave to
    // the URI of the model, and not a number of the model.
    ROBOTICS_CTX(work)->ns = protocore_opcua_namespace_index(ROBOTICS_NS_URI);
}

// OPC UA Part 4 sec 5.11.2: Read is a Server service over the Server's AddressSpace. Thus this is the
// server's OpcUaReadHandler contract and not an entry of this module's own.
static embed_bool robotics_read(embed_u16 ns, embed_u32 id, embed_u32 attribute, OpcUaVariant *out)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    embed_u8 *work = protocore_robotics_span();
    const RoboticsMotionDeviceSystem *mds = ROBOTICS_CTX(work)->mds;
    if (!mds || ns != ROBOTICS_CTX(work)->ns || attribute != OPCUA_ATTR_VALUE)
    {
        return EMBED_FALSE;
    }

    // Axis variables (parametric): AXIS_BASE + k*10 + {1..4}.
    embed_u32 k = 0;
    embed_u32 sub = 0;
    if (decode_axis(id, mds->device.axis_count, &k, &sub) && sub >= AXVAR_POSITION && sub <= AXVAR_PROFILE)
    {
        const RoboticsAxis *ax = &mds->device.axes[k - 1];
        // The guard above keeps sub in AXVAR_POSITION..AXVAR_PROFILE. Thus no call reaches the default edge. gcov
        // cannot drop a single edge of a switch, and so the exclusion covers the whole dispatch line.
        switch (sub)
        {
        case AXVAR_POSITION:
            set_f64(out, ax->actual_position);
            return EMBED_TRUE;
        case AXVAR_SPEED:
            set_f64(out, ax->actual_speed);
            return EMBED_TRUE;
        case AXVAR_ACCEL:
            set_f64(out, ax->actual_acceleration);
            return EMBED_TRUE;
        case AXVAR_PROFILE:
            set_i32(out, (embed_i32)ax->motion_profile);
            return EMBED_TRUE;
        default:
            return EMBED_FALSE;
        }
    }

    switch (id)
    {
    // MotionDevice identity
    case MD_MANUFACTURER:
        set_str(out, mds->device.manufacturer);
        return EMBED_TRUE;
    case MD_MODEL:
        set_str(out, mds->device.model);
        return EMBED_TRUE;
    case MD_PRODUCTCODE:
        set_str(out, mds->device.product_code);
        return EMBED_TRUE;
    case MD_SERIAL:
        set_str(out, mds->device.serial_number);
        return EMBED_TRUE;
    case MD_CATEGORY:
        set_i32(out, (embed_i32)mds->device.category);
        return EMBED_TRUE;
    // MotionDevice ParameterSet
    case MDP_ONPATH:
        set_bool(out, mds->device.on_path);
        return EMBED_TRUE;
    case MDP_INCONTROL:
        set_bool(out, mds->device.in_control);
        return EMBED_TRUE;
    case MDP_SPEEDOVERRIDE:
        set_f64(out, mds->device.speed_override);
        return EMBED_TRUE;
    // Controller identity + Software
    case CT_MANUFACTURER:
        set_str(out, mds->controller.manufacturer);
        return EMBED_TRUE;
    case CT_MODEL:
        set_str(out, mds->controller.model);
        return EMBED_TRUE;
    case CT_PRODUCTCODE:
        set_str(out, mds->controller.product_code);
        return EMBED_TRUE;
    case CT_SERIAL:
        set_str(out, mds->controller.serial_number);
        return EMBED_TRUE;
    case SW_MANUFACTURER:
        set_str(out, mds->controller.sw_manufacturer);
        return EMBED_TRUE;
    case SW_MODEL:
        set_str(out, mds->controller.sw_model);
        return EMBED_TRUE;
    case SW_REVISION:
        set_str(out, mds->controller.sw_revision);
        return EMBED_TRUE;
    // SafetyState ParameterSet
    case SSP_OPMODE:
        set_i32(out, (embed_i32)mds->safety.operational_mode);
        return EMBED_TRUE;
    case SSP_ESTOP:
        set_bool(out, mds->safety.emergency_stop);
        return EMBED_TRUE;
    case SSP_PSTOP:
        set_bool(out, mds->safety.protective_stop);
        return EMBED_TRUE;
    default:
        return EMBED_FALSE;
    }
}

// OPC UA Part 4 sec 5.9.2: Browse is a Server service that discovers a Node's References. Thus this is
// the server's OpcUaBrowseHandler contract and not an entry of this module's own.
static embed_i32 robotics_browse(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the accessor
    // and not a parameter.
    embed_u8 *work = protocore_robotics_span();
    const RoboticsCtx *c = ROBOTICS_CTX(work);
    const RoboticsMotionDeviceSystem *mds = c->mds;
    if (!mds)
    {
        return -1;
    }

    // The Objects folder (ns0 i=85) organizes the MotionDeviceSystem. Thus a client finds it from the root.
    if (ns == 0 && id == 85)
    {
        return add_folder_member(c, window, 0, MOTIONDEVICESYSTEM, mds->name ? mds->name : "MotionDeviceSystem");
    }

    if (ns != ROBOTICS_CTX(work)->ns)
    {
        return -1;
    }

    // An Axis_k object: browse its four variables (before the switch, since ids are parametric).
    embed_u32 k = 0;
    embed_u32 sub = 0;
    if (decode_axis(id, mds->device.axis_count, &k, &sub) && sub == 0)
    {
        embed_u32 base = AXIS_BASE + k * 10;
        embed_i32 n = 0;
        n = add_var(c, window, n, base + AXVAR_POSITION, "ActualPosition");
        n = add_var(c, window, n, base + AXVAR_SPEED, "ActualSpeed");
        n = add_var(c, window, n, base + AXVAR_ACCEL, "ActualAcceleration");
        n = add_var(c, window, n, base + AXVAR_PROFILE, "MotionProfile");
        return n;
    }

    embed_i32 n = 0;
    switch (id)
    {
    case MOTIONDEVICESYSTEM:
        n = add_folder(c, window, n, MOTIONDEVICES, "MotionDevices");
        n = add_folder(c, window, n, CONTROLLERS, "Controllers");
        n = add_folder(c, window, n, SAFETYSTATES, "SafetyStates");
        return n;
    case MOTIONDEVICES:
        return add_folder_member(c, window, 0, MOTIONDEVICE, "MotionDevice");
    case MOTIONDEVICE:
        n = add_prop(c, window, n, MD_MANUFACTURER, "Manufacturer");
        n = add_prop(c, window, n, MD_MODEL, "Model");
        n = add_prop(c, window, n, MD_PRODUCTCODE, "ProductCode");
        n = add_prop(c, window, n, MD_SERIAL, "SerialNumber");
        n = add_prop(c, window, n, MD_CATEGORY, "MotionDeviceCategory");
        n = add_obj(c, window, n, MD_PARAMSET, "ParameterSet");
        n = add_folder(c, window, n, MD_AXES, "Axes");
        return n;
    case MD_PARAMSET:
        n = add_var(c, window, n, MDP_ONPATH, "OnPath");
        n = add_var(c, window, n, MDP_INCONTROL, "InControl");
        n = add_var(c, window, n, MDP_SPEEDOVERRIDE, "SpeedOverride");
        return n;
    case MD_AXES:
        for (embed_u32 a = 1; a <= mds->device.axis_count && a <= PROTOCORE_ROBOTICS_AXES; a++)
        {
            n = add_folder_member(c, window, n, AXIS_BASE + a * 10, ROBOTICS_CTX(work)->axis_name[a - 1]);
        }
        return n;
    case CONTROLLERS:
        return add_folder_member(c, window, 0, CONTROLLER, "Controller");
    case CONTROLLER:
        n = add_prop(c, window, n, CT_MANUFACTURER, "Manufacturer");
        n = add_prop(c, window, n, CT_MODEL, "Model");
        n = add_prop(c, window, n, CT_PRODUCTCODE, "ProductCode");
        n = add_prop(c, window, n, CT_SERIAL, "SerialNumber");
        n = add_folder(c, window, n, CT_SOFTWARE, "Software");
        return n;
    case CT_SOFTWARE:
        n = add_prop(c, window, n, SW_MANUFACTURER, "Manufacturer");
        n = add_prop(c, window, n, SW_MODEL, "Model");
        n = add_prop(c, window, n, SW_REVISION, "SoftwareRevision");
        return n;
    case SAFETYSTATES:
        return add_folder_member(c, window, 0, SAFETYSTATE, "SafetyState");
    case SAFETYSTATE:
        return add_obj(c, window, 0, SS_PARAMSET, "ParameterSet");
    case SS_PARAMSET:
        n = add_var(c, window, n, SSP_OPMODE, "OperationalMode");
        n = add_var(c, window, n, SSP_ESTOP, "EmergencyStop");
        n = add_var(c, window, n, SSP_PSTOP, "ProtectiveStop");
        return n;
    default:
        return -1; // a leaf Variable (no children) or an unknown node
    }
}

void protocore_robotics_install(embed_u8 *work, const RoboticsMotionDeviceSystem *mds)
{

    Robotics.bind(work, mds);
    protocore_opcua_set_read_handler(robotics_read);
    protocore_opcua_set_browse_handler(robotics_browse);
}

#endif // PROTOCORE_ENABLE_ROBOTICS
