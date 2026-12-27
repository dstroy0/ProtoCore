// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file euromap77.c
 * @brief EUROMAP 77 (OPC 40077) IMM_MES_Interface model - resolver implementation.
 *
 * A fixed node table, with no heap. Each container node answers a Browse with the ReferenceDescriptions of its
 * children: IMM_MES_Interface, MachineInformation, MachineStatus, Jobs, ActiveJob and ActiveJobValues. Each leaf
 * Variable answers a Read from the bound EmImm struct. The Objects folder (ns0 i=85) organizes the
 * IMM_MES_Interface. Thus a client finds it from the root. The production counters are UInt64, because EUROMAP 77
 * gives them 64 bits.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_EUROMAP77

#include "cellularum_laboro/cellularum_laboro.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "services/opcua/models/euromap77/euromap77.h"
#include "services/opcua/opcua.h"

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// Node identifiers
// ---------------------------------------------------------------------------
// The nodes are in namespace PROTOCORE_EM77_NS. The id of an Object ends in 0, and the ids of its variables count
// up from it.
enum : embed_u32 // NOSONAR(cpp:S3642): the node ids are bare embed_u32 values in arithmetic and in wire compares.
                 // An enum class would force a cast at each use.
{
    IMM_MES_INTERFACE = 7000,

    MACHINEINFORMATION = 7100,
    MI_MANUFACTURER = 7101,
    MI_MODEL = 7102,
    MI_SERIAL = 7103,
    MI_PRODUCTCODE = 7104,
    MI_HWREV = 7105,
    MI_SWREV = 7106,
    MI_DEVREV = 7107,
    MI_MANUFACTURERURI = 7108,

    MACHINESTATUS = 7200,
    MS_ISPRESENT = 7201,
    MS_MACHINEMODE = 7202,

    JOBS = 7300,
    ACTIVEJOB = 7310,
    AJ_JOBNAME = 7311,
    AJ_JOBDESC = 7312,
    AJ_MATERIAL = 7313,
    AJ_PRODUCTNAME = 7314,
    AJ_MOULDID = 7315,
    AJ_EXPECTEDCYCLE = 7316,
    AJ_NUMCAVITIES = 7317,
    AJ_NOMINALPARTS = 7318,
    ACTIVEJOBVALUES = 7320,
    AJV_JOBCYCLECOUNTER = 7321,
    AJV_MACHINECYCLECOUNTER = 7322,
    AJV_LASTCYCLETIME = 7323,
    AJV_AVERAGECYCLETIME = 7324,
    AJV_JOBPARTSCOUNTER = 7325,
    AJV_JOBGOODPARTSCOUNTER = 7326,
    AJV_JOBBADPARTSCOUNTER = 7327,
    AJV_JOBSTATUS = 7328,
};

// The two ObjectTypes the GeneralTypes NodeSet publishes for the job objects, at their ids in that
// model's namespace (Opc.Ua.PlasticsRubber.GeneralTypes.NodeSet2.xml).
enum : embed_u32 // NOSONAR(cpp:S3642): as above, node ids used as bare embed_u32
{
    GT_CYCLIC_JOB_INFORMATION_TYPE = 1024,
    GT_ACTIVE_CYCLIC_JOB_VALUES_TYPE = 1031,
};

// All EUROMAP 77 model state, owned by one instance (internal linkage): the bound IMM pointer the
// resolvers read from. Null until protocore_em77_bind(); a Read/Browse before binding is a clean miss
// (BadNodeIdUnknown). Thus the server never dereferences a null model.
typedef struct
{
    const EmImm *imm;
    embed_u16 ns;    // the index the server gave EUROMAP77_NS_URI: where this model's nodes live
    embed_u16 ns_gt; // and the one it gave EUROMAP83_NS_URI, which owns the two job types
} EuroMap77Ctx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define EUROMAP77_OFF_CTX 0u
EMBED_STATIC_ASSERT(EUROMAP77_OFF_CTX + EMBED_SIZEOF(EuroMap77Ctx) <= PROTOCORE_EUROMAP77_BORROW,
                    "PROTOCORE_EUROMAP77_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    EUROMAP77_OFF_CTX % EMBED_ALIGNOF(EuroMap77Ctx) == 0,
    "EUROMAP77_OFF_CTX is not a multiple of alignof(EuroMap77Ctx) - EUROMAP77_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define EUROMAP77_CTX(w)                                                                                               \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const EuroMap77Ctx *)(const void *)((w) + EUROMAP77_OFF_CTX),                               \
        default: (EuroMap77Ctx *)(void *)((w) + EUROMAP77_OFF_CTX))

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
static void set_u64(OpcUaVariant *o, embed_u64 v)
{
    o->type = OPCUA_VAR_UINT64;
    o->u64 = v;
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
// BrowseName and DisplayName share @p name. @p ref_type and @p type_def are the pair that the NodeSet publishes for the
// link. Organizes goes to BaseObjectType for the link from Objects to the IMM. HasComponent goes to BaseObjectType or
// BaseDataVariableType for a containment. HasProperty goes to PropertyType for a property.
static embed_i32 add_ref(const EuroMap77Ctx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 target_id,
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
// A container the NodeSet gives no type of its own: BaseObjectType in the core namespace.
static embed_i32 add_obj(const EuroMap77Ctx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                         const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_OBJECT, OPCUA_REFTYPE_HAS_COMPONENT, 0,
                   OPCUA_TYPEDEF_BASE_OBJECT);
}
// A container the GeneralTypes NodeSet types: the two job objects, whose types live in that model's
// namespace and not the core one.
static embed_i32 add_gt_obj(const EuroMap77Ctx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                            const char *name, embed_u32 type_id)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_OBJECT, OPCUA_REFTYPE_HAS_COMPONENT, c->ns_gt, type_id);
}
// A leaf the NodeSet reaches by HasComponent: the seven ActiveJobValues counters and cycle times.
static embed_i32 add_var(const EuroMap77Ctx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                         const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_VARIABLE, OPCUA_REFTYPE_HAS_COMPONENT, 0,
                   OPCUA_TYPEDEF_BASE_DATA_VARIABLE);
}
// A leaf the NodeSet reaches by HasProperty: the other nineteen.
static embed_i32 add_prop(const EuroMap77Ctx *c, const OpcUaBrowseWindow *window, embed_i32 n, embed_u32 id,
                          const char *name)
{
    return add_ref(c, window, n, id, name, OPCUA_NODECLASS_VARIABLE, OPCUA_REFTYPE_HAS_PROPERTY, 0,
                   OPCUA_TYPEDEF_PROPERTY);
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
    embed_u8 *span; ///< PROTOCORE_EUROMAP77_BORROW persistent bytes
} Euromap77OwnCtx;
static Euromap77OwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(euromap77_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_EUROMAP77_BORROW));
LocusCarcerum(euromap77_span_site, MMGR_MINIMUM_SECURITY(euromap77_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_euromap77_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&euromap77_span_site.euromap77_span_cells,
                                                              PROTOCORE_EUROMAP77_BORROW);
    }
    return s_own.span;
}

void protocore_euromap77_bind(embed_u8 *work);

void protocore_euromap77_bind(embed_u8 *work)
{
    const EmImm *imm = Euromap77V.bind_args.imm;

    EuroMap77Ctx *c = EUROMAP77_CTX(work);
    c->imm = imm;
    // The server owns the NamespaceArray (Part 3 sec 8.2.2). Thus the nodes of this model use the indexes that the
    // server gave to these two URIs, and not a number that the model chose.
    c->ns = protocore_opcua_namespace_index(EUROMAP77_NS_URI);
    c->ns_gt = protocore_opcua_namespace_index(EUROMAP83_NS_URI);
    Euromap77V.ns = c->ns;
    Euromap77V.ok = EMBED_TRUE;
}

// OPC UA Part 4 sec 5.11.2: Read is a Server service over the Server's AddressSpace. Thus this is the
// server's OpcUaReadHandler contract and not an entry of this module's own.
static embed_bool em77_read(embed_u16 ns, embed_u32 id, embed_u32 attribute, OpcUaVariant *out)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_euromap77_span();

    const EuroMap77Ctx *c = EUROMAP77_CTX(work);
    const EmImm *imm = c->imm;
    if (!imm || ns != c->ns || attribute != OPCUA_ATTR_VALUE)
    {
        return EMBED_FALSE;
    }
    switch (id)
    {
    // MachineInformation
    case MI_MANUFACTURER:
        set_str(out, imm->info.manufacturer);
        return EMBED_TRUE;
    case MI_MODEL:
        set_str(out, imm->info.model);
        return EMBED_TRUE;
    case MI_SERIAL:
        set_str(out, imm->info.serial_number);
        return EMBED_TRUE;
    case MI_PRODUCTCODE:
        set_str(out, imm->info.product_code);
        return EMBED_TRUE;
    case MI_HWREV:
        set_str(out, imm->info.hardware_revision);
        return EMBED_TRUE;
    case MI_SWREV:
        set_str(out, imm->info.software_revision);
        return EMBED_TRUE;
    case MI_DEVREV:
        set_str(out, imm->info.device_revision);
        return EMBED_TRUE;
    case MI_MANUFACTURERURI:
        set_str(out, imm->info.manufacturer_uri);
        return EMBED_TRUE;
    // MachineStatus
    case MS_ISPRESENT:
        set_bool(out, imm->status.is_present);
        return EMBED_TRUE;
    case MS_MACHINEMODE:
        set_i32(out, (embed_i32)imm->status.machine_mode);
        return EMBED_TRUE;
    // Jobs / ActiveJob
    case AJ_JOBNAME:
        set_str(out, imm->active_job.job_name);
        return EMBED_TRUE;
    case AJ_JOBDESC:
        set_str(out, imm->active_job.job_description);
        return EMBED_TRUE;
    case AJ_MATERIAL:
        set_str(out, imm->active_job.material);
        return EMBED_TRUE;
    case AJ_PRODUCTNAME:
        set_str(out, imm->active_job.product_name);
        return EMBED_TRUE;
    case AJ_MOULDID:
        set_str(out, imm->active_job.mould_id);
        return EMBED_TRUE;
    case AJ_EXPECTEDCYCLE:
        set_f64(out, imm->active_job.expected_cycle_time);
        return EMBED_TRUE;
    case AJ_NUMCAVITIES:
        set_u32(out, imm->active_job.num_cavities);
        return EMBED_TRUE;
    case AJ_NOMINALPARTS:
        set_u64(out, imm->active_job.nominal_parts);
        return EMBED_TRUE;
    // Jobs / ActiveJobValues
    case AJV_JOBCYCLECOUNTER:
        set_u64(out, imm->active_job_values.job_cycle_counter);
        return EMBED_TRUE;
    case AJV_MACHINECYCLECOUNTER:
        set_u64(out, imm->active_job_values.machine_cycle_counter);
        return EMBED_TRUE;
    case AJV_LASTCYCLETIME:
        set_f64(out, imm->active_job_values.last_cycle_time);
        return EMBED_TRUE;
    case AJV_AVERAGECYCLETIME:
        set_f64(out, imm->active_job_values.average_cycle_time);
        return EMBED_TRUE;
    case AJV_JOBPARTSCOUNTER:
        set_u64(out, imm->active_job_values.job_parts_counter);
        return EMBED_TRUE;
    case AJV_JOBGOODPARTSCOUNTER:
        set_u64(out, imm->active_job_values.job_good_parts_counter);
        return EMBED_TRUE;
    case AJV_JOBBADPARTSCOUNTER:
        set_u64(out, imm->active_job_values.job_bad_parts_counter);
        return EMBED_TRUE;
    case AJV_JOBSTATUS:
        set_i32(out, (embed_i32)imm->active_job_values.job_status);
        return EMBED_TRUE;
    default:
        return EMBED_FALSE;
    }
}

// OPC UA Part 4 sec 5.9.2: Browse is a Server service that discovers a Node's References. Thus this is
// the server's OpcUaBrowseHandler contract and not an entry of this module's own.
static embed_i32 em77_browse(embed_u16 ns, embed_u32 id, const OpcUaBrowseWindow *window)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_euromap77_span();

    const EuroMap77Ctx *c = EUROMAP77_CTX(work);
    const EmImm *imm = c->imm;
    if (!imm)
    {
        return -1;
    }

    // The Objects folder (ns0 i=85) organizes the IMM_MES_Interface. Thus a client finds it from the root.
    if (ns == 0 && id == 85)
    {
        return add_ref(c, window, 0, IMM_MES_INTERFACE, imm->name ? imm->name : "IMM_MES_Interface",
                       OPCUA_NODECLASS_OBJECT, OPCUA_REFTYPE_ORGANIZES, 0, OPCUA_TYPEDEF_BASE_OBJECT);
    }

    if (ns != c->ns)
    {
        return -1;
    }

    embed_i32 n = 0;
    switch (id)
    {
    case IMM_MES_INTERFACE:
        n = add_obj(c, window, n, MACHINEINFORMATION, "MachineInformation");
        n = add_obj(c, window, n, MACHINESTATUS, "MachineStatus");
        n = add_obj(c, window, n, JOBS, "Jobs");
        return n;
    case MACHINEINFORMATION:
        n = add_prop(c, window, n, MI_MANUFACTURER, "Manufacturer");
        n = add_prop(c, window, n, MI_MODEL, "Model");
        n = add_prop(c, window, n, MI_SERIAL, "SerialNumber");
        n = add_prop(c, window, n, MI_PRODUCTCODE, "ProductCode");
        n = add_prop(c, window, n, MI_HWREV, "HardwareRevision");
        n = add_prop(c, window, n, MI_SWREV, "SoftwareRevision");
        n = add_prop(c, window, n, MI_DEVREV, "DeviceRevision");
        n = add_prop(c, window, n, MI_MANUFACTURERURI, "ManufacturerUri");
        return n;
    case MACHINESTATUS:
        n = add_prop(c, window, n, MS_ISPRESENT, "IsPresent");
        n = add_prop(c, window, n, MS_MACHINEMODE, "MachineMode");
        return n;
    case JOBS:
        n = add_gt_obj(c, window, n, ACTIVEJOB, "ActiveJob", GT_CYCLIC_JOB_INFORMATION_TYPE);
        n = add_gt_obj(c, window, n, ACTIVEJOBVALUES, "ActiveJobValues", GT_ACTIVE_CYCLIC_JOB_VALUES_TYPE);
        return n;
    case ACTIVEJOB:
        n = add_prop(c, window, n, AJ_JOBNAME, "JobName");
        n = add_prop(c, window, n, AJ_JOBDESC, "JobDescription");
        n = add_prop(c, window, n, AJ_MATERIAL, "Material");
        n = add_prop(c, window, n, AJ_PRODUCTNAME, "ProductName");
        n = add_prop(c, window, n, AJ_MOULDID, "MouldId");
        n = add_prop(c, window, n, AJ_EXPECTEDCYCLE, "ExpectedCycleTime");
        n = add_prop(c, window, n, AJ_NUMCAVITIES, "NumCavities");
        n = add_prop(c, window, n, AJ_NOMINALPARTS, "NominalParts");
        return n;
    case ACTIVEJOBVALUES:
        n = add_var(c, window, n, AJV_JOBCYCLECOUNTER, "JobCycleCounter");
        n = add_var(c, window, n, AJV_MACHINECYCLECOUNTER, "MachineCycleCounter");
        n = add_var(c, window, n, AJV_LASTCYCLETIME, "LastCycleTime");
        n = add_var(c, window, n, AJV_AVERAGECYCLETIME, "AverageCycleTime");
        n = add_var(c, window, n, AJV_JOBPARTSCOUNTER, "JobPartsCounter");
        n = add_var(c, window, n, AJV_JOBGOODPARTSCOUNTER, "JobGoodPartsCounter");
        n = add_var(c, window, n, AJV_JOBBADPARTSCOUNTER, "JobBadPartsCounter");
        n = add_prop(c, window, n, AJV_JOBSTATUS, "JobStatus");
        return n;
    default:
        return -1; // a leaf Variable (no children) or an unknown node
    }
}

void protocore_euromap77_install(embed_u8 *work)
{
    const EmImm *imm = Euromap77V.install_args.imm;

    Euromap77V.bind_args.imm = imm;
    protocore_euromap77_bind(work);
    if (!Euromap77V.ok)
    {
        return;
    }
    protocore_opcua_set_read_handler(em77_read);
    protocore_opcua_set_browse_handler(em77_browse);
}

/** @brief The operands and the outcome. */
Euromap77Vars Euromap77V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_EUROMAP77
