// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snmp_agent.c
 * @brief The command responder (RFC 1157, RFC 1901, RFC 3416) - implementation. See snmp_agent.h.
 */

#include "services/net/snmp/snmp_agent/snmp_agent.h"
#include "cellularum_laboro/cellularum_laboro.h" // cellul.len / cellul.copy: the bounded community and string handling
#include "memoria_operor/memoria_operor.h"       // memor.set / memor.cmp: the fixed-width compares and clears
#include "server/core/worker/worker.h"           // The persistent end that holds the key material of this module.
#include "services/net/snmp/snmp_v3/snmp_v3.h"
#include "shared/octets/octets.h"

#if PROTOCORE_ENABLE_SNMP

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_SNMP_V3
#endif

#if PROTOCORE_HAS_NET_STACK
#include "network_drivers/transport/udp/server/server.h" // UdpListener: the port 161 bind and the reply
#include "server/clock/clock.h"                          // protocore_millis(): the library's clock seam
#endif

// sysObjectID.0 value: the private enterprise subtree this device answers under.
static const embed_u32 g_sys_object_id[] = {1, 3, 6, 1, 4, 1, 49374};

// ---------------------------------------------------------------------------
// The MIB and the per-request scratch
// ---------------------------------------------------------------------------

/** @brief One registered object instance: its name, its value, and the two access paths. */
typedef struct
{
    embed_u32 oid[SNMP_MAX_OID_LEN];
    embed_word oid_len;
    SnmpValue val;    ///< the value held here, read when getter is EMBED_NULL
    SnmpGetFn getter; ///< the value read through a callback instead
    SnmpSetFn setter; ///< the write path, EMBED_NULL for a read-only object (RFC 2578 sec 7.3)
} SnmpMibEntry;

/** @brief One decoded request binding: its name, its value, and the OID that value may be. */
typedef struct
{
    embed_u32 oid[SNMP_MAX_OID_LEN];
    embed_word oid_len;
    SnmpValue val;
    embed_u32 valoid[SNMP_MAX_OID_LEN]; ///< backing store when the value is an OBJECT IDENTIFIER
} InVb;

/** @brief One binding of the Response-PDU: a name that is referenced, and a value that is held. */
typedef struct
{
    const embed_u32 *oid;
    embed_word oid_len;
    SnmpValue val;
} OutVb;

/**
 * @brief The agent's compile-time storage: the MIB, the communities, and the request scratch.
 *
 * All of it BSS. Thus an object costs no heap and no message lands on a task stack. The scratch
 * serves one message at a time: the poll that drains the port runs the handler to completion, and
 * nothing re-enters it.
 *
 * @var SnmpAgentStorage::mib        the registered object instances
 * @var SnmpAgentStorage::mib_count  how many are registered
 * @var SnmpAgentStorage::ro         the community that authorizes reads (RFC 1157 sec 3.2.5)
 * @var SnmpAgentStorage::rw         the community that authorizes a SetRequest-PDU
 * @var SnmpAgentStorage::rw_set     a read-write community was configured
 * @var SnmpAgentStorage::in         the decoded request bindings
 * @var SnmpAgentStorage::out        the bindings the Response-PDU carries
 * @var SnmpAgentStorage::cur_oid    the walk cursor of each GetBulkRequest-PDU repeater
 * @var SnmpAgentStorage::cur_len    its subidentifier count
 * @var SnmpAgentStorage::ended      that repeater reached the end of the MIB view
 * @var SnmpAgentStorage::pdu_stage  one encoded Response-PDU, before the message wraps it
 * @var SnmpAgentStorage::tx         one response message, for the length of one handler call
 */
struct SnmpAgentStorage
{
    SnmpMibEntry mib[SNMP_MAX_MIB_ENTRIES];
    embed_word mib_count;
    char ro[SNMP_COMMUNITY_MAX];
    char rw[SNMP_COMMUNITY_MAX];
    embed_bool rw_set;

    InVb in[SNMP_MAX_VARBINDS];
    OutVb out[SNMP_MAX_VARBINDS];
    const embed_u32 *cur_oid[SNMP_MAX_VARBINDS];
    embed_word cur_len[SNMP_MAX_VARBINDS];
    embed_bool ended[SNMP_MAX_VARBINDS];

    embed_u8 pdu_stage[SNMP_MSG_BUF_SIZE];
    embed_u8 tx[SNMP_MSG_BUF_SIZE];
};

// The read-only community is the one field that does not start at zero; static storage zeroes the
// MIB, its count, the read-write community and rw_set.
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SNMP_AGENT_OFF_CTX 0u
EMBED_STATIC_ASSERT(SNMP_AGENT_OFF_CTX + EMBED_SIZEOF(struct SnmpAgentStorage) <= PROTOCORE_SNMP_AGENT_BORROW,
                    "PROTOCORE_SNMP_AGENT_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SNMP_AGENT_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SnmpAgentStorage *)(const void *)((w) + SNMP_AGENT_OFF_CTX),                   \
        default: (struct SnmpAgentStorage *)(void *)((w) + SNMP_AGENT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SNMP_AGENT_BORROW persistent bytes
} SnmpAgentOwnCtx;
static SnmpAgentOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(snmp_agent_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SNMP_AGENT_BORROW));
LocusCarcerum(snmp_agent_span_site, MMGR_MAXIMUM_SECURITY(snmp_agent_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_snmp_agent_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&snmp_agent_span_site.snmp_agent_span_cells,
                                                                 PROTOCORE_SNMP_AGENT_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = SNMP_AGENT_CTX(s_own.borrow)->ro,
                         .src = PROTOCORE_SNMP_DEFAULT_RO_COMMUNITY, .cap = SNMP_COMMUNITY_MAX);
    }
    return s_own.borrow;
}

// init() falls back to this macro. An empty stored community matches nothing, and a default that is empty or too long
// would close the agent with no word about it. Thus each of them is a build error.
_Static_assert(EMBED_SIZEOF(PROTOCORE_SNMP_DEFAULT_RO_COMMUNITY) > 1 &&
                   EMBED_SIZEOF(PROTOCORE_SNMP_DEFAULT_RO_COMMUNITY) <= SNMP_COMMUNITY_MAX,
               "PROTOCORE_SNMP_DEFAULT_RO_COMMUNITY must be a string literal that is not empty and that fits");

// ---------------------------------------------------------------------------
// OID ordering and lookup. Lexicographic order over subidentifiers is what
// GetNextRequest-PDU walks (RFC 3416 sec 4.2.2).
// ---------------------------------------------------------------------------

static int oid_cmp(const embed_u32 *a, embed_word an, const embed_u32 *b, embed_word bn)
{
    embed_word n = an < bn ? an : bn;
    for (embed_word i = 0; i < n; i++)
    {
        if (a[i] < b[i])
        {
            return -1;
        }
        if (a[i] > b[i])
        {
            return 1;
        }
    }
    if (an < bn)
    {
        return -1;
    }
    if (an > bn)
    {
        return 1;
    }
    return 0;
}

// The entry whose name is exactly (oid, n), or EMBED_NULL. Reads the MIB. Thus it takes ctx.
static const SnmpMibEntry *mib_find_exact(embed_u8 *work, const embed_u32 *oid, embed_word n)
{
    for (embed_word i = 0; i < SNMP_AGENT_CTX(work)->mib_count; i++)
    {
        if (oid_cmp(SNMP_AGENT_CTX(work)->mib[i].oid, SNMP_AGENT_CTX(work)->mib[i].oid_len, oid, n) == 0)
        {
            return &SNMP_AGENT_CTX(work)->mib[i];
        }
    }
    return EMBED_NULL;
}

// The smallest registered name strictly greater than (oid, n), or EMBED_NULL at the end of the MIB view.
static const SnmpMibEntry *mib_find_next(embed_u8 *work, const embed_u32 *oid, embed_word n)
{
    const SnmpMibEntry *best = EMBED_NULL;
    for (embed_word i = 0; i < SNMP_AGENT_CTX(work)->mib_count; i++)
    {
        if (oid_cmp(SNMP_AGENT_CTX(work)->mib[i].oid, SNMP_AGENT_CTX(work)->mib[i].oid_len, oid, n) > 0 &&
            (!best || oid_cmp(SNMP_AGENT_CTX(work)->mib[i].oid, SNMP_AGENT_CTX(work)->mib[i].oid_len, best->oid,
                              best->oid_len) < 0))
        {
            best = &SNMP_AGENT_CTX(work)->mib[i];
        }
    }
    return best;
}

// RFC 3416 sec 4.2.1 splits an unbound name two ways: noSuchInstance when the object exists and
// only the instance is absent, noSuchObject when no such object exists. Every entry is a full
// instance name. Thus its object name is that minus the trailing instance subidentifier, and the
// request names a known object exactly when that prefix is a prefix of the request.
static embed_bool mib_object_exists(embed_u8 *work, const embed_u32 *oid, embed_word n)
{
    for (embed_word i = 0; i < SNMP_AGENT_CTX(work)->mib_count; i++)
    {
        embed_word objn = SNMP_AGENT_CTX(work)->mib[i].oid_len - 1;
        if (objn <= n && oid_cmp(SNMP_AGENT_CTX(work)->mib[i].oid, objn, oid, objn) == 0)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static embed_bool fetch_value(const SnmpMibEntry *en, SnmpValue *out)
{
    // The value of a dynamic object has its registered type and nothing else. Thus a getter that writes only the
    // number gives a whole value.
    *out = en->val;
    return en->getter ? en->getter(out) : EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

// Claim the next table row for the name ns->object names, or EMBED_NULL when the table is full or the
// name is unusable.
static SnmpMibEntry *mib_alloc(embed_u8 *work)
{
    const embed_u32 *oid = SnmpAgentV.object.oid;
    const embed_word n = SnmpAgentV.object.oid_len;
    if (SNMP_AGENT_CTX(work)->mib_count >= SNMP_MAX_MIB_ENTRIES || n < 2 || n > SNMP_MAX_OID_LEN)
    {
        return EMBED_NULL;
    }
    SnmpMibEntry *e = &SNMP_AGENT_CTX(work)->mib[SNMP_AGENT_CTX(work)->mib_count++];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = e, .val = 0, .bytes = EMBED_SIZEOF(*e));
    for (embed_word i = 0; i < n; i++)
    {
        e->oid[i] = oid[i];
    }
    e->oid_len = n;
    return e;
}

// Stores a community. One that does not fit is not stored, because its first octets alone would then open the agent.
static embed_bool community_store(char *stored, const char *community)
{
    const embed_word length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = community, .cap = SNMP_COMMUNITY_MAX);
    if (length >= SNMP_COMMUNITY_MAX)
    {
        stored[0] = '\0';
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = stored, .src = community, .bytes = length + 1u);
    return EMBED_TRUE;
}

void protocore_snmp_agent_init(embed_u8 *work)
{
    SNMP_AGENT_CTX(work)->mib_count = 0;
    SNMP_AGENT_CTX(work)->rw_set = EMBED_FALSE;
    SNMP_AGENT_CTX(work)->rw[0] = '\0';
    const char *ro = SnmpAgentV.community.ro;
    if (!ro || !ro[0])
    {
        ro = PROTOCORE_SNMP_DEFAULT_RO_COMMUNITY;
    }
    SnmpAgentV.ok = community_store(SNMP_AGENT_CTX(work)->ro, ro);
}

void protocore_snmp_agent_set_rw_community(embed_u8 *work)
{
    const char *rw = SnmpAgentV.community.rw;
    if (!rw || !rw[0])
    {
        SNMP_AGENT_CTX(work)->rw_set = EMBED_FALSE;
        SNMP_AGENT_CTX(work)->rw[0] = '\0';
        SnmpAgentV.ok = EMBED_FALSE;
        return;
    }
    SNMP_AGENT_CTX(work)->rw_set = community_store(SNMP_AGENT_CTX(work)->rw, rw);
    SnmpAgentV.ok = SNMP_AGENT_CTX(work)->rw_set;
}

void protocore_snmp_agent_add_string(embed_u8 *work)
{
    SnmpMibEntry *e = mib_alloc(work);
    if (!e)
    {
        SnmpAgentV.ok = EMBED_FALSE;
        return;
    }
    const char *value = SnmpAgentV.object.text;
    e->val.type = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    e->val.str = value;
    e->val.str_len = value ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = SNMP_MSG_BUF_SIZE) : 0;
    e->setter = SnmpAgentV.object.setter;
    SnmpAgentV.ok = EMBED_TRUE;
}

void protocore_snmp_agent_add_integer(embed_u8 *work)
{
    SnmpMibEntry *e = mib_alloc(work);
    if (!e)
    {
        SnmpAgentV.ok = EMBED_FALSE;
        return;
    }
    e->val.type = (embed_u8)SNMP_TAG_BER_INTEGER;
    e->val.ival = SnmpAgentV.object.ival;
    e->setter = SnmpAgentV.object.setter;
    SnmpAgentV.ok = EMBED_TRUE;
}

void protocore_snmp_agent_add_dynamic(embed_u8 *work)
{
    SnmpMibEntry *e = mib_alloc(work);
    if (!e)
    {
        SnmpAgentV.ok = EMBED_FALSE;
        return;
    }
    e->val.type = SnmpAgentV.object.type;
    e->getter = SnmpAgentV.object.getter;
    e->setter = SnmpAgentV.object.setter;
    SnmpAgentV.ok = EMBED_TRUE;
}

// sysUpTime.0 is TimeTicks: hundredths of a second since the network management portion of the
// system was re-initialized (RFC 3418 sec 2, RFC 2578 sec 7.1.8).
static embed_u32 snmp_uptime_cs(void)
{
#if PROTOCORE_HAS_NET_STACK
    return (embed_u32)(Clock.ms / 10ULL);
#else
    return 0; // no clock in this build
#endif
}

static embed_bool sys_uptime_get(SnmpValue *out)
{
    out->type = (embed_u8)SNMP_TAG_SNMP_TIMETICKS;
    out->uval = snmp_uptime_cs();
    return EMBED_TRUE;
}

// The system group, 1.3.6.1.2.1.1 (RFC 3418 sec 2): sysDescr.0 through sysServices.0. sysUpTime.0
// is dynamic; sysObjectID.0 is written straight into its row because no registration call carries
// an OBJECT IDENTIFIER value.
void protocore_snmp_agent_set_system(embed_u8 *work)
{
    static const embed_u32 o_descr[] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
    static const embed_u32 o_oid[] = {1, 3, 6, 1, 2, 1, 1, 2, 0};
    static const embed_u32 o_uptime[] = {1, 3, 6, 1, 2, 1, 1, 3, 0};
    static const embed_u32 o_contact[] = {1, 3, 6, 1, 2, 1, 1, 4, 0};
    static const embed_u32 o_name[] = {1, 3, 6, 1, 2, 1, 1, 5, 0};
    static const embed_u32 o_loc[] = {1, 3, 6, 1, 2, 1, 1, 6, 0};
    static const embed_u32 o_svc[] = {1, 3, 6, 1, 2, 1, 1, 7, 0};

    const char *descr = SnmpAgentV.system.descr;
    const char *contact = SnmpAgentV.system.contact;
    const char *name = SnmpAgentV.system.name;
    const char *location = SnmpAgentV.system.location;
    const long services = SnmpAgentV.system.services;

    SnmpAgentV.object.setter = EMBED_NULL;
    SnmpAgentV.object.oid = o_descr;
    SnmpAgentV.object.oid_len = 9;
    SnmpAgentV.object.text = descr;
    protocore_snmp_agent_add_string(work);

    SnmpAgentV.object.oid = o_oid;
    SnmpAgentV.object.oid_len = 9;
    SnmpMibEntry *e = mib_alloc(work);
    if (e)
    {
        e->val.type = (embed_u8)SNMP_TAG_BER_OID;
        e->val.oid = g_sys_object_id;
        e->val.oid_len = EMBED_SIZEOF(g_sys_object_id) / EMBED_SIZEOF(g_sys_object_id[0]);
    }

    SnmpAgentV.object.oid = o_uptime;
    SnmpAgentV.object.oid_len = 9;
    SnmpAgentV.object.type = (embed_u8)SNMP_TAG_SNMP_TIMETICKS;
    SnmpAgentV.object.getter = sys_uptime_get;
    protocore_snmp_agent_add_dynamic(work);
    SnmpAgentV.object.getter = EMBED_NULL;

    SnmpAgentV.object.oid = o_contact;
    SnmpAgentV.object.oid_len = 9;
    SnmpAgentV.object.text = contact;
    protocore_snmp_agent_add_string(work);

    SnmpAgentV.object.oid = o_name;
    SnmpAgentV.object.oid_len = 9;
    SnmpAgentV.object.text = name;
    protocore_snmp_agent_add_string(work);

    SnmpAgentV.object.oid = o_loc;
    SnmpAgentV.object.oid_len = 9;
    SnmpAgentV.object.text = location;
    protocore_snmp_agent_add_string(work);

    SnmpAgentV.object.oid = o_svc;
    SnmpAgentV.object.oid_len = 9;
    SnmpAgentV.object.ival = services;
    protocore_snmp_agent_add_integer(work);
}

// ---------------------------------------------------------------------------
// Value encode and decode. Both run over the caller's cursor and a value, and
// touch no module state.
// ---------------------------------------------------------------------------

static void enc_value(BerEnc *e, const SnmpValue *v)
{
    SnmpBerV.enc = e;
    switch (v->type)
    {
    case (embed_u8)SNMP_TAG_BER_INTEGER:
        SnmpBerV.tlv.ival = v->ival;
        SnmpBer.put_integer(protocore_snmp_agent_span());
        break;
    case (embed_u8)SNMP_TAG_BER_OCTET_STRING:
    case (embed_u8)SNMP_TAG_SNMP_OPAQUE:
        SnmpBerV.tlv.tag = v->type;
        SnmpBerV.tlv.bytes = (const embed_u8 *)v->str;
        SnmpBerV.tlv.len = v->str_len;
        SnmpBer.put_octet_string(protocore_snmp_agent_span());
        break;
    case (embed_u8)SNMP_TAG_BER_OID:
        SnmpBerV.tlv.arcs = v->oid;
        SnmpBerV.tlv.arc_count = v->oid_len;
        SnmpBer.put_oid(protocore_snmp_agent_span());
        break;
    case (embed_u8)SNMP_TAG_SNMP_TIMETICKS:
    case (embed_u8)SNMP_TAG_SNMP_COUNTER32:
    case (embed_u8)SNMP_TAG_SNMP_GAUGE32:
        SnmpBerV.tlv.tag = v->type;
        // Explicit cast keeps the low 32 bits, the whole range of these three types (RFC 2578 sec 7.1.6 to 7.1.8)
        SnmpBerV.tlv.uval = (embed_u32)v->uval;
        SnmpBer.put_uint(protocore_snmp_agent_span());
        break;
    case (embed_u8)SNMP_TAG_SNMP_COUNTER64:
        SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_SNMP_COUNTER64;
        SnmpBerV.tlv.uval = v->uval;
        SnmpBer.put_uint(protocore_snmp_agent_span());
        break;
    case (embed_u8)SNMP_TAG_SNMP_IPADDRESS: {
        // RFC 2578 sec 7.1.5: an OCTET STRING of length 4, network byte order.
        embed_u8 ip[4] = {(embed_u8)(v->uval >> 24), (embed_u8)(v->uval >> 16), (embed_u8)(v->uval >> 8),
                          (embed_u8)(v->uval)};
        SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_SNMP_IPADDRESS;
        SnmpBerV.tlv.bytes = ip;
        SnmpBerV.tlv.len = 4;
        SnmpBer.put_octet_string(protocore_snmp_agent_span());
        break;
    }
    case (embed_u8)SNMP_TAG_BER_NULL:
        SnmpBer.put_null(protocore_snmp_agent_span());
        break;
    default:
        // A VarBind exception marker (RFC 3416 sec 3): the tag with a zero-length value.
        SnmpBerV.tlv.tag = v->type;
        SnmpBerV.tlv.bytes = EMBED_NULL;
        SnmpBerV.tlv.len = 0;
        SnmpBer.put_tlv(protocore_snmp_agent_span());
        break;
    }
}

// One binding value at the decoder cursor into v, with an OBJECT IDENTIFIER value landing in
// oidbuf. Leaves the cursor past the value.
static embed_bool dec_value(BerDec *d, SnmpValue *v, embed_u32 *oidbuf)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = v, .val = 0, .bytes = EMBED_SIZEOF(*v));
    embed_word save = d->pos;
    SnmpBerV.dec = d;
    SnmpBer.read_header(protocore_snmp_agent_span());
    if (!SnmpBerV.ok)
    {
        return EMBED_FALSE;
    }
    const embed_u8 tag = SnmpBerV.tag;
    const embed_word len = SnmpBerV.vlen;
    v->type = tag;
    switch (tag)
    {
    case (embed_u8)SNMP_TAG_BER_INTEGER:
        d->pos = save;
        SnmpBer.read_integer(protocore_snmp_agent_span());
        v->ival = SnmpBerV.ival;
        return SnmpBerV.ok;
    case (embed_u8)SNMP_TAG_SNMP_TIMETICKS:
    case (embed_u8)SNMP_TAG_SNMP_COUNTER32:
    case (embed_u8)SNMP_TAG_SNMP_GAUGE32:
    case (embed_u8)SNMP_TAG_SNMP_IPADDRESS: {
        embed_u32 acc = 0;
        for (embed_word i = 0; i < len; i++)
        {
            acc = (acc << 8) | d->buf[d->pos + i];
        }
        v->uval = acc;
        d->pos += len;
        return EMBED_TRUE;
    }
    case (embed_u8)SNMP_TAG_SNMP_COUNTER64: {
        // RFC 2578 sec 7.1.10: at most 64 bits. BER sends them in at most 9 octets, and the ninth octet is a zero
        // sign octet at the front.
        if (len > 9u || (len == 9u && d->buf[d->pos] != 0u))
        {
            return EMBED_FALSE;
        }
        embed_u64 acc = 0u;
        for (embed_word i = 0; i < len; i++)
        {
            acc = (acc << 8) | d->buf[d->pos + i];
        }
        v->uval = acc;
        d->pos += len;
        return EMBED_TRUE;
    }
    case (embed_u8)SNMP_TAG_BER_OCTET_STRING:
    case (embed_u8)SNMP_TAG_SNMP_OPAQUE:
        v->str = (const char *)(d->buf + d->pos);
        v->str_len = len;
        d->pos += len;
        return EMBED_TRUE;
    case (embed_u8)SNMP_TAG_BER_OID:
        d->pos = save;
        SnmpBerV.read_args.arc_out = oidbuf;
        SnmpBerV.read_args.arc_cap = SNMP_MAX_OID_LEN;
        SnmpBer.read_oid(protocore_snmp_agent_span());
        if (!SnmpBerV.ok)
        {
            return EMBED_FALSE;
        }
        v->oid_len = SnmpBerV.n;
        v->oid = oidbuf;
        return EMBED_TRUE;
    default: // EMBED_NULL, the value a GetRequest-PDU binding carries, and anything else: step past it
        d->pos += len;
        return EMBED_TRUE;
    }
}

// ---------------------------------------------------------------------------
// PDU processing (RFC 3416 sec 4.2)
// ---------------------------------------------------------------------------

// Apply each binding of a SetRequest-PDU in order, stopping at the first failure and reporting it
// as error-status with the 1-based error-index (RFC 3416 sec 4.2.5). Both outputs are left alone
// when every binding succeeds.
static void apply_set_all(embed_u8 *work, embed_word nvb, embed_bool v2c, long *err_status, long *err_index)
{
    for (embed_word i = 0; i < nvb; i++)
    {
        const SnmpMibEntry *en =
            mib_find_exact(work, SNMP_AGENT_CTX(work)->in[i].oid, SNMP_AGENT_CTX(work)->in[i].oid_len);
        int e = 0;
        if (!en)
        {
            e = SNMP_ERR_NO_SUCH_NAME;
        }
        else if (!en->setter)
        {
            e = (!v2c) ? SNMP_ERR_READ_ONLY : SNMP_ERR_NOT_WRITABLE;
        }
        else if (!en->setter(&SNMP_AGENT_CTX(work)->in[i].val))
        {
            e = (!v2c) ? SNMP_ERR_BAD_VALUE : SNMP_ERR_WRONG_TYPE;
        }
        if (!e)
        {
            continue;
        }
        *err_status = e;
        *err_index = (long)(i + 1);
        return;
    }
}

// The community a message names matches a configured one: same length, same octets. Reads the
// stored community it is handed and no module state.
static embed_bool community_match(const char *stored, const char *p, embed_word len)
{
    return stored[0] != '\0' && EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = stored, .cap = len + 1) == len &&
           protocore_octets_eq(stored, p, len);
}

// Response-PDU (RFC 3416 sec 4.2.4): request-id, error-status, error-index, then the first nout
// bindings of the output scratch. Reads that scratch. Thus it takes ctx.
static embed_word encode_response(embed_u8 *work, long request_id, long err_status, long err_index, embed_word nout,
                                  embed_u8 *buf, embed_word cap)
{
    BerEnc e;
    SnmpBerV.enc = &e;
    SnmpBerV.buf.out = buf;
    SnmpBerV.buf.cap = cap;
    SnmpBer.enc_init(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_SNMP_PDU_RESPONSE;
    SnmpBer.seq_begin(work);
    const embed_word pdu = SnmpBerV.tlv.token;
    SnmpBerV.tlv.ival = request_id;
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.ival = err_status;
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.ival = err_index;
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word vbl = SnmpBerV.tlv.token;
    for (embed_word i = 0; i < nout; i++)
    {
        SnmpBerV.enc = &e;
        SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
        SnmpBer.seq_begin(work);
        const embed_word vb = SnmpBerV.tlv.token;
        SnmpBerV.tlv.arcs = SNMP_AGENT_CTX(work)->out[i].oid;
        SnmpBerV.tlv.arc_count = SNMP_AGENT_CTX(work)->out[i].oid_len;
        SnmpBer.put_oid(work);
        enc_value(&e, &SNMP_AGENT_CTX(work)->out[i].val);
        SnmpBerV.enc = &e;
        SnmpBerV.tlv.token = vb;
        SnmpBer.seq_end(work);
    }
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.token = vbl;
    SnmpBer.seq_end(work);
    SnmpBerV.tlv.token = pdu;
    SnmpBer.seq_end(work);
    return e.ok ? e.len : 0;
}

// Decode the VarBindList of the request into the input scratch. Reports the binding count, or
// SNMP_MAX_VARBINDS + 1 when the list is malformed or longer than the scratch holds.
static embed_word decode_varbinds(embed_u8 *work, BerDec *d, embed_word vbl_end)
{
    embed_word nvb = 0;
    // Each read that clears d->ok has its own guard, and that guard leaves the loop.
    while (d->pos < vbl_end)
    {
        if (nvb >= SNMP_MAX_VARBINDS)
        {
            return SNMP_MAX_VARBINDS + 1;
        }
        SnmpBerV.dec = d;
        SnmpBer.read_header(work);
        if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
        {
            return SNMP_MAX_VARBINDS + 1;
        }
        SnmpBerV.read_args.arc_out = SNMP_AGENT_CTX(work)->in[nvb].oid;
        SnmpBerV.read_args.arc_cap = SNMP_MAX_OID_LEN;
        SnmpBer.read_oid(work);
        if (!SnmpBerV.ok)
        {
            return SNMP_MAX_VARBINDS + 1;
        }
        SNMP_AGENT_CTX(work)->in[nvb].oid_len = SnmpBerV.n;
        if (!dec_value(d, &SNMP_AGENT_CTX(work)->in[nvb].val, SNMP_AGENT_CTX(work)->in[nvb].valoid))
        {
            return SNMP_MAX_VARBINDS + 1;
        }
        nvb++;
    }
    return nvb;
}

// Copy the request bindings into the response unchanged, which is what a v1 error report and every
// SetRequest-PDU response carry (RFC 1157 sec 4.1.1, RFC 3416 sec 4.2.5).
static void echo_varbinds(embed_u8 *work, embed_word nvb)
{
    for (embed_word k = 0; k < nvb; k++)
    {
        SNMP_AGENT_CTX(work)->out[k].oid = SNMP_AGENT_CTX(work)->in[k].oid;
        SNMP_AGENT_CTX(work)->out[k].oid_len = SNMP_AGENT_CTX(work)->in[k].oid_len;
        SNMP_AGENT_CTX(work)->out[k].val = SNMP_AGENT_CTX(work)->in[k].val;
    }
}

// GetRequest-PDU (RFC 3416 sec 4.2.1) and GetNextRequest-PDU (sec 4.2.2). Reports the binding
// count written; a v1 name failure stops the walk and reports through err_status/err_index.
static embed_word run_get(embed_u8 *work, embed_u8 pdu_tag, embed_word nvb, embed_bool v2c, long *err_status,
                          long *err_index)
{
    const embed_bool is_next = (pdu_tag == (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT);
    embed_word nout = 0;
    for (embed_word i = 0; i < nvb; i++)
    {
        const SnmpMibEntry *en =
            is_next ? mib_find_next(work, SNMP_AGENT_CTX(work)->in[i].oid, SNMP_AGENT_CTX(work)->in[i].oid_len)
                    : mib_find_exact(work, SNMP_AGENT_CTX(work)->in[i].oid, SNMP_AGENT_CTX(work)->in[i].oid_len);
        SnmpValue val;
        embed_bool ok = en && fetch_value(en, &val);
        // RFC 3584 sec 4.2.2.1: a v1 response never carries a Counter64. A Get treats the instance as not in view,
        // and a Next steps on to the next instance that is not a Counter64.
        while (ok && !v2c && val.type == (embed_u8)SNMP_TAG_SNMP_COUNTER64)
        {
            en = is_next ? mib_find_next(work, en->oid, en->oid_len) : EMBED_NULL;
            ok = en && fetch_value(en, &val);
        }
        if (!ok)
        {
            if (!v2c)
            {
                // RFC 1157 sec 4.1.2: noSuchName names the failing binding by index, and the
                // response repeats the request's bindings.
                *err_status = SNMP_ERR_NO_SUCH_NAME;
                *err_index = (long)(i + 1);
                echo_varbinds(work, nvb);
                return nvb;
            }
            // RFC 3416 sec 4.2.1 and sec 4.2.2: the exception rides in the binding's value. A Get
            // separates a missing instance of a known object from an unknown object; a Next past
            // the last name in the view is always endOfMibView.
            if (!is_next)
            {
                embed_bool inst =
                    en || mib_object_exists(work, SNMP_AGENT_CTX(work)->in[i].oid, SNMP_AGENT_CTX(work)->in[i].oid_len);
                val.type = inst ? (embed_u8)SNMP_TAG_SNMP_NO_SUCH_INSTANCE : (embed_u8)SNMP_TAG_SNMP_NO_SUCH_OBJECT;
            }
            else
            {
                val.type = (embed_u8)SNMP_TAG_SNMP_END_OF_MIB_VIEW;
            }
            SNMP_AGENT_CTX(work)->out[nout].oid = en ? en->oid : SNMP_AGENT_CTX(work)->in[i].oid;
            SNMP_AGENT_CTX(work)->out[nout].oid_len = en ? en->oid_len : SNMP_AGENT_CTX(work)->in[i].oid_len;
            SNMP_AGENT_CTX(work)->out[nout].val = val;
            nout++;
            continue;
        }
        // A Next answers under the name it found; a Get answers under the name it was asked.
        SNMP_AGENT_CTX(work)->out[nout].oid = is_next ? en->oid : SNMP_AGENT_CTX(work)->in[i].oid;
        SNMP_AGENT_CTX(work)->out[nout].oid_len = is_next ? en->oid_len : SNMP_AGENT_CTX(work)->in[i].oid_len;
        SNMP_AGENT_CTX(work)->out[nout].val = val;
        nout++;
    }
    return nout;
}

// GetBulkRequest-PDU (RFC 3416 sec 4.2.3): the first non-repeaters bindings get one successor
// each, and each remaining binding is walked for up to max-repetitions successors. Reports the
// binding count written.
static embed_word run_bulk(embed_u8 *work, embed_word nvb, long non_repeaters, long max_repetitions)
{
    long non_rep = non_repeaters < 0 ? 0 : non_repeaters;
    long max_rep = max_repetitions < 0 ? 0 : max_repetitions;
    if ((embed_word)non_rep > nvb)
    {
        non_rep = (long)nvb;
    }
    embed_word nout = 0;

    // Each of these bindings adds one row, and the request has at most SNMP_MAX_VARBINDS of them.
    for (long i = 0; i < non_rep; i++)
    {
        const SnmpMibEntry *en =
            mib_find_next(work, SNMP_AGENT_CTX(work)->in[i].oid, SNMP_AGENT_CTX(work)->in[i].oid_len);
        if (en)
        {
            SNMP_AGENT_CTX(work)->out[nout].oid = en->oid;
            SNMP_AGENT_CTX(work)->out[nout].oid_len = en->oid_len;
            fetch_value(en, &SNMP_AGENT_CTX(work)->out[nout].val);
        }
        else
        {
            SNMP_AGENT_CTX(work)->out[nout].oid = SNMP_AGENT_CTX(work)->in[i].oid;
            SNMP_AGENT_CTX(work)->out[nout].oid_len = SNMP_AGENT_CTX(work)->in[i].oid_len;
            SNMP_AGENT_CTX(work)->out[nout].val.type = (embed_u8)SNMP_TAG_SNMP_END_OF_MIB_VIEW;
        }
        nout++;
    }

    const embed_word nrep = nvb - (embed_word)non_rep;
    for (embed_word r = 0; r < nrep; r++)
    {
        SNMP_AGENT_CTX(work)->cur_oid[r] = SNMP_AGENT_CTX(work)->in[non_rep + r].oid;
        SNMP_AGENT_CTX(work)->cur_len[r] = SNMP_AGENT_CTX(work)->in[non_rep + r].oid_len;
        SNMP_AGENT_CTX(work)->ended[r] = EMBED_FALSE;
    }
    // A repetition adds one row for each binding that repeats. With none of them, it adds no row, and the count of the
    // repetitions comes from the packet. Thus the walk needs one binding or more.
    long rep = 0;
    while (nrep != 0u && rep < max_rep && nout < SNMP_MAX_VARBINDS)
    {
        for (embed_word r = 0; r < nrep; r++)
        {
            if (nout >= SNMP_MAX_VARBINDS)
            {
                break;
            }
            if (SNMP_AGENT_CTX(work)->ended[r])
            {
                SNMP_AGENT_CTX(work)->out[nout].oid = SNMP_AGENT_CTX(work)->cur_oid[r];
                SNMP_AGENT_CTX(work)->out[nout].oid_len = SNMP_AGENT_CTX(work)->cur_len[r];
                SNMP_AGENT_CTX(work)->out[nout].val.type = (embed_u8)SNMP_TAG_SNMP_END_OF_MIB_VIEW;
                nout++;
                continue;
            }
            const SnmpMibEntry *en =
                mib_find_next(work, SNMP_AGENT_CTX(work)->cur_oid[r], SNMP_AGENT_CTX(work)->cur_len[r]);
            if (en)
            {
                SNMP_AGENT_CTX(work)->out[nout].oid = en->oid;
                SNMP_AGENT_CTX(work)->out[nout].oid_len = en->oid_len;
                fetch_value(en, &SNMP_AGENT_CTX(work)->out[nout].val);
                SNMP_AGENT_CTX(work)->cur_oid[r] = en->oid;
                SNMP_AGENT_CTX(work)->cur_len[r] = en->oid_len;
            }
            else
            {
                SNMP_AGENT_CTX(work)->out[nout].oid = SNMP_AGENT_CTX(work)->cur_oid[r];
                SNMP_AGENT_CTX(work)->out[nout].oid_len = SNMP_AGENT_CTX(work)->cur_len[r];
                SNMP_AGENT_CTX(work)->out[nout].val.type = (embed_u8)SNMP_TAG_SNMP_END_OF_MIB_VIEW;
                SNMP_AGENT_CTX(work)->ended[r] = EMBED_TRUE;
            }
            nout++;
        }
        rep++;
    }
    return nout;
}

// One request PDU against the MIB, answered by one Response-PDU (RFC 3416 sec 4.2). The v1 and
// v2c community framing and the v3 USM layer both arrive here.
void protocore_snmp_agent_dispatch_pdu(embed_u8 *work)
{
    const embed_u8 *pdu = SnmpAgentV.pdu.req;
    const embed_word pdu_len = SnmpAgentV.pdu.req_len;
    const embed_bool allow_write = SnmpAgentV.pdu.allow_write;
    const embed_bool v2c = SnmpAgentV.pdu.v2c;
    embed_u8 *out = SnmpAgentV.pdu.out;
    const embed_word out_cap = SnmpAgentV.pdu.out_cap;
    SnmpAgentV.n = 0;

    BerDec d;
    SnmpBerV.dec = &d;
    SnmpBerV.buf.in = pdu;
    SnmpBerV.buf.cap = pdu_len;
    SnmpBer.dec_init(work);

    SnmpBer.read_header(work);
    if (!SnmpBerV.ok)
    {
        return;
    }
    const embed_u8 pdu_tag = SnmpBerV.tag;

    // Positions 2 and 3: error-status and error-index in a PDU, non-repeaters and max-repetitions
    // in a BulkPDU (RFC 3416 sec 3).
    SnmpBer.read_integer(work);
    if (!SnmpBerV.ok)
    {
        return;
    }
    const long request_id = SnmpBerV.ival;
    SnmpBer.read_integer(work);
    if (!SnmpBerV.ok)
    {
        return;
    }
    const long field2 = SnmpBerV.ival;
    SnmpBer.read_integer(work);
    if (!SnmpBerV.ok)
    {
        return;
    }
    const long field3 = SnmpBerV.ival;

    SnmpBer.read_header(work);
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return;
    }
    const embed_word vbl_end = d.pos + SnmpBerV.vlen;

    const embed_word nvb = decode_varbinds(work, &d, vbl_end);
    if (nvb > SNMP_MAX_VARBINDS)
    {
        return;
    }
    // RFC 3584 sec 4.2.2.1: a v1 request with a Counter64 value is not well formed. The responder sends nothing.
    for (embed_word i = 0; i < nvb && !v2c; i++)
    {
        if (SNMP_AGENT_CTX(work)->in[i].val.type == (embed_u8)SNMP_TAG_SNMP_COUNTER64)
        {
            return;
        }
    }

    long err_status = SNMP_ERR_NO_ERROR;
    long err_index = 0;
    embed_word nout = 0;

    if (pdu_tag == (embed_u8)SNMP_TAG_SNMP_PDU_GET || pdu_tag == (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT)
    {
        nout = run_get(work, pdu_tag, nvb, v2c, &err_status, &err_index);
    }
    else if (pdu_tag == (embed_u8)SNMP_TAG_SNMP_PDU_GETBULK)
    {
        if (!v2c) // the GetBulkRequest-PDU is SNMPv2c and later (RFC 3416 sec 4.2.3)
        {
            return;
        }
        nout = run_bulk(work, nvb, field2, field3);
    }
    else if (pdu_tag == (embed_u8)SNMP_TAG_SNMP_PDU_SET)
    {
        // A SetRequest-PDU reports through error-status in both framings, and its response repeats
        // the request's bindings (RFC 3416 sec 4.2.5).
        nout = nvb;
        echo_varbinds(work, nvb);
        if (!allow_write)
        {
            err_status = (!v2c) ? SNMP_ERR_NO_SUCH_NAME : SNMP_ERR_NO_ACCESS;
            err_index = 1;
        }
        else
        {
            apply_set_all(work, nvb, v2c, &err_status, &err_index);
        }
    }
    else
    {
        return; // a PDU this responder does not answer
    }

    embed_word n = encode_response(work, request_id, err_status, err_index, nout, out, out_cap);
    if (n == 0 && nout > 0)
    {
        // RFC 3416 sec 4.2.1: a response too large for its buffer is answered tooBig with an empty
        // VarBindList.
        n = encode_response(work, request_id, SNMP_ERR_TOO_BIG, 0, 0, out, out_cap);
    }
    SnmpAgentV.n = n;
}

// ---------------------------------------------------------------------------
// Message framing: RFC 1157 sec 4 for v1, RFC 1901 sec 3 for v2c. A v3 message
// is the USM layer's.
// ---------------------------------------------------------------------------

void protocore_snmp_agent_process(embed_u8 *work)
{
    const embed_u8 *req = SnmpAgentV.msg.req;
    const embed_word req_len = SnmpAgentV.msg.req_len;
    embed_u8 *resp = SnmpAgentV.msg.resp;
    const embed_word resp_cap = SnmpAgentV.msg.resp_cap;
    SnmpAgentV.n = 0;

    BerDec d;
    SnmpBerV.dec = &d;
    SnmpBerV.buf.in = req;
    SnmpBerV.buf.cap = req_len;
    SnmpBer.dec_init(work);

    SnmpBer.read_header(work);
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_SEQUENCE) // the message wrapper
    {
        return;
    }

    SnmpBer.read_integer(work);
    if (!SnmpBerV.ok)
    {
        return;
    }
    const long version = SnmpBerV.ival;

    if (version == SNMP_V3)
    {
#if PROTOCORE_ENABLE_SNMP_V3
        SnmpV3V.msg.req = req;
        SnmpV3V.msg.req_len = req_len;
        SnmpV3V.msg.resp = resp;
        SnmpV3V.msg.resp_cap = resp_cap;
        SnmpV3.process(protocore_snmp_v3_span());
        SnmpAgentV.n = SnmpV3V.n;
#endif
        return; // without the USM layer a v3 message is answered with nothing
    }
    if (version != SNMP_V1 && version != SNMP_V2C)
    {
        return;
    }

    SnmpBer.read_header(work);
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return;
    }
    const char *community = (const char *)(d.buf + d.pos);
    const embed_word community_len = SnmpBerV.vlen;
    d.pos += community_len;

    // RFC 1157 sec 3.2.5: the message is authentic when it names a community it belongs to. The
    // read-write community also authorizes reads.
    const embed_bool is_rw =
        SNMP_AGENT_CTX(work)->rw_set && community_match(SNMP_AGENT_CTX(work)->rw, community, community_len);
    const embed_bool is_ro = is_rw || community_match(SNMP_AGENT_CTX(work)->ro, community, community_len);
    if (!is_ro)
    {
        return; // RFC 1157 sec 4.1: an authentication failure discards the datagram
    }

    // The PDU is the rest of the datagram: dispatch it, then wrap the response in the same framing.
    const embed_word pdu_off = d.pos;
    SnmpAgentV.pdu.req = req + pdu_off;
    SnmpAgentV.pdu.req_len = req_len - pdu_off;
    SnmpAgentV.pdu.allow_write = is_rw;
    SnmpAgentV.pdu.v2c = (version == SNMP_V2C);
    SnmpAgentV.pdu.out = SNMP_AGENT_CTX(work)->pdu_stage;
    SnmpAgentV.pdu.out_cap = EMBED_SIZEOF(SNMP_AGENT_CTX(work)->pdu_stage);
    protocore_snmp_agent_dispatch_pdu(work);
    const embed_word pn = SnmpAgentV.n;
    SnmpAgentV.n = 0;
    if (pn == 0)
    {
        return;
    }

    BerEnc e;
    SnmpBerV.enc = &e;
    SnmpBerV.buf.out = resp;
    SnmpBerV.buf.cap = resp_cap;
    SnmpBer.enc_init(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word msg = SnmpBerV.tlv.token;
    SnmpBerV.tlv.ival = version;
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = (const embed_u8 *)community;
    SnmpBerV.tlv.len = community_len;
    SnmpBer.put_octet_string(work);
    SnmpBerV.tlv.bytes = SNMP_AGENT_CTX(work)->pdu_stage;
    SnmpBerV.tlv.len = pn;
    SnmpBer.put_raw(work);
    SnmpBerV.tlv.token = msg;
    SnmpBer.seq_end(work);
    SnmpAgentV.n = e.ok ? e.len : 0;
}

// ---------------------------------------------------------------------------
// The UDP binding (RFC 3417 sec 3.2)
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_NET_STACK
// One received datagram: process it and answer the sender it came from. Runs inside the poll that
// drains the port. Thus the request scratch and the send stage serve it alone.
static void snmp_udp_handler(const embed_u8 *data, embed_word len, const struct protocore_udp_peer *peer, void *cbctx)
{
    (void)cbctx;
    SnmpAgentV.msg.req = data;
    SnmpAgentV.msg.req_len = len;
    SnmpAgentV.msg.resp = SNMP_AGENT_CTX(protocore_snmp_agent_span())->tx;
    SnmpAgentV.msg.resp_cap = EMBED_SIZEOF(((struct SnmpAgentStorage *)0)->tx);
    protocore_snmp_agent_process(protocore_snmp_agent_span());
    if (SnmpAgentV.n == 0)
    {
        return;
    }
    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.send_args.data = SNMP_AGENT_CTX(protocore_snmp_agent_span())->tx;
    UdpListenerV.send_args.len = SnmpAgentV.n;
    UdpListener.reply(protocore_udp_listener_span());
}
#endif // PROTOCORE_HAS_NET_STACK

void protocore_snmp_agent_listen(const embed_u8 *work)
{
    (void)work;
#if PROTOCORE_HAS_NET_STACK
    UdpListenerV.port = SnmpAgentV.port;
    UdpListenerV.bind.handler = snmp_udp_handler;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());
    SnmpAgentV.ok = UdpListenerV.ok;
#else
    SnmpAgentV.ok = EMBED_FALSE; // no transport in this build
#endif
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SnmpAgentVars SnmpAgentV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNMP
