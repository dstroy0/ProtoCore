// ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/udp/server/server.h"
#include "network_drivers/transport/udp/udp.h"
#include "services/net/snmp/snmp_agent/snmp_agent.h"
#include "services/net/snmp/snmp_ber/snmp_ber.h"

#include <unity.h>

static embed_u8 snmp_ber_work[16]; // the borrow an entry takes; SnmpBer never reads it

// The PDU dispatcher, reached through the agent's namespace.
static embed_word snmp_dispatch_pdu(const embed_u8 *req, embed_word req_len, embed_bool allow_write, embed_bool v2c,
                                    embed_u8 *out, embed_word out_cap)
{
    SnmpAgentV.pdu.req = req;
    SnmpAgentV.pdu.req_len = req_len;
    SnmpAgentV.pdu.allow_write = allow_write;
    SnmpAgentV.pdu.v2c = v2c;
    SnmpAgentV.pdu.out = out;
    SnmpAgentV.pdu.out_cap = out_cap;
    SnmpAgent.dispatch_pdu(protocore_snmp_agent_span());
    return SnmpAgentV.n;
}

// The BER codec, reached through its namespace. The cursor stays the caller's: several encodings
// are open at once here. Thus each call names the one it acts on.
static void ber_enc_init(BerEnc *e, embed_u8 *buf, embed_word cap)
{
    SnmpBerV.enc = e;
    SnmpBerV.buf.out = buf;
    SnmpBerV.buf.cap = cap;
    SnmpBer.enc_init(snmp_ber_work);
}

static void ber_dec_init(BerDec *d, const embed_u8 *buf, embed_word len)
{
    SnmpBerV.dec = d;
    SnmpBerV.buf.in = buf;
    SnmpBerV.buf.cap = len;
    SnmpBer.dec_init(snmp_ber_work);
}

static embed_word ber_seq_begin(BerEnc *e, embed_u8 tag)
{
    SnmpBerV.enc = e;
    SnmpBerV.tlv.tag = tag;
    SnmpBer.seq_begin(snmp_ber_work);
    return SnmpBerV.tlv.token;
}

static void ber_seq_end(BerEnc *e, embed_word token)
{
    SnmpBerV.enc = e;
    SnmpBerV.tlv.token = token;
    SnmpBer.seq_end(snmp_ber_work);
}

static void ber_put_octet_string(BerEnc *e, embed_u8 tag, const embed_u8 *bytes, embed_word len)
{
    SnmpBerV.enc = e;
    SnmpBerV.tlv.tag = tag;
    SnmpBerV.tlv.bytes = bytes;
    SnmpBerV.tlv.len = len;
    SnmpBer.put_octet_string(snmp_ber_work);
}

static void ber_put_null(BerEnc *e)
{
    SnmpBerV.enc = e;
    SnmpBer.put_null(snmp_ber_work);
}

static void ber_put_oid(BerEnc *e, const embed_u32 *arcs, embed_word arc_count)
{
    SnmpBerV.enc = e;
    SnmpBerV.tlv.arcs = arcs;
    SnmpBerV.tlv.arc_count = arc_count;
    SnmpBer.put_oid(snmp_ber_work);
}

static void ber_put_raw(BerEnc *e, const embed_u8 *bytes, embed_word len)
{
    SnmpBerV.enc = e;
    SnmpBerV.tlv.bytes = bytes;
    SnmpBerV.tlv.len = len;
    SnmpBer.put_raw(snmp_ber_work);
}

static void ber_put_uint(BerEnc *e, embed_u8 tag, embed_u64 uval)
{
    SnmpBerV.enc = e;
    SnmpBerV.tlv.tag = tag;
    SnmpBerV.tlv.uval = uval;
    SnmpBer.put_uint(snmp_ber_work);
}

static void ber_put_integer(BerEnc *e, long ival)
{
    SnmpBerV.enc = e;
    SnmpBerV.tlv.ival = ival;
    SnmpBer.put_integer(snmp_ber_work);
}

static embed_bool ber_read_header(BerDec *d, embed_u8 *tag, embed_word *vlen)
{
    SnmpBerV.dec = d;
    SnmpBer.read_header(snmp_ber_work);
    if (tag)
    {
        *tag = SnmpBerV.tag;
    }
    if (vlen)
    {
        *vlen = SnmpBerV.vlen;
    }
    return SnmpBerV.ok;
}

static embed_bool ber_read_integer(BerDec *d, long *out)
{
    SnmpBerV.dec = d;
    SnmpBer.read_integer(snmp_ber_work);
    if (out)
    {
        *out = SnmpBerV.ival;
    }
    return SnmpBerV.ok;
}

static embed_bool ber_read_oid(BerDec *d, embed_u32 *arc_out, embed_word arc_cap, embed_word *count)
{
    SnmpBerV.dec = d;
    SnmpBerV.read_args.arc_out = arc_out;
    SnmpBerV.read_args.arc_cap = arc_cap;
    SnmpBer.read_oid(snmp_ber_work);
    if (count)
    {
        *count = SnmpBerV.n;
    }
    return SnmpBerV.ok;
}

static embed_bool ber_skip(BerDec *d, embed_word len)
{
    SnmpBerV.dec = d;
    SnmpBerV.read_args.skip = len;
    SnmpBer.skip(snmp_ber_work);
    return SnmpBerV.ok;
}

// The SNMP agent, reached through its namespace: set the members a call takes, invoke it, read the
// outcome off the same handle.
static void snmp_init(const char *ro)
{
    SnmpAgentV.community.ro = ro;
    SnmpAgent.init(protocore_snmp_agent_span());
}

static void snmp_set_rw_community(const char *rw)
{
    SnmpAgentV.community.rw = rw;
    SnmpAgent.set_rw_community(protocore_snmp_agent_span());
}

static void snmp_set_system(const char *descr, const char *contact, const char *name, const char *location,
                            long services)
{
    SnmpAgentV.system.descr = descr;
    SnmpAgentV.system.contact = contact;
    SnmpAgentV.system.name = name;
    SnmpAgentV.system.location = location;
    SnmpAgentV.system.services = services;
    SnmpAgent.set_system(protocore_snmp_agent_span());
}

static embed_bool snmp_add_integer(const embed_u32 *oid, embed_word oid_len, long ival, SnmpSetFn setter)
{
    SnmpAgentV.object.oid = oid;
    SnmpAgentV.object.oid_len = oid_len;
    SnmpAgentV.object.ival = ival;
    SnmpAgentV.object.setter = setter;
    SnmpAgent.add_integer(protocore_snmp_agent_span());
    return SnmpAgentV.ok;
}

static embed_bool snmp_add_string(const embed_u32 *oid, embed_word oid_len, const char *text, SnmpSetFn setter)
{
    SnmpAgentV.object.oid = oid;
    SnmpAgentV.object.oid_len = oid_len;
    SnmpAgentV.object.text = text;
    SnmpAgentV.object.setter = setter;
    SnmpAgent.add_string(protocore_snmp_agent_span());
    return SnmpAgentV.ok;
}

static embed_bool snmp_add_dynamic(const embed_u32 *oid, embed_word oid_len, embed_u8 type, SnmpGetFn getter)
{
    SnmpAgentV.object.oid = oid;
    SnmpAgentV.object.oid_len = oid_len;
    SnmpAgentV.object.type = type;
    SnmpAgentV.object.getter = getter;
    SnmpAgentV.object.setter = EMBED_NULL;
    SnmpAgent.add_dynamic(protocore_snmp_agent_span());
    return SnmpAgentV.ok;
}

static embed_bool snmp_listen(embed_u16 port)
{
    SnmpAgentV.port = port;
    SnmpAgent.listen(protocore_snmp_agent_span());
    return SnmpAgentV.ok;
}

static embed_word snmp_process(const embed_u8 *req, embed_word req_len, embed_u8 *resp, embed_word resp_cap)
{
    SnmpAgentV.msg.req = req;
    SnmpAgentV.msg.req_len = req_len;
    SnmpAgentV.msg.resp = resp;
    SnmpAgentV.msg.resp_cap = resp_cap;
    SnmpAgent.process(protocore_snmp_agent_span());
    return SnmpAgentV.n;
}

static const embed_u32 OID_SYSDESCR[] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
static const embed_u32 OID_SYSUPTIME[] = {1, 3, 6, 1, 2, 1, 1, 3, 0};
static const embed_u32 OID_SYSPREFIX[] = {1, 3, 6, 1, 2, 1, 1};
static const embed_u32 OID_RW[] = {1, 3, 6, 1, 4, 1, 49374, 1, 0};
static const embed_u32 OID_RO[] = {1, 3, 6, 1, 4, 1, 49374, 2, 0};
static const embed_u32 OID_CTR[] = {1, 3, 6, 1, 4, 1, 49374, 3, 0};
static const embed_u32 OID_PAST_END[] = {1, 3, 6, 1, 4, 1, 49374, 99, 0};
static const embed_u32 OID_UNKNOWN[] = {1, 3, 6, 1, 2, 1, 99, 0};

static const embed_u32 OID_SYSDESCR_BADINST[] = {1, 3, 6, 1, 2, 1, 1, 1, 5};

static const char *SYSDESCR_VAL = "PC test agent";

static embed_bool g_set_called = EMBED_FALSE;
static long g_set_value = 0;

static embed_bool rw_setter(const SnmpValue *in)
{
    g_set_called = EMBED_TRUE;
    if (in->type != (embed_u8)SNMP_TAG_BER_INTEGER)
    {
        return EMBED_FALSE;
    }
    g_set_value = in->ival;
    return EMBED_TRUE;
}

static embed_bool ctr_getter(SnmpValue *out)
{
    out->type = (embed_u8)SNMP_TAG_SNMP_COUNTER32;
    out->uval = 12345u;
    return EMBED_TRUE;
}

void setUp()
{
    snmp_init("public");
    snmp_set_rw_community("private");
    snmp_set_system(SYSDESCR_VAL, "admin", "esp32", "lab", 72);
    snmp_add_integer(OID_RW, 9, 42, rw_setter);
    snmp_add_integer(OID_RO, 9, 7, EMBED_NULL);
    snmp_add_dynamic(OID_CTR, 9, (embed_u8)SNMP_TAG_SNMP_COUNTER32, ctr_getter);
    g_set_called = EMBED_FALSE;
    g_set_value = 0;
}

void tearDown()
{
}

static embed_word build_req(embed_u8 *buf, embed_word cap, long version, const char *comm, embed_u8 pdu, long reqid,
                            long f2, long f3, const embed_u32 *oid, embed_word oidn, const SnmpValue *setval)
{
    BerEnc e;
    ber_enc_init(&e, buf, cap);
    embed_word msg = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = version;
    SnmpBer.put_integer(snmp_ber_work);
    ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, (const embed_u8 *)comm,
                         EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (comm), .cap = MMGR_CARCER_MAX));
    embed_word pdus = ber_seq_begin(&e, pdu);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = reqid;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = f2;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = f3;
    SnmpBer.put_integer(snmp_ber_work);
    embed_word vbl = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    embed_word vb = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    ber_put_oid(&e, oid, oidn);
    if (setval && setval->type == (embed_u8)SNMP_TAG_BER_INTEGER)
    {
        SnmpBerV.enc = &e;
        SnmpBerV.tlv.ival = setval->ival;
        SnmpBer.put_integer(snmp_ber_work);
    }
    else if (setval && setval->type == (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, (const embed_u8 *)setval->str, setval->str_len);
    }
    else
    {
        ber_put_null(&e);
    }
    ber_seq_end(&e, vb);
    ber_seq_end(&e, vbl);
    ber_seq_end(&e, pdus);
    ber_seq_end(&e, msg);
    return e.ok ? e.len : 0;
}

enum
{
    VB_BAD_VBL_TAG,
    VB_TOO_MANY,
    VB_BAD_VB_TAG,
    VB_BAD_OID,
    VB_BAD_VALUE,
    VB_OID_VALUE,
    VB_BAD_OID_VALUE,
    VB_VALID
};
static embed_word build_pdu(embed_u8 *buf, embed_word cap, int knob)
{
    BerEnc e;
    ber_enc_init(&e, buf, cap);
    embed_word pdus = ber_seq_begin(&e, (embed_u8)SNMP_TAG_SNMP_PDU_GET);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 42;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 0;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 0;
    SnmpBer.put_integer(snmp_ber_work);
    if (knob == VB_BAD_VBL_TAG)
    {
        ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, (const embed_u8 *)"x", 1);
    }
    else
    {
        embed_word vbl = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
        if (knob == VB_TOO_MANY)
        {
            for (int i = 0; i <= SNMP_MAX_VARBINDS; i++)
            {
                embed_word vb = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
                ber_put_oid(&e, OID_SYSDESCR, 9);
                ber_put_null(&e);
                ber_seq_end(&e, vb);
            }
        }
        else if (knob == VB_BAD_VB_TAG)
        {
            ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, (const embed_u8 *)"x", 1);
        }
        else if (knob == VB_BAD_OID)
        {
            embed_word vb = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
            SnmpBerV.enc = &e;
            SnmpBerV.tlv.ival = 5;
            SnmpBer.put_integer(snmp_ber_work);
            ber_put_null(&e);
            ber_seq_end(&e, vb);
        }
        else if (knob == VB_BAD_VALUE)
        {
            embed_word vb = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
            ber_put_oid(&e, OID_SYSDESCR, 9);
            embed_u8 badv[2] = {(embed_u8)SNMP_TAG_BER_OCTET_STRING, 0x7F};
            ber_put_raw(&e, badv, EMBED_SIZEOF(badv));
            ber_seq_end(&e, vb);
        }
        else if (knob == VB_OID_VALUE)
        {
            embed_word vb = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
            ber_put_oid(&e, OID_SYSDESCR, 9);
            ber_put_oid(&e, OID_SYSUPTIME, 9);
            ber_seq_end(&e, vb);
        }
        else if (knob == VB_BAD_OID_VALUE)
        {
            embed_word vb = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
            ber_put_oid(&e, OID_SYSDESCR, 9);
            embed_u8 empty_oid[2] = {(embed_u8)SNMP_TAG_BER_OID, 0x00};
            ber_put_raw(&e, empty_oid, EMBED_SIZEOF(empty_oid));
            ber_seq_end(&e, vb);
        }
        else
        {
            embed_word vb = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
            ber_put_oid(&e, OID_SYSDESCR, 9);
            ber_put_null(&e);
            ber_seq_end(&e, vb);
        }
        ber_seq_end(&e, vbl);
    }
    ber_seq_end(&e, pdus);
    return e.ok ? e.len : 0;
}

typedef struct
{
    long version;
    embed_u8 pdu_tag;
    long request_id;
    long err_status;
    long err_index;
    embed_word nvb;
    embed_u32 oid[SNMP_MAX_OID_LEN];
    embed_word oid_len;
    embed_u8 val_tag;
    embed_u8 last_val_tag;
    long ival;
    embed_u64 uval;
    char str[64];
    embed_word str_len;
} RespView;

static embed_bool parse_resp(const embed_u8 *buf, embed_word len, RespView *rv)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (rv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*rv)));
    BerDec d;
    ber_dec_init(&d, buf, len);
    embed_u8 tag;
    embed_word l;
    if (!ber_read_header(&d, &tag, &l) || tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    if (!ber_read_integer(&d, &rv->version))
    {
        return EMBED_FALSE;
    }
    embed_u8 ctag;
    embed_word cl;
    if (!ber_read_header(&d, &ctag, &cl))
    {
        return EMBED_FALSE;
    }
    d.pos += cl;
    if (!ber_read_header(&d, &rv->pdu_tag, &l))
    {
        return EMBED_FALSE;
    }
    if (!ber_read_integer(&d, &rv->request_id) || !ber_read_integer(&d, &rv->err_status) ||
        !ber_read_integer(&d, &rv->err_index))
    {
        return EMBED_FALSE;
    }
    embed_u8 vt;
    embed_word vl;
    if (!ber_read_header(&d, &vt, &vl) || vt != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    embed_word vend = d.pos + vl;
    embed_bool first = EMBED_TRUE;
    while (d.pos < vend && d.ok)
    {
        embed_u8 st;
        embed_word sl;
        if (!ber_read_header(&d, &st, &sl) || st != (embed_u8)SNMP_TAG_BER_SEQUENCE)
        {
            return EMBED_FALSE;
        }
        embed_word vbend = d.pos + sl;
        embed_u32 oid[SNMP_MAX_OID_LEN];
        embed_word on;
        if (!ber_read_oid(&d, oid, SNMP_MAX_OID_LEN, &on))
        {
            return EMBED_FALSE;
        }
        embed_word save = d.pos;
        embed_u8 valtag;
        embed_word vallen;
        if (!ber_read_header(&d, &valtag, &vallen))
        {
            return EMBED_FALSE;
        }
        if (first)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rv->oid), .src = (oid), .bytes = (on * EMBED_SIZEOF(embed_u32)));
            rv->oid_len = on;
            rv->val_tag = valtag;
            if (valtag == (embed_u8)SNMP_TAG_BER_INTEGER)
            {
                d.pos = save;
                ber_read_integer(&d, &rv->ival);
            }
            else if (valtag == (embed_u8)SNMP_TAG_BER_OCTET_STRING || valtag == (embed_u8)SNMP_TAG_SNMP_IPADDRESS ||
                     valtag == (embed_u8)SNMP_TAG_SNMP_OPAQUE)
            {
                embed_word cpy = vallen < EMBED_SIZEOF(rv->str) - 1 ? vallen : EMBED_SIZEOF(rv->str) - 1;
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rv->str), .src = (d.buf + d.pos), .bytes = (cpy));
                rv->str[cpy] = '\0';
                rv->str_len = vallen;
            }
            else if (valtag == (embed_u8)SNMP_TAG_SNMP_TIMETICKS || valtag == (embed_u8)SNMP_TAG_SNMP_COUNTER32 ||
                     valtag == (embed_u8)SNMP_TAG_SNMP_GAUGE32 || valtag == (embed_u8)SNMP_TAG_SNMP_COUNTER64)
            {
                embed_u64 a = 0u;
                for (embed_word i = 0; i < vallen; i++)
                {
                    a = (a << 8) | d.buf[d.pos + i];
                }
                rv->uval = a;
            }
            first = EMBED_FALSE;
        }
        d.pos = vbend;
        rv->nvb++;
    }
    return d.ok;
}

void test_get_string_v2c()
{
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 111, 0,
                              0, OID_SYSDESCR, 9, EMBED_NULL);
    TEST_ASSERT_TRUE(rl > 0);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_RESPONSE, rv.pdu_tag);
    TEST_ASSERT_EQUAL_INT(111, rv.request_id);
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_OCTET_STRING, rv.val_tag);
    TEST_ASSERT_EQUAL_STRING(SYSDESCR_VAL, rv.str);
}

void test_get_unknown_v2c_exception()
{
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 7, 0, 0,
                              OID_UNKNOWN, 8, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_NO_SUCH_OBJECT, rv.val_tag);
}

void test_get_bad_instance_v2c_nosuchinstance()
{
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 8, 0, 0,
                              OID_SYSDESCR_BADINST, 9, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_NO_SUCH_INSTANCE, rv.val_tag);
}

void test_get_unknown_v1_error()
{
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V1, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 7, 0, 0,
                              OID_UNKNOWN, 8, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_SUCH_NAME, rv.err_status);
    TEST_ASSERT_EQUAL_INT(1, rv.err_index);
}

void test_getnext_walks_to_first()
{
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT, 5,
                              0, 0, OID_SYSPREFIX, 7, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_OCTET_STRING, rv.val_tag);
    TEST_ASSERT_EQUAL_UINT(9, rv.oid_len);
    TEST_ASSERT_EQUAL_UINT32(1u, rv.oid[7]);
    TEST_ASSERT_EQUAL_STRING(SYSDESCR_VAL, rv.str);
}

void test_getnext_past_end_endofmibview()
{
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT, 9,
                              0, 0, OID_PAST_END, 9, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_END_OF_MIB_VIEW, rv.val_tag);
}

void test_set_without_rw_community_denied()
{
    embed_u8 req[256], resp[256];
    SnmpValue sv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&sv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(sv)));
    sv.type = (embed_u8)SNMP_TAG_BER_INTEGER;
    sv.ival = 99;
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 3, 0, 0,
                              OID_RW, 9, &sv);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ACCESS, rv.err_status);
    TEST_ASSERT_FALSE(g_set_called);
}

void test_set_with_rw_community_invokes_setter()
{
    embed_u8 req[256], resp[256];
    SnmpValue sv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&sv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(sv)));
    sv.type = (embed_u8)SNMP_TAG_BER_INTEGER;
    sv.ival = 99;
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "private", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 3, 0,
                              0, OID_RW, 9, &sv);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_TRUE(g_set_called);
    TEST_ASSERT_EQUAL_INT(99, g_set_value);
}

void test_set_readonly_not_writable()
{
    embed_u8 req[256], resp[256];
    SnmpValue sv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&sv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(sv)));
    sv.type = (embed_u8)SNMP_TAG_BER_INTEGER;
    sv.ival = 1;
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "private", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 3, 0,
                              0, OID_RO, 9, &sv);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NOT_WRITABLE, rv.err_status);
}

void test_getbulk_returns_multiple()
{
    embed_u8 req[512], resp[512];

    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETBULK, 1,
                              0, 3, OID_SYSPREFIX, 7, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_UINT(3, rv.nvb);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_OCTET_STRING, rv.val_tag);
}

void test_dynamic_counter_value()
{
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 2, 0, 0,
                              OID_CTR, 9, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_COUNTER32, rv.val_tag);
    TEST_ASSERT_EQUAL_UINT32(12345u, rv.uval);
}

void test_uptime_is_timeticks()
{
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 2, 0, 0,
                              OID_SYSUPTIME, 9, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_TIMETICKS, rv.val_tag);
}

void test_unknown_community_no_response()
{
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "wrongcomm", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 1, 0,
                              0, OID_SYSDESCR, 9, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_EQUAL_UINT(0, n);
}

void test_v3_message_dropped()
{
    embed_u8 req[64];
    BerEnc e;
    ber_enc_init(&e, req, EMBED_SIZEOF(req));
    embed_word msg = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = (int)SNMP_V3;
    SnmpBer.put_integer(snmp_ber_work);
    ber_seq_end(&e, msg);
    embed_u8 resp[64];
    embed_word n = snmp_process(req, e.len, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_EQUAL_UINT(0, n);
}

static const embed_u32 OID_IP[] = {1, 3, 6, 1, 4, 1, 49374, 4, 0};
static embed_bool ip_getter(SnmpValue *out)
{
    out->type = (embed_u8)SNMP_TAG_SNMP_IPADDRESS;
    out->uval = 0xC0A80101u;
    return EMBED_TRUE;
}

void test_registration_and_rw_edges()
{
    const embed_u32 shortoid[] = {1};
    TEST_ASSERT_FALSE(snmp_add_string(shortoid, 1, "x", EMBED_NULL));
    TEST_ASSERT_FALSE(snmp_add_integer(shortoid, 1, 5, EMBED_NULL));
    TEST_ASSERT_FALSE(snmp_add_dynamic(shortoid, 1, (embed_u8)SNMP_TAG_BER_INTEGER, EMBED_NULL));

    snmp_set_rw_community(EMBED_NULL);
    embed_u8 req[256], resp[256];
    SnmpValue sv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&sv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(sv)));
    sv.type = (embed_u8)SNMP_TAG_BER_INTEGER;
    sv.ival = 1;
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 3, 0, 0,
                              OID_RW, 9, &sv);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ACCESS, rv.err_status);
}

void test_ipaddress_value_encodes()
{
    TEST_ASSERT_TRUE(snmp_add_dynamic(OID_IP, 9, (embed_u8)SNMP_TAG_SNMP_IPADDRESS, ip_getter));
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 1, 0, 0,
                              OID_IP, 9, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));

    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_IPADDRESS, rv.val_tag);
    TEST_ASSERT_EQUAL_size_t(4, rv.str_len);
    const embed_u8 want[4] = {0xC0, 0xA8, 0x01, 0x01};
    TEST_ASSERT_EQUAL_MEMORY(want, rv.str, 4);
}

void test_set_wrong_type_and_unknown()
{
    embed_u8 req[256], resp[256];
    RespView rv;
    SnmpValue s;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&s), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(s)));
    s.type = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    s.str = "hi";
    s.str_len = 2;
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "private", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 3, 0,
                              0, OID_RW, 9, &s);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_WRONG_TYPE, rv.err_status);

    SnmpValue iv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&iv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(iv)));
    iv.type = (embed_u8)SNMP_TAG_BER_INTEGER;
    iv.ival = 1;
    rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "private", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 3, 0, 0,
                   OID_UNKNOWN, 8, &iv);
    n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_SUCH_NAME, rv.err_status);
}

void test_getbulk_variants()
{
    embed_u8 req[512], resp[512];
    RespView rv;

    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETBULK, 1,
                              1, 2, OID_SYSPREFIX, 7, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_GREATER_THAN(0, (int)rv.nvb);

    rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V1, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETBULK, 1, 0, 2,
                   OID_SYSPREFIX, 7, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(0, snmp_process(req, rl, resp, EMBED_SIZEOF(resp)));

    rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETBULK, 1, 0, 3,
                   OID_PAST_END, 9, EMBED_NULL);
    n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_END_OF_MIB_VIEW, rv.val_tag);
}

static embed_word build_pdu_with_value(embed_u8 *buf, embed_word cap, embed_u8 pdu_tag, int value_kind)
{
    BerEnc e;
    ber_enc_init(&e, buf, cap);
    embed_word p = ber_seq_begin(&e, pdu_tag);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 1;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 0;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 0;
    SnmpBer.put_integer(snmp_ber_work);
    embed_word vbl = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    embed_word vb = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    ber_put_oid(&e, OID_SYSDESCR, 9);
    if (value_kind == 1)
    {
        ber_put_uint(&e, (embed_u8)SNMP_TAG_SNMP_GAUGE32, 500);
    }
    else if (value_kind == 2)
    {
        ber_put_oid(&e, OID_SYSUPTIME, 9);
    }
    else
    {
        ber_put_null(&e);
    }
    ber_seq_end(&e, vb);
    ber_seq_end(&e, vbl);
    ber_seq_end(&e, p);
    return e.ok ? e.len : 0;
}

void test_dispatch_value_types_and_malformed()
{
    embed_u8 pdu[128], out[256];

    embed_word g = build_pdu_with_value(pdu, EMBED_SIZEOF(pdu), (embed_u8)SNMP_TAG_SNMP_PDU_GET, 1);
    TEST_ASSERT_TRUE(snmp_dispatch_pdu(pdu, g, EMBED_FALSE, EMBED_TRUE, out, EMBED_SIZEOF(out)) > 0);
    embed_word o = build_pdu_with_value(pdu, EMBED_SIZEOF(pdu), (embed_u8)SNMP_TAG_SNMP_PDU_GET, 2);
    TEST_ASSERT_TRUE(snmp_dispatch_pdu(pdu, o, EMBED_FALSE, EMBED_TRUE, out, EMBED_SIZEOF(out)) > 0);

    embed_word t = build_pdu_with_value(pdu, EMBED_SIZEOF(pdu), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 0);
    TEST_ASSERT_EQUAL_UINT(0, snmp_dispatch_pdu(pdu, t, EMBED_FALSE, EMBED_TRUE, out, EMBED_SIZEOF(out)));

    embed_word full = build_pdu_with_value(pdu, EMBED_SIZEOF(pdu), (embed_u8)SNMP_TAG_SNMP_PDU_GET, 0);
    TEST_ASSERT_TRUE(snmp_dispatch_pdu(pdu, full, EMBED_FALSE, EMBED_TRUE, out, EMBED_SIZEOF(out)) > 0);
    for (embed_word l = 0; l < full; l++)
    {
        TEST_ASSERT_EQUAL_UINT(0, snmp_dispatch_pdu(pdu, l, EMBED_FALSE, EMBED_TRUE, out, EMBED_SIZEOF(out)));
    }
}

void test_getbulk_repeaters_and_end()
{
    embed_u8 req[256], resp[512];

    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETBULK, 20,
                              0, 3, OID_SYSPREFIX, 7, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_TRUE(rv.nvb >= 1);

    rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETBULK, 21, 1, 2,
                   OID_PAST_END, 9, EMBED_NULL);
    TEST_ASSERT_TRUE(snmp_process(req, rl, resp, EMBED_SIZEOF(resp)) > 0);
}

void test_getbulk_nonrep_clamp_and_v1_reject()
{
    embed_u8 req[256], resp[512];

    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETBULK, 22,
                              5, 2, OID_SYSPREFIX, 7, EMBED_NULL);
    TEST_ASSERT_TRUE(snmp_process(req, rl, resp, EMBED_SIZEOF(resp)) > 0);

    rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V1, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETBULK, 23, 0, 3,
                   OID_SYSPREFIX, 7, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0, snmp_process(req, rl, resp, EMBED_SIZEOF(resp)));
}

void test_response_too_big_reencodes()
{
    embed_u8 req[256], resp[28];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 40, 0,
                              0, OID_SYSDESCR, 9, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    if (n > 0)
    {
        RespView rv;
        TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
        TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_TOO_BIG, rv.err_status);
    }
}

void test_version_and_community_guards()
{
    embed_u8 req[256], resp[512];

    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V3, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 1, 0, 0,
                              OID_SYSDESCR, 9, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0, snmp_process(req, rl, resp, EMBED_SIZEOF(resp)));

    rl = build_req(req, EMBED_SIZEOF(req), 5, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 1, 0, 0, OID_SYSDESCR, 9,
                   EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0, snmp_process(req, rl, resp, EMBED_SIZEOF(resp)));

    rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "wrongcomm", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 1, 0, 0,
                   OID_SYSDESCR, 9, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0, snmp_process(req, rl, resp, EMBED_SIZEOF(resp)));
}

void test_dispatch_malformed_pdu()
{
    embed_u8 resp[128];

    embed_u8 junk[3] = {0xA0, 0x01, 0x05};
    TEST_ASSERT_EQUAL_size_t(
        0, snmp_dispatch_pdu(junk, EMBED_SIZEOF(junk), EMBED_FALSE, EMBED_TRUE, resp, EMBED_SIZEOF(resp)));

    embed_u8 bare[1] = {0xA0};
    TEST_ASSERT_EQUAL_size_t(
        0, snmp_dispatch_pdu(bare, EMBED_SIZEOF(bare), EMBED_FALSE, EMBED_TRUE, resp, EMBED_SIZEOF(resp)));
}

static void inject(embed_u16 port, const char *src_ip, embed_u16 src_port, const embed_u8 *data, embed_word len)
{
    protocore_net_host_udp_deliver(port, src_ip, src_port, (void *)(embed_address)data, (embed_u16)len);
    UdpListener.poll(protocore_udp_listener_span());
}

static void reset_udp(void)
{
    UdpListenerV.port = 161;
    UdpListener.close(protocore_udp_listener_span());
    (void)UdpListenerV.ok;
    protocore_net_host_udp_reset();
}

void test_udp_handler_via_inject()
{
    reset_udp();
    snmp_listen(161);
    embed_u8 req[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 50, 0,
                              0, OID_SYSDESCR, 9, EMBED_NULL);
    inject(161, "192.0.2.1", 40000, req, rl);

    TEST_ASSERT_EQUAL_size_t(1, protocore_net_host_udp_count());
    TEST_ASSERT_TRUE(protocore_net_host_udp_at(0)->len > 0);
    TEST_ASSERT_EQUAL_UINT16(40000, protocore_net_host_udp_at(0)->dst_port);
    reset_udp();
}

void test_malformed_message_guards()
{
    embed_u8 resp[128];
    embed_u8 not_seq[3] = {0x02, 0x01, 0x00};
    TEST_ASSERT_EQUAL_size_t(0, snmp_process(not_seq, EMBED_SIZEOF(not_seq), resp, EMBED_SIZEOF(resp)));
    embed_u8 empty_seq[2] = {0x30, 0x00};
    TEST_ASSERT_EQUAL_size_t(0, snmp_process(empty_seq, EMBED_SIZEOF(empty_seq), resp, EMBED_SIZEOF(resp)));
    embed_u8 bad_comm[8] = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00};
    TEST_ASSERT_EQUAL_size_t(0, snmp_process(bad_comm, EMBED_SIZEOF(bad_comm), resp, EMBED_SIZEOF(resp)));
}

void test_snmp_dispatch_varbind_guards()
{
    embed_u8 pdu[512], resp[256];
    int reject[] = {VB_BAD_VBL_TAG, VB_TOO_MANY, VB_BAD_VB_TAG, VB_BAD_OID, VB_BAD_VALUE, VB_BAD_OID_VALUE};
    for (unsigned i = 0; i < EMBED_SIZEOF(reject) / EMBED_SIZEOF(reject[0]); i++)
    {
        embed_word n = build_pdu(pdu, EMBED_SIZEOF(pdu), reject[i]);
        TEST_ASSERT_TRUE(n > 0);
        TEST_ASSERT_EQUAL_size_t(0, snmp_dispatch_pdu(pdu, n, EMBED_FALSE, EMBED_TRUE, resp, EMBED_SIZEOF(resp)));
    }
    embed_word n = build_pdu(pdu, EMBED_SIZEOF(pdu), VB_OID_VALUE);
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_TRUE(snmp_dispatch_pdu(pdu, n, EMBED_FALSE, EMBED_TRUE, resp, EMBED_SIZEOF(resp)) > 0);

    n = build_pdu(pdu, EMBED_SIZEOF(pdu), VB_VALID);
    embed_u8 tiny[24];
    TEST_ASSERT_TRUE(snmp_dispatch_pdu(pdu, n, EMBED_FALSE, EMBED_TRUE, tiny, EMBED_SIZEOF(tiny)) > 0);
}

void test_snmp_oid_cmp_request_longer()
{
    embed_u8 req[256], resp[256];
    static const embed_u32 OID_LONGER[] = {1, 3, 6, 1, 2, 1, 1, 1, 0, 7};
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 1, 0, 0,
                              OID_LONGER, 10, EMBED_NULL);
    TEST_ASSERT_TRUE(rl > 0);
    TEST_ASSERT_TRUE(snmp_process(req, rl, resp, EMBED_SIZEOF(resp)) > 0);
}

void test_init_community_defaults()
{
    embed_u8 req[256], resp[256];
    RespView rv;
    const char *args[] = {EMBED_NULL, ""};
    for (unsigned i = 0; i < 2; i++)
    {
        snmp_init(args[i]);
        snmp_set_system(SYSDESCR_VAL, "admin", "esp32", "lab", 72);
        embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET,
                                  60 + (long)i, 0, 0, OID_SYSDESCR, 9, EMBED_NULL);
        embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
        TEST_ASSERT_TRUE(n > 0);
        TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
        TEST_ASSERT_EQUAL_STRING(SYSDESCR_VAL, rv.str);
    }
}

void test_empty_rw_community_clears_write()
{
    snmp_set_rw_community("");
    embed_u8 req[256], resp[256];
    SnmpValue sv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&sv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(sv)));
    sv.type = (embed_u8)SNMP_TAG_BER_INTEGER;
    sv.ival = 5;
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 61, 0,
                              0, OID_RW, 9, &sv);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ACCESS, rv.err_status);
    TEST_ASSERT_FALSE(g_set_called);
}

void test_add_string_null_value()
{
    static const embed_u32 OID_NULLSTR[] = {1, 3, 6, 1, 4, 1, 49374, 6, 0};
    TEST_ASSERT_TRUE(snmp_add_string(OID_NULLSTR, 9, EMBED_NULL, EMBED_NULL));
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 62, 0,
                              0, OID_NULLSTR, 9, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_OCTET_STRING, rv.val_tag);
    TEST_ASSERT_EQUAL_size_t(0, rv.str_len);
}

void test_registration_table_limits()
{
    embed_u32 toolong[SNMP_MAX_OID_LEN + 1];
    for (embed_word i = 0; i < SNMP_MAX_OID_LEN + 1; i++)
    {
        toolong[i] = (embed_u32)(i + 1);
    }
    TEST_ASSERT_FALSE(snmp_add_integer(toolong, SNMP_MAX_OID_LEN + 1, 1, EMBED_NULL));

    snmp_init("public");
    embed_u32 oid[] = {1, 3, 6, 1, 4, 1, 49374, 50, 0};
    for (embed_word i = 0; i < SNMP_MAX_MIB_ENTRIES; i++)
    {
        oid[7] = (embed_u32)(50 + i);
        TEST_ASSERT_TRUE(snmp_add_integer(oid, 9, (long)i, EMBED_NULL));
    }
    oid[7] = 200;
    TEST_ASSERT_FALSE(snmp_add_integer(oid, 9, 1, EMBED_NULL));
    TEST_ASSERT_FALSE(snmp_add_string(oid, 9, "x", EMBED_NULL));
    TEST_ASSERT_FALSE(snmp_add_dynamic(oid, 9, (embed_u8)SNMP_TAG_SNMP_COUNTER32, ctr_getter));

    snmp_set_system(SYSDESCR_VAL, "admin", "esp32", "lab", 72);
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 63, 0,
                              0, OID_SYSDESCR, 9, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_NO_SUCH_OBJECT, rv.val_tag);
}

void test_getnext_picks_smallest_out_of_order()
{
    static const embed_u32 OID_EARLY[] = {1, 3, 6, 1, 2, 1, 1, 0, 0};
    TEST_ASSERT_TRUE(snmp_add_integer(OID_EARLY, 9, 1234, EMBED_NULL));
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT, 64,
                              0, 0, OID_SYSPREFIX, 7, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_UINT(9, rv.oid_len);
    TEST_ASSERT_EQUAL_UINT32(0u, rv.oid[7]);
    TEST_ASSERT_EQUAL_INT(1234, rv.ival);
}

// A Counter64 whose top bit is on. Thus BER sends it with a zero sign octet, in 9 octets.
#define C64_VALUE 0x8000000000000001ull

static const embed_u32 OID_C64[] = {1, 3, 6, 1, 4, 1, 49374, 4, 0};
static const embed_u32 OID_AFTER_C64[] = {1, 3, 6, 1, 4, 1, 49374, 5, 0};

static embed_bool failing_getter(SnmpValue *out)
{
    (void)out;
    return EMBED_FALSE;
}

static embed_bool c64_getter(SnmpValue *out)
{
    out->type = (embed_u8)SNMP_TAG_SNMP_COUNTER64;
    out->uval = C64_VALUE;
    return EMBED_TRUE;
}

// One GetRequest-PDU or GetNextRequest-PDU for one name, and the view of its response.
static RespView c64_request(long version, embed_u8 pdu, const embed_u32 *oid)
{
    embed_u8 req[256], resp[256];
    const embed_word rl = build_req(req, EMBED_SIZEOF(req), version, "public", pdu, 70, 0, 0, oid, 9, EMBED_NULL);
    const embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    return rv;
}

// A PDU with one binding to OID_RO, whose value is the octets of @p value.
static embed_word build_pdu_raw_value(embed_u8 *buf, embed_word cap, embed_u8 pdu_tag, const embed_u8 *value,
                                      embed_word value_len)
{
    BerEnc e;
    ber_enc_init(&e, buf, cap);
    const embed_word pdus = ber_seq_begin(&e, pdu_tag);
    ber_put_integer(&e, 71);
    ber_put_integer(&e, 0);
    ber_put_integer(&e, 0);
    const embed_word vbl = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    const embed_word vb = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    ber_put_oid(&e, OID_RO, 9);
    ber_put_raw(&e, value, value_len);
    ber_seq_end(&e, vb);
    ber_seq_end(&e, vbl);
    ber_seq_end(&e, pdus);
    return e.ok ? e.len : 0;
}

// RFC 2578 sec 7.1.10: a v2c Get of a Counter64 gives all 64 bits.
void test_counter64_v2c_get_gives_all_64_bits()
{
    TEST_ASSERT_TRUE(snmp_add_dynamic(OID_C64, 9, (embed_u8)SNMP_TAG_SNMP_COUNTER64, c64_getter));
    const RespView rv = c64_request((int)SNMP_V2C, (embed_u8)SNMP_TAG_SNMP_PDU_GET, OID_C64);
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_COUNTER64, rv.val_tag);
    TEST_ASSERT_EQUAL_HEX64(C64_VALUE, rv.uval);
}

// RFC 3584 sec 4.2.2.1: a v1 Get treats a Counter64 as not in view, and gives noSuchName.
void test_counter64_v1_get_is_nosuchname()
{
    TEST_ASSERT_TRUE(snmp_add_dynamic(OID_C64, 9, (embed_u8)SNMP_TAG_SNMP_COUNTER64, c64_getter));
    const RespView rv = c64_request((int)SNMP_V1, (embed_u8)SNMP_TAG_SNMP_PDU_GET, OID_C64);
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_SUCH_NAME, rv.err_status);
    TEST_ASSERT_EQUAL_INT(1, rv.err_index);
}

// RFC 3584 sec 4.2.2.1: a v1 Next steps past a Counter64 to the next instance. A v2c Next stops on it.
void test_counter64_v1_getnext_skips_it()
{
    TEST_ASSERT_TRUE(snmp_add_dynamic(OID_C64, 9, (embed_u8)SNMP_TAG_SNMP_COUNTER64, c64_getter));
    TEST_ASSERT_TRUE(snmp_add_integer(OID_AFTER_C64, 9, 55, EMBED_NULL));

    const RespView v1 = c64_request((int)SNMP_V1, (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT, OID_CTR);
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, v1.err_status);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_INTEGER, v1.val_tag);
    TEST_ASSERT_EQUAL_UINT32(5u, v1.oid[7]);
    TEST_ASSERT_EQUAL_INT(55, v1.ival);

    const RespView v2c = c64_request((int)SNMP_V2C, (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT, OID_CTR);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_COUNTER64, v2c.val_tag);
    TEST_ASSERT_EQUAL_UINT32(4u, v2c.oid[7]);
}

// RFC 3584 sec 4.2.2.1: when only Counter64 instances follow, a v1 Next gives noSuchName.
void test_counter64_v1_getnext_at_end_is_nosuchname()
{
    TEST_ASSERT_TRUE(snmp_add_dynamic(OID_C64, 9, (embed_u8)SNMP_TAG_SNMP_COUNTER64, c64_getter));
    const RespView rv = c64_request((int)SNMP_V1, (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT, OID_CTR);
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_SUCH_NAME, rv.err_status);
    TEST_ASSERT_EQUAL_INT(1, rv.err_index);
}

// RFC 3584 sec 4.2.2.1: a v1 request with a Counter64 value is not well formed, and gets no response. A v2c request
// with the same value gets one.
void test_counter64_value_in_v1_request_is_dropped()
{
    static const embed_u8 value[] = {0x46, 0x01, 0x07};
    embed_u8 pdu[128], out[256];
    const embed_word len =
        build_pdu_raw_value(pdu, EMBED_SIZEOF(pdu), (embed_u8)SNMP_TAG_SNMP_PDU_SET, value, EMBED_SIZEOF(value));
    TEST_ASSERT_TRUE(len > 0);
    TEST_ASSERT_EQUAL_size_t(0, snmp_dispatch_pdu(pdu, len, EMBED_TRUE, EMBED_FALSE, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_TRUE(snmp_dispatch_pdu(pdu, len, EMBED_TRUE, EMBED_TRUE, out, EMBED_SIZEOF(out)) > 0);
}

// RFC 2578 sec 7.1.10: a Counter64 value holds at most 64 bits. Nine octets are legal only with a zero sign octet.
void test_counter64_value_holds_64_bits_at_most()
{
    static const embed_u8 nine_signed[] = {0x46, 0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    static const embed_u8 nine_wide[] = {0x46, 0x09, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    static const embed_u8 ten[] = {0x46, 0x0A, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    embed_u8 pdu[128], out[256];

    embed_word len = build_pdu_raw_value(pdu, EMBED_SIZEOF(pdu), (embed_u8)SNMP_TAG_SNMP_PDU_SET, nine_signed,
                                         EMBED_SIZEOF(nine_signed));
    TEST_ASSERT_TRUE(snmp_dispatch_pdu(pdu, len, EMBED_TRUE, EMBED_TRUE, out, EMBED_SIZEOF(out)) > 0);
    len = build_pdu_raw_value(pdu, EMBED_SIZEOF(pdu), (embed_u8)SNMP_TAG_SNMP_PDU_SET, nine_wide,
                              EMBED_SIZEOF(nine_wide));
    TEST_ASSERT_EQUAL_size_t(0, snmp_dispatch_pdu(pdu, len, EMBED_TRUE, EMBED_TRUE, out, EMBED_SIZEOF(out)));
    len = build_pdu_raw_value(pdu, EMBED_SIZEOF(pdu), (embed_u8)SNMP_TAG_SNMP_PDU_SET, ten, EMBED_SIZEOF(ten));
    TEST_ASSERT_EQUAL_size_t(0, snmp_dispatch_pdu(pdu, len, EMBED_TRUE, EMBED_TRUE, out, EMBED_SIZEOF(out)));
}

void test_set_v1_error_variants()
{
    embed_u8 req[256], resp[256];
    RespView rv;

    SnmpValue iv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&iv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(iv)));
    iv.type = (embed_u8)SNMP_TAG_BER_INTEGER;
    iv.ival = 1;

    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V1, "private", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 70, 0,
                              0, OID_RO, 9, &iv);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_READ_ONLY, rv.err_status);

    SnmpValue sv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&sv), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(sv)));
    sv.type = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    sv.str = "hi";
    sv.str_len = 2;
    rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V1, "private", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 71, 0, 0, OID_RW,
                   9, &sv);
    n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_BAD_VALUE, rv.err_status);

    rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V1, "public", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 72, 0, 0, OID_RW, 9,
                   &iv);
    n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_SUCH_NAME, rv.err_status);
    TEST_ASSERT_EQUAL_INT(1, rv.err_index);
}

// RFC 3584 sec 4.2.2.1: behind a Counter64 comes an instance with no value. Thus the v1 Next gives noSuchName.
void test_counter64_v1_getnext_to_an_instance_with_no_value()
{
    TEST_ASSERT_TRUE(snmp_add_dynamic(OID_C64, 9, (embed_u8)SNMP_TAG_SNMP_COUNTER64, c64_getter));
    TEST_ASSERT_TRUE(snmp_add_dynamic(OID_AFTER_C64, 9, (embed_u8)SNMP_TAG_SNMP_COUNTER32, failing_getter));
    const RespView rv = c64_request((int)SNMP_V1, (embed_u8)SNMP_TAG_SNMP_PDU_GETNEXT, OID_CTR);
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_SUCH_NAME, rv.err_status);
}

// A community counts only when it has each octet of the stored one. The agent does not take one that is too long. Then
// its first octets open nothing, and an empty community opens nothing.
void test_a_community_that_is_not_the_stored_one()
{
    static const char *const WRONG[] = {"", "publi", "publix", "publicx"};
    static char large[SNMP_COMMUNITY_MAX + 1u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = large, .val = (embed_u8)'c', .bytes = SNMP_COMMUNITY_MAX);
    embed_u8 req[256], resp[256];
    for (embed_word at = 0u; at < 2u * EMBED_SIZEOF(WRONG) / EMBED_SIZEOF(WRONG[0]); at++)
    {
        if (at == EMBED_SIZEOF(WRONG) / EMBED_SIZEOF(WRONG[0]))
        {
            snmp_init(large); // the second half runs against an agent with no community at all
            TEST_ASSERT_FALSE(SnmpAgentV.ok);
            snmp_set_rw_community(large);
            TEST_ASSERT_FALSE(SnmpAgentV.ok);
            large[SNMP_COMMUNITY_MAX - 1u] = '\0';
            const embed_word cut = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, large,
                                             (embed_u8)SNMP_TAG_SNMP_PDU_GET, 74, 0, 0, OID_SYSDESCR, 9, EMBED_NULL);
            TEST_ASSERT_EQUAL_size_t(0u, snmp_process(req, cut, resp, EMBED_SIZEOF(resp)));
        }
        const char *const community = WRONG[at % (EMBED_SIZEOF(WRONG) / EMBED_SIZEOF(WRONG[0]))];
        const embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, community,
                                        (embed_u8)SNMP_TAG_SNMP_PDU_GET, 73, 0, 0, OID_SYSDESCR, 9, EMBED_NULL);
        TEST_ASSERT_EQUAL_size_t(0u, snmp_process(req, rl, resp, EMBED_SIZEOF(resp)));
    }
    // The longest one that fits is a community.
    snmp_init(large);
    TEST_ASSERT_TRUE(SnmpAgentV.ok);
    snmp_set_system(SYSDESCR_VAL, "admin", "esp32", "lab", 72);
    const embed_word whole = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, large, (embed_u8)SNMP_TAG_SNMP_PDU_GET,
                                       75, 0, 0, OID_SYSDESCR, 9, EMBED_NULL);
    TEST_ASSERT_GREATER_THAN(0u, snmp_process(req, whole, resp, EMBED_SIZEOF(resp)));
}

static embed_bool number_getter(SnmpValue *out)
{
    TEST_ASSERT_NULL(out->str);
    TEST_ASSERT_NULL(out->oid);
    out->uval = 77u;
    return EMBED_TRUE;
}

// The function writes only the number. The answer has the registered type, whatever the request before it had.
void test_a_getter_with_no_type_gives_the_registered_type()
{
    static const embed_u32 OID_NUMBER[] = {1, 3, 6, 1, 4, 1, 49374, 8, 0};
    static const embed_u8 TYPES[] = {(embed_u8)SNMP_TAG_SNMP_GAUGE32, (embed_u8)SNMP_TAG_SNMP_COUNTER32};
    for (embed_word at = 0u; at < EMBED_SIZEOF(TYPES); at++)
    {
        setUp();
        TEST_ASSERT_TRUE(snmp_add_dynamic(OID_NUMBER, 9, TYPES[at], number_getter));
        (void)c64_request((int)SNMP_V2C, (embed_u8)SNMP_TAG_SNMP_PDU_GET, OID_SYSDESCR);
        const RespView rv = c64_request((int)SNMP_V2C, (embed_u8)SNMP_TAG_SNMP_PDU_GET, OID_NUMBER);
        TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
        TEST_ASSERT_EQUAL_HEX8(TYPES[at], rv.val_tag);
        TEST_ASSERT_EQUAL_UINT(77u, rv.uval);
    }
}

// A dynamic object with a setter takes a write, and one with no setter does not (RFC 2578 sec 7.3).
void test_a_dynamic_object_takes_a_write()
{
    static const embed_u32 OID_BOTH[] = {1, 3, 6, 1, 4, 1, 49374, 8, 0};
    SnmpAgentV.object = (SnmpObjectArgs){.oid = OID_BOTH,
                                         .oid_len = 9,
                                         .type = (embed_u8)SNMP_TAG_BER_INTEGER,
                                         .getter = number_getter,
                                         .setter = rw_setter};
    SnmpAgent.add_dynamic(protocore_snmp_agent_span());
    TEST_ASSERT_TRUE(SnmpAgentV.ok);
    const SnmpValue value = {.type = (embed_u8)SNMP_TAG_BER_INTEGER, .ival = 5};
    embed_u8 req[256], resp[256];
    for (unsigned at = 0u; at < 2u; at++)
    {
        const embed_word rl =
            build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "private", (embed_u8)SNMP_TAG_SNMP_PDU_SET, 72, 0, 0,
                      at == 0u ? OID_BOTH : OID_CTR, 9, &value);
        const embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
        RespView rv;
        TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
        TEST_ASSERT_EQUAL_INT(at == 0u ? (int)SNMP_ERR_NO_ERROR : (int)SNMP_ERR_NOT_WRITABLE, rv.err_status);
        TEST_ASSERT_EQUAL_INT(5, g_set_value);
    }
}

void test_get_failing_getter_is_nosuchinstance()
{
    static const embed_u32 OID_FAIL[] = {1, 3, 6, 1, 4, 1, 49374, 7, 0};
    TEST_ASSERT_TRUE(snmp_add_dynamic(OID_FAIL, 9, (embed_u8)SNMP_TAG_SNMP_COUNTER32, failing_getter));
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 65, 0,
                              0, OID_FAIL, 9, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_NO_SUCH_INSTANCE, rv.val_tag);
    TEST_ASSERT_EQUAL_UINT(9, rv.oid_len);
    TEST_ASSERT_EQUAL_UINT32(7u, rv.oid[7]);
}

void test_get_short_oid_is_nosuchobject()
{
    static const embed_u32 OID_SHORT[] = {1, 3, 6};
    embed_u8 req[256], resp[256];
    embed_word rl = build_req(req, EMBED_SIZEOF(req), (int)SNMP_V2C, "public", (embed_u8)SNMP_TAG_SNMP_PDU_GET, 66, 0,
                              0, OID_SHORT, 3, EMBED_NULL);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_NO_SUCH_OBJECT, rv.val_tag);
}

static embed_word build_getbulk_multi(embed_u8 *buf, embed_word cap, long reqid, long non_rep, long max_rep,
                                      const embed_u32 *oid, embed_word oidn, embed_word nvb)
{
    BerEnc e;
    ber_enc_init(&e, buf, cap);
    embed_word msg = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = (int)SNMP_V2C;
    SnmpBer.put_integer(snmp_ber_work);
    ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, (const embed_u8 *)"public", 6);
    embed_word pdus = ber_seq_begin(&e, (embed_u8)SNMP_TAG_SNMP_PDU_GETBULK);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = reqid;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = non_rep;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = max_rep;
    SnmpBer.put_integer(snmp_ber_work);
    embed_word vbl = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    for (embed_word i = 0; i < nvb; i++)
    {
        embed_word vb = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
        ber_put_oid(&e, oid, oidn);
        ber_put_null(&e);
        ber_seq_end(&e, vb);
    }
    ber_seq_end(&e, vbl);
    ber_seq_end(&e, pdus);
    ber_seq_end(&e, msg);
    return e.ok ? e.len : 0;
}

void test_getbulk_saturates_varbind_table()
{
    embed_u8 req[512], resp[2048];
    embed_word rl = build_getbulk_multi(req, EMBED_SIZEOF(req), 67, 0, 10, OID_SYSPREFIX, 7, 3);
    TEST_ASSERT_TRUE(rl > 0);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_UINT(SNMP_MAX_VARBINDS, rv.nvb);
}

// RFC 3416 sec 4.2.3: R is the count of the bindings that repeat. With an R of 0, no repetition adds a binding, and the
// answer has the non-repeaters alone. The count of the repetitions comes from the packet. The build that counts the
// turns of each loop stops here if the agent takes a turn for each of them.
void test_getbulk_with_no_binding_that_repeats()
{
    embed_u8 req[256], resp[512];
    embed_word rl = build_getbulk_multi(req, EMBED_SIZEOF(req), 68, 7, 0x7FFFFFFF, OID_SYSPREFIX, 7, 1);
    TEST_ASSERT_TRUE(rl > 0);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    RespView rv;
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_UINT(1u, rv.nvb);

    rl = build_getbulk_multi(req, EMBED_SIZEOF(req), 69, 0, 0x7FFFFFFF, OID_SYSPREFIX, 7, 0);
    TEST_ASSERT_TRUE(rl > 0);
    n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(parse_resp(resp, n, &rv));
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, rv.err_status);
    TEST_ASSERT_EQUAL_UINT(0u, rv.nvb);
}

void test_dispatch_truncated_pdu_fields()
{
    embed_u8 out[128];
    const embed_u8 no_field2[] = {0xA0, 0x03, 0x02, 0x01, 0x01};
    const embed_u8 no_field3[] = {0xA0, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00};
    const embed_u8 no_vbl[] = {0xA0, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00};

    const embed_u8 stub_vb[] = {0xA0, 0x0C, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x01, 0x30};
    const embed_u8 *pdus[] = {no_field2, no_field3, no_vbl, stub_vb};
    const embed_word lens[] = {EMBED_SIZEOF(no_field2), EMBED_SIZEOF(no_field3), EMBED_SIZEOF(no_vbl),
                               EMBED_SIZEOF(stub_vb)};
    for (unsigned i = 0; i < 4; i++)
    {
        TEST_ASSERT_EQUAL_size_t(0,
                                 snmp_dispatch_pdu(pdus[i], lens[i], EMBED_FALSE, EMBED_TRUE, out, EMBED_SIZEOF(out)));
    }
}

void test_dispatch_empty_varbind_list_tiny_buffer()
{
    embed_u8 pdu[64];
    BerEnc e;
    ber_enc_init(&e, pdu, EMBED_SIZEOF(pdu));
    embed_word p = ber_seq_begin(&e, (embed_u8)SNMP_TAG_SNMP_PDU_GET);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 1;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 0;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 0;
    SnmpBer.put_integer(snmp_ber_work);
    embed_word vbl = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    ber_seq_end(&e, vbl);
    ber_seq_end(&e, p);
    TEST_ASSERT_TRUE(e.ok);

    embed_u8 big[128];
    TEST_ASSERT_TRUE(snmp_dispatch_pdu(pdu, e.len, EMBED_FALSE, EMBED_TRUE, big, EMBED_SIZEOF(big)) > 0);
    embed_u8 tiny[8];
    TEST_ASSERT_EQUAL_size_t(0, snmp_dispatch_pdu(pdu, e.len, EMBED_FALSE, EMBED_TRUE, tiny, EMBED_SIZEOF(tiny)));
}

void test_message_truncated_before_community()
{
    embed_u8 resp[128];
    const embed_u8 lone_tag[] = {0x30};
    TEST_ASSERT_EQUAL_size_t(0, snmp_process(lone_tag, EMBED_SIZEOF(lone_tag), resp, EMBED_SIZEOF(resp)));
    const embed_u8 no_community[] = {0x30, 0x03, 0x02, 0x01, 0x01};
    TEST_ASSERT_EQUAL_size_t(0, snmp_process(no_community, EMBED_SIZEOF(no_community), resp, EMBED_SIZEOF(resp)));
}

void test_udp_handler_drops_unanswerable()
{
    reset_udp();
    snmp_listen(161);
    const embed_u8 junk[] = {0x02, 0x01, 0x00};
    inject(161, "192.0.2.1", 40000, junk, EMBED_SIZEOF(junk));
    TEST_ASSERT_EQUAL_size_t(0, protocore_net_host_udp_count());
    reset_udp();
}
