// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/udp/udp.h"
#include "services/net/snmp/snmp_agent/snmp_agent.h"
#include "services/net/snmp/snmp_ber/snmp_ber.h"
#include "services/net/snmp/snmp_crypto/snmp_crypto.h"
#include "services/net/snmp/snmp_notify/snmp_notify.h"
#include "services/net/snmp/snmp_v3/snmp_v3.h"
#include "src/sha256.h"

#include <unity.h>

static embed_u8 snmp_crypto_work[16]; // the borrow an entry takes; SnmpCrypto never reads it

static embed_u8 snmp_ber_work[16]; // the borrow an entry takes; SnmpBer never reads it

// USM key localization (RFC 3414 sec 2.6), reached through the crypto namespace. The hash borrows
// the caller's scratch. Thus the work region is a member like everything else.
static embed_bool snmp_localize_key(embed_u8 *work, const char *password, const embed_u8 *engine_id,
                                    embed_word engine_id_len, embed_u8 *out)
{
    SnmpCryptoV.work = work;
    SnmpCryptoV.key.password = password;
    SnmpCryptoV.key.engine_id = engine_id;
    SnmpCryptoV.key.engine_id_len = engine_id_len;
    SnmpCryptoV.key.out = out;
    SnmpCrypto.localize_key(snmp_crypto_work);
    return SnmpCryptoV.ok;
}

// The SNMPv3 / USM message path, reached through its namespace.
static embed_bool snmp_v3_init(const embed_u8 *engine_id, embed_word engine_id_len)
{
    SnmpV3V.engine.engine_id = engine_id;
    SnmpV3V.engine.engine_id_len = engine_id_len;
    SnmpV3.init(protocore_snmp_v3_span());
    return SnmpV3V.ok;
}

static embed_bool snmp_v3_set_user(const char *user, const char *auth_pass, const char *priv_pass)
{
    SnmpV3V.user.user = user;
    SnmpV3V.user.auth_pass = auth_pass;
    SnmpV3V.user.priv_pass = priv_pass;
    SnmpV3.set_user(protocore_snmp_v3_span());
    return SnmpV3V.ok;
}

static void snmp_v3_set_boots(embed_u32 boots)
{
    SnmpV3V.engine.boots = boots;
    SnmpV3.set_boots(protocore_snmp_v3_span());
}

static embed_u32 snmp_v3_get_boots(void)
{
    SnmpV3.get_boots(protocore_snmp_v3_span());
    return SnmpV3V.u32;
}

static embed_word snmp_v3_process(const embed_u8 *req, embed_word req_len, embed_u8 *resp, embed_word resp_cap)
{
    SnmpV3V.msg.req = req;
    SnmpV3V.msg.req_len = req_len;
    SnmpV3V.msg.resp = resp;
    SnmpV3V.msg.resp_cap = resp_cap;
    SnmpV3.process(protocore_snmp_v3_span());
    return SnmpV3V.n;
}

static void snmp_v3_notify(const char *dst_ip, embed_u16 port, embed_u32 request_id, const embed_u32 *trap_oid,
                           embed_word trap_oid_len, const SnmpVarbind *vbs, embed_word vb_count)
{
    SnmpV3V.notify.dst_ip = dst_ip;
    SnmpV3V.notify.port = port;
    SnmpV3V.notify.request_id = request_id;
    SnmpV3V.notify.trap_oid = trap_oid;
    SnmpV3V.notify.trap_oid_len = trap_oid_len;
    SnmpV3V.notify.vbs = vbs;
    SnmpV3V.notify.vb_count = vb_count;
}

static embed_bool snmp_trap_v3(const char *dst_ip, embed_u16 port, const embed_u32 *trap_oid, embed_word trap_oid_len,
                               const SnmpVarbind *vbs, embed_word vb_count)
{
    snmp_v3_notify(dst_ip, port, 0u, trap_oid, trap_oid_len, vbs, vb_count);
    SnmpV3.trap(protocore_snmp_v3_span());
    return SnmpV3V.ok;
}

static embed_bool snmp_inform_v3(const char *dst_ip, embed_u16 port, embed_u32 request_id, const embed_u32 *trap_oid,
                                 embed_word trap_oid_len, const SnmpVarbind *vbs, embed_word vb_count)
{
    snmp_v3_notify(dst_ip, port, request_id, trap_oid, trap_oid_len, vbs, vb_count);
    SnmpV3.inform(protocore_snmp_v3_span());
    return SnmpV3V.ok;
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

static void ber_put_uint(BerEnc *e, embed_u8 tag, embed_u32 uval)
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

// CFB128-AES-128 over the USM privacy args (RFC 3826 sec 3.1.4).
static embed_bool snmp_aes_cfb(const embed_u8 *key, const embed_u8 *iv, const embed_u8 *in, embed_u8 *out,
                               embed_word len, embed_bool encrypt)
{
    SnmpCryptoV.priv.key = key;
    SnmpCryptoV.priv.iv = iv;
    SnmpCryptoV.priv.in = in;
    SnmpCryptoV.priv.out = out;
    SnmpCryptoV.priv.len = len;
    SnmpCryptoV.priv.encrypt = encrypt;
    SnmpCrypto.aes_cfb128(snmp_crypto_work);
    return SnmpCryptoV.ok;
}

EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 tw[4096];

static const embed_u8 *udp_cap(void)
{
    embed_word n = protocore_net_host_udp_count();
    return n ? protocore_net_host_udp_at(n - 1)->data : EMBED_NULL;
}
static embed_word udp_cap_len(void)
{
    embed_word n = protocore_net_host_udp_count();
    return n ? protocore_net_host_udp_at(n - 1)->len : 0;
}

static const embed_u32 OID_SYSDESCR[] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
static const char *SYSDESCR_VAL = "PC v3 agent";

void setUp()
{
    snmp_init("public");
    snmp_set_system(SYSDESCR_VAL, "admin", "esp32", "lab", 72);
    snmp_v3_init(EMBED_NULL, 0);
    snmp_v3_set_boots(1);
    snmp_v3_set_user("myuser", "authpass12", "privpass12");
}
void tearDown()
{
}

void test_localize_key_sha256_vector()
{

    const embed_u8 engine[] = {0x80, 0x00, 0xC0, 0xDE, 0x05, 0x01, 0x02, 0x03, 0x04};
    const embed_u8 expect[32] = {0xb8, 0xa5, 0x56, 0xfc, 0xb1, 0xcd, 0xee, 0x18, 0x79, 0x22, 0x24,
                                 0x79, 0x69, 0xaf, 0xe3, 0x90, 0x37, 0x34, 0x07, 0xd6, 0x52, 0x9a,
                                 0x98, 0x08, 0x41, 0x8a, 0xef, 0x8e, 0xb0, 0xbf, 0x45, 0x86};
    embed_u8 key[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "maplesyrup", engine, EMBED_SIZEOF(engine), key);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expect, key, 32);
}

void test_localize_key_empty_password()
{
    const embed_u8 engine[] = {0x80, 0x00, 0xC0, 0xDE, 0x05, 0x01, 0x02, 0x03, 0x04};
    const embed_u8 zero[SNMP_USM_KEY_LEN] = {0};
    embed_u8 key[SNMP_USM_KEY_LEN];

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (key), .val = (embed_u8)(0xAA), .bytes = (EMBED_SIZEOF(key)));
    snmp_localize_key(tw, "", engine, EMBED_SIZEOF(engine), key);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(zero, key, SNMP_USM_KEY_LEN);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (key), .val = (embed_u8)(0xBB), .bytes = (EMBED_SIZEOF(key)));
    snmp_localize_key(tw, EMBED_NULL, engine, EMBED_SIZEOF(engine), key);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(zero, key, SNMP_USM_KEY_LEN);
}

void test_aes128_fips197_vector()
{

    const embed_u8 key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                              0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    const embed_u8 pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                             0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    const embed_u8 expect[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                                 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
    embed_u8 zero[16] = {0};
    embed_u8 out[16];
    snmp_aes_cfb(key, pt, zero, out, 16, EMBED_TRUE);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expect, out, 16);
}

void test_aes_cfb_roundtrip_partial_block()
{
    const embed_u8 key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const embed_u8 iv[16] = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
    const char *msg = "SNMPv3 scopedPDU spanning more than one AES block plus a tail.";
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (msg), .cap = MMGR_CARCER_MAX);
    embed_u8 ct[128], pt[128];
    snmp_aes_cfb(key, iv, (const embed_u8 *)msg, ct, n, EMBED_TRUE);
    snmp_aes_cfb(key, iv, ct, pt, n, EMBED_FALSE);
    TEST_ASSERT_EQUAL_MEMORY(msg, pt, n);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (msg), .other = (ct), .bytes = (n))) != 0);
}

static embed_u8 g_dec[1024];

typedef struct
{
    embed_u8 engine_id[64];
    embed_word engine_id_len;
    long boots, time;
    embed_u8 flags;
    embed_u8 pdu_tag;
    long request_id, err_status;
    embed_u32 oid[SNMP_MAX_OID_LEN];
    embed_word oid_len;
    embed_u8 val_tag;
    char str[64];
    embed_word str_len;
} V3View;

static void put_be32(embed_u8 *p, embed_u32 v)
{
    p[0] = v >> 24;
    p[1] = v >> 16;
    p[2] = v >> 8;
    p[3] = v;
}

static embed_word build_get(embed_u8 *out, embed_word cap, embed_bool auth, embed_bool priv, const embed_u8 *eid,
                            embed_word eid_len, long boots, long time, const char *user, const embed_u8 *authkey,
                            const embed_u8 *privkey, long msg_id, long req_id, const embed_u32 *oid, embed_word oid_len)
{

    embed_u8 pdu[256];
    BerEnc pe;
    ber_enc_init(&pe, pdu, EMBED_SIZEOF(pdu));
    embed_word pp = ber_seq_begin(&pe, (embed_u8)SNMP_TAG_SNMP_PDU_GET);
    SnmpBerV.enc = &pe;
    SnmpBerV.tlv.ival = req_id;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &pe;
    SnmpBerV.tlv.ival = 0;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &pe;
    SnmpBerV.tlv.ival = 0;
    SnmpBer.put_integer(snmp_ber_work);
    embed_word vbl = ber_seq_begin(&pe, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    embed_word vb = ber_seq_begin(&pe, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    ber_put_oid(&pe, oid, oid_len);
    ber_put_null(&pe);
    ber_seq_end(&pe, vb);
    ber_seq_end(&pe, vbl);
    ber_seq_end(&pe, pp);

    embed_u8 scoped[320];
    BerEnc se;
    ber_enc_init(&se, scoped, EMBED_SIZEOF(scoped));
    embed_word ss = ber_seq_begin(&se, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    ber_put_octet_string(&se, (embed_u8)SNMP_TAG_BER_OCTET_STRING, eid, eid_len);
    ber_put_octet_string(&se, (embed_u8)SNMP_TAG_BER_OCTET_STRING, EMBED_NULL, 0);
    ber_put_raw(&se, pdu, pe.len);
    ber_seq_end(&se, ss);

    embed_u8 salt[8] = {0, 0, 0, 0, 0, 0, 0, 7};
    embed_u8 cipher[320];
    const embed_u8 *data = scoped;
    embed_word data_len = se.len;
    if (priv)
    {
        embed_u8 iv[16];
        put_be32(iv, (embed_u32)boots);
        put_be32(iv + 4, (embed_u32)time);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (iv + 8), .src = (salt), .bytes = (8));
        snmp_aes_cfb(privkey, iv, scoped, cipher, se.len, EMBED_TRUE);
        data = cipher;
    }

    embed_u8 secp[128];
    BerEnc se2;
    ber_enc_init(&se2, secp, EMBED_SIZEOF(secp));
    embed_word s2 = ber_seq_begin(&se2, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, eid, eid_len);
    SnmpBerV.enc = &se2;
    SnmpBerV.tlv.ival = boots;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &se2;
    SnmpBerV.tlv.ival = time;
    SnmpBer.put_integer(snmp_ber_work);
    ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, (const embed_u8 *)user,
                         EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (user), .cap = MMGR_CARCER_MAX));
    embed_word auth_off = 0;
    if (auth)
    {
        auth_off = se2.len + 2;
        embed_u8 z[SNMP_V3_AUTH_PARAM_LEN] = {0};
        ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, z, SNMP_V3_AUTH_PARAM_LEN);
    }
    else
    {
        ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, EMBED_NULL, 0);
    }
    if (priv)
    {
        ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, salt, 8);
    }
    else
    {
        ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, EMBED_NULL, 0);
    }
    ber_seq_end(&se2, s2);

    BerEnc e;
    ber_enc_init(&e, out, cap);
    embed_word msg = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = (int)SNMP_V3;
    SnmpBer.put_integer(snmp_ber_work);
    embed_word hdr = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = msg_id;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 65507;
    SnmpBer.put_integer(snmp_ber_work);
    embed_u8 fl = (embed_u8)((auth ? 1 : 0) | (priv ? 2 : 0) | (auth ? 0 : 4));
    ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, &fl, 1);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 3;
    SnmpBer.put_integer(snmp_ber_work);
    ber_seq_end(&e, hdr);
    ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, secp, se2.len);
    embed_word sec_value_pos = e.len - se2.len;
    if (priv)
    {
        ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, data, data_len);
    }
    else
    {
        ber_put_raw(&e, data, data_len);
    }
    ber_seq_end(&e, msg);

    if (auth)
    {
        sha256.hmac_begin(tw, authkey, SNMP_USM_KEY_LEN);
        sha256.take(tw, out, e.len);
        const embed_u8 *const mac = sha256.hmac_finish(tw);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + sec_value_pos + auth_off), .src = (mac),
                   .bytes = (SNMP_V3_AUTH_PARAM_LEN));
    }
    return e.ok ? e.len : 0;
}

static embed_bool parse_v3(const embed_u8 *buf, embed_word len, const embed_u8 *privkey, V3View *v)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (v), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*v)));
    BerDec d;
    ber_dec_init(&d, buf, len);
    embed_u8 tag;
    embed_word l;
    if (!ber_read_header(&d, &tag, &l) || tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    long version;
    if (!ber_read_integer(&d, &version))
    {
        return EMBED_FALSE;
    }
    if (!ber_read_header(&d, &tag, &l) || tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    long msgid, maxsize, secmodel;
    if (!ber_read_integer(&d, &msgid) || !ber_read_integer(&d, &maxsize))
    {
        return EMBED_FALSE;
    }
    embed_word fl;
    if (!ber_read_header(&d, &tag, &fl) || tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    v->flags = d.buf[d.pos];
    d.pos += fl;
    if (!ber_read_integer(&d, &secmodel))
    {
        return EMBED_FALSE;
    }

    embed_word seclen;
    if (!ber_read_header(&d, &tag, &seclen) || tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    BerDec sd;
    ber_dec_init(&sd, d.buf + d.pos, seclen);
    d.pos += seclen;
    if (!ber_read_header(&sd, &tag, &l) || tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    embed_word eidl;
    if (!ber_read_header(&sd, &tag, &eidl) || tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (v->engine_id), .src = (sd.buf + sd.pos),
               .bytes = (eidl < EMBED_SIZEOF(v->engine_id) ? eidl : EMBED_SIZEOF(v->engine_id)));
    v->engine_id_len = eidl;
    sd.pos += eidl;
    if (!ber_read_integer(&sd, &v->boots) || !ber_read_integer(&sd, &v->time))
    {
        return EMBED_FALSE;
    }
    embed_word ul;
    if (!ber_read_header(&sd, &tag, &ul) || tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    sd.pos += ul;
    embed_word al;
    if (!ber_read_header(&sd, &tag, &al) || tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    sd.pos += al;
    embed_word pl;
    if (!ber_read_header(&sd, &tag, &pl) || tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *privparm = sd.buf + sd.pos;

    const embed_u8 *scoped;
    embed_word scoped_len;
    if (v->flags & 0x02)
    {
        embed_word ctl;
        if (!ber_read_header(&d, &tag, &ctl) || tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
        {
            return EMBED_FALSE;
        }
        embed_u8 iv[16];
        put_be32(iv, (embed_u32)v->boots);
        put_be32(iv + 4, (embed_u32)v->time);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (iv + 8), .src = (privparm), .bytes = (8));
        snmp_aes_cfb(privkey, iv, d.buf + d.pos, g_dec, ctl, EMBED_FALSE);
        scoped = g_dec;
        scoped_len = ctl;
    }
    else
    {
        scoped = d.buf + d.pos;
        scoped_len = len - d.pos;
    }

    BerDec cd;
    ber_dec_init(&cd, scoped, scoped_len);
    if (!ber_read_header(&cd, &tag, &l) || tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    if (!ber_read_header(&cd, &tag, &l) || tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    cd.pos += l;
    if (!ber_read_header(&cd, &tag, &l) || tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    cd.pos += l;
    if (!ber_read_header(&cd, &v->pdu_tag, &l))
    {
        return EMBED_FALSE;
    }
    if (!ber_read_integer(&cd, &v->request_id) || !ber_read_integer(&cd, &v->err_status))
    {
        return EMBED_FALSE;
    }
    long erridx;
    if (!ber_read_integer(&cd, &erridx))
    {
        return EMBED_FALSE;
    }
    if (!ber_read_header(&cd, &tag, &l) || tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    if (cd.pos < cd.len)
    {
        if (!ber_read_header(&cd, &tag, &l) || tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
        {
            return EMBED_FALSE;
        }
        if (!ber_read_oid(&cd, v->oid, SNMP_MAX_OID_LEN, &v->oid_len))
        {
            return EMBED_FALSE;
        }
        embed_word vl;
        if (!ber_read_header(&cd, &v->val_tag, &vl))
        {
            return EMBED_FALSE;
        }
        if (v->val_tag == (embed_u8)SNMP_TAG_BER_OCTET_STRING)
        {
            embed_word c = vl < EMBED_SIZEOF(v->str) - 1 ? vl : EMBED_SIZEOF(v->str) - 1;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (v->str), .src = (cd.buf + cd.pos), .bytes = (c));
            v->str[c] = '\0';
            v->str_len = vl;
        }
    }
    return cd.ok;
}

static void discover(V3View *v)
{
    embed_u8 req[256], resp[512];
    embed_u32 empty_oid[] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_FALSE, EMBED_FALSE, EMBED_NULL, 0, 0, 0, "", EMBED_NULL,
                              EMBED_NULL, 100, 1, empty_oid, 9);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, v));
}

void test_discovery_reports_engine_id()
{
    V3View v;
    discover(&v);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, v.pdu_tag);
    TEST_ASSERT_TRUE(v.engine_id_len >= 5);

    TEST_ASSERT_EQUAL_UINT(11, v.oid_len);
    TEST_ASSERT_EQUAL_UINT32(15u, v.oid[6]);
    TEST_ASSERT_EQUAL_UINT32(4u, v.oid[9]);
}

void test_authnopriv_get()
{
    V3View disc;
    discover(&disc);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", disc.engine_id, disc.engine_id_len, authkey);

    embed_u8 req[300], resp[512];
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_FALSE, disc.engine_id, disc.engine_id_len,
                              disc.boots, disc.time, "myuser", authkey, EMBED_NULL, 200, 42, OID_SYSDESCR, 9);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);

    V3View v;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &v));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_RESPONSE, v.pdu_tag);
    TEST_ASSERT_EQUAL_INT(42, v.request_id);
    TEST_ASSERT_EQUAL_INT((int)SNMP_ERR_NO_ERROR, v.err_status);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_OCTET_STRING, v.val_tag);
    TEST_ASSERT_EQUAL_STRING(SYSDESCR_VAL, v.str);
    TEST_ASSERT_EQUAL_UINT8(0x01, v.flags & 0x03);
}

void test_authpriv_get()
{
    V3View disc;
    discover(&disc);
    embed_u8 authkey[SNMP_USM_KEY_LEN], privkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", disc.engine_id, disc.engine_id_len, authkey);
    snmp_localize_key(tw, "privpass12", disc.engine_id, disc.engine_id_len, privkey);

    embed_u8 req[300], resp[512];
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_TRUE, disc.engine_id, disc.engine_id_len,
                              disc.boots, disc.time, "myuser", authkey, privkey, 201, 77, OID_SYSDESCR, 9);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);

    V3View v;
    TEST_ASSERT_TRUE(parse_v3(resp, n, privkey, &v));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_RESPONSE, v.pdu_tag);
    TEST_ASSERT_EQUAL_INT(77, v.request_id);
    TEST_ASSERT_EQUAL_STRING(SYSDESCR_VAL, v.str);
    TEST_ASSERT_EQUAL_UINT8(0x03, v.flags & 0x03);
}

void test_wrong_auth_password_reports_wrong_digest()
{
    V3View disc;
    discover(&disc);
    embed_u8 badkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "wrongpass99", disc.engine_id, disc.engine_id_len, badkey);

    embed_u8 req[300], resp[512];
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_FALSE, disc.engine_id, disc.engine_id_len,
                              disc.boots, disc.time, "myuser", badkey, EMBED_NULL, 202, 5, OID_SYSDESCR, 9);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);

    V3View v;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &v));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, v.pdu_tag);

    TEST_ASSERT_EQUAL_UINT32(5u, v.oid[9]);
}

void test_unknown_user_reports()
{
    V3View disc;
    discover(&disc);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", disc.engine_id, disc.engine_id_len, authkey);

    embed_u8 req[300], resp[512];
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_FALSE, disc.engine_id, disc.engine_id_len,
                              disc.boots, disc.time, "nobody", authkey, EMBED_NULL, 203, 9, OID_SYSDESCR, 9);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);

    V3View v;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &v));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, v.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(3u, v.oid[9]);
}

void test_not_in_time_window_reports()
{
    V3View disc;
    discover(&disc);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", disc.engine_id, disc.engine_id_len, authkey);

    embed_u8 req[300], resp[512];
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_FALSE, disc.engine_id, disc.engine_id_len,
                              disc.boots, disc.time + 100000, "myuser", authkey, EMBED_NULL, 204, 11, OID_SYSDESCR, 9);
    embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);

    V3View v;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &v));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, v.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(2u, v.oid[9]);
    TEST_ASSERT_EQUAL_UINT8(0x01, v.flags & 0x03);
}

static embed_bool find_inform_with_reqid(const embed_u8 *d, embed_word n, embed_u32 reqid)
{
    for (embed_word i = 0; i + 2 < n; i++)
    {
        if (d[i] != 0xA6)
        {
            continue;
        }

        embed_word j = i + 1;
        embed_u8 l = d[j++];
        if (l & 0x80)
        {
            j += (l & 0x7F);
        }

        if (j + 2 >= n || d[j] != 0x02)
        {
            continue;
        }
        embed_u8 ilen = d[j + 1];
        if (ilen == 0 || ilen > 4 || j + 2 + ilen > n)
        {
            continue;
        }
        embed_u32 v = 0;
        for (embed_u8 k = 0; k < ilen; k++)
        {
            v = (v << 8) | d[j + 2 + k];
        }
        if (v == reqid)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The case reads the InformRequest from the frames that went onto the link. Thus its manager is on the link. RFC 1122
// sec 3.2.1.3 keeps a datagram to 127/8 in the host, on the loopback interface.
void test_inform_v3_builds_informrequest()
{
    snmp_v3_set_user("myuser", "authpass12", "");
    protocore_net_host_udp_reset();

    const embed_u32 reqid = 0x4321;
    embed_bool ok = snmp_inform_v3("192.168.1.1", 162, reqid, OID_SYSDESCR, 9, EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ok);

    const embed_u8 *d = udp_cap();
    embed_word n = udp_cap_len();
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_GREATER_THAN(0, (int)n);
    TEST_ASSERT_EQUAL_HEX8(0x30, d[0]);

    embed_word off = 1;
    embed_u8 l0 = d[off++];
    if (l0 & 0x80)
    {
        off += (l0 & 0x7F);
    }
    TEST_ASSERT_TRUE(d[off] == 0x02 && d[off + 1] == 0x01 && d[off + 2] == 0x03);
    TEST_ASSERT_TRUE(find_inform_with_reqid(d, n, reqid));
}

void test_v3_message_structure_rejections()
{
    V3View v;
    discover(&v);
    embed_u8 req[300], resp[512];
    embed_word full = build_get(req, EMBED_SIZEOF(req), EMBED_FALSE, EMBED_FALSE, v.engine_id, v.engine_id_len, v.boots,
                                v.time, "myuser", EMBED_NULL, EMBED_NULL, 300, 7, OID_SYSDESCR, 9);
    TEST_ASSERT_TRUE(full > 0);
    TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, full, resp, EMBED_SIZEOF(resp)));
    for (embed_word L = 0; L < full; L++)
    {
        TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, L, resp, EMBED_SIZEOF(resp)));
    }

    embed_u8 pk[SNMP_USM_KEY_LEN] = {0};
    embed_word pl = build_get(req, EMBED_SIZEOF(req), EMBED_FALSE, EMBED_TRUE, v.engine_id, v.engine_id_len, v.boots,
                              v.time, "myuser", EMBED_NULL, pk, 300, 8, OID_SYSDESCR, 9);
    TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, pl, resp, EMBED_SIZEOF(resp)));
}

void test_v3_init_and_boots_accessors()
{
    V3View v;
    discover(&v);
    embed_u8 custom[8] = {0x80, 0, 0, 0, 1, 2, 3, 4};
    snmp_v3_init(custom, EMBED_SIZEOF(custom));
    snmp_v3_init(v.engine_id, v.engine_id_len);
    snmp_v3_set_user("myuser", "authpass12", "privpass12");

    embed_u32 saved = snmp_v3_get_boots();
    snmp_v3_set_boots(0xABCD);
    TEST_ASSERT_EQUAL_UINT32(0xABCD, snmp_v3_get_boots());
    snmp_v3_set_boots(saved);
}

void test_v3_discovery_variants()
{
    V3View v;
    discover(&v);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", v.engine_id, v.engine_id_len, authkey);
    embed_u8 wrong_eid[8] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33};
    embed_u8 privkey[SNMP_USM_KEY_LEN] = {0};

    embed_u8 req[300], resp[512];
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_TRUE, wrong_eid, EMBED_SIZEOF(wrong_eid),
                              v.boots, v.time, "myuser", authkey, privkey, 300, 9, OID_SYSDESCR, 9);
    TEST_ASSERT_TRUE(snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp)) > 0);

    rl = build_get(req, EMBED_SIZEOF(req), EMBED_FALSE, EMBED_FALSE, wrong_eid, EMBED_SIZEOF(wrong_eid), 0, 0, "",
                   EMBED_NULL, EMBED_NULL, 300, 10, OID_SYSDESCR, 9);
    TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, rl, resp, 20));
}

void test_v3_priv_not_configured()
{
    V3View v;
    discover(&v);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", v.engine_id, v.engine_id_len, authkey);
    snmp_v3_set_user("myuser", "authpass12", "");
    embed_u8 privkey[SNMP_USM_KEY_LEN] = {0};

    embed_u8 req[300], resp[512];
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_TRUE, v.engine_id, v.engine_id_len, v.boots,
                              v.time, "myuser", authkey, privkey, 300, 11, OID_SYSDESCR, 9);
    embed_word n = snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);
    V3View r;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &r));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, r.pdu_tag);
    snmp_v3_set_user("myuser", "authpass12", "privpass12");
}

void test_v3_notify_paths()
{
    embed_u32 trap_oid[] = {1, 3, 6, 1, 4, 1, 49374, 0, 1};
    snmp_v3_set_user("myuser", "", "");
    TEST_ASSERT_FALSE(snmp_trap_v3("192.168.1.1", 162, trap_oid, 9, EMBED_NULL, 0));

    snmp_v3_set_user("myuser", "authpass12", "privpass12");
    TEST_ASSERT_TRUE(snmp_trap_v3("192.168.1.1", 162, trap_oid, 9, EMBED_NULL, 0));
    TEST_ASSERT_TRUE(udp_cap_len() > 0);
}

static embed_word build_v3_raw_scoped(embed_u8 *out, embed_word cap, embed_bool auth, const embed_u8 *eid,
                                      embed_word eid_len, long boots, long time, const char *user,
                                      const embed_u8 *authkey, long msg_id, const embed_u8 *scoped,
                                      embed_word scoped_len, embed_bool priv, embed_word auth_plen,
                                      embed_word priv_plen)
{
    embed_bool digest = auth && auth_plen == SNMP_V3_AUTH_PARAM_LEN;
    embed_u8 salt[SNMP_V3_PRIV_PARAM_LEN] = {0, 0, 0, 0, 0, 0, 0, 7};
    embed_u8 secp[128];
    BerEnc se2;
    ber_enc_init(&se2, secp, EMBED_SIZEOF(secp));
    embed_word s2 = ber_seq_begin(&se2, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, eid, eid_len);
    SnmpBerV.enc = &se2;
    SnmpBerV.tlv.ival = boots;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &se2;
    SnmpBerV.tlv.ival = time;
    SnmpBer.put_integer(snmp_ber_work);
    ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, (const embed_u8 *)user,
                         EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (user), .cap = MMGR_CARCER_MAX));
    embed_word auth_off = 0;
    if (auth)
    {
        auth_off = se2.len + 2;
        embed_u8 z[SNMP_V3_AUTH_PARAM_LEN] = {0};
        ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, z, auth_plen);
    }
    else
    {
        ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, EMBED_NULL, 0);
    }
    if (priv)
    {
        ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, salt, priv_plen);
    }
    else
    {
        ber_put_octet_string(&se2, (embed_u8)SNMP_TAG_BER_OCTET_STRING, EMBED_NULL, 0);
    }
    ber_seq_end(&se2, s2);

    BerEnc e;
    ber_enc_init(&e, out, cap);
    embed_word msg = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = (int)SNMP_V3;
    SnmpBer.put_integer(snmp_ber_work);
    embed_word hdr = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = msg_id;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 65507;
    SnmpBer.put_integer(snmp_ber_work);
    embed_u8 fl = (embed_u8)((auth ? 0x01 : 0) | (priv ? 0x02 : 0) | (auth ? 0 : 0x04));
    ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, &fl, 1);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 3;
    SnmpBer.put_integer(snmp_ber_work);
    ber_seq_end(&e, hdr);
    ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, secp, se2.len);
    embed_word sec_value_pos = e.len - se2.len;
    ber_put_raw(&e, scoped, scoped_len);
    ber_seq_end(&e, msg);
    if (!e.ok)
    {
        return 0;
    }
    if (digest)
    {
        sha256.hmac_begin(tw, authkey, SNMP_USM_KEY_LEN);
        sha256.take(tw, out, e.len);
        const embed_u8 *const mac = sha256.hmac_finish(tw);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + sec_value_pos + auth_off), .src = (mac),
                   .bytes = (SNMP_V3_AUTH_PARAM_LEN));
    }
    return e.len;
}

void test_v3_field_tag_corruption(void)
{
    V3View v;
    discover(&v);
    embed_u8 req[300], resp[512];
    embed_word full = build_get(req, EMBED_SIZEOF(req), EMBED_FALSE, EMBED_FALSE, v.engine_id, v.engine_id_len, v.boots,
                                v.time, "myuser", EMBED_NULL, EMBED_NULL, 300, 7, OID_SYSDESCR, 9);
    TEST_ASSERT_TRUE(full > 0);

    BerDec d;
    ber_dec_init(&d, req, full);
    embed_u8 tag;
    embed_word l;
    long tmp;
    ber_read_header(&d, &tag, &l);
    embed_word ver_tag = d.pos;
    ber_read_integer(&d, &tmp);
    embed_word gdata_tag = d.pos;
    ber_read_header(&d, &tag, &l);
    embed_word msgid_tag = d.pos;
    ber_read_integer(&d, &tmp);
    ber_read_integer(&d, &tmp);
    embed_word flags_tag = d.pos;
    ber_read_header(&d, &tag, &l);
    d.pos += l;
    embed_word secmodel_tag = d.pos;
    ber_read_integer(&d, &tmp);
    embed_word secp_tag = d.pos;
    ber_read_header(&d, &tag, &l);
    embed_word base = d.pos;
    BerDec sd;
    ber_dec_init(&sd, req + base, l);
    embed_word sseq_tag = base + sd.pos;
    ber_read_header(&sd, &tag, &l);
    embed_word eid_tag = base + sd.pos;
    ber_read_header(&sd, &tag, &l);
    sd.pos += l;
    embed_word boots_tag = base + sd.pos;
    ber_read_integer(&sd, &tmp);
    ber_read_integer(&sd, &tmp);
    embed_word uname_tag = base + sd.pos;
    ber_read_header(&sd, &tag, &l);
    sd.pos += l;
    embed_word aparm_tag = base + sd.pos;
    ber_read_header(&sd, &tag, &l);
    sd.pos += l;
    embed_word pparm_tag = base + sd.pos;

    struct
    {
        embed_word off;
        embed_u8 val;
    } muts[] = {
        {ver_tag, 0xFF},          {ver_tag + 2, 0x04}, {gdata_tag, 0xFF}, {msgid_tag, 0xFF}, {flags_tag, 0xFF},
        {secmodel_tag + 2, 0x04}, {secp_tag, 0xFF},    {sseq_tag, 0xFF},  {eid_tag, 0xFF},   {boots_tag, 0xFF},
        {uname_tag, 0xFF},        {aparm_tag, 0xFF},   {pparm_tag, 0xFF},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(muts) / EMBED_SIZEOF(muts[0]); i++)
    {
        embed_u8 bad[300];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (req), .bytes = (full));
        bad[muts[i].off] = muts[i].val;
        TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(bad, full, resp, EMBED_SIZEOF(resp)));
    }
}

void test_v3_scoped_parse_rejections(void)
{
    V3View v;
    discover(&v);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", v.engine_id, v.engine_id_len, authkey);
    embed_u8 req[320], resp[512];

    const embed_u8 not_seq[] = {0x04, 0x01, 0x00};
    const embed_u8 bad_eid[] = {0x30, 0x03, 0x02, 0x01, 0x00};
    const embed_u8 bad_ctx[] = {0x30, 0x06, 0x04, 0x01, 0x00, 0x02, 0x01, 0x00};
    const embed_u8 no_pdu[] = {0x30, 0x06, 0x04, 0x01, 0x00, 0x04, 0x01, 0x00};
    const embed_u8 empty_pdu[] = {0x30, 0x08, 0x04, 0x01, 0x00, 0x04, 0x01, 0x00, 0xA0, 0x00};
    const embed_u8 *scopeds[] = {not_seq, bad_eid, bad_ctx, no_pdu, empty_pdu};
    const embed_word lens[] = {EMBED_SIZEOF(not_seq), EMBED_SIZEOF(bad_eid), EMBED_SIZEOF(bad_ctx),
                               EMBED_SIZEOF(no_pdu), EMBED_SIZEOF(empty_pdu)};
    for (embed_word i = 0; i < EMBED_SIZEOF(scopeds) / EMBED_SIZEOF(scopeds[0]); i++)
    {
        embed_word rl = build_v3_raw_scoped(req, EMBED_SIZEOF(req), EMBED_TRUE, v.engine_id, v.engine_id_len, v.boots,
                                            v.time, "myuser", authkey, 400 + (long)i, scopeds[i], lens[i], EMBED_FALSE,
                                            SNMP_V3_AUTH_PARAM_LEN, SNMP_V3_PRIV_PARAM_LEN);
        TEST_ASSERT_TRUE(rl > 0);
        TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp)));
    }
}

void test_v3_discovery_malformed_scoped(void)
{
    V3View v;
    discover(&v);
    embed_u8 wrong_eid[8] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33};
    embed_u8 req[320], resp[512];

    const embed_u8 not_seq[] = {0x04, 0x01, 0x00};
    const embed_u8 non_int_rid[] = {0x30, 0x0B, 0x04, 0x01, 0x00, 0x04, 0x01, 0x00, 0xA0, 0x03, 0x04, 0x01, 0x00};
    const embed_u8 *scopeds[] = {not_seq, non_int_rid};
    const embed_word lens[] = {EMBED_SIZEOF(not_seq), EMBED_SIZEOF(non_int_rid)};
    for (embed_word i = 0; i < 2; i++)
    {
        embed_word rl = build_v3_raw_scoped(req, EMBED_SIZEOF(req), EMBED_FALSE, wrong_eid, EMBED_SIZEOF(wrong_eid),
                                            v.boots, v.time, "", EMBED_NULL, 410 + (long)i, scopeds[i], lens[i],
                                            EMBED_FALSE, SNMP_V3_AUTH_PARAM_LEN, SNMP_V3_PRIV_PARAM_LEN);
        TEST_ASSERT_TRUE(rl > 0);

        TEST_ASSERT_TRUE(snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp)) > 0);
    }
}

void test_v3_auth_edge_rejections(void)
{
    V3View v;
    discover(&v);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", v.engine_id, v.engine_id_len, authkey);
    embed_u8 req[320], resp[512];

    const embed_u8 any_scoped[] = {0x30, 0x02, 0x04, 0x00};
    embed_word rl = build_v3_raw_scoped(req, EMBED_SIZEOF(req), EMBED_TRUE, v.engine_id, v.engine_id_len, v.boots,
                                        v.time, "myuser", authkey, 420, any_scoped, EMBED_SIZEOF(any_scoped),
                                        EMBED_FALSE, 16, SNMP_V3_PRIV_PARAM_LEN);
    TEST_ASSERT_TRUE(rl > 0);
    embed_word n = snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);
    V3View r;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &r));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, r.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(5u, r.oid[9]);

    const embed_u8 not_octet[] = {0x02, 0x01, 0x00};
    rl = build_v3_raw_scoped(req, EMBED_SIZEOF(req), EMBED_TRUE, v.engine_id, v.engine_id_len, v.boots, v.time,
                             "myuser", authkey, 421, not_octet, EMBED_SIZEOF(not_octet), EMBED_TRUE,
                             SNMP_V3_AUTH_PARAM_LEN, SNMP_V3_PRIV_PARAM_LEN);
    TEST_ASSERT_TRUE(rl > 0);
    TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp)));
}

void test_v3_notify_overflow_guards()
{
    snmp_v3_set_user("myuser", "authpass12", "privpass12");
    embed_u32 trap_oid[] = {1, 3, 6, 1, 4, 1, 49374, 0, 1};
    embed_u32 vb_oid[] = {1, 3, 6, 1, 4, 1, 49374, 5, 0};
    static embed_u8 big[1600];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x41), .bytes = (EMBED_SIZEOF(big)));

    SnmpVarbind vb;
    vb.oid = vb_oid;
    vb.oid_len = 9;
    vb.type = (embed_u8)SNMP_VB_STRING;
    vb.ival = 0;
    vb.bytes = big;
    vb.oid_val = EMBED_NULL;
    vb.oid_val_len = 0;

    vb.blen = 32;
    TEST_ASSERT_TRUE(snmp_trap_v3("192.168.1.1", 162, trap_oid, 9, &vb, 1));
    vb.blen = 1550;
    TEST_ASSERT_FALSE(snmp_trap_v3("192.168.1.1", 162, trap_oid, 9, &vb, 1));
    for (embed_word blen = 1360; blen <= 1480; blen += 2)
    {
        vb.blen = blen;
        (void)snmp_trap_v3("192.168.1.1", 162, trap_oid, 9, &vb, 1);
    }
}

static embed_word g_big_len = 0;
static embed_u8 g_big[1600];
static embed_bool big_getter(SnmpValue *out)
{
    out->type = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    out->str = (const char *)g_big;
    out->str_len = g_big_len;
    return EMBED_TRUE;
}

void test_v3_response_scopedpdu_overflow()
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_big), .val = (embed_u8)(0x42), .bytes = (EMBED_SIZEOF(g_big)));
    static const embed_u32 big_oid[] = {1, 3, 6, 1, 4, 1, 49374, 7, 0};
    TEST_ASSERT_TRUE(snmp_add_dynamic(big_oid, 9, (embed_u8)SNMP_TAG_BER_OCTET_STRING, big_getter));

    V3View disc;
    discover(&disc);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", disc.engine_id, disc.engine_id_len, authkey);

    embed_u8 req[300], resp[2048];
    embed_bool saw_overflow = EMBED_FALSE, saw_ok = EMBED_FALSE;
    for (embed_word vlen = 1400; vlen <= 1472; vlen++)
    {
        g_big_len = vlen;
        embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_FALSE, disc.engine_id, disc.engine_id_len,
                                  disc.boots, disc.time, "myuser", authkey, EMBED_NULL, 500, 88, big_oid, 9);
        TEST_ASSERT_TRUE(rl > 0);
        embed_word n = snmp_process(req, rl, resp, EMBED_SIZEOF(resp));
        if (n == 0)
        {
            saw_overflow = EMBED_TRUE;
        }
        else
        {
            saw_ok = EMBED_TRUE;
        }
    }
    TEST_ASSERT_TRUE(saw_overflow);
    TEST_ASSERT_TRUE(saw_ok);
}

static embed_word build_v3_frame(embed_u8 *out, embed_word cap, long msg_id, embed_u8 flags, const embed_u8 *sec,
                                 embed_word sec_len, const embed_u8 *tail, embed_word tail_len)
{
    BerEnc e;
    ber_enc_init(&e, out, cap);
    embed_word msg = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = (int)SNMP_V3;
    SnmpBer.put_integer(snmp_ber_work);
    embed_word hdr = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = msg_id;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 65507;
    SnmpBer.put_integer(snmp_ber_work);
    ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, &flags, 1);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 3;
    SnmpBer.put_integer(snmp_ber_work);
    ber_seq_end(&e, hdr);
    ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, sec, sec_len);
    ber_put_raw(&e, tail, tail_len);
    ber_seq_end(&e, msg);
    return e.ok ? e.len : 0;
}

static embed_word build_secparams_prefix(embed_u8 *out, embed_word cap, unsigned nfields)
{
    BerEnc e;
    ber_enc_init(&e, out, cap);
    embed_word s = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    if (nfields >= 1)
    {
        ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, EMBED_NULL, 0);
    }
    if (nfields >= 2)
    {
        SnmpBerV.enc = &e;
        SnmpBerV.tlv.ival = 1;
        SnmpBer.put_integer(snmp_ber_work);
    }
    if (nfields >= 3)
    {
        SnmpBerV.enc = &e;
        SnmpBerV.tlv.ival = 0;
        SnmpBer.put_integer(snmp_ber_work);
    }
    if (nfields >= 4)
    {
        ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, EMBED_NULL, 0);
    }
    if (nfields >= 5)
    {
        ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, EMBED_NULL, 0);
    }
    ber_seq_end(&e, s);
    return e.ok ? e.len : 0;
}

void test_v3_truncated_fields_fail_closed()
{
    embed_u8 req[320], resp[512];

    for (int stop = 0; stop <= 4; stop++)
    {
        BerEnc e;
        ber_enc_init(&e, req, EMBED_SIZEOF(req));
        embed_word msg = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
        SnmpBerV.enc = &e;
        SnmpBerV.tlv.ival = (int)SNMP_V3;
        SnmpBer.put_integer(snmp_ber_work);
        if (stop >= 1)
        {
            embed_word hdr = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
            SnmpBerV.enc = &e;
            SnmpBerV.tlv.ival = 500 + stop;
            SnmpBer.put_integer(snmp_ber_work);
            if (stop >= 2)
            {
                SnmpBerV.enc = &e;
                SnmpBerV.tlv.ival = 65507;
                SnmpBer.put_integer(snmp_ber_work);
            }
            if (stop >= 3)
            {
                embed_u8 fl = 0x04;
                ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, &fl, 1);
            }
            if (stop >= 4)
            {
                SnmpBerV.enc = &e;
                SnmpBerV.tlv.ival = 3;
                SnmpBer.put_integer(snmp_ber_work);
            }
            ber_seq_end(&e, hdr);
        }
        ber_seq_end(&e, msg);
        TEST_ASSERT_TRUE(e.ok);
        TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, e.len, resp, EMBED_SIZEOF(resp)));
    }

    const embed_u8 tail[] = {0x30, 0x02, 0x04, 0x00};
    embed_word fl = build_v3_frame(req, EMBED_SIZEOF(req), 510, 0x04, EMBED_NULL, 0, tail, EMBED_SIZEOF(tail));
    TEST_ASSERT_TRUE(fl > 0);
    TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, fl, resp, EMBED_SIZEOF(resp)));
    for (unsigned nf = 0; nf <= 5; nf++)
    {
        embed_u8 sec[64];
        embed_word sl = build_secparams_prefix(sec, EMBED_SIZEOF(sec), nf);
        TEST_ASSERT_TRUE(sl > 0);
        embed_word n = build_v3_frame(req, EMBED_SIZEOF(req), 520 + (long)nf, 0x04, sec, sl, tail, EMBED_SIZEOF(tail));
        TEST_ASSERT_TRUE(n > 0);
        TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, n, resp, EMBED_SIZEOF(resp)));
    }
}

void test_v3_outer_tag_and_empty_flags()
{
    embed_u8 resp[512];
    const embed_u8 not_seq[] = {0x04, 0x02, 0x00, 0x00};
    TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(not_seq, EMBED_SIZEOF(not_seq), resp, EMBED_SIZEOF(resp)));

    embed_u8 req[320];
    BerEnc e;
    ber_enc_init(&e, req, EMBED_SIZEOF(req));
    embed_word msg = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = (int)SNMP_V3;
    SnmpBer.put_integer(snmp_ber_work);
    embed_word hdr = ber_seq_begin(&e, (embed_u8)SNMP_TAG_BER_SEQUENCE);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 530;
    SnmpBer.put_integer(snmp_ber_work);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 65507;
    SnmpBer.put_integer(snmp_ber_work);
    ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, EMBED_NULL, 0);
    SnmpBerV.enc = &e;
    SnmpBerV.tlv.ival = 3;
    SnmpBer.put_integer(snmp_ber_work);
    ber_seq_end(&e, hdr);
    ber_put_octet_string(&e, (embed_u8)SNMP_TAG_BER_OCTET_STRING, EMBED_NULL, 0);
    ber_seq_end(&e, msg);
    TEST_ASSERT_TRUE(e.ok);
    TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, e.len, resp, EMBED_SIZEOF(resp)));
}

void test_v3_scoped_truncated_headers()
{
    V3View v;
    discover(&v);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", v.engine_id, v.engine_id_len, authkey);
    embed_u8 req[320], resp[512];

    const embed_u8 no_len[] = {0x30};
    const embed_u8 empty_seq[] = {0x30, 0x00};
    const embed_u8 eid_only[] = {0x30, 0x02, 0x04, 0x00};
    const embed_u8 *scopeds[] = {no_len, empty_seq, eid_only};
    const embed_word lens[] = {EMBED_SIZEOF(no_len), EMBED_SIZEOF(empty_seq), EMBED_SIZEOF(eid_only)};
    for (unsigned i = 0; i < 3; i++)
    {
        embed_word rl = build_v3_raw_scoped(req, EMBED_SIZEOF(req), EMBED_TRUE, v.engine_id, v.engine_id_len, v.boots,
                                            v.time, "myuser", authkey, 540 + (long)i, scopeds[i], lens[i], EMBED_FALSE,
                                            SNMP_V3_AUTH_PARAM_LEN, SNMP_V3_PRIV_PARAM_LEN);
        TEST_ASSERT_TRUE(rl > 0);
        TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp)));
    }
}

void test_v3_same_length_wrong_engine_id()
{
    V3View v;
    discover(&v);
    embed_u8 wrong[SNMP_V3_ENGINEID_MAX];
    TEST_ASSERT_TRUE(v.engine_id_len <= EMBED_SIZEOF(wrong));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (wrong), .src = (v.engine_id), .bytes = (v.engine_id_len));
    wrong[v.engine_id_len - 1] ^= 0xFF;

    embed_u8 req[320], resp[512];
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_FALSE, EMBED_FALSE, wrong, v.engine_id_len, 0, 0, "",
                              EMBED_NULL, EMBED_NULL, 550, 1, OID_SYSDESCR, 9);
    embed_word n = snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);
    V3View r;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &r));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, r.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(4u, r.oid[9]);
}

void test_v3_unknown_user_variants()
{
    V3View v;
    discover(&v);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", v.engine_id, v.engine_id_len, authkey);
    embed_u8 req[320], resp[512];
    V3View r;

    struct
    {
        const char *cfg_user;
        const char *cfg_auth;
        const char *req_user;
    } cases[] = {
        {"myuser", "", "myuser"},
        {"myuser", "authpass12", "bob"},
        {"", "authpass12", ""},
    };
    for (unsigned i = 0; i < 3; i++)
    {
        snmp_v3_set_user(cases[i].cfg_user, cases[i].cfg_auth, "");
        embed_word rl =
            build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_FALSE, v.engine_id, v.engine_id_len, v.boots, v.time,
                      cases[i].req_user, authkey, EMBED_NULL, 560 + (long)i, 3, OID_SYSDESCR, 9);
        TEST_ASSERT_TRUE(rl > 0);
        embed_word n = snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp));
        TEST_ASSERT_TRUE(n > 0);
        TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &r));
        TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, r.pdu_tag);
        TEST_ASSERT_EQUAL_UINT32(3u, r.oid[9]);
    }
}

void test_v3_oversized_message_is_wrong_digest()
{
    V3View v;
    discover(&v);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", v.engine_id, v.engine_id_len, authkey);

    static embed_u8 scoped[SNMP_MSG_BUF_SIZE + 64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (scoped), .val = (embed_u8)(0x00), .bytes = (EMBED_SIZEOF(scoped)));
    scoped[0] = 0x30;
    static embed_u8 req[SNMP_MSG_BUF_SIZE + 256];
    embed_u8 resp[512];
    embed_word rl = build_v3_raw_scoped(req, EMBED_SIZEOF(req), EMBED_TRUE, v.engine_id, v.engine_id_len, v.boots,
                                        v.time, "myuser", authkey, 570, scoped, EMBED_SIZEOF(scoped), EMBED_FALSE,
                                        SNMP_V3_AUTH_PARAM_LEN, SNMP_V3_PRIV_PARAM_LEN);
    TEST_ASSERT_TRUE(rl > SNMP_MSG_BUF_SIZE);
    embed_word n = snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);
    V3View r;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &r));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, r.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(5u, r.oid[9]);
}

void test_v3_boots_mismatch_not_in_time()
{
    V3View v;
    discover(&v);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", v.engine_id, v.engine_id_len, authkey);

    embed_u8 req[320], resp[512];
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_FALSE, v.engine_id, v.engine_id_len,
                              v.boots + 7, v.time, "myuser", authkey, EMBED_NULL, 580, 4, OID_SYSDESCR, 9);
    embed_word n = snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);
    V3View r;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &r));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, r.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(2u, r.oid[9]);
    TEST_ASSERT_EQUAL_UINT8(0x01, r.flags & 0x03);
}

void test_v3_privacy_parameter_edges()
{
    V3View v;
    discover(&v);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", v.engine_id, v.engine_id_len, authkey);
    embed_u8 req[320], resp[512];

    const embed_u8 any[] = {0x04, 0x02, 0x00, 0x00};
    embed_word rl =
        build_v3_raw_scoped(req, EMBED_SIZEOF(req), EMBED_TRUE, v.engine_id, v.engine_id_len, v.boots, v.time, "myuser",
                            authkey, 590, any, EMBED_SIZEOF(any), EMBED_TRUE, SNMP_V3_AUTH_PARAM_LEN, 4);
    TEST_ASSERT_TRUE(rl > 0);
    embed_word n = snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);
    V3View r;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &r));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, r.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(6u, r.oid[9]);

    const embed_u8 stub[] = {0x04};
    rl = build_v3_raw_scoped(req, EMBED_SIZEOF(req), EMBED_TRUE, v.engine_id, v.engine_id_len, v.boots, v.time,
                             "myuser", authkey, 591, stub, EMBED_SIZEOF(stub), EMBED_TRUE, SNMP_V3_AUTH_PARAM_LEN,
                             SNMP_V3_PRIV_PARAM_LEN);
    TEST_ASSERT_TRUE(rl > 0);
    TEST_ASSERT_EQUAL_UINT(0, snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp)));
}

void test_v3_init_length_guards_and_null_user()
{
    V3View before;
    discover(&before);

    embed_u8 tooshort[4] = {0x80, 0x00, 0x00, 0x01};
    snmp_v3_init(tooshort, EMBED_SIZEOF(tooshort));
    V3View after;
    discover(&after);
    TEST_ASSERT_EQUAL_UINT(before.engine_id_len, after.engine_id_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(before.engine_id, after.engine_id, before.engine_id_len);

    embed_u8 toolong[SNMP_V3_ENGINEID_MAX + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (toolong), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(toolong)));
    snmp_v3_init(toolong, EMBED_SIZEOF(toolong));
    discover(&after);
    TEST_ASSERT_EQUAL_UINT(before.engine_id_len, after.engine_id_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(before.engine_id, after.engine_id, before.engine_id_len);

    snmp_v3_set_user(EMBED_NULL, EMBED_NULL, EMBED_NULL);
    embed_u8 authkey[SNMP_USM_KEY_LEN];
    snmp_localize_key(tw, "authpass12", after.engine_id, after.engine_id_len, authkey);
    embed_u8 req[320], resp[512];
    embed_word rl = build_get(req, EMBED_SIZEOF(req), EMBED_TRUE, EMBED_FALSE, after.engine_id, after.engine_id_len,
                              after.boots, after.time, "myuser", authkey, EMBED_NULL, 600, 5, OID_SYSDESCR, 9);
    embed_word n = snmp_v3_process(req, rl, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_TRUE(n > 0);
    V3View r;
    TEST_ASSERT_TRUE(parse_v3(resp, n, EMBED_NULL, &r));
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_REPORT, r.pdu_tag);
    TEST_ASSERT_EQUAL_UINT32(3u, r.oid[9]);
}

void test_v3_trap_reports_transport_failure()
{
    embed_u32 trap_oid[] = {1, 3, 6, 1, 4, 1, 49374, 0, 1};

    TEST_ASSERT_FALSE(snmp_trap_v3("not.an.address", 162, trap_oid, 9, EMBED_NULL, 0));
    TEST_ASSERT_FALSE(snmp_trap_v3(EMBED_NULL, 162, trap_oid, 9, EMBED_NULL, 0));

    protocore_net_host_udp_reset();
    // The link is down, and the stack refuses the send.
    host_peer_link_set(EMBED_FALSE);
    TEST_ASSERT_FALSE(snmp_trap_v3("192.168.1.1", 162, trap_oid, 9, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_size_t(0, protocore_net_host_udp_count());

    host_peer_link_set(EMBED_TRUE);
    TEST_ASSERT_TRUE(snmp_trap_v3("192.168.1.1", 162, trap_oid, 9, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_size_t(1, protocore_net_host_udp_count());
    TEST_ASSERT_EQUAL_UINT16(162, protocore_net_host_udp_at(0)->dst_port);
}
