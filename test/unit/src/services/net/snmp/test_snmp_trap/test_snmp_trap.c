// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SNMP notification originator (services/net/snmp/snmp_notify.h).
//
// test_rfc3416_trap_variable_bindings is the load-bearing case. RFC 3416 sec 4.2.6 states that in
// an SNMPv2-Trap-PDU "the first two variable bindings ... are sysUpTime.0 and snmpTrapOID.0
// respectively", and RFC 3418 sec 2 assigns those two names. A receiver reads the notification's
// identity out of the second binding. Thus a message whose first two bindings are absent, reordered,
// or named by any other OID is not a notification at all.
//
// The OIDs, the PDU tags and the version field below all come from the registry assignments and
// ASN.1 in RFC 3418, RFC 3416 sec 3 and RFC 1901 sec 3, with the arc arithmetic written out.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/net/snmp/snmp_ber/snmp_ber.h"
#include "services/net/snmp/snmp_notify/snmp_notify.h"

#include <unity.h>

static embed_u8 snmp_ber_work[16]; // the borrow an entry takes; SnmpBer never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// sysUpTime is { system 3 }, system is { mib-2 1 }, mib-2 is 1.3.6.1.2.1 (RFC 3418 sec 2), and .0
// is the single instance of a scalar.
static const embed_u32 OID_SYSUPTIME_0[] = {1, 3, 6, 1, 2, 1, 1, 3, 0};

// snmpTrapOID is { snmpTrap 1 }, snmpTrap is { snmpMIBObjects 4 }, snmpMIBObjects is { snmpMIB 1 },
// snmpMIB is { snmpModules 1 }, snmpModules is { snmpV2 3 } and snmpV2 is { internet 6 }
// (RFC 3418 sec 2 over RFC 2578). Thus the name is 1.3.6.1.6.3.1.1.4.1 and the instance is .0.
static const embed_u32 OID_SNMPTRAPOID_0[] = {1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0};

// An enterprise-specific notification under 1.3.6.1.4.1 (RFC 2578 sec 8.4 enterprises).
static const embed_u32 TRAP_OID[] = {1, 3, 6, 1, 4, 1, 9999, 2, 0, 1};

static BerDec g_dec;

static void dec_open(const embed_u8 *buf, embed_word len)
{
    SnmpBerV.dec = &g_dec;
    SnmpBerV.buf.in = buf;
    SnmpBerV.buf.cap = len;
    SnmpBer.dec_init(snmp_ber_work);
}

static embed_bool read_header(void)
{
    SnmpBer.read_header(snmp_ber_work);
    return SnmpBerV.ok;
}

static embed_bool read_integer(void)
{
    SnmpBer.read_integer(snmp_ber_work);
    return SnmpBerV.ok;
}

// Read the next OBJECT IDENTIFIER and assert it names exactly the arcs given.
static void expect_oid(const embed_u32 *want, embed_word n, const char *msg)
{
    embed_u32 got[SNMP_MAX_OID_LEN];
    SnmpBerV.read_args.arc_out = got;
    SnmpBerV.read_args.arc_cap = SNMP_MAX_OID_LEN;
    SnmpBer.read_oid(snmp_ber_work);
    TEST_ASSERT_TRUE_MESSAGE(SnmpBerV.ok, msg);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(n, SnmpBerV.n, msg);
    for (embed_word i = 0; i < n; i++)
    {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(want[i], got[i], msg);
    }
}

static void skip_value(embed_word n)
{
    SnmpBerV.read_args.skip = n;
    SnmpBer.skip(snmp_ber_work);
}

// Set every PDU member a build reads, then build a complete SNMPv2c message.
static embed_word build(embed_u8 *out, embed_word cap, embed_u8 pdu_tag, embed_u32 request_id, embed_u32 uptime,
                        const SnmpVarbind *vbs, embed_word vb_count, const char *community)
{
    SnmpNotifyV.pdu.pdu_tag = pdu_tag;
    SnmpNotifyV.pdu.request_id = request_id;
    SnmpNotifyV.pdu.trap_oid = TRAP_OID;
    SnmpNotifyV.pdu.trap_oid_len = EMBED_SIZEOF(TRAP_OID) / EMBED_SIZEOF(TRAP_OID[0]);
    SnmpNotifyV.pdu.uptime_ticks = uptime;
    SnmpNotifyV.pdu.vbs = vbs;
    SnmpNotifyV.pdu.vb_count = vb_count;
    SnmpNotifyV.dst.community = community;
    SnmpNotifyV.buf.out = out;
    SnmpNotifyV.buf.cap = cap;
    SnmpNotify.build_v2c(protocore_snmp_notify_span());
    return SnmpNotifyV.n;
}

// Walk the RFC 1901 sec 3 wrapper and the RFC 3416 sec 3 PDU header, leaving the cursor on the
// first variable binding. Reports the PDU's identifier octet.
static embed_u8 walk_to_varbinds(const embed_u8 *msg, embed_word len, const char *community)
{
    dec_open(msg, len);
    TEST_ASSERT_TRUE(read_header()); // Message ::= SEQUENCE
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_SEQUENCE, SnmpBerV.tag);
    TEST_ASSERT_TRUE(read_integer()); // version(1), RFC 1901 sec 3
    TEST_ASSERT_EQUAL_INT(1, SnmpBerV.ival);
    TEST_ASSERT_TRUE(read_header()); // community OCTET STRING
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_OCTET_STRING, SnmpBerV.tag);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (community), .cap = MMGR_CARCER_MAX),
                             SnmpBerV.vlen);
    TEST_ASSERT_EQUAL_MEMORY(community, g_dec.buf + g_dec.pos, SnmpBerV.vlen);
    skip_value(SnmpBerV.vlen);

    TEST_ASSERT_TRUE(read_header()); // the notification PDU
    const embed_u8 pdu_tag = SnmpBerV.tag;
    TEST_ASSERT_TRUE(read_integer()); // request-id
    const long request_id = SnmpBerV.ival;
    (void)request_id;
    TEST_ASSERT_TRUE(read_integer()); // error-status, 0 in a notification (RFC 3416 sec 4.2.6)
    TEST_ASSERT_EQUAL_INT(0, SnmpBerV.ival);
    TEST_ASSERT_TRUE(read_integer()); // error-index, 0
    TEST_ASSERT_EQUAL_INT(0, SnmpBerV.ival);
    TEST_ASSERT_TRUE(read_header()); // variable-bindings SEQUENCE
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_SEQUENCE, SnmpBerV.tag);
    return pdu_tag;
}

// RFC 3416 sec 4.2.6: sysUpTime.0 first, snmpTrapOID.0 second, caller bindings after them.
void test_rfc3416_trap_variable_bindings(void)
{
    static const embed_u32 VB_OID[] = {1, 3, 6, 1, 4, 1, 9999, 3, 0};
    SnmpVarbind vb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&vb), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(vb)));
    vb.oid = VB_OID;
    vb.oid_len = EMBED_SIZEOF(VB_OID) / EMBED_SIZEOF(VB_OID[0]);
    vb.type = (embed_u8)SNMP_VB_GAUGE32;
    vb.ival = 42;

    embed_u8 msg[256];
    const embed_word n = build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 7, 12345, &vb, 1, "public");
    TEST_ASSERT_TRUE(SnmpNotifyV.ok);
    TEST_ASSERT_TRUE(n > 0);

    const embed_u8 pdu_tag = walk_to_varbinds(msg, n, "public");
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, pdu_tag);

    // binding 1: sysUpTime.0 with a TimeTicks value
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_SEQUENCE, SnmpBerV.tag);
    expect_oid(OID_SYSUPTIME_0, EMBED_SIZEOF(OID_SYSUPTIME_0) / EMBED_SIZEOF(OID_SYSUPTIME_0[0]), "sysUpTime.0");
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_TIMETICKS, SnmpBerV.tag);
    skip_value(SnmpBerV.vlen);

    // binding 2: snmpTrapOID.0 whose value is the notification's own name
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_SEQUENCE, SnmpBerV.tag);
    expect_oid(OID_SNMPTRAPOID_0, EMBED_SIZEOF(OID_SNMPTRAPOID_0) / EMBED_SIZEOF(OID_SNMPTRAPOID_0[0]),
               "snmpTrapOID.0");
    expect_oid(TRAP_OID, EMBED_SIZEOF(TRAP_OID) / EMBED_SIZEOF(TRAP_OID[0]), "trap OID value");

    // binding 3: the caller's Gauge32
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_SEQUENCE, SnmpBerV.tag);
    expect_oid(VB_OID, EMBED_SIZEOF(VB_OID) / EMBED_SIZEOF(VB_OID[0]), "caller binding");
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_GAUGE32, SnmpBerV.tag);
}

// The uptime a caller states is the TimeTicks value of the first binding, and RFC 2578 sec 7.1.8
// makes that a non-negative 32-bit quantity: 0x80000000 takes a leading 0x00 sign octet. Thus the
// value is five octets 00 80 00 00 00.
void test_sysuptime_value_is_the_caller_uptime(void)
{
    embed_u8 msg[256];
    const embed_word n =
        build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 0x80000000u, EMBED_NULL, 0, "public");
    TEST_ASSERT_TRUE(n > 0);
    (void)walk_to_varbinds(msg, n, "public");

    TEST_ASSERT_TRUE(read_header()); // binding SEQUENCE
    expect_oid(OID_SYSUPTIME_0, EMBED_SIZEOF(OID_SYSUPTIME_0) / EMBED_SIZEOF(OID_SYSUPTIME_0[0]), "sysUpTime.0");
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_TIMETICKS, SnmpBerV.tag);
    TEST_ASSERT_EQUAL_size_t(5, SnmpBerV.vlen);
    static const embed_u8 WANT[5] = {0x00, 0x80, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, g_dec.buf + g_dec.pos, 5);
}

// RFC 3416 sec 3: SNMPv2-Trap-PDU is [7] IMPLICIT PDU and InformRequest-PDU is [6], and a
// context-specific constructed identifier octet is 0xA0 | tag number.
void test_rfc3416_pdu_tags(void)
{
    embed_u8 msg[256];

    embed_word n = build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, EMBED_NULL, 0, "public");
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_HEX8(0xA7, walk_to_varbinds(msg, n, "public"));

    n = build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_INFORM, 1, 1, EMBED_NULL, 0, "public");
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_HEX8(0xA6, walk_to_varbinds(msg, n, "public"));
}

// RFC 3416 sec 4.1: an InformRequest-PDU is answered by a Response-PDU carrying the same
// request-id. Thus the value the caller states is the value that goes on the wire.
void test_request_id_is_the_callers(void)
{
    embed_u8 msg[256];
    const embed_word n =
        build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_INFORM, 305419896u, 1, EMBED_NULL, 0, "public");
    TEST_ASSERT_TRUE(n > 0);

    dec_open(msg, n);
    TEST_ASSERT_TRUE(read_header()); // Message SEQUENCE
    TEST_ASSERT_TRUE(read_integer());
    TEST_ASSERT_TRUE(read_header()); // community
    SnmpBerV.read_args.skip = SnmpBerV.vlen;
    SnmpBer.skip(snmp_ber_work);
    TEST_ASSERT_TRUE(read_header()); // PDU
    TEST_ASSERT_TRUE(read_integer());
    TEST_ASSERT_EQUAL_INT(305419896, SnmpBerV.ival);
}

// RFC 1901 sec 3: the wrapper is SEQUENCE { version INTEGER {version(1)}, community OCTET STRING,
// data }. Thus a community other than "public" is carried verbatim and the version stays 1.
void test_rfc1901_message_wrapper(void)
{
    embed_u8 msg[256];
    const embed_word n =
        build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, EMBED_NULL, 0, "s3cr3t-ro");
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_HEX8(0x30, msg[0]);
    (void)walk_to_varbinds(msg, n, "s3cr3t-ro");
}

// RFC 2578 sec 7.1: each ::SnmpVbType carries its own identifier octet - the ASN.1 simple types
// under their universal tags, the application-wide types under [APPLICATION n] as 0x40 | n.
void test_rfc2578_varbind_value_tags(void)
{
    static const embed_u32 NAME[] = {1, 3, 6, 1, 4, 1, 1, 1};
    static const embed_u32 OID_VALUE[] = {1, 3, 6, 1, 2, 1};
    static const embed_u8 IPV4[4] = {10, 0, 0, 1};
    SnmpVarbind vbs[6];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (vbs), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(vbs)));
    for (embed_word i = 0; i < 6; i++)
    {
        vbs[i].oid = NAME;
        vbs[i].oid_len = EMBED_SIZEOF(NAME) / EMBED_SIZEOF(NAME[0]);
    }
    vbs[0].type = (embed_u8)SNMP_VB_INT;
    vbs[0].ival = -5;
    vbs[1].type = (embed_u8)SNMP_VB_STRING;
    vbs[1].bytes = (const embed_u8 *)"hi";
    vbs[1].blen = 2;
    vbs[2].type = (embed_u8)SNMP_VB_OID;
    vbs[2].oid_val = OID_VALUE;
    vbs[2].oid_val_len = EMBED_SIZEOF(OID_VALUE) / EMBED_SIZEOF(OID_VALUE[0]);
    vbs[3].type = (embed_u8)SNMP_VB_COUNTER32;
    vbs[3].ival = 100;
    vbs[4].type = (embed_u8)SNMP_VB_TIMETICKS;
    vbs[4].ival = 200;
    vbs[5].type = (embed_u8)SNMP_VB_IPADDR;
    vbs[5].bytes = IPV4;
    vbs[5].blen = 4;

    embed_u8 msg[512];
    const embed_word n = build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, vbs, 6, "public");
    TEST_ASSERT_TRUE(SnmpNotifyV.ok);
    (void)walk_to_varbinds(msg, n, "public");

    for (int i = 0; i < 2; i++) // the two mandatory bindings come first
    {
        TEST_ASSERT_TRUE(read_header());
        skip_value(SnmpBerV.vlen);
    }
    static const embed_u8 WANT[6] = {0x02,  // INTEGER
                                     0x04,  // OCTET STRING
                                     0x06,  // OBJECT IDENTIFIER
                                     0x41,  // Counter32,  [APPLICATION 1]
                                     0x43,  // TimeTicks,  [APPLICATION 3]
                                     0x40}; // IpAddress,  [APPLICATION 0]
    for (int i = 0; i < 6; i++)
    {
        TEST_ASSERT_TRUE(read_header()); // binding SEQUENCE
        TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_BER_SEQUENCE, SnmpBerV.tag);
        expect_oid(NAME, EMBED_SIZEOF(NAME) / EMBED_SIZEOF(NAME[0]), "binding name");
        TEST_ASSERT_TRUE(read_header()); // the typed value
        TEST_ASSERT_EQUAL_HEX8(WANT[i], SnmpBerV.tag);
        skip_value(SnmpBerV.vlen);
    }
}

// RFC 2578 sec 7.1.5: IpAddress is [APPLICATION 0] IMPLICIT OCTET STRING (SIZE (4)). Thus the four
// octets go on the wire in network byte order, unchanged.
void test_rfc2578_ipaddress_is_four_octets(void)
{
    static const embed_u32 NAME[] = {1, 3, 6, 1, 4, 1, 1, 1};
    static const embed_u8 IPV4[4] = {192, 0, 2, 1}; // RFC 5737 documentation address
    SnmpVarbind vb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&vb), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(vb)));
    vb.oid = NAME;
    vb.oid_len = EMBED_SIZEOF(NAME) / EMBED_SIZEOF(NAME[0]);
    vb.type = (embed_u8)SNMP_VB_IPADDR;
    vb.bytes = IPV4;
    vb.blen = 4;

    embed_u8 msg[256];
    const embed_word n = build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, &vb, 1, "public");
    (void)walk_to_varbinds(msg, n, "public");
    for (int i = 0; i < 2; i++)
    {
        TEST_ASSERT_TRUE(read_header());
        skip_value(SnmpBerV.vlen);
    }
    TEST_ASSERT_TRUE(read_header());
    expect_oid(NAME, EMBED_SIZEOF(NAME) / EMBED_SIZEOF(NAME[0]), "binding name");
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_IPADDRESS, SnmpBerV.tag);
    TEST_ASSERT_EQUAL_size_t(4, SnmpBerV.vlen);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(IPV4, g_dec.buf + g_dec.pos, 4);
}

// A PDU can be appended to an encoder the caller already opened, without the message wrapper: the
// PDU's own identifier octet comes first and the mandatory bindings still lead.
void test_build_pdu_appends_to_an_open_encoder(void)
{
    embed_u8 buf[256];
    BerEnc e;
    SnmpBerV.enc = &e;
    SnmpBerV.buf.out = buf;
    SnmpBerV.buf.cap = EMBED_SIZEOF(buf);
    SnmpBer.enc_init(snmp_ber_work);

    SnmpNotifyV.pdu.pdu_tag = (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2;
    SnmpNotifyV.pdu.request_id = 3;
    SnmpNotifyV.pdu.trap_oid = TRAP_OID;
    SnmpNotifyV.pdu.trap_oid_len = EMBED_SIZEOF(TRAP_OID) / EMBED_SIZEOF(TRAP_OID[0]);
    SnmpNotifyV.pdu.uptime_ticks = 9;
    SnmpNotifyV.pdu.vbs = EMBED_NULL;
    SnmpNotifyV.pdu.vb_count = 0;
    SnmpNotifyV.buf.enc = &e;
    SnmpNotify.build_pdu(protocore_snmp_notify_span());
    TEST_ASSERT_TRUE(SnmpNotifyV.ok);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, buf[0]);

    dec_open(buf, e.len);
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, SnmpBerV.tag);
    TEST_ASSERT_TRUE(read_integer());
    TEST_ASSERT_EQUAL_INT(3, SnmpBerV.ival);
    TEST_ASSERT_TRUE(read_integer());
    TEST_ASSERT_TRUE(read_integer());
    TEST_ASSERT_TRUE(read_header()); // variable-bindings SEQUENCE
    TEST_ASSERT_TRUE(read_header()); // first binding
    expect_oid(OID_SYSUPTIME_0, EMBED_SIZEOF(OID_SYSUPTIME_0) / EMBED_SIZEOF(OID_SYSUPTIME_0[0]), "sysUpTime.0");
}

// A buffer too small for the whole message reports nothing written and not a truncated
// datagram: a partial BER encoding is not a shorter notification, it is garbage.
void test_short_buffer_writes_nothing(void)
{
    embed_u8 small[8];
    const embed_word n =
        build(small, EMBED_SIZEOF(small), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, EMBED_NULL, 0, "public");
    TEST_ASSERT_EQUAL_size_t(0, n);
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);
}

// A binding whose type is none of the ::SnmpVbType values has no encoding. Thus the whole build
// fails and not emitting a binding with a missing value.
void test_unknown_varbind_type_fails_closed(void)
{
    static const embed_u32 NAME[] = {1, 3, 6, 1};
    SnmpVarbind vb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&vb), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(vb)));
    vb.oid = NAME;
    vb.oid_len = 4;
    vb.type = 99;

    embed_u8 msg[256];
    const embed_word n = build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, &vb, 1, "public");
    TEST_ASSERT_EQUAL_size_t(0, n);
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);
}

// A missing destination buffer, community, or notification name is refused before anything is
// written; the notification name is what RFC 3418 sec 2 puts in the second binding. Thus there is no
// notification without it.
void test_missing_arguments_are_refused(void)
{
    embed_u8 msg[128];
    TEST_ASSERT_EQUAL_size_t(
        0, build(EMBED_NULL, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, EMBED_NULL, 0, "public"));
    TEST_ASSERT_EQUAL_size_t(
        0, build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, EMBED_NULL, 0, EMBED_NULL));

    SnmpNotifyV.pdu.pdu_tag = (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2;
    SnmpNotifyV.pdu.trap_oid = EMBED_NULL;
    SnmpNotifyV.pdu.trap_oid_len = 0;
    SnmpNotifyV.dst.community = "public";
    SnmpNotifyV.buf.out = msg;
    SnmpNotifyV.buf.cap = EMBED_SIZEOF(msg);
    SnmpNotify.build_v2c(protocore_snmp_notify_span());
    TEST_ASSERT_EQUAL_size_t(0, SnmpNotifyV.n);
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);

    // The PDU alone needs the name too.
    BerEnc enc;
    SnmpBerV.enc = &enc;
    SnmpBerV.buf.out = msg;
    SnmpBerV.buf.cap = EMBED_SIZEOF(msg);
    SnmpBer.enc_init(protocore_snmp_notify_span());
    SnmpNotifyV.buf.enc = &enc;
    SnmpNotifyV.ok = EMBED_TRUE;
    SnmpNotify.build_pdu(protocore_snmp_notify_span());
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);

    // build_pdu with no open encoder is the same refusal.
    SnmpNotifyV.buf.enc = EMBED_NULL;
    SnmpNotifyV.pdu.trap_oid = TRAP_OID;
    SnmpNotifyV.pdu.trap_oid_len = EMBED_SIZEOF(TRAP_OID) / EMBED_SIZEOF(TRAP_OID[0]);
    SnmpNotify.build_pdu(protocore_snmp_notify_span());
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);
}

// A community of SNMP_COMMUNITY_MAX octets goes out whole. A longer one gives no message, because a part of it is the
// community of another receiver.
void test_a_community_that_is_too_long_is_refused(void)
{
    char community[SNMP_COMMUNITY_MAX + 2u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = community, .val = 'c', .bytes = EMBED_SIZEOF(community));
    community[SNMP_COMMUNITY_MAX] = '\0';
    embed_u8 msg[256];
    const embed_u8 tag = (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2;
    const embed_word n = build(msg, EMBED_SIZEOF(msg), tag, 1, 1, EMBED_NULL, 0, community);
    TEST_ASSERT_TRUE(n > 0);
    (void)walk_to_varbinds(msg, n, community);
    community[SNMP_COMMUNITY_MAX] = 'c';
    community[SNMP_COMMUNITY_MAX + 1u] = '\0';
    TEST_ASSERT_EQUAL_size_t(0, build(msg, EMBED_SIZEOF(msg), tag, 1, 1, EMBED_NULL, 0, community));
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);
}

// RFC 3416 sec 3: a request-id is an Integer32. Thus an id with its high bit set takes four octets, and not five.
void test_a_request_id_has_four_octets_at_most(void)
{
    embed_u8 msg[256];
    const embed_word n =
        build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_INFORM, 0x80000001u, 1, EMBED_NULL, 0, "public");
    TEST_ASSERT_TRUE(n > 0);
    dec_open(msg, n);
    TEST_ASSERT_TRUE(read_header());
    TEST_ASSERT_TRUE(read_integer());
    TEST_ASSERT_TRUE(read_header());
    skip_value(SnmpBerV.vlen);
    TEST_ASSERT_TRUE(read_header()); // the PDU, and its request-id behind it
    static const embed_u8 WANT[6] = {0x02, 0x04, 0x80, 0x00, 0x00, 0x01};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, g_dec.buf + g_dec.pos, EMBED_SIZEOF(WANT));
}

// RFC 2578 sec 7.1.5: an IpAddress has four octets. Another length gives no message.
void test_an_ipaddress_of_another_length_is_refused(void)
{
    static const embed_u32 NAME[] = {1, 3, 6, 1, 4, 1, 1, 1};
    static const embed_u8 OCTETS[16] = {0x20, 0x01, 0x0D, 0xB8};
    SnmpVarbind vb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &vb, .val = 0u, .bytes = EMBED_SIZEOF(vb));
    vb.oid = NAME;
    vb.oid_len = EMBED_SIZEOF(NAME) / EMBED_SIZEOF(NAME[0]);
    vb.type = (embed_u8)SNMP_VB_IPADDR;
    vb.bytes = OCTETS;
    vb.blen = EMBED_SIZEOF(OCTETS);
    embed_u8 msg[256];
    TEST_ASSERT_EQUAL_size_t(0,
                             build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, &vb, 1, "public"));
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);
}

// RFC 3417 sec 3.1 carries a notification on a UDP datagram. This build has no transport. Thus the
// two send calls report that nothing was transmitted instead of claiming success.
void test_sends_report_no_transport(void)
{
    SnmpNotifyV.pdu.trap_oid = TRAP_OID;
    SnmpNotifyV.pdu.trap_oid_len = EMBED_SIZEOF(TRAP_OID) / EMBED_SIZEOF(TRAP_OID[0]);
    SnmpNotifyV.pdu.vbs = EMBED_NULL;
    SnmpNotifyV.pdu.vb_count = 0;
    SnmpNotifyV.dst.dst_ip = "127.0.0.1";
    SnmpNotifyV.dst.port = 162; // RFC 3417 sec 3.2
    SnmpNotifyV.dst.community = "public";

    SnmpNotify.trap_v2c(protocore_snmp_notify_span());
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);
    TEST_ASSERT_EQUAL_size_t(0, SnmpNotifyV.n);

    SnmpNotifyV.pdu.request_id = 1;
    SnmpNotify.inform_v2c(protocore_snmp_notify_span());
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);
    TEST_ASSERT_EQUAL_size_t(0, SnmpNotifyV.n);
}

// Each buffer that ends before the end of the message gives no message, with an address as the last value.
void test_each_short_buffer_gives_no_message(void)
{
    static const embed_u32 NAME[] = {1, 3, 6, 1, 4, 1, 9999, 1, 7};
    static const embed_u8 IPV4[4] = {192, 0, 2, 1};
    SnmpVarbind vb;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &vb, .val = 0u, .bytes = EMBED_SIZEOF(vb));
    vb.oid = NAME;
    vb.oid_len = EMBED_SIZEOF(NAME) / EMBED_SIZEOF(NAME[0]);
    vb.type = (embed_u8)SNMP_VB_IPADDR;
    vb.bytes = IPV4;
    vb.blen = EMBED_SIZEOF(IPV4);
    embed_u8 msg[256];
    const embed_word whole = build(msg, EMBED_SIZEOF(msg), (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, &vb, 1, "public");
    TEST_ASSERT_TRUE(whole > 0u);
    for (embed_word cap = 0u; cap < whole; cap++)
    {
        TEST_ASSERT_EQUAL_size_t(0u, build(msg, cap, (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, 1, 1, &vb, 1, "public"));
    }
}
