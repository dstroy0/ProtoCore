// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of the send calls of the SNMP notification originator (services/net/snmp/snmp_notify/snmp_notify.h).
// RFC 3417 sec 3.1 puts one message in one UDP datagram, and sec 3.2 suggests the port 162 for the receiver.
//
// The host peer records each datagram of the stack. Thus a case reads the message as the receiver gets it.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/transport/udp/udp.h"
#include "protocore_net_host.h" // set_millis: the clock of the host
#include "services/net/snmp/snmp_ber/snmp_ber.h"
#include "services/net/snmp/snmp_notify/snmp_notify.h"

#include <unity.h>

#define RECEIVER_PORT 162u

static embed_u8 g_ber_work[16]; // the borrow that an entry takes. SnmpBer does not read it.
static BerDec g_dec;

static const embed_u32 TRAP_OID[] = {1, 3, 6, 1, 4, 1, 9999, 2, 0, 1};

void setUp(void)
{
    protocore_net_host_udp_reset();
    SnmpNotifyV.pdu.trap_oid = TRAP_OID;
    SnmpNotifyV.pdu.trap_oid_len = EMBED_SIZEOF(TRAP_OID) / EMBED_SIZEOF(TRAP_OID[0]);
    SnmpNotifyV.pdu.vbs = EMBED_NULL;
    SnmpNotifyV.pdu.vb_count = 0u;
    SnmpNotifyV.dst.dst_ip = "192.0.2.9";
    SnmpNotifyV.dst.port = RECEIVER_PORT;
    SnmpNotifyV.dst.community = "public";
}
void tearDown(void)
{
}

// Open the last datagram and read up to its request-id. The result is the tag of the PDU.
static embed_u8 sent_pdu(long *request_id)
{
    const embed_word count = protocore_net_host_udp_count();
    TEST_ASSERT_TRUE(count > 0u);
    const protocore_net_host_dgram *const dgram = protocore_net_host_udp_at(count - 1u);
    TEST_ASSERT_EQUAL_UINT16(RECEIVER_PORT, dgram->dst_port);
    TEST_ASSERT_EQUAL_size_t(SnmpNotifyV.n, dgram->len);
    SnmpBerV.dec = &g_dec;
    SnmpBerV.buf.in = dgram->data;
    SnmpBerV.buf.cap = dgram->len;
    SnmpBer.dec_init(g_ber_work);
    SnmpBer.read_header(g_ber_work); // the message
    SnmpBer.read_integer(g_ber_work);
    TEST_ASSERT_EQUAL_INT(1, SnmpBerV.ival); // SNMPv2c
    SnmpBer.read_header(g_ber_work);         // the community
    TEST_ASSERT_EQUAL_size_t(6u, SnmpBerV.vlen);
    SnmpBerV.read_args.skip = SnmpBerV.vlen;
    SnmpBer.skip(g_ber_work);
    SnmpBer.read_header(g_ber_work); // the PDU
    TEST_ASSERT_TRUE(SnmpBerV.ok);
    const embed_u8 tag = SnmpBerV.tag;
    SnmpBer.read_integer(g_ber_work);
    TEST_ASSERT_TRUE(SnmpBerV.ok);
    *request_id = SnmpBerV.ival;
    return tag;
}

// Each trap goes out as one datagram, and its request-id is one more than the last one.
void test_a_trap_goes_to_the_receiver(void)
{
    long first = 0;
    long second = 0;
    SnmpNotify.trap_v2c(protocore_snmp_notify_span());
    TEST_ASSERT_TRUE(SnmpNotifyV.ok);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2, sent_pdu(&first));
    SnmpNotify.trap_v2c(protocore_snmp_notify_span());
    TEST_ASSERT_TRUE(SnmpNotifyV.ok);
    (void)sent_pdu(&second);
    TEST_ASSERT_EQUAL_INT(first + 1, second);
    TEST_ASSERT_EQUAL_size_t(2u, protocore_net_host_udp_count());
}

// An inform has the request-id of its caller, because the Response-PDU of the receiver has the same one.
void test_an_inform_has_the_request_id_of_the_caller(void)
{
    long id = 0;
    SnmpNotifyV.pdu.request_id = 305419896u;
    SnmpNotify.inform_v2c(protocore_snmp_notify_span());
    TEST_ASSERT_TRUE(SnmpNotifyV.ok);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)SNMP_TAG_SNMP_PDU_INFORM, sent_pdu(&id));
    TEST_ASSERT_EQUAL_INT(305419896, id);
}

// The time of sysUpTime.0 is the clock in hundredths of a second (RFC 3418 sec 2).
void test_the_uptime_comes_from_the_clock(void)
{
    set_millis(123456u);
    SnmpNotify.trap_v2c(protocore_snmp_notify_span());
    TEST_ASSERT_TRUE(SnmpNotifyV.ok);
    TEST_ASSERT_EQUAL_UINT32(12345u, SnmpNotifyV.pdu.uptime_ticks);
    set_millis(200000u);
    SnmpNotify.inform_v2c(protocore_snmp_notify_span());
    TEST_ASSERT_TRUE(SnmpNotifyV.ok);
    TEST_ASSERT_EQUAL_UINT32(20000u, SnmpNotifyV.pdu.uptime_ticks);
}

// A receiver address that is not an address, and a message that has no notification name, send nothing.
void test_a_send_that_cannot_go_out_reports_it(void)
{
    SnmpNotifyV.dst.dst_ip = "receiver.example";
    SnmpNotify.trap_v2c(protocore_snmp_notify_span());
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);
    SnmpNotifyV.dst.dst_ip = "192.0.2.9";
    SnmpNotifyV.pdu.trap_oid = EMBED_NULL;
    SnmpNotify.inform_v2c(protocore_snmp_notify_span());
    TEST_ASSERT_FALSE(SnmpNotifyV.ok);
    TEST_ASSERT_EQUAL_size_t(0u, protocore_net_host_udp_count());
}
