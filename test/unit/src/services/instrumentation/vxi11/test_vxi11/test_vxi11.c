// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the VXI-11 codec over ONC RPC / XDR (services/instrumentation/vxi11/vxi11.h).
//
// The case test_destroy_link_call_is_byte_exact compares a whole call. RFC 5531 sec 9 gives the fields of the body in
// this order: rpcvers, prog, vers, proc, cred, verf. The value of rpcvers is 2. RFC 5531 sec 11 gives the record mark:
// a length of 31 bits, with the high bit set on the last fragment. The RPCL of VXI-11 gives the program 0x0607AF,
// version 1, and the procedure 23 for destroy_link.
//
// The other calls use the parameter order of the RPCL. The replies use the accepted_reply of RFC 5531: the verifier,
// then accept_stat, then the results.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/instrumentation/vxi11/vxi11.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

// Write one big-endian XDR word into a hand-built buffer.
static embed_word put(embed_u8 *p, embed_word o, embed_u32 v)
{
    p[o] = (embed_u8)(v >> 24);
    p[o + 1] = (embed_u8)(v >> 16);
    p[o + 2] = (embed_u8)(v >> 8);
    p[o + 3] = (embed_u8)v;
    return o + 4;
}

// RFC 5531 sec 9: an accepted reply is xid, REPLY(1), MSG_ACCEPTED(0), then the verifier
// (opaque_auth: flavor + counted body), then accept_stat, then the procedure results.
static embed_word reply_head(embed_u8 *p, embed_u32 xid, embed_u32 accept_stat)
{
    embed_word o = 0;
    o = put(p, o, xid);
    o = put(p, o, 1); // msg_type REPLY
    o = put(p, o, 0); // reply_stat MSG_ACCEPTED
    o = put(p, o, 0); // verf.flavor AUTH_NONE
    o = put(p, o, 0); // verf.body length
    o = put(p, o, accept_stat);
    return o;
}

// A destroy_link call, every octet derived from the three specifications above:
//
// ```
//   0  80 00 00 2C   record mark: last fragment + 44 octets follow  (RFC 5531 sec 11)
//   4  DE AD BE EF   xid
//   8  00 00 00 00   msg_type CALL                                  (RFC 5531 sec 9)
// ```
//
//  12  00 00 00 02   rpcvers, "MUST be equal to two (2)"
//  16  00 06 07 AF   prog   DEVICE_CORE
//  20  00 00 00 01   vers   DEVICE_CORE_VERSION
//  24  00 00 00 17   proc   destroy_link = 23
//  28  00 00 00 00   cred.flavor  AUTH_NONE
//  32  00 00 00 00   cred.length
//  36  00 00 00 00   verf.flavor  AUTH_NONE
//  40  00 00 00 00   verf.length
//  44  00 00 00 07   Device_Link lid
//
// 48 octets total, 44 after the mark.
void test_destroy_link_call_is_byte_exact(void)
{
    static const embed_u8 WANT[48] = {0x80, 0x00, 0x00, 0x2C, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00,
                                      0x00, 0x00, 0x00, 0x02, 0x00, 0x06, 0x07, 0xAF, 0x00, 0x00, 0x00, 0x01,
                                      0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07};
    embed_u8 buf[64];
    embed_word n = protocore_vxi11_build_destroy_link(buf, EMBED_SIZEOF(buf), 0xDEADBEEFu, 7);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));
}

// RFC 1833 sec 3: "const PMAP_PORT = 111", program 100000 version 2, "PMAPPROC_GETPORT(mapping) =
// 3", and the mapping struct is prog, vers, prot, port. RFC 1833 sec 2 gives IPPROTO_TCP as 6.
//
// The call is the 44-octet header above with prog 100000 (0x000186A0), vers 2, proc 3, followed by
// the four mapping words. Thus 60 octets with 56 after the mark (0x38).
void test_rfc1833_getport_call_is_byte_exact(void)
{
    static const embed_u8 WANT[60] = {0x80, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                                      0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x86, 0xA0, 0x00, 0x00, 0x00, 0x02,
                                      0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x07, 0xAF,
                                      0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00};
    embed_u8 buf[80];
    embed_word n = protocore_vxi11_build_getport(buf, EMBED_SIZEOF(buf), 1, PROTOCORE_VXI11_CORE_PROG,
                                                 PROTOCORE_VXI11_CORE_VERS, PROTOCORE_RPC_PROTO_TCP);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));

    TEST_ASSERT_EQUAL_HEX32(0x0607AFu, PROTOCORE_VXI11_CORE_PROG);
    TEST_ASSERT_EQUAL_UINT(1u, PROTOCORE_VXI11_CORE_VERS);
    TEST_ASSERT_EQUAL_UINT(100000u, PROTOCORE_RPC_PMAP_PROG);
    TEST_ASSERT_EQUAL_UINT(2u, PROTOCORE_RPC_PMAP_VERS);
    TEST_ASSERT_EQUAL_UINT(111u, PROTOCORE_RPC_PMAP_PORT);
    TEST_ASSERT_EQUAL_UINT(3u, PROTOCORE_RPC_PMAP_GETPORT);
    TEST_ASSERT_EQUAL_UINT(6u, PROTOCORE_RPC_PROTO_TCP);
}

// RFC 5531 sec 11: "a 31-bit unsigned binary value that is the length" with the high bit set when
// the fragment is the last of the record. A length needing the 32nd bit has no record mark.
void test_rfc5531_record_marking(void)
{
    embed_u8 buf[8];
    embed_bool last = EMBED_FALSE;
    embed_u32 frag = 0;

    TEST_ASSERT_EQUAL_UINT(4u, protocore_rpc_record_mark(buf, EMBED_SIZEOF(buf), 0x2C));
    static const embed_u8 WANT[4] = {0x80, 0x00, 0x00, 0x2C};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, 4);
    TEST_ASSERT_TRUE(protocore_rpc_parse_record_mark(buf, 4, &last, &frag));
    TEST_ASSERT_TRUE(last);
    TEST_ASSERT_EQUAL_UINT32(0x2Cu, frag);

    // the largest length the 31-bit field can name
    TEST_ASSERT_EQUAL_UINT(4u, protocore_rpc_record_mark(buf, EMBED_SIZEOF(buf), 0x7FFFFFFFu));
    TEST_ASSERT_TRUE(protocore_rpc_parse_record_mark(buf, 4, &last, &frag));
    TEST_ASSERT_EQUAL_UINT32(0x7FFFFFFFu, frag);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_rpc_record_mark(buf, EMBED_SIZEOF(buf), 0x80000000u));

    // a fragment with the flag clear is not the last one
    static const embed_u8 NOT_LAST[4] = {0x00, 0x00, 0x01, 0x00};
    TEST_ASSERT_TRUE(protocore_rpc_parse_record_mark(NOT_LAST, 4, &last, &frag));
    TEST_ASSERT_FALSE(last);
    TEST_ASSERT_EQUAL_UINT32(256u, frag);

    TEST_ASSERT_EQUAL_UINT(0u, protocore_rpc_record_mark(EMBED_NULL, 4, 4));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_rpc_record_mark(buf, 3, 4));
    TEST_ASSERT_FALSE(protocore_rpc_parse_record_mark(buf, 3, &last, &frag));
    TEST_ASSERT_FALSE(protocore_rpc_parse_record_mark(EMBED_NULL, 4, &last, &frag));
}

// RFC 4506 sec 4.10: a variable-length opaque is a 4-byte count, the bytes, then "residual zero
// bytes, r, to make the total byte count a multiple of four". "inst0" is five octets. Thus its
// encoding is 4 + 5 + 3 pad = 12.
//
// A create_link call is the 44-octet header plus clientId, lockDevice, lock_timeout and that
// string: 44 + 12 + 12 = 68. Thus 64 (0x40) after the mark.
void test_create_link_call_pads_the_device_string(void)
{
    static const embed_u8 WANT[68] = {
        0x80, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x06, 0x07, 0xAF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // header, proc 10
        0x00, 0x00, 0x04, 0xD2,                                                             // clientId 1234
        0x00, 0x00, 0x00, 0x00,                                                             // lockDevice false
        0x00, 0x00, 0x27, 0x10,                                                             // lock_timeout 10000
        0x00, 0x00, 0x00, 0x05, 'i',  'n',  's',  't',  '0',  0x00, 0x00, 0x00};            // "inst0" + 3 pad
    embed_u8 buf[96];
    embed_word n = protocore_vxi11_build_create_link(buf, EMBED_SIZEOF(buf), 2, 1234, EMBED_FALSE, 10000, "inst0");
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, EMBED_SIZEOF(WANT));
}

// The RPCL gives Device_WriteParms as lid, io_timeout, lock_timeout, flags, data. "*IDN?\n" is six
// octets. Thus its opaque encoding is 4 + 6 + 2 pad = 12 and the call is 44 + 16 + 12 = 72.
void test_device_write_parameter_order(void)
{
    static const embed_u8 SCPI[] = {'*', 'I', 'D', 'N', '?', '\n'};
    embed_u8 buf[96];
    embed_word n = protocore_vxi11_build_device_write(buf, EMBED_SIZEOF(buf), 3, 7, 2000, 10000,
                                                      PROTOCORE_VXI11_FLAG_END, SCPI, EMBED_SIZEOF(SCPI));
    TEST_ASSERT_EQUAL_UINT(72u, n);

    embed_word o = 44;
    static const embed_u8 LID[4] = {0, 0, 0, 7};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LID, buf + o, 4);
    static const embed_u8 IO_TMO[4] = {0, 0, 0x07, 0xD0}; // 2000
    TEST_ASSERT_EQUAL_HEX8_ARRAY(IO_TMO, buf + o + 4, 4);
    static const embed_u8 LOCK_TMO[4] = {0, 0, 0x27, 0x10}; // 10000
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LOCK_TMO, buf + o + 8, 4);
    static const embed_u8 FLAGS[4] = {0, 0, 0, 0x08}; // END
    TEST_ASSERT_EQUAL_HEX8_ARRAY(FLAGS, buf + o + 12, 4);
    static const embed_u8 DATA[12] = {0, 0, 0, 6, '*', 'I', 'D', 'N', '?', '\n', 0, 0};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, buf + o + 16, 12);

    // the proc word says device_write = 11
    static const embed_u8 PROC[4] = {0, 0, 0, 11};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PROC, buf + 24, 4);

    TEST_ASSERT_EQUAL_UINT(0u,
                           protocore_vxi11_build_device_write(buf, EMBED_SIZEOF(buf), 3, 7, 0, 0, 0, EMBED_NULL, 4));
}

// The RPCL gives Device_ReadParms as lid, requestSize, io_timeout, lock_timeout, flags, termChar,
// and XDR has no sub-word type. Thus the char occupies a whole 4-byte word.
void test_device_read_parameter_order(void)
{
    embed_u8 buf[96];
    embed_word n = protocore_vxi11_build_device_read(buf, EMBED_SIZEOF(buf), 4, 7, 4096, 2000, 10000,
                                                     PROTOCORE_VXI11_FLAG_TERMCHRSET, '\n');
    TEST_ASSERT_EQUAL_UINT(44u + 24u, n);

    static const embed_u8 PARAMS[24] = {0, 0, 0,    7,     // lid
                                        0, 0, 0x10, 0x00,  // requestSize 4096
                                        0, 0, 0x07, 0xD0,  // io_timeout 2000
                                        0, 0, 0x27, 0x10,  // lock_timeout 10000
                                        0, 0, 0,    0x80,  // flags TERMCHRSET
                                        0, 0, 0,    0x0A}; // termChar, one full XDR word
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PARAMS, buf + 44, 24);
    static const embed_u8 PROC[4] = {0, 0, 0, 12};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PROC, buf + 24, 4);
}

// The RPCL gives Device_GenericParms as lid, flags, lock_timeout, io_timeout - a different order
// from Device_WriteParms - and readstb, trigger and clear all take it. Their proc numbers are 13,
// 14 and 15.
void test_generic_parms_calls_share_a_layout(void)
{
    static const embed_u8 PARAMS[16] = {0, 0, 0,    7,     // lid
                                        0, 0, 0,    0x01,  // flags WAITLOCK
                                        0, 0, 0x27, 0x10,  // lock_timeout 10000
                                        0, 0, 0x07, 0xD0}; // io_timeout 2000
    static const struct
    {
        embed_word (*build)(embed_u8 *, embed_word, embed_u32, embed_i32, embed_u32, embed_u32, embed_u32);
        embed_u8 proc;
    } CASES[] = {
        {protocore_vxi11_build_device_readstb, 13},
        {protocore_vxi11_build_device_trigger, 14},
        {protocore_vxi11_build_device_clear, 15},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        embed_u8 buf[96];
        embed_word n = CASES[i].build(buf, EMBED_SIZEOF(buf), 5, 7, PROTOCORE_VXI11_FLAG_WAITLOCK, 10000, 2000);
        TEST_ASSERT_EQUAL_UINT(60u, n);
        TEST_ASSERT_EQUAL_HEX8(CASES[i].proc, buf[27]);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(PARAMS, buf + 44, 16);
    }
}

// RFC 5531 sec 9: accepted_reply is the verifier then the accept_stat then the results, and the
// results offset is where a procedure's own decoding starts.
void test_rfc5531_accepted_reply_header(void)
{
    embed_u8 rpc[64];
    embed_word o = reply_head(rpc, 0xDEADBEEFu, PROTOCORE_RPC_ACCEPT_SUCCESS);
    TEST_ASSERT_EQUAL_UINT(24u, o);

    embed_u32 xid = 0;
    embed_u32 astat = 0xFF;
    embed_word off = 0;
    TEST_ASSERT_TRUE(protocore_rpc_parse_reply(rpc, o, &xid, &astat, &off));
    TEST_ASSERT_EQUAL_HEX32(0xDEADBEEFu, xid);
    TEST_ASSERT_EQUAL_UINT32(0u, astat);
    TEST_ASSERT_EQUAL_UINT(24u, off);

    // MSG_DENIED (reply_stat 1) is not an accepted reply
    put(rpc, 8, 1);
    TEST_ASSERT_FALSE(protocore_rpc_parse_reply(rpc, o, &xid, &astat, &off));
    put(rpc, 8, 0);

    // a CALL is not a REPLY
    put(rpc, 4, 0);
    TEST_ASSERT_FALSE(protocore_rpc_parse_reply(rpc, o, &xid, &astat, &off));
    put(rpc, 4, 1);
    TEST_ASSERT_TRUE(protocore_rpc_parse_reply(rpc, o, &xid, &astat, &off));

    // every prefix short of the whole header is refused and not read past
    for (embed_word shorter = 0; shorter < o; shorter++)
    {
        TEST_ASSERT_FALSE(protocore_rpc_parse_reply(rpc, shorter, &xid, &astat, &off));
    }
    TEST_ASSERT_FALSE(protocore_rpc_parse_reply(EMBED_NULL, o, &xid, &astat, &off));
}

// An accept_stat other than SUCCESS carries no results. Thus every result parser refuses it rather
// than decoding whatever follows.
void test_a_non_success_accept_stat_yields_no_results(void)
{
    embed_u8 rpc[64];
    embed_word o = reply_head(rpc, 1, 1); // PROG_UNAVAIL
    o = put(rpc, o, 0);
    Vxi11CreateLinkResp cl;
    Vxi11WriteResp wr;
    Vxi11ReadResp rd;
    Vxi11ReadStbResp stb;
    embed_i32 err = 0;
    embed_u32 port = 0;
    TEST_ASSERT_FALSE(protocore_vxi11_parse_create_link_resp(rpc, o, &cl));
    TEST_ASSERT_FALSE(protocore_vxi11_parse_write_resp(rpc, o, &wr));
    TEST_ASSERT_FALSE(protocore_vxi11_parse_read_resp(rpc, o, &rd));
    TEST_ASSERT_FALSE(protocore_vxi11_parse_readstb_resp(rpc, o, &stb));
    TEST_ASSERT_FALSE(protocore_vxi11_parse_error_resp(rpc, o, &err));
    TEST_ASSERT_FALSE(protocore_vxi11_parse_getport_resp(rpc, o, &port));
    TEST_ASSERT_FALSE(protocore_vxi11_parse_write_resp(rpc, 4u, &wr)); // a reply that ends in its header
}

// RFC 1833 sec 3: GETPORT returns "the port number ... a port value of zeros means the program has
// not been registered".
void test_getport_reply(void)
{
    embed_u8 rpc[64];
    embed_u32 port = 0xFFFF;
    embed_word o = reply_head(rpc, 1, PROTOCORE_RPC_ACCEPT_SUCCESS);
    o = put(rpc, o, 9009);
    TEST_ASSERT_TRUE(protocore_vxi11_parse_getport_resp(rpc, o, &port));
    TEST_ASSERT_EQUAL_UINT32(9009u, port);

    o = reply_head(rpc, 1, PROTOCORE_RPC_ACCEPT_SUCCESS);
    o = put(rpc, o, 0);
    TEST_ASSERT_TRUE(protocore_vxi11_parse_getport_resp(rpc, o, &port));
    TEST_ASSERT_EQUAL_UINT32(0u, port); // not registered

    TEST_ASSERT_FALSE(protocore_vxi11_parse_getport_resp(rpc, o - 1, &port)); // a truncated word
}

// The RPCL gives Create_LinkResp as error, lid, abortPort, maxRecvSize - and XDR has no sub-word
// type. Thus the `unsigned short` abortPort still occupies a whole word.
void test_create_link_reply(void)
{
    embed_u8 rpc[64];
    Vxi11CreateLinkResp r;
    embed_word o = reply_head(rpc, 1, PROTOCORE_RPC_ACCEPT_SUCCESS);
    o = put(rpc, o, 0);       // error: no error
    o = put(rpc, o, 42);      // lid
    o = put(rpc, o, 703);     // abortPort
    o = put(rpc, o, 1048576); // maxRecvSize
    TEST_ASSERT_TRUE(protocore_vxi11_parse_create_link_resp(rpc, o, &r));
    TEST_ASSERT_EQUAL_INT32(0, r.error);
    TEST_ASSERT_EQUAL_INT32(42, r.lid);
    TEST_ASSERT_EQUAL_UINT32(703u, r.abort_port);
    TEST_ASSERT_EQUAL_UINT32(1048576u, r.max_recv_size);

    for (embed_word shorter = 24; shorter < o; shorter++)
    {
        TEST_ASSERT_FALSE(protocore_vxi11_parse_create_link_resp(rpc, shorter, &r));
    }
    TEST_ASSERT_FALSE(protocore_vxi11_parse_create_link_resp(rpc, o, EMBED_NULL));
}

// The RPCL gives Device_ReadResp as error, reason, data. The reason bits combine. Thus a read that
// ended on both the term char and END reports both.
void test_device_read_reply(void)
{
    embed_u8 rpc[64];
    Vxi11ReadResp r;
    embed_word o = reply_head(rpc, 1, PROTOCORE_RPC_ACCEPT_SUCCESS);
    o = put(rpc, o, 0);
    o = put(rpc, o, PROTOCORE_VXI11_REASON_CHR | PROTOCORE_VXI11_REASON_END);
    o = put(rpc, o, 5); // opaque length
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (rpc + o), .src = ("1.234"), .bytes = (5));
    rpc[o + 5] = 0;
    rpc[o + 6] = 0;
    rpc[o + 7] = 0; // XDR pad to a word boundary
    o += 8;

    TEST_ASSERT_TRUE(protocore_vxi11_parse_read_resp(rpc, o, &r));
    TEST_ASSERT_EQUAL_INT32(0, r.error);
    TEST_ASSERT_EQUAL_INT32(6, r.reason);
    TEST_ASSERT_EQUAL_UINT(5u, r.data_len);
    TEST_ASSERT_EQUAL_MEMORY("1.234", r.data, 5);

    TEST_ASSERT_EQUAL_HEX32(0x01u, PROTOCORE_VXI11_REASON_REQCNT);
    TEST_ASSERT_EQUAL_HEX32(0x02u, PROTOCORE_VXI11_REASON_CHR);
    TEST_ASSERT_EQUAL_HEX32(0x04u, PROTOCORE_VXI11_REASON_END);

    // an opaque whose count runs past the buffer is refused and not pointed at
    put(rpc, 32, 64);
    TEST_ASSERT_FALSE(protocore_vxi11_parse_read_resp(rpc, o, &r));
}

// Device_WriteResp is error then size; Device_ReadStbResp is error then the status byte, again as a
// whole XDR word whose value is the low octet.
void test_write_and_readstb_replies(void)
{
    embed_u8 rpc[64];
    Vxi11WriteResp w;
    Vxi11ReadStbResp s;

    embed_word o = reply_head(rpc, 1, PROTOCORE_RPC_ACCEPT_SUCCESS);
    o = put(rpc, o, 0);
    o = put(rpc, o, 6);
    TEST_ASSERT_TRUE(protocore_vxi11_parse_write_resp(rpc, o, &w));
    TEST_ASSERT_EQUAL_INT32(0, w.error);
    TEST_ASSERT_EQUAL_UINT32(6u, w.size);

    o = reply_head(rpc, 1, PROTOCORE_RPC_ACCEPT_SUCCESS);
    o = put(rpc, o, 0);
    o = put(rpc, o, 0x40); // MSS/RQS set in the status byte
    TEST_ASSERT_TRUE(protocore_vxi11_parse_readstb_resp(rpc, o, &s));
    TEST_ASSERT_EQUAL_HEX8(0x40, s.stb);
}

// destroy_link, device_trigger and device_clear all return a bare Device_Error, and a non-zero code
// is carried through and not turned into a parse failure: the reply was well-formed.
void test_bare_device_error_reply(void)
{
    embed_u8 rpc[64];
    embed_i32 err = 0;
    embed_word o = reply_head(rpc, 1, PROTOCORE_RPC_ACCEPT_SUCCESS);
    o = put(rpc, o, (embed_u32)PROTOCORE_VXI11_ERR_INVALID_LINK);
    TEST_ASSERT_TRUE(protocore_vxi11_parse_error_resp(rpc, o, &err));
    TEST_ASSERT_EQUAL_INT32(4, err);
    TEST_ASSERT_FALSE(protocore_vxi11_parse_error_resp(rpc, o - 1, &err));
}

// The Device_ErrorCode values the header names, and a description for each. The strings are this
// module's; the numbers are the VXI-11 specification's Device_ErrorCode table.
void test_error_codes_have_distinct_descriptions(void)
{
    static const embed_i32 CODES[] = {
        PROTOCORE_VXI11_ERR_NONE,         PROTOCORE_VXI11_ERR_SYNTAX,    PROTOCORE_VXI11_ERR_NOT_ACCESSIBLE,
        PROTOCORE_VXI11_ERR_INVALID_LINK, PROTOCORE_VXI11_ERR_PARAMETER, PROTOCORE_VXI11_ERR_NO_LOCK,
        PROTOCORE_VXI11_ERR_IO_TIMEOUT,   PROTOCORE_VXI11_ERR_IO_ERROR,  PROTOCORE_VXI11_ERR_ABORT};
    TEST_ASSERT_EQUAL_INT32(0, PROTOCORE_VXI11_ERR_NONE);
    TEST_ASSERT_EQUAL_INT32(1, PROTOCORE_VXI11_ERR_SYNTAX);
    TEST_ASSERT_EQUAL_INT32(3, PROTOCORE_VXI11_ERR_NOT_ACCESSIBLE);
    TEST_ASSERT_EQUAL_INT32(4, PROTOCORE_VXI11_ERR_INVALID_LINK);
    TEST_ASSERT_EQUAL_INT32(5, PROTOCORE_VXI11_ERR_PARAMETER);
    TEST_ASSERT_EQUAL_INT32(12, PROTOCORE_VXI11_ERR_NO_LOCK);
    TEST_ASSERT_EQUAL_INT32(15, PROTOCORE_VXI11_ERR_IO_TIMEOUT);
    TEST_ASSERT_EQUAL_INT32(17, PROTOCORE_VXI11_ERR_IO_ERROR);
    TEST_ASSERT_EQUAL_INT32(23, PROTOCORE_VXI11_ERR_ABORT);

    for (embed_word i = 0; i < EMBED_SIZEOF(CODES) / EMBED_SIZEOF(CODES[0]); i++)
    {
        const char *a = protocore_vxi11_error_str(CODES[i]);
        TEST_ASSERT_NOT_NULL(a);
        TEST_ASSERT_TRUE(a[0] != '\0');
        for (embed_word j = i + 1; j < EMBED_SIZEOF(CODES) / EMBED_SIZEOF(CODES[0]); j++)
        {
            TEST_ASSERT_TRUE(
                (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (a), .other = (protocore_vxi11_error_str(CODES[j])),
                             .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) != 0);
        }
    }
    // a code with no entry still returns a usable string, never null
    TEST_ASSERT_EQUAL_STRING("unknown error", protocore_vxi11_error_str(9999));
}

// The Device_Flags bits the header names.
void test_device_flags_bits(void)
{
    TEST_ASSERT_EQUAL_HEX32(0x01u, PROTOCORE_VXI11_FLAG_WAITLOCK);
    TEST_ASSERT_EQUAL_HEX32(0x08u, PROTOCORE_VXI11_FLAG_END);
    TEST_ASSERT_EQUAL_HEX32(0x80u, PROTOCORE_VXI11_FLAG_TERMCHRSET);
}

// Every builder refuses a buffer one octet short of the call it would write: a truncated RPC record
// is a protocol violation, not a shorter call.
void test_builders_refuse_a_short_buffer(void)
{
    static const embed_u8 D[] = {1, 2, 3};
    embed_u8 buf[96];

    TEST_ASSERT_EQUAL_UINT(48u, protocore_vxi11_build_destroy_link(buf, 48, 1, 1));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_destroy_link(buf, 47, 1, 1));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_destroy_link(EMBED_NULL, 48, 1, 1));

    TEST_ASSERT_EQUAL_UINT(60u, protocore_vxi11_build_getport(buf, 60, 1, 1, 1, 6));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_getport(buf, 59, 1, 1, 1, 6));

    TEST_ASSERT_EQUAL_UINT(68u, protocore_vxi11_build_create_link(buf, 68, 1, 1, EMBED_FALSE, 0, "inst0"));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_create_link(buf, 67, 1, 1, EMBED_FALSE, 0, "inst0"));

    // 44 header + 16 parameter words + (4 count + 3 data + 1 XDR pad) = 68
    TEST_ASSERT_EQUAL_UINT(68u, protocore_vxi11_build_device_write(buf, 68, 1, 1, 0, 0, 0, D, EMBED_SIZEOF(D)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_device_write(buf, 67, 1, 1, 0, 0, 0, D, EMBED_SIZEOF(D)));

    TEST_ASSERT_EQUAL_UINT(68u, protocore_vxi11_build_device_read(buf, 68, 1, 1, 0, 0, 0, 0, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_device_read(buf, 67, 1, 1, 0, 0, 0, 0, 0));

    TEST_ASSERT_EQUAL_UINT(60u, protocore_vxi11_build_device_readstb(buf, 60, 1, 1, 0, 0, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_device_readstb(buf, 59, 1, 1, 0, 0, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_device_trigger(buf, 59, 1, 1, 0, 0, 0));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_device_clear(buf, 59, 1, 1, 0, 0, 0));
}

// RFC 4506 sec 4.10: an opaque has a length of 32 bits and a pad. A sum with the length wraps in 32 bits, and the
// reader must refuse it on each target.
void test_an_opaque_length_near_two_to_the_32_is_refused(void)
{
    static const embed_u32 LENGTHS[3] = {0xFFFFFFFCu, 0xFFFFFFFFu, 5u};
    for (embed_word k = 0u; k < 3u; k++)
    {
        embed_u8 rpc[64];
        Vxi11ReadResp r;
        embed_word o = reply_head(rpc, 1, PROTOCORE_RPC_ACCEPT_SUCCESS);
        o = put(rpc, o, 0);
        o = put(rpc, o, PROTOCORE_VXI11_REASON_END);
        o = put(rpc, o, LENGTHS[k]);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = rpc + o, .val = 0, .bytes = 5u);
        // The last length fits, and its pad does not
        TEST_ASSERT_FALSE(protocore_vxi11_parse_read_resp(rpc, o + 5u, &r));
    }
}

// Each error code of the specification has its own text.
void test_each_error_code_has_a_text(void)
{
    static const embed_i32 CODES[] = {0, 1, 3, 4, 5, 6, 8, 9, 11, 12, 15, 17, 21, 23, 29};
    for (embed_word i = 0u; i < EMBED_SIZEOF(CODES) / EMBED_SIZEOF(CODES[0]); i++)
    {
        const char *const at = protocore_vxi11_error_str(CODES[i]);
        TEST_ASSERT_FALSE(EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = at, .other = "unknown error",
                                     .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE));
    }
}

// A caller that does not need a result gives EMBED_NULL for it. A result struct has no such form.
void test_results_that_the_caller_does_not_need(void)
{
    embed_u8 rpc[64];
    embed_word o = reply_head(rpc, 1, PROTOCORE_RPC_ACCEPT_SUCCESS);
    o = put(rpc, o, 0);
    o = put(rpc, o, 0);
    TEST_ASSERT_TRUE(protocore_rpc_parse_reply(rpc, o, EMBED_NULL, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_vxi11_parse_getport_resp(rpc, o, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_vxi11_parse_error_resp(rpc, o, EMBED_NULL));
    TEST_ASSERT_TRUE(protocore_rpc_parse_record_mark(rpc, 4, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_vxi11_parse_write_resp(rpc, o, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_vxi11_parse_read_resp(rpc, o, EMBED_NULL));
    TEST_ASSERT_FALSE(protocore_vxi11_parse_readstb_resp(rpc, o, EMBED_NULL));
}

// No device name and no data are opaques of zero octets. A length near the top of embed_word does not wrap the test of
// the buffer, and the builder then copies nothing.
void test_an_empty_and_a_huge_opaque(void)
{
    static const embed_u8 D[4] = {1, 2, 3, 4};
    embed_u8 buf[96];
    TEST_ASSERT_EQUAL_UINT(60u,
                           protocore_vxi11_build_create_link(buf, EMBED_SIZEOF(buf), 1, 1, EMBED_TRUE, 0, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8(1u, buf[51]); // lockDevice
    TEST_ASSERT_EQUAL_UINT(64u,
                           protocore_vxi11_build_device_write(buf, EMBED_SIZEOF(buf), 1, 1, 0, 0, 0, EMBED_NULL, 0));
    TEST_ASSERT_EQUAL_UINT(
        0u, protocore_vxi11_build_device_write(buf, EMBED_SIZEOF(buf), 1, 1, 0, 0, 0, D, PROTOCORE_WORD_MAX - 60u));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_device_write(buf, 63u, 1, 1, 0, 0, 0, D, EMBED_SIZEOF(D)));
    TEST_ASSERT_EQUAL_UINT(0u, protocore_vxi11_build_device_write(buf, 0u, 1, 1, 0, 0, 0, D, EMBED_SIZEOF(D)));
}
