// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the FTP client wire codec (services/file_transfer/ftp/ftp.h).
//
// Two cases are the main ones. The case test_rfc959_multiline_reply_example uses the exact four-line
// reply that RFC 959 sec 4.2 prints. Its purpose is the padded intermediate line
// `  234 A line beginning with numbers`. A parser can stop at the first line that starts with three
// digits and a space. That parser ends the reply early, and puts the control channel out of step. It
// then reads the reply of the next command as the reply of this one.
//
// The case test_rfc2428_published_eprt_examples reproduces the two EPRT command lines that RFC 2428
// sec 2 prints verbatim. They fix the delimiter placement and the address family numbers.
//
// The test derives the PASV tuple, and does not copy it. RFC 959 sec 4.1.2 defines the argument as the host address and
// TCP port, broken into 8-bit fields. Thus p1 is the high octet of the port, and the case writes out the derivation.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "services/file_transfer/ftp/ftp/ftp.h"

#include <unity.h>

static embed_u8 ftp_work[16]; // the borrow an entry takes; Ftp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// RFC 959 sec 4.2 gives this example reply:
//
// ```
// 123-First line
// Second line
//   234 A line beginning with numbers
// 123 The last line
// ```
//
// The rule of the section: search for the second line that starts with the same reply code and
// <SP>. Ignore all the lines between them.
void test_rfc959_multiline_reply_example(void)
{
    static const char REPLY[] = "123-First line\r\n"
                                "Second line\r\n"
                                "  234 A line beginning with numbers\r\n"
                                "123 The last line\r\n";
    int code = 0;
    embed_word consumed = 0;
    FtpV.parse_reply_args.buf = REPLY;
    FtpV.parse_reply_args.len = EMBED_SIZEOF(REPLY) - 1;
    FtpV.parse_reply_args.code = &code;
    FtpV.parse_reply_args.consumed = &consumed;
    Ftp.parse_reply(ftp_work);
    TEST_ASSERT_TRUE(FtpV.ok);
    TEST_ASSERT_EQUAL_INT(123, code);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(REPLY) - 1, consumed); // the whole reply, terminator line included
}

// The same reply, one octet at a time. Every prefix short of the terminator line must report "need more" and not a
// code. If not, the client acts on a reply that it did not fully read.
void test_partial_multiline_reply_needs_more(void)
{
    static const char REPLY[] = "123-First line\r\n"
                                "Second line\r\n"
                                "  234 A line beginning with numbers\r\n"
                                "123 The last line\r\n";
    const embed_word full = EMBED_SIZEOF(REPLY) - 1;
    for (embed_word n = 0; n < full; n++)
    {
        int code = 0;
        embed_word consumed = 0;
        FtpV.parse_reply_args.buf = REPLY;
        FtpV.parse_reply_args.len = n;
        FtpV.parse_reply_args.code = &code;
        FtpV.parse_reply_args.consumed = &consumed;
        Ftp.parse_reply(ftp_work);
        TEST_ASSERT_FALSE_MESSAGE(FtpV.ok, REPLY);
    }
}

// A single-line reply is NNN<SP>text<CRLF> (sec 4.2). The consumed count stops at its LF. Thus a pipelined reply behind
// it stays in the buffer.
void test_single_line_reply_and_pipelining(void)
{
    static const char TWO[] = "220 Service ready\r\n331 User name okay\r\n";
    int code = 0;
    embed_word consumed = 0;
    FtpV.parse_reply_args.buf = TWO;
    FtpV.parse_reply_args.len = EMBED_SIZEOF(TWO) - 1;
    FtpV.parse_reply_args.code = &code;
    FtpV.parse_reply_args.consumed = &consumed;
    Ftp.parse_reply(ftp_work);
    TEST_ASSERT_TRUE(FtpV.ok);
    TEST_ASSERT_EQUAL_INT(220, code);
    TEST_ASSERT_EQUAL_UINT(19u, consumed); // "220 Service ready\r\n"

    FtpV.parse_reply_args.buf = TWO + consumed;
    FtpV.parse_reply_args.len = EMBED_SIZEOF(TWO) - 1 - consumed;
    FtpV.parse_reply_args.code = &code;
    FtpV.parse_reply_args.consumed = &consumed;
    Ftp.parse_reply(ftp_work);
    TEST_ASSERT_TRUE(FtpV.ok);
    TEST_ASSERT_EQUAL_INT(331, code);
}

// A reply head that is not three digits followed by SP or '-' is malformed. It is not only incomplete.
void test_malformed_reply_heads_are_refused(void)
{
    static const char *const BAD[] = {
        "20 Too short\r\n",       // two digits
        "2x0 Not a digit\r\n",    // non-digit in the code
        "220\tTab separator\r\n", // separator is neither SP nor '-'
        "220",                    // no separator at all
        "abc def\r\n",
        "",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        int code = 0;
        embed_word consumed = 0;
        FtpV.parse_reply_args.buf = BAD[i];
        FtpV.parse_reply_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (BAD[i]), .cap = MMGR_CARCER_MAX);
        FtpV.parse_reply_args.code = &code;
        FtpV.parse_reply_args.consumed = &consumed;
        Ftp.parse_reply(ftp_work);
        TEST_ASSERT_FALSE_MESSAGE(FtpV.ok, BAD[i]);
    }
}

// A multiline reply whose terminator carries a DIFFERENT code does not end it: sec 4.2 requires the
// first and last line codes to be the same.
void test_a_different_code_does_not_terminate(void)
{
    static const char REPLY[] = "211-Features:\r\n MDTM\r\n215 UNIX Type: L8\r\n";
    int code = 0;
    embed_word consumed = 0;
    FtpV.parse_reply_args.buf = REPLY;
    FtpV.parse_reply_args.len = EMBED_SIZEOF(REPLY) - 1;
    FtpV.parse_reply_args.code = &code;
    FtpV.parse_reply_args.consumed = &consumed;
    Ftp.parse_reply(ftp_work);
    TEST_ASSERT_FALSE(FtpV.ok);
}

// The sample EPRT commands of RFC 2428 sec 2, verbatim. Each has the telnet end-of-line at its end, which RFC 959
// requires on every command.
void test_rfc2428_published_eprt_examples(void)
{
    char buf[64];
    FtpV.build_eprt_args.buf = buf;
    FtpV.build_eprt_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_eprt_args.ip_str = "132.235.1.2";
    FtpV.build_eprt_args.ipv6 = EMBED_FALSE;
    FtpV.build_eprt_args.port = 6275;
    Ftp.build_eprt(ftp_work);
    TEST_ASSERT_EQUAL_UINT(27u, FtpV.n);
    TEST_ASSERT_EQUAL_STRING("EPRT |1|132.235.1.2|6275|\r\n", buf);

    FtpV.build_eprt_args.buf = buf;
    FtpV.build_eprt_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_eprt_args.ip_str = "1080::8:800:200C:417A";
    FtpV.build_eprt_args.ipv6 = EMBED_TRUE;
    FtpV.build_eprt_args.port = 5282;
    Ftp.build_eprt(ftp_work);
    TEST_ASSERT_EQUAL_UINT(37u, FtpV.n);
    TEST_ASSERT_EQUAL_STRING("EPRT |2|1080::8:800:200C:417A|5282|\r\n", buf);
}

// RFC 959 sec 4.1.2: in PORT h1,h2,h3,h4,p1,p2, h1 is the high order 8 bits of the internet host
// address. The 16-bit port has the same 8-bit-field split.
//
// The case uses the published pair of RFC 2428, 132.235.1.2 : 6275. The port splits as follows:
//
// ```
// 6275 = 0x1883, p1 = 0x18 = 24, p2 = 0x83 = 131
// PORT 132,235,1,2,24,131
// ```
void test_port_command_splits_into_eight_bit_fields(void)
{
    static const embed_u8 IP[4] = {132, 235, 1, 2};
    char buf[64];
    FtpV.build_port_args.buf = buf;
    FtpV.build_port_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_port_args.ip = IP;
    FtpV.build_port_args.port = 6275;
    Ftp.build_port(ftp_work);
    TEST_ASSERT_EQUAL_UINT(25u, FtpV.n);
    TEST_ASSERT_EQUAL_STRING("PORT 132,235,1,2,24,131\r\n", buf);

    // the extremes of both fields, from the same definition
    static const embed_u8 ZERO[4] = {0, 0, 0, 0};
    FtpV.build_port_args.buf = buf;
    FtpV.build_port_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_port_args.ip = ZERO;
    FtpV.build_port_args.port = 0;
    Ftp.build_port(ftp_work);
    TEST_ASSERT_TRUE(FtpV.n > 0);
    TEST_ASSERT_EQUAL_STRING("PORT 0,0,0,0,0,0\r\n", buf);

    static const embed_u8 FULL[4] = {255, 255, 255, 255};
    FtpV.build_port_args.buf = buf;
    FtpV.build_port_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_port_args.ip = FULL;
    FtpV.build_port_args.port = 65535;
    Ftp.build_port(ftp_work);
    TEST_ASSERT_TRUE(FtpV.n > 0);
    TEST_ASSERT_EQUAL_STRING("PORT 255,255,255,255,255,255\r\n", buf);
}

// The 227 tuple decodes back to the address and port that PORT encodes: the same split, read the other way. The tuple
// 132,235,1,2,24,131 is the pair that the case above derives.
void test_pasv_tuple_decodes_to_the_same_pair(void)
{
    static const char REPLY[] = "227 Entering Passive Mode (132,235,1,2,24,131)\r\n";
    embed_u8 ip[4] = {0, 0, 0, 0};
    embed_u16 port = 0;
    FtpV.parse_pasv_args.buf = REPLY;
    FtpV.parse_pasv_args.len = EMBED_SIZEOF(REPLY) - 1;
    FtpV.parse_pasv_args.ip = ip;
    FtpV.parse_pasv_args.port = &port;
    Ftp.parse_pasv(ftp_work);
    TEST_ASSERT_TRUE(FtpV.ok);
    TEST_ASSERT_EQUAL_UINT8(132, ip[0]);
    TEST_ASSERT_EQUAL_UINT8(235, ip[1]);
    TEST_ASSERT_EQUAL_UINT8(1, ip[2]);
    TEST_ASSERT_EQUAL_UINT8(2, ip[3]);
    TEST_ASSERT_EQUAL_UINT16(6275, port);
}

// RFC 1123 sec 4.1.2.6: a client cannot expect the parentheses, and it looks for the first digit of the host number.
// The digits of the reply code are no part of it.
void test_pasv_needs_no_parentheses(void)
{
    static const char *const FORMS[] = {
        "227 Entering Passive Mode 132,235,1,2,24,131\r\n",
        "227 Entering Passive Mode. 132,235,1,2,24,131\r\n",
        "227 =132,235,1,2,24,131",
        "227 132,235,1,2,24,131\r\n",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(FORMS) / EMBED_SIZEOF(FORMS[0]); i++)
    {
        embed_u8 ip[4] = {0, 0, 0, 0};
        embed_u16 port = 0;
        FtpV.parse_pasv_args.buf = FORMS[i];
        FtpV.parse_pasv_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (FORMS[i]), .cap = MMGR_CARCER_MAX);
        FtpV.parse_pasv_args.ip = ip;
        FtpV.parse_pasv_args.port = &port;
        Ftp.parse_pasv(ftp_work);
        TEST_ASSERT_TRUE_MESSAGE(FtpV.ok, FORMS[i]);
        TEST_ASSERT_EQUAL_UINT8(132, ip[0]);
        TEST_ASSERT_EQUAL_UINT8(2, ip[3]);
        TEST_ASSERT_EQUAL_UINT16(6275, port);
    }
}

// Every field of the tuple is one 8-bit field. Thus 256 in any of them is not a tuple. The parser also refuses a tuple
// without a comma, a short tuple, and a text with no reply code in front.
void test_pasv_refuses_out_of_range_and_malformed_tuples(void)
{
    static const char *const BAD[] = {
        "227 Entering Passive Mode (256,0,0,1,4,1)\r\n",
        "227 Entering Passive Mode (10,0,0,1,256,1)\r\n",
        "227 Entering Passive Mode (10,0,0,1,4)\r\n",
        "227 Entering Passive Mode (10,0,0,1,4,)\r\n",
        "227 Entering Passive Mode (10.0.0.1,4,1)\r\n",
        "227 Entering Passive Mode ()\r\n",
        "227 Entering Passive Mode (10,0,0,1,4;1)\r\n",
        "227 Entering Passive Mode (10,0,0",
        "227 Entering Passive Mode (10,",
        "Entering Passive Mode (10,0,0,1,4,1)\r\n",
        "227",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        embed_u8 ip[4];
        embed_u16 port = 0;
        FtpV.parse_pasv_args.buf = BAD[i];
        FtpV.parse_pasv_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (BAD[i]), .cap = MMGR_CARCER_MAX);
        FtpV.parse_pasv_args.ip = ip;
        FtpV.parse_pasv_args.port = &port;
        Ftp.parse_pasv(ftp_work);
        TEST_ASSERT_FALSE_MESSAGE(FtpV.ok, BAD[i]);
    }
}

// RFC 2428 sec 3 gives this example response string, with the reply code 229 that the section fixes:
//
// ```
// Entering Extended Passive Mode (|||6446|)
// ```
void test_rfc2428_published_epsv_example(void)
{
    static const char REPLY[] = "229 Entering Extended Passive Mode (|||6446|)\r\n";
    embed_u16 port = 0;
    int code = 0;
    embed_word consumed = 0;
    FtpV.parse_epsv_args.buf = REPLY;
    FtpV.parse_epsv_args.len = EMBED_SIZEOF(REPLY) - 1;
    FtpV.parse_epsv_args.port = &port;
    Ftp.parse_epsv(ftp_work);
    TEST_ASSERT_TRUE(FtpV.ok);
    TEST_ASSERT_EQUAL_UINT16(6446, port);
    FtpV.parse_reply_args.buf = REPLY;
    FtpV.parse_reply_args.len = EMBED_SIZEOF(REPLY) - 1;
    FtpV.parse_reply_args.code = &code;
    FtpV.parse_reply_args.consumed = &consumed;
    Ftp.parse_reply(ftp_work);
    TEST_ASSERT_TRUE(FtpV.ok);
    TEST_ASSERT_EQUAL_INT(229, code);
}

// Sec 2: the delimiter character MUST be one of the ASCII characters in range 33-126 inclusive. The RFC recommends the
// character "|" (ASCII 124). The port reads the same with any delimiter.
void test_epsv_accepts_any_legal_delimiter(void)
{
    static const char *const FORMS[] = {
        "229 Entering Extended Passive Mode (|||6446|)\r\n",
        "229 Entering Extended Passive Mode (!!!6446!)\r\n",
        "229 Entering Extended Passive Mode (~~~6446~)\r\n",
        "229 Entering Extended Passive Mode (,,,6446,)\r\n",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(FORMS) / EMBED_SIZEOF(FORMS[0]); i++)
    {
        embed_u16 port = 0;
        FtpV.parse_epsv_args.buf = FORMS[i];
        FtpV.parse_epsv_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (FORMS[i]), .cap = MMGR_CARCER_MAX);
        FtpV.parse_epsv_args.port = &port;
        Ftp.parse_epsv(ftp_work);
        TEST_ASSERT_TRUE_MESSAGE(FtpV.ok, FORMS[i]);
        TEST_ASSERT_EQUAL_UINT16(6446, port);
    }
}

// The parser refuses a port past the 16-bit field, a reply without a field, and a reply without a parenthesis.
void test_epsv_refuses_malformed_replies(void)
{
    static const char *const BAD[] = {
        "229 Entering Extended Passive Mode (|||65536|)\r\n",
        "229 Entering Extended Passive Mode (||6446|)\r\n",
        "229 Entering Extended Passive Mode (|||xyz|)\r\n",
        "229 Entering Extended Passive Mode |||6446|\r\n",
        "229 Entering Extended Passive Mode (\r\n",
        "229 Entering Extended Passive Mode (|||6446)\r\n",
        "229 Entering Extended Passive Mode (|||6446|\r\n",
        "229 Entering Extended Passive Mode (|||6446",
        "229 Entering Extended Passive Mode (|1|10.0.0.1|6446|)\r\n",
        "229 Entering Extended Passive Mode (||!6446|)\r\n",
        "229 Entering Extended Passive Mode (   6446 )\r\n",
        "229 (\x7f\x7f\x7f"
        "6446\x7f)\r\n",
        "229 (||||)",
        "(|||",
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        embed_u16 port = 0;
        FtpV.parse_epsv_args.buf = BAD[i];
        FtpV.parse_epsv_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (BAD[i]), .cap = MMGR_CARCER_MAX);
        FtpV.parse_epsv_args.port = &port;
        Ftp.parse_epsv(ftp_work);
        TEST_ASSERT_FALSE_MESSAGE(FtpV.ok, BAD[i]);
    }
}

// Sec 4: a command is the verb, optionally SP and one argument, then the telnet end-of-line. A bare verb has no space
// at its end.
void test_command_line_form(void)
{
    char buf[64];
    FtpV.build_command_args.buf = buf;
    FtpV.build_command_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_command_args.verb = "PASV";
    FtpV.build_command_args.arg = EMBED_NULL;
    Ftp.build_command(ftp_work);
    TEST_ASSERT_EQUAL_UINT(6u, FtpV.n);
    TEST_ASSERT_EQUAL_STRING("PASV\r\n", buf);
    FtpV.build_command_args.buf = buf;
    FtpV.build_command_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_command_args.verb = "PASV";
    FtpV.build_command_args.arg = "";
    Ftp.build_command(ftp_work);
    TEST_ASSERT_EQUAL_UINT(6u, FtpV.n);
    TEST_ASSERT_EQUAL_STRING("PASV\r\n", buf);

    FtpV.build_command_args.buf = buf;
    FtpV.build_command_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_command_args.verb = "USER";
    FtpV.build_command_args.arg = "anonymous";
    Ftp.build_command(ftp_work);
    TEST_ASSERT_EQUAL_UINT(16u, FtpV.n);
    TEST_ASSERT_EQUAL_STRING("USER anonymous\r\n", buf);

    // an argument may itself contain spaces; sec 5.3 makes the whole tail the argument
    FtpV.build_command_args.buf = buf;
    FtpV.build_command_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_command_args.verb = "STOR";
    FtpV.build_command_args.arg = "my program.nc";
    Ftp.build_command(ftp_work);
    TEST_ASSERT_TRUE(FtpV.n > 0);
    TEST_ASSERT_EQUAL_STRING("STOR my program.nc\r\n", buf);
}

// RFC 959 sec 4.2: "There are five values for the first digit of the reply code: 1yz Positive
// Preliminary ... 2yz Positive Completion ... 3yz Positive Intermediate ... 4yz Transient Negative
// Completion ... 5yz Permanent Negative Completion". Only 2yz is a completed request.
void test_reply_class_follows_the_first_digit(void)
{
    TEST_ASSERT_EQUAL_INT(1, protocore_ftp_reply_class(150)); // File status okay; about to open
    TEST_ASSERT_EQUAL_INT(2, protocore_ftp_reply_class(200));
    TEST_ASSERT_EQUAL_INT(2, protocore_ftp_reply_class(226)); // Closing data connection
    TEST_ASSERT_EQUAL_INT(3, protocore_ftp_reply_class(331)); // User name okay, need password
    TEST_ASSERT_EQUAL_INT(4, protocore_ftp_reply_class(421)); // Service not available
    TEST_ASSERT_EQUAL_INT(5, protocore_ftp_reply_class(550)); // Requested action not taken

    TEST_ASSERT_TRUE(protocore_ftp_reply_ok(200));
    TEST_ASSERT_TRUE(protocore_ftp_reply_ok(227));
    TEST_ASSERT_TRUE(protocore_ftp_reply_ok(229));
    TEST_ASSERT_FALSE(protocore_ftp_reply_ok(150));
    TEST_ASSERT_FALSE(protocore_ftp_reply_ok(331));
    TEST_ASSERT_FALSE(protocore_ftp_reply_ok(550));

    // a code outside the three-digit range has no class
    TEST_ASSERT_EQUAL_INT(0, protocore_ftp_reply_class(99));
    TEST_ASSERT_EQUAL_INT(0, protocore_ftp_reply_class(600));
    TEST_ASSERT_EQUAL_INT(0, protocore_ftp_reply_class(0));
    TEST_ASSERT_EQUAL_INT(0, protocore_ftp_reply_class(-1));
}

// The builders refuse, and do not truncate. One octet short of the exact need, with the NUL, reports 0. A truncated
// command line goes out as a different command.
void test_builders_refuse_a_short_buffer(void)
{
    static const embed_u8 IP[4] = {132, 235, 1, 2};
    char buf[64];

    FtpV.build_command_args.buf = buf;
    FtpV.build_command_args.cap = 7;
    FtpV.build_command_args.verb = "PASV";
    FtpV.build_command_args.arg = EMBED_NULL;
    Ftp.build_command(ftp_work);
    TEST_ASSERT_EQUAL_UINT(6u, FtpV.n); // 6 + NUL
    FtpV.build_command_args.buf = buf;
    FtpV.build_command_args.cap = 6;
    FtpV.build_command_args.verb = "PASV";
    FtpV.build_command_args.arg = EMBED_NULL;
    Ftp.build_command(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);

    FtpV.build_port_args.buf = buf;
    FtpV.build_port_args.cap = 26;
    FtpV.build_port_args.ip = IP;
    FtpV.build_port_args.port = 6275;
    Ftp.build_port(ftp_work);
    TEST_ASSERT_EQUAL_UINT(25u, FtpV.n);
    FtpV.build_port_args.buf = buf;
    FtpV.build_port_args.cap = 25;
    FtpV.build_port_args.ip = IP;
    FtpV.build_port_args.port = 6275;
    Ftp.build_port(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);

    FtpV.build_eprt_args.buf = buf;
    FtpV.build_eprt_args.cap = 28;
    FtpV.build_eprt_args.ip_str = "132.235.1.2";
    FtpV.build_eprt_args.ipv6 = EMBED_FALSE;
    FtpV.build_eprt_args.port = 6275;
    Ftp.build_eprt(ftp_work);
    TEST_ASSERT_EQUAL_UINT(27u, FtpV.n);
    FtpV.build_eprt_args.buf = buf;
    FtpV.build_eprt_args.cap = 27;
    FtpV.build_eprt_args.ip_str = "132.235.1.2";
    FtpV.build_eprt_args.ipv6 = EMBED_FALSE;
    FtpV.build_eprt_args.port = 6275;
    Ftp.build_eprt(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);
}

// The builders refuse null and empty inputs, and do not write through them.
void test_builders_refuse_bad_arguments(void)
{
    static const embed_u8 IP[4] = {10, 0, 0, 1};
    char buf[64];
    FtpV.build_command_args.buf = EMBED_NULL;
    FtpV.build_command_args.cap = 64;
    FtpV.build_command_args.verb = "PASV";
    FtpV.build_command_args.arg = EMBED_NULL;
    Ftp.build_command(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);
    FtpV.build_command_args.buf = buf;
    FtpV.build_command_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_command_args.verb = EMBED_NULL;
    FtpV.build_command_args.arg = EMBED_NULL;
    Ftp.build_command(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);
    FtpV.build_command_args.buf = buf;
    FtpV.build_command_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_command_args.verb = "";
    FtpV.build_command_args.arg = EMBED_NULL;
    Ftp.build_command(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);
    FtpV.build_port_args.buf = EMBED_NULL;
    FtpV.build_port_args.cap = 64;
    FtpV.build_port_args.ip = IP;
    FtpV.build_port_args.port = 21;
    Ftp.build_port(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);
    FtpV.build_port_args.buf = buf;
    FtpV.build_port_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_port_args.ip = EMBED_NULL;
    FtpV.build_port_args.port = 21;
    Ftp.build_port(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);
    FtpV.build_eprt_args.buf = EMBED_NULL;
    FtpV.build_eprt_args.cap = 64;
    FtpV.build_eprt_args.ip_str = "10.0.0.1";
    FtpV.build_eprt_args.ipv6 = EMBED_FALSE;
    FtpV.build_eprt_args.port = 21;
    Ftp.build_eprt(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);
    FtpV.build_eprt_args.buf = buf;
    FtpV.build_eprt_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_eprt_args.ip_str = EMBED_NULL;
    FtpV.build_eprt_args.ipv6 = EMBED_FALSE;
    FtpV.build_eprt_args.port = 21;
    Ftp.build_eprt(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);
    FtpV.build_eprt_args.buf = buf;
    FtpV.build_eprt_args.cap = EMBED_SIZEOF(buf);
    FtpV.build_eprt_args.ip_str = "";
    FtpV.build_eprt_args.ipv6 = EMBED_FALSE;
    FtpV.build_eprt_args.port = 21;
    Ftp.build_eprt(ftp_work);
    TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);
}

// The parsers refuse null arguments, and do not dereference them.
void test_parsers_refuse_null_arguments(void)
{
    static const char REPLY[] = "227 Entering Passive Mode (10,0,0,1,4,1)\r\n";
    embed_u8 ip[4];
    embed_u16 port = 0;
    int code = 0;
    embed_word consumed = 0;
    FtpV.parse_reply_args.buf = EMBED_NULL;
    FtpV.parse_reply_args.len = 10;
    FtpV.parse_reply_args.code = &code;
    FtpV.parse_reply_args.consumed = &consumed;
    Ftp.parse_reply(ftp_work);
    TEST_ASSERT_FALSE(FtpV.ok);
    FtpV.parse_pasv_args.buf = EMBED_NULL;
    FtpV.parse_pasv_args.len = 10;
    FtpV.parse_pasv_args.ip = ip;
    FtpV.parse_pasv_args.port = &port;
    Ftp.parse_pasv(ftp_work);
    TEST_ASSERT_FALSE(FtpV.ok);
    FtpV.parse_pasv_args.buf = REPLY;
    FtpV.parse_pasv_args.len = EMBED_SIZEOF(REPLY) - 1;
    FtpV.parse_pasv_args.ip = EMBED_NULL;
    FtpV.parse_pasv_args.port = &port;
    Ftp.parse_pasv(ftp_work);
    TEST_ASSERT_FALSE(FtpV.ok);
    FtpV.parse_pasv_args.buf = REPLY;
    FtpV.parse_pasv_args.len = EMBED_SIZEOF(REPLY) - 1;
    FtpV.parse_pasv_args.ip = ip;
    FtpV.parse_pasv_args.port = EMBED_NULL;
    Ftp.parse_pasv(ftp_work);
    TEST_ASSERT_FALSE(FtpV.ok);
    FtpV.parse_epsv_args.buf = EMBED_NULL;
    FtpV.parse_epsv_args.len = 10;
    FtpV.parse_epsv_args.port = &port;
    Ftp.parse_epsv(ftp_work);
    TEST_ASSERT_FALSE(FtpV.ok);
    FtpV.parse_epsv_args.buf = REPLY;
    FtpV.parse_epsv_args.len = EMBED_SIZEOF(REPLY) - 1;
    FtpV.parse_epsv_args.port = EMBED_NULL;
    Ftp.parse_epsv(ftp_work);
    TEST_ASSERT_FALSE(FtpV.ok);
}

// RFC 959 sec 4.2: a reply starts with three digits. The octets beside the digits are none, in each of the three
// places.
void test_a_reply_code_has_three_digits(void)
{
    static const char *const BAD[] = {"/20 a\r\n", ":20 a\r\n", "2/0 a\r\n", "2:0 a\r\n", "22/ a\r\n", "22: a\r\n"};
    int code = 0;
    embed_word consumed = 0;
    FtpV.parse_reply_args.code = &code;
    FtpV.parse_reply_args.consumed = &consumed;
    for (embed_word i = 0; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        FtpV.parse_reply_args.buf = BAD[i];
        FtpV.parse_reply_args.len = 7u;
        Ftp.parse_reply(ftp_work);
        TEST_ASSERT_FALSE_MESSAGE(FtpV.ok, BAD[i]);
    }
}

// RFC 959 sec 4.2: the last line of a long reply has the code of the first one and a space. A line with the code and a
// hyphen is a part of the text. Each shorter count of the octets has no whole reply.
void test_each_cut_of_a_reply_needs_more(void)
{
    static const char *const REPLIES[] = {"220 ready\r\n", "220-one\r\n220-two\r\n 220 three\r\n220 end\r\n"};
    int code = 0;
    embed_word consumed = 0;
    FtpV.parse_reply_args.code = &code;
    FtpV.parse_reply_args.consumed = &consumed;
    for (embed_word i = 0; i < EMBED_SIZEOF(REPLIES) / EMBED_SIZEOF(REPLIES[0]); i++)
    {
        const embed_word whole = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = REPLIES[i], .cap = MMGR_CARCER_MAX);
        FtpV.parse_reply_args.buf = REPLIES[i];
        for (embed_word len = 0; len < whole; len++)
        {
            FtpV.parse_reply_args.len = len;
            Ftp.parse_reply(ftp_work);
            TEST_ASSERT_FALSE(FtpV.ok);
        }
        FtpV.parse_reply_args.len = whole;
        Ftp.parse_reply(ftp_work);
        TEST_ASSERT_TRUE(FtpV.ok);
        TEST_ASSERT_EQUAL_INT(220, code);
        TEST_ASSERT_EQUAL_UINT(whole, consumed);
    }
}

// A command that does not fit gives no octets, at each smaller size of the buffer.
void test_the_address_commands_refuse_each_short_buffer(void)
{
    static const embed_u8 IP[4] = {132, 235, 1, 2};
    char buf[64];
    FtpV.build_port_args.buf = buf;
    FtpV.build_port_args.ip = IP;
    FtpV.build_port_args.port = 6275;
    FtpV.build_port_args.cap = EMBED_SIZEOF(buf);
    Ftp.build_port(ftp_work);
    const embed_word port_len = FtpV.n;
    TEST_ASSERT_TRUE(port_len > 0u);
    for (embed_word cap = 0; cap <= port_len; cap++)
    {
        FtpV.build_port_args.cap = cap;
        Ftp.build_port(ftp_work);
        TEST_ASSERT_EQUAL_UINT(0u, FtpV.n);
    }
}
