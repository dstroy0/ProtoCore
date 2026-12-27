// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the NTLMSSP message codec (network_drivers/application/smb/ntlmssp.h).
//
// MS-NLMP section 4.2 prints complete NTLMSSP messages octet for octet: 4.2.4.3 gives the
// CHALLENGE_MESSAGE and the AUTHENTICATE_MESSAGE of the NTLMv2 example, and 4.2.2.3 / 4.2.3.3 give
// the NTLMv1 ones. Those dumps are the oracle here. The cases check the field offsets, the
// little-endian Len/MaxLen/BufferOffset triplets and the UTF-16LE identity strings. They check them
// against the bytes that Microsoft published, and not against the output of this encoder.
//
// test_msnlmp_challenge_message is the main case. The CHALLENGE is the only message that this module
// parses, and it comes from the network. The later steps read their inputs out of it at the offsets
// of that dump. These inputs are the server challenge and the AV_PAIR blob of the NTLMv2 response.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/ntlmssp/ntlmssp.h"

#include <unity.h>

static embed_u8 ntlmssp_work[16]; // the borrow an entry takes; Ntlmssp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// MS-NLMP 4.2.4.3, the CHALLENGE_MESSAGE, transcribed from its hex dump.
static const embed_u8 CHALLENGE[104] = {
    0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x0c, 0x00, // 0x00
    0x38, 0x00, 0x00, 0x00, 0x33, 0x82, 0x8a, 0xe2, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, // 0x10
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00, 0x24, 0x00, 0x44, 0x00, 0x00, 0x00, // 0x20
    0x06, 0x00, 0x70, 0x17, 0x00, 0x00, 0x00, 0x0f, 0x53, 0x00, 0x65, 0x00, 0x72, 0x00, 0x76, 0x00, // 0x30
    0x65, 0x00, 0x72, 0x00, 0x02, 0x00, 0x0c, 0x00, 0x44, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00, // 0x40
    0x69, 0x00, 0x6e, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x53, 0x00, 0x65, 0x00, 0x72, 0x00, 0x76, 0x00, // 0x50
    0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00                                                  // 0x60
};

static embed_u16 le16(const embed_u8 *p)
{
    return (embed_u16)(p[0] | (p[1] << 8));
}
static embed_u32 le32(const embed_u8 *p)
{
    return (embed_u32)p[0] | ((embed_u32)p[1] << 8) | ((embed_u32)p[2] << 16) | ((embed_u32)p[3] << 24);
}

// MS-NLMP 2.2.1.2 lays the CHALLENGE_MESSAGE out as Signature(8) @0, MessageType(4) @8,
// TargetNameFields(8) @12, NegotiateFlags(4) @20, ServerChallenge(8) @24, Reserved(8) @32,
// TargetInfoFields(8) @40, Version(8) @48, Payload @56. Reading 4.2.4.3's dump at those offsets:
//
// ```
//   @0  "NTLMSSP\0"                          @20 33 82 8a e2   NegotiateFlags
//   @8  02 00 00 00  MessageType = 2         @24 01 23 45 67 89 ab cd ef   ServerChallenge
//   @40 24 00 24 00 44 00 00 00              TargetInfo: Len 0x24 = 36, at offset 0x44 = 68
// ```
void test_msnlmp_challenge_message(void)
{
    NtlmChallenge c;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&c), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(c)));
    embed_bool ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, CHALLENGE, EMBED_SIZEOF(CHALLENGE), &c);
    TEST_ASSERT_TRUE(ntlmssp_ok);

    static const embed_u8 WANT_CHALLENGE[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT_CHALLENGE, c.server_challenge, EMBED_SIZEOF(WANT_CHALLENGE));
    TEST_ASSERT_EQUAL_HEX32(0xe28a8233u, c.flags);
    TEST_ASSERT_EQUAL_UINT16(36, c.target_info_len);
    TEST_ASSERT_EQUAL_PTR(CHALLENGE + 68, c.target_info);

    // The blob at offset 68 is the AV_PAIR list of 4.2.4.3: MsvAvNbDomainName "Domain",
    // MsvAvNbComputerName "Server", MsvAvEOL.
    static const embed_u8 WANT_TI[36] = {0x02, 0x00, 0x0c, 0x00, 0x44, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00,
                                         0x69, 0x00, 0x6e, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x53, 0x00, 0x65, 0x00,
                                         0x72, 0x00, 0x76, 0x00, 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT_TI, c.target_info, EMBED_SIZEOF(WANT_TI));
}

// MS-NLMP 2.2.1.1: the NEGOTIATE_MESSAGE is Signature(8), MessageType(4) = 1, NegotiateFlags(4),
// DomainNameFields(8), WorkstationFields(8) - 32 octets when both name fields are empty. A field
// triplet is Len(2), MaxLen(2), BufferOffset(4), all little-endian. An absent name is Len 0, and its
// offset points at the start of the payload.
void test_negotiate_message_layout(void)
{
    embed_u8 buf[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(buf)));
    embed_word ntlmssp_n = Ntlmssp.build_negotiate(ntlmssp_work, buf, EMBED_SIZEOF(buf), NTLMSSP_CLIENT_DEFAULT_FLAGS);
    embed_word n = ntlmssp_n;
    TEST_ASSERT_EQUAL_size_t(32, n);

    TEST_ASSERT_EQUAL_HEX8_ARRAY("NTLMSSP\0", buf, 8);
    TEST_ASSERT_EQUAL_UINT32(1, le32(buf + 8));
    TEST_ASSERT_EQUAL_HEX32(NTLMSSP_CLIENT_DEFAULT_FLAGS, le32(buf + 12));

    TEST_ASSERT_EQUAL_UINT16(0, le16(buf + 16));  // DomainName Len
    TEST_ASSERT_EQUAL_UINT16(0, le16(buf + 18));  // DomainName MaxLen
    TEST_ASSERT_EQUAL_UINT32(32, le32(buf + 20)); // DomainName BufferOffset
    TEST_ASSERT_EQUAL_UINT16(0, le16(buf + 24));
    TEST_ASSERT_EQUAL_UINT16(0, le16(buf + 26));
    TEST_ASSERT_EQUAL_UINT32(32, le32(buf + 28));

    TEST_ASSERT_EQUAL_HEX8(0xEE, buf[32]); // nothing past the fixed part
    ntlmssp_n = Ntlmssp.build_negotiate(ntlmssp_work, buf, 31, 0);
    TEST_ASSERT_EQUAL_size_t(0, ntlmssp_n);
    ntlmssp_n = Ntlmssp.build_negotiate(ntlmssp_work, buf, 32, 0);
    TEST_ASSERT_EQUAL_size_t(32, ntlmssp_n);
    ntlmssp_n = Ntlmssp.build_negotiate(ntlmssp_work, EMBED_NULL, 64, 0);
    TEST_ASSERT_EQUAL_size_t(0, ntlmssp_n);
}

// MS-NLMP 2.2.2.5 assigns the NegotiateFlags bits. The default set a v2 client offers is
// Unicode | RequestTarget | NTLM | AlwaysSign | ExtendedSessionSecurity. The sum of those bits is
// 0x00088205: 0x00000001 + 0x00000004 + 0x00000200 + 0x00008000 + 0x00080000.
void test_negotiate_flag_bits(void)
{
    TEST_ASSERT_EQUAL_HEX32(0x00000001u, NTLMSSP_NEGOTIATE_UNICODE);
    TEST_ASSERT_EQUAL_HEX32(0x00000004u, NTLMSSP_REQUEST_TARGET);
    TEST_ASSERT_EQUAL_HEX32(0x00000200u, NTLMSSP_NEGOTIATE_NTLM);
    TEST_ASSERT_EQUAL_HEX32(0x00008000u, NTLMSSP_NEGOTIATE_ALWAYS_SIGN);
    TEST_ASSERT_EQUAL_HEX32(0x00080000u, NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY);
    TEST_ASSERT_EQUAL_HEX32(0x00800000u, NTLMSSP_NEGOTIATE_TARGET_INFO);
    TEST_ASSERT_EQUAL_HEX32(0x02000000u, NTLMSSP_NEGOTIATE_VERSION);
    TEST_ASSERT_EQUAL_HEX32(0x20000000u, NTLMSSP_NEGOTIATE_128);
    TEST_ASSERT_EQUAL_HEX32(0x80000000u, NTLMSSP_NEGOTIATE_56);

    TEST_ASSERT_EQUAL_HEX32(0x00088205u, NTLMSSP_CLIENT_DEFAULT_FLAGS);

    // The example server's flags (0xe28a8233) carry Unicode, NTLM, ExtendedSessionSecurity and TargetInfo. An NTLMv2
    // exchange needs these flags.
    static const embed_u32 SERVER_FLAGS = 0xe28a8233u;
    TEST_ASSERT_TRUE((SERVER_FLAGS & NTLMSSP_NEGOTIATE_UNICODE) != 0);
    TEST_ASSERT_TRUE((SERVER_FLAGS & NTLMSSP_NEGOTIATE_NTLM) != 0);
    TEST_ASSERT_TRUE((SERVER_FLAGS & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY) != 0);
    TEST_ASSERT_TRUE((SERVER_FLAGS & NTLMSSP_NEGOTIATE_TARGET_INFO) != 0);
}

// Read the field triplet at @p at and check that it locates @p want inside the message. Len and
// MaxLen both equal the length of the value, and BufferOffset points at the value. MS-NLMP 2.2.1.3
// gives each field its own location this way. Thus the payload order is the sender's choice and only the
// triplet has to agree with it.
static void assert_field(const embed_u8 *msg, embed_word msg_len, embed_word at, const embed_u8 *want,
                         embed_word want_len)
{
    TEST_ASSERT_EQUAL_UINT16(want_len, le16(msg + at));
    TEST_ASSERT_EQUAL_UINT16(want_len, le16(msg + at + 2));
    embed_u32 off = le32(msg + at + 4);
    TEST_ASSERT_TRUE((embed_word)off + want_len <= msg_len);
    if (want_len)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, msg + off, want_len);
    }
}

// MS-NLMP 2.2.1.3 lays the AUTHENTICATE_MESSAGE out as Signature(8) @0, MessageType(4) = 3 @8, then
// the LmChallengeResponse @12, NtChallengeResponse @20, DomainName @28, UserName @36, Workstation
// @44 and EncryptedRandomSessionKey @52 field triplets, NegotiateFlags @60, and the payload after.
// The values below are 4.2.4.3's own: its 24-octet LmChallengeResponse, its 84-octet
// NtChallengeResponse, "Domain", "User" and "COMPUTER" in UTF-16LE, and its NegotiateFlags.
void test_msnlmp_authenticate_message(void)
{
    static const embed_u8 LM_RESP[24] = {0x86, 0xc3, 0x50, 0x97, 0xac, 0x9c, 0xec, 0x10, 0x25, 0x54, 0x76, 0x4a,
                                         0x57, 0xcc, 0xcc, 0x19, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa};
    static const embed_u8 NT_RESP[84] = {
        0x68, 0xcd, 0x0a, 0xb8, 0x51, 0xe5, 0x1c, 0x96, 0xaa, 0xbc, 0x92, 0x7b, 0xeb, 0xef, 0x6a, 0x1c, 0x01,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xaa,
        0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x0c, 0x00, 0x44, 0x00, 0x6f,
        0x00, 0x6d, 0x00, 0x61, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x53, 0x00, 0x65, 0x00,
        0x72, 0x00, 0x76, 0x00, 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    // MS-NLMP 4.2.1 Common Values, UTF-16LE: "Domain", "User" and the workstation "COMPUTER".
    static const embed_u8 DOMAIN_U16[12] = {0x44, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00, 0x69, 0x00, 0x6e, 0x00};
    static const embed_u8 USER_U16[8] = {0x55, 0x00, 0x73, 0x00, 0x65, 0x00, 0x72, 0x00};
    static const embed_u8 COMPUTER_U16[16] = {0x43, 0x00, 0x4f, 0x00, 0x4d, 0x00, 0x50, 0x00,
                                              0x55, 0x00, 0x54, 0x00, 0x45, 0x00, 0x52, 0x00};

    embed_u8 buf[512];
    embed_word ntlmssp_n =
        Ntlmssp.build_authenticate(ntlmssp_work, buf, EMBED_SIZEOF(buf), LM_RESP, EMBED_SIZEOF(LM_RESP), NT_RESP,
                                   EMBED_SIZEOF(NT_RESP), "Domain", "User", "COMPUTER", 0xe2888235u, EMBED_FALSE);
    embed_word n = ntlmssp_n;
    // 64 fixed + 24 LM + 84 NT + 12 "Domain" + 8 "User" + 16 "COMPUTER" = 208, no key exchange.
    TEST_ASSERT_EQUAL_size_t(208, n);

    TEST_ASSERT_EQUAL_HEX8_ARRAY("NTLMSSP\0", buf, 8);
    TEST_ASSERT_EQUAL_UINT32(3, le32(buf + 8));
    TEST_ASSERT_EQUAL_HEX32(0xe2888235u, le32(buf + 60));

    assert_field(buf, n, 12, LM_RESP, EMBED_SIZEOF(LM_RESP));
    assert_field(buf, n, 20, NT_RESP, EMBED_SIZEOF(NT_RESP));
    assert_field(buf, n, 28, DOMAIN_U16, EMBED_SIZEOF(DOMAIN_U16));
    assert_field(buf, n, 36, USER_U16, EMBED_SIZEOF(USER_U16));
    assert_field(buf, n, 44, COMPUTER_U16, EMBED_SIZEOF(COMPUTER_U16));
    assert_field(buf, n, 52, EMBED_NULL, 0); // EncryptedRandomSessionKey: none negotiated

    // Every payload lands past the fixed part and inside the message.
    for (embed_word at = 12; at <= 52; at += 8)
    {
        embed_u32 off = le32(buf + at + 4);
        TEST_ASSERT_TRUE(off >= 64);
        TEST_ASSERT_TRUE((embed_word)off + le16(buf + at) <= n);
    }
}

// MS-NLMP 2.2.1.3: with a MIC the fixed part grows by the 8-octet Version and the 16-octet MIC. Thus
// the payload starts at 88 instead of 64. 3.1.5.1.2 requires a zero MIC field while the caller takes
// the digest over the three messages. The MsvAvFlags bit of 2.2.2.10 tells the server of the MIC. The
// caller can honor that only with NTLMSSP_NEGOTIATE_VERSION in the flags too.
void test_authenticate_with_mic_reserves_version_and_mic(void)
{
    static const embed_u8 NT_RESP[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    embed_u8 buf[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(buf)));
    embed_word ntlmssp_n =
        Ntlmssp.build_authenticate(ntlmssp_work, buf, EMBED_SIZEOF(buf), EMBED_NULL, 0, NT_RESP, EMBED_SIZEOF(NT_RESP),
                                   "D", "U", EMBED_NULL, NTLMSSP_CLIENT_DEFAULT_FLAGS, EMBED_TRUE);
    embed_word n = ntlmssp_n;
    // 88 fixed + 0 LM + 8 NT + 2 "D" + 2 "U" + 0 workstation = 100
    TEST_ASSERT_EQUAL_size_t(100, n);

    // Every payload now starts past the 88-octet fixed part.
    assert_field(buf, n, 20, NT_RESP, EMBED_SIZEOF(NT_RESP));
    for (embed_word at = 12; at <= 52; at += 8)
    {
        TEST_ASSERT_TRUE(le32(buf + at + 4) >= 88);
    }

    TEST_ASSERT_EQUAL_UINT(72u, PROTOCORE_NTLMSSP_MIC_OFFSET);
    TEST_ASSERT_EQUAL_UINT(16u, PROTOCORE_NTLMSSP_MIC_LEN);
    for (embed_word i = 0; i < PROTOCORE_NTLMSSP_MIC_LEN; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, buf[PROTOCORE_NTLMSSP_MIC_OFFSET + i]);
    }

    // The Version field is present. Thus the flags must include it, whatever the caller passed.
    TEST_ASSERT_TRUE((le32(buf + 60) & NTLMSSP_NEGOTIATE_VERSION) != 0);

    // Without a MIC the fixed part is 64, and it holds neither field.
    ntlmssp_n =
        Ntlmssp.build_authenticate(ntlmssp_work, buf, EMBED_SIZEOF(buf), EMBED_NULL, 0, NT_RESP, EMBED_SIZEOF(NT_RESP),
                                   "D", "U", EMBED_NULL, NTLMSSP_CLIENT_DEFAULT_FLAGS, EMBED_FALSE);
    n = ntlmssp_n;
    TEST_ASSERT_EQUAL_size_t(76, n); // 64 + 8 + 2 + 2
    assert_field(buf, n, 20, NT_RESP, EMBED_SIZEOF(NT_RESP));
    for (embed_word at = 12; at <= 52; at += 8)
    {
        TEST_ASSERT_TRUE(le32(buf + at + 4) >= 64);
    }
    TEST_ASSERT_TRUE((le32(buf + 60) & NTLMSSP_NEGOTIATE_VERSION) == 0);
}

// MS-NLMP sec 2.2.1.3: the names are in UTF-16LE when the flags have NTLMSSP_NEGOTIATE_UNICODE. A name that is not
// UTF-8 has no such form.
void test_the_names_go_out_as_characters(void)
{
    static const embed_u8 NT_RESP[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const embed_u8 USER_UNITS[4] = {0x4Au, 0x00u, 0xFCu, 0x00u};
    static const embed_u8 DOMAIN_UNITS[4] = {0x3Cu, 0xD8u, 0x89u, 0xDFu}; // U+1F389
    static const embed_u8 STATION_UNITS[2] = {0xACu, 0x20u};
    static const char *const NAMES[3] = {"\xF0\x9F\x8E\x89", "J\xC3\xBC", "\xE2\x82\xAC"};
    embed_u8 buf[256];
    const embed_word length =
        Ntlmssp.build_authenticate(ntlmssp_work, buf, EMBED_SIZEOF(buf), EMBED_NULL, 0, NT_RESP, EMBED_SIZEOF(NT_RESP),
                                   NAMES[0], NAMES[1], NAMES[2], NTLMSSP_CLIENT_DEFAULT_FLAGS, EMBED_FALSE);
    TEST_ASSERT_EQUAL_size_t(64u + 8u + 4u + 4u + 2u, length);
    assert_field(buf, length, 28, DOMAIN_UNITS, EMBED_SIZEOF(DOMAIN_UNITS));
    assert_field(buf, length, 36, USER_UNITS, EMBED_SIZEOF(USER_UNITS));
    assert_field(buf, length, 44, STATION_UNITS, EMBED_SIZEOF(STATION_UNITS));
    for (embed_word bad = 0u; bad < 3u; bad++)
    {
        TEST_ASSERT_EQUAL_size_t(
            0u, Ntlmssp.build_authenticate(ntlmssp_work, buf, EMBED_SIZEOF(buf), EMBED_NULL, 0, NT_RESP,
                                           EMBED_SIZEOF(NT_RESP), bad == 0u ? "\xFC" : NAMES[0],
                                           bad == 1u ? "\xFC" : NAMES[1], bad == 2u ? "\xFC" : NAMES[2],
                                           NTLMSSP_CLIENT_DEFAULT_FLAGS, EMBED_FALSE));
    }
}

// The CHALLENGE arrives from the network. Thus each fault must be a refusal. The faults are a bad
// signature, the wrong MessageType and a message too short for the fixed fields. A TargetInfoFields
// triplet that points outside the message is also a fault.
void test_challenge_parse_fails_closed(void)
{
    NtlmChallenge c;
    embed_u8 bad[EMBED_SIZEOF(CHALLENGE)];

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (CHALLENGE), .bytes = (EMBED_SIZEOF(bad)));
    bad[0] = 'X'; // signature
    embed_bool ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, bad, EMBED_SIZEOF(bad), &c);
    TEST_ASSERT_FALSE(ntlmssp_ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (CHALLENGE), .bytes = (EMBED_SIZEOF(bad)));
    bad[8] = 3; // MessageType 3 is an AUTHENTICATE, not a CHALLENGE
    ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, bad, EMBED_SIZEOF(bad), &c);
    TEST_ASSERT_FALSE(ntlmssp_ok);

    // Shorter than the fixed fields through TargetInfoFields (48 octets), and short of what the
    // TargetInfoFields triplet says the message carries (68 + 36 = 104).
    ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, CHALLENGE, 47, &c);
    TEST_ASSERT_FALSE(ntlmssp_ok);
    ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, CHALLENGE, 48, &c);
    TEST_ASSERT_FALSE(ntlmssp_ok);
    ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, CHALLENGE, EMBED_SIZEOF(CHALLENGE) - 1, &c);
    TEST_ASSERT_FALSE(ntlmssp_ok);
    ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, CHALLENGE, EMBED_SIZEOF(CHALLENGE), &c);
    TEST_ASSERT_TRUE(ntlmssp_ok);

    // A target-info offset past the end of the message.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (CHALLENGE), .bytes = (EMBED_SIZEOF(bad)));
    bad[44] = 0xFF;
    bad[45] = 0xFF;
    ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, bad, EMBED_SIZEOF(bad), &c);
    TEST_ASSERT_FALSE(ntlmssp_ok);

    // A target-info length that runs past the end.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (CHALLENGE), .bytes = (EMBED_SIZEOF(bad)));
    bad[40] = 0xFF;
    bad[41] = 0x00;
    ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, bad, EMBED_SIZEOF(bad), &c);
    TEST_ASSERT_FALSE(ntlmssp_ok);

    ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, EMBED_NULL, EMBED_SIZEOF(CHALLENGE), &c);
    TEST_ASSERT_FALSE(ntlmssp_ok);
    ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, CHALLENGE, EMBED_SIZEOF(CHALLENGE), EMBED_NULL);
    TEST_ASSERT_FALSE(ntlmssp_ok);
}

// A CHALLENGE with TargetInfoLen 0 is legal - the server simply offered no AV_PAIRs - and must
// report an absent blob and not a pointer into the message.
void test_challenge_without_target_info(void)
{
    embed_u8 msg[56];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (msg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(msg)));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (msg), .src = ("NTLMSSP\0"), .bytes = (8));
    msg[8] = 2;
    msg[24] = 0xDE;
    msg[31] = 0xAD;

    NtlmChallenge c;
    c.target_info = CHALLENGE;
    c.target_info_len = 99;
    embed_bool ntlmssp_ok = Ntlmssp.parse_challenge(ntlmssp_work, msg, EMBED_SIZEOF(msg), &c);
    TEST_ASSERT_TRUE(ntlmssp_ok);
    TEST_ASSERT_NULL(c.target_info);
    TEST_ASSERT_EQUAL_UINT16(0, c.target_info_len);
    TEST_ASSERT_EQUAL_HEX8(0xDE, c.server_challenge[0]);
    TEST_ASSERT_EQUAL_HEX8(0xAD, c.server_challenge[7]);
}

// The build writes nothing when the destination cannot hold the whole AUTHENTICATE. A message whose
// field offsets point past its own end is worse than no message.
void test_authenticate_fails_closed(void)
{
    static const embed_u8 NT_RESP[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    embed_u8 buf[256];
    // 64 + 8 + 2 + 2 = 76 with no MIC.
    embed_word ntlmssp_n = Ntlmssp.build_authenticate(ntlmssp_work, buf, 75, EMBED_NULL, 0, NT_RESP,
                                                      EMBED_SIZEOF(NT_RESP), "D", "U", EMBED_NULL, 0, EMBED_FALSE);
    TEST_ASSERT_EQUAL_size_t(0, ntlmssp_n);
    ntlmssp_n = Ntlmssp.build_authenticate(ntlmssp_work, buf, 76, EMBED_NULL, 0, NT_RESP, EMBED_SIZEOF(NT_RESP), "D",
                                           "U", EMBED_NULL, 0, EMBED_FALSE);
    TEST_ASSERT_EQUAL_size_t(76, ntlmssp_n);
    ntlmssp_n = Ntlmssp.build_authenticate(ntlmssp_work, EMBED_NULL, 256, EMBED_NULL, 0, NT_RESP, EMBED_SIZEOF(NT_RESP),
                                           "D", "U", EMBED_NULL, 0, EMBED_FALSE);
    TEST_ASSERT_EQUAL_size_t(0, ntlmssp_n);
    // A response length without a response is a refusal. The message then holds no octets that the call did not
    // write.
    ntlmssp_n = Ntlmssp.build_authenticate(ntlmssp_work, buf, EMBED_SIZEOF(buf), EMBED_NULL, 4, NT_RESP,
                                           EMBED_SIZEOF(NT_RESP), "D", "U", EMBED_NULL, 0, EMBED_FALSE);
    TEST_ASSERT_EQUAL_size_t(0, ntlmssp_n);
    ntlmssp_n = Ntlmssp.build_authenticate(ntlmssp_work, buf, EMBED_SIZEOF(buf), EMBED_NULL, 0, EMBED_NULL,
                                           EMBED_SIZEOF(NT_RESP), "D", "U", EMBED_NULL, 0, EMBED_FALSE);
    TEST_ASSERT_EQUAL_size_t(0, ntlmssp_n);

    // With a MIC the fixed part alone is 88. Thus anything under that cannot hold the message.
    ntlmssp_n = Ntlmssp.build_authenticate(ntlmssp_work, buf, 87, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL,
                                           EMBED_NULL, 0, EMBED_TRUE);
    TEST_ASSERT_EQUAL_size_t(0, ntlmssp_n);
    ntlmssp_n = Ntlmssp.build_authenticate(ntlmssp_work, buf, 88, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL,
                                           EMBED_NULL, 0, EMBED_TRUE);
    TEST_ASSERT_EQUAL_size_t(88, ntlmssp_n);
}

// A null identity string is an absent field, not an empty one written somewhere unexpected: its
// triplet reports length 0 at the offset the payload reached.
void test_absent_identity_fields(void)
{
    embed_u8 buf[256];
    embed_word ntlmssp_n = Ntlmssp.build_authenticate(ntlmssp_work, buf, EMBED_SIZEOF(buf), EMBED_NULL, 0, EMBED_NULL,
                                                      0, EMBED_NULL, EMBED_NULL, EMBED_NULL, 0, EMBED_FALSE);
    embed_word n = ntlmssp_n;
    TEST_ASSERT_EQUAL_size_t(64, n);
    for (embed_word at = 12; at <= 52; at += 8)
    {
        TEST_ASSERT_EQUAL_UINT16(0, le16(buf + at));
        TEST_ASSERT_EQUAL_UINT16(0, le16(buf + at + 2));
        TEST_ASSERT_EQUAL_UINT32(64, le32(buf + at + 4));
    }
}

// MS-NLMP sec 2.2.1.2: TargetInfoBufferOffset has 32 bits. A sum with the offset wraps in 32 bits, and the parser must
// refuse it on each target.
void test_an_offset_near_two_to_the_32_is_refused(void)
{
    NtlmChallenge challenge;
    embed_u8 bad[EMBED_SIZEOF(CHALLENGE)];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = CHALLENGE, .bytes = EMBED_SIZEOF(bad));
    bad[44] = 0xFCu;
    bad[45] = 0xFFu;
    bad[46] = 0xFFu;
    bad[47] = 0xFFu;
    TEST_ASSERT_FALSE(Ntlmssp.parse_challenge(ntlmssp_work, bad, EMBED_SIZEOF(bad), &challenge));
}
