// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SMB2 client wire codec (network_drivers/application/smb/smb2.h).
//
// MS-SMB2 sec 2.2.1.2 prints the SYNC packet header field by field. It gives two values. The ProtocolId is
// 0x424D53FE, which is 0xFE, 'S', 'M', 'B' in network order. The StructureSize is 64.
// test_msnlmp_smb2_header_layout checks each offset in that diagram. The header opens each message that this module
// builds, and each message that it accepts. Thus a field at the wrong offset breaks the whole protocol at once.
//
// The other values come from MS-SMB2 sec 2.2.1.2 (command codes, Flags bits) and sec 2.2.4 (dialect revisions).
// Some come from sec 2.2.3 and 2.2.3.1 (NEGOTIATE and its contexts), sec 2.2.41 (TRANSFORM_HEADER) and sec 3.1.4.3
// (the AEAD nonce lengths).

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/smb2/smb2.h"
#include "server/core/worker/worker.h" // protocore_secure_guard: the pool of the KDF and of each AEAD

#include <unity.h>

static embed_u8 smb2_work[16]; // the borrow an entry takes; Smb2 never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u8 g_work[IDEMIP_SHA512_WORK_BYTES];

static embed_u16 le16(const embed_u8 *p)
{
    return (embed_u16)(p[0] | (p[1] << 8));
}
static embed_u32 le32(const embed_u8 *p)
{
    return (embed_u32)p[0] | ((embed_u32)p[1] << 8) | ((embed_u32)p[2] << 16) | ((embed_u32)p[3] << 24);
}
static embed_u64 le64(const embed_u8 *p)
{
    embed_u64 v = 0;
    for (int i = 7; i >= 0; i--)
    {
        v = (v << 8) | p[i];
    }
    return v;
}

// MS-SMB2 sec 2.2.1.2, offset by offset:
//
// ```
//   ProtocolId 4 @0   StructureSize 2 @4   CreditCharge 2 @6   Status 4 @8
//   Command 2 @12     CreditRequest 2 @14  Flags 4 @16         NextCommand 4 @20
//   MessageId 8 @24   Reserved 4 @32       TreeId 4 @36        SessionId 8 @40
//   Signature 16 @48                                            -> 64 octets
// ```
void test_msnlmp_smb2_header_layout(void)
{
    embed_u8 buf[PROTOCORE_SMB2_HEADER_SIZE];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(buf)));
    TEST_ASSERT_EQUAL_INT(64, PROTOCORE_SMB2_HEADER_SIZE);
    embed_word smb2_n = Smb2.build_header(smb2_work, buf, EMBED_SIZEOF(buf), SMB2_TREE_CONNECT, 0x0100,
                                          0x0123456789ABCDEFull, 0x11223344u, 0xFEDCBA9876543210ull);
    TEST_ASSERT_EQUAL_size_t(64, smb2_n);

    static const embed_u8 PROTOCOL_ID[4] = {0xFE, 'S', 'M', 'B'};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PROTOCOL_ID, buf, 4);
    TEST_ASSERT_EQUAL_HEX32(0x424D53FEu, le32(buf)); // the same four octets read as a little-endian u32
    TEST_ASSERT_EQUAL_UINT16(64, le16(buf + 4));
    TEST_ASSERT_EQUAL_UINT16(0, le16(buf + 6)); // CreditCharge, unused by this client
    TEST_ASSERT_EQUAL_UINT32(0, le32(buf + 8)); // Status, set to 0 in a request
    TEST_ASSERT_EQUAL_UINT16(SMB2_TREE_CONNECT, le16(buf + 12));
    TEST_ASSERT_EQUAL_UINT16(0x0100, le16(buf + 14));
    TEST_ASSERT_EQUAL_UINT32(0, le32(buf + 16)); // Flags: a request has no SERVER_TO_REDIR
    TEST_ASSERT_EQUAL_UINT32(0, le32(buf + 20)); // NextCommand: not a compounded request
    TEST_ASSERT_EQUAL_HEX64(0x0123456789ABCDEFull, le64(buf + 24));
    TEST_ASSERT_EQUAL_UINT32(0, le32(buf + 32)); // Reserved
    TEST_ASSERT_EQUAL_HEX32(0x11223344u, le32(buf + 36));
    TEST_ASSERT_EQUAL_HEX64(0xFEDCBA9876543210ull, le64(buf + 40));
    for (embed_word i = 48; i < 64; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x00, buf[i]); // "If the message is not signed, this field MUST be 0."
    }

    Smb2Header h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(h)));
    embed_bool smb2_ok = Smb2.parse_header(smb2_work, buf, EMBED_SIZEOF(buf), &h);
    TEST_ASSERT_TRUE(smb2_ok);
    TEST_ASSERT_EQUAL_INT(SMB2_TREE_CONNECT, h.command);
    TEST_ASSERT_EQUAL_UINT32(0, h.status);
    TEST_ASSERT_EQUAL_UINT32(0, h.flags);
    TEST_ASSERT_EQUAL_HEX64(0x0123456789ABCDEFull, h.message_id);
    TEST_ASSERT_EQUAL_HEX32(0x11223344u, h.tree_id);
    TEST_ASSERT_EQUAL_HEX64(0xFEDCBA9876543210ull, h.session_id);
    TEST_ASSERT_EQUAL_UINT16(0x0100, h.credit_response);
}

// sec 2.2.1.2 gives two checks that come before each other read: the ProtocolId and a
// StructureSize of 64. Either wrong, or a buffer shorter than the header, and there is no header.
void test_header_parse_fails_closed(void)
{
    embed_u8 buf[PROTOCORE_SMB2_HEADER_SIZE];
    Smb2Header h;
    embed_word smb2_n = Smb2.build_header(smb2_work, buf, EMBED_SIZEOF(buf), SMB2_NEGOTIATE, 1, 0, 0, 0);
    TEST_ASSERT_EQUAL_size_t(64, smb2_n);
    embed_bool smb2_ok = Smb2.parse_header(smb2_work, buf, EMBED_SIZEOF(buf), &h);
    TEST_ASSERT_TRUE(smb2_ok);

    smb2_ok = Smb2.parse_header(smb2_work, buf, 63, &h);
    TEST_ASSERT_FALSE(smb2_ok);

    embed_u8 bad[PROTOCORE_SMB2_HEADER_SIZE];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (buf), .bytes = (EMBED_SIZEOF(bad)));
    bad[0] = 0xFF; // not 0xFE
    smb2_ok = Smb2.parse_header(smb2_work, bad, EMBED_SIZEOF(bad), &h);
    TEST_ASSERT_FALSE(smb2_ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (buf), .bytes = (EMBED_SIZEOF(bad)));
    bad[1] = 'X'; // not 'S'
    smb2_ok = Smb2.parse_header(smb2_work, bad, EMBED_SIZEOF(bad), &h);
    TEST_ASSERT_FALSE(smb2_ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (buf), .bytes = (EMBED_SIZEOF(bad)));
    bad[4] = 65; // StructureSize
    smb2_ok = Smb2.parse_header(smb2_work, bad, EMBED_SIZEOF(bad), &h);
    TEST_ASSERT_FALSE(smb2_ok);

    smb2_ok = Smb2.parse_header(smb2_work, EMBED_NULL, 64, &h);
    TEST_ASSERT_FALSE(smb2_ok);
    smb2_ok = Smb2.parse_header(smb2_work, buf, 64, EMBED_NULL);
    TEST_ASSERT_FALSE(smb2_ok);
    smb2_n = Smb2.build_header(smb2_work, buf, 63, SMB2_NEGOTIATE, 1, 0, 0, 0);
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.build_header(smb2_work, EMBED_NULL, 64, SMB2_NEGOTIATE, 1, 0, 0, 0);
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
}

// The command codes of the Command table of sec 2.2.1.2, the dialect revisions of sec 2.2.4 and the Flags
// bits. The SecurityMode flags of sec 2.2.3, the SessionFlags of sec 2.2.6 and the ShareType of sec 2.2.10.
// The negotiate-context types of sec 2.2.3.1 and the cipher ids of sec 2.2.3.1.2.
void test_protocol_constants(void)
{
    TEST_ASSERT_EQUAL_UINT16(0x0000, SMB2_NEGOTIATE);
    TEST_ASSERT_EQUAL_UINT16(0x0001, SMB2_SESSION_SETUP);
    TEST_ASSERT_EQUAL_UINT16(0x0002, SMB2_LOGOFF);
    TEST_ASSERT_EQUAL_UINT16(0x0003, SMB2_TREE_CONNECT);
    TEST_ASSERT_EQUAL_UINT16(0x0004, SMB2_TREE_DISCONNECT);
    TEST_ASSERT_EQUAL_UINT16(0x0005, SMB2_CREATE);
    TEST_ASSERT_EQUAL_UINT16(0x0006, SMB2_CLOSE);
    TEST_ASSERT_EQUAL_UINT16(0x0008, SMB2_READ);
    TEST_ASSERT_EQUAL_UINT16(0x0009, SMB2_WRITE);

    TEST_ASSERT_EQUAL_UINT16(0x0202, SMB2_DIALECT_0202);
    TEST_ASSERT_EQUAL_UINT16(0x0210, SMB2_DIALECT_0210);
    TEST_ASSERT_EQUAL_UINT16(0x0300, SMB2_DIALECT_0300);
    TEST_ASSERT_EQUAL_UINT16(0x0302, SMB2_DIALECT_0302);
    TEST_ASSERT_EQUAL_UINT16(0x0311, SMB2_DIALECT_0311);

    TEST_ASSERT_EQUAL_HEX32(0x00000001u, SMB2_FLAGS_SERVER_TO_REDIR);
    TEST_ASSERT_EQUAL_HEX32(0x00000008u, SMB2_FLAGS_SIGNED);

    TEST_ASSERT_EQUAL_UINT16(0x0001, SMB2_NEGOTIATE_SIGNING_ENABLED);
    TEST_ASSERT_EQUAL_UINT16(0x0002, SMB2_NEGOTIATE_SIGNING_REQUIRED);

    TEST_ASSERT_EQUAL_UINT16(0x0001, SMB2_SESSION_FLAG_IS_GUEST);
    TEST_ASSERT_EQUAL_UINT16(0x0002, SMB2_SESSION_FLAG_IS_NULL);
    TEST_ASSERT_EQUAL_UINT16(0x0004, SMB2_SESSION_FLAG_ENCRYPT_DATA);

    TEST_ASSERT_EQUAL_UINT8(0x01, SMB2_SHARE_TYPE_DISK);
    TEST_ASSERT_EQUAL_UINT8(0x02, SMB2_SHARE_TYPE_PIPE);
    TEST_ASSERT_EQUAL_UINT8(0x03, SMB2_SHARE_TYPE_PRINT);

    TEST_ASSERT_EQUAL_UINT16(0x0001, SMB2_PREAUTH_INTEGRITY_CAPABILITIES);
    TEST_ASSERT_EQUAL_UINT16(0x0002, SMB2_ENCRYPTION_CAPABILITIES);
    TEST_ASSERT_EQUAL_UINT16(0x0008, SMB2_SIGNING_CAPABILITIES);
    TEST_ASSERT_EQUAL_UINT16(0x0001, SMB2_PREAUTH_INTEGRITY_SHA512);
    TEST_ASSERT_EQUAL_UINT16(0x0000, SMB2_SIGNING_HMAC_SHA256);
    TEST_ASSERT_EQUAL_UINT16(0x0001, SMB2_SIGNING_AES_CMAC);
    TEST_ASSERT_EQUAL_UINT16(0x0002, SMB2_SIGNING_AES_GMAC);

    TEST_ASSERT_EQUAL_UINT16(0x0001, SMB2_ENCRYPTION_AES128_CCM);
    TEST_ASSERT_EQUAL_UINT16(0x0002, SMB2_ENCRYPTION_AES128_GCM);
    TEST_ASSERT_EQUAL_UINT16(0x0003, SMB2_ENCRYPTION_AES256_CCM);
    TEST_ASSERT_EQUAL_UINT16(0x0004, SMB2_ENCRYPTION_AES256_GCM);
    TEST_ASSERT_EQUAL_HEX32(0x00000040u, SMB2_GLOBAL_CAP_ENCRYPTION);

    // MS-ERREF sec 2.3.1 status codes the SESSION_SETUP exchange turns on.
    TEST_ASSERT_EQUAL_HEX32(0x00000000u, SMB2_STATUS_SUCCESS);
    TEST_ASSERT_EQUAL_HEX32(0xC0000016u, SMB2_STATUS_MORE_PROCESSING_REQUIRED);
    TEST_ASSERT_EQUAL_HEX32(0xC0000011u, SMB2_STATUS_END_OF_FILE);
}

// MS-SMB2 sec 2.1: over Direct TCP a 4-octet header comes before each message. It is "Zero (1 byte)", then
// "StreamProtocolLength (3 bytes)" in network byte order. Thus a message of 0x123456 octets has the frame
// 00 12 34 56, and 24 bits is the largest length the field can name.
void test_direct_tcp_transport_framing(void)
{
    static const embed_u8 MSG[5] = {1, 2, 3, 4, 5};
    embed_u8 out[16];
    embed_word smb2_n = Smb2.transport_frame(smb2_work, out, EMBED_SIZEOF(out), MSG, EMBED_SIZEOF(MSG));
    embed_word n = smb2_n;
    TEST_ASSERT_EQUAL_size_t(9, n);
    static const embed_u8 WANT[9] = {0x00, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    embed_u32 smb2_u32 = Smb2.transport_len(smb2_work, out, n);
    TEST_ASSERT_EQUAL_UINT32(5, smb2_u32);

    // The three length octets are big-endian. Thus a value in all three octets reads one way only.
    static const embed_u8 BIG[4] = {0x00, 0x12, 0x34, 0x56};
    smb2_u32 = Smb2.transport_len(smb2_work, BIG, EMBED_SIZEOF(BIG));
    TEST_ASSERT_EQUAL_UINT32(0x123456u, smb2_u32);

    // A non-zero first octet is not a Direct TCP frame.
    static const embed_u8 BAD[4] = {0x01, 0x00, 0x00, 0x05};
    smb2_u32 = Smb2.transport_len(smb2_work, BAD, EMBED_SIZEOF(BAD));
    TEST_ASSERT_EQUAL_UINT32(0, smb2_u32);
    smb2_u32 = Smb2.transport_len(smb2_work, out, 3);
    TEST_ASSERT_EQUAL_UINT32(0, smb2_u32);
    smb2_u32 = Smb2.transport_len(smb2_work, EMBED_NULL, 4);
    TEST_ASSERT_EQUAL_UINT32(0, smb2_u32);

    // A length past 24 bits has no encoding, and the destination must hold prefix plus message.
    smb2_n = Smb2.transport_frame(smb2_work, out, EMBED_SIZEOF(out), MSG, 0x01000000u);
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.transport_frame(smb2_work, out, 8, MSG, EMBED_SIZEOF(MSG));
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.transport_frame(smb2_work, out, 9, MSG, EMBED_SIZEOF(MSG));
    TEST_ASSERT_EQUAL_size_t(9, smb2_n);
    smb2_n = Smb2.transport_frame(smb2_work, EMBED_NULL, 16, MSG, EMBED_SIZEOF(MSG));
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.transport_frame(smb2_work, out, 16, EMBED_NULL, EMBED_SIZEOF(MSG));
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
}

// MS-SMB2 sec 2.2.3: the NEGOTIATE request body is StructureSize(2) = 36, DialectCount(2),
// SecurityMode(2), Reserved(2), Capabilities(4), ClientGuid(16), ClientStartTime(8), then
// DialectCount 2-octet dialect revisions. The header is 64 octets. Thus a four-dialect request is
// 64 + 36 + 8 = 108.
void test_negotiate_request_body(void)
{
    static const embed_u8 GUID[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                      0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    embed_u8 buf[256];
    embed_word smb2_n = Smb2.build_negotiate(smb2_work, buf, EMBED_SIZEOF(buf), GUID, SMB2_NEGOTIATE_SIGNING_ENABLED);
    embed_word n = smb2_n;
    TEST_ASSERT_EQUAL_size_t(108, n);

    const embed_u8 *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    TEST_ASSERT_EQUAL_UINT16(36, le16(b + 0));
    TEST_ASSERT_EQUAL_UINT16(4, le16(b + 2));
    TEST_ASSERT_EQUAL_UINT16(SMB2_NEGOTIATE_SIGNING_ENABLED, le16(b + 4));
    TEST_ASSERT_EQUAL_UINT16(0, le16(b + 6)); // Reserved
    TEST_ASSERT_EQUAL_HEX8_ARRAY(GUID, b + 12, 16);
    TEST_ASSERT_EQUAL_UINT16(SMB2_DIALECT_0202, le16(b + 36));
    TEST_ASSERT_EQUAL_UINT16(SMB2_DIALECT_0210, le16(b + 38));
    TEST_ASSERT_EQUAL_UINT16(SMB2_DIALECT_0300, le16(b + 40));
    TEST_ASSERT_EQUAL_UINT16(SMB2_DIALECT_0302, le16(b + 42));

    // The header in front of it is a NEGOTIATE with no session and no tree, per sec 2.2.1.2.
    Smb2Header h;
    embed_bool smb2_ok = Smb2.parse_header(smb2_work, buf, n, &h);
    TEST_ASSERT_TRUE(smb2_ok);
    TEST_ASSERT_EQUAL_INT(SMB2_NEGOTIATE, h.command);
    TEST_ASSERT_EQUAL_HEX64(0, h.session_id);
    TEST_ASSERT_EQUAL_HEX32(0, h.tree_id);

    smb2_n = Smb2.build_negotiate(smb2_work, buf, 107, GUID, 0);
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.build_negotiate(smb2_work, buf, 108, GUID, 0);
    TEST_ASSERT_EQUAL_size_t(108, smb2_n);
    smb2_n = Smb2.build_negotiate(smb2_work, buf, EMBED_SIZEOF(buf), EMBED_NULL, 0);
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.build_negotiate(smb2_work, EMBED_NULL, EMBED_SIZEOF(buf), GUID, 0);
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
}

// MS-SMB2 sec 2.2.4: the NEGOTIATE response body opens with StructureSize(2) = 65, SecurityMode(2),
// DialectRevision(2), NegotiateContextCount(2), ServerGuid(16) and Capabilities(4). Then come MaxTransactSize(4),
// MaxReadSize(4), MaxWriteSize(4), SystemTime(8), ServerStartTime(8) and SecurityBufferOffset(2). Then come
// SecurityBufferLength(2), NegotiateContextOffset(4), and the security buffer at its offset.
void test_negotiate_response_parse(void)
{
    static const embed_u8 SERVER_GUID[16] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                                             0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
    static const embed_u8 SEC_BUF[6] = {'N', 'T', 'L', 'M', 0x01, 0x02};

    embed_u8 msg[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (msg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(msg)));
    embed_word smb2_n = Smb2.build_header(smb2_work, msg, EMBED_SIZEOF(msg), SMB2_NEGOTIATE, 1, 0, 0, 0);
    TEST_ASSERT_EQUAL_size_t(64, smb2_n);
    msg[16] = SMB2_FLAGS_SERVER_TO_REDIR; // a response

    embed_u8 *b = msg + 64;
    b[0] = 65; // StructureSize
    b[2] = SMB2_NEGOTIATE_SIGNING_ENABLED;
    b[4] = 0x11; // DialectRevision 0x0311
    b[5] = 0x03;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b + 8), .src = (SERVER_GUID), .bytes = (16));
    b[24] = 0x40; // Capabilities = SMB2_GLOBAL_CAP_ENCRYPTION
    b[28] = 0x00; // MaxTransactSize 0x00100000
    b[29] = 0x00;
    b[30] = 0x10;
    b[31] = 0x00;
    b[32] = 0x00; // MaxReadSize 0x00100000
    b[33] = 0x00;
    b[34] = 0x10;
    b[35] = 0x00;
    b[36] = 0x00; // MaxWriteSize 0x00100000
    b[37] = 0x00;
    b[38] = 0x10;
    b[39] = 0x00;
    const embed_u16 sec_off = 64 + 64; // SecurityBufferOffset counts from the start of the message
    b[56] = (embed_u8)(sec_off & 0xFF);
    b[57] = (embed_u8)(sec_off >> 8);
    b[58] = (embed_u8)EMBED_SIZEOF(SEC_BUF);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (msg + sec_off), .src = (SEC_BUF), .bytes = (EMBED_SIZEOF(SEC_BUF)));

    Smb2NegotiateResp r;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&r), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(r)));
    embed_bool smb2_ok = Smb2.parse_negotiate_response(smb2_work, msg, sec_off + EMBED_SIZEOF(SEC_BUF), &r);
    TEST_ASSERT_TRUE(smb2_ok);
    TEST_ASSERT_EQUAL_UINT16(SMB2_NEGOTIATE_SIGNING_ENABLED, r.security_mode);
    TEST_ASSERT_EQUAL_UINT16(SMB2_DIALECT_0311, r.dialect);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SERVER_GUID, r.server_guid, 16);
    TEST_ASSERT_EQUAL_HEX32(SMB2_GLOBAL_CAP_ENCRYPTION, r.capabilities);
    TEST_ASSERT_EQUAL_HEX32(0x00100000u, r.max_transact);
    TEST_ASSERT_EQUAL_HEX32(0x00100000u, r.max_read);
    TEST_ASSERT_EQUAL_HEX32(0x00100000u, r.max_write);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(SEC_BUF), r.sec_buf_len);
    TEST_ASSERT_EQUAL_PTR(msg + sec_off, r.sec_buf);

    // A StructureSize other than 65 is not a NEGOTIATE response body.
    b[0] = 64;
    smb2_ok = Smb2.parse_negotiate_response(smb2_work, msg, sec_off + EMBED_SIZEOF(SEC_BUF), &r);
    TEST_ASSERT_FALSE(smb2_ok);
    b[0] = 65;

    // The parse refuses a security buffer that runs past the message, and gives no pointer to it.
    b[58] = 0xFF;
    b[59] = 0xFF;
    smb2_ok = Smb2.parse_negotiate_response(smb2_work, msg, sec_off + EMBED_SIZEOF(SEC_BUF), &r);
    TEST_ASSERT_FALSE(smb2_ok);
    b[58] = (embed_u8)EMBED_SIZEOF(SEC_BUF);
    b[59] = 0;

    // A wrong command in the header, and a message too short for the body.
    msg[12] = SMB2_SESSION_SETUP;
    smb2_ok = Smb2.parse_negotiate_response(smb2_work, msg, sec_off + EMBED_SIZEOF(SEC_BUF), &r);
    TEST_ASSERT_FALSE(smb2_ok);
    msg[12] = SMB2_NEGOTIATE;
    smb2_ok = Smb2.parse_negotiate_response(smb2_work, msg, 64, &r);
    TEST_ASSERT_FALSE(smb2_ok);
    smb2_ok = Smb2.parse_negotiate_response(smb2_work, EMBED_NULL, 128, &r);
    TEST_ASSERT_FALSE(smb2_ok);
    smb2_ok = Smb2.parse_negotiate_response(smb2_work, msg, 128, EMBED_NULL);
    TEST_ASSERT_FALSE(smb2_ok);
}

// MS-SMB2 sec 3.1.4.1: the signer sets SMB2_FLAGS_SIGNED and zeroes the Signature. Then it computes the MAC of the
// whole message, and writes it into the Signature. Sec 3.1.5.1 makes the verifier compute it again over the
// message with a zero Signature. Thus a verify after a sign succeeds, and a change to a signed byte breaks it.
void test_signing_round_trip_and_tamper_detection(void)
{
    static const embed_u8 KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                     0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    embed_u8 msg[128];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (msg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(msg)));
    Smb2.build_header(smb2_work, msg, EMBED_SIZEOF(msg), SMB2_TREE_CONNECT, 1, 42, 7, 0xAABBCCDDEEFF0011ull);
    for (embed_word i = 64; i < EMBED_SIZEOF(msg); i++)
    {
        msg[i] = (embed_u8)i;
    }

    embed_u8 plain[128];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (plain), .src = (msg), .bytes = (EMBED_SIZEOF(plain)));

    Smb2.sign(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_TRUE((le32(msg + 16) & SMB2_FLAGS_SIGNED) != 0);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (msg + 48), .other = (plain + 48),
                                      .bytes = (16))) != 0); // the sign wrote a signature
    embed_bool smb2_ok = Smb2.verify(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_TRUE(smb2_ok);

    // Verification leaves the message as it found it. Thus a caller can hand it on.
    embed_u8 after[128];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (after), .src = (msg), .bytes = (EMBED_SIZEOF(after)));
    smb2_ok = Smb2.verify(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_TRUE(smb2_ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(after, msg, EMBED_SIZEOF(after));

    // A single flipped body bit, a changed header field, and a wrong key all fail.
    msg[70] ^= 0x01;
    smb2_ok = Smb2.verify(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_FALSE(smb2_ok);
    msg[70] ^= 0x01;
    smb2_ok = Smb2.verify(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_TRUE(smb2_ok);

    msg[36] ^= 0x01; // TreeId
    smb2_ok = Smb2.verify(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_FALSE(smb2_ok);
    msg[36] ^= 0x01;

    msg[48] ^= 0x80; // the signature itself
    smb2_ok = Smb2.verify(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_FALSE(smb2_ok);
    msg[48] ^= 0x80;

    embed_u8 other_key[16];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (other_key), .src = (KEY), .bytes = (EMBED_SIZEOF(other_key)));
    other_key[0] ^= 0x01;
    smb2_ok = Smb2.verify(smb2_work, g_work, other_key, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_FALSE(smb2_ok);

    // A message shorter than the header has no signature field. Thus the sign does not change it.
    embed_u8 stub[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (stub), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(stub)));
    Smb2.sign(smb2_work, g_work, KEY, stub, EMBED_SIZEOF(stub));
    for (embed_word i = 0; i < EMBED_SIZEOF(stub); i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0x5A, stub[i]);
    }
    smb2_ok = Smb2.verify(smb2_work, g_work, KEY, stub, EMBED_SIZEOF(stub));
    TEST_ASSERT_FALSE(smb2_ok);
}

// sec 3.1.4.1 selects AES-CMAC for the SMB 3.x dialects. The framing is the same. Thus the round trip
// and the tamper detection hold, and a CMAC signature must not verify as an HMAC one.
void test_cmac_signing_is_a_distinct_algorithm(void)
{
    static const embed_u8 KEY[16] = {0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08,
                                     0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00};
    embed_u8 msg[96];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (msg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(msg)));
    Smb2.build_header(smb2_work, msg, EMBED_SIZEOF(msg), SMB2_WRITE, 1, 9, 3, 0x1122334455667788ull);
    for (embed_word i = 64; i < EMBED_SIZEOF(msg); i++)
    {
        msg[i] = (embed_u8)(i * 3);
    }

    Smb2.sign_cmac(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_TRUE((le32(msg + 16) & SMB2_FLAGS_SIGNED) != 0);
    embed_bool smb2_ok = Smb2.verify_cmac(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_TRUE(smb2_ok);
    smb2_ok = Smb2.verify(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_FALSE(smb2_ok);

    msg[80] ^= 0x40;
    smb2_ok = Smb2.verify_cmac(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_FALSE(smb2_ok);
    msg[80] ^= 0x40;
    smb2_ok = Smb2.verify_cmac(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_TRUE(smb2_ok);
}

// MS-SMB2 sec 2.2.41: the TRANSFORM_HEADER is ProtocolId(4) = 0xFD 'S' 'M' 'B', Signature(16), Nonce(16),
// OriginalMessageSize(4), Reserved(2), Flags(2) and SessionId(8), 52 octets in all. Sec 3.1.4.3 gives the AEAD
// nonce lengths: 12 for the GCM ciphers and 11 for the CCM ciphers. The nonce fills the first octets of the
// 16-octet Nonce field.
void test_transform_header_constants(void)
{
    TEST_ASSERT_EQUAL_INT(52, PROTOCORE_SMB2_TRANSFORM_HDR_LEN);
    TEST_ASSERT_EQUAL_HEX32(0x424D53FDu, PROTOCORE_SMB2_TRANSFORM_PROTOCOL_ID);
    TEST_ASSERT_EQUAL_INT(16, PROTOCORE_SMB2_NONCE_FIELD_LEN);
    TEST_ASSERT_EQUAL_INT(12, PROTOCORE_SMB2_GCM_NONCE_LEN);
    TEST_ASSERT_EQUAL_INT(11, PROTOCORE_SMB2_CCM_NONCE_LEN);
    TEST_ASSERT_EQUAL_INT(32, PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN);

    // 4 + 16 + 16 + 4 + 2 + 2 + 8 = 52, the sum sec 2.2.41 lists.
    TEST_ASSERT_EQUAL_INT(52, 4 + 16 + 16 + 4 + 2 + 2 + 8);

    // sec 2.2.3.1.2's cipher ids fix the AES key width and, with sec 3.1.4.3, the nonce width.
    TEST_ASSERT_EQUAL_size_t(16, protocore_smb2_cipher_key_len(SMB2_ENCRYPTION_AES128_CCM));
    TEST_ASSERT_EQUAL_size_t(16, protocore_smb2_cipher_key_len(SMB2_ENCRYPTION_AES128_GCM));
    TEST_ASSERT_EQUAL_size_t(32, protocore_smb2_cipher_key_len(SMB2_ENCRYPTION_AES256_CCM));
    TEST_ASSERT_EQUAL_size_t(32, protocore_smb2_cipher_key_len(SMB2_ENCRYPTION_AES256_GCM));
    TEST_ASSERT_EQUAL_size_t(0, protocore_smb2_cipher_key_len(0x0000));
    TEST_ASSERT_EQUAL_size_t(0, protocore_smb2_cipher_key_len(0x0005));

    TEST_ASSERT_EQUAL_size_t(11, protocore_smb2_cipher_nonce_len(SMB2_ENCRYPTION_AES128_CCM));
    TEST_ASSERT_EQUAL_size_t(12, protocore_smb2_cipher_nonce_len(SMB2_ENCRYPTION_AES128_GCM));
    TEST_ASSERT_EQUAL_size_t(11, protocore_smb2_cipher_nonce_len(SMB2_ENCRYPTION_AES256_CCM));
    TEST_ASSERT_EQUAL_size_t(12, protocore_smb2_cipher_nonce_len(SMB2_ENCRYPTION_AES256_GCM));
    TEST_ASSERT_EQUAL_size_t(0, protocore_smb2_cipher_nonce_len(0x0000));
}

// sec 3.1.4.3 / 3.1.4.4: the encrypt puts the message in a TRANSFORM_HEADER, with the AEAD tag in the Signature
// and the plaintext length in OriginalMessageSize. The decrypt checks the tag before it gives a byte. Each cipher
// must decrypt what it encrypts, and a changed blob must not decrypt.
void test_transform_round_trip_for_every_cipher(void)
{
    static const embed_u16 CIPHERS[4] = {SMB2_ENCRYPTION_AES128_CCM, SMB2_ENCRYPTION_AES128_GCM,
                                         SMB2_ENCRYPTION_AES256_CCM, SMB2_ENCRYPTION_AES256_GCM};
    embed_u8 key[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u8 nonce[PROTOCORE_SMB2_NONCE_FIELD_LEN];
    embed_u8 msg[80];
    embed_u8 blob[256];
    embed_u8 back[256];

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (key), .val = (embed_u8)(0x2B), .bytes = (EMBED_SIZEOF(key)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (nonce), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(nonce)));
    nonce[0] = 0x01;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (msg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(msg)));
    Smb2.build_header(smb2_work, msg, EMBED_SIZEOF(msg), SMB2_READ, 1, 5, 2, 0x0102030405060708ull);
    for (embed_word i = 64; i < EMBED_SIZEOF(msg); i++)
    {
        msg[i] = (embed_u8)(i ^ 0x5A);
    }

    for (embed_word c = 0; c < 4; c++)
    {
        const embed_u16 cipher = CIPHERS[c];
        embed_word smb2_n = Smb2.encrypt(smb2_work, cipher, key, nonce, 0x0102030405060708ull, msg, EMBED_SIZEOF(msg),
                                         blob, EMBED_SIZEOF(blob));
        embed_word n = smb2_n;
        TEST_ASSERT_EQUAL_size_t(PROTOCORE_SMB2_TRANSFORM_HDR_LEN + EMBED_SIZEOF(msg), n);

        // The header sec 2.2.41 describes, at its own offsets.
        TEST_ASSERT_EQUAL_HEX32(PROTOCORE_SMB2_TRANSFORM_PROTOCOL_ID, le32(blob));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(nonce, blob + 20, PROTOCORE_SMB2_NONCE_FIELD_LEN);
        TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(msg), le32(blob + 36));
        TEST_ASSERT_EQUAL_UINT16(0x0001, le16(blob + 42)); // Flags: Encrypted
        TEST_ASSERT_EQUAL_HEX64(0x0102030405060708ull, le64(blob + 44));
        // The plaintext is not in the blob.
        TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (blob + PROTOCORE_SMB2_TRANSFORM_HDR_LEN),
                                          .other = (msg), .bytes = (EMBED_SIZEOF(msg)))) != 0);

        smb2_n = Smb2.decrypt(smb2_work, cipher, key, blob, n, back, EMBED_SIZEOF(back));
        embed_word m = smb2_n;
        TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(msg), m);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(msg, back, EMBED_SIZEOF(msg));

        // A flipped ciphertext bit, a flipped tag bit and a flipped AAD bit each fail the tag check.
        blob[PROTOCORE_SMB2_TRANSFORM_HDR_LEN] ^= 0x01;
        smb2_n = Smb2.decrypt(smb2_work, cipher, key, blob, n, back, EMBED_SIZEOF(back));
        TEST_ASSERT_EQUAL_size_t(0, smb2_n);
        blob[PROTOCORE_SMB2_TRANSFORM_HDR_LEN] ^= 0x01;

        blob[4] ^= 0x01; // Signature (the AEAD tag)
        smb2_n = Smb2.decrypt(smb2_work, cipher, key, blob, n, back, EMBED_SIZEOF(back));
        TEST_ASSERT_EQUAL_size_t(0, smb2_n);
        blob[4] ^= 0x01;

        blob[44] ^= 0x01; // SessionId, which is inside the AAD
        smb2_n = Smb2.decrypt(smb2_work, cipher, key, blob, n, back, EMBED_SIZEOF(back));
        TEST_ASSERT_EQUAL_size_t(0, smb2_n);
        blob[44] ^= 0x01;

        blob[0] ^= 0x01; // ProtocolId
        smb2_n = Smb2.decrypt(smb2_work, cipher, key, blob, n, back, EMBED_SIZEOF(back));
        TEST_ASSERT_EQUAL_size_t(0, smb2_n);
        blob[0] ^= 0x01;

        // The right blob under the wrong cipher is not decryptable either.
        smb2_n = Smb2.decrypt(smb2_work, CIPHERS[(c + 1) % 4], key, blob, n, back, EMBED_SIZEOF(back));
        TEST_ASSERT_EQUAL_size_t(0, smb2_n);

        smb2_n = Smb2.decrypt(smb2_work, cipher, key, blob, n, back, EMBED_SIZEOF(back));
        TEST_ASSERT_EQUAL_size_t(m, smb2_n);
    }
}

// An unknown cipher id, a null pointer and a destination that is too small each fail. The call writes nothing,
// and gives no plaintext.
void test_transform_fails_closed(void)
{
    embed_u8 key[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u8 nonce[PROTOCORE_SMB2_NONCE_FIELD_LEN];
    embed_u8 msg[16];
    embed_u8 blob[128];
    embed_u8 back[128];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (key), .val = (embed_u8)(0x11), .bytes = (EMBED_SIZEOF(key)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (nonce), .val = (embed_u8)(0x22), .bytes = (EMBED_SIZEOF(nonce)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (msg), .val = (embed_u8)(0x33), .bytes = (EMBED_SIZEOF(msg)));

    embed_word smb2_n =
        Smb2.encrypt(smb2_work, 0x0099, key, nonce, 0, msg, EMBED_SIZEOF(msg), blob, EMBED_SIZEOF(blob));
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.encrypt(smb2_work, SMB2_ENCRYPTION_AES128_GCM, EMBED_NULL, nonce, 0, msg, EMBED_SIZEOF(msg), blob,
                          EMBED_SIZEOF(blob));
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.encrypt(smb2_work, SMB2_ENCRYPTION_AES128_GCM, key, nonce, 0, msg, EMBED_SIZEOF(msg), blob,
                          PROTOCORE_SMB2_TRANSFORM_HDR_LEN + EMBED_SIZEOF(msg) - 1);
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.encrypt(smb2_work, SMB2_ENCRYPTION_AES128_GCM, key, nonce, 0, msg, EMBED_SIZEOF(msg), blob,
                          PROTOCORE_SMB2_TRANSFORM_HDR_LEN + EMBED_SIZEOF(msg));
    embed_word n = smb2_n;
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_SMB2_TRANSFORM_HDR_LEN + EMBED_SIZEOF(msg), n);

    smb2_n = Smb2.decrypt(smb2_work, 0x0099, key, blob, n, back, EMBED_SIZEOF(back));
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.decrypt(smb2_work, SMB2_ENCRYPTION_AES128_GCM, key, blob, PROTOCORE_SMB2_TRANSFORM_HDR_LEN - 1, back,
                          EMBED_SIZEOF(back));
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.decrypt(smb2_work, SMB2_ENCRYPTION_AES128_GCM, key, EMBED_NULL, n, back, EMBED_SIZEOF(back));
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.decrypt(smb2_work, SMB2_ENCRYPTION_AES128_GCM, key, blob, n, back, EMBED_SIZEOF(msg) - 1);
    TEST_ASSERT_EQUAL_size_t(0, smb2_n);
    smb2_n = Smb2.decrypt(smb2_work, SMB2_ENCRYPTION_AES128_GCM, key, blob, n, back, EMBED_SIZEOF(msg));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(msg), smb2_n);
}

// sec 3.1.4.2 derives the signing and cipher keys from the session key. Different labels must give
// different keys, and the 3.1.1 derivations must be bound to the preauth hash. Thus a changed preauth
// value changes every key it feeds.
void test_key_derivation_separates_its_outputs(void)
{
    static const embed_u8 SESSION_KEY[16] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                             0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10};
    embed_u8 preauth[PROTOCORE_SMB2_PREAUTH_HASH_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (preauth), .val = (embed_u8)(0x77), .bytes = (EMBED_SIZEOF(preauth)));

    embed_u8 sign_311[16];
    embed_u8 sign_300[16];
    embed_bool smb2_ok = Smb2.derive_signing_key(smb2_work, SESSION_KEY, SMB2_DIALECT_0311, preauth, sign_311);
    TEST_ASSERT_TRUE(smb2_ok);
    smb2_ok = Smb2.derive_signing_key(smb2_work, SESSION_KEY, SMB2_DIALECT_0300, EMBED_NULL, sign_300);
    TEST_ASSERT_TRUE(smb2_ok);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (sign_311), .other = (sign_300), .bytes = (16))) !=
                     0); // different labels, different keys

    // 3.1.1 requires the preauth hash: without it there is nothing to bind the key to.
    embed_u8 tmp[16];
    smb2_ok = Smb2.derive_signing_key(smb2_work, SESSION_KEY, SMB2_DIALECT_0311, EMBED_NULL, tmp);
    TEST_ASSERT_FALSE(smb2_ok);
    smb2_ok = Smb2.derive_signing_key(smb2_work, EMBED_NULL, SMB2_DIALECT_0300, EMBED_NULL, tmp);
    TEST_ASSERT_FALSE(smb2_ok);

    // A different preauth hash gives a different signing key.
    embed_u8 other_preauth[PROTOCORE_SMB2_PREAUTH_HASH_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (other_preauth), .src = (preauth), .bytes = (EMBED_SIZEOF(other_preauth)));
    other_preauth[0] ^= 0x01;
    smb2_ok = Smb2.derive_signing_key(smb2_work, SESSION_KEY, SMB2_DIALECT_0311, other_preauth, tmp);
    TEST_ASSERT_TRUE(smb2_ok);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (sign_311), .other = (tmp), .bytes = (16))) != 0);

    // The two directions of the cipher keys differ from each other and from the signing key.
    embed_u8 c2s[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u8 s2c[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    smb2_ok = Smb2.derive_encryption_keys(smb2_work, SESSION_KEY, SMB2_DIALECT_0311, preauth, 16, c2s, s2c);
    TEST_ASSERT_TRUE(smb2_ok);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (c2s), .other = (s2c), .bytes = (16))) != 0);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (c2s), .other = (sign_311), .bytes = (16))) != 0);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (s2c), .other = (sign_311), .bytes = (16))) != 0);

    // A 256-bit request yields a different key than the 128-bit one, since [L] is in the KDF input.
    embed_u8 c2s256[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u8 s2c256[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    smb2_ok = Smb2.derive_encryption_keys(smb2_work, SESSION_KEY, SMB2_DIALECT_0311, preauth, 32, c2s256, s2c256);
    TEST_ASSERT_TRUE(smb2_ok);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (c2s), .other = (c2s256), .bytes = (16))) != 0);

    smb2_ok = Smb2.derive_encryption_keys(smb2_work, SESSION_KEY, SMB2_DIALECT_0311, EMBED_NULL, 16, c2s, s2c);
    TEST_ASSERT_FALSE(smb2_ok);
    smb2_ok = Smb2.derive_encryption_keys(smb2_work, SESSION_KEY, SMB2_DIALECT_0311, preauth, 24, c2s, s2c);
    TEST_ASSERT_FALSE(smb2_ok);
    smb2_ok = Smb2.derive_encryption_keys(smb2_work, EMBED_NULL, SMB2_DIALECT_0300, EMBED_NULL, 16, c2s, s2c);
    TEST_ASSERT_FALSE(smb2_ok);
}

// The SMB 3.0 example of Microsoft gives a session key and the keys of sec 3.1.4.2 for it. The keys are the KDF of
// SP 800-108 sec 4.1 over the labels "SMB2AESCMAC", "SMB2AESCCM" and the contexts "SmbSign", "ServerIn ", "ServerOut".
// A computation outside this library gives the same keys.
void test_smb30_keys_match_the_published_example(void)
{
    static const embed_u8 SESSION_KEY[16] = {0xB4, 0x54, 0x67, 0x71, 0xB5, 0x15, 0xF7, 0x66,
                                             0xA8, 0x67, 0x35, 0x53, 0x2D, 0xD6, 0xC4, 0xF0};
    static const embed_u8 SIGNING[16] = {0xF7, 0x73, 0xCD, 0x23, 0xC1, 0x8F, 0xD1, 0xE0,
                                         0x8E, 0xE5, 0x10, 0xCA, 0xDA, 0x7C, 0xF8, 0x52};
    static const embed_u8 ENCRYPTION[16] = {0x26, 0x1B, 0x72, 0x35, 0x05, 0x58, 0xF2, 0xE9,
                                            0xDC, 0xF6, 0x13, 0x07, 0x03, 0x83, 0xED, 0xBF};
    static const embed_u8 DECRYPTION[16] = {0x8F, 0xE2, 0xB5, 0x7E, 0xC3, 0x4D, 0x2D, 0xB5,
                                            0xB1, 0xA9, 0x72, 0x7F, 0x52, 0x6B, 0xBD, 0xB5};
    embed_u8 sign[16];
    TEST_ASSERT_TRUE(Smb2.derive_signing_key(smb2_work, SESSION_KEY, SMB2_DIALECT_0300, EMBED_NULL, sign));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SIGNING, sign, 16);
    embed_u8 c2s[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u8 s2c[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    TEST_ASSERT_TRUE(Smb2.derive_encryption_keys(smb2_work, SESSION_KEY, SMB2_DIALECT_0300, EMBED_NULL, 16, c2s, s2c));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ENCRYPTION, c2s, 16);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DECRYPTION, s2c, 16);
}

// The largest borrow that the secure pool can give now.
static embed_word secure_room(void)
{
    embed_word lo = 0u;
    embed_word hi = protocore_secure_guard()->buf_available();
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *const p = protocore_secure_guard()->temporary_buf_alloc(mid, protocore_secure_owner());
        protocore_secure_guard()->buf_release(p, protocore_secure_owner());
        if (p != EMBED_NULL)
        {
            lo = mid;
        }
        else
        {
            hi = mid - 1u;
        }
    }
    return lo;
}

// The KDF and each AEAD run in a borrow of the secure pool. With no room for it, each call fails closed. The KDF
// gives no key, the encrypt gives no TRANSFORM message, and the decrypt gives no plaintext.
void test_a_full_secure_pool_fails_each_cipher_closed(void)
{
    static const embed_u16 CIPHERS[4] = {SMB2_ENCRYPTION_AES128_CCM, SMB2_ENCRYPTION_AES128_GCM,
                                         SMB2_ENCRYPTION_AES256_CCM, SMB2_ENCRYPTION_AES256_GCM};
    embed_u8 key[32];
    embed_u8 nonce[PROTOCORE_SMB2_NONCE_FIELD_LEN];
    embed_u8 msg[24];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = key, .val = 0x11u, .bytes = EMBED_SIZEOF(key));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = nonce, .val = 0x22u, .bytes = EMBED_SIZEOF(nonce));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .val = 0x33u, .bytes = EMBED_SIZEOF(msg));
    static embed_u8 blobs[4][PROTOCORE_SMB2_TRANSFORM_HDR_LEN + 24];
    embed_word lens[4];
    for (embed_word i = 0u; i < 4u; i++)
    {
        lens[i] = Smb2.encrypt(smb2_work, CIPHERS[i], key, nonce, 1u, msg, EMBED_SIZEOF(msg), blobs[i],
                               EMBED_SIZEOF(blobs[i]));
        TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(blobs[i]), lens[i]);
    }

    const embed_word room = secure_room();
    void *const hog = protocore_secure_guard()->temporary_buf_alloc(room, protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(hog);
    embed_word sealed[4];
    embed_word opened[4];
    embed_u8 out[EMBED_SIZEOF(blobs[0])];
    embed_u8 back[4][EMBED_SIZEOF(msg)];
    for (embed_word i = 0u; i < 4u; i++)
    {
        sealed[i] = Smb2.encrypt(smb2_work, CIPHERS[i], key, nonce, 1u, msg, EMBED_SIZEOF(msg), out, EMBED_SIZEOF(out));
        EMBED_CALL(memor.set, MemoriaCfg, .dst = back[i], .val = 0u, .bytes = EMBED_SIZEOF(back[i]));
        opened[i] = Smb2.decrypt(smb2_work, CIPHERS[i], key, blobs[i], lens[i], back[i], EMBED_SIZEOF(back[i]));
    }
    static const embed_u8 SESSION_KEY[16] = {0x01};
    embed_u8 sign[16];
    embed_u8 c2s[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u8 s2c[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    const embed_bool signed_key = Smb2.derive_signing_key(smb2_work, SESSION_KEY, SMB2_DIALECT_0300, EMBED_NULL, sign);
    const embed_bool cipher_keys =
        Smb2.derive_encryption_keys(smb2_work, SESSION_KEY, SMB2_DIALECT_0300, EMBED_NULL, 16, c2s, s2c);
    protocore_secure_guard()->buf_release(hog, protocore_secure_owner());

    for (embed_word i = 0u; i < 4u; i++)
    {
        TEST_ASSERT_EQUAL_size_t(0u, sealed[i]);
        TEST_ASSERT_EQUAL_size_t(0u, opened[i]);
        TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(back[i]), EMBED_CALL(memor.run, MemoriaCfg, .src = back[i],
                                                                   .bytes = EMBED_SIZEOF(back[i]), .val = 0));
    }
    TEST_ASSERT_FALSE(signed_key);
    TEST_ASSERT_FALSE(cipher_keys);
}

static const embed_u8 CLIENT_GUID[16] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                         0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
static const embed_u8 SALT[32] = {0x5A};
static const embed_u16 OFFER[2] = {SMB2_ENCRYPTION_AES128_GCM, SMB2_ENCRYPTION_AES128_CCM};

// MS-SMB2 sec 2.2.3.1: the 3.1.1 NEGOTIATE request refuses no buffer, no GUID, no salt, and a salt of no octets or
// past 0xFFFF. It refuses more ciphers than its bound, a cipher count with no ciphers, and a buffer that is too short.
void test_negotiate_311_refuses_each_bad_input(void)
{
    embed_u8 buf[256];
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_negotiate_311(smb2_work, EMBED_NULL, EMBED_SIZEOF(buf), CLIENT_GUID, 0, SALT,
                                                         EMBED_SIZEOF(SALT), OFFER, 2));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_negotiate_311(smb2_work, buf, EMBED_SIZEOF(buf), EMBED_NULL, 0, SALT,
                                                         EMBED_SIZEOF(SALT), OFFER, 2));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_negotiate_311(smb2_work, buf, EMBED_SIZEOF(buf), CLIENT_GUID, 0, EMBED_NULL,
                                                         EMBED_SIZEOF(SALT), OFFER, 2));
    TEST_ASSERT_EQUAL_size_t(
        0, Smb2.build_negotiate_311(smb2_work, buf, EMBED_SIZEOF(buf), CLIENT_GUID, 0, SALT, 0, OFFER, 2));
    TEST_ASSERT_EQUAL_size_t(
        0, Smb2.build_negotiate_311(smb2_work, buf, EMBED_SIZEOF(buf), CLIENT_GUID, 0, SALT, 0x10000u, OFFER, 2));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_negotiate_311(smb2_work, buf, EMBED_SIZEOF(buf), CLIENT_GUID, 0, SALT,
                                                         EMBED_SIZEOF(SALT), OFFER,
                                                         PROTOCORE_SMB2_MAX_OFFER_CIPHERS + 1u));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_negotiate_311(smb2_work, buf, EMBED_SIZEOF(buf), CLIENT_GUID, 0, SALT,
                                                         EMBED_SIZEOF(SALT), EMBED_NULL, 2));
    const embed_word n =
        Smb2.build_negotiate_311(smb2_work, buf, EMBED_SIZEOF(buf), CLIENT_GUID, 0, SALT, EMBED_SIZEOF(SALT), OFFER, 2);
    TEST_ASSERT_NOT_EQUAL(0u, n);
    TEST_ASSERT_EQUAL_size_t(
        0, Smb2.build_negotiate_311(smb2_work, buf, n - 1u, CLIENT_GUID, 0, SALT, EMBED_SIZEOF(SALT), OFFER, 2));
}

// MS-SMB2 sec 2.2.3.1: a client that offers no cipher sends two contexts. A salt of 2 octets ends the preauth context
// on an 8-octet boundary, and the signing context follows it with no pad.
void test_negotiate_311_with_no_cipher_and_no_pad(void)
{
    embed_u8 buf[256];
    const embed_word n =
        Smb2.build_negotiate_311(smb2_work, buf, EMBED_SIZEOF(buf), CLIENT_GUID, 0, SALT, 2u, EMBED_NULL, 0u);
    const embed_u8 *b = buf + PROTOCORE_SMB2_HEADER_SIZE;
    const embed_u32 ctx = le32(b + 28);
    TEST_ASSERT_EQUAL_UINT16(2, le16(b + 32));
    TEST_ASSERT_EQUAL_UINT16(SMB2_PREAUTH_INTEGRITY_CAPABILITIES, le16(buf + ctx));
    TEST_ASSERT_EQUAL_UINT16(8, le16(buf + ctx + 2));
    TEST_ASSERT_EQUAL_UINT16(SMB2_SIGNING_CAPABILITIES, le16(buf + ctx + 16));
    TEST_ASSERT_EQUAL_size_t(ctx + 16u + 12u, n);
}

// A NEGOTIATE response of 3.1.1 with @p count contexts at @p offset. The caller writes the contexts.
static embed_u8 g_reply[256];

static void negotiate_reply(embed_u16 count, embed_u32 offset)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_reply, .val = 0u, .bytes = EMBED_SIZEOF(g_reply));
    (void)Smb2.build_header(smb2_work, g_reply, EMBED_SIZEOF(g_reply), SMB2_NEGOTIATE, 1, 0, 0, 0);
    embed_u8 *const b = g_reply + PROTOCORE_SMB2_HEADER_SIZE;
    b[0] = 65u;
    b[6] = (embed_u8)count;
    b[7] = (embed_u8)(count >> 8);
    b[60] = (embed_u8)offset;
    b[61] = (embed_u8)(offset >> 8);
}

// One context at @p at: its type, its DataLength and @p length octets of @p data. The value is the end of the data.
static embed_word put_context(embed_word at, embed_u16 type, embed_u16 length, const embed_u8 *data)
{
    g_reply[at + 0u] = (embed_u8)type;
    g_reply[at + 1u] = (embed_u8)(type >> 8);
    g_reply[at + 2u] = (embed_u8)length;
    g_reply[at + 3u] = (embed_u8)(length >> 8);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_reply + at + 8u, .src = data, .bytes = length);
    return at + 8u + length;
}

// The contexts that the parse finds in one context of @p type with the @p length octets of @p data.
static Smb2NegotiateContexts one_context(embed_u16 type, embed_u16 length, const embed_u8 *data)
{
    negotiate_reply(1u, 128u);
    const embed_word end = put_context(128u, type, length, data);
    Smb2NegotiateContexts found;
    TEST_ASSERT_TRUE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, end, &found));
    return found;
}

// MS-SMB2 sec 2.2.4 and sec 2.2.3.1: the parse keeps each context with the data that it needs. It skips a context
// that is too short for its count, a count of 0, and a type that it does not know. It aligns each context to 8
// octets.
void test_negotiate_contexts_keep_each_whole_context(void)
{
    static const embed_u8 PREAUTH_SALT[8] = {1, 0, 2, 0, 1, 0, 0xA1, 0xA2};
    Smb2NegotiateContexts found = one_context(SMB2_PREAUTH_INTEGRITY_CAPABILITIES, 8u, PREAUTH_SALT);
    TEST_ASSERT_TRUE(found.have_preauth);
    TEST_ASSERT_EQUAL_UINT16(2, found.salt_len);
    TEST_ASSERT_EQUAL_HEX8(0xA1, found.salt[0]);
    static const embed_u8 PREAUTH_NO_SALT[6] = {1, 0, 0, 0, 1, 0};
    found = one_context(SMB2_PREAUTH_INTEGRITY_CAPABILITIES, 6u, PREAUTH_NO_SALT);
    TEST_ASSERT_TRUE(found.have_preauth);
    TEST_ASSERT_NULL(found.salt);
    static const embed_u8 PREAUTH_NO_HASH[6] = {0, 0, 0, 0, 1, 0};
    TEST_ASSERT_FALSE(one_context(SMB2_PREAUTH_INTEGRITY_CAPABILITIES, 6u, PREAUTH_NO_HASH).have_preauth);
    static const embed_u8 PREAUTH_LONG_SALT[6] = {1, 0, 5, 0, 1, 0};
    TEST_ASSERT_FALSE(one_context(SMB2_PREAUTH_INTEGRITY_CAPABILITIES, 6u, PREAUTH_LONG_SALT).have_preauth);
    TEST_ASSERT_FALSE(one_context(SMB2_PREAUTH_INTEGRITY_CAPABILITIES, 4u, PREAUTH_SALT).have_preauth);

    static const embed_u8 ONE[4] = {1, 0, 1, 0};
    static const embed_u8 NONE[4] = {0, 0, 1, 0};
    static const embed_u8 TWO[4] = {2, 0, 1, 0};
    found = one_context(SMB2_SIGNING_CAPABILITIES, 4u, ONE);
    TEST_ASSERT_TRUE(found.have_signing);
    TEST_ASSERT_EQUAL_UINT16(1, found.signing_algorithm);
    TEST_ASSERT_FALSE(one_context(SMB2_SIGNING_CAPABILITIES, 2u, ONE).have_signing);
    TEST_ASSERT_FALSE(one_context(SMB2_SIGNING_CAPABILITIES, 4u, NONE).have_signing);
    TEST_ASSERT_FALSE(one_context(SMB2_SIGNING_CAPABILITIES, 4u, TWO).have_signing);
    found = one_context(SMB2_ENCRYPTION_CAPABILITIES, 4u, ONE);
    TEST_ASSERT_TRUE(found.have_encryption);
    TEST_ASSERT_EQUAL_UINT16(1, found.cipher);
    TEST_ASSERT_FALSE(one_context(SMB2_ENCRYPTION_CAPABILITIES, 2u, ONE).have_encryption);
    TEST_ASSERT_FALSE(one_context(SMB2_ENCRYPTION_CAPABILITIES, 4u, NONE).have_encryption);
    TEST_ASSERT_FALSE(one_context(SMB2_ENCRYPTION_CAPABILITIES, 4u, TWO).have_encryption);
    found = one_context(0x0099u, 4u, ONE);
    TEST_ASSERT_FALSE(found.have_preauth || found.have_signing || found.have_encryption);

    negotiate_reply(2u, 128u);
    const embed_word first = put_context(128u, SMB2_PREAUTH_INTEGRITY_CAPABILITIES, 6u, PREAUTH_NO_SALT);
    const embed_word end = put_context((first + 7u) & ~(embed_word)7u, SMB2_SIGNING_CAPABILITIES, 4u, ONE);
    TEST_ASSERT_TRUE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, end, &found));
    TEST_ASSERT_TRUE(found.have_preauth && found.have_signing);
}

// MS-SMB2 sec 2.2.4: the parse refuses a response that is not a NEGOTIATE response of 3.1.1. It refuses a list with no
// context or before the body, and a context that runs past the message.
void test_negotiate_contexts_refuse_each_bad_response(void)
{
    static const embed_u8 ONE[4] = {1, 0, 1, 0};
    Smb2NegotiateContexts found;
    negotiate_reply(1u, 128u);
    const embed_word end = put_context(128u, SMB2_SIGNING_CAPABILITIES, 4u, ONE);
    TEST_ASSERT_TRUE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, end, &found));
    TEST_ASSERT_FALSE(Smb2.parse_negotiate_contexts(smb2_work, EMBED_NULL, end, &found));
    TEST_ASSERT_FALSE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, end, EMBED_NULL));
    TEST_ASSERT_FALSE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, 63u, &found));
    TEST_ASSERT_FALSE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, 127u, &found));
    TEST_ASSERT_FALSE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, 135u, &found));
    TEST_ASSERT_FALSE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, end - 1u, &found));
    g_reply[12] = SMB2_SESSION_SETUP;
    TEST_ASSERT_FALSE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, end, &found));
    g_reply[12] = SMB2_NEGOTIATE;
    g_reply[PROTOCORE_SMB2_HEADER_SIZE] = 64u;
    TEST_ASSERT_FALSE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, end, &found));
    negotiate_reply(0u, 128u);
    TEST_ASSERT_FALSE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, end, &found));
    negotiate_reply(1u, 32u);
    TEST_ASSERT_FALSE(Smb2.parse_negotiate_contexts(smb2_work, g_reply, end, &found));
}

// MS-SMB2 sec 3.1.5.2: the preauth hash takes no state or no message, and a message of no octets.
void test_preauth_takes_each_edge_input(void)
{
    static SmbPreauth pre;
    Smb2.preauth_init(smb2_work, EMBED_NULL);
    Smb2.preauth_init(smb2_work, &pre);
    Smb2.preauth_update(smb2_work, g_work, EMBED_NULL, g_reply, 4u);
    Smb2.preauth_update(smb2_work, g_work, &pre, EMBED_NULL, 4u);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(pre.hash), EMBED_CALL(memor.run, MemoriaCfg, .src = pre.hash,
                                                                .bytes = EMBED_SIZEOF(pre.hash), .val = 0));
    Smb2.preauth_update(smb2_work, g_work, &pre, EMBED_NULL, 0u);
    TEST_ASSERT_NOT_EQUAL(EMBED_SIZEOF(pre.hash), EMBED_CALL(memor.run, MemoriaCfg, .src = pre.hash,
                                                             .bytes = EMBED_SIZEOF(pre.hash), .val = 0));
}

// MS-SMB2 sec 2.2.5 to sec 2.2.21: each request build refuses no buffer and no field. It refuses a field of no octets
// or past its bound, and a buffer that is too short.
void test_each_request_build_refuses_each_bad_input(void)
{
    static const embed_u8 TOKEN[4] = {1, 2, 3, 4};
    static const embed_u8 FILE_ID[16] = {7};
    embed_u8 buf[160];
    const embed_word cap = EMBED_SIZEOF(buf);
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_session_setup(smb2_work, EMBED_NULL, cap, 1, 1, 0, TOKEN, 4));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_session_setup(smb2_work, buf, cap, 1, 1, 0, EMBED_NULL, 4));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_session_setup(smb2_work, buf, cap, 1, 1, 0, TOKEN, 0));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_session_setup(smb2_work, buf, cap, 1, 1, 0, TOKEN, 0x10000u));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_session_setup(smb2_work, buf, 64u + 24u + 3u, 1, 1, 0, TOKEN, 4));

    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_tree_connect(smb2_work, EMBED_NULL, cap, 1, 1, TOKEN, 4));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_tree_connect(smb2_work, buf, cap, 1, 1, EMBED_NULL, 4));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_tree_connect(smb2_work, buf, cap, 1, 1, TOKEN, 0));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_tree_connect(smb2_work, buf, cap, 1, 1, TOKEN, 0x10000u));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_tree_connect(smb2_work, buf, 64u + 8u + 3u, 1, 1, TOKEN, 4));

    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_create(smb2_work, EMBED_NULL, cap, 1, 1, 1, 0, 0, 0, 0, TOKEN, 4));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_create(smb2_work, buf, cap, 1, 1, 1, 0, 0, 0, 0, EMBED_NULL, 4));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_create(smb2_work, buf, cap, 1, 1, 1, 0, 0, 0, 0, TOKEN, 0));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_create(smb2_work, buf, cap, 1, 1, 1, 0, 0, 0, 0, TOKEN, 0x10000u));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_create(smb2_work, buf, 64u + 56u + 3u, 1, 1, 1, 0, 0, 0, 0, TOKEN, 4));

    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_close(smb2_work, EMBED_NULL, cap, 1, 1, 1, FILE_ID));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_close(smb2_work, buf, cap, 1, 1, 1, EMBED_NULL));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_close(smb2_work, buf, 64u + 23u, 1, 1, 1, FILE_ID));

    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_read(smb2_work, EMBED_NULL, cap, 1, 1, 1, FILE_ID, 4, 0));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_read(smb2_work, buf, cap, 1, 1, 1, EMBED_NULL, 4, 0));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_read(smb2_work, buf, 64u + 48u, 1, 1, 1, FILE_ID, 4, 0));

    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_write(smb2_work, EMBED_NULL, cap, 1, 1, 1, FILE_ID, TOKEN, 4, 0));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_write(smb2_work, buf, cap, 1, 1, 1, EMBED_NULL, TOKEN, 4, 0));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_write(smb2_work, buf, cap, 1, 1, 1, FILE_ID, EMBED_NULL, 4, 0));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_write(smb2_work, buf, cap, 1, 1, 1, FILE_ID, TOKEN, 0, 0));
    // The sum of the head and this length wraps to a small number
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_write(smb2_work, buf, cap, 1, 1, 1, FILE_ID, TOKEN, PROTOCORE_WORD_MAX, 0));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_write(smb2_work, buf, 64u + 47u, 1, 1, 1, FILE_ID, TOKEN, 1u, 0));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.build_write(smb2_work, buf, 64u + 48u + 3u, 1, 1, 1, FILE_ID, TOKEN, 4, 0));
}

// The response of @p command with its fixed body of @p body octets, and the StructureSize @p size.
static embed_word response(Smb2Command command, embed_word body, embed_u16 size)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_reply, .val = 0u, .bytes = EMBED_SIZEOF(g_reply));
    (void)Smb2.build_header(smb2_work, g_reply, EMBED_SIZEOF(g_reply), command, 1, 0, 0, 0);
    g_reply[PROTOCORE_SMB2_HEADER_SIZE] = (embed_u8)size;
    return PROTOCORE_SMB2_HEADER_SIZE + body;
}

// The parse of the response to @p command, into a place that it can write or into EMBED_NULL.
static embed_bool parse_response(Smb2Command command, const embed_u8 *msg, embed_word len, embed_bool with_out)
{
    static Smb2SessionSetupResp session;
    static Smb2TreeConnectResp tree;
    static Smb2CreateResp create;
    static Smb2CloseResp close;
    static Smb2ReadResp read;
    static Smb2WriteResp write;
    switch (command)
    {
    case SMB2_SESSION_SETUP:
        return Smb2.parse_session_setup_response(smb2_work, msg, len, with_out ? &session : EMBED_NULL);
    case SMB2_TREE_CONNECT:
        return Smb2.parse_tree_connect_response(smb2_work, msg, len, with_out ? &tree : EMBED_NULL);
    case SMB2_CREATE:
        return Smb2.parse_create_response(smb2_work, msg, len, with_out ? &create : EMBED_NULL);
    case SMB2_CLOSE:
        return Smb2.parse_close_response(smb2_work, msg, len, with_out ? &close : EMBED_NULL);
    case SMB2_READ:
        return Smb2.parse_read_response(smb2_work, msg, len, with_out ? &read : EMBED_NULL);
    default:
        return Smb2.parse_write_response(smb2_work, msg, len, with_out ? &write : EMBED_NULL);
    }
}

// MS-SMB2 sec 2.2.6 to sec 2.2.22: each response parse takes its body. It refuses no message, no place for the
// result, and a header that does not parse. It refuses another command, a short body, and another StructureSize.
void test_each_response_parse_refuses_each_bad_response(void)
{
    static const struct
    {
        Smb2Command command;
        embed_word body;
        embed_u16 size;
    } RESPONSE[6] = {{SMB2_SESSION_SETUP, 8u, 9u}, {SMB2_TREE_CONNECT, 16u, 16u}, {SMB2_CREATE, 88u, 89u},
                     {SMB2_CLOSE, 60u, 60u},       {SMB2_READ, 16u, 17u},         {SMB2_WRITE, 16u, 17u}};
    for (embed_word k = 0u; k < 6u; k++)
    {
        const Smb2Command command = RESPONSE[k].command;
        const embed_word n = response(command, RESPONSE[k].body, RESPONSE[k].size);
        TEST_ASSERT_TRUE(parse_response(command, g_reply, n, EMBED_TRUE));
        TEST_ASSERT_FALSE(parse_response(command, EMBED_NULL, n, EMBED_TRUE));
        TEST_ASSERT_FALSE(parse_response(command, g_reply, n, EMBED_FALSE));
        TEST_ASSERT_FALSE(parse_response(command, g_reply, 63u, EMBED_TRUE));
        TEST_ASSERT_FALSE(parse_response(command, g_reply, n - 1u, EMBED_TRUE));
        g_reply[12] = (embed_u8)SMB2_NEGOTIATE;
        TEST_ASSERT_FALSE(parse_response(command, g_reply, n, EMBED_TRUE));
        g_reply[12] = (embed_u8)command;
        g_reply[PROTOCORE_SMB2_HEADER_SIZE] = (embed_u8)(RESPONSE[k].size + 1u);
        TEST_ASSERT_FALSE(parse_response(command, g_reply, n, EMBED_TRUE));
    }
}

// MS-SMB2 sec 2.2.6 and sec 2.2.20: a security buffer or read data inside the message parses. A buffer that starts
// inside the header or runs past the message does not.
void test_response_buffers_stay_inside_the_message(void)
{
    Smb2SessionSetupResp session;
    embed_word n = response(SMB2_SESSION_SETUP, 8u, 9u) + 4u;
    embed_u8 *const b = g_reply + PROTOCORE_SMB2_HEADER_SIZE;
    b[4] = 72u;
    b[6] = 4u;
    TEST_ASSERT_TRUE(Smb2.parse_session_setup_response(smb2_work, g_reply, n, &session));
    TEST_ASSERT_EQUAL_PTR(g_reply + 72, session.sec_buf);
    TEST_ASSERT_FALSE(Smb2.parse_session_setup_response(smb2_work, g_reply, n - 1u, &session));
    b[4] = 10u;
    TEST_ASSERT_FALSE(Smb2.parse_session_setup_response(smb2_work, g_reply, n, &session));

    Smb2ReadResp read;
    n = response(SMB2_READ, 16u, 17u) + 4u;
    b[2] = 80u;
    b[4] = 4u;
    TEST_ASSERT_TRUE(Smb2.parse_read_response(smb2_work, g_reply, n, &read));
    TEST_ASSERT_EQUAL_PTR(g_reply + 80, read.data);
    TEST_ASSERT_FALSE(Smb2.parse_read_response(smb2_work, g_reply, n - 1u, &read));
    b[2] = 10u;
    TEST_ASSERT_FALSE(Smb2.parse_read_response(smb2_work, g_reply, n, &read));
}

// MS-SMB2 sec 3.1.4.1: a sign with no key, no message or a message shorter than the header changes nothing, and a
// verify of each fails. Each key derivation and each AEAD refuses a EMBED_NULL input or output.
void test_signing_keys_and_aead_refuse_each_null_input(void)
{
    static const embed_u8 KEY[32] = {0x42};
    embed_u8 msg[PROTOCORE_SMB2_HEADER_SIZE];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .val = 0x33u, .bytes = EMBED_SIZEOF(msg));
    Smb2.sign(smb2_work, g_work, EMBED_NULL, msg, EMBED_SIZEOF(msg));
    Smb2.sign(smb2_work, g_work, KEY, EMBED_NULL, EMBED_SIZEOF(msg));
    Smb2.sign_cmac(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg) - 1u);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(msg),
                             EMBED_CALL(memor.run, MemoriaCfg, .src = msg, .bytes = EMBED_SIZEOF(msg), .val = 0x33));
    TEST_ASSERT_FALSE(Smb2.verify(smb2_work, g_work, EMBED_NULL, msg, EMBED_SIZEOF(msg)));
    TEST_ASSERT_FALSE(Smb2.verify(smb2_work, g_work, KEY, EMBED_NULL, EMBED_SIZEOF(msg)));
    TEST_ASSERT_FALSE(Smb2.verify_cmac(smb2_work, g_work, KEY, msg, EMBED_SIZEOF(msg) - 1u));

    embed_u8 c2s[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u8 s2c[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    TEST_ASSERT_FALSE(Smb2.derive_signing_key(smb2_work, KEY, SMB2_DIALECT_0300, EMBED_NULL, EMBED_NULL));
    TEST_ASSERT_FALSE(Smb2.derive_encryption_keys(smb2_work, KEY, SMB2_DIALECT_0300, EMBED_NULL, 16, EMBED_NULL, s2c));
    TEST_ASSERT_FALSE(Smb2.derive_encryption_keys(smb2_work, KEY, SMB2_DIALECT_0300, EMBED_NULL, 16, c2s, EMBED_NULL));

    embed_u8 nonce[PROTOCORE_SMB2_NONCE_FIELD_LEN] = {0};
    embed_u8 blob[PROTOCORE_SMB2_TRANSFORM_HDR_LEN + EMBED_SIZEOF(msg)];
    const embed_u16 cipher = SMB2_ENCRYPTION_AES128_GCM;
    TEST_ASSERT_EQUAL_size_t(
        0, Smb2.encrypt(smb2_work, cipher, KEY, EMBED_NULL, 0, msg, EMBED_SIZEOF(msg), blob, EMBED_SIZEOF(blob)));
    TEST_ASSERT_EQUAL_size_t(
        0, Smb2.encrypt(smb2_work, cipher, KEY, nonce, 0, EMBED_NULL, EMBED_SIZEOF(msg), blob, EMBED_SIZEOF(blob)));
    TEST_ASSERT_EQUAL_size_t(
        0, Smb2.encrypt(smb2_work, cipher, KEY, nonce, 0, msg, EMBED_SIZEOF(msg), EMBED_NULL, EMBED_SIZEOF(blob)));
    const embed_word n =
        Smb2.encrypt(smb2_work, cipher, KEY, nonce, 0, msg, EMBED_SIZEOF(msg), blob, EMBED_SIZEOF(blob));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(blob), n);
    embed_u8 back[EMBED_SIZEOF(msg)];
    TEST_ASSERT_EQUAL_size_t(0, Smb2.decrypt(smb2_work, cipher, EMBED_NULL, blob, n, back, EMBED_SIZEOF(back)));
    TEST_ASSERT_EQUAL_size_t(0, Smb2.decrypt(smb2_work, cipher, KEY, blob, n, EMBED_NULL, EMBED_SIZEOF(back)));
}

// MS-SMB2 sec 2.2.20: DataLength has 32 bits. A sum with the length wraps in 32 bits, and the reader must refuse it on
// each target.
void test_a_read_length_near_two_to_the_32_is_refused(void)
{
    Smb2ReadResp read;
    const embed_word n = response(SMB2_READ, 16u, 17u) + 4u;
    embed_u8 *const b = g_reply + PROTOCORE_SMB2_HEADER_SIZE;
    b[2] = 80u;
    b[4] = 0xB0u; // 80 + 0xFFFFFFB0 is 2^32
    b[5] = 0xFFu;
    b[6] = 0xFFu;
    b[7] = 0xFFu;
    TEST_ASSERT_FALSE(Smb2.parse_read_response(smb2_work, g_reply, n, &read));
    b[2] = 0xFFu; // the data starts past the message
    TEST_ASSERT_FALSE(Smb2.parse_read_response(smb2_work, g_reply, n, &read));
}
