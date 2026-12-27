// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the IKEv2 message and payload codec (ikev2.h). The suite also tests the exchange of its two roles,
// and the key schedules of RFC 7296 sec 2.14, 2.17 and 2.18. It tests the fragments of RFC 7383, and the signature
// AUTH methods against signatures that OpenSSL made.
//
// RFC 7296 sec 3.1 Figure 4 sets the 28-octet IKE header field by field. Sec 3.2 sets the generic payload header
// that each payload starts with. test_rfc7296_ike_header_layout is the most important case. Each expected octet in
// it comes from that figure and the field list below it. Thus a wrong offset or a little-endian integer cannot pass.
// The typed payloads below come from sec 3.3 through 3.15 in the same way. The case compares the Curve25519 key
// exchange (Diffie-Hellman Group Num 31, RFC 8031 sec 3) with the published X25519 test vector of RFC 7748 sec 6.1.

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // protocore_secure_guard: the pool of the AEAD context
#include "services/security/ikev2/ikev2/ikev2.h"
#include "src/sha256.h"

#include <unity.h>

static embed_u8 ikev2_work[16]; // the borrow an entry takes; Ike never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 g_work[PROTOCORE_IKE_BORROW];
static embed_u8 g_out[1024];

static const embed_u8 SPI_I[8] = {0x92, 0x1F, 0x4E, 0x77, 0x9B, 0x28, 0xC1, 0x03};
static const embed_u8 SPI_R[8] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

// RFC 7296 sec 3.1 Figure 4, in order:
//
// ```
//   octets 0-7   IKE SA Initiator's SPI
//   octets 8-15  IKE SA Responder's SPI, zero in the first message of an initial exchange
//   octet 16     Next Payload
//   octet 17     MjVer | MnVer, 2 | 0 -> 0x20
//   octet 18     Exchange Type, IKE_SA_INIT = 34
//   octet 19     Flags, X|X|R|V|I|X|X|X: I is 0x08, V is 0x10, R is 0x20
//   octets 20-23 Message ID, big endian
//   octets 24-27 Length, big endian
// ```
void test_rfc7296_ike_header_layout(void)
{
    TEST_ASSERT_EQUAL_INT(28, PROTOCORE_IKE_HDR_LEN);
    TEST_ASSERT_EQUAL_INT(8, PROTOCORE_IKE_SPI_LEN);
    TEST_ASSERT_EQUAL_HEX8(0x20, PROTOCORE_IKE_VERSION);
    TEST_ASSERT_EQUAL_INT(34, IKE_SA_INIT);
    TEST_ASSERT_EQUAL_INT(35, IKE_AUTH);
    TEST_ASSERT_EQUAL_INT(36, IKE_CREATE_CHILD_SA);
    TEST_ASSERT_EQUAL_INT(37, IKE_INFORMATIONAL);
    TEST_ASSERT_EQUAL_HEX8(0x08, PROTOCORE_IKE_FLAG_INITIATOR);
    TEST_ASSERT_EQUAL_HEX8(0x10, PROTOCORE_IKE_FLAG_VERSION);
    TEST_ASSERT_EQUAL_HEX8(0x20, PROTOCORE_IKE_FLAG_RESPONSE);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (IkeV.hdr.init_spi), .src = (SPI_I), .bytes = (8));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (IkeV.hdr.resp_spi), .src = (SPI_R), .bytes = (8));
    IkeV.hdr.next_payload = IKE_PL_SA;
    IkeV.hdr.version = PROTOCORE_IKE_VERSION;
    IkeV.hdr.exchange = IKE_SA_INIT;
    IkeV.hdr.flags = PROTOCORE_IKE_FLAG_INITIATOR;
    IkeV.hdr.message_id = 0;
    IkeV.hdr.length = 0x0000012Cu; // 300
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    Ike.hdr_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(28, IkeV.n);

    static const embed_u8 WANT[28] = {0x92, 0x1F, 0x4E, 0x77, 0x9B, 0x28, 0xC1, 0x03, // Initiator's SPI
                                      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Responder's SPI
                                      33,                                             // Next Payload: SA
                                      0x20,                                           // MjVer 2, MnVer 0
                                      34,                                             // IKE_SA_INIT
                                      0x08,                                           // Flags: I
                                      0x00, 0x00, 0x00, 0x00,                         // Message ID 0
                                      0x00, 0x00, 0x01, 0x2C};                        // Length 300
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, g_out, 28);

    // The same octets read back give the same header.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&IkeV.hdr), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(IkeV.hdr)));
    IkeV.wire.msg = WANT;
    IkeV.wire.len = EMBED_SIZEOF(WANT);
    Ike.hdr_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SPI_I, IkeV.hdr.init_spi, 8);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SPI_R, IkeV.hdr.resp_spi, 8);
    TEST_ASSERT_EQUAL_INT(IKE_PL_SA, IkeV.hdr.next_payload);
    TEST_ASSERT_EQUAL_HEX8(0x20, IkeV.hdr.version);
    TEST_ASSERT_EQUAL_INT(IKE_SA_INIT, IkeV.hdr.exchange);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_IKE_FLAG_INITIATOR, IkeV.hdr.flags);
    TEST_ASSERT_EQUAL_UINT32(0u, IkeV.hdr.message_id);
    TEST_ASSERT_EQUAL_UINT32(300u, IkeV.hdr.length);

    // Anything shorter than the header is not a header.
    for (embed_word len = 0; len < 28; len++)
    {
        IkeV.wire.msg = WANT;
        IkeV.wire.len = len;
        Ike.hdr_parse(ikev2_work);
        TEST_ASSERT_FALSE(IkeV.ok);
    }
}

// The encoder writes the Length last, after the payloads. Thus it writes the Length at octets 24..27.
void test_length_is_patched_in_place(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (g_out), .val = (embed_u8)(0), .bytes = (32));
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.msg.length = 0xDEADBEEFu;
    Ike.set_length(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_HEX8(0xDE, g_out[24]);
    TEST_ASSERT_EQUAL_HEX8(0xAD, g_out[25]);
    TEST_ASSERT_EQUAL_HEX8(0xBE, g_out[26]);
    TEST_ASSERT_EQUAL_HEX8(0xEF, g_out[27]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[23]); // the encoder changes nothing before the field
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[28]); // nor after it

    IkeV.out.cap = 27;
    Ike.set_length(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.out.buf = EMBED_NULL;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    Ike.set_length(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 3.2: Next Payload, then the Critical bit at 0x80 of the second octet with RESERVED clear. Then a
// Payload Length that counts the generic header itself.
void test_rfc7296_generic_payload_header(void)
{
    TEST_ASSERT_EQUAL_INT(4, PROTOCORE_IKE_PAYLOAD_HDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(0x80, PROTOCORE_IKE_CRITICAL);

    static const embed_u8 BODY[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_NONCE;
    IkeV.pl.critical = EMBED_FALSE;
    IkeV.pl.data = BODY;
    IkeV.pl.data_len = EMBED_SIZEOF(BODY);
    Ike.payload_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(10, IkeV.n); // 4 + 6
    TEST_ASSERT_EQUAL_HEX8(40, g_out[0]); // Nonce
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x0A, g_out[3]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(BODY, g_out + 4, 6);

    IkeV.pl.critical = EMBED_TRUE;
    Ike.payload_build(ikev2_work);
    TEST_ASSERT_EQUAL_HEX8(0x80, g_out[1]);

    // A payload with an empty body is still four octets long.
    IkeV.pl.critical = EMBED_FALSE;
    IkeV.pl.data = EMBED_NULL;
    IkeV.pl.data_len = 0;
    Ike.payload_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(0x04, g_out[3]);

    // Nowhere to write, or a body that does not fit, produces nothing.
    IkeV.pl.data = BODY;
    IkeV.pl.data_len = EMBED_SIZEOF(BODY);
    IkeV.out.cap = 9;
    Ike.payload_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.out.buf = EMBED_NULL;
    Ike.payload_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
    IkeV.out.buf = g_out;
    IkeV.pl.data = EMBED_NULL;
    IkeV.pl.data_len = 4;
    Ike.payload_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
}

// RFC 7296 sec 3.1: the Next Payload of the header names the first payload. The Next Payload of each payload names
// the next, until a Next Payload of zero says that none follow.
void test_payload_chain_is_walked_forward(void)
{
    // Three payloads: Nonce(8) -> Notify(12) -> Delete(8), chained by their Next Payload fields.
    static const embed_u8 AREA[28] = {
        41, 0x00, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04,             // Nonce, next = Notify
        42, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x40, 0x0E, 0, 0, 0, 0, // Notify, next = Delete
        0,  0x00, 0x00, 0x08, 0x03, 0x04, 0x00, 0x01,             // Delete, next = none
    };
    IkePayloadIter it;
    IkeV.walk.chain = &it;
    IkeV.walk.first_type = IKE_PL_NONCE;
    IkeV.wire.msg = AREA;
    IkeV.wire.len = EMBED_SIZEOF(AREA);
    Ike.payload_iter_init(ikev2_work);

    Ike.payload_next(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_PL_NONCE, IkeV.payload.type);
    TEST_ASSERT_EQUAL_INT(IKE_PL_NOTIFY, IkeV.payload.next_payload);
    TEST_ASSERT_FALSE(IkeV.payload.critical);
    TEST_ASSERT_EQUAL_size_t(4, IkeV.payload.body_len); // Payload Length counts the header
    TEST_ASSERT_EQUAL_HEX8(0x01, IkeV.payload.body[0]);

    Ike.payload_next(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_PL_NOTIFY, IkeV.payload.type);
    TEST_ASSERT_EQUAL_INT(IKE_PL_DELETE, IkeV.payload.next_payload);
    TEST_ASSERT_EQUAL_size_t(8, IkeV.payload.body_len);

    Ike.payload_next(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_PL_DELETE, IkeV.payload.type);
    TEST_ASSERT_EQUAL_INT(IKE_PL_NONE, IkeV.payload.next_payload);

    Ike.payload_next(ikev2_work); // the chain ended
    TEST_ASSERT_FALSE(IkeV.ok);
}

// A Payload Length below the generic header, or one that runs past the payload area, is malformed. The walk stops,
// and does not read outside the message.
void test_payload_chain_rejects_bad_lengths(void)
{
    IkePayloadIter it;

    static const embed_u8 TOO_SHORT[4] = {0, 0x00, 0x00, 0x03}; // Payload Length 3, under the header
    IkeV.walk.chain = &it;
    IkeV.walk.first_type = IKE_PL_NONCE;
    IkeV.wire.msg = TOO_SHORT;
    IkeV.wire.len = EMBED_SIZEOF(TOO_SHORT);
    Ike.payload_iter_init(ikev2_work);
    Ike.payload_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    static const embed_u8 PAST_END[4] = {0, 0x00, 0x00, 0x40}; // Payload Length 64, area is 4
    IkeV.wire.msg = PAST_END;
    IkeV.wire.len = EMBED_SIZEOF(PAST_END);
    Ike.payload_iter_init(ikev2_work);
    Ike.payload_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    static const embed_u8 TRUNCATED[3] = {0, 0x00, 0x00}; // not even a generic header
    IkeV.wire.msg = TRUNCATED;
    IkeV.wire.len = EMBED_SIZEOF(TRUNCATED);
    Ike.payload_iter_init(ikev2_work);
    Ike.payload_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    // A first type of none says the chain is empty before it starts.
    IkeV.walk.first_type = IKE_PL_NONE;
    IkeV.wire.msg = TOO_SHORT;
    IkeV.wire.len = EMBED_SIZEOF(TOO_SHORT);
    Ike.payload_iter_init(ikev2_work);
    Ike.payload_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 3.3 gives the SA payload. Sec 3.3.1 gives the Proposal Substructure: Last Substruc, RESERVED,
// Proposal Length, Proposal Num, Protocol ID, SPI Size and Num Transforms. Sec 3.3.2 gives the Transform
// Substructure: Last Substruc, RESERVED, Transform Length, Transform Type, RESERVED and Transform ID. Sec 3.3.5
// gives the Key Length attribute in TV form: the Attribute Format bit set with type 14.
void test_rfc7296_sa_proposal_transform_tree(void)
{
    static const IkeTransform TRANSFORMS[3] = {
        {IKE_TRANSFORM_ENCR, IKE_ENCR_AES_GCM_16, 256}, // with a Key Length attribute
        {IKE_TRANSFORM_PRF, IKE_PRF_HMAC_SHA2_256, -1}, // fixed-length key, no attribute
        {IKE_TRANSFORM_DH, IKE_DH_CURVE25519, -1},
    };
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_KE;
    IkeV.prop.proposal_num = 1;
    IkeV.prop.protocol_id = IKE_PROTO_IKE;
    IkeV.prop.spi = EMBED_NULL;
    IkeV.prop.spi_size = 0;
    IkeV.prop.transforms = TRANSFORMS;
    IkeV.prop.num_transforms = 3;
    Ike.sa_build(ikev2_work);

    //  4 generic header + 8 proposal header + 12 (ENCR with attribute) + 8 (PRF) + 8 (DH) = 40
    static const embed_u8 WANT[40] = {
        34,   0x00, 0x00, 0x28,                 // SA payload: next = KE, Payload Length 40.
        0x00, 0x00, 0x00, 0x24,                 // Last Substruc 0, RESERVED, Proposal Length 36.
        1,    1,    0,    3,                    // Proposal Num 1, Protocol IKE, SPI Size 0, 3 transforms.
        3,    0x00, 0x00, 0x0C, 1, 0x00, 0, 20, // more follow, len 12, ENCR, id 20 (AES-GCM 16).
        0x80, 0x0E, 0x01, 0x00,                 // AF|Key Length(14), 256 bits.
        3,    0x00, 0x00, 0x08, 2, 0x00, 0, 5,  // more follow, len 8, PRF, id 5.
        0,    0x00, 0x00, 0x08, 4, 0x00, 0, 31, // last, len 8, DH, Group Num 31.
    };
    TEST_ASSERT_EQUAL_size_t(40, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, g_out, 40);

    // The same octets read back as the same tree.
    IkeV.wire.msg = g_out + PROTOCORE_IKE_PAYLOAD_HDR_LEN;
    IkeV.wire.len = IkeV.n - PROTOCORE_IKE_PAYLOAD_HDR_LEN;
    Ike.sa_first_proposal(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_TRUE(IkeV.proposal.last);
    TEST_ASSERT_EQUAL_UINT8(1, IkeV.proposal.proposal_num);
    TEST_ASSERT_EQUAL_INT(IKE_PROTO_IKE, IkeV.proposal.protocol_id);
    TEST_ASSERT_EQUAL_UINT8(0, IkeV.proposal.spi_size);
    TEST_ASSERT_EQUAL_UINT8(3, IkeV.proposal.num_transforms);

    IkeProposalRef prop = IkeV.proposal;
    IkeTransformIter tit;
    IkeV.walk.transforms = &tit;
    IkeV.walk.proposal = &prop;
    Ike.transform_iter_init(ikev2_work);

    Ike.transform_next(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_TRANSFORM_ENCR, IkeV.transform.type);
    TEST_ASSERT_EQUAL_UINT16(IKE_ENCR_AES_GCM_16, IkeV.transform.id);
    TEST_ASSERT_EQUAL_INT32(256, IkeV.transform.key_length);
    TEST_ASSERT_FALSE(IkeV.transform.last);

    Ike.transform_next(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_TRANSFORM_PRF, IkeV.transform.type);
    TEST_ASSERT_EQUAL_UINT16(IKE_PRF_HMAC_SHA2_256, IkeV.transform.id);
    TEST_ASSERT_EQUAL_INT32(-1, IkeV.transform.key_length); // absent, not zero

    Ike.transform_next(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_TRANSFORM_DH, IkeV.transform.type);
    TEST_ASSERT_EQUAL_UINT16(IKE_DH_CURVE25519, IkeV.transform.id);
    TEST_ASSERT_TRUE(IkeV.transform.last);

    Ike.transform_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 3.3.1: a Child SA proposal names its SPI, and SPI Size says how long it is.
void test_sa_proposal_with_an_spi(void)
{
    static const embed_u8 ESP_SPI[4] = {0xC0, 0xFF, 0xEE, 0x01};
    static const IkeTransform ONE[1] = {{IKE_TRANSFORM_ENCR, IKE_ENCR_AES_GCM_16, 128}};
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_NONE;
    IkeV.prop.proposal_num = 1;
    IkeV.prop.protocol_id = IKE_PROTO_ESP;
    IkeV.prop.spi = ESP_SPI;
    IkeV.prop.spi_size = 4;
    IkeV.prop.transforms = ONE;
    IkeV.prop.num_transforms = 1;
    Ike.sa_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4 + 8 + 4 + 12, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(3, g_out[9]);  // Protocol ID: ESP
    TEST_ASSERT_EQUAL_HEX8(4, g_out[10]); // SPI Size
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ESP_SPI, g_out + 12, 4);

    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = IkeV.n - 4;
    Ike.sa_first_proposal(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_UINT8(4, IkeV.proposal.spi_size);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ESP_SPI, IkeV.proposal.spi, 4);
    TEST_ASSERT_EQUAL_INT(IKE_PROTO_ESP, IkeV.proposal.protocol_id);

    // A proposal with no transforms is not a proposal, and an SPI Size with no SPI is not one either.
    IkeV.prop.num_transforms = 0;
    Ike.sa_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
    IkeV.prop.num_transforms = 1;
    IkeV.prop.spi = EMBED_NULL;
    Ike.sa_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
}

// RFC 7296 sec 3.4: Diffie-Hellman Group Num then two RESERVED octets, then Key Exchange Data.
void test_rfc7296_ke_payload(void)
{
    static const embed_u8 KE_DATA[32] = {0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
                                         0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
                                         0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_NONCE;
    IkeV.pl.data = KE_DATA;
    IkeV.pl.data_len = EMBED_SIZEOF(KE_DATA);
    IkeV.ke.dh_group = IKE_DH_CURVE25519;
    Ike.ke_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4 + 4 + 32, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(40, g_out[0]);   // next = Nonce
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[2]); // Payload Length 40
    TEST_ASSERT_EQUAL_HEX8(0x28, g_out[3]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[4]); // Group Num 31, big endian
    TEST_ASSERT_EQUAL_HEX8(0x1F, g_out[5]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[6]); // RESERVED
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[7]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(KE_DATA, g_out + 8, 32);

    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = IkeV.n - 4;
    Ike.ke_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_UINT16(IKE_DH_CURVE25519, IkeV.ke_ref.dh_group);
    TEST_ASSERT_EQUAL_size_t(32, IkeV.ke_ref.ke_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(KE_DATA, IkeV.ke_ref.ke_data, 32);

    // A body with no room for the Group Num and RESERVED is not a KE payload.
    static const embed_u8 SHORT[3] = {0, 31, 0};
    IkeV.wire.msg = SHORT;
    IkeV.wire.len = EMBED_SIZEOF(SHORT);
    Ike.ke_parse(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 3.9 the Nonce payload, sec 3.5 the Identification payload (ID Type then three
// RESERVED octets), sec 3.8 the Authentication payload (Auth Method then three RESERVED octets).
void test_rfc7296_nonce_id_and_auth_payloads(void)
{
    static const embed_u8 NONCE[16] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                       0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10};
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_NONE;
    IkeV.pl.data = NONCE;
    IkeV.pl.data_len = EMBED_SIZEOF(NONCE);
    Ike.nonce_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(20, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(0x14, g_out[3]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(NONCE, g_out + 4, 16);

    // ID Type 3 is ID_RFC822_ADDR (sec 3.5). Thus the Identification Data is the address itself.
    static const char EMAIL[] = "ike@example.com";
    IkeV.pl.next_payload = IKE_PL_AUTH;
    IkeV.pl.data = (const embed_u8 *)EMAIL;
    IkeV.pl.data_len = EMBED_SIZEOF(EMAIL) - 1;
    IkeV.id.id_type = IKE_ID_RFC822_ADDR;
    Ike.id_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4 + 4 + 15, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(39, g_out[0]); // next = AUTH
    TEST_ASSERT_EQUAL_HEX8(0x17, g_out[3]);
    TEST_ASSERT_EQUAL_HEX8(3, g_out[4]);    // ID Type
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[5]); // RESERVED
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[6]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[7]);
    TEST_ASSERT_EQUAL_MEMORY(EMAIL, g_out + 8, 15);

    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = IkeV.n - 4;
    Ike.id_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_ID_RFC822_ADDR, IkeV.id_ref.id_type);
    TEST_ASSERT_EQUAL_size_t(15, IkeV.id_ref.id_len);

    // Auth Method 2 is the Shared Key Message Integrity Code (sec 3.8), whose data is the 32-octet
    // PRF_HMAC_SHA2_256 output (sec 2.15).
    static const embed_u8 AUTH_DATA[PROTOCORE_IKE_AUTH_LEN] = {0xFF};
    IkeV.pl.next_payload = IKE_PL_NONE;
    IkeV.pl.data = AUTH_DATA;
    IkeV.pl.data_len = EMBED_SIZEOF(AUTH_DATA);
    IkeV.auth.auth_method = IKE_AUTH_PSK;
    Ike.auth_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4 + 4 + 32, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(2, g_out[4]); // Auth Method: PSK
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[5]);

    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = IkeV.n - 4;
    Ike.auth_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_AUTH_PSK, IkeV.auth_ref.auth_method);
    TEST_ASSERT_EQUAL_size_t(32, IkeV.auth_ref.auth_len);

    // A body with no room for the type octet and its RESERVED is neither an ID nor an AUTH payload.
    static const embed_u8 SHORT[3] = {1, 0, 0};
    IkeV.wire.msg = SHORT;
    IkeV.wire.len = EMBED_SIZEOF(SHORT);
    Ike.id_parse(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_ID_RESERVED, IkeV.id_ref.id_type);
    Ike.auth_parse(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_AUTH_RESERVED, IkeV.auth_ref.auth_method);
}

// RFC 7296 sec 3.10: Protocol ID, SPI Size, Notify Message Type, then the SPI and the Notification
// Data. Sec 3.10.1 assigns COOKIE 16390 and RFC 7383 sec 6 assigns
// IKEV2_FRAGMENTATION_SUPPORTED 16430.
void test_rfc7296_notify_payload(void)
{
    TEST_ASSERT_EQUAL_INT(16390, PROTOCORE_IKE_N_COOKIE);
    TEST_ASSERT_EQUAL_INT(16430, PROTOCORE_IKE_N_FRAGMENTATION_SUPPORTED);

    static const embed_u8 ESP_SPI[4] = {0xC0, 0xFF, 0xEE, 0x02};
    static const embed_u8 DATA[3] = {0xAA, 0xBB, 0xCC};
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_NONE;
    IkeV.pl.data = DATA;
    IkeV.pl.data_len = EMBED_SIZEOF(DATA);
    IkeV.prop.protocol_id = IKE_PROTO_ESP;
    IkeV.prop.spi = ESP_SPI;
    IkeV.prop.spi_size = 4;
    IkeV.notify.notify_type = PROTOCORE_IKE_N_FRAGMENTATION_SUPPORTED;
    Ike.notify_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4 + 4 + 4 + 3, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(0x0F, g_out[3]); // Payload Length 15
    TEST_ASSERT_EQUAL_HEX8(3, g_out[4]);    // Protocol ID: ESP
    TEST_ASSERT_EQUAL_HEX8(4, g_out[5]);    // SPI Size
    TEST_ASSERT_EQUAL_HEX8(0x40, g_out[6]); // 16430 = 0x402E
    TEST_ASSERT_EQUAL_HEX8(0x2E, g_out[7]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ESP_SPI, g_out + 8, 4);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, g_out + 12, 3);

    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = IkeV.n - 4;
    Ike.notify_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_PROTO_ESP, IkeV.notify_ref.protocol_id);
    TEST_ASSERT_EQUAL_UINT8(4, IkeV.notify_ref.spi_size);
    TEST_ASSERT_EQUAL_UINT16(16430, IkeV.notify_ref.notify_type);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ESP_SPI, IkeV.notify_ref.spi, 4);
    TEST_ASSERT_EQUAL_size_t(3, IkeV.notify_ref.data_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DATA, IkeV.notify_ref.data, 3);

    // A Notify about no SA carries Protocol ID and SPI Size zero, and no SPI.
    IkeV.prop.protocol_id = IKE_PROTO_NONE;
    IkeV.prop.spi = EMBED_NULL;
    IkeV.prop.spi_size = 0;
    IkeV.pl.data = EMBED_NULL;
    IkeV.pl.data_len = 0;
    Ike.notify_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(8, IkeV.n);
    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = 4;
    Ike.notify_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_NULL(IkeV.notify_ref.spi);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.notify_ref.data_len);

    // An SPI Size the body cannot hold is malformed.
    static const embed_u8 LIES[4] = {0x01, 0x08, 0x40, 0x06}; // SPI Size 8, body is 4
    IkeV.wire.msg = LIES;
    IkeV.wire.len = EMBED_SIZEOF(LIES);
    Ike.notify_parse(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 3.11: Protocol ID, SPI Size, Num of SPIs, then that many SPIs of that size.
void test_rfc7296_delete_payload(void)
{
    static const embed_u8 SPIS[8] = {0xC0, 0xFF, 0xEE, 0x01, 0xC0, 0xFF, 0xEE, 0x02};
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_NONE;
    IkeV.pl.data = SPIS;
    IkeV.prop.protocol_id = IKE_PROTO_ESP;
    IkeV.prop.spi_size = 4;
    IkeV.prop.num_spis = 2;
    Ike.delete_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4 + 4 + 8, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(0x10, g_out[3]);
    TEST_ASSERT_EQUAL_HEX8(3, g_out[4]);
    TEST_ASSERT_EQUAL_HEX8(4, g_out[5]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[6]); // Num of SPIs is 16 bits, big endian
    TEST_ASSERT_EQUAL_HEX8(0x02, g_out[7]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SPIS, g_out + 8, 8);

    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = IkeV.n - 4;
    Ike.delete_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_PROTO_ESP, IkeV.delete_ref.protocol_id);
    TEST_ASSERT_EQUAL_UINT8(4, IkeV.delete_ref.spi_size);
    TEST_ASSERT_EQUAL_UINT16(2, IkeV.delete_ref.num_spis);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SPIS, IkeV.delete_ref.spis, 8);

    // A delete of the IKE SA itself names no SPI (sec 3.11).
    IkeV.prop.protocol_id = IKE_PROTO_IKE;
    IkeV.prop.spi_size = 0;
    IkeV.prop.num_spis = 0;
    Ike.delete_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(8, IkeV.n);
    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = 4;
    Ike.delete_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_NULL(IkeV.delete_ref.spis);

    // A count the body cannot hold is malformed.
    static const embed_u8 LIES[4] = {0x03, 0x04, 0x00, 0x09}; // 9 SPIs of 4 octets, body is 4
    IkeV.wire.msg = LIES;
    IkeV.wire.len = EMBED_SIZEOF(LIES);
    Ike.delete_parse(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 3.13: Number of TSs then three RESERVED octets. Sec 3.13.1: each selector is TS Type,
// IP Protocol ID, Selector Length, Start Port, End Port, the start address and the end address. TS Type 7
// is TS_IPV4_ADDR_RANGE. Thus its addresses are 4 octets and the selector is 16 octets long.
void test_rfc7296_traffic_selectors(void)
{
    static const embed_u8 LO4[4] = {10, 0, 0, 0};
    static const embed_u8 HI4[4] = {10, 0, 0, 255};
    static const embed_u8 LO6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    static const embed_u8 HI6[16] = {0x20, 0x01, 0x0d, 0xb8, 0,    0,    0,    0,
                                     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    static const IkeTrafficSelector SELS[2] = {
        {IKE_TS_IPV4_ADDR_RANGE, 6, 0, 65535, LO4, HI4, 4},  // TCP, every port
        {IKE_TS_IPV6_ADDR_RANGE, 0, 443, 443, LO6, HI6, 16}, // any protocol, one port
    };
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_NONE;
    IkeV.ts.sels = SELS;
    IkeV.ts.num = 2;
    Ike.ts_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4 + 4 + 16 + 40, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(2, g_out[4]);    // Number of TSs
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[5]); // RESERVED
    TEST_ASSERT_EQUAL_HEX8(7, g_out[8]);    // TS Type: IPv4 address range
    TEST_ASSERT_EQUAL_HEX8(6, g_out[9]);    // IP Protocol ID: TCP
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[10]);
    TEST_ASSERT_EQUAL_HEX8(0x10, g_out[11]); // Selector Length 16
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[12]); // Start Port 0
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[13]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, g_out[14]); // End Port 65535
    TEST_ASSERT_EQUAL_HEX8(0xFF, g_out[15]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LO4, g_out + 16, 4);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(HI4, g_out + 20, 4);
    TEST_ASSERT_EQUAL_HEX8(8, g_out[24]);    // TS Type: IPv6 address range
    TEST_ASSERT_EQUAL_HEX8(0x28, g_out[27]); // Selector Length 40

    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = IkeV.n - 4;
    Ike.ts_count(ikev2_work);
    TEST_ASSERT_EQUAL_UINT8(2, IkeV.u8);

    IkeV.ts.index = 0;
    Ike.ts_get(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_TS_IPV4_ADDR_RANGE, IkeV.sel.ts_type);
    TEST_ASSERT_EQUAL_UINT8(6, IkeV.sel.ip_protocol);
    TEST_ASSERT_EQUAL_UINT16(0, IkeV.sel.start_port);
    TEST_ASSERT_EQUAL_UINT16(65535, IkeV.sel.end_port);
    TEST_ASSERT_EQUAL_size_t(4, IkeV.sel.addr_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LO4, IkeV.sel.start_addr, 4);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(HI4, IkeV.sel.end_addr, 4);

    IkeV.ts.index = 1;
    Ike.ts_get(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_TS_IPV6_ADDR_RANGE, IkeV.sel.ts_type);
    TEST_ASSERT_EQUAL_UINT16(443, IkeV.sel.start_port);
    TEST_ASSERT_EQUAL_size_t(16, IkeV.sel.addr_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(HI6, IkeV.sel.end_addr, 16);

    IkeV.ts.index = 2; // past Number of TSs
    Ike.ts_get(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    // A selector whose address halves are not the same length is malformed: the remainder after the
    // 8-octet head has to be even.
    static const embed_u8 ODD[13] = {1, 0, 0, 0, 7, 0, 0, 0x09, 0, 0, 0, 0, 0};
    IkeV.wire.msg = ODD;
    IkeV.wire.len = EMBED_SIZEOF(ODD);
    IkeV.ts.index = 0;
    Ike.ts_get(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 3.15: CFG Type then three RESERVED octets. Sec 3.15.1: each attribute is a reserved
// bit plus a 15-bit Attribute Type, a 2-octet Length, and that many Value octets. Type 1 is
// INTERNAL_IP4_ADDRESS and type 3 is INTERNAL_IP4_DNS.
void test_rfc7296_configuration_payload(void)
{
    static const embed_u8 IP4[4] = {10, 1, 2, 3};
    static const embed_u8 DNS[4] = {8, 8, 8, 8};
    static const IkeCfgAttr ATTRS[3] = {
        {PROTOCORE_IKE_CFG_INTERNAL_IP4_ADDRESS, IP4, 4},
        {PROTOCORE_IKE_CFG_INTERNAL_IP4_DNS, DNS, 4},
        {PROTOCORE_IKE_CFG_INTERNAL_IP4_NETMASK, EMBED_NULL, 0}, // a request asks with an empty value
    };
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_NONE;
    IkeV.cp.cfg_type = IKE_CFG_REPLY;
    IkeV.cp.attrs = ATTRS;
    IkeV.cp.num_attrs = 3;
    Ike.cp_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4 + 4 + 8 + 8 + 4, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(2, g_out[4]);     // CFG Type: CFG_REPLY
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[8]);  // the reserved bit stays clear
    TEST_ASSERT_EQUAL_HEX8(0x01, g_out[9]);  // Attribute Type 1
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[10]); // Length 4
    TEST_ASSERT_EQUAL_HEX8(0x04, g_out[11]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(IP4, g_out + 12, 4);

    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = IkeV.n - 4;
    Ike.cp_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_CFG_REPLY, IkeV.cp_ref.cfg_type);

    IkeCfgAttrIter it;
    IkeV.walk.attrs = &it;
    IkeV.wire.msg = IkeV.cp_ref.attrs;
    IkeV.wire.len = IkeV.cp_ref.attrs_len;
    Ike.cp_attr_iter_init(ikev2_work);

    Ike.cp_attr_next(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_IKE_CFG_INTERNAL_IP4_ADDRESS, IkeV.attr.type);
    TEST_ASSERT_EQUAL_UINT16(4, IkeV.attr.value_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(IP4, IkeV.attr.value, 4);

    Ike.cp_attr_next(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_IKE_CFG_INTERNAL_IP4_DNS, IkeV.attr.type);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DNS, IkeV.attr.value, 4);

    Ike.cp_attr_next(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_UINT16(PROTOCORE_IKE_CFG_INTERNAL_IP4_NETMASK, IkeV.attr.type);
    TEST_ASSERT_EQUAL_UINT16(0, IkeV.attr.value_len);
    TEST_ASSERT_NULL(IkeV.attr.value);

    Ike.cp_attr_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    // A Length that runs past the attribute area is malformed.
    static const embed_u8 LIES[6] = {0x00, 0x01, 0x00, 0x40, 0x00, 0x00};
    IkeV.wire.msg = LIES;
    IkeV.wire.len = EMBED_SIZEOF(LIES);
    Ike.cp_attr_iter_init(ikev2_work);
    Ike.cp_attr_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 3.14, as RFC 5282 sec 3 changes it. The Encrypted payload carries the Initialization
// Vector, the Ciphertext and the Integrity Checksum Data end to end behind the generic header. RFC
// 5282 sec 3.1 gives AES-GCM an 8-octet IV and sec 3.2 a 16-octet ICV.
void test_rfc5282_sk_payload_envelope(void)
{
    TEST_ASSERT_EQUAL_INT(8, PROTOCORE_IKE_GCM_IV_LEN);
    TEST_ASSERT_EQUAL_INT(16, PROTOCORE_IKE_AEAD_ICV_LEN);
    TEST_ASSERT_EQUAL_INT(4, PROTOCORE_IKE_GCM_SALT_LEN);
    TEST_ASSERT_EQUAL_INT(20, IKE_ENCR_AES_GCM_16); // RFC 5282 sec 7.2

    static const embed_u8 IV[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const embed_u8 CT[10] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9};
    static const embed_u8 ICV[16] = {0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7,
                                     0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF};
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_IDI; // the Encrypted payload's Next Payload names the inner chain
    IkeV.sk.iv = IV;
    IkeV.sk.iv_len = EMBED_SIZEOF(IV);
    IkeV.sk.ct = CT;
    IkeV.sk.ct_len = EMBED_SIZEOF(CT);
    IkeV.sk.icv = ICV;
    IkeV.sk.icv_len = EMBED_SIZEOF(ICV);
    Ike.sk_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4 + 8 + 10 + 16, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(35, g_out[0]);   // next = IDi
    TEST_ASSERT_EQUAL_HEX8(0x26, g_out[3]); // Payload Length 38
    TEST_ASSERT_EQUAL_HEX8_ARRAY(IV, g_out + 4, 8);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CT, g_out + 12, 10);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ICV, g_out + 22, 16);

    // The body carves back apart by the lengths the negotiated transform defines.
    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = IkeV.n - 4;
    Ike.sk_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(IV, IkeV.sk_ref.iv, 8);
    TEST_ASSERT_EQUAL_size_t(10, IkeV.sk_ref.ct_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CT, IkeV.sk_ref.ct, 10);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ICV, IkeV.sk_ref.icv, 16);

    // A body too short to hold the IV and the ICV is malformed.
    IkeV.wire.len = 23;
    Ike.sk_parse(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.wire.len = 24; // exactly IV + ICV, with no ciphertext, is still well formed
    Ike.sk_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.sk_ref.ct_len);
}

// RFC 8031 sec 3 gives Curve25519 Diffie-Hellman Group Num 31 and makes the Key Exchange Data the
// 32-octet X25519 public value. RFC 7748 sec 6.1 publishes the vector below.
void test_rfc7748_curve25519_key_exchange(void)
{
    TEST_ASSERT_EQUAL_INT(31, IKE_DH_CURVE25519);
    TEST_ASSERT_EQUAL_INT(32, PROTOCORE_IKE_X25519_LEN);

    // Alice's private key, a
    static const embed_u8 A_PRIV[32] = {0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
                                        0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
                                        0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
    // Alice's public key, X25519(a, 9)
    static const embed_u8 A_PUB[32] = {0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
                                       0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
                                       0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
    // Bob's private key, b
    static const embed_u8 B_PRIV[32] = {0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f,
                                        0x8b, 0x83, 0x80, 0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18,
                                        0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb};
    // Bob's public key, X25519(b, 9)
    static const embed_u8 B_PUB[32] = {0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61,
                                       0xc2, 0xec, 0xe4, 0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78,
                                       0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f};
    // Their shared secret, K
    static const embed_u8 K[32] = {0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b,
                                   0xf4, 0x80, 0x35, 0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1,
                                   0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42};

    embed_u8 pub[32];
    IkeV.ke.dh_group = IKE_DH_CURVE25519;
    IkeV.ke.our_priv = A_PRIV;
    IkeV.ke.our_priv_len = 32;
    IkeV.out.buf = pub;
    IkeV.out.cap = EMBED_SIZEOF(pub);
    Ike.dh_public(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(32, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(A_PUB, pub, 32);

    IkeV.ke.our_priv = B_PRIV;
    Ike.dh_public(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(32, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(B_PUB, pub, 32);

    // Both sides reach the same g^ir from their own private and the peer's Key Exchange Data.
    embed_u8 secret[32];
    IkeV.out.buf = secret;
    IkeV.out.cap = EMBED_SIZEOF(secret);
    IkeV.ke.our_priv = A_PRIV;
    IkeV.ke.our_priv_len = 32;
    IkeV.ke.peer_pub = B_PUB;
    IkeV.ke.peer_pub_len = 32;
    Ike.dh_compute(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(32, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K, secret, 32);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (secret), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(secret)));
    IkeV.ke.our_priv = B_PRIV;
    IkeV.ke.peer_pub = A_PUB;
    Ike.dh_compute(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(32, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K, secret, 32);
}

// The code has only Group Num 31, and its values are 32 octets. Each other group gives nothing, and does not give
// a shorter key or a key of the wrong group.
void test_dh_refuses_other_groups_and_lengths(void)
{
    static const embed_u8 PRIV[32] = {1};
    static const embed_u8 PUB[32] = {9};
    embed_u8 out[32];
    IkeV.out.buf = out;
    IkeV.out.cap = EMBED_SIZEOF(out);
    IkeV.ke.our_priv = PRIV;
    IkeV.ke.our_priv_len = 32;
    IkeV.ke.peer_pub = PUB;
    IkeV.ke.peer_pub_len = 32;

    static const embed_u16 OTHER_GROUPS[3] = {IKE_DH_MODP2048, IKE_DH_ECP256, 0};
    for (embed_word i = 0; i < 3; i++)
    {
        IkeV.ke.dh_group = OTHER_GROUPS[i];
        Ike.dh_public(ikev2_work);
        TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
        Ike.dh_compute(ikev2_work);
        TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
    }

    IkeV.ke.dh_group = IKE_DH_CURVE25519;
    IkeV.ke.our_priv_len = 31;
    Ike.dh_public(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
    Ike.dh_compute(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);

    IkeV.ke.our_priv_len = 32;
    IkeV.ke.peer_pub_len = 31;
    Ike.dh_compute(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);

    IkeV.ke.peer_pub_len = 32;
    IkeV.out.cap = 31;
    Ike.dh_public(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
    Ike.dh_compute(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);

    IkeV.out.cap = EMBED_SIZEOF(out);
    IkeV.ke.our_priv = EMBED_NULL;
    Ike.dh_public(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
    Ike.dh_compute(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0, IkeV.n);
}

// RFC 7296 sec 2.13: the PRF's preferred key length fixes SK_d, SK_pi and SK_pr, which for
// PRF_HMAC_SHA2_256 is 32 octets (RFC 4868 sec 2.1.2). RFC 4868 sec 2.1.1 keys
// AUTH_HMAC_SHA2_256_128 with the full 32-octet hash output. RFC 5282 sec 7.1: an AEAD cipher
// carries its own integrity so SK_ai and SK_ar are empty, and its key has a 4-octet salt appended.
void test_rfc7296_suite_key_lengths(void)
{
    IkeSuite suite;
    IkeKeyLengths lens;

    // AES-GCM-256 with no separate integrity transform.
    suite.encr = IKE_ENCR_AES_GCM_16;
    suite.encr_keylen = 256;
    suite.prf = IKE_PRF_HMAC_SHA2_256;
    suite.integ = 0;
    suite.dh = IKE_DH_CURVE25519;
    IkeV.keymat.suite = &suite;
    IkeV.keymat.lens = &lens;
    Ike.suite_keylengths(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_size_t(32, lens.sk_d);
    TEST_ASSERT_EQUAL_size_t(32, lens.sk_p);
    TEST_ASSERT_EQUAL_size_t(0, lens.sk_a);  // the AEAD carries its own integrity
    TEST_ASSERT_EQUAL_size_t(36, lens.sk_e); // 32 key octets plus the 4-octet salt

    // AES-CBC-256 with AUTH_HMAC_SHA2_256_128: a separate integrity key and no salt.
    suite.encr = IKE_ENCR_AES_CBC;
    suite.integ = IKE_INTEG_HMAC_SHA2_256_128;
    Ike.suite_keylengths(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_size_t(32, lens.sk_a);
    TEST_ASSERT_EQUAL_size_t(32, lens.sk_e);

    // AES-GCM-128: 16 key octets plus the salt.
    suite.encr = IKE_ENCR_AES_GCM_16;
    suite.encr_keylen = 128;
    suite.integ = 0;
    Ike.suite_keylengths(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_size_t(20, lens.sk_e);

    // The schedule stops an unknown PRF, an unknown integrity transform, and a key length that is not
    // a whole number of octets. It does not make a guess for them.
    suite.prf = 2;
    Ike.suite_keylengths(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    suite.prf = IKE_PRF_HMAC_SHA2_256;
    suite.integ = 99;
    Ike.suite_keylengths(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    suite.integ = 0;
    suite.encr_keylen = 129;
    Ike.suite_keylengths(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    suite.encr_keylen = -1;
    Ike.suite_keylengths(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.keymat.lens = EMBED_NULL;
    suite.encr_keylen = 256;
    Ike.suite_keylengths(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 2.13: prf+(K,S) = T1 | T2 | T3 | ... where T1 = prf(K, S | 0x01) and
// Ti = prf(K, Ti-1 | S | i). Every output is therefore a prefix of every longer output of the same
// K and S, and the single-octet counter caps the stream at 255 blocks.
void test_rfc7296_prf_plus_is_one_stream(void)
{
    static const embed_u8 KEY[32] = {0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                                     0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
                                     0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
    static const embed_u8 SEED[8] = {'H', 'i', ' ', 'T', 'h', 'e', 'r', 'e'};

    embed_u8 short_out[32];
    embed_u8 long_out[100];
    IkeV.work = g_work;
    IkeV.keymat.prf_key = KEY;
    IkeV.keymat.prf_key_len = EMBED_SIZEOF(KEY);
    IkeV.keymat.seed = SEED;
    IkeV.keymat.seed_len = EMBED_SIZEOF(SEED);

    IkeV.out.buf = short_out;
    IkeV.out.cap = EMBED_SIZEOF(short_out);
    Ike.prf_plus(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);

    IkeV.out.buf = long_out;
    IkeV.out.cap = EMBED_SIZEOF(long_out);
    Ike.prf_plus(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(short_out, long_out, 32); // T1 is the same block either way

    // The blocks after T1 are not repeats of it: Ti feeds Ti+1.
    TEST_ASSERT_TRUE(
        ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (long_out), .other = (long_out + 32), .bytes = (32))) != 0);
    TEST_ASSERT_TRUE(
        ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (long_out + 32), .other = (long_out + 64), .bytes = (32))) != 0);

    // A different key or a different seed is a different stream.
    embed_u8 other[32];
    IkeV.out.buf = other;
    IkeV.out.cap = EMBED_SIZEOF(other);
    static const embed_u8 SEED2[8] = {'H', 'i', ' ', 'T', 'h', 'e', 'r', 'f'};
    IkeV.keymat.seed = SEED2;
    Ike.prf_plus(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (short_out), .other = (other), .bytes = (32))) !=
                     0);

    IkeV.keymat.seed = SEED;
    static const embed_u8 KEY2[32] = {0x0c};
    IkeV.keymat.prf_key = KEY2;
    Ike.prf_plus(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (short_out), .other = (other), .bytes = (32))) !=
                     0);

    // Nothing to expand into, no key and no seed are each refused.
    IkeV.keymat.prf_key = KEY;
    IkeV.out.cap = 0;
    Ike.prf_plus(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.out.buf = EMBED_NULL;
    IkeV.out.cap = EMBED_SIZEOF(other);
    Ike.prf_plus(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.out.buf = other;
    IkeV.keymat.prf_key = EMBED_NULL;
    Ike.prf_plus(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.keymat.prf_key = KEY;
    IkeV.keymat.seed = EMBED_NULL;
    Ike.prf_plus(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 2.6: a stateless COOKIE is a version identifier for the secret that made it. A hash over Ni, IPi,
// SPIi and that secret follows it. The responder calculates it again and compares.
void test_rfc7296_stateless_cookie(void)
{
    TEST_ASSERT_EQUAL_INT(33, PROTOCORE_IKE_COOKIE_LEN); // one version octet plus a SHA-256 hash

    static const embed_u8 SECRET[16] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                                        0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
    static const embed_u8 NI[16] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    static const embed_u8 IPI[4] = {192, 0, 2, 1};

    embed_u8 cookie[PROTOCORE_IKE_COOKIE_LEN];
    IkeV.work = g_work;
    IkeV.notify.version = 7;
    IkeV.notify.secret = SECRET;
    IkeV.notify.secret_len = EMBED_SIZEOF(SECRET);
    IkeV.notify.ni = NI;
    IkeV.notify.ni_len = EMBED_SIZEOF(NI);
    IkeV.notify.ipi = IPI;
    IkeV.notify.ipi_len = EMBED_SIZEOF(IPI);
    IkeV.notify.spii = SPI_I;
    IkeV.out.buf = cookie;
    IkeV.out.cap = EMBED_SIZEOF(cookie);
    Ike.cookie_compute(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(33, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(7, cookie[0]); // VersionIDofSecret is first. Thus the responder can change the secret

    IkeV.notify.cookie = cookie;
    IkeV.notify.cookie_len = EMBED_SIZEOF(cookie);
    Ike.cookie_verify(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);

    // A cookie made for a different initiator, address or nonce does not verify here.
    static const embed_u8 OTHER_IP[4] = {198, 51, 100, 7};
    IkeV.notify.ipi = OTHER_IP;
    Ike.cookie_verify(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.notify.ipi = IPI;

    static const embed_u8 OTHER_SECRET[16] = {0xB0};
    IkeV.notify.secret = OTHER_SECRET;
    Ike.cookie_verify(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.notify.secret = SECRET;

    // sec 2.6 writes the cookie as <VersionIDofSecret> | Hash(Ni | IPi | SPIi | <secret>). Thus the
    // version octet sits outside the hash. It names which secret to recompute with, and a verify
    // takes it from the cookie itself. Thus a change to it changes the secret that the caller looks up. It does not
    // change the result of the hash compare.
    embed_u8 reversioned[PROTOCORE_IKE_COOKIE_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (reversioned), .src = (cookie), .bytes = (EMBED_SIZEOF(reversioned)));
    reversioned[0] = (embed_u8)(reversioned[0] ^ 0x01);
    IkeV.notify.cookie = reversioned;
    IkeV.notify.cookie_len = EMBED_SIZEOF(reversioned);
    Ike.cookie_verify(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_HEX8(6, reversioned[0]); // the same secret, tagged as a different version

    // One flipped bit anywhere in the hash fails.
    for (embed_word i = 1; i < PROTOCORE_IKE_COOKIE_LEN; i++)
    {
        embed_u8 bad[PROTOCORE_IKE_COOKIE_LEN];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (cookie), .bytes = (EMBED_SIZEOF(bad)));
        bad[i] = (embed_u8)(bad[i] ^ 0x01);
        IkeV.notify.cookie = bad;
        IkeV.notify.cookie_len = EMBED_SIZEOF(bad);
        Ike.cookie_verify(ikev2_work);
        TEST_ASSERT_FALSE(IkeV.ok);
    }

    // A cookie of the wrong length, or none at all, is not a cookie.
    IkeV.notify.cookie = cookie;
    IkeV.notify.cookie_len = 32;
    Ike.cookie_verify(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.notify.cookie = EMBED_NULL;
    IkeV.notify.cookie_len = EMBED_SIZEOF(cookie);
    Ike.cookie_verify(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    // The COOKIE goes back as a Notify with Protocol ID and SPI Size zero (sec 2.6, sec 3.10).
    IkeV.notify.cookie = cookie;
    IkeV.notify.cookie_len = EMBED_SIZEOF(cookie);
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_NONE;
    Ike.cookie_notify_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4 + 4 + 33, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[4]); // Protocol ID
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[5]); // SPI Size
    TEST_ASSERT_EQUAL_HEX8(0x40, g_out[6]); // 16390 = 0x4006
    TEST_ASSERT_EQUAL_HEX8(0x06, g_out[7]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(cookie, g_out + 8, 33);
}

// ---------------------------------------------------------------------------
// The exchange: IKE_SA_INIT then IKE_AUTH with a shared key (RFC 7296 sec 1.2)
// ---------------------------------------------------------------------------

// RFC 7748 sec 6.1: the private keys of Alice and Bob, their public keys, and the shared secret K. The initiator is
// Alice and the responder is Bob. Thus g^ir of the exchange is K (RFC 8031 sec 3).
static const embed_u8 X_A_PRIV[32] = {0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
                                      0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
                                      0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
static const embed_u8 X_A_PUB[32] = {0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
                                     0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
                                     0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
static const embed_u8 X_B_PRIV[32] = {0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f,
                                      0x8b, 0x83, 0x80, 0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18,
                                      0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb};
static const embed_u8 X_B_PUB[32] = {0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61,
                                     0xc2, 0xec, 0xe4, 0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78,
                                     0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f};
static const embed_u8 X_K[32] = {0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b,
                                 0xf4, 0x80, 0x35, 0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1,
                                 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42};

// The SPI of the responder, the nonces Ni and Nr, the shared key, the two identities and the two IVs of the exchange.
static const embed_u8 EX_SPI_R[8] = {0x5A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
static const embed_u8 EX_NI[32] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
                                   0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
                                   0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20};
static const embed_u8 EX_NR[32] = {0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB,
                                   0xFC, 0xFD, 0xFE, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8,
                                   0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF, 0xD1, 0xD2, 0xD3};
static const embed_u8 EX_PSK[] = "a shared key of the two peers";
static const embed_u8 EX_IDI[] = "initiator.example";
static const embed_u8 EX_IDR[] = "responder.example";
static const embed_u8 EX_IV_I[PROTOCORE_IKE_GCM_IV_LEN] = {0, 0, 0, 0, 0, 0, 0, 1};
static const embed_u8 EX_IV_R[PROTOCORE_IKE_GCM_IV_LEN] = {0, 0, 0, 0, 0, 0, 0, 2};

// ENCR_AES_GCM_16 with a 256-bit key, PRF_HMAC_SHA2_256, and Group Num 31. An AEAD cipher has no integrity transform
// (RFC 5282 sec 8).
static const IkeSuite EX_SUITE = {
    .encr = IKE_ENCR_AES_GCM_16, .encr_keylen = 256, .prf = IKE_PRF_HMAC_SHA2_256, .integ = 0, .dh = IKE_DH_CURVE25519};
static const IkeTransform EX_TRANSFORMS[3] = {
    {.type = IKE_TRANSFORM_ENCR, .id = IKE_ENCR_AES_GCM_16, .key_length = 256},
    {.type = IKE_TRANSFORM_PRF, .id = IKE_PRF_HMAC_SHA2_256, .key_length = -1},
    {.type = IKE_TRANSFORM_DH, .id = IKE_DH_CURVE25519, .key_length = -1},
};

// The two ends, and the four messages of the exchange.
static IkeHandshake ex_init;
static IkeHandshake ex_resp;
static embed_u8 ex_msg1[PROTOCORE_IKE_MSG_MAX];
static embed_u8 ex_msg2[PROTOCORE_IKE_MSG_MAX];
static embed_u8 ex_msg3[PROTOCORE_IKE_MSG_MAX];
static embed_u8 ex_msg4[PROTOCORE_IKE_MSG_MAX];
static embed_word ex_len1;
static embed_word ex_len2;
static embed_word ex_len3;
static embed_word ex_len4;

// The operands that both roles share: the suite, its transforms, and the scratch region.
static void ex_common(void)
{
    IkeV.work = g_work;
    IkeV.keymat.suite = &EX_SUITE;
    IkeV.prop.transforms = EX_TRANSFORMS;
    IkeV.prop.num_transforms = 3;
    IkeV.id.id_type = IKE_ID_FQDN;
}

// Message 1, from the initiator: HDR, SAi1, KEi, Ni.
static void ex_initiator_start(void)
{
    ex_common();
    IkeV.sess.hs = &ex_init;
    IkeV.sess.our_spi = SPI_I;
    IkeV.sess.our_nonce = EX_NI;
    IkeV.sess.our_nonce_len = EMBED_SIZEOF(EX_NI);
    IkeV.ke.our_priv = X_A_PRIV;
    IkeV.ke.our_pub = X_A_PUB;
    IkeV.out.buf = ex_msg1;
    IkeV.out.cap = EMBED_SIZEOF(ex_msg1);
    Ike.initiator_start(ikev2_work);
    ex_len1 = IkeV.n;
}

// Message 2, from the responder: HDR, SAr1, KEr, Nr.
static void ex_responder_on_sa_init(const embed_u8 *req, embed_word len)
{
    ex_common();
    IkeV.sess.hs = &ex_resp;
    IkeV.wire.msg = req;
    IkeV.wire.len = len;
    IkeV.sess.our_spi = EX_SPI_R;
    IkeV.sess.our_nonce = EX_NR;
    IkeV.sess.our_nonce_len = EMBED_SIZEOF(EX_NR);
    IkeV.ke.our_priv = X_B_PRIV;
    IkeV.ke.our_pub = X_B_PUB;
    IkeV.out.buf = ex_msg2;
    IkeV.out.cap = EMBED_SIZEOF(ex_msg2);
    Ike.responder_on_sa_init(ikev2_work);
    ex_len2 = IkeV.n;
}

static embed_bool ex_initiator_on_sa_init(const embed_u8 *resp, embed_word len)
{
    ex_common();
    IkeV.sess.hs = &ex_init;
    IkeV.wire.msg = resp;
    IkeV.wire.len = len;
    Ike.initiator_on_sa_init(ikev2_work);
    return IkeV.ok;
}

// Message 3, from the initiator: HDR, SK {IDi, AUTH}, under @p psk.
static void ex_initiator_auth(const embed_u8 *psk, embed_word psk_len)
{
    ex_common();
    IkeV.sess.hs = &ex_init;
    IkeV.pl.data = EX_IDI;
    IkeV.pl.data_len = EMBED_SIZEOF(EX_IDI) - 1u;
    IkeV.auth.psk = psk;
    IkeV.auth.psk_len = psk_len;
    IkeV.sk.iv = EX_IV_I;
    IkeV.out.buf = ex_msg3;
    IkeV.out.cap = EMBED_SIZEOF(ex_msg3);
    Ike.initiator_build_auth_psk(ikev2_work);
    ex_len3 = IkeV.n;
}

// Message 4, from the responder: HDR, SK {IDr, AUTH}, under @p psk.
static void ex_responder_on_auth(const embed_u8 *req, embed_word len, const embed_u8 *psk, embed_word psk_len)
{
    ex_common();
    IkeV.sess.hs = &ex_resp;
    IkeV.wire.msg = req;
    IkeV.wire.len = len;
    IkeV.pl.data = EX_IDR;
    IkeV.pl.data_len = EMBED_SIZEOF(EX_IDR) - 1u;
    IkeV.auth.psk = psk;
    IkeV.auth.psk_len = psk_len;
    IkeV.sk.iv = EX_IV_R;
    IkeV.out.buf = ex_msg4;
    IkeV.out.cap = EMBED_SIZEOF(ex_msg4);
    Ike.responder_on_auth_psk(ikev2_work);
    ex_len4 = IkeV.n;
}

static embed_bool ex_initiator_on_auth(const embed_u8 *resp, embed_word len, const embed_u8 *psk, embed_word psk_len)
{
    ex_common();
    IkeV.sess.hs = &ex_init;
    IkeV.wire.msg = resp;
    IkeV.wire.len = len;
    IkeV.auth.psk = psk;
    IkeV.auth.psk_len = psk_len;
    Ike.initiator_on_auth_psk(ikev2_work);
    return IkeV.ok;
}

// Runs IKE_SA_INIT to the end on both sides.
static void ex_sa_init(void)
{
    ex_initiator_start();
    TEST_ASSERT_NOT_EQUAL_size_t(0u, ex_len1);
    ex_responder_on_sa_init(ex_msg1, ex_len1);
    TEST_ASSERT_NOT_EQUAL_size_t(0u, ex_len2);
    TEST_ASSERT_TRUE(ex_initiator_on_sa_init(ex_msg2, ex_len2));
}

// RFC 7296 sec 2.13: prf+ (K,S) = T1 | T2 | T3 | ..., where T1 = prf (K, S | 0x01) and Tn = prf (K, Tn-1 | S | n). This
// copy uses the HMAC-SHA-256 module alone, and not the key schedule of the IKEv2 module.
static void ex_prf_plus(const embed_u8 *key, embed_word key_len, const embed_u8 *seed, embed_word seed_len,
                        embed_u8 *out, embed_word out_len)
{
    embed_u8 block[IDEMIP_SHA256_LEN + 128u + 1u];
    embed_u8 t[IDEMIP_SHA256_LEN];
    embed_word done = 0u;
    for (embed_u8 n = 1u; done < out_len; n++)
    {
        embed_word at = 0u;
        if (n > 1u)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = block, .src = t, .bytes = EMBED_SIZEOF(t));
            at = EMBED_SIZEOF(t);
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = block + at, .src = seed, .bytes = seed_len);
        at += seed_len;
        block[at] = n;
        at++;
        sha256.hmac_begin(g_work, key, key_len);
        sha256.take(g_work, block, at);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = t, .at = sha256.hmac_finish(g_work),
                   .size = (embed_word)IDEMIP_SHA256_LEN);
        embed_word take = out_len - done;
        if (take > EMBED_SIZEOF(t))
        {
            take = EMBED_SIZEOF(t);
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + done, .src = t, .bytes = take);
        done += take;
    }
}

// RFC 7296 sec 2.14: SKEYSEED = prf(Ni | Nr, g^ir), and {SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr} =
// prf+ (SKEYSEED, Ni | Nr | SPIi | SPIr). The AEAD has no integrity keys, and each SK_e carries a 4-octet salt (RFC
// 5282 sec 7.1). Thus the stream is 32 + 0 + 0 + 36 + 36 + 32 + 32 octets.
#define EX_STREAM_LEN (32u + 36u + 36u + 32u + 32u)
static void ex_expected_stream(embed_u8 *stream)
{
    embed_u8 nonces[64];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonces, .src = EX_NI, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = nonces + 32, .src = EX_NR, .bytes = 32u);
    embed_u8 skeyseed[IDEMIP_SHA256_LEN];
    sha256.hmac_begin(g_work, nonces, EMBED_SIZEOF(nonces));
    sha256.take(g_work, X_K, EMBED_SIZEOF(X_K));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = skeyseed, .at = sha256.hmac_finish(g_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    embed_u8 seed[80];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed, .src = nonces, .bytes = 64u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed + 64, .src = SPI_I, .bytes = 8u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed + 72, .src = EX_SPI_R, .bytes = 8u);
    ex_prf_plus(skeyseed, EMBED_SIZEOF(skeyseed), seed, EMBED_SIZEOF(seed), stream, EX_STREAM_LEN);
}

// RFC 7296 sec 2.15: AUTH = prf( prf(Shared Secret, "Key Pad for IKEv2"), <SignedOctets>), where SignedOctets =
// RealMessage | Nonce of the peer | prf(SK_p, RestOfIDPayload).
static void ex_expected_auth(const embed_u8 *real, embed_word real_len, const embed_u8 *nonce, const embed_u8 *sk_p,
                             const embed_u8 *id_body, embed_word id_body_len, embed_u8 *auth)
{
    static const embed_u8 pad[] = "Key Pad for IKEv2";
    embed_u8 keypad[IDEMIP_SHA256_LEN];
    sha256.hmac_begin(g_work, EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    sha256.take(g_work, pad, EMBED_SIZEOF(pad) - 1u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = keypad, .at = sha256.hmac_finish(g_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    embed_u8 macid[IDEMIP_SHA256_LEN];
    sha256.hmac_begin(g_work, sk_p, 32u);
    sha256.take(g_work, id_body, id_body_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = macid, .at = sha256.hmac_finish(g_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    static embed_u8 signed_octets[PROTOCORE_IKE_MSG_MAX + 64u];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = signed_octets, .src = real, .bytes = real_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = signed_octets + real_len, .src = nonce, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = signed_octets + real_len + 32u, .src = macid,
               .bytes = EMBED_SIZEOF(macid));
    sha256.hmac_begin(g_work, keypad, EMBED_SIZEOF(keypad));
    sha256.take(g_work, signed_octets, real_len + 64u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = auth, .at = sha256.hmac_finish(g_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
}

// RFC 7296 sec 1.2 and sec 2.14: after IKE_SA_INIT both ends hold the same seven keys, in the order and at the lengths
// of sec 2.14. Each key matches a schedule recomputed here from the RFC 7748 secret and HMAC-SHA-256.
void test_rfc7296_sa_init_derives_the_keys_of_sec_2_14_on_both_ends(void)
{
    ex_sa_init();
    TEST_ASSERT_EQUAL_INT(IKE_ST_SA_INIT_DONE, ex_init.state);
    TEST_ASSERT_EQUAL_INT(IKE_ST_SA_INIT_DONE, ex_resp.state);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(EX_SPI_R, ex_init.sa.resp_spi, 8);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SPI_I, ex_resp.sa.init_spi, 8);

    // Sec 2.6: the request carries a zero Responder's SPI, and the response carries the SPI of the responder.
    static const embed_u8 zero[8] = {0};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(zero, ex_msg1 + 8, 8);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(EX_SPI_R, ex_msg2 + 8, 8);
    // Sec 3.1: Exchange Type 34, the I flag on the request and the R flag on the response, Message ID zero.
    TEST_ASSERT_EQUAL_HEX8(34, ex_msg1[18]);
    TEST_ASSERT_EQUAL_HEX8(0x08, ex_msg1[19]);
    TEST_ASSERT_EQUAL_HEX8(0x20, ex_msg2[19] & 0x20);

    static embed_u8 stream[EX_STREAM_LEN];
    ex_expected_stream(stream);
    const IkeKeyMaterial *const k = &ex_init.sa.keys;
    TEST_ASSERT_EQUAL_size_t(32u, k->sk_d_len);
    TEST_ASSERT_EQUAL_size_t(0u, k->sk_a_len);
    TEST_ASSERT_EQUAL_size_t(36u, k->sk_e_len);
    TEST_ASSERT_EQUAL_size_t(32u, k->sk_p_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stream, k->sk_d, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stream + 32, k->sk_ei, 36);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stream + 68, k->sk_er, 36);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stream + 104, k->sk_pi, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stream + 136, k->sk_pr, 32);

    const IkeKeyMaterial *const r = &ex_resp.sa.keys;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(k->sk_d, r->sk_d, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(k->sk_ei, r->sk_ei, 36);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(k->sk_er, r->sk_er, 36);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(k->sk_pi, r->sk_pi, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(k->sk_pr, r->sk_pr, 32);
}

// RFC 7296 sec 1.2: IKE_AUTH with a shared key brings both ends to an established IKE SA. The AUTH payload of the
// initiator is the value of sec 2.15, recomputed here. The message decrypts under SK_ei with its salt (RFC 5282 sec 4).
void test_rfc7296_ike_auth_with_a_shared_key_establishes_both_ends(void)
{
    ex_sa_init();
    ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    TEST_ASSERT_NOT_EQUAL_size_t(0u, ex_len3);
    TEST_ASSERT_EQUAL_INT(IKE_ST_AUTH_SENT, ex_init.state);
    // Sec 3.1: IKE_AUTH is Exchange Type 35, and its first pair has Message ID 1.
    TEST_ASSERT_EQUAL_HEX8(35, ex_msg3[18]);
    TEST_ASSERT_EQUAL_HEX8(1, ex_msg3[23]);

    // Decrypt a copy with the keys of the recomputed schedule. The chain is IDi, then AUTH.
    static embed_u8 stream[EX_STREAM_LEN];
    ex_expected_stream(stream);
    static embed_u8 copy[PROTOCORE_IKE_MSG_MAX];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = copy, .src = ex_msg3, .bytes = ex_len3);
    IkeV.sk.msg = copy;
    IkeV.sk.msg_len = ex_len3;
    IkeV.sk.key = stream + 32;
    IkeV.sk.salt = stream + 32 + PROTOCORE_IKE_AEAD_KEY_LEN;
    Ike.auth_msg_open(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT(IKE_PL_IDI, IkeV.opened.first_inner_type);
    const embed_u8 *const inner = IkeV.opened.inner;
    const embed_word idi_len = 4u + 4u + (EMBED_SIZEOF(EX_IDI) - 1u);
    TEST_ASSERT_EQUAL_size_t(idi_len + 4u + 4u + 32u, IkeV.opened.inner_len);
    TEST_ASSERT_EQUAL_HEX8(IKE_ID_FQDN, inner[4]);
    TEST_ASSERT_EQUAL_MEMORY(EX_IDI, inner + 8, EMBED_SIZEOF(EX_IDI) - 1u);
    TEST_ASSERT_EQUAL_HEX8(IKE_AUTH_PSK, inner[idi_len + 4]);
    embed_u8 auth[32];
    ex_expected_auth(ex_msg1, ex_len1, EX_NR, stream + 104, inner + 4, idi_len - 4u, auth);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(auth, inner + idi_len + 8, 32);

    ex_responder_on_auth(ex_msg3, ex_len3, EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    TEST_ASSERT_NOT_EQUAL_size_t(0u, ex_len4);
    TEST_ASSERT_EQUAL_INT(IKE_ST_ESTABLISHED, ex_resp.state);
    TEST_ASSERT_EQUAL_HEX8(0x20, ex_msg4[19] & 0x20);

    TEST_ASSERT_TRUE(ex_initiator_on_auth(ex_msg4, ex_len4, EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u));
    TEST_ASSERT_EQUAL_INT(IKE_ST_ESTABLISHED, ex_init.state);
}

// RFC 7296 sec 2.15: a responder that holds a different shared key computes a different AUTH. It refuses the
// initiator, and sends no response.
void test_rfc7296_ike_auth_under_a_different_key_fails_at_the_responder(void)
{
    static const embed_u8 other[] = "not the shared key";
    ex_sa_init();
    ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    ex_responder_on_auth(ex_msg3, ex_len3, other, EMBED_SIZEOF(other) - 1u);
    TEST_ASSERT_EQUAL_size_t(0u, ex_len4);
    TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_resp.state);
}

// The initiator checks the AUTH of the responder the same way. A response under a different key fails it.
void test_rfc7296_ike_auth_under_a_different_key_fails_at_the_initiator(void)
{
    static const embed_u8 other[] = "not the shared key";
    ex_sa_init();
    ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    ex_responder_on_auth(ex_msg3, ex_len3, EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    TEST_ASSERT_FALSE(ex_initiator_on_auth(ex_msg4, ex_len4, other, EMBED_SIZEOF(other) - 1u));
    TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_init.state);
}

// RFC 5282 sec 5.1: the ICV covers the header, the Encrypted payload header, the IV and the ciphertext. A change of
// one bit anywhere in the message fails the open, and the responder refuses it.
void test_rfc5282_a_changed_bit_in_ike_auth_fails_the_responder(void)
{
    ex_sa_init();
    ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    static const embed_word at[4] = {20u, 32u, 40u, 0u};
    static embed_u8 bad[PROTOCORE_IKE_MSG_MAX];
    for (embed_word i = 0u; i < 4u; i++)
    {
        const embed_word where = at[i] == 0u ? ex_len3 - 1u : at[i];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = ex_msg3, .bytes = ex_len3);
        bad[where] = (embed_u8)(bad[where] ^ 0x01u);
        ex_resp.state = IKE_ST_SA_INIT_DONE;
        ex_responder_on_auth(bad, ex_len3, EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
        TEST_ASSERT_EQUAL_size_t(0u, ex_len4);
        TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_resp.state);
    }
}

// RFC 7296 sec 2.6 and sec 3.1: the response echoes the SPI of the initiator and carries the R flag. A response with
// another SPI fails the initiator. A request with the R flag is not a request, and the responder sends nothing.
void test_rfc7296_sa_init_refuses_a_wrong_spi_or_direction(void)
{
    ex_initiator_start();
    ex_responder_on_sa_init(ex_msg1, ex_len1);
    static embed_u8 bad[PROTOCORE_IKE_MSG_MAX];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = ex_msg2, .bytes = ex_len2);
    bad[0] = (embed_u8)(bad[0] ^ 0xFFu);
    TEST_ASSERT_FALSE(ex_initiator_on_sa_init(bad, ex_len2));
    TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_init.state);

    ex_responder_on_sa_init(ex_msg2, ex_len2);
    TEST_ASSERT_EQUAL_size_t(0u, ex_len2);
}

// Each step runs only in its own state. IKE_AUTH before the end of IKE_SA_INIT builds nothing. The initiator stops
// a second IKE_SA_INIT response after it goes to the next state.
void test_rfc7296_a_step_out_of_order_does_nothing(void)
{
    ex_initiator_start();
    ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    TEST_ASSERT_EQUAL_size_t(0u, ex_len3);
    TEST_ASSERT_EQUAL_INT(IKE_ST_SA_INIT_SENT, ex_init.state);

    ex_responder_on_sa_init(ex_msg1, ex_len1);
    TEST_ASSERT_TRUE(ex_initiator_on_sa_init(ex_msg2, ex_len2));
    TEST_ASSERT_FALSE(ex_initiator_on_sa_init(ex_msg2, ex_len2));
    TEST_ASSERT_EQUAL_INT(IKE_ST_SA_INIT_DONE, ex_init.state);
}

// ---------------------------------------------------------------------------
// Child SA keys and the rekey of the IKE SA (RFC 7296 sec 2.17, sec 2.18)
// ---------------------------------------------------------------------------

// RFC 7296 sec 2.17: KEYMAT = prf+(SK_d, Ni | Nr). With a new key exchange it is prf+(SK_d, g^ir (new) | Ni | Nr).
void test_rfc7296_child_sa_keymat_is_prf_plus_of_sk_d(void)
{
    ex_sa_init();
    const embed_u8 *const sk_d = ex_init.sa.keys.sk_d;
    embed_u8 seed[32u + 64u];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed, .src = X_K, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed + 32, .src = EX_NI, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed + 64, .src = EX_NR, .bytes = 32u);

    // Two ESP keys of AES-GCM-256 with salt, one each way: 2 x 36 octets.
    embed_u8 keymat[72];
    embed_u8 expect[72];
    IkeV.work = g_work;
    IkeV.keymat.sk_d = sk_d;
    IkeV.keymat.sk_d_len = 32u;
    IkeV.keymat.dh_secret = EMBED_NULL;
    IkeV.keymat.dh_len = 0u;
    IkeV.keymat.ni = EX_NI;
    IkeV.keymat.ni_len = 32u;
    IkeV.keymat.nr = EX_NR;
    IkeV.keymat.nr_len = 32u;
    IkeV.out.buf = keymat;
    IkeV.out.cap = EMBED_SIZEOF(keymat);
    Ike.child_keymat(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    ex_prf_plus(sk_d, 32u, seed + 32, 64u, expect, EMBED_SIZEOF(expect));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expect, keymat, EMBED_SIZEOF(keymat));

    IkeV.keymat.dh_secret = X_K;
    IkeV.keymat.dh_len = 32u;
    Ike.child_keymat(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    ex_prf_plus(sk_d, 32u, seed, EMBED_SIZEOF(seed), expect, EMBED_SIZEOF(expect));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expect, keymat, EMBED_SIZEOF(keymat));

    // No SK_d, no room, and a nonce longer than sec 3.9 allows are each refused.
    IkeV.keymat.sk_d = EMBED_NULL;
    Ike.child_keymat(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.keymat.sk_d = sk_d;
    IkeV.out.cap = 0u;
    Ike.child_keymat(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.out.cap = EMBED_SIZEOF(keymat);
    IkeV.keymat.ni_len = PROTOCORE_IKE_NONCE_MAX + 1u;
    Ike.child_keymat(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 2.18: the new IKE SA takes SKEYSEED = prf(SK_d (old), g^ir (new) | Ni | Nr). Then it takes the keys of
// sec 2.14 with the new SPIs. This test calculates the two steps again with HMAC-SHA-256.
void test_rfc7296_rekey_of_the_ike_sa_derives_keys_from_the_old_sk_d(void)
{
    ex_sa_init();
    static embed_u8 old_sk_d[32];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = old_sk_d, .src = ex_init.sa.keys.sk_d, .bytes = 32u);
    static const embed_u8 NEW_SPI_I[8] = {0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7};
    static const embed_u8 NEW_SPI_R[8] = {0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7};

    IkeKeyLengths lens = {.sk_d = 32u, .sk_a = 0u, .sk_e = 36u, .sk_p = 32u};
    static IkeKeyMaterial keys;
    IkeV.work = g_work;
    IkeV.keymat.sk_d = old_sk_d;
    IkeV.keymat.sk_d_len = 32u;
    IkeV.keymat.dh_secret = X_K;
    IkeV.keymat.dh_len = 32u;
    IkeV.keymat.ni = EX_NI;
    IkeV.keymat.ni_len = 32u;
    IkeV.keymat.nr = EX_NR;
    IkeV.keymat.nr_len = 32u;
    IkeV.keymat.spi_i = NEW_SPI_I;
    IkeV.keymat.spi_r = NEW_SPI_R;
    IkeV.keymat.lens = &lens;
    IkeV.keymat.keys = &keys;
    Ike.rekey_derive_keys(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);

    embed_u8 seed[96];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed, .src = X_K, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed + 32, .src = EX_NI, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seed + 64, .src = EX_NR, .bytes = 32u);
    embed_u8 skeyseed[32];
    sha256.hmac_begin(g_work, old_sk_d, 32u);
    sha256.take(g_work, seed, EMBED_SIZEOF(seed));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = skeyseed, .at = sha256.hmac_finish(g_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    embed_u8 s[80];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s, .src = EX_NI, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s + 32, .src = EX_NR, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s + 64, .src = NEW_SPI_I, .bytes = 8u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s + 72, .src = NEW_SPI_R, .bytes = 8u);
    static embed_u8 stream[EX_STREAM_LEN];
    ex_prf_plus(skeyseed, EMBED_SIZEOF(skeyseed), s, EMBED_SIZEOF(s), stream, EX_STREAM_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stream, keys.sk_d, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stream + 32, keys.sk_ei, 36);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stream + 68, keys.sk_er, 36);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stream + 104, keys.sk_pi, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stream + 136, keys.sk_pr, 32);
    // The new SK_d is not the old one.
    TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = keys.sk_d, .other = old_sk_d, .bytes = 32u) != 0);

    // Sec 2.18 requires a new key exchange. The call stops a rekey without g^ir, or with a secret too long for
    // Group 31.
    IkeV.keymat.dh_secret = EMBED_NULL;
    Ike.rekey_derive_keys(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.keymat.dh_secret = X_K;
    IkeV.keymat.dh_len = 33u;
    Ike.rekey_derive_keys(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.keymat.dh_len = 32u;
    IkeV.keymat.spi_r = EMBED_NULL;
    Ike.rekey_derive_keys(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// ---------------------------------------------------------------------------
// Message fragmentation (RFC 7383)
// ---------------------------------------------------------------------------

// RFC 7383 sec 2.5: the Encrypted Fragment payload starts with the generic payload header. Then come Fragment Number
// and Total Fragments as two 16-bit fields, then the IV, the ciphertext and the ICV. A parse of the body gives each
// part back.
void test_rfc7383_encrypted_fragment_payload_layout(void)
{
    static const embed_u8 IV[8] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7};
    static const embed_u8 CT[5] = {0x11, 0x22, 0x33, 0x44, 0x55};
    static const embed_u8 ICV[16] = {0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
                                     0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF};
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_IDI;
    IkeV.frag.frag_num = 2u;
    IkeV.frag.total = 3u;
    IkeV.sk.iv = IV;
    IkeV.sk.iv_len = EMBED_SIZEOF(IV);
    IkeV.sk.ct = CT;
    IkeV.sk.ct_len = EMBED_SIZEOF(CT);
    IkeV.sk.icv = ICV;
    IkeV.sk.icv_len = EMBED_SIZEOF(ICV);
    Ike.skf_build(ikev2_work);
    const embed_word want = 4u + 4u + 8u + 5u + 16u;
    TEST_ASSERT_EQUAL_size_t(want, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(IKE_PL_IDI, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[2]);
    TEST_ASSERT_EQUAL_HEX8(want, g_out[3]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[4]); // Fragment Number, 2
    TEST_ASSERT_EQUAL_HEX8(0x02, g_out[5]);
    TEST_ASSERT_EQUAL_HEX8(0x00, g_out[6]); // Total Fragments, 3
    TEST_ASSERT_EQUAL_HEX8(0x03, g_out[7]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(IV, g_out + 8, 8);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CT, g_out + 16, 5);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ICV, g_out + 21, 16);

    IkeV.wire.msg = g_out + 4;
    IkeV.wire.len = want - 4u;
    Ike.skf_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_UINT16(2u, IkeV.sk_ref.frag_num);
    TEST_ASSERT_EQUAL_UINT16(3u, IkeV.sk_ref.total);
    TEST_ASSERT_EQUAL_PTR(g_out + 8, IkeV.sk_ref.iv);
    TEST_ASSERT_EQUAL_PTR(g_out + 16, IkeV.sk_ref.ct);
    TEST_ASSERT_EQUAL_size_t(5u, IkeV.sk_ref.ct_len);
    TEST_ASSERT_EQUAL_PTR(g_out + 21, IkeV.sk_ref.icv);
}

// RFC 7383 sec 2.5 and sec 2.6: both counters are 1 or more, and the Fragment Number is at most Total Fragments. A
// build and a parse each refuse other values, and a body too short for the IV and the ICV.
void test_rfc7383_fragment_counters_are_checked(void)
{
    static const embed_u8 IV[8] = {0};
    static const embed_u8 ICV[16] = {0};
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.sk.iv = IV;
    IkeV.sk.iv_len = EMBED_SIZEOF(IV);
    IkeV.sk.ct = EMBED_NULL;
    IkeV.sk.ct_len = 0u;
    IkeV.sk.icv = ICV;
    IkeV.sk.icv_len = EMBED_SIZEOF(ICV);
    static const embed_u16 bad[3][2] = {{0u, 3u}, {1u, 0u}, {4u, 3u}};
    for (embed_word i = 0u; i < 3u; i++)
    {
        IkeV.frag.frag_num = bad[i][0];
        IkeV.frag.total = bad[i][1];
        Ike.skf_build(ikev2_work);
        TEST_ASSERT_EQUAL_size_t(0u, IkeV.n);
    }

    embed_u8 body[4u + 8u + 16u] = {0};
    IkeV.wire.msg = body;
    IkeV.wire.len = EMBED_SIZEOF(body);
    for (embed_word i = 0u; i < 3u; i++)
    {
        body[0] = (embed_u8)(bad[i][0] >> 8);
        body[1] = (embed_u8)bad[i][0];
        body[2] = (embed_u8)(bad[i][1] >> 8);
        body[3] = (embed_u8)bad[i][1];
        Ike.skf_parse(ikev2_work);
        TEST_ASSERT_FALSE(IkeV.ok);
    }
    body[1] = 1u;
    body[3] = 1u;
    IkeV.wire.len = EMBED_SIZEOF(body) - 1u;
    Ike.skf_parse(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.wire.len = EMBED_SIZEOF(body);
    Ike.skf_parse(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
}

// RFC 7383 sec 2.6: the receiver keeps the fragments in any order of arrival. When each one arrives, it merges them
// in the order of their numbers. It stops a second copy of a fragment, and a fragment with another Total Fragments.
void test_rfc7383_fragments_reassemble_in_number_order(void)
{
    static IkeFragReasm reasm;
    static embed_u8 pool[64];
    IkeV.frag.reasm = &reasm;
    IkeV.out.buf = pool;
    IkeV.out.cap = EMBED_SIZEOF(pool);
    Ike.frag_reasm_init(ikev2_work);

    static const char *const part[3] = {"one-", "two-", "three"};
    static const embed_word part_len[3] = {4u, 4u, 5u};
    static const embed_u16 order[3] = {3u, 1u, 2u};
    for (embed_word i = 0u; i < 3u; i++)
    {
        const embed_u16 num = order[i];
        IkeV.frag.frag_num = num;
        IkeV.frag.total = 3u;
        IkeV.frag.chunk = (const embed_u8 *)part[num - 1u];
        IkeV.frag.chunk_len = part_len[num - 1u];
        Ike.frag_reasm_complete(ikev2_work);
        TEST_ASSERT_FALSE(IkeV.ok);
        Ike.frag_reasm_add(ikev2_work);
        TEST_ASSERT_TRUE(IkeV.ok);
        if (i == 0u)
        {
            // The receiver stops a copy of fragment 3, and a fragment that names 4 as the total.
            Ike.frag_reasm_add(ikev2_work);
            TEST_ASSERT_FALSE(IkeV.ok);
            IkeV.frag.frag_num = 1u;
            IkeV.frag.total = 4u;
            Ike.frag_reasm_add(ikev2_work);
            TEST_ASSERT_FALSE(IkeV.ok);
        }
    }
    Ike.frag_reasm_complete(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);

    embed_u8 whole[32];
    IkeV.out.buf = whole;
    IkeV.out.cap = EMBED_SIZEOF(whole);
    Ike.frag_reasm_assemble(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(13u, IkeV.n);
    TEST_ASSERT_EQUAL_MEMORY("one-two-three", whole, 13u);

    // A buffer too short for the whole message gets nothing.
    IkeV.out.cap = 12u;
    Ike.frag_reasm_assemble(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0u, IkeV.n);
}

// A reassembly that is not whole gives nothing. The receiver stops a fragment past PROTOCORE_IKE_FRAG_MAX, and a
// fragment past the room of the pool.
void test_rfc7383_reassembly_refuses_what_it_cannot_hold(void)
{
    static IkeFragReasm reasm;
    static embed_u8 pool[8];
    IkeV.frag.reasm = &reasm;
    IkeV.out.buf = pool;
    IkeV.out.cap = EMBED_SIZEOF(pool);
    Ike.frag_reasm_init(ikev2_work);

    IkeV.frag.frag_num = 1u;
    IkeV.frag.total = (embed_u16)(PROTOCORE_IKE_FRAG_MAX + 1u);
    IkeV.frag.chunk = (const embed_u8 *)"abc";
    IkeV.frag.chunk_len = 3u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    IkeV.frag.total = 2u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    embed_u8 whole[16];
    IkeV.out.buf = whole;
    IkeV.out.cap = EMBED_SIZEOF(whole);
    Ike.frag_reasm_assemble(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0u, IkeV.n);

    IkeV.frag.frag_num = 2u;
    IkeV.frag.chunk = (const embed_u8 *)"0123456";
    IkeV.frag.chunk_len = 7u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// ---------------------------------------------------------------------------
// Signature AUTH (RFC 7296 sec 2.15, sec 3.8) against signatures that OpenSSL made
// ---------------------------------------------------------------------------

// The inputs of SignedOctets = RealMessage | Nonce | prf(SK_p, RestOfIDPayload), an RSA-2048 key and a P-256 key, and
// the signature of each key over those octets. `openssl dgst -sha256 -sign` made both signatures, the RSA one in the
// PKCS #1 v1.5 form of Auth Method 1, and the P-256 one as r | s.
static const embed_u8 SIG_REAL[44] = {0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A,
                                      0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45,
                                      0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50,
                                      0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B};
static const embed_u8 SIG_NONCE[32] = {0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A,
                                       0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
                                       0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
static const embed_u8 SIG_SK_P[32] = {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A,
                                      0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65,
                                      0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F};
static const embed_u8 SIG_ID_BODY[18] = {0x02, 0x00, 0x00, 0x00, 0x73, 0x69, 0x67, 0x6E, 0x65,
                                         0x72, 0x2E, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65};
static const embed_u8 SIG_RSA_N[256] = {
    0xB9, 0xED, 0xC7, 0xDF, 0x8C, 0x85, 0x4C, 0x19, 0xF7, 0x23, 0xEF, 0xF8, 0xCC, 0x01, 0x96, 0xF0, 0x60, 0xF8, 0x52,
    0xAA, 0xD1, 0x2E, 0x58, 0xE7, 0xE6, 0x6B, 0xB3, 0xDD, 0x7B, 0x4E, 0xAE, 0x0A, 0x24, 0x4B, 0x77, 0x58, 0x8B, 0x8A,
    0xE5, 0x58, 0x51, 0xC9, 0x9D, 0xF2, 0xC1, 0xDE, 0x1D, 0x1F, 0x37, 0x72, 0x18, 0x93, 0x76, 0xC3, 0xBD, 0xAD, 0xAE,
    0xDD, 0xA9, 0x65, 0xC4, 0xBD, 0x55, 0xA0, 0x1F, 0x47, 0x8F, 0x0E, 0xE0, 0x28, 0x91, 0x33, 0xFB, 0x1D, 0x5D, 0x0E,
    0xED, 0x36, 0x79, 0x79, 0x8B, 0xA6, 0xEA, 0xAB, 0x12, 0x5B, 0x49, 0x60, 0x75, 0x76, 0x15, 0xBA, 0x0C, 0x01, 0x5E,
    0xC2, 0x23, 0xD7, 0xF6, 0x8E, 0x04, 0xD5, 0x0F, 0xB3, 0x20, 0x56, 0x4E, 0x36, 0x96, 0x32, 0x03, 0x3E, 0x31, 0x66,
    0x15, 0xCF, 0x54, 0x17, 0x2F, 0xC7, 0x97, 0x59, 0xE8, 0x86, 0xB2, 0x5C, 0xB8, 0xC0, 0x5A, 0x05, 0xF7, 0x46, 0x85,
    0x68, 0x01, 0x5C, 0xB3, 0x4C, 0x68, 0xE9, 0x44, 0xC4, 0xF1, 0x22, 0xFE, 0xA2, 0x0B, 0xBD, 0x59, 0x7D, 0x5B, 0x9C,
    0x5B, 0xFD, 0xB2, 0x09, 0x54, 0x7B, 0xE1, 0x09, 0x8C, 0xF1, 0x06, 0x01, 0x73, 0x20, 0x11, 0xBA, 0x70, 0x1D, 0xC5,
    0xC4, 0x29, 0x57, 0x46, 0xD9, 0x85, 0x54, 0xAC, 0xD5, 0x67, 0x92, 0x51, 0xF4, 0x1C, 0x74, 0xDA, 0x8D, 0x84, 0xE6,
    0xCC, 0x4C, 0x0D, 0xE4, 0x3F, 0x8E, 0x6A, 0x88, 0x67, 0x70, 0x54, 0x65, 0xB5, 0x34, 0x6A, 0xC2, 0xF6, 0x76, 0x93,
    0x4B, 0x9F, 0x8B, 0x62, 0x80, 0x27, 0xCE, 0x21, 0x89, 0x04, 0x45, 0xD9, 0x5C, 0xFD, 0x45, 0xD5, 0x65, 0x17, 0x5E,
    0x2F, 0x31, 0x63, 0x10, 0xFC, 0x82, 0xE5, 0x60, 0xE8, 0xF5, 0xC8, 0x7D, 0x5E, 0xFD, 0x5C, 0x01, 0xC5, 0x1F, 0x01,
    0xF7, 0x75, 0x1F, 0x00, 0xF0, 0x5E, 0x3E, 0xFE, 0x0D};
static const embed_u8 SIG_RSA_E[4] = {0x00, 0x01, 0x00, 0x01};
static const embed_u8 SIG_RSA[256] = {
    0x2A, 0x9F, 0x7D, 0x75, 0x8E, 0x76, 0x24, 0x78, 0x7B, 0x36, 0xFB, 0xF1, 0xE7, 0xB5, 0x6E, 0x23, 0x80, 0x45, 0x2F,
    0x6D, 0x8D, 0x0B, 0x35, 0x78, 0x99, 0x93, 0xD8, 0x48, 0x03, 0x94, 0x64, 0xB7, 0xB4, 0x21, 0x6A, 0x44, 0xD3, 0x98,
    0xE5, 0xF1, 0x8F, 0xC3, 0x11, 0x85, 0x00, 0xCA, 0x0A, 0x2F, 0x49, 0xAD, 0x33, 0xE5, 0xF9, 0x52, 0x19, 0x40, 0x1B,
    0xE8, 0xFF, 0x80, 0x3E, 0xFF, 0xF6, 0x07, 0x57, 0xAD, 0xDE, 0xB3, 0x3E, 0xF7, 0x37, 0xB7, 0x2A, 0x91, 0x1E, 0x86,
    0xF3, 0x67, 0x66, 0x77, 0x03, 0x9E, 0xFA, 0x8F, 0x7F, 0x11, 0x3D, 0xEA, 0xC8, 0xD9, 0x64, 0x4E, 0x1B, 0x74, 0xC8,
    0x46, 0xA6, 0xEF, 0x63, 0x31, 0xFD, 0x35, 0x54, 0x91, 0xC6, 0xDD, 0x8D, 0x85, 0xEB, 0xD5, 0x9D, 0x77, 0x99, 0x46,
    0xE2, 0x5E, 0x3B, 0xF6, 0xE6, 0xDB, 0xFC, 0xEE, 0xE4, 0x0E, 0x18, 0xDE, 0x9E, 0x21, 0xA7, 0x47, 0x63, 0x8E, 0x89,
    0xFF, 0x77, 0x0B, 0x2D, 0x18, 0x38, 0x4A, 0x0B, 0xE1, 0x2E, 0xD6, 0xD1, 0x93, 0x28, 0x4F, 0xE2, 0xF8, 0x28, 0x4A,
    0x21, 0x6B, 0xD4, 0x67, 0x21, 0x1E, 0x6D, 0xF6, 0x2C, 0x11, 0xEF, 0x8B, 0x00, 0xC9, 0x4E, 0xE6, 0x15, 0x6A, 0x7D,
    0x1B, 0x4B, 0x87, 0xC3, 0xE9, 0x8A, 0xB9, 0x6D, 0x24, 0x2C, 0x35, 0x8C, 0x2B, 0xFD, 0x45, 0xED, 0xBC, 0x08, 0x5B,
    0x1C, 0x7C, 0x2D, 0xA6, 0xAF, 0xEB, 0xCD, 0xCC, 0xEC, 0x4E, 0xA2, 0x27, 0x01, 0xCF, 0xAE, 0x94, 0x15, 0x27, 0x61,
    0xFB, 0x1D, 0x26, 0x9B, 0xBE, 0xD9, 0x91, 0x76, 0xFB, 0x52, 0x5C, 0xF2, 0x92, 0x9A, 0xA8, 0x7C, 0x5B, 0x0A, 0x39,
    0x40, 0x03, 0x06, 0xFD, 0xEA, 0x11, 0xF6, 0xDB, 0x70, 0x91, 0x8B, 0x23, 0x14, 0x87, 0x3B, 0x70, 0xD6, 0x86, 0x8B,
    0x45, 0x65, 0x49, 0x2F, 0x93, 0xD8, 0xE1, 0x5C, 0x41};
static const embed_u8 SIG_P256_PRIV[32] = {0x9E, 0x41, 0x60, 0x75, 0xF8, 0x42, 0xA3, 0x10, 0x91, 0x84, 0xDF,
                                           0x90, 0x58, 0x0F, 0xE4, 0x1F, 0xF7, 0xF3, 0x40, 0xD4, 0x61, 0x2B,
                                           0xCC, 0x20, 0x9E, 0x61, 0x01, 0x96, 0x1F, 0x2B, 0xA2, 0x4E};
static const embed_u8 SIG_P256_PUB[65] = {0x04, 0x1A, 0x58, 0xE0, 0x68, 0x45, 0xF5, 0x8A, 0xA4, 0x90, 0x03, 0xB1, 0xA4,
                                          0xC2, 0x2E, 0x7A, 0x7A, 0x96, 0x92, 0x5F, 0x92, 0x58, 0x53, 0x9C, 0x35, 0x4C,
                                          0x7E, 0xE5, 0x7A, 0x9E, 0x06, 0x5B, 0x60, 0x15, 0x5B, 0x84, 0x90, 0x40, 0xFF,
                                          0x09, 0x43, 0xA5, 0x71, 0x39, 0x20, 0xA3, 0x1F, 0x9C, 0x70, 0x8F, 0xC8, 0x01,
                                          0xAA, 0x7B, 0xD3, 0x51, 0xC4, 0xCE, 0x21, 0x1C, 0xB7, 0x58, 0x6D, 0xCB, 0x78};
static const embed_u8 SIG_P256[64] = {0xA7, 0x08, 0x5D, 0x40, 0x66, 0x61, 0x61, 0xE6, 0x2E, 0xBD, 0xCF, 0x22, 0x94,
                                      0xB7, 0xA5, 0x3B, 0xE4, 0x64, 0x14, 0x69, 0x90, 0x2E, 0x76, 0x21, 0xE9, 0x11,
                                      0x1D, 0xF7, 0x3C, 0x76, 0xB0, 0x7C, 0x43, 0xF3, 0x3A, 0xEF, 0xB5, 0x5D, 0xB5,
                                      0x11, 0x00, 0x85, 0xF2, 0x44, 0x0D, 0x5B, 0x48, 0xCE, 0x3C, 0xBD, 0xD1, 0x89,
                                      0x4F, 0xAA, 0xBB, 0xDD, 0x20, 0x35, 0x0A, 0xDE, 0xF4, 0xD1, 0xE0, 0x72};

static embed_u8 sig_scratch[EMBED_SIZEOF(SIG_REAL) + EMBED_SIZEOF(SIG_NONCE) + PROTOCORE_IKE_AUTH_LEN];

// The operands of SignedOctets, with the signature @p sig of @p sig_len octets to judge.
static void sig_inputs(const embed_u8 *sig, embed_word sig_len)
{
    IkeV.work = g_work;
    IkeV.auth.real_msg = SIG_REAL;
    IkeV.auth.real_len = EMBED_SIZEOF(SIG_REAL);
    IkeV.auth.peer_nonce = SIG_NONCE;
    IkeV.auth.peer_nonce_len = EMBED_SIZEOF(SIG_NONCE);
    IkeV.auth.sk_p = SIG_SK_P;
    IkeV.auth.sk_p_len = EMBED_SIZEOF(SIG_SK_P);
    IkeV.id.id_body = SIG_ID_BODY;
    IkeV.id.id_body_len = EMBED_SIZEOF(SIG_ID_BODY);
    IkeV.auth.scratch = sig_scratch;
    IkeV.auth.scratch_cap = EMBED_SIZEOF(sig_scratch);
    IkeV.auth.sig = sig;
    IkeV.auth.sig_len = sig_len;
}

// RFC 7296 sec 3.8, Auth Method 1: an RSASSA-PKCS1-v1_5 signature with SHA-256 over SignedOctets. The signature of
// OpenSSL verifies. A changed bit in the signature or in the nonce does not.
void test_rfc7296_rsa_auth_verifies_an_openssl_signature(void)
{
    sig_inputs(SIG_RSA, EMBED_SIZEOF(SIG_RSA));
    IkeV.auth.rsa_n = SIG_RSA_N;
    IkeV.auth.rsa_e = SIG_RSA_E;
    Ike.auth_verify_rsa_sha256(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);

    static embed_u8 bad[EMBED_SIZEOF(SIG_RSA)];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = SIG_RSA, .bytes = EMBED_SIZEOF(bad));
    bad[100] = (embed_u8)(bad[100] ^ 0x01u);
    sig_inputs(bad, EMBED_SIZEOF(bad));
    Ike.auth_verify_rsa_sha256(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    static const embed_u8 other_nonce[EMBED_SIZEOF(SIG_NONCE)] = {0x91};
    sig_inputs(SIG_RSA, EMBED_SIZEOF(SIG_RSA));
    IkeV.auth.peer_nonce = other_nonce;
    Ike.auth_verify_rsa_sha256(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    // No key, no signature, and a scratch region too short for SignedOctets are each refused.
    sig_inputs(SIG_RSA, EMBED_SIZEOF(SIG_RSA));
    IkeV.auth.rsa_n = EMBED_NULL;
    Ike.auth_verify_rsa_sha256(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.auth.rsa_n = SIG_RSA_N;
    IkeV.auth.sig = EMBED_NULL;
    Ike.auth_verify_rsa_sha256(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    sig_inputs(SIG_RSA, EMBED_SIZEOF(SIG_RSA));
    IkeV.auth.scratch_cap = EMBED_SIZEOF(sig_scratch) - 1u;
    Ike.auth_verify_rsa_sha256(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7427 sec 3 with ECDSA P-256 and SHA-256: the signature of OpenSSL over SignedOctets verifies, and a changed bit
// in it does not.
void test_rfc7427_ecdsa_p256_auth_verifies_an_openssl_signature(void)
{
    sig_inputs(SIG_P256, EMBED_SIZEOF(SIG_P256));
    IkeV.auth.pub = SIG_P256_PUB;
    Ike.auth_verify_ecdsa_p256(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);

    static embed_u8 bad[EMBED_SIZEOF(SIG_P256)];
    for (embed_word at = 0u; at < EMBED_SIZEOF(bad); at += 63u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = SIG_P256, .bytes = EMBED_SIZEOF(bad));
        bad[at] = (embed_u8)(bad[at] ^ 0x01u);
        sig_inputs(bad, EMBED_SIZEOF(bad));
        IkeV.auth.pub = SIG_P256_PUB;
        Ike.auth_verify_ecdsa_p256(ikev2_work);
        TEST_ASSERT_FALSE(IkeV.ok);
    }

    sig_inputs(SIG_P256, EMBED_SIZEOF(SIG_P256));
    IkeV.auth.pub = EMBED_NULL;
    Ike.auth_verify_ecdsa_p256(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// A signature that this module makes with the P-256 key verifies under the public key that OpenSSL gave for it, and
// not over other octets.
void test_rfc7427_ecdsa_p256_auth_signs_what_the_key_verifies(void)
{
    embed_u8 sig[PROTOCORE_IKE_ECDSA_P256_SIG_LEN];
    sig_inputs(EMBED_NULL, 0u);
    IkeV.auth.priv = SIG_P256_PRIV;
    IkeV.out.buf = sig;
    IkeV.out.cap = EMBED_SIZEOF(sig);
    Ike.auth_sign_ecdsa_p256(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);

    sig_inputs(sig, EMBED_SIZEOF(sig));
    IkeV.auth.pub = SIG_P256_PUB;
    Ike.auth_verify_ecdsa_p256(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);

    static const embed_u8 other_sk_p[EMBED_SIZEOF(SIG_SK_P)] = {0x51};
    IkeV.auth.sk_p = other_sk_p;
    Ike.auth_verify_ecdsa_p256(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    // The call stops a signature buffer shorter than r | s, and a call with no private key.
    sig_inputs(EMBED_NULL, 0u);
    IkeV.auth.priv = SIG_P256_PRIV;
    IkeV.out.buf = sig;
    IkeV.out.cap = EMBED_SIZEOF(sig) - 1u;
    Ike.auth_sign_ecdsa_p256(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.out.cap = EMBED_SIZEOF(sig);
    IkeV.auth.priv = EMBED_NULL;
    Ike.auth_sign_ecdsa_p256(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// RFC 7296 sec 3.6: the Certificate payload is the generic header, the Cert Encoding octet, then the Certificate Data.
// Encoding 4 is an X.509 Certificate - Signature.
void test_rfc7296_certificate_payload_layout(void)
{
    static const embed_u8 DER[6] = {0x30, 0x04, 0x02, 0x02, 0x01, 0x00};
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.next_payload = IKE_PL_AUTH;
    IkeV.pl.data = DER;
    IkeV.pl.data_len = EMBED_SIZEOF(DER);
    IkeV.id.cert_encoding = 4u;
    Ike.cert_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4u + 1u + 6u, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(IKE_PL_AUTH, g_out[0]);
    TEST_ASSERT_EQUAL_HEX8(11u, g_out[3]);
    TEST_ASSERT_EQUAL_HEX8(4u, g_out[4]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DER, g_out + 5, 6);

    IkeV.out.cap = 10u;
    Ike.cert_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0u, IkeV.n);
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.pl.data = EMBED_NULL;
    Ike.cert_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0u, IkeV.n);
}

// Run IKE_SA_INIT and IKE_AUTH to the end on both sides. Both ends then hold the IKE SA.
static void ex_establish(void)
{
    ex_sa_init();
    ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    ex_responder_on_auth(ex_msg3, ex_len3, EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    TEST_ASSERT_TRUE(ex_initiator_on_auth(ex_msg4, ex_len4, EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u));
    TEST_ASSERT_EQUAL_INT(IKE_ST_ESTABLISHED, ex_resp.state);
    TEST_ASSERT_EQUAL_INT(IKE_ST_ESTABLISHED, ex_init.state);
}

// Build a message of the exchange @p exchange over the SA @p sa, with Message ID @p msg_id and the inner chain
// @p inner. The result is the length of the message in @p out, or 0.
static embed_word ex_sk_build(IkeSa *sa, IkeExchange exchange, embed_bool is_response, embed_u32 msg_id,
                              IkePayloadType first, const embed_u8 *inner, embed_word inner_len, const embed_u8 *iv,
                              embed_u8 *out, embed_word cap)
{
    ex_common();
    IkeV.sess.sa = sa;
    IkeV.msg.is_response = is_response;
    IkeV.msg.message_id = msg_id;
    IkeV.msg.first_inner_type = first;
    IkeV.msg.inner = inner;
    IkeV.msg.inner_len = inner_len;
    IkeV.sk.iv = iv;
    IkeV.out.buf = out;
    IkeV.out.cap = cap;
    if (exchange == IKE_CREATE_CHILD_SA)
    {
        Ike.create_child_sa_build(ikev2_work);
    }
    else
    {
        Ike.informational_build(ikev2_work);
    }
    return IkeV.n;
}

// Verify and decrypt the @p len octets of @p msg in place, under the SA @p sa. The result is the outcome of the open.
static embed_bool ex_sk_open(IkeSa *sa, embed_u8 *msg, embed_word len)
{
    ex_common();
    IkeV.sess.sa = sa;
    IkeV.sk.msg = msg;
    IkeV.sk.msg_len = len;
    Ike.informational_open(ikev2_work);
    return IkeV.ok;
}

// RFC 7296 sec 1.4: an INFORMATIONAL request with an empty Encrypted payload is a liveness check, and the answer is
// an empty response. Sec 3.1: Exchange Type 37. The original initiator sets the I flag, and a response sets the R
// flag. Sec 2.14: each end sends under its own key and reads under the key of the peer.
void test_rfc7296_s1_4_an_empty_informational_crosses_the_sa_both_ways(void)
{
    ex_establish();
    static embed_u8 req[PROTOCORE_IKE_MSG_MAX];
    const embed_word rn = ex_sk_build(&ex_init.sa, IKE_INFORMATIONAL, EMBED_FALSE, 2u, IKE_PL_NONE, EMBED_NULL, 0u,
                                      EX_IV_I, req, EMBED_SIZEOF(req));
    TEST_ASSERT_NOT_EQUAL_size_t(0u, rn);
    TEST_ASSERT_EQUAL_HEX8(37, req[18]);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_IKE_FLAG_INITIATOR, req[19]);
    TEST_ASSERT_EQUAL_HEX8(2, req[23]);
    TEST_ASSERT_TRUE(ex_sk_open(&ex_resp.sa, req, rn));
    TEST_ASSERT_EQUAL_size_t(0u, IkeV.opened.inner_len);

    static embed_u8 resp[PROTOCORE_IKE_MSG_MAX];
    const embed_word sn = ex_sk_build(&ex_resp.sa, IKE_INFORMATIONAL, EMBED_TRUE, 2u, IKE_PL_NONE, EMBED_NULL, 0u,
                                      EX_IV_R, resp, EMBED_SIZEOF(resp));
    TEST_ASSERT_NOT_EQUAL_size_t(0u, sn);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_IKE_FLAG_RESPONSE, resp[19]);
    TEST_ASSERT_TRUE(ex_sk_open(&ex_init.sa, resp, sn));
    TEST_ASSERT_EQUAL_size_t(0u, IkeV.opened.inner_len);
}

// RFC 7296 sec 1.3: a CREATE_CHILD_SA request carries its payloads inside the Encrypted payload, as Exchange Type 36.
// The peer decrypts the chain with each octet the same. Sec 2.14: a message that the sender decrypts under its own
// egress key fails. RFC 5282 sec 5.1: a changed octet fails the tag. With no SA, the build gives 0 and the open fails.
void test_rfc7296_s1_3_create_child_sa_carries_its_chain_and_fails_closed(void)
{
    ex_establish();
    // A Nonce payload: Next Payload 0, critical 0, Payload Length 4 + 16, and its Nonce Data.
    static const embed_u8 NONCE_PL[20] = {0,    0,    0,    20,   0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
                                          0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
    static embed_u8 req[PROTOCORE_IKE_MSG_MAX];
    const embed_word rn = ex_sk_build(&ex_init.sa, IKE_CREATE_CHILD_SA, EMBED_FALSE, 3u, IKE_PL_NONCE, NONCE_PL,
                                      EMBED_SIZEOF(NONCE_PL), EX_IV_I, req, EMBED_SIZEOF(req));
    TEST_ASSERT_NOT_EQUAL_size_t(0u, rn);
    TEST_ASSERT_EQUAL_HEX8(36, req[18]);
    TEST_ASSERT_EQUAL_HEX8(3, req[23]);
    static embed_u8 copy[PROTOCORE_IKE_MSG_MAX];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = copy, .src = req, .bytes = rn);
    TEST_ASSERT_FALSE(ex_sk_open(&ex_init.sa, copy, rn));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = copy, .src = req, .bytes = rn);
    copy[rn - 1u] ^= 0x01u;
    TEST_ASSERT_FALSE(ex_sk_open(&ex_resp.sa, copy, rn));
    TEST_ASSERT_TRUE(ex_sk_open(&ex_resp.sa, req, rn));
    TEST_ASSERT_EQUAL_INT(IKE_PL_NONCE, IkeV.opened.first_inner_type);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(NONCE_PL), IkeV.opened.inner_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(NONCE_PL, IkeV.opened.inner, EMBED_SIZEOF(NONCE_PL));

    TEST_ASSERT_EQUAL_size_t(0u, ex_sk_build(EMBED_NULL, IKE_CREATE_CHILD_SA, EMBED_FALSE, 4u, IKE_PL_NONE, EMBED_NULL,
                                             0u, EX_IV_I, req, EMBED_SIZEOF(req)));
    TEST_ASSERT_EQUAL_size_t(0u, ex_sk_build(&ex_init.sa, IKE_INFORMATIONAL, EMBED_FALSE, 4u, IKE_PL_NONE, EMBED_NULL,
                                             0u, EMBED_NULL, req, EMBED_SIZEOF(req)));
    TEST_ASSERT_FALSE(ex_sk_open(EMBED_NULL, req, rn));
}

// NIST CAVP gcmEncryptExtIV256.rsp, [Keylen=256][IVlen=96][PTlen=128][AADlen=160], Count = 0. RFC 5282 sec 4: the
// nonce is the 4-octet salt, then the 8-octet IV. Thus the 96-bit IV of the vector splits in two.
static const embed_u8 GCM_KEY[32] = {0x83, 0x68, 0x8d, 0xeb, 0x4a, 0xf8, 0x00, 0x7f, 0x9b, 0x71, 0x3b,
                                     0x47, 0xcf, 0xa6, 0xc7, 0x3e, 0x35, 0xea, 0x7a, 0x3a, 0xa4, 0xec,
                                     0xdb, 0x41, 0x4d, 0xde, 0xd0, 0x3b, 0xf7, 0xa0, 0xfd, 0x3a};
static const embed_u8 GCM_SALT[4] = {0x0b, 0x45, 0x97, 0x24};
static const embed_u8 GCM_IV[8] = {0x90, 0x4e, 0x01, 0x0a, 0x46, 0x90, 0x1c, 0xf3};
static const embed_u8 GCM_PT[16] = {0x33, 0xd8, 0x93, 0xa2, 0x11, 0x4c, 0xe0, 0x6f,
                                    0xc1, 0x5d, 0x55, 0xe4, 0x54, 0xcf, 0x90, 0xc3};
static const embed_u8 GCM_AAD[20] = {0x79, 0x4a, 0x14, 0xcc, 0xd1, 0x78, 0xc8, 0xeb, 0xfd, 0x13,
                                     0x79, 0xdc, 0x70, 0x4c, 0x5e, 0x20, 0x8f, 0x9d, 0x84, 0x24};
// The Ciphertext field of RFC 5282 sec 3.2: the ciphertext, then the 16-octet tag.
static const embed_u8 GCM_CT_TAG[32] = {0xcc, 0x66, 0xbe, 0xe4, 0x23, 0xe3, 0xfc, 0xd4, 0xc0, 0x86, 0x57,
                                        0x15, 0xe9, 0x58, 0x66, 0x96, 0x0f, 0xb2, 0x91, 0xbd, 0x3d, 0xba,
                                        0x94, 0xa1, 0xdf, 0xd8, 0xb2, 0x86, 0xcf, 0xb9, 0x7a, 0xc5};

// Seal the plaintext of the vector into @p out under @p key. The result is the outcome of the seal.
static embed_bool gcm_seal(const embed_u8 *key, embed_u8 *out)
{
    IkeV.sk.key = key;
    IkeV.sk.salt = GCM_SALT;
    IkeV.sk.iv = GCM_IV;
    IkeV.sk.aad = GCM_AAD;
    IkeV.sk.aad_len = EMBED_SIZEOF(GCM_AAD);
    IkeV.sk.pt = GCM_PT;
    IkeV.sk.pt_len = EMBED_SIZEOF(GCM_PT);
    IkeV.out.buf = out;
    Ike.sk_aead_seal(ikev2_work);
    return IkeV.ok;
}

// Open the 16 octets of ciphertext in @p ct_tag, with the tag after them, into @p out. The result is the outcome.
static embed_bool gcm_open(const embed_u8 *ct_tag, embed_u8 *out)
{
    IkeV.sk.key = GCM_KEY;
    IkeV.sk.salt = GCM_SALT;
    IkeV.sk.iv = GCM_IV;
    IkeV.sk.aad = GCM_AAD;
    IkeV.sk.aad_len = EMBED_SIZEOF(GCM_AAD);
    IkeV.sk.ct = ct_tag;
    IkeV.sk.ct_len = EMBED_SIZEOF(GCM_PT);
    IkeV.sk.icv = ct_tag + EMBED_SIZEOF(GCM_PT);
    IkeV.out.buf = out;
    Ike.sk_aead_open(ikev2_work);
    return IkeV.ok;
}

// RFC 5282 sec 3.2 and sec 4: the seal writes the ciphertext and the tag of the NIST vector, and the open gives back
// the plaintext. A changed octet of the tag fails the open. A seal with no key fails.
void test_rfc5282_seal_and_open_give_the_nist_vector(void)
{
    embed_u8 out[EMBED_SIZEOF(GCM_CT_TAG)];
    TEST_ASSERT_TRUE(gcm_seal(GCM_KEY, out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(GCM_CT_TAG, out, EMBED_SIZEOF(GCM_CT_TAG));
    embed_u8 pt[EMBED_SIZEOF(GCM_PT)];
    TEST_ASSERT_TRUE(gcm_open(GCM_CT_TAG, pt));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(GCM_PT, pt, EMBED_SIZEOF(GCM_PT));
    embed_u8 bad[EMBED_SIZEOF(GCM_CT_TAG)];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = GCM_CT_TAG, .bytes = EMBED_SIZEOF(bad));
    bad[EMBED_SIZEOF(bad) - 1u] ^= 0x80u;
    TEST_ASSERT_FALSE(gcm_open(bad, pt));
    TEST_ASSERT_FALSE(gcm_seal(EMBED_NULL, out));
}

// The places of an Encrypted payload in a message that holds only it (RFC 7296 sec 3.14). Its header comes after the
// IKE header, then the IV, then the ciphertext.
#define SK_HDR_AT PROTOCORE_IKE_HDR_LEN
#define SK_IV_AT (SK_HDR_AT + PROTOCORE_IKE_PAYLOAD_HDR_LEN)
#define SK_CT_AT (SK_IV_AT + PROTOCORE_IKE_GCM_IV_LEN)

static embed_u8 g_sk_copy[PROTOCORE_IKE_MSG_MAX];

// Open a copy of the @p len octets of @p msg under the key of the vector. The result is the outcome of the open.
static embed_bool sk_open_copy(const embed_u8 *msg, embed_word len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_sk_copy, .src = msg, .bytes = len);
    IkeV.sk.msg = g_sk_copy;
    IkeV.sk.msg_len = len;
    IkeV.sk.key = GCM_KEY;
    IkeV.sk.salt = GCM_SALT;
    Ike.auth_msg_open(ikev2_work);
    return IkeV.ok;
}

// RFC 7296 sec 3.14: the open takes a message whose body is one Encrypted payload. It refuses a cut header, a body of
// another type, and a Length past the octets. It refuses an Encrypted payload too short for its IV, a Pad Length and
// its ICV, or one that ends past the message. A Pad Length past the plaintext fails too.
void test_rfc7296_s3_14_the_open_refuses_each_bad_encrypted_payload(void)
{
    static embed_u8 msg[PROTOCORE_IKE_MSG_MAX];
    ex_common();
    IkeV.msg.init_spi = SPI_I;
    IkeV.msg.resp_spi = EX_SPI_R;
    IkeV.msg.message_id = 1u;
    IkeV.msg.is_response = EMBED_FALSE;
    IkeV.msg.first_inner_type = IKE_PL_NONE;
    IkeV.msg.inner = EMBED_NULL;
    IkeV.msg.inner_len = 0u;
    IkeV.sk.key = GCM_KEY;
    IkeV.sk.salt = GCM_SALT;
    IkeV.sk.iv = GCM_IV;
    IkeV.out.buf = msg;
    IkeV.out.cap = EMBED_SIZEOF(msg);
    Ike.auth_msg_build(ikev2_work);
    const embed_word n = IkeV.n;
    TEST_ASSERT_EQUAL_size_t(SK_CT_AT + 1u + PROTOCORE_IKE_AEAD_ICV_LEN, n);
    TEST_ASSERT_TRUE(sk_open_copy(msg, n));
    TEST_ASSERT_EQUAL_size_t(0u, IkeV.opened.inner_len);

    IkeV.sk.msg = EMBED_NULL;
    Ike.auth_msg_open(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    TEST_ASSERT_FALSE(sk_open_copy(msg, PROTOCORE_IKE_HDR_LEN - 1u));
    TEST_ASSERT_FALSE(sk_open_copy(msg, n - 1u));

    static embed_u8 bad[PROTOCORE_IKE_MSG_MAX];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = msg, .bytes = n);
    bad[16] = IKE_PL_NONCE;
    TEST_ASSERT_FALSE(sk_open_copy(bad, n));

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = msg, .bytes = n);
    bad[27] = (embed_u8)(SK_CT_AT - 4u); // a Length that ends inside the IV
    TEST_ASSERT_FALSE(sk_open_copy(bad, n));

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = msg, .bytes = n);
    bad[SK_HDR_AT + 3] =
        (embed_u8)(PROTOCORE_IKE_PAYLOAD_HDR_LEN + PROTOCORE_IKE_GCM_IV_LEN + PROTOCORE_IKE_AEAD_ICV_LEN);
    TEST_ASSERT_FALSE(sk_open_copy(bad, n));

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = msg, .bytes = n);
    bad[SK_HDR_AT + 3] = (embed_u8)(n - SK_HDR_AT + 1u);
    TEST_ASSERT_FALSE(sk_open_copy(bad, n));

    // Seal a plaintext of one octet, a Pad Length of 5, under a good tag. Five octets of Padding do not fit before it.
    static const embed_u8 PAD_FIVE[1] = {5u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = bad, .src = msg, .bytes = n);
    IkeV.sk.key = GCM_KEY;
    IkeV.sk.salt = GCM_SALT;
    IkeV.sk.iv = bad + SK_IV_AT;
    IkeV.sk.aad = bad;
    IkeV.sk.aad_len = SK_IV_AT;
    IkeV.sk.pt = PAD_FIVE;
    IkeV.sk.pt_len = EMBED_SIZEOF(PAD_FIVE);
    IkeV.out.buf = bad + SK_CT_AT;
    Ike.sk_aead_seal(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_FALSE(sk_open_copy(bad, n));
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

// The AEAD context is a borrow of the secure pool. With no room for it, the seal and the open fail closed. A message
// build gives no message, and the inner payloads do not stay in the clear in its buffer.
void test_rfc5282_a_full_secure_pool_fails_the_aead_closed(void)
{
    ex_establish();
    embed_u8 out[EMBED_SIZEOF(GCM_CT_TAG)];
    embed_u8 pt[EMBED_SIZEOF(GCM_PT)];
    static embed_u8 msg[PROTOCORE_IKE_MSG_MAX];
    static const embed_u8 NONCE_PL[8] = {0, 0, 0, 8, 0x5A, 0x5A, 0x5A, 0x5A};
    const embed_word room = secure_room();
    TEST_ASSERT_TRUE(room >= IDEMIP_AES_GCM_WORK_BYTES);
    void *const hog = protocore_secure_guard()->temporary_buf_alloc(room, protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(hog);
    const embed_bool sealed = gcm_seal(GCM_KEY, out);
    const embed_bool opened = gcm_open(GCM_CT_TAG, pt);
    const embed_word built = ex_sk_build(&ex_init.sa, IKE_INFORMATIONAL, EMBED_FALSE, 2u, IKE_PL_NONCE, NONCE_PL,
                                         EMBED_SIZEOF(NONCE_PL), EX_IV_I, msg, EMBED_SIZEOF(msg));
    protocore_secure_guard()->buf_release(hog, protocore_secure_owner());
    TEST_ASSERT_FALSE(sealed);
    TEST_ASSERT_FALSE(opened);
    TEST_ASSERT_EQUAL_size_t(0u, built);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(
        EMBED_SIZEOF(msg), EMBED_CALL(memor.run, MemoriaCfg, .src = msg, .bytes = EMBED_SIZEOF(msg), .val = 0),
        "the inner payloads stayed in the buffer of a failed build");
}

// Clear every operand, then point the output at g_out.
static void operands_clear(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &IkeV, .val = 0, .bytes = EMBED_SIZEOF(IkeV));
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
}

// A length past the field of 16 bits. A build that reads it refuses before it copies a byte.
#define PAST_U16 0x10000u

// Run @p build, and require that it wrote nothing.
static void assert_builds_nothing(void (*build)(const embed_u8 *))
{
    IkeV.n = 1u;
    build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(0u, IkeV.n);
}

// Sec 3.1: the header build and parse refuse a EMBED_NULL buffer and a buffer short of 28 octets. The length update
// does the same.
void test_rfc7296_header_refuses_a_missing_or_short_buffer(void)
{
    operands_clear();
    IkeV.out.buf = EMBED_NULL;
    assert_builds_nothing(Ike.hdr_build);
    IkeV.out.buf = g_out;
    IkeV.out.cap = PROTOCORE_IKE_HDR_LEN - 1u;
    assert_builds_nothing(Ike.hdr_build);
    IkeV.ok = EMBED_TRUE;
    Ike.set_length(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.out.buf = EMBED_NULL;
    IkeV.ok = EMBED_TRUE;
    Ike.set_length(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.wire.msg = EMBED_NULL;
    IkeV.wire.len = PROTOCORE_IKE_HDR_LEN;
    IkeV.ok = EMBED_TRUE;
    Ike.hdr_parse(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// Sec 3.2: a walk with no iterator, or with no area, ends at once. A generic payload refuses a body it cannot read and
// a length past 16 bits.
void test_rfc7296_payload_chain_refuses_what_it_cannot_walk(void)
{
    operands_clear();
    IkeV.walk.chain = EMBED_NULL;
    Ike.payload_iter_init(ikev2_work);
    IkeV.ok = EMBED_TRUE;
    Ike.payload_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkePayloadIter it;
    IkeV.walk.chain = &it;
    IkeV.walk.first_type = IKE_PL_NONCE;
    IkeV.wire.msg = EMBED_NULL;
    IkeV.wire.len = 0u;
    Ike.payload_iter_init(ikev2_work);
    IkeV.ok = EMBED_TRUE;
    Ike.payload_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.out.buf = EMBED_NULL;
    assert_builds_nothing(Ike.payload_build);
    IkeV.out.buf = g_out;
    IkeV.pl.data_len = 4u;
    assert_builds_nothing(Ike.payload_build);
    IkeV.pl.data = g_out;
    IkeV.pl.data_len = PAST_U16;
    assert_builds_nothing(Ike.payload_build);
    IkeV.pl.data_len = 0u;
    IkeV.pl.critical = EMBED_TRUE;
    Ike.payload_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_IKE_PAYLOAD_HDR_LEN, IkeV.n);
    TEST_ASSERT_EQUAL_HEX8(PROTOCORE_IKE_CRITICAL, g_out[1]);
}

// Sec 3.3: the SA build refuses a EMBED_NULL buffer, a EMBED_NULL transform list, and a buffer short of the proposal
// header or of a transform.
void test_rfc7296_sa_build_refuses_what_does_not_fit(void)
{
    static const IkeTransform TWO[2] = {{IKE_TRANSFORM_ENCR, 20u, 256}, {IKE_TRANSFORM_PRF, 5u, -1}};
    operands_clear();
    IkeV.prop.transforms = TWO;
    IkeV.prop.num_transforms = 2u;
    IkeV.out.buf = EMBED_NULL;
    assert_builds_nothing(Ike.sa_build);
    IkeV.out.buf = g_out;
    IkeV.prop.transforms = EMBED_NULL;
    assert_builds_nothing(Ike.sa_build);
    IkeV.prop.transforms = TWO;
    IkeV.out.cap = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 7u;
    assert_builds_nothing(Ike.sa_build);
    IkeV.out.cap = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 8u + 12u + 7u;
    assert_builds_nothing(Ike.sa_build);
    IkeV.out.cap = PROTOCORE_IKE_PAYLOAD_HDR_LEN + 8u + 12u + 8u;
    Ike.sa_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_IKE_PAYLOAD_HDR_LEN + 8u + 12u + 8u, IkeV.n);
}

// Sec 3.4 to sec 3.10: each typed build refuses a EMBED_NULL buffer, a length with no data, and a payload past the
// buffer. A payload with no data is the header and its fixed fields.
void test_rfc7296_typed_builds_refuse_what_they_cannot_write(void)
{
    void (*const builds[])(const embed_u8 *) = {Ike.ke_build,   Ike.nonce_build, Ike.id_build,
                                                Ike.auth_build, Ike.cert_build,  Ike.notify_build};
    static const embed_word EMPTY[] = {8u, 4u, 8u, 8u, 5u, 8u};
    for (embed_word k = 0u; k < EMBED_SIZEOF(builds) / EMBED_SIZEOF(builds[0]); k++)
    {
        operands_clear();
        IkeV.out.buf = EMBED_NULL;
        assert_builds_nothing(builds[k]);
        IkeV.out.buf = g_out;
        IkeV.pl.data_len = 4u;
        assert_builds_nothing(builds[k]);
        IkeV.pl.data = g_out;
        IkeV.pl.data_len = PAST_U16;
        assert_builds_nothing(builds[k]);
        IkeV.pl.data_len = 4u;
        IkeV.out.cap = 4u;
        assert_builds_nothing(builds[k]);
        IkeV.out.cap = EMBED_SIZEOF(g_out);
        IkeV.pl.data_len = 0u;
        builds[k](ikev2_work);
        TEST_ASSERT_EQUAL_size_t(EMPTY[k], IkeV.n);
    }
    operands_clear();
    IkeV.prop.spi_size = 4u;
    assert_builds_nothing(Ike.notify_build);
}

// Sec 3.11: the Delete build refuses a EMBED_NULL buffer, a count of SPIs with no list, and a list past the buffer.
void test_rfc7296_delete_build_refuses_what_it_cannot_write(void)
{
    operands_clear();
    IkeV.out.buf = EMBED_NULL;
    assert_builds_nothing(Ike.delete_build);
    IkeV.out.buf = g_out;
    IkeV.prop.spi_size = 4u;
    IkeV.prop.num_spis = 2u;
    assert_builds_nothing(Ike.delete_build);
    IkeV.pl.data = g_out;
    IkeV.out.cap = 15u;
    assert_builds_nothing(Ike.delete_build);
}

// Sec 3.13.1: the TS build refuses a EMBED_NULL buffer, no selectors, and a buffer short of the header or of a
// selector. It also refuses a selector with a bad address length or a EMBED_NULL address.
void test_rfc7296_ts_build_refuses_a_bad_selector(void)
{
    static const embed_u8 LOW[4] = {10u, 0u, 0u, 0u};
    static const embed_u8 HIGH[4] = {10u, 0u, 0u, 255u};
    IkeTrafficSelector sel = {IKE_TS_IPV4_ADDR_RANGE, 0u, 0u, 65535u, LOW, HIGH, 4u};
    operands_clear();
    IkeV.ts.sels = &sel;
    IkeV.ts.num = 1u;
    IkeV.out.buf = EMBED_NULL;
    assert_builds_nothing(Ike.ts_build);
    IkeV.out.buf = g_out;
    IkeV.ts.sels = EMBED_NULL;
    assert_builds_nothing(Ike.ts_build);
    IkeV.ts.sels = &sel;
    IkeV.ts.num = 0u;
    assert_builds_nothing(Ike.ts_build);
    IkeV.ts.num = 1u;
    IkeV.out.cap = 7u;
    assert_builds_nothing(Ike.ts_build);
    IkeV.out.cap = 8u + 15u;
    assert_builds_nothing(Ike.ts_build);
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    sel.addr_len = 5u;
    assert_builds_nothing(Ike.ts_build);
    sel.addr_len = 4u;
    sel.start_addr = EMBED_NULL;
    assert_builds_nothing(Ike.ts_build);
    sel.start_addr = LOW;
    sel.end_addr = EMBED_NULL;
    assert_builds_nothing(Ike.ts_build);
}

// Sec 3.15: the CP build refuses a EMBED_NULL buffer, a count with no attributes, an attribute length with no value,
// and a payload past the buffer.
void test_rfc7296_cp_build_refuses_what_it_cannot_write(void)
{
    IkeCfgAttr attr = {1u, EMBED_NULL, 4u};
    operands_clear();
    IkeV.out.buf = EMBED_NULL;
    assert_builds_nothing(Ike.cp_build);
    IkeV.out.buf = g_out;
    IkeV.cp.num_attrs = 1u;
    assert_builds_nothing(Ike.cp_build);
    IkeV.cp.attrs = &attr;
    assert_builds_nothing(Ike.cp_build);
    attr.value = g_out;
    IkeV.out.cap = 15u;
    assert_builds_nothing(Ike.cp_build);
    IkeV.cp.attrs = EMBED_NULL;
    IkeV.cp.num_attrs = 0u;
    Ike.cp_build(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(8u, IkeV.n);
}

// Sec 3.14 and RFC 7383 sec 2.5: the Encrypted and the Encrypted Fragment builds refuse a EMBED_NULL buffer. They also
// refuse a length with no field, and a payload past the buffer. A payload with all three lengths zero is the header.
void test_rfc7296_sk_builds_refuse_what_they_cannot_write(void)
{
    void (*const builds[])(const embed_u8 *) = {Ike.sk_build, Ike.skf_build};
    static const embed_word EMPTY[] = {4u, 8u};
    for (embed_word k = 0u; k < 2u; k++)
    {
        operands_clear();
        IkeV.frag.frag_num = 1u;
        IkeV.frag.total = 1u;
        IkeV.out.buf = EMBED_NULL;
        assert_builds_nothing(builds[k]);
        IkeV.out.buf = g_out;
        IkeV.sk.iv_len = 8u;
        assert_builds_nothing(builds[k]);
        IkeV.sk.iv = g_out;
        IkeV.sk.ct_len = 8u;
        assert_builds_nothing(builds[k]);
        IkeV.sk.ct = g_out;
        IkeV.sk.icv_len = 16u;
        assert_builds_nothing(builds[k]);
        IkeV.sk.icv = g_out;
        IkeV.out.cap = 16u;
        assert_builds_nothing(builds[k]);
        IkeV.out.cap = EMBED_SIZEOF(g_out);
        IkeV.sk.iv_len = 0u;
        IkeV.sk.ct_len = 0u;
        IkeV.sk.icv_len = 0u;
        builds[k](ikev2_work);
        TEST_ASSERT_EQUAL_size_t(EMPTY[k], IkeV.n);
    }
    operands_clear();
    IkeV.frag.frag_num = 0u;
    IkeV.frag.total = 1u;
    assert_builds_nothing(Ike.skf_build);
    IkeV.frag.frag_num = 1u;
    IkeV.frag.total = 0u;
    assert_builds_nothing(Ike.skf_build);
    IkeV.frag.frag_num = 2u;
    IkeV.frag.total = 1u;
    assert_builds_nothing(Ike.skf_build);
}

// RFC 7383 sec 2.6: reassembly with no state, or with no pool, takes nothing. It refuses a fragment length with no
// data, a zero counter, a number past the total and a total past the bound.
void test_rfc7383_reassembly_refuses_a_missing_pool_or_counter(void)
{
    static embed_u8 pool[64];
    IkeFragReasm r;
    operands_clear();
    IkeV.frag.reasm = EMBED_NULL;
    Ike.frag_reasm_init(ikev2_work);
    IkeV.ok = EMBED_TRUE;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.frag.reasm = &r;
    IkeV.out.buf = EMBED_NULL;
    Ike.frag_reasm_init(ikev2_work);
    IkeV.frag.frag_num = 1u;
    IkeV.frag.total = 1u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.out.buf = pool;
    IkeV.out.cap = EMBED_SIZEOF(pool);
    Ike.frag_reasm_init(ikev2_work);
    IkeV.frag.chunk_len = 4u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.frag.chunk = pool;
    IkeV.frag.total = 0u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.frag.total = PROTOCORE_IKE_FRAG_MAX + 1u;
    IkeV.frag.frag_num = 1u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.frag.total = 2u;
    IkeV.frag.chunk_len = 0u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    IkeV.frag.frag_num = 0u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.frag.frag_num = 3u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);

    // The second fragment of four octets completes the message. Assembly with no output writes nothing. Assembly takes
    // the empty first fragment and then the second.
    IkeV.frag.frag_num = 2u;
    IkeV.frag.chunk = SPI_I;
    IkeV.frag.chunk_len = 4u;
    Ike.frag_reasm_add(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    IkeV.out.buf = EMBED_NULL;
    assert_builds_nothing(Ike.frag_reasm_assemble);
    IkeV.out.buf = g_out;
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    Ike.frag_reasm_assemble(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(4u, IkeV.n);
    IkeV.frag.reasm = EMBED_NULL;
    IkeV.ok = EMBED_TRUE;
    Ike.frag_reasm_complete(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// Run @p parse over @p len octets at @p msg, and return its verdict.
static embed_bool parses(void (*parse)(const embed_u8 *), const embed_u8 *msg, embed_word len)
{
    IkeV.wire.msg = msg;
    IkeV.wire.len = len;
    IkeV.ok = !EMBED_FALSE;
    parse(ikev2_work);
    return IkeV.ok;
}

// Sec 3.4 to sec 3.15: each body parse refuses a EMBED_NULL body and a body short of its fixed fields.
void test_rfc7296_parses_refuse_a_missing_or_short_body(void)
{
    void (*const each[])(const embed_u8 *) = {Ike.ke_parse,     Ike.id_parse,     Ike.auth_parse,
                                              Ike.notify_parse, Ike.delete_parse, Ike.cp_parse,
                                              Ike.skf_parse,    Ike.sk_parse,     Ike.ts_get};
    static const embed_u8 BODY[8] = {0};
    for (embed_word k = 0u; k < EMBED_SIZEOF(each) / EMBED_SIZEOF(each[0]); k++)
    {
        operands_clear();
        IkeV.sk.icv_len = 16u;
        TEST_ASSERT_FALSE(parses(each[k], EMBED_NULL, 8u));
        TEST_ASSERT_FALSE(parses(each[k], BODY, 3u));
    }
    operands_clear();
    TEST_ASSERT_FALSE(parses(Ike.sa_first_proposal, EMBED_NULL, 8u));
    TEST_ASSERT_FALSE(parses(Ike.sa_first_proposal, BODY, 7u));
    IkeV.wire.msg = EMBED_NULL;
    IkeV.wire.len = 8u;
    Ike.ts_count(ikev2_work);
    TEST_ASSERT_EQUAL_UINT8(0u, IkeV.u8);
    IkeV.wire.msg = BODY;
    IkeV.wire.len = 3u;
    Ike.ts_count(ikev2_work);
    TEST_ASSERT_EQUAL_UINT8(0u, IkeV.u8);
}

// Sec 3.10 and sec 3.11: the parse refuses an SPI Size past the body. A Delete with an SPI Size and no SPIs names no
// list. Sec 3.14: an Encrypted payload with IV and ICV lengths of zero is all ciphertext.
void test_rfc7296_parses_read_the_spi_and_the_envelope(void)
{
    static const embed_u8 NOTIFY[6] = {3u, 4u, 0x40u, 0x06u, 0u, 0u};
    static const embed_u8 DELETE[4] = {3u, 4u, 0u, 0u};
    static const embed_u8 SK[6] = {1u, 2u, 3u, 4u, 5u, 6u};
    operands_clear();
    TEST_ASSERT_FALSE(parses(Ike.notify_parse, NOTIFY, EMBED_SIZEOF(NOTIFY)));
    TEST_ASSERT_TRUE(parses(Ike.delete_parse, DELETE, EMBED_SIZEOF(DELETE)));
    TEST_ASSERT_NULL(IkeV.delete_ref.spis);
    static const embed_u8 DELETE_LONG[4] = {3u, 4u, 0u, 2u};
    TEST_ASSERT_FALSE(parses(Ike.delete_parse, DELETE_LONG, EMBED_SIZEOF(DELETE_LONG)));
    TEST_ASSERT_TRUE(parses(Ike.sk_parse, SK, EMBED_SIZEOF(SK)));
    TEST_ASSERT_NULL(IkeV.sk_ref.iv);
    TEST_ASSERT_NULL(IkeV.sk_ref.icv);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(SK), IkeV.sk_ref.ct_len);
}

// Sec 3.3.1: the parse refuses a proposal whose length is under 8, past the body, or short of its SPI.
void test_rfc7296_a_bad_proposal_length_is_refused(void)
{
    embed_u8 prop[12] = {0u, 0u, 0u, 7u, 1u, 1u, 0u, 0u, 0u, 0u, 0u, 0u};
    operands_clear();
    TEST_ASSERT_FALSE(parses(Ike.sa_first_proposal, prop, EMBED_SIZEOF(prop)));
    prop[3] = 13u;
    TEST_ASSERT_FALSE(parses(Ike.sa_first_proposal, prop, EMBED_SIZEOF(prop)));
    prop[3] = 12u;
    prop[6] = 8u;
    TEST_ASSERT_FALSE(parses(Ike.sa_first_proposal, prop, EMBED_SIZEOF(prop)));
}

// Sec 3.3.2: the transform walk with no iterator, or with no proposal, reads nothing. A transform length under 8 or
// past the area ends the walk. The walk steps over a TLV attribute, and ignores a TV attribute other than Key Length.
void test_rfc7296_transform_walk_refuses_a_bad_transform(void)
{
    static const embed_u8 TLV[16] = {0u, 0u, 0u, 16u, 1u, 0u, 0u, 20u, 0x00u, 0x05u, 0u, 0u, 0x80u, 0x02u, 0u, 1u};
    embed_u8 bad[8] = {0u, 0u, 0u, 7u, 1u, 0u, 0u, 20u};
    IkeTransformIter it;
    IkeProposalRef prop;
    operands_clear();
    Ike.transform_iter_init(ikev2_work);
    IkeV.ok = EMBED_TRUE;
    Ike.transform_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.walk.transforms = &it;
    Ike.transform_iter_init(ikev2_work);
    IkeV.ok = EMBED_TRUE;
    Ike.transform_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &prop, .val = 0, .bytes = EMBED_SIZEOF(prop));
    IkeV.walk.proposal = &prop;
    prop.transforms = bad;
    prop.transforms_len = EMBED_SIZEOF(bad);
    Ike.transform_iter_init(ikev2_work);
    Ike.transform_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    bad[3] = 9u;
    Ike.transform_iter_init(ikev2_work);
    Ike.transform_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    prop.transforms = TLV;
    prop.transforms_len = EMBED_SIZEOF(TLV);
    Ike.transform_iter_init(ikev2_work);
    Ike.transform_next(ikev2_work);
    TEST_ASSERT_TRUE(IkeV.ok);
    TEST_ASSERT_EQUAL_INT32(-1, IkeV.transform.key_length);
}

// Sec 3.13.1: the parse refuses a selector index past the count and a selector past the body. It also refuses a
// selector length under 8, past the body, or with an odd address part.
void test_rfc7296_ts_get_refuses_a_bad_selector(void)
{
    embed_u8 ts[20] = {1u, 0u, 0u, 0u, 7u, 0u, 0u, 16u, 0u, 0u, 0u, 0u, 10u, 0u, 0u, 0u, 10u, 0u, 0u, 9u};
    operands_clear();
    IkeV.ts.index = 1u;
    TEST_ASSERT_FALSE(parses(Ike.ts_get, ts, EMBED_SIZEOF(ts)));
    IkeV.ts.index = 0u;
    TEST_ASSERT_TRUE(parses(Ike.ts_get, ts, EMBED_SIZEOF(ts)));
    TEST_ASSERT_FALSE(parses(Ike.ts_get, ts, 11u));
    ts[7] = 7u;
    TEST_ASSERT_FALSE(parses(Ike.ts_get, ts, EMBED_SIZEOF(ts)));
    ts[7] = 17u;
    TEST_ASSERT_FALSE(parses(Ike.ts_get, ts, EMBED_SIZEOF(ts)));
    ts[7] = 15u;
    TEST_ASSERT_FALSE(parses(Ike.ts_get, ts, EMBED_SIZEOF(ts)));
}

// Sec 3.15.1: the attribute walk with no iterator, or with no area, reads nothing.
void test_rfc7296_cp_attribute_walk_needs_an_iterator_and_an_area(void)
{
    IkeCfgAttrIter it;
    operands_clear();
    Ike.cp_attr_iter_init(ikev2_work);
    IkeV.ok = EMBED_TRUE;
    Ike.cp_attr_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
    IkeV.walk.attrs = &it;
    IkeV.wire.msg = EMBED_NULL;
    Ike.cp_attr_iter_init(ikev2_work);
    IkeV.ok = EMBED_TRUE;
    Ike.cp_attr_next(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// Sec 2.6: the cookie refuses a EMBED_NULL or short output, a EMBED_NULL SPIi, and a length with no data. With the
// lengths of Ni, IPi and the secret at zero, the cookie is the hash of SPIi. A verify fails when the cookie cannot come
// again.
void test_rfc7296_cookie_refuses_what_it_cannot_hash(void)
{
    operands_clear();
    IkeV.work = g_work;
    IkeV.notify.spii = SPI_I;
    IkeV.out.buf = EMBED_NULL;
    assert_builds_nothing(Ike.cookie_compute);
    IkeV.out.buf = g_out;
    IkeV.out.cap = PROTOCORE_IKE_COOKIE_LEN - 1u;
    assert_builds_nothing(Ike.cookie_compute);
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.notify.spii = EMBED_NULL;
    assert_builds_nothing(Ike.cookie_compute);
    IkeV.notify.spii = SPI_I;
    IkeV.notify.ni_len = 4u;
    assert_builds_nothing(Ike.cookie_compute);
    IkeV.notify.ni_len = 0u;
    IkeV.notify.ipi_len = 4u;
    assert_builds_nothing(Ike.cookie_compute);
    IkeV.notify.ipi_len = 0u;
    IkeV.notify.secret_len = 4u;
    assert_builds_nothing(Ike.cookie_compute);
    IkeV.notify.secret_len = 0u;
    Ike.cookie_compute(ikev2_work);
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_IKE_COOKIE_LEN, IkeV.n);
    IkeV.notify.cookie = g_out;
    IkeV.notify.cookie_len = PROTOCORE_IKE_COOKIE_LEN;
    IkeV.notify.spii = EMBED_NULL;
    IkeV.ok = EMBED_TRUE;
    Ike.cookie_verify(ikev2_work);
    TEST_ASSERT_FALSE(IkeV.ok);
}

// Run @p step, and return its verdict.
static embed_bool step_ok(void (*step)(const embed_u8 *))
{
    IkeV.ok = !EMBED_FALSE;
    step(ikev2_work);
    return IkeV.ok;
}

// The key lengths of the suite of the example: SK_d and SK_p of 32 octets, no SK_a, and SK_e of 36 octets.
static IkeKeyLengths s_lens;
static IkeKeyMaterial s_keys;

// Point the key schedule at the inputs of the example, with the old SK_d for a rekey.
static void keymat_example(void)
{
    static embed_u8 old_sk_d[32] = {0x0D};
    operands_clear();
    s_lens = (IkeKeyLengths){.sk_d = 32u, .sk_a = 0u, .sk_e = 36u, .sk_p = 32u};
    IkeV.work = g_work;
    IkeV.keymat.sk_d = old_sk_d;
    IkeV.keymat.sk_d_len = EMBED_SIZEOF(old_sk_d);
    IkeV.keymat.dh_secret = X_K;
    IkeV.keymat.dh_len = 32u;
    IkeV.keymat.ni = EX_NI;
    IkeV.keymat.ni_len = 32u;
    IkeV.keymat.nr = EX_NR;
    IkeV.keymat.nr_len = 32u;
    IkeV.keymat.spi_i = SPI_I;
    IkeV.keymat.spi_r = SPI_R;
    IkeV.keymat.lens = &s_lens;
    IkeV.keymat.keys = &s_keys;
}

// Sec 2.14: SKEYSEED = prf(Ni | Nr, g^ir), and SK_d is the first octets of prf+(SKEYSEED, Ni | Nr | SPIi | SPIr). This
// test calculates the two steps again with HMAC-SHA-256.
void test_rfc7296_derive_keys_takes_skeyseed_from_the_nonces(void)
{
    keymat_example();
    TEST_ASSERT_TRUE(step_ok(Ike.derive_keys));
    embed_u8 s[80];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s, .src = EX_NI, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s + 32, .src = EX_NR, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s + 64, .src = SPI_I, .bytes = 8u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s + 72, .src = SPI_R, .bytes = 8u);
    embed_u8 skeyseed[32];
    sha256.hmac_begin(g_work, s, 64u);
    sha256.take(g_work, X_K, 32u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = skeyseed, .at = sha256.hmac_finish(g_work),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    embed_u8 sk_d[32];
    IkeV.keymat.prf_key = skeyseed;
    IkeV.keymat.prf_key_len = EMBED_SIZEOF(skeyseed);
    IkeV.keymat.seed = s;
    IkeV.keymat.seed_len = EMBED_SIZEOF(s);
    IkeV.out.buf = sk_d;
    IkeV.out.cap = EMBED_SIZEOF(sk_d);
    TEST_ASSERT_TRUE(step_ok(Ike.prf_plus));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(sk_d, s_keys.sk_d, 32u);
    TEST_ASSERT_EQUAL_size_t(36u, s_keys.sk_e_len);
}

// Sec 2.14: the schedule refuses a EMBED_NULL input, a nonce of no octets, and each key length of zero or past the
// bound.
void test_rfc7296_derive_keys_refuses_a_bad_input(void)
{
    const void **const inputs[] = {(const void **)&IkeV.keymat.dh_secret, (const void **)&IkeV.keymat.ni,
                                   (const void **)&IkeV.keymat.nr,        (const void **)&IkeV.keymat.spi_i,
                                   (const void **)&IkeV.keymat.spi_r,     (const void **)&IkeV.keymat.lens,
                                   (const void **)&IkeV.keymat.keys};
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]); k++)
    {
        keymat_example();
        *inputs[k] = EMBED_NULL;
        TEST_ASSERT_FALSE(step_ok(Ike.derive_keys));
    }
    embed_word *const nonces[] = {&IkeV.keymat.ni_len, &IkeV.keymat.nr_len};
    for (embed_word k = 0u; k < 2u; k++)
    {
        keymat_example();
        *nonces[k] = 0u;
        TEST_ASSERT_FALSE(step_ok(Ike.derive_keys));
        *nonces[k] = PROTOCORE_IKE_NONCE_MAX + 1u;
        TEST_ASSERT_FALSE(step_ok(Ike.derive_keys));
    }
    embed_word *const lengths[] = {&s_lens.sk_d, &s_lens.sk_a, &s_lens.sk_e, &s_lens.sk_p};
    for (embed_word k = 0u; k < 4u; k++)
    {
        keymat_example();
        *lengths[k] = PROTOCORE_IKE_SK_MAX + 1u;
        TEST_ASSERT_FALSE(step_ok(Ike.derive_keys));
        if (k != 1u)
        {
            *lengths[k] = 0u;
            TEST_ASSERT_FALSE(step_ok(Ike.derive_keys));
        }
    }
}

// Sec 2.13: prf+ refuses a EMBED_NULL key, seed or output, no output, and more than 255 blocks.
void test_rfc7296_prf_plus_refuses_a_bad_input(void)
{
    static embed_u8 out[255u * 32u + 1u];
    for (embed_word k = 0u; k < 5u; k++)
    {
        operands_clear();
        IkeV.work = g_work;
        IkeV.keymat.prf_key = (k == 0u) ? EMBED_NULL : X_K;
        IkeV.keymat.prf_key_len = 32u;
        IkeV.keymat.seed = (k == 1u) ? EMBED_NULL : EX_NI;
        IkeV.keymat.seed_len = 32u;
        IkeV.out.buf = (k == 2u) ? EMBED_NULL : out;
        IkeV.out.cap = (k == 3u) ? 0u : ((k == 4u) ? EMBED_SIZEOF(out) : 32u);
        TEST_ASSERT_FALSE(step_ok(Ike.prf_plus));
    }
}

// Sec 2.18: the rekey refuses a EMBED_NULL input, a g^ir of no octets or past 32, a nonce past sec 3.9, and a nonce of
// no octets.
void test_rfc7296_rekey_refuses_a_bad_input(void)
{
    const void **const inputs[] = {(const void **)&IkeV.keymat.sk_d,  (const void **)&IkeV.keymat.dh_secret,
                                   (const void **)&IkeV.keymat.ni,    (const void **)&IkeV.keymat.nr,
                                   (const void **)&IkeV.keymat.spi_i, (const void **)&IkeV.keymat.spi_r,
                                   (const void **)&IkeV.keymat.lens,  (const void **)&IkeV.keymat.keys};
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]); k++)
    {
        keymat_example();
        *inputs[k] = EMBED_NULL;
        TEST_ASSERT_FALSE(step_ok(Ike.rekey_derive_keys));
    }
    embed_word *const lengths[] = {&IkeV.keymat.dh_len, &IkeV.keymat.dh_len, &IkeV.keymat.ni_len, &IkeV.keymat.nr_len,
                                   &IkeV.keymat.ni_len};
    const embed_word values[] = {0u, 33u, PROTOCORE_IKE_NONCE_MAX + 1u, PROTOCORE_IKE_NONCE_MAX + 1u, 0u};
    for (embed_word k = 0u; k < 5u; k++)
    {
        keymat_example();
        *lengths[k] = values[k];
        TEST_ASSERT_FALSE(step_ok(Ike.rekey_derive_keys));
    }
}

// Sec 2.17: KEYMAT refuses a EMBED_NULL nonce or output, a nonce past sec 3.9, and a g^ir past 32 octets. A g^ir of no
// octets leaves it out of the seed. Sec 2.14: the key lengths need a suite.
void test_rfc7296_child_keymat_refuses_a_bad_input(void)
{
    static embed_u8 keymat[64];
    for (embed_word k = 0u; k < 5u; k++)
    {
        keymat_example();
        IkeV.out.buf = keymat;
        IkeV.out.cap = EMBED_SIZEOF(keymat);
        IkeV.keymat.ni = (k == 0u) ? EMBED_NULL : EX_NI;
        IkeV.keymat.nr = (k == 1u) ? EMBED_NULL : EX_NR;
        IkeV.out.buf = (k == 2u) ? EMBED_NULL : keymat;
        IkeV.keymat.nr_len = (k == 3u) ? PROTOCORE_IKE_NONCE_MAX + 1u : 32u;
        IkeV.keymat.dh_len = (k == 4u) ? 33u : 32u;
        TEST_ASSERT_FALSE(step_ok(Ike.child_keymat));
    }
    keymat_example();
    IkeV.out.buf = keymat;
    IkeV.out.cap = EMBED_SIZEOF(keymat);
    IkeV.keymat.dh_len = 0u;
    TEST_ASSERT_TRUE(step_ok(Ike.child_keymat));
    IkeV.keymat.suite = EMBED_NULL;
    TEST_ASSERT_FALSE(step_ok(Ike.suite_keylengths));
    IkeSuite wide = {0};
    wide.prf = IKE_PRF_HMAC_SHA2_256;
    wide.encr = IKE_ENCR_AES_GCM_16;
    wide.encr_keylen = 512;
    IkeV.keymat.suite = &wide;
    TEST_ASSERT_FALSE(step_ok(Ike.suite_keylengths));
}

// Point the authentication inputs at the values of the example, with the signed octets in a scratch of @p cap octets.
static void auth_example(embed_u8 *scratch, embed_word cap)
{
    static const embed_u8 ID[8] = {IKE_ID_FQDN, 0u, 0u, 0u, 'p', 'e', 'e', 'r'};
    operands_clear();
    IkeV.work = g_work;
    IkeV.auth.psk = EX_PSK;
    IkeV.auth.psk_len = EMBED_SIZEOF(EX_PSK) - 1u;
    IkeV.auth.real_msg = EX_NI;
    IkeV.auth.real_len = 32u;
    IkeV.auth.peer_nonce = EX_NR;
    IkeV.auth.peer_nonce_len = 32u;
    IkeV.auth.sk_p = X_K;
    IkeV.auth.sk_p_len = 32u;
    IkeV.auth.scratch = scratch;
    IkeV.auth.scratch_cap = cap;
    IkeV.id.id_body = ID;
    IkeV.id.id_body_len = EMBED_SIZEOF(ID);
}

// Sec 2.15: the shared key AUTH and the signed octets refuse each EMBED_NULL input. The AUTH needs 32 octets of room,
// and the signed octets need RealMessage | Nonce | MACedIDFor of room.
void test_rfc7296_auth_inputs_are_each_required(void)
{
    static embed_u8 scratch[96];
    const void **const inputs[] = {(const void **)&IkeV.auth.psk,        (const void **)&IkeV.auth.real_msg,
                                   (const void **)&IkeV.auth.peer_nonce, (const void **)&IkeV.auth.sk_p,
                                   (const void **)&IkeV.id.id_body,      (const void **)&IkeV.out.buf,
                                   (const void **)&IkeV.auth.scratch};
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]); k++)
    {
        auth_example(scratch, EMBED_SIZEOF(scratch));
        *inputs[k] = EMBED_NULL;
        TEST_ASSERT_EQUAL(k == 6u, step_ok(Ike.auth_psk));
        IkeV.n = 1u;
        Ike.signed_octets(ikev2_work);
        TEST_ASSERT_EQUAL_size_t((k == 0u || k == 5u) ? EMBED_SIZEOF(scratch) : 0u, IkeV.n);
    }
    auth_example(scratch, EMBED_SIZEOF(scratch));
    IkeV.out.cap = PROTOCORE_IKE_AUTH_LEN - 1u;
    TEST_ASSERT_FALSE(step_ok(Ike.auth_psk));
    IkeV.auth.scratch_cap = EMBED_SIZEOF(scratch) - 1u;
    assert_builds_nothing(Ike.signed_octets);
}

// Sec 3.8 with RFC 7427: a signature needs a place, its room, and a key. Each signature step fails when the signed
// octets do not fit.
void test_rfc7427_signature_steps_refuse_a_bad_input(void)
{
    static embed_u8 scratch[96];
    static embed_u8 key[64] = {1u};
    auth_example(scratch, EMBED_SIZEOF(scratch));
    IkeV.out.buf = EMBED_NULL;
    TEST_ASSERT_FALSE(step_ok(Ike.auth_sign_ecdsa_p256));
    IkeV.out.buf = g_out;
    IkeV.out.cap = PROTOCORE_IKE_ECDSA_P256_SIG_LEN - 1u;
    TEST_ASSERT_FALSE(step_ok(Ike.auth_sign_ecdsa_p256));
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    TEST_ASSERT_FALSE(step_ok(Ike.auth_sign_ecdsa_p256));
    IkeV.auth.priv = key;
    IkeV.auth.scratch_cap = 1u;
    TEST_ASSERT_FALSE(step_ok(Ike.auth_sign_ecdsa_p256));
    TEST_ASSERT_FALSE(step_ok(Ike.auth_verify_ecdsa_p256));
    IkeV.auth.pub = key;
    TEST_ASSERT_FALSE(step_ok(Ike.auth_verify_ecdsa_p256));
    IkeV.auth.sig = key;
    TEST_ASSERT_FALSE(step_ok(Ike.auth_verify_ecdsa_p256));
    TEST_ASSERT_FALSE(step_ok(Ike.auth_verify_rsa_sha256));
    IkeV.auth.rsa_n = key;
    TEST_ASSERT_FALSE(step_ok(Ike.auth_verify_rsa_sha256));
    IkeV.auth.rsa_e = key;
    TEST_ASSERT_FALSE(step_ok(Ike.auth_verify_rsa_sha256));
    IkeV.auth.sig = EMBED_NULL;
    TEST_ASSERT_FALSE(step_ok(Ike.auth_verify_rsa_sha256));
}

// Sec 3.4: the Curve25519 steps refuse a EMBED_NULL key or output, a key of the wrong length, and a short output. A
// group other than Curve25519 gives nothing. With no room in the secure pool, both fail closed.
void test_rfc7296_dh_steps_refuse_a_bad_input(void)
{
    static embed_u8 shared[32];
    for (embed_word k = 0u; k < 6u; k++)
    {
        operands_clear();
        IkeV.ke.dh_group = (k == 5u) ? 14u : IKE_DH_CURVE25519;
        IkeV.ke.our_priv = (k == 0u) ? EMBED_NULL : X_A_PRIV;
        IkeV.ke.our_priv_len = (k == 3u) ? 31u : 32u;
        IkeV.ke.peer_pub = (k == 1u) ? EMBED_NULL : X_B_PUB;
        IkeV.ke.peer_pub_len = (k == 4u) ? 31u : 32u;
        IkeV.out.buf = (k == 2u) ? EMBED_NULL : shared;
        IkeV.out.cap = (k == 4u) ? 31u : EMBED_SIZEOF(shared);
        assert_builds_nothing(Ike.dh_compute);
        if (k != 1u && k != 4u)
        {
            assert_builds_nothing(Ike.dh_public);
        }
    }
    operands_clear();
    IkeV.ke.dh_group = IKE_DH_CURVE25519;
    IkeV.ke.our_priv = X_A_PRIV;
    IkeV.ke.our_priv_len = 32u;
    IkeV.ke.peer_pub = X_B_PUB;
    IkeV.ke.peer_pub_len = 32u;
    IkeV.out.buf = shared;
    IkeV.out.cap = 31u;
    assert_builds_nothing(Ike.dh_public);
    IkeV.out.cap = EMBED_SIZEOF(shared);
    void *const hog = protocore_secure_guard()->temporary_buf_alloc(secure_room(), protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(hog);
    IkeV.n = 1u;
    Ike.dh_public(ikev2_work);
    const embed_word made_public = IkeV.n;
    IkeV.n = 1u;
    Ike.dh_compute(ikev2_work);
    const embed_word made_shared = IkeV.n;
    protocore_secure_guard()->buf_release(hog, protocore_secure_owner());
    TEST_ASSERT_EQUAL_size_t(0u, made_public);
    TEST_ASSERT_EQUAL_size_t(0u, made_shared);
}

// RFC 5282 sec 3: the seal and the open refuse a EMBED_NULL key, salt, IV, ICV or output, and a length with no data.
void test_rfc5282_aead_steps_refuse_a_bad_input(void)
{
    static embed_u8 key[32];
    static embed_u8 out[64];
    const void **const inputs[] = {(const void **)&IkeV.sk.key, (const void **)&IkeV.sk.salt,
                                   (const void **)&IkeV.sk.iv,  (const void **)&IkeV.out.buf,
                                   (const void **)&IkeV.sk.pt,  (const void **)&IkeV.sk.aad,
                                   (const void **)&IkeV.sk.icv, (const void **)&IkeV.sk.ct};
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]); k++)
    {
        operands_clear();
        IkeV.sk.key = key;
        IkeV.sk.salt = key;
        IkeV.sk.iv = key;
        IkeV.out.buf = out;
        IkeV.sk.pt = key;
        IkeV.sk.pt_len = 8u;
        IkeV.sk.aad = key;
        IkeV.sk.aad_len = 8u;
        IkeV.sk.icv = key;
        IkeV.sk.ct = key;
        IkeV.sk.ct_len = 8u;
        *inputs[k] = EMBED_NULL;
        if (k < 6u)
        {
            TEST_ASSERT_FALSE(step_ok(Ike.sk_aead_seal));
        }
        if (k != 4u)
        {
            TEST_ASSERT_FALSE(step_ok(Ike.sk_aead_open));
        }
    }
}

// Point the SA_INIT build at the request of the example: the three transforms, X_A_PUB as KEi, and EX_NI as Ni.
static void sa_init_example(void)
{
    operands_clear();
    IkeV.msg.init_spi = SPI_I;
    IkeV.msg.resp_spi = SPI_R;
    IkeV.prop.proposal_num = 1u;
    IkeV.prop.transforms = EX_TRANSFORMS;
    IkeV.prop.num_transforms = 3u;
    IkeV.ke.dh_group = IKE_DH_CURVE25519;
    IkeV.ke.our_pub = X_A_PUB;
    IkeV.ke.our_pub_len = EMBED_SIZEOF(X_A_PUB);
    IkeV.sess.our_nonce = EX_NI;
    IkeV.sess.our_nonce_len = EMBED_SIZEOF(EX_NI);
}

// Sec 1.2: the SA_INIT build writes HDR, SAi1, KEi and Ni, and the parse reads them back. The build refuses a
// EMBED_NULL input, no transforms, a length with no data, and a buffer short of each part.
void test_rfc7296_sa_init_build_and_parse(void)
{
    sa_init_example();
    Ike.sa_init_build(ikev2_work);
    const embed_word whole = IkeV.n;
    TEST_ASSERT_TRUE(whole > PROTOCORE_IKE_HDR_LEN);
    TEST_ASSERT_TRUE(parses(Ike.sa_init_parse, g_out, whole));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(EX_NI), IkeV.sa_init.nonce_len);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(X_A_PUB), IkeV.sa_init.ke_len);
    TEST_ASSERT_FALSE(IkeV.sa_init.is_response);

    const void **const inputs[] = {(const void **)&IkeV.out.buf,      (const void **)&IkeV.msg.init_spi,
                                   (const void **)&IkeV.msg.resp_spi, (const void **)&IkeV.prop.transforms,
                                   (const void **)&IkeV.ke.our_pub,   (const void **)&IkeV.sess.our_nonce};
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]); k++)
    {
        sa_init_example();
        *inputs[k] = EMBED_NULL;
        assert_builds_nothing(Ike.sa_init_build);
    }
    sa_init_example();
    IkeV.prop.num_transforms = 0u;
    assert_builds_nothing(Ike.sa_init_build);
    const embed_word caps[] = {PROTOCORE_IKE_HDR_LEN - 1u, PROTOCORE_IKE_HDR_LEN + 4u,
                               whole - 4u - EMBED_SIZEOF(EX_NI) - 1u, whole - 1u};
    for (embed_word k = 0u; k < 4u; k++)
    {
        sa_init_example();
        IkeV.out.cap = caps[k];
        assert_builds_nothing(Ike.sa_init_build);
    }
}

// Sec 3.1 and sec 1.2: the SA_INIT parse refuses a short header, another exchange, and a Length under 28 or past the
// message. It refuses a message without SA, KE or Nonce. It takes the first of each, and steps over other payloads.
void test_rfc7296_sa_init_parse_refuses_a_bad_message(void)
{
    sa_init_example();
    Ike.sa_init_build(ikev2_work);
    const embed_word whole = IkeV.n;
    TEST_ASSERT_FALSE(parses(Ike.sa_init_parse, g_out, PROTOCORE_IKE_HDR_LEN - 1u));
    g_out[18] = IKE_AUTH;
    TEST_ASSERT_FALSE(parses(Ike.sa_init_parse, g_out, whole));
    g_out[18] = IKE_SA_INIT;
    g_out[27] = (embed_u8)(PROTOCORE_IKE_HDR_LEN - 1u);
    g_out[26] = 0u;
    TEST_ASSERT_FALSE(parses(Ike.sa_init_parse, g_out, whole));
    g_out[26] = (embed_u8)((whole + 1u) >> 8);
    g_out[27] = (embed_u8)(whole + 1u);
    TEST_ASSERT_FALSE(parses(Ike.sa_init_parse, g_out, whole));

    // The chain again after the Nonce, then a Notify. The parse keeps the first SA, KE and Nonce.
    sa_init_example();
    Ike.sa_init_build(ikev2_work);
    embed_word nonce_at = PROTOCORE_IKE_HDR_LEN;
    nonce_at += ((embed_word)g_out[nonce_at + 2] << 8) | g_out[nonce_at + 3];
    nonce_at += ((embed_word)g_out[nonce_at + 2] << 8) | g_out[nonce_at + 3];
    g_out[nonce_at] = IKE_PL_SA;
    const embed_word chain = whole - PROTOCORE_IKE_HDR_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_out + whole, .src = g_out + PROTOCORE_IKE_HDR_LEN, .bytes = chain);
    g_out[whole + chain - 4u - EMBED_SIZEOF(EX_NI)] = IKE_PL_NOTIFY;
    const embed_u8 notify[8] = {IKE_PL_NONE, 0u, 0u, 8u, 0u, 0u, 0u, 0u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_out + whole + chain, .src = notify, .bytes = EMBED_SIZEOF(notify));
    const embed_word longer = whole + chain + EMBED_SIZEOF(notify);
    g_out[26] = (embed_u8)(longer >> 8);
    g_out[27] = (embed_u8)longer;
    TEST_ASSERT_TRUE(parses(Ike.sa_init_parse, g_out, longer));
    TEST_ASSERT_EQUAL_PTR(g_out + nonce_at + 4u, IkeV.sa_init.nonce);

    // A message of the header and a Notify alone has none of the three.
    g_out[16] = IKE_PL_NOTIFY;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_out + PROTOCORE_IKE_HDR_LEN, .src = notify,
               .bytes = EMBED_SIZEOF(notify));
    g_out[26] = 0u;
    g_out[27] = (embed_u8)(PROTOCORE_IKE_HDR_LEN + EMBED_SIZEOF(notify));
    TEST_ASSERT_FALSE(parses(Ike.sa_init_parse, g_out, PROTOCORE_IKE_HDR_LEN + EMBED_SIZEOF(notify)));
}

// Fifty ENCR transforms with a Key Length each. An SA payload of them passes the 640 octets of a stored message.
static IkeTransform s_wide[50];
static void wide_transforms(void)
{
    for (embed_word k = 0u; k < 50u; k++)
    {
        s_wide[k] = (IkeTransform){IKE_TRANSFORM_ENCR, 20u, 256};
    }
}

// Write a generic payload at @p at with @p body_len octets of @p body. Returns the octets written.
static embed_word put_payload(embed_u8 *at, embed_u8 next, const embed_u8 *body, embed_word body_len)
{
    at[0] = next;
    at[1] = 0u;
    at[2] = (embed_u8)((body_len + 4u) >> 8);
    at[3] = (embed_u8)(body_len + 4u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at + 4, .src = body, .bytes = body_len);
    return body_len + 4u;
}

// Sec 3.14: the sealed message refuses a EMBED_NULL input, a length with no data, a message past 16 bits and a short
// buffer. The post-auth builds need an SA, an IV and an output. The open refuses a EMBED_NULL message, key or salt.
void test_rfc7296_sealed_message_refuses_a_bad_input(void)
{
    static embed_u8 key[36];
    static embed_u8 msg[256];
    const void **const inputs[] = {(const void **)&IkeV.out.buf,      (const void **)&IkeV.msg.init_spi,
                                   (const void **)&IkeV.msg.resp_spi, (const void **)&IkeV.sk.key,
                                   (const void **)&IkeV.sk.salt,      (const void **)&IkeV.sk.iv,
                                   (const void **)&IkeV.msg.inner};
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]); k++)
    {
        operands_clear();
        IkeV.out.buf = msg;
        IkeV.out.cap = EMBED_SIZEOF(msg);
        IkeV.msg.init_spi = SPI_I;
        IkeV.msg.resp_spi = EX_SPI_R;
        IkeV.msg.inner = EX_NI;
        IkeV.msg.inner_len = 8u;
        IkeV.sk.key = key;
        IkeV.sk.salt = key + 32;
        IkeV.sk.iv = EX_IV_I;
        Ike.auth_msg_build(ikev2_work);
        TEST_ASSERT_NOT_EQUAL_size_t(0u, IkeV.n);
        *inputs[k] = EMBED_NULL;
        assert_builds_nothing(Ike.auth_msg_build);
    }
    IkeV.msg.inner = EX_NI;
    IkeV.msg.inner_len = PAST_U16;
    assert_builds_nothing(Ike.auth_msg_build);
    IkeV.msg.inner_len = 8u;
    IkeV.out.cap = 16u;
    assert_builds_nothing(Ike.auth_msg_build);
    IkeV.sess.sa = EMBED_NULL;
    assert_builds_nothing(Ike.informational_build);
    IkeSa sa;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &sa, .val = 0, .bytes = EMBED_SIZEOF(sa));
    IkeV.sess.sa = &sa;
    IkeV.sk.iv = EMBED_NULL;
    assert_builds_nothing(Ike.informational_build);
    IkeV.sk.iv = EX_IV_I;
    IkeV.out.buf = EMBED_NULL;
    assert_builds_nothing(Ike.create_child_sa_build);
    for (embed_word k = 0u; k < 3u; k++)
    {
        IkeV.sk.msg = (k == 0u) ? EMBED_NULL : msg;
        IkeV.sk.msg_len = EMBED_SIZEOF(msg);
        IkeV.sk.key = (k == 1u) ? EMBED_NULL : key;
        IkeV.sk.salt = (k == 2u) ? EMBED_NULL : key;
        TEST_ASSERT_FALSE(step_ok(Ike.auth_msg_open));
    }
}

// Sec 2.14: the keys of SA_INIT need an SA, both public values and both nonces. They also need a suite with a known
// PRF, and a KE of the length of the group.
void test_rfc7296_sa_keys_from_init_refuse_a_bad_input(void)
{
    static IkeSa sa;
    const void **const inputs[] = {(const void **)&IkeV.sess.sa, (const void **)&IkeV.ke.our_priv,
                                   (const void **)&IkeV.ke.peer_pub, (const void **)&IkeV.keymat.ni,
                                   (const void **)&IkeV.keymat.nr};
    for (embed_word k = 0u; k < 7u; k++)
    {
        operands_clear();
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &sa, .val = 0, .bytes = EMBED_SIZEOF(sa));
        sa.suite = EX_SUITE;
        IkeV.sess.sa = &sa;
        IkeV.ke.our_priv = X_A_PRIV;
        IkeV.ke.our_priv_len = 32u;
        IkeV.ke.peer_pub = X_B_PUB;
        IkeV.ke.peer_pub_len = (k == 6u) ? 31u : 32u;
        IkeV.keymat.ni = EX_NI;
        IkeV.keymat.ni_len = 32u;
        IkeV.keymat.nr = EX_NR;
        IkeV.keymat.nr_len = 32u;
        if (k < 5u)
        {
            *inputs[k] = EMBED_NULL;
        }
        if (k == 5u)
        {
            sa.suite.prf = 0u;
        }
        TEST_ASSERT_FALSE(step_ok(Ike.sa_keys_from_init));
    }
}

// Sec 1.2: the start of the initiator needs each input and a nonce of 1 to 256 octets. A message that does not fit the
// buffer, or passes the 640 octets of the stored copy, fails the handshake.
void test_rfc7296_initiator_start_refuses_a_bad_input(void)
{
    const void **const inputs[] = {(const void **)&IkeV.sess.hs,        (const void **)&IkeV.sess.our_spi,
                                   (const void **)&IkeV.ke.our_priv,    (const void **)&IkeV.ke.our_pub,
                                   (const void **)&IkeV.sess.our_nonce, (const void **)&IkeV.keymat.suite,
                                   (const void **)&IkeV.prop.transforms};
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]) + 3u; k++)
    {
        operands_clear();
        ex_initiator_start();
        TEST_ASSERT_NOT_EQUAL_size_t(0u, ex_len1);
        if (k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]))
        {
            *inputs[k] = EMBED_NULL;
        }
        else
        {
            const embed_word past = k - EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]);
            IkeV.prop.num_transforms = (past == 0u) ? 0u : 3u;
            IkeV.sess.our_nonce_len = (past == 1u) ? 0u : ((past == 2u) ? PROTOCORE_IKE_NONCE_MAX + 1u : 32u);
        }
        assert_builds_nothing(Ike.initiator_start);
    }
    operands_clear();
    ex_initiator_start();
    IkeV.out.cap = 16u;
    assert_builds_nothing(Ike.initiator_start);
    TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_init.state);
    wide_transforms();
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.out.buf = g_out;
    IkeV.prop.transforms = s_wide;
    IkeV.prop.num_transforms = 50u;
    assert_builds_nothing(Ike.initiator_start);
    TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_init.state);
}

// Build an SA_INIT response to the request of the example in g_out. It has the R flag @p response, the initiator SPI
// @p init_spi and the group @p group. It has a KE of @p ke_len octets and a nonce of @p nonce_len octets. Returns
// its length.
static embed_word sa_init_response(embed_bool response, const embed_u8 *init_spi, embed_u16 group, embed_word ke_len,
                                   embed_word nonce_len)
{
    static embed_u8 nonce[PROTOCORE_IKE_NONCE_MAX + 1u];
    operands_clear();
    IkeV.msg.init_spi = init_spi;
    IkeV.msg.resp_spi = EX_SPI_R;
    IkeV.msg.is_response = response;
    IkeV.prop.proposal_num = 1u;
    IkeV.prop.transforms = EX_TRANSFORMS;
    IkeV.prop.num_transforms = 3u;
    IkeV.ke.dh_group = group;
    IkeV.ke.our_pub = X_B_PUB;
    IkeV.ke.our_pub_len = ke_len;
    IkeV.sess.our_nonce = nonce;
    IkeV.sess.our_nonce_len = nonce_len;
    Ike.sa_init_build(ikev2_work);
    TEST_ASSERT_NOT_EQUAL_size_t(0u, IkeV.n);
    return IkeV.n;
}

// Sec 1.2: the initiator takes a response only in its state. It fails on a message that does not parse, a request,
// an echo of another SPI, or another group. It also fails on a nonce of no octets or past 256, a message past 640
// octets, or a KE it cannot use.
void test_rfc7296_initiator_refuses_a_bad_sa_init_response(void)
{
    static embed_u8 other_spi[8] = {9u};
    operands_clear();
    ex_initiator_start();
    IkeV.sess.hs = EMBED_NULL;
    TEST_ASSERT_FALSE(step_ok(Ike.initiator_on_sa_init));
    IkeV.sess.hs = &ex_init;
    IkeV.wire.msg = EMBED_NULL;
    TEST_ASSERT_FALSE(step_ok(Ike.initiator_on_sa_init));
    ex_init.state = IKE_ST_INIT;
    TEST_ASSERT_FALSE(ex_initiator_on_sa_init(ex_msg1, ex_len1));

    const struct
    {
        embed_bool response;
        const embed_u8 *init_spi;
        embed_u16 group;
        embed_word ke_len;
        embed_word nonce_len;
        embed_word extra;
    } cases[] = {
        {EMBED_TRUE, SPI_I, IKE_DH_CURVE25519, 32u, 32u, 0u},     {EMBED_FALSE, SPI_I, IKE_DH_CURVE25519, 32u, 32u, 0u},
        {EMBED_TRUE, other_spi, IKE_DH_CURVE25519, 32u, 32u, 0u}, {EMBED_TRUE, SPI_I, 14u, 32u, 32u, 0u},
        {EMBED_TRUE, SPI_I, IKE_DH_CURVE25519, 32u, 0u, 0u},      {EMBED_TRUE, SPI_I, IKE_DH_CURVE25519, 32u, 257u, 0u},
        {EMBED_TRUE, SPI_I, IKE_DH_CURVE25519, 32u, 32u, 640u},   {EMBED_TRUE, SPI_I, IKE_DH_CURVE25519, 31u, 32u, 0u},
    };
    static embed_u8 resp[PROTOCORE_IKE_MSG_MAX + 1u];
    for (embed_word k = 0u; k < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); k++)
    {
        embed_word len =
            sa_init_response(cases[k].response, cases[k].init_spi, cases[k].group, cases[k].ke_len, cases[k].nonce_len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = resp, .src = g_out, .bytes = len);
        if (k == 0u)
        {
            len = PROTOCORE_IKE_HDR_LEN - 1u;
        }
        if (cases[k].extra != 0u)
        {
            len = PROTOCORE_IKE_MSG_MAX + 1u;
        }
        operands_clear();
        ex_initiator_start();
        TEST_ASSERT_FALSE(ex_initiator_on_sa_init(resp, len));
        TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_init.state);
    }
}

// Sec 1.2: the responder needs each input, a nonce of 1 to 256 octets and a request of 640 octets at most. It ignores
// a message that does not parse, a response, another group, and a peer nonce of no octets or past 256. A response that
// does not fit the buffer or the stored copy, and a KE it cannot use, fail the handshake.
void test_rfc7296_responder_refuses_a_bad_sa_init_request(void)
{
    const void **const inputs[] = {(const void **)&IkeV.sess.hs,      (const void **)&IkeV.wire.msg,
                                   (const void **)&IkeV.sess.our_spi, (const void **)&IkeV.ke.our_priv,
                                   (const void **)&IkeV.ke.our_pub,   (const void **)&IkeV.sess.our_nonce,
                                   (const void **)&IkeV.keymat.suite, (const void **)&IkeV.prop.transforms};
    operands_clear();
    ex_initiator_start();
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]) + 4u; k++)
    {
        operands_clear();
        ex_responder_on_sa_init(ex_msg1, ex_len1);
        TEST_ASSERT_NOT_EQUAL_size_t(0u, ex_len2);
        if (k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]))
        {
            *inputs[k] = EMBED_NULL;
        }
        else
        {
            const embed_word past = k - EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]);
            IkeV.prop.num_transforms = (past == 0u) ? 0u : 3u;
            IkeV.sess.our_nonce_len = (past == 1u) ? 0u : ((past == 2u) ? PROTOCORE_IKE_NONCE_MAX + 1u : 32u);
            IkeV.wire.len = (past == 3u) ? PROTOCORE_IKE_MSG_MAX + 1u : ex_len1;
        }
        assert_builds_nothing(Ike.responder_on_sa_init);
    }

    const struct
    {
        embed_bool response;
        embed_u16 group;
        embed_word ke_len;
        embed_word nonce_len;
    } ignored[] = {{EMBED_TRUE, IKE_DH_CURVE25519, 32u, 32u},
                   {EMBED_FALSE, 14u, 32u, 32u},
                   {EMBED_FALSE, IKE_DH_CURVE25519, 32u, 0u},
                   {EMBED_FALSE, IKE_DH_CURVE25519, 32u, 257u}};
    static embed_u8 req[PROTOCORE_IKE_MSG_MAX];
    for (embed_word k = 0u; k < EMBED_SIZEOF(ignored) / EMBED_SIZEOF(ignored[0]); k++)
    {
        const embed_word len =
            sa_init_response(ignored[k].response, SPI_I, ignored[k].group, ignored[k].ke_len, ignored[k].nonce_len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = req, .src = g_out, .bytes = len);
        operands_clear();
        ex_responder_on_sa_init(req, len);
        TEST_ASSERT_EQUAL_size_t(0u, ex_len2);
    }
    operands_clear();
    ex_responder_on_sa_init(req, PROTOCORE_IKE_HDR_LEN - 1u);
    TEST_ASSERT_EQUAL_size_t(0u, ex_len2);

    const embed_word short_ke = sa_init_response(EMBED_FALSE, SPI_I, IKE_DH_CURVE25519, 31u, 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = req, .src = g_out, .bytes = short_ke);
    operands_clear();
    ex_responder_on_sa_init(req, short_ke);
    TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_resp.state);

    operands_clear();
    ex_common();
    IkeV.sess.hs = &ex_resp;
    IkeV.wire.msg = ex_msg1;
    IkeV.wire.len = ex_len1;
    IkeV.sess.our_spi = EX_SPI_R;
    IkeV.sess.our_nonce = EX_NR;
    IkeV.sess.our_nonce_len = EMBED_SIZEOF(EX_NR);
    IkeV.ke.our_priv = X_B_PRIV;
    IkeV.ke.our_pub = X_B_PUB;
    IkeV.out.buf = g_out;
    IkeV.out.cap = 16u;
    assert_builds_nothing(Ike.responder_on_sa_init);
    TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_resp.state);
    wide_transforms();
    IkeV.out.cap = EMBED_SIZEOF(g_out);
    IkeV.prop.transforms = s_wide;
    IkeV.prop.num_transforms = 50u;
    assert_builds_nothing(Ike.responder_on_sa_init);
    TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_resp.state);
}

// Sec 1.2: message 3 needs each input and the state after SA_INIT. An IDi that does not fit with its AUTH, or a message
// past the buffer, builds nothing.
void test_rfc7296_initiator_auth_refuses_a_bad_input(void)
{
    static embed_u8 long_id[640];
    const void **const inputs[] = {(const void **)&IkeV.sess.hs, (const void **)&IkeV.pl.data,
                                   (const void **)&IkeV.auth.psk, (const void **)&IkeV.sk.iv,
                                   (const void **)&IkeV.out.buf};
    operands_clear();
    ex_sa_init();
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]) + 3u; k++)
    {
        operands_clear();
        ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
        TEST_ASSERT_NOT_EQUAL_size_t(0u, ex_len3);
        ex_init.state = IKE_ST_SA_INIT_DONE;
        if (k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]))
        {
            *inputs[k] = EMBED_NULL;
        }
        else
        {
            const embed_word past = k - EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]);
            IkeV.pl.data = long_id;
            IkeV.pl.data_len = (past == 0u) ? EMBED_SIZEOF(long_id) : ((past == 1u) ? 600u : 8u);
            IkeV.out.cap = (past == 2u) ? 16u : EMBED_SIZEOF(ex_msg3);
        }
        assert_builds_nothing(Ike.initiator_build_auth_psk);
    }
    ex_init.state = IKE_ST_INIT;
    operands_clear();
    ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    TEST_ASSERT_EQUAL_size_t(0u, ex_len3);
}

// Seal @p inner as message 3 of the example, from the initiator to the responder. Returns its length.
static embed_word sealed_request(const embed_u8 *inner, embed_word inner_len, embed_u8 first)
{
    operands_clear();
    IkeV.out.buf = ex_msg3;
    IkeV.out.cap = EMBED_SIZEOF(ex_msg3);
    IkeV.msg.init_spi = ex_init.sa.init_spi;
    IkeV.msg.resp_spi = ex_init.sa.resp_spi;
    IkeV.msg.message_id = 1u;
    IkeV.msg.first_inner_type = (IkePayloadType)first;
    IkeV.msg.inner = inner;
    IkeV.msg.inner_len = inner_len;
    IkeV.sk.key = ex_init.sa.keys.sk_ei;
    IkeV.sk.salt = ex_init.sa.keys.sk_ei + PROTOCORE_IKE_AEAD_KEY_LEN;
    IkeV.sk.iv = EX_IV_I;
    Ike.auth_msg_build(ikev2_work);
    TEST_ASSERT_NOT_EQUAL_size_t(0u, IkeV.n);
    return IkeV.n;
}

// Sec 2.15: the responder fails a message 3 without IDi, without AUTH, or with an AUTH body short of 4 octets. It also
// fails one with a method other than the shared key, or with AUTH Data of the wrong length. It takes the first IDi
// and AUTH.
void test_rfc7296_responder_refuses_a_bad_id_or_auth(void)
{
    static const embed_u8 ID[4] = {IKE_ID_FQDN, 0u, 0u, 0u};
    static embed_u8 psk_auth[36] = {IKE_AUTH_PSK};
    static embed_u8 rsa_auth[36] = {1u};
    static embed_u8 inner[160];
    const struct
    {
        embed_u8 first;
        embed_u8 second;
        const embed_u8 *body;
        embed_word body_len;
        embed_bool twice;
    } cases[] = {
        {IKE_PL_IDI, IKE_PL_NONE, EMBED_NULL, 0u, EMBED_FALSE}, {IKE_PL_AUTH, IKE_PL_NONE, EMBED_NULL, 0u, EMBED_FALSE},
        {IKE_PL_IDI, IKE_PL_AUTH, psk_auth, 2u, EMBED_FALSE},   {IKE_PL_IDI, IKE_PL_AUTH, rsa_auth, 36u, EMBED_FALSE},
        {IKE_PL_IDI, IKE_PL_AUTH, psk_auth, 35u, EMBED_FALSE},  {IKE_PL_IDI, IKE_PL_AUTH, psk_auth, 36u, EMBED_TRUE},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); k++)
    {
        operands_clear();
        ex_sa_init();
        embed_word n = 0u;
        if (cases[k].first == IKE_PL_AUTH)
        {
            n += put_payload(inner, IKE_PL_NONE, psk_auth, EMBED_SIZEOF(psk_auth));
        }
        else if (cases[k].twice)
        {
            n += put_payload(inner, IKE_PL_IDI, ID, EMBED_SIZEOF(ID));
            n += put_payload(inner + n, IKE_PL_AUTH, ID, EMBED_SIZEOF(ID));
            n += put_payload(inner + n, IKE_PL_AUTH, cases[k].body, cases[k].body_len);
            n += put_payload(inner + n, IKE_PL_NONE, cases[k].body, cases[k].body_len);
        }
        else
        {
            n += put_payload(inner, cases[k].second, ID, EMBED_SIZEOF(ID));
            if (cases[k].second == IKE_PL_AUTH)
            {
                n += put_payload(inner + n, IKE_PL_NONE, cases[k].body, cases[k].body_len);
            }
        }
        const embed_word len = sealed_request(inner, n, cases[k].first);
        operands_clear();
        ex_responder_on_auth(ex_msg3, len, EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
        TEST_ASSERT_EQUAL_size_t(0u, ex_len4);
        TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_resp.state);
    }
}

// Sec 1.2: message 4 needs each input and the responder state after SA_INIT. A message 3 of no octets, past 640 octets,
// or that does not open fails the handshake. An IDr that does not fit with its AUTH, or a message past the buffer, also
// fails it.
void test_rfc7296_responder_auth_refuses_a_bad_input(void)
{
    static embed_u8 long_id[640];
    const void **const inputs[] = {(const void **)&IkeV.sess.hs,  (const void **)&IkeV.wire.msg,
                                   (const void **)&IkeV.auth.psk, (const void **)&IkeV.pl.data,
                                   (const void **)&IkeV.sk.iv,    (const void **)&IkeV.out.buf};
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]) + 8u; k++)
    {
        operands_clear();
        ex_sa_init();
        ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
        ex_common();
        IkeV.sess.hs = &ex_resp;
        IkeV.wire.msg = ex_msg3;
        IkeV.wire.len = ex_len3;
        IkeV.pl.data = EX_IDR;
        IkeV.pl.data_len = EMBED_SIZEOF(EX_IDR) - 1u;
        IkeV.auth.psk = EX_PSK;
        IkeV.auth.psk_len = EMBED_SIZEOF(EX_PSK) - 1u;
        IkeV.sk.iv = EX_IV_R;
        IkeV.out.buf = ex_msg4;
        IkeV.out.cap = EMBED_SIZEOF(ex_msg4);
        embed_bool fails = EMBED_TRUE;
        if (k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]))
        {
            *inputs[k] = EMBED_NULL;
            fails = EMBED_FALSE;
        }
        else
        {
            const embed_word past = k - EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]);
            if (past == 0u)
            {
                ex_resp.state = IKE_ST_INIT;
                fails = EMBED_FALSE;
            }
            if (past == 1u)
            {
                IkeV.sess.hs = &ex_init;
                ex_init.state = IKE_ST_SA_INIT_DONE;
                fails = EMBED_FALSE;
            }
            IkeV.wire.len = (past == 2u) ? 0u : ((past == 3u) ? PROTOCORE_IKE_MSG_MAX + 1u : ex_len3);
            if (past == 4u)
            {
                IkeV.wire.len = PROTOCORE_IKE_HDR_LEN;
            }
            IkeV.pl.data = (past == 5u || past == 6u) ? long_id : EX_IDR;
            IkeV.pl.data_len = (past == 5u) ? EMBED_SIZEOF(long_id) : ((past == 6u) ? 600u : EMBED_SIZEOF(EX_IDR) - 1u);
            IkeV.out.cap = (past == 7u) ? 16u : EMBED_SIZEOF(ex_msg4);
        }
        const IkeState before = ex_resp.state;
        assert_builds_nothing(Ike.responder_on_auth_psk);
        TEST_ASSERT_EQUAL_INT(fails ? IKE_ST_FAILED : before, ex_resp.state);
    }
}

// Sec 1.2: the initiator takes message 4 only with each input and in its state. A message of no octets, past 640
// octets, or that does not open fails the handshake.
void test_rfc7296_initiator_refuses_a_bad_auth_response(void)
{
    const void **const inputs[] = {(const void **)&IkeV.sess.hs, (const void **)&IkeV.wire.msg,
                                   (const void **)&IkeV.auth.psk};
    for (embed_word k = 0u; k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]) + 4u; k++)
    {
        operands_clear();
        ex_sa_init();
        ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
        ex_common();
        IkeV.sess.hs = &ex_init;
        IkeV.wire.msg = ex_msg3;
        IkeV.wire.len = ex_len3;
        IkeV.auth.psk = EX_PSK;
        IkeV.auth.psk_len = EMBED_SIZEOF(EX_PSK) - 1u;
        embed_bool fails = EMBED_TRUE;
        if (k < EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]))
        {
            *inputs[k] = EMBED_NULL;
            fails = EMBED_FALSE;
        }
        else
        {
            const embed_word past = k - EMBED_SIZEOF(inputs) / EMBED_SIZEOF(inputs[0]);
            if (past == 0u)
            {
                ex_init.state = IKE_ST_SA_INIT_DONE;
                fails = EMBED_FALSE;
            }
            IkeV.wire.len = (past == 1u) ? 0u : ((past == 2u) ? PROTOCORE_IKE_MSG_MAX + 1u : PROTOCORE_IKE_HDR_LEN);
        }
        const IkeState before = ex_init.state;
        TEST_ASSERT_FALSE(step_ok(Ike.initiator_on_auth_psk));
        TEST_ASSERT_EQUAL_INT(fails ? IKE_ST_FAILED : before, ex_init.state);
    }
}

// Sec 2.15: the initiator fails a message 4 that opens but holds no AUTH.
void test_rfc7296_initiator_refuses_a_response_without_auth(void)
{
    static const embed_u8 ID[4] = {IKE_ID_FQDN, 0u, 0u, 0u};
    static embed_u8 inner[8];
    operands_clear();
    ex_sa_init();
    ex_initiator_auth(EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u);
    const embed_word n = put_payload(inner, IKE_PL_NONE, ID, EMBED_SIZEOF(ID));
    operands_clear();
    IkeV.out.buf = ex_msg4;
    IkeV.out.cap = EMBED_SIZEOF(ex_msg4);
    IkeV.msg.init_spi = ex_init.sa.init_spi;
    IkeV.msg.resp_spi = ex_init.sa.resp_spi;
    IkeV.msg.message_id = 1u;
    IkeV.msg.is_response = EMBED_TRUE;
    IkeV.msg.first_inner_type = IKE_PL_IDR;
    IkeV.msg.inner = inner;
    IkeV.msg.inner_len = n;
    IkeV.sk.key = ex_init.sa.keys.sk_er;
    IkeV.sk.salt = ex_init.sa.keys.sk_er + PROTOCORE_IKE_AEAD_KEY_LEN;
    IkeV.sk.iv = EX_IV_R;
    Ike.auth_msg_build(ikev2_work);
    TEST_ASSERT_FALSE(ex_initiator_on_auth(ex_msg4, IkeV.n, EX_PSK, EMBED_SIZEOF(EX_PSK) - 1u));
    TEST_ASSERT_EQUAL_INT(IKE_ST_FAILED, ex_init.state);
}

// RFC 5282 sec 3: a seal of no plaintext and no AAD is the ICV alone. An open of no ciphertext and no AAD checks the
// ICV alone, and a wrong ICV fails it.
void test_rfc5282_aead_of_no_data(void)
{
    static embed_u8 key[36];
    static embed_u8 out[PROTOCORE_IKE_AEAD_ICV_LEN];
    operands_clear();
    IkeV.sk.key = key;
    IkeV.sk.salt = key + 32;
    IkeV.sk.iv = EX_IV_I;
    IkeV.out.buf = out;
    TEST_ASSERT_TRUE(step_ok(Ike.sk_aead_seal));
    out[0] ^= 1u;
    IkeV.sk.icv = out;
    IkeV.out.buf = key;
    TEST_ASSERT_FALSE(step_ok(Ike.sk_aead_open));
}

// Sec 1.2: an SA_INIT may carry a KE of no octets. A message with SA and Nonce and no KE, or with SA and KE and no
// Nonce, does not parse.
void test_rfc7296_sa_init_needs_ke_and_nonce(void)
{
    sa_init_example();
    IkeV.ke.our_pub = EMBED_NULL;
    IkeV.ke.our_pub_len = 0u;
    Ike.sa_init_build(ikev2_work);
    TEST_ASSERT_NOT_EQUAL_size_t(0u, IkeV.n);

    sa_init_example();
    Ike.sa_init_build(ikev2_work);
    const embed_word sa_len = ((embed_word)g_out[PROTOCORE_IKE_HDR_LEN + 2u] << 8) | g_out[PROTOCORE_IKE_HDR_LEN + 3u];
    const embed_word ke_at = PROTOCORE_IKE_HDR_LEN + sa_len;
    const embed_word ke_len = ((embed_word)g_out[ke_at + 2u] << 8) | g_out[ke_at + 3u];
    const embed_word nonce_at = ke_at + ke_len;
    const embed_word nonce_len = IkeV.n - nonce_at;

    // SA and KE, and the KE ends the chain.
    g_out[ke_at] = IKE_PL_NONE;
    g_out[26] = (embed_u8)(nonce_at >> 8);
    g_out[27] = (embed_u8)nonce_at;
    TEST_ASSERT_FALSE(parses(Ike.sa_init_parse, g_out, nonce_at));

    // SA and Nonce: the Nonce moves over the KE.
    sa_init_example();
    Ike.sa_init_build(ikev2_work);
    g_out[PROTOCORE_IKE_HDR_LEN] = IKE_PL_NONCE;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = g_out + ke_at, .src = g_out + nonce_at, .bytes = nonce_len);
    const embed_word shorter = ke_at + nonce_len;
    g_out[26] = (embed_u8)(shorter >> 8);
    g_out[27] = (embed_u8)shorter;
    TEST_ASSERT_FALSE(parses(Ike.sa_init_parse, g_out, shorter));
}
