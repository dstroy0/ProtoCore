// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SPNEGO DER wrapping of the NTLMSSP tokens
// (network_drivers/application/smb/spnego.h).
//
// Three specs meet here. RFC 2743 sec 3.1 fixes the InitialContextToken framing, [APPLICATION 0]
// over a mechanism OID followed by the inner token. RFC 4178 sec 4.2 gives the NegotiationToken
// CHOICE, negTokenInit [0] and negTokenResp [1], and sec 4.2 names the SPNEGO OID 1.3.6.1.5.5.2.
// X.690 gives the DER encoding those ASN.1 types reduce to.
//
// test_first_token_is_an_rfc2743_initial_context_token is the most important case. It compares each octet of the first
// SESSION_SETUP security buffer. The comment of that case derives both OIDs from the rules of X.690 clause 8.19.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/spnego/spnego.h"

#include <unity.h>

static embed_u8 spnego_work[16]; // the borrow an entry takes; Spnego never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// X.690 clause 8.19: an OID's first two arcs X.Y collapse to the single octet 40*X + Y, and every
// later arc is base 128, high bit set on all but the last octet.
//   1.3.6.1.5.5.2       -> 40*1+3 = 43 = 0x2b, then 06 01 05 05 02             = 6 content octets
//   1.3.6.1.4.1.311.2.2.10 -> 0x2b, 06 01 04 01, then 311 = 2*128 + 55 -> 0x82 0x37,
//                          then 02 02 0a                                       = 10 content octets
// Each is wrapped as tag 0x06 (OBJECT IDENTIFIER) plus its length.
static const embed_u8 SPNEGO_OID_TLV[8] = {0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02};
static const embed_u8 NTLM_OID_TLV[12] = {0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a};

// RFC 2743 sec 3.1's InitialContextToken over RFC 4178 sec 4.2.1's NegTokenInit, with a four-octet
// mechToken standing in for the NTLMSSP NEGOTIATE. Sizes, innermost outward:
//
// ```
//   OCTET STRING(4)                 04 04 <4>                          = 6
//   [2] mechToken                   a2 06 <6>                          = 8
//   SEQUENCE OF { NTLM OID }        30 0c <12>                         = 14
//   [0] mechTypes                   a0 0e <14>                         = 16
//   SEQUENCE (NegTokenInit)         30 18 <16+8=24>                    = 26
//   [0] negTokenInit                a0 1a <26>                         = 28
//   [APPLICATION 0]                 60 24 <8 (SPNEGO OID) + 28 = 36>   = 38
// ```
void test_first_token_is_an_rfc2743_initial_context_token(void)
{
    static const embed_u8 NTLM[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    embed_u8 out[64];
    embed_word spnego_n = Spnego.wrap_negotiate(spnego_work, NTLM, EMBED_SIZEOF(NTLM), out, EMBED_SIZEOF(out));
    embed_word n = spnego_n;
    TEST_ASSERT_EQUAL_size_t(38, n);

    static const embed_u8 WANT[38] = {0x60, 0x24,                                     // [APPLICATION 0], 36 octets
                                      0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, // thisMech = SPNEGO OID
                                      0xa0, 0x1a,                                     // [0] negTokenInit, 26 octets
                                      0x30, 0x18,                                     // SEQUENCE, 24 octets
                                      0xa0, 0x0e,                                     // [0] mechTypes, 14 octets
                                      0x30, 0x0c,                                     // SEQUENCE OF, 12 octets
                                      0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82,
                                      0x37, 0x02, 0x02, 0x0a, // NTLM OID
                                      0xa2, 0x06,             // [2] mechToken, 6 octets
                                      0x04, 0x04,             // OCTET STRING, 4 octets
                                      0xDE, 0xAD, 0xBE, 0xEF};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));
}

// RFC 4178 sec 4.2: "Subsequent tokens MUST NOT be encapsulated in this GSS-API generic token
// framing". Thus the second client token is a bare negTokenResp [1] wrapping a SEQUENCE with only the
// responseToken [2] present. Sizes for a four-octet token:
//
// ```
//   OCTET STRING(4)   04 04 <4>   = 6    SEQUENCE        30 08 <8>   = 10
//   [2] responseToken a2 06 <6>   = 8    [1] NegTokenResp a1 0a <10> = 12
// ```
void test_second_token_is_a_bare_neg_token_resp(void)
{
    static const embed_u8 NTLM[4] = {0x01, 0x02, 0x03, 0x04};
    embed_u8 out[64];
    embed_word spnego_n = Spnego.wrap_authenticate(spnego_work, NTLM, EMBED_SIZEOF(NTLM), out, EMBED_SIZEOF(out));
    embed_word n = spnego_n;
    TEST_ASSERT_EQUAL_size_t(12, n);

    static const embed_u8 WANT[12] = {0xa1, 0x0a, 0x30, 0x08, 0xa2, 0x06, 0x04, 0x04, 0x01, 0x02, 0x03, 0x04};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    // No InitialContextToken framing: the first octet is the [1] tag, not [APPLICATION 0].
    TEST_ASSERT_EQUAL_HEX8(0xa1, out[0]);
}

// The server's reply is a NegTokenResp too, and RFC 4178 sec 4.2.2 makes negState [0] and
// supportedMech [1] present before responseToken [2] in the first reply from the target. The walk
// has to step over those to find the token and not assuming it comes first.
void test_response_token_is_found_after_negstate_and_supportedmech(void)
{
    static const embed_u8 NTLM[6] = {'N', 'T', 'L', 'M', 0x02, 0x00};
    // SEQUENCE content: [0] negState 5 + [1] supportedMech 14 + [2] responseToken 10 = 29 octets. Thus the SEQUENCE is
    // 31 octets and the [1] NegTokenResp wrapping it is 33.
    static const embed_u8 BLOB[33] = {0xa1, 0x1f,                   // [1] NegTokenResp, 31
                                      0x30, 0x1d,                   // SEQUENCE, 29
                                      0xa0, 0x03, 0x0a, 0x01, 0x01, // [0] ENUMERATED 1
                                      0xa1, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82,
                                      0x37, 0x02, 0x02, 0x0a,                                      // [1] NTLM OID
                                      0xa2, 0x08, 0x04, 0x06, 'N',  'T',  'L',  'M',  0x02, 0x00}; // [2] responseToken

    const embed_u8 *tok = EMBED_NULL;
    embed_word tok_len = 0;
    embed_bool spnego_ok = Spnego.parse_response(spnego_work, BLOB, EMBED_SIZEOF(BLOB), &tok, &tok_len);
    TEST_ASSERT_TRUE(spnego_ok);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(NTLM), tok_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(NTLM, tok, EMBED_SIZEOF(NTLM));
    TEST_ASSERT_EQUAL_PTR(BLOB + 27, tok); // a pointer INTO the blob, not a copy
}

// Wrapping then unwrapping must return the same octets: the AUTHENTICATE wrapper and the response
// parser are the two halves of the same NegTokenResp shape.
void test_wrap_then_parse_round_trip(void)
{
    for (embed_word len = 1; len <= 300; len += 37)
    {
        embed_u8 ntlm[300];
        for (embed_word i = 0; i < len; i++)
        {
            ntlm[i] = (embed_u8)(i * 7 + 1);
        }
        embed_u8 wrapped[512];
        embed_word spnego_n = Spnego.wrap_authenticate(spnego_work, ntlm, len, wrapped, EMBED_SIZEOF(wrapped));
        embed_word n = spnego_n;
        TEST_ASSERT_TRUE(n > len);

        const embed_u8 *tok = EMBED_NULL;
        embed_word tok_len = 0;
        embed_bool spnego_ok = Spnego.parse_response(spnego_work, wrapped, n, &tok, &tok_len);
        TEST_ASSERT_TRUE(spnego_ok);
        TEST_ASSERT_EQUAL_size_t(len, tok_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(ntlm, tok, len);
    }
}

// X.690 clause 8.1.3: a length under 128 is the single short-form octet, and 128 or more takes the
// long form, an octet counting the length octets that follow. So a 127-octet content is 1 length
// octet, 128 takes 0x81 plus one, and 256 takes 0x82 plus two. Each step changes the whole token's
// size by exactly the octets the nested headers grew by.
void test_der_length_forms(void)
{
    embed_u8 ntlm[400];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (ntlm), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(ntlm)));
    embed_u8 out[512];

    // 127-octet token: OCTET STRING 04 7f <127> = 129; [2] a2 81 81 <129> = 132;
    // SEQUENCE 30 81 84 <132> = 135; [1] a1 81 87 <135> = 138.
    embed_word spnego_n = Spnego.wrap_authenticate(spnego_work, ntlm, 127, out, EMBED_SIZEOF(out));
    embed_word n = spnego_n;
    TEST_ASSERT_EQUAL_size_t(138, n);
    TEST_ASSERT_EQUAL_HEX8(0xa1, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x81, out[1]);
    TEST_ASSERT_EQUAL_HEX8(135, out[2]);

    // 300-octet token: OCTET STRING 04 82 01 2c <300> = 304; [2] a2 82 01 30 <304> = 308;
    // SEQUENCE 30 82 01 34 <308> = 312; [1] a1 82 01 38 <312> = 316.
    spnego_n = Spnego.wrap_authenticate(spnego_work, ntlm, 300, out, EMBED_SIZEOF(out));
    n = spnego_n;
    TEST_ASSERT_EQUAL_size_t(316, n);
    TEST_ASSERT_EQUAL_HEX8(0xa1, out[0]);
    TEST_ASSERT_EQUAL_HEX8(0x82, out[1]);
    TEST_ASSERT_EQUAL_HEX8(0x01, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x38, out[3]);

    // A short content still uses the short form at every level.
    spnego_n = Spnego.wrap_authenticate(spnego_work, ntlm, 1, out, EMBED_SIZEOF(out));
    n = spnego_n;
    TEST_ASSERT_EQUAL_size_t(9, n); // 04 01 <1> = 3, a2 03 = 5, 30 05 = 7, a1 07 = 9
    TEST_ASSERT_EQUAL_HEX8(0x07, out[1]);
}

// The server's blob is untrusted DER. Every shape that is not a NegTokenResp carrying a responseToken
// OCTET STRING has to be a refusal, not a pointer into whatever the length octets happened to name.
void test_parse_response_fails_closed(void)
{
    const embed_u8 *tok = (const embed_u8 *)"sentinel";
    embed_word tok_len = 12345;

    // Wrong outer tag: an InitialContextToken where a NegTokenResp belongs.
    static const embed_u8 WRONG_OUTER[12] = {0x60, 0x0a, 0x30, 0x08, 0xa2, 0x06, 0x04, 0x04, 1, 2, 3, 4};
    embed_bool spnego_ok = Spnego.parse_response(spnego_work, WRONG_OUTER, EMBED_SIZEOF(WRONG_OUTER), &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);

    // NegTokenResp whose content is not a SEQUENCE.
    static const embed_u8 NOT_SEQ[6] = {0xa1, 0x04, 0x04, 0x02, 0xAA, 0xBB};
    spnego_ok = Spnego.parse_response(spnego_work, NOT_SEQ, EMBED_SIZEOF(NOT_SEQ), &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);

    // SEQUENCE with no [2] field at all: only a negState.
    static const embed_u8 NO_TOKEN[9] = {0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, 0x00};
    spnego_ok = Spnego.parse_response(spnego_work, NO_TOKEN, EMBED_SIZEOF(NO_TOKEN), &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);

    // [2] present but wrapping something that is not an OCTET STRING.
    static const embed_u8 NOT_OCTET[10] = {0xa1, 0x08, 0x30, 0x06, 0xa2, 0x04, 0x02, 0x02, 0xAA, 0xBB};
    spnego_ok = Spnego.parse_response(spnego_work, NOT_OCTET, EMBED_SIZEOF(NOT_OCTET), &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);

    // A length that runs past the buffer.
    static const embed_u8 OVER[8] = {0xa1, 0x7f, 0x30, 0x08, 0xa2, 0x06, 0x04, 0x04};
    spnego_ok = Spnego.parse_response(spnego_work, OVER, EMBED_SIZEOF(OVER), &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);

    // An inner OCTET STRING longer than the [2] that contains it.
    static const embed_u8 INNER_OVER[12] = {0xa1, 0x0a, 0x30, 0x08, 0xa2, 0x06, 0x04, 0x40, 1, 2, 3, 4};
    spnego_ok = Spnego.parse_response(spnego_work, INNER_OVER, EMBED_SIZEOF(INNER_OVER), &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);

    // X.690 clause 8.1.3.6 indefinite length (0x80) is not DER: this parser takes definite only.
    static const embed_u8 INDEFINITE[8] = {0xa1, 0x80, 0x30, 0x08, 0xa2, 0x06, 0x04, 0x04};
    spnego_ok = Spnego.parse_response(spnego_work, INDEFINITE, EMBED_SIZEOF(INDEFINITE), &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);

    // A long form claiming more length octets than an embed_word token could need.
    static const embed_u8 HUGE_LEN[10] = {0xa1, 0x85, 1, 2, 3, 4, 5, 0x30, 0x00, 0x00};
    spnego_ok = Spnego.parse_response(spnego_work, HUGE_LEN, EMBED_SIZEOF(HUGE_LEN), &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);

    // Truncated to nothing.
    static const embed_u8 ONE[1] = {0xa1};
    spnego_ok = Spnego.parse_response(spnego_work, ONE, EMBED_SIZEOF(ONE), &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);
    spnego_ok = Spnego.parse_response(spnego_work, ONE, 0, &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);

    spnego_ok = Spnego.parse_response(spnego_work, EMBED_NULL, 12, &tok, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);
    spnego_ok = Spnego.parse_response(spnego_work, ONE, 1, EMBED_NULL, &tok_len);
    TEST_ASSERT_FALSE(spnego_ok);
    spnego_ok = Spnego.parse_response(spnego_work, ONE, 1, &tok, EMBED_NULL);
    TEST_ASSERT_FALSE(spnego_ok);

    // Nothing above touched the caller's outputs.
    TEST_ASSERT_EQUAL_size_t(12345, tok_len);
}

// A destination that cannot hold the whole token gets nothing: a truncated DER token is a token the
// server would parse as a different structure.
void test_wrappers_fail_closed(void)
{
    static const embed_u8 NTLM[4] = {1, 2, 3, 4};
    embed_u8 out[64];

    embed_word spnego_n = Spnego.wrap_negotiate(spnego_work, NTLM, EMBED_SIZEOF(NTLM), out, 37);
    TEST_ASSERT_EQUAL_size_t(0, spnego_n);
    spnego_n = Spnego.wrap_negotiate(spnego_work, NTLM, EMBED_SIZEOF(NTLM), out, 38);
    TEST_ASSERT_EQUAL_size_t(38, spnego_n);
    spnego_n = Spnego.wrap_negotiate(spnego_work, EMBED_NULL, EMBED_SIZEOF(NTLM), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, spnego_n);
    spnego_n = Spnego.wrap_negotiate(spnego_work, NTLM, EMBED_SIZEOF(NTLM), EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, spnego_n);

    spnego_n = Spnego.wrap_authenticate(spnego_work, NTLM, EMBED_SIZEOF(NTLM), out, 11);
    TEST_ASSERT_EQUAL_size_t(0, spnego_n);
    spnego_n = Spnego.wrap_authenticate(spnego_work, NTLM, EMBED_SIZEOF(NTLM), out, 12);
    TEST_ASSERT_EQUAL_size_t(12, spnego_n);
    spnego_n = Spnego.wrap_authenticate(spnego_work, EMBED_NULL, EMBED_SIZEOF(NTLM), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, spnego_n);
    spnego_n = Spnego.wrap_authenticate(spnego_work, NTLM, EMBED_SIZEOF(NTLM), EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0, spnego_n);
}

// The two OIDs are what tell the server which mechanism is being negotiated. Thus both must appear in
// the first token exactly as X.690 encodes them.
void test_both_oids_appear_in_the_first_token(void)
{
    static const embed_u8 NTLM[2] = {0xAA, 0xBB};
    embed_u8 out[64];
    embed_word spnego_n = Spnego.wrap_negotiate(spnego_work, NTLM, EMBED_SIZEOF(NTLM), out, EMBED_SIZEOF(out));
    embed_word n = spnego_n;
    TEST_ASSERT_EQUAL_size_t(36, n);

    TEST_ASSERT_EQUAL_HEX8_ARRAY(SPNEGO_OID_TLV, out + 2, EMBED_SIZEOF(SPNEGO_OID_TLV));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(NTLM_OID_TLV, out + 18, EMBED_SIZEOF(NTLM_OID_TLV));
}

// X.690 sec 8.1.3.5: a length can have four octets. The server gives it, and one near two to the 32 is refused. A sum
// with it wraps where embed_word has 32 bits.
void test_a_length_near_two_to_the_32_is_refused(void)
{
    static const embed_u8 OUTER[8] = {0xa1, 0x84, 0xff, 0xff, 0xff, 0xfc, 0x30, 0x00};
    static const embed_u8 TOKEN[16] = {0xa1, 0x0e, 0x30, 0x0c, 0xa2, 0x0a, 0x04, 0x84,
                                       0xff, 0xff, 0xff, 0xfc, 0x01, 0x02, 0x03, 0x04};
    const embed_u8 *token = EMBED_NULL;
    embed_word len = 0u;
    TEST_ASSERT_FALSE(Spnego.parse_response(spnego_work, OUTER, EMBED_SIZEOF(OUTER), &token, &len));
    TEST_ASSERT_FALSE(Spnego.parse_response(spnego_work, TOKEN, EMBED_SIZEOF(TOKEN), &token, &len));
    TEST_ASSERT_NULL(token);
}

// The buffer of SMB2 for the token has a length of 16 bits. The longest token gets the length form of three octets for
// its outer elements (X.690 sec 8.1.3.5), and a longer one is refused.
void test_the_longest_token(void)
{
    static embed_u8 token[0xFFFFu];
    static embed_u8 out[0xFFFFu + 64u];
    const embed_u8 *inner = EMBED_NULL;
    embed_word len = 0u;
    embed_word n = Spnego.wrap_authenticate(spnego_work, token, EMBED_SIZEOF(token), out, EMBED_SIZEOF(out));
    static const embed_u8 HEAD[5] = {0xa1, 0x83, 0x01, 0x00, 0x0d};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(HEAD, out, EMBED_SIZEOF(HEAD));
    TEST_ASSERT_TRUE(Spnego.parse_response(spnego_work, out, n, &inner, &len));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(token), len);
    TEST_ASSERT_TRUE(Spnego.wrap_negotiate(spnego_work, token, EMBED_SIZEOF(token), out, EMBED_SIZEOF(out)) >
                     EMBED_SIZEOF(token));
    TEST_ASSERT_EQUAL_size_t(
        0u, Spnego.wrap_authenticate(spnego_work, token, EMBED_SIZEOF(token) + 1u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0u,
                             Spnego.wrap_negotiate(spnego_work, token, PROTOCORE_WORD_MAX, out, PROTOCORE_WORD_MAX));
}

// RFC 4178 sec 4.2.2: a NegTokenResp is a SEQUENCE. Another type in it is refused, and a field that ends early is also.
void test_a_response_with_a_wrong_inside_is_refused(void)
{
    static const embed_u8 NO_SEQUENCE[4] = {0xa1, 0x02, 0x31, 0x00};
    static const embed_u8 CUT_FIELD[5] = {0xa1, 0x03, 0x30, 0x01, 0xa0};
    static const embed_u8 NO_OUTER[4] = {0xa1, 0x02, 0x30, 0x05};
    static const embed_u8 FIVE_OCTETS[7] = {0xa1, 0x85, 0x00, 0x00, 0x00, 0x00, 0x00};
    static const embed_u8 CUT_LENGTH[3] = {0xa1, 0x82, 0x01};
    const embed_u8 *inner = EMBED_NULL;
    embed_word len = 0u;
    TEST_ASSERT_FALSE(Spnego.parse_response(spnego_work, NO_SEQUENCE, EMBED_SIZEOF(NO_SEQUENCE), &inner, &len));
    TEST_ASSERT_FALSE(Spnego.parse_response(spnego_work, CUT_FIELD, EMBED_SIZEOF(CUT_FIELD), &inner, &len));
    TEST_ASSERT_FALSE(Spnego.parse_response(spnego_work, NO_OUTER, EMBED_SIZEOF(NO_OUTER), &inner, &len));
    TEST_ASSERT_FALSE(Spnego.parse_response(spnego_work, FIVE_OCTETS, EMBED_SIZEOF(FIVE_OCTETS), &inner, &len));
    TEST_ASSERT_FALSE(Spnego.parse_response(spnego_work, CUT_LENGTH, EMBED_SIZEOF(CUT_LENGTH), &inner, &len));
}
