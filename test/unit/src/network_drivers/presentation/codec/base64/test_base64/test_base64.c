// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the base64 codec (network_drivers/presentation/codec/base64/base64.h).
//
// test_rfc4648_section_10_vectors is the load-bearing case: RFC 4648 sec 10 publishes the seven
// BASE64() vectors verbatim, and reproducing them octet for octet in both directions is what makes
// this codec trustworthy. Every other expectation comes from the tables and rules of the same
// document: sec 4 Table 1 assigns '+' and '/' to values 62 and 63, sec 5 Table 2 assigns '-' and '_'
// to the same two values, and sec 3.3 states that an implementation MUST reject encoded data holding
// characters outside its alphabet.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "network_drivers/presentation/codec/base64/base64.h"

#include <unity.h>

static embed_u8 base64_work[16]; // the borrow an entry takes; Base64 never reads it

void setUp(void)
{
}

void tearDown(void)
{
}

static void expect_encode(const char *in, const char *want)
{
    char out[128];
    Base64V.encode_args.src = (const embed_u8 *)in;
    Base64V.encode_args.src_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (in), .cap = MMGR_CARCER_MAX);
    Base64V.encode_args.dst = out;
    Base64.encode(base64_work);
    TEST_ASSERT_EQUAL_STRING(want, out);
}

static void expect_decode(const char *in, const char *want)
{
    embed_u8 out[128];
    Base64V.decode_args.src = in;
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.decode(base64_work);
    embed_word n = Base64V.n;
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (want), .cap = MMGR_CARCER_MAX), n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY((const embed_u8 *)want, out, n);
}

// RFC 4648 sec 10, printed verbatim:
//
// ```
//   BASE64("") = ""            BASE64("foob")   = "Zm9vYg=="
//   BASE64("f") = "Zg=="       BASE64("fooba")  = "Zm9vYmE="
//   BASE64("fo") = "Zm8="      BASE64("foobar") = "Zm9vYmFy"
//   BASE64("foo") = "Zm9v"
// ```
void test_rfc4648_section_10_vectors(void)
{
    expect_encode("", "");
    expect_encode("f", "Zg==");
    expect_encode("fo", "Zm8=");
    expect_encode("foo", "Zm9v");
    expect_encode("foob", "Zm9vYg==");
    expect_encode("fooba", "Zm9vYmE=");
    expect_encode("foobar", "Zm9vYmFy");

    expect_decode("Zg==", "f");
    expect_decode("Zm8=", "fo");
    expect_decode("Zm9v", "foo");
    expect_decode("Zm9vYg==", "foob");
    expect_decode("Zm9vYmE=", "fooba");
    expect_decode("Zm9vYmFy", "foobar");
}

// The two alphabets differ only at values 62 and 63: sec 4 Table 1 spells them '+' and '/',
// sec 5 Table 2 spells them '-' and '_'.
//
// FF EF FF is 111111 111110 111111 111111. Thus its four six-bit values are 63, 62, 63, 63 and the two
// spellings are "/+//" and "_-__" respectively.
void test_rfc4648_alphabets_are_the_two_tables(void)
{
    static const embed_u8 INPUT[3] = {0xFF, 0xEF, 0xFF};
    char std_enc[8];
    char url_enc[8];

    Base64V.encode_args.src = INPUT;
    Base64V.encode_args.src_len = EMBED_SIZEOF(INPUT);
    Base64V.encode_args.dst = std_enc;
    Base64.encode(base64_work);
    TEST_ASSERT_EQUAL_STRING("/+//", std_enc);

    Base64V.url_encode_args.src = INPUT;
    Base64V.url_encode_args.src_len = EMBED_SIZEOF(INPUT);
    Base64V.url_encode_args.dst = url_enc;
    Base64.url_encode(base64_work);
    embed_word n = Base64V.n;
    TEST_ASSERT_EQUAL_size_t(4, n);
    TEST_ASSERT_EQUAL_STRING("_-__", url_enc);

    embed_u8 out[4];
    Base64V.url_decode_args.src = "_-__";
    Base64V.url_decode_args.src_len = 4;
    Base64V.url_decode_args.dst = out;
    Base64V.url_decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.url_decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(3, Base64V.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(INPUT, out, 3);
}

// sec 3.3: characters outside the alphabet in use MUST be rejected. Each alphabet's 62/63 characters
// are outside the other's. Thus a JWS segment (RFC 7515) decodes as base64url alone and never as a mix.
void test_each_alphabet_rejects_the_others_characters(void)
{
    embed_u8 out[8];
    Base64V.url_decode_args.src = "/+//";
    Base64V.url_decode_args.src_len = 4;
    Base64V.url_decode_args.dst = out;
    Base64V.url_decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.url_decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n);
    Base64V.decode_args.src = "_-__";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n);
}

// sec 3.3 again, plus sec 3.2: padding brings the encoded form to a multiple of four characters. Thus
// a short quad and a pad anywhere but the tail of the final quad are not encoded data.
void test_decode_rejects_malformed(void)
{
    embed_u8 out[64];
    Base64V.decode_args.src = "Zm9";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n); // not a multiple of 4
    Base64V.decode_args.src = "Zm=v";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n); // pad before the tail
    Base64V.decode_args.src = "Zg=x";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n); // lone pad in the 3rd slot
    Base64V.decode_args.src = "Zm9vYg==Zm9v";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n); // padding mid-stream
    Base64V.decode_args.src = "Zm9 ";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n); // space is not in the alphabet
    Base64V.decode_args.src = "Z@9v";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n); // nor is '@'
}

// Every quad yields three octets. Thus a destination that cannot hold them is refused and not
// overrun: "Zm9vYmFy" is 6 octets and a 2-octet destination cannot take it.
void test_decode_refuses_a_short_destination(void)
{
    embed_u8 small[2];
    Base64V.decode_args.src = "Zm9vYmFy";
    Base64V.decode_args.dst = small;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(small);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n);

    embed_u8 exact[6];
    Base64V.decode_args.src = "Zm9vYmFy";
    Base64V.decode_args.dst = exact;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(exact);
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(6, Base64V.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY((const embed_u8 *)"foobar", exact, 6);
}

// The guard holds on each of the three octets a quad writes, not only on the last.
void test_decode_guards_every_octet_of_a_quad(void)
{
    embed_u8 out[4];
    Base64V.decode_args.src = "Zm9v";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = 0;
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n); // refused before the 1st octet
    Base64V.decode_args.src = "Zm9v";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = 1;
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n); // refused before the 2nd
    Base64V.decode_args.src = "Zm9v";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = 2;
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n); // refused before the 3rd
    Base64V.decode_args.src = "Zm9v";
    Base64V.decode_args.dst = out;
    Base64V.decode_args.dst_cap = 3;
    Base64.decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(3, Base64V.n);
}

// sec 5: base64url carries no padding. Thus its encoded length is the character count alone and the
// final group may be 2 or 3 characters. Sec 3.3: the decoder MUST reject a character outside the alphabet, and '='
// is one. A text with a pad thus has no value, and a text with octets after a pad has none. One character in the final
// group carries no octet, and it is not valid.
void test_url_decode_refuses_padding(void)
{
    embed_u8 out[8];
    static const char *const REFUSED[] = {"Zm9v=", "Zm8=", "Zg==", "=", "Zm9v=Zm9", "Z", "Zm9vZ"};
    for (embed_word k = 0u; k < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); k++)
    {
        Base64V.url_decode_args.src = REFUSED[k];
        Base64V.url_decode_args.src_len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = REFUSED[k], .cap = EMBED_SIZEOF("Zm9v=Zm9"));
        Base64V.url_decode_args.dst = out;
        Base64V.url_decode_args.dst_cap = EMBED_SIZEOF(out);
        Base64.url_decode(base64_work);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, Base64V.n, REFUSED[k]);
    }

    // The unpadded tails sec 3.2 allows: 2 characters carry one octet, 3 carry two.
    Base64V.url_decode_args.src = "Zg";
    Base64V.url_decode_args.src_len = 2;
    Base64V.url_decode_args.dst = out;
    Base64V.url_decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.url_decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(1, Base64V.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY((const embed_u8 *)"f", out, 1);
    Base64V.url_decode_args.src = "Zm8";
    Base64V.url_decode_args.src_len = 3;
    Base64V.url_decode_args.dst = out;
    Base64V.url_decode_args.dst_cap = EMBED_SIZEOF(out);
    Base64.url_decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(2, Base64V.n);
    TEST_ASSERT_EQUAL_UINT8_ARRAY((const embed_u8 *)"fo", out, 2);
}

// url_encode drops the padding sec 5 does not carry. Thus its output is the sec 10 encoding minus
// every '=' and its reported length is that character count.
void test_url_encode_carries_no_padding(void)
{
    char out[16];
    Base64V.url_encode_args.src = (const embed_u8 *)"f";
    Base64V.url_encode_args.src_len = 1;
    Base64V.url_encode_args.dst = out;
    Base64.url_encode(base64_work);
    TEST_ASSERT_EQUAL_size_t(2, Base64V.n);
    TEST_ASSERT_EQUAL_STRING("Zg", out);
    Base64V.url_encode_args.src = (const embed_u8 *)"fo";
    Base64V.url_encode_args.src_len = 2;
    Base64V.url_encode_args.dst = out;
    Base64.url_encode(base64_work);
    TEST_ASSERT_EQUAL_size_t(3, Base64V.n);
    TEST_ASSERT_EQUAL_STRING("Zm8", out);
    Base64V.url_encode_args.src = (const embed_u8 *)"foo";
    Base64V.url_encode_args.src_len = 3;
    Base64V.url_encode_args.dst = out;
    Base64.url_encode(base64_work);
    TEST_ASSERT_EQUAL_size_t(4, Base64V.n);
    TEST_ASSERT_EQUAL_STRING("Zm9v", out);
    Base64V.url_encode_args.src = (const embed_u8 *)"";
    Base64V.url_encode_args.src_len = 0;
    Base64V.url_encode_args.dst = out;
    Base64.url_encode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n);
    TEST_ASSERT_EQUAL_STRING("", out);
}

// The same bound on the streaming decoder: the first octet completes after two characters, and a
// destination with no room for it is refused.
void test_url_decode_refuses_a_short_destination(void)
{
    embed_u8 out[2];
    Base64V.url_decode_args.src = "Zm9v";
    Base64V.url_decode_args.src_len = 4;
    Base64V.url_decode_args.dst = out;
    Base64V.url_decode_args.dst_cap = 0;
    Base64.url_decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n);
    Base64V.url_decode_args.src = "Zm9v";
    Base64V.url_decode_args.src_len = 4;
    Base64V.url_decode_args.dst = out;
    Base64V.url_decode_args.dst_cap = 2;
    Base64.url_decode(base64_work);
    TEST_ASSERT_EQUAL_size_t(0, Base64V.n); // 3 octets do not fit in 2
}

// Round-trip identity over every tail length (0, 1, 2 mod 3), in both alphabets. Encode and decode
// are separate code paths - a table lookup against a branchless classifier - so agreement across a
// deterministic corpus checks one against the other and not against itself.
void test_round_trip_is_the_identity(void)
{
    embed_u32 s = 0x12345678u; // fixed LCG seed: the same corpus on every run and every platform
    for (embed_word len = 0; len <= 96; len++)
    {
        embed_u8 in[96];
        for (embed_word i = 0; i < len; i++)
        {
            s = (s * 1664525u) + 1013904223u;
            in[i] = (embed_u8)(s >> 24);
        }

        char enc[132];
        Base64V.encode_args.src = in;
        Base64V.encode_args.src_len = len;
        Base64V.encode_args.dst = enc;
        Base64.encode(base64_work);
        TEST_ASSERT_EQUAL_size_t(((len + 2u) / 3u) * 4u,
                                 EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (enc), .cap = MMGR_CARCER_MAX));

        embed_u8 dec[96];
        Base64V.decode_args.src = enc;
        Base64V.decode_args.dst = dec;
        Base64V.decode_args.dst_cap = EMBED_SIZEOF(dec);
        Base64.decode(base64_work);
        TEST_ASSERT_EQUAL_size_t(len, Base64V.n);

        char uenc[132];
        Base64V.url_encode_args.src = in;
        Base64V.url_encode_args.src_len = len;
        Base64V.url_encode_args.dst = uenc;
        Base64.url_encode(base64_work);
        embed_word ulen = Base64V.n;
        embed_u8 udec[96];
        Base64V.url_decode_args.src = uenc;
        Base64V.url_decode_args.src_len = ulen;
        Base64V.url_decode_args.dst = udec;
        Base64V.url_decode_args.dst_cap = EMBED_SIZEOF(udec);
        Base64.url_decode(base64_work);
        TEST_ASSERT_EQUAL_size_t(len, Base64V.n);

        if (len > 0)
        {
            TEST_ASSERT_EQUAL_UINT8_ARRAY(in, dec, len);
            TEST_ASSERT_EQUAL_UINT8_ARRAY(in, udec, len);
        }
    }
}
