// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the NTLMv2 response computation (network_drivers/application/smb/ntlm.h).
//
// MS-NLMP section 4.2 ("Cryptographic Values for Validation") publishes a complete worked NTLMv2 exchange. Its inputs
// are User "User", domain "Domain", password "Password", and server challenge 01 23 45 67 89 ab cd ef. The others are
// client challenge aa x8 and a zero timestamp. Every expected byte below comes from that section, and from no
// implementation.
//
// The main case is test_msnlmp_ntowfv2_worked_example. NTOWFv2 is the key that everything else hangs off. Thus the
// published 0c 86 8a 40 ... value of 4.2.4.1.1 pins five things at once. They are the MD4 of the UTF-16LE password, the
// uppercase rule for the user, and the domain with NO uppercase. The others are the concatenation order and the
// HMAC-MD5 key. A wrong NTOWFv2 makes every later value wrong, and a right one makes them checkable.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/ntlm/ntlm.h"
#include "server/core/worker/worker.h" // protocore_secure_guard: the pool of the digests
#include "src/crypto/hash/md4.h"       // md4: the digest that the hash of a password must match

#include <unity.h>

static embed_u8 ntlm_work[16]; // the borrow an entry takes; Ntlm never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// MS-NLMP 4.2.1 Common Values, as UTF-8 (the module takes the ASCII form and widens it itself).
static const char *const USER = "User";
static const char *const DOMAIN_NAME = "Domain";
static const char *const PASSWORD = "Password";

// MS-NLMP 4.2.4.3 CHALLENGE_MESSAGE, ServerChallenge field at offset 0x18.
static const embed_u8 SERVER_CHALLENGE[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
// MS-NLMP 4.2.1 ClientChallenge.
static const embed_u8 CLIENT_CHALLENGE[8] = {0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa};
static const embed_u8 ZERO_TIME[8] = {0, 0, 0, 0, 0, 0, 0, 0};

// MS-NLMP 4.2.4.3, the TargetInfo carried inside the AUTHENTICATE_MESSAGE's NtChallengeResponse
// (offsets 0xB0..0xD3): MsvAvNbDomainName "Domain", MsvAvNbComputerName "Server", MsvAvEOL.
static const embed_u8 TARGET_INFO[36] = {0x02, 0x00, 0x0c, 0x00, 0x44, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00,
                                         0x69, 0x00, 0x6e, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x53, 0x00, 0x65, 0x00,
                                         0x72, 0x00, 0x76, 0x00, 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00};

// MS-NLMP 4.2.4.1.1: "NTOWFv2(\"Password\", \"User\", \"Domain\") is
//   0c 86 8a 40 3b fd 7a 93 a3 00 1e f2 2e f0 2e 3f"
void test_msnlmp_ntowfv2_worked_example(void)
{
    embed_u8 nt_hash[16];
    Ntlm.nt_hash(ntlm_work, PASSWORD, nt_hash);

    embed_u8 owf[16];
    embed_bool ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, USER, DOMAIN_NAME, owf);
    TEST_ASSERT_TRUE(ntlm_ok);

    static const embed_u8 WANT[16] = {0x0c, 0x86, 0x8a, 0x40, 0x3b, 0xfd, 0x7a, 0x93,
                                      0xa3, 0x00, 0x1e, 0xf2, 0x2e, 0xf0, 0x2e, 0x3f};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, owf, EMBED_SIZEOF(WANT));
}

// MS-NLMP 3.3.1 defines NTOWFv1 as MD4(UNICODE(Passwd)), the NT hash that this module computes. Sec 4.2.2.1.2 publishes
// it for "Password":
//
// ```
//   a4 f4 9c 40 65 10 bd ca b6 82 4e e7 c3 0f d8 52
// ```
void test_nt_hash_is_the_published_ntowfv1(void)
{
    embed_u8 nt_hash[16];
    Ntlm.nt_hash(ntlm_work, PASSWORD, nt_hash);
    static const embed_u8 WANT[16] = {0xa4, 0xf4, 0x9c, 0x40, 0x65, 0x10, 0xbd, 0xca,
                                      0xb6, 0x82, 0x4e, 0xe7, 0xc3, 0x0f, 0xd8, 0x52};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, nt_hash, EMBED_SIZEOF(WANT));
}

// MS-NLMP 4.2.4.2.2 gives the whole 84-octet NtChallengeResponse, and the AUTHENTICATE_MESSAGE in
// 4.2.4.3 carries it at offset 0x84 with NtChallengeResponseLen 0x54 = 84. Laid out, it is
//   NTProofStr(16) || 01 01 || Z(6) || Time(8) || ClientChallenge(8) || Z(4) || TargetInfo || Z(4)
// = 16 + 2 + 6 + 8 + 8 + 4 + 36 + 4 = 84.
// 4.2.4.1.2 publishes the SessionBaseKey the same computation produces.
void test_msnlmp_ntlmv2_response_and_session_base_key(void)
{
    embed_u8 nt_hash[16];
    embed_u8 owf[16];
    Ntlm.nt_hash(ntlm_work, PASSWORD, nt_hash);
    embed_bool ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, USER, DOMAIN_NAME, owf);
    TEST_ASSERT_TRUE(ntlm_ok);

    embed_u8 out[128];
    embed_u8 session_key[16];
    embed_word ntlm_n = Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, TARGET_INFO,
                                         EMBED_SIZEOF(TARGET_INFO), out, EMBED_SIZEOF(out), session_key);
    embed_word n = ntlm_n;
    TEST_ASSERT_EQUAL_size_t(84, n);

    static const embed_u8 WANT[84] = {
        // NTProofStr, MS-NLMP 4.2.4.2.2
        0x68, 0xcd, 0x0a, 0xb8, 0x51, 0xe5, 0x1c, 0x96, 0xaa, 0xbc, 0x92, 0x7b, 0xeb, 0xef, 0x6a, 0x1c,
        // temp: Responserversion, HiResponserversion, Z(6)
        0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Time
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // ClientChallenge
        0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        // Z(4)
        0x00, 0x00, 0x00, 0x00,
        // TargetInfo
        0x02, 0x00, 0x0c, 0x00, 0x44, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x01, 0x00,
        0x0c, 0x00, 0x53, 0x00, 0x65, 0x00, 0x72, 0x00, 0x76, 0x00, 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Z(4)
        0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    // MS-NLMP 4.2.4.1.2 Session Base Key.
    static const embed_u8 WANT_KEY[16] = {0x8d, 0xe4, 0x0c, 0xca, 0xdb, 0xc1, 0x4a, 0x82,
                                          0xf1, 0x5c, 0xb0, 0xad, 0x0d, 0xe9, 0x5c, 0xa3};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT_KEY, session_key, EMBED_SIZEOF(WANT_KEY));
}

// MS-NLMP 3.3.2: NTOWFv2 hashes ConcatenationOf(Uppercase(User), UserDom). Only the user goes to uppercase. Thus a
// lowercase user reaches the same key as the published one, and a lowercase domain does not.
void test_only_the_user_is_uppercased(void)
{
    embed_u8 nt_hash[16];
    Ntlm.nt_hash(ntlm_work, PASSWORD, nt_hash);
    static const embed_u8 WANT[16] = {0x0c, 0x86, 0x8a, 0x40, 0x3b, 0xfd, 0x7a, 0x93,
                                      0xa3, 0x00, 0x1e, 0xf2, 0x2e, 0xf0, 0x2e, 0x3f};

    embed_u8 owf[16];
    embed_bool ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, "user", DOMAIN_NAME, owf);
    TEST_ASSERT_TRUE(ntlm_ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, owf, EMBED_SIZEOF(WANT));
    ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, "USER", DOMAIN_NAME, owf);
    TEST_ASSERT_TRUE(ntlm_ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, owf, EMBED_SIZEOF(WANT));
    ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, "uSeR", DOMAIN_NAME, owf);
    TEST_ASSERT_TRUE(ntlm_ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, owf, EMBED_SIZEOF(WANT));

    // The call uses the domain as it is. Thus a different form of it is a different key.
    embed_u8 lower_domain[16];
    ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, USER, "domain", lower_domain);
    TEST_ASSERT_TRUE(ntlm_ok);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (WANT), .other = (lower_domain), .bytes = (16))) !=
                     0);

    // An empty domain is legal and gives its own key.
    embed_u8 no_domain[16];
    ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, USER, "", no_domain);
    TEST_ASSERT_TRUE(ntlm_ok);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (WANT), .other = (no_domain), .bytes = (16))) != 0);
}

// The call widens the password to UTF-16LE before the hash. Thus the NT hash is case-sensitive, and no two forms
// collide. MS-NLMP 4.2.1 shows Passwd as 50 00 61 00 73 00 ... - each ASCII octet followed by a zero.
void test_nt_hash_is_case_sensitive(void)
{
    embed_u8 a[16];
    embed_u8 b[16];
    embed_u8 empty[16];
    Ntlm.nt_hash(ntlm_work, "Password", a);
    Ntlm.nt_hash(ntlm_work, "password", b);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (a), .other = (b), .bytes = (16))) != 0);

    // MD4 of the empty string is a fixed value. Thus an empty password still yields a defined hash
    // that differs from every non-empty one.
    Ntlm.nt_hash(ntlm_work, "", empty);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (a), .other = (empty), .bytes = (16))) != 0);
}

// The response length is 48 + the target-info length, from the temp layout in MS-NLMP 3.3.2. That layout is 16
// NTProofStr + 2 version octets + 6 zeros + 8 time + 8 client challenge + 4 zeros + 4 end zeros. Thus 48 octets of
// constant size sit around the blob.
void test_response_length_is_forty_eight_plus_target_info(void)
{
    embed_u8 owf[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (owf), .val = (embed_u8)(0x11), .bytes = (EMBED_SIZEOF(owf)));
    embed_u8 out[256];

    static const embed_word TI_LENS[] = {0, 4, 36, 100};
    for (embed_word i = 0; i < EMBED_SIZEOF(TI_LENS) / EMBED_SIZEOF(TI_LENS[0]); i++)
    {
        embed_u8 ti[100];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (ti), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(ti)));
        embed_word ntlm_n = Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, ti,
                                             TI_LENS[i], out, EMBED_SIZEOF(out), EMBED_NULL);
        embed_word n = ntlm_n;
        TEST_ASSERT_EQUAL_size_t(48 + TI_LENS[i], n);
    }

    // One octet short of the needed room writes nothing.
    embed_word ntlm_n = Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, TARGET_INFO,
                                         EMBED_SIZEOF(TARGET_INFO), out, 83, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0, ntlm_n);
    ntlm_n = Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, TARGET_INFO,
                              EMBED_SIZEOF(TARGET_INFO), out, 84, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(84, ntlm_n);
    ntlm_n = Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, TARGET_INFO,
                              EMBED_SIZEOF(TARGET_INFO), EMBED_NULL, 256, EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(0, ntlm_n);
}

// The timestamp goes through verbatim as an 8-octet little-endian FILETIME, and it changes the NTProofStr. Two
// responses that differ only in their time must not share a proof string.
void test_timestamp_is_carried_and_bound_in(void)
{
    embed_u8 owf[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (owf), .val = (embed_u8)(0x22), .bytes = (EMBED_SIZEOF(owf)));
    static const embed_u8 TIME[8] = {0x00, 0x80, 0x3e, 0xd5, 0xde, 0xb1, 0x9d, 0x01};
    embed_u8 out[128];
    embed_u8 other[128];

    embed_word ntlm_n = Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, TIME, TARGET_INFO,
                                         EMBED_SIZEOF(TARGET_INFO), out, EMBED_SIZEOF(out), EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(84, ntlm_n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(TIME, out + 24, 8); // 16 NTProofStr + 2 + 6 zeros

    ntlm_n = Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, TARGET_INFO,
                              EMBED_SIZEOF(TARGET_INFO), other, EMBED_SIZEOF(other), EMBED_NULL);
    TEST_ASSERT_EQUAL_size_t(84, ntlm_n);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (out), .other = (other), .bytes = (16))) != 0);
}

// The server challenge is the replay defense. So it must be bound into the proof string: the same
// credentials against a different challenge must produce a different response.
void test_server_challenge_is_bound_into_the_proof(void)
{
    embed_u8 nt_hash[16];
    embed_u8 owf[16];
    Ntlm.nt_hash(ntlm_work, PASSWORD, nt_hash);
    embed_bool ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, USER, DOMAIN_NAME, owf);
    TEST_ASSERT_TRUE(ntlm_ok);

    static const embed_u8 OTHER_CHALLENGE[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xee};
    embed_u8 a[128];
    embed_u8 b[128];
    Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, TARGET_INFO,
                     EMBED_SIZEOF(TARGET_INFO), a, EMBED_SIZEOF(a), EMBED_NULL);
    Ntlm.v2_response(ntlm_work, owf, OTHER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, TARGET_INFO,
                     EMBED_SIZEOF(TARGET_INFO), b, EMBED_SIZEOF(b), EMBED_NULL);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (a), .other = (b), .bytes = (16))) !=
                     0);                              // the proof strings differ
    TEST_ASSERT_EQUAL_HEX8_ARRAY(a + 16, b + 16, 68); // temp is identical: only the proof moved
}

// MS-NLMP 2.2.2.10: MsvAvFlags is AvId 6 with a 32-bit value. In it, 0x00000002 indicates that the client provides
// message integrity in the MIC field. Sec 2.2.2.1 requires MsvAvEOL (AvId 0) to be last. Thus the call splices a new
// pair in just before it, and does not append it after.
void test_mic_flag_is_inserted_before_the_eol(void)
{
    embed_u8 out[64];
    embed_word ntlm_n = Ntlm.set_mic_flag(ntlm_work, TARGET_INFO, EMBED_SIZEOF(TARGET_INFO), out, EMBED_SIZEOF(out));
    embed_word n = ntlm_n;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(TARGET_INFO) + 8, n);

    // The two original pairs do not change.
    TEST_ASSERT_EQUAL_HEX8_ARRAY(TARGET_INFO, out, 32);
    // The new pair: AvId 6, AvLen 4, value 0x00000002, all little-endian.
    static const embed_u8 PAIR[8] = {0x06, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAIR, out + 32, EMBED_SIZEOF(PAIR));
    // MsvAvEOL is still last.
    static const embed_u8 EOL[4] = {0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(EOL, out + 40, EMBED_SIZEOF(EOL));
}

// A list that already carries MsvAvFlags keeps its other bits. Thus 0x00000001 (the account authentication constraint)
// OR 0x00000002 = 0x00000003, and the list does not grow.
void test_mic_flag_is_ored_into_an_existing_pair(void)
{
    static const embed_u8 WITH_FLAGS[20] = {
        0x02, 0x00, 0x04, 0x00, 0x44, 0x00, 0x6f, 0x00, // MsvAvNbDomainName "Do"
        0x06, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, // MsvAvFlags = 0x00000001
        0x00, 0x00, 0x00, 0x00                          // MsvAvEOL
    };
    embed_u8 out[64];
    embed_word ntlm_n = Ntlm.set_mic_flag(ntlm_work, WITH_FLAGS, EMBED_SIZEOF(WITH_FLAGS), out, EMBED_SIZEOF(out));
    embed_word n = ntlm_n;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WITH_FLAGS), n);
    TEST_ASSERT_EQUAL_HEX8(0x03, out[12]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[13]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[14]);
    TEST_ASSERT_EQUAL_HEX8(0x00, out[15]);

    // Setting it twice is the same list: OR-ing a bit already present changes nothing.
    embed_u8 again[64];
    ntlm_n = Ntlm.set_mic_flag(ntlm_work, out, n, again, EMBED_SIZEOF(again));
    embed_word m = ntlm_n;
    TEST_ASSERT_EQUAL_size_t(n, m);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(out, again, n);
}

// The response must cover the blob with the flag in it. Thus the flag must change the proof string. The call must also
// fail closed on a destination too small to hold either the copy or the inserted pair.
void test_mic_flag_changes_the_response_and_fails_closed(void)
{
    embed_u8 nt_hash[16];
    embed_u8 owf[16];
    Ntlm.nt_hash(ntlm_work, PASSWORD, nt_hash);
    embed_bool ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, USER, DOMAIN_NAME, owf);
    TEST_ASSERT_TRUE(ntlm_ok);

    embed_u8 flagged[64];
    embed_word ntlm_n =
        Ntlm.set_mic_flag(ntlm_work, TARGET_INFO, EMBED_SIZEOF(TARGET_INFO), flagged, EMBED_SIZEOF(flagged));
    embed_word fl = ntlm_n;
    TEST_ASSERT_EQUAL_size_t(44, fl);

    embed_u8 plain_resp[128];
    embed_u8 flagged_resp[128];
    Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, TARGET_INFO,
                     EMBED_SIZEOF(TARGET_INFO), plain_resp, EMBED_SIZEOF(plain_resp), EMBED_NULL);
    Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, flagged, fl, flagged_resp,
                     EMBED_SIZEOF(flagged_resp), EMBED_NULL);
    TEST_ASSERT_TRUE(
        ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (plain_resp), .other = (flagged_resp), .bytes = (16))) != 0);

    embed_u8 small[40];
    ntlm_n = Ntlm.set_mic_flag(ntlm_work, TARGET_INFO, EMBED_SIZEOF(TARGET_INFO), small, 35);
    TEST_ASSERT_EQUAL_size_t(0, ntlm_n); // no copy
    ntlm_n = Ntlm.set_mic_flag(ntlm_work, TARGET_INFO, EMBED_SIZEOF(TARGET_INFO), small, 40);
    TEST_ASSERT_EQUAL_size_t(0, ntlm_n); // no pair
    ntlm_n = Ntlm.set_mic_flag(ntlm_work, EMBED_NULL, 4, small, EMBED_SIZEOF(small));
    TEST_ASSERT_EQUAL_size_t(0, ntlm_n);
    ntlm_n = Ntlm.set_mic_flag(ntlm_work, TARGET_INFO, EMBED_SIZEOF(TARGET_INFO), EMBED_NULL, 64);
    TEST_ASSERT_EQUAL_size_t(0, ntlm_n);
}

// MS-NLMP 3.1.5.1.2 defines the MIC as HMAC_MD5 over the three messages, one after the other. The
// module streams them, and does not join them. Thus the check is that a stream of a split message
// reaches the digest of a single-buffer HMAC-MD5. RFC 2202 sec 2 publishes those digests:
//
// ```
//   case 1: key = 0x0b x16, data = "Hi There"      -> 0x9294727a3638bb1c13f48ef8158bfc9d
//   case 3: key = 0xaa x16, data = 0xdd x50        -> 0x56be34521d144c88dbb8c733f0e8b3f6
// ```
//
// Both keys are 16 octets, the ExportedSessionKey width that this function takes.
void test_mic_matches_the_rfc2202_hmac_md5_vectors(void)
{
    embed_u8 key[16];
    embed_u8 out[16];

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (key), .val = (embed_u8)(0x0b), .bytes = (EMBED_SIZEOF(key)));
    Ntlm.mic(ntlm_work, key, (const embed_u8 *)"Hi ", 3, (const embed_u8 *)"Th", 2, (const embed_u8 *)"ere", 3, out);
    static const embed_u8 WANT1[16] = {0x92, 0x94, 0x72, 0x7a, 0x36, 0x38, 0xbb, 0x1c,
                                       0x13, 0xf4, 0x8e, 0xf8, 0x15, 0x8b, 0xfc, 0x9d};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT1, out, EMBED_SIZEOF(WANT1));

    // The same message split differently must give the same digest: the split is not part of it.
    Ntlm.mic(ntlm_work, key, (const embed_u8 *)"H", 1, (const embed_u8 *)"i Ther", 6, (const embed_u8 *)"e", 1, out);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT1, out, EMBED_SIZEOF(WANT1));

    embed_u8 data[50];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (key), .val = (embed_u8)(0xaa), .bytes = (EMBED_SIZEOF(key)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (data), .val = (embed_u8)(0xdd), .bytes = (EMBED_SIZEOF(data)));
    Ntlm.mic(ntlm_work, key, data, 20, data, 20, data, 10, out);
    static const embed_u8 WANT3[16] = {0x56, 0xbe, 0x34, 0x52, 0x1d, 0x14, 0x4c, 0x88,
                                       0xdb, 0xb8, 0xc7, 0x33, 0xf0, 0xe8, 0xb3, 0xf6};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT3, out, EMBED_SIZEOF(WANT3));
}

// The session key is the key of the MIC. Thus the same three messages under two keys must not share a digest, and a
// changed AUTHENTICATE_MESSAGE must not keep its old MIC.
void test_mic_binds_the_key_and_every_message(void)
{
    embed_u8 k1[16];
    embed_u8 k2[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (k1), .val = (embed_u8)(0x01), .bytes = (EMBED_SIZEOF(k1)));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (k2), .val = (embed_u8)(0x02), .bytes = (EMBED_SIZEOF(k2)));

    embed_u8 a[16];
    embed_u8 b[16];
    Ntlm.mic(ntlm_work, k1, (const embed_u8 *)"neg", 3, (const embed_u8 *)"chal", 4, (const embed_u8 *)"auth", 4, a);
    Ntlm.mic(ntlm_work, k2, (const embed_u8 *)"neg", 3, (const embed_u8 *)"chal", 4, (const embed_u8 *)"auth", 4, b);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (a), .other = (b), .bytes = (16))) != 0);

    Ntlm.mic(ntlm_work, k1, (const embed_u8 *)"neg", 3, (const embed_u8 *)"chal", 4, (const embed_u8 *)"autH", 4, b);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (a), .other = (b), .bytes = (16))) != 0);

    Ntlm.mic(ntlm_work, k1, (const embed_u8 *)"Neg", 3, (const embed_u8 *)"chal", 4, (const embed_u8 *)"auth", 4, b);
    TEST_ASSERT_TRUE(((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (a), .other = (b), .bytes = (16))) != 0);
}

// The scratch that widens Uppercase(User) + domain to UTF-16LE holds 256 characters. Thus the call refuses a longer
// pair. It does not silently truncate it into a key that the two sides would compute differently.
void test_ntowfv2_refuses_an_oversized_name_pair(void)
{
    embed_u8 nt_hash[16];
    Ntlm.nt_hash(ntlm_work, PASSWORD, nt_hash);

    char long_user[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (long_user), .val = (embed_u8)('a'),
               .bytes = (EMBED_SIZEOF(long_user) - 1));
    long_user[EMBED_SIZEOF(long_user) - 1] = '\0';

    embed_u8 owf[16];
    embed_bool ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, long_user, DOMAIN_NAME, owf);
    TEST_ASSERT_FALSE(ntlm_ok);

    char at_limit[257];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (at_limit), .val = (embed_u8)('a'), .bytes = (256));
    at_limit[256] = '\0';
    ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, at_limit, "", owf);
    TEST_ASSERT_TRUE(ntlm_ok); // exactly 256 chars fits
    ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, at_limit, "x", owf);
    TEST_ASSERT_FALSE(ntlm_ok);
}

// MS-NLMP sec 3.3.1: the hash is over the UNICODE form of the password. RFC 1320 gives the digest, and the octets are
// the ones of UTF-16LE: U+00FC is FC 00, U+20AC is AC 20.
void test_the_password_goes_to_utf16_as_characters(void)
{
    static const embed_u8 UNITS[4] = {0xFCu, 0x00u, 0xACu, 0x20u};
    EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 digest[IDEMIP_MD4_WORK_BYTES];
    embed_u8 nt_hash[16];
    md4.begin(digest);
    md4.take(digest, UNITS, EMBED_SIZEOF(UNITS));
    TEST_ASSERT_TRUE(Ntlm.nt_hash(ntlm_work, "\xC3\xBC\xE2\x82\xAC", nt_hash));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(md4.finish(digest), nt_hash, EMBED_SIZEOF(nt_hash));
    TEST_ASSERT_FALSE(Ntlm.nt_hash(ntlm_work, "\xFC", nt_hash)); // not UTF-8
}

// MS-NLMP sec 3.3.2: the user goes into the key in capital letters. The domain goes in as it is.
void test_a_user_outside_ascii_has_capital_letters(void)
{
    embed_u8 nt_hash[16];
    embed_u8 lower[16];
    embed_u8 upper[16];
    TEST_ASSERT_TRUE(Ntlm.nt_hash(ntlm_work, PASSWORD, nt_hash));
    TEST_ASSERT_TRUE(Ntlm.ntowfv2(ntlm_work, nt_hash, "j\xC3\xBCrgen{", DOMAIN_NAME, lower));
    TEST_ASSERT_TRUE(Ntlm.ntowfv2(ntlm_work, nt_hash, "J\xC3\x9CRGEN{", DOMAIN_NAME, upper));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(upper, lower, EMBED_SIZEOF(upper));
    TEST_ASSERT_TRUE(Ntlm.ntowfv2(ntlm_work, nt_hash, USER, "\xC3\xBC", lower));
    TEST_ASSERT_TRUE(Ntlm.ntowfv2(ntlm_work, nt_hash, USER, "\xC3\x9C", upper));
    TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = lower, .other = upper, .bytes = EMBED_SIZEOF(upper)) !=
                     0);
    TEST_ASSERT_FALSE(Ntlm.ntowfv2(ntlm_work, nt_hash, "\xFC", DOMAIN_NAME, lower));
    TEST_ASSERT_FALSE(Ntlm.ntowfv2(ntlm_work, nt_hash, USER, "\xFC", lower));
}

// MS-NLMP sec 2.2.2.1: AvLen counts the octets of the value, and the value of MsvAvFlags has 32 bits. A server gives
// the list. Thus the call refuses a pair that ends past the list, and a flags pair of another length.
void test_a_malformed_target_info_is_refused(void)
{
    static const embed_u8 PAST_END[6] = {0x02, 0x00, 0x03, 0x00, 0x44, 0x00};
    static const embed_u8 SHORT_FLAGS[10] = {0x06, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00};
    static const embed_u8 CUT_FLAGS[6] = {0x06, 0x00, 0x04, 0x00, 0x01, 0x00};
    static const embed_u8 NO_EOL[6] = {0x02, 0x00, 0x02, 0x00, 0x44, 0x00};
    static const embed_u8 PAIR[8] = {0x06, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00};
    embed_u8 out[32];
    TEST_ASSERT_EQUAL_size_t(0u,
                             Ntlm.set_mic_flag(ntlm_work, PAST_END, EMBED_SIZEOF(PAST_END), out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(
        0u, Ntlm.set_mic_flag(ntlm_work, SHORT_FLAGS, EMBED_SIZEOF(SHORT_FLAGS), out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(0u,
                             Ntlm.set_mic_flag(ntlm_work, CUT_FLAGS, EMBED_SIZEOF(CUT_FLAGS), out, EMBED_SIZEOF(out)));
    // A list with no MsvAvEOL gets the pair at its end
    TEST_ASSERT_EQUAL_size_t(14u, Ntlm.set_mic_flag(ntlm_work, NO_EOL, EMBED_SIZEOF(NO_EOL), out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAIR, out + EMBED_SIZEOF(NO_EOL), EMBED_SIZEOF(PAIR));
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

// Each digest runs in a borrow of the secure pool. With no room for it, there is no key and no response. The proof goes
// to the server, and it must not carry octets that no digest wrote.
void test_a_full_secure_pool_gives_no_response(void)
{
    embed_u8 nt_hash[16] = {0};
    embed_u8 owf[16] = {0};
    embed_u8 mic[16] = {0};
    embed_u8 session_key[16] = {0};
    embed_u8 out[256] = {0};
    void *const hog = protocore_secure_guard()->temporary_buf_alloc(secure_room(), protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(hog);
    const embed_bool hash_made = Ntlm.nt_hash(ntlm_work, PASSWORD, nt_hash);
    const embed_bool owf_made = Ntlm.ntowfv2(ntlm_work, nt_hash, USER, DOMAIN_NAME, owf);
    const embed_word length =
        Ntlm.v2_response(ntlm_work, owf, SERVER_CHALLENGE, CLIENT_CHALLENGE, ZERO_TIME, TARGET_INFO,
                         EMBED_SIZEOF(TARGET_INFO), out, EMBED_SIZEOF(out), session_key);
    Ntlm.mic(ntlm_work, owf, SERVER_CHALLENGE, 8, SERVER_CHALLENGE, 8, SERVER_CHALLENGE, 8, mic);
    protocore_secure_guard()->buf_release(hog, protocore_secure_owner());
    static const embed_u8 ZERO[16] = {0};
    TEST_ASSERT_FALSE(hash_made);
    TEST_ASSERT_FALSE(owf_made);
    TEST_ASSERT_EQUAL_size_t(0u, length);
    TEST_ASSERT_EQUAL_MEMORY(ZERO, nt_hash, EMBED_SIZEOF(ZERO));
    TEST_ASSERT_EQUAL_MEMORY(ZERO, session_key, EMBED_SIZEOF(ZERO));
    TEST_ASSERT_EQUAL_MEMORY(ZERO, mic, EMBED_SIZEOF(ZERO));
    TEST_ASSERT_EQUAL_MEMORY(ZERO, out, EMBED_SIZEOF(ZERO));
}
