// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// The key exchange of a station with a Wi-Fi network that has a password (IEEE Std 802.11-2020 sec 12.7).
//
// tools/crypto/gen_rsn_vectors.py is the access point of these cases. It has no code of the library.

#include "network_drivers/datalink/rsn/rsn.h"

#include "rsn_vectors.h"

#include <unity.h>

static EMBED_ALIGN(8) RsnLink s_link;
static embed_u8 s_pmk[PROTOCORE_RSN_PMK_LEN];
static embed_u8 s_frame[512];
static embed_u8 s_other_nonce[PROTOCORE_RSN_NONCE_LEN];

static void copy(embed_u8 *to, const embed_u8 *from, embed_word len)
{
    for (embed_word at = 0u; at < len; at++)
    {
        to[at] = from[at];
    }
}

static embed_bool begin_with(const embed_u8 *element, embed_word len)
{
    const RsnBegin facts = {.pmk = RSN_V_PMK,
                            .station = RSN_V_STATION,
                            .point = RSN_V_POINT,
                            .nonce = RSN_V_STATION_NONCE,
                            .point_element = element,
                            .point_element_len = len};
    return Rsn.begin(&s_link, &facts);
}

#define TAKE(frame_) Rsn.take(&s_link, (frame_), EMBED_SIZEOF(frame_), s_other_nonce)

void setUp(void)
{
    for (embed_word at = 0u; at < PROTOCORE_RSN_NONCE_LEN; at++)
    {
        s_other_nonce[at] = 0x5Au;
    }
    TEST_ASSERT_TRUE(begin_with(RSN_V_POINT_ELEMENT, EMBED_SIZEOF(RSN_V_POINT_ELEMENT)));
}

void tearDown(void)
{
    Rsn.end(&s_link);
}

static void join(void)
{
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_MESSAGE_1));
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.sent(&s_link, EMBED_TRUE));
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_MESSAGE_3));
    TEST_ASSERT_EQUAL_UINT8(RSN_SET_PAIRWISE | RSN_SET_GROUP | RSN_READY, Rsn.sent(&s_link, EMBED_TRUE));
}

// ---------------------------------------------------------------------------
// The keys
// ---------------------------------------------------------------------------

// IEEE Std 802.11-2020 sec J.4.2 publishes these three.
void test_the_published_passwords_give_their_keys(void)
{
    static const embed_u8 first[PROTOCORE_RSN_PMK_LEN] = {
        0xF4, 0x2C, 0x6F, 0xC5, 0x2D, 0xF0, 0xEB, 0xEF, 0x9E, 0xBB, 0x4B, 0x90, 0xB3, 0x8A, 0x5F, 0x90,
        0x2E, 0x83, 0xFE, 0x1B, 0x13, 0x5A, 0x70, 0xE2, 0x3A, 0xED, 0x76, 0x2E, 0x97, 0x10, 0xA1, 0x2E};
    static const embed_u8 second[PROTOCORE_RSN_PMK_LEN] = {
        0x0D, 0xC0, 0xD6, 0xEB, 0x90, 0x55, 0x5E, 0xD6, 0x41, 0x97, 0x56, 0xB9, 0xA1, 0x5E, 0xC3, 0xE3,
        0x20, 0x9B, 0x63, 0xDF, 0x70, 0x7D, 0xD5, 0x08, 0xD1, 0x45, 0x81, 0xF8, 0x98, 0x27, 0x21, 0xAF};
    static const embed_u8 third[PROTOCORE_RSN_PMK_LEN] = {
        0xBE, 0xCB, 0x93, 0x86, 0x6B, 0xB8, 0xC3, 0x83, 0x2C, 0xB7, 0x77, 0xC2, 0xF5, 0x59, 0x80, 0x7C,
        0x8C, 0x59, 0xAF, 0xCB, 0x6E, 0xAE, 0x73, 0x48, 0x85, 0x00, 0x13, 0x00, 0xA9, 0x81, 0xCC, 0x62};

    TEST_ASSERT_TRUE(Rsn.password(&s_link, "password", (const embed_u8 *)"IEEE", 4u, s_pmk));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(first, s_pmk, PROTOCORE_RSN_PMK_LEN);
    TEST_ASSERT_TRUE(Rsn.password(&s_link, "ThisIsAPassword", (const embed_u8 *)"ThisIsASSID", 11u, s_pmk));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(second, s_pmk, PROTOCORE_RSN_PMK_LEN);
    TEST_ASSERT_TRUE(Rsn.password(&s_link, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                  (const embed_u8 *)"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ", 32u, s_pmk));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(third, s_pmk, PROTOCORE_RSN_PMK_LEN);
}

void test_the_password_of_the_access_point_gives_its_key(void)
{
    TEST_ASSERT_TRUE(Rsn.password(&s_link, RSN_V_PASSWORD, RSN_V_NAME, EMBED_SIZEOF(RSN_V_NAME), s_pmk));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_PMK, s_pmk, PROTOCORE_RSN_PMK_LEN);
}

void test_64_hexadecimal_digits_are_the_key(void)
{
    TEST_ASSERT_TRUE(Rsn.password(&s_link, "00112233445566778899aabbccddeeffFFEEDDCCBBAA99887766554433221100",
                                  RSN_V_NAME, EMBED_SIZEOF(RSN_V_NAME), s_pmk));
    TEST_ASSERT_EQUAL_HEX8(0x00, s_pmk[0]);
    TEST_ASSERT_EQUAL_HEX8(0xAA, s_pmk[10]);
    TEST_ASSERT_EQUAL_HEX8(0xFF, s_pmk[16]);
    TEST_ASSERT_EQUAL_HEX8(0x00, s_pmk[31]);
    TEST_ASSERT_FALSE(Rsn.password(&s_link, "00112233445566778899aabbccddeeffFFEEDDCCBBAA9988776655443322110g",
                                   RSN_V_NAME, EMBED_SIZEOF(RSN_V_NAME), s_pmk));
    TEST_ASSERT_FALSE(Rsn.password(&s_link, "/0112233445566778899aabbccddeeffFFEEDDCCBBAA99887766554433221100",
                                   RSN_V_NAME, EMBED_SIZEOF(RSN_V_NAME), s_pmk));
}

// Sec J.4.1: a password has 8 to 63 characters.
void test_a_password_out_of_its_bounds_is_a_refusal(void)
{
    TEST_ASSERT_FALSE(Rsn.password(&s_link, "", RSN_V_NAME, EMBED_SIZEOF(RSN_V_NAME), s_pmk));
    TEST_ASSERT_FALSE(Rsn.password(&s_link, "1234567", RSN_V_NAME, EMBED_SIZEOF(RSN_V_NAME), s_pmk));
    TEST_ASSERT_TRUE(Rsn.password(&s_link, "12345678", RSN_V_NAME, EMBED_SIZEOF(RSN_V_NAME), s_pmk));
    TEST_ASSERT_TRUE(Rsn.password(&s_link, "123456789012345678901234567890123456789012345678901234567890123",
                                  RSN_V_NAME, EMBED_SIZEOF(RSN_V_NAME), s_pmk));
    TEST_ASSERT_FALSE(Rsn.password(&s_link, "12345678901234567890123456789012345678901234567890123456789012345",
                                   RSN_V_NAME, EMBED_SIZEOF(RSN_V_NAME), s_pmk));
}

// ---------------------------------------------------------------------------
// The RSN element (sec 9.4.2.24)
// ---------------------------------------------------------------------------

void test_the_element_of_the_station(void)
{
    embed_u8 element[PROTOCORE_RSN_ELEMENT_LEN];

    Rsn.element(element);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_STATION_ELEMENT, element, PROTOCORE_RSN_ELEMENT_LEN);
}

void test_the_offer_of_an_access_point(void)
{
    RsnOffer offer;

    TEST_ASSERT_TRUE(Rsn.offer(RSN_V_POINT_ELEMENT, EMBED_SIZEOF(RSN_V_POINT_ELEMENT), &offer));
    TEST_ASSERT_TRUE(offer.group_ccmp);
    TEST_ASSERT_TRUE(offer.pairwise_ccmp);
    TEST_ASSERT_TRUE(offer.psk);
    TEST_ASSERT_FALSE(offer.pmf_required);
}

// The elements of a beacon: the network name, the RSN element, and one that ends after the frame.
void test_an_element_in_a_beacon(void)
{
    static const embed_u8 beacon[] = {0, 3, 'a', 'b', 'c', 0x30, 2, 1, 0, 0xDD, 9, 1, 2};

    TEST_ASSERT_EQUAL_PTR(beacon, Rsn.find(beacon, EMBED_SIZEOF(beacon), 0u));
    TEST_ASSERT_EQUAL_PTR(beacon + 5, Rsn.find(beacon, EMBED_SIZEOF(beacon), PROTOCORE_RSN_ELEMENT_ID));
    TEST_ASSERT_NULL(Rsn.find(beacon, EMBED_SIZEOF(beacon), 0xDDu));
    TEST_ASSERT_NULL(Rsn.find(beacon, EMBED_SIZEOF(beacon), 7u));
    TEST_ASSERT_NULL(Rsn.find(beacon, 1u, 0u));
    TEST_ASSERT_NULL(Rsn.find(beacon, 0u, 0u));
}

void test_an_element_with_no_capabilities_is_good(void)
{
    static const embed_u8 element[20] = {0x30, 0x12, 1,    0, 0, 0x0F, 0xAC, 4,    1,    0,
                                         0,    0x0F, 0xAC, 4, 1, 0,    0,    0x0F, 0xAC, 2};

    TEST_ASSERT_TRUE(begin_with(element, EMBED_SIZEOF(element)));
}

void test_an_element_with_a_fault_is_a_refusal(void)
{
    RsnOffer offer;

    copy(s_frame, RSN_V_POINT_ELEMENT, EMBED_SIZEOF(RSN_V_POINT_ELEMENT));
    for (embed_word len = 0u; len < EMBED_SIZEOF(RSN_V_POINT_ELEMENT); len++)
    {
        // The length octet says the full length, and the element is shorter
        TEST_ASSERT_FALSE(Rsn.offer(s_frame, len, &offer));
    }
    for (embed_word len = 2u; len < 24u; len++)
    {
        // The length octet agrees, and a list ends before its count says so
        s_frame[1] = (embed_u8)(len - 2u);
        TEST_ASSERT_FALSE(Rsn.offer(s_frame, len, &offer));
    }
    s_frame[1] = 24u;
    s_frame[2] = 2u; // another version
    TEST_ASSERT_FALSE(Rsn.offer(s_frame, EMBED_SIZEOF(RSN_V_POINT_ELEMENT), &offer));
    s_frame[2] = 1u;
    s_frame[3] = 1u;
    TEST_ASSERT_FALSE(Rsn.offer(s_frame, EMBED_SIZEOF(RSN_V_POINT_ELEMENT), &offer));
    s_frame[3] = 0u;
    s_frame[0] = 0xDDu; // another element
    TEST_ASSERT_FALSE(Rsn.offer(s_frame, EMBED_SIZEOF(RSN_V_POINT_ELEMENT), &offer));
    s_frame[0] = 0x30u;
    s_frame[8] = 0u; // no pairwise cipher
    TEST_ASSERT_FALSE(Rsn.offer(s_frame, EMBED_SIZEOF(RSN_V_POINT_ELEMENT), &offer));
}

void test_a_network_that_the_station_cannot_join_is_a_refusal(void)
{
    copy(s_frame, RSN_V_POINT_ELEMENT, EMBED_SIZEOF(RSN_V_POINT_ELEMENT));
    s_frame[7] = 2u; // the group cipher TKIP
    TEST_ASSERT_FALSE(begin_with(s_frame, EMBED_SIZEOF(RSN_V_POINT_ELEMENT)));
    s_frame[7] = 4u;
    s_frame[13] = 2u; // the pairwise cipher TKIP
    TEST_ASSERT_FALSE(begin_with(s_frame, EMBED_SIZEOF(RSN_V_POINT_ELEMENT)));
    s_frame[13] = 4u;
    s_frame[19] = 8u; // SAE in the place of the pre-shared key
    TEST_ASSERT_FALSE(begin_with(s_frame, EMBED_SIZEOF(RSN_V_POINT_ELEMENT)));
    s_frame[19] = 2u;
    s_frame[24] = 0xCCu; // protected management frames that the network requires
    TEST_ASSERT_FALSE(begin_with(s_frame, EMBED_SIZEOF(RSN_V_POINT_ELEMENT)));
    TEST_ASSERT_FALSE(begin_with(s_frame, PROTOCORE_RSN_ELEMENT_MAX + 1u));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(RSN_NOTHING, TAKE(RSN_V_MESSAGE_1), "a link that did not start took a frame");
}

// ---------------------------------------------------------------------------
// The pairwise exchange (sec 12.7.6)
// ---------------------------------------------------------------------------

void test_the_exchange_gives_the_answers_and_the_keys(void)
{
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_MESSAGE_1));
    TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(RSN_V_MESSAGE_2), s_link.reply_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_MESSAGE_2, s_link.reply, EMBED_SIZEOF(RSN_V_MESSAGE_2));
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.sent(&s_link, EMBED_TRUE));

    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_MESSAGE_3));
    TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(RSN_V_MESSAGE_4), s_link.reply_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_MESSAGE_4, s_link.reply, EMBED_SIZEOF(RSN_V_MESSAGE_4));
    TEST_ASSERT_EQUAL_UINT8(RSN_SET_PAIRWISE | RSN_SET_GROUP | RSN_READY, Rsn.sent(&s_link, EMBED_TRUE));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_KEYS, s_link.pairwise.confirm, PROTOCORE_RSN_KEY_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_KEYS + 16, s_link.pairwise.encrypt, PROTOCORE_RSN_KEY_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_KEYS + 32, s_link.pairwise.frames, PROTOCORE_RSN_KEY_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_GROUP_KEY, s_link.group.key, PROTOCORE_RSN_KEY_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_RECEIVE_COUNT, s_link.group.sequence, PROTOCORE_RSN_SEQUENCE_LEN);
    TEST_ASSERT_EQUAL_UINT8(1u, s_link.group.index);
}

void test_octets_after_the_frame_change_nothing(void)
{
    copy(s_frame, RSN_V_MESSAGE_1, EMBED_SIZEOF(RSN_V_MESSAGE_1));
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, Rsn.take(&s_link, s_frame, EMBED_SIZEOF(RSN_V_MESSAGE_1) + 20u, s_other_nonce));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_MESSAGE_2, s_link.reply, EMBED_SIZEOF(RSN_V_MESSAGE_2));
}

// A repeated message 3 is normal where message 4 did not arrive. It gets its answer, and no key goes in a second time.
void test_a_repeated_message_3_installs_no_key(void)
{
    join();
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_MESSAGE_3_AGAIN));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_MESSAGE_4_AGAIN, s_link.reply, EMBED_SIZEOF(RSN_V_MESSAGE_4_AGAIN));
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.sent(&s_link, EMBED_TRUE));
}

// The radio did not send message 4. Thus the keys go in after the next message 3.
void test_an_answer_that_did_not_go_out_installs_no_key(void)
{
    (void)TAKE(RSN_V_MESSAGE_1);
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_MESSAGE_3));
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.sent(&s_link, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_MESSAGE_3_AGAIN));
    TEST_ASSERT_EQUAL_UINT8(RSN_SET_PAIRWISE | RSN_SET_GROUP | RSN_READY, Rsn.sent(&s_link, EMBED_TRUE));
}

void test_a_frame_that_came_before_gets_no_answer(void)
{
    join();
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, TAKE(RSN_V_MESSAGE_3));
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, TAKE(RSN_V_MESSAGE_1));
}

// Each octet that the integrity code covers. A changed frame gets no answer, and the true frame is good after it.
void test_a_changed_message_3_gets_no_answer(void)
{
    (void)TAKE(RSN_V_MESSAGE_1);
    for (embed_word at = 0u; at < EMBED_SIZEOF(RSN_V_MESSAGE_3); at++)
    {
        copy(s_frame, RSN_V_MESSAGE_3, EMBED_SIZEOF(RSN_V_MESSAGE_3));
        s_frame[at] ^= 0x01u;
        TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.take(&s_link, s_frame, EMBED_SIZEOF(RSN_V_MESSAGE_3), s_other_nonce));
    }
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_MESSAGE_3));
}

void test_a_cut_frame_gets_no_answer(void)
{
    (void)TAKE(RSN_V_MESSAGE_1);
    for (embed_word len = 0u; len < EMBED_SIZEOF(RSN_V_MESSAGE_3); len++)
    {
        TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.take(&s_link, RSN_V_MESSAGE_3, len, s_other_nonce));
    }
}

void test_a_message_3_before_message_1_gets_no_answer(void)
{
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, TAKE(RSN_V_MESSAGE_3));
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, TAKE(RSN_V_GROUP_1));
    (void)TAKE(RSN_V_MESSAGE_1);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(RSN_NOTHING, TAKE(RSN_V_GROUP_1), "a group key came before the pairwise key");
}

// Sec 12.7.6.4: the RSN element of message 3 must be the one of the beacon.
void test_another_element_than_the_beacon_ends_the_link(void)
{
    (void)TAKE(RSN_V_MESSAGE_1);
    TEST_ASSERT_EQUAL_UINT8(RSN_LEAVE, TAKE(RSN_V_WEAKER_ELEMENT));
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.sent(&s_link, EMBED_FALSE));
}

void test_key_data_with_a_fault_ends_the_link(void)
{
    static const struct
    {
        const embed_u8 *frame;
        embed_word len;
        const char *name;
    } cases[] = {
        {RSN_V_TWO_GROUP_KEYS, EMBED_SIZEOF(RSN_V_TWO_GROUP_KEYS), "two group keys"},
        {RSN_V_NO_GROUP_KEY, EMBED_SIZEOF(RSN_V_NO_GROUP_KEY), "no group key"},
        {RSN_V_NO_ELEMENT, EMBED_SIZEOF(RSN_V_NO_ELEMENT), "no element"},
        {RSN_V_ZERO_INDEX, EMBED_SIZEOF(RSN_V_ZERO_INDEX), "the identifier of the pairwise key"},
        {RSN_V_SHORT_GROUP_KEY, EMBED_SIZEOF(RSN_V_SHORT_GROUP_KEY), "a short group key"},
        {RSN_V_ENTRY_PAST_THE_END, EMBED_SIZEOF(RSN_V_ENTRY_PAST_THE_END), "an entry past the end"},
        {RSN_V_WRONG_WRAP, EMBED_SIZEOF(RSN_V_WRONG_WRAP), "another wrap key"},
    };

    for (embed_word index = 0u; index < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); index++)
    {
        setUp();
        (void)TAKE(RSN_V_MESSAGE_1);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(
            RSN_LEAVE, Rsn.take(&s_link, cases[index].frame, cases[index].len, s_other_nonce), cases[index].name);
    }
}

void test_a_message_3_of_another_exchange_gets_no_answer(void)
{
    (void)TAKE(RSN_V_MESSAGE_1);
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, TAKE(RSN_V_OTHER_NONCE));
    setUp();
    (void)TAKE(RSN_V_MESSAGE_1);
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, TAKE(RSN_V_OTHER_LENGTH));
}

// ---------------------------------------------------------------------------
// The group exchange (sec 12.7.7), and a second pairwise exchange
// ---------------------------------------------------------------------------

void test_the_group_exchange_gives_the_next_key_one_time(void)
{
    join();
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_GROUP_1));
    TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(RSN_V_GROUP_2), s_link.reply_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_GROUP_2, s_link.reply, EMBED_SIZEOF(RSN_V_GROUP_2));
    TEST_ASSERT_EQUAL_UINT8(RSN_SET_GROUP, Rsn.sent(&s_link, EMBED_TRUE));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_NEXT_GROUP_KEY, s_link.group.key, PROTOCORE_RSN_KEY_LEN);
    TEST_ASSERT_EQUAL_UINT8(2u, s_link.group.index);

    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_GROUP_1_AGAIN));
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.sent(&s_link, EMBED_TRUE));
}

void test_a_group_key_with_a_fault_ends_the_link(void)
{
    join();
    TEST_ASSERT_EQUAL_UINT8(RSN_LEAVE, TAKE(RSN_V_GROUP_WRONG_WRAP));
}

// A new message 1 has no integrity code. It gets an answer with a new nonce, and the keys of the link stay.
void test_a_new_exchange_on_a_ready_link_changes_no_key_before_its_end(void)
{
    join();
    copy(s_frame, RSN_V_MESSAGE_1, EMBED_SIZEOF(RSN_V_MESSAGE_1));
    s_frame[16] = 9u; // the replay counter
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, Rsn.take(&s_link, s_frame, EMBED_SIZEOF(RSN_V_MESSAGE_1), s_other_nonce));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(s_other_nonce, s_link.reply + 17, PROTOCORE_RSN_NONCE_LEN);
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.sent(&s_link, EMBED_TRUE));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(RSN_V_KEYS + 32, s_link.pairwise.frames, PROTOCORE_RSN_KEY_LEN);
    // The group exchange of the link goes on under the key that the radio has
    TEST_ASSERT_EQUAL_UINT8(RSN_SEND, TAKE(RSN_V_GROUP_1));
    TEST_ASSERT_EQUAL_UINT8(RSN_SET_GROUP, Rsn.sent(&s_link, EMBED_TRUE));
}

void test_another_frame_gets_no_answer(void)
{
    copy(s_frame, RSN_V_MESSAGE_1, EMBED_SIZEOF(RSN_V_MESSAGE_1));
    s_frame[1] = 0u; // an EAP packet
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.take(&s_link, s_frame, EMBED_SIZEOF(RSN_V_MESSAGE_1), s_other_nonce));
    s_frame[1] = 3u;
    s_frame[4] = 254u; // the descriptor of the older protection
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.take(&s_link, s_frame, EMBED_SIZEOF(RSN_V_MESSAGE_1), s_other_nonce));
    s_frame[4] = 2u;
    s_frame[6] = 0x89u; // the integrity code of the older protection
    TEST_ASSERT_EQUAL_UINT8(RSN_NOTHING, Rsn.take(&s_link, s_frame, EMBED_SIZEOF(RSN_V_MESSAGE_1), s_other_nonce));
}

void test_the_end_of_a_link_leaves_no_octet_of_it(void)
{
    const embed_u8 *const octets = (const embed_u8 *)&s_link;

    join();
    Rsn.end(&s_link);
    for (embed_word at = 0u; at < EMBED_SIZEOF(s_link); at++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, octets[at]);
    }
}
