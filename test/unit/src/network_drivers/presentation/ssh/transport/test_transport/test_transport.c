// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The cases of transport/transport.c (RFC 4253 sec 4.2, sec 6, sec 6.1, sec 6.4, sec 7.2, sec 11.1, sec 11.4). They
// check the identification string, the binary packet protocol and the keys of a key exchange. They also check the
// messages that each implementation must send.

#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include <unity.h>

static embed_u8 s_wire[SSH_WIRE_CAP];
static embed_u8 s_work[PROTOCORE_SSH_KDF_BORROW];
static embed_u8 s_K[256];
static embed_u8 s_H[32];

// The sec 7.2 values below come from a different implementation of that section, in Python hashlib. It reads the
// text of the section, and not this code. Thus a match shows that the derivation agrees with the RFC.
static const embed_u8 K7_2_A[] = {0x9A, 0x5A, 0x36, 0x79, 0x1B, 0x45, 0x0D, 0x2D, 0xAF, 0xAA, 0x8D,
                                  0xEC, 0x44, 0xEC, 0x58, 0x69, 0xDE, 0x2A, 0x87, 0x9D, 0x29, 0xE7,
                                  0x93, 0x6F, 0xBF, 0xC0, 0xF7, 0xFF, 0xFE, 0xAE, 0x63, 0x88};
static const embed_u8 K7_2_B[] = {0x9D, 0x43, 0x1D, 0x01, 0xC7, 0x4B, 0x3E, 0xD6, 0xB7, 0x3A, 0x8D,
                                  0x9B, 0x27, 0xCF, 0x45, 0x36, 0xF9, 0xDD, 0xE0, 0x18, 0x7F, 0x7F,
                                  0xE2, 0x4A, 0x99, 0xAC, 0x1F, 0x4A, 0xEB, 0x0A, 0x9B, 0xCA};
static const embed_u8 K7_2_C[] = {0x5E, 0x9A, 0x63, 0x26, 0x40, 0xAE, 0xDE, 0xC3, 0xEA, 0x70, 0xFE,
                                  0x33, 0xCA, 0xFF, 0xBC, 0xB8, 0xD0, 0x91, 0xFE, 0x11, 0x9C, 0x08,
                                  0x49, 0x4E, 0xC1, 0xD0, 0xDF, 0xFB, 0xCE, 0x9C, 0xE4, 0xBA};
static const embed_u8 K7_2_D[] = {0x34, 0x94, 0xDA, 0x71, 0x26, 0x75, 0xED, 0x70, 0xA9, 0x12, 0xDC,
                                  0x34, 0x79, 0x36, 0xD6, 0xDB, 0xB2, 0xF7, 0x46, 0x13, 0x6E, 0x7E,
                                  0x8F, 0x3B, 0x9F, 0x30, 0xDB, 0xB6, 0x5E, 0xFC, 0xC5, 0x55};
static const embed_u8 K7_2_E[] = {0x74, 0xD9, 0x91, 0x97, 0x04, 0xDA, 0xE2, 0x03, 0x51, 0x86, 0xC5,
                                  0x10, 0x94, 0x94, 0x77, 0x51, 0x44, 0x64, 0x7E, 0x25, 0x29, 0x25,
                                  0xCB, 0xD2, 0x3B, 0x83, 0x28, 0xF9, 0x62, 0xFD, 0xBF, 0x93};
static const embed_u8 K7_2_F[] = {0xB4, 0x99, 0x31, 0x6F, 0xF4, 0x22, 0xC3, 0x14, 0x33, 0x06, 0xAE,
                                  0x27, 0xA6, 0x70, 0x6D, 0x4B, 0x6D, 0xC3, 0xB2, 0xDD, 0x8A, 0x63,
                                  0x7F, 0x66, 0x00, 0xC7, 0x2B, 0xAC, 0xAC, 0xC6, 0x65, 0xE3};
static const embed_u8 K7_2_C_64[] = {0x5E, 0x9A, 0x63, 0x26, 0x40, 0xAE, 0xDE, 0xC3, 0xEA, 0x70, 0xFE, 0x33, 0xCA,
                                     0xFF, 0xBC, 0xB8, 0xD0, 0x91, 0xFE, 0x11, 0x9C, 0x08, 0x49, 0x4E, 0xC1, 0xD0,
                                     0xDF, 0xFB, 0xCE, 0x9C, 0xE4, 0xBA, 0x70, 0xA0, 0x22, 0x24, 0x4C, 0xAA, 0xA6,
                                     0x87, 0x27, 0xB6, 0x37, 0x87, 0x06, 0xC2, 0x63, 0x4E, 0x21, 0x1F, 0xFC, 0x88,
                                     0x7E, 0xD2, 0x64, 0xA5, 0x86, 0xAC, 0xAB, 0x7D, 0xD7, 0x94, 0xBE, 0x26};
static const embed_u8 K7_2_A_NOPAD[] = {0x24, 0x92, 0xD2, 0x52, 0x1E, 0xD9, 0x15, 0x1B, 0xA0, 0x3E, 0xEC,
                                        0xC7, 0x22, 0xDF, 0x6C, 0x05, 0xDD, 0xAB, 0xD5, 0x5F, 0xE0, 0xE9,
                                        0xCA, 0x5C, 0x66, 0x64, 0x86, 0xBF, 0x1C, 0xD7, 0xDA, 0x43};
static const embed_u8 K7_2_A_REKEY[] = {0x74, 0x13, 0x0F, 0x1E, 0xBF, 0x30, 0xE2, 0xDC, 0x18, 0x21, 0xC8,
                                        0x39, 0x19, 0xB7, 0x42, 0x1F, 0xF5, 0xC8, 0x7A, 0x54, 0x3A, 0x50,
                                        0xB7, 0x76, 0xA3, 0x9E, 0x1C, 0xE0, 0x7B, 0x81, 0xCA, 0x27};

static embed_u32 rd_u32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

// The first key exchange gives session_id == H. Sec 7.2 makes the exchange hash H of the first key exchange the
// session identifier too.
static SshKdfInputs first_exchange(void)
{
    SshKdfInputs in = {.work = s_work,
                       .K_be = s_K,
                       .H = s_H,
                       .session_id = s_H,
                       .h_len = EMBED_SIZEOF(s_H),
                       .sid_len = EMBED_SIZEOF(s_H),
                       .k_is_string = EMBED_FALSE,
                       .is512 = EMBED_FALSE};
    return in;
}

static embed_word frame(const embed_u8 *payload, embed_word len)
{
    SshDir dir = {EMBED_FALSE, 0}; // no cipher, no MAC: "Initially, the MAC algorithm MUST be none"
    embed_word wlen = 0;
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_send(0, payload, len, s_wire, &wlen, EMBED_SIZEOF(s_wire), &dir));
    return wlen;
}

void setUp(void)
{

    ssh_transport_init(0);
    ssh_pkt_init(0);

    for (embed_word i = 0; i < EMBED_SIZEOF(s_K); i++)
    {
        s_K[i] = 0;
    }
    for (embed_word i = 0; i < 32; i++)
    {
        s_K[224 + i] = (embed_u8)(0x80 + i);
        s_H[i] = (embed_u8)((i * 7 + 3) & 0xFF);
    }

    ssh_transport_init(0);
    ssh_pkt_init(0);
}
void tearDown(void)
{
}

void test_sec6_packet_length_excludes_itself_and_the_mac(void)
{
    const embed_u8 payload[] = {SSH_MSG_IGNORE, 1, 2, 3};
    const embed_word wlen = frame(payload, EMBED_SIZEOF(payload));

    const embed_u32 plen = rd_u32(s_wire);
    TEST_ASSERT_EQUAL_size_t((embed_word)plen + 4u, wlen); // no MAC while unencrypted
}

void test_sec6_payload_length_is_packet_minus_padding_minus_one(void)
{
    const embed_u8 payload[] = {SSH_MSG_IGNORE, 9, 9, 9, 9, 9, 9};
    (void)frame(payload, EMBED_SIZEOF(payload));

    const embed_u32 plen = rd_u32(s_wire);
    const embed_u8 pad = s_wire[4];
    TEST_ASSERT_EQUAL_UINT32((embed_u32)EMBED_SIZEOF(payload), plen - pad - 1u);
}

void test_sec6_payload_is_carried_unchanged(void)
{
    const embed_u8 payload[] = {SSH_MSG_IGNORE, 0xAA, 0xBB, 0xCC};
    (void)frame(payload, EMBED_SIZEOF(payload));

    for (embed_word k = 0; k < EMBED_SIZEOF(payload); k++)
    {
        TEST_ASSERT_EQUAL_HEX8(payload[k], s_wire[5 + k]);
    }
}

void test_sec6_payload_offset_matches_the_in_place_form(void)
{
    TEST_ASSERT_EQUAL_size_t(5u, (embed_word)SSH_WIRE_PAYLOAD_OFF); // uint32 length + byte padding_length
}

void test_sec6_at_least_four_bytes_of_padding(void)
{
    // Each payload length across two blocks. Thus the case checks the tightest length, and does not assume it.
    for (embed_word len = 1; len <= 32; len++)
    {
        embed_u8 payload[32];
        for (embed_word k = 0; k < len; k++)
        {
            payload[k] = (embed_u8)k;
        }
        setUp();
        (void)frame(payload, len);
        TEST_ASSERT_GREATER_OR_EQUAL_UINT8(4u, s_wire[4]);
    }
}

void test_sec6_padding_never_exceeds_255(void)
{
    for (embed_word len = 1; len <= 32; len++)
    {
        embed_u8 payload[32];
        for (embed_word k = 0; k < len; k++)
        {
            payload[k] = (embed_u8)k;
        }
        setUp();
        (void)frame(payload, len);
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(255u, (embed_u32)s_wire[4]);
    }
}

void test_sec6_total_is_a_multiple_of_eight_unencrypted(void)
{
    for (embed_word len = 1; len <= 32; len++)
    {
        embed_u8 payload[32];
        for (embed_word k = 0; k < len; k++)
        {
            payload[k] = (embed_u8)k;
        }
        setUp();
        const embed_word wlen = frame(payload, len);
        TEST_ASSERT_EQUAL_size_t(0u, wlen % 8u);
    }
}

void test_sec6_minimum_packet_is_sixteen_bytes(void)
{
    const embed_u8 one[] = {SSH_MSG_IGNORE};
    const embed_word wlen = frame(one, EMBED_SIZEOF(one));
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(16u, (embed_u32)wlen);
}

void test_sec6_block_aligned_payload_still_pads(void)
{
    // 4 + 1 + 3 = 8. Thus a 3-byte payload fills the block with no padding at all.
    const embed_u8 payload[] = {SSH_MSG_IGNORE, 1, 2};
    const embed_word wlen = frame(payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_GREATER_OR_EQUAL_UINT8(4u, s_wire[4]);
    TEST_ASSERT_EQUAL_size_t(0u, wlen % 8u);
    TEST_ASSERT_EQUAL_size_t(16u, wlen);
}

void test_reassembly_holds_the_largest_accepted_packet(void)
{
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32((embed_u32)SSH_PKT_WIRE_MAX, (embed_u32)SSH_RX_ASM_CAP);
}

void test_sec6_1_oversized_payload_is_refused(void)
{
    SshDir dir = {EMBED_FALSE, 0};
    embed_word wlen = 0;
    static embed_u8 big[SSH_WIRE_CAP];
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_send(0, big, EMBED_SIZEOF(big), s_wire, &wlen, EMBED_SIZEOF(s_wire), &dir));
}

void test_sec6_undersized_wire_is_refused(void)
{
    const embed_u8 payload[] = {SSH_MSG_IGNORE, 1, 2, 3};
    SshDir dir = {EMBED_FALSE, 0};
    embed_word wlen = 0;
    embed_u8 small[8]; // a correct packet has 16 octets or more
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_send(0, payload, EMBED_SIZEOF(payload), small, &wlen, EMBED_SIZEOF(small), &dir));
}

void test_sec6_4_send_counter_starts_at_zero(void)
{
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_pkt[0].seq_no_send);
}

void test_sec6_4_send_counter_increments_per_packet(void)
{
    const embed_u8 payload[] = {SSH_MSG_IGNORE, 7};
    (void)frame(payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_EQUAL_UINT32(1u, ssh_pkt[0].seq_no_send);
    (void)frame(payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_EQUAL_UINT32(2u, ssh_pkt[0].seq_no_send);
    (void)frame(payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_EQUAL_UINT32(3u, ssh_pkt[0].seq_no_send);
}

void test_sec6_4_counters_are_per_slot(void)
{
    if (MAX_SSH_CONNS < 2)
    {
        TEST_IGNORE_MESSAGE("needs a second slot");
        return;
    }
    ssh_pkt_init(1);
    const embed_u8 payload[] = {SSH_MSG_IGNORE, 7};
    (void)frame(payload, EMBED_SIZEOF(payload));
    TEST_ASSERT_EQUAL_UINT32(1u, ssh_pkt[0].seq_no_send);
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_pkt[1].seq_no_send);
}

void test_slot_past_the_pool_is_refused(void)
{
    const embed_u8 payload[] = {SSH_MSG_IGNORE};
    SshDir dir = {EMBED_FALSE, 0};
    embed_word wlen = 0;
    TEST_ASSERT_EQUAL_INT(
        -1, ssh_pkt_send(MAX_SSH_CONNS, payload, EMBED_SIZEOF(payload), s_wire, &wlen, EMBED_SIZEOF(s_wire), &dir));
}

void test_sec7_2_initial_iv_client_to_server_is_A(void)
{
    SshKdfInputs in = first_exchange();
    embed_u8 out[32];
    ssh_kdf_derive(&in, 'A', out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K7_2_A, out, EMBED_SIZEOF(out));
}

void test_sec7_2_initial_iv_server_to_client_is_B(void)
{
    SshKdfInputs in = first_exchange();
    embed_u8 out[32];
    ssh_kdf_derive(&in, 'B', out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K7_2_B, out, EMBED_SIZEOF(out));
}

void test_sec7_2_encryption_key_client_to_server_is_C(void)
{
    SshKdfInputs in = first_exchange();
    embed_u8 out[32];
    ssh_kdf_derive(&in, 'C', out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K7_2_C, out, EMBED_SIZEOF(out));
}

void test_sec7_2_encryption_key_server_to_client_is_D(void)
{
    SshKdfInputs in = first_exchange();
    embed_u8 out[32];
    ssh_kdf_derive(&in, 'D', out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K7_2_D, out, EMBED_SIZEOF(out));
}

void test_sec7_2_integrity_key_client_to_server_is_E(void)
{
    SshKdfInputs in = first_exchange();
    embed_u8 out[32];
    ssh_kdf_derive(&in, 'E', out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K7_2_E, out, EMBED_SIZEOF(out));
}

void test_sec7_2_integrity_key_server_to_client_is_F(void)
{
    SshKdfInputs in = first_exchange();
    embed_u8 out[32];
    ssh_kdf_derive(&in, 'F', out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K7_2_F, out, EMBED_SIZEOF(out));
}

void test_sec7_2_the_six_labels_give_six_distinct_keys(void)
{
    SshKdfInputs in = first_exchange();
    embed_u8 keys[6][32];
    const char labels[6] = {'A', 'B', 'C', 'D', 'E', 'F'};
    for (int k = 0; k < 6; k++)
    {
        ssh_kdf_derive(&in, labels[k], keys[k], 32);
    }
    for (int a = 0; a < 6; a++)
    {
        for (int b = a + 1; b < 6; b++)
        {
            embed_bool same = EMBED_TRUE;
            for (int n = 0; n < 32; n++)
            {
                if (keys[a][n] != keys[b][n])
                {
                    same = EMBED_FALSE;
                    break;
                }
            }
            TEST_ASSERT_FALSE(same);
        }
    }
}

void test_sec7_2_extension_chains_k1_into_k2(void)
{
    SshKdfInputs in = first_exchange();
    embed_u8 out[64];
    ssh_kdf_derive(&in, 'C', out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K7_2_C_64, out, EMBED_SIZEOF(out));
}

void test_sec7_2_key_data_is_taken_from_the_beginning(void)
{
    SshKdfInputs in = first_exchange();
    embed_u8 k32[32], k64[64], k16[16];
    ssh_kdf_derive(&in, 'C', k32, EMBED_SIZEOF(k32));
    ssh_kdf_derive(&in, 'C', k64, EMBED_SIZEOF(k64));
    ssh_kdf_derive(&in, 'C', k16, EMBED_SIZEOF(k16));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(k32, k64, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(k16, k32, 16);
}

void test_rfc4251_sec5_mpint_padding_changes_the_key(void)
{
    for (embed_word i = 0; i < EMBED_SIZEOF(s_K); i++)
    {
        s_K[i] = 0;
    }
    for (embed_word i = 0; i < 16; i++)
    {
        s_K[240 + i] = (embed_u8)(0x01 + i);
    }
    SshKdfInputs in = first_exchange();
    embed_u8 out[32];
    ssh_kdf_derive(&in, 'A', out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K7_2_A_NOPAD, out, EMBED_SIZEOF(out));
}

void test_sec7_2_rekey_uses_the_new_h_with_the_first_session_id(void)
{
    embed_u8 h2[32];
    for (embed_word i = 0; i < EMBED_SIZEOF(h2); i++)
    {
        h2[i] = (embed_u8)((i * 11 + 5) & 0xFF);
    }
    SshKdfInputs in = first_exchange();
    in.H = h2;           // the re-exchange's hash
    in.session_id = s_H; // still the first exchange's

    embed_u8 out[32];
    ssh_kdf_derive(&in, 'A', out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(K7_2_A_REKEY, out, EMBED_SIZEOF(out));
}

void test_sec7_2_rekey_keys_differ_from_the_first_exchange(void)
{
    SshKdfInputs first = first_exchange();
    embed_u8 k1[32];
    ssh_kdf_derive(&first, 'C', k1, EMBED_SIZEOF(k1));

    embed_u8 h2[32];
    for (embed_word i = 0; i < EMBED_SIZEOF(h2); i++)
    {
        h2[i] = (embed_u8)((i * 11 + 5) & 0xFF);
    }
    SshKdfInputs second = first_exchange();
    second.H = h2;
    embed_u8 k2[32];
    ssh_kdf_derive(&second, 'C', k2, EMBED_SIZEOF(k2));

    embed_bool same = EMBED_TRUE;
    for (int n = 0; n < 32; n++)
    {
        if (k1[n] != k2[n])
        {
            same = EMBED_FALSE;
            break;
        }
    }
    TEST_ASSERT_FALSE(same);
}

void test_sec7_3_two_key_epochs_exist_per_slot(void)
{
    TEST_ASSERT_EQUAL_size_t(2u, EMBED_SIZEOF(ssh_keys[0]) / EMBED_SIZEOF(ssh_keys[0][0]));
}

void test_out_len_is_clamped_to_the_chain(void)
{
    SshKdfInputs in = first_exchange();
    embed_u8 out[SSH_KDF_MAX + 32];
    for (embed_word i = 0; i < EMBED_SIZEOF(out); i++)
    {
        out[i] = 0xEE;
    }
    ssh_kdf_derive(&in, 'A', out, EMBED_SIZEOF(out));
    for (embed_word i = SSH_KDF_MAX; i < EMBED_SIZEOF(out); i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0xEE, out[i]); // nothing written past the bound
    }
}

void test_sec11_1_field_order(void)
{
    static const char desc[] = "service not available";
    embed_u8 out[64];
    embed_word n = 0;
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_build_disconnect(SSH_DISCONNECT_SERVICE_NOT_AVAILABLE, desc,
                                                      EMBED_SIZEOF(desc) - 1, out, &n, EMBED_SIZEOF(out)));

    TEST_ASSERT_EQUAL(SSH_MSG_DISCONNECT, out[0]);
    TEST_ASSERT_EQUAL_UINT32(7u, rd_u32(out + 1));                                  // RFC 4250 sec 4.2.2
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(EMBED_SIZEOF(desc) - 1), rd_u32(out + 5)); // description length
    TEST_ASSERT_EQUAL_CHAR('s', (char)out[9]);
    TEST_ASSERT_EQUAL_UINT32(0u, rd_u32(out + 9 + EMBED_SIZEOF(desc) - 1)); // language tag: empty string
    TEST_ASSERT_EQUAL_size_t(13u + EMBED_SIZEOF(desc) - 1u, n);
}

void test_sec11_1_empty_description(void)
{
    embed_u8 out[32];
    embed_word n = 0;
    TEST_ASSERT_EQUAL_INT(0,
                          ssh_pkt_build_disconnect(SSH_DISCONNECT_PROTOCOL_ERROR, "", 0, out, &n, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(13u, n);
    TEST_ASSERT_EQUAL_UINT32(0u, rd_u32(out + 5));
    TEST_ASSERT_EQUAL_UINT32(0u, rd_u32(out + 9));
}

void test_sec11_1_undersized_buffer_builds_nothing(void)
{
    static const char desc[] = "too many authentication failures";
    embed_u8 out[16];
    embed_word n = 0xFFu;
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_build_disconnect(SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE, desc,
                                                       EMBED_SIZEOF(desc) - 1, out, &n, EMBED_SIZEOF(out)));
}

void test_rfc4250_reason_codes(void)
{
    TEST_ASSERT_EQUAL_UINT32(2u, (embed_u32)SSH_DISCONNECT_PROTOCOL_ERROR);
    TEST_ASSERT_EQUAL_UINT32(5u, (embed_u32)SSH_DISCONNECT_MAC_ERROR);
    TEST_ASSERT_EQUAL_UINT32(7u, (embed_u32)SSH_DISCONNECT_SERVICE_NOT_AVAILABLE);
    TEST_ASSERT_EQUAL_UINT32(11u, (embed_u32)SSH_DISCONNECT_BY_APPLICATION);
    TEST_ASSERT_EQUAL_UINT32(12u, (embed_u32)SSH_DISCONNECT_TOO_MANY_CONNECTIONS);
    TEST_ASSERT_EQUAL_UINT32(14u, (embed_u32)SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE);
}

void test_sec11_4_field_order(void)
{
    embed_u8 out[SSH_UNIMPLEMENTED_LEN];
    embed_word n = 0;
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_unimplemented(0, out, &n, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(5u, n);
    TEST_ASSERT_EQUAL(SSH_MSG_UNIMPLEMENTED, out[0]);
}

void test_rfc4250_unimplemented_is_message_3(void)
{
    TEST_ASSERT_EQUAL_UINT32(3u, (embed_u32)SSH_MSG_UNIMPLEMENTED);
}

void test_sec11_4_carries_the_rejected_sequence_number(void)
{
    embed_u8 out[SSH_UNIMPLEMENTED_LEN];
    embed_word n = 0;

    ssh_pkt[0].seq_no_recv = 1u; // nothing received yet past the first
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_unimplemented(0, out, &n, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT32(0u, rd_u32(out + 1));

    ssh_pkt[0].seq_no_recv = 42u;
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_unimplemented(0, out, &n, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT32(41u, rd_u32(out + 1));
}

void test_sec6_4_sequence_number_wraps(void)
{
    embed_u8 out[SSH_UNIMPLEMENTED_LEN];
    embed_word n = 0;
    ssh_pkt[0].seq_no_recv = 0u; // the packet before the wrap point is 0xFFFFFFFF
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_unimplemented(0, out, &n, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, rd_u32(out + 1));
}

void test_sec11_4_undersized_buffer_builds_nothing(void)
{
    embed_u8 out[4]; // one short of the five it needs
    embed_word n = 0;
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_unimplemented(0, out, &n, EMBED_SIZEOF(out)));
}

void test_sec11_4_slot_past_the_pool_is_refused(void)
{
    embed_u8 out[SSH_UNIMPLEMENTED_LEN];
    embed_word n = 0;
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_unimplemented(MAX_SSH_CONNS, out, &n, EMBED_SIZEOF(out)));
}

// RFC 4253 sec 11.1: SSH_MSG_DISCONNECT is the message number, the reason code, an empty description and an empty
// language tag. The packet takes one sequence number, and then the connection state goes back to its start.
void test_s11_1_disconnect_carries_the_reason_and_resets_the_state(void)
{
    SshDir dir = {EMBED_FALSE, 0};
    embed_word wlen = 0;
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_disconnect(0, 11u, s_wire, &wlen, EMBED_SIZEOF(s_wire), &dir));
    const embed_u32 packet_len = ((embed_u32)s_wire[0] << 24) | ((embed_u32)s_wire[1] << 16) |
                                 ((embed_u32)s_wire[2] << 8) | (embed_u32)s_wire[3];
    TEST_ASSERT_EQUAL_size_t(4u + packet_len, wlen);
    TEST_ASSERT_EQUAL_UINT32(1u + 13u + s_wire[4], packet_len);
    static const embed_u8 PAYLOAD[13] = {SSH_MSG_DISCONNECT, 0u, 0u, 0u, 11u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, s_wire + SSH_WIRE_PAYLOAD_OFF, EMBED_SIZEOF(PAYLOAD));
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_pkt[0].seq_no_send);
}

// A buffer too small for the packet, a EMBED_NULL buffer and a connection past the pool each give -1. The state of a
// connection in the pool still goes back to its start.
void test_s11_1_disconnect_that_does_not_fit_still_resets_the_state(void)
{
    SshDir dir = {EMBED_FALSE, 0};
    embed_word wlen = 0;
    TEST_ASSERT_EQUAL_INT(0, ssh_pkt_send(0, (const embed_u8 *)"\x02", 1u, s_wire, &wlen, EMBED_SIZEOF(s_wire), &dir));
    TEST_ASSERT_EQUAL_UINT32(1u, ssh_pkt[0].seq_no_send);
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_disconnect(0, 11u, s_wire, &wlen, SSH_WIRE_PAYLOAD_OFF + 12u, &dir));
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_pkt[0].seq_no_send);
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_disconnect(0, 11u, EMBED_NULL, &wlen, EMBED_SIZEOF(s_wire), &dir));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_disconnect(0, 11u, s_wire, &wlen, SSH_WIRE_PAYLOAD_OFF, &dir));
    TEST_ASSERT_EQUAL_INT(-1, ssh_pkt_disconnect(MAX_SSH_CONNS, 11u, s_wire, &wlen, EMBED_SIZEOF(s_wire), &dir));
}

// Give @p len octets of @p text to the identification step of connection 0, and give the result. The count of octets
// that the step took goes in *taken.
static int ident_reads(const char *text, embed_word len, embed_word *taken)
{
    SshTransportV.slot = 0;
    SshTransportV.pkt.data = (const embed_u8 *)text;
    SshTransportV.pkt.len = len;
    SshTransportV.pkt.consumed = 0u;
    SshTransport.recv_ident(protocore_ssh_transport_span());
    *taken = SshTransportV.pkt.consumed;
    return SshTransportV.i32;
}

// Sec 4.2: the identification string ends with CR LF. The step keeps it without the CR LF for the exchange hash, and
// leaves the octets after it for the binary packets.
void test_sec4_2_the_identification_string_ends_at_cr_lf(void)
{
    static const char LINE[] = "SSH-2.0-OpenSSH_9.6\r\nXY";
    embed_word taken = 0u;
    TEST_ASSERT_EQUAL_INT(1, ident_reads(LINE, EMBED_SIZEOF(LINE) - 1u, &taken));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(LINE) - 3u, taken);
    TEST_ASSERT_EQUAL_UINT16(19u, ssh_sess[0].v_c_len);
    TEST_ASSERT_EQUAL_STRING("SSH-2.0-OpenSSH_9.6", ssh_sess[0].v_c);
}

// A string that arrives in two parts waits for its second part. The first read takes each octet, and gives no string.
void test_sec4_2_an_identification_string_in_two_parts_waits(void)
{
    static const char LINE[] = "SSH-2.0-OpenSSH_9.6\r\n";
    embed_word taken = 0u;
    TEST_ASSERT_EQUAL_INT(0, ident_reads(LINE, 10u, &taken));
    TEST_ASSERT_EQUAL_size_t(10u, taken);
    TEST_ASSERT_EQUAL_INT(1, ident_reads(LINE + 10, EMBED_SIZEOF(LINE) - 11u, &taken));
    TEST_ASSERT_EQUAL_STRING("SSH-2.0-OpenSSH_9.6", ssh_sess[0].v_c);
}

// Sec 4.2: "The server MAY send other lines of data before sending the version string", and the client must take
// them. A server takes no such lines from a client. A protocol version of 1.99 is a version of 2.0 (sec 5.1).
void test_sec4_2_only_a_client_takes_lines_before_the_string(void)
{
    static const char LINES[] = "a banner of the server\r\nSSH-1.99-OpenSSH_9.6\r\n";
    embed_word taken = 0u;
    TEST_ASSERT_EQUAL_INT(-1, ident_reads(LINES, EMBED_SIZEOF(LINES) - 1u, &taken));
    setUp();
    ssh_pkt_set_client(0);
    TEST_ASSERT_EQUAL_INT(1, ident_reads(LINES, EMBED_SIZEOF(LINES) - 1u, &taken));
    TEST_ASSERT_EQUAL_STRING("SSH-1.99-OpenSSH_9.6", ssh_sess[0].v_s);
}

// Sec 4.2 and sec 5: a null character, a line past SSH_VERSION_MAX octets, a version that is not 2.0 or 1.99, and a
// connection past the pool each fail.
void test_sec4_2_a_bad_identification_string_fails(void)
{
    static const char WITH_NULL[] = "SSH-2.0-Open\0SSH\r\n";
    static const char OLD[] = "SSH-1.5-OpenSSH\r\n";
    static char s_long[SSH_VERSION_MAX + 8u];
    embed_word taken = 0u;
    TEST_ASSERT_EQUAL_INT(-1, ident_reads(WITH_NULL, EMBED_SIZEOF(WITH_NULL) - 1u, &taken));
    setUp();
    TEST_ASSERT_EQUAL_INT(-1, ident_reads(OLD, EMBED_SIZEOF(OLD) - 1u, &taken));
    setUp();
    for (embed_word k = 0u; k < EMBED_SIZEOF(s_long); k++)
    {
        s_long[k] = 'a';
    }
    TEST_ASSERT_EQUAL_INT(-1, ident_reads(s_long, EMBED_SIZEOF(s_long), &taken));
    SshTransportV.slot = MAX_SSH_CONNS;
    SshTransport.recv_ident(protocore_ssh_transport_span());
    TEST_ASSERT_EQUAL_INT(-1, SshTransportV.i32);
}
