// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// transport/comp.c (RFC 4253 sec 6.2): when each direction's compression starts, and when it starts
// over. "none" and "zlib" are the RFC's two methods; "zlib@openssh.com" is the same codec holding
// off until authentication succeeded. Thus nothing before that point is compressed.

#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/transport/comp/comp.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"

#include <unity.h>

#if PROTOCORE_ENABLE_SSH_ZLIB

void setUp(void)
{
    Comp.reset(protocore_ssh_comp_span(), 0);
}
void tearDown(void)
{
    Comp.reset(protocore_ssh_comp_span(), 0);
}

// The SSH_MSG_NEWKEYS of each end of connection @p slot: one goes out, and one arrives.
static void new_keys(embed_u8 slot)
{
    Comp.newkeys_sent(protocore_ssh_comp_span(), slot);
    Comp.newkeys_received(protocore_ssh_comp_span(), slot);
}

// ---------------------------------------------------------------------------
// sec 6.2  "Initially, compression MUST be "none""
// ---------------------------------------------------------------------------

static void test_sec6_2_neither_direction_starts_compressed(void)
{
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
}

// Negotiating "none" leaves both directions uncompressed however many key exchanges run.
static void test_sec6_2_none_never_activates(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_NONE);
    Comp.set_c2s(protocore_ssh_comp_span(), 0, SSH_COMP_NONE);
    new_keys(0);
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
    Comp.on_auth_success(protocore_ssh_comp_span(), 0);
    comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
}

// ---------------------------------------------------------------------------
// sec 6.2  "zlib"
// ---------------------------------------------------------------------------
// "The compression context is initialized after each key exchange, and is passed from one packet to
// the next" - so the stream opens when the key exchange ends, not when the algorithm is negotiated.

static void test_sec6_2_zlib_starts_at_newkeys_not_at_negotiation(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    Comp.set_c2s(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok); // negotiated, not yet in use
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);

    new_keys(0);
    comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_TRUE(comp_ok);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_TRUE(comp_ok);
}

// The two directions are negotiated separately (sec 7.1 lists compression per direction). Thus one
// may be compressed while the other is not.
static void test_sec7_1_the_two_directions_are_independent(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    Comp.set_c2s(protocore_ssh_comp_span(), 0, SSH_COMP_NONE);
    new_keys(0);
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_TRUE(comp_ok);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
}

// "The compression context is initialized after each key exchange." A re-exchange starts the stream
// over and not carrying the previous window across it.
static void test_sec6_2_each_key_exchange_reinitializes_the_context(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    new_keys(0);

    static const embed_u8 msg[] = "a payload long enough to be worth a back reference, twice over";
    const embed_word len = EMBED_SIZEOF(msg) - 1;
    embed_u8 a[2048], b[2048], c[2048];
    embed_word na = 0, nb = 0, nc = 0;

    int comp_n = Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, a, EMBED_SIZEOF(a), &na);
    TEST_ASSERT_EQUAL_INT(0, comp_n);
    comp_n = Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, b, EMBED_SIZEOF(b), &nb);
    TEST_ASSERT_EQUAL_INT(0, comp_n);
    TEST_ASSERT_LESS_THAN_size_t(na, nb); // the second was matched out of the window

    new_keys(0); // a re-exchange completes
    comp_n = Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, c, EMBED_SIZEOF(c), &nc);
    TEST_ASSERT_EQUAL_INT(0, comp_n);

    // The window went with the old context. Thus this costs what the first one did, not what the
    // second one did.
    TEST_ASSERT_EQUAL_size_t(na, nc);
}

// ---------------------------------------------------------------------------
// zlib@openssh.com  the same codec, held until authentication succeeds
// ---------------------------------------------------------------------------

static void test_delayed_does_not_start_at_newkeys(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB_DELAYED);
    Comp.set_c2s(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB_DELAYED);
    new_keys(0);
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
}

static void test_delayed_starts_at_authentication_success(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB_DELAYED);
    Comp.set_c2s(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB_DELAYED);
    new_keys(0);
    Comp.on_auth_success(protocore_ssh_comp_span(), 0);
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_TRUE(comp_ok);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_TRUE(comp_ok);
}

// Authentication succeeding does not start plain "zlib" over: that one is the key exchange's.
static void test_auth_success_does_not_disturb_plain_zlib(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    new_keys(0);

    static const embed_u8 msg[] = "a payload long enough to be worth a back reference, twice over";
    const embed_word len = EMBED_SIZEOF(msg) - 1;
    embed_u8 a[2048], b[2048];
    embed_word na = 0, nb = 0;
    int comp_n = Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, a, EMBED_SIZEOF(a), &na);
    TEST_ASSERT_EQUAL_INT(0, comp_n);

    Comp.on_auth_success(protocore_ssh_comp_span(), 0);
    comp_n = Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, b, EMBED_SIZEOF(b), &nb);
    TEST_ASSERT_EQUAL_INT(0, comp_n);
    TEST_ASSERT_LESS_THAN_size_t(na, nb); // the window survived. Thus this is still the cheap copy
}

// A second USERAUTH_SUCCESS cannot restart a delayed stream underneath a running connection.
static void test_delayed_start_is_idempotent(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB_DELAYED);
    new_keys(0);
    Comp.on_auth_success(protocore_ssh_comp_span(), 0);

    static const embed_u8 msg[] = "a payload long enough to be worth a back reference, twice over";
    const embed_word len = EMBED_SIZEOF(msg) - 1;
    embed_u8 a[2048], b[2048];
    embed_word na = 0, nb = 0;
    int comp_n = Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, a, EMBED_SIZEOF(a), &na);
    TEST_ASSERT_EQUAL_INT(0, comp_n);

    Comp.on_auth_success(protocore_ssh_comp_span(), 0); // again
    comp_n = Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, b, EMBED_SIZEOF(b), &nb);
    TEST_ASSERT_EQUAL_INT(0, comp_n);
    TEST_ASSERT_LESS_THAN_size_t(na, nb); // the stream continued and not restarting
}

// Sec 7.3: each direction changes at the SSH_MSG_NEWKEYS of that direction. The message that arrives after this end
// sent its own still has no compression.
static void test_sec7_3_each_direction_starts_at_its_own_newkeys(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    Comp.set_c2s(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    Comp.newkeys_sent(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_TRUE(Comp.s2c_active(protocore_ssh_comp_span(), 0));
    TEST_ASSERT_FALSE(Comp.c2s_active(protocore_ssh_comp_span(), 0));
    Comp.newkeys_received(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_TRUE(Comp.c2s_active(protocore_ssh_comp_span(), 0));
}

// Sec 6.2: a key re-exchange starts the delayed stream over too. The third copy of the message then costs what the
// first one did.
static void test_delayed_starts_over_at_a_key_re_exchange(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB_DELAYED);
    new_keys(0);
    Comp.on_auth_success(protocore_ssh_comp_span(), 0);

    static const embed_u8 msg[] = "a payload long enough to be worth a back reference, twice over";
    const embed_word len = EMBED_SIZEOF(msg) - 1;
    embed_u8 out[2048];
    embed_word first = 0, second = 0, third = 0;
    TEST_ASSERT_EQUAL_INT(0, Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, out, EMBED_SIZEOF(out), &first));
    TEST_ASSERT_EQUAL_INT(0, Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, out, EMBED_SIZEOF(out), &second));
    TEST_ASSERT_LESS_THAN_size_t(first, second);
    new_keys(0);
    TEST_ASSERT_EQUAL_INT(0, Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, out, EMBED_SIZEOF(out), &third));
    TEST_ASSERT_EQUAL_size_t(first, third);
}

// A key re-exchange that selects "none" ends the compression of each direction.
static void test_a_key_re_exchange_can_end_the_compression(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    Comp.set_c2s(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    new_keys(0);
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_NONE);
    Comp.set_c2s(protocore_ssh_comp_span(), 0, SSH_COMP_NONE);
    new_keys(0);
    TEST_ASSERT_FALSE(Comp.s2c_active(protocore_ssh_comp_span(), 0));
    TEST_ASSERT_FALSE(Comp.c2s_active(protocore_ssh_comp_span(), 0));
}

// ---------------------------------------------------------------------------
// the payload itself
// ---------------------------------------------------------------------------

// An inactive direction compresses nothing and says so: sec 6.2's "none" is the absence of this
// codec, not a pass through it. Thus the caller asks whether the direction is active and sends the
// payload as it stands when it is not.
static void test_inactive_direction_refuses_rather_than_transforming(void)
{
    static const embed_u8 msg[] = "uncompressed payload";
    const embed_word len = EMBED_SIZEOF(msg) - 1;
    embed_u8 out[256];
    embed_word n = 0;

    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
    int comp_n = Comp.s2c(protocore_ssh_comp_span(), 0, msg, len, out, EMBED_SIZEOF(out), &n);
    TEST_ASSERT_EQUAL_INT(-1, comp_n);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
    embed_u8 *text = EMBED_NULL;
    comp_n = Comp.c2s(protocore_ssh_comp_span(), 0, msg, len, &text, &n);
    TEST_ASSERT_EQUAL_INT(-1, comp_n);
}

// A compressed payload is not the payload, which is the only observable difference that matters.
static void test_active_direction_transforms_the_payload(void)
{
    embed_u8 src[512];
    for (embed_word k = 0; k < EMBED_SIZEOF(src); k++)
    {
        src[k] = (embed_u8)('A' + (k % 4u));
    }
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    new_keys(0);

    embed_u8 out[2048];
    embed_word n = 0;
    int comp_n = Comp.s2c(protocore_ssh_comp_span(), 0, src, EMBED_SIZEOF(src), out, EMBED_SIZEOF(out), &n);
    TEST_ASSERT_EQUAL_INT(0, comp_n);
    TEST_ASSERT_LESS_THAN_size_t(EMBED_SIZEOF(src), n);
}

// ---------------------------------------------------------------------------
// reset, and the pool's edge
// ---------------------------------------------------------------------------

// A slot handed back to the pool carries no algorithm and no stream into the next connection.
static void test_reset_clears_both_directions(void)
{
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    Comp.set_c2s(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    new_keys(0);
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_TRUE(comp_ok);

    Comp.reset(protocore_ssh_comp_span(), 0);
    comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);

    new_keys(0); // no algorithm negotiated on the new connection yet
    comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_FALSE(comp_ok);
}

// The state is per slot. Thus one connection's compression is not another's.
static void test_state_is_per_slot(void)
{
    if (MAX_SSH_CONNS < 2)
    {
        TEST_IGNORE_MESSAGE("needs a second slot");
        return;
    }
    Comp.reset(protocore_ssh_comp_span(), 1);
    Comp.set_s2c(protocore_ssh_comp_span(), 0, SSH_COMP_ZLIB);
    new_keys(0);
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 0);
    TEST_ASSERT_TRUE(comp_ok);
    comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), 1);
    TEST_ASSERT_FALSE(comp_ok);
}

// A slot past the pool answers inactive and takes no state.
static void test_slot_past_the_pool_is_inert(void)
{
    const embed_u8 bad = MAX_SSH_CONNS;
    Comp.reset(protocore_ssh_comp_span(), bad);
    Comp.set_s2c(protocore_ssh_comp_span(), bad, SSH_COMP_ZLIB);
    Comp.set_c2s(protocore_ssh_comp_span(), bad, SSH_COMP_ZLIB);
    new_keys(bad);
    Comp.on_auth_success(protocore_ssh_comp_span(), bad);
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), bad);
    TEST_ASSERT_FALSE(comp_ok);
    comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), bad);
    TEST_ASSERT_FALSE(comp_ok);
    static const embed_u8 in[4] = {1u, 2u, 3u, 4u};
    embed_u8 out[64];
    embed_u8 *text = EMBED_NULL;
    embed_word len = 0u;
    TEST_ASSERT_EQUAL_INT(-1,
                          Comp.s2c(protocore_ssh_comp_span(), bad, in, EMBED_SIZEOF(in), out, EMBED_SIZEOF(out), &len));
    TEST_ASSERT_EQUAL_INT(-1, Comp.c2s(protocore_ssh_comp_span(), bad, in, EMBED_SIZEOF(in), &text, &len));
}

// A second report of the login does not start a stream of the client over.
static void test_a_second_login_report_keeps_the_stream_of_the_client(void)
{
    Comp.reset(protocore_ssh_comp_span(), 0u);
    Comp.set_c2s(protocore_ssh_comp_span(), 0u, SSH_COMP_ZLIB_DELAYED);
    new_keys(0u);
    Comp.on_auth_success(protocore_ssh_comp_span(), 0u);
    TEST_ASSERT_TRUE(Comp.c2s_active(protocore_ssh_comp_span(), 0u));
    Comp.on_auth_success(protocore_ssh_comp_span(), 0u);
    TEST_ASSERT_TRUE(Comp.c2s_active(protocore_ssh_comp_span(), 0u));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_sec6_2_neither_direction_starts_compressed);
    RUN_TEST(test_sec6_2_none_never_activates);
    RUN_TEST(test_sec6_2_zlib_starts_at_newkeys_not_at_negotiation);
    RUN_TEST(test_sec7_1_the_two_directions_are_independent);
    RUN_TEST(test_sec6_2_each_key_exchange_reinitializes_the_context);
    RUN_TEST(test_delayed_does_not_start_at_newkeys);
    RUN_TEST(test_delayed_starts_at_authentication_success);
    RUN_TEST(test_auth_success_does_not_disturb_plain_zlib);
    RUN_TEST(test_delayed_start_is_idempotent);
    RUN_TEST(test_sec7_3_each_direction_starts_at_its_own_newkeys);
    RUN_TEST(test_delayed_starts_over_at_a_key_re_exchange);
    RUN_TEST(test_a_key_re_exchange_can_end_the_compression);
    RUN_TEST(test_inactive_direction_refuses_rather_than_transforming);
    RUN_TEST(test_active_direction_transforms_the_payload);
    RUN_TEST(test_reset_clears_both_directions);
    RUN_TEST(test_state_is_per_slot);
    RUN_TEST(test_slot_past_the_pool_is_inert);
    RUN_TEST(test_a_second_login_report_keeps_the_stream_of_the_client);
    return UNITY_END();
}

#else // PROTOCORE_ENABLE_SSH_ZLIB

void setUp(void)
{
}
void tearDown(void)
{
}

static void test_compression_is_not_built(void)
{
    TEST_IGNORE_MESSAGE("PROTOCORE_ENABLE_SSH_ZLIB is off");
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_compression_is_not_built);
    return UNITY_END();
}

#endif
