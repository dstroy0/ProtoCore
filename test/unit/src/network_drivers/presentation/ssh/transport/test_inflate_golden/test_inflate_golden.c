// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// transport/inflate.c (RFC 1950, RFC 1951, RFC 4253 sec 6.2) against golden vectors from real zlib. The packets
// go through one stream in order. Each packet must give back the plaintext that zlib compressed into it.

#include "network_drivers/presentation/ssh/transport/inflate/inflate.h"
#include <stddef.h>
#include <stdint.h>
#include <unity.h>

#if PROTOCORE_ENABLE_SSH_ZLIB

#include "ssh_inflate_vectors.inc"

static uint8_t inflate_work[16]; // the borrow an entry takes; SshInflater never reads it

static uint8_t s_window[SSH_INFLATE_WINDOW];
static SshInflate s_inflate;
static uint8_t s_plain[1024];

void setUp(void)
{
    SshInflaterV.init_args.z = &s_inflate;
    SshInflaterV.init_args.window = s_window;
    SshInflater.init(inflate_work);
}

void tearDown(void)
{
}

// One packet through the decompressor. The return value is the status of the entry.
static int inflate_packet(size_t packet, size_t *out_len)
{
    SshInflaterV.packet_args.z = &s_inflate;
    SshInflaterV.packet_args.src = vec_comp[packet];
    SshInflaterV.packet_args.src_len = vec_comp_len[packet];
    SshInflaterV.packet_args.dst = s_plain;
    SshInflaterV.packet_args.dst_cap = sizeof(s_plain);
    SshInflaterV.packet_args.out_len = out_len;
    SshInflater.packet(inflate_work);
    return SshInflaterV.n;
}

// Each packet in order, against the window that the packets before it filled. A packet that repeats an earlier
// one resolves its back reference out of that window.
static void test_sec6_2_each_golden_packet_inflates_to_its_plaintext(void)
{
    for (size_t packet = 0u; packet < SSH_INFLATE_NVEC; packet++)
    {
        size_t out_len = 0u;
        TEST_ASSERT_EQUAL_INT(0, inflate_packet(packet, &out_len));
        TEST_ASSERT_EQUAL_size_t(vec_plain_len[packet], out_len);
        if (out_len > 0u)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(vec_plain[packet], s_plain, out_len);
        }
    }
}

// The RFC 1950 header opens the first packet only. A later packet on a fresh stream has no header, and the
// decompressor refuses it.
static void test_sec6_2_a_later_packet_on_a_fresh_stream_is_refused(void)
{
    size_t out_len = 0u;
    TEST_ASSERT_NOT_EQUAL(0, inflate_packet(2u, &out_len));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_sec6_2_each_golden_packet_inflates_to_its_plaintext);
    RUN_TEST(test_sec6_2_a_later_packet_on_a_fresh_stream_is_refused);
    return UNITY_END();
}

#else // PROTOCORE_ENABLE_SSH_ZLIB

void setUp(void)
{
}
void tearDown(void)
{
}

static void test_this_configuration_does_not_build_it(void)
{
    TEST_IGNORE_MESSAGE("PROTOCORE_ENABLE_SSH_ZLIB is off");
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_this_configuration_does_not_build_it);
    return UNITY_END();
}

#endif
