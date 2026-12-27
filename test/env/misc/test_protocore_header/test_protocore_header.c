// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// An application includes protocore.h alone. This suite builds it with features that share a name or a buffer.
// Its environment has the SSH server and the streamed upload, and it has the server and the client of WebSocket.

#include "network_drivers/presentation/ssh/common/common.h"
#include "protocore.h"
#include <unity.h>

void setUp(void)
{
}

void tearDown(void)
{
}

// derived_sizing.h raises RX_BUF_SIZE for the streamed upload. The span of an SSH connection has that buffer in it.
static void test_the_ssh_span_has_the_receive_buffer_of_the_upload(void)
{
    TEST_ASSERT_EQUAL_UINT32(8192u, RX_BUF_SIZE);
    TEST_ASSERT_GREATER_OR_EQUAL_size_t(SSH_SLOT_BORROW, PROTOCORE_SSH_SLOT_BYTES);
    TEST_ASSERT_EQUAL_size_t(RX_BUF_SIZE, SSH_OFF_RX_ASM - SSH_OFF_RX_READ);
}

// RFC 6455 sec 5.1: a frame of the client has a masking key, and a frame of the server has none.
static void test_one_program_has_a_frame_of_the_server_and_of_the_client(void)
{
    static const embed_u8 key[4] = {1u, 2u, 3u, 4u};
    const WsFrameArgs from_server = {.opcode = 1u};
    const WsClientFrameArgs from_client = {.opcode = 2u, .fin = EMBED_TRUE, .masking_key = key};
    TEST_ASSERT_EQUAL_UINT8(1u, from_server.opcode);
    TEST_ASSERT_EQUAL_UINT8(2u, from_client.opcode);
    TEST_ASSERT_EQUAL_PTR(key, from_client.masking_key);
}

static void window_taken(const protocore_tc_window *window, void *context)
{
    *(embed_u32 *)context = window->n_samples;
}

// The span of the capture has two rings of PROTOCORE_TC_MAX_WINDOW_SAMPLES samples each, and this build has the
// default.
static void test_the_trace_capture_takes_its_default_window(void)
{
    TEST_ASSERT_EQUAL_UINT32(4096u, PROTOCORE_TC_MAX_WINDOW_SAMPLES);
    static embed_u16 samples[PROTOCORE_TC_MAX_WINDOW_SAMPLES / 2u];
    static embed_u32 taken;
    static const protocore_tc_config config = {.pretrigger_samples = PROTOCORE_TC_MAX_WINDOW_SAMPLES / 2u,
                                               .posttrigger_samples = PROTOCORE_TC_MAX_WINDOW_SAMPLES / 2u,
                                               .sink = window_taken,
                                               .ctx = &taken};
    embed_u8 *const work = protocore_trace_capture_span();
    TEST_ASSERT_NOT_NULL(work);
    TraceCaptureV.cfg = &config;
    TraceCapture.begin(work);
    TEST_ASSERT_TRUE(TraceCaptureV.ok);
    TraceCaptureV.feed.samples = samples;
    TraceCaptureV.feed.n = PROTOCORE_TC_MAX_WINDOW_SAMPLES / 2u;
    TraceCapture.feed_in(work);
    TraceCapture.trigger(work);
    TraceCapture.feed_in(work);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_TC_MAX_WINDOW_SAMPLES, taken);
    TraceCapture.end(work);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_the_ssh_span_has_the_receive_buffer_of_the_upload);
    RUN_TEST(test_one_program_has_a_frame_of_the_server_and_of_the_client);
    RUN_TEST(test_the_trace_capture_takes_its_default_window);
    return UNITY_END();
}
