// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// connection/connection.c is the channel multiplexer of RFC 4254 (sec 5.2, 5.3, 6.2, 6.4, 6.5, 6.7, 7.2 and 8).
// These cases test its window arithmetic, the close, the channel requests, the forward opens, and the
// pseudo-terminal that one request allocates.

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len - the bounded length, since the library carries no strlen
#include "config/mmgr_config.h"                  // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/ssh_forward/ssh_forward.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include <stdint.h>
#include <unity.h>
#if PROTOCORE_SSH_PORT_FORWARD
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/presentation/ssh/server/server.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "server/core/proto_handler/proto_handler.h"
#include "test/core_setup/hal/host/host_peer.h"
#endif

static embed_bool pty_req_parse(const uint8_t *p, size_t len, size_t off, SshPtyRequest *req)
{
    SshConnectionV.pty.p = p;
    SshConnectionV.chan.len = len;
    SshConnectionV.pty.off = off;
    SshConnectionV.pty.req = req;
    SshConnection.pty_req_parse(protocore_ssh_connection_span());
    return SshConnectionV.ok;
}

static embed_bool req_strings_present(const uint8_t *p, size_t len, size_t off, uint8_t n)
{
    SshConnectionV.pty.p = p;
    SshConnectionV.chan.len = len;
    SshConnectionV.pty.off = off;
    SshConnectionV.pty.n = n;
    SshConnection.req_strings_present(protocore_ssh_connection_span());
    return SshConnectionV.ok;
}

static embed_bool window_change_parse(const uint8_t *p, size_t len, size_t off, SshPtyRequest *req)
{
    SshConnectionV.pty.p = p;
    SshConnectionV.chan.len = len;
    SshConnectionV.pty.off = off;
    SshConnectionV.pty.req = req;
    SshConnection.window_change_parse(protocore_ssh_connection_span());
    return SshConnectionV.ok;
}

static int channel_handle_close(uint8_t slot, const uint8_t *payload, size_t len, uint8_t *out, size_t *out_len,
                                size_t cap)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.payload = payload;
    SshConnectionV.chan.len = len;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = cap;
    SshConnection.channel_handle_close(protocore_ssh_connection_span());
    if (out_len)
    {
        *out_len = SshConnectionV.chan.out_len;
    }
    return SshConnectionV.i32;
}

static int channel_handle_open(uint8_t slot, const uint8_t *payload, size_t len, uint8_t *out, size_t *out_len,
                               size_t cap)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.payload = payload;
    SshConnectionV.chan.len = len;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = cap;
    SshConnection.channel_handle_open(protocore_ssh_connection_span());
    if (out_len)
    {
        *out_len = SshConnectionV.chan.out_len;
    }
    return SshConnectionV.i32;
}

static int channel_build_eof(uint8_t slot, uint32_t channel, uint8_t *out, size_t *out_len, size_t cap)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = cap;
    SshConnection.channel_build_eof(protocore_ssh_connection_span());
    if (out_len)
    {
        *out_len = SshConnectionV.chan.out_len;
    }
    return SshConnectionV.i32;
}

static int channel_build_close(uint8_t slot, uint32_t channel, uint8_t *out, size_t *out_len, size_t cap)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = cap;
    SshConnection.channel_build_close(protocore_ssh_connection_span());
    if (out_len)
    {
        *out_len = SshConnectionV.chan.out_len;
    }
    return SshConnectionV.i32;
}

// Per-channel flow control, reached through the connection namespace. The window struct stays the
// caller's; only the call moves onto the handle.
static embed_bool flow_recv_take(SshFlow *f, uint32_t n)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.n = n;
    SshConnection.flow_recv_take(protocore_ssh_connection_span());
    return SshConnectionV.ok;
}

static embed_bool flow_replenish_due(SshFlow *f, uint32_t *add)
{
    SshConnectionV.flow.f = f;
    SshConnection.flow_replenish_due(protocore_ssh_connection_span());
    if (add)
    {
        *add = SshConnectionV.flow.add;
    }
    return SshConnectionV.ok;
}

static void flow_local_credit(SshFlow *f, uint32_t add)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.add = add;
    SshConnection.flow_local_credit(protocore_ssh_connection_span());
}

static embed_bool flow_send_allows(SshFlow *f, size_t len)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.chan.len = len;
    SshConnection.flow_send_allows(protocore_ssh_connection_span());
    return SshConnectionV.ok;
}

static uint32_t flow_send_cap(SshFlow *f, uint32_t want)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.want = want;
    SshConnection.flow_send_cap(protocore_ssh_connection_span());
    return SshConnectionV.u32;
}

static void flow_init(SshFlow *f, uint32_t local_window, uint32_t peer_window, uint32_t peer_max_pkt)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.local_window = local_window;
    SshConnectionV.flow.peer_window = peer_window;
    SshConnectionV.flow.peer_max_pkt = peer_max_pkt;
    SshConnection.flow_init(protocore_ssh_connection_span());
}

static void flow_send_take(SshFlow *f, uint32_t n)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.n = n;
    SshConnection.flow_send_take(protocore_ssh_connection_span());
}

static void flow_peer_add(SshFlow *f, uint32_t add)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.add = add;
    SshConnection.flow_peer_add(protocore_ssh_connection_span());
}

// The connection layer, reached through its namespace.
static int chan_alloc(uint8_t slot)
{
    SshConnectionV.chan.slot = slot;
    SshConnection.chan_alloc(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

static void channel_set_data_cb(SshChannelDataCb cb)
{
    SshConnectionV.data_cb = cb;
    SshConnection.set_data_cb(protocore_ssh_connection_span());
}

static int channel_handle_eof(uint8_t slot, const uint8_t *payload, size_t len)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.payload = payload;
    SshConnectionV.chan.len = len;
    SshConnection.channel_handle_eof(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

static embed_bool pty_modes_valid(const uint8_t *modes, uint32_t modes_len, uint32_t *consumed)
{
    SshConnectionV.pty.modes = modes;
    SshConnectionV.pty.modes_len = modes_len;
    SshConnection.pty_modes_valid(protocore_ssh_connection_span());
    if (consumed)
    {
        *consumed = SshConnectionV.pty.consumed;
    }
    return SshConnectionV.ok;
}

// A length-prefixed string, RFC 4251 sec 5: uint32 length, then that many bytes.
static size_t put_str(uint8_t *p, size_t off, const char *s, uint32_t n)
{
    p[off] = (uint8_t)(n >> 24);
    p[off + 1] = (uint8_t)(n >> 16);
    p[off + 2] = (uint8_t)(n >> 8);
    p[off + 3] = (uint8_t)n;
    for (uint32_t k = 0; k < n; k++)
    {
        p[off + 4 + k] = (uint8_t)s[k];
    }
    return off + 4 + n;
}

static void wr_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t rd_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static size_t put_string(uint8_t *p, const char *s)
{
    uint32_t n = (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX);
    wr_u32(p, n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (p + 4), .src = (s), .bytes = (n));
    return 4 + n;
}

static uint32_t open_session(uint32_t peer_id, uint32_t peer_window)
{
    uint8_t pkt[64];
    size_t n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_OPEN;
    n += put_string(pkt + n, "session");
    wr_u32(pkt + n, peer_id);
    wr_u32(pkt + n + 4, peer_window);
    wr_u32(pkt + n + 8, 32768);
    n += 12;

    uint8_t out[64];
    size_t olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_open(0, pkt, n, out, &olen, sizeof(out)));
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, out[0]);
    return rd_u32(out + 5);
}

static size_t put_u32(uint8_t *p, size_t off, uint32_t v)
{
    p[off] = (uint8_t)(v >> 24);
    p[off + 1] = (uint8_t)(v >> 16);
    p[off + 2] = (uint8_t)(v >> 8);
    p[off + 3] = (uint8_t)v;
    return off + 4;
}

static size_t build_pty(uint8_t *p, const char *term, uint32_t term_len, uint32_t w, uint32_t h, uint32_t wpx,
                        uint32_t hpx, const char *modes, uint32_t modes_len)
{
    size_t n = put_str(p, 0, term, term_len);
    n = put_u32(p, n, w);
    n = put_u32(p, n, h);
    n = put_u32(p, n, wpx);
    n = put_u32(p, n, hpx);
    return put_str(p, n, modes, modes_len);
}

void setUp(void)
{

    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    channel_set_data_cb(NULL);
}
void tearDown(void)
{
}

// "The window size specifies how many bytes the other party can send before it must wait for the
// window to be adjusted."
void test_sec5_2_send_is_bounded_by_the_peer_window(void)
{
    SshFlow f;
    flow_init(&f, 1024u, 10u, 32768u);

    TEST_ASSERT_TRUE(flow_send_allows(&f, 10u));
    TEST_ASSERT_FALSE(flow_send_allows(&f, 11u));
}

void test_sec5_2_sending_decrements_the_window(void)
{
    SshFlow f;
    flow_init(&f, 1024u, 100u, 32768u);

    flow_send_take(&f, 40u);
    TEST_ASSERT_EQUAL_UINT32(60u, f.peer_window);

    flow_send_take(&f, 60u);
    TEST_ASSERT_EQUAL_UINT32(0u, f.peer_window);
    TEST_ASSERT_FALSE(flow_send_allows(&f, 1u));
}

void test_sec5_2_send_cap_is_the_smaller_of_window_and_max_packet(void)
{
    SshFlow f;

    // Window is the binding limit.
    flow_init(&f, 1024u, 200u, 32768u);
    TEST_ASSERT_EQUAL_UINT32(200u, flow_send_cap(&f, 4096u));

    // Maximum packet size is the binding limit.
    flow_init(&f, 1024u, 100000u, 512u);
    TEST_ASSERT_EQUAL_UINT32(512u, flow_send_cap(&f, 4096u));

    // The bound this end advertises binds its own sends too.
    flow_init(&f, 1024u, 100000u, 32768u);
    TEST_ASSERT_EQUAL_UINT32(SSH_CHAN_MAX_PACKET, flow_send_cap(&f, 4096u));

    // None binds: the caller gets what it asked for.
    flow_init(&f, 1024u, 100000u, 32768u);
    TEST_ASSERT_EQUAL_UINT32(1024u, flow_send_cap(&f, 1024u));
}

void test_sec5_2_window_adjust_increments_the_peer_window(void)
{
    SshFlow f;
    flow_init(&f, 1024u, 0u, 32768u);
    TEST_ASSERT_FALSE(flow_send_allows(&f, 1u));

    flow_peer_add(&f, 4096u);
    TEST_ASSERT_EQUAL_UINT32(4096u, f.peer_window);
    TEST_ASSERT_TRUE(flow_send_allows(&f, 4096u));
}

void test_sec5_2_window_of_2_pow_32_minus_1_is_handled(void)
{
    SshFlow f;
    flow_init(&f, 1024u, 0xFFFFFFFFu, 32768u);

    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, f.peer_window);
    TEST_ASSERT_TRUE(flow_send_allows(&f, 32768u));
    TEST_ASSERT_EQUAL_UINT32(SSH_CHAN_MAX_PACKET, flow_send_cap(&f, 0xFFFFFFFFu));

    // A send against it decrements the window exactly, with no borrow off the top of the field.
    flow_send_take(&f, 32768u);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu - 32768u, f.peer_window);
}

void test_sec5_2_max_packet_binds_even_with_a_wide_window(void)
{
    SshFlow f;
    flow_init(&f, 1024u, 0xFFFFFFFFu, 32768u);

    TEST_ASSERT_TRUE(flow_send_allows(&f, 32768u));
    TEST_ASSERT_FALSE(flow_send_allows(&f, 32769u));
}

void test_sec5_2_window_must_not_be_increased_above_2_pow_32_minus_1(void)
{
    SshFlow f;
    flow_init(&f, 1024u, 0xFFFFFF00u, 32768u);

    flow_peer_add(&f, 0x1000u); // would wrap to 0x0FFF if it were a bare addition
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, f.peer_window);
}

void test_sec5_2_recv_take_past_an_empty_window_does_not_wrap(void)
{
    SshFlow f;
    flow_init(&f, 64u, 1024u, 32768u);

    TEST_ASSERT_TRUE(flow_recv_take(&f, 64u));
    TEST_ASSERT_EQUAL_UINT32(0u, f.local_window);

    // One byte past the advertised window: refused, and the window stays at zero.
    TEST_ASSERT_FALSE(flow_recv_take(&f, 1u));
    TEST_ASSERT_EQUAL_UINT32(0u, f.local_window);
}

void test_sec5_2_replenish_restores_the_advertised_window(void)
{
    SshFlow f;
    uint32_t add = 0;
    flow_init(&f, 2048u, 1024u, 32768u);

    TEST_ASSERT_TRUE(flow_recv_take(&f, 2048u));
    TEST_ASSERT_TRUE(flow_replenish_due(&f, &add));

    flow_local_credit(&f, add);
    TEST_ASSERT_EQUAL_UINT32(2048u, f.local_window);
}

void test_sec5_2_replenish_not_due_on_a_full_window(void)
{
    SshFlow f;
    uint32_t add = 0xDEADBEEFu;
    flow_init(&f, 2048u, 1024u, 32768u);

    TEST_ASSERT_FALSE(flow_replenish_due(&f, &add));
}

void test_sec6_5_one_string_present(void)
{
    uint8_t p[32];
    size_t n = put_str(p, 0, "whoami", 6);

    TEST_ASSERT_TRUE(req_strings_present(p, n, 0, 1));
}

void test_sec6_4_two_strings_present(void)
{
    uint8_t p[48];
    size_t n = put_str(p, 0, "LANG", 4);
    n = put_str(p, n, "C.UTF-8", 7);

    TEST_ASSERT_TRUE(req_strings_present(p, n, 0, 2));
}

void test_zero_strings_is_satisfied(void)
{
    uint8_t p[4] = {0, 0, 0, 0};

    TEST_ASSERT_TRUE(req_strings_present(p, sizeof(p), 0, 0));
}

void test_second_string_missing_is_refused(void)
{
    uint8_t p[48];
    size_t n = put_str(p, 0, "LANG", 4);

    TEST_ASSERT_FALSE(req_strings_present(p, n, 0, 2));
}

void test_string_body_truncated_is_refused(void)
{
    uint8_t p[16];
    (void)put_str(p, 0, "abcdefgh", 8);

    // Claim 8 bytes of body but hand over only 4 of them.
    TEST_ASSERT_FALSE(req_strings_present(p, 8, 0, 1));
}

void test_string_header_truncated_is_refused(void)
{
    uint8_t p[4] = {0, 0, 0, 4};

    TEST_ASSERT_FALSE(req_strings_present(p, 3, 0, 1));
}

void test_empty_string_is_whole(void)
{
    uint8_t p[8];
    size_t n = put_str(p, 0, "", 0);

    TEST_ASSERT_EQUAL_UINT32(4u, (uint32_t)n);
    TEST_ASSERT_TRUE(req_strings_present(p, n, 0, 1));
}

void test_offset_is_honoured(void)
{
    uint8_t p[48];
    size_t first = put_str(p, 0, "skipme", 6);
    size_t n = put_str(p, first, "second", 6);

    TEST_ASSERT_TRUE(req_strings_present(p, n, first, 1));
    TEST_ASSERT_FALSE(req_strings_present(p, n, first, 2));
}

void test_s5_3_eof_is_byte_plus_recipient_channel()
{
    uint8_t out[16];
    size_t olen = 0;
    TEST_ASSERT_EQUAL_INT(0, protocore_ssh_sig_build_eof(7, out, sizeof(out), &olen));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_EOF, out[0]);
    TEST_ASSERT_EQUAL_UINT32(7, rd_u32(out + 1));
}

void test_s5_3_close_is_byte_plus_recipient_channel()
{
    uint8_t out[16];
    size_t olen = 0;
    TEST_ASSERT_EQUAL_INT(0, protocore_ssh_sig_build_close(7, out, sizeof(out), &olen));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_CLOSE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(7, rd_u32(out + 1));
}

void test_s5_3_builders_refuse_a_short_buffer()
{
    uint8_t out[4];
    size_t olen = 0;
    TEST_ASSERT_LESS_THAN_INT(0, protocore_ssh_sig_build_eof(7, out, sizeof(out), &olen));
    TEST_ASSERT_LESS_THAN_INT(0, protocore_ssh_sig_build_close(7, out, sizeof(out), &olen));
}

void test_s5_3_build_eof_keeps_the_channel_open_and_latches_eof_sent()
{
    uint32_t id = open_session(5, 1000);
    uint8_t out[16];
    size_t olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_build_eof(0, id, out, &olen, sizeof(out)));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_EOF, out[0]);
    TEST_ASSERT_EQUAL_UINT32(5, rd_u32(out + 1));
    TEST_ASSERT_TRUE(ssh_chan[0][id].open);
    TEST_ASSERT_TRUE(ssh_chan[0][id].eof_sent);
}

// "The channel is considered closed for a party when it has both sent and received
// SSH_MSG_CHANNEL_CLOSE, and the party may then reuse the channel number." A sent CLOSE is one half. Thus
// the number stays taken until the peer's CLOSE answers ours.
void test_s5_3_sending_close_alone_does_not_free_the_channel_number()
{
    uint32_t id = open_session(5, 1000);
    uint8_t out[16];
    size_t olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_build_close(0, id, out, &olen, sizeof(out)));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_CLOSE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(5, rd_u32(out + 1));
    TEST_ASSERT_TRUE(ssh_chan[0][id].close_sent);
    TEST_ASSERT_FALSE(ssh_chan[0][id].close_received);
    TEST_ASSERT_TRUE(ssh_chan[0][id].open);
}

// Both halves are in. This party has closed the channel, and it can use the number again.
void test_s5_3_both_closes_free_the_channel_number()
{
    uint32_t id = open_session(5, 1000);
    uint8_t out[16];
    size_t olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_build_close(0, id, out, &olen, sizeof(out)));

    uint8_t pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    wr_u32(pkt + 1, id);
    olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_close(0, pkt, sizeof(pkt), out, &olen, sizeof(out)));
    // "a party MUST send back an SSH_MSG_CHANNEL_CLOSE unless it has already sent this message for
    // the channel" - it already sent one. Thus nothing goes back.
    TEST_ASSERT_EQUAL_size_t(0, olen);
    TEST_ASSERT_FALSE(ssh_chan[0][id].open);
    TEST_ASSERT_EQUAL_INT((int)id, chan_alloc(0));
}

// The mirrored order: the peer closes first. Thus this end MUST send one back, which completes it.
void test_s5_3_inbound_close_is_answered_and_completes_the_close()
{
    uint32_t id = open_session(5, 1000);
    uint8_t pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    wr_u32(pkt + 1, id);
    uint8_t out[16];
    size_t olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_close(0, pkt, sizeof(pkt), out, &olen, sizeof(out)));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_CLOSE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(5, rd_u32(out + 1)); // addressed to the peer's number
    TEST_ASSERT_TRUE(ssh_chan[0][id].close_sent);
    TEST_ASSERT_TRUE(ssh_chan[0][id].close_received);
    TEST_ASSERT_FALSE(ssh_chan[0][id].open);
}

void test_s5_3_inbound_eof_marks_the_peer_done_and_keeps_the_channel_open()
{
    uint32_t id = open_session(5, 1000);
    uint8_t pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    wr_u32(pkt + 1, id);
    TEST_ASSERT_EQUAL_INT(0, channel_handle_eof(0, pkt, sizeof(pkt)));
    TEST_ASSERT_TRUE(ssh_chan[0][id].relay_eof);
    TEST_ASSERT_TRUE(ssh_chan[0][id].open);
    TEST_ASSERT_FALSE(ssh_chan[0][id].eof_sent);
}

// RFC 4254 sec 6.5: on an SFTP subsystem channel, the server of this library is the program. The EOF of the peer ends
// its input, and it has no more to send. Thus it ends the channel: this end sends EOF and CLOSE (sec 5.3), after the
// exit status (sec 6.10). A channel with no service stays open, as the case above shows.
void test_s6_5_peer_eof_ends_an_sftp_subsystem_channel()
{
    uint32_t id = open_session(5, 1000);
    ssh_chan[0][id].service = SSH_CHAN_SERVICE_SFTP;
    uint8_t pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    wr_u32(pkt + 1, id);
    TEST_ASSERT_EQUAL_INT(0, channel_handle_eof(0, pkt, sizeof(pkt)));
    TEST_ASSERT_TRUE(ssh_chan[0][id].relay_eof);
    TEST_ASSERT_TRUE(ssh_chan[0][id].eof_sent);
    TEST_ASSERT_TRUE(ssh_chan[0][id].close_sent);
}

void test_s5_3_inbound_eof_does_not_consume_window_space()
{
    uint32_t id = open_session(5, 1000);
    uint32_t before = ssh_chan[0][id].flow.local_window;
    uint8_t pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    wr_u32(pkt + 1, id);
    TEST_ASSERT_EQUAL_INT(0, channel_handle_eof(0, pkt, sizeof(pkt)));
    TEST_ASSERT_EQUAL_UINT32(before, ssh_chan[0][id].flow.local_window);
}

void test_s5_3_inbound_eof_rejects_a_bad_slot_type_or_length()
{
    uint32_t id = open_session(5, 1000);
    uint8_t pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    wr_u32(pkt + 1, id);

    TEST_ASSERT_LESS_THAN_INT(0, channel_handle_eof(MAX_SSH_CONNS, pkt, sizeof(pkt)));
    TEST_ASSERT_LESS_THAN_INT(0, channel_handle_eof(0, pkt, 4));
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    TEST_ASSERT_LESS_THAN_INT(0, channel_handle_eof(0, pkt, sizeof(pkt)));
}

void test_s5_3_inbound_eof_on_an_unknown_channel_is_rejected()
{
    uint8_t pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    wr_u32(pkt + 1, PROTOCORE_SSH_MAX_CHANNELS + 1);
    TEST_ASSERT_LESS_THAN_INT(0, channel_handle_eof(0, pkt, sizeof(pkt)));
}

void test_s5_3_inbound_close_is_answered_with_close()
{
    uint32_t id = open_session(5, 1000);
    uint8_t pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    wr_u32(pkt + 1, id);
    uint8_t out[16];
    size_t olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_close(0, pkt, sizeof(pkt), out, &olen, sizeof(out)));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_CLOSE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(5, rd_u32(out + 1));
    TEST_ASSERT_FALSE(ssh_chan[0][id].open);
}

// A CLOSE may arrive after we already half-closed; it is still answered with CLOSE.
void test_s5_3_close_after_our_eof_is_still_answered_with_close()
{
    uint32_t id = open_session(5, 1000);
    uint8_t eof_out[16];
    size_t eof_len = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_build_eof(0, id, eof_out, &eof_len, sizeof(eof_out)));
    TEST_ASSERT_TRUE(ssh_chan[0][id].eof_sent);

    uint8_t pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    wr_u32(pkt + 1, id);
    uint8_t out[16];
    size_t olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_close(0, pkt, sizeof(pkt), out, &olen, sizeof(out)));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_CLOSE, out[0]);
    TEST_ASSERT_FALSE(ssh_chan[0][id].open);
}

void test_sec8_empty_stream_is_valid(void)
{
    uint32_t used = 0xFFFFFFFFu;
    TEST_ASSERT_TRUE(pty_modes_valid(NULL, 0, &used));
    TEST_ASSERT_EQUAL_UINT32(0u, used);
}

void test_sec8_tty_op_end_terminates(void)
{
    const uint8_t s[] = {0x00, 0xDE, 0xAD};
    uint32_t used = 0;
    TEST_ASSERT_TRUE(pty_modes_valid(s, sizeof(s), &used));
    TEST_ASSERT_EQUAL_UINT32(1u, used);
}

void test_sec8_one_pair_then_terminator(void)
{
    const uint8_t s[] = {1, 0, 0, 0, 3, 0};
    uint32_t used = 0;
    TEST_ASSERT_TRUE(pty_modes_valid(s, sizeof(s), &used));
    TEST_ASSERT_EQUAL_UINT32(6u, used);
}

void test_sec8_opcode_159_takes_an_argument(void)
{
    const uint8_t s[] = {159, 0, 0, 0, 1, 0};
    TEST_ASSERT_TRUE(pty_modes_valid(s, sizeof(s), NULL));
}

void test_sec8_opcode_160_stops_parsing(void)
{
    const uint8_t s[] = {160, 0xFF, 0xFF};
    uint32_t used = 0;
    TEST_ASSERT_TRUE(pty_modes_valid(s, sizeof(s), &used));
    TEST_ASSERT_EQUAL_UINT32(1u, used); // the undefined opcode, and nothing past it
}

void test_sec8_truncated_argument_is_refused(void)
{
    const uint8_t s[] = {1, 0, 0, 0}; // one byte short of the argument
    TEST_ASSERT_FALSE(pty_modes_valid(s, sizeof(s), NULL));
}

void test_sec8_opcode_with_no_argument_is_refused(void)
{
    const uint8_t s[] = {5};
    TEST_ASSERT_FALSE(pty_modes_valid(s, sizeof(s), NULL));
}

void test_sec8_consecutive_pairs(void)
{
    const uint8_t s[] = {1, 0, 0, 0, 3, 2, 0, 0, 0, 28, 3, 0, 0, 0, 127, 0};
    uint32_t used = 0;
    TEST_ASSERT_TRUE(pty_modes_valid(s, sizeof(s), &used));
    TEST_ASSERT_EQUAL_UINT32(16u, used);
}

void test_sec8_missing_terminator_keeps_the_whole_pairs(void)
{
    const uint8_t s[] = {1, 0, 0, 0, 3};
    uint32_t used = 0;
    TEST_ASSERT_TRUE(pty_modes_valid(s, sizeof(s), &used));
    TEST_ASSERT_EQUAL_UINT32(5u, used);
}

void test_sec6_2_every_field_is_read(void)
{
    uint8_t p[64];
    const size_t n = build_pty(p, "xterm", 5, 80, 24, 640, 480, "", 0);

    SshPtyRequest pty;
    TEST_ASSERT_TRUE(pty_req_parse(p, n, 0, &pty));
    TEST_ASSERT_EQUAL_STRING("xterm", pty.term);
    TEST_ASSERT_EQUAL_UINT32(80u, pty.width_chars);
    TEST_ASSERT_EQUAL_UINT32(24u, pty.height_rows);
    TEST_ASSERT_EQUAL_UINT32(640u, pty.width_px);
    TEST_ASSERT_EQUAL_UINT32(480u, pty.height_px);
    TEST_ASSERT_EQUAL_UINT32(0u, pty.modes_len);
}

void test_sec6_2_zero_dimensions_are_still_well_formed(void)
{
    uint8_t p[64];
    const size_t n = build_pty(p, "vt100", 5, 0, 0, 0, 0, "", 0);

    SshPtyRequest pty;
    TEST_ASSERT_TRUE(pty_req_parse(p, n, 0, &pty));
    TEST_ASSERT_EQUAL_UINT32(0u, pty.width_chars);
    TEST_ASSERT_EQUAL_UINT32(0u, pty.height_rows);
}

void test_sec6_2_both_dimension_pairs_are_carried(void)
{
    uint8_t p[64];
    const size_t n = build_pty(p, "vt100", 5, 132, 43, 0, 0, "", 0);

    SshPtyRequest pty;
    TEST_ASSERT_TRUE(pty_req_parse(p, n, 0, &pty));
    TEST_ASSERT_EQUAL_UINT32(132u, pty.width_chars);
    TEST_ASSERT_EQUAL_UINT32(43u, pty.height_rows);
    TEST_ASSERT_EQUAL_UINT32(0u, pty.width_px);
    TEST_ASSERT_EQUAL_UINT32(0u, pty.height_px);
}

void test_sec6_2_long_term_is_truncated_not_refused(void)
{
    uint8_t p[128];
    const char *term = "xterm-256color-with-a-very-long-name";
    const size_t n = build_pty(p, term, 36, 80, 24, 0, 0, "", 0);

    SshPtyRequest pty;
    TEST_ASSERT_TRUE(pty_req_parse(p, n, 0, &pty));
    TEST_ASSERT_EQUAL_UINT32(
        (uint32_t)(PROTOCORE_SSH_PTY_TERM_MAX - 1u),
        (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = pty.term, .cap = sizeof(pty.term)));
    TEST_ASSERT_EQUAL_UINT32(80u, pty.width_chars); // the fields after it still line up
}

void test_sec6_2_missing_term_is_refused(void)
{
    uint8_t p[8] = {0, 0, 0, 0};
    SshPtyRequest pty;
    TEST_ASSERT_FALSE(pty_req_parse(p, 2, 0, &pty));
}

void test_sec6_2_truncated_dimensions_are_refused(void)
{
    uint8_t p[64];
    size_t n = put_str(p, 0, "vt100", 5);
    n = put_u32(p, n, 80);
    n = put_u32(p, n, 24);
    n = put_u32(p, n, 640); // three of the four

    SshPtyRequest pty;
    TEST_ASSERT_FALSE(pty_req_parse(p, n, 0, &pty));
}

void test_sec6_2_missing_modes_string_is_refused(void)
{
    uint8_t p[64];
    size_t n = put_str(p, 0, "vt100", 5);
    n = put_u32(p, n, 80);
    n = put_u32(p, n, 24);
    n = put_u32(p, n, 640);
    n = put_u32(p, n, 480);

    SshPtyRequest pty;
    TEST_ASSERT_FALSE(pty_req_parse(p, n, 0, &pty));
}

void test_sec6_2_modes_stream_is_validated(void)
{
    uint8_t p[64];
    SshPtyRequest pty;

    const size_t ok = build_pty(p, "vt100", 5, 80, 24, 0, 0, "\x01\x00\x00\x00\x03\x00", 6);
    TEST_ASSERT_TRUE(pty_req_parse(p, ok, 0, &pty));
    TEST_ASSERT_EQUAL_UINT32(6u, pty.modes_len);

    const size_t bad = build_pty(p, "vt100", 5, 80, 24, 0, 0, "\x01\x00\x00", 3); // argument cut short
    TEST_ASSERT_FALSE(pty_req_parse(p, bad, 0, &pty));
}

void test_sec6_2_offset_is_honoured(void)
{
    uint8_t p[96];
    const size_t skip = put_str(p, 0, "skipme", 6);
    size_t n = put_str(p, skip, "vt100", 5);
    n = put_u32(p, n, 80);
    n = put_u32(p, n, 24);
    n = put_u32(p, n, 0);
    n = put_u32(p, n, 0);
    n = put_str(p, n, "", 0);

    SshPtyRequest pty;
    TEST_ASSERT_TRUE(pty_req_parse(p, n, skip, &pty));
    TEST_ASSERT_EQUAL_STRING("vt100", pty.term);
}

void test_sec6_7_four_dimensions_are_read(void)
{
    uint8_t p[32];
    size_t n = put_u32(p, 0, 100);
    n = put_u32(p, n, 40);
    n = put_u32(p, n, 800);
    n = put_u32(p, n, 600);

    SshPtyRequest dim;
    TEST_ASSERT_TRUE(window_change_parse(p, n, 0, &dim));
    TEST_ASSERT_EQUAL_UINT32(100u, dim.width_chars);
    TEST_ASSERT_EQUAL_UINT32(40u, dim.height_rows);
    TEST_ASSERT_EQUAL_UINT32(800u, dim.width_px);
    TEST_ASSERT_EQUAL_UINT32(600u, dim.height_px);
}

void test_sec6_7_truncated_is_refused(void)
{
    uint8_t p[32];
    size_t n = put_u32(p, 0, 100);
    n = put_u32(p, n, 40);
    n = put_u32(p, n, 800); // three of the four

    SshPtyRequest dim;
    TEST_ASSERT_FALSE(window_change_parse(p, n, 0, &dim));
}

// RFC 4254 sec 7.2: a direct-tcpip open carries the host to connect to, its port, and the origin of the request.
// The reply to it is the first octet of out.
static uint8_t open_direct_tcpip(const char *host, uint16_t port)
{
    uint8_t pkt[128];
    size_t n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_OPEN;
    n += put_string(pkt + n, "direct-tcpip");
    wr_u32(pkt + n, 7u); // the channel of the sender
    wr_u32(pkt + n + 4, 65536u);
    wr_u32(pkt + n + 8, 32768u);
    n += 12;
    n += put_string(pkt + n, host);
    wr_u32(pkt + n, port);
    n += 4;
    n += put_string(pkt + n, "192.0.2.1");
    wr_u32(pkt + n, 50000u);
    n += 4;

    uint8_t out[64];
    size_t olen = 0;
    (void)channel_handle_open(0, pkt, n, out, &olen, sizeof(out));
    return out[0];
}

#if PROTOCORE_SSH_PORT_FORWARD
static embed_bool deny_all(const char *host, uint16_t port)
{
    (void)host;
    (void)port;
    return EMBED_FALSE;
}
#endif

// The forward module installs the open. Thus a destination given as an address connects, and the channel opens.
void test_sec7_2_a_direct_tcpip_open_to_an_address_is_confirmed(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    SshForward.begin(NULL);
    TEST_ASSERT_TRUE(SshForwardV.ok);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8080));
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// The policy decides before the dial. A denied target fails the open, and no connection goes out.
void test_sec7_2_a_direct_tcpip_open_that_the_policy_denies_fails(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    SshForward.begin(NULL);
    SshConnectionV.forward_policy_cb = deny_all;
    SshConnection.set_forward_policy_cb(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, open_direct_tcpip("10.0.0.5", 8080));
    SshConnectionV.forward_policy_cb = NULL;
    SshConnection.set_forward_policy_cb(protocore_ssh_connection_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// What the forwarded-tcpip hook saw at its last call, and what it answers.
static char forwarded_addr[32];
static size_t forwarded_addr_len;
static uint16_t forwarded_port;
static int forwarded_answer;

static int forwarded_open_hook(uint8_t slot, uint32_t channel, const char *addr, size_t addr_len, uint16_t port)
{
    (void)slot;
    (void)channel;
    forwarded_addr_len = addr_len;
    if (addr_len < sizeof(forwarded_addr))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = forwarded_addr, .src = addr, .bytes = addr_len);
    }
    forwarded_port = port;
    return forwarded_answer;
}

static void forwarded_hook_install(SshForwardOpenCb hook)
{
    SshConnectionV.forwarded_open_cb = hook;
    SshConnection.set_forwarded_open_cb(protocore_ssh_connection_span());
}

// RFC 4254 sec 7.2 gives the fields of the open. The first are byte SSH_MSG_CHANNEL_OPEN, string "forwarded-tcpip",
// uint32 sender channel, uint32 initial window size and uint32 maximum packet size. Then come the address and the
// port that the peer connected to, and the address and the port of the originator. The reply is in @p out.
static void open_forwarded_tcpip(const char *addr, uint16_t port, uint8_t *out, size_t cap)
{
    uint8_t pkt[128];
    size_t n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_OPEN;
    n += put_string(pkt + n, "forwarded-tcpip");
    wr_u32(pkt + n, 11u);
    wr_u32(pkt + n + 4, 65536u);
    wr_u32(pkt + n + 8, 32768u);
    n += 12;
    n += put_string(pkt + n, addr);
    wr_u32(pkt + n, port);
    n += 4;
    n += put_string(pkt + n, "127.0.0.1");
    wr_u32(pkt + n, 45676u);
    n += 4;
    size_t olen = 0;
    (void)channel_handle_open(0, pkt, n, out, &olen, cap);
}
#endif

// RFC 4254 sec 7.2: the end that asked for the remote forward gets the open. With no hook installed it has nowhere to
// put the channel, and refuses it as administratively prohibited (sec 5.1, reason 1).
void test_sec7_2_a_forwarded_tcpip_open_with_no_hook_is_prohibited(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    ssh_pkt_init(0);
    ssh_pkt_set_client(0);
    forwarded_hook_install(NULL);
    uint8_t out[64] = {0};
    open_forwarded_tcpip("localhost", 8022u, out, sizeof(out));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(11u, rd_u32(out + 1));
    TEST_ASSERT_EQUAL_UINT32(1u, rd_u32(out + 5));
    ssh_pkt_init(0);
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// The hook gets the address and the port that the peer connected to. A hook that binds the channel confirms it, with
// the window and the packet size of sec 5.1.
void test_sec7_2_a_forwarded_tcpip_open_reaches_the_hook_and_is_confirmed(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    ssh_pkt_init(0);
    ssh_pkt_set_client(0);
    forwarded_answer = 0;
    forwarded_hook_install(forwarded_open_hook);
    uint8_t out[64] = {0};
    open_forwarded_tcpip("localhost", 8022u, out, sizeof(out));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, out[0]);
    TEST_ASSERT_EQUAL_UINT32(11u, rd_u32(out + 1));
    TEST_ASSERT_EQUAL_size_t(9u, forwarded_addr_len);
    TEST_ASSERT_EQUAL_MEMORY("localhost", forwarded_addr, 9u);
    TEST_ASSERT_EQUAL_UINT16(8022u, forwarded_port);
    forwarded_hook_install(NULL);
    ssh_pkt_init(0);
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// A hook that cannot bind the channel refuses it as a connect failure (sec 5.1, reason 2). An example is a port that
// this end did not ask for.
void test_sec7_2_a_forwarded_tcpip_open_that_the_hook_refuses_fails(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    ssh_pkt_init(0);
    ssh_pkt_set_client(0);
    forwarded_answer = -1;
    forwarded_hook_install(forwarded_open_hook);
    uint8_t out[64] = {0};
    open_forwarded_tcpip("localhost", 9999u, out, sizeof(out));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(2u, rd_u32(out + 5));
    TEST_ASSERT_EQUAL_UINT16(9999u, forwarded_port);
    forwarded_hook_install(NULL);
    ssh_pkt_init(0);
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// The listen end of a remote forward sends forwarded-tcpip opens, and does not take them. Thus a server connection
// refuses one as an unknown channel type (sec 5.1, reason 3), also with a hook installed.
void test_sec7_2_a_server_refuses_a_forwarded_tcpip_open(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    ssh_pkt_init(0);
    forwarded_answer = 0;
    forwarded_hook_install(forwarded_open_hook);
    forwarded_port = 0u;
    uint8_t out[64] = {0};
    open_forwarded_tcpip("localhost", 8022u, out, sizeof(out));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(3u, rd_u32(out + 5));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, forwarded_port, "a server gave a forwarded-tcpip open to the hook");
    forwarded_hook_install(NULL);
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

void test_sec6_7_carries_no_term_or_modes(void)
{
    uint8_t p[32];
    size_t n = put_u32(p, 0, 1);
    n = put_u32(p, n, 2);
    n = put_u32(p, n, 3);
    n = put_u32(p, n, 4);

    SshPtyRequest dim;
    TEST_ASSERT_TRUE(window_change_parse(p, n, 0, &dim));
    TEST_ASSERT_EQUAL_UINT32(0u, dim.modes_len);
    TEST_ASSERT_EQUAL_CHAR('\0', dim.term[0]);
}

// A data callback that calls the module again, as an echo does with channel_send_data. The call writes the reply
// length of the module.
static void echo_through_the_module(uint8_t slot, uint32_t channel, const uint8_t *data, size_t len)
{
    (void)data;
    (void)len;
    uint8_t eof[16];
    (void)channel_build_eof(slot, channel, eof, NULL, sizeof(eof));
}

// RFC 4254 sec 5.2: CHANNEL_DATA draws a reply only where the window needs a refill. A callback that calls the module
// again must not leave a reply length behind. If not, the caller sends that many octets of its reply buffer, and a
// stale CHANNEL_SUCCESS reaches the peer a second time.
void test_sec5_2_data_through_a_reentrant_callback_draws_no_reply(void)
{
    const uint32_t local = open_session(7u, 32768u);
    channel_set_data_cb(echo_through_the_module);
    uint8_t pkt[32];
    size_t n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_DATA;
    wr_u32(pkt + n, local);
    n += 4;
    n += put_string(pkt + n, "echo me");
    uint8_t out[64] = {SSH_MSG_CHANNEL_SUCCESS};
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = n;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = sizeof(out);
    SshConnection.channel_handle_data(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
    TEST_ASSERT_EQUAL_size_t(0u, SshConnectionV.chan.out_len);
}

// RFC 4254 sec 5.1: a channel that this end opened waits for SSH_MSG_CHANNEL_OPEN_CONFIRMATION or
// SSH_MSG_CHANNEL_OPEN_FAILURE. A poll of the forwarded port in that wait leaves the channel its socket. Thus the
// octets of the socket reach the channel after the confirmation. Each env of this suite registers the case, and a build
// with no port forward ignores it.
void test_s5_1_a_poll_while_a_forwarded_channel_is_pending_keeps_its_socket(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    const uint8_t conn_slot = 0u;
    const int ch = chan_alloc(0);
    TEST_ASSERT_TRUE(ch >= 0);
    ssh_chan[0][ch].pending = EMBED_TRUE;
    ssh_chan[0][ch].type = SSH_CHAN_FORWARDED_TCPIP;
    ssh_chan[0][ch].local_id = (uint32_t)ch;

    SshNetworkV.ssh_slot = 0;
    SshNetworkV.stream.channel = (uint32_t)ch;
    SshNetworkV.dial.cid = (int)conn_slot;
    SshNetwork.chan_adopt(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT(0, SshNetworkV.i32);

    ConnPoolV.slot = conn_slot;
    ConnPoolV.st = CONN_ACTIVE;
    ConnPool.set_state(protocore_conn_pool_span());

    SshServer.rfwd_proto_handler(protocore_ssh_server_span());
    const ProtoHandler *const rfwd = SshServerV.handler;
    TEST_ASSERT_NOT_NULL(rfwd);
    rfwd->on_poll(conn_slot);

    SshNetworkV.dial.cid = (int)conn_slot;
    SshNetwork.chan_by_cid(protocore_ssh_network_span());
    TEST_ASSERT_TRUE_MESSAGE(SshNetworkV.ok, "a poll in the wait for the confirmation let go of the socket");
    TEST_ASSERT_EQUAL_UINT32((uint32_t)ch, SshNetworkV.stream.channel);

    ConnPoolV.slot = conn_slot;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// The offset of the @p n octets of @p needle in the first @p len octets of @p hay, or -1.
static long find_bytes(const uint8_t *hay, size_t len, const char *needle, size_t n)
{
    for (size_t at = 0u; at + n <= len; at++)
    {
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = hay + at, .other = needle, .bytes = n) == 0)
        {
            return (long)at;
        }
    }
    return -1;
}
#endif

// RFC 4254 sec 7.1 and sec 7.2: after a tcpip-forward request, a connection to the forwarded port opens a
// forwarded-tcpip channel to the client. The octets of that connection reach the client over the channel, and the
// octets of the client on the channel reach the connection. The SSH stream is plaintext, on the real stack of the host
// link. Thus the channel data shows in what the stack sent.
void test_s7_2_a_remote_forward_carries_octets_both_ways(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    host_peer_begin();
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    SshServer.rfwd_proto_handler(protocore_ssh_server_span());
    Protocols.register_builtins(protocore_session_span());
    SshForward.begin(NULL);

    // The SSH connection: an accepted socket on 2222, bound to SSH entry 0.
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 2222;
    TcpListenerV.bind.proto = PROTO_NONE;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListenerV.bind.idle_ms = 0u;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_connect(2222u));
    ssh_pkt_init(0);
    SshNetworkV.ssh_slot = 0;
    SshNetworkV.handle = 0;
    SshNetworkV.stream.kind = SSH_STREAM_ACCEPTED;
    SshNetwork.claim(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT(0, SshNetworkV.i32);

    // Sec 7.1: byte SSH_MSG_GLOBAL_REQUEST, string "tcpip-forward", boolean want reply, string address, uint32 port.
    uint8_t req[64];
    size_t n = 0;
    req[n++] = SSH_MSG_GLOBAL_REQUEST;
    n += put_string(req + n, "tcpip-forward");
    req[n++] = 1u;
    n += put_string(req + n, "0.0.0.0");
    wr_u32(req + n, 2022u);
    n += 4u;
    uint8_t out[64];
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = req;
    SshConnectionV.chan.len = n;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = sizeof(out);
    SshConnection.global_request_handle(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(SSH_MSG_REQUEST_SUCCESS, out[0], "the tcpip-forward request was refused");

    // A connection to the forwarded port opens a forwarded-tcpip channel, pending until the client confirms it.
    const int fwd = host_peer_connect(2022u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, fwd);
    Session.tick(protocore_session_span());
    host_peer_pump();
    int ch = -1;
    for (int k = 0; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
    {
        if (ssh_chan[0][k].pending && ssh_chan[0][k].type == SSH_CHAN_FORWARDED_TCPIP)
        {
            ch = k;
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(ch >= 0, "the connection to the forwarded port opened no channel");

    // Sec 5.1: byte SSH_MSG_CHANNEL_OPEN_CONFIRMATION, uint32 recipient, uint32 sender, uint32 window, uint32 max
    // packet.
    uint8_t confirm[17];
    confirm[0] = SSH_MSG_CHANNEL_OPEN_CONFIRMATION;
    wr_u32(confirm + 1, (uint32_t)ch);
    wr_u32(confirm + 5, 9u);
    wr_u32(confirm + 9, 32768u);
    wr_u32(confirm + 13, 32768u);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = confirm;
    SshConnectionV.chan.len = sizeof(confirm);
    SshConnection.channel_handle_open_confirm(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);

    // The connection to the forwarded port sends. Its octets reach the client as channel data on the SSH stream.
    static const char from_peer[] = "pc-rfwd-out-42";
    TEST_ASSERT_EQUAL_size_t(sizeof(from_peer) - 1u, host_peer_send(fwd, from_peer, sizeof(from_peer) - 1u));
    host_peer_pump();
    Session.tick(protocore_session_span());
    host_peer_pump();
    size_t sent_len = 0u;
    const uint8_t *sent = protocore_net_host_sent(&sent_len);
    TEST_ASSERT_FALSE_MESSAGE(ssh_chan[0][ch].eof_sent, "the channel sent EOF while its connection was open");
    TEST_ASSERT_TRUE_MESSAGE(find_bytes(sent, sent_len, from_peer, sizeof(from_peer) - 1u) >= 0,
                             "the octets of the forwarded connection never reached the SSH stream");

    // Sec 5.2: byte SSH_MSG_CHANNEL_DATA, uint32 recipient, string data. The octets reach the forwarded connection.
    static const char from_client[] = "pc-rfwd-back-43";
    uint8_t data[64];
    data[0] = SSH_MSG_CHANNEL_DATA;
    wr_u32(data + 1, (uint32_t)ch);
    const size_t dn = 5u + put_string(data + 5, from_client);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = data;
    SshConnectionV.chan.len = dn;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = sizeof(out);
    SshConnection.channel_handle_data(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
    host_peer_pump();
    sent = protocore_net_host_sent(&sent_len);
    TEST_ASSERT_TRUE_MESSAGE(find_bytes(sent, sent_len, from_client, sizeof(from_client) - 1u) >= 0,
                             "the channel data of the client never reached the forwarded connection");
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}
