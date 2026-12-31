// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// connection/connection.c is the channel multiplexer of RFC 4254 (sec 5.2, 5.3, 6.2, 6.4, 6.5, 6.7, 7.2 and 8).
// These cases test its window arithmetic, the close, the channel requests, the forward opens, and the
// pseudo-terminal that one request allocates.

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len - the bounded length, since the library carries no strlen
#include "config/mmgr_config.h"                  // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/ssh_forward/ssh_forward.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/ssh.h"                           // the span of a connection
#include "network_drivers/presentation/ssh/transport/transport/transport.h" // ssh_sess: the authed flag of a dispatch
#include "shared/octets/octets.h"
#include <unity.h>
#if PROTOCORE_SSH_PORT_FORWARD
#include "network_drivers/application/dns/dns_resolver/dns_resolver.h" // the name server of a target name
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/presentation/ssh/server/server.h"
#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/client/client.h"
#include "network_drivers/transport/tcp/common/common.h" // conn_pool: the block of an accepted socket
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "server/clock/clock.h"
#include "server/core/proto_handler/proto_handler.h"
#include "server/core/worker/worker.h" // protocore_plain_guard(): the cellblock that a case fills
#include "test/core_setup/hal/host/host_peer.h"

static void stream_claim(void); // The SFTP case is before its body.
#endif

static embed_bool pty_req_parse(const embed_u8 *p, embed_word len, embed_word off, SshPtyRequest *req)
{
    SshConnectionV.pty.p = p;
    SshConnectionV.chan.len = len;
    SshConnectionV.pty.off = off;
    SshConnectionV.pty.req = req;
    SshConnection.pty_req_parse(protocore_ssh_connection_span());
    return SshConnectionV.ok;
}

static embed_bool req_strings_present(const embed_u8 *p, embed_word len, embed_word off, embed_u8 n)
{
    SshConnectionV.pty.p = p;
    SshConnectionV.chan.len = len;
    SshConnectionV.pty.off = off;
    SshConnectionV.pty.n = n;
    SshConnection.req_strings_present(protocore_ssh_connection_span());
    return SshConnectionV.ok;
}

static embed_bool window_change_parse(const embed_u8 *p, embed_word len, embed_word off, SshPtyRequest *req)
{
    SshConnectionV.pty.p = p;
    SshConnectionV.chan.len = len;
    SshConnectionV.pty.off = off;
    SshConnectionV.pty.req = req;
    SshConnection.window_change_parse(protocore_ssh_connection_span());
    return SshConnectionV.ok;
}

static int channel_handle_close(embed_u8 slot, const embed_u8 *payload, embed_word len, embed_u8 *out,
                                embed_word *out_len, embed_word cap)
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

static int channel_handle_open(embed_u8 slot, const embed_u8 *payload, embed_word len, embed_u8 *out,
                               embed_word *out_len, embed_word cap)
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

static int channel_build_eof(embed_u8 slot, embed_u32 channel, embed_u8 *out, embed_word *out_len, embed_word cap)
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

static int channel_build_close(embed_u8 slot, embed_u32 channel, embed_u8 *out, embed_word *out_len, embed_word cap)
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
static embed_bool flow_recv_take(SshFlow *f, embed_u32 n)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.n = n;
    SshConnection.flow_recv_take(protocore_ssh_connection_span());
    return SshConnectionV.ok;
}

static embed_bool flow_replenish_due(SshFlow *f, embed_u32 *add)
{
    SshConnectionV.flow.f = f;
    SshConnection.flow_replenish_due(protocore_ssh_connection_span());
    if (add)
    {
        *add = SshConnectionV.flow.add;
    }
    return SshConnectionV.ok;
}

static void flow_local_credit(SshFlow *f, embed_u32 add)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.add = add;
    SshConnection.flow_local_credit(protocore_ssh_connection_span());
}

static embed_bool flow_send_allows(SshFlow *f, embed_word len)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.len = len;
    SshConnection.flow_send_allows(protocore_ssh_connection_span());
    return SshConnectionV.ok;
}

static embed_u32 flow_send_cap(SshFlow *f, embed_u32 want)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.want = want;
    SshConnection.flow_send_cap(protocore_ssh_connection_span());
    return SshConnectionV.u32;
}

static void flow_init(SshFlow *f, embed_u32 local_window, embed_u32 peer_window, embed_u32 peer_max_pkt)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.local_window = local_window;
    SshConnectionV.flow.peer_window = peer_window;
    SshConnectionV.flow.peer_max_pkt = peer_max_pkt;
    SshConnection.flow_init(protocore_ssh_connection_span());
}

static void flow_send_take(SshFlow *f, embed_u32 n)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.n = n;
    SshConnection.flow_send_take(protocore_ssh_connection_span());
}

static void flow_peer_add(SshFlow *f, embed_u32 add)
{
    SshConnectionV.flow.f = f;
    SshConnectionV.flow.add = add;
    SshConnection.flow_peer_add(protocore_ssh_connection_span());
}

// The connection layer, reached through its namespace.
static int chan_alloc(embed_u8 slot)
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

static int channel_handle_eof(embed_u8 slot, const embed_u8 *payload, embed_word len)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.payload = payload;
    SshConnectionV.chan.len = len;
    SshConnection.channel_handle_eof(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

static embed_bool pty_modes_valid(const embed_u8 *modes, embed_u32 modes_len, embed_u32 *consumed)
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
static embed_word put_str(embed_u8 *p, embed_word off, const char *s, embed_u32 n)
{
    p[off] = (embed_u8)(n >> 24);
    p[off + 1] = (embed_u8)(n >> 16);
    p[off + 2] = (embed_u8)(n >> 8);
    p[off + 3] = (embed_u8)n;
    for (embed_u32 k = 0; k < n; k++)
    {
        p[off + 4 + k] = (embed_u8)s[k];
    }
    return off + 4 + n;
}

static void wr_u32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v >> 24);
    p[1] = (embed_u8)(v >> 16);
    p[2] = (embed_u8)(v >> 8);
    p[3] = (embed_u8)v;
}

static embed_u32 rd_u32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

static embed_word put_string(embed_u8 *p, const char *s)
{
    embed_u32 n = (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX);
    wr_u32(p, n);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (p + 4), .src = (s), .bytes = (n));
    return 4 + n;
}

static embed_u32 open_session(embed_u32 peer_id, embed_u32 peer_window)
{
    embed_u8 pkt[64];
    embed_word n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_OPEN;
    n += put_string(pkt + n, "session");
    wr_u32(pkt + n, peer_id);
    wr_u32(pkt + n + 4, peer_window);
    wr_u32(pkt + n + 8, 32768);
    n += 12;

    embed_u8 out[64];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_open(0, pkt, n, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, out[0]);
    return rd_u32(out + 5);
}

static embed_word put_u32(embed_u8 *p, embed_word off, embed_u32 v)
{
    p[off] = (embed_u8)(v >> 24);
    p[off + 1] = (embed_u8)(v >> 16);
    p[off + 2] = (embed_u8)(v >> 8);
    p[off + 3] = (embed_u8)v;
    return off + 4;
}

static embed_word build_pty(embed_u8 *p, const char *term, embed_u32 term_len, embed_u32 w, embed_u32 h, embed_u32 wpx,
                            embed_u32 hpx, const char *modes, embed_u32 modes_len)
{
    embed_word n = put_str(p, 0, term, term_len);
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
    channel_set_data_cb(EMBED_NULL);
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
    embed_u32 add = 0;
    flow_init(&f, 2048u, 1024u, 32768u);

    TEST_ASSERT_TRUE(flow_recv_take(&f, 2048u));
    TEST_ASSERT_TRUE(flow_replenish_due(&f, &add));

    flow_local_credit(&f, add);
    TEST_ASSERT_EQUAL_UINT32(2048u, f.local_window);
}

void test_sec5_2_replenish_not_due_on_a_full_window(void)
{
    SshFlow f;
    embed_u32 add = 0xDEADBEEFu;
    flow_init(&f, 2048u, 1024u, 32768u);

    TEST_ASSERT_FALSE(flow_replenish_due(&f, &add));
}

void test_sec6_5_one_string_present(void)
{
    embed_u8 p[32];
    embed_word n = put_str(p, 0, "whoami", 6);

    TEST_ASSERT_TRUE(req_strings_present(p, n, 0, 1));
}

void test_sec6_4_two_strings_present(void)
{
    embed_u8 p[48];
    embed_word n = put_str(p, 0, "LANG", 4);
    n = put_str(p, n, "C.UTF-8", 7);

    TEST_ASSERT_TRUE(req_strings_present(p, n, 0, 2));
}

void test_zero_strings_is_satisfied(void)
{
    embed_u8 p[4] = {0, 0, 0, 0};

    TEST_ASSERT_TRUE(req_strings_present(p, EMBED_SIZEOF(p), 0, 0));
}

void test_second_string_missing_is_refused(void)
{
    embed_u8 p[48];
    embed_word n = put_str(p, 0, "LANG", 4);

    TEST_ASSERT_FALSE(req_strings_present(p, n, 0, 2));
}

void test_string_body_truncated_is_refused(void)
{
    embed_u8 p[16];
    (void)put_str(p, 0, "abcdefgh", 8);

    // Claim 8 bytes of body but hand over only 4 of them.
    TEST_ASSERT_FALSE(req_strings_present(p, 8, 0, 1));
}

void test_string_header_truncated_is_refused(void)
{
    embed_u8 p[4] = {0, 0, 0, 4};

    TEST_ASSERT_FALSE(req_strings_present(p, 3, 0, 1));
}

void test_empty_string_is_whole(void)
{
    embed_u8 p[8];
    embed_word n = put_str(p, 0, "", 0);

    TEST_ASSERT_EQUAL_UINT32(4u, (embed_u32)n);
    TEST_ASSERT_TRUE(req_strings_present(p, n, 0, 1));
}

void test_offset_is_honoured(void)
{
    embed_u8 p[48];
    embed_word first = put_str(p, 0, "skipme", 6);
    embed_word n = put_str(p, first, "second", 6);

    TEST_ASSERT_TRUE(req_strings_present(p, n, first, 1));
    TEST_ASSERT_FALSE(req_strings_present(p, n, first, 2));
}

void test_s5_3_eof_is_byte_plus_recipient_channel()
{
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, protocore_ssh_sig_build_eof(7, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_EOF, out[0]);
    TEST_ASSERT_EQUAL_UINT32(7, rd_u32(out + 1));
}

void test_s5_3_close_is_byte_plus_recipient_channel()
{
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, protocore_ssh_sig_build_close(7, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_CLOSE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(7, rd_u32(out + 1));
}

void test_s5_3_builders_refuse_a_short_buffer()
{
    embed_u8 out[4];
    embed_word olen = 0;
    TEST_ASSERT_LESS_THAN_INT(0, protocore_ssh_sig_build_eof(7, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_LESS_THAN_INT(0, protocore_ssh_sig_build_close(7, out, EMBED_SIZEOF(out), &olen));
}

void test_s5_3_build_eof_keeps_the_channel_open_and_latches_eof_sent()
{
    embed_u32 id = open_session(5, 1000);
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_build_eof(0, id, out, &olen, EMBED_SIZEOF(out)));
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
    embed_u32 id = open_session(5, 1000);
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_build_close(0, id, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_CLOSE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(5, rd_u32(out + 1));
    TEST_ASSERT_TRUE(ssh_chan[0][id].close_sent);
    TEST_ASSERT_FALSE(ssh_chan[0][id].close_received);
    TEST_ASSERT_TRUE(ssh_chan[0][id].open);
}

// Both halves are in. This party frees the channel, and it can use the number again.
void test_s5_3_both_closes_free_the_channel_number()
{
    embed_u32 id = open_session(5, 1000);
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_build_close(0, id, out, &olen, EMBED_SIZEOF(out)));

    embed_u8 pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    wr_u32(pkt + 1, id);
    olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_close(0, pkt, EMBED_SIZEOF(pkt), out, &olen, EMBED_SIZEOF(out)));
    // "a party MUST send back an SSH_MSG_CHANNEL_CLOSE unless it has already sent this message for
    // the channel" - it already sent one. Thus nothing goes back.
    TEST_ASSERT_EQUAL_size_t(0, olen);
    TEST_ASSERT_FALSE(ssh_chan[0][id].open);
    TEST_ASSERT_EQUAL_INT((int)id, chan_alloc(0));
}

// The mirrored order: the peer closes first. Thus this end MUST send one back, which completes it.
void test_s5_3_inbound_close_is_answered_and_completes_the_close()
{
    embed_u32 id = open_session(5, 1000);
    embed_u8 pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    wr_u32(pkt + 1, id);
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_close(0, pkt, EMBED_SIZEOF(pkt), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_CLOSE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(5, rd_u32(out + 1)); // addressed to the peer's number
    TEST_ASSERT_TRUE(ssh_chan[0][id].close_sent);
    TEST_ASSERT_TRUE(ssh_chan[0][id].close_received);
    TEST_ASSERT_FALSE(ssh_chan[0][id].open);
}

void test_s5_3_inbound_eof_marks_the_peer_done_and_keeps_the_channel_open()
{
    embed_u32 id = open_session(5, 1000);
    embed_u8 pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    wr_u32(pkt + 1, id);
    TEST_ASSERT_EQUAL_INT(0, channel_handle_eof(0, pkt, EMBED_SIZEOF(pkt)));
    TEST_ASSERT_TRUE(ssh_chan[0][id].relay_eof);
    TEST_ASSERT_TRUE(ssh_chan[0][id].open);
    TEST_ASSERT_FALSE(ssh_chan[0][id].eof_sent);
}

// RFC 4254 sec 6.5: on an SFTP subsystem channel, the server of this library is the program. The EOF of the peer ends
// its input, and it has no more to send. Thus it ends the channel: this end sends EOF and CLOSE (sec 5.3), after the
// exit status (sec 6.10). A channel with no service stays open, as the case above shows.
void test_s6_5_peer_eof_ends_an_sftp_subsystem_channel()
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
#endif
    embed_u32 id = open_session(5, 1000);
    ssh_chan[0][id].service = SSH_CHAN_SERVICE_SFTP;
    embed_u8 pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    wr_u32(pkt + 1, id);
    TEST_ASSERT_EQUAL_INT(0, channel_handle_eof(0, pkt, EMBED_SIZEOF(pkt)));
    TEST_ASSERT_TRUE(ssh_chan[0][id].relay_eof);
#if PROTOCORE_SSH_PORT_FORWARD
    TEST_ASSERT_TRUE(ssh_chan[0][id].eof_sent);
    TEST_ASSERT_TRUE(ssh_chan[0][id].close_sent);
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    // This build has no stream. Thus no message goes out, and none counts as sent.
    TEST_ASSERT_FALSE(ssh_chan[0][id].eof_sent);
    TEST_ASSERT_FALSE(ssh_chan[0][id].close_sent);
#endif
}

void test_s5_3_inbound_eof_does_not_consume_window_space()
{
    embed_u32 id = open_session(5, 1000);
    embed_u32 before = ssh_chan[0][id].flow.local_window;
    embed_u8 pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    wr_u32(pkt + 1, id);
    TEST_ASSERT_EQUAL_INT(0, channel_handle_eof(0, pkt, EMBED_SIZEOF(pkt)));
    TEST_ASSERT_EQUAL_UINT32(before, ssh_chan[0][id].flow.local_window);
}

void test_s5_3_inbound_eof_rejects_a_bad_slot_type_or_length()
{
    embed_u32 id = open_session(5, 1000);
    embed_u8 pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    wr_u32(pkt + 1, id);

    TEST_ASSERT_LESS_THAN_INT(0, channel_handle_eof(MAX_SSH_CONNS, pkt, EMBED_SIZEOF(pkt)));
    TEST_ASSERT_LESS_THAN_INT(0, channel_handle_eof(0, pkt, 4));
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    TEST_ASSERT_LESS_THAN_INT(0, channel_handle_eof(0, pkt, EMBED_SIZEOF(pkt)));
}

void test_s5_3_inbound_eof_on_an_unknown_channel_is_rejected()
{
    embed_u8 pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    wr_u32(pkt + 1, PROTOCORE_SSH_MAX_CHANNELS + 1);
    TEST_ASSERT_LESS_THAN_INT(0, channel_handle_eof(0, pkt, EMBED_SIZEOF(pkt)));
}

void test_s5_3_inbound_close_is_answered_with_close()
{
    embed_u32 id = open_session(5, 1000);
    embed_u8 pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    wr_u32(pkt + 1, id);
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_close(0, pkt, EMBED_SIZEOF(pkt), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_CLOSE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(5, rd_u32(out + 1));
    TEST_ASSERT_FALSE(ssh_chan[0][id].open);
}

// A CLOSE may arrive after we already half-closed; it is still answered with CLOSE.
void test_s5_3_close_after_our_eof_is_still_answered_with_close()
{
    embed_u32 id = open_session(5, 1000);
    embed_u8 eof_out[16];
    embed_word eof_len = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_build_eof(0, id, eof_out, &eof_len, EMBED_SIZEOF(eof_out)));
    TEST_ASSERT_TRUE(ssh_chan[0][id].eof_sent);

    embed_u8 pkt[5];
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    wr_u32(pkt + 1, id);
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_close(0, pkt, EMBED_SIZEOF(pkt), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(5, olen);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_CLOSE, out[0]);
    TEST_ASSERT_FALSE(ssh_chan[0][id].open);
}

void test_sec8_empty_stream_is_valid(void)
{
    embed_u32 used = 0xFFFFFFFFu;
    TEST_ASSERT_TRUE(pty_modes_valid(EMBED_NULL, 0, &used));
    TEST_ASSERT_EQUAL_UINT32(0u, used);
}

void test_sec8_tty_op_end_terminates(void)
{
    const embed_u8 s[] = {0x00, 0xDE, 0xAD};
    embed_u32 used = 0;
    TEST_ASSERT_TRUE(pty_modes_valid(s, EMBED_SIZEOF(s), &used));
    TEST_ASSERT_EQUAL_UINT32(1u, used);
}

void test_sec8_one_pair_then_terminator(void)
{
    const embed_u8 s[] = {1, 0, 0, 0, 3, 0};
    embed_u32 used = 0;
    TEST_ASSERT_TRUE(pty_modes_valid(s, EMBED_SIZEOF(s), &used));
    TEST_ASSERT_EQUAL_UINT32(6u, used);
}

void test_sec8_opcode_159_takes_an_argument(void)
{
    const embed_u8 s[] = {159, 0, 0, 0, 1, 0};
    TEST_ASSERT_TRUE(pty_modes_valid(s, EMBED_SIZEOF(s), EMBED_NULL));
}

void test_sec8_opcode_160_stops_parsing(void)
{
    const embed_u8 s[] = {160, 0xFF, 0xFF};
    embed_u32 used = 0;
    TEST_ASSERT_TRUE(pty_modes_valid(s, EMBED_SIZEOF(s), &used));
    TEST_ASSERT_EQUAL_UINT32(1u, used); // the undefined opcode, and nothing past it
}

void test_sec8_truncated_argument_is_refused(void)
{
    const embed_u8 s[] = {1, 0, 0, 0}; // one byte short of the argument
    TEST_ASSERT_FALSE(pty_modes_valid(s, EMBED_SIZEOF(s), EMBED_NULL));
}

void test_sec8_opcode_with_no_argument_is_refused(void)
{
    const embed_u8 s[] = {5};
    TEST_ASSERT_FALSE(pty_modes_valid(s, EMBED_SIZEOF(s), EMBED_NULL));
}

void test_sec8_consecutive_pairs(void)
{
    const embed_u8 s[] = {1, 0, 0, 0, 3, 2, 0, 0, 0, 28, 3, 0, 0, 0, 127, 0};
    embed_u32 used = 0;
    TEST_ASSERT_TRUE(pty_modes_valid(s, EMBED_SIZEOF(s), &used));
    TEST_ASSERT_EQUAL_UINT32(16u, used);
}

void test_sec8_missing_terminator_keeps_the_whole_pairs(void)
{
    const embed_u8 s[] = {1, 0, 0, 0, 3};
    embed_u32 used = 0;
    TEST_ASSERT_TRUE(pty_modes_valid(s, EMBED_SIZEOF(s), &used));
    TEST_ASSERT_EQUAL_UINT32(5u, used);
}

void test_sec6_2_every_field_is_read(void)
{
    embed_u8 p[64];
    const embed_word n = build_pty(p, "xterm", 5, 80, 24, 640, 480, "", 0);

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
    embed_u8 p[64];
    const embed_word n = build_pty(p, "vt100", 5, 0, 0, 0, 0, "", 0);

    SshPtyRequest pty;
    TEST_ASSERT_TRUE(pty_req_parse(p, n, 0, &pty));
    TEST_ASSERT_EQUAL_UINT32(0u, pty.width_chars);
    TEST_ASSERT_EQUAL_UINT32(0u, pty.height_rows);
}

void test_sec6_2_both_dimension_pairs_are_carried(void)
{
    embed_u8 p[64];
    const embed_word n = build_pty(p, "vt100", 5, 132, 43, 0, 0, "", 0);

    SshPtyRequest pty;
    TEST_ASSERT_TRUE(pty_req_parse(p, n, 0, &pty));
    TEST_ASSERT_EQUAL_UINT32(132u, pty.width_chars);
    TEST_ASSERT_EQUAL_UINT32(43u, pty.height_rows);
    TEST_ASSERT_EQUAL_UINT32(0u, pty.width_px);
    TEST_ASSERT_EQUAL_UINT32(0u, pty.height_px);
}

void test_sec6_2_long_term_is_truncated_not_refused(void)
{
    embed_u8 p[128];
    const char *term = "xterm-256color-with-a-very-long-name";
    const embed_word n = build_pty(p, term, 36, 80, 24, 0, 0, "", 0);

    SshPtyRequest pty;
    TEST_ASSERT_TRUE(pty_req_parse(p, n, 0, &pty));
    TEST_ASSERT_EQUAL_UINT32(
        (embed_u32)(PROTOCORE_SSH_PTY_TERM_MAX - 1u),
        (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = pty.term, .cap = EMBED_SIZEOF(pty.term)));
    TEST_ASSERT_EQUAL_UINT32(80u, pty.width_chars); // the fields after it still line up
}

void test_sec6_2_missing_term_is_refused(void)
{
    embed_u8 p[8] = {0, 0, 0, 0};
    SshPtyRequest pty;
    TEST_ASSERT_FALSE(pty_req_parse(p, 2, 0, &pty));
}

void test_sec6_2_truncated_dimensions_are_refused(void)
{
    embed_u8 p[64];
    embed_word n = put_str(p, 0, "vt100", 5);
    n = put_u32(p, n, 80);
    n = put_u32(p, n, 24);
    n = put_u32(p, n, 640); // three of the four

    SshPtyRequest pty;
    TEST_ASSERT_FALSE(pty_req_parse(p, n, 0, &pty));
}

void test_sec6_2_missing_modes_string_is_refused(void)
{
    embed_u8 p[64];
    embed_word n = put_str(p, 0, "vt100", 5);
    n = put_u32(p, n, 80);
    n = put_u32(p, n, 24);
    n = put_u32(p, n, 640);
    n = put_u32(p, n, 480);

    SshPtyRequest pty;
    TEST_ASSERT_FALSE(pty_req_parse(p, n, 0, &pty));
}

void test_sec6_2_modes_stream_is_validated(void)
{
    embed_u8 p[64];
    SshPtyRequest pty;

    const embed_word ok = build_pty(p, "vt100", 5, 80, 24, 0, 0, "\x01\x00\x00\x00\x03\x00", 6);
    TEST_ASSERT_TRUE(pty_req_parse(p, ok, 0, &pty));
    TEST_ASSERT_EQUAL_UINT32(6u, pty.modes_len);

    const embed_word bad = build_pty(p, "vt100", 5, 80, 24, 0, 0, "\x01\x00\x00", 3); // argument cut short
    TEST_ASSERT_FALSE(pty_req_parse(p, bad, 0, &pty));
}

void test_sec6_2_offset_is_honoured(void)
{
    embed_u8 p[96];
    const embed_word skip = put_str(p, 0, "skipme", 6);
    embed_word n = put_str(p, skip, "vt100", 5);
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
    embed_u8 p[32];
    embed_word n = put_u32(p, 0, 100);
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
    embed_u8 p[32];
    embed_word n = put_u32(p, 0, 100);
    n = put_u32(p, n, 40);
    n = put_u32(p, n, 800); // three of the four

    SshPtyRequest dim;
    TEST_ASSERT_FALSE(window_change_parse(p, n, 0, &dim));
}

// The reason code of the last CHANNEL_OPEN_FAILURE that open_direct_tcpip read (sec 5.1).
static embed_u32 direct_reason;

// RFC 4254 sec 7.2: a direct-tcpip open carries the host to connect to, its port, and the origin of the request. The
// call gives the first octet of the reply, or 0 where the answer comes later. A failure also leaves its reason code in
// direct_reason. The open is on SSH connection @p slot.
static embed_u8 open_direct_tcpip_start(embed_u8 slot, const char *host, embed_u32 port)
{
    embed_u8 pkt[128];
    embed_word n = 0;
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

    embed_u8 out[64] = {0};
    embed_word olen = 0;
    (void)channel_handle_open(slot, pkt, n, out, &olen, EMBED_SIZEOF(out));
    direct_reason = rd_u32(out + 5);
    return olen != 0u ? out[0] : 0u;
}

// Gives the first octet of the answer to the open of the one tunnel on SSH connection @p slot. The result is 0 where no
// answer came after some passes. The stream is plaintext. Each packet has a length of four octets and a padding length
// in front (RFC 4253 sec 6).
static embed_u8 direct_tcpip_answer(embed_u8 slot)
{
#if PROTOCORE_SSH_PORT_FORWARD
    tcp_capture_reset();
    for (unsigned turn = 0u; turn < 4u; turn++)
    {
        host_peer_pump();
        SshConnectionV.fwd.slot = slot;
        SshConnection.forward_pump(protocore_ssh_connection_span());
        host_peer_pump();
        embed_word len = 0u;
        const embed_u8 *const sent = protocore_net_host_sent(&len);
        if (len >= 5u + 17u)
        {
            direct_reason = rd_u32(sent + 5u + 5u);
            return sent[5];
        }
    }
#else
    (void)slot;
#endif
    return 0u;
}

// The same open, and its answer.
static embed_u8 open_direct_tcpip_on(embed_u8 slot, const char *host, embed_u16 port)
{
    const embed_u8 answer = open_direct_tcpip_start(slot, host, port);
    return answer != 0u ? answer : direct_tcpip_answer(slot);
}

// The same open on SSH connection 0.
static embed_u8 open_direct_tcpip(const char *host, embed_u16 port)
{
    return open_direct_tcpip_on(0, host, port);
}

#if PROTOCORE_SSH_PORT_FORWARD
static embed_bool deny_all(const char *host, embed_u16 port)
{
    (void)host;
    (void)port;
    return EMBED_FALSE;
}

static embed_bool permit_all(const char *host, embed_u16 port)
{
    (void)host;
    (void)port;
    return EMBED_TRUE;
}
#endif

// The forward module installs the open. Thus a destination given as an address connects. The channel opens after the
// handshake, and not before it.
void test_sec7_2_a_direct_tcpip_open_to_an_address_is_confirmed(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    SshForward.begin(EMBED_NULL);
    TEST_ASSERT_TRUE(SshForwardV.ok);
    TEST_ASSERT_EQUAL_UINT8(0u, open_direct_tcpip_start(0, "10.0.0.5", 8080));
    TEST_ASSERT_FALSE(ssh_chan[0][0].open);
    TEST_ASSERT_TRUE(ssh_chan[0][0].opening);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, direct_tcpip_answer(0));
    TEST_ASSERT_TRUE(ssh_chan[0][0].open);
    SshConnectionV.fwd.slot = 0;
    SshConnection.forward_reset(protocore_ssh_connection_span());
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// The policy decides before the dial. A denied target fails the open as administratively prohibited (sec 5.1, reason
// 1), and no connection goes out.
void test_sec7_2_a_direct_tcpip_open_that_the_policy_denies_fails(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    SshForward.begin(EMBED_NULL);
    SshConnectionV.forward_policy_cb = deny_all;
    SshConnection.set_forward_policy_cb(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, open_direct_tcpip("10.0.0.5", 8080));
    TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, direct_reason);
    SshConnectionV.forward_policy_cb = EMBED_NULL;
    SshConnection.set_forward_policy_cb(protocore_ssh_connection_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// What the forwarded-tcpip hook saw at its last call, and what it answers.
static char forwarded_addr[32];
static embed_word forwarded_addr_len;
static embed_u16 forwarded_port;
static int forwarded_answer;

static int forwarded_open_hook(embed_u8 slot, embed_u32 channel, const char *addr, embed_word addr_len, embed_u16 port)
{
    (void)slot;
    (void)channel;
    forwarded_addr_len = addr_len;
    if (addr_len < EMBED_SIZEOF(forwarded_addr))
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
static void open_forwarded_tcpip(const char *addr, embed_u16 port, embed_u8 *out, embed_word cap)
{
    embed_u8 pkt[128];
    embed_word n = 0;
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
    embed_word olen = 0;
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
    forwarded_hook_install(EMBED_NULL);
    embed_u8 out[64] = {0};
    open_forwarded_tcpip("localhost", 8022u, out, EMBED_SIZEOF(out));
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
    embed_u8 out[64] = {0};
    open_forwarded_tcpip("localhost", 8022u, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, out[0]);
    TEST_ASSERT_EQUAL_UINT32(11u, rd_u32(out + 1));
    TEST_ASSERT_EQUAL_size_t(9u, forwarded_addr_len);
    TEST_ASSERT_EQUAL_MEMORY("localhost", forwarded_addr, 9u);
    TEST_ASSERT_EQUAL_UINT16(8022u, forwarded_port);
    forwarded_hook_install(EMBED_NULL);
    ssh_pkt_init(0);
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// A hook refuses the channel with the negative of a sec 5.1 reason code, and the CHANNEL_OPEN_FAILURE carries that
// code. A negative value that is not a reason code is a connect failure (reason 2).
void test_sec7_2_a_forwarded_tcpip_open_that_the_hook_refuses_fails(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static const struct
    {
        int answer;
        embed_u32 reason;
    } REFUSALS[] = {
        {-(int)SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, SSH_OPEN_ADMINISTRATIVELY_PROHIBITED},
        {-(int)SSH_OPEN_CONNECT_FAILED, SSH_OPEN_CONNECT_FAILED},
        {-(int)SSH_OPEN_UNKNOWN_CHANNEL_TYPE, SSH_OPEN_UNKNOWN_CHANNEL_TYPE},
        {-(int)SSH_OPEN_RESOURCE_SHORTAGE, SSH_OPEN_RESOURCE_SHORTAGE},
        {-5, SSH_OPEN_CONNECT_FAILED},
        {-1000, SSH_OPEN_CONNECT_FAILED},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(REFUSALS) / EMBED_SIZEOF(REFUSALS[0]); k++)
    {
        ssh_pkt_init(0);
        ssh_pkt_set_client(0);
        forwarded_answer = REFUSALS[k].answer;
        forwarded_hook_install(forwarded_open_hook);
        embed_u8 out[64] = {0};
        open_forwarded_tcpip("localhost", 9999u, out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, out[0]);
        TEST_ASSERT_EQUAL_UINT32(REFUSALS[k].reason, rd_u32(out + 5));
        TEST_ASSERT_EQUAL_UINT16(9999u, forwarded_port);
    }
    forwarded_hook_install(EMBED_NULL);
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
    embed_u8 out[64] = {0};
    open_forwarded_tcpip("localhost", 8022u, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(3u, rd_u32(out + 5));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, forwarded_port, "a server gave a forwarded-tcpip open to the hook");
    forwarded_hook_install(EMBED_NULL);
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

void test_sec6_7_carries_no_term_or_modes(void)
{
    embed_u8 p[32];
    embed_word n = put_u32(p, 0, 1);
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
static void echo_through_the_module(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    (void)data;
    (void)len;
    embed_u8 eof[16];
    (void)channel_build_eof(slot, channel, eof, EMBED_NULL, EMBED_SIZEOF(eof));
}

// RFC 4254 sec 5.2: CHANNEL_DATA draws a reply only where the window needs a refill. A callback that calls the module
// again must not leave a reply length behind. If not, the caller sends that many octets of its reply buffer, and a
// stale CHANNEL_SUCCESS reaches the peer a second time.
void test_sec5_2_data_through_a_reentrant_callback_draws_no_reply(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    channel_set_data_cb(echo_through_the_module);
    embed_u8 pkt[32];
    embed_word n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_DATA;
    wr_u32(pkt + n, local);
    n += 4;
    n += put_string(pkt + n, "echo me");
    embed_u8 out[64] = {SSH_MSG_CHANNEL_SUCCESS};
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = n;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = EMBED_SIZEOF(out);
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
    const embed_u8 conn_slot = 0u;
    const int ch = chan_alloc(0);
    TEST_ASSERT_TRUE(ch >= 0);
    ssh_chan[0][ch].pending = EMBED_TRUE;
    ssh_chan[0][ch].type = SSH_CHAN_FORWARDED_TCPIP;
    ssh_chan[0][ch].local_id = (embed_u32)ch;

    SshNetworkV.ssh_slot = 0;
    SshNetworkV.stream.channel = (embed_u32)ch;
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
    TEST_ASSERT_EQUAL_UINT32((embed_u32)ch, SshNetworkV.stream.channel);

    ConnPoolV.slot = conn_slot;
    ConnPoolV.st = CONN_FREE;
    ConnPool.set_state(protocore_conn_pool_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// The offset of the @p n octets of @p needle in the first @p len octets of @p hay, or -1.
//
// memor.chr jumps to each place of the first octet of the needle. Then memor.cmp tests the rest.
static long find_bytes(const embed_u8 *hay, embed_word len, const char *needle, embed_word n)
{
    embed_word at = 0u;
    while (n > 0u && at + n <= len)
    {
        const embed_u8 *const hit = (const embed_u8 *)protocore_octet_find(hay + at, len - at, needle[0]);
        if (hit == EMBED_NULL)
        {
            return -1;
        }
        // Explicit cast: hit lies in hay, at or past hay + at. Thus the difference is not negative.
        at = (embed_word)(hit - hay);
        if (at + n <= len && protocore_octets_eq(hit, needle, n))
        {
            return (long)at;
        }
        at++;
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
    SshForward.begin(EMBED_NULL);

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
    embed_u8 req[64];
    embed_word n = 0;
    req[n++] = SSH_MSG_GLOBAL_REQUEST;
    n += put_string(req + n, "tcpip-forward");
    req[n++] = 1u;
    n += put_string(req + n, "0.0.0.0");
    wr_u32(req + n, 2022u);
    n += 4u;
    embed_u8 out[64];
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = req;
    SshConnectionV.chan.len = n;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = EMBED_SIZEOF(out);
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
    embed_u8 confirm[17];
    confirm[0] = SSH_MSG_CHANNEL_OPEN_CONFIRMATION;
    wr_u32(confirm + 1, (embed_u32)ch);
    wr_u32(confirm + 5, 9u);
    wr_u32(confirm + 9, 32768u);
    wr_u32(confirm + 13, 32768u);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = confirm;
    SshConnectionV.chan.len = EMBED_SIZEOF(confirm);
    SshConnection.channel_handle_open_confirm(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);

    // The connection to the forwarded port sends. Its octets reach the client as channel data on the SSH stream.
    static const char from_peer[] = "pc-rfwd-out-42";
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(from_peer) - 1u,
                             host_peer_send(fwd, from_peer, EMBED_SIZEOF(from_peer) - 1u));
    host_peer_pump();
    Session.tick(protocore_session_span());
    host_peer_pump();
    embed_word sent_len = 0u;
    const embed_u8 *sent = protocore_net_host_sent(&sent_len);
    TEST_ASSERT_FALSE_MESSAGE(ssh_chan[0][ch].eof_sent, "the channel sent EOF while its connection was open");
    TEST_ASSERT_TRUE_MESSAGE(find_bytes(sent, sent_len, from_peer, EMBED_SIZEOF(from_peer) - 1u) >= 0,
                             "the octets of the forwarded connection never reached the SSH stream");

    // Sec 5.2: byte SSH_MSG_CHANNEL_DATA, uint32 recipient, string data. The octets reach the forwarded connection.
    static const char from_client[] = "pc-rfwd-back-43";
    embed_u8 data[64];
    data[0] = SSH_MSG_CHANNEL_DATA;
    wr_u32(data + 1, (embed_u32)ch);
    const embed_word dn = 5u + put_string(data + 5, from_client);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = data;
    SshConnectionV.chan.len = dn;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = EMBED_SIZEOF(out);
    SshConnection.channel_handle_data(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
    host_peer_pump();
    sent = protocore_net_host_sent(&sent_len);
    TEST_ASSERT_TRUE_MESSAGE(find_bytes(sent, sent_len, from_client, EMBED_SIZEOF(from_client) - 1u) >= 0,
                             "the channel data of the client never reached the forwarded connection");
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 6.10: a command that ends on a signal gives the client an "exit-signal" request with want_reply FALSE.
// The request carries the signal name without the "SIG" prefix, the core dump flag, the error message and the language
// tag. The SSH stream is plaintext, on the real stack of the host link. Thus the payload shows in what the stack sent.
// A channel that is not open, or a request with no signal name, sends nothing and fails.
void test_s6_10_exit_signal_reaches_the_client(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    host_peer_begin();
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 2222;
    TcpListenerV.bind.proto = PROTO_NONE;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListenerV.bind.idle_ms = 0u;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_connect(2222u));
    ssh_pkt_init(0);
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span()); // an earlier case of the run can hold SSH entry 0
    SshNetworkV.ssh_slot = 0;
    SshNetworkV.handle = 0;
    SshNetworkV.stream.kind = SSH_STREAM_ACCEPTED;
    SshNetwork.claim(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT(0, SshNetworkV.i32);
    const embed_u32 local = open_session(7u, 32768u);

    // byte SSH_MSG_CHANNEL_REQUEST, uint32 recipient, string "exit-signal", boolean FALSE, string signal name,
    // boolean core dumped, string error message, string language tag.
    embed_u8 want[64];
    embed_word wn = 0u;
    want[wn++] = SSH_MSG_CHANNEL_REQUEST;
    wr_u32(want + wn, 7u);
    wn += 4u;
    wn += put_string(want + wn, "exit-signal");
    want[wn++] = 0u;
    wn += put_string(want + wn, "KILL");
    want[wn++] = 1u;
    wn += put_string(want + wn, "killed by the test");
    wn += put_string(want + wn, "");

    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.channel = local;
    SshConnectionV.chan.signal_name = "KILL";
    SshConnectionV.chan.core_dumped = EMBED_TRUE;
    SshConnectionV.chan.err_msg = "killed by the test";
    SshConnection.channel_send_exit_signal(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
    host_peer_pump();
    embed_word sent_len = 0u;
    const embed_u8 *sent = protocore_net_host_sent(&sent_len);
    TEST_ASSERT_TRUE_MESSAGE(find_bytes(sent, sent_len, (const char *)want, wn) >= 0,
                             "the exit-signal request never reached the SSH stream");

    // An error message is optional. One that is longer than a packet does not go out.
    static char long_text[SSH_WIRE_CAP + 1u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_text, .val = 'e', .bytes = SSH_WIRE_CAP);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.channel = local;
    SshConnectionV.chan.core_dumped = EMBED_FALSE;
    SshConnectionV.chan.err_msg = EMBED_NULL;
    SshConnection.channel_send_exit_signal(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.channel = local;
    SshConnectionV.chan.err_msg = long_text;
    SshConnection.channel_send_exit_signal(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);

    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.channel = local;
    SshConnectionV.chan.signal_name = EMBED_NULL;
    SshConnection.channel_send_exit_signal(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.channel = local + 1u;
    SshConnectionV.chan.signal_name = "KILL";
    SshConnection.channel_send_exit_signal(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// A CHANNEL_REQUEST of the type @p rtype on the channel @p local, with @p fields_len octets of fields after want_reply
// (RFC 4254 sec 5.4). The handler writes its reply into @p out. The call gives the result of the handler.
static int channel_request(embed_u32 local, const char *rtype, embed_bool want_reply, const embed_u8 *fields,
                           embed_word fields_len, embed_u8 *out, embed_word cap, embed_word *out_len)
{
    static embed_u8 pkt[256];
    embed_word n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_REQUEST;
    wr_u32(pkt + n, local);
    n += 4;
    n += put_string(pkt + n, rtype);
    pkt[n++] = (embed_u8)want_reply;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pkt + n, .src = fields, .bytes = fields_len);
    n += fields_len;
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = n;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = cap;
    SshConnection.channel_handle_request(protocore_ssh_connection_span());
    *out_len = SshConnectionV.chan.out_len;
    return SshConnectionV.i32;
}

// The reply of a request with want_reply TRUE: CHANNEL_SUCCESS or CHANNEL_FAILURE, then the channel of the peer.
static embed_u8 request_reply(embed_u32 local, const char *rtype, const embed_u8 *fields, embed_word fields_len)
{
    embed_u8 out[16] = {0};
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0,
                          channel_request(local, rtype, EMBED_TRUE, fields, fields_len, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(5u, olen);
    TEST_ASSERT_EQUAL_UINT32(7u, rd_u32(out + 1));
    return out[0];
}

static embed_bool s_pty_answer;
static embed_u32 s_pty_calls;
static embed_u32 s_resize[4];
static embed_u32 s_resize_calls;

static embed_bool pty_hook(embed_u8 i, embed_u32 channel, const SshPtyRequest *pty)
{
    (void)i;
    (void)channel;
    (void)pty;
    s_pty_calls++;
    return s_pty_answer;
}

static void resize_hook(embed_u8 i, embed_u32 channel, embed_u32 width_chars, embed_u32 height_rows, embed_u32 width_px,
                        embed_u32 height_px)
{
    (void)i;
    (void)channel;
    s_resize[0] = width_chars;
    s_resize[1] = height_rows;
    s_resize[2] = width_px;
    s_resize[3] = height_px;
    s_resize_calls++;
}

static void install_pty_hooks(SshPtyReqCb pty, SshWindowChangeCb resize)
{
    SshConnectionV.pty_req_cb = pty;
    SshConnection.set_pty_req_cb(protocore_ssh_connection_span());
    SshConnectionV.window_change_cb = resize;
    SshConnection.set_window_change_cb(protocore_ssh_connection_span());
    s_pty_calls = 0;
    s_resize_calls = 0;
}

// The terminal dimensions that the channel @p local carries. The call gives false where the channel has no pty.
static embed_bool channel_pty(embed_u32 local, embed_u32 dims[4])
{
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.channel = local;
    SshConnection.channel_pty(protocore_ssh_connection_span());
    dims[0] = SshConnectionV.pty.width_chars;
    dims[1] = SshConnectionV.pty.height_rows;
    dims[2] = SshConnectionV.pty.width_px;
    dims[3] = SshConnectionV.pty.height_px;
    return SshConnectionV.ok;
}

// RFC 4254 sec 6.5: "shell" has no fields, "exec" has the command. Sec 6.4: "env" has a name and a value. A request
// that stops before its fields is not the request that it names, and draws CHANNEL_FAILURE.
void test_sec6_each_session_request_with_its_fields_succeeds(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 fields[64];
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_SUCCESS, request_reply(local, "shell", EMBED_NULL, 0));
    embed_word n = put_string(fields, "ls -l");
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_SUCCESS, request_reply(local, "exec", fields, n));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "exec", EMBED_NULL, 0));
    n = put_string(fields, "LANG");
    n += put_string(fields + n, "C");
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_SUCCESS, request_reply(local, "env", fields, n));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "env", fields, 8u));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "x11-req", EMBED_NULL, 0));
}

// RFC 4254 sec 6: a shell, a command and a terminal are for a session. A channel that carries a TCP connection takes
// none of them. The channel stays open for its octets.
void test_sec6_a_tcp_channel_takes_no_session_request(void)
{
    static const SshChanType TCP_TYPES[2] = {SSH_CHAN_DIRECT_TCPIP, SSH_CHAN_FORWARDED_TCPIP};
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 fields[64];
    const embed_word n = put_string(fields, "scp -t /");
    SshChannel *channel = EMBED_NULL;
    for (embed_word k = 0u; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
    {
        if (ssh_chan[0][k].open && ssh_chan[0][k].local_id == local)
        {
            channel = &ssh_chan[0][k];
        }
    }
    TEST_ASSERT_NOT_NULL(channel);
    for (embed_word k = 0u; k < 2u; k++)
    {
        channel->type = TCP_TYPES[k];
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "shell", EMBED_NULL, 0));
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "exec", fields, n));
        TEST_ASSERT_EQUAL_INT(SSH_CHAN_SERVICE_NONE, channel->service);
        TEST_ASSERT_TRUE(channel->open);
    }
    embed_u8 out[8];
    embed_word olen = 1u;
    TEST_ASSERT_EQUAL_INT(0,
                          channel_request(local, "shell", EMBED_FALSE, EMBED_NULL, 0, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(0u, olen);
    channel->type = SSH_CHAN_SESSION;
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_SUCCESS, request_reply(local, "shell", EMBED_NULL, 0));
}

// RFC 4254 sec 5.4: a request with want_reply FALSE draws no reply. A request that this end cannot read, or one for a
// channel that is not open, is an error. A reply that does not fit is an error.
void test_sec5_4_a_request_with_no_reply_or_no_room(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 out[16];
    embed_word olen = 99u;
    TEST_ASSERT_EQUAL_INT(0,
                          channel_request(local, "shell", EMBED_FALSE, EMBED_NULL, 0, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(0u, olen);
    TEST_ASSERT_EQUAL_INT(-1, channel_request(local, "shell", EMBED_TRUE, EMBED_NULL, 0, out, 4u, &olen));
    TEST_ASSERT_EQUAL_INT(
        -1, channel_request(local + 1u, "shell", EMBED_TRUE, EMBED_NULL, 0, out, EMBED_SIZEOF(out), &olen));

    static const embed_u8 short_pkt[3] = {SSH_MSG_CHANNEL_REQUEST, 0u, 0u};
    static const embed_u8 no_flag[13] = {SSH_MSG_CHANNEL_REQUEST, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 4u, 'e', 'x', 'e', 'c'};
    static const embed_u8 bad_name[9] = {SSH_MSG_CHANNEL_REQUEST, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 9u};
    static const embed_u8 wrong_type[1] = {SSH_MSG_CHANNEL_DATA};
    const embed_u8 *const bad[4] = {short_pkt, no_flag, bad_name, wrong_type};
    const embed_word bad_len[4] = {EMBED_SIZEOF(short_pkt), EMBED_SIZEOF(no_flag), EMBED_SIZEOF(bad_name),
                                   EMBED_SIZEOF(wrong_type)};
    for (embed_word k = 0; k < 4u; k++)
    {
        SshConnectionV.chan.slot = 0;
        SshConnectionV.chan.payload = bad[k];
        SshConnectionV.chan.len = bad_len[k];
        SshConnectionV.chan.out = out;
        SshConnectionV.chan.cap = EMBED_SIZEOF(out);
        SshConnection.channel_handle_request(protocore_ssh_connection_span());
        TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
    }
}

// RFC 4254 sec 6.2: the owner of the session decides if it has a terminal to give. No handler and a handler that says
// no each draw CHANNEL_FAILURE, and the channel has no pty.
void test_sec6_2_a_pty_req_with_no_terminal_to_give_fails(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 fields[64];
    const embed_word n = build_pty(fields, "xterm", 5u, 80u, 24u, 640u, 480u, "\0", 1u);
    embed_u32 dims[4];
    install_pty_hooks(EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "pty-req", fields, n));
    s_pty_answer = EMBED_FALSE;
    install_pty_hooks(pty_hook, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "pty-req", fields, n));
    TEST_ASSERT_EQUAL_UINT32(1u, s_pty_calls);
    TEST_ASSERT_FALSE(channel_pty(local, dims));
    TEST_ASSERT_FALSE(channel_pty(local + 1u, dims));
}

// RFC 4254 sec 6.2 and 6.7: a pty that the owner gives keeps the dimensions of the request. A window-change replaces
// them, tells the owner, and draws no reply.
void test_sec6_7_a_window_change_resizes_the_pty_that_it_names(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 fields[64];
    embed_word n = build_pty(fields, "xterm", 5u, 80u, 24u, 640u, 480u, "\0", 1u);
    embed_u32 dims[4];
    s_pty_answer = EMBED_TRUE;
    install_pty_hooks(pty_hook, resize_hook);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_SUCCESS, request_reply(local, "pty-req", fields, n));
    TEST_ASSERT_TRUE(channel_pty(local, dims));
    TEST_ASSERT_EQUAL_UINT32(80u, dims[0]);
    TEST_ASSERT_EQUAL_UINT32(24u, dims[1]);
    TEST_ASSERT_EQUAL_UINT32(640u, dims[2]);
    TEST_ASSERT_EQUAL_UINT32(480u, dims[3]);

    n = put_u32(fields, 0, 132u);
    n = put_u32(fields, n, 50u);
    n = put_u32(fields, n, 1056u);
    n = put_u32(fields, n, 1000u);
    embed_u8 out[16];
    embed_word olen = 99u;
    TEST_ASSERT_EQUAL_INT(
        0, channel_request(local, "window-change", EMBED_FALSE, fields, n, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(0u, olen);
    TEST_ASSERT_EQUAL_UINT32(1u, s_resize_calls);
    TEST_ASSERT_EQUAL_UINT32(132u, s_resize[0]);
    TEST_ASSERT_EQUAL_UINT32(1000u, s_resize[3]);
    TEST_ASSERT_TRUE(channel_pty(local, dims));
    TEST_ASSERT_EQUAL_UINT32(132u, dims[0]);
    TEST_ASSERT_EQUAL_UINT32(50u, dims[1]);
    TEST_ASSERT_EQUAL_UINT32(1056u, dims[2]);
    TEST_ASSERT_EQUAL_UINT32(1000u, dims[3]);

    // A window-change with no owner hook still resizes the pty.
    install_pty_hooks(pty_hook, EMBED_NULL);
    n = put_u32(fields, 0, 100u);
    n = put_u32(fields, n, 30u);
    n = put_u32(fields, n, 0u);
    n = put_u32(fields, n, 0u);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_SUCCESS, request_reply(local, "window-change", fields, n));
    TEST_ASSERT_TRUE(channel_pty(local, dims));
    TEST_ASSERT_EQUAL_UINT32(100u, dims[0]);
    install_pty_hooks(EMBED_NULL, EMBED_NULL);
}

// RFC 4254 sec 6.7: a window-change on a channel with no pty, or one that stops early, changes nothing.
void test_sec6_7_a_window_change_with_no_pty_changes_nothing(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 fields[16];
    embed_word n = put_u32(fields, 0, 132u);
    n = put_u32(fields, n, 50u);
    n = put_u32(fields, n, 1056u);
    n = put_u32(fields, n, 1000u);
    install_pty_hooks(EMBED_NULL, resize_hook);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "window-change", fields, n));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "window-change", fields, 12u));
    TEST_ASSERT_EQUAL_UINT32(0u, s_resize_calls);
    install_pty_hooks(EMBED_NULL, EMBED_NULL);
}

// A WINDOW_ADJUST of @p add for the channel @p local, in a message of @p len octets (RFC 4254 sec 5.2).
static int window_adjust(embed_u32 local, embed_u32 add, embed_word len)
{
    embed_u8 pkt[9];
    pkt[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
    wr_u32(pkt + 1, local);
    wr_u32(pkt + 5, add);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = len;
    SshConnection.channel_handle_window_adjust(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

// RFC 4254 sec 5.2: "After receiving this message, the recipient MAY send the given number of bytes more than it was
// previously allowed to send". A short message, or one for a channel that is not open, is an error.
void test_sec5_2_an_inbound_window_adjust_widens_the_peer_window(void)
{
    const embed_u32 local = open_session(7u, 100u);
    TEST_ASSERT_EQUAL_INT(0, window_adjust(local, 400u, 9u));
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.id = local;
    SshConnection.chan_by_id(protocore_ssh_connection_span());
    TEST_ASSERT_NOT_NULL(SshConnectionV.found);
    TEST_ASSERT_EQUAL_UINT32(500u, SshConnectionV.found->flow.peer_window);
    TEST_ASSERT_EQUAL_INT(-1, window_adjust(local, 400u, 8u));
    TEST_ASSERT_EQUAL_INT(-1, window_adjust(local + 1u, 400u, 9u));
}

// An EXTENDED_DATA message of @p dlen octets of type 1 (stderr) on the channel @p local (RFC 4254 sec 5.2).
static int extended_data(embed_u32 local, embed_u32 dlen, embed_word len, embed_u8 *out, embed_word cap,
                         embed_word *out_len)
{
    static embed_u8 pkt[16u + SSH_CHAN_WINDOW];
    pkt[0] = SSH_MSG_CHANNEL_EXTENDED_DATA;
    wr_u32(pkt + 1, local);
    wr_u32(pkt + 5, 1u);
    wr_u32(pkt + 9, dlen);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = len;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = cap;
    SshConnection.channel_handle_extended_data(protocore_ssh_connection_span());
    *out_len = SshConnectionV.chan.out_len;
    return SshConnectionV.i32;
}

// RFC 4254 sec 5.2: extended data takes window space as data does. This end refills the window with a WINDOW_ADJUST
// when the window falls below half of its size.
void test_sec5_2_extended_data_takes_the_window_and_draws_a_refill(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 out[16];
    embed_word olen = 99u;
    const embed_u32 first = PROTOCORE_SSH_SESSION_WINDOW / 4u;
    TEST_ASSERT_EQUAL_INT(0, extended_data(local, first, 13u + first, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(0u, olen);
    const embed_u32 second = PROTOCORE_SSH_SESSION_WINDOW / 2u;
    TEST_ASSERT_EQUAL_INT(0, extended_data(local, second, 13u + second, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(9u, olen);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_WINDOW_ADJUST, out[0]);
    TEST_ASSERT_EQUAL_UINT32(7u, rd_u32(out + 1));
    TEST_ASSERT_EQUAL_UINT32(first + second, rd_u32(out + 5));
}

// RFC 4254 sec 5.2: extended data past the window is an error. A message that stops early, or one for a channel that
// is not open, is an error too.
void test_sec5_2_extended_data_past_the_window_or_malformed_is_refused(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(-1, extended_data(local, PROTOCORE_SSH_SESSION_WINDOW + 1u,
                                            13u + PROTOCORE_SSH_SESSION_WINDOW + 1u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, extended_data(local, 4u, 8u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, extended_data(local, 4u, 15u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, extended_data(local + 1u, 4u, 17u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, extended_data(local, 4u, 0u, out, EMBED_SIZEOF(out), &olen));
}

static embed_u32 s_confirm_calls;
static embed_bool s_confirm_ok;

static void confirm_hook(embed_u8 slot, embed_u32 channel, embed_bool ok)
{
    (void)slot;
    (void)channel;
    s_confirm_calls++;
    s_confirm_ok = ok;
}

// RFC 4254 sec 7.2: this end opens a forwarded-tcpip channel, and the channel waits for the answer of the client. The
// call gives the local channel number.
static int open_forwarded_to_client(embed_u8 *out, embed_word cap)
{
    SshConnectionV.chan.slot = 0;
    SshConnectionV.fwd.conn_addr = "127.0.0.1";
    SshConnectionV.fwd.conn_port = 8022u;
    SshConnectionV.fwd.orig_addr = "192.0.2.1";
    SshConnectionV.fwd.orig_port = 50000u;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = cap;
    SshConnection.channel_open_forwarded(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

static int open_failure(const embed_u8 *pkt, embed_word len)
{
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = len;
    SshConnection.channel_handle_open_failure(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

// RFC 4254 sec 5.1: an OPEN_FAILURE frees the channel that waits, and tells the owner of the forward. A second one for
// the same channel, a short one and one for no channel that waits are each an error.
void test_sec5_1_an_open_failure_frees_the_channel_that_waits(void)
{
    embed_u8 out[128];
    TEST_ASSERT_EQUAL_INT(-1, open_forwarded_to_client(out, 8u));
    const int local = open_forwarded_to_client(out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(local >= 0);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN, out[0]);

    SshConnectionV.forward_confirm_cb = confirm_hook;
    SshConnection.set_forward_confirm_cb(protocore_ssh_connection_span());
    s_confirm_calls = 0;
    s_confirm_ok = EMBED_TRUE;
    embed_u8 pkt[32];
    embed_word n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_OPEN_FAILURE;
    wr_u32(pkt + n, (embed_u32)local);
    n += 4;
    wr_u32(pkt + n, 1u); // SSH_OPEN_ADMINISTRATIVELY_PROHIBITED
    n += 4;
    n += put_string(pkt + n, "no");
    n += put_string(pkt + n, "");
    TEST_ASSERT_EQUAL_INT(-1, open_failure(pkt, 4u));
    TEST_ASSERT_EQUAL_INT(0, open_failure(pkt, n));
    TEST_ASSERT_EQUAL_UINT32(1u, s_confirm_calls);
    TEST_ASSERT_FALSE(s_confirm_ok);
    TEST_ASSERT_EQUAL_INT(-1, open_failure(pkt, n));

    SshConnectionV.forward_confirm_cb = EMBED_NULL;
    SshConnection.set_forward_confirm_cb(protocore_ssh_connection_span());
    const int again = open_forwarded_to_client(out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(local, again);
    wr_u32(pkt + 1, (embed_u32)again);
    TEST_ASSERT_EQUAL_INT(0, open_failure(pkt, n));
    TEST_ASSERT_EQUAL_UINT32(1u, s_confirm_calls);
}

// RFC 4254 sec 6.2: a pty-req carries TERM, four dimensions and the modes. The check gives true only where each field
// is whole.
void test_sec6_2_the_pty_fields_are_present_only_when_whole(void)
{
    embed_u8 p[64];
    const embed_word n = build_pty(p, "vt100", 5u, 80u, 24u, 0u, 0u, "\0", 1u);
    SshConnectionV.pty.p = p;
    SshConnectionV.chan.len = n;
    SshConnectionV.pty.off = 0;
    SshConnection.pty_req_fields_present(protocore_ssh_connection_span());
    TEST_ASSERT_TRUE(SshConnectionV.ok);
    SshConnectionV.pty.p = p;
    SshConnectionV.chan.len = n - 1u;
    SshConnectionV.pty.off = 0;
    SshConnection.pty_req_fields_present(protocore_ssh_connection_span());
    TEST_ASSERT_FALSE(SshConnectionV.ok);
}

static int open_confirm(const embed_u8 *pkt, embed_word len)
{
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = len;
    SshConnection.channel_handle_open_confirm(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

// RFC 4254 sec 5.1: an OPEN_CONFIRMATION opens the channel that waits. It takes the channel of the peer, the window and
// the maximum packet, and tells the owner of the forward. A second one, a short one and one for no channel that waits
// are each an error.
void test_sec5_1_an_open_confirmation_opens_the_channel_that_waits(void)
{
    embed_u8 out[128];
    const int local = open_forwarded_to_client(out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(local >= 0);
    SshConnectionV.forward_confirm_cb = confirm_hook;
    SshConnection.set_forward_confirm_cb(protocore_ssh_connection_span());
    s_confirm_calls = 0;
    s_confirm_ok = EMBED_FALSE;

    embed_u8 pkt[17];
    pkt[0] = SSH_MSG_CHANNEL_OPEN_CONFIRMATION;
    wr_u32(pkt + 1, (embed_u32)local);
    wr_u32(pkt + 5, 33u);
    wr_u32(pkt + 9, 1000u);
    wr_u32(pkt + 13, 500u);
    TEST_ASSERT_EQUAL_INT(-1, open_confirm(pkt, 16u));
    TEST_ASSERT_EQUAL_INT(0, open_confirm(pkt, EMBED_SIZEOF(pkt)));
    TEST_ASSERT_EQUAL_UINT32(1u, s_confirm_calls);
    TEST_ASSERT_TRUE(s_confirm_ok);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.id = (embed_u32)local;
    SshConnection.chan_by_id(protocore_ssh_connection_span());
    TEST_ASSERT_NOT_NULL(SshConnectionV.found);
    TEST_ASSERT_TRUE(SshConnectionV.found->open);
    TEST_ASSERT_FALSE(SshConnectionV.found->pending);
    TEST_ASSERT_EQUAL_UINT32(33u, SshConnectionV.found->peer_id);
    TEST_ASSERT_EQUAL_UINT32(1000u, SshConnectionV.found->flow.peer_window);
    TEST_ASSERT_EQUAL_UINT32(500u, SshConnectionV.found->flow.peer_max_pkt);
    TEST_ASSERT_EQUAL_INT(-1, open_confirm(pkt, EMBED_SIZEOF(pkt)));

    SshConnectionV.forward_confirm_cb = EMBED_NULL;
    SshConnection.set_forward_confirm_cb(protocore_ssh_connection_span());
    // A build can have a pool of one channel. Thus the case frees the pool before the next open.
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    const int next = open_forwarded_to_client(out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(next >= 0);
    wr_u32(pkt + 1, (embed_u32)next);
    TEST_ASSERT_EQUAL_INT(0, open_confirm(pkt, EMBED_SIZEOF(pkt)));
    TEST_ASSERT_EQUAL_UINT32(1u, s_confirm_calls);
}

// Route one message of number @p msg_type through the dispatch of connection 0, and give the result.
static int dispatch(embed_u8 msg_type, const embed_u8 *payload, embed_word len)
{
    SshConnectionV.chan.slot = 0;
    SshConnectionV.msg_type = msg_type;
    SshConnectionV.chan.payload = payload;
    SshConnectionV.chan.len = len;
    SshConnection.dispatch(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

// RFC 4254 sec 1 and RFC 4252 sec 6: the connection protocol runs after authentication. Each of its messages on a
// connection that did not authenticate ends the connection. A connection past the pool fails too.
void test_dispatch_each_message_before_authentication_fails(void)
{
    static const embed_u8 NUMBERS[] = {
        SSH_MSG_GLOBAL_REQUEST,  SSH_MSG_CHANNEL_OPEN, SSH_MSG_CHANNEL_OPEN_CONFIRMATION, SSH_MSG_CHANNEL_OPEN_FAILURE,
        SSH_MSG_CHANNEL_REQUEST, SSH_MSG_CHANNEL_DATA, SSH_MSG_CHANNEL_EXTENDED_DATA,     SSH_MSG_CHANNEL_WINDOW_ADJUST,
        SSH_MSG_CHANNEL_EOF,     SSH_MSG_CHANNEL_CLOSE};
    static const embed_u8 BODY[16] = {0};
    ssh_sess[0].authed = EMBED_FALSE;
    for (embed_word k = 0u; k < EMBED_SIZEOF(NUMBERS); k++)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(-1, dispatch(NUMBERS[k], BODY, EMBED_SIZEOF(BODY)),
                                      "a message before authentication");
    }
    SshConnectionV.chan.slot = MAX_SSH_CONNS;
    SshConnection.dispatch(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
}

// RFC 4254 sec 5.2 and sec 5.3: after authentication the dispatch routes extended data, a window adjust, an EOF and a
// CLOSE to their channel. A malformed extended data ends the connection. RFC 4253 sec 11.4: a number that the
// connection protocol does not know draws SSH_MSG_UNIMPLEMENTED, and the connection stays up.
void test_dispatch_routes_each_channel_message_after_authentication(void)
{
    ssh_sess[0].authed = EMBED_TRUE;
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 pkt[32];
    pkt[0] = SSH_MSG_CHANNEL_EXTENDED_DATA;
    wr_u32(pkt + 1, local);
    wr_u32(pkt + 5, 1u); // SSH_EXTENDED_DATA_STDERR
    wr_u32(pkt + 9, 4u);
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_EXTENDED_DATA, pkt, 17u));
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_CHANNEL_EXTENDED_DATA, pkt, 15u));

    pkt[0] = SSH_MSG_CHANNEL_WINDOW_ADJUST;
    wr_u32(pkt + 1, local);
    wr_u32(pkt + 5, 1024u);
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_WINDOW_ADJUST, pkt, 9u));
    pkt[0] = SSH_MSG_CHANNEL_EOF;
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_EOF, pkt, 5u));
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_CLOSE, pkt, 5u));
    TEST_ASSERT_FALSE(ssh_chan[0][0].open);

    static const embed_u8 UNKNOWN[] = {127u};
    TEST_ASSERT_EQUAL_INT(0, dispatch(127u, UNKNOWN, EMBED_SIZEOF(UNKNOWN)));
    ssh_sess[0].authed = EMBED_FALSE;
}

// RFC 4254 sec 5: each message build refuses a buffer that cannot hold the message. A data build also refuses data past
// the window of the peer.
void test_sec5_each_build_refuses_a_short_buffer(void)
{
    embed_u8 out[32];
    embed_word olen = 0;
    SshFlow f;
    flow_init(&f, 1000u, 8u, 32768u);
    TEST_ASSERT_EQUAL_INT(-1, protocore_ssh_sig_build_open_failure(out, 16u, 7u, 1u, &olen));
    TEST_ASSERT_EQUAL_INT(-1, protocore_ssh_sig_build_open_confirm(&f, 7u, 0u, out, 16u, &olen));
    TEST_ASSERT_EQUAL_INT(-1, protocore_ssh_sig_build_window_adjust(7u, 1u, out, 8u, &olen));
    static const embed_u8 DATA[9] = {0};
    TEST_ASSERT_EQUAL_INT(-1, protocore_ssh_sig_build_data(&f, 7u, DATA, 9u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, protocore_ssh_sig_build_data(&f, 7u, DATA, 8u, out, 16u, &olen));
    TEST_ASSERT_EQUAL_UINT32(8u, f.peer_window);
}

// A connection past the pool has no channels. Each table call on it refuses, and a reset of it changes nothing.
void test_a_connection_past_the_pool_has_no_channels(void)
{
    SshConnectionV.chan.slot = MAX_SSH_CONNS;
    SshConnection.channel_init(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, chan_alloc(MAX_SSH_CONNS));
    SshConnectionV.chan.slot = MAX_SSH_CONNS;
    SshConnectionV.chan.id = 0u;
    SshConnection.chan_by_id(protocore_ssh_connection_span());
    TEST_ASSERT_NULL(SshConnectionV.found);
    embed_u8 out[128];
    SshConnectionV.chan.slot = MAX_SSH_CONNS;
    SshConnectionV.fwd.conn_addr = "127.0.0.1";
    SshConnectionV.fwd.orig_addr = "192.0.2.1";
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = EMBED_SIZEOF(out);
    SshConnection.channel_open_forwarded(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
}

// RFC 4254 sec 5.1: a channel table with no free entry refuses a new channel. An open of a forwarded channel then
// refuses too. An open with no connected or originator address refuses.
void test_sec5_1_a_full_channel_table_refuses_a_new_channel(void)
{
    embed_u8 out[128];
    for (int k = 0; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
    {
        TEST_ASSERT_EQUAL_INT(k, open_forwarded_to_client(out, EMBED_SIZEOF(out)));
    }
    TEST_ASSERT_EQUAL_INT(-1, chan_alloc(0));
    TEST_ASSERT_EQUAL_INT(-1, open_forwarded_to_client(out, EMBED_SIZEOF(out)));
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    SshConnectionV.chan.slot = 0;
    SshConnectionV.fwd.conn_addr = EMBED_NULL;
    SshConnectionV.fwd.orig_addr = "192.0.2.1";
    SshConnection.channel_open_forwarded(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
    SshConnectionV.fwd.conn_addr = "127.0.0.1";
    SshConnectionV.fwd.orig_addr = EMBED_NULL;
    SshConnection.channel_open_forwarded(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
}

// A global request of the name @p name on connection @p slot (RFC 4254 sec 4). It has the want-reply octet
// @p want_reply when that is 0 or 1. It has the address @p addr when that holds an address, and the port @p port when
// that is 0 or more. The call gives the result of the handler.
static int global_request(embed_u8 slot, const char *name, int want_reply, const char *addr, embed_i32 port,
                          embed_u8 *out, embed_word cap, embed_word *out_len)
{
    static embed_u8 pkt[128];
    embed_word n = 0;
    pkt[n++] = SSH_MSG_GLOBAL_REQUEST;
    n += put_string(pkt + n, name);
    if (want_reply >= 0)
    {
        pkt[n++] = (embed_u8)want_reply;
    }
    if (addr != EMBED_NULL)
    {
        n += put_string(pkt + n, addr);
    }
    if (port >= 0)
    {
        wr_u32(pkt + n, (embed_u32)port);
        n += 4u;
    }
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = n;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = cap;
    SshConnection.global_request_handle(protocore_ssh_connection_span());
    *out_len = SshConnectionV.chan.out_len;
    return SshConnectionV.i32;
}

static int s_rfwd_answer;
static embed_u16 s_rfwd_port;

static int rfwd_hook(embed_u8 slot, const char *bind_addr, embed_word addr_len, embed_u16 bind_port)
{
    (void)slot;
    (void)bind_addr;
    (void)addr_len;
    s_rfwd_port = bind_port;
    return s_rfwd_answer;
}

static void rfwd_hooks_install(SshRemoteForwardOpenCb open, SshRemoteForwardCancelCb cancel)
{
    SshConnectionV.rforward_open_cb = open;
    SshConnection.set_rforward_open_cb(protocore_ssh_connection_span());
    SshConnectionV.rforward_cancel_cb = cancel;
    SshConnection.set_rforward_cancel_cb(protocore_ssh_connection_span());
}

// RFC 4254 sec 4: a global request that this end does not know draws REQUEST_FAILURE when the peer wants a reply, and
// no message if not. A request past the pool, of the wrong type, or that stops early is an error.
void test_sec4_an_unknown_global_request_fails(void)
{
    embed_u8 out[16];
    embed_word olen = 9u;
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "keepalive@example", 1, EMBED_NULL, -1, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(1u, olen);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "keepalive@example", 0, EMBED_NULL, -1, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(0u, olen);
    TEST_ASSERT_EQUAL_INT(-1, global_request(0, "keepalive@example", 1, EMBED_NULL, -1, out, 0u, &olen));
    TEST_ASSERT_EQUAL_INT(-1,
                          global_request(0, "keepalive@example", -1, EMBED_NULL, -1, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, global_request(MAX_SSH_CONNS, "x", 1, EMBED_NULL, -1, out, EMBED_SIZEOF(out), &olen));

    static const embed_u8 WRONG[] = {SSH_MSG_CHANNEL_DATA};
    static const embed_u8 CUT[] = {SSH_MSG_GLOBAL_REQUEST, 0u, 0u, 0u, 9u};
    const embed_u8 *const bodies[] = {WRONG, CUT, CUT};
    const embed_word lens[] = {EMBED_SIZEOF(WRONG), EMBED_SIZEOF(CUT), 0u};
    for (embed_word k = 0u; k < 3u; k++)
    {
        SshConnectionV.chan.slot = 0;
        SshConnectionV.chan.payload = bodies[k];
        SshConnectionV.chan.len = lens[k];
        SshConnectionV.chan.out = out;
        SshConnectionV.chan.cap = EMBED_SIZEOF(out);
        SshConnection.global_request_handle(protocore_ssh_connection_span());
        TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
    }
}

// RFC 4254 sec 7.1: a tcpip-forward or cancel-tcpip-forward needs an address and a port. With no owner, or an owner
// that refuses, the request fails. A forward to port 0 gets the port that the owner chose. A forward to a named port
// and a cancel get a bare success.
void test_sec7_1_a_remote_forward_request_goes_to_its_owner(void)
{
    embed_u8 out[16];
    embed_word olen = 0;
    rfwd_hooks_install(EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(-1, global_request(0, "tcpip-forward", 1, EMBED_NULL, -1, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, global_request(0, "tcpip-forward", 1, "0.0.0.0", -1, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "0.0.0.0", 22, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_INT(0,
                          global_request(0, "cancel-tcpip-forward", 1, "0.0.0.0", 22, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_INT(0,
                          global_request(0, "cancel-tcpip-forward", 0, "0.0.0.0", 22, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(0u, olen);
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forwarX", 1, "0.0.0.0", 22, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(0,
                          global_request(0, "cancel-tcpip-forwarX", 1, "0.0.0.0", 22, out, EMBED_SIZEOF(out), &olen));

    rfwd_hooks_install(rfwd_hook, rfwd_hook);
    s_rfwd_answer = 4000;
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "0.0.0.0", 0, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(5u, olen);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, out[0]);
    TEST_ASSERT_EQUAL_UINT32(4000u, rd_u32(out + 1));
    TEST_ASSERT_EQUAL_INT(-1, global_request(0, "tcpip-forward", 1, "0.0.0.0", 0, out, 4u, &olen));
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "0.0.0.0", 2222, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(1u, olen);
    TEST_ASSERT_EQUAL_UINT16(2222u, s_rfwd_port);
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 0, "0.0.0.0", 2222, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(0u, olen);
    s_rfwd_answer = 0;
    TEST_ASSERT_EQUAL_INT(0,
                          global_request(0, "cancel-tcpip-forward", 1, "0.0.0.0", 2222, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(1u, olen);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, out[0]);
    s_rfwd_answer = -1;
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "0.0.0.0", 2222, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, out[0]);
    rfwd_hooks_install(EMBED_NULL, EMBED_NULL);
}

// A CHANNEL_OPEN of the type @p type on connection @p slot, with the host 10.0.0.5 and the port 8080 after the window
// fields. The open stops after @p len octets when that is under the whole length. The reply is in @p out.
static int channel_open(embed_u8 slot, const char *type, embed_word len, embed_u8 *out, embed_word cap)
{
    static embed_u8 pkt[96];
    embed_word n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_OPEN;
    n += put_string(pkt + n, type);
    wr_u32(pkt + n, 7u);
    wr_u32(pkt + n + 4, 65536u);
    wr_u32(pkt + n + 8, 32768u);
    n += 12;
    n += put_string(pkt + n, "10.0.0.5");
    wr_u32(pkt + n, 8080u);
    n += 4;
    embed_word olen = 0;
    return channel_handle_open(slot, pkt, (len < n) ? len : n, out, &olen, cap);
}

static int s_open_answer;

static int open_hook(embed_u8 slot, embed_u32 channel, const char *addr, embed_word addr_len, embed_u16 port)
{
    (void)slot;
    (void)channel;
    (void)addr;
    (void)addr_len;
    (void)port;
    return s_open_answer;
}

static void open_hook_install(SshForwardOpenCb hook)
{
    SshConnectionV.forward_open_cb = hook;
    SshConnection.set_forward_open_cb(protocore_ssh_connection_span());
}

// RFC 4254 sec 5.1: an open past the pool, of the wrong type, or that stops before its window fields is an error. A
// channel type that this end does not serve fails with reason 3. A direct-tcpip open that stops before its host or port
// is an error.
void test_sec5_1_a_bad_channel_open_is_refused(void)
{
    embed_u8 out[64];
    TEST_ASSERT_EQUAL_INT(-1, channel_open(MAX_SSH_CONNS, "session", 99u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(-1, channel_open(0, "session", 0u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(-1, channel_open(0, "session", 6u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(-1, channel_open(0, "session", 1u + 11u + 11u, out, EMBED_SIZEOF(out)));
    static const embed_u8 WRONG[] = {SSH_MSG_CHANNEL_DATA};
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(-1, channel_handle_open(0, WRONG, EMBED_SIZEOF(WRONG), out, &olen, EMBED_SIZEOF(out)));

    const char *const unknown[] = {"x", "sessioX", "direct-tcpiX", "forwarded-tcpiX"};
    for (embed_word k = 0u; k < EMBED_SIZEOF(unknown) / EMBED_SIZEOF(unknown[0]); k++)
    {
        TEST_ASSERT_EQUAL_INT(0, channel_open(0, unknown[k], 99u, out, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, out[0]);
        TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_UNKNOWN_CHANNEL_TYPE, rd_u32(out + 5));
    }

    open_hook_install(open_hook);
    s_open_answer = 0;
    TEST_ASSERT_EQUAL_INT(-1, channel_open(0, "direct-tcpip", 1u + 16u + 12u + 6u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(-1, channel_open(0, "direct-tcpip", 1u + 16u + 12u + 12u + 3u, out, EMBED_SIZEOF(out)));
    open_hook_install(EMBED_NULL);
}

// RFC 4254 sec 5.1: past the number of sessions of a connection, or with no free channel, an open fails with reason 4,
// resource shortage.
void test_sec5_1_an_open_with_no_free_channel_fails(void)
{
    embed_u8 out[64];
    for (unsigned k = 0u; k < PROTOCORE_SSH_MAX_SESSIONS; k++)
    {
        TEST_ASSERT_EQUAL_INT(0, channel_open(0, "session", 99u, out, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, out[0]);
    }
    TEST_ASSERT_EQUAL_INT(0, channel_open(0, "session", 99u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_RESOURCE_SHORTAGE, rd_u32(out + 5));

    open_hook_install(open_hook);
    s_open_answer = 0;
#if PROTOCORE_SSH_MAX_SESSIONS < PROTOCORE_SSH_MAX_CHANNELS
    for (unsigned k = PROTOCORE_SSH_MAX_SESSIONS; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
    {
        TEST_ASSERT_EQUAL_INT(0, channel_open(0, "direct-tcpip", 99u, out, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, out[0]);
    }
#endif
    TEST_ASSERT_EQUAL_INT(0, channel_open(0, "direct-tcpip", 99u, out, EMBED_SIZEOF(out)));
    open_hook_install(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_RESOURCE_SHORTAGE, rd_u32(out + 5));
}

// RFC 4254 sec 5.1: a confirmation or a failure past the pool, of the wrong type, or for a channel past the table is an
// error.
void test_sec5_1_a_bad_open_answer_is_refused(void)
{
    embed_u8 pkt[17] = {0};
    for (embed_word k = 0u; k < 2u; k++)
    {
        const embed_u8 type = (k == 0u) ? SSH_MSG_CHANNEL_OPEN_CONFIRMATION : SSH_MSG_CHANNEL_OPEN_FAILURE;
        int (*const answer)(const embed_u8 *, embed_word) = (k == 0u) ? open_confirm : open_failure;
        pkt[0] = type;
        wr_u32(pkt + 1, PROTOCORE_SSH_MAX_CHANNELS);
        TEST_ASSERT_EQUAL_INT(-1, answer(pkt, EMBED_SIZEOF(pkt)));
        wr_u32(pkt + 1, 0u);
        pkt[0] = SSH_MSG_CHANNEL_DATA;
        TEST_ASSERT_EQUAL_INT(-1, answer(pkt, EMBED_SIZEOF(pkt)));
        pkt[0] = type;
        SshConnectionV.chan.slot = MAX_SSH_CONNS;
        SshConnectionV.chan.payload = pkt;
        SshConnectionV.chan.len = EMBED_SIZEOF(pkt);
        if (k == 0u)
        {
            SshConnection.channel_handle_open_confirm(protocore_ssh_connection_span());
        }
        else
        {
            SshConnection.channel_handle_open_failure(protocore_ssh_connection_span());
        }
        TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
    }
}

// RFC 4254 sec 6.2 and sec 6.7: each parse needs a request to fill.
void test_sec6_each_pty_parse_needs_a_request(void)
{
    embed_u8 p[64];
    const embed_word n = build_pty(p, "xterm", 5u, 80u, 24u, 0u, 0u, "", 0u);
    TEST_ASSERT_FALSE(pty_req_parse(p, n, 0u, EMBED_NULL));
    TEST_ASSERT_FALSE(window_change_parse(p, n, 0u, EMBED_NULL));
}

// A CHANNEL_DATA of @p dlen octets on the channel @p local of connection @p slot (RFC 4254 sec 5.2). The message stops
// after @p len octets. The handler writes its reply into @p out.
static int channel_data(embed_u8 slot, embed_u32 local, embed_u32 dlen, embed_word len, embed_u8 *out, embed_word cap,
                        embed_word *out_len)
{
    static embed_u8 pkt[16u + SSH_CHAN_WINDOW];
    pkt[0] = SSH_MSG_CHANNEL_DATA;
    wr_u32(pkt + 1, local);
    wr_u32(pkt + 5, dlen);
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = len;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = cap;
    SshConnection.channel_handle_data(protocore_ssh_connection_span());
    *out_len = SshConnectionV.chan.out_len;
    return SshConnectionV.i32;
}

static embed_word s_data_octets;

static void data_hook(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    (void)slot;
    (void)channel;
    (void)data;
    s_data_octets += len;
}

// RFC 4254 sec 5.2: data past the pool, of the wrong type, or that stops early is an error. Data for a channel that is
// not open, or past the window, is an error too. Data of no octets reaches no hook.
void test_sec5_2_bad_channel_data_is_refused(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 out[16];
    embed_word olen = 0;
    channel_set_data_cb(data_hook);
    s_data_octets = 0u;
    TEST_ASSERT_EQUAL_INT(-1, channel_data(MAX_SSH_CONNS, local, 4u, 13u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, channel_data(0, local, 4u, 0u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, channel_data(0, local, 4u, 4u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, channel_data(0, local, 4u, 12u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, channel_data(0, local + 1u, 4u, 13u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_INT(-1, channel_data(0, local, PROTOCORE_SSH_SESSION_WINDOW + 1u,
                                           9u + PROTOCORE_SSH_SESSION_WINDOW + 1u, out, EMBED_SIZEOF(out), &olen));
    static const embed_u8 WRONG[] = {SSH_MSG_CHANNEL_EOF, 0u, 0u, 0u, 0u};
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = WRONG;
    SshConnectionV.chan.len = EMBED_SIZEOF(WRONG);
    SshConnection.channel_handle_data(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
    TEST_ASSERT_EQUAL_INT(0, channel_data(0, local, 0u, 9u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(0u, s_data_octets);
    channel_set_data_cb(EMBED_NULL);
}

// RFC 4254 sec 5.2: the data of a session goes to the application, and the data of a direct-tcpip channel goes to the
// forward. Below half of the window, this end refills it with a WINDOW_ADJUST when the reply fits.
void test_sec5_2_channel_data_reaches_its_owner_and_draws_a_refill(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 out[16];
    embed_word olen = 99u;
    s_data_octets = 0u;
    TEST_ASSERT_EQUAL_INT(0, channel_data(0, local, 4u, 13u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(0u, s_data_octets);
    channel_set_data_cb(data_hook);
    TEST_ASSERT_EQUAL_INT(0, channel_data(0, local, 4u, 13u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(4u, s_data_octets);
    TEST_ASSERT_EQUAL_size_t(0u, olen);
    const embed_u32 half = PROTOCORE_SSH_SESSION_WINDOW / 2u;
    TEST_ASSERT_EQUAL_INT(0, channel_data(0, local, half, 9u + half, out, 8u, &olen));
    TEST_ASSERT_EQUAL_size_t(0u, olen);
    TEST_ASSERT_EQUAL_INT(0, channel_data(0, local, 4u, 13u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(9u, olen);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_WINDOW_ADJUST, out[0]);
    channel_set_data_cb(EMBED_NULL);

    // A build can have a pool of one channel. Thus the case frees the pool before the next open.
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    open_hook_install(open_hook);
    s_open_answer = 0;
    embed_u8 reply[64];
    TEST_ASSERT_EQUAL_INT(0, channel_open(0, "direct-tcpip", 99u, reply, EMBED_SIZEOF(reply)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, reply[0]);
    const embed_u32 bridge = rd_u32(reply + 5);
    open_hook_install(EMBED_NULL);
    SshConnectionV.forward_data_cb = EMBED_NULL;
    SshConnection.set_forward_data_cb(protocore_ssh_connection_span());
    s_data_octets = 0u;
    TEST_ASSERT_EQUAL_INT(0, channel_data(0, bridge, 4u, 13u, out, EMBED_SIZEOF(out), &olen));
    SshConnectionV.forward_data_cb = data_hook;
    SshConnection.set_forward_data_cb(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, channel_data(0, bridge, 4u, 13u, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(4u, s_data_octets);
    SshConnectionV.forward_data_cb = EMBED_NULL;
    SshConnection.set_forward_data_cb(protocore_ssh_connection_span());
}

#if PROTOCORE_ENABLE_SSH_SFTP || PROTOCORE_ENABLE_SSH_SCP
// Install @p hook as the data hook of each file service of the build.
static void service_data_hooks_install(SshChannelDataCb hook)
{
#if PROTOCORE_ENABLE_SSH_SFTP
    SshConnectionV.sftp_data_cb = hook;
    SshConnection.set_sftp_data_cb(protocore_ssh_connection_span());
#endif
#if PROTOCORE_ENABLE_SSH_SCP
    SshConnectionV.scp_data_cb = hook;
    SshConnection.set_scp_data_cb(protocore_ssh_connection_span());
#endif
}
#endif

// RFC 4254 sec 6.5: the data of a channel that a service claimed goes to that service, and not to the application.
void test_sec6_5_the_data_of_a_claimed_channel_goes_to_its_service(void)
{
#if PROTOCORE_ENABLE_SSH_SFTP || PROTOCORE_ENABLE_SSH_SCP
    const SshChanService services[] = {
#if PROTOCORE_ENABLE_SSH_SFTP
        SSH_CHAN_SERVICE_SFTP,
#endif
#if PROTOCORE_ENABLE_SSH_SCP
        SSH_CHAN_SERVICE_SCP,
#endif
    };
    embed_u8 out[16];
    embed_word olen = 0;
    channel_set_data_cb(data_hook);
    for (embed_word k = 0u; k < EMBED_SIZEOF(services) / EMBED_SIZEOF(services[0]); k++)
    {
        SshConnectionV.chan.slot = 0;
        SshConnection.channel_init(protocore_ssh_connection_span());
        const embed_u32 local = open_session(7u, 32768u);
        SshConnectionV.chan.slot = 0;
        SshConnectionV.chan.channel = local;
        SshConnectionV.chan.service = services[k];
        SshConnection.channel_bind_service(protocore_ssh_connection_span());
        TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
        s_data_octets = 0u;
        TEST_ASSERT_EQUAL_INT(0, channel_data(0, local, 4u, 13u, out, EMBED_SIZEOF(out), &olen));
        TEST_ASSERT_EQUAL_size_t(0u, s_data_octets);
        service_data_hooks_install(data_hook);
        TEST_ASSERT_EQUAL_INT(0, channel_data(0, local, 4u, 13u, out, EMBED_SIZEOF(out), &olen));
        TEST_ASSERT_EQUAL_size_t(4u, s_data_octets);
        service_data_hooks_install(EMBED_NULL);
    }
    channel_set_data_cb(EMBED_NULL);
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.channel = 99u;
    SshConnection.channel_bind_service(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
#else
    TEST_IGNORE_MESSAGE("the build has no SFTP or SCP service");
#endif
}

// Give the result of the handler @p handle on a message of @p len octets that starts with the number @p type, on
// connection @p slot.
static int handle_message(void (*handle)(const embed_u8 *), embed_u8 slot, embed_u8 type, embed_word len)
{
    static embed_u8 pkt[32];
    static embed_u8 out[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = pkt, .val = 0, .bytes = EMBED_SIZEOF(pkt));
    pkt[0] = type;
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = len;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = EMBED_SIZEOF(out);
    handle(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

// RFC 4254 sec 5: a request, extended data, a window adjust or a close past the pool or of the wrong type is an error.
// A close that stops early, or for a channel that is not open, is an error too.
void test_sec5_each_channel_message_past_the_pool_or_of_the_wrong_type_fails(void)
{
    const struct
    {
        void (*handle)(const embed_u8 *);
        embed_u8 type;
    } messages[] = {
        {SshConnection.channel_handle_request, SSH_MSG_CHANNEL_REQUEST},
        {SshConnection.channel_handle_extended_data, SSH_MSG_CHANNEL_EXTENDED_DATA},
        {SshConnection.channel_handle_window_adjust, SSH_MSG_CHANNEL_WINDOW_ADJUST},
        {SshConnection.channel_handle_close, SSH_MSG_CHANNEL_CLOSE},
    };
    for (embed_word k = 0u; k < EMBED_SIZEOF(messages) / EMBED_SIZEOF(messages[0]); k++)
    {
        TEST_ASSERT_EQUAL_INT(-1, handle_message(messages[k].handle, MAX_SSH_CONNS, messages[k].type, 32u));
        TEST_ASSERT_EQUAL_INT(-1, handle_message(messages[k].handle, 0, SSH_MSG_IGNORE, 32u));
        TEST_ASSERT_EQUAL_INT(-1, handle_message(messages[k].handle, 0, messages[k].type, 0u));
    }
    TEST_ASSERT_EQUAL_INT(-1, handle_message(SshConnection.channel_handle_close, 0, SSH_MSG_CHANNEL_CLOSE, 4u));
    TEST_ASSERT_EQUAL_INT(-1, handle_message(SshConnection.channel_handle_close, 0, SSH_MSG_CHANNEL_CLOSE, 5u));
}

// RFC 4254 sec 5.3: an EOF or a CLOSE for a connection past the pool, or that does not fit the buffer, builds nothing.
void test_sec5_3_eof_and_close_builds_refuse_what_they_cannot_write(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(-1, channel_build_eof(MAX_SSH_CONNS, local, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(-1, channel_build_close(MAX_SSH_CONNS, local, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(-1, channel_build_eof(0, local, out, &olen, 4u));
    TEST_ASSERT_EQUAL_INT(-1, channel_build_close(0, local, out, &olen, 4u));
    TEST_ASSERT_TRUE(ssh_chan[0][local].open);
    TEST_ASSERT_FALSE(ssh_chan[0][local].eof_sent);
    TEST_ASSERT_FALSE(ssh_chan[0][local].close_sent);
}

// RFC 4254 sec 6: a request type that differs from a known one in its last octet is not that request, and draws
// CHANNEL_FAILURE. A pty-req that stops early fails even with a terminal to give. A window-change that stops early
// changes no pty.
void test_sec6_a_request_that_is_near_a_known_one_fails(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    const char *const close_names[] = {"shelX", "exeX", "enX", "pty-reX", "window-changX"};
    for (embed_word k = 0u; k < EMBED_SIZEOF(close_names) / EMBED_SIZEOF(close_names[0]); k++)
    {
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, close_names[k], EMBED_NULL, 0u));
    }
    install_pty_hooks(pty_hook, resize_hook);
    s_pty_answer = EMBED_TRUE;
    static const embed_u8 SHORT[4] = {0u, 0u, 0u, 9u};
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "pty-req", SHORT, EMBED_SIZEOF(SHORT)));
    TEST_ASSERT_EQUAL_UINT32(0u, s_pty_calls);
    embed_u32 dims[4];
    embed_u8 pty[64];
    const embed_word n = build_pty(pty, "xterm", 5u, 80u, 24u, 0u, 0u, "", 0u);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_SUCCESS, request_reply(local, "pty-req", pty, n));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_FAILURE, request_reply(local, "window-change", SHORT, EMBED_SIZEOF(SHORT)));
    TEST_ASSERT_TRUE(channel_pty(local, dims));
    TEST_ASSERT_EQUAL_UINT32(80u, dims[0]);
    TEST_ASSERT_EQUAL_UINT32(0u, s_resize_calls);
    install_pty_hooks(EMBED_NULL, EMBED_NULL);
}

// RFC 4254 sec 5.2: extended data below half of the window draws no WINDOW_ADJUST when the reply does not fit.
void test_sec5_2_extended_data_with_no_room_for_a_refill_sends_none(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 out[16];
    embed_word olen = 99u;
    const embed_u32 most = (PROTOCORE_SSH_SESSION_WINDOW / 4u) * 3u;
    TEST_ASSERT_EQUAL_INT(0, extended_data(local, most, 13u + most, out, 8u, &olen));
    TEST_ASSERT_EQUAL_size_t(0u, olen);
}

// Build a CHANNEL_DATA of @p len octets on the channel @p local of connection @p slot. The call gives the result.
static int build_data(embed_u8 slot, embed_u32 local, embed_word len, embed_u8 *out, embed_word cap)
{
    static const embed_u8 DATA[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.channel = local;
    SshConnectionV.chan.data = DATA;
    SshConnectionV.chan.len = len;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = cap;
    SshConnection.channel_build_data(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

// RFC 4254 sec 5.2: data goes out only on an open channel of a connection in the pool, and inside the window.
void test_sec5_2_data_goes_out_only_on_an_open_channel(void)
{
    const embed_u32 local = open_session(7u, 4u);
    embed_u8 out[32];
    TEST_ASSERT_EQUAL_INT(0, build_data(0, local, 4u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_DATA, out[0]);
    TEST_ASSERT_EQUAL_INT(-1, build_data(0, local, 1u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(-1, build_data(0, local + 1u, 1u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(-1, build_data(MAX_SSH_CONNS, local, 1u, out, EMBED_SIZEOF(out)));
}

#if PROTOCORE_SSH_PORT_FORWARD
// Bind SSH entry 0 to an accepted socket on the real stack of the host link.
static void stream_claim(void)
{
    host_peer_begin();
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 2222;
    TcpListenerV.bind.proto = PROTO_NONE;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListenerV.bind.idle_ms = 0u;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_connect(2222u));
    ssh_pkt_init(0);
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
    SshNetworkV.ssh_slot = 0;
    SshNetworkV.handle = 0;
    SshNetworkV.stream.kind = SSH_STREAM_ACCEPTED;
    SshNetwork.claim(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT(0, SshNetworkV.i32);
}

// Put a forwarded-tcpip CHANNEL_OPEN on the stream of connection 0. The call gives the result.
static int send_open_forwarded(void)
{
    SshConnectionV.chan.slot = 0;
    SshConnectionV.fwd.conn_addr = "127.0.0.1";
    SshConnectionV.fwd.conn_port = 2022u;
    SshConnectionV.fwd.orig_addr = "192.0.2.1";
    SshConnectionV.fwd.orig_port = 50000u;
    SshConnection.channel_send_open_forwarded(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}

// Run the send @p send on the channel @p local of connection 0, and give the result.
static int send_on(void (*send)(const embed_u8 *), embed_u32 local)
{
    static const embed_u8 DATA[4] = {1u, 2u, 3u, 4u};
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.channel = local;
    SshConnectionV.chan.data = DATA;
    SshConnectionV.chan.len = EMBED_SIZEOF(DATA);
    SshConnectionV.chan.exit_status = 3u;
    send(protocore_ssh_connection_span());
    return SshConnectionV.i32;
}
#endif

// RFC 4254 sec 5.2, sec 5.3 and sec 6.10: data, EOF, CLOSE and exit-status go on the stream of an open channel. A
// forwarded-tcpip open gives the channel that it took. A channel that is not open, a full channel table, or a
// connection with no stream sends nothing and fails.
void test_s5_each_send_puts_its_message_on_the_stream(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    const embed_u32 local = open_session(7u, 32768u);
    TEST_ASSERT_EQUAL_INT(4, send_on(SshConnection.channel_send_data, local));
    TEST_ASSERT_EQUAL_INT(0, send_on(SshConnection.channel_send_exit_status, local));
    TEST_ASSERT_EQUAL_INT(0, send_on(SshConnection.channel_send_eof, local));
    TEST_ASSERT_EQUAL_INT(0, send_on(SshConnection.channel_send_close, local));
    void (*const sends[])(const embed_u8 *) = {SshConnection.channel_send_data, SshConnection.channel_send_exit_status,
                                               SshConnection.channel_send_eof, SshConnection.channel_send_close};
    for (embed_word k = 0u; k < EMBED_SIZEOF(sends) / EMBED_SIZEOF(sends[0]); k++)
    {
        TEST_ASSERT_EQUAL_INT(-1, send_on(sends[k], local + 1u));
    }

    // Each forwarded open gives the channel that it took, and not the connection number. A full table gives -1.
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    for (int k = 0; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
    {
        TEST_ASSERT_EQUAL_INT(k, send_open_forwarded());
    }
    TEST_ASSERT_EQUAL_INT(-1, send_open_forwarded());

    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    const embed_u32 again = open_session(7u, 32768u);
    TEST_ASSERT_EQUAL_INT(-1, send_on(SshConnection.channel_send_data, again));
    TEST_ASSERT_EQUAL_INT(-1, send_on(SshConnection.channel_send_exit_status, again));
    TEST_ASSERT_EQUAL_INT(-1, send_open_forwarded());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.1: the forward owner refuses a second forward of one port, and a forward past its tables. A cancel of
// a port with no forward fails, and a cancel of a forwarded port succeeds. A reset of the connection ends each of its
// forwards.
void test_s7_1_the_forward_owner_refuses_what_it_cannot_bind(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    SshForward.begin(EMBED_NULL);
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "0.0.0.0", 2022, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, out[0]);
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "0.0.0.0", 2022, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, out[0]);
    embed_bool refused = EMBED_FALSE;
    for (embed_i32 port = 2030; port < 2030 + PROTOCORE_SSH_RFWD_MAX + 1 && !refused; port++)
    {
        TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "0.0.0.0", port, out, EMBED_SIZEOF(out), &olen));
        refused = (embed_bool)(out[0] == SSH_MSG_REQUEST_FAILURE);
    }
    TEST_ASSERT_TRUE_MESSAGE(refused, "a forward past the tables was granted");

    TEST_ASSERT_EQUAL_INT(0,
                          global_request(0, "cancel-tcpip-forward", 1, "0.0.0.0", 2999, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_INT(0,
                          global_request(0, "cancel-tcpip-forward", 1, "0.0.0.0", 2022, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, out[0]);

    // Each of the two listeners of \"localhost\" names the one binding
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "localhost", 2022, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, out[0]);
    unsigned named = 0u;
    for (embed_u8 listener = 0u; listener < MAX_LISTENERS; listener++)
    {
        SshConnectionV.fwd.listener_idx = listener;
        SshConnection.forward_binding(protocore_ssh_connection_span());
        named += (SshConnectionV.ok && SshConnectionV.fwd.bind_port == 2022u) ? 1u : 0u;
    }
    TEST_ASSERT_EQUAL_UINT(2u, named);

    SshConnectionV.fwd.listener_idx = 0xFFu;
    SshConnection.forward_binding(protocore_ssh_connection_span());
    TEST_ASSERT_FALSE(SshConnectionV.ok);

    SshConnectionV.fwd.slot = 0;
    SshConnection.forward_reset(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0,
                          global_request(0, "cancel-tcpip-forward", 1, "0.0.0.0", 2030, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, out[0]);
    rfwd_hooks_install(EMBED_NULL, EMBED_NULL);
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 4 and sec 5.1: after authentication, the dispatch answers a global request and a channel open on the
// stream. A request that wants no reply sends nothing. A malformed request or open ends the connection.
void test_dispatch_answers_a_global_request_and_an_open_after_authentication(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    ssh_sess[0].authed = EMBED_TRUE;
    static embed_u8 pkt[64];
    embed_word n = 0;
    pkt[n++] = SSH_MSG_GLOBAL_REQUEST;
    n += put_string(pkt + n, "keepalive@example");
    pkt[n++] = 1u;
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_GLOBAL_REQUEST, pkt, n));
    pkt[n - 1u] = 0u;
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_GLOBAL_REQUEST, pkt, n));
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_GLOBAL_REQUEST, pkt, 3u));

    n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_OPEN;
    n += put_string(pkt + n, "session");
    wr_u32(pkt + n, 7u);
    wr_u32(pkt + n + 4, 32768u);
    wr_u32(pkt + n + 8, 32768u);
    n += 12;
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_OPEN, pkt, n));
    TEST_ASSERT_TRUE(ssh_chan[0][0].open);
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_CHANNEL_OPEN, pkt, 5u));
    ssh_sess[0].authed = EMBED_FALSE;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.2: the answer of the client to a forwarded channel with no bridge changes no bridge. A bridge call for
// a socket with no bridge does nothing.
void test_s7_2_an_answer_or_a_socket_with_no_bridge_changes_nothing(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    SshForward.begin(EMBED_NULL);
    embed_u8 out[128];
    const int local = open_forwarded_to_client(out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(local >= 0);
    embed_u8 pkt[17];
    pkt[0] = SSH_MSG_CHANNEL_OPEN_CONFIRMATION;
    wr_u32(pkt + 1, (embed_u32)local);
    wr_u32(pkt + 5, 33u);
    wr_u32(pkt + 9, 1000u);
    wr_u32(pkt + 13, 500u);
    TEST_ASSERT_EQUAL_INT(0, open_confirm(pkt, EMBED_SIZEOF(pkt)));
    SshConnectionV.fwd.conn_slot = 0;
    SshConnection.rfwd_bridge_data(protocore_ssh_connection_span());
    SshConnection.rfwd_bridge_close(protocore_ssh_connection_span());
    SshConnection.rfwd_bridge_poll(protocore_ssh_connection_span());
    TEST_ASSERT_TRUE(ssh_chan[0][local].open);
    SshConnectionV.forward_confirm_cb = EMBED_NULL;
    SshConnection.set_forward_confirm_cb(protocore_ssh_connection_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// The connection of the peer to the forwarded port, and the state of the key exchange window when it arrives.
static int rfwd_conn;
static embed_bool rfwd_window;

// Forward port 2022 for SSH connection 0, then connect to it. The call gives the forwarded-tcpip channel that waits for
// the answer of the client, or -1.
static int rfwd_bridge_pending(void)
{
    stream_claim();
    SshServer.rfwd_proto_handler(protocore_ssh_server_span());
    Protocols.register_builtins(protocore_session_span());
    SshForward.begin(EMBED_NULL);
    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "0.0.0.0", 2022, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, out[0]);
    ssh_sess[0].kexinit_sent = rfwd_window;
    rfwd_conn = host_peer_connect(2022u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, rfwd_conn);
    Session.tick(protocore_session_span());
    host_peer_pump();
    for (int k = 0; k < PROTOCORE_SSH_MAX_CHANNELS; k++)
    {
        if (ssh_chan[0][k].pending && ssh_chan[0][k].type == SSH_CHAN_FORWARDED_TCPIP)
        {
            return k;
        }
    }
    return -1;
}

// The answer of the client to the forwarded channel @p ch: a confirmation when @p ok, a failure if not.
static int rfwd_answer(int ch, embed_bool ok)
{
    embed_u8 pkt[17];
    pkt[0] = ok ? SSH_MSG_CHANNEL_OPEN_CONFIRMATION : SSH_MSG_CHANNEL_OPEN_FAILURE;
    wr_u32(pkt + 1, (embed_u32)ch);
    wr_u32(pkt + 5, 9u);
    wr_u32(pkt + 9, 32768u);
    wr_u32(pkt + 13, 32768u);
    return ok ? open_confirm(pkt, EMBED_SIZEOF(pkt)) : open_failure(pkt, EMBED_SIZEOF(pkt));
}

// Remove the forward of port 2022 and give back SSH entry 0.
static void rfwd_bridge_end(void)
{
    SshConnectionV.fwd.slot = 0;
    SshConnection.forward_reset(protocore_ssh_connection_span());
    rfwd_hooks_install(EMBED_NULL, EMBED_NULL);
    SshConnectionV.forward_confirm_cb = EMBED_NULL;
    SshConnection.set_forward_confirm_cb(protocore_ssh_connection_span());
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
}
#endif

// RFC 4254 sec 7.2: a client that refuses the forwarded channel ends its bridge. The data of the client on a channel
// that waits goes nowhere. A poll of a confirmed bridge whose channel closed ends the bridge. A close of the socket
// sends EOF and CLOSE on the channel. A reset of the connection ends each bridge that stays open.
void test_s7_2_a_remote_forward_bridge_ends_with_its_channel_or_its_socket(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    int ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE_MESSAGE(ch >= 0, "the connection to the forwarded port opened no channel");
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_FALSE));
    TEST_ASSERT_FALSE(ssh_chan[0][ch].pending);
    rfwd_bridge_end();

    ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    embed_u8 out[16];
    embed_word olen = 0;
    ssh_chan[0][ch].open = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(0, channel_data(0, (embed_u32)ch, 4u, 13u, out, EMBED_SIZEOF(out), &olen));
    ssh_chan[0][ch].open = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        SshConnectionV.fwd.conn_slot = slot;
        SshConnection.rfwd_bridge_poll(protocore_ssh_connection_span());
    }
    ssh_chan[0][ch].open = EMBED_FALSE;
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        SshConnectionV.fwd.conn_slot = slot;
        SshConnection.rfwd_bridge_poll(protocore_ssh_connection_span());
    }
    rfwd_bridge_end();

    ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        SshConnectionV.fwd.conn_slot = slot;
        SshConnection.rfwd_bridge_close(protocore_ssh_connection_span());
    }
    TEST_ASSERT_TRUE(ssh_chan[0][ch].eof_sent);
    TEST_ASSERT_TRUE(ssh_chan[0][ch].close_sent);
    rfwd_bridge_end();

    ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// Open or shut the key exchange window of connection 0 (RFC 4253 sec 7.1), as its KEXINIT and its NEWKEYS do.
static void kex_window(embed_bool open)
{
    ssh_sess[0].kexinit_sent = open;
}

// Pump the forwards of connection 0 one time.
static void pump(void)
{
    SshConnectionV.fwd.slot = 0;
    SshConnection.forward_pump(protocore_ssh_connection_span());
    host_peer_pump();
}

// Run the poll of each socket of a forwarded port one time, as the server does it.
static void bridges_poll(void)
{
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        ConnPoolV.slot = slot;
        ConnPool.proto_of(protocore_conn_pool_span());
        const embed_bool forwarded = (embed_bool)(ConnPoolV.proto == PROTO_SSH_RFWD);
        ConnPool.active(protocore_conn_pool_span());
        if (forwarded && ConnPoolV.ok)
        {
            SshConnectionV.fwd.conn_slot = slot;
            SshConnection.rfwd_bridge_poll(protocore_ssh_connection_span());
        }
    }
    host_peer_pump();
}
#endif

// RFC 4253 sec 7.1: between its KEXINIT and its NEWKEYS, an end sends no message of the connection protocol. A send in
// that window fails and changes nothing: the peer window, the EOF and the CLOSE of the channel stay as they were. The
// same send succeeds after the window.
void test_a_send_in_a_key_exchange_fails_and_changes_nothing(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    const embed_u32 local = open_session(7u, 32768u);
    const embed_u32 window = ssh_chan[0][local].flow.peer_window;
    const embed_u32 seq = ssh_pkt[0].seq_no_send;
    kex_window(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(-1, send_on(SshConnection.channel_send_data, local));
    TEST_ASSERT_EQUAL_INT(-1, send_on(SshConnection.channel_send_exit_status, local));
    TEST_ASSERT_EQUAL_INT(-1, send_on(SshConnection.channel_send_eof, local));
    TEST_ASSERT_EQUAL_INT(-1, send_on(SshConnection.channel_send_close, local));
    SshConnectionV.chan.signal_name = "TERM";
    TEST_ASSERT_EQUAL_INT(-1, send_on(SshConnection.channel_send_exit_signal, local));
    TEST_ASSERT_EQUAL_INT(-1, send_open_forwarded());
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(window, ssh_chan[0][local].flow.peer_window, "a refused send took peer window");
    TEST_ASSERT_FALSE_MESSAGE(ssh_chan[0][local].eof_sent, "a refused EOF counts as sent");
    TEST_ASSERT_FALSE_MESSAGE(ssh_chan[0][local].close_sent, "a refused CLOSE counts as sent");
    TEST_ASSERT_EQUAL_UINT32(seq, ssh_pkt[0].seq_no_send);

    kex_window(EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(4, send_on(SshConnection.channel_send_data, local));
    TEST_ASSERT_EQUAL_INT(0, send_on(SshConnection.channel_send_eof, local));
    TEST_ASSERT_EQUAL_INT(0, send_on(SshConnection.channel_send_close, local));
    TEST_ASSERT_EQUAL_UINT32(seq + 3u, ssh_pkt[0].seq_no_send);
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4253 sec 7.1 and RFC 4254 sec 5.2: octets that a target sends in a key exchange wait in its socket. They go to
// the peer after the exchange, all of them and one time. The EOF and the CLOSE of the channel wait also.
void test_the_octets_of_a_target_wait_for_the_end_of_a_key_exchange(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static const char PAGE[] = "the page of the target";
    stream_claim();
    SshForward.begin(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8080));
    int ch = 0;
    while (ch < PROTOCORE_SSH_MAX_CHANNELS && !ssh_chan[0][ch].open)
    {
        ch++;
    }
    TEST_ASSERT_TRUE(ch < PROTOCORE_SSH_MAX_CHANNELS);
    SshChannel *const c = &ssh_chan[0][ch];
    host_peer_pump();
    const int target = host_peer_conn_to(8080u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, target);
    const embed_u32 window = c->flow.peer_window;
    const embed_u32 seq = ssh_pkt[0].seq_no_send;

    kex_window(EMBED_TRUE);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(PAGE), host_peer_send(target, PAGE, EMBED_SIZEOF(PAGE)));
    host_peer_pump();
    pump();
    host_peer_close(target);
    host_peer_pump();
    pump();
    TEST_ASSERT_EQUAL_UINT32(seq, ssh_pkt[0].seq_no_send);
    TEST_ASSERT_FALSE_MESSAGE(c->eof_sent, "the EOF is lost in the key exchange");

    kex_window(EMBED_FALSE);
    pump();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(window - EMBED_SIZEOF(PAGE), c->flow.peer_window,
                                     "the octets are lost in the exchange");
    TEST_ASSERT_TRUE(c->eof_sent);
    TEST_ASSERT_EQUAL_UINT32(seq + 2u, ssh_pkt[0].seq_no_send);

    // The peer ends its direction in the next exchange. The CLOSE waits for the end of that exchange.
    c->relay_eof = EMBED_TRUE;
    kex_window(EMBED_TRUE);
    pump();
    TEST_ASSERT_FALSE_MESSAGE(c->close_sent, "the CLOSE is lost in the key exchange");
    kex_window(EMBED_FALSE);
    pump();
    TEST_ASSERT_TRUE(c->close_sent);
    TEST_ASSERT_EQUAL_UINT32(seq + 3u, ssh_pkt[0].seq_no_send);

    SshConnectionV.fwd.slot = 0;
    SshConnection.forward_reset(protocore_ssh_connection_span());
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4253 sec 7.1 and RFC 4254 sec 7.2: a connection to a forwarded port in a key exchange waits, and its channel
// opens after the exchange. Its octets wait in the same way. A socket that closes in an exchange gives its EOF and its
// CLOSE to the client after the exchange.
void test_a_forwarded_connection_waits_for_the_end_of_a_key_exchange(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static const char ASK[] = "GET / HTTP/1.0";
    kex_window(EMBED_FALSE);
    rfwd_window = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, rfwd_bridge_pending(), "a channel open went out in a key exchange");
    rfwd_window = EMBED_FALSE;
    kex_window(EMBED_FALSE);
    bridges_poll();
    int ch = 0;
    while (ch < PROTOCORE_SSH_MAX_CHANNELS && !ssh_chan[0][ch].pending)
    {
        ch++;
    }
    TEST_ASSERT_TRUE_MESSAGE(ch < PROTOCORE_SSH_MAX_CHANNELS, "the connection is lost in the key exchange");
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));

    SshChannel *const c = &ssh_chan[0][ch];
    const embed_u32 window = c->flow.peer_window;
    kex_window(EMBED_TRUE);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(ASK), host_peer_send(rfwd_conn, ASK, EMBED_SIZEOF(ASK)));
    host_peer_pump();
    Session.tick(protocore_session_span());
    bridges_poll();
    kex_window(EMBED_FALSE);
    bridges_poll();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(window - EMBED_SIZEOF(ASK), c->flow.peer_window,
                                     "the octets are lost in the exchange");

    kex_window(EMBED_TRUE);
    host_peer_close(rfwd_conn);
    host_peer_pump();
    Session.tick(protocore_session_span());
    pump();
    TEST_ASSERT_FALSE(c->eof_sent);
    TEST_ASSERT_FALSE(c->close_sent);
    kex_window(EMBED_FALSE);
    pump();
    TEST_ASSERT_TRUE_MESSAGE(c->eof_sent, "the EOF is lost in the key exchange");
    TEST_ASSERT_TRUE_MESSAGE(c->close_sent, "the CLOSE is lost in the key exchange");
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
#define UPLOAD_OCTETS 20000u
#define UPLOAD_PART 1000u

// Send up to @p want octets of the client on the channel @p ch, as far as its window permits. Gives the count.
static embed_u32 client_uploads(int ch, embed_u32 want)
{
    static embed_u8 message[9u + UPLOAD_PART];
    embed_u32 sent = 0u;
    while (sent < want && ssh_chan[0][ch].flow.local_window != 0u)
    {
        embed_u32 part = want - sent;
        part = part < UPLOAD_PART ? part : UPLOAD_PART;
        part = part < ssh_chan[0][ch].flow.local_window ? part : ssh_chan[0][ch].flow.local_window;
        message[0] = SSH_MSG_CHANNEL_DATA;
        wr_u32(message + 1, (embed_u32)ch); // Explicit cast widens a channel index
        wr_u32(message + 5, part);
        TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_DATA, message, 9u + part));
        sent += part;
    }
    return sent;
}

// Run the poll of connection 0 one time, as the server does it.
static void connection_poll(void)
{
    SshConnectionV.chan.slot = 0;
    SshConnection.resume(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
    pump();
    bridges_poll();
}

// The client uploads through the channel @p ch to the connection @p target of the peer. The target does not read, and
// then it reads. Each octet arrives.
static void upload_waits_for_the_target(int ch, int target)
{
    ssh_sess[0].authed = EMBED_TRUE;
    ssh_sess[0].held_len = 0u;
    const embed_u32 before = host_peer_rcv_nxt(target);
    host_peer_stall(target, EMBED_TRUE);
    embed_u32 sent = 0u;
    for (unsigned turn = 0u; turn < 8u; turn++)
    {
        sent += client_uploads(ch, UPLOAD_OCTETS - sent);
        connection_poll();
    }
    TEST_ASSERT_LESS_THAN_UINT32_MESSAGE(UPLOAD_OCTETS, sent, "the window stayed open for a target that does not read");
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, sent);
    host_peer_stall(target, EMBED_FALSE);
    for (unsigned turn = 0u; turn < 64u && sent < UPLOAD_OCTETS; turn++)
    {
        host_peer_advance(10u);
        connection_poll();
        sent += client_uploads(ch, UPLOAD_OCTETS - sent);
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(UPLOAD_OCTETS, sent, "the window did not open again");
    host_peer_advance(500u);
    connection_poll();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(UPLOAD_OCTETS, host_peer_rcv_nxt(target) - before,
                                     "octets of the client are lost");
    ssh_sess[0].authed = EMBED_FALSE;
}

// The entry of the connection pool that has the other end of connection @p conn of the peer.
static const TcpConn *pool_entry_of(int conn)
{
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        if (conn_pool[slot].pcb != EMBED_NULL && host_peer_conn_of(conn_pool[slot].pcb) == conn)
        {
            return &conn_pool[slot];
        }
    }
    TEST_FAIL_MESSAGE("no entry of the pool has the connection");
    return EMBED_NULL;
}
#endif

// RFC 4254 sec 5.2: the window of a channel holds the client back while the target of a tunnel does not read. The
// tunnel of ssh -L dials its target. The tunnel of ssh -R has the socket that the server accepted.
void test_sec5_2_an_upload_through_a_tunnel_waits_for_the_target(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    SshForward.begin(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8080));
    int ch = 0;
    while (ch < PROTOCORE_SSH_MAX_CHANNELS && !ssh_chan[0][ch].open)
    {
        ch++;
    }
    TEST_ASSERT_TRUE(ch < PROTOCORE_SSH_MAX_CHANNELS);
    host_peer_pump();
    upload_waits_for_the_target(ch, host_peer_conn_to(8080u));
    SshConnectionV.fwd.slot = 0;
    SshConnection.forward_reset(protocore_ssh_connection_span());
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());

    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));
    upload_waits_for_the_target(ch, rfwd_conn);
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 5.3: the client can use a channel number again as soon as both ends sent a CLOSE. A CLOSE and an open
// can come in one segment, before a poll. The new tunnel then has its own socket, and the old socket closes.
void test_sec5_3_a_new_tunnel_takes_no_socket_of_the_old_one(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    const int ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));
    ssh_sess[0].authed = EMBED_TRUE;
    ssh_sess[0].held_len = 0u;
    const TcpConn *const old_socket = pool_entry_of(rfwd_conn);

    ssh_chan[0][ch].open = EMBED_FALSE; // each end sent its CLOSE
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8080));
    TEST_ASSERT_TRUE(ssh_chan[0][ch].open);
    host_peer_pump();
    const int second = host_peer_conn_to(8080u);
    const embed_u32 second_start = host_peer_rcv_nxt(second);
    TEST_ASSERT_EQUAL_UINT32(5u, client_uploads(ch, 5u));
    connection_poll();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(second_start + 5u, host_peer_rcv_nxt(second), "the target got no octets");
    TEST_ASSERT_NULL_MESSAGE(old_socket->pcb, "the socket of the old tunnel stays open");

    ssh_chan[0][ch].open = EMBED_FALSE;
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8081));
    TEST_ASSERT_TRUE(ssh_chan[0][ch].open);
    host_peer_pump();
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, host_peer_conn_to(8080u), "the dialed socket of the old tunnel stays open");
    ssh_sess[0].authed = EMBED_FALSE;
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// Take the whole temporary tier of the plaintext cellblock, but @p room octets of it. The caller gives it back.
static void *arena_hog(embed_word room)
{
    embed_word low = 0u;
    embed_word high = protocore_plain_guard()->buf_available();
    while (low < high)
    {
        const embed_word middle = low + (high - low + 1u) / 2u;
        void *const cell = protocore_plain_guard()->temporary_buf_alloc(middle, protocore_plain_owner());
        protocore_plain_guard()->buf_release(cell, protocore_plain_owner());
        low = cell != EMBED_NULL ? middle : low;
        high = cell != EMBED_NULL ? high : middle - 1u;
    }
    TEST_ASSERT_GREATER_THAN_size_t(room, low);
    void *const hog = protocore_plain_guard()->temporary_buf_alloc(low - room, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    return hog;
}

// One more connection of the peer to the forwarded port, and the pass of the server that takes it.
static int forwarded_port_connects(void)
{
    const int conn = host_peer_connect(2022u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    Session.tick(protocore_session_span());
    host_peer_pump();
    return conn;
}

// The count of the open sockets of the forwarded port.
static unsigned forwarded_sockets(void)
{
    unsigned count = 0u;
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        count += (conn_pool[slot].pcb != EMBED_NULL && conn_pool[slot].proto == PROTO_SSH_RFWD) ? 1u : 0u;
    }
    return count;
}
#endif

// RFC 4254 sec 7.2: each connection to a forwarded port takes a bridge and a channel. With no bridge, no channel or no
// memory left, the server closes the connection.
void test_s7_2_a_forwarded_connection_with_no_room_is_closed(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    TEST_ASSERT_TRUE(rfwd_bridge_pending() >= 0);
    for (unsigned bridge = 1u; bridge < PROTOCORE_SSH_RFWD_BRIDGE_MAX; bridge++)
    {
        (void)forwarded_port_connects();
    }
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_SSH_RFWD_BRIDGE_MAX, forwarded_sockets());
    (void)forwarded_port_connects();
    TEST_ASSERT_EQUAL_UINT_MESSAGE(PROTOCORE_SSH_RFWD_BRIDGE_MAX, forwarded_sockets(), "no bridge is left");
    rfwd_bridge_end();

    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    TEST_ASSERT_TRUE(rfwd_bridge_pending() >= 0);
    for (unsigned session = 1u; session < PROTOCORE_SSH_MAX_CHANNELS; session++)
    {
        (void)open_session(session, 32768u);
    }
    (void)forwarded_port_connects();
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, forwarded_sockets(), "no channel is left");
    rfwd_bridge_end();

    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    TEST_ASSERT_TRUE(rfwd_bridge_pending() >= 0);
    void *const hog = arena_hog(0u);
    (void)forwarded_port_connects();
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, forwarded_sockets(), "no memory is left");
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// A second begin ends each open forward: its listener and its sockets close. A listener of the application that took
// the entry of a forward stays open.
void test_a_second_begin_closes_the_listener_and_the_sockets_of_a_forward(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    TEST_ASSERT_TRUE(rfwd_bridge_pending() >= 0);
    unsigned entry = 0u;
    while (entry < MAX_LISTENERS && !(listener_pool[entry].active && listener_pool[entry].proto == PROTO_SSH_RFWD))
    {
        entry++;
    }
    TEST_ASSERT_LESS_THAN_UINT(MAX_LISTENERS, entry);
    TEST_ASSERT_EQUAL_UINT(1u, forwarded_sockets());
    SshForward.begin(EMBED_NULL);
    TEST_ASSERT_FALSE_MESSAGE(listener_pool[entry].active, "the listener of the forward has no owner");
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, forwarded_sockets(), "the socket of the forward has no owner");
    rfwd_bridge_end();

    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    TEST_ASSERT_TRUE(rfwd_bridge_pending() >= 0);
    listener_pool[entry].proto = PROTO_NONE;
    SshForward.begin(EMBED_NULL);
    TEST_ASSERT_TRUE_MESSAGE(listener_pool[entry].active, "the listener of the application closed");
    // A cast narrows the index, which is less than MAX_LISTENERS.
    TcpListenerV.idx = (embed_u8)entry;
    TcpListener.stop(protocore_tcp_listener_span());
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.1: with each listener in use, the server refuses the forward. An empty address means each address, and
// the open of a channel gives the empty address back. The client finds its forward by that text.
void test_s7_1_a_forward_needs_a_listener_and_takes_an_empty_address(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    SshServer.rfwd_proto_handler(protocore_ssh_server_span());
    Protocols.register_builtins(protocore_session_span());
    SshForward.begin(EMBED_NULL);
    embed_u8 out[16];
    embed_word olen = 0u;
    embed_bool taken[MAX_LISTENERS];
    for (unsigned listener = 0u; listener < MAX_LISTENERS; listener++)
    {
        taken[listener] = listener_pool[listener].active;
        listener_pool[listener].active = EMBED_TRUE;
    }
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "0.0.0.0", 2022, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, out[0]);
    for (unsigned listener = 0u; listener < MAX_LISTENERS; listener++)
    {
        listener_pool[listener].active = taken[listener];
    }

    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "", 2022, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, out[0]);
    tcp_capture_reset();
    (void)forwarded_port_connects();
    embed_word sent_len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&sent_len);
    // The empty string, the port 2022, and the length of the text 192.0.2.2 of the originator.
    static const char NAMES[] = "\000\000\000\000\000\000\007\346\000\000\000\011192.0.2.2";
    TEST_ASSERT_TRUE(find_bytes(sent, sent_len, NAMES, EMBED_SIZEOF(NAMES) - 1u) >= 0);
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 5.3 and sec 7.2: the socket can close before the client answers the open. The EOF and the CLOSE go out
// after a confirmation. After a refusal, nothing goes out.
void test_s7_2_a_socket_that_closes_before_the_answer_ends_its_channel(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    int ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    host_peer_close(rfwd_conn);
    host_peer_pump();
    Session.tick(protocore_session_span());
    pump();
    TEST_ASSERT_FALSE(ssh_chan[0][ch].eof_sent);
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));
    pump();
    TEST_ASSERT_TRUE(ssh_chan[0][ch].eof_sent);
    TEST_ASSERT_TRUE(ssh_chan[0][ch].close_sent);
    rfwd_bridge_end();

    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    host_peer_close(rfwd_conn);
    host_peer_pump();
    Session.tick(protocore_session_span());
    const embed_u32 seq = ssh_pkt[0].seq_no_send;
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_FALSE));
    pump();
    TEST_ASSERT_EQUAL_UINT32(seq, ssh_pkt[0].seq_no_send);
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// A target that sends more than one read of the server takes. All of it reaches the client, in more than one message.
// With no memory left, the octets wait in the socket.
void test_s7_2_a_long_answer_of_a_target_reaches_the_client(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static embed_u8 answer[PROTOCORE_SSH_FWD_CHUNK + 200u];
    int ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));
    embed_u32 window = ssh_chan[0][ch].flow.peer_window;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(answer), host_peer_send(rfwd_conn, answer, EMBED_SIZEOF(answer)));
    host_peer_pump();
    bridges_poll();
    TEST_ASSERT_EQUAL_UINT32(window - EMBED_SIZEOF(answer), ssh_chan[0][ch].flow.peer_window);
    ssh_chan[0][ch].open = EMBED_FALSE;
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        SshConnectionV.fwd.conn_slot = slot;
        SshConnection.rfwd_bridge_data(protocore_ssh_connection_span()); // the channel closed before the data
    }
    rfwd_bridge_end();

    stream_claim();
    SshForward.begin(EMBED_NULL);
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8080));
    host_peer_pump();
    window = ssh_chan[0][0].flow.peer_window;
    const int target = host_peer_conn_to(8080u);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(answer), host_peer_send(target, answer, EMBED_SIZEOF(answer)));
    host_peer_pump();
    void *const hog = arena_hog(0u);
    pump();
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_EQUAL_UINT32(window, ssh_chan[0][0].flow.peer_window);
    pump();
    TEST_ASSERT_EQUAL_UINT32(window - EMBED_SIZEOF(answer), ssh_chan[0][0].flow.peer_window);
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// A target that closed its socket takes no octet. The octets of the client go nowhere, and the window opens again, thus
// the client reads on to the end of the channel.
void test_sec5_2_an_upload_to_a_target_that_is_gone_does_not_stall(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    SshForward.begin(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8080));
    host_peer_pump();
    ssh_sess[0].authed = EMBED_TRUE;
    ssh_sess[0].held_len = 0u;
    host_peer_reset(host_peer_conn_to(8080u));
    host_peer_pump();
    embed_u32 sent = 0u;
    for (unsigned turn = 0u; turn < 32u && sent < UPLOAD_OCTETS; turn++)
    {
        sent += client_uploads(0, UPLOAD_OCTETS - sent);
        connection_poll();
    }
    TEST_ASSERT_EQUAL_UINT32(UPLOAD_OCTETS, sent);
    ssh_sess[0].authed = EMBED_FALSE;
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// The octets that each channel gave to its owner. Each octet is the count of the octets before it.
static embed_u32 s_in_order[PROTOCORE_SSH_MAX_CHANNELS];

static void order_hook(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    (void)slot;
    for (embed_word k = 0u; k < len; k++)
    {
        TEST_ASSERT_EQUAL_UINT8((embed_u8)s_in_order[channel], data[k]);
        s_in_order[channel]++;
    }
}

// Connection 0 has a wire and a login, and no message waits.
static void exchange_case_begin(void)
{
    stream_claim();
    ssh_sess[0].authed = EMBED_TRUE;
    ssh_sess[0].held_len = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_in_order, .val = 0, .bytes = EMBED_SIZEOF(s_in_order));
    channel_set_data_cb(order_hook);
}

static void exchange_case_end(void)
{
    channel_set_data_cb(EMBED_NULL);
    kex_window(EMBED_FALSE);
    ssh_sess[0].held_len = 0u;
    ssh_sess[0].authed = EMBED_FALSE;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
}

// Dispatch a CHANNEL_DATA of @p len octets on @p channel, whose first octet is number @p from of the channel.
static int data_in_order(embed_u32 channel, embed_u32 from, embed_u32 len)
{
    static embed_u8 s_message[SSH_PKT_BUF_SIZE];
    s_message[0] = SSH_MSG_CHANNEL_DATA;
    wr_u32(s_message + 1, channel);
    wr_u32(s_message + 5, len);
    for (embed_u32 k = 0u; k < len; k++)
    {
        s_message[9u + k] = (embed_u8)(from + k);
    }
    return dispatch(SSH_MSG_CHANNEL_DATA, s_message, 9u + len);
}

// The packets that connection 0 sends in its polls, until it sends no more.
static embed_u32 polls_send(void)
{
    const embed_u32 before = ssh_pkt[0].seq_no_send;
    for (unsigned pass = 0u; pass < 400u; pass++)
    {
        connection_poll();
        host_peer_pump();
        SshNetworkV.ssh_slot = 0;
        SshNetwork.tx_drain(protocore_ssh_network_span());
    }
    return ssh_pkt[0].seq_no_send - before;
}
#endif

// RFC 4253 sec 7.1: "each party MUST be prepared to process an arbitrary number of messages that may be in-flight". In
// an exchange, the peer uses the whole window of each session, in messages of one octet on each session in turn. Each
// octet arrives after the exchange, in its order. The next octet is past the window, and ends the connection.
void test_the_whole_window_of_each_session_waits_for_the_end_of_an_exchange(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static const embed_u32 SIZES[] = {1u, 7u, 2000u, SSH_PKT_BUF_SIZE - 9u};
    for (embed_word k = 0u; k < EMBED_SIZEOF(SIZES) / EMBED_SIZEOF(SIZES[0]); k++)
    {
        SshConnectionV.chan.slot = 0;
        SshConnection.channel_init(protocore_ssh_connection_span());
        exchange_case_begin();
        embed_u32 channel[PROTOCORE_SSH_MAX_SESSIONS];
        for (unsigned s = 0u; s < PROTOCORE_SSH_MAX_SESSIONS; s++)
        {
            channel[s] = open_session(s, 32768u);
        }
        kex_window(EMBED_TRUE);
        for (embed_u32 at = 0u; at < PROTOCORE_SSH_SESSION_WINDOW; at += SIZES[k])
        {
            const embed_u32 left = PROTOCORE_SSH_SESSION_WINDOW - at;
            for (unsigned s = 0u; s < PROTOCORE_SSH_MAX_SESSIONS; s++)
            {
                TEST_ASSERT_EQUAL_INT(0, data_in_order(channel[s], at, left < SIZES[k] ? left : SIZES[k]));
            }
        }
        TEST_ASSERT_EQUAL_INT(0, data_in_order(channel[0], 0u, 0u));
        TEST_ASSERT_EQUAL_UINT32(0u, s_in_order[channel[0]]);
        kex_window(EMBED_FALSE);
        (void)polls_send();
        TEST_ASSERT_EQUAL_UINT32(0u, ssh_sess[0].held_len);
        for (unsigned s = 0u; s < PROTOCORE_SSH_MAX_SESSIONS; s++)
        {
            TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_SESSION_WINDOW, s_in_order[channel[s]]);
        }
        exchange_case_end();
    }
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// A peer that sends data past each window has no room for it, and the connection ends.
void test_data_past_the_room_of_an_exchange_ends_the_connection(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static const embed_u32 SIZES[] = {1u, SSH_PKT_BUF_SIZE - 9u};
    for (embed_word k = 0u; k < EMBED_SIZEOF(SIZES) / EMBED_SIZEOF(SIZES[0]); k++)
    {
        SshConnectionV.chan.slot = 0;
        SshConnection.channel_init(protocore_ssh_connection_span());
        exchange_case_begin();
        const embed_u32 local = open_session(1u, 32768u);
        kex_window(EMBED_TRUE);
        embed_u32 taken = 0u;
        while (taken <= PROTOCORE_SSH_HELD_CAP && data_in_order(local, taken, SIZES[k]) == 0)
        {
            taken += SIZES[k];
        }
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(PROTOCORE_SSH_HELD_CAP, taken);
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(PROTOCORE_SSH_HELD_CAP, ssh_sess[0].held_len);
        // The room is full. An EOF and a CLOSE do not fit either.
        embed_u8 end[5] = {SSH_MSG_CHANNEL_EOF};
        wr_u32(end + 1, local);
        int outcome = 0;
        for (unsigned n = 0u; n < SSH_PKT_BUF_SIZE && outcome == 0; n++)
        {
            outcome = dispatch(SSH_MSG_CHANNEL_EOF, end, EMBED_SIZEOF(end));
        }
        TEST_ASSERT_EQUAL_INT(-1, outcome);
        exchange_case_end();
    }
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 4 and sec 5.4: each request that asks for an answer gets one. In an exchange, a request that finds no
// room gets a failure after it. One that asks for no answer gets none.
void test_each_request_of_an_exchange_gets_its_answer(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static const embed_u32 COUNT = 200u;
    static embed_u8 s_global[] = {SSH_MSG_GLOBAL_REQUEST, 0u, 0u, 0u, 4u, 'n', 'o', 'n', 'e', 1u};
    static embed_u8 s_request[] = {SSH_MSG_CHANNEL_REQUEST, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 4u, 'n', 'o', 'n', 'e', 1u};
    for (embed_u8 want = 0u; want < 2u; want++)
    {
        SshConnectionV.chan.slot = 0;
        SshConnection.channel_init(protocore_ssh_connection_span());
        exchange_case_begin();
        const embed_u32 local = open_session(1u, 32768u);
        wr_u32(s_request + 1, local);
        s_global[EMBED_SIZEOF(s_global) - 1u] = want;
        s_request[EMBED_SIZEOF(s_request) - 1u] = want;
        kex_window(EMBED_TRUE);
        for (embed_u32 k = 0u; k < COUNT; k++)
        {
            TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_GLOBAL_REQUEST, s_global, EMBED_SIZEOF(s_global)));
            TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_REQUEST, s_request, EMBED_SIZEOF(s_request)));
        }
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(PROTOCORE_SSH_HELD_REQUESTS, ssh_sess[0].held_len);
        TEST_ASSERT_EQUAL_INT(0, data_in_order(local, 0u, 9u)); // the data has its own room
        kex_window(EMBED_FALSE);
        TEST_ASSERT_EQUAL_UINT32(want != 0u ? 2u * COUNT : 0u, polls_send());
        TEST_ASSERT_EQUAL_UINT32(9u, s_in_order[local]);
        // With no message left, a request gets its answer at once
        const embed_u32 before = ssh_pkt[0].seq_no_send;
        TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_GLOBAL_REQUEST, s_global, EMBED_SIZEOF(s_global)));
        TEST_ASSERT_EQUAL_UINT32(want, ssh_pkt[0].seq_no_send - before);
        exchange_case_end();
    }
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 5.3: no message goes out on a channel after its CLOSE. The failures that are due on it go away.
void test_a_closed_channel_gets_no_failure_that_was_due(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    exchange_case_begin();
    const embed_u32 local = open_session(1u, 32768u);
    ssh_chan[0][local].failures_due = 3u;
    ssh_chan[0][local].close_sent = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT32(0u, polls_send());
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_chan[0][local].failures_due);
    exchange_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 5.1: each open of an exchange gets an answer after it. One that finds no room waits in its short form. A
// peer that opens more channels in one exchange than the room has loses the connection.
void test_each_open_of_an_exchange_gets_its_answer(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static embed_u8 s_open[300] = {SSH_MSG_CHANNEL_OPEN, 0u, 0u, 0u, 1u, 'x'};
    exchange_case_begin();
    kex_window(EMBED_TRUE);
    embed_u32 opens = 0u;
    while (opens < PROTOCORE_SSH_HELD_REQUESTS && dispatch(SSH_MSG_CHANNEL_OPEN, s_open, EMBED_SIZEOF(s_open)) == 0)
    {
        opens++;
    }
    TEST_ASSERT_GREATER_THAN_UINT32(PROTOCORE_SSH_HELD_REQUESTS / EMBED_SIZEOF(s_open), opens);
    TEST_ASSERT_LESS_THAN_UINT32(PROTOCORE_SSH_HELD_REQUESTS, opens);
    kex_window(EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT32(opens, polls_send());
    exchange_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// An open with no short form is malformed. A request with no name, with no flag, or for a channel that is not open is
// malformed too. An EOF for such a channel has no effect. A WINDOW_ADJUST and a message of an unknown number do not
// wait.
void test_the_other_messages_of_an_exchange_do_not_wait(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static embed_u8 s_bad_open[1100] = {SSH_MSG_CHANNEL_OPEN, 0xFFu};
    static const embed_u8 NO_FLAG[] = {SSH_MSG_GLOBAL_REQUEST, 0u, 0u, 0u, 1u, 'x'};
    static const embed_u8 NO_NAME[] = {SSH_MSG_GLOBAL_REQUEST, 0u, 0u};
    static const embed_u8 NO_CHANNEL[] = {SSH_MSG_CHANNEL_REQUEST, 0u, 0u, 0u, 99u, 0u, 0u, 0u, 1u, 'x', 1u};
    static embed_u8 s_no_name[] = {SSH_MSG_CHANNEL_REQUEST, 0u, 0u, 0u, 0u, 0u, 0u};
    static const embed_u8 EOF_ELSEWHERE[] = {SSH_MSG_CHANNEL_EOF, 0u, 0u, 0u, 99u};
    static const embed_u8 EOF_CUT[] = {SSH_MSG_CHANNEL_EOF, 0u};
    static const embed_u8 UNKNOWN[] = {200u, 0u};
    exchange_case_begin();
    const embed_u32 local = open_session(1u, 32768u);
    kex_window(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_CHANNEL_OPEN, s_bad_open, EMBED_SIZEOF(s_bad_open)));
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_GLOBAL_REQUEST, NO_FLAG, EMBED_SIZEOF(NO_FLAG)));
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_GLOBAL_REQUEST, NO_NAME, EMBED_SIZEOF(NO_NAME)));
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_CHANNEL_REQUEST, NO_CHANNEL, EMBED_SIZEOF(NO_CHANNEL)));
    wr_u32(s_no_name + 1, local);
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_CHANNEL_REQUEST, s_no_name, EMBED_SIZEOF(s_no_name)));
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_EOF, EOF_ELSEWHERE, EMBED_SIZEOF(EOF_ELSEWHERE)));
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_EOF, EOF_CUT, EMBED_SIZEOF(EOF_CUT)));
    TEST_ASSERT_EQUAL_INT(0, dispatch(200u, UNKNOWN, EMBED_SIZEOF(UNKNOWN)));
    embed_u8 adjust[9] = {SSH_MSG_CHANNEL_WINDOW_ADJUST};
    wr_u32(adjust + 1, local);
    wr_u32(adjust + 5, 5u);
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_WINDOW_ADJUST, adjust, EMBED_SIZEOF(adjust)));
    TEST_ASSERT_EQUAL_UINT32(32768u + 5u, ssh_chan[0][local].flow.peer_window);
    embed_u8 data[] = {SSH_MSG_CHANNEL_DATA, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 9u, 1u};
    wr_u32(data + 1, local);
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_CHANNEL_DATA, data, EMBED_SIZEOF(data)));
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_sess[0].held_len);
    exchange_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// The octets that the socket of the tunnel takes from one message.
static embed_word s_socket_takes;

static void socket_hook(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    const embed_word taken = len < s_socket_takes ? len : s_socket_takes;
    order_hook(slot, channel, data, taken);
    SshConnectionV.chan.taken = (embed_u32)taken; // Explicit cast narrows the length of one message
}
#endif

// The data of a tunnel draws no answer. Thus it goes to its socket in an exchange. The octets that the socket refuses
// wait, and the data behind them waits too.
void test_the_data_of_a_tunnel_does_not_wait_for_the_end_of_an_exchange(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    embed_u8 reply[64];
    exchange_case_begin();
    open_hook_install(open_hook);
    s_open_answer = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_open(0, "direct-tcpip", 99u, reply, EMBED_SIZEOF(reply)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, reply[0]);
    open_hook_install(EMBED_NULL);
    const embed_u32 tunnel = rd_u32(reply + 5);
    (void)open_session(98u, 32768u); // a tunnel takes no place of a session
    SshConnectionV.forward_data_cb = socket_hook;
    SshConnection.set_forward_data_cb(protocore_ssh_connection_span());
    s_socket_takes = SSH_PKT_BUF_SIZE;
    kex_window(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(0, data_in_order(tunnel, 0u, 50u));
    TEST_ASSERT_EQUAL_UINT32(50u, s_in_order[tunnel]);
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_sess[0].held_len);

    s_socket_takes = 20u;
    TEST_ASSERT_EQUAL_INT(0, data_in_order(tunnel, 50u, 50u));
    TEST_ASSERT_EQUAL_UINT32(70u, s_in_order[tunnel]);
    TEST_ASSERT_EQUAL_INT(0, data_in_order(tunnel, 100u, 25u));
    TEST_ASSERT_EQUAL_UINT32(70u, s_in_order[tunnel]);
    kex_window(EMBED_FALSE);
    (void)polls_send();
    TEST_ASSERT_EQUAL_UINT32(125u, s_in_order[tunnel]);
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_sess[0].held_len);

    // A room with no place for the rest ends the connection
    ssh_sess[0].held_len = PROTOCORE_SSH_HELD_CAP - 13u;
    embed_u8 *const waits = Ssh.conn_slot(protocore_ssh_span(), 0) + PROTOCORE_SSH_OFF_HELD;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = waits, .val = 0, .bytes = ssh_sess[0].held_len);
    waits[0] = (embed_u8)((ssh_sess[0].held_len - 2u) >> 8);
    waits[1] = (embed_u8)(ssh_sess[0].held_len - 2u);
    TEST_ASSERT_EQUAL_INT(-1, data_in_order(tunnel, 125u, 50u));
    SshConnectionV.forward_data_cb = EMBED_NULL;
    SshConnection.set_forward_data_cb(protocore_ssh_connection_span());
    exchange_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// The ends of a channel that wait take no room of the requests. An open that finds its room taken by data ends the
// connection.
void test_an_open_behind_the_other_messages_of_an_exchange(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static embed_u8 s_open[300] = {SSH_MSG_CHANNEL_OPEN, 0u, 0u, 0u, 1u, 'x'};
    exchange_case_begin();
    const embed_u32 local = open_session(1u, 32768u);
    embed_u8 end[5] = {SSH_MSG_CHANNEL_EOF};
    wr_u32(end + 1, local);
    kex_window(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(0, data_in_order(local, 0u, 10u));
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_EOF, end, EMBED_SIZEOF(end)));
    end[0] = SSH_MSG_CHANNEL_CLOSE;
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_CLOSE, end, EMBED_SIZEOF(end)));
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_OPEN, s_open, EMBED_SIZEOF(s_open)));
    kex_window(EMBED_FALSE);
    TEST_ASSERT_GREATER_THAN_UINT32(0u, polls_send());
    TEST_ASSERT_EQUAL_UINT32(10u, s_in_order[local]);
    TEST_ASSERT_EQUAL_UINT32(0u, ssh_sess[0].held_len);

    // One data message takes all but some octets of the room, and three opens take the room of the requests
    kex_window(EMBED_TRUE);
    embed_u8 *const waits = Ssh.conn_slot(protocore_ssh_span(), 0) + PROTOCORE_SSH_OFF_HELD;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = waits, .val = 0, .bytes = PROTOCORE_SSH_HELD_CAP);
    const embed_u32 opens = PROTOCORE_SSH_HELD_REQUESTS / (EMBED_SIZEOF(s_open) + 13u);
    const embed_u32 size = PROTOCORE_SSH_HELD_CAP - 2u - 10u - (opens * (2u + (embed_u32)EMBED_SIZEOF(s_open)));
    waits[0] = (embed_u8)(size >> 8);
    waits[1] = (embed_u8)size;
    waits[2] = SSH_MSG_CHANNEL_DATA;
    ssh_sess[0].held_len = size + 2u;
    for (embed_u32 k = 0u; k < opens; k++)
    {
        TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_OPEN, s_open, EMBED_SIZEOF(s_open)));
    }
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_CHANNEL_OPEN, s_open, EMBED_SIZEOF(s_open)));
    exchange_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// While a re-key waits, no channel gets a refill. With no memory left, a message ends the connection.
void test_no_refill_goes_out_while_a_rekey_waits(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    exchange_case_begin();
    const embed_u32 local = open_session(7u, 32768u);
    SshFlow *const flow = &ssh_chan[0][local].flow;
    ssh_sess[0].rekey_waits = EMBED_TRUE;
    flow->local_window = 10u;
    TEST_ASSERT_EQUAL_INT(0, data_in_order(local, 0u, 1u));
    TEST_ASSERT_EQUAL_UINT32(9u, flow->local_window);
    ssh_sess[0].rekey_waits = EMBED_FALSE;
    ssh_pkt[0].tx_ready = EMBED_TRUE; // the wire has a packet that the socket has no room for
    ssh_pkt[0].tx_off = 0u;
    ssh_pkt[0].tx_len = 65536u;
    SshConnectionV.chan.slot = 0;
    SshConnection.resume(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_UINT32(9u, flow->local_window);
    ssh_pkt[0].tx_ready = EMBED_FALSE;
    ssh_pkt[0].tx_len = 0u;
    connection_poll();
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_SESSION_WINDOW, flow->local_window);

    void *const hog = arena_hog(0u);
    const int outcome = data_in_order(local, 1u, 1u);
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_EQUAL_INT(-1, outcome);

    SshConnectionV.chan.slot = MAX_SSH_CONNS;
    SshConnection.resume(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
    exchange_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// A bridge whose socket closed before the answer of the client. The client then confirms the channel. The call gives
// the channel. The bridge has no socket, and it waits for the next pump to end its channel.
static int bridge_with_no_socket(void)
{
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    const int ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    host_peer_close(rfwd_conn);
    host_peer_pump();
    Session.tick(protocore_session_span());
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));
    ssh_sess[0].authed = EMBED_TRUE;
    ssh_sess[0].held_len = 0u;
    return ch;
}

// Give the data event of each entry of the connection pool to the bridges, as the server does it.
static void bridges_data(void)
{
    for (embed_u8 slot = 0u; slot < MAX_CONNS; slot++)
    {
        SshConnectionV.fwd.conn_slot = slot;
        SshConnection.rfwd_bridge_data(protocore_ssh_connection_span());
    }
}
#endif

// RFC 4254 sec 5.2: a forwarded socket that closed takes no octet, and its channel gets new window all the same. An
// open, a reset or a second begin can come before the pump that ends the channel. Each of them drops the bridge.
void test_s7_2_a_bridge_with_no_socket_holds_no_client_back(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    int ch = bridge_with_no_socket();
    bridges_data();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(UPLOAD_OCTETS, client_uploads(ch, UPLOAD_OCTETS), "the window shut");
    connection_poll();
    TEST_ASSERT_TRUE(ssh_chan[0][ch].close_sent);
    rfwd_bridge_end();

    ch = bridge_with_no_socket();
    ssh_chan[0][ch].open = EMBED_FALSE; // each end sent its CLOSE
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8080));
    TEST_ASSERT_TRUE(ssh_chan[0][ch].open);
    pump();
    TEST_ASSERT_FALSE_MESSAGE(ssh_chan[0][ch].close_sent, "the old bridge ended the new channel");
    rfwd_bridge_end();

    ch = bridge_with_no_socket();
    ssh_chan[0][ch].open = EMBED_FALSE;
    const embed_u32 seq = ssh_pkt[0].seq_no_send;
    pump();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(seq, ssh_pkt[0].seq_no_send, "a message went out on a closed channel");
    rfwd_bridge_end();

    (void)bridge_with_no_socket();
    rfwd_bridge_end();
    (void)bridge_with_no_socket();
    SshForward.begin(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(0u, forwarded_sockets());
    ssh_sess[0].authed = EMBED_FALSE;
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 5.3: a channel sends its EOF and its CLOSE one time. A bridge that ends sends only the part that did not
// go out yet.
void test_sec5_3_a_bridge_that_ends_repeats_no_eof_and_no_close(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    int ch = bridge_with_no_socket();
    ssh_chan[0][ch].eof_sent = EMBED_TRUE;
    embed_u32 seq = ssh_pkt[0].seq_no_send;
    pump();
    TEST_ASSERT_TRUE(ssh_chan[0][ch].close_sent);
    TEST_ASSERT_EQUAL_UINT32(seq + 1u, ssh_pkt[0].seq_no_send);
    rfwd_bridge_end();

    ch = bridge_with_no_socket();
    ssh_chan[0][ch].eof_sent = EMBED_TRUE;
    ssh_chan[0][ch].close_sent = EMBED_TRUE;
    seq = ssh_pkt[0].seq_no_send;
    pump();
    TEST_ASSERT_EQUAL_UINT32(seq, ssh_pkt[0].seq_no_send);
    ssh_sess[0].authed = EMBED_FALSE;
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 5.1: the octets of a forwarded socket wait until the client confirms the channel. A poll in that wait
// keeps the bridge.
void test_sec5_1_the_octets_of_a_forwarded_socket_wait_for_the_answer(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static const char ASK[] = "GET / HTTP/1.0";
    const int ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    const embed_u32 seq = ssh_pkt[0].seq_no_send;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(ASK), host_peer_send(rfwd_conn, ASK, EMBED_SIZEOF(ASK)));
    host_peer_pump();
    bridges_data();
    bridges_poll();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(seq, ssh_pkt[0].seq_no_send, "octets went out before the answer");
    TEST_ASSERT_TRUE(ssh_chan[0][ch].pending);
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));
    const embed_u32 window = ssh_chan[0][ch].flow.peer_window;
    bridges_poll();
    TEST_ASSERT_EQUAL_UINT32(window - EMBED_SIZEOF(ASK), ssh_chan[0][ch].flow.peer_window);
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// One pass moves a bounded count of parts from a target. A small packet size of the client (RFC 4254 sec 5.1) makes
// each part small. The next passes move the rest.
void test_s7_2_one_pass_moves_a_bounded_count_of_parts(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
#define PART_OCTETS 10u
#define ANSWER_OCTETS 100u
    static const embed_u8 answer[ANSWER_OCTETS] = {0};
    int ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));
    SshFlow *flow = &ssh_chan[0][ch].flow;
    flow->peer_max_pkt = PART_OCTETS;
    embed_u32 window = flow->peer_window;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(answer), host_peer_send(rfwd_conn, answer, EMBED_SIZEOF(answer)));
    host_peer_pump();
    bridges_poll();
    TEST_ASSERT_LESS_THAN_UINT32(ANSWER_OCTETS, window - flow->peer_window);
    for (unsigned turn = 0u; turn < ANSWER_OCTETS / PART_OCTETS; turn++)
    {
        bridges_poll();
    }
    TEST_ASSERT_EQUAL_UINT32(ANSWER_OCTETS, window - flow->peer_window);
    rfwd_bridge_end();

    stream_claim();
    SshForward.begin(EMBED_NULL);
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8080));
    host_peer_pump();
    flow = &ssh_chan[0][0].flow;
    flow->peer_max_pkt = PART_OCTETS;
    window = flow->peer_window;
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(answer),
                             host_peer_send(host_peer_conn_to(8080u), answer, EMBED_SIZEOF(answer)));
    host_peer_pump();
    pump();
    TEST_ASSERT_LESS_THAN_UINT32(ANSWER_OCTETS, window - flow->peer_window);
    for (unsigned turn = 0u; turn < ANSWER_OCTETS / PART_OCTETS; turn++)
    {
        pump();
    }
    TEST_ASSERT_EQUAL_UINT32(ANSWER_OCTETS, window - flow->peer_window);
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 5.3: after the CLOSE of each end, the pump drops the socket of a tunnel that the server dialed. After
// its own CLOSE, a channel that waits for the CLOSE of the client sends no message.
void test_sec5_3_the_pump_drops_the_socket_of_a_closed_tunnel(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    SshForward.begin(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8080));
    host_peer_pump();
    const int target = host_peer_conn_to(8080u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, target);
    ssh_chan[0][0].eof_sent = EMBED_TRUE;
    ssh_chan[0][0].relay_eof = EMBED_TRUE;
    ssh_chan[0][0].close_sent = EMBED_TRUE;
    const embed_u32 seq = ssh_pkt[0].seq_no_send;
    pump();
    TEST_ASSERT_EQUAL_UINT32(seq, ssh_pkt[0].seq_no_send);
    TEST_ASSERT_FALSE(host_peer_fin_seen(target));
    ssh_chan[0][0].open = EMBED_FALSE;
    pump();
    TEST_ASSERT_TRUE_MESSAGE(host_peer_fin_seen(target), "the socket of the closed tunnel stays open");
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// An accepted socket that the peer reset takes no octet. The octets of the client go nowhere, and none waits.
void test_sec5_2_octets_for_a_socket_that_is_gone_go_nowhere(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    ssh_sess[0].authed = EMBED_TRUE;
    ssh_sess[0].held_len = 0u;
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    const int ch = rfwd_bridge_pending();
    TEST_ASSERT_TRUE(ch >= 0);
    TEST_ASSERT_EQUAL_INT(0, rfwd_answer(ch, EMBED_TRUE));
    host_peer_reset(rfwd_conn);
    host_peer_pump();
    TEST_ASSERT_EQUAL_UINT32(3u, client_uploads(ch, 3u));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, ssh_sess[0].held_len, "octets wait for a socket that is gone");
    ssh_sess[0].authed = EMBED_FALSE;
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4344 sec 3.1: near the end of the sequence numbers, no packet goes out. Each send then fails, and the window of
// a channel stays as it was.
void test_a_send_with_no_sequence_number_left_fails(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    const embed_u32 local = open_session(7u, 32768u);
    SshFlow *const flow = &ssh_chan[0][local].flow;
    ssh_sess[0].authed = EMBED_TRUE;
    ssh_sess[0].held_len = 0u;
    ssh_pkt[0].seq_no_send = SSH_SEQ_CLOSE_THRESHOLD;
    TEST_ASSERT_EQUAL_INT(-1, send_on(SshConnection.channel_send_data, local));
    TEST_ASSERT_EQUAL_INT(-1, send_open_forwarded());
    flow->local_window = 10u;
    SshConnectionV.chan.slot = 0;
    SshConnection.resume(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_UINT32(10u, flow->local_window);
    ssh_pkt[0].seq_no_send = 0u;
    SshConnectionV.chan.slot = 0;
    SshConnection.resume(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_SESSION_WINDOW, flow->local_window);
    ssh_sess[0].authed = EMBED_FALSE;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4253 sec 7.1: the messages of a key exchange wait until its end. A message behind one that waits also waits. No
// refill goes out in the exchange, or while a re-key waits. A message that waits and is malformed ends the connection.
void test_the_messages_of_a_key_exchange_keep_their_order(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    const embed_u32 local = open_session(7u, 32768u);
    SshFlow *const flow = &ssh_chan[0][local].flow;
    embed_u8 message[10] = {SSH_MSG_CHANNEL_DATA};
    wr_u32(message + 1, local);
    wr_u32(message + 5, 1u);
    ssh_sess[0].held_len = 0u;
    SshConnectionV.chan.slot = 0;
    ssh_sess[0].authed = EMBED_FALSE;
    SshConnection.resume(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);

    ssh_sess[0].authed = EMBED_TRUE;
    flow->local_window = 10u;
    kex_window(EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_DATA, message, EMBED_SIZEOF(message)));
    const embed_u16 one = ssh_sess[0].held_len;
    connection_poll();
    TEST_ASSERT_EQUAL_UINT16(one, ssh_sess[0].held_len);
    TEST_ASSERT_EQUAL_UINT32(10u, flow->local_window);
    kex_window(EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_DATA, message, EMBED_SIZEOF(message)));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(one + 1u, ssh_sess[0].held_len, "a message went ahead of one that waits");
    connection_poll();
    TEST_ASSERT_EQUAL_UINT16(0u, ssh_sess[0].held_len);

    flow->local_window = 10u;
    ssh_sess[0].rekey_waits = EMBED_TRUE;
    connection_poll();
    TEST_ASSERT_EQUAL_UINT32(10u, flow->local_window);
    ssh_sess[0].rekey_waits = EMBED_FALSE;

    kex_window(EMBED_TRUE);
    static const embed_u8 OPEN_CUT[] = {SSH_MSG_CHANNEL_OPEN, 0u, 0u};
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_CHANNEL_DATA, message, 3u));
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_OPEN, OPEN_CUT, EMBED_SIZEOF(OPEN_CUT)));
    kex_window(EMBED_FALSE);
    SshConnectionV.chan.slot = 0;
    SshConnection.resume(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
    ssh_sess[0].held_len = 0u;
    ssh_sess[0].authed = EMBED_FALSE;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 5.2: extended data draws no refill while a re-key waits.
void test_sec5_2_extended_data_draws_no_refill_while_a_rekey_waits(void)
{
    const embed_u32 local = open_session(7u, 32768u);
    embed_u8 out[16];
    embed_word olen = 99u;
    const embed_u32 most = (PROTOCORE_SSH_SESSION_WINDOW / 4u) * 3u;
    ssh_sess[0].rekey_waits = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(0, extended_data(local, most, 13u + most, out, EMBED_SIZEOF(out), &olen));
    ssh_sess[0].rekey_waits = EMBED_FALSE;
    TEST_ASSERT_EQUAL_size_t(0u, olen);
}

// RFC 4254 sec 5.3 and sec 6.5: the EOF of the client ends an SFTP channel one time. A channel that sent its EOF sends
// only the CLOSE, and a channel that sent its CLOSE sends nothing.
void test_s6_5_an_sftp_channel_ends_one_time(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    const embed_u32 local = open_session(5u, 1000u);
    ssh_chan[0][local].service = SSH_CHAN_SERVICE_SFTP;
    ssh_chan[0][local].eof_sent = EMBED_TRUE;
    embed_u8 pkt[5] = {SSH_MSG_CHANNEL_EOF};
    wr_u32(pkt + 1, local);
    TEST_ASSERT_EQUAL_INT(0, channel_handle_eof(0, pkt, EMBED_SIZEOF(pkt)));
    TEST_ASSERT_TRUE(ssh_chan[0][local].close_sent);
    const embed_u32 seq = ssh_pkt[0].seq_no_send;
    TEST_ASSERT_EQUAL_INT(0, channel_handle_eof(0, pkt, EMBED_SIZEOF(pkt)));
    TEST_ASSERT_EQUAL_UINT32(seq, ssh_pkt[0].seq_no_send);
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.1: a client rejects a forward request from a server. A forwarded-tcpip channel at the client end has
// no accepted socket, and the pump takes it as a tunnel that this end dialed.
void test_sec7_1_a_client_refuses_a_forward_request(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    SshForward.begin(EMBED_NULL);
    embed_u8 out[16];
    embed_word olen = 0u;
    const embed_u32 local = open_session(7u, 32768u);
    ssh_pkt[0].is_client = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, "0.0.0.0", 2022, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, out[0]);
    ssh_chan[0][local].type = SSH_CHAN_FORWARDED_TCPIP;
    ssh_chan[0][local].relay_eof = EMBED_TRUE;
    pump();
    TEST_ASSERT_TRUE(ssh_chan[0][local].eof_sent);
    TEST_ASSERT_TRUE(ssh_chan[0][local].close_sent);
    ssh_pkt[0].is_client = EMBED_FALSE;
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 5.1: the window that an open offers is never more than the window of this library. With no address of
// the peer, the open names an empty originator, and a pool entry of another protocol stays open at a second begin.
void test_sec7_2_a_forwarded_open_with_a_large_window_or_no_peer_address(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    SshConnectionV.fwd.window = SSH_CHAN_WINDOW + 1u;
    const int large = send_open_forwarded();
    SshConnectionV.fwd.window = 0u;
    TEST_ASSERT_TRUE(large >= 0);
    TEST_ASSERT_EQUAL_UINT32(SSH_CHAN_WINDOW, ssh_chan[0][large].flow.local_window);

    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    kex_window(EMBED_FALSE);
    rfwd_window = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(-1, rfwd_bridge_pending());
    rfwd_window = EMBED_FALSE;
    kex_window(EMBED_FALSE);
    const TcpConn *const entry = pool_entry_of(rfwd_conn);
    // Explicit cast narrows the index, which is less than MAX_CONNS.
    const embed_u8 slot = (embed_u8)(entry - conn_pool);
    protocore_pcb *const pcb = conn_pool[slot].pcb;
    conn_pool[slot].pcb = EMBED_NULL;
    SshConnectionV.fwd.conn_slot = slot;
    SshConnection.rfwd_bridge_open(protocore_ssh_connection_span());
    conn_pool[slot].pcb = pcb;
    TEST_ASSERT_TRUE(SshConnectionV.ok);

    conn_pool[slot].proto = PROTO_NONE;
    SshForward.begin(EMBED_NULL);
    TEST_ASSERT_EQUAL_PTR_MESSAGE(pcb, conn_pool[slot].pcb, "the connection of another protocol closed");
    conn_pool[slot].proto = PROTO_SSH_RFWD;
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.1: a forward belongs to the connection that asked for it. A pump, a cancel, data or a reset of another
// SSH connection changes none of its parts.
void test_sec7_1_a_forward_belongs_to_one_connection(void)
{
#if PROTOCORE_SSH_PORT_FORWARD && MAX_SSH_CONNS > 1
    const int ch = bridge_with_no_socket();
    embed_u8 out[16];
    embed_word olen = 0u;
    TEST_ASSERT_EQUAL_INT(0,
                          global_request(1, "cancel-tcpip-forward", 1, "0.0.0.0", 2022, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, out[0]);
    SshConnectionV.chan.slot = 1;
    SshConnection.channel_init(protocore_ssh_connection_span());
    ssh_chan[1][ch].open = EMBED_FALSE;
    SshConnectionV.fwd.slot = 1;
    SshConnection.forward_pump(protocore_ssh_connection_span());
    TEST_ASSERT_FALSE(ssh_chan[0][ch].close_sent);
    TEST_ASSERT_EQUAL_UINT8(0u, open_direct_tcpip_on(1, "10.0.0.5", 8080)); // connection 1 has no stream
    SshConnectionV.fwd.slot = 1;
    SshConnection.forward_reset(protocore_ssh_connection_span());
    const int late = host_peer_connect(2022u);
    TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(-1, late, "the listener of the forward closed");
    pump();
    TEST_ASSERT_TRUE(ssh_chan[0][ch].close_sent);
    ssh_sess[0].authed = EMBED_FALSE;
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has one SSH connection, or no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// Start the forward on a fresh stream of connection 0. The clock of a case starts at the reading of the host link.
static void tunnel_case_begin(void)
{
    stream_claim();
    SshForward.begin(EMBED_NULL);
}

static void tunnel_case_end(void)
{
    host_peer_syn_answer(8080u, HOST_PEER_SYN_ACCEPT);
    rfwd_bridge_end();
}
#endif

// RFC 4254 sec 5.1: a target that refuses the connect fails the open, with the reason SSH_OPEN_CONNECT_FAILED. A silent
// target fails it after PROTOCORE_SSH_FWD_CONNECT_MS. The channel number is then free again.
void test_sec5_1_a_connect_that_fails_fails_the_open(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    tunnel_case_begin();
    host_peer_syn_answer(8080u, HOST_PEER_SYN_REFUSE);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, open_direct_tcpip("10.0.0.5", 8080));
    TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_CONNECT_FAILED, direct_reason);
    TEST_ASSERT_FALSE(ssh_chan[0][0].opening);

    host_peer_syn_answer(8080u, HOST_PEER_SYN_DROP);
    TEST_ASSERT_EQUAL_UINT8(0u, open_direct_tcpip("10.0.0.5", 8080));
    TEST_ASSERT_TRUE(ssh_chan[0][0].opening);
    host_peer_advance(PROTOCORE_SSH_FWD_CONNECT_MS);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, direct_tcpip_answer(0));
    TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_CONNECT_FAILED, direct_reason);
    TEST_ASSERT_FALSE(ssh_chan[0][0].opening);
    tunnel_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.2: the target can take the connection, send its octets and close, all before the next pass. The open
// then succeeds, and the octets and the EOF go to the client.
void test_sec7_2_a_target_that_closes_at_once_still_opens_the_channel(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static const char PAGE[] = "the page of the target";
    tunnel_case_begin();
    TEST_ASSERT_EQUAL_UINT8(0u, open_direct_tcpip_start(0, "10.0.0.5", 8080));
    host_peer_pump();
    const int target = host_peer_conn_to(8080u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, target);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(PAGE), host_peer_send(target, PAGE, EMBED_SIZEOF(PAGE)));
    host_peer_close(target);
    host_peer_pump();
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, direct_tcpip_answer(0));
    const embed_u32 window = ssh_chan[0][0].flow.peer_window;
    pump();
    TEST_ASSERT_EQUAL_UINT32(window - EMBED_SIZEOF(PAGE), ssh_chan[0][0].flow.peer_window);
    TEST_ASSERT_TRUE(ssh_chan[0][0].eof_sent);
    tunnel_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4253 sec 7.1: the answer to an open is a message of the connection protocol. It waits for the end of a key
// exchange, and the peer then gets it one time.
void test_the_answer_of_a_tunnel_waits_for_the_end_of_a_key_exchange(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    tunnel_case_begin();
    const embed_u32 seq = ssh_pkt[0].seq_no_send;
    TEST_ASSERT_EQUAL_UINT8(0u, open_direct_tcpip_start(0, "10.0.0.5", 8080));
    kex_window(EMBED_TRUE);
    host_peer_pump();
    pump();
    TEST_ASSERT_TRUE(ssh_chan[0][0].opening);
    TEST_ASSERT_EQUAL_UINT32(seq, ssh_pkt[0].seq_no_send);
    kex_window(EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, direct_tcpip_answer(0));
    pump();
    TEST_ASSERT_EQUAL_UINT32(seq + 1u, ssh_pkt[0].seq_no_send);
    tunnel_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// Answer the last DNS question of the stack with the address 10.0.0.5 (RFC 1035 sec 4.1). The name in the question has
// @p name_len octets, with the length octets of its labels.
static void name_server_answers(embed_word name_len)
{
    // NAME is a pointer to the question. Then TYPE A, CLASS IN, a TTL of 60 seconds, RDLENGTH 4 and the address.
    static const embed_u8 RECORD[] = {0xC0u, 12u, 0u, 1u, 0u, 1u, 0u, 0u, 0u, 60u, 0u, 4u, 10u, 0u, 0u, 5u};
    embed_u8 message[128];
    const protocore_net_host_dgram *const asked = protocore_net_host_udp_at(protocore_net_host_udp_count() - 1u);
    TEST_ASSERT_NOT_NULL(asked);
    const embed_word question = 12u + name_len + 4u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message, .src = asked->data, .bytes = question);
    message[2] = 0x81u; // a response, with RD
    message[3] = 0x80u; // RA
    message[7] = 1u;    // ANCOUNT
    message[11] = 0u;   // ARCOUNT
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message + question, .src = RECORD, .bytes = EMBED_SIZEOF(RECORD));
    // Explicit cast narrows the length, which the message holds below 65536
    TEST_ASSERT_EQUAL_INT(1, protocore_net_host_udp_deliver(asked->src_port, "9.9.9.9", 53u, message,
                                                            (embed_u16)(question + EMBED_SIZEOF(RECORD))));
}

static void name_server_set(void)
{
    ResolverV.server.ip = "9.9.9.9";
    Resolver.set_server(protocore_dns_resolver_span());
    TEST_ASSERT_TRUE(ResolverV.ok);
}
#endif

// RFC 4254 sec 7.2: the target of a tunnel can be a name. The open gives the worker back while the name resolves. The
// other channels of the connection go on, and a second open takes its own channel. After the answer of the name server,
// the connect goes out, and the client gets the confirmation.
void test_sec7_2_a_target_name_resolves_with_no_wait(void)
{
#if PROTOCORE_SSH_PORT_FORWARD && PROTOCORE_SSH_MAX_CHANNELS > 1
    static const char HOST[] = "db.example";
    tunnel_case_begin();
    name_server_set();
    Clock.millis(Clock.internal);
    const embed_u32 start = Clock.ms;
    TEST_ASSERT_EQUAL_UINT8(0u, open_direct_tcpip(HOST, 8080));
    Clock.millis(Clock.internal);
    TEST_ASSERT_LESS_THAN_UINT32(PROTOCORE_SSH_FWD_CONNECT_MS, Clock.ms - start);
    TEST_ASSERT_TRUE(ssh_chan[0][0].opening);
    TEST_ASSERT_EQUAL_INT(-1, host_peer_conn_to(8080u));

    const embed_u32 session = open_session(7u, 32768u);
    TEST_ASSERT_EQUAL_UINT32(1u, session);
    TEST_ASSERT_EQUAL_INT(4, send_on(SshConnection.channel_send_data, session));

    name_server_answers(EMBED_SIZEOF(HOST) + 1u);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, direct_tcpip_answer(0));
    TEST_ASSERT_TRUE(ssh_chan[0][0].open);
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_conn_to(8080u));
    tunnel_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has one channel, or no port forward");
#endif
}

// RFC 4254 sec 5.1: a name with no answer in PROTOCORE_SSH_FWD_CONNECT_MS fails the open as a connect failure. An empty
// host and a host past PROTOCORE_SSH_FWD_HOST_MAX fail at once.
void test_sec5_1_a_target_with_no_address_fails_the_open(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    tunnel_case_begin();
    name_server_set();
    TEST_ASSERT_EQUAL_UINT8(0u, open_direct_tcpip("gone.example", 8080));
    host_peer_advance(PROTOCORE_SSH_FWD_CONNECT_MS);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, direct_tcpip_answer(0));
    TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_CONNECT_FAILED, direct_reason);

    char longest[PROTOCORE_SSH_FWD_HOST_MAX + 1u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = longest, .val = 'a', .bytes = PROTOCORE_SSH_FWD_HOST_MAX);
    longest[PROTOCORE_SSH_FWD_HOST_MAX] = '\0';
    const char *const hosts[] = {"", longest};
    for (embed_word k = 0u; k < EMBED_SIZEOF(hosts) / EMBED_SIZEOF(hosts[0]); k++)
    {
        direct_reason = 0u;
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, open_direct_tcpip_start(0, hosts[k], 8080));
        TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_CONNECT_FAILED, direct_reason);
    }
    tunnel_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// An open that waits needs an owner for its steps. With no owner, it fails as a connect failure (RFC 4254 sec 5.1).
void test_sec5_1_an_open_with_no_owner_for_its_steps_fails(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    tunnel_case_begin();
    open_hook_install(open_hook);
    s_open_answer = PROTOCORE_SSH_FORWARD_OPENING;
    SshConnectionV.forward_poll_cb = EMBED_NULL;
    SshConnection.set_forward_poll_cb(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, open_direct_tcpip("10.0.0.5", 8080));
    TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_CONNECT_FAILED, direct_reason);
    s_open_answer = 0;
    open_hook_install(EMBED_NULL);
    tunnel_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

#if PROTOCORE_SSH_PORT_FORWARD
// Ask for a remote forward of @p port on @p addr, with a reply. The call gives the number of the reply, and @p bound
// the port in it, or 0 where it has none.
static embed_u8 rfwd_ask(const char *addr, embed_i32 port, embed_u32 *bound)
{
    embed_u8 out[16] = {0};
    embed_word olen = 0u;
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 1, addr, port, out, EMBED_SIZEOF(out), &olen));
    *bound = olen == 5u ? rd_u32(out + 1) : 0u;
    return out[0];
}

// Cancel the remote forward of @p port on @p addr, and give the number of the reply.
static embed_u8 rfwd_cancel(const char *addr, embed_i32 port)
{
    embed_u8 out[16] = {0};
    embed_word olen = 0u;
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "cancel-tcpip-forward", 1, addr, port, out, EMBED_SIZEOF(out), &olen));
    return out[0];
}

static embed_u16 s_privileged_port;
static embed_bool s_privileged;

static embed_bool privileged_rule(embed_u8 slot, embed_u16 port)
{
    TEST_ASSERT_EQUAL_UINT8(0u, slot);
    s_privileged_port = port;
    return s_privileged;
}

static void privileged_rule_install(SshPrivilegedPortCb rule)
{
    SshConnectionV.privileged_port_cb = rule;
    SshConnection.set_privileged_port_cb(protocore_ssh_connection_span());
}

static void rfwd_case_begin(void)
{
    stream_claim();
    SshServer.rfwd_proto_handler(protocore_ssh_server_span());
    Protocols.register_builtins(protocore_session_span());
    SshForward.begin(EMBED_NULL);
}

// The count of open listeners of remote forwards.
static unsigned rfwd_listeners(void)
{
    unsigned count = 0u;
    for (unsigned listener = 0u; listener < MAX_LISTENERS; listener++)
    {
        count += (listener_pool[listener].active && listener_pool[listener].proto == PROTO_SSH_RFWD) ? 1u : 0u;
    }
    return count;
}
#endif

// RFC 4254 sec 7.1: only a privileged user can forward a privileged port. The rule of the application decides that, and
// with no rule, the server refuses each port below 1024.
void test_sec7_1_a_privileged_port_needs_a_privileged_user(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    embed_u32 bound = 0u;
    rfwd_case_begin();
    privileged_rule_install(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, rfwd_ask("", 80, &bound));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, rfwd_ask("", 1023, &bound));
    s_privileged = EMBED_FALSE;
    privileged_rule_install(privileged_rule);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, rfwd_ask("", 80, &bound));
    TEST_ASSERT_EQUAL_UINT16(80u, s_privileged_port);
    TEST_ASSERT_EQUAL_UINT(0u, rfwd_listeners());
    s_privileged = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, rfwd_ask("", 80, &bound));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, rfwd_cancel("", 80));
    privileged_rule_install(EMBED_NULL);
    s_privileged_port = 0u;
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, rfwd_ask("", 1024, &bound));
    TEST_ASSERT_EQUAL_UINT16(0u, s_privileged_port);
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.1: for the port 0, the server allocates the next free port above the privileged ones. The reply has
// its number. Where the client wants no reply, it could not learn the port, and nothing binds. A number past 65535 is
// not a port.
void test_sec7_1_the_server_allocates_a_port_for_the_port_zero(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    embed_u32 bound = 0u;
    embed_u8 out[16];
    embed_word olen = 0u;
    rfwd_case_begin();
    TEST_ASSERT_EQUAL_INT(0, global_request(0, "tcpip-forward", 0, "", 0, out, EMBED_SIZEOF(out), &olen));
    TEST_ASSERT_EQUAL_size_t(0u, olen);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, rfwd_ask("", 0x10000 + 2022, &bound));
    TEST_ASSERT_EQUAL_UINT(0u, rfwd_listeners());

    // Another listener has the first port of the range. Thus the allocation takes the next one.
    TcpListenerV.idx = 1;
    TcpListenerV.bind.port = 49152u;
    TcpListenerV.bind.proto = PROTO_NONE;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListenerV.bind.idle_ms = 0u;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, rfwd_ask("", 0, &bound));
    TEST_ASSERT_EQUAL_UINT32(49153u, bound);
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_connect((embed_u16)bound)); // Explicit cast: the port is in 16 bits
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, rfwd_cancel("", (embed_i32)bound));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, rfwd_ask("not an address", 0, &bound));
    TEST_ASSERT_EQUAL_UINT(0u, rfwd_listeners());
    TcpListenerV.idx = 1;
    TcpListener.stop(protocore_tcp_listener_span());
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.1: the address to bind says where the server accepts. A loopback address accepts no connection of
// another host. "localhost" is the loopback address of each protocol family, and it takes two listeners or none.
void test_sec7_1_the_address_to_bind_limits_who_can_connect(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    static const char *const LOCAL[] = {"127.0.0.1", "::1", "localhost"};
    static const char *const REACHED[] = {"", "0.0.0.0", "192.0.2.200"};
    static const char *const REFUSED[] = {"db.example", "10.0.0", "127.0.0.1.example",
                                          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};
    embed_u32 bound = 0u;
    rfwd_case_begin();
    for (embed_word k = 0u; k < EMBED_SIZEOF(LOCAL) / EMBED_SIZEOF(LOCAL[0]); k++)
    {
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(SSH_MSG_REQUEST_SUCCESS, rfwd_ask(LOCAL[k], 2022, &bound), LOCAL[k]);
        TEST_ASSERT_EQUAL_UINT(k < 2u ? 1u : 2u, rfwd_listeners());
        TEST_ASSERT_TRUE_MESSAGE(host_peer_syn_refused(2022u), LOCAL[k]);
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, rfwd_cancel(LOCAL[k], 2022));
        TEST_ASSERT_EQUAL_UINT(0u, rfwd_listeners());
    }
    for (embed_word k = 0u; k < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); k++)
    {
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(SSH_MSG_REQUEST_FAILURE, rfwd_ask(REFUSED[k], 2022, &bound), REFUSED[k]);
    }

    // One free listener: "localhost" needs two, and the refused request leaves none open.
    const embed_bool taken = listener_pool[1].active;
    listener_pool[1].active = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, rfwd_ask("localhost", 2022, &bound));
    listener_pool[1].active = taken;
    TEST_ASSERT_EQUAL_UINT(0u, rfwd_listeners());

    for (embed_word k = 0u; k < EMBED_SIZEOF(REACHED) / EMBED_SIZEOF(REACHED[0]); k++)
    {
        // Explicit cast: each port is in 16 bits
        const embed_u16 port = (embed_u16)(2023u + k);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(SSH_MSG_REQUEST_SUCCESS, rfwd_ask(REACHED[k], port, &bound), REACHED[k]);
        const int peer = host_peer_connect(port);
        TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(-1, peer, REACHED[k]);
        host_peer_reset(peer);
        host_peer_pump();
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, rfwd_cancel(REACHED[k], port));
    }
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.1: a cancel names the address and the port of the forward. Another address cancels nothing.
void test_sec7_1_a_cancel_names_the_address_of_the_forward(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    embed_u32 bound = 0u;
    rfwd_case_begin();
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, rfwd_ask("127.0.0.1", 2022, &bound));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, rfwd_cancel("", 2022));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, rfwd_cancel("127.0.0.2", 2022));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE, rfwd_cancel("127.0.0.10", 2022));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_FAILURE,
                            rfwd_cancel("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 2022));
    TEST_ASSERT_EQUAL_UINT(1u, rfwd_listeners());
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, rfwd_cancel("127.0.0.1", 2022));
    TEST_ASSERT_EQUAL_UINT(0u, rfwd_listeners());
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.2: the open of a forwarded connection names the address and the port of its originator.
void test_sec7_2_a_forwarded_open_names_its_originator(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    rfwd_case_begin();
    embed_u32 bound = 0u;
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_REQUEST_SUCCESS, rfwd_ask("0.0.0.0", 2022, &bound));
    tcp_capture_reset();
    const int peer = host_peer_connect(2022u);
    TEST_ASSERT_NOT_EQUAL_INT(-1, peer);
    const embed_u16 port = pool_entry_of(peer)->pcb->remote_port;
    TEST_ASSERT_NOT_EQUAL_UINT16(0u, port);
    Session.tick(protocore_session_span());
    host_peer_pump();
    embed_u8 want[32];
    const embed_word len = put_string(want, "192.0.2.2");
    wr_u32(want + len, port);
    embed_word sent_len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&sent_len);
    TEST_ASSERT_TRUE(find_bytes(sent, sent_len, (const char *)want, len + 4u) >= 0);
    rfwd_bridge_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 7.2: no host has the port 0 or a port past 65535. The open fails before the policy and before a dial. An
// answer of the owner that is not a reason code of sec 5.1 is a connect failure.
void test_sec7_2_an_open_to_no_port_fails(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    tunnel_case_begin();
    static const embed_u32 PORTS[] = {0u, 0x10000u + 8080u};
    for (embed_word k = 0u; k < EMBED_SIZEOF(PORTS) / EMBED_SIZEOF(PORTS[0]); k++)
    {
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, open_direct_tcpip_start(0, "10.0.0.5", PORTS[k]));
        TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_CONNECT_FAILED, direct_reason);
    }
    static const int ANSWERS[] = {-9, 7};
    open_hook_install(open_hook);
    for (embed_word k = 0u; k < EMBED_SIZEOF(ANSWERS) / EMBED_SIZEOF(ANSWERS[0]); k++)
    {
        s_open_answer = ANSWERS[k];
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, open_direct_tcpip_start(0, "10.0.0.5", 8080));
        TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_CONNECT_FAILED, direct_reason);
    }
    s_open_answer = 0;
    open_hook_install(EMBED_NULL);
    tunnel_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// RFC 4254 sec 5.1: with each client connection in use, the open fails as a connect failure. The policy permits the
// target.
void test_sec5_1_an_open_with_no_free_connection_fails(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    tunnel_case_begin();
    SshConnectionV.forward_policy_cb = permit_all;
    SshConnection.set_forward_policy_cb(protocore_ssh_connection_span());
    int held[PROTOCORE_CLIENT_CONNS];
    for (unsigned k = 0u; k < PROTOCORE_CLIENT_CONNS; k++)
    {
        TcpClientV.dial.ipv4 = HOST_PEER_IP;
        TcpClientV.dial.port = 9u;
        TcpClientV.dial.timeout_ms = 1000u;
        TcpClient.open(protocore_tcp_client_span());
        held[k] = TcpClientV.i32;
    }
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_FAILURE, open_direct_tcpip_start(0, "10.0.0.5", 8080));
    TEST_ASSERT_EQUAL_UINT32(SSH_OPEN_CONNECT_FAILED, direct_reason);
    for (unsigned k = 0u; k < PROTOCORE_CLIENT_CONNS; k++)
    {
        TcpClientV.cid = held[k];
        TcpClient.close(protocore_tcp_client_span());
    }
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, open_direct_tcpip("10.0.0.5", 8080));
    SshConnectionV.forward_policy_cb = EMBED_NULL;
    SshConnection.set_forward_policy_cb(protocore_ssh_connection_span());
    tunnel_case_end();
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}

// A build with no port forward has no forward. Each forward entry refuses or does nothing.
void test_a_build_with_no_port_forward_refuses_each_forward_entry(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    TEST_IGNORE_MESSAGE("the build has a port forward");
#else
    SshConnection.forward_binding(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(-1, SshConnectionV.i32);
    SshConnectionV.ok = EMBED_TRUE;
    SshConnection.forward_begin(protocore_ssh_connection_span());
    TEST_ASSERT_FALSE(SshConnectionV.ok);
    SshConnectionV.ok = EMBED_TRUE;
    SshConnection.rfwd_bridge_open(protocore_ssh_connection_span());
    TEST_ASSERT_FALSE(SshConnectionV.ok);
    SshConnection.rfwd_bridge_data(protocore_ssh_connection_span());
    SshConnection.rfwd_bridge_close(protocore_ssh_connection_span());
    SshConnection.rfwd_bridge_poll(protocore_ssh_connection_span());
    SshConnection.forward_pump(protocore_ssh_connection_span());
    SshConnection.forward_reset(protocore_ssh_connection_span());
#endif
}

// RFC 4254 sec 5: after authentication, the dispatch routes the answers to an open, a request, data and a CLOSE to
// their channel. A malformed request or data ends the connection. A CLOSE after this end sent its own draws no second
// CLOSE.
void test_dispatch_routes_each_answer_request_and_data_after_authentication(void)
{
#if PROTOCORE_SSH_PORT_FORWARD
    stream_claim();
    ssh_sess[0].authed = EMBED_TRUE;
    embed_u8 pkt[32] = {0};
    pkt[0] = SSH_MSG_CHANNEL_OPEN_CONFIRMATION;
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, pkt, 17u));
    pkt[0] = SSH_MSG_CHANNEL_OPEN_FAILURE;
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_OPEN_FAILURE, pkt, 17u));

    const embed_u32 local = open_session(7u, 32768u);
    embed_word n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_REQUEST;
    wr_u32(pkt + n, local);
    n += 4u;
    n += put_string(pkt + n, "shell");
    pkt[n++] = 1u;
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_REQUEST, pkt, n));
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_CHANNEL_REQUEST, pkt, 3u));

    pkt[0] = SSH_MSG_CHANNEL_DATA;
    wr_u32(pkt + 1, local);
    wr_u32(pkt + 5, 4u);
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_DATA, pkt, 13u));
    TEST_ASSERT_EQUAL_INT(-1, dispatch(SSH_MSG_CHANNEL_DATA, pkt, 3u));

    embed_u8 out[16];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, channel_build_close(0, local, out, &olen, EMBED_SIZEOF(out)));
    pkt[0] = SSH_MSG_CHANNEL_CLOSE;
    wr_u32(pkt + 1, local);
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_CLOSE, pkt, 5u));
    TEST_ASSERT_FALSE(ssh_chan[0][local].open);
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_CLOSE, pkt, 5u));
    ssh_sess[0].authed = EMBED_FALSE;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
#else
    TEST_IGNORE_MESSAGE("the build has no port forward");
#endif
}
