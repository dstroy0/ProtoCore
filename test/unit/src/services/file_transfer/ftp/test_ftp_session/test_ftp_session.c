// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The FTP client session (services/file_transfer/ftp/ftp_session.c) over a real TCP client.
//
// RFC 959 sec 5.4 prints the minimum command sequence that a STOR needs. This suite runs it one step at a time, as
// the caller does. The session does not block, and each call answers BUSY until the reply of the server arrives. Thus
// the loop below gives a reply through the connected pcb and calls again. The host pcb model keeps what goes out. Thus
// the suite reads the commands off the wire.
//
// test_ftp tests the wire codec that these steps build and parse. This suite tests the state machine that puts them
// in order. It also tests the requests that the session stops, and a connection that never comes up.

#include "memoria_operor/memoria_operor.h"
#include "services/file_transfer/ftp/ftp_session/ftp_session.c"

#include "network_drivers/transport/tcp/client/client.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own

#include <unity.h>

static embed_u8 g_payload[64];

static embed_word src_bytes(void *ctx, embed_word offset, embed_u8 *out, embed_word cap)
{
    (void)ctx;
    const embed_word left = offset < EMBED_SIZEOF(g_payload) ? EMBED_SIZEOF(g_payload) - offset : 0;
    const embed_word n = cap < left ? cap : left;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = g_payload + offset, .bytes = n);
    return n;
}

void setUp(void)
{
    set_millis(0);
    protocore_net_host_reply_reset();
    for (int i = 0; i < PROTOCORE_CLIENT_CONNS; i++)
    {
        TcpClientV.cid = i;
        TcpClient.close(protocore_tcp_client_span());
    }
    // A stack that holds no connection, and a peer that holds none and keeps no capture.
    host_peer_begin();
    embed_u8 *work = protocore_ftp_session_span();
    if (work)
    {
        FTP_SESSION_CTX(work)->step = (embed_u8)FTP_STEP_IDLE;
        FTP_SESSION_CTX(work)->ctrl = -1;
        FTP_SESSION_CTX(work)->data = -1;
    }
    for (embed_word i = 0; i < EMBED_SIZEOF(g_payload); i++)
    {
        g_payload[i] = (embed_u8)i;
    }
}

void tearDown(void)
{
    protocore_net_host_reply_reset();
}

// The control connection that the session dialed to port 21 of the peer, as the peer holds it. The pump lets
// the handshake finish first.
static int control(void)
{
    host_peer_pump();
    return host_peer_conn_to(21u);
}

// The block of the stack for the control connection, or EMBED_NULL.
static protocore_pcb *wired_pcb(void)
{
    return host_peer_stack_pcb(control());
}

// One reply of the server, sent by the peer on the control connection.
static void deliver(const char *line)
{
    const int conn = control();
    TEST_ASSERT_NOT_EQUAL_INT(-1, conn);
    TEST_ASSERT_EQUAL_UINT(
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX),
        host_peer_send(conn, line, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (line), .cap = MMGR_CARCER_MAX)));
}

static FtpTarget g_target;

static protocore_ftp_state step(void)
{
    g_target.host = "10.0.0.9";
    g_target.port = 21;
    g_target.user = "anonymous";
    g_target.pass = "guest@";
    FtpSessionV.store_args.target = &g_target;
    FtpSessionV.store_args.remote_path = "/upload/O1234.nc";
    FtpSessionV.store_args.total = EMBED_SIZEOF(g_payload);
    FtpSessionV.store_args.src = src_bytes;
    FtpSessionV.store_args.ctx = EMBED_NULL;
    FtpSession.store(protocore_ftp_session_span());
    return FtpSessionV.value;
}

// The octets the session put on the wire, NUL terminated for a substring search.
static const char *sent(void)
{
    return tcp_captured();
}

// ---------------------------------------------------------------------------
// The borrow
// ---------------------------------------------------------------------------

// The span is the PROTOCORE_FTP_SESSION_BORROW bytes the session lives in.
void test_the_span_carves_the_session(void)
{
    embed_u8 *work = protocore_ftp_session_span();
    TEST_ASSERT_NOT_NULL(work);
    TEST_ASSERT_EQUAL_PTR(work, (embed_u8 *)FTP_SESSION_CTX(work));
    TEST_ASSERT_TRUE(EMBED_SIZEOF(FtpSessionCtx) <= PROTOCORE_FTP_SESSION_BORROW);
}

// A borrow arrives zeroed and 0 is a valid socket handle. Thus the carve seats both handles closed.
void test_both_handles_are_seated_closed(void)
{
    embed_u8 *work = protocore_ftp_session_span();
    TEST_ASSERT_EQUAL_INT(-1, FTP_SESSION_CTX(work)->ctrl);
    TEST_ASSERT_EQUAL_INT(-1, FTP_SESSION_CTX(work)->data);
}

// ---------------------------------------------------------------------------
// What it stops before it connects
// ---------------------------------------------------------------------------

// A transfer with no host, no path or no source has nothing to send. Thus the session opens no connection.
void test_an_incomplete_request_opens_nothing(void)
{
    embed_u8 *work = protocore_ftp_session_span();

    FtpSessionV.store_args.target = EMBED_NULL;
    FtpSessionV.store_args.remote_path = "/x";
    FtpSessionV.store_args.total = 4;
    FtpSessionV.store_args.src = src_bytes;
    FtpSession.store(work);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)FtpSessionV.value);

    g_target.host = "10.0.0.9";
    g_target.port = 21;
    FtpSessionV.store_args.target = &g_target;
    FtpSessionV.store_args.remote_path = "";
    FtpSession.store(work);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)FtpSessionV.value);

    FtpSessionV.store_args.remote_path = "/x";
    FtpSessionV.store_args.src = EMBED_NULL;
    FtpSession.store(work);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)FtpSessionV.value);

    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
}

// ---------------------------------------------------------------------------
// RFC 959 sec 5.4: the command sequence
// ---------------------------------------------------------------------------

// The first call connects and waits for the first reply. The client sends nothing until the server speaks first
// (RFC 959 sec 5.4 - the server-PI sends 220 on connect).
void test_the_session_waits_for_the_greeting_before_sending(void)
{
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    TEST_ASSERT_NOT_NULL(wired_pcb());
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
}

// USER then PASS then TYPE I then EPSV, each sent only after its predecessor's reply lands. The
// order is what RFC 959 sec 5.4 prescribes for a STOR.
void test_the_login_sequence_is_user_pass_type_epsv(void)
{
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());

    deliver("220 ready\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (sent()), .cap = MMGR_CARCER_MAX,
                                           .other = ("USER anonymous\r\n"), .other_cap = MMGR_CARCER_MAX)));

    deliver("331 need password\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (sent()), .cap = MMGR_CARCER_MAX,
                                           .other = ("PASS guest@\r\n"), .other_cap = MMGR_CARCER_MAX)));

    deliver("230 logged in\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (sent()), .cap = MMGR_CARCER_MAX,
                                           .other = ("TYPE I\r\n"), .other_cap = MMGR_CARCER_MAX)));

    deliver("200 type set\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (sent()), .cap = MMGR_CARCER_MAX,
                                           .other = ("EPSV\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

// A login that the server does not accept ends the transfer, and the session sends no next command.
void test_a_refused_login_ends_the_transfer(void)
{
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    deliver("220 ready\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    deliver("530 not logged in\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step());
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (sent()), .cap = MMGR_CARCER_MAX,
                                           .other = ("TYPE I\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

// RFC 2428 sec 3: a 229 answers EPSV with the port in (|||port|), and the data connection reuses
// the control connection's host. RFC 959 sec 4.1.2's PASV is the fallback the next test drives.
void test_epsv_opens_the_data_connection_and_sends_stor(void)
{
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    deliver("220 ready\r\n");
    (void)step();
    deliver("331 need password\r\n");
    (void)step();
    deliver("230 logged in\r\n");
    (void)step();
    deliver("200 type set\r\n");
    (void)step();

    deliver("229 Entering Extended Passive Mode (|||41234|)\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (sent()), .cap = MMGR_CARCER_MAX,
                                           .other = ("STOR /upload/O1234.nc\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

// A server that answers 500 to EPSV gets PASV instead. The fallback exists for this server.
void test_a_refused_epsv_falls_back_to_pasv(void)
{
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    deliver("220 ready\r\n");
    (void)step();
    deliver("331 need password\r\n");
    (void)step();
    deliver("230 logged in\r\n");
    (void)step();
    deliver("200 type set\r\n");
    (void)step();

    deliver("500 unknown command\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (sent()), .cap = MMGR_CARCER_MAX,
                                           .other = ("PASV\r\n"), .other_cap = MMGR_CARCER_MAX)));
}

// ---------------------------------------------------------------------------
// RFC 959 sec 5.4: the transfer itself, and each way it ends
// ---------------------------------------------------------------------------

#define FTP_EPSV_PORT 41234u

// A source that has no bytes. Each read comes up short.
static embed_word src_empty(void *ctx, embed_word offset, embed_u8 *out, embed_word cap)
{
    (void)ctx;
    (void)offset;
    (void)out;
    (void)cap;
    return 0u;
}

static void clock_to(embed_u32 ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
}

static const char *find_sent(const char *text)
{
    return (const char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = sent(), .cap = MMGR_CARCER_MAX,
                                                   .other = text, .other_cap = MMGR_CARCER_MAX);
}

// The first reply, the login and TYPE I, up to the point where the session waits for the answer to EPSV.
static void login_to_epsv(void)
{
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    deliver("220 ready\r\n");
    (void)step();
    deliver("331 need password\r\n");
    (void)step();
    deliver("230 logged in\r\n");
    (void)step();
    deliver("200 type set\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
}

// After the 1xx to STOR, the payload goes out on the data connection. The session closes that connection to mark
// the end of the file (RFC 959 sec 3.4). The 226 that follows ends the transfer, and the session sends QUIT.
static void stream_and_finish(embed_u16 data_port)
{
    deliver("150 ok to send data\r\n");
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    host_peer_pump();
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(g_payload), tcp_captured_len());
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_payload, protocore_net_host_tx, EMBED_SIZEOF(g_payload));
    const int data = host_peer_conn_to(data_port);
    TEST_ASSERT_NOT_EQUAL_INT(-1, data);
    TEST_ASSERT_TRUE(host_peer_fin_seen(data));

    tcp_capture_reset(); // the payload holds a zero octet, and the search below reads the capture as text
    deliver("226 transfer complete\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_READY, (int)step());
    TEST_ASSERT_NOT_NULL(find_sent("QUIT\r\n"));
    TEST_ASSERT_EQUAL_INT(-1, FTP_SESSION_CTX(protocore_ftp_session_span())->ctrl);
}

// A whole STOR over EPSV: the payload reaches the data connection unchanged, and the 226 ends the transfer.
void test_a_stor_over_epsv_sends_the_payload_and_reads_226(void)
{
    login_to_epsv();
    deliver("229 Entering Extended Passive Mode (|||41234|)\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    stream_and_finish(FTP_EPSV_PORT);
}

// A whole STOR over PASV. RFC 959 sec 4.1.2: the reply names the address and the port in six numbers, and the port is
// 160 * 256 + 210 = 41170.
void test_a_stor_over_pasv_connects_to_the_address_of_the_reply(void)
{
    login_to_epsv();
    deliver("500 unknown command\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    deliver("227 Entering Passive Mode (10,0,0,9,160,210)\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    TEST_ASSERT_EQUAL_STRING("10.0.0.9", FTP_SESSION_CTX(protocore_ftp_session_span())->data_host);
    TEST_ASSERT_NOT_NULL(find_sent("STOR /upload/O1234.nc\r\n"));
    stream_and_finish(41170u);
}

// A PASV reply that is not 227, or that names port 0, opens no data connection and ends the transfer.
void test_a_bad_pasv_reply_ends_the_transfer(void)
{
    login_to_epsv();
    deliver("500 unknown command\r\n");
    (void)step();
    deliver("227 Entering Passive Mode (10,0,0,9,0,0)\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step());
    TEST_ASSERT_NOT_NULL(find_sent("QUIT\r\n"));
    TEST_ASSERT_NULL(find_sent("STOR"));
}

// A 5xx to STOR is a refused path. The session closes the data connection and both ends of the control.
void test_a_refused_stor_closes_the_data_connection(void)
{
    login_to_epsv();
    deliver("229 Entering Extended Passive Mode (|||41234|)\r\n");
    (void)step();
    const int data = host_peer_conn_to(FTP_EPSV_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, data);
    deliver("553 file name not allowed\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step());
    host_peer_pump();
    TEST_ASSERT_TRUE(host_peer_fin_seen(data));
    TEST_ASSERT_EQUAL_INT(-1, FTP_SESSION_CTX(protocore_ftp_session_span())->data);
}

// A completion reply other than 226 and 250 fails the transfer, after the payload went out.
void test_a_completion_other_than_226_fails_the_transfer(void)
{
    login_to_epsv();
    deliver("229 Entering Extended Passive Mode (|||41234|)\r\n");
    (void)step();
    deliver("150 ok to send data\r\n");
    (void)step();
    deliver("451 local error\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step());
}

// A payload many times the size of the send buffer. Its octet at each offset tells the offset.
#define FTP_LARGE_BYTES 40000u

static embed_u8 large_octet(embed_word offset)
{
    return (embed_u8)(offset * 31u + (offset >> 8));
}

static embed_word src_large(void *ctx, embed_word offset, embed_u8 *out, embed_word cap)
{
    (void)ctx;
    for (embed_word i = 0; i < cap; i++)
    {
        out[i] = large_octet(offset + i);
    }
    return cap;
}

static protocore_ftp_state step_large(void)
{
    FtpSessionV.store_args.total = FTP_LARGE_BYTES;
    FtpSessionV.store_args.src = src_large;
    FtpSession.store(protocore_ftp_session_span());
    return FtpSessionV.value;
}

// The transfer up to the 1xx, with the data connection of the peer.
static int large_begun(void)
{
    login_to_epsv();
    deliver("229 Entering Extended Passive Mode (|||41234|)\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step_large());
    host_peer_pump();
    const int data = host_peer_conn_to(FTP_EPSV_PORT);
    TEST_ASSERT_NOT_EQUAL_INT(-1, data);
    deliver("150 ok to send data\r\n");
    return data;
}

// A file larger than the send buffer goes out as the peer acknowledges it, and each octet arrives one time and in
// order. The server can give 250 at the end (RFC 959 sec 5.4).
void test_a_file_larger_than_the_send_buffer_arrives_whole(void)
{
    const int data = large_begun();
    tcp_capture_reset();
    unsigned calls = 0u;
    while (!host_peer_fin_seen(data) && calls < 10000u)
    {
        TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step_large());
        host_peer_pump();
        calls++;
    }
    TEST_ASSERT_TRUE(calls > 1u);
    TEST_ASSERT_EQUAL_UINT(FTP_LARGE_BYTES, tcp_captured_len());
    for (embed_word i = 0; i < FTP_LARGE_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(large_octet(i), protocore_net_host_tx[i]);
    }
    tcp_capture_reset();
    deliver("250 file is there\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_READY, (int)step_large());
}

// A peer that acknowledges nothing leaves no room. The session waits for its deadline, and the transfer then fails.
void test_a_peer_that_takes_no_data_times_out(void)
{
    const int data = large_begun();
    host_peer_hold(data, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step_large());
    clock_to(millis() + PROTOCORE_FTP_TIMEOUT_MS / 2u);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step_large());
    clock_to(millis() + PROTOCORE_FTP_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step_large());
    host_peer_hold(data, EMBED_FALSE);
}

// A server that ends the data connection in the middle of the file ends the transfer, with no wait for the deadline.
void test_a_data_connection_that_the_server_ends_fails_the_transfer(void)
{
    const int data = large_begun();
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step_large());
    host_peer_reset(data);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step_large());
}

// A source that comes up short stops the stream. The session still closes the data connection, and the transfer
// fails.
void test_a_short_source_stops_the_stream(void)
{
    login_to_epsv();
    deliver("229 Entering Extended Passive Mode (|||41234|)\r\n");
    (void)step();
    deliver("150 ok to send data\r\n");
    FtpSessionV.store_args.src = src_empty;
    FtpSession.store(protocore_ftp_session_span());
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)FtpSessionV.value);
    host_peer_pump();
    TEST_ASSERT_TRUE(host_peer_fin_seen(host_peer_conn_to(FTP_EPSV_PORT)));
}

// A path too long for one command line fails the transfer, and the session sends no STOR.
void test_a_path_too_long_for_a_command_fails_the_transfer(void)
{
    static char long_path[PROTOCORE_FTP_CMD_MAX + 8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_path, .val = (embed_u8)'a', .bytes = EMBED_SIZEOF(long_path) - 1u);
    long_path[0] = '/';
    long_path[EMBED_SIZEOF(long_path) - 1u] = '\0';

    login_to_epsv();
    deliver("229 Entering Extended Passive Mode (|||41234|)\r\n");
    FtpSessionV.store_args.remote_path = long_path;
    FtpSession.store(protocore_ftp_session_span());
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)FtpSessionV.value);
    TEST_ASSERT_NULL(find_sent("STOR"));
}

// A server that logs an anonymous user in at once answers USER with 230. The session sends no PASS, and goes on to
// TYPE I. A target with no user logs in as anonymous.
void test_a_230_to_user_goes_straight_to_type(void)
{
    g_target.user = EMBED_NULL;
    g_target.pass = EMBED_NULL;
    g_target.host = "10.0.0.9";
    g_target.port = 0; // the control port of FTP
    FtpSessionV.store_args.target = &g_target;
    FtpSessionV.store_args.remote_path = "/upload/O1234.nc";
    FtpSessionV.store_args.total = EMBED_SIZEOF(g_payload);
    FtpSessionV.store_args.src = src_bytes;
    FtpSessionV.store_args.ctx = EMBED_NULL;
    FtpSession.store(protocore_ftp_session_span());
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)FtpSessionV.value);
    TEST_ASSERT_NOT_EQUAL_INT(-1, control()); // port 0 dialed port 21

    deliver("220 ready\r\n");
    FtpSession.store(protocore_ftp_session_span());
    TEST_ASSERT_NOT_NULL(find_sent("USER anonymous\r\n"));
    deliver("230 logged in\r\n");
    FtpSession.store(protocore_ftp_session_span());
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)FtpSessionV.value);
    TEST_ASSERT_NULL(find_sent("PASS"));
    TEST_ASSERT_NOT_NULL(find_sent("TYPE I\r\n"));
}

// A reply that fills the reply buffer with no line end is malformed. The session ends the transfer.
void test_a_reply_too_big_for_the_buffer_fails_the_transfer(void)
{
    static char big[PROTOCORE_FTP_REPLY_BUF + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = big, .val = (embed_u8)'x', .bytes = PROTOCORE_FTP_REPLY_BUF);
    big[PROTOCORE_FTP_REPLY_BUF] = '\0';

    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    deliver(big);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step());
}

// A server that closes the control connection before its reply ends the transfer.
void test_a_closed_control_connection_fails_the_transfer(void)
{
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    host_peer_close(control());
    host_peer_pump();
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step());
}

// A reply that does not arrive by PROTOCORE_FTP_TIMEOUT_MS ends the transfer.
void test_a_reply_that_does_not_arrive_times_out(void)
{
    clock_to(1000u);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    clock_to(2000u);
    deliver("220 ready\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step()); // USER goes out, and arms the deadline
    clock_to(2000u + PROTOCORE_FTP_TIMEOUT_MS - 1u);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    clock_to(2000u + PROTOCORE_FTP_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step());
    clock_to(0u);
}

// The peer sends the replies in @p replies, one for each call, and resets the control connection after the last
// one. The command that the session sends next has no connection, and the transfer fails.
static void reset_after(const char *const *replies, embed_word count)
{
    setUp();
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    for (embed_word i = 0; i + 1u < count; i++)
    {
        deliver(replies[i]);
        TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    }
    deliver(replies[count - 1u]);
    host_peer_pump();
    host_peer_reset(control());
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step());
}

// A command that the control connection does not take ends the transfer. These commands are USER, PASS, TYPE I after
// a 230 to PASS or to USER, and PASV after an EPSV that the server does not accept.
void test_a_command_the_connection_does_not_take_fails_the_transfer(void)
{
    static const char *const USER[] = {"220 ready\r\n"};
    static const char *const PASS[] = {"220 ready\r\n", "331 need password\r\n"};
    static const char *const TYPE[] = {"220 ready\r\n", "331 need password\r\n", "230 logged in\r\n"};
    static const char *const TYPE_AFTER_USER[] = {"220 ready\r\n", "230 logged in\r\n"};
    static const char *const PASV[] = {"220 ready\r\n", "331 need password\r\n", "230 logged in\r\n",
                                       "200 type set\r\n", "500 unknown command\r\n"};
    reset_after(USER, 1u);
    reset_after(PASS, 2u);
    reset_after(TYPE, 3u);
    reset_after(TYPE_AFTER_USER, 2u);
    reset_after(PASV, 5u);
}

// A control connection that closes while the session waits for the answer to USER or to EPSV ends the transfer.
void test_a_close_during_login_or_epsv_fails_the_transfer(void)
{
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    deliver("220 ready\r\n");
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)step());
    host_peer_close(control());
    host_peer_pump();
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step());

    setUp();
    login_to_epsv();
    host_peer_close(control());
    host_peer_pump();
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)step());
}

// A host by name waits for its query, and the reply deadline bounds the query. A name that does not resolve by then
// opens no connection.
void test_a_host_name_that_does_not_resolve_fails_the_transfer(void)
{
    clock_to(1000u);
    g_target.host = "ftp.example";
    g_target.port = 21;
    g_target.user = "anonymous";
    g_target.pass = "guest@";
    FtpSessionV.store_args.target = &g_target;
    FtpSessionV.store_args.remote_path = "/upload/O1234.nc";
    FtpSessionV.store_args.total = EMBED_SIZEOF(g_payload);
    FtpSessionV.store_args.src = src_bytes;
    FtpSessionV.store_args.ctx = EMBED_NULL;
    FtpSession.store(protocore_ftp_session_span());
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_BUSY, (int)FtpSessionV.value);
    clock_to(1000u + PROTOCORE_FTP_TIMEOUT_MS);
    FtpSession.store(protocore_ftp_session_span());
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_FTP_FAILED, (int)FtpSessionV.value);
    TEST_ASSERT_EQUAL_INT(-1, host_peer_conn_to(21u));
    TEST_ASSERT_EQUAL_size_t(0u, tcp_captured_len());
    clock_to(0u);
}
