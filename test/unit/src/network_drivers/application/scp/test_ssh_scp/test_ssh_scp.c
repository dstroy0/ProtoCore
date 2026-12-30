// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The SCP server (network_drivers/application/scp/ssh_scp/ssh_scp.c). test_scp has the cases of the rcp records. This
// suite has the cases of the server: what begin() binds, and each transfer on a live connection of the host link.
//
// No document specifies the rcp protocol. The oracle is the control flow of the OpenSSH scp client and server, which
// the header of the module states. The channel messages are those of RFC 4254.

#include "endian/endian.h"
#include "network_drivers/application/scp/ssh_scp/ssh_scp.c"
#include "network_drivers/presentation/ssh/ssh.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "server/storage/mnt_ram/mnt_ram.h"
#include "test/core_setup/hal/host/host_peer.h"

#include <unity.h>

static embed_u8 suite_mnt_work[16]; // the borrow an entry takes; Mnt never reads it

void setUp(void)
{
    const protocore_mnt_backend *mnt_ram_backend = MntRam.backend(suite_mnt_work);
    MntV.args.backend = mnt_ram_backend;
    Mnt.mount(suite_mnt_work);
    MntRam.format(suite_mnt_work);
}
void tearDown(void)
{
}

// ---------------------------------------------------------------------------
// The borrow
// ---------------------------------------------------------------------------

// The span is the PROTOCORE_SSH_SCP_BORROW bytes the context lives in, and the control line's
// filename buffer is inside it.
void test_the_span_carves_the_context(void)
{
    embed_u8 *work = protocore_ssh_scp_span();
    TEST_ASSERT_NOT_NULL(work);
    TEST_ASSERT_EQUAL_PTR(work, (embed_u8 *)SSH_SCP_CTX(work));
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_FILESYSTEM_PATH_MAX, EMBED_SIZEOF(SSH_SCP_CTX(work)->leaf));
    TEST_ASSERT_TRUE(EMBED_SIZEOF(SshScpCtx) <= PROTOCORE_SSH_SCP_BORROW);

    // A borrow arrives zeroed and root 0 is a valid root. Thus an unbound server reading 0 would
    // resolve against whatever storage was bound first. The carve seats -1, and this runs before
    // any begin() binds one.
    TEST_ASSERT_EQUAL_INT(-1, SSH_SCP_CTX(work)->root);
}

// Taken once: a second call answers with the same bytes.
void test_the_span_is_taken_once(void)
{
    TEST_ASSERT_EQUAL_PTR(protocore_ssh_scp_span(), protocore_ssh_scp_span());
}

// ---------------------------------------------------------------------------
// What begin binds
// ---------------------------------------------------------------------------

// The server binds its root by name. Thus two servers that name different mounts have different storage. Each later
// resolve uses the handle that the bind gives.
void test_begin_binds_its_own_mount(void)
{
    embed_u8 *work = protocore_ssh_scp_span();
    SshScp.begin(work);
    TEST_ASSERT_TRUE(SSH_SCP_CTX(work)->root >= 0);

    Fs.mount = "mnt/scp";
    Fs.begin(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(Fs.i32, SSH_SCP_CTX(work)->root);
}

// The name of the root has no leading separator, and its path is absolute, as a store over a VFS takes it. The bind
// makes that directory on the store. Thus a stat of the root finds a directory before any upload.
void test_the_root_of_the_service_is_an_absolute_directory(void)
{
    embed_u8 *work = protocore_ssh_scp_span();
    SshScp.begin(work);
    Fs.path.root = SSH_SCP_CTX(work)->root;
    Fs.path.dir = "/";
    Fs.path.name = "";
    Fs.resolve(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_STRING("/mnt/scp", Fs.text);

    protocore_mnt_stat st = {0};
    Fs.path.root = SSH_SCP_CTX(work)->root;
    Fs.path.dir = "/";
    Fs.path.name = "";
    Fs.io.stat = &st;
    Fs.stat(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    TEST_ASSERT_TRUE(st.is_dir);
}

// Each entry starts with the handle -1. Handle 0 is valid, and a close of it takes a file that another server holds
// open.
void test_begin_marks_every_connection_as_holding_no_file(void)
{
    SshScp.begin(protocore_ssh_scp_span());
    for (int i = 0; i < MAX_SSH_CONNS; i++)
    {
        TEST_ASSERT_EQUAL_INT(-1, scp_conns[i].fh);
    }
}

// The channel layer calls the server through its callbacks. The first begin installs them. A second begin binds the
// root again, and installs nothing.
void test_begin_registers_the_channel_callbacks_once(void)
{
    embed_u8 *work = protocore_ssh_scp_span();
    SshScp.begin(work);
    TEST_ASSERT_NOT_NULL(SshConnectionV.scp_open_cb);
    TEST_ASSERT_NOT_NULL(SshConnectionV.scp_data_cb);
    TEST_ASSERT_NOT_NULL(protocore_ssh_channel_scp_poll_cb());
    TEST_ASSERT_TRUE(SSH_SCP_CTX(work)->registered);

    SshConnectionV.scp_open_cb = EMBED_NULL;
    SshConnection.set_scp_open_cb(protocore_ssh_connection_span());
    SshScp.begin(work);
    TEST_ASSERT_NULL(SshConnectionV.scp_open_cb);
}

// The SSH connection closes in the middle of a transfer. Thus the transfer stops, and the file that it writes closes.
void test_a_close_of_the_connection_closes_the_file_of_the_transfer(void)
{
    embed_u8 *work = protocore_ssh_scp_span();
    SshScp.begin(work);
    const SshScpCloseCb close_cb = protocore_ssh_channel_scp_close_cb();
    TEST_ASSERT_NOT_NULL(close_cb);

    Fs.path.root = SSH_SCP_CTX(work)->root;
    Fs.path.dir = "/";
    Fs.path.name = "part";
    Fs.io.mode = PROTOCORE_MNT_WRITE;
    Fs.open(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.i32 >= 0);
    scp_conns[0].active = EMBED_TRUE;
    scp_conns[0].fh = Fs.i32;

    close_cb(0);
    TEST_ASSERT_FALSE(scp_conns[0].active);
    TEST_ASSERT_EQUAL_INT(-1, scp_conns[0].fh);
}

// ---------------------------------------------------------------------------
// What the callbacks refuse
// ---------------------------------------------------------------------------

// The table has one entry for each SSH connection. An index past its end is not a connection of this server.
void test_a_slot_past_the_table_is_not_touched(void)
{
    SshScp.begin(protocore_ssh_scp_span());
    scp_conns[0].active = EMBED_FALSE;
    protocore_scp_on_open((embed_u8)MAX_SSH_CONNS, 1, "scp -t /", 8);
    protocore_scp_on_data((embed_u8)MAX_SSH_CONNS, 1, (const embed_u8 *)"C0644 1 a\n", 10);
    protocore_scp_on_poll((embed_u8)MAX_SSH_CONNS);
    protocore_scp_on_close((embed_u8)MAX_SSH_CONNS);
    TEST_ASSERT_FALSE(scp_conns[0].active);
}

// Data for a channel that never opened a transfer, or for a different channel than the one that
// did, is not part of any record.
void test_data_outside_an_open_transfer_is_dropped(void)
{
    embed_u8 *work = protocore_ssh_scp_span();
    SshScp.begin(work);

    scp_conns[0].active = EMBED_FALSE;
    scp_conns[0].cl_len = 0;
    protocore_scp_on_data(0, 7, (const embed_u8 *)"C0644 1 a\n", 10);
    TEST_ASSERT_EQUAL_UINT(0, scp_conns[0].cl_len);

    scp_conns[0].active = EMBED_TRUE;
    scp_conns[0].channel = 7;
    scp_conns[0].st = WAIT_CLINE;
    protocore_scp_on_data(0, 9, (const embed_u8 *)"C0644 1 a\n", 10);
    TEST_ASSERT_EQUAL_UINT(0, scp_conns[0].cl_len);
}

// A control line arrives a byte at a time over a stream. Thus the server holds what it has and asks
// for nothing until the newline that ends it.
void test_a_partial_control_line_is_held(void)
{
    embed_u8 *work = protocore_ssh_scp_span();
    SshScp.begin(work);

    scp_conns[0].active = EMBED_TRUE;
    scp_conns[0].channel = 4;
    scp_conns[0].slot = 0;
    scp_conns[0].st = WAIT_CLINE;
    scp_conns[0].cl_len = 0;
    scp_conns[0].fh = -1;

    protocore_scp_on_data(0, 4, (const embed_u8 *)"C0644 ", 6);
    TEST_ASSERT_EQUAL_UINT(6, scp_conns[0].cl_len);
    protocore_scp_on_data(0, 4, (const embed_u8 *)"11 x", 4);
    TEST_ASSERT_EQUAL_UINT(10, scp_conns[0].cl_len);
    TEST_ASSERT_EQUAL_INT(-1, scp_conns[0].fh);
    TEST_ASSERT_TRUE(scp_conns[0].st == WAIT_CLINE);
}

// ---------------------------------------------------------------------------
// The transfers, on a live connection
// ---------------------------------------------------------------------------

#define WIDE_WINDOW 32768u
#define PEER_CHANNEL 7u // the id that the client gives to its end

// What the server put on the channel since the last look.
typedef struct
{
    embed_u8 data[4096]; // the octets of each CHANNEL_DATA, one behind the other
    embed_word data_len;
    unsigned statuses; // the count of exit-status requests
    embed_u32 status;  // the last one
    unsigned eofs;
    unsigned closes;
} Answer;

static Answer g_answer;
static embed_u8 g_octets[1500];
static protocore_mnt_backend g_faulty; // the RAM store, with one entry that fails

static embed_u32 rd_u32(const embed_u8 *at)
{
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = at, .width = MMGR_ENDIAN_32);
}

static embed_word text_len(const char *text)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 512u);
}

// Reads each packet that the server sent. No key exchange ran. Thus each packet is in the clear, with no MAC (RFC
// 4253 sec 6).
static void answer_read(void)
{
    host_peer_pump();
    embed_word len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    g_answer = (Answer){0};
    for (embed_word at = 0u; at < len;)
    {
        const embed_u8 *const payload = sent + at + 5u;
        switch (payload[0])
        {
        case SSH_MSG_CHANNEL_DATA:
            TEST_ASSERT_EQUAL_UINT32(PEER_CHANNEL, rd_u32(payload + 1u));
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_answer.data + g_answer.data_len, .src = payload + 9u,
                       .bytes = rd_u32(payload + 5u));
            g_answer.data_len += rd_u32(payload + 5u);
            break;
        case SSH_MSG_CHANNEL_REQUEST:
            TEST_ASSERT_EQUAL_MEMORY("exit-status", payload + 9u, 11u);
            g_answer.status = rd_u32(payload + 21u);
            g_answer.statuses++;
            break;
        case SSH_MSG_CHANNEL_EOF:
            g_answer.eofs++;
            break;
        case SSH_MSG_CHANNEL_CLOSE:
            g_answer.closes++;
            break;
        default:
            TEST_FAIL_MESSAGE("a message that no transfer sends");
        }
        at += 4u + rd_u32(sent + at);
    }
    tcp_capture_reset();
}

static void expect_data(const char *data, embed_word len)
{
    answer_read();
    TEST_ASSERT_EQUAL_size_t(len, g_answer.data_len);
    TEST_ASSERT_EQUAL_MEMORY(data, g_answer.data, len);
    TEST_ASSERT_EQUAL_UINT(0u, g_answer.closes);
}

static void expect_ack(void)
{
    expect_data("\0", 1u);
}

// The channel ended one time, with @p status.
static void expect_end(embed_u32 status)
{
    answer_read();
    TEST_ASSERT_EQUAL_UINT(1u, g_answer.statuses);
    TEST_ASSERT_EQUAL_UINT32(status, g_answer.status);
    TEST_ASSERT_EQUAL_UINT(1u, g_answer.eofs);
    TEST_ASSERT_EQUAL_UINT(1u, g_answer.closes);
    TEST_ASSERT_FALSE(scp_conns[0].active);
    TEST_ASSERT_EQUAL_INT(-1, scp_conns[0].fh);
}

static embed_u32 channel_opens(embed_u32 window)
{
    static const embed_u8 SESSION[] = {SSH_MSG_CHANNEL_OPEN, 0u, 0u, 0u, 7u, 's', 'e', 's', 's', 'i', 'o', 'n'};
    static embed_u8 message[32];
    static embed_u8 reply[64];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message, .src = SESSION, .bytes = EMBED_SIZEOF(SESSION));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 12u, .val = PEER_CHANNEL, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 16u, .val = window, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 20u, .val = 32768u, .width = MMGR_ENDIAN_32);
    SshConnectionV.chan.slot = 0u;
    SshConnectionV.chan.payload = message;
    SshConnectionV.chan.len = 24u;
    SshConnectionV.chan.out = reply;
    SshConnectionV.chan.cap = EMBED_SIZEOF(reply);
    SshConnection.channel_handle_open(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, reply[0]);
    return rd_u32(reply + 5u);
}

// Binds SSH entry 0 to a socket that the host peer opened, and starts the server.
static void server_starts(void)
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
    ssh_sess[0].kexinit_sent = EMBED_FALSE;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
    SshNetworkV.ssh_slot = 0;
    SshNetworkV.handle = 0;
    SshNetworkV.stream.kind = SSH_STREAM_ACCEPTED;
    SshNetwork.claim(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT(0, SshNetworkV.i32);
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    SshScp.begin(protocore_ssh_scp_span());
    tcp_capture_reset();
}

static void runs(embed_u32 channel, const char *command)
{
    protocore_scp_on_open(0u, channel, command, text_len(command));
}

static void sends(embed_u32 channel, const char *data, embed_word len)
{
    protocore_scp_on_data(0u, channel, (const embed_u8 *)data, len);
}

// Hands the EOF or the CLOSE of the client to the connection layer.
static void client_ends(embed_u32 channel, embed_u8 type, void (*const handle)(const embed_u8 *))
{
    static embed_u8 message[5];
    static embed_u8 reply[16];
    message[0] = type;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 1u, .val = channel, .width = MMGR_ENDIAN_32);
    SshConnectionV.chan.slot = 0u;
    SshConnectionV.chan.payload = message;
    SshConnectionV.chan.len = EMBED_SIZEOF(message);
    SshConnectionV.chan.out = reply;
    SshConnectionV.chan.cap = EMBED_SIZEOF(reply);
    handle(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
}

static void sends_eof(embed_u32 channel)
{
    client_ends(channel, SSH_MSG_CHANNEL_EOF, SshConnection.channel_handle_eof);
    protocore_scp_on_poll(0u);
}

static void file_put(const char *name, const void *data, embed_word len)
{
    Fs.path.root = SSH_SCP_CTX(protocore_ssh_scp_span())->root;
    Fs.path.dir = "/";
    Fs.path.name = name;
    Fs.io.mode = PROTOCORE_MNT_WRITE;
    Fs.open(protocore_filesystem_span());
    const int handle = Fs.i32;
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, handle);
    Fs.io.handle = handle;
    Fs.io.wbuf = data;
    Fs.io.n = len;
    Fs.write(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(len, Fs.i32);
    Fs.io.handle = handle;
    Fs.close(protocore_filesystem_span());
}

static void expect_file(const char *name, const char *data)
{
    static char found[64];
    Fs.path.root = SSH_SCP_CTX(protocore_ssh_scp_span())->root;
    Fs.path.dir = "/";
    Fs.path.name = name;
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    const int handle = Fs.i32;
    TEST_ASSERT_GREATER_OR_EQUAL_INT_MESSAGE(0, handle, name);
    Fs.io.handle = handle;
    Fs.io.buf = found;
    Fs.io.n = EMBED_SIZEOF(found);
    Fs.read(protocore_filesystem_span());
    TEST_ASSERT_EQUAL_INT(text_len(data), Fs.i32);
    TEST_ASSERT_EQUAL_STRING_LEN(data, found, text_len(data));
    Fs.io.handle = handle;
    Fs.close(protocore_filesystem_span());
}

static void directory_make(const char *name)
{
    Fs.path.root = SSH_SCP_CTX(protocore_ssh_scp_span())->root;
    Fs.path.dir = "/";
    Fs.path.name = name;
    Fs.mkdir(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
}

// One scp command of the client can name many files. They all go to the one sink, and the EOF of the client ends it.
void test_an_upload_takes_each_file_of_the_client(void)
{
    server_starts();
    const embed_u32 channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -d -t /");
    expect_ack();
    sends(channel, "C0644 5 one\n", 12u);
    expect_ack();
    sends(channel, "he", 2u);
    sends(channel, "llo\0", 4u);
    expect_ack();
    sends(channel, "C0600 0 none\n", 13u);
    expect_ack();
    sends(channel, "\0", 1u);
    expect_ack();
    sends(channel, "C0644 3 two\n", 12u);
    sends(channel, "abc\0", 4u);
    expect_data("\0\0", 2u);
    protocore_scp_on_poll(0u);
    TEST_ASSERT_TRUE(scp_conns[0].active);
    sends_eof(channel);
    expect_end(0u);
    protocore_scp_on_poll(0u); // a poll with no transfer sends nothing
    answer_read();
    TEST_ASSERT_EQUAL_UINT(0u, g_answer.statuses);
    expect_file("one", "hello");
    expect_file("none", "");
    expect_file("two", "abc");
}

// The target is a file name, or it names a directory in one of three ways. The client sends "." for a target with no
// path.
void test_the_target_names_a_file_or_a_directory(void)
{
    static const struct
    {
        const char *command;
        const char *file;
    } ROWS[] = {{"scp -t /name", "name"}, {"scp -t .", "leaf"},    {"scp -t .rc", ".rc"},
                {"scp -t /old", "old"},   {"scp -t /d", "d/leaf"}, {"scp -t /d/", "d/leaf"}};
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        MntRam.format(suite_mnt_work);
        server_starts();
        directory_make("d");
        file_put("old", "text", 4u);
        const embed_u32 channel = channel_opens(WIDE_WINDOW);
        runs(channel, ROWS[row].command);
        sends(channel, "C0644 2 leaf\n", 13u);
        sends(channel, "ok\0", 3u);
        expect_data("\0\0\0", 3u);
        sends_eof(channel);
        expect_end(0u);
        expect_file(ROWS[row].file, "ok");
    }
}

// scp -p sends the times of each file in a record of its own, and waits for its ack.
void test_a_record_of_times_draws_an_ack(void)
{
    server_starts();
    const embed_u32 channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -p -t /timed");
    expect_ack();
    sends(channel, "T1700000000 0 1700000001 0\n", 27u);
    expect_ack();
    sends(channel, "C0644 1 timed\nx\0", 16u);
    expect_data("\0\0", 2u);
    sends_eof(channel);
    expect_end(0u);
    expect_file("timed", "x");
}

// A control line longer than the buffer of the server names no file. Without the refusal, the name would lose its end.
void test_a_control_line_past_the_buffer_draws_an_error(void)
{
    server_starts();
    const embed_u32 channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -t /");
    expect_ack();
    char line[EMBED_SIZEOF(scp_conns[0].cl) + 8u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = line, .val = '0', .bytes = EMBED_SIZEOF(line));
    line[0] = 'C';
    line[8] = ' ';
    static const char NAME_AT_THE_END[] = " long_name\n";
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = line + EMBED_SIZEOF(line) - (EMBED_SIZEOF(NAME_AT_THE_END) - 1u),
               .src = NAME_AT_THE_END, .bytes = EMBED_SIZEOF(NAME_AT_THE_END) - 1u);
    sends(channel, line, EMBED_SIZEOF(line));
    static const char REFUSAL[] = "\x02unsupported scp record\n";
    expect_end(1u);
    TEST_ASSERT_EQUAL_size_t(text_len(REFUSAL), g_answer.data_len);
    TEST_ASSERT_EQUAL_MEMORY(REFUSAL, g_answer.data, text_len(REFUSAL));
}

// The source tells of a file that it cannot open, or that it cannot read to its end. The other files arrive, and the
// exit status tells of the error.
void test_an_error_of_the_source_gives_a_bad_status(void)
{
    server_starts();
    const embed_u32 channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -t /");
    expect_ack();
    static const char GONE[] = "\x01scp: gone: No such file\n";
    sends(channel, GONE, EMBED_SIZEOF(GONE) - 1u);
    answer_read();
    TEST_ASSERT_EQUAL_size_t(0u, g_answer.data_len);
    sends(channel, "C0644 2 good\nok\0", 16u);
    expect_data("\0\0", 2u);
    sends_eof(channel);
    expect_end(1u);
    expect_file("good", "ok");

    const embed_u32 next = channel_opens(WIDE_WINDOW);
    runs(next, "scp -t /");
    static const char BAD[] = "C0644 2 bad\n..\x01scp: bad: I/O error\n";
    sends(next, BAD, EMBED_SIZEOF(BAD) - 1u);
    expect_data("\0\0\0", 3u);
    sends_eof(next);
    expect_end(1u);
}

// An upload is not whole when the EOF of the client comes in a control line, in a file, or before its end byte.
void test_an_upload_that_ends_early_has_a_bad_status(void)
{
    static const char *const SENT[] = {"C0644 5", "C0644 5 f\nab", "C0644 2 f\nab"};
    for (embed_word row = 0u; row < EMBED_SIZEOF(SENT) / EMBED_SIZEOF(SENT[0]); row++)
    {
        server_starts();
        const embed_u32 channel = channel_opens(WIDE_WINDOW);
        runs(channel, "scp -t /");
        sends(channel, SENT[row], text_len(SENT[row]));
        sends_eof(channel);
        expect_end(1u);
    }
}

// Each failure gives one error record, then the exit status 1 and one end of the channel.
void test_each_failure_gives_its_record_and_ends_the_channel(void)
{
    static const struct
    {
        const char *command;
        const char *sent;
        const char *answer; // behind the first ack, for a command that gets one
    } ROWS[] = {
        {"scp /f", "", "\x02unsupported scp command\n"},
        {"scp -r -t /", "D0755 0 dir\n", "\x02unsupported scp record\n"},
        {"scp -t /", "C0644 1 ../f\n",
         "\x02"
         "cannot create file\n"},
        {"scp -f /gone", "", "\x02no such file\n"},
        {"scp -f /", "", "\x02no such file\n"},
        {"scp -f /f/", "", "\x02no such file\n"},
    };
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        server_starts();
        file_put("f", "x", 1u);
        const embed_u32 channel = channel_opens(WIDE_WINDOW);
        runs(channel, ROWS[row].command);
        sends(channel, ROWS[row].sent, text_len(ROWS[row].sent));
        expect_end(1u);
        const embed_word acks = ROWS[row].sent[0] != '\0' ? 1u : 0u;
        TEST_ASSERT_EQUAL_size_t(acks + text_len(ROWS[row].answer), g_answer.data_len);
        TEST_ASSERT_EQUAL_MEMORY(ROWS[row].answer, g_answer.data + acks, text_len(ROWS[row].answer));
    }
}

// The store is full in the file. The source sends the whole file before it reads. Thus the error comes behind its end.
void test_a_full_store_gives_an_error_behind_the_file(void)
{
    server_starts();
    const embed_u32 channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -t /full");
    sends(channel, "C0644 3000 full\n", 16u);
    sends(channel, (const char *)g_octets, EMBED_SIZEOF(g_octets));
    sends(channel, (const char *)g_octets, EMBED_SIZEOF(g_octets));
    expect_data("\0\0", 2u);
    sends(channel, "\0", 1u);
    expect_end(1u);
    TEST_ASSERT_EQUAL_size_t(13u, g_answer.data_len);
    TEST_ASSERT_EQUAL_MEMORY("\x02write error\n", g_answer.data, 13u);
}

// A download sends its control line, then the file as the window of the client takes it, then the end byte.
void test_a_download_follows_the_window_of_the_client(void)
{
    static const char LINE[] = "C0644 1500 f\n";
    for (embed_word at = 0u; at < EMBED_SIZEOF(g_octets); at++)
    {
        g_octets[at] = (embed_u8)(at * 7u); // Explicit cast keeps the low octet of the pattern
    }
    server_starts();
    file_put("f", g_octets, EMBED_SIZEOF(g_octets));
    const embed_u32 channel =
        channel_opens((embed_u32)(EMBED_SIZEOF(LINE) - 1u + 1100u)); // Explicit cast of a small constant
    runs(channel, "scp -f /f");
    protocore_scp_on_poll(0u); // the sink is not ready
    answer_read();
    TEST_ASSERT_EQUAL_size_t(0u, g_answer.data_len);
    sends(channel, "\0", 1u);
    expect_data(LINE, EMBED_SIZEOF(LINE) - 1u);
    sends(channel, "\0", 1u);
    ssh_sess[0].kexinit_sent = EMBED_TRUE; // a key exchange stops the data of each channel (RFC 4253 sec 7.1)
    protocore_scp_on_poll(0u);
    answer_read();
    TEST_ASSERT_EQUAL_size_t(0u, g_answer.data_len);
    ssh_sess[0].kexinit_sent = EMBED_FALSE;
    protocore_scp_on_poll(0u);
    expect_data((const char *)g_octets, 1100u);
    sends(channel, "\0", 1u); // an ack that nothing asked for changes nothing
    ssh_chan[0][channel].flow.peer_window += 400u;
    protocore_scp_on_poll(0u);
    expect_data((const char *)g_octets + 1100u, 400u);
    ssh_chan[0][channel].flow.peer_window += 1u;
    protocore_scp_on_poll(0u);
    expect_ack();
    sends(channel, "\0", 1u);
    expect_end(0u);
}

// The path of a command can have no '/', and its file can be empty. The sink ends a download with an error byte.
void test_the_sink_ends_a_download_with_an_error_byte(void)
{
    server_starts();
    file_put("f", "", 0u);
    const embed_u32 channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -f f");
    sends(channel, "\0", 1u);
    expect_data("C0644 0 f\n", 10u);
    sends(channel, "\x01scp: no room\n", 14u);
    expect_end(1u);
    TEST_ASSERT_EQUAL_size_t(0u, g_answer.data_len);
}

static int open_fails(const char *path, int mode)
{
    (void)path;
    (void)mode;
    return -1;
}

static int read_fails(int handle, void *buf, embed_word n)
{
    (void)handle;
    (void)buf;
    (void)n;
    return -1;
}

static void store_mount(const protocore_mnt_backend *backend)
{
    MntV.args.backend = backend;
    Mnt.mount(suite_mnt_work);
}

void test_a_fault_of_the_store_ends_a_download(void)
{
    server_starts();
    file_put("f", "data", 4u);
    const protocore_mnt_backend *const ram = MntRam.backend(suite_mnt_work);
    g_faulty = *ram;
    g_faulty.open = open_fails;
    store_mount(&g_faulty);
    embed_u32 channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -f /f");
    expect_end(1u);
    TEST_ASSERT_EQUAL_MEMORY("\x02no such file\n", g_answer.data, 14u);

    g_faulty.open = ram->open;
    g_faulty.read = read_fails;
    channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -f /f");
    sends(channel, "\0\0", 2u);
    expect_data("C0644 4 f\n", 10u);
    protocore_scp_on_poll(0u);
    expect_end(1u);
    TEST_ASSERT_EQUAL_MEMORY("\x02read error\n", g_answer.data, 12u);
}

static embed_bool close_fails(int handle)
{
    (void)MntRam.backend(suite_mnt_work)->close(handle);
    return EMBED_FALSE;
}

// A store can take each octet and lose the last ones at the close. The client then gets an error for the file.
void test_a_close_that_fails_is_an_upload_that_fails(void)
{
    server_starts();
    g_faulty = *MntRam.backend(suite_mnt_work);
    g_faulty.close = close_fails;
    store_mount(&g_faulty);
    const embed_u32 channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -t /f");
    sends(channel, "C0644 1 f\nb\0", 12u);
    answer_read();
    TEST_ASSERT_EQUAL_size_t(2u + EMBED_SIZEOF("\x02write error\n") - 1u, g_answer.data_len);
    TEST_ASSERT_EQUAL_MEMORY("\x02write error\n", g_answer.data + 2, EMBED_SIZEOF("\x02write error\n") - 1u);
}

// A second command on the channel of a transfer starts again.
void test_a_second_command_on_the_same_channel_starts_again(void)
{
    server_starts();
    const embed_u32 channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -t /f");
    sends(channel, "C0644 2 f\na", 11u);
    runs(channel, "scp -t /g");
    sends(channel, "C0644 1 g\nb\0", 12u);
    expect_data("\0\0\0\0\0", 5u);
    sends_eof(channel);
    expect_end(0u);
    expect_file("g", "b");
}

// A connection has one transfer. A second command on it gets an error, and the first transfer goes on.
void test_a_second_transfer_does_not_take_the_entry_of_the_first(void)
{
    static const char BUSY[] = "\x02"
                               "another transfer runs on this connection\n";
    server_starts();
    const embed_u32 first = channel_opens(WIDE_WINDOW);
    const embed_u32 second = channel_opens(WIDE_WINDOW);
    runs(first, "scp -t /f");
    sends(first, "C0644 2 f\na", 11u);
    expect_data("\0\0", 2u);
    runs(second, "scp -t /g");
    answer_read();
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(BUSY) - 1u, g_answer.data_len);
    TEST_ASSERT_EQUAL_MEMORY(BUSY, g_answer.data, EMBED_SIZEOF(BUSY) - 1u);
    TEST_ASSERT_EQUAL_UINT32(1u, g_answer.status);
    TEST_ASSERT_EQUAL_UINT(1u, g_answer.closes);
    sends(first, "b\0", 2u);
    expect_ack();
    sends_eof(first);
    expect_end(0u);
    expect_file("f", "ab");
}

// The client closes the channel in a transfer. The entry goes to the next command, or the next poll frees it.
void test_a_close_of_the_channel_frees_the_entry(void)
{
    server_starts();
    const embed_u32 first = channel_opens(WIDE_WINDOW);
    const embed_u32 second = channel_opens(WIDE_WINDOW);
    runs(first, "scp -t /f");
    sends(first, "C0644 2 f\na", 11u);
    client_ends(first, SSH_MSG_CHANNEL_CLOSE, SshConnection.channel_handle_close);
    tcp_capture_reset();
    runs(second, "scp -t /g");
    sends(second, "C0644 2 g\na", 11u);
    expect_data("\0\0", 2u);
    TEST_ASSERT_EQUAL_UINT32(second, scp_conns[0].channel);
    client_ends(second, SSH_MSG_CHANNEL_CLOSE, SshConnection.channel_handle_close);
    protocore_scp_on_poll(0u);
    TEST_ASSERT_FALSE(scp_conns[0].active);
    TEST_ASSERT_EQUAL_INT(-1, scp_conns[0].fh);
}

// The status of an upload waits while a key exchange stops the messages of the channels (RFC 4253 sec 7.1).
void test_the_end_of_an_upload_waits_for_the_wire(void)
{
    server_starts();
    const embed_u32 channel = channel_opens(WIDE_WINDOW);
    runs(channel, "scp -t /");
    expect_ack();
    ssh_sess[0].kexinit_sent = EMBED_TRUE;
    sends_eof(channel);
    TEST_ASSERT_TRUE(scp_conns[0].active);
    ssh_sess[0].kexinit_sent = EMBED_FALSE;
    protocore_scp_on_poll(0u);
    expect_end(0u);
}

// An ack that the channel does not take ends the transfer.
void test_a_refused_ack_ends_the_transfer(void)
{
    server_starts();
    const embed_u32 channel = channel_opens(1u);
    runs(channel, "scp -t /");
    expect_ack();
    sends(channel, "C0644 1 f\nx\0", 12u);
    expect_end(1u);
}
