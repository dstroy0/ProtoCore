// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The SFTP server (sftp/ssh_sftp/ssh_sftp.c) on a real SSH channel. The peer of the host link opens a TCP connection.
// Connection 0 of SSH takes it, with no encryption, and a session channel starts the subsystem "sftp". Each request
// arrives as CHANNEL_DATA, and each answer comes from the octets that the stack sent. The store is the RAM mount.
//
// The expected values come from draft-ietf-secsh-filexfer-02, which defines version 3 of the protocol.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/sftp/sftp/sftp.h"
#include "network_drivers/application/sftp/ssh_sftp/ssh_sftp.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "network_drivers/session/session.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "server/core/proto_handler/proto_handler.h"
#include "server/storage/mnt/mnt.h"
#include "server/storage/mnt_ram/mnt_ram.h"
#include "test/core_setup/hal/host/host_peer.h"
#include <unity.h>

#define SERVER_PORT 2222u
#define PEER_CHANNEL 7u

// One request, and the octets that it has.
static embed_u8 s_request[SSH_PKT_BUF_SIZE * 2u];
static embed_word s_request_len;

// The answer: the SFTP packet after its length field. The flag says that the server closed the channel.
static embed_u8 s_answer[SSH_PKT_BUF_SIZE];
static embed_word s_answer_len;
static embed_bool s_closed;

static embed_u32 s_channel;
static embed_u8 s_mount_work[16]; // the borrow that an entry takes; the mount never reads it

static void put_u32(embed_u32 value)
{
    // Explicit casts take one octet each out of the word
    s_request[s_request_len] = (embed_u8)(value >> 24);
    s_request[s_request_len + 1u] = (embed_u8)(value >> 16);
    s_request[s_request_len + 2u] = (embed_u8)(value >> 8);
    s_request[s_request_len + 3u] = (embed_u8)value;
    s_request_len += 4u;
}

static void put_octets(const void *data, embed_word len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_request + s_request_len, .src = data, .bytes = len);
    s_request_len += len;
}

static void put_text(const char *text)
{
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 1024u);
    // Explicit cast narrows the length, which the read bound holds at 1024
    put_u32((embed_u32)len);
    put_octets(text, len);
}

static embed_u32 u32_at(const embed_u8 *from)
{
    return ((embed_u32)from[0] << 24) | ((embed_u32)from[1] << 16) | ((embed_u32)from[2] << 8) | (embed_u32)from[3];
}

// Starts a request: the length field, the type, and the request id 9.
static void request(embed_u8 type)
{
    s_request_len = 4u;
    s_request[s_request_len] = type;
    s_request_len++;
    put_u32(9u);
}

static int dispatch(embed_u8 type, const embed_u8 *payload, embed_word len)
{
    SshConnectionV.chan.slot = 0;
    SshConnectionV.msg_type = type;
    SshConnectionV.chan.payload = payload;
    SshConnectionV.chan.len = len;
    SshConnection.dispatch(protocore_ssh_connection_span());
    const int result = SshConnectionV.i32;
    // The worker of the connection puts the packet on the stream
    SshNetworkV.conn_slot = 0;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.tx_drain(protocore_ssh_network_span());
    return result;
}

// The peer sends @p len octets on the channel, in messages of @p step octets (RFC 4254 sec 5.2).
static void channel_data(const embed_u8 *data, embed_word len, embed_word step)
{
    static embed_u8 message[SSH_PKT_BUF_SIZE];
    for (embed_word at = 0u; at < len; at += step)
    {
        const embed_word part = (len - at < step) ? len - at : step;
        const embed_u8 head[9] = {SSH_MSG_CHANNEL_DATA, 0u, 0u, 0u, (embed_u8)s_channel, 0u, 0u, (embed_u8)(part >> 8),
                                  (embed_u8)part};
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message, .src = head, .bytes = EMBED_SIZEOF(head));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message + EMBED_SIZEOF(head), .src = data + at, .bytes = part);
        TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_DATA, message, EMBED_SIZEOF(head) + part));
    }
}

// Reads what the stack sent: the first SFTP answer, and a close of the channel. The type of the answer is the result,
// and 0 says that no answer came.
static embed_u8 answer(void)
{
    s_answer_len = 0u;
    s_closed = EMBED_FALSE;
    for (unsigned turn = 0u; turn < 4u; turn++)
    {
        host_peer_pump();
    }
    embed_word len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    embed_word at = 0u;
    while (at + 5u < len)
    {
        // RFC 4253 sec 6: packet_length, padding_length, then the payload
        const embed_u32 packet_len = u32_at(sent + at);
        const embed_u8 *const payload = sent + at + 5u;
        if (payload[0] == SSH_MSG_CHANNEL_DATA && s_answer_len == 0u)
        {
            TEST_ASSERT_EQUAL_UINT32(PEER_CHANNEL, u32_at(payload + 1));
            const embed_u32 data_len = u32_at(payload + 5);
            TEST_ASSERT_TRUE(data_len > 4u && data_len <= EMBED_SIZEOF(s_answer));
            TEST_ASSERT_EQUAL_UINT32(data_len - 4u, u32_at(payload + 9));
            s_answer_len = data_len - 4u;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_answer, .src = payload + 13, .bytes = s_answer_len);
        }
        s_closed = s_closed || payload[0] == SSH_MSG_CHANNEL_CLOSE;
        at += 4u + packet_len;
    }
    TEST_ASSERT_EQUAL_size_t(len, at);
    tcp_capture_reset();
    return s_answer_len == 0u ? 0u : s_answer[0];
}

// Fills in the length field, sends the request, and gives the type of the answer.
static embed_u8 send_request(void)
{
    const embed_word len = s_request_len;
    s_request_len = 0u;
    // Explicit cast narrows the length of one request, which the buffer bounds
    put_u32((embed_u32)(len - 4u));
    channel_data(s_request, len, 1024u);
    return answer();
}

// Sends the request, and gives the code of the STATUS answer. The answer has the id of the request.
static embed_u32 status_of(void)
{
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_STATUS, send_request());
    TEST_ASSERT_EQUAL_UINT32(9u, u32_at(s_answer + 1));
    return u32_at(s_answer + 5);
}

static embed_u32 path_status(embed_u8 type, const char *path)
{
    request(type);
    put_text(path);
    return status_of();
}

static void request_open(const char *path, embed_u32 flags)
{
    request(PROTOCORE_SSH_FXP_OPEN);
    put_text(path);
    put_u32(flags);
    put_u32(0u); // no attributes
}

// The handle in a HANDLE answer. It is an opaque text of four octets here.
static embed_u32 handle_of(embed_u8 answered)
{
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_HANDLE, answered);
    TEST_ASSERT_EQUAL_UINT32(4u, u32_at(s_answer + 5));
    return u32_at(s_answer + 9);
}

static embed_u32 open_file(const char *path, embed_u32 flags)
{
    request_open(path, flags);
    return handle_of(send_request());
}

static embed_u32 open_directory(const char *path)
{
    request(PROTOCORE_SSH_FXP_OPENDIR);
    put_text(path);
    return handle_of(send_request());
}

static void put_handle(embed_u32 handle)
{
    put_u32(4u);
    put_u32(handle);
}

static embed_u32 handle_status(embed_u8 type, embed_u32 handle)
{
    request(type);
    put_handle(handle);
    return status_of();
}

static void request_write(embed_u32 handle, embed_u64 offset, const void *data, embed_u32 len)
{
    request(PROTOCORE_SSH_FXP_WRITE);
    put_handle(handle);
    // Explicit casts take the two halves of the offset
    put_u32((embed_u32)(offset >> 32));
    put_u32((embed_u32)offset);
    put_u32(len);
    put_octets(data, len);
}

static void request_read(embed_u32 handle, embed_u64 offset, embed_u32 len)
{
    request(PROTOCORE_SSH_FXP_READ);
    put_handle(handle);
    // Explicit casts take the two halves of the offset
    put_u32((embed_u32)(offset >> 32));
    put_u32((embed_u32)offset);
    put_u32(len);
}

// Makes the file @p path with the @p len octets at @p data.
static void make_file(const char *path, const void *data, embed_u32 len)
{
    const embed_u32 handle =
        open_file(path, PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT | PROTOCORE_SSH_FXF_TRUNC);
    request_write(handle, 0u, data, len);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
}

// Reads the file @p path from its start, and compares it.
static void file_holds(const char *path, const void *data, embed_u32 len)
{
    const embed_u32 handle = open_file(path, PROTOCORE_SSH_FXF_READ);
    request_read(handle, 0u, 1024u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_DATA, send_request());
    TEST_ASSERT_EQUAL_UINT32(len, u32_at(s_answer + 5));
    TEST_ASSERT_EQUAL_MEMORY(data, s_answer + 9, len);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
}

// Opens a session channel and starts the subsystem (RFC 4254 sec 6.1 and sec 6.5).
static void channel_start(void)
{
    static const embed_u8 OPEN[] = {
        SSH_MSG_CHANNEL_OPEN, 0,    0,    0,    7,    's', 'e', 's',  's', 'i', 'o', 'n', 0, 0, 0,
        PEER_CHANNEL,         0x7F, 0xFF, 0xFF, 0xFF, 0,   0,   0x80, 0};
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_OPEN, OPEN, EMBED_SIZEOF(OPEN)));
    host_peer_pump();
    embed_word len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    TEST_ASSERT_TRUE(len > 14u);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, sent[5]);
    s_channel = u32_at(sent + 10);
    const embed_u8 subsystem[] = {SSH_MSG_CHANNEL_REQUEST,
                                  0,
                                  0,
                                  0,
                                  (embed_u8)s_channel,
                                  0,
                                  0,
                                  0,
                                  9,
                                  's',
                                  'u',
                                  'b',
                                  's',
                                  'y',
                                  's',
                                  't',
                                  'e',
                                  'm',
                                  1,
                                  0,
                                  0,
                                  0,
                                  4,
                                  's',
                                  'f',
                                  't',
                                  'p'};
    TEST_ASSERT_EQUAL_INT(0, dispatch(SSH_MSG_CHANNEL_REQUEST, subsystem, EMBED_SIZEOF(subsystem)));
    TEST_ASSERT_TRUE(sftp_sess[0].active);
    (void)answer();
}

void setUp(void)
{
    MntV.args.backend = MntRam.backend(s_mount_work);
    Mnt.mount(s_mount_work);
    MntRam.format(s_mount_work);
    SshSftp.begin(protocore_ssh_sftp_span());

    host_peer_begin();
    ConnPoolV.life.conn_timeout_ms = 5000u;
    ConnPool.init(protocore_conn_pool_span());
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = SERVER_PORT;
    TcpListenerV.bind.proto = PROTO_NONE;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListenerV.bind.idle_ms = 0u;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_NOT_EQUAL_INT(-1, host_peer_connect(SERVER_PORT));
    ssh_transport_init(0);
    ssh_pkt_init(0);
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    SshNetworkV.ssh_slot = 0;
    SshNetworkV.handle = 0;
    SshNetworkV.stream.kind = SSH_STREAM_ACCEPTED;
    SshNetwork.claim(protocore_ssh_network_span());
    TEST_ASSERT_EQUAL_INT(0, SshNetworkV.i32);
    ssh_sess[0].authed = EMBED_TRUE;
    tcp_capture_reset();
    channel_start();
}

void tearDown(void)
{
    protocore_ssh_channel_sftp_close_cb()(0);
    ssh_sess[0].authed = EMBED_FALSE;
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
}

// Starts a session as a client of version @p version. The result is the version in the answer.
static embed_u32 version_for(embed_u32 version)
{
    s_request_len = 4u;
    s_request[s_request_len] = PROTOCORE_SSH_FXP_INIT;
    s_request_len++;
    put_u32(version);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_VERSION, send_request());
    TEST_ASSERT_EQUAL_size_t(5u, s_answer_len);
    return u32_at(s_answer + 1);
}

// Sec 4: the server answers INIT with the lower of its version, which is 3, and the version of the client.
void test_s4_init_gives_the_lower_version(void)
{
    TEST_ASSERT_EQUAL_UINT32(3u, version_for(3u));
    TEST_ASSERT_EQUAL_UINT32(3u, version_for(6u));
    TEST_ASSERT_EQUAL_UINT32(3u, version_for(0xFFFFFFFFu));
    TEST_ASSERT_EQUAL_UINT32(2u, version_for(2u));
    TEST_ASSERT_EQUAL_UINT32(1u, version_for(1u));
    // An INIT with no version has no answer.
    s_request_len = 4u;
    s_request[s_request_len] = PROTOCORE_SSH_FXP_INIT;
    s_request_len++;
    TEST_ASSERT_EQUAL_UINT8(0u, send_request());
}

// Sec 10.1: a STATUS of version 3 has a message and a language tag. A STATUS of version 2 ends at its code. Sec 10.2:
// version 1 has no RENAME.
void test_s10_a_session_obeys_its_version(void)
{
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_NO_SUCH_FILE, path_status(PROTOCORE_SSH_FXP_STAT, "/none"));
    TEST_ASSERT_TRUE(s_answer_len > 9u);
    TEST_ASSERT_EQUAL_UINT32(2u, version_for(2u));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_NO_SUCH_FILE, path_status(PROTOCORE_SSH_FXP_STAT, "/none"));
    TEST_ASSERT_EQUAL_size_t(9u, s_answer_len);

    make_file("/first", (const embed_u8 *)"one", 3u);
    TEST_ASSERT_EQUAL_UINT32(1u, version_for(1u));
    request(PROTOCORE_SSH_FXP_RENAME);
    put_text("/first");
    put_text("/second");
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OP_UNSUPPORTED, status_of());
    TEST_ASSERT_EQUAL_UINT32(2u, version_for(2u));
    request(PROTOCORE_SSH_FXP_RENAME);
    put_text("/first");
    put_text("/second");
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, status_of());
}

// Sec 6.3 and sec 6.4: a file that the client writes reads back the same. A read at its end gives EOF. FSTAT and STAT
// give its size.
void test_s6_4_a_file_reads_back_as_written(void)
{
    static embed_u8 data[700];
    for (embed_word k = 0u; k < EMBED_SIZEOF(data); k++)
    {
        data[k] = (embed_u8)(k * 7u); // Explicit cast keeps the low octet of the pattern
    }
    make_file("/log.bin", data, EMBED_SIZEOF(data));
    file_holds("/log.bin", data, EMBED_SIZEOF(data));

    const embed_u32 handle = open_file("/log.bin", PROTOCORE_SSH_FXF_READ);
    request_read(handle, 698u, 100u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_DATA, send_request());
    TEST_ASSERT_EQUAL_UINT32(2u, u32_at(s_answer + 5));
    TEST_ASSERT_EQUAL_MEMORY(data + 698, s_answer + 9, 2u);
    request_read(handle, EMBED_SIZEOF(data), 100u);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_EOF, status_of());

    static const embed_u8 BY_NAME[2] = {PROTOCORE_SSH_FXP_STAT, PROTOCORE_SSH_FXP_LSTAT};
    for (embed_word k = 0u; k < 3u; k++)
    {
        if (k < 2u)
        {
            request(BY_NAME[k]);
            put_text("/log.bin");
        }
        else
        {
            request(PROTOCORE_SSH_FXP_FSTAT);
            put_handle(handle);
        }
        TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_ATTRS, send_request());
        // Sec 5: the flags, and then the size in 64 bits
        TEST_ASSERT_TRUE((u32_at(s_answer + 5) & PROTOCORE_SSH_FILEXFER_ATTR_SIZE) != 0u);
        TEST_ASSERT_EQUAL_UINT32(0u, u32_at(s_answer + 9));
        TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(data), u32_at(s_answer + 13));
    }
}

// Sec 3: a request arrives in any count of parts. One octet a message gives the same file.
void test_s3_a_request_in_single_octets_gives_the_same_file(void)
{
    static const char TEXT[] = "one octet at a time";
    const embed_u32 handle = open_file("/slow.txt", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT);
    request_write(handle, 0u, TEXT, EMBED_SIZEOF(TEXT));
    const embed_word len = s_request_len;
    s_request_len = 0u;
    // Explicit cast narrows the length of one request, which the buffer bounds
    put_u32((embed_u32)(len - 4u));
    channel_data(s_request, len, 1u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_STATUS, answer());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, u32_at(s_answer + 5));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
    file_holds("/slow.txt", TEXT, EMBED_SIZEOF(TEXT));

    request(PROTOCORE_SSH_FXP_STAT);
    put_text("/slow.txt");
    const embed_word stat_len = s_request_len;
    s_request_len = 0u;
    // Explicit cast narrows the length of one request, which the buffer bounds
    put_u32((embed_u32)(stat_len - 4u));
    channel_data(s_request, stat_len, 1u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_ATTRS, answer());
}

// Sec 3: a length of zero, a length past the buffer, and a length near 2^32 each close the channel. A sum with the last
// two wraps in 32 bits. The server must not read the same octets again without an end.
void test_s3_a_bad_packet_length_closes_the_channel(void)
{
    static const embed_u32 BAD[4] = {0u, PROTOCORE_SFTP_PKT_BUF - 3u, 0xFFFFFFFCu, 0xFFFFFFFFu};
    for (embed_word k = 0u; k < 4u; k++)
    {
        s_request_len = 0u;
        put_u32(BAD[k]);
        s_request[s_request_len] = PROTOCORE_SSH_FXP_STAT;
        s_request_len++;
        put_u32(9u);
        channel_data(s_request, s_request_len, 1024u);
        TEST_ASSERT_EQUAL_UINT8(0u, answer());
        TEST_ASSERT_TRUE(s_closed);
        TEST_ASSERT_FALSE(sftp_sess[0].active);
        tearDown();
        setUp();
    }
}

// Sec 6.4: the data is the last field of a WRITE. Thus a data length that does not end with the packet is an error. If
// not, the server takes the next request as data, or takes data as a request.
void test_s6_4_a_write_that_does_not_fill_its_packet_closes_the_channel(void)
{
    static const embed_u32 DATA_LEN[3] = {3u, 5u, 0xFFFFFFFCu};
    for (embed_word k = 0u; k < 3u; k++)
    {
        const embed_u32 handle = open_file("/w.txt", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT);
        request_write(handle, 0u, "abcd", 4u);
        const embed_word len = s_request_len;
        s_request_len = len - 8u; // the data length, in front of the four octets of data
        put_u32(DATA_LEN[k]);
        s_request_len = len;
        TEST_ASSERT_EQUAL_UINT8(0u, send_request());
        TEST_ASSERT_TRUE(s_closed);
        TEST_ASSERT_FALSE(sftp_sess[0].active);
        tearDown();
        setUp();
    }
}

// Sec 6.4: a WRITE at an offset that the store cannot reach fails, and the file keeps its octets. A READ there fails
// too. A WRITE that the store cannot hold fails, and so does a WRITE on a handle that is open to read.
void test_s6_4_a_write_that_the_store_refuses_changes_nothing(void)
{
    static embed_u8 big[PROTOCORE_MNT_RAM_FILE_SIZE];
    make_file("/keep.txt", "keep", 4u);
    embed_u32 handle = open_file("/keep.txt", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_APPEND);
    request_write(handle, 0x100000000ull, "lost", 4u);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
    file_holds("/keep.txt", "keep", 4u);

    handle = open_file("/keep.txt", PROTOCORE_SSH_FXF_READ);
    request_read(handle, 0x100000000ull, 4u);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    request_write(handle, 0u, "lost", 4u);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
    file_holds("/keep.txt", "keep", 4u);

    handle = open_file("/big.bin", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT);
    request_write(handle, 1u, big, EMBED_SIZEOF(big));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    // The next request still starts at its own first octet
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
}

// Sec 6.2: a handle that the server did not give, or that the client closed, fails in each request that takes one.
void test_s6_2_a_handle_that_is_not_open_fails(void)
{
    static const embed_u8 TYPES[3] = {PROTOCORE_SSH_FXP_CLOSE, PROTOCORE_SSH_FXP_READDIR, PROTOCORE_SSH_FXP_FSTAT};
    static const embed_u32 HANDLES[4] = {0u, PROTOCORE_SFTP_MAX_HANDLES, 0x80000000u, 0xFFFFFFFFu};
    for (embed_word h = 0u; h < 4u; h++)
    {
        for (embed_word k = 0u; k < EMBED_SIZEOF(TYPES); k++)
        {
            TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, handle_status(TYPES[k], HANDLES[h]));
        }
        request_read(HANDLES[h], 0u, 4u);
        TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
        request_write(HANDLES[h], 0u, "abcd", 4u);
        TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    }
    request(PROTOCORE_SSH_FXP_CLOSE);
    put_text("abc"); // three octets are not a handle of this server
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
}

// Sec 6.2: each session has a bounded table of handles. A full table refuses the next open, and a close frees an entry.
void test_s6_2_a_full_handle_table_refuses_an_open(void)
{
    make_file("/a", "a", 1u);
    for (embed_u32 k = 0u; k < PROTOCORE_SFTP_MAX_HANDLES; k++)
    {
        TEST_ASSERT_EQUAL_UINT32(k, open_file("/a", PROTOCORE_SSH_FXF_READ));
    }
    request_open("/a", PROTOCORE_SSH_FXF_READ);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, path_status(PROTOCORE_SSH_FXP_OPENDIR, "/"));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, 1u));
    TEST_ASSERT_EQUAL_UINT32(1u, open_file("/a", PROTOCORE_SSH_FXF_READ));
}

// Sec 6.3 and sec 6.4: a READ that ends after its handle fails. A WRITE that is longer than its packet closes the
// channel, because its fields are in the next request.
void test_s6_a_request_with_no_offset_is_refused(void)
{
    make_file("/a", "a", 1u);
    const embed_u32 handle = open_file("/a", PROTOCORE_SSH_FXF_READ);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, handle_status(PROTOCORE_SSH_FXP_READ, handle));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));

    request_write(0u, 0u, "abcd", 4u);
    const embed_word len = s_request_len;
    s_request_len = 0u;
    put_u32(5u); // the type and the id only
    channel_data(s_request, len, 1024u);
    TEST_ASSERT_EQUAL_UINT8(0u, answer());
    TEST_ASSERT_TRUE(s_closed);
    TEST_ASSERT_FALSE(sftp_sess[0].active);
}

// Sec 6: a text that runs past its packet gets an error in each request, and the channel stays open.
void test_s6_a_text_past_the_packet_gets_an_error(void)
{
    static const struct
    {
        embed_u8 type;
        embed_u32 code;
    } EACH[] = {
        {PROTOCORE_SSH_FXP_OPEN, PROTOCORE_SSH_FX_BAD_MESSAGE},
        {PROTOCORE_SSH_FXP_CLOSE, PROTOCORE_SSH_FX_BAD_MESSAGE},
        {PROTOCORE_SSH_FXP_READ, PROTOCORE_SSH_FX_BAD_MESSAGE},
        {PROTOCORE_SSH_FXP_READDIR, PROTOCORE_SSH_FX_BAD_MESSAGE},
        {PROTOCORE_SSH_FXP_FSTAT, PROTOCORE_SSH_FX_BAD_MESSAGE},
        {PROTOCORE_SSH_FXP_REALPATH, PROTOCORE_SSH_FX_BAD_MESSAGE},
        {PROTOCORE_SSH_FXP_OPENDIR, PROTOCORE_SSH_FX_PERMISSION_DENIED},
        {PROTOCORE_SSH_FXP_STAT, PROTOCORE_SSH_FX_PERMISSION_DENIED},
        {PROTOCORE_SSH_FXP_LSTAT, PROTOCORE_SSH_FX_PERMISSION_DENIED},
        {PROTOCORE_SSH_FXP_REMOVE, PROTOCORE_SSH_FX_PERMISSION_DENIED},
        {PROTOCORE_SSH_FXP_MKDIR, PROTOCORE_SSH_FX_PERMISSION_DENIED},
        {PROTOCORE_SSH_FXP_RMDIR, PROTOCORE_SSH_FX_PERMISSION_DENIED},
        {PROTOCORE_SSH_FXP_RENAME, PROTOCORE_SSH_FX_PERMISSION_DENIED},
    };
    static const embed_u32 LENGTHS[2] = {2u, 0xFFFFFFFCu};
    for (embed_word k = 0u; k < EMBED_SIZEOF(EACH) / EMBED_SIZEOF(EACH[0]); k++)
    {
        for (embed_word n = 0u; n < 2u; n++)
        {
            request(EACH[k].type);
            put_u32(LENGTHS[n]);
            put_octets("a", 1u);
            TEST_ASSERT_EQUAL_UINT32(EACH[k].code, status_of());
        }
    }
    TEST_ASSERT_TRUE(sftp_sess[0].active);
}

// Sec 6: a path of PROTOCORE_FILESYSTEM_PATH_MAX octets or more does not fit, and each request refuses it.
void test_s6_a_path_past_the_limit_is_refused(void)
{
    static const embed_u8 TYPES[] = {PROTOCORE_SSH_FXP_OPENDIR, PROTOCORE_SSH_FXP_STAT,  PROTOCORE_SSH_FXP_REMOVE,
                                     PROTOCORE_SSH_FXP_MKDIR,   PROTOCORE_SSH_FXP_RMDIR, PROTOCORE_SSH_FXP_RENAME};
    static char path[PROTOCORE_FILESYSTEM_PATH_MAX + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = path, .val = 'p', .bytes = PROTOCORE_FILESYSTEM_PATH_MAX);
    for (embed_word k = 0u; k < EMBED_SIZEOF(TYPES); k++)
    {
        request(TYPES[k]);
        put_text(path);
        put_text("/to");
        TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_PERMISSION_DENIED, status_of());
    }
    request(PROTOCORE_SSH_FXP_RENAME);
    put_text("/from");
    put_text(path);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_PERMISSION_DENIED, status_of());
    request_open(path, PROTOCORE_SSH_FXF_READ);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_PERMISSION_DENIED, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, path_status(PROTOCORE_SSH_FXP_REALPATH, path));
}

// Sec 6.7: a directory that does not fit one answer comes in more answers, each name one time. EOF ends the list.
void test_s6_7_a_long_directory_comes_in_more_answers(void)
{
    static char path[] = "/a_file_with_a_long_name_00.txt";
    const embed_word digit = EMBED_SIZEOF(path) - 7u;
    for (unsigned k = 0u; k < 18u; k++)
    {
        // Explicit casts keep one digit
        path[digit] = (char)('0' + (k / 10u));
        path[digit + 1u] = (char)('0' + (k % 10u));
        make_file(path, "x", 1u);
    }
    const embed_u32 handle = open_directory("");
    embed_u32 names = 0u;
    unsigned answers = 0u;
    request(PROTOCORE_SSH_FXP_READDIR);
    put_handle(handle);
    while (send_request() == PROTOCORE_SSH_FXP_NAME)
    {
        names += u32_at(s_answer + 5);
        answers++;
        TEST_ASSERT_TRUE(answers < 18u);
        request(PROTOCORE_SSH_FXP_READDIR);
        put_handle(handle);
    }
    TEST_ASSERT_EQUAL_UINT32(18u, names);
    TEST_ASSERT_TRUE(answers >= 2u);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_STATUS, s_answer[0]);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_EOF, u32_at(s_answer + 5));
}

static unsigned s_entries; ///< the count of entries that the store below still gives

// A store whose directory has entries with the longest name and the longest size.
static embed_bool long_readdir(int handle, protocore_mnt_stat *out, char *name, embed_word name_cap)
{
    (void)handle;
    if (s_entries == 0u)
    {
        return EMBED_FALSE;
    }
    s_entries--;
    out->is_dir = EMBED_FALSE;
    out->size = 0xFFFFFFFFFFFFFFFFull;
    out->mtime = 0xFFFFFFFFu;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = name, .val = 'n', .bytes = name_cap - 1u);
    name[name_cap - 1u] = '\0';
    return EMBED_TRUE;
}

// Sec 6.7: the list has each name of the directory. The longest name that a path can have is in it too.
void test_s6_7_the_longest_name_is_in_the_list(void)
{
    static protocore_mnt_backend store;
    store = *MntRam.backend(s_mount_work);
    store.readdir = long_readdir;
    MntV.args.backend = &store;
    Mnt.mount(s_mount_work);
    s_entries = 5u;
    const embed_u32 handle = open_directory("/");
    embed_u32 names = 0u;
    for (unsigned k = 0u; k < 5u; k++)
    {
        request(PROTOCORE_SSH_FXP_READDIR);
        put_handle(handle);
        if (send_request() != PROTOCORE_SSH_FXP_NAME)
        {
            break;
        }
        names += u32_at(s_answer + 5);
        TEST_ASSERT_EQUAL_UINT32(PROTOCORE_FILESYSTEM_PATH_MAX - 1u, u32_at(s_answer + 9));
    }
    TEST_ASSERT_EQUAL_UINT32(5u, names);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_EOF, handle_status(PROTOCORE_SSH_FXP_READDIR, handle));
}

static int refused_open(const char *path, int mode)
{
    (void)path;
    (void)mode;
    return -1;
}

// Sec 7: NO_SUCH_FILE says that the file does not exist. A file that the store has, and cannot open, gives FAILURE.
void test_s7_a_file_that_the_store_cannot_open_gives_failure(void)
{
    static protocore_mnt_backend store;
    make_file("/there", "1", 1u);
    store = *MntRam.backend(s_mount_work);
    store.open = refused_open;
    MntV.args.backend = &store;
    Mnt.mount(s_mount_work);
    request_open("/there", PROTOCORE_SSH_FXF_READ);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    request_open("/none", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    request_open("/none", PROTOCORE_SSH_FXF_READ);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_NO_SUCH_FILE, status_of());
}

static embed_bool s_close_fails;
static embed_bool faulty_close(int handle)
{
    (void)MntRam.backend(s_mount_work)->close(handle);
    return (embed_bool)!s_close_fails;
}

// Sec 6.3: the answer to a close tells of the file. A store can lose the last octets at the close, and that answer is
// then no SSH_FX_OK. An open that makes the file closes it one time, and that close counts too.
void test_s6_3_a_close_that_fails_gives_failure(void)
{
    static protocore_mnt_backend store;
    store = *MntRam.backend(s_mount_work);
    store.close = faulty_close;
    MntV.args.backend = &store;
    Mnt.mount(s_mount_work);
    s_close_fails = EMBED_FALSE;
    const embed_u32 handle = open_file("/f", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT);
    request_write(handle, 0u, "abcd", 4u);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, status_of());
    s_close_fails = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE,
                             handle_status(PROTOCORE_SSH_FXP_CLOSE, handle)); // a second close
    request_open("/g", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
}

// Sec 6.5, sec 6.6 and sec 6.7: the client makes, lists, renames and removes a directory and a file.
void test_s6_6_a_directory_and_a_file_change_and_go(void)
{
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, path_status(PROTOCORE_SSH_FXP_MKDIR, "/d"));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, path_status(PROTOCORE_SSH_FXP_MKDIR, "/d"));
    embed_u32 handle = open_directory("/d");
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_EOF, handle_status(PROTOCORE_SSH_FXP_READDIR, handle));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_EOF, handle_status(PROTOCORE_SSH_FXP_READDIR, handle));
    request_read(handle, 0u, 4u);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    request_write(handle, 0u, "abcd", 4u);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));

    request_open("/d", PROTOCORE_SSH_FXF_READ); // a directory is not a file
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    request_open("/none", PROTOCORE_SSH_FXF_READ);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_NO_SUCH_FILE, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_NO_SUCH_FILE, path_status(PROTOCORE_SSH_FXP_OPENDIR, "/none"));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_NO_SUCH_FILE, path_status(PROTOCORE_SSH_FXP_STAT, "/none"));

    make_file("/one", "1", 1u);
    handle = open_file("/one", PROTOCORE_SSH_FXF_READ);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, handle_status(PROTOCORE_SSH_FXP_READDIR, handle));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
    request(PROTOCORE_SSH_FXP_RENAME);
    put_text("/one");
    put_text("/two");
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, status_of());
    file_holds("/two", "1", 1u);
    request(PROTOCORE_SSH_FXP_RENAME);
    put_text("/one");
    put_text("/two");
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, path_status(PROTOCORE_SSH_FXP_REMOVE, "/two"));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, path_status(PROTOCORE_SSH_FXP_REMOVE, "/two"));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, path_status(PROTOCORE_SSH_FXP_RMDIR, "/d"));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, path_status(PROTOCORE_SSH_FXP_RMDIR, "/d"));
}

// Sec 6.11: REALPATH gives one name in the tree of the client. The server refuses a path that goes above the root, and
// no request reaches a file outside it.
void test_s6_11_no_path_goes_above_the_root(void)
{
    static const char *const ROOTS[3] = {"", ".", "/"};
    for (embed_word k = 0u; k < 3u; k++)
    {
        request(PROTOCORE_SSH_FXP_REALPATH);
        put_text(ROOTS[k]);
        TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_NAME, send_request());
        TEST_ASSERT_EQUAL_UINT32(1u, u32_at(s_answer + 5));
        TEST_ASSERT_EQUAL_UINT32(1u, u32_at(s_answer + 9));
        TEST_ASSERT_EQUAL_UINT8('/', s_answer[13]);
    }
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_PERMISSION_DENIED, path_status(PROTOCORE_SSH_FXP_REALPATH, "/../x"));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_NO_SUCH_FILE, path_status(PROTOCORE_SSH_FXP_STAT, "/../sftp"));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, path_status(PROTOCORE_SSH_FXP_REMOVE, "/../x"));
}

// Sec 6.9 and sec 8: SETSTAT gets OK, and a type that version 3 does not have gets OP_UNSUPPORTED. A request with no
// id gets no answer, because the server has no id to answer.
void test_s8_a_request_that_the_server_does_not_have(void)
{
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, path_status(PROTOCORE_SSH_FXP_SETSTAT, "/x"));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_FSETSTAT, 0u));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OP_UNSUPPORTED, path_status(99u, "/x"));
    s_request_len = 4u;
    put_octets("\x11\x00", 2u); // STAT, and one octet of the id
    TEST_ASSERT_EQUAL_UINT8(0u, send_request());
    TEST_ASSERT_FALSE(s_closed);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, path_status(PROTOCORE_SSH_FXP_SETSTAT, "/x"));
}

// A WRITE header that never ends fills the buffer, and the server then closes the channel.
void test_a_write_header_that_never_ends_closes_the_channel(void)
{
    static const embed_u8 ZEROS[512] = {0u};
    request(PROTOCORE_SSH_FXP_WRITE);
    put_u32(PROTOCORE_SFTP_PKT_BUF * 2u); // the length of the handle
    channel_data(s_request, s_request_len, 1024u);
    for (embed_word sent = 0u; sent < PROTOCORE_SFTP_PKT_BUF; sent += EMBED_SIZEOF(ZEROS))
    {
        channel_data(ZEROS, EMBED_SIZEOF(ZEROS), EMBED_SIZEOF(ZEROS));
    }
    TEST_ASSERT_EQUAL_UINT8(0u, answer());
    TEST_ASSERT_TRUE(s_closed);
    TEST_ASSERT_FALSE(sftp_sess[0].active);
}

// The connection goes down with a file open. The server closes the file, and a store with no open file takes a format.
void test_a_connection_that_closes_closes_its_files(void)
{
    (void)open_file("/part", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, sftp_sess[0].open_mask);
    protocore_ssh_channel_sftp_close_cb()(0);
    TEST_ASSERT_EQUAL_UINT32(0u, sftp_sess[0].open_mask);
    TEST_ASSERT_FALSE(sftp_sess[0].active);
    protocore_ssh_channel_sftp_close_cb()(MAX_SSH_CONNS); // an entry past the pool changes nothing
}

// Data for a connection past the pool gets no answer. Data for a channel that the session does not have gets none, and
// so does data after the close. An open past the pool changes nothing.
void test_data_that_no_session_takes_gets_no_answer(void)
{
    const SshSftpDataCb on_data = SshConnectionV.sftp_data_cb;               // the server set it at its begin
    static const embed_u8 BAD[5] = {0u, 0u, 0u, 0u, PROTOCORE_SSH_FXP_STAT}; // a session closes on this length
    protocore_ssh_channel_sftp_open_cb()(MAX_SSH_CONNS, s_channel);
    on_data(MAX_SSH_CONNS, s_channel, BAD, EMBED_SIZEOF(BAD));
    on_data(0u, s_channel + 1u, BAD, EMBED_SIZEOF(BAD));
    TEST_ASSERT_TRUE(sftp_sess[0].active);
    TEST_ASSERT_EQUAL_UINT16(0u, sftp_sess[0].acc_len);
    protocore_ssh_channel_sftp_close_cb()(0u);
    on_data(0u, s_channel, BAD, EMBED_SIZEOF(BAD));
    TEST_ASSERT_EQUAL_UINT16(0u, sftp_sess[0].acc_len);
    TEST_ASSERT_EQUAL_UINT8(0u, answer());
    TEST_ASSERT_FALSE(s_closed);
}

// Sec 6.3: the flags decide what an open does with a file that exists, and with one that does not.
// An open makes a new file only with SSH_FXF_CREAT, and only SSH_FXF_TRUNC takes the octets of a file.
void test_s6_3_the_flags_of_an_open(void)
{
    // A write in the middle, as of a client that goes on with an upload, keeps the other octets.
    make_file("/keep.txt", "0123456789", 10u);
    const embed_u32 modes[2] = {PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT,
                                PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_READ};
    for (unsigned at = 0u; at < 2u; at++)
    {
        const embed_u32 handle = open_file("/keep.txt", modes[at]);
        request_write(handle, 4u + at, at == 0u ? "A" : "B", 1u);
        TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, status_of());
        if (at == 1u) // the two directions on one handle
        {
            request_read(handle, 4u, 2u);
            TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_DATA, send_request());
            TEST_ASSERT_EQUAL_MEMORY("AB", s_answer + 9, 2u);
        }
        TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
    }
    file_holds("/keep.txt", "0123AB6789", 10u);

    // SSH_FXF_APPEND: the offset of a write has no effect.
    embed_u32 handle = open_file("/keep.txt", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_APPEND);
    request_write(handle, 0u, "!", 1u);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
    file_holds("/keep.txt", "0123AB6789!", 11u);

    // SSH_FXF_EXCL refuses a file that exists, and the file stays. It makes one that does not exist.
    request_open("/keep.txt", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT | PROTOCORE_SSH_FXF_EXCL);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_FAILURE, status_of());
    file_holds("/keep.txt", "0123AB6789!", 11u);
    handle = open_file("/new.txt", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT | PROTOCORE_SSH_FXF_EXCL);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));

    // With no SSH_FXF_CREAT there is no new file, for each direction.
    request_open("/none.txt", PROTOCORE_SSH_FXF_WRITE);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_NO_SUCH_FILE, status_of());
    request_open("/none.txt", PROTOCORE_SSH_FXF_READ);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_NO_SUCH_FILE, status_of());

    // SSH_FXF_TRUNC takes the octets. A write behind the end then leaves a gap of zeros, and none of the old octets.
    handle = open_file("/keep.txt", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT | PROTOCORE_SSH_FXF_TRUNC);
    request_write(handle, 3u, "Z", 1u);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
    file_holds("/keep.txt", "\0\0\0Z", 4u);
}

// Two whole writes and a close come in one message. Each write ends in the buffer of the server, and the next request
// starts behind it.
void test_s6_4_two_writes_in_one_message(void)
{
    static const char PARTS[2][5] = {"one-", "two!"};
    static embed_u8 message[256];
    embed_word length = 0u;
    const embed_u32 handle = open_file("/two.txt", PROTOCORE_SSH_FXF_WRITE | PROTOCORE_SSH_FXF_CREAT);
    for (unsigned at = 0u; at < 3u; at++)
    {
        if (at < 2u)
        {
            request_write(handle, 4u * at, PARTS[at], 4u);
        }
        else
        {
            request(PROTOCORE_SSH_FXP_CLOSE);
            put_handle(handle);
        }
        const embed_word one = s_request_len;
        s_request_len = 0u;
        // Explicit cast narrows the length of one request, which the buffer bounds
        put_u32((embed_u32)(one - 4u));
        TEST_ASSERT_TRUE(length + one <= EMBED_SIZEOF(message));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message + length, .src = s_request, .bytes = one);
        length += one;
    }
    channel_data(message, length, length);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_STATUS, answer());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, u32_at(s_answer + 5));
    TEST_ASSERT_FALSE(s_closed);
    file_holds("/two.txt", "one-two!", 8u);

    // A write of no octets ends with its header. It gets its answer, and the file stays.
    const embed_u32 again = open_file("/two.txt", PROTOCORE_SSH_FXF_WRITE);
    request_write(again, 2u, "", 0u);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, status_of());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, again));
    file_holds("/two.txt", "one-two!", 8u);
}

// The octets that the stack sent in the case below, and the start of the first packet that the suite did not read.
#define READS 60u
static embed_u8 s_stream[READS * 1200u];
static embed_word s_stream_len;
static embed_word s_stream_at;

// Take what the stack sent, and count the SFTP answers in its complete packets. A packet can end in a later turn. The
// ids of the answers run up from @p first.
static embed_u32 answers_from(embed_u32 first)
{
    embed_word len = 0u;
    const embed_u8 *const sent = protocore_net_host_sent(&len);
    TEST_ASSERT_TRUE(s_stream_len + len <= EMBED_SIZEOF(s_stream));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_stream + s_stream_len, .src = sent, .bytes = len);
    s_stream_len += len;
    tcp_capture_reset();
    embed_u32 count = 0u;
    while (s_stream_at + 4u <= s_stream_len && s_stream_at + 4u + u32_at(s_stream + s_stream_at) <= s_stream_len)
    {
        const embed_u8 *const payload = s_stream + s_stream_at + 5u;
        if (payload[0] == SSH_MSG_CHANNEL_DATA)
        {
            TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_DATA, payload[13]);
            TEST_ASSERT_EQUAL_UINT32(first + count, u32_at(payload + 14));
            TEST_ASSERT_EQUAL_UINT32(1024u, u32_at(payload + 18));
            count++;
        }
        s_closed = s_closed || payload[0] == SSH_MSG_CHANNEL_CLOSE;
        s_stream_at += 4u + u32_at(s_stream + s_stream_at);
    }
    return count;
}

// draft-ietf-secsh-filexfer-02 sec 6.1: a client can send more requests before an answer comes. Here one message
// carries 60 requests to read, and the answers need more room than the send buffer has. The server answers as the peer
// takes the octets, each request one time and in order. The session stays open.
void test_s6_1_many_reads_in_one_message_each_get_an_answer(void)
{
    static embed_u8 data[1024];
    make_file("/big.bin", data, EMBED_SIZEOF(data));
    const embed_u32 handle = open_file("/big.bin", PROTOCORE_SSH_FXF_READ);
    static embed_u8 reads[READS * 32u];
    embed_word len = 0u;
    for (embed_u32 k = 0u; k < READS; k++)
    {
        request_read(handle, 0u, EMBED_SIZEOF(data));
        const embed_word one = s_request_len;
        s_request_len = 0u;
        // Explicit cast narrows the length of one request, which the buffer bounds
        put_u32((embed_u32)(one - 4u));
        put_octets((const embed_u8[]){PROTOCORE_SSH_FXP_READ}, 1u);
        put_u32(100u + k);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = reads + len, .src = s_request, .bytes = one);
        len += one;
    }
    s_closed = EMBED_FALSE;
    s_stream_len = 0u;
    s_stream_at = 0u;
    channel_data(reads, len, len);
    embed_u32 answered = 0u;
    for (unsigned turn = 0u; turn < 400u && answered < READS; turn++)
    {
        host_peer_pump();
        answered += answers_from(100u + answered);
        SshConnectionV.chan.slot = 0;
        SshConnection.resume(protocore_ssh_connection_span());
        TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
        SshNetworkV.conn_slot = 0;
        SshNetworkV.ssh_slot = 0;
        SshNetwork.tx_drain(protocore_ssh_network_span());
    }
    TEST_ASSERT_EQUAL_UINT32(READS, answered);
    TEST_ASSERT_EQUAL_size_t(s_stream_len, s_stream_at);
    TEST_ASSERT_FALSE(s_closed);
    TEST_ASSERT_TRUE(sftp_sess[0].active);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, handle_status(PROTOCORE_SSH_FXP_CLOSE, handle));
}

// The connection has no stream. The server cannot send its answer, and the session ends.
void test_an_answer_that_cannot_go_out_ends_the_session(void)
{
    request(PROTOCORE_SSH_FXP_STAT);
    put_text("/");
    const embed_word len = s_request_len;
    s_request_len = 0u;
    // Explicit cast narrows the length of one request, which the buffer bounds
    put_u32((embed_u32)(len - 4u));
    SshNetworkV.ssh_slot = 0;
    SshNetwork.release(protocore_ssh_network_span());
    channel_data(s_request, len, 1024u);
    TEST_ASSERT_FALSE(sftp_sess[0].active);
}
