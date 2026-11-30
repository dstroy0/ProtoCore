// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The SFTP server (network_drivers/application/sftp/ssh_sftp/ssh_sftp.c) when a reply has no room. The draft
// draft-ietf-secsh-filexfer-02 sec 3 says that a server whose queues are full reads no more of the stream, and that
// flow control then stops the client. Thus a request whose reply cannot go out waits, and the session stays open. The
// cases drive the server through the callbacks that it registers on the channel layer. The peer window of the channel
// is zero, and so no reply has room.

#include "network_drivers/application/sftp/ssh_sftp/ssh_sftp.h"
#include "network_drivers/application/sftp/sftp/sftp.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/session/session.h"
#include "server/storage/filesystem/filesystem.h"
#include "server/storage/mnt_ram/mnt_ram.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"

#include <unity.h>

static uint8_t suite_mnt_work[16]; // the borrow an entry takes; Mnt never reads it

void setUp(void)
{
    const protocore_mnt_backend *mnt_ram_backend = MntRam.backend(suite_mnt_work);
    MntV.args.backend = mnt_ram_backend;
    Mnt.mount(suite_mnt_work);
    MntRam.format(suite_mnt_work);
    SshConnectionV.chan.slot = 0;
    SshConnection.channel_init(protocore_ssh_connection_span());
    SshSftp.begin(protocore_ssh_sftp_span());
}
void tearDown(void)
{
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

// Open a session channel on connection 0 whose peer window is @p peer_window, and give the SFTP server its open.
// @return the local id of the channel.
static uint32_t open_sftp_channel(uint32_t peer_window)
{
    uint8_t pkt[64];
    size_t n = 0;
    pkt[n++] = SSH_MSG_CHANNEL_OPEN;
    const uint32_t type_len =
        (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = "session", .cap = MMGR_CARCER_MAX);
    wr_u32(pkt + n, type_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pkt + n + 4, .src = "session", .bytes = type_len);
    n += 4u + type_len;
    wr_u32(pkt + n, 5u);
    wr_u32(pkt + n + 4, peer_window);
    wr_u32(pkt + n + 8, 32768u);
    n += 12u;

    uint8_t out[64];
    SshConnectionV.chan.slot = 0;
    SshConnectionV.chan.payload = pkt;
    SshConnectionV.chan.len = n;
    SshConnectionV.chan.out = out;
    SshConnectionV.chan.cap = sizeof(out);
    SshConnection.channel_handle_open(protocore_ssh_connection_span());
    TEST_ASSERT_EQUAL_INT(0, SshConnectionV.i32);
    TEST_ASSERT_EQUAL(SSH_MSG_CHANNEL_OPEN_CONFIRMATION, out[0]);
    const uint32_t id = rd_u32(out + 5);
    ssh_chan[0][id].service = SSH_CHAN_SERVICE_SFTP;

    const SshSftpOpenCb open_cb = protocore_ssh_channel_sftp_open_cb();
    TEST_ASSERT_NOT_NULL(open_cb);
    open_cb(0, id);
    return id;
}

// Sec 4: SSH_FXP_INIT, version 3. The data area is the type and the version, five octets.
static const uint8_t init_pkt[9] = {0, 0, 0, 5, PROTOCORE_SSH_FXP_INIT, 0, 0, 0, 3};

// No reply has room. Thus SSH_FXP_INIT waits in the accumulator, whole, and the session stays open. The poll of the
// connection finds no room either, and the request still waits.
void test_a_request_waits_while_its_reply_has_no_room(void)
{
    const uint32_t id = open_sftp_channel(0u);
    SshConnectionV.sftp_data_cb(0, id, init_pkt, sizeof(init_pkt));
    TEST_ASSERT_TRUE(sftp_sess[0].active);
    TEST_ASSERT_EQUAL_UINT16(sizeof(init_pkt), sftp_sess[0].acc_len);

    const SshSftpPollCb poll_cb = protocore_ssh_channel_sftp_poll_cb();
    TEST_ASSERT_NOT_NULL(poll_cb);
    poll_cb(0);
    TEST_ASSERT_TRUE(sftp_sess[0].active);
    TEST_ASSERT_EQUAL_UINT16(sizeof(init_pkt), sftp_sess[0].acc_len);
}

// Sec 6.4: SSH_FXP_WRITE carries its data, and its reply is a status. The data goes to the file as it arrives. The
// status has no room, so it waits in the table of the session, with the id of the request. A request after it waits
// for that status. Thus the replies keep the order of the requests.
void test_a_write_status_with_no_room_waits_and_holds_the_requests_behind_it(void)
{
    const uint32_t id = open_sftp_channel(0u);

    Fs.mount = "mnt/sftp";
    Fs.begin(protocore_filesystem_span());
    const int root = Fs.i32;
    Fs.path.root = root;
    Fs.path.dir = "/";
    Fs.path.name = "w.bin";
    Fs.io.mode = PROTOCORE_MNT_WRITE;
    Fs.open(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.i32 >= 0);
    SftpSession *const s = &sftp_sess[0];
    s->handles[0].fh = Fs.i32;
    s->handles[0].is_dir = EMBED_FALSE;
    s->open_mask |= 1u;

    // uint32 length, byte type, uint32 id, string handle, uint64 offset, string data
    uint8_t pkt[4 + 1 + 4 + 8 + 8 + 7];
    size_t n = 4;
    pkt[n++] = PROTOCORE_SSH_FXP_WRITE;
    wr_u32(pkt + n, 42u);
    n += 4;
    wr_u32(pkt + n, 4u);
    wr_u32(pkt + n + 4, 0u);
    n += 8;
    wr_u32(pkt + n, 0u);
    wr_u32(pkt + n + 4, 0u);
    n += 8;
    wr_u32(pkt + n, 3u);
    pkt[n + 4] = 'a';
    pkt[n + 5] = 'b';
    pkt[n + 6] = 'c';
    n += 7;
    wr_u32(pkt, (uint32_t)(n - 4u));

    SshConnectionV.sftp_data_cb(0, id, pkt, n);
    TEST_ASSERT_TRUE(s->active);
    TEST_ASSERT_FALSE(s->writing);
    TEST_ASSERT_EQUAL_UINT16(0, s->acc_len);
    TEST_ASSERT_EQUAL_UINT8(1, s->held_count);
    TEST_ASSERT_EQUAL_UINT32(42u, s->held[0].id);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_SSH_FX_OK, s->held[0].code);

    SshConnectionV.sftp_data_cb(0, id, init_pkt, sizeof(init_pkt));
    TEST_ASSERT_TRUE(s->active);
    TEST_ASSERT_EQUAL_UINT16(sizeof(init_pkt), s->acc_len);
    TEST_ASSERT_EQUAL_UINT8(1, s->held_count);

    Fs.io.handle = s->handles[0].fh;
    Fs.close(protocore_filesystem_span());
    s->open_mask = 0u;
    protocore_mnt_stat st = {0};
    Fs.path.root = root;
    Fs.path.dir = "/";
    Fs.path.name = "w.bin";
    Fs.io.stat = &st;
    Fs.stat(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
    TEST_ASSERT_EQUAL_UINT64(3u, st.size);
}
