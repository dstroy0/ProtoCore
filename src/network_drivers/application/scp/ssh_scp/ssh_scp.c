// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ssh_scp.c
 * @brief SCP server - the rcp SINK and SOURCE state machines. See ssh_scp.h.
 *
 * This file drives the rcp SINK protocol over an SSH `exec "scp -t <path>"` channel. It sends a ready ack, and reads
 * the `C<mode> <size> <name>` control line of the client. It acks that line, and writes the <size> data bytes to the
 * file as they arrive. It then reads the end-of-record byte, and sends the last ack.
 *
 * This file also drives the rcp SOURCE protocol over `exec "scp -f <path>"`. It waits for the ready ack of the client,
 * and sends the control line. It sends the file as the window of the peer takes it, then the end-of-record byte. The
 * last ack of the client ends the channel. One file goes in each transfer (no -r).
 *
 * The destination goes to storage as two pieces: the `-t` target, and the filename of the control line where that
 * target is a directory. Thus the accessor frames the whole path one time. A resolution here would put a root, a path
 * buffer, its capacity and a copy of the `..` guard into a protocol server.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SSH_SCP

#include "network_drivers/application/scp/ssh_scp/ssh_scp.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#include "cellularum_laboro/cellularum_laboro.h" // str: the bounded-run walks
#include "network_drivers/application/scp/scp/scp.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/session/session.h" // scp_conns: the transfer the connection carries
#include "server/storage/filesystem/filesystem.h"

// One owner with internal linkage holds all SCP state, the work buffer too. The fixed-footprint count cannot see a
// stack array. The buffer does not live past the callback that fills it. Thus one buffer serves every connection.
typedef struct
{
    embed_bool registered;
    // The root of this server, which begin() binds one time. It is a handle, and it is not a path. This file cannot
    // name where storage starts.
    int root;
    char leaf[PROTOCORE_FILESYSTEM_PATH_MAX]; ///< one control line's filename, live only until the open
    uint8_t chunk[PROTOCORE_SSH_SCP_CHUNK];   ///< one send of a download: its control line, or a run of its file
} SshScpCtx;

static_assert(
    PROTOCORE_SSH_SCP_CHUNK >= PROTOCORE_FILESYSTEM_PATH_MAX + 32u,
    "PROTOCORE_SSH_SCP_CHUNK holds the control line of a download: C, the mode, the size and the longest name");

// -1 until bound, not the 0 static storage would give: root 0 is a valid root. Thus a zeroed field
// would resolve against somebody else's storage before protocore_ssh_scp_begin() ran.
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_SCP_OFF_CTX 0u
static_assert(SSH_SCP_OFF_CTX + sizeof(SshScpCtx) <= PROTOCORE_SSH_SCP_BORROW,
              "PROTOCORE_SSH_SCP_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(SSH_SCP_OFF_CTX % _Alignof(SshScpCtx) == 0,
              "SSH_SCP_OFF_CTX is not a multiple of alignof(SshScpCtx) - SSH_SCP_CTX() would return a misaligned "
              "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SSH_SCP_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const SshScpCtx *)(const void *)((w) + SSH_SCP_OFF_CTX),                                     \
        default: (SshScpCtx *)(void *)((w) + SSH_SCP_OFF_CTX))

// An error ack has a status byte, a message and a terminator, and the three do not change. Thus each error ack is one
// rodata string, and the code sends it as it is. A copy into a buffer would copy a constant, then scan the copy for a
// length that the compiler knows.
//
// The status byte is a literal of its own. Thus the concatenation has a clear end. In one string, the compiler reads
// "\x02c" as the one byte 0x2C. A hex escape takes each hex digit after it, and 'c' is a hex digit.
static const char SCP_ERR_NO_FILE[] = "\x02"
                                      "no such file\n";
static const char SCP_ERR_READ[] = "\x02"
                                   "read error\n";
static const char SCP_ERR_BAD_CMD[] = "\x02"
                                      "unsupported scp command\n";
static const char SCP_ERR_BAD_RECORD[] = "\x02"
                                         "unsupported scp record\n";
static const char SCP_ERR_CREATE[] = "\x02"
                                     "cannot create file\n";
static const char SCP_ERR_WRITE[] = "\x02"
                                    "write error\n";

static void protocore_scp_end(ScpConn *c); // called above its definition; static hides the header's

// A refused send means that the peer left, and a peer that left sends nothing back. Thus the transfer ends, and writes
// no more records into a channel that nobody reads.
static void ack(ScpConn *c, uint8_t byte)
{
    SshConnectionV.chan.slot = c->slot;
    SshConnectionV.chan.channel = c->channel;
    SshConnectionV.chan.data = &byte;
    SshConnectionV.chan.len = 1;
    SshConnection.channel_send_data(protocore_ssh_connection_span());
    if (SshConnectionV.i32 < 0)
    {
        protocore_scp_end(c);
    }
}
/** @brief Send one complete error record. @p len is `sizeof(record) - 1`, resolved at compile time. */
static void err_ack(ScpConn *c, const char *rec, size_t len)
{
    SshConnectionV.chan.slot = c->slot;
    SshConnectionV.chan.channel = c->channel;
    SshConnectionV.chan.data = (const uint8_t *)(rec);
    SshConnectionV.chan.len = len;
    SshConnection.channel_send_data(protocore_ssh_connection_span());
    if (SshConnectionV.i32 < 0)
    {
        protocore_scp_end(c);
    }
}
static void close_file(ScpConn *c)
{
    if (c->fh >= 0)
    {
        Fs.io.handle = c->fh;
        Fs.close(protocore_filesystem_span());
        c->fh = -1;
    }
}
// The program of the channel ends: the exit status @p status (RFC 4254 sec 6.10), then EOF and CLOSE (sec 5.3). The
// scp client reads the status, and a channel that closes with none is a lost connection to it.
static void scp_finish(ScpConn *c, uint32_t status)
{
    close_file(c);
    c->active = EMBED_FALSE;
    SshConnectionV.chan.slot = c->slot;
    SshConnectionV.chan.channel = c->channel;
    SshConnectionV.chan.exit_status = status;
    SshConnection.channel_send_exit_status(protocore_ssh_connection_span());
    SshConnectionV.chan.slot = c->slot;
    SshConnectionV.chan.channel = c->channel;
    SshConnection.channel_send_eof(protocore_ssh_connection_span());
    SshConnectionV.chan.slot = c->slot;
    SshConnectionV.chan.channel = c->channel;
    SshConnection.channel_send_close(protocore_ssh_connection_span());
}

// A transfer that failed, or a peer that left, ends with the exit status 1.
static void protocore_scp_end(ScpConn *c)
{
    scp_finish(c, 1u);
}

// --- the rcp SOURCE: a download -------------------------------------------------------------------
//
// The sink sends one 0 when it is ready. The source then sends the control line "C<mode> <size> <name>\n", and the
// sink acks it. The source sends <size> octets of the file and one 0, and the sink acks that. Each ack of the sink is
// one 0. Any other byte opens an error record, and ends the transfer.

// Open the file that the -f names, and wait for the sink. A file that is not there, or a directory, is an error record.
static void source_open(ScpConn *c)
{
    uint8_t *work = protocore_ssh_scp_span();
    protocore_mnt_stat st = {0};
    Fs.path.root = SSH_SCP_CTX(work)->root;
    Fs.path.dir = c->dest;
    Fs.path.name = "";
    Fs.io.stat = &st;
    Fs.stat(protocore_filesystem_span());
    if (!Fs.ok || st.is_dir)
    {
        err_ack(c, SCP_ERR_NO_FILE, sizeof(SCP_ERR_NO_FILE) - 1);
        protocore_scp_end(c);
        return;
    }
    Fs.path.root = SSH_SCP_CTX(work)->root;
    Fs.path.dir = c->dest;
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    c->fh = Fs.i32;
    if (c->fh < 0)
    {
        err_ack(c, SCP_ERR_NO_FILE, sizeof(SCP_ERR_NO_FILE) - 1);
        protocore_scp_end(c);
        return;
    }
    c->remaining = st.size;
    c->st = SRC_READY;
}

// The octets that the window of the peer takes now, of the @p want that the transfer has to send. Zero while the window
// has no room, until the peer opens it with WINDOW_ADJUST.
static uint32_t source_budget(const ScpConn *c, uint32_t want)
{
    SshConnectionV.chan.slot = c->slot;
    SshConnectionV.chan.id = c->channel;
    SshConnection.chan_by_id(protocore_ssh_connection_span());
    SshChannel *const ch = SshConnectionV.found;
    if (ch == NULL)
    {
        return 0u;
    }
    SshConnectionV.flow.f = &ch->flow;
    SshConnectionV.flow.want = want;
    SshConnection.flow_send_cap(protocore_ssh_connection_span());
    return SshConnectionV.u32;
}

// Send the file as the window takes it, and the end-of-record byte after its last octet. The poll of the connection
// calls this again until the file is out.
static void source_pump(ScpConn *c)
{
    uint8_t *work = protocore_ssh_scp_span();
    while (c->active && c->st == SRC_SEND)
    {
        if (c->remaining == 0u)
        {
            if (source_budget(c, 1u) == 0u)
            {
                return;
            }
            SshNetworkV.ssh_slot = c->slot;
            SshNetwork.payload_region(protocore_ssh_network_span());
            if (SshNetworkV.region == NULL)
            {
                return; // the wire is busy; the next poll sends the byte
            }
            c->st = SRC_FINAL;
            ack(c, PROTOCORE_SCP_ACK_OK); // the end-of-record byte of the file
            return;
        }
        // Explicit cast narrows the count, which the bound of PROTOCORE_SSH_SCP_CHUNK holds within 32 bits
        const uint32_t want =
            c->remaining < PROTOCORE_SSH_SCP_CHUNK ? (uint32_t)c->remaining : (uint32_t)PROTOCORE_SSH_SCP_CHUNK;
        const uint32_t budget = source_budget(c, want);
        if (budget == 0u)
        {
            return;
        }
        // A frame that waits in the wire goes out before the next one. While it cannot, the wire gives no region, and
        // the next poll tries again. The code reads the file only for a send that has its region.
        SshNetworkV.ssh_slot = c->slot;
        SshNetwork.payload_region(protocore_ssh_network_span());
        if (SshNetworkV.region == NULL)
        {
            return;
        }
        Fs.io.handle = c->fh;
        Fs.io.buf = SSH_SCP_CTX(work)->chunk;
        Fs.io.n = budget;
        Fs.read(protocore_filesystem_span());
        const int got = Fs.i32;
        if (got <= 0)
        {
            err_ack(c, SCP_ERR_READ, sizeof(SCP_ERR_READ) - 1);
            protocore_scp_end(c);
            return;
        }
        SshConnectionV.chan.slot = c->slot;
        SshConnectionV.chan.channel = c->channel;
        SshConnectionV.chan.data = SSH_SCP_CTX(work)->chunk;
        // Explicit cast widens the count of the read, which the test above holds above 0
        SshConnectionV.chan.len = (size_t)got;
        SshConnection.channel_send_data(protocore_ssh_connection_span());
        if (SshConnectionV.i32 < 0)
        {
            // The window sized the send. Thus a refusal means that the peer left.
            protocore_scp_end(c);
            return;
        }
        // Explicit cast widens the count of the read, which the test above holds above 0
        c->remaining -= (uint64_t)got;
    }
}

// The bytes of the sink in a download. Each one is an ack. A 0 moves the exchange one step; any other byte opens an
// error record of the sink, and the transfer ends.
static void source_ack(ScpConn *c, const uint8_t *data, size_t len)
{
    uint8_t *work = protocore_ssh_scp_span();
    for (size_t at = 0u; at < len && c->active; at++)
    {
        if (data[at] != PROTOCORE_SCP_ACK_OK)
        {
            protocore_scp_end(c);
            return;
        }
        if (c->st == SRC_READY)
        {
            const char *const slash = EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = c->dest,
                                                 .cap = sizeof(c->dest), .byte = (uint8_t)'/');
            const char *const name = slash != NULL ? slash + 1 : c->dest;
            const size_t n = Scp.build_cline(work, 0644u, c->remaining, name, (char *)SSH_SCP_CTX(work)->chunk,
                                             sizeof(SSH_SCP_CTX(work)->chunk));
            if (n == 0u)
            {
                err_ack(c, SCP_ERR_NO_FILE, sizeof(SCP_ERR_NO_FILE) - 1);
                protocore_scp_end(c);
                return;
            }
            c->st = SRC_CLINE;
            SshConnectionV.chan.slot = c->slot;
            SshConnectionV.chan.channel = c->channel;
            SshConnectionV.chan.data = SSH_SCP_CTX(work)->chunk;
            SshConnectionV.chan.len = n;
            SshConnection.channel_send_data(protocore_ssh_connection_span());
            if (SshConnectionV.i32 < 0)
            {
                protocore_scp_end(c);
                return;
            }
        }
        else if (c->st == SRC_CLINE)
        {
            c->st = SRC_SEND;
            source_pump(c);
        }
        else if (c->st == SRC_FINAL)
        {
            scp_finish(c, 0u); // the sink acked the last record
            return;
        }
    }
}

// Each poll of the connection: a download sends the part of its file that the window of the peer takes now.
static void protocore_scp_on_poll(uint8_t slot)
{
    if (slot >= MAX_SSH_CONNS)
    {
        return;
    }
    ScpConn *c = &scp_conns[slot];
    if (c->active && c->st == SRC_SEND)
    {
        source_pump(c);
    }
}

// The SSH connection of this index closes. Thus the transfer stops, and the file that it writes closes. The channel
// closes with the connection, and this sends no close of its own.
static void protocore_scp_on_close(uint8_t slot)
{
    if (slot >= MAX_SSH_CONNS)
    {
        return;
    }
    close_file(&scp_conns[slot]);
    scp_conns[slot].active = EMBED_FALSE;
}

static void protocore_scp_on_open(uint8_t slot, uint32_t channel, const char *cmd, size_t cmd_len)
{
    if (slot >= MAX_SSH_CONNS)
    {
        return;
    }
    ScpConn *c = &scp_conns[slot];
    close_file(c);
    c->active = EMBED_TRUE;
    c->slot = slot;
    c->channel = channel;
    c->err = EMBED_FALSE;
    c->cl_len = 0;

    // The parse writes into the field that keeps it. A parse into scratch and a copy would move a whole path two times.
    // Then a second scan of the copy would find a length that the parse knows.
    ScpMode scp_value = Scp.parse_cmd(protocore_ssh_scp_span(), cmd, cmd_len, c->dest, sizeof(c->dest));
    ScpMode mode = scp_value;
    if (mode == SCP_MODE_SINK)
    {
        // A '/' at the end makes the target a directory. It is also the separator that the join of the accessor uses.
        // Thus the flag and the string agree, and neither needs a second build.
        size_t pl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = c->dest, .cap = sizeof(c->dest));
        c->dest_is_dir = (pl > 0 && c->dest[pl - 1] == '/');
        c->st = WAIT_CLINE;
        ack(c, PROTOCORE_SCP_ACK_OK); // ready for the control line
    }
    else if (mode == SCP_MODE_SOURCE)
    {
        source_open(c);
    }
    else
    {
        err_ack(c, SCP_ERR_BAD_CMD, sizeof(SCP_ERR_BAD_CMD) - 1);
        protocore_scp_end(c);
    }
}

static void protocore_scp_on_data(uint8_t slot, uint32_t channel, const uint8_t *data, size_t len)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    uint8_t *work = protocore_ssh_scp_span();

    if (slot >= MAX_SSH_CONNS)
    {
        return;
    }
    ScpConn *c = &scp_conns[slot];
    if (!c->active || c->channel != channel)
    {
        return;
    }
    if (c->st == SRC_READY || c->st == SRC_CLINE || c->st == SRC_SEND || c->st == SRC_FINAL)
    {
        source_ack(c, data, len);
        return;
    }

    while (len > 0)
    {
        if (c->st == WAIT_CLINE)
        {
            // The control line ends at its LF. The bytes before the LF go into the line while it has room.
            const uint8_t *lf =
                (const uint8_t *)EMBED_CALL(memor.chr, MemoriaCfg, .src = data, .bytes = len, .val = '\n');
            const size_t take = lf ? (size_t)(lf - data) : len;
            const size_t room = sizeof(c->cl) - 1u - (size_t)c->cl_len;
            const size_t keep = take < room ? take : room;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->cl + c->cl_len, .src = data, .bytes = keep);
            c->cl_len += keep;
            const size_t used = lf ? take + 1u : take;
            data += used;
            len -= used;
            if (!lf)
            {
                return; // the whole control line has not arrived yet
            }
            c->cl[c->cl_len] = '\0';

            uint32_t mode = 0;
            uint64_t size = 0;
            embed_bool scp_ok = Scp.parse_cline(protocore_ssh_scp_span(), c->cl, c->cl_len, &mode, &size,
                                                SSH_SCP_CTX(work)->leaf, sizeof(SSH_SCP_CTX(work)->leaf));
            if (!scp_ok)
            {
                // e.g. a D/E directory record (no -r support)
                err_ack(c, SCP_ERR_BAD_RECORD, sizeof(SCP_ERR_BAD_RECORD) - 1);
                protocore_scp_end(c);
                return;
            }
            // A directory target takes the control line's filename; a file target is the whole
            // destination on its own. Either way the accessor gets the pieces and frames once.
            Fs.path.root = SSH_SCP_CTX(work)->root;
            Fs.path.dir = c->dest;
            Fs.path.name = c->dest_is_dir ? SSH_SCP_CTX(work)->leaf : "";
            Fs.io.mode = PROTOCORE_MNT_WRITE;
            Fs.open(protocore_filesystem_span());
            c->fh = Fs.i32;
            if (c->fh < 0)
            {
                err_ack(c, SCP_ERR_CREATE, sizeof(SCP_ERR_CREATE) - 1);
                protocore_scp_end(c);
                return;
            }
            c->remaining = size;
            c->st = (size == 0) ? WAIT_END : RECV;
            c->cl_len = 0;
            ack(c, PROTOCORE_SCP_ACK_OK); // proceed with the data
            continue;
        }
        if (c->st == RECV)
        {
            size_t take = (len < c->remaining) ? len : (size_t)c->remaining;
            Fs.io.handle = c->fh;
            Fs.io.wbuf = data;
            Fs.io.n = take;
            Fs.write(protocore_filesystem_span());
            if (Fs.i32 != (int)take)
            {
                c->err = EMBED_TRUE;
            }
            data += take;
            len -= take;
            c->remaining -= take;
            if (c->remaining == 0)
            {
                c->st = WAIT_END;
            }
            continue;
        }
        if (c->st == WAIT_END)
        {
            data++; // consume the end-of-record byte (0)
            len--;
            close_file(c);
            if (c->err)
            {
                err_ack(c, SCP_ERR_WRITE, sizeof(SCP_ERR_WRITE) - 1);
                protocore_scp_end(c);
                return;
            }
            ack(c, PROTOCORE_SCP_ACK_OK);
            scp_finish(c, 0u);
            return;
        }
        return; // PROTOCORE_NONE / unexpected
    }
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_SSH_SCP_BORROW persistent bytes
} SshScpOwnCtx;
static SshScpOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_scp_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_SCP_BORROW));
LocusCarcerum(ssh_scp_span_site, MMGR_MINIMUM_SECURITY(ssh_scp_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_ssh_scp_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span =
            (uint8_t *)protocore_plain_persist_from(&ssh_scp_span_site.ssh_scp_span_cells, PROTOCORE_SSH_SCP_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        SSH_SCP_CTX(s_own.span)->root = -1;
    }
    return s_own.span;
}

void protocore_ssh_scp_begin(uint8_t *work)
{
    // Bind the root this server answers from. Naming a different one than SFTP is how the two end up
    // over different storage; naming the same one shares it and costs one entry.
    Fs.mount = "mnt/scp";
    Fs.begin(protocore_filesystem_span());
    SSH_SCP_CTX(work)->root = Fs.i32;

    for (int i = 0; i < MAX_SSH_CONNS; i++)
    {
        scp_conns[i].active = EMBED_FALSE;
        // BSS starts this table at zero, and 0 is a valid handle. Thus the code sets the free marker, and does not
        // assume it. A close of handle 0 here would take a file that another server holds open.
        scp_conns[i].fh = -1;
    }
    if (!SSH_SCP_CTX(work)->registered)
    {
        SshConnectionV.scp_open_cb = protocore_scp_on_open;
        SshConnection.set_scp_open_cb(protocore_ssh_connection_span());
        SshConnectionV.scp_data_cb = protocore_scp_on_data;
        SshConnection.set_scp_data_cb(protocore_ssh_connection_span());
        SshConnectionV.scp_close_cb = protocore_scp_on_close;
        SshConnection.set_scp_close_cb(protocore_ssh_connection_span());
        SshConnectionV.scp_poll_cb = protocore_scp_on_poll;
        SshConnection.set_scp_poll_cb(protocore_ssh_connection_span());
        SSH_SCP_CTX(work)->registered = EMBED_TRUE;
    }
}

#endif // PROTOCORE_ENABLE_SSH_SCP
