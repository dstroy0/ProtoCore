// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include "shared/octets/octets.h"

#if PROTOCORE_ENABLE_SSH_SCP

#include "network_drivers/application/scp/ssh_scp/ssh_scp.h"
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.

#include "cellularum_laboro/cellularum_laboro.h" // str: the bounded-run walks
#include "network_drivers/application/scp/scp/scp.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/session/session.h"  // scp_conns: the transfer the connection carries
#include "ports/board_profiles/dram2_pools.h" // protocore_dram2_start: the zero of the cellblock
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
    embed_u8 chunk[PROTOCORE_SSH_SCP_CHUNK];  ///< one send of a download: its control line, or a run of its file
} SshScpCtx;

EMBED_STATIC_ASSERT(
    PROTOCORE_SSH_SCP_CHUNK >= PROTOCORE_FILESYSTEM_PATH_MAX + 32u,
    "PROTOCORE_SSH_SCP_CHUNK holds the control line of a download: C, the mode, the size and the longest name");

// -1 until bound, not the 0 static storage would give: root 0 is a valid root. Thus a zeroed field
// would resolve against somebody else's storage before protocore_ssh_scp_begin() ran.
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_SCP_OFF_CTX 0u
EMBED_STATIC_ASSERT(SSH_SCP_OFF_CTX + EMBED_SIZEOF(SshScpCtx) <= PROTOCORE_SSH_SCP_BORROW,
                    "PROTOCORE_SSH_SCP_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(SSH_SCP_OFF_CTX % EMBED_ALIGNOF(SshScpCtx) == 0,
                    "SSH_SCP_OFF_CTX is not a multiple of alignof(SshScpCtx) - SSH_SCP_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SSH_SCP_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const SshScpCtx *)(const void *)((w) + SSH_SCP_OFF_CTX),                                    \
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
static const char SCP_ERR_BUSY[] = "\x02"
                                   "another transfer runs on this connection\n";

// The first octet of a record that tells of a file that the source cannot send. The source goes on with its next file.
#define SCP_RECORD_WARNING '\x01'
// The first octet of a record with the times of the next file (scp -p). The stores of this library take no times.
#define SCP_RECORD_TIMES 'T'

// Sends one record to the client on @p channel. False when the connection refuses it, thus when the peer left.
static embed_bool channel_put(embed_u8 slot, embed_u32 channel, const void *record, embed_word len)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.data = (const embed_u8 *)record;
    SshConnectionV.chan.len = len;
    SshConnection.channel_send_data(protocore_ssh_connection_span());
    return (embed_bool)(SshConnectionV.i32 >= 0);
}

// The program of @p channel ends: the exit status @p status (RFC 4254 sec 6.10), then EOF and CLOSE (sec 5.3). The
// scp client reads the status, and a channel that closes with none is a lost connection to it.
static void channel_end(embed_u8 slot, embed_u32 channel, embed_u32 status)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.channel = channel;
    SshConnectionV.chan.exit_status = status;
    SshConnection.channel_send_exit_status(protocore_ssh_connection_span());
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.channel = channel;
    SshConnection.channel_send_eof(protocore_ssh_connection_span());
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.channel = channel;
    SshConnection.channel_send_close(protocore_ssh_connection_span());
}

// The open channel @p channel of connection @p slot, or EMBED_NULL.
static SshChannel *channel_of(embed_u8 slot, embed_u32 channel)
{
    SshConnectionV.chan.slot = slot;
    SshConnectionV.chan.id = channel;
    SshConnection.chan_by_id(protocore_ssh_connection_span());
    return SshConnectionV.found;
}

// Close the file of the transfer, when it is open. A close that fails is an error of the transfer, as a write is.
static void close_file(ScpConn *c)
{
    if (c->fh >= 0)
    {
        Fs.io.handle = c->fh;
        Fs.close(protocore_filesystem_span());
        c->err = (embed_bool)(c->err || !Fs.ok);
        c->fh = -1;
    }
}

// The transfer stops: its file closes, its state ends, and its entry is free. This sends nothing.
static void scp_stop(ScpConn *c)
{
    close_file(c);
    c->st = PROTOCORE_NONE;
    c->active = EMBED_FALSE;
}

// The transfer ends with the exit status @p status.
static void scp_finish(ScpConn *c, embed_u32 status)
{
    scp_stop(c);
    channel_end(c->slot, c->channel, status);
}

// The transfer fails: the client gets the error record @p record, then the exit status 1. When the peer left, the
// record does not go out, and the transfer ends in the same way.
static void scp_fail(ScpConn *c, const char *record, embed_word len)
{
    (void)channel_put(c->slot, c->channel, record, len);
    scp_finish(c, 1u);
}

// Sends a part of the exchange. A refused send ends the transfer, because nobody reads the channel.
static void scp_put(ScpConn *c, const void *record, embed_word len)
{
    if (!channel_put(c->slot, c->channel, record, len))
    {
        scp_finish(c, 1u);
    }
}

static void ack(ScpConn *c)
{
    static const embed_u8 ACK_OK = PROTOCORE_SCP_ACK_OK;
    scp_put(c, &ACK_OK, EMBED_SIZEOF(ACK_OK));
}

// Asks the store for the facts of the path that the command names. False when nothing has that name.
static embed_bool target_stat(const ScpConn *c, protocore_mnt_stat *st)
{
    Fs.path.root = SSH_SCP_CTX(protocore_ssh_scp_span())->root;
    Fs.path.dir = c->dest;
    Fs.path.name = "";
    Fs.io.stat = st;
    Fs.stat(protocore_filesystem_span());
    return Fs.ok;
}

// Opens @p name in the path that the command names, or that path itself when @p name is empty.
static void target_open(ScpConn *c, const char *name, protocore_mnt_mode mode)
{
    Fs.path.root = SSH_SCP_CTX(protocore_ssh_scp_span())->root;
    Fs.path.dir = c->dest;
    Fs.path.name = name;
    Fs.io.mode = mode;
    Fs.open(protocore_filesystem_span());
    c->fh = Fs.i32;
}

// The length of the path that the command names. The parse of the command gives no empty path.
static embed_word target_len(const ScpConn *c)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = c->dest, .cap = EMBED_SIZEOF(c->dest));
}

// --- the rcp SOURCE: a download -------------------------------------------------------------------
//
// The sink sends one 0 when it is ready. The source then sends the control line "C<mode> <size> <name>\n", and the
// sink acks it. The source sends <size> octets of the file and one 0, and the sink acks that. Each ack of the sink is
// one 0. Any other byte opens an error record, and ends the transfer.

// Open the file that the -f names, and wait for the sink. A file that is not there, or a directory, is an error record.
// A path that ends with '/' names a directory, and never a file.
static void source_open(ScpConn *c)
{
    protocore_mnt_stat st = {0};
    if (!target_stat(c, &st) || st.is_dir || c->dest[target_len(c) - 1u] == '/')
    {
        scp_fail(c, SCP_ERR_NO_FILE, EMBED_SIZEOF(SCP_ERR_NO_FILE) - 1);
        return;
    }
    target_open(c, "", PROTOCORE_MNT_READ);
    if (c->fh < 0)
    {
        scp_fail(c, SCP_ERR_NO_FILE, EMBED_SIZEOF(SCP_ERR_NO_FILE) - 1);
        return;
    }
    c->remaining = st.size;
    c->st = SRC_READY;
}

// The octets that the window of the peer takes now, of the @p want that the transfer has to send. Zero while the window
// has no room, until the peer opens it with WINDOW_ADJUST.
static embed_u32 source_budget(SshChannel *channel, embed_u32 want)
{
    SshConnectionV.flow.f = &channel->flow;
    SshConnectionV.flow.want = want;
    SshConnection.flow_send_cap(protocore_ssh_connection_span());
    return SshConnectionV.u32;
}

// Send the file as the window takes it, and the end-of-record byte after its last octet. The poll of the connection
// calls this again until the file is out.
static void source_pump(ScpConn *c, SshChannel *channel)
{
    embed_u8 *const chunk = SSH_SCP_CTX(protocore_ssh_scp_span())->chunk;
    while (c->st == SRC_SEND) // a refused send stops the transfer, and its state then ends
    {
        const embed_bool file_out = (embed_bool)(c->remaining == 0u);
        // Explicit cast narrows the count, which the bound of PROTOCORE_SSH_SCP_CHUNK holds within 32 bits
        const embed_u32 part =
            c->remaining < PROTOCORE_SSH_SCP_CHUNK ? (embed_u32)c->remaining : (embed_u32)PROTOCORE_SSH_SCP_CHUNK;
        const embed_u32 budget = source_budget(channel, file_out ? 1u : part);
        if (budget == 0u)
        {
            return;
        }
        // A frame that waits in the wire goes out before the next one. While it cannot, the wire gives no region, and
        // the next poll tries again. The code reads the file only for a send that has its region.
        SshNetworkV.ssh_slot = c->slot;
        SshNetwork.payload_region(protocore_ssh_network_span());
        if (SshNetworkV.region == EMBED_NULL)
        {
            return;
        }
        if (file_out)
        {
            c->st = SRC_FINAL;
            ack(c); // the end-of-record byte of the file
            return;
        }
        Fs.io.handle = c->fh;
        Fs.io.buf = chunk;
        Fs.io.n = budget;
        Fs.read(protocore_filesystem_span());
        const int got = Fs.i32;
        if (got <= 0)
        {
            scp_fail(c, SCP_ERR_READ, EMBED_SIZEOF(SCP_ERR_READ) - 1);
            return;
        }
        // Explicit casts widen the count of the read, which the test above holds above 0
        c->remaining -= (embed_u64)got;
        scp_put(c, chunk, (embed_word)got);
    }
}

// The control line of the file. PROTOCORE_SSH_SCP_CHUNK holds the longest one, and the assert above proves it.
static void source_cline(ScpConn *c)
{
    embed_u8 *const work = protocore_ssh_scp_span();
    char *const line = (char *)SSH_SCP_CTX(work)->chunk;
    const char *const slash = EMBED_CALL(cellul.chr_last, CatenaFinitaCfg, .src = c->dest, .cap = EMBED_SIZEOF(c->dest),
                                         .byte = (embed_u8)'/');
    const char *const name = slash != EMBED_NULL ? slash + 1 : c->dest;
    const embed_word len =
        Scp.build_cline(work, 0644u, c->remaining, name, line, EMBED_SIZEOF(SSH_SCP_CTX(work)->chunk));
    c->st = SRC_CLINE;
    scp_put(c, line, len);
}

// The bytes of the sink in a download. Each one is an ack. A 0 moves the exchange one step; any other byte opens an
// error record of the sink, and the transfer ends. The poll of the connection sends the file.
static void source_ack(ScpConn *c, const embed_u8 *data, embed_word len)
{
    for (embed_word at = 0u; at < len && c->active; at++)
    {
        if (data[at] != PROTOCORE_SCP_ACK_OK)
        {
            scp_finish(c, 1u);
        }
        else if (c->st == SRC_READY)
        {
            source_cline(c);
        }
        else if (c->st == SRC_CLINE)
        {
            c->st = SRC_SEND;
        }
        else if (c->st == SRC_FINAL)
        {
            scp_finish(c, 0u); // the sink acked the last record
        }
    }
}

// --- the rcp SINK: an upload ----------------------------------------------------------------------
//
// The sink sends one 0 when it is ready. The source then sends the control line of a file, and the sink acks it. The
// source sends the octets of the file and one 0, and the sink acks that. The source goes on with its next file, and
// its EOF ends the transfer (RFC 4254 sec 5.3).

// True when each file goes into the directory that the command names. A path that ends with '/' names a directory, and
// so does the name of a directory of the store. The client sends "." for a target with no path. That is the root.
static embed_bool sink_takes_directory(ScpConn *c)
{
    if (c->dest[0] == '.' && c->dest[1] == '\0')
    {
        c->dest[0] = '/';
    }
    const embed_word len = target_len(c);
    if (c->dest[len - 1u] == '/')
    {
        return EMBED_TRUE;
    }
    protocore_mnt_stat st = {0};
    if (!target_stat(c, &st) || !st.is_dir)
    {
        return EMBED_FALSE;
    }
    // The storage layer joins the path and the name of a file, and it adds no separator. The store found the path with
    // the root of this server in front of it, inside the same bound. Thus the separator has room here.
    c->dest[len] = '/';
    c->dest[len + 1u] = '\0';
    return EMBED_TRUE;
}

// Acts on one whole record in c->cl, which has no LF.
static void sink_record(ScpConn *c)
{
    const embed_word line_len = c->cl_len;
    c->cl_len = 0u;
    c->cl[line_len] = '\0';
    if (c->cl[0] == SCP_RECORD_WARNING)
    {
        c->lost = EMBED_TRUE; // the source waits for no ack of this record
        return;
    }
    if (c->cl[0] == SCP_RECORD_TIMES)
    {
        ack(c);
        return;
    }

    embed_u8 *const work = protocore_ssh_scp_span();
    char *const leaf = SSH_SCP_CTX(work)->leaf;
    embed_u32 mode = 0u;
    embed_u64 size = 0u;
    // A line that fills its buffer can have more octets than the buffer took. Its name would then be a cut one.
    if (line_len == EMBED_SIZEOF(c->cl) - 1u ||
        !Scp.parse_cline(work, c->cl, line_len, &mode, &size, leaf, EMBED_SIZEOF(SSH_SCP_CTX(work)->leaf)))
    {
        // For example a D or an E record of a directory. This server takes no scp -r.
        scp_fail(c, SCP_ERR_BAD_RECORD, EMBED_SIZEOF(SCP_ERR_BAD_RECORD) - 1);
        return;
    }
    target_open(c, c->dest_is_dir ? leaf : "", PROTOCORE_MNT_WRITE);
    if (c->fh < 0)
    {
        scp_fail(c, SCP_ERR_CREATE, EMBED_SIZEOF(SCP_ERR_CREATE) - 1);
        return;
    }
    c->err = EMBED_FALSE;
    c->remaining = size;
    c->st = size == 0u ? WAIT_END : RECV;
    ack(c); // the source sends the octets of the file
}

// Takes the octets of a control line up to its LF, while the line has room. Gives the count of octets that it used.
static embed_word sink_line(ScpConn *c, const embed_u8 *data, embed_word len)
{
    const embed_u8 *const lf = (const embed_u8 *)protocore_octet_find(data, len, '\n');
    const embed_word take = lf != EMBED_NULL ? (embed_word)(lf - data) : len; // Explicit cast: lf is not before data
    const embed_word room = EMBED_SIZEOF(c->cl) - 1u - c->cl_len;
    const embed_word keep = take < room ? take : room;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->cl + c->cl_len, .src = data, .bytes = keep);
    c->cl_len = (embed_u16)(c->cl_len + keep); // Explicit cast: the room above bounds the sum
    if (lf == EMBED_NULL)
    {
        return take; // the whole line has not arrived yet
    }
    sink_record(c);
    return take + 1u;
}

// Writes the octets of a file. Gives the count of octets that it used. A write that fails does not stop the source,
// which sends the whole file before it reads. Thus the end of the file tells of the error.
static embed_word sink_file(ScpConn *c, const embed_u8 *data, embed_word len)
{
    const embed_word take =
        len < c->remaining ? len : (embed_word)c->remaining; // Explicit cast: len bounds the rest of the file here
    Fs.io.handle = c->fh;
    Fs.io.wbuf = data;
    Fs.io.n = take;
    Fs.write(protocore_filesystem_span());
    if (Fs.i32 != (int)take) // Explicit cast: a channel message bounds take below 2^31
    {
        c->err = EMBED_TRUE;
    }
    c->remaining -= take;
    if (c->remaining == 0u)
    {
        c->st = WAIT_END;
    }
    return take;
}

// The octet behind a file. A 0 tells that the file is whole. Any other octet opens the record of a read error of the
// source, and stays for the control line. Gives the count of octets that it used.
static embed_word sink_file_end(ScpConn *c, embed_u8 end)
{
    close_file(c);
    if (c->err)
    {
        scp_fail(c, SCP_ERR_WRITE, EMBED_SIZEOF(SCP_ERR_WRITE) - 1);
        return 1u;
    }
    c->st = WAIT_CLINE;
    ack(c);
    return end == PROTOCORE_SCP_ACK_OK ? 1u : 0u;
}

// --- what the channel layer calls ------------------------------------------------------------------

// A download is in one of the last states of ScpSt, and an upload is in one of the others.
static embed_bool is_download(const ScpConn *c)
{
    return (embed_bool)(c->st >= SRC_READY);
}

// Each poll of the connection. A download sends the part of its file that the window of the peer takes now. An upload
// ends when the EOF of the client arrived, and it is good when no file is open and each file came whole.
static void protocore_scp_on_poll(embed_u8 slot)
{
    if (slot >= MAX_SSH_CONNS || !scp_conns[slot].active)
    {
        return;
    }
    ScpConn *const c = &scp_conns[slot];
    SshChannel *const channel = channel_of(slot, c->channel);
    if (channel == EMBED_NULL)
    {
        scp_stop(c); // the client closed the channel in the transfer
        return;
    }
    if (is_download(c))
    {
        source_pump(c, channel);
        return;
    }
    if (!channel->relay_eof)
    {
        return;
    }
    SshNetworkV.ssh_slot = slot;
    SshNetwork.wire_busy(protocore_ssh_network_span());
    if (SshNetworkV.ok)
    {
        return; // the next poll sends the status
    }
    const embed_bool whole = (embed_bool)(c->st == WAIT_CLINE && c->cl_len == 0u && !c->lost);
    scp_finish(c, whole ? 0u : 1u);
}

// The SSH connection of this index closes. Thus the transfer stops, and the file that it writes closes. The channel
// closes with the connection, and this sends no close of its own.
static void protocore_scp_on_close(embed_u8 slot)
{
    if (slot < MAX_SSH_CONNS)
    {
        scp_stop(&scp_conns[slot]);
    }
}

static void protocore_scp_on_open(embed_u8 slot, embed_u32 channel, const char *cmd, embed_word cmd_len)
{
    if (slot >= MAX_SSH_CONNS)
    {
        return;
    }
    ScpConn *const c = &scp_conns[slot];
    // A connection has one entry. A second command on another channel does not take it from a transfer that runs.
    if (c->active && c->channel != channel && channel_of(slot, c->channel) != EMBED_NULL)
    {
        (void)channel_put(slot, channel, SCP_ERR_BUSY, EMBED_SIZEOF(SCP_ERR_BUSY) - 1);
        channel_end(slot, channel, 1u);
        return;
    }
    close_file(c);
    c->active = EMBED_TRUE;
    c->slot = slot;
    c->channel = channel;
    c->err = EMBED_FALSE;
    c->lost = EMBED_FALSE;
    c->cl_len = 0u;

    // The parse writes into the field that keeps it. A parse into scratch and a copy would move a whole path two times.
    const ScpMode mode = Scp.parse_cmd(protocore_ssh_scp_span(), cmd, cmd_len, c->dest, EMBED_SIZEOF(c->dest));
    if (mode == SCP_MODE_SINK)
    {
        c->dest_is_dir = sink_takes_directory(c);
        c->st = WAIT_CLINE;
        ack(c); // ready for the control line
    }
    else if (mode == SCP_MODE_SOURCE)
    {
        source_open(c);
    }
    else
    {
        scp_fail(c, SCP_ERR_BAD_CMD, EMBED_SIZEOF(SCP_ERR_BAD_CMD) - 1);
    }
}

static void protocore_scp_on_data(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    if (slot >= MAX_SSH_CONNS)
    {
        return;
    }
    ScpConn *const c = &scp_conns[slot];
    if (!c->active || c->channel != channel)
    {
        return;
    }
    if (is_download(c))
    {
        source_ack(c, data, len);
        return;
    }
    embed_word at = 0u;
    while (at < len && c->active)
    {
        if (c->st == WAIT_CLINE)
        {
            at += sink_line(c, data + at, len - at);
        }
        else if (c->st == RECV)
        {
            at += sink_file(c, data + at, len - at);
        }
        else
        {
            at += sink_file_end(c, data[at]);
        }
    }
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SSH_SCP_BORROW persistent bytes
} SshScpOwnCtx;
static SshScpOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE_LARGE(ssh_scp_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_SCP_BORROW));
LocusCarcerum(ssh_scp_span_site, MMGR_MINIMUM_SECURITY(ssh_scp_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ssh_scp_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        protocore_dram2_start();
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&ssh_scp_span_site.ssh_scp_span_cells, PROTOCORE_SSH_SCP_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        SSH_SCP_CTX(s_own.borrow)->root = -1;
    }
    return s_own.borrow;
}

void protocore_ssh_scp_begin(embed_u8 *work)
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
