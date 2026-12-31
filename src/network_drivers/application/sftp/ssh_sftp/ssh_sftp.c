// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ssh_sftp.c
 * @brief SFTP server subsystem - the SSH_FXP_* state machine. See ssh_sftp.h.
 *
 * Accumulates SSH_FXP_* request packets from the channel byte stream, runs each against the filesystem accessor, and
 * frames responses back with protocore_ssh_channel_send_data. A large WRITE goes straight to the file, and never into a
 * whole buffer; a READ returns a short DATA (the client requests again). A fixed handle table holds open files and
 * directory cursors.
 *
 * A request path goes to an operation as the bytes that the client sent. This file does not join it, resolve it, or
 * check it for `..`. The accessor owns the root and the traversal guard. A server that resolved would need a root, a
 * path buffer, and a capacity of its own.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SSH_SFTP

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/sftp/ssh_sftp/ssh_sftp.h"
#include "network_drivers/session/session.h" // sftp_sess: the session the connection carries
#include "server/core/worker/worker.h"       // The persistent end that holds the state of this module.

#include "cellularum_laboro/cellularum_laboro.h" // str: the bounded-run walks
#include "endian/endian.h"                       // the u32 <-> big-endian bytes serializers
#include "network_drivers/application/sftp/sftp/sftp.h"
#include "network_drivers/presentation/ssh/connection/connection.h" // callbacks + setters
#include "network_drivers/presentation/ssh/network/network.h" // protocore_ssh_channel_send_data / protocore_ssh_channel_send_close
#include "server/storage/filesystem/filesystem.h"

// Leave headroom below one SSH packet for the CHANNEL_DATA framing. Thus protocore_ssh_channel_send_data never rejects
// a response.
#define PROTOCORE_SFTP_RESP_CAP (SSH_PKT_BUF_SIZE - 16)

// The octets in front of the first entry of a NAME answer: the length, the type, the id and the count. The octets in
// front of the data of a DATA answer are the same count.
#define SFTP_ANSWER_HEAD 13

// The octets of an entry apart from its two names. The first 4 are the length field that build_entry drops. The next
// two are the lengths of the two texts. The longname has 51 columns in front of its name, and the attributes have 24
// octets.
#define SFTP_ENTRY_FIXED (4 + 4 + 4 + 51 + 24)

EMBED_STATIC_ASSERT(
    PROTOCORE_SFTP_ENTRY_MAX >= 2 * (PROTOCORE_FILESYSTEM_PATH_MAX - 1) + SFTP_ENTRY_FIXED,
    "PROTOCORE_SFTP_ENTRY_MAX is short of an entry with the longest name - raise it in protocore_config.h");
EMBED_STATIC_ASSERT(SFTP_ANSWER_HEAD + PROTOCORE_SFTP_ENTRY_MAX <= PROTOCORE_SFTP_RESP_CAP - 8,
                    "one READDIR entry does not fit an answer - raise SSH_PKT_BUF_SIZE in protocore_config.h");
EMBED_STATIC_ASSERT(SFTP_ANSWER_HEAD + PROTOCORE_SFTP_MAX_READ <= PROTOCORE_SFTP_RESP_CAP,
                    "PROTOCORE_SFTP_MAX_READ does not fit an answer - raise SSH_PKT_BUF_SIZE in protocore_config.h");

// All SFTP state is in one owner with internal linkage, work buffers included. A stack array is the only allocation
// that the fixed-footprint count cannot see. The server serves one request at a time. Thus one of each buffer serves
// every session. No buffer outlives the request that fills it.
typedef struct
{
    embed_bool registered;
    // The root that this server works through, bound once in begin(). It is a handle, and not a path. This file cannot
    // name where storage begins. The handle lets SCP land on a card while SFTP serves a RAM pool.
    int root;
    embed_u8 out[SSH_PKT_BUF_SIZE];         ///< response-build scratch (sends are synchronous, one at a time)
    embed_u8 rbuf[PROTOCORE_SFTP_MAX_READ]; ///< The READ scratch.

    // Two request paths, because two operations need two at once: RENAME (source and destination) and
    // REALPATH (the client's path and its canonical form). Each is one byte over the accepted request
    // length, because the canonical form can add one byte. REALPATH answers against "/", and a request
    // need not carry the leading separator itself.
    char req[2][PROTOCORE_FILESYSTEM_PATH_MAX + 1];
    embed_u8 ent[PROTOCORE_SFTP_ENTRY_MAX]; ///< one serialized READDIR entry
    char ln[PROTOCORE_SFTP_ENTRY_MAX];      ///< its `ls -l` longname
    char nm[PROTOCORE_FILESYSTEM_PATH_MAX]; ///< the entry's own name, as the accessor reports it
    embed_u8 hb[4];                         ///< a handle, big-endian, on its way into a HANDLE response
} SshSftpCtx;

// -1 until bound, not the 0 static storage would give: root 0 is a valid root. Thus a zeroed field
// would resolve against somebody else's storage before protocore_ssh_sftp_begin() ran.
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_SFTP_OFF_CTX 0u
EMBED_STATIC_ASSERT(SSH_SFTP_OFF_CTX + EMBED_SIZEOF(SshSftpCtx) <= PROTOCORE_SSH_SFTP_BORROW,
                    "PROTOCORE_SSH_SFTP_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    SSH_SFTP_OFF_CTX % EMBED_ALIGNOF(SshSftpCtx) == 0,
    "SSH_SFTP_OFF_CTX is not a multiple of alignof(SshSftpCtx) - SSH_SFTP_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SSH_SFTP_CTX(w)                                                                                                \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const SshSftpCtx *)(const void *)((w) + SSH_SFTP_OFF_CTX),                                  \
        default: (SshSftpCtx *)(void *)((w) + SSH_SFTP_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SSH_SFTP_BORROW persistent bytes
} SshSftpOwnCtx;
static SshSftpOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_sftp_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_SFTP_BORROW));
LocusCarcerum(ssh_sftp_span_site, MMGR_MINIMUM_SECURITY(ssh_sftp_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ssh_sftp_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&ssh_sftp_span_site.ssh_sftp_span_cells,
                                                                PROTOCORE_SSH_SFTP_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        SSH_SFTP_CTX(s_own.borrow)->root = -1;
    }
    return s_own.borrow;
}

// --- handle table ---------------------------------------------------------------------------------
EMBED_STATIC_ASSERT(PROTOCORE_SFTP_MAX_HANDLES > 0 && PROTOCORE_SFTP_MAX_HANDLES <= 32,
                    "the open-handle set is one 32-bit word, one bit per handle");
#define PROTOCORE_SFTP_HANDLE_BITS ((embed_u32)(((embed_u64)1 << PROTOCORE_SFTP_MAX_HANDLES) - 1u))

static embed_bool handle_open(const SftpSession *s, int h)
{
    return h >= 0 && h < PROTOCORE_SFTP_MAX_HANDLES && (s->open_mask & (1u << h)) != 0;
}
// Closes the handle @p h, which is open. FALSE: a part of what the client wrote is not in the store.
static embed_bool free_handle(SftpSession *s, int h)
{
    Fs.io.handle = s->handles[h].fh; // the bit says that fh is real. Thus it needs no second marker
    Fs.close(protocore_filesystem_span());
    s->open_mask &= ~(1u << h);
    s->handles[h].has_pending = EMBED_FALSE;
    return Fs.ok;
}
static void free_all_handles(SftpSession *s)
{
    // Walks the set bits, and not the table. Thus a session with one file open closes one file.
    while (s->open_mask != 0)
    {
        (void)free_handle(s, __builtin_ctz(s->open_mask));
    }
}
static int alloc_handle(const SftpSession *s)
{
    embed_u32 free_bits = ~s->open_mask & PROTOCORE_SFTP_HANDLE_BITS;
    return (free_bits == 0) ? -1 : __builtin_ctz(free_bits);
}
// A handle string is our 4-byte big-endian table index. @return the valid index, or -1.
static int handle_index(const SftpSession *s, const embed_u8 *h, embed_u32 hl)
{
    if (hl != 4)
    {
        return -1;
    }
    embed_u32 idx = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = h, .width = MMGR_ENDIAN_32);
    return handle_open(s, (int)idx) ? (int)idx : -1;
}

// --- helpers --------------------------------------------------------------------------------------

// Take a wire path (length-prefixed, not NUL-terminated) into request entry @p slot as a C string. "" and "."
// both name the mount root. This call resolves nothing; the string that comes back is the client's own bytes. The
// caller read the path from the request with no error. Thus @p p is not EMBED_NULL.
static const char *req_path(embed_u8 *work, int slot, const embed_u8 *p, embed_u32 plen)
{
    if (plen >= PROTOCORE_FILESYSTEM_PATH_MAX)
    {
        return EMBED_NULL;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SSH_SFTP_CTX(work)->req[slot], .src = p, .bytes = plen);
    SSH_SFTP_CTX(work)->req[slot][plen] = '\0';
    if (plen == 0 || (plen == 1 && SSH_SFTP_CTX(work)->req[slot][0] == '.'))
    {
        SSH_SFTP_CTX(work)->req[slot][0] = '/';
        SSH_SFTP_CTX(work)->req[slot][1] = '\0';
    }
    return SSH_SFTP_CTX(work)->req[slot];
}

static void attrs_from_stat(const protocore_mnt_stat *st, SftpAttrs *a)
{
    a->flags =
        PROTOCORE_SSH_FILEXFER_ATTR_SIZE | PROTOCORE_SSH_FILEXFER_ATTR_PERMS | PROTOCORE_SSH_FILEXFER_ATTR_ACMODTIME;
    a->size = st->is_dir ? 0 : st->size;
    a->permissions = st->is_dir ? (PROTOCORE_SFTP_S_IFDIR | 0755) : (PROTOCORE_SFTP_S_IFREG | 0644);
    a->atime = st->mtime;
    a->mtime = st->mtime;
}

// A refused send means that the peer left, and a peer that left sends nothing back. End the session, and write no more
// responses into a channel that nobody reads. The asserts at the top of this file prove that each answer fits.
static void send_resp(embed_u8 *work, SftpSession *s, embed_word n)
{
    SshConnectionV.chan.slot = s->slot;
    SshConnectionV.chan.channel = s->channel;
    SshConnectionV.chan.data = SSH_SFTP_CTX(work)->out;
    SshConnectionV.chan.len = n;
    SshConnection.channel_send_data(protocore_ssh_connection_span());
    if (SshConnectionV.i32 < 0)
    {
        SshConnectionV.chan.slot = s->slot;
        SshConnectionV.chan.channel = s->channel;
        SshConnection.channel_send_close(protocore_ssh_connection_span());
        s->active = EMBED_FALSE;
    }
}
static void send_status(embed_u8 *work, SftpSession *s, embed_u32 id, embed_u32 code, const char *msg)
{
    SftpV.build_status_args.id = id;
    SftpV.build_status_args.code = code;
    SftpV.build_status_args.msg = msg;
    SftpV.build_status_args.no_text = s->version < 3u;
    SftpV.build_status_args.out = SSH_SFTP_CTX(work)->out;
    SftpV.build_status_args.cap = PROTOCORE_SFTP_RESP_CAP;
    Sftp.build_status(work);
    send_resp(work, s, SftpV.n);
}
static void send_handle(embed_u8 *work, SftpSession *s, embed_u32 id, int hi)
{
    // The serializer returns the width it wrote. That width is the length that the HANDLE string carries.
    embed_word n = EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = SSH_SFTP_CTX(work)->hb, .val = (embed_u32)hi,
                              .width = MMGR_ENDIAN_32);
    SftpV.build_handle_args.id = id;
    SftpV.build_handle_args.handle = SSH_SFTP_CTX(work)->hb;
    // Explicit cast narrows the width, which MMGR_ENDIAN_32 holds at four octets
    SftpV.build_handle_args.hlen = (embed_u32)n;
    SftpV.build_handle_args.out = SSH_SFTP_CTX(work)->out;
    SftpV.build_handle_args.cap = PROTOCORE_SFTP_RESP_CAP;
    Sftp.build_handle(work);
    send_resp(work, s, SftpV.n);
}
// --- write streaming ------------------------------------------------------------------------------
static void write_stream_bytes(SftpSession *s, const embed_u8 *data, embed_word n)
{
    if (n == 0)
    {
        return;
    }
    if (!s->wr_err) // a WRITE with a handle that is not open starts with the error set
    {
        Fs.io.handle = s->handles[s->wr_handle].fh;
        Fs.io.wbuf = data;
        Fs.io.n = n;
        Fs.write(protocore_filesystem_span());
        if (Fs.i32 != (int)n)
        {
            s->wr_err = EMBED_TRUE;
        }
    }
    s->wr_off += n;
    s->wr_remaining -= (embed_u32)n;
}
static void finish_write(embed_u8 *work, SftpSession *s)
{
    send_status(work, s, s->wr_id, s->wr_err ? PROTOCORE_SSH_FX_FAILURE : PROTOCORE_SSH_FX_OK,
                s->wr_err ? "write failed" : "");
    s->writing = EMBED_FALSE;
}

// --- READDIR --------------------------------------------------------------------------------------
// Serialize one directory entry (filename + longname + attrs) into the entry buffer; @return its length. The buffer has
// room for the longest name.
static embed_word build_entry(embed_u8 *work, const protocore_mnt_stat *st, const char *name, embed_word name_len)
{
    SftpAttrs a = {0};
    attrs_from_stat(st, &a);
    // The formatter returns what it wrote. Thus no second scan of the longname is necessary to get its length.
    SftpV.format_longname_args.is_dir = st->is_dir;
    SftpV.format_longname_args.perms = a.permissions;
    SftpV.format_longname_args.size = a.size;
    SftpV.format_longname_args.mtime = a.mtime;
    SftpV.format_longname_args.name = name;
    SftpV.format_longname_args.out = SSH_SFTP_CTX(work)->ln;
    SftpV.format_longname_args.cap = EMBED_SIZEOF(SSH_SFTP_CTX(work)->ln);
    Sftp.format_longname(work);
    embed_word ln_len = SftpV.n;
    SftpWriter w;
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = SSH_SFTP_CTX(work)->ent;
    SftpV.wr_init_args.cap = EMBED_SIZEOF(SSH_SFTP_CTX(work)->ent);
    Sftp.wr_init(work); // reserves a 4-byte length prefix we discard below
    SftpV.wr_string_args.w = &w;
    SftpV.wr_string_args.s = name;
    SftpV.wr_string_args.n = (embed_u32)name_len;
    Sftp.wr_string(work);
    SftpV.wr_string_args.w = &w;
    SftpV.wr_string_args.s = SSH_SFTP_CTX(work)->ln;
    SftpV.wr_string_args.n = (embed_u32)ln_len;
    Sftp.wr_string(work);
    SftpV.wr_attrs_args.w = &w;
    SftpV.wr_attrs_args.a = &a;
    Sftp.wr_attrs(work);
    embed_word el = w.off - 4;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = SSH_SFTP_CTX(work)->ent, .src = SSH_SFTP_CTX(work)->ent + 4,
               .bytes = el); // drop the reserved prefix so the entry bytes start at ent[0]
    return el;
}

static void do_readdir(embed_u8 *work, SftpSession *s, embed_u32 id, SftpHandle *H)
{
    if (H->readdir_done) // a stashed entry keeps the list open
    {
        send_status(work, s, id, PROTOCORE_SSH_FX_EOF, "");
        return;
    }
    SftpWriter w;
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = SSH_SFTP_CTX(work)->out;
    SftpV.wr_init_args.cap = PROTOCORE_SFTP_RESP_CAP;
    Sftp.wr_init(work);
    SftpV.wr_u8_args.w = &w;
    SftpV.wr_u8_args.v = PROTOCORE_SSH_FXP_NAME;
    Sftp.wr_u8(work);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = id;
    Sftp.wr_u32(work);
    SftpV.wr_pos_args.w = &w;
    Sftp.wr_pos(work);
    embed_word count_at = SftpV.n;
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = 0;
    Sftp.wr_u32(work); // count placeholder
    embed_u32 count = 0;

    if (H->has_pending) // an entry that did not fit last call
    {
        SftpV.wr_bytes_args.w = &w;
        SftpV.wr_bytes_args.b = H->pend;
        SftpV.wr_bytes_args.n = H->pend_len;
        Sftp.wr_bytes(work);
        H->has_pending = EMBED_FALSE;
        count++;
    }
    embed_bool response_full = EMBED_FALSE;
    while (!response_full)
    {
        protocore_mnt_stat st = {0};
        Fs.io.handle = H->fh;
        Fs.io.stat = &st;
        Fs.io.name_out = SSH_SFTP_CTX(work)->nm;
        Fs.io.name_cap = EMBED_SIZEOF(SSH_SFTP_CTX(work)->nm);
        Fs.readdir(protocore_filesystem_span());
        if (!Fs.ok)
        {
            H->readdir_done = EMBED_TRUE;
            break;
        }
        embed_word el = build_entry(work, &st, SSH_SFTP_CTX(work)->nm,
                                    EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = SSH_SFTP_CTX(work)->nm,
                                               .cap = EMBED_SIZEOF(SSH_SFTP_CTX(work)->nm)));
        SftpV.wr_pos_args.w = &w;
        Sftp.wr_pos(work);
        if (SftpV.n + el > PROTOCORE_SFTP_RESP_CAP - 8) // does not fit this answer: stash it for the next READDIR
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = H->pend, .src = SSH_SFTP_CTX(work)->ent, .bytes = el);
            H->pend_len = (embed_u16)el; // Explicit cast narrows the length, which PROTOCORE_SFTP_ENTRY_MAX bounds
            H->has_pending = EMBED_TRUE;
            response_full = EMBED_TRUE;
        }
        else
        {
            SftpV.wr_bytes_args.w = &w;
            SftpV.wr_bytes_args.b = SSH_SFTP_CTX(work)->ent;
            SftpV.wr_bytes_args.n = el;
            Sftp.wr_bytes(work);
            count++;
        }
    }

    if (count == 0) // nothing to return -> end of directory
    {
        send_status(work, s, id, PROTOCORE_SSH_FX_EOF, "");
        return;
    }
    SftpV.wr_patch_u32_args.w = &w;
    SftpV.wr_patch_u32_args.at = count_at;
    SftpV.wr_patch_u32_args.v = count;
    Sftp.wr_patch_u32(work);
    SftpV.wr_finish_args.w = &w;
    Sftp.wr_finish(work);
    embed_word n = SftpV.n;
    send_resp(work, s, n);
}

// Remember the request path of the open of a handle. Thus FSTAT can answer without a second kind of handle-to-path map.
// The accessor resolves it again. The text is the client's bytes, and not a resolved path. req_path refuses a path that
// has no room for its NUL in H->req.
static void keep_req(SftpHandle *H, const char *req)
{
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = req, .cap = EMBED_SIZEOF(H->req) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = H->req, .src = req, .bytes = n);
    H->req[n] = '\0';
}

// --- one complete non-WRITE request ---------------------------------------------------------------
static int open_in_mode(embed_u8 *work, const char *req, protocore_mnt_mode mode)
{
    Fs.path.root = SSH_SFTP_CTX(work)->root;
    Fs.path.dir = req;
    Fs.path.name = "";
    Fs.io.mode = mode;
    Fs.open(protocore_filesystem_span());
    return Fs.i32;
}

// Opens the file of an SSH_FXP_OPEN by its flags. The result is the handle of the store, or -1 with the code and the
// text of the answer.
//
// draft-ietf-secsh-filexfer-02 sec 6.3: only an open with SSH_FXF_CREAT makes a new file. Only SSH_FXF_TRUNC takes the
// octets of a file that exists. A client that goes on with an upload, or changes a part of a file, does not give it.
static int open_by_flags(embed_u8 *work, const char *req, embed_u32 pflags, embed_u32 *code, const char **reason)
{
    const embed_bool writes = (embed_bool)((pflags & PROTOCORE_SSH_FXF_WRITE) != 0u);
    const embed_bool creates = (embed_bool)((pflags & PROTOCORE_SSH_FXF_CREAT) != 0u);
    protocore_mnt_stat st = {0};
    Fs.path.root = SSH_SFTP_CTX(work)->root;
    Fs.path.dir = req;
    Fs.path.name = "";
    Fs.io.stat = &st;
    Fs.stat(protocore_filesystem_span());
    const embed_bool found = Fs.ok;
    if (!found && !creates)
    {
        *code = PROTOCORE_SSH_FX_NO_SUCH_FILE;
        return -1;
    }
    if (found && creates && (pflags & PROTOCORE_SSH_FXF_EXCL) != 0u)
    {
        *reason = "the file exists";
        return -1;
    }
    if (found && st.is_dir)
    {
        *reason = "is a directory";
        return -1;
    }

    const embed_bool empties = (embed_bool)(writes && (pflags & PROTOCORE_SSH_FXF_TRUNC) != 0u);
    const protocore_mnt_mode mode = !writes                                     ? PROTOCORE_MNT_READ
                                    : (pflags & PROTOCORE_SSH_FXF_APPEND) != 0u ? PROTOCORE_MNT_APPEND
                                                                                : PROTOCORE_MNT_RDWR;
    if (!found || empties)
    {
        // This mode of the store makes the file, or takes its octets.
        const int made = open_in_mode(work, req, PROTOCORE_MNT_WRITE);
        if (made < 0)
        {
            return -1;
        }
        Fs.io.handle = made;
        Fs.close(protocore_filesystem_span());
        if (!Fs.ok)
        {
            return -1;
        }
    }
    return open_in_mode(work, req, mode);
}

static void handle_packet(embed_u8 *work, SftpSession *s, const embed_u8 *buf, embed_word total)
{
    SftpReader r;
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = buf + 4;
    SftpV.rd_init_args.len = total - 4;
    Sftp.rd_init(work);
    SftpV.rd_u8_args.r = &r;
    Sftp.rd_u8(work);
    embed_u8 type = SftpV.value;

    if (type == PROTOCORE_SSH_FXP_INIT)
    {
        // draft-ietf-secsh-filexfer-02 sec 4: the server answers with the lower of its own version and the version of
        // the client. Both ends then obey that version.
        SftpV.rd_u32_args.r = &r;
        Sftp.rd_u32(work);
        if (!r.ok)
        {
            return;
        }
        s->version = SftpV.u32 < PROTOCORE_SFTP_VERSION ? SftpV.u32 : PROTOCORE_SFTP_VERSION;
        SftpV.build_version_args.version = s->version;
        SftpV.build_version_args.out = SSH_SFTP_CTX(work)->out;
        SftpV.build_version_args.cap = PROTOCORE_SFTP_RESP_CAP;
        Sftp.build_version(work);
        send_resp(work, s, SftpV.n);
        return;
    }

    SftpV.rd_u32_args.r = &r;
    Sftp.rd_u32(work);
    embed_u32 id = SftpV.u32;
    if (!r.ok)
    {
        return;
    }

    switch (type)
    {
    case PROTOCORE_SSH_FXP_OPEN: {
        const embed_u8 *p = EMBED_NULL;
        embed_u32 pl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &p;
        SftpV.rd_string_args.out_len = &pl;
        Sftp.rd_string(work);
        if (!SftpV.ok)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_BAD_MESSAGE, "");
            return;
        }
        SftpV.rd_u32_args.r = &r;
        Sftp.rd_u32(work);
        embed_u32 pflags = SftpV.u32;
        SftpAttrs a = {0};
        SftpV.rd_attrs_args.r = &r;
        SftpV.rd_attrs_args.a = &a;
        Sftp.rd_attrs(work);
        (void)SftpV.ok; // read to advance the reader past the attrs; the open flags decide the mode
        const char *req = req_path(work, 0, p, pl);
        if (req == EMBED_NULL)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_PERMISSION_DENIED, "bad path");
            return;
        }
        int hi = alloc_handle(s);
        if (hi < 0)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_FAILURE, "too many open handles");
            return;
        }
        embed_u32 code = PROTOCORE_SSH_FX_FAILURE;
        const char *reason = "open failed";
        const int fh = open_by_flags(work, req, pflags, &code, &reason);
        if (fh < 0)
        {
            send_status(work, s, id, code, reason);
            return;
        }
        s->open_mask |= (1u << hi);
        s->handles[hi].is_dir = EMBED_FALSE;
        s->handles[hi].fh = fh;
        s->handles[hi].readdir_done = EMBED_FALSE;
        s->handles[hi].has_pending = EMBED_FALSE;
        keep_req(&s->handles[hi], req);
        send_handle(work, s, id, hi);
        return;
    }
    case PROTOCORE_SSH_FXP_CLOSE: {
        const embed_u8 *h = EMBED_NULL;
        embed_u32 hl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &h;
        SftpV.rd_string_args.out_len = &hl;
        Sftp.rd_string(work);
        if (!SftpV.ok)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_BAD_MESSAGE, "");
            return;
        }
        int hi = handle_index(s, h, hl);
        if (hi < 0)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_FAILURE, "bad handle");
            return;
        }
        // The client reads the end of its upload from this status.
        const embed_bool stored = free_handle(s, hi);
        send_status(work, s, id, stored ? PROTOCORE_SSH_FX_OK : PROTOCORE_SSH_FX_FAILURE,
                    stored ? "" : "the store did not take the file");
        return;
    }
    case PROTOCORE_SSH_FXP_READ: {
        const embed_u8 *h = EMBED_NULL;
        embed_u32 hl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &h;
        SftpV.rd_string_args.out_len = &hl;
        Sftp.rd_string(work);
        if (!SftpV.ok)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_BAD_MESSAGE, "");
            return;
        }
        SftpV.rd_u64_args.r = &r;
        Sftp.rd_u64(work);
        embed_u64 off = SftpV.u64;
        SftpV.rd_u32_args.r = &r;
        Sftp.rd_u32(work);
        embed_u32 rlen = SftpV.u32;
        int hi = handle_index(s, h, hl);
        if (!r.ok || hi < 0 || s->handles[hi].is_dir)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_FAILURE, "bad handle");
            return;
        }
        Fs.io.handle = s->handles[hi].fh;
        Fs.io.off = off;
        Fs.seek(protocore_filesystem_span());
        if (!Fs.ok)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_FAILURE, "seek");
            return;
        }
        embed_u32 want = rlen < PROTOCORE_SFTP_MAX_READ ? rlen : PROTOCORE_SFTP_MAX_READ;
        Fs.io.handle = s->handles[hi].fh;
        Fs.io.buf = SSH_SFTP_CTX(work)->rbuf;
        Fs.io.n = want;
        Fs.read(protocore_filesystem_span());
        int got = Fs.i32;
        if (got <= 0)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_EOF, "");
            return;
        }
        SftpV.build_data_args.id = id;
        SftpV.build_data_args.data = SSH_SFTP_CTX(work)->rbuf;
        SftpV.build_data_args.dlen = (embed_u32)got;
        SftpV.build_data_args.out = SSH_SFTP_CTX(work)->out;
        SftpV.build_data_args.cap = PROTOCORE_SFTP_RESP_CAP;
        Sftp.build_data(work);
        send_resp(work, s, SftpV.n);
        return;
    }
    case PROTOCORE_SSH_FXP_OPENDIR: {
        const embed_u8 *p = EMBED_NULL;
        embed_u32 pl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &p;
        SftpV.rd_string_args.out_len = &pl;
        Sftp.rd_string(work);
        const char *req = r.ok ? req_path(work, 0, p, pl) : EMBED_NULL;
        if (req == EMBED_NULL)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_PERMISSION_DENIED, "bad path");
            return;
        }
        int hi = alloc_handle(s);
        if (hi < 0)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_FAILURE, "too many open handles");
            return;
        }
        Fs.path.root = SSH_SFTP_CTX(work)->root;
        Fs.path.dir = req;
        Fs.path.name = "";
        Fs.opendir(protocore_filesystem_span());
        int fh = Fs.i32;
        if (fh < 0)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_NO_SUCH_FILE, "not a directory");
            return;
        }
        s->open_mask |= (1u << hi);
        s->handles[hi].is_dir = EMBED_TRUE;
        s->handles[hi].fh = fh;
        s->handles[hi].readdir_done = EMBED_FALSE;
        s->handles[hi].has_pending = EMBED_FALSE;
        keep_req(&s->handles[hi], req);
        send_handle(work, s, id, hi);
        return;
    }
    case PROTOCORE_SSH_FXP_READDIR: {
        const embed_u8 *h = EMBED_NULL;
        embed_u32 hl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &h;
        SftpV.rd_string_args.out_len = &hl;
        Sftp.rd_string(work);
        if (!SftpV.ok)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_BAD_MESSAGE, "");
            return;
        }
        int hi = handle_index(s, h, hl);
        if (hi < 0 || !s->handles[hi].is_dir)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_FAILURE, "bad handle");
            return;
        }
        do_readdir(work, s, id, &s->handles[hi]);
        return;
    }
    case PROTOCORE_SSH_FXP_STAT:
    case PROTOCORE_SSH_FXP_LSTAT: {
        const embed_u8 *p = EMBED_NULL;
        embed_u32 pl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &p;
        SftpV.rd_string_args.out_len = &pl;
        Sftp.rd_string(work);
        const char *req = r.ok ? req_path(work, 0, p, pl) : EMBED_NULL;
        if (req == EMBED_NULL)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_PERMISSION_DENIED, "bad path");
            return;
        }
        protocore_mnt_stat st = {0};
        Fs.path.root = SSH_SFTP_CTX(work)->root;
        Fs.path.dir = req;
        Fs.path.name = "";
        Fs.io.stat = &st;
        Fs.stat(protocore_filesystem_span());
        if (!Fs.ok)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_NO_SUCH_FILE, "");
            return;
        }
        SftpAttrs a = {0};
        attrs_from_stat(&st, &a);
        SftpV.build_attrs_args.id = id;
        SftpV.build_attrs_args.a = &a;
        SftpV.build_attrs_args.out = SSH_SFTP_CTX(work)->out;
        SftpV.build_attrs_args.cap = PROTOCORE_SFTP_RESP_CAP;
        Sftp.build_attrs(work);
        send_resp(work, s, SftpV.n);
        return;
    }
    case PROTOCORE_SSH_FXP_FSTAT: {
        const embed_u8 *h = EMBED_NULL;
        embed_u32 hl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &h;
        SftpV.rd_string_args.out_len = &hl;
        Sftp.rd_string(work);
        if (!SftpV.ok)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_BAD_MESSAGE, "");
            return;
        }
        int hi = handle_index(s, h, hl);
        protocore_mnt_stat st = {0};
        embed_bool stat_ok = EMBED_FALSE;
        if (hi >= 0)
        {
            Fs.path.root = SSH_SFTP_CTX(work)->root;
            Fs.path.dir = s->handles[hi].req;
            Fs.path.name = "";
            Fs.io.stat = &st;
            Fs.stat(protocore_filesystem_span());
            stat_ok = Fs.ok;
        }
        if (!stat_ok)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_FAILURE, "bad handle");
            return;
        }
        SftpAttrs a = {0};
        attrs_from_stat(&st, &a);
        SftpV.build_attrs_args.id = id;
        SftpV.build_attrs_args.a = &a;
        SftpV.build_attrs_args.out = SSH_SFTP_CTX(work)->out;
        SftpV.build_attrs_args.cap = PROTOCORE_SFTP_RESP_CAP;
        Sftp.build_attrs(work);
        send_resp(work, s, SftpV.n);
        return;
    }
    case PROTOCORE_SSH_FXP_REMOVE: {
        const embed_u8 *p = EMBED_NULL;
        embed_u32 pl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &p;
        SftpV.rd_string_args.out_len = &pl;
        Sftp.rd_string(work);
        const char *req = r.ok ? req_path(work, 0, p, pl) : EMBED_NULL;
        if (req == EMBED_NULL)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_PERMISSION_DENIED, "bad path");
            return;
        }
        Fs.path.root = SSH_SFTP_CTX(work)->root;
        Fs.path.dir = req;
        Fs.path.name = "";
        Fs.remove(protocore_filesystem_span());
        send_status(work, s, id, Fs.ok ? PROTOCORE_SSH_FX_OK : PROTOCORE_SSH_FX_FAILURE, "");
        return;
    }
    case PROTOCORE_SSH_FXP_MKDIR: {
        const embed_u8 *p = EMBED_NULL;
        embed_u32 pl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &p;
        SftpV.rd_string_args.out_len = &pl;
        Sftp.rd_string(work);
        const char *req = r.ok ? req_path(work, 0, p, pl) : EMBED_NULL;
        if (req == EMBED_NULL)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_PERMISSION_DENIED, "bad path");
            return;
        }
        Fs.path.root = SSH_SFTP_CTX(work)->root;
        Fs.path.dir = req;
        Fs.path.name = "";
        Fs.mkdir(protocore_filesystem_span());
        send_status(work, s, id, Fs.ok ? PROTOCORE_SSH_FX_OK : PROTOCORE_SSH_FX_FAILURE, "");
        return;
    }
    case PROTOCORE_SSH_FXP_RMDIR: {
        const embed_u8 *p = EMBED_NULL;
        embed_u32 pl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &p;
        SftpV.rd_string_args.out_len = &pl;
        Sftp.rd_string(work);
        const char *req = r.ok ? req_path(work, 0, p, pl) : EMBED_NULL;
        if (req == EMBED_NULL)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_PERMISSION_DENIED, "bad path");
            return;
        }
        Fs.path.root = SSH_SFTP_CTX(work)->root;
        Fs.path.dir = req;
        Fs.path.name = "";
        Fs.rmdir(protocore_filesystem_span());
        send_status(work, s, id, Fs.ok ? PROTOCORE_SSH_FX_OK : PROTOCORE_SSH_FX_FAILURE, "");
        return;
    }
    case PROTOCORE_SSH_FXP_RENAME: {
        // draft-ietf-secsh-filexfer-02 sec 10.2: version 2 added this request.
        if (s->version < 2u)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_OP_UNSUPPORTED, "unsupported");
            return;
        }
        const embed_u8 *op = EMBED_NULL;
        embed_u32 ol = 0;
        const embed_u8 *np = EMBED_NULL;
        embed_u32 nl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &op;
        SftpV.rd_string_args.out_len = &ol;
        Sftp.rd_string(work);
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &np;
        SftpV.rd_string_args.out_len = &nl;
        Sftp.rd_string(work);
        const char *from = r.ok ? req_path(work, 0, op, ol) : EMBED_NULL;
        const char *to = (from != EMBED_NULL) ? req_path(work, 1, np, nl) : EMBED_NULL;
        if (to == EMBED_NULL)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_PERMISSION_DENIED, "bad path");
            return;
        }
        Fs.path.root = SSH_SFTP_CTX(work)->root;
        Fs.path.dir = from;
        Fs.path.name = "";
        Fs.dest.dir = to;
        Fs.dest.name = "";
        Fs.rename(protocore_filesystem_span());
        send_status(work, s, id, Fs.ok ? PROTOCORE_SSH_FX_OK : PROTOCORE_SSH_FX_FAILURE, "");
        return;
    }
    case PROTOCORE_SSH_FXP_REALPATH: {
        const embed_u8 *p = EMBED_NULL;
        embed_u32 pl = 0;
        SftpV.rd_string_args.r = &r;
        SftpV.rd_string_args.out = &p;
        SftpV.rd_string_args.out_len = &pl;
        Sftp.rd_string(work);
        if (!r.ok)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_BAD_MESSAGE, "");
            return;
        }
        const char *req = req_path(work, 0, p, pl);
        if (req == EMBED_NULL)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_FAILURE, "path too long");
            return;
        }
        // REALPATH answers in the client's namespace. Thus it canonicalizes against "/" and not the
        // mount root. This is the accessor's own canonicalizer, called with the root the answer is in.
        // The entry has one octet more than the longest request path. Thus only a traversal fails here.
        int rc =
            protocore_fs_resolve("/", req, "", SSH_SFTP_CTX(work)->req[1], EMBED_SIZEOF(SSH_SFTP_CTX(work)->req[1]));
        if (rc != 0)
        {
            send_status(work, s, id, PROTOCORE_SSH_FX_PERMISSION_DENIED, "traversal");
            return;
        }
        SftpAttrs a = {0};
        a.flags = PROTOCORE_SSH_FILEXFER_ATTR_PERMS;
        a.permissions = PROTOCORE_SFTP_S_IFDIR | 0755;
        a.size = 0;
        a.atime = 0;
        a.mtime = 0;
        SftpV.format_longname_args.is_dir = EMBED_TRUE;
        SftpV.format_longname_args.perms = a.permissions;
        SftpV.format_longname_args.size = 0;
        SftpV.format_longname_args.mtime = 0;
        SftpV.format_longname_args.name = SSH_SFTP_CTX(work)->req[1];
        SftpV.format_longname_args.out = SSH_SFTP_CTX(work)->ln;
        SftpV.format_longname_args.cap = EMBED_SIZEOF(SSH_SFTP_CTX(work)->ln);
        Sftp.format_longname(work);
        SftpV.build_name1_args.id = id;
        SftpV.build_name1_args.name = SSH_SFTP_CTX(work)->req[1];
        SftpV.build_name1_args.longname = SSH_SFTP_CTX(work)->ln;
        SftpV.build_name1_args.a = &a;
        SftpV.build_name1_args.out = SSH_SFTP_CTX(work)->out;
        SftpV.build_name1_args.cap = PROTOCORE_SFTP_RESP_CAP;
        Sftp.build_name1(work);
        send_resp(work, s, SftpV.n);
        return;
    }
    case PROTOCORE_SSH_FXP_SETSTAT:
    case PROTOCORE_SSH_FXP_FSETSTAT:
        // This server does not implement chmod/chown/truncate-via-setstat. Accept it (OK). Thus `put` does not fail on
        // the last FSETSTAT, which sets mode/mtime. The server does not apply those values.
        send_status(work, s, id, PROTOCORE_SSH_FX_OK, "");
        return;
    default:
        send_status(work, s, id, PROTOCORE_SSH_FX_OP_UNSUPPORTED, "unsupported");
        return;
    }
}

// --- framing loop ---------------------------------------------------------------------------------
// Consume complete packets from the accumulator. A WRITE switches to streaming mode. @return false to tear the
// channel down (malformed / oversized non-WRITE packet).
static embed_bool process_acc(embed_u8 *work, SftpSession *s)
{
    for (;;)
    {
        if (s->acc_len < 5)
        {
            return EMBED_TRUE; // need the length prefix + the type byte
        }
        embed_u32 plen = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = s->acc, .width = MMGR_ENDIAN_32);
        if (plen == 0)
        {
            return EMBED_FALSE; // malformed
        }
        embed_u8 type = s->acc[4];

        if (type == PROTOCORE_SSH_FXP_WRITE)
        {
            SftpReader r;
            SftpV.rd_init_args.r = &r;
            SftpV.rd_init_args.payload = s->acc + 4;
            SftpV.rd_init_args.len = s->acc_len - 4;
            Sftp.rd_init(work);
            SftpV.rd_u8_args.r = &r;
            Sftp.rd_u8(work); // type
            SftpV.rd_u32_args.r = &r;
            Sftp.rd_u32(work);
            embed_u32 id = SftpV.u32;
            const embed_u8 *h = EMBED_NULL;
            embed_u32 hl = 0;
            SftpV.rd_string_args.r = &r;
            SftpV.rd_string_args.out = &h;
            SftpV.rd_string_args.out_len = &hl;
            Sftp.rd_string(work);
            if (!SftpV.ok)
            {
                return EMBED_TRUE; // the handle has not fully arrived - wait
            }
            SftpV.rd_u64_args.r = &r;
            Sftp.rd_u64(work);
            embed_u64 off = SftpV.u64;
            SftpV.rd_u32_args.r = &r;
            Sftp.rd_u32(work);
            embed_u32 datalen = SftpV.u32;
            if (!r.ok)
            {
                return EMBED_TRUE; // the WRITE header has not fully arrived - wait
            }
            // draft-ietf-secsh-filexfer-02 sec 6.4: the data is the last field, and it ends with the packet. If not,
            // the server takes the next request as data, or takes data as a request.
            if (r.off > plen || datalen != plen - r.off)
            {
                return EMBED_FALSE; // malformed
            }

            int hi = handle_index(s, h, hl);
            s->wr_id = id;
            s->wr_remaining = datalen;
            s->wr_off = off;
            s->wr_handle = hi;
            s->wr_err = (hi < 0 || s->handles[hi].is_dir);
            if (!s->wr_err)
            {
                Fs.io.handle = s->handles[hi].fh;
                Fs.io.off = off;
                Fs.seek(protocore_filesystem_span());
                s->wr_err = !Fs.ok; // a store that cannot reach the offset must not write at another one
            }
            s->writing = EMBED_TRUE;

            embed_word hdr = 4 + r.off; // header bytes of this packet (before the data payload)
            embed_word have = s->acc_len - hdr;
            embed_word chunk = have < datalen ? have : datalen;
            write_stream_bytes(s, s->acc + hdr, chunk);
            embed_word consumed = hdr + chunk;
            EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->acc, .src = s->acc + consumed,
                       .bytes = s->acc_len - consumed);
            s->acc_len -= (embed_u16)consumed;
            if (s->wr_remaining == 0)
            {
                finish_write(work, s); // all data was already in the accumulator
            }
            if (s->writing)
            {
                return EMBED_TRUE; // still streaming - the rest arrives as raw channel data
            }
            continue; // write finished within the accumulator; process the next packet
        }

        // The peer gives the length. A sum with it can wrap where embed_word has 32 bits, and the difference cannot.
        if (plen > EMBED_SIZEOF(s->acc) - 4u)
        {
            return EMBED_FALSE; // a non-WRITE packet larger than the buffer -> drop the channel
        }
        // Explicit cast widens the length, which the buffer bounds
        const embed_word total = (embed_word)plen + 4u;
        if (s->acc_len < total)
        {
            return EMBED_TRUE; // wait for the rest
        }
        handle_packet(work, s, s->acc, total);
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->acc, .src = s->acc + total, .bytes = s->acc_len - total);
        s->acc_len -= (embed_u16)total;
    }
}

// --- channel callbacks ----------------------------------------------------------------------------
// The SSH connection of this index closes. Thus the session closes each handle that it holds open.
static void protocore_sftp_on_close(embed_u8 slot)
{
    if (slot >= MAX_SSH_CONNS)
    {
        return;
    }
    free_all_handles(&sftp_sess[slot]);
    sftp_sess[slot].active = EMBED_FALSE;
}

static void protocore_sftp_on_open(embed_u8 slot, embed_u32 channel)
{
    if (slot >= MAX_SSH_CONNS)
    {
        return;
    }
    SftpSession *s = &sftp_sess[slot];
    free_all_handles(s); // clean any handles that stay from a prior session on this connection
    s->active = EMBED_TRUE;
    s->slot = slot;
    s->channel = channel;
    s->version = PROTOCORE_SFTP_VERSION; // the version of this server, until the INIT of the client
    s->acc_len = 0;
    s->writing = EMBED_FALSE;
    s->wr_remaining = 0;
    s->wr_handle = -1;
    // The SFTP VERSION reply goes out when the client's INIT packet arrives.
}

// The fields of a WRITE request to the length of its handle: the packet length, the type, the id and that length. The
// fields after the handle are the offset and the length of the data (draft-ietf-secsh-filexfer-02 sec 6.4).
#define SFTP_WRITE_HEAD 13u
#define SFTP_WRITE_TAIL 12u

// The bytes that the accumulator needs for its next step. A step ends at the type of a request, at the fields of a
// WRITE, or at the end of the request. Thus it never has bytes of a second request, and one step gives one answer or
// none.
static embed_word acc_wants(const SftpSession *s)
{
    embed_word end = 5u;
    if (s->acc_len >= end)
    {
        // Explicit cast widens the length, which process_acc holds within the buffer for each request but a WRITE
        end = (embed_word)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = s->acc, .width = MMGR_ENDIAN_32) + 4u;
        if (s->acc[4] == PROTOCORE_SSH_FXP_WRITE)
        {
            end = SFTP_WRITE_HEAD;
        }
        if (s->acc[4] == PROTOCORE_SSH_FXP_WRITE && s->acc_len >= SFTP_WRITE_HEAD)
        {
            const embed_word handle =
                (embed_word)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = s->acc + 9, .width = MMGR_ENDIAN_32);
            end = handle < EMBED_SIZEOF(s->acc) ? SFTP_WRITE_HEAD + handle + SFTP_WRITE_TAIL : EMBED_SIZEOF(s->acc);
        }
    }
    return end - s->acc_len;
}

// The server answers a request in the pass that takes it. Thus it takes no byte while the wire has no room for an
// answer. SshConnectionV.chan.taken then gives the count that it took, and the rest comes again.
static void protocore_sftp_on_data(embed_u8 slot, embed_u32 channel, const embed_u8 *data, embed_word len)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_ssh_sftp_span();

    if (slot >= MAX_SSH_CONNS)
    {
        return;
    }
    SftpSession *s = &sftp_sess[slot];
    if (!s->active || s->channel != channel)
    {
        return;
    }
    const embed_word all = len;
    while (len > 0)
    {
        SshNetworkV.ssh_slot = slot;
        SshNetwork.wire_busy(protocore_ssh_network_span());
        if (SshNetworkV.ok)
        {
            // Explicit cast narrows the count, which one message bounds
            SshConnectionV.chan.taken = (embed_u32)(all - len);
            return;
        }
        if (s->writing)
        {
            embed_word take = len < s->wr_remaining ? len : s->wr_remaining;
            write_stream_bytes(s, data, take);
            data += take;
            len -= take;
            if (s->wr_remaining == 0)
            {
                finish_write(work, s);
            }
            continue;
        }
        embed_word space = EMBED_SIZEOF(s->acc) - s->acc_len;
        if (space == 0)
        {
            SshConnectionV.chan.slot = slot;
            SshConnectionV.chan.channel = s->channel; // a non-WRITE packet too big to buffer
            SshConnection.channel_send_close(protocore_ssh_connection_span());
            s->active = EMBED_FALSE;
            return;
        }
        const embed_word want = acc_wants(s);
        embed_word take = want < space ? want : space;
        take = len < take ? len : take;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->acc + s->acc_len, .src = data, .bytes = take);
        s->acc_len += (embed_u16)take;
        data += take;
        len -= take;
        if (!process_acc(work, s))
        {
            SshConnectionV.chan.slot = slot;
            SshConnectionV.chan.channel = s->channel;
            SshConnection.channel_send_close(protocore_ssh_connection_span());
            s->active = EMBED_FALSE;
            return;
        }
    }
}

// --- public API -----------------------------------------------------------------------------------
void protocore_ssh_sftp_begin(embed_u8 *work)
{
    // Bind the root that this server answers from. The accessor maps the name. Two servers that name the same root
    // share it, and cost one entry. Two servers that name different roots go over different storage, and neither can
    // tell.
    Fs.mount = "mnt/sftp";
    Fs.begin(protocore_filesystem_span());
    SSH_SFTP_CTX(work)->root = Fs.i32;

    for (int i = 0; i < MAX_SSH_CONNS; i++)
    {
        sftp_sess[i].active = EMBED_FALSE;
        // Close whatever a previous run left open, then the table is empty. BSS starts the mask at
        // zero. Thus a first call closes nothing - it never mistakes handle 0 for an open file.
        free_all_handles(&sftp_sess[i]);
    }
    if (!SSH_SFTP_CTX(work)->registered)
    {
        SshConnectionV.sftp_open_cb = protocore_sftp_on_open;
        SshConnection.set_sftp_open_cb(protocore_ssh_connection_span());
        SshConnectionV.sftp_data_cb = protocore_sftp_on_data;
        SshConnection.set_sftp_data_cb(protocore_ssh_connection_span());
        SshConnectionV.sftp_close_cb = protocore_sftp_on_close;
        SshConnection.set_sftp_close_cb(protocore_ssh_connection_span());
        SSH_SFTP_CTX(work)->registered = EMBED_TRUE;
    }
}

#endif // PROTOCORE_ENABLE_SSH_SFTP
