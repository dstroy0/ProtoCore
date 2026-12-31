// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sftp.c
 * @brief SFTP protocol v3 wire codec - implementation. See sftp.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SSH_SFTP

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/sftp/sftp/sftp.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

#include "shared/time_compat/time_compat.h" // TimeCompat.gmtime: the UTC fields of a file date

EMBED_BEGIN_DECLS

// --- reader (big-endian, bounds-checked) ---------------------------------------------------------

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_sftp_rd_string(const embed_u8 *work);
void protocore_sftp_rd_u32(const embed_u8 *work);
void protocore_sftp_rd_u64(const embed_u8 *work);
void protocore_sftp_wr_attrs(const embed_u8 *work);
void protocore_sftp_wr_bytes(const embed_u8 *work);
void protocore_sftp_wr_finish(const embed_u8 *work);
void protocore_sftp_wr_init(const embed_u8 *work);
void protocore_sftp_wr_string(const embed_u8 *work);
void protocore_sftp_wr_u32(const embed_u8 *work);
void protocore_sftp_wr_u64(const embed_u8 *work);
void protocore_sftp_wr_u8(const embed_u8 *work);

void protocore_sftp_rd_init(const embed_u8 *work)
{
    (void)work;
    SftpReader *r = SftpV.rd_init_args.r;
    const embed_u8 *payload = SftpV.rd_init_args.payload;
    embed_word len = SftpV.rd_init_args.len;

    r->p = payload;
    r->len = len;
    r->off = 0;
    r->ok = EMBED_TRUE;
}

void protocore_sftp_rd_u8(const embed_u8 *work)
{
    (void)work;
    SftpReader *r = SftpV.rd_u8_args.r;

    if (!r->ok || r->off + 1 > r->len)
    {
        r->ok = EMBED_FALSE;
        SftpV.value = 0;
        return;
    }
    SftpV.value = r->p[r->off++];
}

void protocore_sftp_rd_u32(const embed_u8 *work)
{
    (void)work;
    SftpReader *r = SftpV.rd_u32_args.r;

    if (!r->ok || r->off + 4 > r->len)
    {
        r->ok = EMBED_FALSE;
        SftpV.u32 = 0;
        return;
    }
    embed_u32 v = ((embed_u32)r->p[r->off] << 24) | ((embed_u32)r->p[r->off + 1] << 16) |
                  ((embed_u32)r->p[r->off + 2] << 8) | (embed_u32)r->p[r->off + 3];
    r->off += 4;
    SftpV.u32 = v;
}

void protocore_sftp_rd_u64(const embed_u8 *work)
{
    (void)work;
    SftpReader *r = SftpV.rd_u64_args.r;

    if (!r->ok || r->off + 8 > r->len)
    {
        r->ok = EMBED_FALSE;
        SftpV.u64 = 0;
        return;
    }
    embed_u64 v = 0;
    for (embed_word i = 0u; i < 8u; i++)
    {
        v = (v << 8) | r->p[r->off + i];
    }
    r->off += 8;
    SftpV.u64 = v;
}

void protocore_sftp_rd_string(const embed_u8 *work)
{
    SftpReader *r = SftpV.rd_string_args.r;
    const embed_u8 **out = SftpV.rd_string_args.out;
    embed_u32 *out_len = SftpV.rd_string_args.out_len;

    SftpV.rd_u32_args.r = r;
    protocore_sftp_rd_u32(work);
    embed_u32 n = SftpV.u32;
    // The peer gives the length. A sum with it can wrap where embed_word has 32 bits, and the difference cannot.
    if (!r->ok || n > r->len - r->off)
    {
        r->ok = EMBED_FALSE;
        SftpV.ok = EMBED_FALSE;
        return;
    }
    if (out)
    {
        *out = r->p + r->off;
    }
    if (out_len)
    {
        *out_len = n;
    }
    r->off += n;
    SftpV.ok = EMBED_TRUE;
}

void protocore_sftp_rd_attrs(const embed_u8 *work)
{
    SftpReader *r = SftpV.rd_attrs_args.r;
    SftpAttrs *a = SftpV.rd_attrs_args.a;

    SftpV.rd_u32_args.r = r;
    protocore_sftp_rd_u32(work);
    a->flags = SftpV.u32;
    a->size = 0;
    a->permissions = 0;
    a->atime = 0;
    a->mtime = 0;
    if (a->flags & PROTOCORE_SSH_FILEXFER_ATTR_SIZE)
    {
        SftpV.rd_u64_args.r = r;
        protocore_sftp_rd_u64(work);
        a->size = SftpV.u64;
    }
    if (a->flags & PROTOCORE_SSH_FILEXFER_ATTR_UIDGID)
    {
        SftpV.rd_u32_args.r = r;
        protocore_sftp_rd_u32(work); // uid (ignored)
        SftpV.rd_u32_args.r = r;
        protocore_sftp_rd_u32(work); // gid (ignored)
    }
    if (a->flags & PROTOCORE_SSH_FILEXFER_ATTR_PERMS)
    {
        SftpV.rd_u32_args.r = r;
        protocore_sftp_rd_u32(work);
        a->permissions = SftpV.u32;
    }
    if (a->flags & PROTOCORE_SSH_FILEXFER_ATTR_ACMODTIME)
    {
        SftpV.rd_u32_args.r = r;
        protocore_sftp_rd_u32(work);
        a->atime = SftpV.u32;
        SftpV.rd_u32_args.r = r;
        protocore_sftp_rd_u32(work);
        a->mtime = SftpV.u32;
    }
    if (a->flags & PROTOCORE_SSH_FILEXFER_ATTR_EXTENDED)
    {
        SftpV.rd_u32_args.r = r;
        protocore_sftp_rd_u32(work);
        embed_u32 ec = SftpV.u32;
        for (embed_u32 i = 0; i < ec && r->ok; i++)
        {
            SftpV.rd_string_args.r = r;
            SftpV.rd_string_args.out = EMBED_NULL;
            SftpV.rd_string_args.out_len = EMBED_NULL;
            protocore_sftp_rd_string(work); // extended type
            SftpV.rd_string_args.r = r;
            SftpV.rd_string_args.out = EMBED_NULL;
            SftpV.rd_string_args.out_len = EMBED_NULL;
            protocore_sftp_rd_string(work); // extended data
        }
    }
    SftpV.ok = r->ok;
}

// --- writer --------------------------------------------------------------------------------------

void protocore_sftp_wr_init(const embed_u8 *work)
{
    (void)work;
    SftpWriter *w = SftpV.wr_init_args.w;
    embed_u8 *out = SftpV.wr_init_args.out;
    embed_word cap = SftpV.wr_init_args.cap;

    w->p = out;
    w->cap = cap;
    w->off = 4; // reserve the length prefix
    w->ovf = (cap < 4);
}

void protocore_sftp_wr_u8(const embed_u8 *work)
{
    (void)work;
    SftpWriter *w = SftpV.wr_u8_args.w;
    embed_u8 v = SftpV.wr_u8_args.v;

    if (w->ovf || w->off + 1 > w->cap)
    {
        w->ovf = EMBED_TRUE;
        return;
    }
    w->p[w->off++] = v;
}

void protocore_sftp_wr_u32(const embed_u8 *work)
{
    (void)work;
    SftpWriter *w = SftpV.wr_u32_args.w;
    embed_u32 v = SftpV.wr_u32_args.v;

    if (w->ovf || w->off + 4 > w->cap)
    {
        w->ovf = EMBED_TRUE;
        return;
    }
    w->p[w->off++] = (embed_u8)(v >> 24);
    w->p[w->off++] = (embed_u8)(v >> 16);
    w->p[w->off++] = (embed_u8)(v >> 8);
    w->p[w->off++] = (embed_u8)v;
}

void protocore_sftp_wr_u64(const embed_u8 *work)
{
    (void)work;
    SftpWriter *w = SftpV.wr_u64_args.w;
    embed_u64 v = SftpV.wr_u64_args.v;

    if (w->ovf || w->off + 8 > w->cap)
    {
        w->ovf = EMBED_TRUE;
        return;
    }
    for (int i = 7; i >= 0; i--)
    {
        w->p[w->off++] = (embed_u8)(v >> (8 * i));
    }
}

void protocore_sftp_wr_bytes(const embed_u8 *work)
{
    (void)work;
    SftpWriter *w = SftpV.wr_bytes_args.w;
    const void *b = SftpV.wr_bytes_args.b;
    embed_word n = SftpV.wr_bytes_args.n;

    if (w->ovf || w->off + n > w->cap)
    {
        w->ovf = EMBED_TRUE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->p + w->off, .src = b, .bytes = n);
    w->off += n;
}

void protocore_sftp_wr_string(const embed_u8 *work)
{
    SftpWriter *w = SftpV.wr_string_args.w;
    const void *s = SftpV.wr_string_args.s;
    embed_u32 n = SftpV.wr_string_args.n;

    SftpV.wr_u32_args.w = w;
    SftpV.wr_u32_args.v = n;
    protocore_sftp_wr_u32(work);
    SftpV.wr_bytes_args.w = w;
    SftpV.wr_bytes_args.b = s;
    SftpV.wr_bytes_args.n = n;
    protocore_sftp_wr_bytes(work);
    // The writer belongs to the caller. The operands thus keep no pointer to it after this call.
    SftpV.wr_u32_args.w = EMBED_NULL;
    SftpV.wr_bytes_args.w = EMBED_NULL;
    SftpV.wr_bytes_args.b = EMBED_NULL;
}

void protocore_sftp_wr_attrs(const embed_u8 *work)
{
    SftpWriter *w = SftpV.wr_attrs_args.w;
    const SftpAttrs *a = SftpV.wr_attrs_args.a;

    SftpV.wr_u32_args.w = w;
    SftpV.wr_u32_args.v = a->flags;
    protocore_sftp_wr_u32(work);
    if (a->flags & PROTOCORE_SSH_FILEXFER_ATTR_SIZE)
    {
        SftpV.wr_u64_args.w = w;
        SftpV.wr_u64_args.v = a->size;
        protocore_sftp_wr_u64(work);
    }
    if (a->flags & PROTOCORE_SSH_FILEXFER_ATTR_UIDGID)
    {
        SftpV.wr_u32_args.w = w;
        SftpV.wr_u32_args.v = 0;
        protocore_sftp_wr_u32(work);
        SftpV.wr_u32_args.w = w;
        SftpV.wr_u32_args.v = 0;
        protocore_sftp_wr_u32(work);
    }
    if (a->flags & PROTOCORE_SSH_FILEXFER_ATTR_PERMS)
    {
        SftpV.wr_u32_args.w = w;
        SftpV.wr_u32_args.v = a->permissions;
        protocore_sftp_wr_u32(work);
    }
    if (a->flags & PROTOCORE_SSH_FILEXFER_ATTR_ACMODTIME)
    {
        SftpV.wr_u32_args.w = w;
        SftpV.wr_u32_args.v = a->atime;
        protocore_sftp_wr_u32(work);
        SftpV.wr_u32_args.w = w;
        SftpV.wr_u32_args.v = a->mtime;
        protocore_sftp_wr_u32(work);
    }
    // The writer belongs to the caller. The operands thus keep no pointer to it after this call.
    SftpV.wr_u32_args.w = EMBED_NULL;
    SftpV.wr_u64_args.w = EMBED_NULL;
}

void protocore_sftp_wr_finish(const embed_u8 *work)
{
    (void)work;
    SftpWriter *w = SftpV.wr_finish_args.w;

    if (w->ovf)
    {
        SftpV.n = 0;
        return;
    }
    embed_u32 plen = (embed_u32)(w->off - 4);
    w->p[0] = (embed_u8)(plen >> 24);
    w->p[1] = (embed_u8)(plen >> 16);
    w->p[2] = (embed_u8)(plen >> 8);
    w->p[3] = (embed_u8)plen;
    SftpV.n = w->off;
}

void protocore_sftp_wr_pos(const embed_u8 *work)
{
    (void)work;
    const SftpWriter *w = SftpV.wr_pos_args.w;

    SftpV.n = w->off;
}

void protocore_sftp_wr_patch_u32(const embed_u8 *work)
{
    (void)work;
    SftpWriter *w = SftpV.wr_patch_u32_args.w;
    embed_word at = SftpV.wr_patch_u32_args.at;
    embed_u32 v = SftpV.wr_patch_u32_args.v;

    if (at + 4 > w->cap)
    {
        return;
    }
    w->p[at] = (embed_u8)(v >> 24);
    w->p[at + 1] = (embed_u8)(v >> 16);
    w->p[at + 2] = (embed_u8)(v >> 8);
    w->p[at + 3] = (embed_u8)v;
}

// --- framing -------------------------------------------------------------------------------------

void protocore_sftp_frame_len(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *buf = SftpV.frame_len_args.buf;
    embed_word have = SftpV.frame_len_args.have;
    embed_word max = SftpV.frame_len_args.max;

    if (have < 4)
    {
        SftpV.n = 0; // need at least the length prefix
        return;
    }
    embed_u32 plen =
        ((embed_u32)buf[0] << 24) | ((embed_u32)buf[1] << 16) | ((embed_u32)buf[2] << 8) | (embed_u32)buf[3];
    // The peer gives the length. A sum with it can wrap where embed_word has 32 bits, and the difference cannot.
    if (plen == 0 || max < 4u || plen > max - 4u)
    {
        SftpV.n = (embed_word)-1; // malformed (0-length) or larger than the caller can hold -> drop
        return;
    }
    // Explicit cast widens the length, which max bounds
    SftpV.n = (embed_word)plen + 4u;
}

// --- response builders ---------------------------------------------------------------------------

void protocore_sftp_build_version(const embed_u8 *work)
{
    embed_u8 *out = SftpV.build_version_args.out;
    embed_word cap = SftpV.build_version_args.cap;

    SftpWriter w;
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = out;
    SftpV.wr_init_args.cap = cap;
    protocore_sftp_wr_init(work);
    SftpV.wr_u8_args.w = &w;
    SftpV.wr_u8_args.v = PROTOCORE_SSH_FXP_VERSION;
    protocore_sftp_wr_u8(work);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = SftpV.build_version_args.version;
    protocore_sftp_wr_u32(work);
    SftpV.wr_finish_args.w = &w;
    protocore_sftp_wr_finish(work);
    SftpV.wr_finish_args.w = EMBED_NULL;
    SftpV.wr_init_args.w = EMBED_NULL;
    SftpV.wr_u32_args.w = EMBED_NULL;
    SftpV.wr_u8_args.w = EMBED_NULL;
}

void protocore_sftp_build_status(const embed_u8 *work)
{
    embed_u32 id = SftpV.build_status_args.id;
    embed_u32 code = SftpV.build_status_args.code;
    const char *msg = SftpV.build_status_args.msg;
    embed_u8 *out = SftpV.build_status_args.out;
    embed_word cap = SftpV.build_status_args.cap;

    SftpWriter w;
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = out;
    SftpV.wr_init_args.cap = cap;
    protocore_sftp_wr_init(work);
    SftpV.wr_u8_args.w = &w;
    SftpV.wr_u8_args.v = PROTOCORE_SSH_FXP_STATUS;
    protocore_sftp_wr_u8(work);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = id;
    protocore_sftp_wr_u32(work);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = code;
    protocore_sftp_wr_u32(work);
    // draft-ietf-secsh-filexfer-02 sec 10.1: the message and the language tag are new in version 3.
    if (!SftpV.build_status_args.no_text)
    {
        embed_word ml = msg ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = msg, .cap = cap) : 0;
        SftpV.wr_string_args.w = &w;
        SftpV.wr_string_args.s = msg ? msg : "";
        SftpV.wr_string_args.n = (embed_u32)ml;
        protocore_sftp_wr_string(work);
        SftpV.wr_string_args.w = &w;
        SftpV.wr_string_args.s = "";
        SftpV.wr_string_args.n = 0;
        protocore_sftp_wr_string(work); // language tag
    }
    SftpV.wr_finish_args.w = &w;
    protocore_sftp_wr_finish(work);
    SftpV.wr_finish_args.w = EMBED_NULL;
    SftpV.wr_init_args.w = EMBED_NULL;
    SftpV.wr_string_args.w = EMBED_NULL;
    SftpV.wr_u32_args.w = EMBED_NULL;
    SftpV.wr_u8_args.w = EMBED_NULL;
}

void protocore_sftp_build_handle(const embed_u8 *work)
{
    embed_u32 id = SftpV.build_handle_args.id;
    const void *handle = SftpV.build_handle_args.handle;
    embed_u32 hlen = SftpV.build_handle_args.hlen;
    embed_u8 *out = SftpV.build_handle_args.out;
    embed_word cap = SftpV.build_handle_args.cap;

    SftpWriter w;
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = out;
    SftpV.wr_init_args.cap = cap;
    protocore_sftp_wr_init(work);
    SftpV.wr_u8_args.w = &w;
    SftpV.wr_u8_args.v = PROTOCORE_SSH_FXP_HANDLE;
    protocore_sftp_wr_u8(work);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = id;
    protocore_sftp_wr_u32(work);
    SftpV.wr_string_args.w = &w;
    SftpV.wr_string_args.s = handle;
    SftpV.wr_string_args.n = hlen;
    protocore_sftp_wr_string(work);
    SftpV.wr_finish_args.w = &w;
    protocore_sftp_wr_finish(work);
    SftpV.wr_finish_args.w = EMBED_NULL;
    SftpV.wr_init_args.w = EMBED_NULL;
    SftpV.wr_string_args.w = EMBED_NULL;
    SftpV.wr_u32_args.w = EMBED_NULL;
    SftpV.wr_u8_args.w = EMBED_NULL;
}

void protocore_sftp_build_attrs(const embed_u8 *work)
{
    embed_u32 id = SftpV.build_attrs_args.id;
    const SftpAttrs *a = SftpV.build_attrs_args.a;
    embed_u8 *out = SftpV.build_attrs_args.out;
    embed_word cap = SftpV.build_attrs_args.cap;

    SftpWriter w;
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = out;
    SftpV.wr_init_args.cap = cap;
    protocore_sftp_wr_init(work);
    SftpV.wr_u8_args.w = &w;
    SftpV.wr_u8_args.v = PROTOCORE_SSH_FXP_ATTRS;
    protocore_sftp_wr_u8(work);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = id;
    protocore_sftp_wr_u32(work);
    SftpV.wr_attrs_args.w = &w;
    SftpV.wr_attrs_args.a = a;
    protocore_sftp_wr_attrs(work);
    SftpV.wr_finish_args.w = &w;
    protocore_sftp_wr_finish(work);
    SftpV.wr_finish_args.w = EMBED_NULL;
    SftpV.wr_attrs_args.w = EMBED_NULL;
    SftpV.wr_init_args.w = EMBED_NULL;
    SftpV.wr_u32_args.w = EMBED_NULL;
    SftpV.wr_u8_args.w = EMBED_NULL;
}

void protocore_sftp_build_data(const embed_u8 *work)
{
    embed_u32 id = SftpV.build_data_args.id;
    const void *data = SftpV.build_data_args.data;
    embed_u32 dlen = SftpV.build_data_args.dlen;
    embed_u8 *out = SftpV.build_data_args.out;
    embed_word cap = SftpV.build_data_args.cap;

    SftpWriter w;
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = out;
    SftpV.wr_init_args.cap = cap;
    protocore_sftp_wr_init(work);
    SftpV.wr_u8_args.w = &w;
    SftpV.wr_u8_args.v = PROTOCORE_SSH_FXP_DATA;
    protocore_sftp_wr_u8(work);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = id;
    protocore_sftp_wr_u32(work);
    if (data == EMBED_NULL)
    {
        SftpV.wr_u32_args.v = dlen;
        protocore_sftp_wr_u32(work);
        w.ovf = (embed_bool)(w.ovf || dlen > w.cap - w.off);
        w.off += w.ovf ? 0u : dlen;
    }
    else
    {
        SftpV.wr_string_args.w = &w;
        SftpV.wr_string_args.s = data;
        SftpV.wr_string_args.n = dlen;
        protocore_sftp_wr_string(work);
    }
    SftpV.wr_finish_args.w = &w;
    protocore_sftp_wr_finish(work);
    SftpV.wr_finish_args.w = EMBED_NULL;
    SftpV.wr_init_args.w = EMBED_NULL;
    SftpV.wr_string_args.w = EMBED_NULL;
    SftpV.wr_u32_args.w = EMBED_NULL;
    SftpV.wr_u8_args.w = EMBED_NULL;
}

void protocore_sftp_build_name1(const embed_u8 *work)
{
    embed_u32 id = SftpV.build_name1_args.id;
    const char *name = SftpV.build_name1_args.name;
    const char *longname = SftpV.build_name1_args.longname;
    const SftpAttrs *a = SftpV.build_name1_args.a;
    embed_u8 *out = SftpV.build_name1_args.out;
    embed_word cap = SftpV.build_name1_args.cap;

    SftpWriter w;
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = out;
    SftpV.wr_init_args.cap = cap;
    protocore_sftp_wr_init(work);
    SftpV.wr_u8_args.w = &w;
    SftpV.wr_u8_args.v = PROTOCORE_SSH_FXP_NAME;
    protocore_sftp_wr_u8(work);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = id;
    protocore_sftp_wr_u32(work);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = 1;
    protocore_sftp_wr_u32(work); // one entry
    SftpV.wr_string_args.w = &w;
    SftpV.wr_string_args.s = name;
    SftpV.wr_string_args.n = (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = cap);
    protocore_sftp_wr_string(work);
    SftpV.wr_string_args.w = &w;
    SftpV.wr_string_args.s = longname;
    SftpV.wr_string_args.n = (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = longname, .cap = cap);
    protocore_sftp_wr_string(work);
    SftpV.wr_attrs_args.w = &w;
    SftpV.wr_attrs_args.a = a;
    protocore_sftp_wr_attrs(work);
    SftpV.wr_finish_args.w = &w;
    protocore_sftp_wr_finish(work);
    SftpV.wr_finish_args.w = EMBED_NULL;
    SftpV.wr_attrs_args.w = EMBED_NULL;
    SftpV.wr_init_args.w = EMBED_NULL;
    SftpV.wr_string_args.w = EMBED_NULL;
    SftpV.wr_u32_args.w = EMBED_NULL;
    SftpV.wr_u8_args.w = EMBED_NULL;
}

void protocore_sftp_format_longname(const embed_u8 *work)
{
    (void)work;
    embed_bool is_dir = SftpV.format_longname_args.is_dir;
    embed_u32 perms = SftpV.format_longname_args.perms;
    embed_u64 size = SftpV.format_longname_args.size;
    embed_u32 mtime = SftpV.format_longname_args.mtime;
    const char *name = SftpV.format_longname_args.name;
    char *out = SftpV.format_longname_args.out;
    embed_word cap = SftpV.format_longname_args.cap;

    static const char *kMonths[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    char mode[11];
    mode[0] = is_dir ? 'd' : '-';
    static const char rwx[9] = {'r', 'w', 'x', 'r', 'w', 'x', 'r', 'w', 'x'};
    for (int i = 0; i < 9; i++)
    {
        mode[1 + i] = (perms & (1u << (8 - i))) ? rwx[i] : '-';
    }
    mode[10] = '\0';

    TimeCompatCivil tmv;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &tmv, .val = 0, .bytes = EMBED_SIZEOF(tmv));
    TimeCompatV.args.epoch = (embed_i64)mtime; // mtime==0 -> epoch, a harmless placeholder date
    TimeCompatV.args.out = &tmv;
    TimeCompat.gmtime(work);
    // mtime is a embed_u32. Thus the instant is always inside the range of the conversion, and the month is 0 to 11 by
    // definition. The code above sets tmv to zero. Thus a failed conversion leaves month 0, and kMonths[] has an entry
    // for each month.

    // The appenders here clip, and do not fail closed. `longname` is the draft-ietf-secsh-filexfer
    // display field ("an expanded format for the file name, similar to what is returned by ls -l"). Thus a short text
    // is correct, where
    // a refusal would leave a directory listing with an empty column. The wire framing is the separate
    // length-prefixed string that protocore_sftp_wr_string writes, and it never clips. The date goes
    // directly into its place, with no copy. The two column widths are the `ls -l` alignment, and
    // verba_numerus.u64_clip gives them directly.
    embed_word sb_out = 0;
    sb_out = EMBED_CALL(verba_textus.put_clip, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = mode);
    sb_out = EMBED_CALL(verba_textus.put_clip, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = " 1 0 0 ");
    sb_out = EMBED_CALL(verba_numerus.u64_clip, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (embed_u64)size, .columns = 0);
    sb_out = EMBED_CALL(verba_textus.put_clip, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = " ");
    sb_out = EMBED_CALL(verba_textus.put_clip, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out,
                        .text = kMonths[tmv.month]);
    sb_out = EMBED_CALL(verba_textus.put_clip, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = " ");
    sb_out = EMBED_CALL(verba_numerus.u64_clip, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (embed_u64)tmv.mday, .columns = 2);
    sb_out = EMBED_CALL(verba_textus.put_clip, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = " ");
    sb_out = EMBED_CALL(verba_numerus.u64_clip, VerbaNumerusCfg, .out = out, .cap = cap, .at = sb_out,
                        .val = (embed_u64)tmv.year, .columns = 5);
    sb_out = EMBED_CALL(verba_textus.put_clip, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = " ");
    sb_out = EMBED_CALL(verba_textus.put_clip, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = name);
    SftpV.n = EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out);
}

/** @brief The operands and the outcome. */
SftpVars SftpV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH_SFTP
