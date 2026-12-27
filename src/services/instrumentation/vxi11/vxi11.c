// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file vxi11.c
 * @brief VXI-11 codec over ONC RPC / XDR (pure, host-tested).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_VXI11

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/instrumentation/vxi11/vxi11.h"

#include "endian/endian.h"

EMBED_BEGIN_DECLS

static const embed_u32 RPC_MSGTYPE_CALL = 0;
static const embed_u32 RPC_MSGTYPE_REPLY = 1;

// ── XDR cursor helpers (big-endian, 4-byte aligned) ─────────────────────────────────────────────

typedef struct
{
    embed_u8 *p;
    embed_word cap;
    embed_word off;
    embed_bool ok;
} XdrW;

static void xw_u32(XdrW *w, embed_u32 v)
{
    if (!w->ok || w->off + 4 > w->cap)
    {
        w->ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = w->p + w->off, .val = v, .width = MMGR_ENDIAN_32);
    w->off += 4;
}

// A length-prefixed opaque/string: 4-byte length, the bytes, then 0-3 zero pad bytes to a word.
static void xw_bytes(XdrW *w, const embed_u8 *d, embed_word n)
{
    const embed_word pad = (4u - (n & 3u)) & 3u;
    xw_u32(w, (embed_u32)n); // cast: the test below refuses a length that does not fit in the buffer

    // A sum with the length of the caller can wrap, and the difference cannot.
    const embed_word left = w->ok ? w->cap - w->off : 0u;
    if (!w->ok || n > left || pad > left - n)
    {
        w->ok = EMBED_FALSE;
        return;
    }
    if (n)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = w->p + w->off, .src = d, .bytes = n);
        w->off += n;
    }
    for (embed_word i = 0; i < pad; i++)
    {
        w->p[w->off++] = 0;
    }
}

typedef struct
{
    const embed_u8 *p;
    embed_word len;
    embed_word off;
    embed_bool ok;
} XdrR;

static embed_u32 xr_u32(XdrR *r)
{
    if (!r->ok || r->off + 4 > r->len)
    {
        r->ok = EMBED_FALSE;
        return 0;
    }
    embed_u32 v = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = r->p + r->off, .width = MMGR_ENDIAN_32);
    r->off += 4;
    return v;
}

// Read a length-prefixed opaque; @p d/@p n may be null (to skip). Advances past the pad.
static embed_bool xr_bytes(XdrR *r, const embed_u8 **d, embed_word *n)
{
    embed_u32 len = xr_u32(r);
    if (!r->ok)
    {
        return EMBED_FALSE;
    }
    embed_word pad = (4 - (len & 3)) & 3;
    // The peer gives the length. A sum with it can wrap where embed_word has 32 bits, and the difference cannot.
    const embed_word left = r->len - r->off;
    if (len > left || pad > left - len)
    {
        r->ok = EMBED_FALSE;
        return EMBED_FALSE;
    }
    if (d)
    {
        *d = r->p + r->off;
    }
    if (n)
    {
        *n = len;
    }
    r->off += len + pad;
    return EMBED_TRUE;
}

// ── ONC RPC framing ─────────────────────────────────────────────────────────────────────────────

embed_word protocore_rpc_record_mark(embed_u8 *buf, embed_word cap, embed_u32 payload_len)
{
    if (!buf || cap < 4 || (payload_len & 0x80000000u)) // the length must fit in 31 bits
    {
        return 0;
    }
    // last-fragment flag set
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf, .val = 0x80000000u | payload_len, .width = MMGR_ENDIAN_32);
    return 4;
}

embed_bool protocore_rpc_parse_record_mark(const embed_u8 *buf, embed_word len, embed_bool *last, embed_u32 *frag_len)
{
    if (!buf || len < 4)
    {
        return EMBED_FALSE;
    }
    embed_u32 rm = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf, .width = MMGR_ENDIAN_32);
    if (last)
    {
        *last = (rm & 0x80000000u) != 0;
    }
    if (frag_len)
    {
        *frag_len = rm & 0x7FFFFFFFu;
    }
    return EMBED_TRUE;
}

// Start a CALL: reserve 4 bytes for the record mark, then write the RPC call header (through the
// AUTH_NONE cred + verf). The caller writes the parameters next, and finish_call writes the mark.
static XdrW begin_call(embed_u8 *buf, embed_word cap, embed_u32 xid, embed_u32 prog, embed_u32 vers, embed_u32 proc)
{
    XdrW w = {buf, cap, 4, buf != EMBED_NULL};
    xw_u32(&w, xid);
    xw_u32(&w, RPC_MSGTYPE_CALL);
    xw_u32(&w, 2); // rpcvers
    xw_u32(&w, prog);
    xw_u32(&w, vers);
    xw_u32(&w, proc);
    xw_u32(&w, PROTOCORE_RPC_AUTH_NONE); // cred.flavor
    xw_u32(&w, 0);                       // cred.length
    xw_u32(&w, PROTOCORE_RPC_AUTH_NONE); // verf.flavor
    xw_u32(&w, 0);                       // verf.length
    return w;
}

static embed_word finish_call(XdrW *w)
{
    if (!w->ok)
    {
        return 0;
    }
    protocore_rpc_record_mark(w->p, w->cap, (embed_u32)(w->off - 4));
    return w->off;
}

embed_bool protocore_rpc_parse_reply(const embed_u8 *rpc, embed_word len, embed_u32 *xid, embed_u32 *accept_stat,
                                     embed_word *result_off)
{
    if (!rpc)
    {
        return EMBED_FALSE;
    }
    XdrR r = {rpc, len, 0, EMBED_TRUE};
    embed_u32 x = xr_u32(&r);
    embed_u32 mtype = xr_u32(&r);
    embed_u32 reply_stat = xr_u32(&r);
    xr_u32(&r);                           // verf.flavor
    xr_bytes(&r, EMBED_NULL, EMBED_NULL); // verf.body
    embed_u32 astat = xr_u32(&r);
    if (!r.ok || mtype != RPC_MSGTYPE_REPLY || reply_stat != PROTOCORE_RPC_MSG_ACCEPTED)
    {
        return EMBED_FALSE;
    }
    if (xid)
    {
        *xid = x;
    }
    if (accept_stat)
    {
        *accept_stat = astat;
    }
    if (result_off)
    {
        *result_off = r.off;
    }
    return EMBED_TRUE;
}

// Parse the reply header and position a reader at the results; returns false unless SUCCESS.
static embed_bool reply_results(const embed_u8 *rpc, embed_word len, XdrR *r)
{
    embed_u32 astat = 0;
    embed_word off = 0;
    if (!protocore_rpc_parse_reply(rpc, len, EMBED_NULL, &astat, &off) || astat != PROTOCORE_RPC_ACCEPT_SUCCESS)
    {
        return EMBED_FALSE;
    }
    r->p = rpc;
    r->len = len;
    r->off = off;
    r->ok = EMBED_TRUE;
    return EMBED_TRUE;
}

// ── portmapper ──────────────────────────────────────────────────────────────────────────────────

embed_word protocore_vxi11_build_getport(embed_u8 *buf, embed_word cap, embed_u32 xid, embed_u32 prog, embed_u32 vers,
                                         embed_u32 proto)
{
    XdrW w = begin_call(buf, cap, xid, PROTOCORE_RPC_PMAP_PROG, PROTOCORE_RPC_PMAP_VERS, PROTOCORE_RPC_PMAP_GETPORT);
    xw_u32(&w, prog); // mapping fields in order: prog, vers, prot, then port zero
    xw_u32(&w, vers);
    xw_u32(&w, proto);
    xw_u32(&w, 0);
    return finish_call(&w);
}

embed_bool protocore_vxi11_parse_getport_resp(const embed_u8 *rpc, embed_word len, embed_u32 *port)
{
    XdrR r;
    if (!reply_results(rpc, len, &r))
    {
        return EMBED_FALSE;
    }
    embed_u32 p = xr_u32(&r);
    if (!r.ok)
    {
        return EMBED_FALSE;
    }
    if (port)
    {
        *port = p;
    }
    return EMBED_TRUE;
}

// ── VXI-11 DEVICE_CORE ──────────────────────────────────────────────────────────────────────────

embed_word protocore_vxi11_build_create_link(embed_u8 *buf, embed_word cap, embed_u32 xid, embed_i32 client_id,
                                             embed_bool lock_device, embed_u32 lock_timeout, const char *device)
{
    XdrW w = begin_call(buf, cap, xid, PROTOCORE_VXI11_CORE_PROG, PROTOCORE_VXI11_CORE_VERS,
                        (embed_u32)VXI11_PROC_CREATE_LINK);
    xw_u32(&w, (embed_u32)client_id);
    xw_u32(&w, lock_device ? 1 : 0);
    xw_u32(&w, lock_timeout);
    embed_word dlen = device ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = device, .cap = cap) : 0;
    xw_bytes(&w, (const embed_u8 *)device, dlen);
    return finish_call(&w);
}

embed_bool protocore_vxi11_parse_create_link_resp(const embed_u8 *rpc, embed_word len, Vxi11CreateLinkResp *out)
{
    XdrR r;
    if (!out || !reply_results(rpc, len, &r))
    {
        return EMBED_FALSE;
    }
    out->error = (embed_i32)xr_u32(&r);
    out->lid = (embed_i32)xr_u32(&r);
    out->abort_port = xr_u32(&r);
    out->max_recv_size = xr_u32(&r);
    return r.ok;
}

embed_word protocore_vxi11_build_device_write(embed_u8 *buf, embed_word cap, embed_u32 xid, embed_i32 lid,
                                              embed_u32 io_timeout, embed_u32 lock_timeout, embed_u32 flags,
                                              const embed_u8 *data, embed_word data_len)
{
    if (data_len && !data)
    {
        return 0;
    }
    XdrW w = begin_call(buf, cap, xid, PROTOCORE_VXI11_CORE_PROG, PROTOCORE_VXI11_CORE_VERS,
                        (embed_u32)VXI11_PROC_DEVICE_WRITE);
    xw_u32(&w, (embed_u32)lid);
    xw_u32(&w, io_timeout);
    xw_u32(&w, lock_timeout);
    xw_u32(&w, flags);
    xw_bytes(&w, data, data_len);
    return finish_call(&w);
}

embed_bool protocore_vxi11_parse_write_resp(const embed_u8 *rpc, embed_word len, Vxi11WriteResp *out)
{
    XdrR r;
    if (!out || !reply_results(rpc, len, &r))
    {
        return EMBED_FALSE;
    }
    out->error = (embed_i32)xr_u32(&r);
    out->size = xr_u32(&r);
    return r.ok;
}

embed_word protocore_vxi11_build_device_read(embed_u8 *buf, embed_word cap, embed_u32 xid, embed_i32 lid,
                                             embed_u32 request_size, embed_u32 io_timeout, embed_u32 lock_timeout,
                                             embed_u32 flags, embed_u8 term_char)
{
    XdrW w = begin_call(buf, cap, xid, PROTOCORE_VXI11_CORE_PROG, PROTOCORE_VXI11_CORE_VERS,
                        (embed_u32)VXI11_PROC_DEVICE_READ);
    xw_u32(&w, (embed_u32)lid);
    xw_u32(&w, request_size);
    xw_u32(&w, io_timeout);
    xw_u32(&w, lock_timeout);
    xw_u32(&w, flags);
    xw_u32(&w, term_char); // char is a full 4-byte XDR word
    return finish_call(&w);
}

embed_bool protocore_vxi11_parse_read_resp(const embed_u8 *rpc, embed_word len, Vxi11ReadResp *out)
{
    XdrR r;
    if (!out || !reply_results(rpc, len, &r))
    {
        return EMBED_FALSE;
    }
    out->error = (embed_i32)xr_u32(&r);
    out->reason = (embed_i32)xr_u32(&r);
    out->data = EMBED_NULL;
    out->data_len = 0;
    xr_bytes(&r, &out->data, &out->data_len);
    return r.ok;
}

embed_word protocore_vxi11_build_device_readstb(embed_u8 *buf, embed_word cap, embed_u32 xid, embed_i32 lid,
                                                embed_u32 flags, embed_u32 lock_timeout, embed_u32 io_timeout)
{
    XdrW w = begin_call(buf, cap, xid, PROTOCORE_VXI11_CORE_PROG, PROTOCORE_VXI11_CORE_VERS,
                        (embed_u32)VXI11_PROC_DEVICE_READSTB);
    xw_u32(&w, (embed_u32)lid); // Device_GenericParms fields in order: lid, flags, lock_timeout, io_timeout
    xw_u32(&w, flags);
    xw_u32(&w, lock_timeout);
    xw_u32(&w, io_timeout);
    return finish_call(&w);
}

embed_bool protocore_vxi11_parse_readstb_resp(const embed_u8 *rpc, embed_word len, Vxi11ReadStbResp *out)
{
    XdrR r;
    if (!out || !reply_results(rpc, len, &r))
    {
        return EMBED_FALSE;
    }
    out->error = (embed_i32)xr_u32(&r);
    out->stb = (embed_u8)xr_u32(&r); // stb is a full 4-byte XDR word; the value is the low byte
    return r.ok;
}

embed_word protocore_vxi11_build_device_clear(embed_u8 *buf, embed_word cap, embed_u32 xid, embed_i32 lid,
                                              embed_u32 flags, embed_u32 lock_timeout, embed_u32 io_timeout)
{
    XdrW w = begin_call(buf, cap, xid, PROTOCORE_VXI11_CORE_PROG, PROTOCORE_VXI11_CORE_VERS,
                        (embed_u32)VXI11_PROC_DEVICE_CLEAR);
    xw_u32(&w, (embed_u32)lid); // Device_GenericParms: lid, flags, lock_timeout, io_timeout
    xw_u32(&w, flags);
    xw_u32(&w, lock_timeout);
    xw_u32(&w, io_timeout);
    return finish_call(&w);
}

embed_word protocore_vxi11_build_device_trigger(embed_u8 *buf, embed_word cap, embed_u32 xid, embed_i32 lid,
                                                embed_u32 flags, embed_u32 lock_timeout, embed_u32 io_timeout)
{
    XdrW w = begin_call(buf, cap, xid, PROTOCORE_VXI11_CORE_PROG, PROTOCORE_VXI11_CORE_VERS,
                        (embed_u32)VXI11_PROC_DEVICE_TRIGGER);
    xw_u32(&w, (embed_u32)lid); // Device_GenericParms: lid, flags, lock_timeout, io_timeout
    xw_u32(&w, flags);
    xw_u32(&w, lock_timeout);
    xw_u32(&w, io_timeout);
    return finish_call(&w);
}

embed_word protocore_vxi11_build_destroy_link(embed_u8 *buf, embed_word cap, embed_u32 xid, embed_i32 lid)
{
    XdrW w = begin_call(buf, cap, xid, PROTOCORE_VXI11_CORE_PROG, PROTOCORE_VXI11_CORE_VERS,
                        (embed_u32)VXI11_PROC_DESTROY_LINK);
    xw_u32(&w, (embed_u32)lid); // Device_Link
    return finish_call(&w);
}

embed_bool protocore_vxi11_parse_error_resp(const embed_u8 *rpc, embed_word len, embed_i32 *error)
{
    XdrR r;
    if (!reply_results(rpc, len, &r))
    {
        return EMBED_FALSE;
    }
    embed_i32 e = (embed_i32)xr_u32(&r);
    if (!r.ok)
    {
        return EMBED_FALSE;
    }
    if (error)
    {
        *error = e;
    }
    return EMBED_TRUE;
}

const char *protocore_vxi11_error_str(embed_i32 error)
{
    switch (error)
    {
    case PROTOCORE_VXI11_ERR_NONE:
        return "no error";
    case PROTOCORE_VXI11_ERR_SYNTAX:
        return "syntax error";
    case PROTOCORE_VXI11_ERR_NOT_ACCESSIBLE:
        return "device not accessible";
    case PROTOCORE_VXI11_ERR_INVALID_LINK:
        return "invalid link identifier";
    case PROTOCORE_VXI11_ERR_PARAMETER:
        return "parameter error";
    case 6:
        return "channel not established";
    case 8:
        return "operation not supported";
    case 9:
        return "out of resources";
    case 11:
        return "device locked by another link";
    case PROTOCORE_VXI11_ERR_NO_LOCK:
        return "no lock held by this link";
    case PROTOCORE_VXI11_ERR_IO_TIMEOUT:
        return "I/O timeout";
    case PROTOCORE_VXI11_ERR_IO_ERROR:
        return "I/O error";
    case 21:
        return "invalid address";
    case PROTOCORE_VXI11_ERR_ABORT:
        return "abort";
    case 29:
        return "channel already established";
    default:
        return "unknown error";
    }
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_VXI11
