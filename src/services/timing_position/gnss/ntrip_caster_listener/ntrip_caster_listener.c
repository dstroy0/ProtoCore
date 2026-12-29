// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntrip_caster_listener.c
 * @brief Server-side NTRIP caster listener (see ntrip_caster_listener.h). Answers PROTO_NTRIP_CASTER rover
 *        requests via the pure protocore_ntrip_caster codec and fans RTCM corrections out to subscribed rovers.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_NTRIP_CASTER

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // the plain pool: the temporary cell of the source table
#include "services/timing_position/gnss/ntrip_caster_listener/ntrip_caster_listener.h"
#include "src/common.h" // The compare in constant time (span.eq).

#include "network_drivers/session/session.h"                 // Session.proto->add: the handler registration
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the accepted slot
#include "network_drivers/transport/tcp/tcp.h"
#include "server/core/proto_handler/proto_handler.h"

EMBED_BEGIN_DECLS

#define NTRIP_RECORD_CELL 192u ///< the longest record of the source table, with its NUL
EMBED_STATIC_ASSERT(NTRIP_RECORD_CELL <= PROTOCORE_NTRIP_TABLE_MAX &&
                        PROTOCORE_NTRIP_TABLE_MAX + PROTOCORE_CELL_COST <= PROTOCORE_PLAIN_WORK_NTRIP,
                    "PROTOCORE_PLAIN_WORK_NTRIP must cover the source table, and one record");

// One published mountpoint on a listener.
typedef struct
{
    embed_bool active;
    embed_u8 listener_id;
    char name[PROTOCORE_NTRIP_MOUNT_MAX];
    NtripMount cfg;       // source-table description (string fields referenced from the caller)
    const char *auth_b64; // required HTTP Basic credentials, or null for open access
} CasterMount;

// One rover connection: reading its request, then streaming a mountpoint.
typedef struct
{
    embed_bool active;
    embed_bool streaming;
    embed_u8 conn_slot;
    int mount_idx; // index into s_ctx.mounts once streaming, else -1
    char req[PROTOCORE_NTRIP_REQ_MAX];
    embed_u16 req_len;
} CasterRover;

typedef struct
{
    CasterMount mounts[PROTOCORE_NTRIP_MAX_MOUNTS];
    CasterRover rovers[PROTOCORE_NTRIP_MAX_ROVERS];
    embed_bool registered;
} NtripCasterCtx;
static NtripCasterCtx s_ctx;

static CasterRover *rover_by_conn(embed_u8 slot)
{
    for (int i = 0; i < PROTOCORE_NTRIP_MAX_ROVERS; i++)
    {
        if (s_ctx.rovers[i].active && s_ctx.rovers[i].conn_slot == slot)
        {
            return &s_ctx.rovers[i];
        }
    }
    return EMBED_NULL;
}

static int rover_find_free(void)
{
    for (int i = 0; i < PROTOCORE_NTRIP_MAX_ROVERS; i++)
    {
        if (!s_ctx.rovers[i].active)
        {
            return i;
        }
    }
    return -1;
}

// Find a mount by name, optionally constrained to a given listener (-1 = any).
static int mount_index(const char *name, int listener_id)
{
    const embed_word nl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = PROTOCORE_NTRIP_MOUNT_MAX);
    if (nl >= PROTOCORE_NTRIP_MOUNT_MAX)
    {
        return -1;
    }
    for (int i = 0; i < PROTOCORE_NTRIP_MAX_MOUNTS; i++)
    {
        if (!s_ctx.mounts[i].active)
        {
            continue;
        }
        if (listener_id >= 0 && s_ctx.mounts[i].listener_id != (embed_u8)listener_id)
        {
            continue;
        }
        if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = s_ctx.mounts[i].name, .other = name, .cap = nl + 1,
                       .ci = EMBED_FALSE))
        {
            return i;
        }
    }
    return -1;
}

// Count published mounts on a listener and write the matching NtripMount descriptors into out (for the
// source table). Returns the count (bounded by cap).
static embed_word mounts_on_listener(embed_u8 listener_id, NtripMount *out, embed_word cap)
{
    embed_word k = 0;
    for (int i = 0; i < PROTOCORE_NTRIP_MAX_MOUNTS && k < cap; i++)
    {
        if (s_ctx.mounts[i].active && s_ctx.mounts[i].listener_id == listener_id)
        {
            out[k++] = s_ctx.mounts[i].cfg;
        }
    }
    return k;
}

// End the connection of the rover, and give its entry back.
static void rover_close(CasterRover *r)
{
    r->active = EMBED_FALSE;
    ConnPoolV.slot = r->conn_slot;
    ConnPool.close(protocore_conn_pool_span());
}

// Queue @p len octets for the rover and send them. True when the transport took them all.
static embed_bool rover_send(const CasterRover *r, const void *data, embed_word len)
{
    ConnPoolV.slot = r->conn_slot;
    ConnPoolV.io.data = data;
    ConnPoolV.io.len = (embed_u16)len; // explicit cast: each caller has 65535 octets at most
    ConnPool.send_flush(protocore_conn_pool_span());
    return ConnPoolV.ok;
}

// Send a response and close the rover. The close sends what the transport has.
static void reply_and_close(CasterRover *r, const char *resp, embed_word len)
{
    (void)rover_send(r, resp, len);
    rover_close(r);
}

// The compare of the credentials takes the same time for each wrong one of the right length.
static embed_bool auth_ok(const NtripRequest *req, const char *expect)
{
    if (!expect)
    {
        return EMBED_TRUE; // open access
    }
    if (!req->auth_b64)
    {
        return EMBED_FALSE;
    }
    embed_word el = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = expect, .cap = req->auth_b64_len + 1);
    if (el != req->auth_b64_len)
    {
        return EMBED_FALSE;
    }
    return span.eq((const embed_u8 *)req->auth_b64, (const embed_u8 *)expect, el); // the octets of the texts
}

static void serve_sourcetable(CasterRover *r, NtripVersion version)
{
    NtripMount list[PROTOCORE_NTRIP_MAX_MOUNTS];
    ConnPoolV.slot = r->conn_slot;
    ConnPool.listener_id(protocore_conn_pool_span());
    embed_word nm = mounts_on_listener(ConnPoolV.u8, list, PROTOCORE_NTRIP_MAX_MOUNTS);
    char *const table =
        (char *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_NTRIP_TABLE_MAX, protocore_plain_owner());
    if (table == EMBED_NULL)
    {
        rover_close(r);
        return;
    }
    // protocore_ntrip_caster_add_mount built each record one time. Thus the table fits its cell.
    reply_and_close(r, table, protocore_ntrip_build_sourcetable(table, PROTOCORE_NTRIP_TABLE_MAX, version, list, nm));
    protocore_plain_guard()->buf_release(table, protocore_plain_owner());
}

// A completed request has been parsed; dispatch it.
static void dispatch(CasterRover *r, const NtripRequest *req)
{
    char buf[192];
    if (!req->is_get)
    {
        embed_word n = protocore_ntrip_build_method_response(buf, EMBED_SIZEOF(buf), req->version);
        reply_and_close(r, buf, n);
        return;
    }
    if (req->want_sourcetable)
    {
        serve_sourcetable(r, req->version);
        return;
    }
    ConnPoolV.slot = r->conn_slot;
    ConnPool.listener_id(protocore_conn_pool_span());
    int mi = mount_index(req->mountpoint, (int)ConnPoolV.u8);
    if (mi < 0)
    {
        serve_sourcetable(r, req->version); // unknown mount -> advertise the available ones
        return;
    }
    if (!auth_ok(req, s_ctx.mounts[mi].auth_b64))
    {
        embed_word n = protocore_ntrip_build_unauthorized_response(buf, EMBED_SIZEOF(buf), req->version);
        reply_and_close(r, buf, n);
        return;
    }
    if (!rover_send(r, buf, protocore_ntrip_build_stream_response(buf, EMBED_SIZEOF(buf), req->version)))
    {
        rover_close(r);
        return;
    }
    r->streaming = EMBED_TRUE;
    r->mount_idx = mi; // corrections for this mount now fan out to this rover
}

static void caster_on_accept(embed_u8 slot)
{
    int idx = rover_find_free();
    if (idx < 0)
    {
        ConnPoolV.slot = slot;
        ConnPool.close(protocore_conn_pool_span()); // rover table full
        return;
    }
    CasterRover *r = &s_ctx.rovers[idx];
    r->active = EMBED_TRUE;
    r->streaming = EMBED_FALSE;
    r->conn_slot = slot;
    r->mount_idx = -1;
    r->req_len = 0;
}

static void caster_on_data(embed_u8 slot)
{
    CasterRover *r = rover_by_conn(slot);
    if (!r)
    {
        ConnPoolV.slot = slot;
        ConnPool.close(protocore_conn_pool_span());
        return;
    }
    if (r->streaming)
    {
        // A streaming rover may send periodic GGA; the base already knows its position. Thus drain & ignore.
        embed_u8 sink[64];
        do
        {
            ConnPoolV.slot = slot;
            ConnPoolV.io.buf = sink;
            ConnPoolV.io.cap = EMBED_SIZEOF(sink);
            ConnPool.read(protocore_conn_pool_span());
        } while (ConnPoolV.n != 0u);
        return;
    }
    // The request is not whole yet: take what is there, and then try the parse. The one read takes both parts of the
    // ring.
    ConnPoolV.slot = slot;
    ConnPoolV.io.buf = (embed_u8 *)r->req + r->req_len; // explicit cast: the octets of the text
    ConnPoolV.io.cap = EMBED_SIZEOF(r->req) - 1u - r->req_len;
    ConnPool.read(protocore_conn_pool_span());
    r->req_len = (embed_u16)(r->req_len + ConnPoolV.n); // explicit cast: the room bounds the sum
    NtripRequest req;
    if (protocore_ntrip_request_parse(r->req, r->req_len, &req))
    {
        dispatch(r, &req);
        return;
    }
    if (r->req_len >= EMBED_SIZEOF(r->req) - 1) // request too large without a header terminator
    {
        char buf[64];
        embed_word n = protocore_ntrip_build_error_response(buf, EMBED_SIZEOF(buf), NTRIP_V1);
        reply_and_close(r, buf, n);
    }
}

static void caster_on_close(embed_u8 slot)
{
    CasterRover *r = rover_by_conn(slot);
    if (r)
    {
        r->active = EMBED_FALSE; // the transport owns the closing slot
    }
}

// Designated. Thus a member's position in the struct does not decide what it binds to. on_abort and
// on_poll are unset: a null on_abort falls back to on_close, and this protocol is not polled.
static const ProtoHandler s_caster_handler = {
    .on_accept = caster_on_accept, .on_data = caster_on_data, .on_close = caster_on_close};

// The source table has a record for each mount. A mount with no record would leave the table empty. The temporary cell
// is smaller than the one of the table, and thus the same term of the pool covers it.
static embed_bool mount_has_record(const NtripMount *mount)
{
    char *const record =
        (char *)protocore_plain_guard()->temporary_buf_alloc(NTRIP_RECORD_CELL, protocore_plain_owner());
    if (record == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_bool fits = (embed_bool)(protocore_ntrip_build_str_record(record, NTRIP_RECORD_CELL, mount) != 0u);
    protocore_plain_guard()->buf_release(record, protocore_plain_owner());
    return fits;
}

embed_bool protocore_ntrip_caster_add_mount(embed_u8 listener_id, const NtripMount *mount, const char *auth_b64)
{
    if (!mount || !mount->mountpoint)
    {
        return EMBED_FALSE;
    }
    embed_word nl =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = mount->mountpoint, .cap = PROTOCORE_NTRIP_MOUNT_MAX + 1);
    if (nl == 0 || nl >= PROTOCORE_NTRIP_MOUNT_MAX)
    {
        return EMBED_FALSE;
    }
    if (!mount_has_record(mount))
    {
        return EMBED_FALSE;
    }
    int idx = -1;
    for (int i = 0; i < PROTOCORE_NTRIP_MAX_MOUNTS; i++)
    {
        if (!s_ctx.mounts[i].active)
        {
            idx = i;
            break;
        }
    }
    if (idx < 0)
    {
        return EMBED_FALSE;
    }
    CasterMount *m = &s_ctx.mounts[idx];
    m->active = EMBED_TRUE;
    m->listener_id = listener_id;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = m->name, .src = mount->mountpoint, .bytes = nl + 1);
    m->cfg = *mount;
    m->cfg.mountpoint = m->name; // point the copied cfg at our owned name
    m->auth_b64 = auth_b64;
    if (!s_ctx.registered)
    {
        ProtocolsV.proto = PROTO_NTRIP_CASTER;
        ProtocolsV.h = &s_caster_handler;
        Protocols.add(protocore_session_span());
        s_ctx.registered = EMBED_TRUE;
    }
    return EMBED_TRUE;
}

int protocore_ntrip_caster_broadcast(const char *mountpoint, const embed_u8 *data, embed_word len)
{
    if (!mountpoint || !data || len == 0 || len > 0xFFFFu)
    {
        return 0;
    }
    int mi = mount_index(mountpoint, -1);
    if (mi < 0)
    {
        return 0;
    }
    int sent = 0;
    for (int i = 0; i < PROTOCORE_NTRIP_MAX_ROVERS; i++)
    {
        const CasterRover *const r = &s_ctx.rovers[i];
        if (r->active && r->streaming && r->mount_idx == mi && rover_send(r, data, len))
        {
            sent++;
        }
    }
    return sent;
}

int protocore_ntrip_caster_subscriber_count(const char *mountpoint)
{
    if (!mountpoint)
    {
        return 0;
    }
    int mi = mount_index(mountpoint, -1);
    if (mi < 0)
    {
        return 0;
    }
    int n = 0;
    for (int i = 0; i < PROTOCORE_NTRIP_MAX_ROVERS; i++)
    {
        if (s_ctx.rovers[i].active && s_ctx.rovers[i].streaming && s_ctx.rovers[i].mount_idx == mi)
        {
            n++;
        }
    }
    return n;
}

void protocore_ntrip_caster_reset(void)
{
    for (int i = 0; i < PROTOCORE_NTRIP_MAX_MOUNTS; i++)
    {
        s_ctx.mounts[i].active = EMBED_FALSE;
    }
    for (int i = 0; i < PROTOCORE_NTRIP_MAX_ROVERS; i++)
    {
        s_ctx.rovers[i].active = EMBED_FALSE;
    }
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NTRIP_CASTER
