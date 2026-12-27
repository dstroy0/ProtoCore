// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mtconnect.c
 * @brief MTConnect agent response codec (see mtconnect.h).
 *
 * Serial framing. A document is written straight into the caller's buffer as the calls arrive. The
 * only thing kept across a call is where the next byte of each open run goes.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_MTCONNECT

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/clock/clock.h" // the time since boot, for a device that does not know the time
#if PROTOCORE_ENABLE_TIME_SOURCE
#include "server/clock/time_source/time_source.h" // protocore_time_now: the best source of the registry
#elif PROTOCORE_ENABLE_NTP
#include "network_drivers/application/ntp_service/ntp_service.h" // NtpService.epoch: the one clock of this build
#endif
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "services/machine_tool/mtconnect/mtconnect.h"
#include "shared/time_compat/time_compat.h" // the UTC breakdown creationTime is formatted from

EMBED_BEGIN_DECLS

/** @brief One buffered observation (a value at a sequence number), stored in fixed fields. */
typedef struct
{
    embed_u64 seq;                        ///< the sequence assigned when it was recorded
    char type[PROTOCORE_MTC_STR_MAX + 1]; ///< DataItem type element name
    char data_id[PROTOCORE_MTC_STR_MAX + 1];
    char timestamp[PROTOCORE_MTC_TS_MAX + 1];
    char value[PROTOCORE_MTC_VAL_MAX + 1];
    embed_u8 cat; ///< its ::protocore_mtc_category
} MtConnectObs;

/**
 * @brief What survives one call: where the document has got to, and where each open run ends.
 *
 * A ComponentStream is an xs:sequence of Samples, Events and Condition, each maxOccurs="1", and the
 * observations arrive in whatever order the caller has them. So the three runs sit end to end inside
 * the component and each new observation is written at the end of its own run - three stamps, moved
 * on past. The container tags go round the non-empty runs when the component closes.
 */
typedef struct
{
    char *out; ///< the caller's buffer, seated when the document opened
    embed_word cap;
    embed_word len;        ///< bytes of the document written so far
    embed_word comp_start; ///< where the open component's runs begin
    embed_word run[3];     ///< one past the last byte of the Samples, Events and Condition runs
    embed_bool ok;
    embed_bool in_comp;

    embed_u32 count;     ///< observations the ring holds (<= PROTOCORE_MTC_SAMPLE_BUFFER)
    embed_u32 head;      ///< ring write index
    embed_u64 next_seq;  ///< the sequence the next add will assign
    embed_u64 first_seq; ///< the sequence of the oldest retained observation
} MtConnectCtx;

// The caller's borrow, split: the running context, then the observation ring the sample replay reads.
#define MTC_OFF_CTX 0u
#define MTC_OFF_RING (MTC_OFF_CTX + EMBED_SIZEOF(MtConnectCtx))
EMBED_STATIC_ASSERT(MTC_OFF_RING + (embed_word)PROTOCORE_MTC_SAMPLE_BUFFER * EMBED_SIZEOF(MtConnectObs) <=
                        PROTOCORE_MTCONNECT_BORROW,
                    "PROTOCORE_MTCONNECT_BORROW is short of the context and the observation ring - raise it in "
                    "protocore_config.h, which sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(MTC_OFF_CTX % EMBED_ALIGNOF(MtConnectCtx) == 0,
                    "MTC_OFF_CTX is not a multiple of alignof(MtConnectCtx) - MTC_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");
EMBED_STATIC_ASSERT(MTC_OFF_RING % EMBED_ALIGNOF(MtConnectObs) == 0,
                    "MTC_OFF_RING is not a multiple of alignof(MtConnectObs) - MTC_RING() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The regions, at their offsets in the caller's borrow.
#define MTC_CTX(w)                                                                                                     \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const MtConnectCtx *)(const void *)((w) + MTC_OFF_CTX),                                     \
        default: (MtConnectCtx *)(void *)((w) + MTC_OFF_CTX))
#define MTC_RING(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const MtConnectObs *)(const void *)((w) + MTC_OFF_RING),                                    \
        default: (MtConnectObs *)(void *)((w) + MTC_OFF_RING))

// The one owned instance, private to this TU: the pointer to the bytes this module took for itself.
static embed_u8 *s_span;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(mtconnect_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_MTCONNECT_BORROW));
LocusCarcerum(mtconnect_span_site, MMGR_MINIMUM_SECURITY(mtconnect_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_mtconnect_span(void)
{
    if (s_span == EMBED_NULL)
    {
        s_span = (embed_u8 *)protocore_plain_persist_from(&mtconnect_span_site.mtconnect_span_cells,
                                                          PROTOCORE_MTCONNECT_BORROW);
    }
    return s_span;
}

// --- the text the document is made of --------------------------------------

// The control characters that a document cannot have, in any form (XML 1.0 sec 2.2).
#define MTC_XML_CONTROLS                                                                                               \
    "\001\002\003\004\005\006\007\010\013\014\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037"

// Append the @p n octets at @p text to the document. A document always keeps room for its NUL.
static void put_run(embed_u8 *work, const char *text, embed_word n)
{
    MtConnectCtx *c = MTC_CTX(work);
    if (!c->ok)
    {
        return;
    }
    if (n >= c->cap - c->len)
    {
        c->ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->out + c->len, .src = text, .bytes = n);
    c->len += n;
}

// Append @p text at the end of the document.
static void put(embed_u8 *work, const char *text)
{
    put_run(work, text, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX));
}

// Append @p text with an entity for each XML metacharacter (XML 1.0 sec 2.4). A control character ends the document
// with an error, because a client cannot parse a document that has one. A EMBED_NULL text is an empty one.
static void put_escaped(embed_u8 *work, const char *text)
{
    MtConnectCtx *c = MTC_CTX(work);
    if (text == EMBED_NULL)
    {
        return;
    }
    const char *at = text;
    while (c->ok)
    {
        const embed_word run = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = at, .cap = MMGR_CARCER_MAX,
                                          .other = "&<>\"" MTC_XML_CONTROLS);
        put_run(work, at, run);
        at += run;
        switch (*at)
        {
        case '\0':
            return;
        case '&':
            put(work, "&amp;");
            break;
        case '<':
            put(work, "&lt;");
            break;
        case '>':
            put(work, "&gt;");
            break;
        case '"':
            put(work, "&quot;");
            break;
        default:
            c->ok = EMBED_FALSE;
            break;
        }
        at++;
    }
}

// A minimal unsigned -> decimal directly into the document.
static void put_u64(embed_u8 *work, embed_u64 v)
{
    char tmp[20];
    int n = 0;
    do
    {
        tmp[n++] = (char)('0' + (int)(v % 10));
        v /= 10;
    } while (v);
    char out[21];
    for (int i = 0; i < n; i++)
    {
        out[i] = tmp[n - 1 - i];
    }
    out[n] = '\0';
    put(work, out);
}

// Open a run of @p n bytes at @p at, moving what follows out of the way. The runs after it slide by
// the same amount, which is what keeps the three stamps pointing at their own ends.
static char *open_gap(embed_u8 *work, embed_word at, embed_word n)
{
    MtConnectCtx *c = MTC_CTX(work);
    if (!c->ok)
    {
        return EMBED_NULL;
    }
    if (c->len + n >= c->cap)
    {
        c->ok = EMBED_FALSE;
        return EMBED_NULL;
    }
    EMBED_CALL(memor.move_up, MemoriaCfg, .dst = c->out + at + n, .src = c->out + at, .bytes = c->len - at);
    c->len += n;
    return c->out + at;
}

// Put the literal @p text at @p at and not at the end.
static void put_at(embed_u8 *work, embed_word at, const char *text)
{
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MTC_CTX(work)->cap + 1);
    char *gap = open_gap(work, at, n);
    if (gap)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = gap, .src = text, .bytes = n);
    }
}

// Reverse @p n bytes in place - the half of a rotation that needs no buffer.
static void reverse(char *p, embed_word n)
{
    for (embed_word i = 0; i + 1 < n; i++, n--)
    {
        const char t = p[i];
        p[i] = p[n - 1];
        p[n - 1] = t;
    }
}

static const char *mtc_cat_str(protocore_mtc_category cat)
{
    if (cat == PROTOCORE_MTC_SAMPLE)
    {
        return "SAMPLE";
    }
    if (cat == PROTOCORE_MTC_EVENT)
    {
        return "EVENT";
    }
    return "CONDITION";
}

// --- the Header every document opens with ----------------------------------

// The time now in seconds since 1970, or 0 when no clock of this build knows it. The HTTP Date uses the same clocks.
static embed_i64 wall_epoch(void)
{
#if PROTOCORE_ENABLE_TIME_SOURCE
    return (embed_i64)protocore_time_now(); // the epoch has 32 bits, and each value fits
#elif PROTOCORE_ENABLE_NTP
    NtpService.epoch(protocore_ntp_service_span());
    return NtpServiceV.value;
#else
    return 0;
#endif
}

// creationTime as xs:dateTime. The schema requires it. Thus a device that does not know the time gives its time since
// boot, counted from 1970.
static void put_creation_time(embed_u8 *work)
{
    embed_i64 epoch = wall_epoch();
    if (epoch == 0)
    {
        Clock.millis(Clock.internal);
        epoch = (embed_i64)(Clock.ms / 1000u); // the count has 32 bits, and each value fits
    }
    TimeCompatCivil tmv = {0};
    TimeCompatV.args.epoch = epoch;
    TimeCompatV.args.out = &tmv;
    TimeCompat.gmtime(work);
    put(work, "\" creationTime=\"");
    const embed_u32 f[6] = {(embed_u32)tmv.year, (embed_u32)tmv.month + 1u, (embed_u32)tmv.mday,
                            (embed_u32)tmv.hour, (embed_u32)tmv.minute,     (embed_u32)tmv.second};
    const embed_u8 width[6] = {4, 2, 2, 2, 2, 2};
    const char sep[6] = {'-', '-', 'T', ':', ':', 'Z'};
    char ts[21];
    embed_word k = 0;
    for (int i = 0; i < 6; i++)
    {
        embed_u32 v = f[i];
        for (int d = width[i] - 1; d >= 0; d--)
        {
            ts[k + (embed_word)d] = (char)('0' + (v % 10u));
            v /= 10u;
        }
        k += width[i];
        ts[k++] = sep[i];
    }
    ts[k] = '\0';
    put(work, ts);
}

// version, instanceId, creationTime and sender are required of every 1.4 Header. Thus they are written
// from one place and a document cannot be short of one.
static void put_header_common(embed_u8 *work)
{
    put(work, "<Header instanceId=\"");
    put_u64(work, MtConnectV.doc.instance_id);
    put(work, "\" version=\"1.4");
    put_creation_time(work);
    put(work, "\" sender=\"");
    put_escaped(work, MtConnectV.doc.sender);
}

// The retained observation window the stream and error Headers carry.
static void put_window(embed_u8 *work, embed_u64 first, embed_u64 last, embed_u32 size)
{
    put(work, "\" bufferSize=\"");
    put_u64(work, (embed_u64)size);
    put(work, "\" firstSequence=\"");
    put_u64(work, first);
    put(work, "\" lastSequence=\"");
    put_u64(work, last);
}

// Seat the caller's buffer and open the XML declaration and root element.
static void doc_open(embed_u8 *work, const char *root)
{
    MtConnectCtx *c = MTC_CTX(work);
    c->out = MtConnectV.doc.out;
    c->cap = MtConnectV.doc.cap;
    c->len = 0;
    c->ok = (c->out != EMBED_NULL && c->cap > 0);
    c->in_comp = EMBED_FALSE;
    put(work, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    put(work, "<");
    put(work, root);
    put(work, " xmlns=\"urn:mtconnect.org:");
    put(work, root);
    put(work, ":1.4\">");
}

// Close the root element, terminate, and report the length.
static void doc_close(embed_u8 *work, const char *tail)
{
    MtConnectCtx *c = MTC_CTX(work);
    put(work, tail);
    MtConnectV.ok = c->ok;
    if (!c->ok)
    {
        MtConnectV.n = 0;
        return;
    }
    c->out[c->len] = '\0';
    MtConnectV.n = c->len;
}

// --- streams (current / sample) --------------------------------------------

// Close the open component: the three runs sit end to end already. Thus the container tags go round
// the non-empty ones, back to front so the stamps in front of each insertion stay put.
static void close_component(embed_u8 *work)
{
    MtConnectCtx *c = MTC_CTX(work);
    if (!c->in_comp)
    {
        return;
    }
    c->in_comp = EMBED_FALSE;
    static const char *const OPEN[3] = {"<Samples>", "<Events>", "<Condition>"};
    static const char *const CLOSE[3] = {"</Samples>", "</Events>", "</Condition>"};
    for (int i = 2; i >= 0; i--)
    {
        const embed_word start = (i == 0) ? c->comp_start : c->run[i - 1];
        if (c->run[i] == start)
        {
            continue; // no observation of that category: maxOccurs=1 does not mean minOccurs=1
        }
        put_at(work, c->run[i], CLOSE[i]);
        put_at(work, start, OPEN[i]);
    }
    put(work, "</ComponentStream>");
}

void protocore_mt_connect_streams_begin(embed_u8 *work)
{
    doc_open(work, "MTConnectStreams");
    put_header_common(work);
    put(work, "\" nextSequence=\"");
    put_u64(work, MtConnectV.streams.next_seq);
    put_window(work, MtConnectV.window.first_seq, MtConnectV.window.last_seq,
               MtConnectV.window.buffer_size ? MtConnectV.window.buffer_size : PROTOCORE_MTC_SAMPLE_BUFFER);
    put(work, "\"/>");
    // DeviceStreamType marks name AND uuid required; ComponentStreamType marks component AND
    // componentId. Both are the caller's - they are what the probe response published.
    put(work, "<Streams><DeviceStream name=\"");
    put_escaped(work, MtConnectV.streams.device_name);
    put(work, "\" uuid=\"");
    put_escaped(work, MtConnectV.streams.device_uuid);
    put(work, "\">");
    MtConnectV.ok = MTC_CTX(work)->ok;
}

void protocore_mt_connect_streams_add(embed_u8 *work)
{
    MtConnectCtx *c = MTC_CTX(work);
    MtConnectV.ok = EMBED_FALSE;
    if (!c->ok)
    {
        return;
    }
    if (!c->in_comp)
    {
        put(work, "<ComponentStream component=\"");
        put_escaped(work, MtConnectV.streams.component ? MtConnectV.streams.component : "Device");
        put(work, "\" componentId=\"");
        put_escaped(work, MtConnectV.streams.component_id);
        put(work, "\">");
        c->in_comp = EMBED_TRUE;
        c->comp_start = c->len;
        c->run[0] = c->len;
        c->run[1] = c->len;
        c->run[2] = c->len;
    }

    // Written at the end of its own run. Thus the three stay in the order the sequence states. The
    // element is composed at the document end and then moved into place, which keeps one code path
    // for the text and one memmove for the placement.
    const embed_word tail = c->len;
    const protocore_mtc_category cat = MtConnectV.obs.cat;
    if (cat == PROTOCORE_MTC_CONDITION)
    {
        // <Condition><Normal type="TYPE" dataItemId="ID" sequence="SEQ" timestamp="TS"/></Condition>
        put(work, "<");
        put(work, MtConnectV.obs.value ? MtConnectV.obs.value : "Normal");
        put(work, " type=\"");
        put_escaped(work, MtConnectV.obs.type);
        put(work, "\" dataItemId=\"");
        put_escaped(work, MtConnectV.obs.data_id);
        put(work, "\" sequence=\"");
        put_u64(work, MtConnectV.obs.seq);
        put(work, "\" timestamp=\"");
        put_escaped(work, MtConnectV.obs.timestamp);
        put(work, "\"/>");
    }
    else
    {
        put(work, "<");
        put(work, MtConnectV.obs.type ? MtConnectV.obs.type : "");
        put(work, " dataItemId=\"");
        put_escaped(work, MtConnectV.obs.data_id);
        put(work, "\" sequence=\"");
        put_u64(work, MtConnectV.obs.seq);
        put(work, "\" timestamp=\"");
        put_escaped(work, MtConnectV.obs.timestamp);
        put(work, "\">");
        put_escaped(work, MtConnectV.obs.value);
        put(work, "</");
        put(work, MtConnectV.obs.type ? MtConnectV.obs.type : "");
        put(work, ">");
    }
    if (!c->ok)
    {
        return;
    }
    const embed_word n = c->len - tail;
    const int slot = (cat == PROTOCORE_MTC_SAMPLE) ? 0 : ((cat == PROTOCORE_MTC_EVENT) ? 1 : 2);
    if (c->run[slot] != tail)
    {
        // The element was composed at the document end and belongs at the end of its own run, with
        // the later runs after it: AB -> BA over [run, len). Three reversals do that in place. Thus
        // moving an element costs no buffer of its own however long it is.
        reverse(c->out + c->run[slot], tail - c->run[slot]);
        reverse(c->out + tail, n);
        reverse(c->out + c->run[slot], c->len - c->run[slot]);
    }
    for (int i = slot; i < 3; i++)
    {
        c->run[i] += n;
    }
    MtConnectV.ok = EMBED_TRUE;
}

void protocore_mt_connect_streams_end(embed_u8 *work)
{
    close_component(work);
    doc_close(work, "</DeviceStream></Streams></MTConnectStreams>");
}

// --- error -----------------------------------------------------------------

void protocore_mt_connect_error(embed_u8 *work)
{
    doc_open(work, "MTConnectError");
    put_header_common(work);
    put_window(work, 0, 0, PROTOCORE_MTC_SAMPLE_BUFFER);
    put(work, "\"/>");
    put(work, "<Errors><Error errorCode=\"");
    put_escaped(work, MtConnectV.err.error_code);
    put(work, "\">");
    put_escaped(work, MtConnectV.err.message);
    doc_close(work, "</Error></Errors></MTConnectError>");
}

// --- probe (MTConnectDevices) ----------------------------------------------

void protocore_mt_connect_devices_begin(embed_u8 *work)
{
    doc_open(work, "MTConnectDevices");
    put_header_common(work);
    put_window(work, 0, 0, PROTOCORE_MTC_SAMPLE_BUFFER);
    // DevicesType's Header adds the asset counters: the agent's capacity and how much is in use,
    // neither of which is a property of the device being described.
    put(work, "\" assetBufferSize=\"");
    put_u64(work, (embed_u64)MtConnectV.assets.asset_buffer_size);
    put(work, "\" assetCount=\"");
    put_u64(work, (embed_u64)MtConnectV.assets.asset_count);
    put(work, "\"/>");
    put(work, "<Devices><Device id=\"");
    put_escaped(work, MtConnectV.device.device_id);
    put(work, "\" name=\"");
    put_escaped(work, MtConnectV.device.device_name);
    put(work, "\" uuid=\"");
    put_escaped(work, MtConnectV.device.uuid);
    put(work, "\"><DataItems>");
    MtConnectV.ok = MTC_CTX(work)->ok;
}

void protocore_mt_connect_devices_add(embed_u8 *work)
{
    put(work, "<DataItem category=\"");
    put(work, mtc_cat_str(MtConnectV.item.cat));
    put(work, "\" id=\"");
    put_escaped(work, MtConnectV.item.id);
    put(work, "\" type=\"");
    put_escaped(work, MtConnectV.item.type);
    put(work, "\"");
    if (MtConnectV.item.name && MtConnectV.item.name[0])
    {
        put(work, " name=\"");
        put_escaped(work, MtConnectV.item.name);
        put(work, "\"");
    }
    if (MtConnectV.item.units && MtConnectV.item.units[0])
    {
        put(work, " units=\"");
        put_escaped(work, MtConnectV.item.units);
        put(work, "\"");
    }
    put(work, "/>");
    MtConnectV.ok = MTC_CTX(work)->ok;
}

void protocore_mt_connect_devices_end(embed_u8 *work)
{
    doc_close(work, "</DataItems></Device></Devices></MTConnectDevices>");
}

// --- asset (MTConnectAssets) -----------------------------------------------

void protocore_mt_connect_assets_begin(embed_u8 *work)
{
    doc_open(work, "MTConnectAssets");
    put_header_common(work);
    put(work, "\" assetBufferSize=\"");
    put_u64(work, (embed_u64)MtConnectV.assets.asset_buffer_size);
    put(work, "\" assetCount=\"");
    put_u64(work, (embed_u64)MtConnectV.assets.asset_count);
    put(work, "\"/>");
    put(work, "<Assets>");
    MtConnectV.ok = MTC_CTX(work)->ok;
}

// One optional attribute, written only when the caller supplied it.
static void put_opt_attr(embed_u8 *work, const char *name, const char *value)
{
    if (!value || !value[0])
    {
        return;
    }
    put(work, " ");
    put(work, name);
    put(work, "=\"");
    put_escaped(work, value);
    put(work, "\"");
}

void protocore_mt_connect_tool_begin(embed_u8 *work)
{
    put(work, "<CuttingTool assetId=\"");
    put_escaped(work, MtConnectV.tool.asset_id);
    put(work, "\"");
    put_opt_attr(work, "serialNumber", MtConnectV.tool.serial_number);
    put_opt_attr(work, "toolId", MtConnectV.tool.tool_id);
    put_opt_attr(work, "deviceUuid", MtConnectV.tool.device_uuid);
    put_opt_attr(work, "timestamp", MtConnectV.tool.timestamp);
    // CuttingToolLifeCycleType opens with CutterStatus at minOccurs=1, ahead of ToolLife in the same
    // sequence. Thus it is written here and not left to the caller to remember.
    put(work, "><CuttingToolLifeCycle><CutterStatus><Status>");
    put_escaped(work, MtConnectV.tool.cutter_status);
    put(work, "</Status></CutterStatus>");
    MtConnectV.ok = MTC_CTX(work)->ok;
}

void protocore_mt_connect_tool_life(embed_u8 *work)
{
    // LifeType marks type, countDirection, initial and limit required: without initial and limit the
    // count says neither where the life started nor where it ends.
    put(work, "<ToolLife type=\"");
    put_escaped(work, MtConnectV.life.type);
    put(work, "\" countDirection=\"");
    put_escaped(work, MtConnectV.life.count_direction);
    put(work, "\" initial=\"");
    put_escaped(work, MtConnectV.life.initial);
    put(work, "\" limit=\"");
    put_escaped(work, MtConnectV.life.limit);
    put(work, "\">");
    put_escaped(work, MtConnectV.life.value);
    put(work, "</ToolLife>");
    MtConnectV.ok = MTC_CTX(work)->ok;
}

void protocore_mt_connect_tool_end(embed_u8 *work)
{
    put(work, "</CuttingToolLifeCycle></CuttingTool>");
    MtConnectV.ok = MTC_CTX(work)->ok;
}

void protocore_mt_connect_assets_end(embed_u8 *work)
{
    doc_close(work, "</Assets></MTConnectAssets>");
}

// --- the observation ring the sample replay reads --------------------------

// True when @p src fits in a field of @p cap octets with its NUL, and has no control character. A part of a text is
// another text. Thus the ring takes a whole one, or none.
static embed_bool fits(const char *src, embed_word cap)
{
    if (!src)
    {
        return EMBED_TRUE; // the field is then empty
    }
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = src, .cap = cap);
    return n < cap &&
           EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = src, .cap = cap, .other = MTC_XML_CONTROLS) == n;
}

// Copy @p src, which fits in @p cap octets, with its NUL.
static void copy_str(char *dst, embed_word cap, const char *src)
{
    const embed_word n = src ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = src, .cap = cap) : 0u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = src, .bytes = n);
    dst[n] = '\0';
}

void protocore_mt_connect_ring_init(embed_u8 *work)
{
    MtConnectCtx *c = MTC_CTX(work);
    c->count = 0;
    c->head = 0;
    c->next_seq = MtConnectV.streams.next_seq ? MtConnectV.streams.next_seq : 1u;
    c->first_seq = c->next_seq; // empty: first == next. Thus lastSequence sits just below first
    MtConnectV.ok = EMBED_TRUE;
}

void protocore_mt_connect_ring_add(embed_u8 *work)
{
    MtConnectCtx *c = MTC_CTX(work);
    MtConnectObs *o = &MTC_RING(work)[c->head];
    // The test comes before the first write, because the row can have the oldest observation of the ring.
    MtConnectV.ok = fits(MtConnectV.obs.type, EMBED_SIZEOF(o->type)) &&
                    fits(MtConnectV.obs.data_id, EMBED_SIZEOF(o->data_id)) &&
                    fits(MtConnectV.obs.timestamp, EMBED_SIZEOF(o->timestamp)) &&
                    fits(MtConnectV.obs.value, EMBED_SIZEOF(o->value));
    if (!MtConnectV.ok)
    {
        return;
    }
    o->cat = (embed_u8)MtConnectV.obs.cat;
    o->seq = c->next_seq;
    copy_str(o->type, EMBED_SIZEOF(o->type), MtConnectV.obs.type);
    copy_str(o->data_id, EMBED_SIZEOF(o->data_id), MtConnectV.obs.data_id);
    copy_str(o->timestamp, EMBED_SIZEOF(o->timestamp), MtConnectV.obs.timestamp);
    copy_str(o->value, EMBED_SIZEOF(o->value), MtConnectV.obs.value);
    c->head = (c->head + 1) % PROTOCORE_MTC_SAMPLE_BUFFER;
    if (c->count < PROTOCORE_MTC_SAMPLE_BUFFER)
    {
        c->count++;
    }
    else
    {
        c->first_seq++; // full: the oldest was overwritten. Thus the window slides forward
    }
    MtConnectV.seq = c->next_seq++;
}

void protocore_mt_connect_ring_query(embed_u8 *work)
{
    const MtConnectCtx *c = MTC_CTX(work);
    const embed_u64 first = c->first_seq;
    const embed_u64 next = c->next_seq; // one past the newest retained observation
    const embed_u64 last = next - 1u;   // newest sequence; when empty this is first-1
    const embed_u64 from = MtConnectV.query.from;
    const embed_u64 start = from < first ? first : from; // a stale `from` catches up from the oldest

    const embed_u32 avail = (start < next) ? (embed_u32)(next - start) : 0u;
    const embed_u32 to_emit = (MtConnectV.query.count < avail) ? MtConnectV.query.count : avail;
    // Resume point: past the last one returned, or nextSequence when nothing was in range.
    const embed_u64 next_report = (start >= next) ? next : start + to_emit;

    // The oldest retained observation sits `count` slots behind head; observation first+k is at
    // (oldest + k) around the ring. Read out before the document is opened, because opening it
    // rewrites the context these come from.
    const embed_u32 oldest = (c->head + PROTOCORE_MTC_SAMPLE_BUFFER - c->count) % PROTOCORE_MTC_SAMPLE_BUFFER;
    const embed_u32 base = (embed_u32)(start - first);
    const MtConnectObs *ring = MTC_RING(work);

    MtConnectV.streams.next_seq = next_report;
    MtConnectV.window.first_seq = first;
    MtConnectV.window.last_seq = last;
    MtConnectV.window.buffer_size = PROTOCORE_MTC_SAMPLE_BUFFER;
    protocore_mt_connect_streams_begin(work);

    for (embed_u32 e = 0; e < to_emit; e++)
    {
        const MtConnectObs *o = &ring[(oldest + base + e) % PROTOCORE_MTC_SAMPLE_BUFFER];
        MtConnectV.obs.cat = (protocore_mtc_category)o->cat;
        MtConnectV.obs.type = o->type;
        MtConnectV.obs.data_id = o->data_id;
        MtConnectV.obs.seq = o->seq;
        MtConnectV.obs.timestamp = o->timestamp;
        MtConnectV.obs.value = o->value;
        protocore_mt_connect_streams_add(work);
    }
    protocore_mt_connect_streams_end(work);
}

/** @brief The operands and the outcome. */
MtConnectVars MtConnectV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MTCONNECT
