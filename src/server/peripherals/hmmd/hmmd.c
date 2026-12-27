// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hmmd.c
 * @brief Waveshare HMMD mmWave radar codec - implementation. See hmmd.h.
 *
 * The S3KM1110 serial protocol gives the layout of each frame. Each number is little-endian.
 * @code
 *   report:  F4 F3 F2 F1 | len(2)=35 | detect(1) | dist(2) | gate[16](2 each) | F8 F7 F6 F5
 *   command: FD FC FB FA | len(2)    | word(2)   | [value]                    | 04 03 02 01
 * @endcode
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HMMD

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/hmmd/hmmd.h"
#if PROTOCORE_HAS_BUS
#include "server/peripherals/uart/uart.h" // the shared UART owner
#endif

EMBED_BEGIN_DECLS

// --- the borrow, carved above the capability gate ---------------------------
//
// The borrow is the MODULE's and not the seam's. Thus it has the same size, offset and alignment
// with a UART and without one. protocore_hmmd_span() gives the bytes in each build. Thus the borrow
// stays outside `#if PROTOCORE_HAS_BUS`.

// Bytes taken from the UART per poll. A report frame is far shorter. Thus one poll carries at least
// a whole frame and the read stays bounded (SRC_LAW rule 5).
#define HMMD_RX_CHUNK 64

// All HMMD UART-binding state, in one instance with internal linkage. It holds the frame stream
// assembler, the last decoded report, the have-report flag and the receive chunk. Thus it is one
// named owner, and no other translation unit reaches it. The request path fills the chunk. Thus the
// chunk is a member of it.
typedef struct
{
    HmmdStream stream;
    HmmdReport last;
    embed_bool have;
    embed_u8 rx[HMMD_RX_CHUNK];
} HmmdCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define HMMD_OFF_CTX 0u
EMBED_STATIC_ASSERT(HMMD_OFF_CTX + EMBED_SIZEOF(HmmdCtx) <= PROTOCORE_HMMD_BORROW,
                    "PROTOCORE_HMMD_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(HMMD_OFF_CTX % EMBED_ALIGNOF(HmmdCtx) == 0,
                    "HMMD_OFF_CTX is not a multiple of alignof(HmmdCtx) - HMMD_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define HMMD_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const HmmdCtx *)(const void *)((w) + HMMD_OFF_CTX),                                         \
        default: (HmmdCtx *)(void *)((w) + HMMD_OFF_CTX))

static const embed_u8 HDR[4] = {0xF4, 0xF3, 0xF2, 0xF1};
static const embed_u8 FTR[4] = {0xF8, 0xF7, 0xF6, 0xF5};
static const embed_u8 CMD_HDR[4] = {0xFD, 0xFC, 0xFB, 0xFA};
static const embed_u8 CMD_FTR[4] = {0x04, 0x03, 0x02, 0x01};

static embed_u16 rd16(const embed_u8 *p)
{
    return (embed_u16)((embed_u16)p[0] | ((embed_u16)p[1] << 8));
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_HMMD_BORROW persistent bytes
} HmmdOwnCtx;
static HmmdOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(hmmd_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HMMD_BORROW));
LocusCarcerum(hmmd_span_site, MMGR_MINIMUM_SECURITY(hmmd_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_hmmd_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_plain_persist_from(&hmmd_span_site.hmmd_span_cells, PROTOCORE_HMMD_BORROW);
    }
    return s_own.span;
}

// The entries that this file calls before their definitions.
static void hmmd_cmd_build(const embed_u8 *work);
static void hmmd_parse_report(const embed_u8 *work);
static void hmmd_stream_push(const embed_u8 *work);
static void hmmd_stream_reset(const embed_u8 *work);

static void hmmd_parse_report(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *f = Hmmd.parse_report_args.frame;
    embed_word len = Hmmd.parse_report_args.len;
    HmmdReport *out = Hmmd.parse_report_args.out;

    if (!f || !out || len != PROTOCORE_HMMD_FRAME_MAX)
    {
        Hmmd.ok = EMBED_FALSE;
        return;
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = f, .other = HDR, .bytes = 4) != 0)
    {
        Hmmd.ok = EMBED_FALSE;
        return;
    }
    if (rd16(f + 4) != PROTOCORE_HMMD_REPORT_LEN)
    {
        Hmmd.ok = EMBED_FALSE;
        return; // the only report length this module emits
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = f + 6 + PROTOCORE_HMMD_REPORT_LEN, .other = FTR, .bytes = 4) != 0)
    {
        Hmmd.ok = EMBED_FALSE;
        return;
    }

    const embed_u8 *p = f + 6;
    HmmdReport r;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &r, .val = 0, .bytes = EMBED_SIZEOF(r));
    r.detected = (p[0] == 0x01) ? 1u : 0u;
    r.distance_cm = rd16(p + 1);
    for (int i = 0; i < PROTOCORE_HMMD_GATES; i++)
    {
        r.gate_energy[i] = rd16(p + 3 + 2 * i);
    }
    *out = r;
    Hmmd.ok = EMBED_TRUE;
}

static void hmmd_stream_reset(const embed_u8 *work)
{
    (void)work;
    HmmdStream *s = Hmmd.stream_reset_args.s;

    if (!s)
    {
        return;
    }
    s->pos = 0;
    s->total = 0;
    s->hdr_match = 0;
    s->phase = 0;
}

static void hmmd_stream_push(const embed_u8 *work)
{
    (void)work;
    HmmdStream *s = Hmmd.stream_push_args.s;
    embed_u8 b = Hmmd.stream_push_args.byte;
    HmmdReport *out = Hmmd.stream_push_args.out;

    if (!s || !out)
    {
        Hmmd.ok = EMBED_FALSE;
        return;
    }
    switch (s->phase)
    {
    case 0: // sync on the 4-octet header (its octets are distinct. Thus a resync restarts at most at [0])
        if (b == HDR[s->hdr_match])
        {
            s->buf[s->hdr_match++] = b;
            if (s->hdr_match == 4)
            {
                s->pos = 4;
                s->phase = 1;
            }
        }
        else
        {
            s->hdr_match = (b == HDR[0]) ? 1 : 0;
            if (s->hdr_match)
            {
                s->buf[0] = b;
            }
        }
        Hmmd.ok = EMBED_FALSE;
        return;
    case 1: // little-endian length field
        s->buf[s->pos++] = b;
        if (s->pos == 6)
        {
            // The sum has 32 bits, because 6 + 0xFFFF + 4 wraps a embed_u16 and then passes the test.
            embed_u32 total = 6u + (embed_u32)rd16(s->buf + 4) + 4u;
            if (total > PROTOCORE_HMMD_FRAME_MAX)
            {
                Hmmd.stream_reset_args.s = s;
                hmmd_stream_reset(work); // absurd length: drop and resync
                Hmmd.ok = EMBED_FALSE;
                return;
            }
            s->total = (embed_u16)total;
            s->phase = 2;
        }
        Hmmd.ok = EMBED_FALSE;
        return;
    default: // body + footer
        s->buf[s->pos++] = b;
        if (s->pos >= s->total)
        {
            Hmmd.parse_report_args.frame = s->buf;
            Hmmd.parse_report_args.len = s->total;
            Hmmd.parse_report_args.out = out;
            hmmd_parse_report(work);
            Hmmd.parse_report_args.out = EMBED_NULL;
            embed_bool ok = Hmmd.ok;
            Hmmd.stream_reset_args.s = s;
            hmmd_stream_reset(work);
            Hmmd.ok = ok;
            return;
        }
        Hmmd.ok = EMBED_FALSE;
        return;
    }
}

static void hmmd_present(const embed_u8 *work)
{
    (void)work;
    const HmmdReport *r = Hmmd.present_args.r;

    Hmmd.ok = r && r->detected != 0;
}

static void hmmd_distance_cm(const embed_u8 *work)
{
    (void)work;
    const HmmdReport *r = Hmmd.distance_cm_args.r;

    Hmmd.cm = (r && r->detected) ? r->distance_cm : 0;
}

// --- command encoders ------------------------------------------------------

static void hmmd_cmd_build(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Hmmd.cmd_build_args.buf;
    embed_word cap = Hmmd.cmd_build_args.cap;
    embed_u16 word = Hmmd.cmd_build_args.word;
    const embed_u8 *value = Hmmd.cmd_build_args.value;
    embed_word vlen = Hmmd.cmd_build_args.vlen;

    if (vlen && !value)
    {
        Hmmd.n = 0;
        return;
    }
    embed_word need = 4 + 2 + 2 + vlen + 4;
    if (!buf || cap < need)
    {
        Hmmd.n = 0;
        return;
    }
    embed_word i = 0;
    for (int k = 0; k < 4; k++)
    {
        buf[i++] = CMD_HDR[k];
    }
    embed_u16 dl = (embed_u16)(2 + vlen); // command word + value; header/footer excluded
    buf[i++] = (embed_u8)(dl & 0xFF);
    buf[i++] = (embed_u8)(dl >> 8);
    buf[i++] = (embed_u8)(word & 0xFF);
    buf[i++] = (embed_u8)(word >> 8);
    for (embed_word k = 0; k < vlen; k++)
    {
        buf[i++] = value[k];
    }
    for (int k = 0; k < 4; k++)
    {
        buf[i++] = CMD_FTR[k];
    }
    Hmmd.n = i;
}

static void hmmd_cmd_open(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Hmmd.cmd_open_args.buf;
    embed_word cap = Hmmd.cmd_open_args.cap;

    static const embed_u8 v[2] = {0x01, 0x00}; // value 0x0001
    Hmmd.cmd_build_args.buf = buf;
    Hmmd.cmd_build_args.cap = cap;
    Hmmd.cmd_build_args.word = 0x00FF;
    Hmmd.cmd_build_args.value = v;
    Hmmd.cmd_build_args.vlen = 2;
    hmmd_cmd_build(work);
}

static void hmmd_cmd_close(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Hmmd.cmd_close_args.buf;
    embed_word cap = Hmmd.cmd_close_args.cap;

    Hmmd.cmd_build_args.buf = buf;
    Hmmd.cmd_build_args.cap = cap;
    Hmmd.cmd_build_args.word = 0x00FE;
    Hmmd.cmd_build_args.value = EMBED_NULL;
    Hmmd.cmd_build_args.vlen = 0;
    hmmd_cmd_build(work);
}

static void hmmd_cmd_read_firmware(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Hmmd.cmd_read_firmware_args.buf;
    embed_word cap = Hmmd.cmd_read_firmware_args.cap;

    Hmmd.cmd_build_args.buf = buf;
    Hmmd.cmd_build_args.cap = cap;
    Hmmd.cmd_build_args.word = 0x0000;
    Hmmd.cmd_build_args.value = EMBED_NULL;
    Hmmd.cmd_build_args.vlen = 0;
    hmmd_cmd_build(work);
}

static void hmmd_cmd_read_serial(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Hmmd.cmd_read_serial_args.buf;
    embed_word cap = Hmmd.cmd_read_serial_args.cap;

    Hmmd.cmd_build_args.buf = buf;
    Hmmd.cmd_build_args.cap = cap;
    Hmmd.cmd_build_args.word = 0x0011;
    Hmmd.cmd_build_args.value = EMBED_NULL;
    Hmmd.cmd_build_args.vlen = 0;
    hmmd_cmd_build(work);
}

static void hmmd_cmd_read_config(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Hmmd.cmd_read_config_args.buf;
    embed_word cap = Hmmd.cmd_read_config_args.cap;

    Hmmd.cmd_build_args.buf = buf;
    Hmmd.cmd_build_args.cap = cap;
    Hmmd.cmd_build_args.word = 0x0008;
    Hmmd.cmd_build_args.value = EMBED_NULL;
    Hmmd.cmd_build_args.vlen = 0;
    hmmd_cmd_build(work);
}

static void hmmd_cmd_read_register(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Hmmd.cmd_read_register_args.buf;
    embed_word cap = Hmmd.cmd_read_register_args.cap;
    const embed_u8 *value = Hmmd.cmd_read_register_args.value;
    embed_word vlen = Hmmd.cmd_read_register_args.vlen;

    Hmmd.cmd_build_args.buf = buf;
    Hmmd.cmd_build_args.cap = cap;
    Hmmd.cmd_build_args.word = 0x0002;
    Hmmd.cmd_build_args.value = value;
    Hmmd.cmd_build_args.vlen = vlen;
    hmmd_cmd_build(work);
}

// --- command-ACK decoding --------------------------------------------------

static void hmmd_parse_ack(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *f = Hmmd.parse_ack_args.frame;
    embed_word len = Hmmd.parse_ack_args.len;
    HmmdAck *out = Hmmd.parse_ack_args.out;

    // layout: four header bytes, two length bytes, two command-word bytes, optional data, four footer bytes
    if (!f || !out || len < 12)
    {
        Hmmd.ok = EMBED_FALSE;
        return;
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = f, .other = CMD_HDR, .bytes = 4) != 0)
    {
        Hmmd.ok = EMBED_FALSE;
        return;
    }
    embed_word dl = (embed_word)rd16(f + 4); // command word + data
    if (dl < 2 || len != 4 + 2 + dl + 4)
    {
        Hmmd.ok = EMBED_FALSE;
        return; // the declared length must account for exactly this frame
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = f + 6 + dl, .other = CMD_FTR, .bytes = 4) != 0)
    {
        Hmmd.ok = EMBED_FALSE;
        return;
    }
    out->command = rd16(f + 6);
    out->payload_len = dl - 2;
    out->payload = out->payload_len ? f + 8 : EMBED_NULL;
    Hmmd.ok = EMBED_TRUE;
}

static void hmmd_ack_matches(const embed_u8 *work)
{
    (void)work;
    const HmmdAck *ack = Hmmd.ack_matches_args.ack;
    embed_u16 word = Hmmd.ack_matches_args.word;

    Hmmd.ok = ack && (embed_u8)(ack->command & 0xFF) == (embed_u8)(word & 0xFF);
}

// ---------------------------------------------------------------------------
// UART binding
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_BUS

static void hmmd_begin(embed_u8 *work)
{
    int rx_pin = Hmmd.begin_args.rx_pin;
    int tx_pin = Hmmd.begin_args.tx_pin;

    Hmmd.stream_reset_args.s = &HMMD_CTX(work)->stream;
    hmmd_stream_reset(work);
    HMMD_CTX(work)->have = EMBED_FALSE;
    Hmmd.ok = protocore_uart_begin((embed_u8)PROTOCORE_HMMD_UART, PROTOCORE_HMMD_BAUD, rx_pin, tx_pin);
}

static void hmmd_poll(embed_u8 *work)
{

    embed_bool fresh = EMBED_FALSE;
    embed_word n =
        protocore_uart_read((embed_u8)PROTOCORE_HMMD_UART, HMMD_CTX(work)->rx, EMBED_SIZEOF(HMMD_CTX(work)->rx), 0);
    for (embed_word i = 0; i < n; i++)
    {
        HmmdReport r;
        Hmmd.stream_push_args.s = &HMMD_CTX(work)->stream;
        Hmmd.stream_push_args.byte = HMMD_CTX(work)->rx[i];
        Hmmd.stream_push_args.out = &r;
        hmmd_stream_push(work);
        Hmmd.stream_push_args.out = EMBED_NULL;
        if (Hmmd.ok)
        {
            HMMD_CTX(work)->last = r;
            HMMD_CTX(work)->have = EMBED_TRUE;
            fresh = EMBED_TRUE;
        }
    }
    Hmmd.ok = fresh;
}

static void hmmd_last(embed_u8 *work)
{

    Hmmd.report = HMMD_CTX(work)->have ? &HMMD_CTX(work)->last : EMBED_NULL;
}

#else // no bus seam: the host tests cover the codec above, and these three answer "nothing here"

// These are the same three entries that the table binds, and not a second API beside it. A build with PROTOCORE_HAS_BUS
// at 0 compiles this arm, and native_hmmd_nobus is that build.

static void hmmd_begin(embed_u8 *work)
{
    // The stream still resets: the reassembler is pure. Thus a caller that pushes captured bytes at
    // it after begin() gets the same answers here as it does with a radio wired up.
    Hmmd.stream_reset_args.s = &HMMD_CTX(work)->stream;
    hmmd_stream_reset(work);
    HMMD_CTX(work)->have = EMBED_FALSE;
    Hmmd.ok = EMBED_FALSE; // no UART is open, and no caller may act as though one is
}

static void hmmd_poll(embed_u8 *work)
{
    (void)work;
    Hmmd.ok = EMBED_FALSE; // nothing to read from
}

static void hmmd_last(embed_u8 *work)
{
    // Only a poll of the UART keeps a report, and this arm has no UART. Thus there is never a last report.
    (void)work;
    Hmmd.report = EMBED_NULL;
}

#endif // PROTOCORE_HAS_BUS

HmmdNs Hmmd = {.parse_report = hmmd_parse_report,
               .stream_reset = hmmd_stream_reset,
               .stream_push = hmmd_stream_push,
               .present = hmmd_present,
               .distance_cm = hmmd_distance_cm,
               .cmd_build = hmmd_cmd_build,
               .cmd_open = hmmd_cmd_open,
               .cmd_close = hmmd_cmd_close,
               .cmd_read_firmware = hmmd_cmd_read_firmware,
               .cmd_read_serial = hmmd_cmd_read_serial,
               .cmd_read_config = hmmd_cmd_read_config,
               .cmd_read_register = hmmd_cmd_read_register,
               .parse_ack = hmmd_parse_ack,
               .ack_matches = hmmd_ack_matches,
               .begin = hmmd_begin,
               .poll = hmmd_poll,
               .last = hmmd_last};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HMMD
