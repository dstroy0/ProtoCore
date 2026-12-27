// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ld2410.c
 * @brief HLK-LD2410 mmWave radar codec - implementation. See ld2410.h.
 *
 * The frame layout of the Hi-Link serial protocol. Lengths and distances are little-endian.
 *
 * ```
 *   report:  F4 F3 F2 F1 | len(2) | type | AA | state | mv_cm(2) mv_e | st_cm(2) st_e |
 *            protocore_cm(2) | [engineering: maxMvGate maxStGate mvE[9] stE[9] light out] |
 *            55 | check | F8 F7 F6 F5     (len = 0x0D basic, 0x23 engineering)
 *   command: FD FC FB FA | len(2) | word(2) | [value] | 04 03 02 01
 * ```
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_LD2410

#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/ld2410/ld2410.h"
#if PROTOCORE_HAS_BUS
#include "server/peripherals/uart/uart.h" // the shared UART owner
#endif

EMBED_BEGIN_DECLS

// --- the borrow, carved above the capability gate ---------------------------
//
// The borrow is the MODULE's and not the seam's. Thus it has the same size, offset and alignment
// with a UART and without one. protocore_ld2410_span() gives the bytes in each build. Thus the borrow
// stays outside `#if PROTOCORE_HAS_BUS`.

// Bytes taken from the UART per poll. A report frame is far shorter. Thus one poll carries at least
// a whole frame and the read stays bounded (SRC_LAW rule 5).
#define LD2410_RX_CHUNK 64

// Widest command frame this driver builds: header, length, word, value and footer.
#define LD2410_CMD_MAX 16

// All LD2410 UART-binding state, in one instance with internal linkage. It holds the frame stream
// assembler, the last decoded report, the have-report flag, the receive chunk and the command frame.
// Thus it is one named owner, and no other translation unit reaches it. The request path fills both
// buffers. Thus they are members and not locals.
typedef struct
{
    Ld2410Stream stream;
    Ld2410Report last;
    embed_bool have;
    embed_u8 rx[LD2410_RX_CHUNK];
    embed_u8 cmd[LD2410_CMD_MAX];
} Ld2410Ctx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define LD2410_OFF_CTX 0u
EMBED_STATIC_ASSERT(LD2410_OFF_CTX + EMBED_SIZEOF(Ld2410Ctx) <= PROTOCORE_LD2410_BORROW,
                    "PROTOCORE_LD2410_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(LD2410_OFF_CTX % EMBED_ALIGNOF(Ld2410Ctx) == 0,
                    "LD2410_OFF_CTX is not a multiple of alignof(Ld2410Ctx) - LD2410_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define LD2410_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const Ld2410Ctx *)(const void *)((w) + LD2410_OFF_CTX),                                     \
        default: (Ld2410Ctx *)(void *)((w) + LD2410_OFF_CTX))

static const embed_u8 HDR[4] = {0xF4, 0xF3, 0xF2, 0xF1};
static const embed_u8 FTR[4] = {0xF8, 0xF7, 0xF6, 0xF5};
static const embed_u8 CMD_HDR[4] = {0xFD, 0xFC, 0xFB, 0xFA};
static const embed_u8 CMD_FTR[4] = {0x04, 0x03, 0x02, 0x01};

static const embed_u16 LEN_BASIC = 13;       // payload length for a basic target frame
static const embed_u16 LEN_ENGINEERING = 35; // ... and for an engineering-mode frame

static embed_u16 rd16(const embed_u8 *p)
{
    // Explicit cast narrows the sum of two octets, which holds 16 bits
    return (embed_u16)((embed_u32)p[0] | ((embed_u32)p[1] << 8));
}

// Build one command frame; returns its length or 0 if @p cap is too small.
static embed_word cmd_frame(embed_u8 *buf, embed_word cap, embed_u16 word, const embed_u8 *val, embed_word vlen)
{
    embed_word need = 4 + 2 + 2 + vlen + 4;
    if (!buf || cap < need)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf, .src = CMD_HDR, .bytes = 4u);
    embed_u16 dl = (embed_u16)(2 + vlen);
    buf[4] = (embed_u8)(dl & 0xFF);
    buf[5] = (embed_u8)(dl >> 8);
    buf[6] = (embed_u8)(word & 0xFF);
    buf[7] = (embed_u8)(word >> 8);
    if (vlen)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 8, .src = val, .bytes = vlen);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + 8 + vlen, .src = CMD_FTR, .bytes = 4u);
    return need;
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_LD2410_BORROW persistent bytes
} Ld2410OwnCtx;
static Ld2410OwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ld2410_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_LD2410_BORROW));
LocusCarcerum(ld2410_span_site, MMGR_MINIMUM_SECURITY(ld2410_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ld2410_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span =
            (embed_u8 *)protocore_plain_persist_from(&ld2410_span_site.ld2410_span_cells, PROTOCORE_LD2410_BORROW);
    }
    return s_own.span;
}

// The entries that this file calls before their definitions.
static void ld2410_cmd_config_enable(const embed_u8 *work);
static void ld2410_cmd_config_end(const embed_u8 *work);
static void ld2410_cmd_engineering(const embed_u8 *work);
static void ld2410_cmd_restart(const embed_u8 *work);
static void ld2410_parse_report(const embed_u8 *work);
static void ld2410_stream_push(const embed_u8 *work);
static void ld2410_stream_reset(const embed_u8 *work);

static void ld2410_parse_report(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *f = Ld2410.parse_report_args.frame;
    embed_word len = Ld2410.parse_report_args.len;
    Ld2410Report *out = Ld2410.parse_report_args.out;

    if (!f || !out || len < (embed_word)(6 + LEN_BASIC + 4))
    {
        Ld2410.ok = EMBED_FALSE;
        return;
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = f, .other = HDR, .bytes = 4) != 0)
    {
        Ld2410.ok = EMBED_FALSE;
        return;
    }
    embed_u16 dl = rd16(f + 4);
    if ((embed_word)(6 + dl + 4) != len)
    {
        Ld2410.ok = EMBED_FALSE;
        return; // length field must frame the buffer exactly
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = f + 6 + dl, .other = FTR, .bytes = 4) != 0)
    {
        Ld2410.ok = EMBED_FALSE;
        return;
    }

    const embed_u8 *p = f + 6;
    Ld2410Report r;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &r, .val = 0, .bytes = EMBED_SIZEOF(r));
    if (p[0] == 0x02)
    {
        if (dl != LEN_BASIC)
        {
            Ld2410.ok = EMBED_FALSE;
            return;
        }
        r.engineering = 0;
    }
    else if (p[0] == 0x01)
    {
        if (dl != LEN_ENGINEERING)
        {
            Ld2410.ok = EMBED_FALSE;
            return;
        }
        r.engineering = 1;
    }
    else
    {
        Ld2410.ok = EMBED_FALSE;
        return; // unknown data type
    }
    if (p[1] != 0xAA)
    {
        Ld2410.ok = EMBED_FALSE;
        return; // intra-frame head marker
    }

    r.state = p[2];
    r.moving_cm = rd16(p + 3);
    r.moving_energy = p[5];
    r.static_cm = rd16(p + 6);
    r.static_energy = p[8];
    r.detect_cm = rd16(p + 9);

    if (r.engineering)
    {
        r.max_moving_gate = p[11];
        r.max_static_gate = p[12];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r.moving_gate_energy, .src = p + 13, .bytes = LD2410_MAX_GATES);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r.static_gate_energy, .src = p + 22, .bytes = LD2410_MAX_GATES);
        r.light = p[31];
        r.out_pin = p[32];
        if (p[33] != 0x55)
        {
            Ld2410.ok = EMBED_FALSE;
            return; // tail
        }
    }
    else if (p[11] != 0x55)
    {
        Ld2410.ok = EMBED_FALSE;
        return; // tail
    }
    *out = r;
    Ld2410.ok = EMBED_TRUE;
}

static void ld2410_stream_reset(const embed_u8 *work)
{
    (void)work;
    Ld2410Stream *s = Ld2410.stream_reset_args.s;

    s->pos = 0;
    s->total = 0;
    s->hdr_match = 0;
    s->phase = 0;
}

static void ld2410_stream_push(const embed_u8 *work)
{
    (void)work;
    Ld2410Stream *s = Ld2410.stream_push_args.s;
    embed_u8 b = Ld2410.stream_push_args.byte;
    Ld2410Report *out = Ld2410.stream_push_args.out;

    switch (s->phase)
    {
    case 0: // sync on the 4-byte header (bytes are distinct. Thus resync restarts at most at [0])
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
            s->hdr_match = (embed_u8)(b == HDR[0]); // Explicit cast narrows the 0 or 1 of the compare to the count
            if (s->hdr_match)
            {
                s->buf[0] = b;
            }
        }
        Ld2410.ok = EMBED_FALSE;
        return;
    case 1: // little-endian length field
        s->buf[s->pos++] = b;
        if (s->pos == 6)
        {
            // Widen before the compare: 6 + 0xFFFF + 4 wraps a embed_u16, and the guard then fails.
            embed_u32 total = 6u + (embed_u32)rd16(s->buf + 4) + 4u;
            if (total > LD2410_FRAME_MAX)
            {
                Ld2410.stream_reset_args.s = s;
                ld2410_stream_reset(work); // absurd length: drop and resync
                Ld2410.ok = EMBED_FALSE;
                return;
            }
            s->total = (embed_u16)total;
            s->phase = 2;
        }
        Ld2410.ok = EMBED_FALSE;
        return;
    default: // body + footer
        s->buf[s->pos++] = b;
        if (s->pos >= s->total)
        {
            Ld2410.parse_report_args.frame = s->buf;
            Ld2410.parse_report_args.len = s->total;
            Ld2410.parse_report_args.out = out;
            ld2410_parse_report(work);
            Ld2410.parse_report_args.out = EMBED_NULL;
            embed_bool ok = Ld2410.ok;
            Ld2410.stream_reset_args.s = s;
            ld2410_stream_reset(work);
            Ld2410.ok = ok;
            return;
        }
        Ld2410.ok = EMBED_FALSE;
        return;
    }
}

static void ld2410_present(const embed_u8 *work)
{
    (void)work;
    const Ld2410Report *r = Ld2410.present_args.r;

    Ld2410.ok = r && r->state != LD2410_STATE_NONE;
}

static void ld2410_distance_cm(const embed_u8 *work)
{
    (void)work;
    const Ld2410Report *r = Ld2410.distance_cm_args.r;

    if (!r)
    {
        Ld2410.cm = 0;
        return;
    }
    if (r->state == LD2410_STATE_MOVING || r->state == LD2410_STATE_BOTH)
    {
        Ld2410.cm = r->moving_cm;
        return;
    }
    if (r->state == LD2410_STATE_STATIC)
    {
        Ld2410.cm = r->static_cm;
        return;
    }
    Ld2410.cm = 0;
}

static void ld2410_cmd_config_enable(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Ld2410.cmd_config_enable_args.buf;
    embed_word cap = Ld2410.cmd_config_enable_args.cap;

    static const embed_u8 v[2] = {0x01, 0x00}; // value 0x0001
    Ld2410.n = cmd_frame(buf, cap, 0x00FF, v, 2);
}
static void ld2410_cmd_config_end(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Ld2410.cmd_config_end_args.buf;
    embed_word cap = Ld2410.cmd_config_end_args.cap;

    Ld2410.n = cmd_frame(buf, cap, 0x00FE, EMBED_NULL, 0);
}
static void ld2410_cmd_engineering(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Ld2410.cmd_engineering_args.buf;
    embed_word cap = Ld2410.cmd_engineering_args.cap;
    embed_bool on = Ld2410.cmd_engineering_args.on;

    embed_u16 word = 0x0063; // close engineering mode
    if (on)
    {
        word = 0x0062; // open engineering mode
    }
    Ld2410.n = cmd_frame(buf, cap, word, EMBED_NULL, 0);
}
static void ld2410_cmd_restart(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Ld2410.cmd_restart_args.buf;
    embed_word cap = Ld2410.cmd_restart_args.cap;

    Ld2410.n = cmd_frame(buf, cap, 0x00A3, EMBED_NULL, 0);
}

// --- LD2410B-only ----------------------------------------------------------
static void ld2410_cmd_bluetooth(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Ld2410.cmd_bluetooth_args.buf;
    embed_word cap = Ld2410.cmd_bluetooth_args.cap;
    embed_bool on = Ld2410.cmd_bluetooth_args.on;

    static const embed_u8 BT_ON[2] = {0x01, 0x00};  // value 0x0001: on
    static const embed_u8 BT_OFF[2] = {0x00, 0x00}; // value 0x0000: off
    const embed_u8 *value = BT_OFF;
    if (on)
    {
        value = BT_ON;
    }
    Ld2410.n = cmd_frame(buf, cap, 0x00A4, value, 2);
}

static void ld2410_cmd_get_mac(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Ld2410.cmd_get_mac_args.buf;
    embed_word cap = Ld2410.cmd_get_mac_args.cap;

    static const embed_u8 v[2] = {0x01, 0x00}; // value 0x0001
    Ld2410.n = cmd_frame(buf, cap, 0x00A5, v, 2);
}

static void ld2410_cmd_set_bt_password(const embed_u8 *work)
{
    (void)work;
    embed_u8 *buf = Ld2410.cmd_set_bt_password_args.buf;
    embed_word cap = Ld2410.cmd_set_bt_password_args.cap;
    const char *password = Ld2410.cmd_set_bt_password_args.password;

    if (!password)
    {
        Ld2410.n = 0;
        return;
    }
    // Exactly 6 octets, natural order - the spec's worked example sends "HiLink" as 48 69 4C 69 6E 6B.
    // Explicit cast reads the 6 chars of the password as the octets that go on the wire, with no change of width.
    Ld2410.n = cmd_frame(buf, cap, 0x00A9, (const embed_u8 *)password, 6);
}

// --- command-ACK decoding --------------------------------------------------
static void ld2410_parse_ack(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *f = Ld2410.parse_ack_args.frame;
    embed_word len = Ld2410.parse_ack_args.len;
    Ld2410Ack *out = Ld2410.parse_ack_args.out;

    // layout: four header bytes, two length bytes, two command-word bytes, two status bytes, optional data, four footer
    // bytes
    if (!f || !out || len < 14)
    {
        Ld2410.ok = EMBED_FALSE;
        return;
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = f, .other = CMD_HDR, .bytes = 4u) != 0)
    {
        Ld2410.ok = EMBED_FALSE;
        return;
    }
    embed_word dl = (embed_word)f[4] | ((embed_word)f[5] << 8); // intra-frame length: word + status + data
    if (dl < 4 || len != 4 + 2 + dl + 4)
    {
        Ld2410.ok = EMBED_FALSE;
        return; // the declared length must account for exactly this frame
    }
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = f + 6 + dl, .other = CMD_FTR, .bytes = 4u) != 0)
    {
        Ld2410.ok = EMBED_FALSE;
        return;
    }
    out->command = (embed_u16)((embed_u16)f[6] | ((embed_u16)f[7] << 8));
    out->status = (embed_u16)((embed_u16)f[8] | ((embed_u16)f[9] << 8));
    out->payload_len = dl - 4;
    out->payload = EMBED_NULL; // an ACK with no data carries no payload
    if (out->payload_len)
    {
        out->payload = f + 10;
    }
    Ld2410.ok = EMBED_TRUE;
}

static void ld2410_ack_ok(const embed_u8 *work)
{
    (void)work;
    const Ld2410Ack *ack = Ld2410.ack_ok_args.ack;

    Ld2410.ok = ack && ack->status == 0;
}

static void ld2410_ack_mac(const embed_u8 *work)
{
    (void)work;
    const Ld2410Ack *ack = Ld2410.ack_mac_args.ack;
    embed_u8 *mac = Ld2410.ack_mac_args.mac;

    if (!ack || !mac || ack->command != 0x01A5 || ack->status != 0 || ack->payload_len < 6 || !ack->payload)
    {
        Ld2410.ok = EMBED_FALSE;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac, .src = ack->payload, .bytes = 6u);
    Ld2410.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// UART binding
// ---------------------------------------------------------------------------

#if PROTOCORE_HAS_BUS

static void ld2410_begin(embed_u8 *work)
{
    int rx_pin = Ld2410.begin_args.rx_pin;
    int tx_pin = Ld2410.begin_args.tx_pin;

    Ld2410.stream_reset_args.s = &LD2410_CTX(work)->stream;
    ld2410_stream_reset(work);
    LD2410_CTX(work)->have = EMBED_FALSE;
    Ld2410.ok = protocore_uart_begin((embed_u8)PROTOCORE_LD2410_UART, PROTOCORE_LD2410_BAUD, rx_pin, tx_pin);
}

static void ld2410_poll(embed_u8 *work)
{

    embed_bool fresh = EMBED_FALSE;
    embed_word n = protocore_uart_read((embed_u8)PROTOCORE_LD2410_UART, LD2410_CTX(work)->rx,
                                       EMBED_SIZEOF(LD2410_CTX(work)->rx), 0);
    for (embed_word i = 0; i < n; i++)
    {
        Ld2410Report r;
        Ld2410.stream_push_args.s = &LD2410_CTX(work)->stream;
        Ld2410.stream_push_args.byte = LD2410_CTX(work)->rx[i];
        Ld2410.stream_push_args.out = &r;
        ld2410_stream_push(work);
        Ld2410.stream_push_args.out = EMBED_NULL;
        if (Ld2410.ok)
        {
            LD2410_CTX(work)->last = r;
            LD2410_CTX(work)->have = EMBED_TRUE;
            fresh = EMBED_TRUE;
        }
    }
    Ld2410.ok = fresh;
}

static void ld2410_last(embed_u8 *work)
{
    Ld2410.report = EMBED_NULL; // no report yet
    if (LD2410_CTX(work)->have)
    {
        Ld2410.report = &LD2410_CTX(work)->last;
    }
}

// A configuration change is three frames: open the config window, carry the change, close it.
// The sequence builds each into the owned command buffer, and sends it before it builds the next.
// The widest frame of these sequences is 14 octets: header 4, length 2, word 2, value 2 and footer 4. The assert
// holds the buffer above that. Thus each build gives a length above 0.
EMBED_STATIC_ASSERT(LD2410_CMD_MAX >= 14u, "the LD2410 command buffer must hold a frame with a 2-octet value");
static embed_bool send_cmd(embed_u8 *work, embed_word n)
{
    return protocore_uart_write((embed_u8)PROTOCORE_LD2410_UART, LD2410_CTX(work)->cmd, n);
}

static void ld2410_set_engineering(embed_u8 *work)
{
    embed_bool on = Ld2410.set_engineering_args.on;

    Ld2410.cmd_config_enable_args.buf = LD2410_CTX(work)->cmd;
    Ld2410.cmd_config_enable_args.cap = EMBED_SIZEOF(LD2410_CTX(work)->cmd);
    ld2410_cmd_config_enable(work);
    embed_bool ok = send_cmd(work, Ld2410.n);
    Ld2410.cmd_engineering_args.buf = LD2410_CTX(work)->cmd;
    Ld2410.cmd_engineering_args.cap = EMBED_SIZEOF(LD2410_CTX(work)->cmd);
    Ld2410.cmd_engineering_args.on = on;
    ld2410_cmd_engineering(work);
    ok &= send_cmd(work, Ld2410.n);
    Ld2410.cmd_config_end_args.buf = LD2410_CTX(work)->cmd;
    Ld2410.cmd_config_end_args.cap = EMBED_SIZEOF(LD2410_CTX(work)->cmd);
    ld2410_cmd_config_end(work);
    ok &= send_cmd(work, Ld2410.n);
    Ld2410.ok = ok;
}

static void ld2410_restart(embed_u8 *work)
{

    Ld2410.cmd_config_enable_args.buf = LD2410_CTX(work)->cmd;
    Ld2410.cmd_config_enable_args.cap = EMBED_SIZEOF(LD2410_CTX(work)->cmd);
    ld2410_cmd_config_enable(work);
    embed_bool ok = send_cmd(work, Ld2410.n);
    Ld2410.cmd_restart_args.buf = LD2410_CTX(work)->cmd;
    Ld2410.cmd_restart_args.cap = EMBED_SIZEOF(LD2410_CTX(work)->cmd);
    ld2410_cmd_restart(work);
    ok &= send_cmd(work, Ld2410.n);
    Ld2410.cmd_config_end_args.buf = LD2410_CTX(work)->cmd;
    Ld2410.cmd_config_end_args.cap = EMBED_SIZEOF(LD2410_CTX(work)->cmd);
    ld2410_cmd_config_end(work);
    ok &= send_cmd(work, Ld2410.n);
    Ld2410.ok = ok;
}

#else // no bus seam: the host tests cover the codec above, and these five answer "nothing here"

// These are the same five entries that the table binds, and not a second API beside it. A build with PROTOCORE_HAS_BUS
// at 0 compiles this arm, and native_ld2410_nobus is that build.

static void ld2410_begin(embed_u8 *work)
{
    // The stream still resets: the reassembler is pure. Thus a caller that pushes captured bytes at
    // it after begin() gets the same answers here as it does with a radio wired up.
    Ld2410.stream_reset_args.s = &LD2410_CTX(work)->stream;
    ld2410_stream_reset(work);
    LD2410_CTX(work)->have = EMBED_FALSE;
    Ld2410.ok = EMBED_FALSE; // no UART is open, and no caller may act as though one is
}

static void ld2410_poll(embed_u8 *work)
{
    (void)work;
    Ld2410.ok = EMBED_FALSE; // nothing to read from
}

static void ld2410_last(embed_u8 *work)
{
    // Only a poll of the UART keeps a report, and this arm has no UART. Thus there is never a last report.
    (void)work;
    Ld2410.report = EMBED_NULL;
}

static void ld2410_set_engineering(embed_u8 *work)
{
    (void)work;
    Ld2410.ok = EMBED_FALSE; // the three config frames build fine; there is nowhere to send them
}

static void ld2410_restart(embed_u8 *work)
{
    (void)work;
    Ld2410.ok = EMBED_FALSE;
}

#endif // PROTOCORE_HAS_BUS

Ld2410Ns Ld2410 = {.parse_report = ld2410_parse_report,
                   .stream_reset = ld2410_stream_reset,
                   .stream_push = ld2410_stream_push,
                   .present = ld2410_present,
                   .distance_cm = ld2410_distance_cm,
                   .cmd_config_enable = ld2410_cmd_config_enable,
                   .cmd_config_end = ld2410_cmd_config_end,
                   .cmd_engineering = ld2410_cmd_engineering,
                   .cmd_restart = ld2410_cmd_restart,
                   .cmd_bluetooth = ld2410_cmd_bluetooth,
                   .cmd_get_mac = ld2410_cmd_get_mac,
                   .cmd_set_bt_password = ld2410_cmd_set_bt_password,
                   .parse_ack = ld2410_parse_ack,
                   .ack_ok = ld2410_ack_ok,
                   .ack_mac = ld2410_ack_mac,
                   .begin = ld2410_begin,
                   .poll = ld2410_poll,
                   .last = ld2410_last,
                   .set_engineering = ld2410_set_engineering,
                   .restart = ld2410_restart};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LD2410
