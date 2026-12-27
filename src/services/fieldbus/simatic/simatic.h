// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file simatic.h
 * @brief Siemens SIMATIC serial point-to-point link (PROTOCORE_ENABLE_SIMATIC) - the 3964R link protocol +
 *        the RK512 computer-link telegrams, zero-heap.
 *
 * This is the Siemens point-to-point link for a serial line. It has two layers.
 *
 * The 3964R layer is a half-duplex link protocol of the CP 341, CP 441, CP 524 and CP 525 modules.
 * A block has this form on the wire:
 * @code
 *   STX <data, each DLE two times> DLE ETX [BCC]
 * @endcode
 * The sender gives STX, and the receiver answers DLE when it is ready. The sender then gives the block. The
 * receiver answers DLE for a good block and NAK for a bad one. When both stations give STX at one time, the
 * station of low priority yields.
 *
 * The "R" variant adds a BCC at the end. The BCC is the XOR (even parity) of each character after STX, up to
 * the DLE ETX with it. A DLE (0x10) in the payload goes out two times. The pair gives 0 to the XOR. Thus it does
 * not change the BCC.
 *
 * The RK512 layer puts telegrams with a fixed header into the 3964R blocks. SEND writes words to the partner,
 * and FETCH reads words from it. A telegram names a data block, a flag area or an I/O area with a number, a
 * word offset and a count. The words are big-endian.
 *
 * The suite native_simatic compares this module with an independent Python peer. The application owns the
 * RS-232 or RS-485 UART. The source is two Siemens manuals of the CP modules: "3964(R) transmission protocol"
 * and "RK 512 computer link".
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SIMATIC_H
#define PROTOCORE_SIMATIC_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SIMATIC

EMBED_BEGIN_DECLS

// PROTOCORE_SIMATIC_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its arena. A
// caller takes them once, and passes the pointer to every call. This module alone sets their layout, and this
// file never names it.

// 3964R control characters (wire bytes).
#define SIMATIC_STX 0x02
#define SIMATIC_DLE 0x10
#define SIMATIC_ETX 0x03
#define SIMATIC_NAK 0x15

// 3964R retry limits: Siemens RepetitionAttempts and BuildupAttempts, both default 6.
#define SIMATIC_MAX_BLOCK_RETRY 6
#define SIMATIC_MAX_CONN_RETRY 6

/** @brief Link state (one job in flight; half-duplex). */
EMBED_ENUM_BYTE(Simatic3964State,
                SIMATIC3964_STATE_IDLE,          ///< nothing in flight
                SIMATIC3964_STATE_TX_AWAIT_CONN, ///< STX is out, and the connect DLE comes next (QVZ)
                SIMATIC3964_STATE_TX_AWAIT_END,  ///< the block is out, and a DLE or NAK comes next (QVZ)
                SIMATIC3964_STATE_RX_COLLECT     ///< the block of the partner comes in (ZVZ for each octet)
);

/** @brief Sink for one outbound byte (the state machine writes to the UART through this). */
typedef void (*Simatic3964TxFn)(void *user, embed_u8 byte);

/** @brief Delivery of a fully received, check-valid block payload. */
typedef void (*Simatic3964RxFn)(void *user, const embed_u8 *data, embed_word len);

/**
 * @brief The owner of a 3964R link. All the state of the link is in this one context, with the buffers of both
 *        directions. Each callback gets @p user.
 */
typedef struct
{
    Simatic3964State state;
    embed_bool high_priority; ///< the priority bit; on an STX collision the low-priority side yields to receive
    embed_bool withdrawn;     ///< txbuf has a block that a collision took back, and it goes after the receive
    embed_bool with_bcc;      ///< the "R" (BCC) variant
    Simatic3964TxFn tx;       ///< outbound-byte sink
    Simatic3964RxFn rx;       ///< received-block delivery
    void *user;               ///< passed to tx / rx

    embed_u8 txbuf[PROTOCORE_SIMATIC_BLOCK_MAX]; ///< the block body that goes out, also for each retry
    embed_word txlen;
    embed_u8 rxbuf[PROTOCORE_SIMATIC_BLOCK_MAX]; ///< the inbound block body, with each DLE pair
    embed_word rxpos;

    embed_u8 block_retries; ///< block resends this connection (max 6)
    embed_u8 conn_retries;  ///< connection reattempts (max 6)
    embed_u32 deadline_ms;  ///< QVZ (handshake) / ZVZ (inter-char) expiry
    embed_bool prev_dle;    ///< rx terminator scan: previous rx byte was an un-paired DLE
    embed_bool await_bcc;   ///< rx: DLE ETX seen, the next byte is the BCC (R variant)
} Simatic3964Ctx;

/** @brief RK512 job / telegram identifier (the "Kennung" command byte). */
EMBED_ENUM_BYTE(Rk512Cmd,
                RK512_CMD_SEND = 0x00,    ///< write words to the partner
                RK512_CMD_FETCH = 0x01,   ///< read words from the partner
                RK512_CMD_REACTION = 0x02 ///< the partner's reaction (acknowledge) telegram
);

/** @brief RK512 memory area code (the operand area a job addresses). */
EMBED_ENUM_BYTE(Rk512Area,
                RK512_AREA_DB = 0x01, ///< data block (DBNR selects which)
                RK512_AREA_DX = 0x02, ///< extended data block
                RK512_AREA_MB = 0x03, ///< flag / marker (M)
                RK512_AREA_EB = 0x04, ///< process input image (E)
                RK512_AREA_AB = 0x05, ///< process output image (A)
                RK512_AREA_PB = 0x06, ///< peripheral / I-O
                RK512_AREA_ZB = 0x07, ///< counter (Z)
                RK512_AREA_TB = 0x08  ///< timer (T)
);

/** @brief A decoded RK512 header. */
typedef struct
{
    Rk512Cmd cmd;
    Rk512Area area;
    embed_u8 dbnr;   ///< data-block number (when area is DB/DX)
    embed_u16 addr;  ///< start word offset (DBADR)
    embed_u16 count; ///< word count (ANZ)
} Rk512Header;

/** @brief What bcc_3964r takes: data, len. */
typedef struct
{
    const embed_u8 *data;
    embed_word len;
} SimaticBcc3964rArgs;

/** @brief What build_block_3964r takes: buf, cap, data, len, with_bcc. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const embed_u8 *data;
    embed_word len;
    embed_bool with_bcc;
} SimaticBuildBlock3964rArgs;

/** @brief What parse_block_3964r takes: buf, len, with_bcc, out, ... */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    embed_bool with_bcc;
    embed_u8 *out;       ///< receives the de-stuffed payload
    embed_word out_cap;  ///< capacity of out
    embed_word *out_len; ///< receives the payload length
} SimaticParseBlock3964rArgs;

/** @brief What init_3964r takes: ctx, high_priority, with_bcc, tx, ... */
typedef struct
{
    Simatic3964Ctx *ctx;
    embed_bool high_priority;
    embed_bool with_bcc;
    Simatic3964TxFn tx;
    Simatic3964RxFn rx;
    void *user;
} SimaticInit3964rArgs;

/** @brief What send_3964r takes: ctx, data, len, now_ms. */
typedef struct
{
    Simatic3964Ctx *ctx;
    const embed_u8 *data;
    embed_word len;
    embed_u32 now_ms;
} SimaticSend3964rArgs;

/** @brief What rx_byte_3964r takes: ctx, b, now_ms. */
typedef struct
{
    Simatic3964Ctx *ctx;
    embed_u8 b;
    embed_u32 now_ms;
} SimaticRxByte3964rArgs;

/** @brief What tick_3964r takes: ctx, now_ms. */
typedef struct
{
    Simatic3964Ctx *ctx;
    embed_u32 now_ms;
} SimaticTick3964rArgs;

/** @brief What idle_3964r takes: ctx. */
typedef struct
{
    const Simatic3964Ctx *ctx;
} SimaticIdle3964rArgs;

/** @brief What build_send_rk512 takes: buf, cap, area, dbnr, addr, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    Rk512Area area;
    embed_u8 dbnr;
    embed_u16 addr;
    const embed_u16 *words;
    embed_u16 wcount;
} SimaticBuildSendRk512Args;

/** @brief What build_fetch_rk512 takes: buf, cap, area, dbnr, addr, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    Rk512Area area;
    embed_u8 dbnr;
    embed_u16 addr;
    embed_u16 wcount;
} SimaticBuildFetchRk512Args;

/** @brief What build_reaction_rk512 takes: buf, cap, status. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_u16 status;
} SimaticBuildReactionRk512Args;

/** @brief What parse_header_rk512 takes: buf, len, out. */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    Rk512Header *out;
} SimaticParseHeaderRk512Args;

/** @brief What parse_reaction_rk512 takes: buf, len, status, data, ... */
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    embed_u16 *status;
    const embed_u8 **data;
    embed_word *dlen;
} SimaticParseReactionRk512Args;

/**
 * @brief Siemens SIMATIC serial point-to-point link (PROTOCORE_ENABLE_SIMATIC) - the 3964R link protocol + the RK512
 * computer-link telegrams, zero-heap.
 *
 * A caller sets the members that a call takes, and starts it through ::Simatic with the bytes of its borrow. The
 * outcome is in the same handle.
 *
 * @code{.c}
 *   Simatic.bcc_3964r_args.data = ...;
 *   Simatic.bcc_3964r_args.len = ...;
 *   Simatic.bcc_3964r(work);
 *   // Result: Simatic.value
 * @endcode
 *
 * @var SimaticVars::bcc_3964r_args
 *                                   what bcc_3964r takes: data, len
 * @var SimaticVars::build_block_3964r_args
 *                                           what build_block_3964r takes: buf, cap, data, len, with_bcc
 * @var SimaticVars::parse_block_3964r_args
 *                                           what parse_block_3964r takes: buf, len, with_bcc, out,
 * @var SimaticVars::init_3964r_args
 *                                    what init_3964r takes: ctx, high_priority, with_bcc, tx,
 * @var SimaticVars::send_3964r_args
 *                                    what send_3964r takes: ctx, data, len, now_ms
 * @var SimaticVars::rx_byte_3964r_args
 *                                       what rx_byte_3964r takes: ctx, b, now_ms
 * @var SimaticVars::tick_3964r_args
 *                                    what tick_3964r takes: ctx, now_ms
 * @var SimaticVars::idle_3964r_args
 *                                    what idle_3964r takes: ctx
 * @var SimaticVars::build_send_rk512_args
 *                                          what build_send_rk512 takes: buf, cap, area, dbnr, addr,
 * @var SimaticVars::build_fetch_rk512_args
 *                                           what build_fetch_rk512 takes: buf, cap, area, dbnr, addr,
 * @var SimaticVars::build_reaction_rk512_args
 *                                              what build_reaction_rk512 takes: buf, cap, status
 * @var SimaticVars::parse_header_rk512_args
 *                                            what parse_header_rk512 takes: buf, len, out
 * @var SimaticVars::parse_reaction_rk512_args
 *                                              what parse_reaction_rk512 takes: buf, len, status, data,
 * @var SimaticVars::ok
 *                       true on a complete, check-valid block; false on bad framing, a lone ...
 * @var SimaticVars::value
 *                          the value a call reports
 * @var SimaticVars::n
 *                      octets written, or 0 on overflow / bad input
 * @var SimaticNs::bcc_3964r
 *                            3964R BCC: the longitudinal XOR (even parity) over len bytes at ...
 * @var SimaticNs::build_block_3964r
 *                                    build the 3964R block body: DLE-stuffed data, then DLE ETX, then ...
 * @var SimaticNs::parse_block_3964r
 *                                    parse + validate a 3964R block body (the bytes after STX): un-stuff ...
 * @var SimaticNs::init_3964r
 *                             initialize the link. high_priority: one end true, the other false ...
 * @var SimaticNs::send_3964r
 *                             start to send data (one job in flight). Gives STX and arms the ...
 * @var SimaticNs::rx_byte_3964r
 *                                feed one inbound byte at now_ms; drives the handshake / block ...
 * @var SimaticNs::tick_3964r
 *                             drive timeouts (QVZ/ZVZ) + retries; call periodically with the ...
 * @var SimaticNs::idle_3964r
 *                             true when no job is in flight and no block comes in
 * @var SimaticNs::build_send_rk512
 *                                   build a SEND telegram header + the wcount big-endian data words at ...
 * @var SimaticNs::build_fetch_rk512
 *                                    build a FETCH telegram header (no data words - the partner returns ...
 * @var SimaticNs::build_reaction_rk512
 *                                       build a reaction (acknowledge) telegram with its status (0 = ok)
 * @var SimaticNs::parse_header_rk512
 *                                     parse an RK512 header off a telegram. true on a complete, valid ...
 * @var SimaticNs::parse_reaction_rk512
 *                                       parse a reaction telegram: the status word, and (for a FETCH ...
 *
 * @c work is PROTOCORE_SIMATIC_BORROW bytes the CALLER took, at an address it knows. No pointer to it stays after the
 * call. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */
typedef struct
{
    SimaticBcc3964rArgs bcc_3964r_args;
    SimaticBuildBlock3964rArgs build_block_3964r_args;
    SimaticParseBlock3964rArgs parse_block_3964r_args;
    SimaticInit3964rArgs init_3964r_args;
    SimaticSend3964rArgs send_3964r_args;
    SimaticRxByte3964rArgs rx_byte_3964r_args;
    SimaticTick3964rArgs tick_3964r_args;
    SimaticIdle3964rArgs idle_3964r_args;
    SimaticBuildSendRk512Args build_send_rk512_args;
    SimaticBuildFetchRk512Args build_fetch_rk512_args;
    SimaticBuildReactionRk512Args build_reaction_rk512_args;
    SimaticParseHeaderRk512Args parse_header_rk512_args;
    SimaticParseReactionRk512Args parse_reaction_rk512_args;
    embed_bool ok;
    embed_u8 value;
    embed_word n;
} SimaticVars;

/** @brief The operands and the outcome. */
extern SimaticVars SimaticV;

/** @brief The entries. */
typedef struct
{
    void (*const bcc_3964r)(const embed_u8 *work);
    void (*const build_block_3964r)(const embed_u8 *work);
    void (*const parse_block_3964r)(embed_u8 *work);
    void (*const init_3964r)(const embed_u8 *work);
    void (*const send_3964r)(const embed_u8 *work);
    void (*const rx_byte_3964r)(embed_u8 *work);
    void (*const tick_3964r)(const embed_u8 *work);
    void (*const idle_3964r)(const embed_u8 *work);
    void (*const build_send_rk512)(const embed_u8 *work);
    void (*const build_fetch_rk512)(const embed_u8 *work);
    void (*const build_reaction_rk512)(const embed_u8 *work);
    void (*const parse_header_rk512)(const embed_u8 *work);
    void (*const parse_reaction_rk512)(const embed_u8 *work);
} SimaticNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SimaticV, or a region of the borrow at a fixed offset.
void protocore_simatic_bcc_3964r(const embed_u8 *work);
void protocore_simatic_build_block_3964r(const embed_u8 *work);
void protocore_simatic_parse_block_3964r(embed_u8 *work);
void protocore_simatic_init_3964r(const embed_u8 *work);
void protocore_simatic_send_3964r(const embed_u8 *work);
void protocore_simatic_rx_byte_3964r(embed_u8 *work);
void protocore_simatic_tick_3964r(const embed_u8 *work);
void protocore_simatic_idle_3964r(const embed_u8 *work);
void protocore_simatic_build_send_rk512(const embed_u8 *work);
void protocore_simatic_build_fetch_rk512(const embed_u8 *work);
void protocore_simatic_build_reaction_rk512(const embed_u8 *work);
void protocore_simatic_parse_header_rk512(const embed_u8 *work);
void protocore_simatic_parse_reaction_rk512(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Simatic.bcc_3964r(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SimaticNs Simatic __attribute__((unused)) = {
    .bcc_3964r = protocore_simatic_bcc_3964r,
    .build_block_3964r = protocore_simatic_build_block_3964r,
    .parse_block_3964r = protocore_simatic_parse_block_3964r,
    .init_3964r = protocore_simatic_init_3964r,
    .send_3964r = protocore_simatic_send_3964r,
    .rx_byte_3964r = protocore_simatic_rx_byte_3964r,
    .tick_3964r = protocore_simatic_tick_3964r,
    .idle_3964r = protocore_simatic_idle_3964r,
    .build_send_rk512 = protocore_simatic_build_send_rk512,
    .build_fetch_rk512 = protocore_simatic_build_fetch_rk512,
    .build_reaction_rk512 = protocore_simatic_build_reaction_rk512,
    .parse_header_rk512 = protocore_simatic_parse_header_rk512,
    .parse_reaction_rk512 = protocore_simatic_parse_reaction_rk512,
};

/**
 * @brief The PROTOCORE_SIMATIC_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_simatic_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SIMATIC

#endif // PROTOCORE_SIMATIC_H
