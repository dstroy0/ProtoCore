// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file bus_capture.h
 * @brief Wired field-bus listen-only capture (PROTOCORE_ENABLE_BUS_CAPTURE) - passive CAN sniffing.
 *
 * The wired counterpart to the Wi-Fi promiscuous tap: put the CAN controller in
 * **listen-only** mode - it receives and decodes every frame on the bus but never ACKs or
 * transmits. Thus it is invisible to the other nodes - and hand each frame to a sink. Wire the sink
 * into the forwarding plane (network_drivers/network/forward) to bridge captured CAN frames to another interface
 * (e.g. stream them to a wired collector over Ethernet), exactly like the Wi-Fi capture path.
 *
 * The pure piece is can_to_socketcan(): format a ::CanFrame as a 16-byte Linux **SocketCAN**
 * frame, which with the libpcap DLT_CAN_SOCKETCAN link type (shared/pcap/pcap.h) is a
 * capture Wireshark opens directly. The controller bring-up (listen-only) is the platform's
 * only and needs a CAN transceiver on the bus.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_BUS_CAPTURE_H
#define PROTOCORE_BUS_CAPTURE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_BUS_CAPTURE

#include "shared/can/can.h" // the complete type a public struct below holds by value

EMBED_BEGIN_DECLS

// PROTOCORE_BUS_CAPTURE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

#define PROTOCORE_SOCKETCAN_FRAME_LEN 16

#define PROTOCORE_CAN_EFF_FLAG 0x80000000u ///< extended (29-bit) identifier

#define PROTOCORE_CAN_RTR_FLAG 0x40000000u ///< remote-transmission-request frame

#define PROTOCORE_CAN_ERR_FLAG 0x20000000u ///< error message frame

/** @brief Sink for one captured CAN frame (already decoded into a ::CanFrame). */
typedef void (*bus_capture_sink_fn)(const CanFrame *frame);

/** @brief What can_to_socketcan takes: f, out, cap. */
typedef struct
{
    const CanFrame *f;
    embed_u8 *out;
    embed_word cap;
} BusCaptureCanToSocketcanArgs;

/** @brief What begin takes: tx_pin, rx_pin, bitrate, sink. */
typedef struct
{
    int tx_pin;
    int rx_pin;
    embed_u32 bitrate; ///< bus bit rate (125000, 250000, 500000, or 1000000)
    bus_capture_sink_fn sink;
} BusCaptureBeginArgs;

/**
 * @brief Wired field-bus listen-only capture (PROTOCORE_ENABLE_BUS_CAPTURE) - passive CAN sniffing. The wired ...
 *
 * A caller sets the members a call takes, invokes it through ::BusCapture with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   BusCapture.can_to_socketcan_args.f = ...;
 *   BusCapture.can_to_socketcan_args.out = ...;
 *   BusCapture.can_to_socketcan_args.cap = ...;
 *   BusCapture.can_to_socketcan(work);
 *   // Result: BusCapture.n
 * @endcode
 *
 * @var BusCaptureVars::can_to_socketcan_args
 *                                             what can_to_socketcan takes: f, out, cap
 * @var BusCaptureVars::begin_args
 *                                  what begin takes: tx_pin, rx_pin, bitrate, sink
 * @var BusCaptureVars::ok
 *                          true if the driver installed and started; false on a bad bit rate, ...
 * @var BusCaptureVars::n
 *                         ::PROTOCORE_SOCKETCAN_FRAME_LEN, or 0 if out is null / cap is too ...
 * @var BusCaptureNs::can_to_socketcan
 *                                      format f as a 16-byte Linux SocketCAN frame (for a ...
 * @var BusCaptureNs::begin
 *                           install the CAN controller in listen-only mode and start capturing. ...
 * @var BusCaptureNs::poll
 *                          drain any received frames, calling the sink for each. Call from ...
 * @var BusCaptureNs::end
 *                         stop capture and release the controller
 *
 * @c work is PROTOCORE_BUS_CAPTURE_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    BusCaptureCanToSocketcanArgs can_to_socketcan_args;
    BusCaptureBeginArgs begin_args;
    embed_bool ok;
    embed_word n;
} BusCaptureVars;

/** @brief The operands and the outcome. */
extern BusCaptureVars BusCaptureV;

/** @brief The entries. */
typedef struct
{
    void (*const can_to_socketcan)(const embed_u8 *work);
    void (*const begin)(embed_u8 *work);
    void (*const poll)(embed_u8 *work);
    void (*const end)(embed_u8 *work);
} BusCaptureNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in BusCaptureV, or a region of the borrow at a fixed offset.
void protocore_bus_capture_can_to_socketcan(const embed_u8 *work);
void protocore_bus_capture_begin(embed_u8 *work);
void protocore_bus_capture_poll(embed_u8 *work);
void protocore_bus_capture_end(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `BusCapture.can_to_socketcan(work)` resolves to a
// named function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every
// level, -O2 -flto included.
static const BusCaptureNs BusCapture __attribute__((unused)) = {
    .can_to_socketcan = protocore_bus_capture_can_to_socketcan,
    .begin = protocore_bus_capture_begin,
    .poll = protocore_bus_capture_poll,
    .end = protocore_bus_capture_end,
};

/**
 * @brief The PROTOCORE_BUS_CAPTURE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_bus_capture_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_BUS_CAPTURE

#endif // PROTOCORE_BUS_CAPTURE_H
