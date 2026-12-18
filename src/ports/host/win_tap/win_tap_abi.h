// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file win_tap_abi.h
 * @brief The contract of the Windows TAP driver and the host program: the name of the control device, and the bounds
 *        of a frame.
 *
 * The host program opens the control device. Each read gives one Ethernet frame that Windows sent on the adapter.
 * Each write gives Windows one frame that the adapter received. A read that finds no frame gives 0 octets at once.
 * Thus the program polls the device, as tap_link.c polls a Linux TAP device that it opens with O_NONBLOCK.
 *
 * The kernel and the host program both read this header. Thus it holds macros alone, and includes nothing.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_WIN_TAP_ABI_H
#define PROTOCORE_WIN_TAP_ABI_H

/** @brief The name of the device object of the control device, in the object namespace of the kernel. */
#define PROTOCORE_WIN_TAP_DEVICE_NAME L"\\Device\\pctap0"

/** @brief The global link to the control device. A host program opens it as `\\.\Global\pctap0`. */
#define PROTOCORE_WIN_TAP_LINK_NAME L"\\DosDevices\\Global\\pctap0"

/** @brief The prefix of the path that a host program opens, before the name of the device. */
#define PROTOCORE_WIN_TAP_PATH_PREFIX "\\\\.\\Global\\"

/** @brief The octets of an Ethernet header: the destination, the source and the type (RFC 894). */
#define PROTOCORE_WIN_TAP_HEADER 14u

/** @brief The most octets of data in one frame, the MTU of IP on Ethernet (RFC 894). */
#define PROTOCORE_WIN_TAP_MTU 1500u

/** @brief The most octets of one frame without its frame check sequence. */
#define PROTOCORE_WIN_TAP_FRAME_MAX (PROTOCORE_WIN_TAP_HEADER + PROTOCORE_WIN_TAP_MTU)

/**
 * @brief The fewest octets of one frame without its frame check sequence: the header and 46 octets of data. The
 *        driver adds octets of zero to a shorter frame (RFC 894).
 */
#define PROTOCORE_WIN_TAP_FRAME_MIN 60u

/** @brief The octets of one MAC address (IEEE 802 clause 8). */
#define PROTOCORE_WIN_TAP_MAC_LEN 6u

#endif // PROTOCORE_WIN_TAP_ABI_H
