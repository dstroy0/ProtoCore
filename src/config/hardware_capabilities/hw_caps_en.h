// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hw_caps_en.h
 * @brief Whether a seam exists to call at all: the floor under every hardware capability.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HW_CAPS_EN_H
#define PROTOCORE_HW_CAPS_EN_H

// A vendor answers these with a define before the build reaches this file. Anything that it did
// not answer is 0, and 0 means that the part has no such seam. The PROTOCORE_HAS_* questions in
// hw_caps_en_error.h read them. Thus this file settles them first.

// TLS. The library has one TLS engine: the portable TLS 1.3 in network_drivers/tls. The QUIC and
// DTLS handshakes run the same engine: TLS_AES_128_GCM_SHA256, X25519, an Ed25519 raw public key.
// No vendor TLS stack exists in the tree, and no code reads this flag. It is an integration point
// for a vendor TLS stack, and it stays 0.
#ifndef PROTOCORE_PLATFORM_HAS_VENDOR_TLS
#define PROTOCORE_PLATFORM_HAS_VENDOR_TLS 0
#endif

// Whether a bus seam exists to call. Silicon has one; a host build has one only when the test
// mock above supplied it. The bus owners key their host arm off this. Thus the real composition of
// a driver runs against the capture, and the owner does not replace it with a stub.
#ifndef PROTOCORE_PLATFORM_HAS_BUS
#define PROTOCORE_PLATFORM_HAS_BUS 0
#endif

// Whether a pin seam exists to call. Silicon has one; a host build has one only when the test mock
// above supplied it. The pin drivers key their host arm off this. Thus the real sampling of a
// driver runs against the pin table, and not against a stub.
#ifndef PROTOCORE_PLATFORM_HAS_GPIO
#define PROTOCORE_PLATFORM_HAS_GPIO 0
#endif

// Whether a scheduler seam exists to run on. Silicon has one; a host build has one only when the
// driver above supplied it. The worker layer keys its host arm off this. Thus the real task / queue
// path of the pipeline runs against the mock, and does not resolve to the inline arm.
#ifndef PROTOCORE_PLATFORM_HAS_SCHEDULER
#define PROTOCORE_PLATFORM_HAS_SCHEDULER 0
#endif

// Whether a seam exists to call. Silicon has one; a host build has one only when the
// driver above supplied a burned-in address. Thus the owners run against it, and
// do not resolve to the arm that refuses.
#ifndef PROTOCORE_PLATFORM_HAS_VENDOR_MAC
#define PROTOCORE_PLATFORM_HAS_VENDOR_MAC 0
#endif

// Whether a seam exists to call. Silicon has one; a host build has one only when the
// driver above supplied allocator figures. Thus the owners run against it, and
// do not resolve to the arm that refuses.
#ifndef PROTOCORE_PLATFORM_HAS_VENDOR_HEAP_INFO
#define PROTOCORE_PLATFORM_HAS_VENDOR_HEAP_INFO 0
#endif

// Whether a seam exists to call. Silicon has one; a host build has one only when the
// driver above supplied the reset cause, die temperature and CPU clock. Thus the owners run against it, and
// do not resolve to the arm that refuses.
#ifndef PROTOCORE_PLATFORM_HAS_VENDOR_PM
#define PROTOCORE_PLATFORM_HAS_VENDOR_PM 0
#endif

// Whether a seam exists to call. Silicon has one; a host build has one only when the
// driver above supplied a radio power domain to hand back. Thus the owners run against it, and
// do not resolve to the arm that refuses.
#ifndef PROTOCORE_PLATFORM_HAS_VENDOR_BT
#define PROTOCORE_PLATFORM_HAS_VENDOR_BT 0
#endif

// Whether a seam exists to call. Silicon has one; a host build has one only when the
// driver above supplied a stored image to mark, commit or roll back. Thus the owners run against it, and
// do not resolve to the arm that refuses.
#ifndef PROTOCORE_PLATFORM_HAS_VENDOR_OTA
#define PROTOCORE_PLATFORM_HAS_VENDOR_OTA 0
#endif

// Whether a seam exists to call. Silicon has one; a host build has one only when the
// driver above supplied a stored crash image to read. Thus the owners run against it, and
// do not resolve to the arm that refuses.
#ifndef PROTOCORE_PLATFORM_HAS_VENDOR_COREDUMP
#define PROTOCORE_PLATFORM_HAS_VENDOR_COREDUMP 0
#endif

// Whether a seam exists to call. Silicon has one; a host build has one only when the
// driver above supplied a CAN controller to open. Thus the owners run against it, and
// do not resolve to the arm that refuses.
#ifndef PROTOCORE_PLATFORM_HAS_VENDOR_CAN
#define PROTOCORE_PLATFORM_HAS_VENDOR_CAN 0
#endif

// Whether a seam exists to call. Silicon has one where a hardware cryptographic module holds the XMSS keys and their
// state. A host build has one only where its env links a model of that module. Thus the owner runs against it, and
// does not resolve to the arm that refuses.
#ifndef PROTOCORE_PLATFORM_HAS_VENDOR_XMSS_SIGN
#define PROTOCORE_PLATFORM_HAS_VENDOR_XMSS_SIGN 0
#endif

// Whether a seam exists to call. Silicon has one where it gives the raw samples of a physical noise source. A host
// build has one only where its env links a model of that source. Thus the owner runs against it, and does not resolve
// to the arm that refuses.
#ifndef PROTOCORE_PLATFORM_HAS_VENDOR_NOISE_SOURCE
#define PROTOCORE_PLATFORM_HAS_VENDOR_NOISE_SOURCE 0
#endif

#endif // PROTOCORE_HW_CAPS_EN_H
