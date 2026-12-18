// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hw_caps_en_error.h
 * @brief Every hardware capability the build must state, and the refusal when it did not.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HW_CAPS_EN_ERROR_H
#define PROTOCORE_HW_CAPS_EN_ERROR_H

// ---------------------------------------------------------------------------
// Capabilities - what this part has.
// ---------------------------------------------------------------------------
//
// There are two paths, and a capability selects between them. The hardware path is for a part that has the feature. The
// software path is for a part that does not. Nothing keys on the build.
//
// Each is #ifndef. Thus a build states what it has with a definition. A detected vendor answers for its silicon below.
// A build with no vendor answers 0, and turns one on with -DPROTOCORE_HAS_<X>=1. Thus a suite drives a hardware path on
// a machine that has no hardware.
//
// The code in test/core_setup/ tests these to decide which backend TU compiles. The code in src/ tests them where a
// software path and a hardware path both exist. No weak symbol is behind them. A link with no backend gives an
// undefined reference, and a link with two gives a duplicate definition. Both fail the build, and neither selects one
// with no error.

// AES-GCM. 1 = the vendor supplies an accelerated AEAD (ports/<port>); 0 = the portable
// software backend, which is software AES plus a table GHASH.
//
// Not a small difference, and not a preference. A seal of 1 KiB on an ESP32-S3 at 240 MHz measures 81,085 cycles for
// the vendor AEAD, and 616,567 for the software path: 7.6x. Give it to the vendor when there is one. Software is a
// legitimate choice where there is no vendor, but the build must state that choice.
#ifndef PROTOCORE_HAS_HW_AESGCM
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_HW_AESGCM (1 = accelerated AEAD in ports/<port>, 0 = portable software AES + table GHASH, ~7.6x slower where measured). Choosing software is fine; defaulting into it is not."
#endif

// DH-2048 modexp. 1 = the vendor supplies an accelerated backend. 0 = the portable software Montgomery backend
// (src/ports/portable). Both are constant time in the exponent (see SECURITY.md, timing).
#ifndef PROTOCORE_HAS_HW_BIGNUM
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_HW_BIGNUM (1 = accelerated backend in ports/<port>, 0 = portable constant-time software Montgomery). Choosing software crypto is fine; defaulting into it is not."
#endif

// SHA-1 / SHA-256 / SHA-512. 1 = the vendor supplies a hashing peripheral and a backend over it;
// 0 = the portable software compression functions.
//
// One capability for the family. A part that ships a SHA block ships it for the digests that it supports. A build that
// must fall back for one of them falls back for all of them. It does not mix a peripheral digest with a software one
// inside the same handshake transcript.
#ifndef PROTOCORE_HAS_HW_SHA
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_HW_SHA (1 = a hashing peripheral in ports/<port>, 0 = the portable software compression functions). Choosing software is fine; defaulting into it is not."
#endif

// AES block, and the CTR / CMAC / CCM modes over it. 1 = the vendor supplies an AES peripheral;
// 0 = the portable software AES.
//
// Separate from PROTOCORE_HAS_HW_AESGCM: GHASH is its own multiplier and a part can ship one without the
// other. Thus a build states each. The block cipher is what this one answers for.
#ifndef PROTOCORE_HAS_HW_AES
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_HW_AES (1 = an AES peripheral in ports/<port>, 0 = the portable software AES). Choosing software is fine; defaulting into it is not."
#endif

// X25519 and ECDSA over P-256. 1 = the vendor supplies an accelerated curve backend; 0 = the
// portable software field arithmetic.
//
// Not the same axis as PROTOCORE_HAS_HW_BIGNUM. That one answers for modexp over a 2048-bit modulus, and this one for
// curve point math. A part can accelerate either alone.
#ifndef PROTOCORE_HAS_HW_ECC
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_HW_ECC (1 = an accelerated curve backend in ports/<port>, 0 = the portable software field arithmetic, which is not constant time on every curve). Choosing software is fine; defaulting into it is not."
#endif

// mDNS / DNS-SD. 1 = the vendor ships its own responder component, and the wrapper drives that. 0 = the portable
// responder in network_drivers/application/mdns_service. It answers over the UDP listener, as every other datagram
// service does.
//
// The responder of the vendor does more than advertise: probes, conflict resolution, IPv6 records. Take it where it
// exists. The portable one gives the feature to a part that has no vendor responder.
#ifndef PROTOCORE_HAS_VENDOR_MDNS
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_MDNS (1 = the SDK's own responder component, 0 = the portable responder over the UDP listener). Choosing the portable one is fine; defaulting into it is not."
#endif

// SNTP has no vendor seam: network_drivers/application/ntp_service is the client on every target. It
// asks a server over the UDP listener, keeps the epoch in its own state, and hands it out through
// protocore_ntp_epoch(); nothing in libc moves.

// DNS resolution. 1 = the stack resolves names itself and the module marshals into it; 0 = the
// portable resolver in network_drivers/application/dns, which asks over the UDP listener.
//
// A stack resolver already knows the nameservers DHCP handed it and caches what it learns. The
// portable one asks PROTOCORE_DNS_SERVER, once per call, and keeps nothing.
#ifndef PROTOCORE_HAS_VENDOR_DNS_RESOLVER
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_DNS_RESOLVER (1 = the stack's own resolver, 0 = the portable resolver over the UDP listener). Choosing the portable one is fine; defaulting into it is not."
#endif

// WiFi driver. 1 = the SDK exposes the radio below the IP stack, as monitor mode and a vendor peer-to-peer protocol
// need. 0 = there is none, and both refuse. Not the same axis as a network interface: a stack can carry IP over
// ethernet with no radio under it.
#ifndef PROTOCORE_HAS_VENDOR_WIFI
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_WIFI (1 = an SDK WiFi driver reachable below the IP stack, 0 = none, and monitor mode and the peer-to-peer radio refuse). Choosing none is fine; defaulting into it is not."
#endif

// A stack with pcbs to bind. 1 = there is one to open a socket on. 0 = there is none, and every listener and outbound
// client refuses. The transport owners (tcp.h, udp.h) are portable in both cases. This answers if a stack is under
// them.
//
// Declared, and not detected. The owners of the bus and pin seams resolve to an arm that refuses, on their own. This
// flag is different: it compiles whole transport translation units into every consumer. Thus an env states it, and
// carries those sources. It does not get it from a header that is in reach.
#ifndef PROTOCORE_HAS_NET_STACK
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_NET_STACK (1 = a stack with pcbs to bind, 0 = none, and every listener and client refuses). Choosing none is fine; defaulting into it is not."
#endif

// Non-volatile key-value storage. 1 = the SDK keeps a key-value store across a reboot, the destination of provisioned
// credentials. 0 = there is none, and the provisioning has no place to put them.
#ifndef PROTOCORE_HAS_VENDOR_NVS
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_NVS (1 = an SDK key-value store that survives a reboot, 0 = none, and provisioning does not compile). Choosing none is fine; defaulting into it is not."
#endif

// An internal RAM segment that a pool can overflow. 1 = link-time placement has a bound, and a pool that does not fit
// must move, or have an acknowledgement. 0 = one address space. Thus the budget guards have nothing to protect.
#ifndef PROTOCORE_HAS_BOUNDED_DRAM
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_BOUNDED_DRAM (1 = a bounded internal RAM segment the budget guards check, 0 = one address space). Choosing one address space is fine; defaulting into it is not."
#endif

// External RAM that a pool can go into. 1 = the toolchain has an attribute that moves a BSS object out of internal
// DRAM. 0 = there is one memory, and a pool stays at its declaration. It answers only if the attribute exists. The
// PROTOCORE_*_IN_PSRAM flags say if a given board has the wires, and if a given pool uses it.
#ifndef PROTOCORE_HAS_PSRAM
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_PSRAM (1 = an external-RAM placement attribute in its toolchain, 0 = one memory, and every pool stays in it). Choosing one memory is fine; defaulting into it is not."
#endif

// I2C / SPI / UART master. 1 = there is a seam to drive. 0 = there is none, and every bus owner resolves to its arm
// that refuses. It is here, and not with the vendor capabilities above, because it reads the seam macro that the block
// above sets.
#ifndef PROTOCORE_HAS_BUS
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_BUS (1 = an I2C / SPI / UART master in ports/<port>, 0 = none, and every bus owner refuses). Choosing none is fine; defaulting into it is not."
#endif

// Digital pins. 1 = there is a seam to drive. 0 = there is none, and every pin driver resolves to its arm that refuses.
// Its own capability, and not a term of PROTOCORE_HAS_BUS, because a part can carry pins with no I2C / SPI / UART
// master.
#ifndef PROTOCORE_HAS_GPIO
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_GPIO (1 = protocore_platform_gpio_mode / _read / _write in ports/<port>, 0 = none, and every pin driver refuses). Choosing none is fine; defaulting into it is not."
#endif

// Tasks to run on. 1 = there is a scheduler. Thus the pipeline runs on its own worker, and a delay sleeps. 0 = there is
// one context. The pipeline runs inline from the loop of the caller, and a delay spins on the clock. It is here, and
// not with the vendor capabilities above, because it reads the seam macro that the driver block sets.
#ifndef PROTOCORE_HAS_SCHEDULER
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_SCHEDULER (1 = tasks the pipeline can run on, 0 = one context and an inline pipeline). Choosing one context is fine; defaulting into it is not."
#endif

// A factory MAC to read. 1 = the SDK gives back a burned-in address, the source of the device identity. 0 = there is
// none, and the identity comes from the place where the application puts it.
#ifndef PROTOCORE_HAS_VENDOR_MAC
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_MAC (1 = a burned-in address from the SDK, 0 = none). Choosing none is fine; defaulting into it is not."
#endif

// Heap and reset introspection. 1 = the SDK reports free / minimum-free heap, and the cause of the last reset. The
// health readouts and the guardrails report those. 0 = there is none, and they report 0.
#ifndef PROTOCORE_HAS_VENDOR_HEAP_INFO
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_HEAP_INFO (1 = SDK heap and reset-reason readouts, 0 = none, and the health panel reports 0). Choosing none is fine; defaulting into it is not."
#endif

// Power management. 1 = the SDK reports the cause of the reset, sets the CPU clock, reads the die temperature, and
// gates the power domain of a radio. 0 = there is none of that to bind to.
#ifndef PROTOCORE_HAS_VENDOR_PM
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_PM (1 = SDK reset-reason / CPU clock / die temperature / power-domain gating, 0 = none, and the power plan is advice with nothing to apply it to). Choosing none is fine; defaulting into it is not."
#endif

// A Bluetooth controller whose memory a build can release. 1 = the SDK ships one. 0 = there is none, and there is
// nothing to release. Its own axis, apart from CONFIG_BT_ENABLED, which says if a given build compiled it in.
#ifndef PROTOCORE_HAS_VENDOR_BT
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_BT (1 = an SDK Bluetooth controller, 0 = none). Choosing none is fine; defaulting into it is not."
#endif

// Self-update. 1 = the SDK ships an updater that writes the other app partition, and flips the boot selector. 0 = there
// is none, and the OTA service and the rollback policy have nothing to drive.
#ifndef PROTOCORE_HAS_VENDOR_OTA
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_OTA (1 = the SDK's own updater + boot selector, 0 = none, and the OTA service does not compile). Choosing none is fine; defaulting into it is not."
#endif

// Crash-image capture. 1 = the SDK writes a core dump to its own flash partition. 0 = there is none. The decoder that
// reads one is portable, and this flag does not gate it.
#ifndef PROTOCORE_HAS_VENDOR_COREDUMP
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_COREDUMP (1 = the SDK's own crash-image capture, 0 = none, and only the portable decoder compiles). Choosing none is fine; defaulting into it is not."
#endif

// CAN controller. 1 = the SDK ships a CAN / TWAI driver. 0 = there is none, and the bus capture refuses. The SocketCAN
// frame format over it is portable, and this flag does not gate it.
#ifndef PROTOCORE_HAS_VENDOR_CAN
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_CAN (1 = an SDK CAN / TWAI driver, 0 = none, and the bus capture refuses). Choosing none is fine; defaulting into it is not."
#endif

// XMSS signer. 1 = a hardware cryptographic module holds an XMSS or XMSS^MT key and its state, and signs through the
// seam (NIST SP 800-208 sec 8.1). 0 = there is none, and the sign entry of the XMSS module refuses. The verifier is
// portable, and this flag does not gate it.
#ifndef PROTOCORE_HAS_VENDOR_XMSS_SIGN
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_XMSS_SIGN (1 = a hardware module that holds the XMSS key and state, 0 = none, and the XMSS sign entry refuses). Choosing none is fine; defaulting into it is not."
#endif

// Noise source. 1 = the seam gives the raw octet samples of a physical noise source (NIST SP 800-90B sec 2.2), and the
// vendor states their assessed min-entropy. 0 = there is none, and the entropy source refuses. Then the approved
// generator of hmac_drbg.h has no seed, and each entry that draws from it refuses.
#ifndef PROTOCORE_HAS_VENDOR_NOISE_SOURCE
#error                                                                                                                 \
    "ProtoCore: this vendor must state PROTOCORE_HAS_VENDOR_NOISE_SOURCE (1 = a seam that gives raw noise samples, 0 = none, and the approved generator refuses). Choosing none is fine; defaulting into it is not."
#endif
// The assessed min-entropy of one octet sample, in eighths of a bit: 1 to 64 (SP 800-90B sec 3.1). The cutoffs of
// the health tests and the count of samples that one entropy request takes both come from it.
#if PROTOCORE_HAS_VENDOR_NOISE_SOURCE
#ifndef PROTOCORE_NOISE_SOURCE_MIN_ENTROPY
#error                                                                                                                 \
    "ProtoCore: a vendor with a noise source must state PROTOCORE_NOISE_SOURCE_MIN_ENTROPY, the assessed min-entropy of one octet sample in eighths of a bit (SP 800-90B)"
#endif
#if PROTOCORE_NOISE_SOURCE_MIN_ENTROPY < 1 || PROTOCORE_NOISE_SOURCE_MIN_ENTROPY > 64
#error "ProtoCore: PROTOCORE_NOISE_SOURCE_MIN_ENTROPY must be in [1, 64] eighths of a bit per octet sample"
#endif
#endif

#endif // PROTOCORE_HW_CAPS_EN_ERROR_H
