// idemIP v0.2.0 - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file idemip_config.h
 * @brief The one entry point: the vocabulary every file here uses, and every count it is built to.
 *
 * Nothing in this tree allocates. Every table size is fixed here, at compile time, so a unit's
 * storage is a number the linker places in .bss and never a call into an allocator. A count that
 * needs changing is changed here and the tree is rebuilt.
 *
 * Each count is guarded, so a build system or a board profile sets it on the command line and this
 * file supplies the default.
 */

#ifndef IDEMIP_CONFIG_H
#define IDEMIP_CONFIG_H

#include <stddef.h> // size_t, NULL, offsetof
#include <stdint.h> // the fixed widths every wire field is read into

/**
 * @brief The capabilities of a build that gives no command line flag.
 *
 * A build gives each IDEMIP_ENABLE_* value on its command line, or in the header idemip_capabilities.h
 * on its include path. This tree holds no such header. Where the compiler finds one, this file reads it
 * before the first capability.
 *
 * @note The Arduino IDE gives a library no command line flag. The header is thus the only way to give
 *       the values there.
 */
#if defined(__has_include)
#if __has_include("idemip_capabilities.h")
#include "idemip_capabilities.h"
#endif
#endif

/**
 * @brief Bytes in a data cache line.
 *
 * A DMA buffer starts on a line boundary and occupies whole lines, because an invalidate of a partial
 * line discards whatever else shares it. Every receive buffer stride rounds up to this.
 *
 * @note Ahead of the MMgr includes, because MMGR_ALIGN_BYTES below takes it as its default.
 */
#ifndef IDEMIP_CACHE_LINE_BYTES
#define IDEMIP_CACHE_LINE_BYTES 32u
#endif

/**
 * @brief The alignment of every MMgr pool in the program: one cache line.
 *
 * @note A DMA buffer set is its own ParsMemoriaeInternae pool, and MMgr puts each pool on
 *       MMGR_ALIGN_BYTES. So that knob is at least a cache line, and the assertion below holds it.
 * @note Set before mmgr.h reads it. A program that includes an MMgr header ahead of this one gets
 *       MMgr's default, and the assertion then names the line.
 */
#ifndef MMGR_ALIGN_BYTES
#define MMGR_ALIGN_BYTES IDEMIP_CACHE_LINE_BYTES
#endif

// The memory entries in this tree are MMgr's, called by their own names. memor works on memory on
// the grain of a word. proxim moves bytes at any address. locus_carcerum gives the borrows and
// mmgr_buf_zero. Through mmgr.h they also bring the embedded_types names: the dispatch tables, the
// call shape, the truth value and the word.
#include "locus_carcerum/locus_carcerum.h"
#include "memoria_operor/memoria_operor.h"
#include "proximus_operor/proximus_operor.h"

// ---------------------------------------------------------------------------
// Version
// ---------------------------------------------------------------------------

/**
 * @brief This library's version, as three numbers a consumer can compare and one string it can
 *        print.
 *
 * A consumer that has to know whether an entry exists asks the preprocessor rather than the build
 * system, because a header is what it includes and a CMake variable is not:
 *
 *     #if IDEMIP_VERSION_MAJOR > 0 || IDEMIP_VERSION_MINOR >= 1
 *
 * The four are held together and moved together. `.bumpversion.cfg` names this block, the two
 * manifests and `CMakeLists.txt` as the places a version lives, so `bump2version` writes all four
 * at once and none of them can drift from the others. The banner at the head of every file in the
 * tree is the fifth place, and `tools/dev_env/version.py` carries the version out to those.
 */
#define IDEMIP_VERSION_MAJOR 0
#define IDEMIP_VERSION_MINOR 2
#define IDEMIP_VERSION_PATCH 0
#define IDEMIP_VERSION_STRING "0.2.0"

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

/**
 * @brief Narrows an enum to the smallest type that holds its values.
 *
 * @note EMBED_ENUM_BYTE makes an enum one byte wide. Use this attribute in its place on an enum
 *       that has a value above 255.
 * @note Where the compiler has no packed attribute, the enum has the default width of the
 *       compiler. That costs space and changes nothing else.
 */
#if EMBED_HAS_ATTRIBUTE(packed)
#define IDEMIP_ENUM_PACKED __attribute__((packed))
#else
#define IDEMIP_ENUM_PACKED
#endif

/**
 * @brief What a call reports. No entry in this tree blocks, so every one of them answers with this.
 *
 * A caller drives progress from its timer rather than by waiting. An entry that cannot finish now
 * says so and returns, and the caller comes back on a later tick. That is the whole concurrency
 * model: nothing sleeps, nothing spins, and no entry holds the CPU waiting on hardware or on a
 * peer.
 *
 * Three states, because three is what a timer-driven caller can act on: go on, come back, or stop.
 * A ring with nothing in it, a ring with no room, and a management transaction still on the wire
 * are all BUSY, since the caller does the same thing for each.
 */
EMBED_ENUM_BYTE(IdemIpStatus,
                IDEMIP_OK = 0, ///< the call finished, and any result member is set
                IDEMIP_BUSY,   ///< no progress now: nothing waiting, no room, or still in flight. Call again.
                IDEMIP_ERR,    ///< refused: a null borrow, a bad argument, or the wrong state. Do not retry.
);

// ---------------------------------------------------------------------------
// Capability gates
// ---------------------------------------------------------------------------
// The five values arrive as definitions on the idemip target, one per capability, and CMake selects
// the translation units each one names. CMake refuses a set whose edges do not hold.

// ---------------------------------------------------------------------------
// Platform
// ---------------------------------------------------------------------------

EMBED_STATIC_ASSERT((MMGR_ALIGN_BYTES % IDEMIP_CACHE_LINE_BYTES) == 0u,
                    "MMGR_ALIGN_BYTES must be a whole number of IDEMIP_CACHE_LINE_BYTES: a DMA pool starts on a line");

/**
 * @brief The alignment of each borrow that holds no DMA buffer: 4 bytes, and 8 bytes on a word of 64 bits.
 *
 * @note A cell of MMgr starts on its grain, which is 4 bytes on a word of 32 bits. Each borrow thus starts
 *       on 4 bytes, and every offset inside a borrow is a multiple of 4.
 * @note A borrow holds words. The alignment thus covers embed_word, and on a word of 64 bits it is 8 bytes.
 */
#ifndef IDEMIP_ALIGN
#if EMBED_WORD_BITS == 64
#define IDEMIP_ALIGN 8u
#else
#define IDEMIP_ALIGN 4u
#endif
#endif

/** @brief Round @p n up to the next multiple of @p a, which must be a power of two. */
#define IDEMIP_ROUND_UP(n, a) (((size_t)(n) + ((size_t)(a) - 1u)) & ~((size_t)(a) - 1u))

// ---------------------------------------------------------------------------
// Link
// ---------------------------------------------------------------------------

/**
 * @brief Receive descriptors in the DMA ring.
 *
 * Bounded below by IDEMIP_MAX_PINNED_FRAMES, which the assert at the foot of this file checks: the
 * ring has to outlast every retaining unit being full at once. A power of two, so the ring index
 * is a mask.
 */
#ifndef IDEMIP_RX_DESCRIPTORS
#define IDEMIP_RX_DESCRIPTORS 64u
#endif

/** @brief Transmit descriptors in the DMA ring. */
#ifndef IDEMIP_TX_DESCRIPTORS
#define IDEMIP_TX_DESCRIPTORS 8u
#endif

/**
 * @brief Octets one frame buffer spans, header included.
 *
 * RFC 894: "the maximum length of an IP datagram sent over an Ethernet is 1500 octets", carried
 * behind the 14-octet Ethernet II header, so 1514 octets reach the wire.
 */
#ifndef IDEMIP_DMA_FRAME_MAX
#define IDEMIP_DMA_FRAME_MAX 1514u
#endif

/**
 * @brief Octets between one frame buffer and the next, rounded to whole cache lines.
 *
 * The buffers themselves are the DRIVER's storage: phy.h's rx_claim hands back a pointer into the
 * buffer the engine filled, and tx_claim hands back one the engine will read, so no idemIP borrow
 * holds a frame and this stride enters no _BORROW below. A driver rounds its own buffers to it.
 */
#define IDEMIP_DMA_BUF_STRIDE IDEMIP_ROUND_UP(IDEMIP_DMA_FRAME_MAX, IDEMIP_CACHE_LINE_BYTES)

/** @brief Interfaces this build carries. Forwarding needs at least two. */
#ifndef IDEMIP_NETIF_COUNT
#define IDEMIP_NETIF_COUNT 2u
#endif

/** @brief Frames the loopback interface holds between output and the next dispatch pass. */
#ifndef IDEMIP_LOOPIF_FRAMES
#define IDEMIP_LOOPIF_FRAMES 2u
#endif

/**
 * @brief Bytes one bound link runs out of. The borrow IS the interface, so two links are two.
 *
 * Covers the operand block and the context. The assert in phy.c proves it, and fires if either
 * grows past it.
 */
#ifndef IDEMIP_PHY_BORROW
#define IDEMIP_PHY_BORROW 128u
#endif

// ---------------------------------------------------------------------------
// IPv4
// ---------------------------------------------------------------------------

/** @brief Rows of the ARP table (RFC 826). */
#ifndef IDEMIP_ARP_ENTRIES
#define IDEMIP_ARP_ENTRIES 10u
#endif

/** @brief Seconds an entry survives without use (RFC 1122 sec 2.3.2.1). */
#ifndef IDEMIP_ARP_MAXAGE_S
#define IDEMIP_ARP_MAXAGE_S 300u
#endif

/** @brief Frames held pending address resolution. Each pins a receive descriptor. */
#ifndef IDEMIP_ARP_PENDING
#define IDEMIP_ARP_PENDING 4u
#endif

/**
 * @brief Seconds a row waits for the ar$sha a REQUEST is out for.
 *
 * The sweep ages a row once per IDEMIP_ARP_TMR_INTERVAL_MS. RFC 826 "Related issue" states the bound
 * without a number: "If a REPLY is not seen in a short amount of time, the entry is deleted."
 */
#ifndef IDEMIP_ARP_MAXPENDING_S
#define IDEMIP_ARP_MAXPENDING_S 5u
#endif

/** @brief Milliseconds between two sweeps of the table. */
#ifndef IDEMIP_ARP_TMR_INTERVAL_MS
#define IDEMIP_ARP_TMR_INTERVAL_MS 1000u
#endif

/**
 * @brief Fragments held during reassembly. Each pins a receive descriptor.
 *
 * RFC 1122 sec 3.3.2 puts a floor under EMTU_R, "the largest datagram size that can be reassembled":
 * it "MUST be greater than or equal to 576". RFC 791 sec 3.2 puts the smallest link an internet
 * module must forward at 68 octets, which carries 48 data octets behind a twenty-octet header, so
 * the 556 data octets of a 576-octet datagram arrive as at most twelve fragments.
 */
#ifndef IDEMIP_IP4_REASS_FRAGS
#define IDEMIP_IP4_REASS_FRAGS 12u
#endif

/** @brief Datagrams reassembled at once (RFC 791 sec 3.2). */
#ifndef IDEMIP_IP4_REASS_DATAGRAMS
#define IDEMIP_IP4_REASS_DATAGRAMS 5u
#endif

/**
 * @brief Hole descriptors the IPv4 reassembler holds (RFC 815).
 *
 * RFC 815 sec 3 opens a datagram with one hole, "a hole reaching from zero to infinity". Steps 4
 * through 6 delete the hole a fragment lands in and create at most two, so each fragment adds at
 * most one. D datagrams holding N fragments therefore reach at most D + N descriptors.
 */
#define IDEMIP_IP4_REASS_HOLES (IDEMIP_IP4_REASS_DATAGRAMS + IDEMIP_IP4_REASS_FRAGS)

/** @brief Milliseconds between two reassembly timeout sweeps. */
#ifndef IDEMIP_IP_TMR_INTERVAL_MS
#define IDEMIP_IP_TMR_INTERVAL_MS 1000u
#endif

/**
 * @brief Seconds a partial datagram is held (RFC 1122 sec 3.3.2).
 *
 * "There MUST be a reassembly timeout. The reassembly timeout value SHOULD be a fixed value, not set
 * from the remaining TTL. It is recommended that the value lie between 60 seconds and 120 seconds."
 * That supersedes RFC 791 sec 3.2 step (17)'s "TIMER <- MAX(TIMER,TTL)", which the same section
 * rejects because "gateways generally treat TTL as a simple hop count rather than an elapsed time".
 */
#ifndef IDEMIP_IP_REASS_MAXAGE_S
#define IDEMIP_IP_REASS_MAXAGE_S 60u
#endif

// ---------------------------------------------------------------------------
// A region of a borrow, asserted
// ---------------------------------------------------------------------------

/**
 * @brief One region of a caller's borrow: where it starts, how wide it is, and what holds it.
 *
 * Every address in this tree is a compile-time fact, and this is what says so. A unit states its map
 * as offsets, an entry reaches a region as the one pointer it was handed plus one of them, and
 * nothing is derived at run time - so the compiler knows every address before it emits a single
 * instruction, and is free to group and order the accesses accordingly.
 *
 * The two claims:
 *
 *   Aligned. A region that starts off the word turns every access to it into a split load on a
 *   target that permits one at all, and a fault on the parts that do not. Twelve of the thirteen
 *   offsets computed as OFF_IO + sizeof(XIo) landed on the alignment because their operand block
 *   happened to be a whole number of words; ip4_route's did not, and sat four octets past a
 *   boundary. That was luck holding the invariant, and this is the arithmetic holding it instead.
 *
 *   Contained. The region ends at or before the end of whatever holds it, so a map that outgrows its
 *   borrow says so at compile time and not by writing over the region behind it.
 *
 * @param OFF   the region's offset in the borrow
 * @param BYTES how wide it is, usually a sizeof
 * @param END   the first offset past what holds it: the context region, or the whole borrow
 * @param WHAT  a string naming the region, for the message
 */
#define IDEMIP_ASSERT_REGION(OFF, BYTES, END, WHAT)                                                                    \
    EMBED_STATIC_ASSERT(((size_t)(OFF) & (size_t)(IDEMIP_ALIGN - 1u)) == 0u,                                           \
                        WHAT " must start on IDEMIP_ALIGN: a region off the word makes every access to it "            \
                             "a split load, and a fault where a split load is not permitted");                         \
    EMBED_STATIC_ASSERT((size_t)(OFF) + (size_t)(BYTES) <= (size_t)(END),                                              \
                        WHAT " runs past what holds it - raise it in idemip_config.h")

// ---------------------------------------------------------------------------
// The window of a determinism pad (time_determinism.h)
// ---------------------------------------------------------------------------
// The range of a pad, in microseconds at the FINE and LITERAL grades and in milliseconds at COARSE.
// time_determinism.c scales each value to clock ticks with EMBED_CLOCK_HZ. A bench run measures
// the values: test/bench/results holds the runs, and tools/dev_env/padwindow.py writes this block
// from one.
//
// On the host of that archive, each entry in this tree ends inside one microsecond. The widest is
// idemip_cksum over 1500 octets at 0.10 us. A slower target moves each value. Write the block again
// from a run on that target. Do not scale it: an entry that walks a structure loses more to a
// smaller cache than an entry that folds a field of fixed width.

/** @brief The floor of the window. The default pad is not below it. */
#ifndef IDEMIP_DETERMINISM_PAD_MIN
#define IDEMIP_DETERMINISM_PAD_MIN 1u
#endif

/**
 * @brief The ceiling of the window. A pad never walks above it.
 *
 * Eight times the widest entry measured, which is the headroom that padwindow.py leaves. A body
 * that costs more than this overruns its pad on each call, and each such release shows its cost.
 */
#ifndef IDEMIP_DETERMINISM_PAD_MAX
#define IDEMIP_DETERMINISM_PAD_MAX 8u
#endif

/**
 * @brief The pad of a slot after clear.
 *
 * At the LITERAL grade the pad stays here. At COARSE and FINE it walks up from here on each
 * overrun, and never down.
 */
#ifndef IDEMIP_DETERMINISM_PAD_DEFAULT
#define IDEMIP_DETERMINISM_PAD_DEFAULT 1u
#endif

/**
 * @brief The slots of a padded call site: one for each thread place, modulo this count.
 *
 * A power of two. Two, for the two cores of an ESP32. Two threads whose places meet modulo this
 * count share one slot, and so one held result. Such threads must not use one call site at the same
 * time.
 */
#ifndef IDEMIP_PAD_THREADS
#define IDEMIP_PAD_THREADS 2u
#endif

/** @brief The Time to Live of an IPv4 datagram that this host sends (RFC 791 sec 3.1). */
#ifndef IDEMIP_IP_DEFAULT_TTL
#define IDEMIP_IP_DEFAULT_TTL 255u
#endif

/** @brief Routes in the IPv4 table. */
#ifndef IDEMIP_IP4_ROUTES
#define IDEMIP_IP4_ROUTES 4u
#endif

/**
 * @brief RFC 1191 sec 6.3: "Once a minute, a timer-driven procedure runs through the routing table".
 *
 * Held in milliseconds, deadlines being held in milliseconds throughout this tree.
 */
#ifndef IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS
#define IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS 60000u
#endif

/**
 * @brief RFC 1191 sec 6.3: "When a PMTU value has not been decreased for a while (on the order of 10
 * minutes), the PMTU estimate should be set to the first-hop data-link MTU".
 *
 * sec 6.6: "The implementation should also provide a way to change the timeout period for aging stale
 * PMTU information."
 */
#ifndef IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS
#define IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS 600000u
#endif

// RFC 5227 sec 1.1, values as printed. Seconds became milliseconds, deadlines being held in
// milliseconds throughout this tree.
#ifndef IDEMIP_ACD_PROBE_WAIT_MS
#define IDEMIP_ACD_PROBE_WAIT_MS 1000u
#endif
#ifndef IDEMIP_ACD_PROBE_NUM
#define IDEMIP_ACD_PROBE_NUM 3u
#endif
#ifndef IDEMIP_ACD_PROBE_MIN_MS
#define IDEMIP_ACD_PROBE_MIN_MS 1000u
#endif
#ifndef IDEMIP_ACD_PROBE_MAX_MS
#define IDEMIP_ACD_PROBE_MAX_MS 2000u
#endif
#ifndef IDEMIP_ACD_ANNOUNCE_WAIT_MS
#define IDEMIP_ACD_ANNOUNCE_WAIT_MS 2000u
#endif
#ifndef IDEMIP_ACD_ANNOUNCE_NUM
#define IDEMIP_ACD_ANNOUNCE_NUM 2u
#endif
#ifndef IDEMIP_ACD_ANNOUNCE_INTERVAL_MS
#define IDEMIP_ACD_ANNOUNCE_INTERVAL_MS 2000u
#endif
#ifndef IDEMIP_ACD_MAX_CONFLICTS
#define IDEMIP_ACD_MAX_CONFLICTS 10u
#endif
#ifndef IDEMIP_ACD_RATE_LIMIT_INTERVAL_MS
#define IDEMIP_ACD_RATE_LIMIT_INTERVAL_MS 60000u
#endif
#ifndef IDEMIP_ACD_DEFEND_INTERVAL_MS
#define IDEMIP_ACD_DEFEND_INTERVAL_MS 10000u
#endif

/** @brief Milliseconds between two probe/announce/defend ticks. */
#ifndef IDEMIP_ACD_TMR_INTERVAL_MS
#define IDEMIP_ACD_TMR_INTERVAL_MS 100u
#endif

/**
 * @brief The range AutoIP draws a link-local address from (RFC 3927 sec 2.1).
 *
 * "a uniform distribution in the range from 169.254.1.0 to 169.254.254.255 inclusive", the same
 * section reserving "The first 256 and last 256 addresses in the 169.254/16 prefix". RFC 3927
 * sec 2.2.1 defines PROBE_NUM, PROBE_MIN, PROBE_MAX, RATE_LIMIT_INTERVAL and MAX_CONFLICTS, sec 2.4
 * ANNOUNCE_NUM and ANNOUNCE_INTERVAL, and sec 2.5 DEFEND_INTERVAL, at the values RFC 5227 sec 1.1
 * prints above.
 */
#define IDEMIP_AUTOIP_PREFIX 0xA9FE0000u
#define IDEMIP_AUTOIP_FIRST 0xA9FE0100u
#define IDEMIP_AUTOIP_LAST 0xA9FEFEFFu

/** @brief IPv4 multicast groups joined (RFC 2236). */
#ifndef IDEMIP_IGMP_GROUPS
#define IDEMIP_IGMP_GROUPS 4u
#endif

// RFC 2236 sec 8, the host-side values as printed.
/** @brief RFC 2236 sec 8.1 Robustness Variable, "Default: 2". */
#ifndef IDEMIP_IGMP_ROBUSTNESS
#define IDEMIP_IGMP_ROBUSTNESS 2u
#endif
/** @brief RFC 2236 sec 8.10 Unsolicited Report Interval, "Default: 10 seconds". */
#ifndef IDEMIP_IGMP_UNSOLICITED_REPORT_MS
#define IDEMIP_IGMP_UNSOLICITED_REPORT_MS 10000u
#endif
/** @brief RFC 2236 sec 8.11 Version 1 Router Present Timeout, "Value: 400 seconds". */
#ifndef IDEMIP_IGMP_V1_ROUTER_PRESENT_MS
#define IDEMIP_IGMP_V1_ROUTER_PRESENT_MS 400000u
#endif

/** @brief Milliseconds between two IGMP ticks. Deadlines are held in milliseconds, so this scales nothing. */
#ifndef IDEMIP_IGMP_TMR_INTERVAL_MS
#define IDEMIP_IGMP_TMR_INTERVAL_MS 100u
#endif

/**
 * @brief Answer an Echo Request whose internet destination was an IP broadcast or IP multicast
 *        address.
 *
 * RFC 1122 sec 3.2.2.6: "An ICMP Echo Request destined to an IP broadcast or IP multicast address
 * MAY be silently discarded." Zero discards it, one answers it.
 */
#ifndef IDEMIP_ICMP_ECHO_BROADCAST
#define IDEMIP_ICMP_ECHO_BROADCAST 0
#endif

// ---------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------

/** @brief Entries of the Neighbor Cache (RFC 4861 sec 5.1). */
#ifndef IDEMIP_ND6_NUM_NEIGHBORS
#define IDEMIP_ND6_NUM_NEIGHBORS 10u
#endif

/** @brief Entries of the Destination Cache (RFC 4861 sec 5.1). */
#ifndef IDEMIP_ND6_NUM_DESTINATIONS
#define IDEMIP_ND6_NUM_DESTINATIONS 10u
#endif

/** @brief Entries of the Prefix List (RFC 4861 sec 5.1). */
#ifndef IDEMIP_ND6_NUM_PREFIXES
#define IDEMIP_ND6_NUM_PREFIXES 5u
#endif

/** @brief Entries of the Default Router List (RFC 4861 sec 5.1). */
#ifndef IDEMIP_ND6_NUM_ROUTERS
#define IDEMIP_ND6_NUM_ROUTERS 3u
#endif

/** @brief Frames held pending neighbor resolution. Each pins a receive descriptor. */
#ifndef IDEMIP_ND6_PENDING
#define IDEMIP_ND6_PENDING 4u
#endif

/** @brief Milliseconds between two sweeps of the neighbor cache. */
#ifndef IDEMIP_ND6_TMR_INTERVAL_MS
#define IDEMIP_ND6_TMR_INTERVAL_MS 1000u
#endif

/** @brief Fragments held during IPv6 reassembly. Each pins a receive descriptor. */
#ifndef IDEMIP_IP6_REASS_FRAGS
#define IDEMIP_IP6_REASS_FRAGS 8u
#endif

/** @brief Datagrams reassembled at once (RFC 8200 sec 4.5). */
#ifndef IDEMIP_IP6_REASS_DATAGRAMS
#define IDEMIP_IP6_REASS_DATAGRAMS 5u
#endif

/** @brief Hole descriptors the IPv6 reassembler holds, bounded as RFC 815 bounds the IPv4 list. */
#define IDEMIP_IP6_REASS_HOLES (IDEMIP_IP6_REASS_DATAGRAMS + IDEMIP_IP6_REASS_FRAGS)

/**
 * @brief Milliseconds a partial IPv6 packet is held (RFC 8200 sec 4.5).
 *
 * "If insufficient fragments are received to complete reassembly of a packet within 60 seconds of
 * the reception of the first-arriving fragment of that packet, reassembly of that packet must be
 * abandoned and all the fragments that have been received for that packet must be discarded."
 */
#ifndef IDEMIP_IP6_REASS_MAXAGE_MS
#define IDEMIP_IP6_REASS_MAXAGE_MS 60000u
#endif

/** @brief Addresses per interface (RFC 4862 gives a node several). */
#ifndef IDEMIP_IP6_ADDRESSES
#define IDEMIP_IP6_ADDRESSES 4u
#endif

/** @brief Multicast addresses that this host listens to (RFC 2710). */
#ifndef IDEMIP_MLD6_GROUPS
#define IDEMIP_MLD6_GROUPS 4u
#endif

// RFC 4861 sec 10, read from the RFC. Node constants.
#ifndef IDEMIP_ND6_MAX_MULTICAST_SOLICIT
#define IDEMIP_ND6_MAX_MULTICAST_SOLICIT 3u
#endif
#ifndef IDEMIP_ND6_MAX_UNICAST_SOLICIT
#define IDEMIP_ND6_MAX_UNICAST_SOLICIT 3u
#endif
#ifndef IDEMIP_ND6_MAX_ANYCAST_DELAY_MS
#define IDEMIP_ND6_MAX_ANYCAST_DELAY_MS 1000u
#endif
#ifndef IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT
#define IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT 3u
#endif
/**
 * @brief RFC 4861 sec 6.3.2: milliseconds between two draws of ReachableTime.
 *
 * "A new random value should be calculated when BaseReachableTime changes (due to Router
 * Advertisements) or at least every few hours even if no Router Advertisements are received." Two
 * hours is the low end of that.
 */
#ifndef IDEMIP_ND6_REACHABLE_REDRAW_MS
#define IDEMIP_ND6_REACHABLE_REDRAW_MS 7200000u
#endif

#ifndef IDEMIP_ND6_REACHABLE_TIME_MS
#define IDEMIP_ND6_REACHABLE_TIME_MS 30000u
#endif
#ifndef IDEMIP_ND6_RETRANS_TIMER_MS
#define IDEMIP_ND6_RETRANS_TIMER_MS 1000u
#endif
#ifndef IDEMIP_ND6_DELAY_FIRST_PROBE_MS
#define IDEMIP_ND6_DELAY_FIRST_PROBE_MS 5000u
#endif

// RFC 4861 sec 10, host constants.
#ifndef IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS
#define IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS 1000u
#endif
#ifndef IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS
#define IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS 4000u
#endif
#ifndef IDEMIP_ND6_MAX_RTR_SOLICITATIONS
#define IDEMIP_ND6_MAX_RTR_SOLICITATIONS 3u
#endif

/**
 * @brief RFC 4862 sec 5.1 DupAddrDetectTransmits, "Default: 1".
 *
 * "The number of consecutive Neighbor Solicitation messages sent while performing Duplicate Address
 * Detection on a tentative address. A value of zero indicates that Duplicate Address Detection is not
 * performed on tentative addresses." sec 5.1 requires the value be settable "for each
 * multicast-capable interface", so dad.h takes it in IdemIpDadCfg and this is the default a caller
 * fills that with.
 */
#ifndef IDEMIP_DAD_TRANSMITS_DEFAULT
#define IDEMIP_DAD_TRANSMITS_DEFAULT 1u
#endif

/**
 * @brief RFC 4862 sec 5.5.3 (e) 3: "reset the valid lifetime of the corresponding address to 2
 * hours", in milliseconds, deadlines being held in milliseconds throughout this tree.
 */
#ifndef IDEMIP_SLAAC_TWO_HOURS_MS
#define IDEMIP_SLAAC_TWO_HOURS_MS 7200000u
#endif

/**
 * @brief RDNSS addresses the RFC 8106 sec 6.1 DNS Server List holds.
 *
 * sec 5.3.1: "the ability to store a total of at least three RDNSS addresses (or DNSSL domain names)
 * from the multiple sources is RECOMMENDED".
 */
#ifndef IDEMIP_RDNSS_SERVERS
#define IDEMIP_RDNSS_SERVERS 3u
#endif

// RFC 4861 sec 6.3.2: ReachableTime is drawn between MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR times
// BaseReachableTime. Both factors are exact in shifts, .5 being x >> 1 and 1.5 being x + (x >> 1),
// so neither needs a float or a divide.
#define IDEMIP_ND6_MIN_RANDOM(x) ((x) >> 1)
#define IDEMIP_ND6_MAX_RANDOM(x) ((x) + ((x) >> 1))

/** @brief Milliseconds between two MLD ticks. Deadlines are held in milliseconds, so this scales nothing. */
#ifndef IDEMIP_MLD6_TMR_INTERVAL_MS
#define IDEMIP_MLD6_TMR_INTERVAL_MS 100u
#endif

/**
 * @brief RFC 2710 sec 7.10 [Unsolicited Report Interval], the top of the interval a join's sec 5
 * start timer draws from.
 *
 * sec 5's start-listening action: "If this is an unsolicited Report, the timer is set to a delay
 * value chosen uniformly from the interval [0, [Unsolicited Report Interval] ]", and sec 4 gives the
 * purpose: "To cover the possibility of the initial Report being lost or damaged, it is recommended
 * that it be repeated once or twice after short delays [Unsolicited Report Interval]." sec 7 opens
 * "Most of these timers are configurable", so this takes 500 ms in place of sec 7.10's 10-second
 * default; the draw over it is what spreads two nodes joining at the same instant.
 */
#ifndef IDEMIP_MLD6_JOIN_DELAY_MS
#define IDEMIP_MLD6_JOIN_DELAY_MS 500u
#endif

/**
 * @brief RFC 2710 sec 4's Done optimization turned off, which it is not by default.
 *
 * "If the node's most recent Report message was suppressed by hearing another Report message, it MAY
 * send nothing, as it is highly likely that there is another listener for that address still present
 * on the same link. If this optimization is implemented, it MUST be able to be turned off but SHOULD
 * default to on." A caller that turns it off sets @ref Mld6GroupArgs::done_always from this; clear is
 * the section's default, so a zeroed operand block runs the optimization.
 */
#ifndef IDEMIP_MLD6_DONE_ALWAYS
#define IDEMIP_MLD6_DONE_ALWAYS 0
#endif

/** @brief The hop limit of an MLD message: RFC 2710 sec 3 puts every MLD message at hop limit 1. */
#ifndef IDEMIP_MLD6_HL
#define IDEMIP_MLD6_HL 1u
#endif

// RFC 4443 sec 2.4 (f): "an IPv6 node MUST limit the rate of ICMPv6 error messages it originates ...
// A recommended method for implementing the rate-limiting function is a token bucket, limiting the
// average rate of transmission to N ... but allowing up to B error messages to be transmitted in a
// burst". The section prints the defaults this build takes: "in a small/mid-size device, the possible
// defaults could be B=10, N=10/s."

// RFC 1812 sec 4.3.2.8: "A router which sends ICMP Source Quench messages MUST be able to limit the
// rate at which the messages can be generated. A router SHOULD also be able to limit the rate at
// which it sends other sorts of ICMP error messages (Destination Unreachable, Redirect, Time
// Exceeded, Parameter Problem). The rate limit parameters SHOULD be settable as part of the
// configuration of the router." It names no mechanism to use - Count-based, Timer-based and
// Bandwidth-based are the three it lists - and leaves the rest to "the implementor's discretion", so
// the IPv4 bucket takes the shape and the defaults RFC 4443 sec 2.4 (f) prints for IPv6, "B=10,
// N=10/s".

/** @brief Error messages the IPv4 bucket holds for a burst. */
#ifndef IDEMIP_ICMP4_ERR_BUCKET
#define IDEMIP_ICMP4_ERR_BUCKET 10u
#endif

/** @brief Error messages a second refills, as messages per second. */
#ifndef IDEMIP_ICMP4_ERR_RATE_PER_S
#define IDEMIP_ICMP4_ERR_RATE_PER_S 10u
#endif

/** @brief Milliseconds between two refilled tokens, so the bucket needs no divide to age. */
#ifndef IDEMIP_ICMP4_ERR_TOKEN_MS
#define IDEMIP_ICMP4_ERR_TOKEN_MS 100u
#endif

/** @brief RFC 4443 sec 2.4 (f) B, error messages the bucket holds for a burst. */
#ifndef IDEMIP_ICMP6_ERR_BUCKET
#define IDEMIP_ICMP6_ERR_BUCKET 10u
#endif

/** @brief RFC 4443 sec 2.4 (f) N, error messages a second refills, as messages per second. */
#ifndef IDEMIP_ICMP6_ERR_RATE_PER_S
#define IDEMIP_ICMP6_ERR_RATE_PER_S 10u
#endif

/** @brief Milliseconds between two refilled tokens, so the bucket needs no divide to age. */
#ifndef IDEMIP_ICMP6_ERR_TOKEN_MS
#define IDEMIP_ICMP6_ERR_TOKEN_MS 100u
#endif

EMBED_STATIC_ASSERT(IDEMIP_ICMP6_ERR_RATE_PER_S != 0u &&
                        (1000u / IDEMIP_ICMP6_ERR_RATE_PER_S) == IDEMIP_ICMP6_ERR_TOKEN_MS,
                    "IDEMIP_ICMP6_ERR_TOKEN_MS must be the millisecond gap RFC 4443 sec 2.4 (f)'s N implies");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_ERR_BUCKET != 0u,
                    "RFC 4443 sec 2.4 (f) allows a burst of B messages: a bucket of zero originates none");

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/** @brief TCBs (RFC 9293 sec 3.3.1), each one connection. */
#ifndef IDEMIP_TCP_PCBS
#define IDEMIP_TCP_PCBS 5u
#endif

/** @brief Listening bindings, each one local port in the LISTEN state. */
#ifndef IDEMIP_TCP_LISTEN_PCBS
#define IDEMIP_TCP_LISTEN_PCBS 8u
#endif

/** @brief TCP segments held across all connections. */
#ifndef IDEMIP_TCP_SEGS
#define IDEMIP_TCP_SEGS 16u
#endif

/** @brief Out-of-order segments held per connection. Each pins a receive descriptor. */
#ifndef IDEMIP_TCP_OOSEQ_SEGS
#define IDEMIP_TCP_OOSEQ_SEGS 4u
#endif

/** @brief The Maximum Segment Size that this host sends (RFC 9293 sec 3.7.1). */
#ifndef IDEMIP_TCP_MSS
#define IDEMIP_TCP_MSS 536u
#endif

/** @brief The receive window of a connection, in octets (RFC 9293 sec 3.8.6). */
#ifndef IDEMIP_TCP_WND
#define IDEMIP_TCP_WND (4u * IDEMIP_TCP_MSS)
#endif

/**
 * @brief RFC 9293 sec 3.8.3's R2 for a data segment, counted as retransmissions, which clause (a)
 * allows: "R1 and R2 might be measured in time units or as a count of retransmissions".
 *
 * SHLD-11: "The value of R2 SHOULD correspond to at least 100 seconds." RFC 6298 (5.5) doubles RTO on
 * each expiry from IDEMIP_TCP_RTO_INIT_MS, bounded by IDEMIP_TCP_RTO_MAX_MS, so the twelfth expiry
 * falls far past that.
 */
#ifndef IDEMIP_TCP_MAXRTX
#define IDEMIP_TCP_MAXRTX 12u
#endif

/**
 * @brief The same threshold while the SYN is unacknowledged.
 *
 * RFC 9293 sec 3.8.3 MUST-23: "R2 for a SYN segment MUST be set large enough to provide
 * retransmission of the segment for at least 3 minutes." With RTO starting at
 * IDEMIP_TCP_RTO_INIT_MS and doubling under the IDEMIP_TCP_RTO_MAX_MS bound, the expiries fall at
 * 1, 3, 7, 15, 31, 63, 123 and 183 seconds, so the eighth is the first at or past 180.
 */
#ifndef IDEMIP_TCP_SYNMAXRTX
#define IDEMIP_TCP_SYNMAXRTX 8u
#endif

/** @brief Milliseconds between two TCP timer ticks. */
#ifndef IDEMIP_TCP_TMR_INTERVAL_MS
#define IDEMIP_TCP_TMR_INTERVAL_MS 250u
#endif

/**
 * @brief RFC 9293 sec 3.4.2: "For this specification the MSL is taken to be 2 minutes. This is an
 * engineering choice, and may be changed if experience indicates it is desirable to do so."
 *
 * sec 3.6 MUST-13 lingers a TIME-WAIT connection for twice this.
 */
#ifndef IDEMIP_TCP_MSL_MS
#define IDEMIP_TCP_MSL_MS 120000u
#endif

/**
 * @brief RFC 7323 sec 5.5: an implementation of PAWS includes "a mechanism to 'invalidate' the
 * TS.Recent value when a connection is idle for more than 24 days".
 *
 * 24 days of milliseconds. sec 5.5 takes the worst case of the sec 4 clock range, where "the time to
 * wrap the sign bit will be between 24.8 days and 24800 days".
 */
#ifndef IDEMIP_TCP_TS_RECENT_MAX_MS
#define IDEMIP_TCP_TS_RECENT_MAX_MS 2073600000u
#endif

/**
 * @brief RFC 6298 (2.1): "the sender SHOULD set RTO <- 1 second" until a round-trip time has been
 * measured.
 */
#ifndef IDEMIP_TCP_RTO_INIT_MS
#define IDEMIP_TCP_RTO_INIT_MS 1000u
#endif

/** @brief RFC 6298 (2.4): "if it is less than 1 second, then the RTO SHOULD be rounded up to 1
 * second". */
#ifndef IDEMIP_TCP_RTO_MIN_MS
#define IDEMIP_TCP_RTO_MIN_MS 1000u
#endif

/** @brief RFC 6298 (2.5): "A maximum value MAY be placed on RTO provided it is at least 60
 * seconds." */
#ifndef IDEMIP_TCP_RTO_MAX_MS
#define IDEMIP_TCP_RTO_MAX_MS 60000u
#endif

/**
 * @brief RFC 6298 sec 4's clock granularity G, in milliseconds, which "RTO <- SRTT + max (G,
 * K*RTTVAR)" floors the variance term at. The tick this stack retransmits on is
 * IDEMIP_TCP_TMR_INTERVAL_MS, so that is the granularity.
 */
#ifndef IDEMIP_TCP_RTO_G_MS
#define IDEMIP_TCP_RTO_G_MS IDEMIP_TCP_TMR_INTERVAL_MS
#endif

/** @brief RFC 6298 (2.2): "RTO <- SRTT + max (G, K*RTTVAR) where K = 4", a shift by two. */
#define IDEMIP_TCP_RTO_K_SHIFT 2u

/** @brief RFC 6298 (2.3) alpha, 1/8, a shift by three. */
#define IDEMIP_TCP_RTO_ALPHA_SHIFT 3u

/** @brief RFC 6298 (2.3) beta, 1/4, a shift by two. */
#define IDEMIP_TCP_RTO_BETA_SHIFT 2u

/**
 * @brief RFC 5961 sec 7: "in any 5 second window, no more than 10 challenge ACKs should be sent",
 * and "The values for both the time and number of ACKs SHOULD be tunable by the system
 * administrator".
 */
#ifndef IDEMIP_TCP_CHALLENGE_ACKS
#define IDEMIP_TCP_CHALLENGE_ACKS 10u
#endif

/** @brief The window RFC 5961 sec 7 counts those challenge ACKs in, in milliseconds. */
#ifndef IDEMIP_TCP_CHALLENGE_WINDOW_MS
#define IDEMIP_TCP_CHALLENGE_WINDOW_MS 5000u
#endif

/**
 * @brief RFC 9293 sec 3.8.6.2.1 (3) Fs, "a fraction whose recommended value is 1/2", as a shift.
 *
 * The rule sends when "min(D,U) >= Fs * Max(SND.WND)", so half of the largest window seen is that
 * window shifted right by one.
 */
#define IDEMIP_TCP_SWS_FS_SHIFT 1u

/** @brief RFC 5681 sec 3.2: "the arrival of 3 duplicate ACKs" is the fast retransmit threshold. */
#define IDEMIP_TCP_DUPACK_THRESH 3u

/** @brief RFC 5681 sec 3.1: the SMSS above which the initial window IW is 2 segments. */
#define IDEMIP_TCP_IW_SMSS_HI 2190u

/** @brief RFC 5681 sec 3.1: the SMSS at or below which IW is 4 segments, 3 above it. */
#define IDEMIP_TCP_IW_SMSS_LO 1095u

/**
 * @brief RFC 5681 sec 3.1's initial ssthresh, "set arbitrarily high (e.g., to the size of the
 *        largest possible advertised window)".
 *
 * RFC 7323 sec 2.2 scales a 16-bit Window field by at most Rcv.Wind.Shift, so the largest window a
 * peer can advertise is 0xFFFF shifted left by IDEMIP_TCP_WS_MAX.
 */
#define IDEMIP_TCP_SSTHRESH_INIT (0xFFFFu << IDEMIP_TCP_WS_MAX)

/**
 * @brief RFC 6298 (5.7)'s floor: "the RTO MUST be re-initialized to 3 seconds when data transmission
 *        begins" after the timer expired awaiting the ACK of a SYN.
 */
#define IDEMIP_TCP_RTO_SYN_FLOOR_MS 3000u

/** @brief UDP bindings. */
#ifndef IDEMIP_UDP_PCBS
#define IDEMIP_UDP_PCBS 8u
#endif

/** @brief Raw IP protocol bindings (RFC 1122 sec 3.2). */
#ifndef IDEMIP_RAW_PCBS
#define IDEMIP_RAW_PCBS 2u
#endif

/**
 * @brief Octets of secret the RFC 6528 sec 3 ISN generator keys its PRF with.
 *
 * "ISN = M + F(localip, localport, remoteip, remoteport, secretkey)", and of the key: "Key lengths
 * of 128 bits should be adequate."
 */
#ifndef IDEMIP_TCP_ISN_SECRET_BYTES
#define IDEMIP_TCP_ISN_SECRET_BYTES 16u
#endif

/**
 * @brief Octets the RFC 6528 sec 3 connection-id block spans in the borrow.
 *
 * The PRF input is the concatenation of localip, localport, remoteip, remoteport and secretkey: 16,
 * 2, 16, 2 and IDEMIP_TCP_ISN_SECRET_BYTES octets, 52 in all, taken at a power of two so an index
 * into it is a shift.
 */
#ifndef IDEMIP_TCP_ISN_BLOCK_BYTES
#define IDEMIP_TCP_ISN_BLOCK_BYTES 64u
#endif

/**
 * @brief Octets the PRF's own working set spans in the borrow.
 *
 * RFC 6528 sec 3: "The PRF could be implemented as a cryptographic hash of the concatenation of the
 * connection-id and some secret data". Sized at what ProtoCore's SHA-256 golden takes,
 * PROTOCORE_SHA256_BORROW being 256.
 */
#ifndef IDEMIP_TCP_ISN_HASH_BYTES
#define IDEMIP_TCP_ISN_HASH_BYTES 256u
#endif

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

/** @brief Outstanding DNS queries (RFC 1035). */
#ifndef IDEMIP_DNS_QUERIES
#define IDEMIP_DNS_QUERIES 4u
#endif

/** @brief Cached DNS answers. */
#ifndef IDEMIP_DNS_ENTRIES
#define IDEMIP_DNS_ENTRIES 8u
#endif

/** @brief DNS servers held, from DHCP or RFC 8106 RDNSS. */
#ifndef IDEMIP_DNS_SERVERS
#define IDEMIP_DNS_SERVERS 2u
#endif

/**
 * @brief Octets one held name spans, terminator included.
 *
 * RFC 1035 sec 2.3.4 size limits: "names 255 octets or less". The terminator makes 256.
 */
#ifndef IDEMIP_DNS_NAME_MAX
#define IDEMIP_DNS_NAME_MAX 256u
#endif

/** @brief Names held: one per outstanding query, one per cached answer. */
#define IDEMIP_DNS_NAMES (IDEMIP_DNS_QUERIES + IDEMIP_DNS_ENTRIES)

/** @brief Milliseconds between two retry sweeps. */
#ifndef IDEMIP_DNS_TMR_INTERVAL_MS
#define IDEMIP_DNS_TMR_INTERVAL_MS 1000u
#endif

/** @brief The request retransmission tick (RFC 2131 sec 4.1). */
#ifndef IDEMIP_DHCP4_FINE_TIMER_MS
#define IDEMIP_DHCP4_FINE_TIMER_MS 500u
#endif

/** @brief The T1 and T2 lease tick (RFC 2131 sec 4.4.5). */
#ifndef IDEMIP_DHCP4_COARSE_TIMER_MS
#define IDEMIP_DHCP4_COARSE_TIMER_MS 60000u
#endif

/** @brief The retransmission tick (RFC 8415 sec 15). */
#ifndef IDEMIP_DHCP6_TIMER_MS
#define IDEMIP_DHCP6_TIMER_MS 500u
#endif

/**
 * @brief Octets one held DUID spans (RFC 8415 sec 11.1).
 *
 * "The length of the DUID (not including the type code) is at least 1 octet and at most 128
 * octets", so 130 with the 2-octet type code. A client holds the server's, which arrives opaque.
 */
#ifndef IDEMIP_DHCP6_DUID_MAX
#define IDEMIP_DHCP6_DUID_MAX 130u
#endif

/**
 * @brief Timeouts the list carries at once.
 *
 * One deadline for each active service, summed over the enabled features: one for TCP; three under IPv4 for
 * reassembly, ARP and IGMP; four under IPv6 for ND, reassembly, MLD and DAD; one for DNS; and four
 * per interface for ACD, AutoIP, DHCPv4 and DHCPv6.
 */
#ifndef IDEMIP_TIMEOUTS
#define IDEMIP_TIMEOUTS                                                                                                \
    ((IDEMIP_ENABLE_TCP * 1u) + (IDEMIP_ENABLE_IPV4 * 3u) + (IDEMIP_ENABLE_IPV6 * 4u) + 1u + (IDEMIP_NETIF_COUNT * 4u))
#endif

// ---------------------------------------------------------------------------
// The borrow contract
// ---------------------------------------------------------------------------
/*
 * One IDEMIP_<UNIT>_BORROW per stateful unit, the way PROTOCORE_SHA256_BORROW is stated in
 * protocore_config.h. Each is a FORMULA over the counts above, never a number, so changing a count
 * resizes the borrow and no offset drifts.
 *
 * Three kinds of term appear in one:
 *
 *   IDEMIP_<UNIT>_CTX_BYTES        the running context, the region a unit keeps outside any table.
 *                                  A guess, kept generous. The unit's .c carries
 *                                  EMBED_STATIC_ASSERT(sizeof(<Unit>Ctx) <= IDEMIP_<UNIT>_CTX_BYTES), so a
 *                                  context that outgrows it fails the build naming this macro.
 *   IDEMIP_<UNIT>_<T>_ENTRY_SHIFT  the width of one entry in table T, as a shift. THE ENTRY STRUCT
 *                                  IN THE .c MUST BE PADDED TO 1 << SHIFT, and the .c must assert
 *                                  sizeof(entry) == (1u << SHIFT), so an index is (i << SHIFT) and
 *                                  never (i * sizeof). Each width below is the field list the RFC
 *                                  names, rounded up to a power of two.
 *   a count                        from the sections above, so capacity and footprint move together.
 *
 * The borrow IS the instance, so a unit whose state the RFC puts on one interface has one borrow per
 * interface and the caller takes IDEMIP_NETIF_COUNT of them. Those are marked PER INTERFACE and
 * enter IDEMIP_TOTAL_BORROW scaled. No unit anywhere holds an instance table or a live count.
 */

// --- netif: RFC 1122 sec 3.3.1, RFC 4862 sec 5.5.4 -----------------------------------------------
// One entry per interface: the IPv4 address, mask and gateway RFC 1122 sec 3.3.1 routes an outbound
// datagram by, the MTU the link reports and the MTU a Router Advertisement revised, the hardware
// address, the flags, the checksum-offload mask, and the address of the phy borrow this interface is
// bound through. The IPv6 addresses are their own table, IDEMIP_IP6_ADDRESSES per interface, each
// holding the address, its state, and the preferred and valid lifetimes RFC 4862 sec 5.5.4 ages it
// by.
#ifndef IDEMIP_NETIF_ENTRY_SHIFT
#define IDEMIP_NETIF_ENTRY_SHIFT 6u
#endif
// The slot carries the RFC 4862 sec 5.5.4 stamp on the 64-bit millisecond clock, which is what lets a
// lifetime the RFC states in 32-bit seconds be aged without rounding to a second.
#ifndef IDEMIP_NETIF_ADDR6_ENTRY_SHIFT
#define IDEMIP_NETIF_ADDR6_ENTRY_SHIFT 6u
#endif
// The region ahead of the two tables carries the operand block as well as the context, the operands
// living in the borrow rather than on the namespace: 160 octets of NetifIo, then 32 for NetifCtx.
#ifndef IDEMIP_NETIF_CTX_BYTES
#define IDEMIP_NETIF_CTX_BYTES 192u
#endif
#define IDEMIP_NETIF_BORROW                                                                                            \
    (IDEMIP_NETIF_CTX_BYTES + (IDEMIP_NETIF_COUNT << IDEMIP_NETIF_ENTRY_SHIFT) +                                       \
     ((IDEMIP_NETIF_COUNT * IDEMIP_IP6_ADDRESSES) << IDEMIP_NETIF_ADDR6_ENTRY_SHIFT))

// --- loopif: RFC 1122 sec 3.2.1.3, RFC 4291 sec 2.5.3 --------------------------------------------
// The context holds the two loopback addresses: RFC 1122 sec 3.2.1.3 case (g) "{ 127, <any> }
// Internal host loopback address", and RFC 4291 sec 2.5.3 "The unicast address 0:0:0:0:0:0:0:1 is
// called the loopback address". A looped frame has no DMA buffer to sit in, so the borrow carries
// IDEMIP_LOOPIF_FRAMES of them, each region wide enough for the 1500 octets RFC 8200 sec 5 requires
// a node to accept plus the Ethernet II header, at a power of two.
#ifndef IDEMIP_LOOPIF_FRAME_SHIFT
#define IDEMIP_LOOPIF_FRAME_SHIFT 11u
#endif
// The region ahead of the frame regions carries the operand block as well as the context: 88 octets
// of LoopifIo, then 64 for LoopifCtx.
#ifndef IDEMIP_LOOPIF_CTX_BYTES
#define IDEMIP_LOOPIF_CTX_BYTES 152u
#endif
#define IDEMIP_LOOPIF_BORROW (IDEMIP_LOOPIF_CTX_BYTES + (IDEMIP_LOOPIF_FRAMES << IDEMIP_LOOPIF_FRAME_SHIFT))

// --- dma: PER INTERFACE --------------------------------------------------------------------------
// One descriptor ring belongs to one MAC, so this borrow is per interface. An entry holds the
// address of the frame buffer the driver owns, the length, the ownership and status flags, and the
// pin count that keeps a retained receive buffer out of the engine's hands. The buffers themselves
// are the driver's, reached through phy.h's claim entries, so no frame octet is in this borrow.
#ifndef IDEMIP_DMA_DESC_ENTRY_SHIFT
#define IDEMIP_DMA_DESC_ENTRY_SHIFT 4u
#endif
// The region ahead of the two rings carries the operand block as well as the context: 48 octets of
// DmaIo, then 48 for DmaCtx.
#ifndef IDEMIP_DMA_CTX_BYTES
#define IDEMIP_DMA_CTX_BYTES 96u
#endif
#define IDEMIP_DMA_BORROW                                                                                              \
    (IDEMIP_DMA_CTX_BYTES + (IDEMIP_RX_DESCRIPTORS << IDEMIP_DMA_DESC_ENTRY_SHIFT) +                                   \
     (IDEMIP_TX_DESCRIPTORS << IDEMIP_DMA_DESC_ENTRY_SHIFT))

// --- vlan: IEEE 802.1Q C-Tag, corroborated in RFC 6325 sec 4.1 and RFC 7042 App B.2 --------------
// vlan holds no table, so this region is the whole borrow and carries the operand block of vlan.h as
// well as the context. The block is the frame a parse reads and the frame a build writes, the three
// tag fields RFC 6325 sec 4.1.1 Figure 8 draws, and what the call reports: 72 octets on a target with
// 8-octet pointers. The context behind it is the mark clear leaves, 8 more.
#ifndef IDEMIP_VLAN_CTX_BYTES
#define IDEMIP_VLAN_CTX_BYTES 96u
#endif
#define IDEMIP_VLAN_BORROW (IDEMIP_VLAN_CTX_BYTES)

// --- ethip6: RFC 2464 ----------------------------------------------------------------------------
// ethip6 holds no table either. The operand block is the sec 7 multicast destination and the sec 4
// built-in address a call names, with the three answers it writes: the 6-octet Ethernet multicast
// address, the 8-octet interface identifier, and the 16-octet link-local address, 48 octets in all on
// a target with 8-octet pointers. The context behind it is the mark clear leaves, 8 more.
#ifndef IDEMIP_ETHIP6_CTX_BYTES
#define IDEMIP_ETHIP6_CTX_BYTES 64u
#endif
#define IDEMIP_ETHIP6_BORROW (IDEMIP_ETHIP6_CTX_BYTES)

// --- arp_table: RFC 826 --------------------------------------------------------------------------
// RFC 826 puts "the <protocol type, sender protocol address, sender hardware address> triplet" in
// the table, which over IPv4 on Ethernet is 2, 4 and 6 octets; an entry adds the state, the
// interface it was learned on, the head of its pending list, and the millisecond it was last used.
// A pending entry holds the pinned receive descriptor, the frame length, the protocol address it
// waits on, the table entry it waits on, its deadline, and the next index.
#ifndef IDEMIP_ARP_ENTRY_SHIFT
#define IDEMIP_ARP_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_ARP_PENDING_ENTRY_SHIFT
#define IDEMIP_ARP_PENDING_ENTRY_SHIFT 4u
#endif
// The head region: the arp_table.h operand block, then the private context. sizeof(ArpTableIo) is 96
// on a 64-bit host and the context is 12, so the assert in arp_table.c holds at 128.
#ifndef IDEMIP_ARP_CTX_BYTES
#define IDEMIP_ARP_CTX_BYTES 128u
#endif
#define IDEMIP_ARP_BORROW                                                                                              \
    (IDEMIP_ARP_CTX_BYTES + (IDEMIP_ARP_ENTRIES << IDEMIP_ARP_ENTRY_SHIFT) +                                           \
     (IDEMIP_ARP_PENDING << IDEMIP_ARP_PENDING_ENTRY_SHIFT))

// --- ip4_route: RFC 1122 sec 3.3.1 ---------------------------------------------------------------
// An entry holds the destination, the mask, the next hop, the interface index, the flags, the
// metric, and the RFC 1191 path MTU with the millisecond it was learned.
#ifndef IDEMIP_IP4_ROUTE_ENTRY_SHIFT
#define IDEMIP_IP4_ROUTE_ENTRY_SHIFT 5u
#endif
// The head region: the ip4_route.h operand block, then the private context. sizeof(Ip4RouteIo) is 68
// on a 64-bit host and the context is 8, so the assert in ip4_route.c holds at 96.
#ifndef IDEMIP_IP4_ROUTE_CTX_BYTES
#define IDEMIP_IP4_ROUTE_CTX_BYTES 96u
#endif
#define IDEMIP_IP4_ROUTE_BORROW (IDEMIP_IP4_ROUTE_CTX_BYTES + (IDEMIP_IP4_ROUTES << IDEMIP_IP4_ROUTE_ENTRY_SHIFT))

// --- ip4_forward: RFC 1812 sec 5.2.1.2 -----------------------------------------------------------
// No table: an RFC 1812 sec 5.2.1.2 decision is a function of one datagram and the route the caller
// already looked up, so the borrow is the ip4_forward.h operand block and the sec 5.3.5.2 and sec
// 5.3.7 switches. sizeof(Ip4ForwardIo) is 80 on a 64-bit host and the context is 8, so the assert in
// ip4_forward.c holds at 128.
#ifndef IDEMIP_IP4_FORWARD_CTX_BYTES
#define IDEMIP_IP4_FORWARD_CTX_BYTES 128u
#endif
#define IDEMIP_IP4_FORWARD_BORROW (IDEMIP_IP4_FORWARD_CTX_BYTES)

// --- ip4_reass: RFC 791 sec 3.2, RFC 815 ---------------------------------------------------------
// Three tables. A datagram entry keys on the RFC 791 sec 3.2 buffer identifier, "the concatenation
// of the source, destination, protocol, and identification fields", and carries its deadline, its
// running total length, and the heads of its fragment and hole lists. A fragment entry holds the
// pinned receive descriptor, the fragment offset, the length, the header length and the next index.
// A hole entry is RFC 815's own eight octets: "To store hole.first and hole.last will presumably
// require two octets each. An additional two octets will be required to thread together the entries
// on the hole descriptor list. This leaves at least two more octets to deal with implementation
// idiosyncrasies."
#ifndef IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT
#define IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT
#define IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT 4u
#endif
#ifndef IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT
#define IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT 3u
#endif
// The head region: the ip4_reass.h operand block, then the private context. sizeof(Ip4ReassIo) is 40
// on a 64-bit host and the context is 12, so the assert in ip4_reass.c holds at 64.
#ifndef IDEMIP_IP4_REASS_CTX_BYTES
#define IDEMIP_IP4_REASS_CTX_BYTES 72u
#endif
#define IDEMIP_IP4_REASS_BORROW                                                                                        \
    (IDEMIP_IP4_REASS_CTX_BYTES + (IDEMIP_IP4_REASS_DATAGRAMS << IDEMIP_IP4_REASS_DATAGRAM_ENTRY_SHIFT) +              \
     (IDEMIP_IP4_REASS_FRAGS << IDEMIP_IP4_REASS_FRAG_ENTRY_SHIFT) +                                                   \
     (IDEMIP_IP4_REASS_HOLES << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT))

// --- ip4_frag: RFC 791 sec 3.2 -------------------------------------------------------------------
// The RFC 791 sec 3.2 fragmentation procedure holds no table: the split it walks is one datagram's,
// so the region is the operand block of ip4_frag.h and the cursor behind it. sizeof(Ip4FragIo) is 56
// on a target with 8-octet pointers, and the cursor is 40: where the datagram lies, the original and
// the reduced header lengths step (9) computes, the "NFB*8" octets steps (3) and (4) size, and how
// far the walk has come.
#ifndef IDEMIP_IP4_FRAG_CTX_BYTES
#define IDEMIP_IP4_FRAG_CTX_BYTES 128u
#endif
#define IDEMIP_IP4_FRAG_BORROW (IDEMIP_IP4_FRAG_CTX_BYTES)

// --- acd: RFC 5227, PER INTERFACE ----------------------------------------------------------------
// RFC 5227 sec 2.1 through sec 2.4 run one machine over one address: the address being probed, the
// state, the probes or announcements sent, the next deadline, the millisecond of the last defense,
// and the conflicts counted against MAX_CONFLICTS.
//
// acd holds no table, so this region is the whole borrow and carries the operand block of acd.h as
// well as the context: sizeof(AcdIo) is 64 on a target with 8-octet pointers and the context is 32,
// so the assert in acd.c holds at 128.
#ifndef IDEMIP_ACD_CTX_BYTES
#define IDEMIP_ACD_CTX_BYTES 128u
#endif
#define IDEMIP_ACD_BORROW (IDEMIP_ACD_CTX_BYTES)

// --- autoip: RFC 3927, PER INTERFACE -------------------------------------------------------------
// The selected 169.254/16 address, the state, and the count of addresses tried. The probing and
// defending is ACD's, in its own borrow.
//
// autoip holds no table either, so this region carries the operand block of autoip.h as well as the
// context: sizeof(AutoIpIo) is 48 and the context is 20, so the assert in autoip.c holds at 96.
#ifndef IDEMIP_AUTOIP_CTX_BYTES
#define IDEMIP_AUTOIP_CTX_BYTES 96u
#endif
#define IDEMIP_AUTOIP_BORROW (IDEMIP_AUTOIP_CTX_BYTES)

// --- igmp: RFC 2236 ------------------------------------------------------------------------------
// One table across interfaces: the count is the multicast groups that the interfaces can be members of at the same
// time. An entry holds the group address, the
// interface index, the RFC 2236 sec 6 state, the last-reporter flag, and the report deadline.
#ifndef IDEMIP_IGMP_ENTRY_SHIFT
#define IDEMIP_IGMP_ENTRY_SHIFT 4u
#endif
// Spans the operand block and the context together, as IDEMIP_PHY_BORROW does: igmp.h puts IgmpIo at
// offset zero and the context behind it, holding the RFC 2236 sec 4 record of an IGMPv1 Querier for
// each interface. sizeof(IgmpIo) is 68 on a target with 8-octet pointers and the context is 16 at two
// interfaces, so the assert in igmp.c holds at 128.
#ifndef IDEMIP_IGMP_CTX_BYTES
#define IDEMIP_IGMP_CTX_BYTES 128u
#endif
#define IDEMIP_IGMP_BORROW (IDEMIP_IGMP_CTX_BYTES + (IDEMIP_IGMP_GROUPS << IDEMIP_IGMP_ENTRY_SHIFT))

// --- icmp_in: RFC 792, RFC 1122 sec 3.2.2 --------------------------------------------------------
// icmp_in holds no table, so this region is the whole borrow and carries the operand block of
// icmp_in.h as well as the context. The block is what an arriving message takes, what originating an
// error takes, and what a call reports: 136 octets on a target with 8-octet pointers. The context
// behind it is the mark clear leaves, 4 more.
#ifndef IDEMIP_ICMP_IN_CTX_BYTES
#define IDEMIP_ICMP_IN_CTX_BYTES 160u
#endif
#define IDEMIP_ICMP_IN_BORROW (IDEMIP_ICMP_IN_CTX_BYTES)

// --- ip6_reass: RFC 8200 sec 4.5 -----------------------------------------------------------------
// The same three tables as IPv4, at IPv6 widths. RFC 8200 sec 4.5 matches the fragments of one
// packet by "the same IPv6 Source Address, IPv6 Destination Address, and Fragment Identification",
// 16, 16 and 4 octets, plus the deadline, the running total length, and the two list heads.
#ifndef IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT
#define IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT 6u
#endif
#ifndef IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT
#define IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT 4u
#endif
#ifndef IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT
#define IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT 3u
#endif
// Spans the operand block and the context together, as IDEMIP_PHY_BORROW does: ip6_reass.h puts
// Ip6ReassIo at offset zero and the context behind it, and the assert in ip6_reass.c fires naming
// this macro if either outgrows the pair.
#ifndef IDEMIP_IP6_REASS_CTX_BYTES
#define IDEMIP_IP6_REASS_CTX_BYTES 96u
#endif
#define IDEMIP_IP6_REASS_BORROW                                                                                        \
    (IDEMIP_IP6_REASS_CTX_BYTES + (IDEMIP_IP6_REASS_DATAGRAMS << IDEMIP_IP6_REASS_DATAGRAM_ENTRY_SHIFT) +              \
     (IDEMIP_IP6_REASS_FRAGS << IDEMIP_IP6_REASS_FRAG_ENTRY_SHIFT) +                                                   \
     (IDEMIP_IP6_REASS_HOLES << IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT))

// --- ip6_frag: RFC 8200 sec 4.5 ------------------------------------------------------------------
// Fragmentation is "performed only by source nodes, not by routers", and one source node splits one
// packet at a time, so this unit holds no table either. The region is the operand block of ip6_frag.h
// and the cursor behind it: where the packet lies, the octets the Per-Fragment headers span, the
// Next Header field of the last of them, the Identification, and how far the walk has come.
// sizeof(Ip6FragIo) is 64 on a target with 8-octet pointers, and the cursor is 40.
#ifndef IDEMIP_IP6_FRAG_CTX_BYTES
#define IDEMIP_IP6_FRAG_CTX_BYTES 128u
#endif
#define IDEMIP_IP6_FRAG_BORROW (IDEMIP_IP6_FRAG_CTX_BYTES)
// --- ip6_forward: RFC 8200 sec 3, RFC 4861 sec 8 -------------------------------------------------
// No table: an RFC 8200 sec 3 Hop Limit decision is a function of one packet and the route the caller
// already looked up, so the borrow is the ip6_forward.h operand block and the mark clear leaves.
// sizeof(Ip6ForwardIo) is 64 on a 64-bit host and the context is 4, so the assert in ip6_forward.c
// holds at 128.
#ifndef IDEMIP_IP6_FORWARD_CTX_BYTES
#define IDEMIP_IP6_FORWARD_CTX_BYTES 128u
#endif
#define IDEMIP_IP6_FORWARD_BORROW (IDEMIP_IP6_FORWARD_CTX_BYTES)

// --- nd6: RFC 4861 sec 5.1, RFC 4862, PER INTERFACE ----------------------------------------------
// RFC 4861 sec 5.1: "Hosts will need to maintain the following pieces of information for each
// interface", then names the four. dad and slaac share this borrow, so the context carries their
// RFC 4862 sec 5.4 state as well.
//
//   neighbor cache    "keyed on the neighbor's on-link unicast IP address and contain such
//                     information as its link-layer address, a flag indicating whether the neighbor
//                     is a router..., a pointer to any queued packets..., the reachability state,
//                     the number of unanswered probes, and the time the next Neighbor
//                     Unreachability Detection event is scheduled": 16, 6, 1, 1, 1, 1 and 4 octets.
//   destination cache "maps a destination IP address to the IP address of the next-hop neighbor",
//                     with "the Path MTU (PMTU) and round-trip timers": 16, 16, 2 and 4, plus the
//                     shared neighbor index sec 5.1 requires.
//   prefix list       the prefix and "an associated invalidation timer value": 16 and 4, plus the
//                     prefix length and the interface index.
//   default router    "Router list entries point to entries in the Neighbor Cache" and each "has an
//                     associated invalidation timer value": an index, 4 octets, and the flags.
//   pending           one pinned receive descriptor per held frame, with its length, the neighbor it
//                     waits on, its deadline and the next index.
#ifndef IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT
#define IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_ND6_DESTINATION_ENTRY_SHIFT
#define IDEMIP_ND6_DESTINATION_ENTRY_SHIFT 6u
#endif
#ifndef IDEMIP_ND6_PREFIX_ENTRY_SHIFT
#define IDEMIP_ND6_PREFIX_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_ND6_ROUTER_ENTRY_SHIFT
#define IDEMIP_ND6_ROUTER_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_ND6_PENDING_ENTRY_SHIFT
#define IDEMIP_ND6_PENDING_ENTRY_SHIFT 4u
#endif
// Spans the operand block, the context, and the RFC 4862 sec 5.4 state dad.c and slaac.c keep in this
// borrow. nd6.h puts Nd6Io at offset zero and the context behind it, and the assert in nd6.c fires
// naming this macro if the pair outgrows it.
#ifndef IDEMIP_ND6_CTX_BYTES
#define IDEMIP_ND6_CTX_BYTES 320u
#endif
#define IDEMIP_ND6_BORROW                                                                                              \
    (IDEMIP_ND6_CTX_BYTES + (IDEMIP_ND6_NUM_NEIGHBORS << IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT) +                            \
     (IDEMIP_ND6_NUM_DESTINATIONS << IDEMIP_ND6_DESTINATION_ENTRY_SHIFT) +                                             \
     (IDEMIP_ND6_NUM_PREFIXES << IDEMIP_ND6_PREFIX_ENTRY_SHIFT) +                                                      \
     (IDEMIP_ND6_NUM_ROUTERS << IDEMIP_ND6_ROUTER_ENTRY_SHIFT) +                                                       \
     (IDEMIP_ND6_PENDING << IDEMIP_ND6_PENDING_ENTRY_SHIFT))

// --- dad: RFC 4862 sec 5.4, PER INTERFACE --------------------------------------------------------
// sec 5.4: "Duplicate Address Detection MUST be performed on all unicast addresses prior to assigning
// them to an interface", so one machine runs per tentative address and the table is as wide as the
// interface's address list. An entry holds the tentative address, its state, the solicitations sent
// against DupAddrDetectTransmits and the ones received against the loopback semantics of sec 5.4.3,
// its RetransTimer, the sec 5.4.5 flag saying the identifier came from the hardware address, and the
// millisecond its next deadline falls on: 16, 1, 1, 1, 4, 1 and 4 octets, at a power of two.
// The entry carries its RFC 4862 sec 5.4 deadline on the 64-bit millisecond clock, so a RetransTimer
// a Router Advertisement set is served whole.
#ifndef IDEMIP_DAD_ENTRY_SHIFT
#define IDEMIP_DAD_ENTRY_SHIFT 6u
#endif
// Spans the operand block and the context together, as IDEMIP_PHY_BORROW does: dad.h puts DadIo at
// offset zero and the context behind it, holding the bound sec 5.1 configuration and the mark clear
// leaves. sizeof(DadIo) is 112 on a target with 8-octet pointers and the context is 16, so the assert
// in dad.c holds at 128.
#ifndef IDEMIP_DAD_CTX_BYTES
#define IDEMIP_DAD_CTX_BYTES 144u
#endif
#define IDEMIP_DAD_BORROW (IDEMIP_DAD_CTX_BYTES + (IDEMIP_IP6_ADDRESSES << IDEMIP_DAD_ENTRY_SHIFT))

// --- slaac: RFC 4862 sec 5.3, sec 5.5, PER INTERFACE ---------------------------------------------
// sec 5.2: "A host maintains a list of addresses together with their corresponding lifetimes." An
// entry holds the address, the prefix length it was formed at, which sec 5.5.3 (e) matches an
// advertised prefix against, what sec 2 makes it (preferred or deprecated), and the two sec 5.5.4
// deadlines with the flag each carries for RFC 4861 sec 4.6.2's all-ones infinity: 16, 1, 1, 4, 4 and
// 2 octets, at a power of two.
// The entry carries the two RFC 4862 sec 5.5.4 deadlines on the 64-bit millisecond clock, which is
// what lets a lifetime the RFC states in 32-bit seconds be held without a bound.
#ifndef IDEMIP_SLAAC_ENTRY_SHIFT
#define IDEMIP_SLAAC_ENTRY_SHIFT 6u
#endif
// Spans the operand block and the context together: slaac.h puts SlaacIo at offset zero and the
// context behind it, which is the mark clear leaves. sizeof(SlaacIo) is 112 on a target with 8-octet
// pointers and the context is 4, so the assert in slaac.c holds at 128.
#ifndef IDEMIP_SLAAC_CTX_BYTES
#define IDEMIP_SLAAC_CTX_BYTES 144u
#endif
#define IDEMIP_SLAAC_BORROW (IDEMIP_SLAAC_CTX_BYTES + (IDEMIP_IP6_ADDRESSES << IDEMIP_SLAAC_ENTRY_SHIFT))

// --- rdnss: RFC 8106 sec 5.1, sec 6.1, PER INTERFACE ---------------------------------------------
// sec 6.1 keeps "the DNS Server List, which keeps the list of RDNSS addresses", each entry "a pair of
// an RDNSS address ... and Expiration-time": 16 and 4 octets, plus the flag carrying sec 5.1's
// all-ones infinity, at a power of two. sec 6.1 refreshes an entry when the option arrives "on the
// same interface as a previous RDNSS option", so the list is one interface's.
#ifndef IDEMIP_RDNSS_ENTRY_SHIFT
#define IDEMIP_RDNSS_ENTRY_SHIFT 5u
#endif
// Spans the operand block and the context together: rdnss.h puts RdnssIo at offset zero and the
// context behind it, which is the mark clear leaves. sizeof(RdnssIo) is 80 on a target with 8-octet
// pointers and the context is 4, so the assert in rdnss.c holds at 96.
#ifndef IDEMIP_RDNSS_CTX_BYTES
#define IDEMIP_RDNSS_CTX_BYTES 112u
#endif
#define IDEMIP_RDNSS_BORROW (IDEMIP_RDNSS_CTX_BYTES + (IDEMIP_RDNSS_SERVERS << IDEMIP_RDNSS_ENTRY_SHIFT))

// Each of the three tables above starts at the end of its context, so a context that is not a
// multiple of IDEMIP_ALIGN would misalign one.
EMBED_STATIC_ASSERT(((IDEMIP_DAD_CTX_BYTES | IDEMIP_SLAAC_CTX_BYTES | IDEMIP_RDNSS_CTX_BYTES) & (IDEMIP_ALIGN - 1u)) ==
                        0u,
                    "IDEMIP_DAD_CTX_BYTES, IDEMIP_SLAAC_CTX_BYTES and IDEMIP_RDNSS_CTX_BYTES must be multiples of "
                    "IDEMIP_ALIGN: a table starts at the end of its context");

// --- mld6: RFC 2710 ------------------------------------------------------------------------------
// One table across interfaces, as the IGMP table is. An entry holds the 16-octet
// group address, the interface index, the state, the last-reporter flag, and the report deadline in
// milliseconds, which is what RFC 2710 sec 3.4 states Maximum Response Delay in.
#ifndef IDEMIP_MLD6_ENTRY_SHIFT
#define IDEMIP_MLD6_ENTRY_SHIFT 5u
#endif
// Spans the operand block and the context together, as IDEMIP_PHY_BORROW does: mld6.h puts Mld6Io at
// offset zero and the context behind it, and the assert in mld6.c fires naming this macro if either
// outgrows the pair.
#ifndef IDEMIP_MLD6_CTX_BYTES
#define IDEMIP_MLD6_CTX_BYTES 96u
#endif
#define IDEMIP_MLD6_BORROW (IDEMIP_MLD6_CTX_BYTES + (IDEMIP_MLD6_GROUPS << IDEMIP_MLD6_ENTRY_SHIFT))

// --- icmp6_in: RFC 4443 sec 2.4, sec 3, sec 4 ----------------------------------------------------
// icmp6_in holds no table, so this region is the whole borrow and carries the operand block of
// icmp6_in.h as well as the context. The block is what an arriving message takes, what originating an
// error takes, and what a call reports: 168 octets on a target with 8-octet pointers. The context
// behind it is the mark clear leaves and the sec 2.4 (f) token bucket, which is the tokens left and
// the millisecond the next one refills at, 12 more.
#ifndef IDEMIP_ICMP6_IN_CTX_BYTES
#define IDEMIP_ICMP6_IN_CTX_BYTES 192u
#endif
#define IDEMIP_ICMP6_IN_BORROW (IDEMIP_ICMP6_IN_CTX_BYTES)

// --- raw_pcb: RFC 1122 sec 3.4, RFC 3542 sec 3.1 -------------------------------------------------
// RFC 1122 sec 3.4 names what a binding onto IP itself carries, "SEND(src, dst, prot, TOS, TTL,
// BufPTR, len, Id, DF, opt => result )", the interface having to "provide full access to all the
// mechanisms of the IP layer, including options, Type-of-Service, and Time-to-Live". So an entry is
// the local and remote addresses at 16 octets each with their zones, the interface index, the type of
// service, the hop limit, the protocol, the flags, and the offset RFC 3542 sec 3.1's IPV6_CHECKSUM
// puts the checksum at.
#ifndef IDEMIP_RAW_PCB_ENTRY_SHIFT
#define IDEMIP_RAW_PCB_ENTRY_SHIFT 6u
#endif
// The region also carries raw_pcb.h's operand block, which is 120 octets, the context 4 behind it.
#ifndef IDEMIP_RAW_PCB_CTX_BYTES
#define IDEMIP_RAW_PCB_CTX_BYTES 160u
#endif
#define IDEMIP_RAW_PCB_BORROW (IDEMIP_RAW_PCB_CTX_BYTES + (IDEMIP_RAW_PCBS << IDEMIP_RAW_PCB_ENTRY_SHIFT))

// --- udp_pcb: RFC 768, RFC 1122 sec 4.1 ----------------------------------------------------------
// The same address pair and options as a raw pcb, plus the local and remote ports RFC 768 names, the
// multicast interface and hop limit, and the two RFC 3828 partial-coverage checksum lengths.
#ifndef IDEMIP_UDP_PCB_ENTRY_SHIFT
#define IDEMIP_UDP_PCB_ENTRY_SHIFT 6u
#endif
// The region also carries udp_pcb.h's operand block, which is 136 octets, the context 8 behind it.
#ifndef IDEMIP_UDP_PCB_CTX_BYTES
#define IDEMIP_UDP_PCB_CTX_BYTES 192u
#endif
#define IDEMIP_UDP_PCB_BORROW (IDEMIP_UDP_PCB_CTX_BYTES + (IDEMIP_UDP_PCBS << IDEMIP_UDP_PCB_ENTRY_SHIFT))

// --- udplite: RFC 3828 ---------------------------------------------------------------------------
// udplite holds no table, so this region is the whole borrow and carries the operand block of
// udplite.h as well as the context. The block is one received datagram's operands (the datagram, the
// two IP addresses and the RFC 3828 sec 3.4 IP payload length), one sent datagram's (those plus the
// RFC 768 ports and the sec 3.1 Checksum Coverage), and what the call reports (the payload, the
// covered span, the Coverage and Checksum fields, the status and the reason): 104 octets on a target
// with 8-octet pointers. The context behind it is the mark clear leaves, 4 more.
#ifndef IDEMIP_UDPLITE_CTX_BYTES
#define IDEMIP_UDPLITE_CTX_BYTES 128u
#endif
#define IDEMIP_UDPLITE_BORROW (IDEMIP_UDPLITE_CTX_BYTES)

// --- tcp_pcb: RFC 9293 sec 3.3.1 -----------------------------------------------------------------
// Four tables. A TCB carries what RFC 9293 sec 3.3.1 lists: "the local and remote IP addresses and
// port numbers", then the send variables SND.UNA, SND.NXT, SND.WND, SND.UP, SND.WL1, SND.WL2 and
// ISS, and the receive variables RCV.NXT, RCV.WND, RCV.UP and IRS, at 4 octets each. Added to those:
// the sec 3.3.2 state, the RFC 6298 SRTT, RTTVAR and RTO with the retransmission count, the RFC 5681
// cwnd and ssthresh with the RFC 3465 byte counter, the RFC 5961 sec 5 MAX.SND.WND the ACK range is
// checked against, the RFC 7323 window scales and timestamps, the
// RFC 2018 SACK blocks at 8 octets each, the RFC 1122 sec 4.2.3.6 keepalive counters, and the heads
// of the three queues below. A listener is the address pair, the port, the state and the backlog. A
// send-queue segment is its sequence number, length, option flags and data reference. An
// out-of-order segment is the pinned receive descriptor with its sequence number, length and offset.
#ifndef IDEMIP_TCP_PCB_ENTRY_SHIFT
#define IDEMIP_TCP_PCB_ENTRY_SHIFT 8u
#endif
#ifndef IDEMIP_TCP_LISTEN_ENTRY_SHIFT
#define IDEMIP_TCP_LISTEN_ENTRY_SHIFT 6u
#endif
#ifndef IDEMIP_TCP_SEG_ENTRY_SHIFT
#define IDEMIP_TCP_SEG_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_TCP_OOSEQ_ENTRY_SHIFT
#define IDEMIP_TCP_OOSEQ_ENTRY_SHIFT 4u
#endif
// The region also carries tcp_pcb.h's operand block, which is 392 octets, the context 8 behind it.
// The block holds one whole TCB's worth of fields, load and store copying the RFC 9293 sec 3.3.1
// variables, the sec 3.3.2 state and the estimator and congestion state through it.
#ifndef IDEMIP_TCP_PCB_CTX_BYTES
#define IDEMIP_TCP_PCB_CTX_BYTES 432u
#endif
#define IDEMIP_TCP_PCB_BORROW                                                                                          \
    (IDEMIP_TCP_PCB_CTX_BYTES + (IDEMIP_TCP_PCBS << IDEMIP_TCP_PCB_ENTRY_SHIFT) +                                      \
     (IDEMIP_TCP_LISTEN_PCBS << IDEMIP_TCP_LISTEN_ENTRY_SHIFT) + (IDEMIP_TCP_SEGS << IDEMIP_TCP_SEG_ENTRY_SHIFT) +     \
     ((IDEMIP_TCP_PCBS * IDEMIP_TCP_OOSEQ_SEGS) << IDEMIP_TCP_OOSEQ_ENTRY_SHIFT))

// --- tcp_in: RFC 9293 sec 3.10.7 -----------------------------------------------------------------
// tcp_in holds no table, so this region is the whole borrow and carries the operand block of tcp_in.h
// as well as the context. The block is one arriving segment's RFC 9293 sec 3.3.1 Table 4 variables
// with the sec 3.1 control bits, one whole TCB's worth of sec 3.3.1 variables and control state that
// a load fills and a store takes back, and what the call reports: 280 octets on a target with
// 8-octet pointers. The context behind it is the mark clear leaves and RFC 5961 sec 7's challenge-ACK
// counter with the millisecond its window opened at, 12 more.
#ifndef IDEMIP_TCP_IN_CTX_BYTES
#define IDEMIP_TCP_IN_CTX_BYTES 304u
#endif
#define IDEMIP_TCP_IN_BORROW (IDEMIP_TCP_IN_CTX_BYTES)

// --- tcp_out: RFC 9293 sec 3.7, sec 3.8 ----------------------------------------------------------
// tcp_out holds no table either. The operand block is what a build takes (the caller's buffer, the
// four-tuple, the sec 3.1 header fields and the sec 3.2 options), what the sec 3.8.6.2.1 send rule
// takes, one whole TCB's worth of sec 3.3.1 variables and control state, and what the call reports:
// 320 octets on a target with 8-octet pointers. The context behind it is the mark clear leaves.
#ifndef IDEMIP_TCP_OUT_CTX_BYTES
#define IDEMIP_TCP_OUT_CTX_BYTES 336u
#endif
#define IDEMIP_TCP_OUT_BORROW (IDEMIP_TCP_OUT_CTX_BYTES)

// --- tcp_isn: RFC 6528 ---------------------------------------------------------------------------
// The context holds the secret key and the 4-microsecond timer's base. The block is the
// connection-id the PRF is fed, and the hash region is the PRF's working set; both are regions of
// the borrow because no array here has automatic storage duration.
// The region also carries tcp_isn.h's operand block, which is 64 octets, the context 28 behind it:
// the secret key, M's base, and the mark reset leaves.
#ifndef IDEMIP_TCP_ISN_CTX_BYTES
#define IDEMIP_TCP_ISN_CTX_BYTES 128u
#endif
#define IDEMIP_TCP_ISN_BORROW (IDEMIP_TCP_ISN_CTX_BYTES + IDEMIP_TCP_ISN_BLOCK_BYTES + IDEMIP_TCP_ISN_HASH_BYTES)

// --- dhcp4: RFC 2131, PER INTERFACE --------------------------------------------------------------
// One lease machine per interface: the sec 4.4 state, the 'xid' sec 4.1 matches replies on, the
// retry count and its deadline, the server that offered the lease, the offered address, mask and
// gateway, and the sec 4.4.5 lease time with T1 and T2. The RFC 2131 sec 2 'file' field is not in
// it; a build that wants BOOTP's 128-octet boot file name raises this macro.
//
// dhcp4 holds no table, so this region is the whole borrow and carries the operand block of dhcp4.h
// as well as the context: 144 and 72 octets on a target with 8-octet pointers.
#ifndef IDEMIP_DHCP4_CTX_BYTES
#define IDEMIP_DHCP4_CTX_BYTES 264u
#endif
#define IDEMIP_DHCP4_BORROW (IDEMIP_DHCP4_CTX_BYTES)

// --- dhcp6: RFC 8415, PER INTERFACE --------------------------------------------------------------
// The sec 18 state machine, the transaction id, the retry count and its sec 15 deadline, and the
// sec 21.4 IA_NA with its IAID, T1, T2 and the sec 21.6 IAADDR address with its preferred and valid
// lifetimes. The server's DUID gets its own region, being opaque and up to IDEMIP_DHCP6_DUID_MAX
// octets.
//
// This region carries the operand block of dhcp6.h as well as the context, the DUID region following
// both: 168 and 104 octets on a target with 8-octet pointers.
#ifndef IDEMIP_DHCP6_CTX_BYTES
#define IDEMIP_DHCP6_CTX_BYTES 352u
#endif
#define IDEMIP_DHCP6_BORROW (IDEMIP_DHCP6_CTX_BYTES + IDEMIP_ROUND_UP(IDEMIP_DHCP6_DUID_MAX, IDEMIP_ALIGN))

// --- dns: RFC 1035, RFC 5452 ---------------------------------------------------------------------
// A query entry holds the RFC 5452 random transaction id and source port, the server index, the
// retry count, the state, its deadline, and the index of the name it asked for. A cached entry holds
// the answer address, the RFC 1035 sec 3.2.1 TYPE, the TTL and the same name index. Names are one
// table at IDEMIP_DNS_NAME_MAX each, one per query and one per cached answer. A server entry is an
// address with its zone.
// RFC 5452 sec 9.1 matches a response's destination address "against query source address", so each
// outstanding question records the local address its datagram was sent from, which is sixteen octets.
#ifndef IDEMIP_DNS_QUERY_ENTRY_SHIFT
#define IDEMIP_DNS_QUERY_ENTRY_SHIFT 6u
#endif
#ifndef IDEMIP_DNS_ENTRY_SHIFT
#define IDEMIP_DNS_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_DNS_NAME_SHIFT
#define IDEMIP_DNS_NAME_SHIFT 8u
#endif
#ifndef IDEMIP_DNS_SERVER_ENTRY_SHIFT
#define IDEMIP_DNS_SERVER_ENTRY_SHIFT 5u
#endif
// This region carries the operand block of dns.h as well as the context, the four tables following
// both: 200 and 16 octets on a target with 8-octet pointers.
#ifndef IDEMIP_DNS_CTX_BYTES
#define IDEMIP_DNS_CTX_BYTES 232u
#endif
#define IDEMIP_DNS_BORROW                                                                                              \
    (IDEMIP_DNS_CTX_BYTES + (IDEMIP_DNS_QUERIES << IDEMIP_DNS_QUERY_ENTRY_SHIFT) +                                     \
     (IDEMIP_DNS_ENTRIES << IDEMIP_DNS_ENTRY_SHIFT) + (IDEMIP_DNS_NAMES << IDEMIP_DNS_NAME_SHIFT) +                    \
     (IDEMIP_DNS_SERVERS << IDEMIP_DNS_SERVER_ENTRY_SHIFT))

// --- timeouts ------------------------------------------------------------------------------------
// An entry is a millisecond deadline, the id of the unit whose tick it belongs to, an argument index
// into that unit's own table, the flags, and the next index. No entry holds a function pointer: the
// tick order is fixed in core/dispatch.c, so a deadline names a unit rather than dispatching to one.
#ifndef IDEMIP_TIMEOUT_ENTRY_SHIFT
#define IDEMIP_TIMEOUT_ENTRY_SHIFT 3u
#endif
#ifndef IDEMIP_TIMEOUTS_CTX_BYTES
#define IDEMIP_TIMEOUTS_CTX_BYTES 64u
#endif
#define IDEMIP_TIMEOUTS_BORROW (IDEMIP_TIMEOUTS_CTX_BYTES + (IDEMIP_TIMEOUTS << IDEMIP_TIMEOUT_ENTRY_SHIFT))

// --- tick ----------------------------------------------------------------------------------------
// The scheduler. Its context holds the millisecond the tick was entered at, the phase the fixed order
// has reached, the cursor into that order, and the descriptor a flush step reported and unpins on the
// step after. One entry per interface holds the nd6 borrow that interface's neighbor machine runs in,
// RFC 4861 sec 5.1 keeping those four structures per interface.
#ifndef IDEMIP_TICK_IF_ENTRY_SHIFT
#define IDEMIP_TICK_IF_ENTRY_SHIFT 5u
#endif
// The region ahead of the table carries the operand block as well as the context: sizeof(TickIo) is
// 176 on a target with 8-octet pointers and the context is 32, so the assert in tick.c holds at 256.
#ifndef IDEMIP_TICK_CTX_BYTES
#define IDEMIP_TICK_CTX_BYTES 256u
#endif
#define IDEMIP_TICK_BORROW (IDEMIP_TICK_CTX_BYTES + (IDEMIP_NETIF_COUNT << IDEMIP_TICK_IF_ENTRY_SHIFT))

// --- dispatch: RFC 1122 sec 3.1 ------------------------------------------------------------------
// The receive path, frame to pcb. Two tables. One entry per interface holds the dma borrow that
// interface's ring pair runs in, the IEEE 802.1Q VLAN ID the interface is a member of, whether it is
// tagged at all, and the last VLAN ID a policy drop discarded: a Gauge in an idemIP-private
// per-interface group, never a fourteenth object in the RFC 1213 sec 6.4 ifEntry. One entry per TCB
// holds the RFC 9293 sec 3.10.7.4 MUST-58 aggregation bit and the interface the connection's held
// segments were pinned on.
#ifndef IDEMIP_DISPATCH_IF_ENTRY_SHIFT
#define IDEMIP_DISPATCH_IF_ENTRY_SHIFT 4u
#endif
#ifndef IDEMIP_DISPATCH_PCB_ENTRY_SHIFT
#define IDEMIP_DISPATCH_PCB_ENTRY_SHIFT 3u
#endif
// The region ahead of the two tables carries the operand block as well as the context: the block is
// the sixteen borrows a bind takes, one interface's row, one frame's operands and one connection's,
// with what the call reports, and the context behind it holds the same sixteen addresses copied out
// of the block.
#ifndef IDEMIP_DISPATCH_CTX_BYTES
#define IDEMIP_DISPATCH_CTX_BYTES 512u
#endif
#define IDEMIP_DISPATCH_BORROW                                                                                         \
    (IDEMIP_DISPATCH_CTX_BYTES + (IDEMIP_NETIF_COUNT << IDEMIP_DISPATCH_IF_ENTRY_SHIFT) +                              \
     (IDEMIP_TCP_PCBS << IDEMIP_DISPATCH_PCB_ENTRY_SHIFT))

// --- stats: RFC 1213 -----------------------------------------------------------------------------
// The context holds the counters RFC 1213 defines outside its per-interface table: 17 in the IP
// group of sec 6.6, 26 in the ICMP group of sec 6.7, 10 in the TCP group of sec 6.8 and 4 in the UDP
// group of sec 6.9, at 4 octets each, with the IP and ICMP groups counted once for IPv4 and once for
// IPv6. The per-interface entry is the 13 counters and gauges of the sec 6.4 ifEntry: ifSpeed,
// ifInOctets, ifInUcastPkts, ifInNUcastPkts, ifInDiscards, ifInErrors, ifInUnknownProtos,
// ifOutOctets, ifOutUcastPkts, ifOutNUcastPkts, ifOutDiscards, ifOutErrors and ifOutQLen.
#ifndef IDEMIP_STATS_IF_ENTRY_SHIFT
#define IDEMIP_STATS_IF_ENTRY_SHIFT 6u
#endif
#ifndef IDEMIP_STATS_CTX_BYTES
#define IDEMIP_STATS_CTX_BYTES 512u
#endif
#define IDEMIP_STATS_BORROW (IDEMIP_STATS_CTX_BYTES + (IDEMIP_NETIF_COUNT << IDEMIP_STATS_IF_ENTRY_SHIFT))

// --- ip4_addr: RFC 791 sec 3.2, RFC 1122 sec 3.2.1.3, RFC 1112 sec 6.4 ---------------------------
// ip4_addr holds no table, so this region is the whole borrow and carries the operand block of
// ip4_addr.h as well as the context. The block is the three operand sets, the network, directed
// broadcast and host parts a netmask test reports, and the six octets RFC 1112 sec 6.4 maps a group
// onto: 56 octets. The context behind it is the mark clear leaves.
#ifndef IDEMIP_IP4_ADDR_CTX_BYTES
#define IDEMIP_IP4_ADDR_CTX_BYTES 96u
#endif
#define IDEMIP_IP4_ADDR_BORROW (IDEMIP_IP4_ADDR_CTX_BYTES)

// --- ip6_addr: RFC 4291 sec 2, RFC 4007 sec 5, sec 6 ---------------------------------------------
// ip6_addr holds no table either. The block is the four operand sets, the RFC 4007 sec 6 zone index,
// the sixteen octets of an RFC 4291 sec 2.7.1 solicited-node address, and the type, scope and flags
// a classify reports: 88 octets on a target with 8-octet pointers. The context behind it is the mark
// clear leaves.
#ifndef IDEMIP_IP6_ADDR_CTX_BYTES
#define IDEMIP_IP6_ADDR_CTX_BYTES 128u
#endif
#define IDEMIP_IP6_ADDR_BORROW (IDEMIP_IP6_ADDR_CTX_BYTES)

// --- ip6_select: RFC 6724 sec 2.1, sec 4, sec 5, sec 6 -------------------------------------------
// Four regions. A candidate entry is the address RFC 6724 sec 4 admits into the candidate set with
// its RFC 4007 zone and interface, plus the five flags sec 5 cannot derive from the address: the
// RFC 4862 deprecated state Rule 3 reads, the RFC 6275 home and care-of designations Rule 4 reads,
// the RFC 4941 temporary kind Rule 7 reads, and Rule 5.5's next-hop assignment. A destination entry
// is the address, its zone and interface, the candidate index sec 6 writes Source(D) as, Rule 1's
// unreachable flag and Rule 7's encapsulation flag. A policy entry is one row of the sec 2.1 table:
// "a longest-matching-prefix lookup table", holding the prefix, its length, Precedence(A), Label(A)
// and the optional zone index sec 2.1 lets a non-global row be qualified with. The order region is
// one octet per destination, the sorted positions sec 6 produces.
//
// The candidate set holds every address the node has, sec 4 recommending "the set of unicast
// addresses assigned to the interface that will be used to send to the destination" and allowing a
// router "unicast addresses assigned to any interface that forwards packets".
#ifndef IDEMIP_IP6_SELECT_SOURCES
#define IDEMIP_IP6_SELECT_SOURCES (IDEMIP_NETIF_COUNT * IDEMIP_IP6_ADDRESSES)
#endif
/** @brief Destinations one sec 6 sort orders, the list an address lookup returned. */
#ifndef IDEMIP_IP6_SELECT_DESTS
#define IDEMIP_IP6_SELECT_DESTS 8u
#endif
/** @brief Rows the sec 2.1 policy table holds, the nine default ones included. */
#ifndef IDEMIP_IP6_SELECT_POLICIES
#define IDEMIP_IP6_SELECT_POLICIES 16u
#endif
#ifndef IDEMIP_IP6_SELECT_SOURCE_ENTRY_SHIFT
#define IDEMIP_IP6_SELECT_SOURCE_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_IP6_SELECT_DEST_ENTRY_SHIFT
#define IDEMIP_IP6_SELECT_DEST_ENTRY_SHIFT 5u
#endif
#ifndef IDEMIP_IP6_SELECT_POLICY_ENTRY_SHIFT
#define IDEMIP_IP6_SELECT_POLICY_ENTRY_SHIFT 5u
#endif
// Spans the operand block and the context together, as IDEMIP_PHY_BORROW does: ip6_select.h puts
// Ip6SelectIo at offset zero and the context behind it, and the assert in ip6_select.c fires naming
// this macro if the pair outgrows it. The block is the four operand sets and what a selection, a
// sort read and a sec 2.1 lookup report: 144 octets on a target with 8-octet pointers.
#ifndef IDEMIP_IP6_SELECT_CTX_BYTES
#define IDEMIP_IP6_SELECT_CTX_BYTES 192u
#endif
#define IDEMIP_IP6_SELECT_BORROW                                                                                       \
    (IDEMIP_IP6_SELECT_CTX_BYTES + (IDEMIP_IP6_SELECT_SOURCES << IDEMIP_IP6_SELECT_SOURCE_ENTRY_SHIFT) +               \
     (IDEMIP_IP6_SELECT_DESTS << IDEMIP_IP6_SELECT_DEST_ENTRY_SHIFT) +                                                 \
     (IDEMIP_IP6_SELECT_POLICIES << IDEMIP_IP6_SELECT_POLICY_ENTRY_SHIFT) +                                            \
     IDEMIP_ROUND_UP(IDEMIP_IP6_SELECT_DESTS, IDEMIP_ALIGN))
// --- pmtu4: RFC 1191 -----------------------------------------------------------------------------
// The estimate and the timestamp aging it are the routing table's, RFC 1191 sec 6.2 putting them "as
// a field in the routing table entries", so this unit holds no table: the region is the whole borrow
// and carries the operand block of pmtu4.h and the mark clear leaves. Table 7-1 of sec 7 is const
// and lives in rodata rather than in any borrow.

/** @brief Rows in RFC 1191 Table 7-1, "Common MTUs in the Internet": the Plateau column, as printed. */
#ifndef IDEMIP_PMTU4_PLATEAUS
#define IDEMIP_PMTU4_PLATEAUS 11u
#endif

/**
 * @brief RFC 1191 sec 3: milliseconds before an estimate is raised again.
 *
 * "An attempt to detect an increase (by sending a datagram larger than the current estimate) MUST
 * NOT be done less than 5 minutes after a Datagram Too Big message has been received for the given
 * destination... We recommend setting these timers at twice their minimum values (10 minutes and 2
 * minutes, respectively)." sec 6.3 states the same interval as "on the order of 10 minutes".
 */
#ifndef IDEMIP_PMTU4_INCREASE_MS
#define IDEMIP_PMTU4_INCREASE_MS 600000u
#endif

/**
 * @brief RFC 1191 sec 3: milliseconds before an estimate is raised again after a raise succeeded.
 *
 * The second of sec 3's two minimum intervals, "or less than 1 minute after a previous, successful
 * attempted increase", set at the recommended twice its minimum.
 */
#ifndef IDEMIP_PMTU4_RAISE_MS
#define IDEMIP_PMTU4_RAISE_MS 120000u
#endif

#ifndef IDEMIP_PMTU4_CTX_BYTES
#define IDEMIP_PMTU4_CTX_BYTES 72u
#endif
#define IDEMIP_PMTU4_BORROW (IDEMIP_PMTU4_CTX_BYTES)

EMBED_STATIC_ASSERT(
    IDEMIP_PMTU4_INCREASE_MS >= 300000u,
    "RFC 1191 sec 3: an increase attempt MUST NOT be made less than 5 minutes after a Datagram Too Big");
EMBED_STATIC_ASSERT(
    IDEMIP_PMTU4_RAISE_MS >= 60000u,
    "RFC 1191 sec 3: an increase attempt MUST NOT be made less than 1 minute after a previous increase");

// --- pmtu6: RFC 8201, PER INTERFACE --------------------------------------------------------------
// The estimate is the nd6 Destination Cache's, RFC 8201 sec 5.2 storing "a PMTU value ... with the
// corresponding entry in the destination cache". That row carries no timestamp for it, so the clock
// sec 5.3 ages by is one stamp per path here: the 16-octet destination and the millisecond the
// estimate was last decreased. sec 5.2: "For nodes with multiple interfaces, Path MTU information
// should be maintained for each IPv6 link", so the borrow is per interface, and one stamp per row the
// Destination Cache can hold covers every path that cache knows.
#define IDEMIP_PMTU6_PATHS IDEMIP_ND6_NUM_DESTINATIONS
#ifndef IDEMIP_PMTU6_ENTRY_SHIFT
#define IDEMIP_PMTU6_ENTRY_SHIFT 5u
#endif

/**
 * @brief RFC 8201 sec 5.3: milliseconds before a path is probed for a larger PMTU.
 *
 * "When a PMTU value has not been decreased for a while (on the order of 10 minutes), it should
 * probe to find if a larger PMTU is supported." sec 4 floors it: an attempt "must not be done less
 * than 5 minutes after a Packet Too Big message has been received for the given path. The
 * recommended setting for this timer is twice its minimum value (10 minutes)."
 */
#ifndef IDEMIP_PMTU6_PROBE_MS
#define IDEMIP_PMTU6_PROBE_MS 600000u
#endif

// Spans the operand block and the context together, as IDEMIP_ND6_CTX_BYTES does: pmtu6.h puts
// Pmtu6Io at offset zero and the context behind it, 64 and 4 octets on a target with 8-octet
// pointers, and the assert in pmtu6.c fires naming this macro if the pair outgrows it.
#ifndef IDEMIP_PMTU6_CTX_BYTES
#define IDEMIP_PMTU6_CTX_BYTES 96u
#endif
#define IDEMIP_PMTU6_BORROW (IDEMIP_PMTU6_CTX_BYTES + (IDEMIP_PMTU6_PATHS << IDEMIP_PMTU6_ENTRY_SHIFT))

EMBED_STATIC_ASSERT(IDEMIP_PMTU6_PROBE_MS >= 300000u,
                    "RFC 8201 sec 4: a probe must not be made less than 5 minutes after a Packet Too Big");

// The stamp table starts at the end of the head region, so that region is a whole number of
// alignments, and stamp i sits at (i << SHIFT), so one stamp is IDEMIP_ALIGN or wider.
EMBED_STATIC_ASSERT(((IDEMIP_PMTU4_CTX_BYTES | IDEMIP_PMTU6_CTX_BYTES) & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_PMTU4_CTX_BYTES and IDEMIP_PMTU6_CTX_BYTES must be multiples of IDEMIP_ALIGN");
EMBED_STATIC_ASSERT((1u << IDEMIP_PMTU6_ENTRY_SHIFT) >= IDEMIP_ALIGN,
                    "a pmtu6 stamp must be IDEMIP_ALIGN or wider: stamp i sits at (i << IDEMIP_PMTU6_ENTRY_SHIFT)");

// --- the whole footprint -------------------------------------------------------------------------

/**
 * @brief Every borrow a per-interface unit takes, for one interface.
 *
 * phy, dma, nd6, acd, autoip, dhcp4 and dhcp6 hold state the RFC puts on one interface, so the
 * caller takes IDEMIP_NETIF_COUNT of each.
 *
 * dad, slaac and rdnss are the same: RFC 4862 sec 5 performs autoconfiguration "on a per-interface
 * basis", and RFC 8106 sec 6.1 refreshes a DNS Server List entry per interface.
 */
// One term per line, so a unit adding itself appends a line and never rewrites the macro. Two
// agents rewrote it at once and a union merge kept both copies; a line each cannot collide.
#define IDEMIP_PER_NETIF_BORROW                                                                                        \
    (IDEMIP_PHY_BORROW + IDEMIP_DMA_BORROW + IDEMIP_ND6_BORROW + IDEMIP_ACD_BORROW + IDEMIP_AUTOIP_BORROW +            \
     IDEMIP_PMTU6_BORROW + IDEMIP_DHCP4_BORROW + IDEMIP_DHCP6_BORROW + IDEMIP_DAD_BORROW + IDEMIP_SLAAC_BORROW +       \
     IDEMIP_RDNSS_BORROW)

/** @brief Every borrow a unit holding one table across all interfaces takes. */
#define IDEMIP_SHARED_BORROW                                                                                           \
    (IDEMIP_NETIF_BORROW + IDEMIP_LOOPIF_BORROW + IDEMIP_ARP_BORROW + IDEMIP_IP4_ROUTE_BORROW +                        \
     IDEMIP_IP4_FORWARD_BORROW + IDEMIP_IP6_FORWARD_BORROW + IDEMIP_IP4_REASS_BORROW + IDEMIP_IGMP_BORROW +            \
     IDEMIP_IP6_REASS_BORROW + IDEMIP_MLD6_BORROW + IDEMIP_ICMP_IN_BORROW + IDEMIP_ICMP6_IN_BORROW +                   \
     IDEMIP_RAW_PCB_BORROW + IDEMIP_UDP_PCB_BORROW + IDEMIP_TCP_PCB_BORROW + IDEMIP_TCP_IN_BORROW +                    \
     IDEMIP_UDPLITE_BORROW + IDEMIP_TCP_OUT_BORROW + IDEMIP_TCP_ISN_BORROW + IDEMIP_IP4_FRAG_BORROW +                  \
     IDEMIP_IP6_FRAG_BORROW + IDEMIP_IP4_ADDR_BORROW + IDEMIP_IP6_ADDR_BORROW + IDEMIP_IP6_SELECT_BORROW +             \
     IDEMIP_PMTU4_BORROW + IDEMIP_VLAN_BORROW + IDEMIP_ETHIP6_BORROW + IDEMIP_DNS_BORROW + IDEMIP_TIMEOUTS_BORROW +    \
     IDEMIP_TICK_BORROW + IDEMIP_DISPATCH_BORROW + IDEMIP_STATS_BORROW)

/**
 * @brief Every octet of .bss a full build takes, so the footprint is one number a reader can see.
 *
 * No figure is written here. A borrow changes whenever a unit's context or a count changes, so a
 * number in this comment goes stale the moment it is right, and one already had. Run
 * tools/idemip_sizes.c, which prints every term and the sum the compiler computed.
 *
 * The frame buffers are not in it, being the driver's storage rather than any borrow's, and
 * neither is the caller's own stack.
 */
#define IDEMIP_TOTAL_BORROW (IDEMIP_SHARED_BORROW + (IDEMIP_NETIF_COUNT * IDEMIP_PER_NETIF_BORROW))

// ---------------------------------------------------------------------------
// The receive ring cannot starve
// ---------------------------------------------------------------------------

/**
 * @brief Receive descriptors every retaining unit can hold pinned at once.
 *
 * A retained frame stays in the buffer the DMA engine wrote it to, so the descriptor is not
 * returned to the ring until the unit holding it is done. Every one of these capacities is fixed
 * above, so the worst case is a number rather than a risk.
 *
 * The five terms are every table above whose entry holds a pinned receive descriptor. The loopback
 * frames are loopif's own region and the DNS names are the resolver's own, so neither pins one, and
 * the send-queue and listener tables face the transmit ring.
 */
#define IDEMIP_MAX_PINNED_FRAMES                                                                                       \
    (IDEMIP_IP4_REASS_FRAGS + IDEMIP_IP6_REASS_FRAGS + (IDEMIP_TCP_PCBS * IDEMIP_TCP_OOSEQ_SEGS) +                     \
     IDEMIP_ARP_PENDING + IDEMIP_ND6_PENDING)

EMBED_STATIC_ASSERT(IDEMIP_RX_DESCRIPTORS > IDEMIP_MAX_PINNED_FRAMES,
                    "the receive ring starves when every retaining unit is full: raise IDEMIP_RX_DESCRIPTORS above "
                    "IDEMIP_MAX_PINNED_FRAMES, or lower a retention count");

EMBED_STATIC_ASSERT((IDEMIP_CACHE_LINE_BYTES & (IDEMIP_CACHE_LINE_BYTES - 1u)) == 0u,
                    "IDEMIP_CACHE_LINE_BYTES must be a power of two: a buffer stride rounds up to it with a mask");

EMBED_STATIC_ASSERT((IDEMIP_ALIGN & (IDEMIP_ALIGN - 1u)) == 0u, "IDEMIP_ALIGN must be a power of two");

EMBED_STATIC_ASSERT((IDEMIP_RX_DESCRIPTORS & (IDEMIP_RX_DESCRIPTORS - 1u)) == 0u,
                    "IDEMIP_RX_DESCRIPTORS must be a power of two: the ring index is a mask");

EMBED_STATIC_ASSERT((IDEMIP_TX_DESCRIPTORS & (IDEMIP_TX_DESCRIPTORS - 1u)) == 0u,
                    "IDEMIP_TX_DESCRIPTORS must be a power of two: the ring index is a mask");

// ---------------------------------------------------------------------------
// The borrow map holds together
// ---------------------------------------------------------------------------

EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT >= 1u,
                    "IDEMIP_NETIF_COUNT must be at least one: every borrow above is an interface's");

// Every table starts right after its context and every entry after the one before it, so a context
// that is not a multiple of IDEMIP_ALIGN, or an entry narrower than it, misaligns the table.
EMBED_STATIC_ASSERT(
    ((IDEMIP_NETIF_CTX_BYTES | IDEMIP_LOOPIF_CTX_BYTES | IDEMIP_DMA_CTX_BYTES | IDEMIP_ARP_CTX_BYTES |
      IDEMIP_IP4_ROUTE_CTX_BYTES | IDEMIP_IP4_REASS_CTX_BYTES | IDEMIP_ACD_CTX_BYTES | IDEMIP_AUTOIP_CTX_BYTES |
      IDEMIP_IGMP_CTX_BYTES | IDEMIP_IP6_REASS_CTX_BYTES | IDEMIP_ND6_CTX_BYTES | IDEMIP_MLD6_CTX_BYTES |
      IDEMIP_RAW_PCB_CTX_BYTES | IDEMIP_UDP_PCB_CTX_BYTES | IDEMIP_UDPLITE_CTX_BYTES | IDEMIP_TCP_PCB_CTX_BYTES |
      IDEMIP_TCP_IN_CTX_BYTES | IDEMIP_TCP_OUT_CTX_BYTES | IDEMIP_TCP_ISN_CTX_BYTES | IDEMIP_DHCP4_CTX_BYTES |
      IDEMIP_DHCP6_CTX_BYTES | IDEMIP_DNS_CTX_BYTES | IDEMIP_TIMEOUTS_CTX_BYTES | IDEMIP_TICK_CTX_BYTES |
      IDEMIP_DISPATCH_CTX_BYTES | IDEMIP_STATS_CTX_BYTES) &
     (IDEMIP_ALIGN - 1u)) == 0u,
    "every IDEMIP_*_CTX_BYTES must be a multiple of IDEMIP_ALIGN: a table starts at the end of its context");

EMBED_STATIC_ASSERT((1u << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT) >= IDEMIP_ALIGN &&
                        (1u << IDEMIP_ND6_ROUTER_ENTRY_SHIFT) >= IDEMIP_ALIGN &&
                        (1u << IDEMIP_TIMEOUT_ENTRY_SHIFT) >= IDEMIP_ALIGN,
                    "the narrowest entry width must still be IDEMIP_ALIGN or wider: entry i sits at (i << SHIFT)");

// RFC 815 sizes the hole descriptor itself: two octets for hole.first, two for hole.last, two to
// thread the list, and two spare.
EMBED_STATIC_ASSERT((1u << IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT) >= 8u && (1u << IDEMIP_IP6_REASS_HOLE_ENTRY_SHIFT) >= 8u,
                    "a hole descriptor is eight octets (RFC 815): raise IDEMIP_IP4_REASS_HOLE_ENTRY_SHIFT");

// RFC 815 opens a datagram with one hole and each fragment adds at most one.
EMBED_STATIC_ASSERT(IDEMIP_IP4_REASS_HOLES >= IDEMIP_IP4_REASS_DATAGRAMS + IDEMIP_IP4_REASS_FRAGS &&
                        IDEMIP_IP6_REASS_HOLES >= IDEMIP_IP6_REASS_DATAGRAMS + IDEMIP_IP6_REASS_FRAGS,
                    "the hole list is short of one hole per datagram plus one per fragment (RFC 815)");

// RFC 1035 sec 2.3.4: "names 255 octets or less", and the terminator makes 256.
EMBED_STATIC_ASSERT(IDEMIP_DNS_NAME_MAX >= 256u, "IDEMIP_DNS_NAME_MAX is short of RFC 1035 sec 2.3.4's 255 octets");
EMBED_STATIC_ASSERT((1u << IDEMIP_DNS_NAME_SHIFT) >= IDEMIP_DNS_NAME_MAX,
                    "the name region is narrower than IDEMIP_DNS_NAME_MAX: raise IDEMIP_DNS_NAME_SHIFT");

// RFC 8415 sec 11.1: at most 128 octets, behind a 2-octet type code.
EMBED_STATIC_ASSERT(IDEMIP_DHCP6_DUID_MAX >= 130u, "IDEMIP_DHCP6_DUID_MAX is short of RFC 8415 sec 11.1's 128 octets");

// RFC 6528 sec 3 feeds the PRF localip, localport, remoteip, remoteport and the key: 16, 2, 16, 2.
EMBED_STATIC_ASSERT(IDEMIP_TCP_ISN_SECRET_BYTES >= 16u,
                    "RFC 6528 sec 3: \"Key lengths of 128 bits should be adequate\"");
EMBED_STATIC_ASSERT(IDEMIP_TCP_ISN_BLOCK_BYTES >= 36u + IDEMIP_TCP_ISN_SECRET_BYTES,
                    "the connection-id block is short of RFC 6528 sec 3's inputs and the key");

// A looped frame is held in the borrow, so its region carries a whole one.
EMBED_STATIC_ASSERT((1u << IDEMIP_LOOPIF_FRAME_SHIFT) >= IDEMIP_DMA_FRAME_MAX,
                    "a loopback frame region is narrower than a frame: raise IDEMIP_LOOPIF_FRAME_SHIFT");

// A partial cache line invalidate discards whatever shares the line, so a buffer spans whole ones.
EMBED_STATIC_ASSERT((IDEMIP_DMA_BUF_STRIDE & (IDEMIP_CACHE_LINE_BYTES - 1u)) == 0u,
                    "IDEMIP_DMA_BUF_STRIDE must span whole cache lines");

// RFC 5227 sec 2.1.1 draws each probe delay from PROBE_MIN through PROBE_MAX.
EMBED_STATIC_ASSERT(IDEMIP_ACD_PROBE_MAX_MS > IDEMIP_ACD_PROBE_MIN_MS,
                    "RFC 5227 sec 1.1 puts PROBE_MAX above PROBE_MIN: the delay is drawn between them");

// One deadline per service, and every interface runs four of them.
EMBED_STATIC_ASSERT(IDEMIP_TIMEOUTS >= (IDEMIP_NETIF_COUNT * 4u),
                    "IDEMIP_TIMEOUTS is short of four deadlines per interface: ACD, AutoIP, DHCPv4 and DHCPv6");

// The two ICMP borrows carry an operand block and a context and no table, so each is its context
// width alone and that width stays a multiple of IDEMIP_ALIGN.
EMBED_STATIC_ASSERT(((IDEMIP_ICMP_IN_CTX_BYTES | IDEMIP_ICMP6_IN_CTX_BYTES) & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_ICMP_IN_CTX_BYTES and IDEMIP_ICMP6_IN_CTX_BYTES must be multiples of IDEMIP_ALIGN");

#endif // IDEMIP_CONFIG_H
