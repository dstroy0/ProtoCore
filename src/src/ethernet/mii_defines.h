// idemIP v0.2.0 - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file mii_defines.h
 * @brief The MII management register set, IEEE 802.3 Clause 22: addresses, bits and masks.
 *
 * Constants only. No entry, no table, no storage. Included by .c files that genuinely need
 * the numbers, and by no surface header.
 *
 * Clause 22.2.4 fixes registers 0 through 15 for every PHY; 16 through 31 are the vendor's. A
 * management frame carries 16 bits of data, so every register here is 16 bits wide.
 *
 * Written as masks and shifts rather than bitfields: the bit order of a C bitfield is
 * implementation-defined, so a struct that matches on one toolchain silently reverses on another.
 *
 * IEEE 802.3 is not obtainable here, so every value below is stated against the open transcriptions
 * that were read instead, and each is named where it is not corroborated by all of them:
 *
 *   L  Linux include/uapi/linux/mii.h  (MII_*, BMCR_*, BMSR_*, ADVERTISE_*, LPA_*)
 *   B  FreeBSD sys/dev/mii/mii.h       (MII_*, BMCR_*, BMSR_*, ANAR_*, ANLPAR_*)
 *   R  FreeBSD sys/dev/mii/ukphy_subr.c and Linux include/linux/mii.h mii_nway_result(),
 *      for the order the base page resolves in
 *   T  TI DP83848-EP datasheet SLLSEC6E, Tables 5-9 through 5-17, which print the Clause 22
 *      register set bit by bit as one vendor implements it. A datasheet is what the silicon
 *      actually does, so where T disagrees with L or B, T is followed and the disagreement is
 *      named at the bit.
 *
 * Two bits are device-specific rather than disputed. T marks BMSR 10:07 reserved because that part
 * carries no 100BASE-T2 and no gigabit, so its bits 10, 9 and 8 read zero; the names below are the
 * IEEE assignments those bits carry on a part that does implement them.
 *
 * The management register set is the same whether the data path is MII, RMII or RGMII: those
 * differ in the data pins and their clock, not in MDC/MDIO or in what a register means. Nothing in
 * this file changes with the data path.
 *
 * A register value arrives as a 16-bit word from a management read, not as bytes in a frame, so
 * every accessor here takes a uint16_t and none of them reads memory.
 */

#ifndef IDEMIP_MII_DEFINES_H
#define IDEMIP_MII_DEFINES_H

#include "src/idemip_config.h"

/** @brief PHY addresses a management interface can reach (Clause 22.2.4.5: 5 bits). */
#define IDEMIP_MII_PHY_ADDR_MAX 32u

/** @brief Registers per PHY (Clause 22.2.4: 5 bits of register address). */
#define IDEMIP_MII_REG_MAX 32u

// Both fields are 5 bits wide, so each count is 1 << 5 and a bound test is a mask. B MII_NPHY 32.
EMBED_STATIC_ASSERT(IDEMIP_MII_PHY_ADDR_MAX == (1u << 5), "the management address field is 5 bits");
EMBED_STATIC_ASSERT(IDEMIP_MII_REG_MAX == (1u << 5), "the register address field is 5 bits");

// ---------------------------------------------------------------------------
// Register addresses (Clause 22.2.4)
// ---------------------------------------------------------------------------

#define IDEMIP_MII_BMCR 0x00u    ///< Basic Mode Control (22.2.4.1)
#define IDEMIP_MII_BMSR 0x01u    ///< Basic Mode Status (22.2.4.2)
#define IDEMIP_MII_PHYID1 0x02u  ///< PHY Identifier 1 (22.2.4.3)
#define IDEMIP_MII_PHYID2 0x03u  ///< PHY Identifier 2 (22.2.4.3)
#define IDEMIP_MII_ANAR 0x04u    ///< Auto-Negotiation Advertisement (22.2.4.4)
#define IDEMIP_MII_ANLPAR 0x05u  ///< Auto-Negotiation Link Partner Ability (22.2.4.5)
#define IDEMIP_MII_ANER 0x06u    ///< Auto-Negotiation Expansion (22.2.4.6)
#define IDEMIP_MII_MMDCTRL 0x0Du ///< MMD Access Control (22.2.4.14)
#define IDEMIP_MII_MMDAD 0x0Eu   ///< MMD Access Address/Data (22.2.4.15)

// ---------------------------------------------------------------------------
// Basic Mode Control, register 0 (Clause 22.2.4.1)
// ---------------------------------------------------------------------------

#define IDEMIP_BMCR_RESET (1u << 15)         ///< Reset the PHY; self-clearing.
#define IDEMIP_BMCR_LOOPBACK (1u << 14)      ///< Route transmit data to the receive path.
#define IDEMIP_BMCR_SPEED_100 (1u << 13)     ///< Speed select LSB.
#define IDEMIP_BMCR_ANEG_ENABLE (1u << 12)   ///< Enable auto-negotiation.
#define IDEMIP_BMCR_POWER_DOWN (1u << 11)    ///< Power down all but the management interface.
#define IDEMIP_BMCR_ISOLATE (1u << 10)       ///< Isolate the PHY from the MII.
#define IDEMIP_BMCR_ANEG_RESTART (1u << 9)   ///< Restart auto-negotiation; self-clearing.
#define IDEMIP_BMCR_FULL_DUPLEX (1u << 8)    ///< Full duplex when set, half when clear.
#define IDEMIP_BMCR_COLLISION_TEST (1u << 7) ///< Enable the collision test.
#define IDEMIP_BMCR_SPEED_1000 (1u << 6)     ///< Speed select MSB.

// Speed select is one two-bit field split across bits 6 and 13, MSB at 6. L BMCR_SPEED10 0x0000,
// BMCR_SPEED100 0x2000, BMCR_SPEED1000 0x0040; B BMCR_S10, BMCR_S100, BMCR_S1000 and
// BMCR_SPEED(x) masking both bits. Both bits set is not a rate either source names.

#define IDEMIP_BMCR_SPEED_MASK (IDEMIP_BMCR_SPEED_1000 | IDEMIP_BMCR_SPEED_100) ///< the whole field
#define IDEMIP_BMCR_SPEED_SEL_10 0u                                             ///< both bits clear
#define IDEMIP_BMCR_SPEED_SEL_100 IDEMIP_BMCR_SPEED_100                         ///< LSB alone
#define IDEMIP_BMCR_SPEED_SEL_1000 IDEMIP_BMCR_SPEED_1000                       ///< MSB alone

// ---------------------------------------------------------------------------
// Basic Mode Status, register 1 (Clause 22.2.4.2)
// ---------------------------------------------------------------------------

#define IDEMIP_BMSR_100BASE_T4 (1u << 15)    ///< 100BASE-T4 able.
#define IDEMIP_BMSR_100BASE_TX_FD (1u << 14) ///< 100BASE-X full duplex able.
#define IDEMIP_BMSR_100BASE_TX_HD (1u << 13) ///< 100BASE-X half duplex able.
#define IDEMIP_BMSR_10BASE_T_FD (1u << 12)   ///< 10 Mb/s full duplex able.
#define IDEMIP_BMSR_10BASE_T_HD (1u << 11)   ///< 10 Mb/s half duplex able.
#define IDEMIP_BMSR_100BASE_T2_FD (1u << 10) ///< 100BASE-T2 full duplex able.
#define IDEMIP_BMSR_100BASE_T2_HD (1u << 9)  ///< 100BASE-T2 half duplex able.
// Bit 8 is also set by every PHY able to run above 100 Mb/s, per the note at B mii.h BMSR_EXTSTAT,
// so a rate resolved from the base page alone is incomplete while it is set.
#define IDEMIP_BMSR_EXT_STATUS (1u << 8) ///< Extended status in register 15.

// B BMSR_MFPS 0x0040, and TI SLLSEC6E Table 5-10 names bit 6 "MF Preamble Suppression": "1 =
// Device able to perform management transaction with preamble suppressed, 32-bits of preamble
// needed only once after reset". That table marks 10:07 reserved and bit 6 named, so L is wrong
// to fold 7 and 6 together into BMSR_RESV 0x00c0. Two sources against one, and the two are the
// silicon's own.
#define IDEMIP_BMSR_MF_PREAMBLE_SUPP (1u << 6) ///< Accepts management frames with preamble suppressed.
#define IDEMIP_BMSR_ANEG_COMPLETE (1u << 5)    ///< Auto-negotiation process completed.
#define IDEMIP_BMSR_REMOTE_FAULT (1u << 4)     ///< Remote fault detected; latching.
#define IDEMIP_BMSR_ANEG_ABLE (1u << 3)        ///< Able to auto-negotiate.
#define IDEMIP_BMSR_LINK_UP (1u << 2)          ///< Link is up; latching low.
#define IDEMIP_BMSR_JABBER (1u << 1)           ///< Jabber condition detected; latching.
#define IDEMIP_BMSR_EXT_CAPABILITY (1u << 0)   ///< Extended register set present.

// ---------------------------------------------------------------------------
// Auto-Negotiation Advertisement, register 4 (Clause 22.2.4.4)
// ---------------------------------------------------------------------------
// The technology ability field carries the same bit positions in the link partner's register 5,
// which is what makes a negotiated result readable as the AND of the two.

#define IDEMIP_ANAR_NEXT_PAGE (1u << 15)    ///< Next page able.
#define IDEMIP_ANAR_ACK (1u << 14)          ///< Received the link partner's ability word.
#define IDEMIP_ANAR_REMOTE_FAULT (1u << 13) ///< Signal a remote fault to the link partner.
#define IDEMIP_ANAR_PAUSE_ASYM (1u << 11)   ///< Asymmetric pause.
#define IDEMIP_ANAR_PAUSE (1u << 10)        ///< Symmetric pause.
#define IDEMIP_ANAR_100BASE_T4 (1u << 9)
#define IDEMIP_ANAR_100BASE_TX_FD (1u << 8)
#define IDEMIP_ANAR_100BASE_TX_HD (1u << 7)
#define IDEMIP_ANAR_10BASE_T_FD (1u << 6)
#define IDEMIP_ANAR_10BASE_T_HD (1u << 5)
#define IDEMIP_ANAR_SELECTOR_802_3 0x0001u ///< Selector field: IEEE 802.3.

/** @brief The selector field, bits 4:0 (L ADVERTISE_SLCT 0x001f, B ANAR_CSMA at bit 0). */
#define IDEMIP_MII_SELECTOR_MASK 0x001Fu

/** @brief The technology ability field, bits 9:5: the five base-page abilities. */
#define IDEMIP_MII_TECH_MASK                                                                                           \
    (IDEMIP_ANAR_100BASE_T4 | IDEMIP_ANAR_100BASE_TX_FD | IDEMIP_ANAR_100BASE_TX_HD | IDEMIP_ANAR_10BASE_T_FD |        \
     IDEMIP_ANAR_10BASE_T_HD)

// ---------------------------------------------------------------------------
// Auto-Negotiation Link Partner Ability, register 5 (Clause 22.2.4.5)
// ---------------------------------------------------------------------------
// The base page the partner sent, in register 4's bit positions. L LPA_*, B ANLPAR_*. Bit 12 is
// reserved, not merely unnamed: TI SLLSEC6E Table 5-14 reads "RESERVED for Future IEEE use: Write
// as 0, read as 0", and Table 5-13 says the same of register 4's bit 12. Left undefined, which is
// what a reserved bit gets.

#define IDEMIP_ANLPAR_NEXT_PAGE (1u << 15)    ///< The partner has more pages to send.
#define IDEMIP_ANLPAR_ACK (1u << 14)          ///< The partner received this node's ability word.
#define IDEMIP_ANLPAR_REMOTE_FAULT (1u << 13) ///< The partner reports a fault.
#define IDEMIP_ANLPAR_PAUSE_ASYM (1u << 11)   ///< The partner supports asymmetric pause.
#define IDEMIP_ANLPAR_PAUSE (1u << 10)        ///< The partner supports symmetric pause.
#define IDEMIP_ANLPAR_100BASE_T4 (1u << 9)
#define IDEMIP_ANLPAR_100BASE_TX_FD (1u << 8)
#define IDEMIP_ANLPAR_100BASE_TX_HD (1u << 7)
#define IDEMIP_ANLPAR_10BASE_T_FD (1u << 6)
#define IDEMIP_ANLPAR_10BASE_T_HD (1u << 5)

// The AND of registers 4 and 5 is the common ability set only while both carry a field in the same
// place. Asserted rather than assumed.
EMBED_STATIC_ASSERT(IDEMIP_ANLPAR_100BASE_T4 == IDEMIP_ANAR_100BASE_T4,
                    "register 5 must hold 100BASE-T4 where register 4 does");
EMBED_STATIC_ASSERT(IDEMIP_ANLPAR_100BASE_TX_FD == IDEMIP_ANAR_100BASE_TX_FD,
                    "register 5 must hold 100BASE-TX full duplex where register 4 does");
EMBED_STATIC_ASSERT(IDEMIP_ANLPAR_100BASE_TX_HD == IDEMIP_ANAR_100BASE_TX_HD,
                    "register 5 must hold 100BASE-TX half duplex where register 4 does");
EMBED_STATIC_ASSERT(IDEMIP_ANLPAR_10BASE_T_FD == IDEMIP_ANAR_10BASE_T_FD,
                    "register 5 must hold 10BASE-T full duplex where register 4 does");
EMBED_STATIC_ASSERT(IDEMIP_ANLPAR_10BASE_T_HD == IDEMIP_ANAR_10BASE_T_HD,
                    "register 5 must hold 10BASE-T half duplex where register 4 does");
EMBED_STATIC_ASSERT(IDEMIP_ANLPAR_PAUSE == IDEMIP_ANAR_PAUSE,
                    "register 5 must hold symmetric pause where register 4 does");
EMBED_STATIC_ASSERT(IDEMIP_ANLPAR_PAUSE_ASYM == IDEMIP_ANAR_PAUSE_ASYM,
                    "register 5 must hold asymmetric pause where register 4 does");

EMBED_STATIC_ASSERT(IDEMIP_MII_TECH_MASK == 0x03E0u, "the technology ability field is bits 9:5");
EMBED_STATIC_ASSERT((IDEMIP_MII_TECH_MASK & IDEMIP_MII_SELECTOR_MASK) == 0u,
                    "the technology ability field and the selector field must not overlap");
EMBED_STATIC_ASSERT(IDEMIP_ANAR_SELECTOR_802_3 == (IDEMIP_ANAR_SELECTOR_802_3 & IDEMIP_MII_SELECTOR_MASK),
                    "the 802.3 selector value must fit the selector field");

// ---------------------------------------------------------------------------
// Decoding a register value
// ---------------------------------------------------------------------------

// Rates the base page can resolve to, in megabits per second. The numbers are the rates themselves,
// so a caller assigns one into phy.h's IdemIpPhySpeed without a table. phy.h includes this header,
// so that enum cannot be named here.

#define IDEMIP_MII_SPEED_NONE 0u  ///< no rate resolved
#define IDEMIP_MII_SPEED_10 10u   ///< 10BASE-T
#define IDEMIP_MII_SPEED_100 100u ///< 100BASE-TX or 100BASE-T4

#endif // IDEMIP_MII_DEFINES_H
