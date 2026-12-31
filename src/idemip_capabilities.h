// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file idemip_capabilities.h
 * @brief The capabilities and the counts of idemIP in ProtoCore. Only this header gives the IDEMIP_ENABLE_*
 *        values.
 *
 * idemIP sizes its tables from these values and has no default for the capabilities. The file
 * idemip_config.h of idemIP reads this header from the include path, before the first capability. Each
 * build path of ProtoCore has include/ on its include path. The Arduino IDE gives a library no compile
 * definition, and there this header is the only way to give the values.
 *
 * All five capabilities are on. The padded call of idemIP is off. A compile definition of the same name
 * replaces a value here.
 *
 * The receive buffers of each interface are PROTOCORE_RX_BUFFERS, from src/ports/board_profiles/stack_profile.h,
 * the part of the board profile that idemIP reads. The pin budget below keeps IDEMIP_MAX_PINNED_FRAMES two
 * under that count, as idemip_config.h asserts. The budget is 8 IPv4 fragments, 4 IPv6 fragments, and 2 segments
 * out of order on each of the 5 TCP connections. With the 4 frames that wait on ARP and the 4 that wait on
 * ND, the budget is 30.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_IDEMIP_CAPABILITIES_H
#define PROTOCORE_IDEMIP_CAPABILITIES_H

#ifndef IDEMIP_ENABLE_ETHERNET
#define IDEMIP_ENABLE_ETHERNET 1
#endif

#ifndef IDEMIP_ENABLE_IPV4
#define IDEMIP_ENABLE_IPV4 1
#endif

#ifndef IDEMIP_ENABLE_IPV6
#define IDEMIP_ENABLE_IPV6 1
#endif

#ifndef IDEMIP_ENABLE_TCP
#define IDEMIP_ENABLE_TCP 1
#endif

#ifndef IDEMIP_ENABLE_UDP
#define IDEMIP_ENABLE_UDP 1
#endif

// The port gives each payload to the send path of idemIP. Thus the driver has one owner of its transmit buffer.
#ifndef IDEMIP_ENABLE_IP_OUTPUT
#define IDEMIP_ENABLE_IP_OUTPUT 1
#endif

// The port runs the address configuration, the questions of the resolver and the UDP sends. Thus the units of idemIP
// that run them are off.
#ifndef IDEMIP_ENABLE_IP4_CONFIG
#define IDEMIP_ENABLE_IP4_CONFIG 0
#endif
#ifndef IDEMIP_ENABLE_IP6_CONFIG
#define IDEMIP_ENABLE_IP6_CONFIG 0
#endif
#ifndef IDEMIP_ENABLE_IP6_SUBNETS
#define IDEMIP_ENABLE_IP6_SUBNETS 0
#endif
#ifndef IDEMIP_ENABLE_RESOLVER
#define IDEMIP_ENABLE_RESOLVER 0
#endif
#ifndef IDEMIP_ENABLE_UDP_OUTPUT
#define IDEMIP_ENABLE_UDP_OUTPUT 0
#endif

/** @brief The security label of an IPv4 datagram (RFC 1108): off, because the adapter labels no datagram. */
#ifndef IDEMIP_ENABLE_IP4_SECURITY
#define IDEMIP_ENABLE_IP4_SECURITY 0
#endif

/** @brief The 6rd tunnel of a customer edge router: off, because no feature of ProtoCore selects it. */
#ifndef IDEMIP_ENABLE_SIXRD
#define IDEMIP_ENABLE_SIXRD 0
#endif

/** @brief The DS-Lite tunnel of IPv4 through an IPv6 network: off for the same reason. */
#ifndef IDEMIP_ENABLE_DSLITE
#define IDEMIP_ENABLE_DSLITE 0
#endif

#ifndef IDEMIP_ENABLE_TIME_DETERMINISM
#define IDEMIP_ENABLE_TIME_DETERMINISM 0
#endif

#ifndef IDEMIP_TIME_DETERMINISM_GRADE
#define IDEMIP_TIME_DETERMINISM_GRADE 2
#endif

#include "ports/board_profiles/engine_profile.h" // IDEMIP_*_ENGINE: the accelerators of the die
#include "ports/board_profiles/stack_profile.h"  // PROTOCORE_RX_BUFFERS: the receive buffers of each interface

#ifndef IDEMIP_RX_DESCRIPTORS
#define IDEMIP_RX_DESCRIPTORS PROTOCORE_RX_BUFFERS
#endif

#ifndef IDEMIP_IP4_REASS_FRAGS
#define IDEMIP_IP4_REASS_FRAGS 8u
#endif

#ifndef IDEMIP_IP6_REASS_FRAGS
#define IDEMIP_IP6_REASS_FRAGS 4u
#endif

#ifndef IDEMIP_TCP_OOSEQ_SEGS
#define IDEMIP_TCP_OOSEQ_SEGS 2u
#endif

// TcpOut builds each segment in one buffer: 60 octets for the longest header, and the 1460 octets of data that an
// Ethernet frame takes. A smaller buffer makes each segment smaller.
#ifndef IDEMIP_TCP_OUT_SEG_BYTES
#define IDEMIP_TCP_OUT_SEG_BYTES (60u + 1460u)
#endif

// A UDP block of ProtoCore takes both IP versions. Each block thus holds one entry of idemIP for each version, and 8
// blocks take 16 entries.
#ifndef IDEMIP_UDP_PCBS
#define IDEMIP_UDP_PCBS 16u
#endif

// The cryptography that the protocols of ProtoCore call. A module takes no static RAM, and the linker drops a module
// that no protocol of the build calls. Thus each one is on in each build.

// FIPS 180-4 SHA-512 and SHA-384.
#ifndef IDEMIP_ENABLE_SHA512
#define IDEMIP_ENABLE_SHA512 1
#endif

// RFC 1320 MD4, for the NT hash of NTLM.
#ifndef IDEMIP_ENABLE_MD4
#define IDEMIP_ENABLE_MD4 1
#endif

// FIPS 202 SHA-3 and SHAKE.
#ifndef IDEMIP_ENABLE_SHA3
#define IDEMIP_ENABLE_SHA3 1
#endif

// SP 800-38A counter mode.
#ifndef IDEMIP_ENABLE_AES_CTR
#define IDEMIP_ENABLE_AES_CTR 1
#endif

// SP 800-38D AES-GCM.
#ifndef IDEMIP_ENABLE_AES_GCM
#define IDEMIP_ENABLE_AES_GCM 1
#endif

// SP 800-38C AES-CCM.
#ifndef IDEMIP_ENABLE_AES_CCM
#define IDEMIP_ENABLE_AES_CCM 1
#endif

// RFC 8439 ChaCha20 and Poly1305, and the packet cipher of OpenSSH.
#ifndef IDEMIP_ENABLE_CHACHA20_POLY1305
#define IDEMIP_ENABLE_CHACHA20_POLY1305 1
#endif

// RFC 5869 HKDF and the HKDF-Expand-Label of RFC 8446.
#ifndef IDEMIP_ENABLE_HKDF
#define IDEMIP_ENABLE_HKDF 1
#endif

// SP 800-108 KDF in counter mode.
#ifndef IDEMIP_ENABLE_KDF_COUNTER
#define IDEMIP_ENABLE_KDF_COUNTER 1
#endif

// SP 800-90B entropy source.
#ifndef IDEMIP_ENABLE_ENTROPY_SOURCE
#define IDEMIP_ENABLE_ENTROPY_SOURCE 1
#endif

// SP 800-90A HMAC_DRBG.
#ifndef IDEMIP_ENABLE_HMAC_DRBG
#define IDEMIP_ENABLE_HMAC_DRBG 1
#endif

// RFC 7748 X25519.
#ifndef IDEMIP_ENABLE_X25519
#define IDEMIP_ENABLE_X25519 1
#endif

// RFC 8032 Ed25519.
#ifndef IDEMIP_ENABLE_ED25519
#define IDEMIP_ENABLE_ED25519 1
#endif

// RFC 3526 group 14.
#ifndef IDEMIP_ENABLE_DH_GROUP14
#define IDEMIP_ENABLE_DH_GROUP14 1
#endif

// The generator of random octets over the ChaCha20 of RFC 8439, and the octets of one key of the platform.
#ifndef IDEMIP_ENABLE_CHACHA20_RNG
#define IDEMIP_ENABLE_CHACHA20_RNG 1
#endif
#ifndef IDEMIP_RNG_RESEED_BYTES
#ifdef PROTOCORE_RAND_RESEED_BYTES
#define IDEMIP_RNG_RESEED_BYTES PROTOCORE_RAND_RESEED_BYTES
#else
#define IDEMIP_RNG_RESEED_BYTES (1u << 20)
#endif
#endif

// RFC 8017 RSA. Each key of ProtoCore has 2048 bits (PROTOCORE_RSA_KEY_BYTES), and the working sets follow this bound.
#ifndef IDEMIP_RSA_BITS_MAX
#define IDEMIP_RSA_BITS_MAX 2048u
#endif
#ifndef IDEMIP_ENABLE_RSA
#define IDEMIP_ENABLE_RSA 1
#endif

// FIPS 186-5 ECDSA on P-256.
#ifndef IDEMIP_ENABLE_ECDSA_P256
#define IDEMIP_ENABLE_ECDSA_P256 1
#endif

// SP 800-56A ECDH on P-256.
#ifndef IDEMIP_ENABLE_ECDH_P256
#define IDEMIP_ENABLE_ECDH_P256 1
#endif

// FIPS 203 ML-KEM-768.
#ifndef IDEMIP_ENABLE_ML_KEM
#define IDEMIP_ENABLE_ML_KEM 1
#endif

// FIPS 204 ML-DSA.
#ifndef IDEMIP_ENABLE_ML_DSA
#define IDEMIP_ENABLE_ML_DSA 1
#endif

// FIPS 205 SLH-DSA.
#ifndef IDEMIP_ENABLE_SLH_DSA
#define IDEMIP_ENABLE_SLH_DSA 1
#endif

// RFC 8554 LMS and HSS.
#ifndef IDEMIP_ENABLE_LMS
#define IDEMIP_ENABLE_LMS 1
#endif

// sntrup761, the key exchange that the SSH hybrid uses.
#ifndef IDEMIP_ENABLE_SNTRUP761
#define IDEMIP_ENABLE_SNTRUP761 1
#endif

// The context of a DHCPv6 client. The default of idemIP has the room for a word of 32 bits. With a word of 64 bits, the
// context takes 8 octets more. The assert in dhcp6.c proves the size.
#ifndef IDEMIP_DHCP6_CTX_BYTES
#define IDEMIP_DHCP6_CTX_BYTES                                                                                         \
    (440u + (8u * (EMBED_WORD_BITS / 64u)) + (8u * IDEMIP_ENABLE_DHCP_ANONYMITY) +                                     \
     (152u * IDEMIP_ENABLE_DHCP6_RECONFIGURE) +                                                                        \
     (IDEMIP_ENABLE_DHCP6_PD *                                                                                         \
      (32u + (72u * IDEMIP_DHCP6_PD_MAX) + (IDEMIP_ENABLE_DHCP6_PD_EXCLUDE * (16u + (32u * IDEMIP_DHCP6_PD_MAX))))))
#endif

#endif // PROTOCORE_IDEMIP_CAPABILITIES_H
