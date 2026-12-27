// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file common.h
 * @brief Root infrastructure: fixed widths, serializers, opcodes and sizes, for every layer above.
 */

#ifndef PROTOCORE_SSH_COMMON_H
#define PROTOCORE_SSH_COMMON_H

#ifndef __cplusplus
#include "cellularum_laboro/cellularum_laboro.h" // cellul.len: the length prefix on a written string.
#endif
#include "src/crypto/aead/aes_gcm.h"               // IDEMIP_AES_GCM_WORK_BYTES.
#include "src/crypto/aead/chacha20_poly1305_ssh.h" // the chacha keys in the memory map.
#include "src/crypto/asymmetric/dh_group14.h"      // IDEMIP_DH_GROUP14_LEN: the DH ephemeral in the memory map.
#include "src/crypto/asymmetric/ecdsa_p256.h" // The key and the signature of a login (IDEMIP_ECDSA_P256_PUBLIC_LEN).
#include "src/crypto/cipher/aes_ctr.h"        // The aes keys and IVs (IDEMIP_AES256_KEY_LEN, IDEMIP_AES_BLOCK).
#include "src/crypto/hash/sha512.h"           // The packet MAC scratch (IDEMIP_SHA512_WORK_BYTES).

#include "memoria_operor/memoria_operor.h" // The copy out of a read string (memor.cpy).
#include "network_drivers/presentation/ssh/transport/ssh_kexhash/ssh_kexhash.h" // The session id span (SSH_KEXHASH_MAX_LEN).
#include "octetus_introitus_exitus/octetus_introitus_exitus.h" // The mmgr_span, the bytes.* writers, and the byteio readers.
#include "spatium/spatium.h"
#include "src/crypto/pqc/ml_kem.h"    // The ML-KEM key in the memory map (IDEMIP_ML_KEM_PUBLIC_LEN).
#include "src/crypto/pqc/sntrup761.h" // The sntrup761 key in the memory map (IDEMIP_SNTRUP761_PUBLIC_LEN).

#include "protocore_config.h" // embed_types.h for the fixed widths, EMBED_INLINE, the SSH sizing constants.

// ---------------------------------------------------------------------------
// Sizing
// ---------------------------------------------------------------------------

/** @brief Max stored length of an SSH identification string (RFC 4253 sec 4.2: 255). */
#define SSH_VERSION_MAX 256

/** @brief Longest identification string RFC 4253 sec 4.2 admits: 255 on the wire, CR and LF counted. */
#define SSH_VERSION_CONTENT_MAX 253

/**
 * @brief Max stored size of our own KEXINIT, in each role. Sized for the full advertised suite. That is
 * the kex list (mlkem + dh + ecdsa-nistp256 + curve25519 x2 + ext-info-s), and all three host-key
 * types. It also has the cipher (chacha + 2x aes) and MAC (2x aes + 2x plain) lists, and zlib s2c
 * compression. The worst case is ~580 bytes, and 704 leaves headroom for more algorithms.
 */
#define PROTOCORE_SSH_KEXINIT_S_MAX 704

/** @brief Server identification string (no CR LF; appended on the wire). */
#define SSH_SERVER_VERSION "SSH-2.0-1.0"

/** @brief Client identification string (no CR LF; appended on the wire). */
#define SSH_CLIENT_VERSION "SSH-2.0-PROTOCORE_client_1.0"

EMBED_BEGIN_DECLS

/** @brief Protocol opcodes, by the number each RFC assigns it (RFC 4250 sec 4.1.2). */
EMBED_ENUM_BYTE(SshMsgId,
                // Transport layer, RFC 4253: generic 1 to 19, negotiation 20 to 29, method specific 30 to 49.
                SSH_MSG_DISCONNECT = 1, SSH_MSG_IGNORE = 2, SSH_MSG_UNIMPLEMENTED = 3, SSH_MSG_DEBUG = 4,
                SSH_MSG_SERVICE_REQUEST = 5, SSH_MSG_SERVICE_ACCEPT = 6,
                SSH_MSG_EXT_INFO = 7, // RFC 8308 extension negotiation
                SSH_MSG_KEXINIT = 20, SSH_MSG_NEWKEYS = 21, SSH_MSG_KEXDH_INIT = 30, SSH_MSG_KEXDH_REPLY = 31,

                // User authentication, RFC 4252: generic 50 to 59, method specific 60 to 79.
                SSH_MSG_USERAUTH_REQUEST = 50, SSH_MSG_USERAUTH_FAILURE = 51, SSH_MSG_USERAUTH_SUCCESS = 52,
                SSH_MSG_USERAUTH_BANNER = 53, // RFC 4252 sec 5.4: text for the user, any time before success
                SSH_MSG_USERAUTH_PK_OK = 60,
                // 60 is method specific: PK_OK for publickey, INFO_REQUEST for keyboard-interactive
                // (RFC 4256 sec 3.2). The current auth phase decides which handler owns an inbound 60.
                SSH_MSG_USERAUTH_INFO_REQUEST = 60,
                SSH_MSG_USERAUTH_INFO_RESPONSE = 61, // RFC 4256 sec 3.4

                // Connection protocol, RFC 4254: global 80 to 89, channel 90 to 127.
                SSH_MSG_GLOBAL_REQUEST = 80, SSH_MSG_REQUEST_SUCCESS = 81, SSH_MSG_REQUEST_FAILURE = 82,
                SSH_MSG_CHANNEL_OPEN = 90, SSH_MSG_CHANNEL_OPEN_CONFIRMATION = 91, SSH_MSG_CHANNEL_OPEN_FAILURE = 92,
                SSH_MSG_CHANNEL_WINDOW_ADJUST = 93, SSH_MSG_CHANNEL_DATA = 94,
                SSH_MSG_CHANNEL_EXTENDED_DATA = 95, // data_type_code + string
                SSH_MSG_CHANNEL_EOF = 96, SSH_MSG_CHANNEL_CLOSE = 97, SSH_MSG_CHANNEL_REQUEST = 98,
                SSH_MSG_CHANNEL_SUCCESS = 99, SSH_MSG_CHANNEL_FAILURE = 100, );

/** @brief Disconnect reason codes (RFC 4253 sec 11.1, numbered by RFC 4250 sec 4.2.2). */
EMBED_ENUM_BYTE(SshDisconnectReason, SSH_DISCONNECT_PROTOCOL_ERROR = 2, SSH_DISCONNECT_KEY_EXCHANGE_FAILED = 3,
                SSH_DISCONNECT_MAC_ERROR = 5, SSH_DISCONNECT_SERVICE_NOT_AVAILABLE = 7,
                SSH_DISCONNECT_BY_APPLICATION = 11, SSH_DISCONNECT_TOO_MANY_CONNECTIONS = 12,
                SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE = 14, );

/** @brief Channel open failure reason codes (RFC 4254 sec 5.1). */
EMBED_ENUM_BYTE(SshOpenFailureReason, SSH_OPEN_ADMINISTRATIVELY_PROHIBITED = 1, SSH_OPEN_CONNECT_FAILED = 2,
                SSH_OPEN_UNKNOWN_CHANNEL_TYPE = 3, SSH_OPEN_RESOURCE_SHORTAGE = 4, );

/** @brief The answer of a forward owner whose connect still runs. 0 opens the channel, and a negative value is the
 *  negative of a SshOpenFailureReason. */
#define PROTOCORE_SSH_FORWARD_OPENING 1

/**
 * @brief The memory map of the connection: every byte that it uses, at a named offset from the base of its span.
 *
 * Laid out kmt | constants | control packet | data packet, each offset the previous one plus that
 * member's size. The storage is ssh.c's; a translation unit takes its pointer as
 * @c ssh_conn_slot(i) + the offset and already knows the member's size.
 */

// One key epoch: the six RFC 4253 sec 7.2 keys in every cipher mode negotiation can pick, at
// offsets from the epoch's own base. Both epochs are laid out this way.
#define SSH_OFF_CHACHA_C2S 0u
#define SSH_OFF_CHACHA_S2C (SSH_OFF_CHACHA_C2S + IDEMIP_CHACHA20_POLY1305_SSH_KEY_LEN)
#define SSH_OFF_MAC_C2S (SSH_OFF_CHACHA_S2C + IDEMIP_CHACHA20_POLY1305_SSH_KEY_LEN)
#define SSH_OFF_MAC_S2C (SSH_OFF_MAC_C2S + 64u)
#define SSH_OFF_AES_KEY_C2S (SSH_OFF_MAC_S2C + 64u)
#define SSH_OFF_AES_KEY_S2C (SSH_OFF_AES_KEY_C2S + IDEMIP_AES256_KEY_LEN)
#define SSH_OFF_AES_IV_C2S (SSH_OFF_AES_KEY_S2C + IDEMIP_AES256_KEY_LEN)
#define SSH_OFF_AES_IV_S2C (SSH_OFF_AES_IV_C2S + IDEMIP_AES_BLOCK)
#define SSH_EPOCH_STRIDE (SSH_OFF_AES_IV_S2C + IDEMIP_AES_BLOCK)

// Order: wire | session | exchange | packet | rx. The connection spans are contiguous. Thus an
// overrun goes into the region at offset 0 of the next span. That is the wire, which holds frames,
// and not key material. Thus a run off the end of rx kills both connections, and does not get to
// the keys of either.
//
// The code enforces bounds where bytes enter. This order is the fallback if one check is ever
// absent.
//
// The groups of the regions follow how long their contents live, because that decides the count
// of copies that a build needs:
//
// ```
//   wire, rx    one per connection, and the only regions whose size follows the packet size.
//   session     one per connection, alive from the first key exchange to the last packet.
//   exchange    alive only from KEXINIT to NEWKEYS (RFC 4253 sec 7.1). Thus one per exchange in
//               flight and not one per connection.
//   packet      alive only for the message being framed or verified. Thus one per worker.
// ```
//
// Here, the exchange and packet regions are still per connection. The groups keep that visible.
// Thus a move of them out of the span is a change of base pointer, and not a new layout.

// wire: the framed packet. The code writes the payload at SSH_WIRE_PAYLOAD_OFF, and frames it in place.
#define SSH_OFF_WIRE 0u

// session: what lasts longer than a single exchange. That is the identification strings that both ends hash into every
// exchange hash, and the session id that the first KEX sets (RFC 4253 sec 7.2). It is also the two key epochs. The
// second epoch holds the keys of a re-key while the first still decrypts, until both directions changed (sec 7.3).
#define SSH_OFF_V_C (SSH_OFF_WIRE + SSH_WIRE_CAP)
#define SSH_OFF_V_S (SSH_OFF_V_C + SSH_VERSION_MAX)
#define SSH_OFF_SESSION_ID (SSH_OFF_V_S + SSH_VERSION_MAX)
#define SSH_OFF_EPOCH_0 (SSH_OFF_SESSION_ID + SSH_KEXHASH_MAX_LEN)
#define SSH_OFF_EPOCH_1 (SSH_OFF_EPOCH_0 + SSH_EPOCH_STRIDE)
#define SSH_SESSION_END (SSH_OFF_EPOCH_1 + SSH_EPOCH_STRIDE)

// exchange: the data that an exchange needs, and that no other code reads after NEWKEYS goes out. That is the peer
// identification in its collection, and the KEXINIT of this end. It is also the digest that takes the KEXINIT of the
// peer when it arrives, the public value of the client, and every ephemeral private. One exchange runs at a time per
// worker.
#define SSH_OFF_IDENT SSH_SESSION_END
#define PROTOCORE_SSH_OFF_OWN_KEXINIT (SSH_OFF_IDENT + SSH_VERSION_MAX)
#define PROTOCORE_SSH_OFF_KEX_HASH (PROTOCORE_SSH_OFF_OWN_KEXINIT + PROTOCORE_SSH_KEXINIT_S_MAX)
/** @brief One digest of an exchange, to a multiple of 16. Thus each region after it stays aligned. */
#define PROTOCORE_SSH_KEX_HASH_LEN (((embed_word)PROTOCORE_SSH_KEXHASH_BORROW + 15u) & ~(embed_word)15u)
/**
 * @brief The digests that take the KEXINIT of the peer. The message names the method, and the method names the hash.
 * Thus a build with a method of each hash runs both, up to the end of the message.
 */
#if PROTOCORE_ENABLE_SSH_SNTRUP761
#define PROTOCORE_SSH_KEX_HASHES 2u
#else
#define PROTOCORE_SSH_KEX_HASHES 1u
#endif
#define SSH_OFF_KEXINIT (PROTOCORE_SSH_OFF_KEX_HASH + (PROTOCORE_SSH_KEX_HASHES * PROTOCORE_SSH_KEX_HASH_LEN))
#define SSH_OFF_CPUB (SSH_OFF_KEXINIT + PROTOCORE_SSH_KEXINIT_S_MAX)
/** @brief The room for the public value of the client, to a multiple of 16. The value of sntrup761 has 1190 octets. */
#define PROTOCORE_SSH_CPUB_LEN (((embed_word)PROTOCORE_SSH_CPUB_MAX + 15u) & ~(embed_word)15u)
#define SSH_OFF_DH_Y (SSH_OFF_CPUB + PROTOCORE_SSH_CPUB_LEN)
#define SSH_OFF_DH_F (SSH_OFF_DH_Y + IDEMIP_DH_GROUP14_LEN)
#define SSH_OFF_ECDH_SK (SSH_OFF_DH_F + IDEMIP_DH_GROUP14_LEN)
#define SSH_OFF_ECDH_PK (SSH_OFF_ECDH_SK + 32u)
/** @brief The ECDH ephemeral pair, private then public: what one wipe covers. */
#define SSH_ECDH_PAIR_LEN 64u
#define SSH_OFF_CRYPTO_WORK (SSH_OFF_ECDH_PK + 32u)
/** @brief The work of the exchange, or the state of the tag of a packet that passes in parts. */
#define PROTOCORE_SSH_TAG_WORK                                                                                         \
    (IDEMIP_AES_GCM_WORK_BYTES > IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES ? IDEMIP_AES_GCM_WORK_BYTES                   \
                                                                         : IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES)
#define PROTOCORE_SSH_CRYPTO_WORK                                                                                      \
    (((PROTOCORE_SSH_KDF_BORROW > PROTOCORE_SSH_TAG_WORK ? PROTOCORE_SSH_KDF_BORROW : PROTOCORE_SSH_TAG_WORK) + 15u) / \
     16u * 16u)
#define SSH_EXCHANGE_END (SSH_OFF_CRYPTO_WORK + PROTOCORE_SSH_CRYPTO_WORK)

// packet: the bytes one message's MAC works out of, then the bytes its cipher does. Live for that
// message only. The two are separate regions and not one shared max. Thus a MAC and a cipher on
// the same packet cannot reach each other's bytes whatever order a mode runs them in. The cipher's
// width is the wider of the two negotiable ones, since a connection runs one of them. The MAC has the width of
// HMAC-SHA-512, the wider of its two.
EMBED_STATIC_ASSERT(IDEMIP_SHA512_WORK_BYTES % 16u == 0u, "the region of the MAC must keep the next region aligned");
#define SSH_OFF_MAC_WORK SSH_EXCHANGE_END
#define SSH_OFF_CIPHER_WORK (SSH_OFF_MAC_WORK + IDEMIP_SHA512_WORK_BYTES)
/** @brief The work of aes256-ctr, and behind it the one block of the key stream that shows a packet_length. */
#define PROTOCORE_SSH_CTR_BORROW (((IDEMIP_AES_CTR_WORK_BYTES + IDEMIP_AES_BLOCK) + 15u) / 16u * 16u)
#define SSH_CIPHER_WORK_LEN                                                                                            \
    (((PROTOCORE_SSH_TAG_WORK > PROTOCORE_SSH_CTR_BORROW ? PROTOCORE_SSH_TAG_WORK : PROTOCORE_SSH_CTR_BORROW) + 15u) / \
     16u * 16u)
#define SSH_PACKET_END (SSH_OFF_CIPHER_WORK + SSH_CIPHER_WORK_LEN)

// queue: the channel messages that wait for the end of a key exchange. Each one is its length in two bytes, then its
// payload.
#define PROTOCORE_SSH_OFF_HELD SSH_PACKET_END
EMBED_STATIC_ASSERT(PROTOCORE_SSH_HELD_CAP % 16u == 0u, "PROTOCORE_SSH_HELD_CAP must be a multiple of 16");
EMBED_STATIC_ASSERT(PROTOCORE_SSH_SESSION_WINDOW >= SSH_CHAN_MAX_PACKET,
                    "PROTOCORE_SSH_SESSION_WINDOW must take one message of the largest size");

// rx: the bytes drained off the transport ring, then the reassembly that they feed. Last. Thus an overrun goes into the
// wire of the next span.
#define SSH_OFF_RX_READ (PROTOCORE_SSH_OFF_HELD + PROTOCORE_SSH_HELD_CAP)
#define SSH_OFF_RX_ASM (SSH_OFF_RX_READ + RX_BUF_SIZE)

/**
 * @brief 1 where a packet can be larger than the receive region of its connection, and then passes in parts.
 *
 * A build with compression has the region for the largest packet of RFC 4253 sec 6.1, because the decompression reads
 * the whole payload.
 */
#if PROTOCORE_ENABLE_SSH_ZLIB
#define PROTOCORE_SSH_LONG_PACKETS 0
#define PROTOCORE_SSH_RX_PACKET_MAX (SSH_RFC_MAX_PACKET > SSH_PKT_WIRE_MAX ? SSH_RFC_MAX_PACKET : SSH_PKT_WIRE_MAX)
#else
#define PROTOCORE_SSH_LONG_PACKETS 1
#define PROTOCORE_SSH_RX_PACKET_MAX SSH_PKT_WIRE_MAX
#endif
/**
 * @brief Capacity of the receive region at SSH_OFF_RX_ASM: the real span of rx_buf. It holds the largest packet of this
 *        end. The size is a multiple of 16. Thus the next span stays aligned.
 */
#define SSH_RX_ASM_CAP ((PROTOCORE_SSH_RX_PACKET_MAX + 15u) & ~(embed_word)15u)
/** @brief The largest packet that this end accepts, from its length field to its MAC. */
#define PROTOCORE_SSH_PACKET_LIMIT (SSH_RFC_MAX_PACKET > SSH_RX_ASM_CAP ? SSH_RFC_MAX_PACKET : SSH_RX_ASM_CAP)
/** @brief The plaintext that this end keeps of a packet that passes in parts: the head of its message. */
#define PROTOCORE_SSH_LONG_HEAD 256u

/** @brief The whole span of one connection, and the stride between spans. */
#define SSH_SLOT_BORROW (SSH_OFF_RX_ASM + SSH_RX_ASM_CAP)

// The cost of each region. Thus the count that a build needs is arithmetic, and not a guess. The exchange and packet
// regions need no copy per connection. One exchange runs at a time per worker, and each worker frames one message at a
// time.
#define SSH_SESSION_SIZE (SSH_SESSION_END - SSH_OFF_V_C)
#define SSH_EXCHANGE_SIZE (SSH_EXCHANGE_END - SSH_OFF_IDENT)
#define SSH_PACKET_SIZE (SSH_PACKET_END - SSH_OFF_MAC_WORK)
#define SSH_RX_SIZE (SSH_SLOT_BORROW - SSH_OFF_RX_READ)

// ---------------------------------------------------------------------------
// SSH wire types (RFC 4251 sec 5, RFC 4253 sec 7.1)
// ---------------------------------------------------------------------------

/** @brief Read a uint32 in network byte order (RFC 4251 sec 5). */
static inline embed_u32 read_u32_be(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

/** @brief Write a uint32 in network byte order (RFC 4251 sec 5). */
static inline void write_u32_be(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v >> 24);
    p[1] = (embed_u8)(v >> 16);
    p[2] = (embed_u8)(v >> 8);
    p[3] = (embed_u8)(v);
}

// The writers below and the readers further down are C. They reach MMgr's string and octet tables,
// and a C++ sketch that includes this header for its types and sizes has no use for them.
#ifndef __cplusplus
/** @brief Append a string: uint32 length, then @p n bytes of @p data. */
EMBED_INLINE void protocore_ssh_wr_str(mmgr_span *w, const void *data, embed_word n)
{
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = (embed_u64)n, .bytes = 4);
    EMBED_CALL(byteio.raw, OctetusCfg, .write_span = w, .src = data, .bytes = n);
}

/**
 * @brief Append a NUL-terminated @p s as a string, its length taken up to the span's capacity.
 *
 * A comma-separated name-list (RFC 4253 sec 7.1) is one of these.
 */
EMBED_INLINE void protocore_ssh_wr_cstr(mmgr_span *w, const char *s)
{
    protocore_ssh_wr_str(w, s, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = s, .cap = w->cap));
}

/**
 * @brief Append @p len big-endian bytes as an mpint. The code strips the zero bytes at the start. It puts a 0x00 in
 *        front when the top bit is 1. It writes a zero value as the empty string.
 */
EMBED_INLINE void protocore_ssh_wr_mpint(mmgr_span *w, const embed_u8 *be, embed_word len)
{
    embed_word off = 0;
    while (off < len && be[off] == 0)
    {
        off++;
    }
    if (off == len)
    {
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = 0, .bytes = 4);
        return;
    }
    embed_bool pad = (be[off] & 0x80u) != 0;
    embed_u64 mlen = (embed_u64)(len - off);
    if (pad)
    {
        mlen++;
    }
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = w, .value = mlen, .bytes = 4);
    if (pad)
    {
        EMBED_CALL(byteio.put, OctetusCfg, .write_span = w, .byte = 0x00);
    }
    EMBED_CALL(byteio.raw, OctetusCfg, .write_span = w, .src = be + off, .bytes = len - off);
}
#endif

// ---------------------------------------------------------------------------
// Sequence number overflow threshold
// ---------------------------------------------------------------------------

/**
 * @brief Close the connection when seq_no reaches this value.
 *
 * Set to 0xFFFFFFF0 (16 below the 32-bit wrap) as a conservative margin.
 * This prevents CTR keystream reuse that would occur at wrap. The counter is
 * never reset; a re-key at SSH_REKEY_PACKET_THRESHOLD keeps it far from here.
 */
#define SSH_SEQ_CLOSE_THRESHOLD 0xFFFFFFF0u

// ---------------------------------------------------------------------------
// Wire buffer sizing
// ---------------------------------------------------------------------------

// Worst-case on-wire bytes for a payload of up to SSH_PKT_BUF_SIZE. That is the 4-byte packet_length, the 1-byte
// padding_length, the effective payload, worst-case padding, and the largest MAC tag. With s2c compression in the
// build, the effective payload is the worst-case output of the compressor (ssh_deflate_bound of a full payload).
// Fixed-Huffman can make data that does not compress a little larger.
//
// Callers MUST size the wire buffer with this. Thus a compressed packet never overflows, and the stateful cipher /
// compression stream stays in sync. A dropped packet in the middle of the stream corrupts the session.
#if PROTOCORE_ENABLE_SSH_ZLIB
#define SSH_MAX_EFFECTIVE_PAYLOAD (2 + SSH_PKT_BUF_SIZE + (SSH_PKT_BUF_SIZE >> 3) + 32) // = ssh_deflate_bound()
#else
#define SSH_MAX_EFFECTIVE_PAYLOAD (SSH_PKT_BUF_SIZE)
#endif
#define SSH_MAX_PAD 32 // worst-case padding across block-8 / block-16 modes (min-4 rule)
#define SSH_MAX_MAC 64 // largest MAC tag (hmac-sha2-512); chacha's Poly1305 tag is 16
#define SSH_PKT_WIRE_MAX ((embed_word)(4 + 1 + SSH_MAX_EFFECTIVE_PAYLOAD + SSH_MAX_PAD + SSH_MAX_MAC))

/**
 * @brief Uncompressed payload RFC 4253 sec 6.1 requires an implementation to process.
 *
 * "All implementations MUST be able to process packets with an uncompressed payload length of
 * 32768 bytes or less". A packet larger than the receive region passes in parts. A build with compression has the
 * region for the whole packet, and comp.c has the room for its payload. This end sends no payload past
 * SSH_PKT_BUF_SIZE.
 */
#define SSH_RFC_MAX_PAYLOAD 32768u

/** @brief Largest total packet RFC 4253 sec 6.1 requires an implementation to process. */
#define SSH_RFC_MAX_PACKET 35000u

// Two framed packets of the largest size of this end. The call ssh_pkt_emit() appends at tx_len when a
// framed packet is still in the buffer. Thus a pair (KEXDH_REPLY then NEWKEYS at the kex boundary) leaves
// on one drain, and the call does not refuse the second. The call ssh_pkt_send_at() frames the payload in
// place at SSH_WIRE_PAYLOAD_OFF. Thus each packet costs its own bytes and no copy of them. The span rounds
// up to 16 bytes, and thus the session region after it stays aligned.
#define SSH_WIRE_CAP ((2u * SSH_PKT_WIRE_MAX + 15u) & ~(embed_word)15u)
EMBED_STATIC_ASSERT(SSH_WIRE_CAP >= 2u * SSH_PKT_WIRE_MAX,
                    "the wire span must frame two of this end's largest packets");

// The deepest nest of the SSH borrows in the plaintext scratch. A dispatch has its reply. Under it, a public key login
// has the signed data (RFC 4252 sec 7) and the parts of the key and of the signature. Or the send of the reply has the
// output of the compressor. No borrow holds an inbound packet, because each cipher decrypts in place.
#define PROTOCORE_SSH_SIGNED_DATA_MAX ((embed_word)SSH_PKT_BUF_SIZE + 4u + SSH_KEXHASH_MAX_LEN)
#define PROTOCORE_SSH_KEY_PARTS_MAX                                                                                    \
    ((embed_word)PROTOCORE_RSA_KEY_BYTES + 4u + 32u + IDEMIP_ECDSA_P256_PUBLIC_LEN + IDEMIP_ECDSA_P256_SIG_LEN)
#define PROTOCORE_SSH_LOGIN_NEST (PROTOCORE_SSH_SIGNED_DATA_MAX + PROTOCORE_SSH_KEY_PARTS_MAX)
#define PROTOCORE_SSH_NEST_CELLS 8u
#define PROTOCORE_SSH_NEST                                                                                             \
    ((embed_word)SSH_PKT_BUF_SIZE +                                                                                    \
     (PROTOCORE_SSH_LOGIN_NEST > SSH_MAX_EFFECTIVE_PAYLOAD ? PROTOCORE_SSH_LOGIN_NEST : SSH_MAX_EFFECTIVE_PAYLOAD) +   \
     (PROTOCORE_SSH_NEST_CELLS * PROTOCORE_CELL_COST))
#if PROTOCORE_ENABLE_SSH
EMBED_STATIC_ASSERT(PROTOCORE_SSH_NEST <= PROTOCORE_PLAIN_WORK_SSH,
                    "PROTOCORE_PLAIN_WORK_SSH must cover the deepest nest of an SSH dispatch");
#endif
#if PROTOCORE_ENABLE_SSH_CLIENT
EMBED_STATIC_ASSERT(PROTOCORE_SSH_NEST <= PROTOCORE_PLAIN_WORK_SSH_CLIENT,
                    "PROTOCORE_PLAIN_WORK_SSH_CLIENT must cover the deepest nest of an SSH dispatch");
#endif

// The secure-pool term that the connection declares against PROTOCORE_SECURE_ARENA_SIZE, proved against the real
// borrows. The wire is not a borrow. It is the own span of the connection at SSH_OFF_WIRE, framed in place by
// ssh_pkt_send_at(). Only a payload-sized transient stays on the pool.
EMBED_STATIC_ASSERT(PROTOCORE_WORK_SSH_CONN >= (embed_word)SSH_PKT_BUF_SIZE,
                    "PROTOCORE_WORK_SSH_CONN must cover one transient payload: raise it in protocore_config.h");

// protocore_config.h sets the size PROTOCORE_SSH_SLOT_BYTES, and it cannot see the offset chain above. This translation
// unit includes both. Thus the check of the number against the span that it must cover is here.
EMBED_STATIC_ASSERT(PROTOCORE_SSH_SLOT_BYTES >= SSH_SLOT_BORROW,
                    "PROTOCORE_SSH_SLOT_BYTES must cover one connection's whole span: raise it in protocore_config.h, "
                    "which sums it into the secure arena");

// protocore_config.h sets the size PROTOCORE_SSH_CPUB_MAX, and it cannot see the PQC key sizes. This translation unit
// includes both. Thus the check of the two forms against it is here.
#if PROTOCORE_ENABLE_PQC_KEX
EMBED_STATIC_ASSERT(PROTOCORE_SSH_CPUB_MAX >= IDEMIP_ML_KEM_PUBLIC_LEN + 32u,
                    "PROTOCORE_SSH_CPUB_MAX must cover an ML-KEM-768 C_INIT: raise it in protocore_config.h");
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
EMBED_STATIC_ASSERT(PROTOCORE_SSH_CPUB_MAX >= IDEMIP_SNTRUP761_PUBLIC_LEN + 32u,
                    "PROTOCORE_SSH_CPUB_MAX must cover an sntrup761 C_INIT: raise it in protocore_config.h");
#endif

/**
 * @brief Where a payload sits inside a wire buffer: past packet_length and padding_length.
 *
 * Every cipher mode lays those two fields down ahead of the payload and encrypts from there. Thus a
 * caller that writes its message at this offset hands ssh_pkt_send_at() a packet the framer never
 * has to move. A pipe (forwarding, a channel data pump) reads its source straight into that position. The
 * bytes then get one copy, into the packet that they leave in.
 */
#define SSH_WIRE_PAYLOAD_OFF 5

// ---------------------------------------------------------------------------
// RFC 4251 sec 5 - bounded reader over a payload
// ---------------------------------------------------------------------------

// Reader over a payload with bounds checking.
typedef struct
{
    const embed_u8 *buf;
    embed_word len;
    embed_word off;
    embed_bool ok;
} Rd;
#ifndef __cplusplus
EMBED_INLINE embed_u8 protocore_ssh_rd_u8(Rd *r)
{
    if (r->off + 1 > r->len)
    {
        r->ok = EMBED_FALSE;
        return 0;
    }
    return r->buf[r->off++];
}
EMBED_INLINE embed_u32 protocore_ssh_rd_u32(Rd *r)
{
    mmgr_cspan c = {.buf = r->buf, .len = r->len, .pos = r->off, .err = EMBED_FALSE};
    embed_u64 v = 0;
    if (!EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = &c, .out = &v, .bytes = 4))
    {
        r->ok = EMBED_FALSE;
        return 0;
    }
    r->off = c.pos;
    return (embed_u32)v;
}
// Returns a pointer to an in-place string of length *n; advances past it. Fails closed on overflow.
EMBED_INLINE const embed_u8 *protocore_ssh_rd_string(Rd *r, embed_u32 *n)
{
    mmgr_cspan c = {.buf = r->buf, .len = r->len, .pos = r->off, .err = EMBED_FALSE};
    const embed_u8 *p = EMBED_NULL;
    embed_word got = 0;
    if (!EMBED_CALL(byteio.rd_str, OctetusCfg, .read_span = &c, .blob = &p, .blob_bytes = &got))
    {
        r->ok = EMBED_FALSE;
        *n = 0;
        return EMBED_NULL;
    }
    r->off = c.pos;
    *n = (embed_u32)got; // the length came from four bytes, and thus it fits
    return p;
}

// ---------------------------------------------------------------------------
// Wire helpers
// ---------------------------------------------------------------------------

// Read a uint32 at *off; advances *off. Fails closed with *off and *out as they were.
EMBED_INLINE embed_bool protocore_ssh_read_u32_at(const embed_u8 *p, embed_word len, embed_word *off, embed_u32 *out)
{
    mmgr_cspan c = {.buf = p, .len = len, .pos = *off, .err = EMBED_FALSE};
    embed_u64 v = 0;
    if (!EMBED_CALL(byteio.take_be, OctetusCfg, .read_span = &c, .out = &v, .bytes = 4))
    {
        return EMBED_FALSE;
    }
    *off = c.pos;
    *out = (embed_u32)v;
    return EMBED_TRUE;
}

// Point *out at the SSH string at *off and store its length; advances *off. Fails closed with *off,
// *out and *slen as they were.
EMBED_INLINE embed_bool protocore_ssh_read_string_at(const embed_u8 *p, embed_word len, embed_word *off,
                                                     const embed_u8 **out, embed_u32 *slen)
{
    mmgr_cspan c = {.buf = p, .len = len, .pos = *off, .err = EMBED_FALSE};
    const embed_u8 *s = EMBED_NULL;
    embed_word got = 0;
    if (!EMBED_CALL(byteio.rd_str, OctetusCfg, .read_span = &c, .blob = &s, .blob_bytes = &got))
    {
        return EMBED_FALSE;
    }
    *off = c.pos;
    *out = s;
    *slen = (embed_u32)got; // the length came from four bytes, and thus it fits
    return EMBED_TRUE;
}

// Write the mpint m into out as a fixed-width big-endian field of outlen bytes. EMBED_FALSE where
// its value does not fit.
EMBED_INLINE embed_bool protocore_ssh_mpint_fixed(const embed_u8 *m, embed_u32 mlen, embed_u8 *out, embed_word outlen)
{
    mmgr_span w = {.buf = out, .cap = outlen, .pos = 0, .overflow = EMBED_FALSE};
    return EMBED_CALL(byteio.mpint_fixed, OctetusCfg, .write_span = &w, .src = m, .bytes = mlen);
}

// Copy an SSH string into a fixed buffer and null-terminate it. Advances *off.
// Returns false on truncation or if the string does not fit (buffer too small).
//
// byteio.rd_str() reads the field by reference. This only adds the copy and the terminator. That makes it different
// from the by-reference reads below.
static inline embed_bool read_string(const embed_u8 *p, embed_word len, embed_word *off, char *out, embed_word outcap)
{
    mmgr_cspan c = {.buf = p, .len = len, .pos = *off, .err = EMBED_FALSE};
    const embed_u8 *s = EMBED_NULL;
    embed_word n = 0;
    if (!EMBED_CALL(byteio.rd_str, OctetusCfg, .read_span = &c, .blob = &s, .blob_bytes = &n))
    {
        return EMBED_FALSE;
    }
    if (n >= outcap)
    {
        return EMBED_FALSE; // does not fit our fixed buffer; same contract as byteio.rd_str: *off stays on its own
                            // field
    }
    *off = c.pos;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = s, .bytes = n);
    out[n] = '\0';
    return EMBED_TRUE;
}
#endif

EMBED_END_DECLS

#endif // PROTOCORE_SSH_COMMON_H
