// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rsn.h
 * @brief The key exchange of a station with a Wi-Fi network that has a password (IEEE Std 802.11-2020 sec 12.7).
 *
 * A robust security network (RSN) uses a pre-shared key, AES-CCMP for its frames, and EAPOL-Key frames for its keys.
 * The station and the access point show each other that they have the key. The four frames of the exchange give a
 * pairwise key and a group key. A later exchange of two frames gives a new group key.
 *
 * This module is the station. It reads no radio and it sends no frame. The caller gives it each EAPOL frame, sends the
 * answer, and puts the keys in the radio. Thus a host test covers each step.
 *
 * The module takes the pre-shared key with CCMP for the pairwise key and for the group key. It refuses each other
 * network: WEP, TKIP, SAE alone, IEEE 802.1X, and a network that asks for protected management frames.
 *
 * @note A key goes into the radio one time. A second install sets the packet number of the radio back, and an attacker
 *       can then read frames. Thus a repeated frame of the access point gets an answer and gives no key.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_RSN_H
#define PROTOCORE_RSN_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#include "network_drivers/datalink/rsn_unwrap/rsn_unwrap.h" // The working set of an unwrap (RsnUnwrapWork).
#include "src/sha1.h"                                       // The working set of an HMAC (IDEMIP_SHA1_WORK_BYTES).

EMBED_BEGIN_DECLS

#define PROTOCORE_RSN_ELEMENT_ID 48u    ///< the identifier of the RSN element (sec 9.4.2.24)
#define PROTOCORE_RSN_PMK_LEN 32u       ///< the pairwise master key
#define PROTOCORE_RSN_KEY_LEN 16u       ///< a CCMP key, and each half of the key of the exchange
#define PROTOCORE_RSN_NONCE_LEN 32u     ///< a nonce of the exchange
#define PROTOCORE_RSN_MAC_LEN 6u        ///< an IEEE 802 address
#define PROTOCORE_RSN_SEQUENCE_LEN 6u   ///< the packet number of a group key
#define PROTOCORE_RSN_ELEMENT_LEN 22u   ///< the RSN element that this station sends
#define PROTOCORE_RSN_ELEMENT_MAX 64u   ///< the longest RSN element of an access point that the module takes
#define PROTOCORE_RSN_KEY_DATA_MAX 256u ///< the longest key data that the module takes
#define PROTOCORE_RSN_FRAME_LEN 121u    ///< the longest answer: the EAPOL-Key frame with the RSN element
#define PROTOCORE_RSN_PASSWORD_MIN 8u   ///< the shortest password, in characters
#define PROTOCORE_RSN_PASSWORD_MAX 63u  ///< the longest password, in characters
#define PROTOCORE_RSN_KEY_TEXT_LEN 64u  ///< a pairwise master key as hexadecimal digits

/** @brief What the caller does after a call. The value has one bit for each action. */
EMBED_ENUM_BYTE(RsnAction,
                RSN_NOTHING = 0x00,      ///< the frame is not for this exchange, or it is not genuine
                RSN_SEND = 0x01,         ///< send RsnLink::reply, and then call RsnNs::sent
                RSN_SET_PAIRWISE = 0x02, ///< put RsnLink::pairwise in the radio
                RSN_SET_GROUP = 0x04,    ///< put RsnLink::group in the radio
                RSN_READY = 0x08,        ///< the link can carry data
                RSN_LEAVE = 0x10,        ///< leave the network: the access point is not the one of its beacon
);

/** @brief What an RSN element of an access point offers. */
typedef struct
{
    embed_bool pairwise_ccmp; ///< CCMP is one of the pairwise ciphers
    embed_bool group_ccmp;    ///< CCMP is the group cipher
    embed_bool psk;           ///< the pre-shared key with SHA-1 is one of the methods
    embed_bool pmf_required;  ///< the network refuses a station with no protected management frames
} RsnOffer;

/** @brief The pairwise key: the two keys of the exchange, and the key of the frames. */
typedef struct
{
    embed_u8 confirm[PROTOCORE_RSN_KEY_LEN]; ///< the key of the integrity code
    embed_u8 encrypt[PROTOCORE_RSN_KEY_LEN]; ///< the key that wraps the key data
    embed_u8 frames[PROTOCORE_RSN_KEY_LEN];  ///< the CCMP key
} RsnPairwise;

/** @brief A group key. */
typedef struct
{
    embed_u8 key[PROTOCORE_RSN_KEY_LEN];           ///< the CCMP key
    embed_u8 sequence[PROTOCORE_RSN_SEQUENCE_LEN]; ///< the packet number of the last frame that the access point sent
                                                   ///< with it
    embed_u8 index;                                ///< its key identifier, 1 to 3
    embed_bool present;                            ///< the entry holds a key
} RsnGroup;

/**
 * @brief The state of one station link. The caller supplies it, on IDEMIP_ALIGN, and gives it to each call.
 *
 * It holds keys. RsnNs::end sets all of it to zero.
 */
typedef struct
{
    embed_u8 work[IDEMIP_SHA1_WORK_BYTES];             ///< the working set of the HMAC, first because it has words
    embed_u64 replay;                                  ///< the replay counter of the last genuine frame
    RsnUnwrapWork unwrap;                              ///< the working set of the key unwrap
    embed_u8 round[IDEMIP_SHA1_LEN];                   ///< the last round of the password hash
    embed_u8 block[IDEMIP_SHA1_LEN];                   ///< a block of the password hash
    RsnPairwise pairwise;                              ///< the pairwise key that the radio has, or gets next
    RsnPairwise fresh;                                 ///< the pairwise key of an exchange that is not at its end
    RsnGroup group;                                    ///< the group key that the radio has, or gets next
    RsnGroup fresh_group;                              ///< the group key of an answer that goes out next
    embed_u8 pmk[PROTOCORE_RSN_PMK_LEN];               ///< the pairwise master key
    embed_u8 station_nonce[PROTOCORE_RSN_NONCE_LEN];   ///< the nonce of this station
    embed_u8 point_nonce[PROTOCORE_RSN_NONCE_LEN];     ///< the nonce of the access point, from the first frame
    embed_u8 key_data[PROTOCORE_RSN_KEY_DATA_MAX];     ///< the key data of a frame, after the unwrap
    embed_u8 reply[PROTOCORE_RSN_FRAME_LEN];           ///< the answer, from its EAPOL header
    embed_u8 point_element[PROTOCORE_RSN_ELEMENT_MAX]; ///< the RSN element of the beacon
    embed_u8 station[PROTOCORE_RSN_MAC_LEN];           ///< the address of this station
    embed_u8 point[PROTOCORE_RSN_MAC_LEN];             ///< the address of the access point
    embed_u8 reply_len;                                ///< the octets of the answer
    embed_u8 point_element_len;                        ///< the octets of the RSN element of the beacon
    embed_bool replay_known;                           ///< a genuine frame came, and thus the counter has a value
    embed_bool begun;                                  ///< the caller started the link
    embed_bool fresh_ready;                            ///< RsnLink::fresh holds a key
    embed_bool pairwise_ready;                         ///< RsnLink::pairwise holds a key
    embed_bool pairwise_waits;                         ///< the answer that goes out installs RsnLink::fresh
    embed_bool ready;                                  ///< the link can carry data
} RsnLink;

/** @brief The facts of a new link. */
typedef struct
{
    const embed_u8 *pmk;           ///< PROTOCORE_RSN_PMK_LEN octets
    const embed_u8 *station;       ///< the address of this station
    const embed_u8 *point;         ///< the address of the access point
    const embed_u8 *nonce;         ///< PROTOCORE_RSN_NONCE_LEN random octets
    const embed_u8 *point_element; ///< the RSN element of the beacon, from its element identifier
    embed_word point_element_len;  ///< its octets
} RsnBegin;

/**
 * @brief Dispatch table. Code addresses it by offset. Thus the assert below pins the layout.
 *
 * @var RsnNs::password make the pairwise master key from a password and the network name. The work is long: 8,192 HMACs
 * @var RsnNs::offer    read the RSN element of an access point. EMBED_FALSE for an element that has a fault
 * @var RsnNs::find     the element with the identifier @p id in a list of elements, or EMBED_NULL
 * @var RsnNs::element  write the RSN element that this station sends, PROTOCORE_RSN_ELEMENT_LEN octets
 * @var RsnNs::begin    start a link. EMBED_FALSE for an access point that this module cannot join
 * @var RsnNs::take     take an EAPOL frame of the access point, from its EAPOL header. @p nonce is
 * PROTOCORE_RSN_NONCE_LEN random octets. An exchange that starts on a link with data uses them
 * @var RsnNs::sent     the answer went out, or it did not. The return names the keys to install
 * @var RsnNs::end      end the link, and set its state to zero
 */
typedef struct
{
    embed_bool (*password)(RsnLink *link, const char *password, const embed_u8 *name, embed_word name_len,
                           embed_u8 *pmk);
    embed_bool (*offer)(const embed_u8 *element, embed_word len, RsnOffer *offer);
    const embed_u8 *(*find)(const embed_u8 *elements, embed_word len, embed_u8 id);
    void (*element)(embed_u8 *element);
    embed_bool (*begin)(RsnLink *link, const RsnBegin *facts);
    RsnAction (*take)(RsnLink *link, const embed_u8 *frame, embed_word len, const embed_u8 *nonce);
    RsnAction (*sent)(RsnLink *link, embed_bool success);
    void (*end)(RsnLink *link);
} RsnNs;
PROTOCORE_NS_LAYOUT(RsnNs, password, offer, find, element, begin, take, sent, end);

/** @name The entries the table points at.
 *  @{ */
embed_bool protocore_rsn_password(RsnLink *link, const char *password, const embed_u8 *name, embed_word name_len,
                                  embed_u8 *pmk);
embed_bool protocore_rsn_offer(const embed_u8 *element, embed_word len, RsnOffer *offer);
const embed_u8 *protocore_rsn_find(const embed_u8 *elements, embed_word len, embed_u8 id);
void protocore_rsn_element(embed_u8 *element);
embed_bool protocore_rsn_begin(RsnLink *link, const RsnBegin *facts);
RsnAction protocore_rsn_take(RsnLink *link, const embed_u8 *frame, embed_word len, const embed_u8 *nonce);
RsnAction protocore_rsn_sent(RsnLink *link, embed_bool success);
void protocore_rsn_end(RsnLink *link);
/** @} */

/** @brief Module namespace. */
PROTOCORE_NS RsnNs Rsn PROTOCORE_UNUSED = {.password = protocore_rsn_password,
                                           .offer = protocore_rsn_offer,
                                           .find = protocore_rsn_find,
                                           .element = protocore_rsn_element,
                                           .begin = protocore_rsn_begin,
                                           .take = protocore_rsn_take,
                                           .sent = protocore_rsn_sent,
                                           .end = protocore_rsn_end};

EMBED_END_DECLS

#endif // PROTOCORE_RSN_H
