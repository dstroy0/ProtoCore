// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rsn.c
 * @brief The key exchange of a station with a Wi-Fi network that has a password. See rsn.h.
 *
 * Section numbers with no other name are of IEEE Std 802.11-2020.
 */

#include "network_drivers/datalink/rsn/rsn.h"

#include "cellularum_laboro/cellularum_laboro.h" // The length of the password (cellul.len).
#include "endian/endian.h"                       // The fields of a frame, big endian (magna_extremitas).
#include "memoria_operor/memoria_operor.h"       // The copies (memor.cpy).
#include "src/common.h"                          // The compare in constant time (span.eq).
#include "src/crypto/mix.h"                      // The exclusive or of the password hash (idemip_mix).

EMBED_BEGIN_DECLS

// The octets of an EAPOL-Key frame, from the EAPOL header (sec 12.7.2, Figure 12-32).
#define RSN_AT_VERSION 0u
#define RSN_AT_TYPE 1u
#define RSN_AT_LENGTH 2u
#define RSN_AT_DESCRIPTOR 4u
#define RSN_AT_INFO 5u
#define RSN_AT_KEY_LENGTH 7u
#define RSN_AT_REPLAY 9u
#define RSN_AT_NONCE 17u
#define RSN_AT_SEQUENCE 65u
#define RSN_AT_MIC 81u
#define RSN_AT_DATA_LENGTH 97u
#define RSN_AT_DATA 99u

#define RSN_HEADER_LEN 4u     ///< the EAPOL header
#define RSN_MIC_LEN 16u       ///< the integrity code
#define RSN_TYPE_KEY 3u       ///< the EAPOL packet type of an EAPOL-Key frame
#define RSN_DESCRIPTOR_RSN 2u ///< the descriptor type of an RSN key
#define RSN_VERSION_SENT 1u   ///< the EAPOL version of an answer, which each access point takes

// The Key Information field (sec 12.7.2, Figure 12-33).
#define RSN_INFO_VERSION 0x0007u
#define RSN_INFO_VERSION_AES 0x0002u ///< HMAC-SHA-1-128 for the integrity code, and the AES key wrap
#define RSN_INFO_PAIRWISE 0x0008u
#define RSN_INFO_INSTALL 0x0040u
#define RSN_INFO_ACK 0x0080u
#define RSN_INFO_MIC 0x0100u
#define RSN_INFO_SECURE 0x0200u
#define RSN_INFO_ENCRYPTED 0x1000u
#define RSN_INFO_KIND                                                                                                  \
    (RSN_INFO_VERSION | RSN_INFO_PAIRWISE | RSN_INFO_ACK | RSN_INFO_MIC | RSN_INFO_SECURE | RSN_INFO_ENCRYPTED)

#define RSN_VENDOR_ID 221u         ///< a key data encapsulation (sec 12.7.2, Figure 12-34)
#define RSN_SUITE_CCMP 0x000FAC04u ///< the cipher suite CCMP-128 (Table 9-149)
#define RSN_SUITE_PSK 0x000FAC02u  ///< the pre-shared key with SHA-1 (Table 9-151)
#define RSN_KDE_GROUP 0x000FAC01u  ///< the key data encapsulation of a group key (Table 12-9)
#define RSN_KDE_GROUP_LEN 22u      ///< its octets with CCMP: the selector, two octets, and the key
#define RSN_PMF_REQUIRED 0x0040u   ///< bit 6 of the RSN capabilities (sec 9.4.2.24.4)
#define RSN_SUITE_LEN 4u           ///< the octets of a suite selector
#define RSN_PASSWORD_ROUNDS 4096u  ///< the iterations of PBKDF2 (sec J.4.1)

_Static_assert(PROTOCORE_RSN_FRAME_LEN == RSN_AT_DATA + PROTOCORE_RSN_ELEMENT_LEN,
               "the longest answer is the frame with the RSN element");
_Static_assert(PROTOCORE_RSN_FRAME_LEN <= 0xFFu && PROTOCORE_RSN_ELEMENT_MAX <= 0xFFu,
               "RsnLink has these lengths in one octet");
_Static_assert(EMBED_OFFSETOF(RsnLink, work) == 0u, "the working set of the HMAC starts on the alignment of the state");

static const embed_u8 RSN_ELEMENT[PROTOCORE_RSN_ELEMENT_LEN] = {
    PROTOCORE_RSN_ELEMENT_ID,
    PROTOCORE_RSN_ELEMENT_LEN - 2u,
    1,
    0, // the element and its version
    0x00,
    0x0F,
    0xAC,
    4, // the group cipher: CCMP
    1,
    0,
    0x00,
    0x0F,
    0xAC,
    4, // one pairwise cipher: CCMP
    1,
    0,
    0x00,
    0x0F,
    0xAC,
    2, // one method: the pre-shared key
    0,
    0, // no capability
};

static void rsn_copy(embed_u8 *to, const embed_u8 *from, embed_word len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = to, .src = from, .bytes = len);
}

// The big endian field of @p width at @p from.
static embed_u64 rsn_rd(const embed_u8 *from, mmgr_endian_width width)
{
    return EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = from, .width = width);
}

static void rsn_wr16(embed_u8 *to, embed_u16 value)
{
    (void)EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = to, .val = value, .width = MMGR_ENDIAN_16);
}

// ---------------------------------------------------------------------------
// The keys
// ---------------------------------------------------------------------------

// One output block of PBKDF2 (RFC 8018 sec 5.2) with HMAC-SHA-1, in RsnLink::block.
static void rsn_password_block(RsnLink *link, const embed_u8 *password, embed_word password_len, const embed_u8 *name,
                               embed_word name_len, const embed_u8 *number)
{
    sha1.hmac_begin(link->work, password, password_len);
    sha1.take(link->work, name, name_len);
    sha1.take(link->work, number, EMBED_SIZEOF(embed_u32));
    rsn_copy(link->round, sha1.hmac_finish(link->work), IDEMIP_SHA1_LEN);
    rsn_copy(link->block, link->round, IDEMIP_SHA1_LEN);
    for (embed_u32 iteration = 1u; iteration < RSN_PASSWORD_ROUNDS; iteration++)
    {
        sha1.hmac_begin(link->work, password, password_len);
        sha1.take(link->work, link->round, IDEMIP_SHA1_LEN);
        rsn_copy(link->round, sha1.hmac_finish(link->work), IDEMIP_SHA1_LEN);
        idemip_mix(link->block, link->block, link->round, IDEMIP_SHA1_LEN);
    }
}

// The value of a hexadecimal digit, or 16 for another character.
static embed_u8 rsn_digit(char digit)
{
    if (digit >= '0' && digit <= '9')
    {
        // Explicit cast narrows a value below 10
        return (embed_u8)(digit - '0');
    }
    // Explicit cast keeps the bits. Bit 5 gives a letter its small form
    const char letter = (char)(digit | 0x20);

    // Explicit cast narrows a value below 17
    return (letter >= 'a' && letter <= 'f') ? (embed_u8)(letter - 'a' + 10) : 16u;
}

embed_bool protocore_rsn_password(RsnLink *link, const char *password, const embed_u8 *name, embed_word name_len,
                                  embed_u8 *pmk)
{
    // The number of a block of PBKDF2, big endian
    static const embed_u8 numbers[2][EMBED_SIZEOF(embed_u32)] = {{0u, 0u, 0u, 1u}, {0u, 0u, 0u, 2u}};
    const embed_word len =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = password, .cap = PROTOCORE_RSN_KEY_TEXT_LEN + 1u);

    if (len == PROTOCORE_RSN_KEY_TEXT_LEN)
    {
        // Sec J.4: 64 hexadecimal digits are the key itself
        embed_bool good = EMBED_TRUE;
        for (embed_word at = 0u; at < PROTOCORE_RSN_PMK_LEN; at++)
        {
            const embed_u8 high = rsn_digit(password[2u * at]);
            const embed_u8 low = rsn_digit(password[(2u * at) + 1u]);
            good = good && high < 16u && low < 16u;
            // Explicit cast narrows two digits, which fill one octet
            pmk[at] = (embed_u8)(((embed_u32)high << 4) | (low & 0x0Fu));
        }
        return good;
    }
    if (len < PROTOCORE_RSN_PASSWORD_MIN || len > PROTOCORE_RSN_PASSWORD_MAX)
    {
        return EMBED_FALSE;
    }
    // Explicit cast keeps the octets of the characters
    const embed_u8 *const octets = (const embed_u8 *)password;
    rsn_password_block(link, octets, len, name, name_len, numbers[0]);
    rsn_copy(pmk, link->block, IDEMIP_SHA1_LEN);
    rsn_password_block(link, octets, len, name, name_len, numbers[1]);
    rsn_copy(pmk + IDEMIP_SHA1_LEN, link->block, PROTOCORE_RSN_PMK_LEN - IDEMIP_SHA1_LEN);
    mmgr_buf_zero(link->round, EMBED_SIZEOF(link->round));
    mmgr_buf_zero(link->block, EMBED_SIZEOF(link->block));
    mmgr_buf_zero(link->work, IDEMIP_SHA1_WORK_BYTES);
    return EMBED_TRUE;
}

// True where the @p len octets at @p left come before those at @p right. Both are public.
static embed_bool rsn_before(const embed_u8 *left, const embed_u8 *right, embed_word len)
{
    embed_word at = 0u;

    while (at < len && left[at] == right[at])
    {
        at++;
    }
    return at < len && left[at] < right[at];
}

// PRF-384 of sec 12.7.1.2 gives the pairwise key (sec 12.7.1.3). The smaller address and the smaller nonce come first.
static void rsn_pairwise_make(RsnLink *link)
{
    static const char label[] = "Pairwise key expansion"; // its terminator is the zero octet of the PRF
    const embed_bool station_first = rsn_before(link->station, link->point, PROTOCORE_RSN_MAC_LEN);
    const embed_bool nonce_first = rsn_before(link->station_nonce, link->point_nonce, PROTOCORE_RSN_NONCE_LEN);
    // Explicit cast gives the key as octets. RsnPairwise is three arrays of octets
    embed_u8 *const out = (embed_u8 *)&link->fresh;

    for (embed_u8 count = 0u; (count * IDEMIP_SHA1_LEN) < EMBED_SIZEOF(RsnPairwise); count++)
    {
        const embed_word at = (embed_word)count * IDEMIP_SHA1_LEN;
        const embed_word left = EMBED_SIZEOF(RsnPairwise) - at;

        sha1.hmac_begin(link->work, link->pmk, PROTOCORE_RSN_PMK_LEN);
        // Explicit cast keeps the octets of the label
        sha1.take(link->work, (const embed_u8 *)label, EMBED_SIZEOF(label));
        sha1.take(link->work, station_first ? link->station : link->point, PROTOCORE_RSN_MAC_LEN);
        sha1.take(link->work, station_first ? link->point : link->station, PROTOCORE_RSN_MAC_LEN);
        sha1.take(link->work, nonce_first ? link->station_nonce : link->point_nonce, PROTOCORE_RSN_NONCE_LEN);
        sha1.take(link->work, nonce_first ? link->point_nonce : link->station_nonce, PROTOCORE_RSN_NONCE_LEN);
        sha1.take(link->work, &count, 1u);
        rsn_copy(out + at, sha1.hmac_finish(link->work), (left < IDEMIP_SHA1_LEN) ? left : IDEMIP_SHA1_LEN);
    }
    mmgr_buf_zero(link->work, IDEMIP_SHA1_WORK_BYTES);
    link->fresh_ready = EMBED_TRUE;
}

// The integrity code of a frame: HMAC-SHA-1-128 with zeros in the place of the code (sec 12.7.2). It stays in the
// working set until the next hash.
static const embed_u8 *rsn_mic(RsnLink *link, const embed_u8 *confirm, const embed_u8 *frame, embed_word len)
{
    static const embed_u8 zeros[RSN_MIC_LEN] = {0u};

    sha1.hmac_begin(link->work, confirm, PROTOCORE_RSN_KEY_LEN);
    sha1.take(link->work, frame, RSN_AT_MIC);
    sha1.take(link->work, zeros, RSN_MIC_LEN);
    sha1.take(link->work, frame + RSN_AT_DATA_LENGTH, len - RSN_AT_DATA_LENGTH);
    return sha1.hmac_finish(link->work);
}

// ---------------------------------------------------------------------------
// The RSN element
// ---------------------------------------------------------------------------

void protocore_rsn_element(embed_u8 *element)
{
    rsn_copy(element, RSN_ELEMENT, PROTOCORE_RSN_ELEMENT_LEN);
}

const embed_u8 *protocore_rsn_find(const embed_u8 *elements, embed_word len, embed_u8 id)
{
    embed_word at = 0u;

    // Sec 9.4.2.1: an element has its identifier, its length, and then as many octets
    while (len - at >= 2u && (embed_word)elements[at + 1u] + 2u <= len - at)
    {
        if (elements[at] == id)
        {
            return elements + at;
        }
        at += (embed_word)elements[at + 1u] + 2u;
    }
    return EMBED_NULL;
}

// Reads a list of suites at *at, and says if @p wanted is in it. False in *good for a list that passes the element.
static embed_bool rsn_suite_listed(const embed_u8 *element, embed_word len, embed_word *at, embed_u32 wanted,
                                   embed_bool *good)
{
    embed_bool found = EMBED_FALSE;

    if (len - *at < 2u)
    {
        *good = EMBED_FALSE;
        return EMBED_FALSE;
    }
    // Sec 9.4.2.24: the least significant octet of a count is first
    const embed_word count = (embed_word)element[*at] | ((embed_word)element[*at + 1u] << 8);
    *at += 2u;
    if (count == 0u || count > (len - *at) / RSN_SUITE_LEN)
    {
        *good = EMBED_FALSE;
        return EMBED_FALSE;
    }
    for (embed_word number = 0u; number < count; number++)
    {
        found = found || rsn_rd(element + *at, MMGR_ENDIAN_32) == wanted;
        *at += RSN_SUITE_LEN;
    }
    return found;
}

embed_bool protocore_rsn_offer(const embed_u8 *element, embed_word len, RsnOffer *offer)
{
    embed_bool good = EMBED_TRUE;
    embed_word at = 2u + 2u + RSN_SUITE_LEN;

    // The element, its length and its version, which is 1. This station needs each field up to the methods.
    if (len < at || element[0] != PROTOCORE_RSN_ELEMENT_ID || (embed_word)element[1] + 2u != len || element[2] != 1u ||
        element[3] != 0u)
    {
        return EMBED_FALSE;
    }
    offer->group_ccmp = rsn_rd(element + 4u, MMGR_ENDIAN_32) == RSN_SUITE_CCMP;
    offer->pairwise_ccmp = rsn_suite_listed(element, len, &at, RSN_SUITE_CCMP, &good);
    offer->psk = good && rsn_suite_listed(element, len, &at, RSN_SUITE_PSK, &good);
    // The capabilities can be absent, and each of them is then zero
    offer->pmf_required = good && (len - at) >= 2u && (element[at] & RSN_PMF_REQUIRED) != 0u;
    return good;
}

// ---------------------------------------------------------------------------
// The exchange
// ---------------------------------------------------------------------------

embed_bool protocore_rsn_begin(RsnLink *link, const RsnBegin *facts)
{
    RsnOffer offer;

    protocore_rsn_end(link);
    if (facts->point_element_len > PROTOCORE_RSN_ELEMENT_MAX ||
        !protocore_rsn_offer(facts->point_element, facts->point_element_len, &offer) || !offer.psk ||
        !offer.pairwise_ccmp || !offer.group_ccmp || offer.pmf_required)
    {
        return EMBED_FALSE;
    }
    rsn_copy(link->pmk, facts->pmk, PROTOCORE_RSN_PMK_LEN);
    rsn_copy(link->station, facts->station, PROTOCORE_RSN_MAC_LEN);
    rsn_copy(link->point, facts->point, PROTOCORE_RSN_MAC_LEN);
    rsn_copy(link->station_nonce, facts->nonce, PROTOCORE_RSN_NONCE_LEN);
    rsn_copy(link->point_element, facts->point_element, facts->point_element_len);
    // Explicit cast narrows a length that the test above holds at PROTOCORE_RSN_ELEMENT_MAX
    link->point_element_len = (embed_u8)facts->point_element_len;
    link->begun = EMBED_TRUE;
    return EMBED_TRUE;
}

void protocore_rsn_end(RsnLink *link)
{
    mmgr_buf_zero(link, EMBED_SIZEOF(*link));
}

// Writes the answer to a frame, with its replay counter and the integrity code under @p confirm.
static RsnAction rsn_answer(RsnLink *link, embed_u16 info, const embed_u8 *replay, const embed_u8 *nonce,
                            const embed_u8 *data, embed_word data_len, const embed_u8 *confirm)
{
    embed_u8 *const reply = link->reply;
    const embed_word len = RSN_AT_DATA + data_len;

    mmgr_buf_zero(reply, PROTOCORE_RSN_FRAME_LEN);
    reply[RSN_AT_VERSION] = RSN_VERSION_SENT;
    reply[RSN_AT_TYPE] = RSN_TYPE_KEY;
    // Explicit cast narrows a length that PROTOCORE_RSN_FRAME_LEN holds
    rsn_wr16(reply + RSN_AT_LENGTH, (embed_u16)(len - RSN_HEADER_LEN));
    reply[RSN_AT_DESCRIPTOR] = RSN_DESCRIPTOR_RSN;
    rsn_wr16(reply + RSN_AT_INFO, info);
    rsn_copy(reply + RSN_AT_REPLAY, replay, EMBED_SIZEOF(embed_u64));
    if (nonce != EMBED_NULL)
    {
        rsn_copy(reply + RSN_AT_NONCE, nonce, PROTOCORE_RSN_NONCE_LEN);
    }
    // Explicit cast narrows a length that PROTOCORE_RSN_FRAME_LEN holds
    rsn_wr16(reply + RSN_AT_DATA_LENGTH, (embed_u16)data_len);
    rsn_copy(reply + RSN_AT_DATA, data, data_len);
    rsn_copy(reply + RSN_AT_MIC, rsn_mic(link, confirm, reply, len), RSN_MIC_LEN);
    mmgr_buf_zero(link->work, IDEMIP_SHA1_WORK_BYTES);
    // Explicit cast narrows a length that PROTOCORE_RSN_FRAME_LEN holds
    link->reply_len = (embed_u8)len;
    return RSN_SEND;
}

// Message 1 of the pairwise exchange (sec 12.7.6.2). It has no integrity code, and thus it changes no key that the
// radio has. The answer is message 2, with the RSN element of the association request (sec 12.7.6.3).
static RsnAction rsn_take_first(RsnLink *link, const embed_u8 *frame, const embed_u8 *nonce)
{
    if (link->ready && !link->fresh_ready)
    {
        // A new exchange on a link that carries data. It needs a new nonce of this station.
        rsn_copy(link->station_nonce, nonce, PROTOCORE_RSN_NONCE_LEN);
    }
    rsn_copy(link->point_nonce, frame + RSN_AT_NONCE, PROTOCORE_RSN_NONCE_LEN);
    link->pairwise_waits = EMBED_FALSE;
    rsn_pairwise_make(link);
    return rsn_answer(link, RSN_INFO_VERSION_AES | RSN_INFO_PAIRWISE | RSN_INFO_MIC, frame + RSN_AT_REPLAY,
                      link->station_nonce, RSN_ELEMENT, PROTOCORE_RSN_ELEMENT_LEN, link->fresh.confirm);
}

// Reads the key data after its unwrap: the group key, and the RSN element of the access point where @p element_seen is
// not EMBED_NULL. False for key data with a fault.
static embed_bool rsn_key_data_read(RsnLink *link, embed_word len, const embed_u8 *frame, embed_bool *element_seen)
{
    embed_word at = 0u;

    link->fresh_group.present = EMBED_FALSE;
    while (len - at >= 2u)
    {
        const embed_u8 *const entry = link->key_data + at;
        const embed_word entry_len = entry[1];

        if (entry[0] == RSN_VENDOR_ID && entry_len == 0u)
        {
            break; // the padding of sec 12.7.2: this octet, and then zeros
        }
        if (entry_len > len - at - 2u)
        {
            return EMBED_FALSE;
        }
        if (entry[0] == PROTOCORE_RSN_ELEMENT_ID && element_seen != EMBED_NULL)
        {
            // Sec 12.7.6.4: the element must be the one of the beacon. Another one is a sign of an attacker who made
            // the network look weaker.
            if (entry_len + 2u != link->point_element_len || !span.eq(entry, link->point_element, entry_len + 2u))
            {
                return EMBED_FALSE;
            }
            *element_seen = EMBED_TRUE;
        }
        if (entry[0] == RSN_VENDOR_ID && entry_len >= RSN_SUITE_LEN &&
            rsn_rd(entry + 2u, MMGR_ENDIAN_32) == RSN_KDE_GROUP)
        {
            // Explicit cast keeps the two bits of the key identifier
            const embed_u8 index = (embed_u8)(entry[6] & 0x03u);
            // A second group key is a fault, and so is the identifier of the pairwise key
            if (entry_len != RSN_KDE_GROUP_LEN || index == 0u || link->fresh_group.present)
            {
                return EMBED_FALSE;
            }
            rsn_copy(link->fresh_group.key, entry + 8u, PROTOCORE_RSN_KEY_LEN);
            rsn_copy(link->fresh_group.sequence, frame + RSN_AT_SEQUENCE, PROTOCORE_RSN_SEQUENCE_LEN);
            link->fresh_group.index = index;
            link->fresh_group.present = EMBED_TRUE;
        }
        at += entry_len + 2u;
    }
    return link->fresh_group.present;
}

// Unwraps the key data of a genuine frame and reads it. The plain key data does not outlast the call.
static embed_bool rsn_key_data_take(RsnLink *link, const embed_u8 *frame, const embed_u8 *encrypt,
                                    embed_bool *element_seen)
{
    // Explicit cast narrows the 16 bits that the call reads
    const embed_word wrapped = (embed_word)rsn_rd(frame + RSN_AT_DATA_LENGTH, MMGR_ENDIAN_16);
    const embed_bool good =
        protocore_rsn_unwrap(&link->unwrap, encrypt, frame + RSN_AT_DATA, wrapped, link->key_data) &&
        rsn_key_data_read(link, wrapped - PROTOCORE_RSN_UNWRAP_CHECK_LEN, frame, element_seen);

    mmgr_buf_zero(link->key_data, EMBED_SIZEOF(link->key_data));
    return good;
}

// Message 3 of the pairwise exchange (sec 12.7.6.4), after its integrity code. The answer is message 4. The keys go in
// the radio after that answer, because the access point does not take an encrypted message 4.
static RsnAction rsn_take_third(RsnLink *link, const embed_u8 *frame, const RsnPairwise *pairwise)
{
    embed_bool element_seen = EMBED_FALSE;

    if (rsn_rd(frame + RSN_AT_KEY_LENGTH, MMGR_ENDIAN_16) != PROTOCORE_RSN_KEY_LEN ||
        !span.eq(frame + RSN_AT_NONCE, link->point_nonce, PROTOCORE_RSN_NONCE_LEN))
    {
        return RSN_NOTHING;
    }
    if (!rsn_key_data_take(link, frame, pairwise->encrypt, &element_seen) || !element_seen)
    {
        return RSN_LEAVE;
    }
    link->pairwise_waits = link->fresh_ready;
    return rsn_answer(link, RSN_INFO_VERSION_AES | RSN_INFO_PAIRWISE | RSN_INFO_MIC | RSN_INFO_SECURE,
                      frame + RSN_AT_REPLAY, EMBED_NULL, frame, 0u, pairwise->confirm);
}

// Message 1 of the group exchange (sec 12.7.7.2), after its integrity code. The answer is message 2.
static RsnAction rsn_take_group(RsnLink *link, const embed_u8 *frame)
{
    if (!rsn_key_data_take(link, frame, link->pairwise.encrypt, EMBED_NULL))
    {
        return RSN_LEAVE;
    }
    return rsn_answer(link, RSN_INFO_VERSION_AES | RSN_INFO_MIC | RSN_INFO_SECURE, frame + RSN_AT_REPLAY, EMBED_NULL,
                      frame, 0u, link->pairwise.confirm);
}

RsnAction protocore_rsn_take(RsnLink *link, const embed_u8 *frame, embed_word len, const embed_u8 *nonce)
{
    if (!link->begun || len < RSN_AT_DATA || frame[RSN_AT_TYPE] != RSN_TYPE_KEY ||
        frame[RSN_AT_DESCRIPTOR] != RSN_DESCRIPTOR_RSN)
    {
        return RSN_NOTHING;
    }
    // The radio can give octets after the end of the frame. The integrity code covers the frame alone.
    const embed_word frame_len = (embed_word)rsn_rd(frame + RSN_AT_LENGTH, MMGR_ENDIAN_16) + RSN_HEADER_LEN;
    const embed_word data_len = (embed_word)rsn_rd(frame + RSN_AT_DATA_LENGTH, MMGR_ENDIAN_16);
    if (frame_len > len || frame_len < RSN_AT_DATA || data_len != frame_len - RSN_AT_DATA)
    {
        return RSN_NOTHING;
    }
    const embed_u64 replay = rsn_rd(frame + RSN_AT_REPLAY, MMGR_ENDIAN_64);
    if (link->replay_known && replay <= link->replay)
    {
        return RSN_NOTHING; // sec 12.7.2: the counter must be above the one of the last genuine frame
    }
    // Explicit cast narrows the 16 bits that the call reads
    const embed_u32 kind = (embed_u32)rsn_rd(frame + RSN_AT_INFO, MMGR_ENDIAN_16) & RSN_INFO_KIND;
    if (kind == (RSN_INFO_VERSION_AES | RSN_INFO_PAIRWISE | RSN_INFO_ACK))
    {
        return rsn_take_first(link, frame, nonce);
    }
    const embed_bool third = kind == (RSN_INFO_VERSION_AES | RSN_INFO_PAIRWISE | RSN_INFO_ACK | RSN_INFO_MIC |
                                      RSN_INFO_SECURE | RSN_INFO_ENCRYPTED);
    const embed_bool group =
        kind == (RSN_INFO_VERSION_AES | RSN_INFO_ACK | RSN_INFO_MIC | RSN_INFO_SECURE | RSN_INFO_ENCRYPTED);
    // A third message is under the key of the exchange, or under the key of the radio where it comes again
    const RsnPairwise *const pairwise = (third && link->fresh_ready) ? &link->fresh : &link->pairwise;
    if ((!third && !group) || (!link->fresh_ready && !link->pairwise_ready) || (group && !link->pairwise_ready) ||
        data_len > PROTOCORE_RSN_KEY_DATA_MAX)
    {
        return RSN_NOTHING;
    }
    const embed_bool genuine =
        span.eq(rsn_mic(link, pairwise->confirm, frame, frame_len), frame + RSN_AT_MIC, RSN_MIC_LEN);
    mmgr_buf_zero(link->work, IDEMIP_SHA1_WORK_BYTES);
    if (!genuine)
    {
        return RSN_NOTHING;
    }
    link->replay = replay;
    link->replay_known = EMBED_TRUE;
    return third ? rsn_take_third(link, frame, pairwise) : rsn_take_group(link, frame);
}

RsnAction protocore_rsn_sent(RsnLink *link, embed_bool success)
{
    embed_u8 action = RSN_NOTHING;

    if (!success || (!link->pairwise_waits && !link->fresh_group.present))
    {
        // An answer that did not go out installs nothing. The access point sends its message again.
        return RSN_NOTHING;
    }
    if (link->pairwise_waits)
    {
        link->pairwise = link->fresh;
        mmgr_buf_zero(&link->fresh, EMBED_SIZEOF(link->fresh));
        link->fresh_ready = EMBED_FALSE;
        link->pairwise_waits = EMBED_FALSE;
        link->pairwise_ready = EMBED_TRUE;
        action |= RSN_SET_PAIRWISE;
    }
    if (link->fresh_group.present)
    {
        // A group key that the radio has does not go in again
        if (!link->group.present || link->group.index != link->fresh_group.index ||
            !span.eq(link->group.key, link->fresh_group.key, PROTOCORE_RSN_KEY_LEN))
        {
            link->group = link->fresh_group;
            action |= RSN_SET_GROUP;
        }
        mmgr_buf_zero(&link->fresh_group, EMBED_SIZEOF(link->fresh_group));
    }
    if (!link->ready)
    {
        link->ready = EMBED_TRUE;
        action |= RSN_READY;
    }
    // Explicit cast gives the enumeration its bits back
    return (RsnAction)action;
}

EMBED_END_DECLS
