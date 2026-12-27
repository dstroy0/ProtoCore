// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_wifi_start.c
 * @brief The names that the start of the vendor Wi-Fi driver takes from its WPA library, on the key exchange of rsn.c.
 *
 * The radio library of the vendor does the authentication and the association of IEEE 802.11. It calls a table of
 * functions for the steps between them. The table here gives the library the RSN element of the station. It
 * passes the EAPOL frames to rsn.c, and it puts the keys of rsn.c in the radio. No state of the exchange is here.
 *
 * rsn.c compares the RSN element of the exchange with the one of the beacon. The radio library does not give that
 * element with the join. Thus this file takes the beacons, and it holds the elements of the strongest access points.
 *
 * The library leaves its channel at the first announcement of a channel switch. A function here holds the announcement
 * back until channel_switch.c says that the switch is due.
 *
 * The Wi-Fi task of the vendor calls each function of the table. Another task sets the key before the station starts.
 *
 * The check of an application image uses SHA-256 and SHA-512. Those names go to idemIP here.
 */

#include "protocore_config.h"

#if PROTOCORE_VENDOR_ESP

#include "ports/esp/esp_wifi_start.h"

#include "cellularum_laboro/cellularum_laboro.h" // The length of the network name (cellul.len).
#include "endian/endian.h"                       // The type field of an Ethernet frame (magna_extremitas).
#include "memoria_operor/memoria_operor.h"       // The copies (memor.cpy).

#include "network_drivers/datalink/channel_switch/channel_switch.h" // The count of an announcement.
#include "network_drivers/datalink/rsn/rsn.h"                       // The key exchange.
#include "ports/esp/esp_stdio.h"                                    // The printf of a refusal.
#include "ports/esp/esp_vendor_name.h"                              // The names of the vendor.
#include "server/core/worker/worker.h"                              // The secure pool, which holds the keys.

#include "src/common.h"             // The compare of two addresses (span.eq).
#include "src/crypto/hash/sha512.h" // The check of an image (sha512).
#include "src/sha256.h"             // The check of an image (sha256).

#include "embed_atomic.h"     // The claim of each hash state.
#include "esp_private/wifi.h" // esp_wifi_internal_tx
#include "esp_random.h"       // esp_random, esp_fill_random
#include "esp_timer.h"        // esp_timer_get_time
#include "esp_wifi.h"         // wpa_crypto_funcs_t, ESP_WIFI_CRYPTO_VERSION

/** @brief The entries of the table. The radio library of each die reads fewer. */
#define ESP_WIFI_STEP_COUNT 40u

/** @brief The access points whose RSN element this file holds. */
#define ESP_WIFI_POINTS 4u

#define ESP_WIFI_ETHERNET_LEN 14u       ///< the header in front of an EAPOL frame
#define ESP_WIFI_ETHERNET_EAPOL 0x888Eu ///< the EtherType of EAPOL
#define ESP_WIFI_BEACON_FIXED_LEN 12u   ///< the fixed fields of a beacon: the time, the interval and the capabilities
#define ESP_WIFI_NAME_MAX 32u           ///< the longest network name

// The numbers of the vendor driver.
#define ESP_WIFI_MODE_OPEN 1u          ///< the profile of the station has no encryption
#define ESP_WIFI_ELEMENT_RSN 4u        ///< the place of the RSN element in the frames of the station
#define ESP_WIFI_ALGORITHM_CCMP 3      ///< the key is for CCMP
#define ESP_WIFI_KEY_PAIRWISE 0x2C     ///< a pairwise key, to send and to receive
#define ESP_WIFI_KEY_GROUP 0x14        ///< a group key, to receive
#define ESP_WIFI_PROTOCOL_RSN 2        ///< the protocol of an RSN element
#define ESP_WIFI_METHOD_PSK 2          ///< the pre-shared key
#define ESP_WIFI_FRAMES_BEACON 0x0120u ///< a bit for a beacon (8), and one for a probe response (5)
#define ESP_WIFI_REASON_ELEMENT 17u    ///< the reason code of IEEE 802.11 for another RSN element

/** @brief A function of the table. The cast gives each entry the type that the vendor calls it with. */
typedef int (*EspWifiStep)(void *first_argument);

/** @brief What the radio library reads from an RSN element. The vendor has this layout. */
typedef struct
{
    int protocol;                ///< ESP_WIFI_PROTOCOL_RSN
    int pairwise_cipher;         ///< a wifi_cipher_type_t
    int group_cipher;            ///< a wifi_cipher_type_t
    int method;                  ///< the bits of the methods
    int capabilities;            ///< the RSN capabilities
    embed_size pmkid_count;      ///< the key identifiers: none
    const embed_u8 *pmkid;       ///< EMBED_NULL
    int management_group_cipher; ///< a wifi_cipher_type_t: none
    embed_u8 extension;          ///< the capabilities of the RSN extension element: none
} EspWifiOffer;

/** @brief The words of EspWifiBeacon after the length. The table of each die has as many or more. */
#define ESP_WIFI_BEACON_WORDS 25u

/** @brief What the radio library reads from a beacon or a probe response. The vendor has this layout. */
typedef struct
{
    const embed_u8 *address;                      ///< the address of the access point
    embed_u32 numbers[3];                         ///< the channel, the interval and the capabilities
    const embed_u8 *elements;                     ///< the elements of the frame
    embed_u32 elements_len;                       ///< their octets
    const embed_u8 *found[ESP_WIFI_BEACON_WORDS]; ///< an entry for each element that the library uses, or EMBED_NULL
} EspWifiBeacon;

/** @brief An access point and its RSN element. Its beacon is public. */
typedef struct
{
    embed_u8 address[PROTOCORE_RSN_MAC_LEN];     ///< the address of the access point
    embed_u8 element[PROTOCORE_RSN_ELEMENT_MAX]; ///< its RSN element
    embed_u8 element_len;                        ///< the octets of the element, or 0 for a free entry
    embed_i8 strength;                           ///< the signal strength in dBm
} EspWifiPoint;

/** @brief The keys of the station. They are in the secure pool, for the life of the program. */
typedef struct
{
    RsnLink link;                                                    ///< the state of the exchange, on its alignment
    embed_u8 pmk[PROTOCORE_RSN_PMK_LEN];                             ///< the key of the network
    embed_u8 nonce[PROTOCORE_RSN_NONCE_LEN];                         ///< a nonce for the next exchange
    embed_u8 station[PROTOCORE_RSN_MAC_LEN];                         ///< the address of the station
    embed_u8 frame[ESP_WIFI_ETHERNET_LEN + PROTOCORE_RSN_FRAME_LEN]; ///< an answer with its Ethernet header
    embed_u8 zeros[8];                                               ///< the packet number of a new pairwise key
} EspWifiKeys;

_Static_assert(EMBED_SIZEOF(EspWifiKeys) <= PROTOCORE_WIFI_KEYS_BORROW,
               "PROTOCORE_WIFI_KEYS_BORROW is short of the keys");

extern int esp_wifi_beacon_read(void *radio, void *frame, EspWifiBeacon *beacon, int channel,
                                int strength) __asm__("__real_ieee80211_parse_beacon");
extern int esp_wifi_join_begin(void *bssid) __asm__("esp_wifi_sta_connect_internal");
extern int esp_wifi_steps_register(const EspWifiStep *steps) __asm__("esp_wifi_register_wpa_cb_internal");
extern int esp_wifi_sent_register(void (*sent)(embed_u8 *frame, embed_size len, embed_bool failure)) __asm__(
    "esp_wifi_register_eapol_txdonecb_internal");
extern embed_u8 esp_wifi_mode_get(void) __asm__("esp_wifi_sta_get_prof_authmode_internal");
extern int esp_wifi_element_set(embed_u8 place, embed_u8 *element, embed_u16 len,
                                embed_u8 flag) __asm__("esp_wifi_set_appie_internal");
extern int esp_wifi_key_put(int algorithm, embed_u8 *point, int index, int sends, embed_u8 *sequence,
                            embed_size sequence_len, embed_u8 *key, embed_size key_len,
                            int flags) __asm__("esp_wifi_set_sta_key_internal");
extern embed_bool esp_wifi_link_ready(void) __asm__("esp_wifi_auth_done_internal");
extern void esp_wifi_leave(embed_u8 reason) __asm__("esp_wifi_deauthenticate_internal");
extern int esp_wifi_frames_register(embed_u32 types,
                                    embed_u32 subtypes) __asm__("esp_wifi_register_mgmt_frame_internal");

// The access points of the last beacons. The Wi-Fi task writes it.
static EspWifiPoint s_points[ESP_WIFI_POINTS];

// The keys, or EMBED_NULL for a network with no encryption.
static EspWifiKeys *s_keys;

embed_bool protocore_esp_wifi_key_set(const char *name, const char *password)
{
    if (password == EMBED_NULL || password[0] == '\0')
    {
        return EMBED_TRUE;
    }
    if (s_keys == EMBED_NULL)
    {
        s_keys = (EspWifiKeys *)protocore_secure_guard()->persistent_buf_alloc(EMBED_SIZEOF(EspWifiKeys),
                                                                               protocore_secure_owner());
    }
    if (s_keys == EMBED_NULL)
    {
        printf("ProtoCore: the secure pool has no room for the Wi-Fi keys.\n");
        return EMBED_FALSE;
    }
    mmgr_buf_zero(s_keys, EMBED_SIZEOF(*s_keys));
    const embed_word name_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = ESP_WIFI_NAME_MAX);
    // Explicit cast keeps the octets of the name
    if (!Rsn.password(&s_keys->link, password, (const embed_u8 *)name, name_len, s_keys->pmk))
    {
        printf("ProtoCore: a Wi-Fi password has 8 to 63 characters, or 64 hexadecimal digits.\n");
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

void protocore_esp_wifi_beacons_take(void)
{
    (void)esp_wifi_frames_register(ESP_WIFI_FRAMES_BEACON, 0u);
}

// The entry of an access point, or EMBED_NULL.
static EspWifiPoint *wifi_point_find(const embed_u8 *address)
{
    for (embed_word number = 0u; number < ESP_WIFI_POINTS; number++)
    {
        if (s_points[number].element_len != 0u && span.eq(s_points[number].address, address, PROTOCORE_RSN_MAC_LEN))
        {
            return &s_points[number];
        }
    }
    return EMBED_NULL;
}

// The entry for a new access point: a free one, or the one with the weakest signal.
static EspWifiPoint *wifi_point_claim(void)
{
    EspWifiPoint *claimed = &s_points[0];

    for (embed_word number = 0u; number < ESP_WIFI_POINTS; number++)
    {
        if (s_points[number].element_len == 0u)
        {
            return &s_points[number];
        }
        if (s_points[number].strength < claimed->strength)
        {
            claimed = &s_points[number];
        }
    }
    return claimed;
}

// Takes a beacon or a probe response, from its fixed fields.
static int wifi_step_beacon(embed_u8 type, embed_u8 *frame, embed_size len, embed_u8 *sender, embed_i8 strength,
                            embed_u8 channel, embed_u64 time)
{
    (void)type;
    (void)channel;
    (void)time;
    if (len <= ESP_WIFI_BEACON_FIXED_LEN)
    {
        return 0;
    }
    const embed_u8 *const element =
        Rsn.find(frame + ESP_WIFI_BEACON_FIXED_LEN, len - ESP_WIFI_BEACON_FIXED_LEN, PROTOCORE_RSN_ELEMENT_ID);
    if (element == EMBED_NULL || (embed_word)element[1] + 2u > PROTOCORE_RSN_ELEMENT_MAX)
    {
        return 0;
    }
    EspWifiPoint *point = wifi_point_find(sender);
    if (point == EMBED_NULL)
    {
        point = wifi_point_claim();
        if (point->element_len != 0u && point->strength >= strength)
        {
            return 0;
        }
    }
    // Explicit cast narrows a length that the test above holds at PROTOCORE_RSN_ELEMENT_MAX
    point->element_len = (embed_u8)(element[1] + 2u);
    point->strength = strength;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = point->address, .src = sender, .bytes = PROTOCORE_RSN_MAC_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = point->element, .src = element, .bytes = point->element_len);
    return 0;
}

// Takes the element with the identifier @p id out of the table, where the access point does not move now.
static void wifi_switch_hold(EspWifiBeacon *beacon, embed_u8 id)
{
    const embed_u8 *const element = Rsn.find(beacon->elements, beacon->elements_len, id);
    if (element == EMBED_NULL || protocore_channel_switch_due(element))
    {
        return;
    }
    for (embed_word at = 0u; at < ESP_WIFI_BEACON_WORDS; at++)
    {
        if (beacon->found[at] == element)
        {
            beacon->found[at] = EMBED_NULL;
        }
    }
}

/**
 * @brief Reads a beacon for the radio library, and holds back the announcement of a channel switch that is not due.
 *
 * The library starts its timer at the first announcement, and it reads no count after that. Thus it leaves an
 * access point that announces a switch and never moves. The link option --wrap puts this function in the place of
 * the one of the library. The library then learns of the switch at its last counts.
 */
int protocore_esp_wifi_beacon_read(void *radio, void *frame, EspWifiBeacon *beacon, int channel, int strength)
    PROTOCORE_ESP_VENDOR_NAME("__wrap_ieee80211_parse_beacon");
int protocore_esp_wifi_beacon_read(void *radio, void *frame, EspWifiBeacon *beacon, int channel, int strength)
{
    const int code = esp_wifi_beacon_read(radio, frame, beacon, channel, strength);
    if (code == 0)
    {
        wifi_switch_hold(beacon, PROTOCORE_CSA_ELEMENT_ID);
        wifi_switch_hold(beacon, PROTOCORE_CSA_EXTENDED_ID);
    }
    return code;
}

static int wifi_step_none(void *first_argument)
{
    (void)first_argument;
    return 0;
}

// Starts the join of an access point: the RSN element for the association, and then the authentication.
static int wifi_step_join(void *bssid)
{
    // Explicit cast gives the address of the access point as octets
    const embed_u8 *const address = (const embed_u8 *)bssid;

    if (esp_wifi_mode_get() != ESP_WIFI_MODE_OPEN)
    {
        const EspWifiPoint *const point = wifi_point_find(address);
        if (s_keys == EMBED_NULL || point == EMBED_NULL)
        {
            return -1; // no key, or no beacon of this access point yet. The driver looks for the network again
        }
        esp_fill_random(s_keys->nonce, PROTOCORE_RSN_NONCE_LEN);
        (void)esp_wifi_get_mac(WIFI_IF_STA, s_keys->station);
        const RsnBegin facts = {.pmk = s_keys->pmk,
                                .station = s_keys->station,
                                .point = address,
                                .nonce = s_keys->nonce,
                                .point_element = point->element,
                                .point_element_len = point->element_len};
        if (!Rsn.begin(&s_keys->link, &facts))
        {
            printf("ProtoCore: the Wi-Fi network does not offer a pre-shared key with CCMP (WPA2).\n");
            return -1;
        }
        Rsn.element(s_keys->frame);
        // A flag of 0 makes the driver copy the element
        (void)esp_wifi_element_set(ESP_WIFI_ELEMENT_RSN, s_keys->frame, PROTOCORE_RSN_ELEMENT_LEN, 0u);
    }
    return esp_wifi_join_begin(bssid);
}

// Puts the keys in the radio that the exchange names.
static void wifi_keys_put(RsnAction action)
{
    RsnLink *const link = &s_keys->link;

    if ((action & RSN_SET_PAIRWISE) != 0u)
    {
        mmgr_buf_zero(s_keys->zeros, EMBED_SIZEOF(s_keys->zeros));
        (void)esp_wifi_key_put(ESP_WIFI_ALGORITHM_CCMP, link->point, 0, 1, s_keys->zeros, EMBED_SIZEOF(s_keys->zeros),
                               link->pairwise.frames, PROTOCORE_RSN_KEY_LEN, ESP_WIFI_KEY_PAIRWISE);
    }
    if ((action & RSN_SET_GROUP) != 0u)
    {
        (void)esp_wifi_key_put(ESP_WIFI_ALGORITHM_CCMP, link->point, link->group.index, 0, link->group.sequence,
                               PROTOCORE_RSN_SEQUENCE_LEN, link->group.key, PROTOCORE_RSN_KEY_LEN, ESP_WIFI_KEY_GROUP);
    }
    if ((action & RSN_READY) != 0u)
    {
        (void)esp_wifi_link_ready();
    }
}

// The radio sent an EAPOL frame, or it could not.
static void wifi_frame_sent(embed_u8 *frame, embed_size len, embed_bool failure)
{
    (void)frame;
    (void)len;
    if (s_keys != EMBED_NULL)
    {
        wifi_keys_put(Rsn.sent(&s_keys->link, !failure));
    }
}

// Takes an EAPOL frame of the access point, from its EAPOL header.
static int wifi_step_frame(embed_u8 *sender, embed_u8 *frame, embed_u32 len)
{
    if (s_keys == EMBED_NULL || !span.eq(sender, s_keys->link.point, PROTOCORE_RSN_MAC_LEN))
    {
        return 0;
    }
    esp_fill_random(s_keys->nonce, PROTOCORE_RSN_NONCE_LEN);
    const RsnAction action = Rsn.take(&s_keys->link, frame, len, s_keys->nonce);
    if ((action & RSN_SEND) != 0u)
    {
        embed_u8 *const out = s_keys->frame;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = s_keys->link.point, .bytes = PROTOCORE_RSN_MAC_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + PROTOCORE_RSN_MAC_LEN, .src = s_keys->link.station,
                   .bytes = PROTOCORE_RSN_MAC_LEN);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + (2u * PROTOCORE_RSN_MAC_LEN),
                   .val = ESP_WIFI_ETHERNET_EAPOL, .width = MMGR_ENDIAN_16);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + ESP_WIFI_ETHERNET_LEN, .src = s_keys->link.reply,
                   .bytes = s_keys->link.reply_len);
        // Explicit cast narrows a length that the array holds below 256
        (void)esp_wifi_internal_tx(WIFI_IF_STA, out, (embed_u16)(ESP_WIFI_ETHERNET_LEN + s_keys->link.reply_len));
    }
    if ((action & RSN_LEAVE) != 0u)
    {
        printf("ProtoCore: the key exchange of the Wi-Fi network has a fault. The station leaves it.\n");
        esp_wifi_leave(ESP_WIFI_REASON_ELEMENT);
    }
    return 0;
}

static embed_bool wifi_step_attach(void)
{
    return esp_wifi_sent_register(wifi_frame_sent) == ESP_OK;
}

static embed_bool wifi_step_detach(void)
{
    (void)esp_wifi_sent_register(EMBED_NULL);
    return EMBED_TRUE;
}

// The link is down. Its keys go, and the key of the network stays for the next join.
static void wifi_step_left(embed_u8 reason)
{
    (void)reason;
    if (s_keys != EMBED_NULL)
    {
        Rsn.end(&s_keys->link);
    }
}

static embed_bool wifi_step_in_exchange(void)
{
    return s_keys != EMBED_NULL && s_keys->link.fresh_ready && !s_keys->link.ready;
}

// Reads the RSN element of an access point for the radio library. -1 for another element, or for one with a fault.
static int wifi_step_offer(const embed_u8 *element, embed_size len, EspWifiOffer *out)
{
    RsnOffer offer;

    mmgr_buf_zero(out, EMBED_SIZEOF(*out));
    if (!Rsn.offer(element, len, &offer))
    {
        return -1;
    }
    out->protocol = ESP_WIFI_PROTOCOL_RSN;
    out->pairwise_cipher = offer.pairwise_ccmp ? WIFI_CIPHER_TYPE_CCMP : WIFI_CIPHER_TYPE_TKIP;
    out->group_cipher = offer.group_ccmp ? WIFI_CIPHER_TYPE_CCMP : WIFI_CIPHER_TYPE_TKIP;
    out->method = offer.psk ? ESP_WIFI_METHOD_PSK : 0;
    out->management_group_cipher = WIFI_CIPHER_TYPE_NONE;
    return 0;
}

// The radio library calls an entry with no test for EMBED_NULL. Thus each entry has a function. An explicit cast gives
// each one the type of the table, and the library calls it with its own type.
#define ESP_WIFI_STEP(function_) ((EspWifiStep)(void *)(function_))
static const EspWifiStep s_wifi_steps[ESP_WIFI_STEP_COUNT] = {
    ESP_WIFI_STEP(wifi_step_attach),
    ESP_WIFI_STEP(wifi_step_detach),
    wifi_step_join,                       // Entry 2: join this access point.
    wifi_step_none,                       // Entry 3: the association is good.
    ESP_WIFI_STEP(wifi_step_left),        // Entry 4: the link is down.
    ESP_WIFI_STEP(wifi_step_frame),       // Entry 5: an EAPOL frame came.
    ESP_WIFI_STEP(wifi_step_in_exchange), // Entry 6: is the exchange at work.
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    ESP_WIFI_STEP(wifi_step_offer), // Entry 15: read the RSN element of an access point.
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    ESP_WIFI_STEP(wifi_step_beacon), // Entry 21: a management frame came.
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
    wifi_step_none,
};

/** @brief esp_supplicant_init: gives the table to the radio library. */
int protocore_esp_wifi_steps_start(void) PROTOCORE_ESP_VENDOR_NAME("esp_supplicant_init");
int protocore_esp_wifi_steps_start(void)
{
    return esp_wifi_steps_register(s_wifi_steps);
}

/** @brief esp_supplicant_deinit: the table has no state to end. */
int protocore_esp_wifi_steps_end(void) PROTOCORE_ESP_VENDOR_NAME("esp_supplicant_deinit");
int protocore_esp_wifi_steps_end(void)
{
    return 0;
}

/** @brief The table that the default settings of the driver name. It has no function. */
const wpa_crypto_funcs_t protocore_esp_wifi_no_crypto PROTOCORE_ESP_VENDOR_DATA("g_wifi_default_wpa_crypto_funcs") = {
    .size = EMBED_SIZEOF(wpa_crypto_funcs_t), .version = ESP_WIFI_CRYPTO_VERSION};

/** @brief os_get_random: fills bytes from the random number generator of the die. */
int protocore_esp_wifi_random_fill(embed_u8 *bytes, embed_size size) PROTOCORE_ESP_VENDOR_NAME("os_get_random");
int protocore_esp_wifi_random_fill(embed_u8 *bytes, embed_size size)
{
    esp_fill_random(bytes, size);
    return 0;
}

/** @brief os_random: a word from the random number generator of the die. */
unsigned long protocore_esp_wifi_random(void) PROTOCORE_ESP_VENDOR_NAME("os_random");
unsigned long protocore_esp_wifi_random(void)
{
    return esp_random();
}

/** @brief The time that os_get_time writes. */
typedef struct
{
    embed_i64 seconds; ///< the whole seconds
    long microseconds; ///< the rest
} EspWifiTime;

_Static_assert(EMBED_SIZEOF(EspWifiTime) == 16u, "struct os_time of the vendor has a time_t of 64 bits and a long");

/** @brief os_get_time: the time since the start of the die. */
int protocore_esp_wifi_time(EspWifiTime *now) PROTOCORE_ESP_VENDOR_NAME("os_get_time");
int protocore_esp_wifi_time(EspWifiTime *now)
{
    const embed_i64 microseconds = esp_timer_get_time();

    now->seconds = microseconds / 1000000;
    // Explicit cast narrows a rest below 1000000
    now->microseconds = (long)(microseconds % 1000000);
    return 0;
}

// The value of a hexadecimal digit, or -1.
static int wifi_hex_value(char digit)
{
    if (digit >= '0' && digit <= '9')
    {
        return digit - '0';
    }
    // Explicit cast keeps the bits. Bit 5 gives a letter its small form
    const char letter = (char)(digit | 0x20);

    return (letter >= 'a' && letter <= 'f') ? (letter - 'a' + 10) : -1;
}

/** @brief hexstr2bin: reads size bytes from their hexadecimal digits. The answer is 0, or -1 for a bad digit. */
int protocore_esp_wifi_hex_read(const char *digits, embed_u8 *bytes, embed_size size)
    PROTOCORE_ESP_VENDOR_NAME("hexstr2bin");
int protocore_esp_wifi_hex_read(const char *digits, embed_u8 *bytes, embed_size size)
{
    for (embed_word index = 0u; index < size; index++)
    {
        const int high = wifi_hex_value(digits[2u * index]);
        const int low = (high < 0) ? -1 : wifi_hex_value(digits[(2u * index) + 1u]);

        if (low < 0)
        {
            return -1;
        }
        // Explicit cast narrows two digits, which fill one byte
        bytes[index] = (embed_u8)((high << 4) | low);
    }
    return 0;
}

// The check of an image has one hash of each kind at a time. A second start answers EMBED_NULL, which the vendor reads
// as no memory. The states hold no secret, because an image is public.
static EMBED_ALIGN(8) embed_u8 s_image_sha256[IDEMIP_SHA256_STREAM_BYTES];
static EMBED_ALIGN(8) embed_u8 s_image_sha512[IDEMIP_SHA512_WORK_BYTES];
static embed_atomic_u32 s_image_sha256_taken;
static embed_atomic_u32 s_image_sha512_taken;

static embed_bool image_claim(embed_atomic_u32 *taken)
{
    return EMBED_CALL(embed_atomic_u32_table.exchange, EmbedAtomicU32ExchangeCfg, .word = taken, .value = 1u) == 0u;
}

static void image_release(embed_atomic_u32 *taken)
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = taken, .value = 0u);
}

/** @brief bootloader_sha256_start. */
void *protocore_esp_image_sha256_begin(void) PROTOCORE_ESP_VENDOR_NAME("bootloader_sha256_start");
void *protocore_esp_image_sha256_begin(void)
{
    if (!image_claim(&s_image_sha256_taken))
    {
        return EMBED_NULL;
    }
    sha256.begin(s_image_sha256);
    return s_image_sha256;
}

/** @brief bootloader_sha256_data. */
void protocore_esp_image_sha256_take(void *work, const void *bytes, embed_size size)
    PROTOCORE_ESP_VENDOR_NAME("bootloader_sha256_data");
void protocore_esp_image_sha256_take(void *work, const void *bytes, embed_size size)
{
    sha256.take((embed_u8 *)work, (const embed_u8 *)bytes, size);
}

/** @brief bootloader_sha256_finish. A digest of EMBED_NULL ends the hash with no result. */
void protocore_esp_image_sha256_finish(void *work, embed_u8 *digest)
    PROTOCORE_ESP_VENDOR_NAME("bootloader_sha256_finish");
void protocore_esp_image_sha256_finish(void *work, embed_u8 *digest)
{
    if (work == EMBED_NULL)
    {
        return;
    }
    const embed_u8 *const result = sha256.finish((embed_u8 *)work);

    if (digest != EMBED_NULL)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = digest, .src = result, .bytes = IDEMIP_SHA256_LEN);
    }
    image_release(&s_image_sha256_taken);
}

/** @brief bootloader_sha512_start. */
void *protocore_esp_image_sha512_begin(void) PROTOCORE_ESP_VENDOR_NAME("bootloader_sha512_start");
void *protocore_esp_image_sha512_begin(void)
{
    if (!image_claim(&s_image_sha512_taken))
    {
        return EMBED_NULL;
    }
    sha512.begin(s_image_sha512);
    return s_image_sha512;
}

/** @brief bootloader_sha512_data. */
void protocore_esp_image_sha512_take(void *work, const void *bytes, embed_size size)
    PROTOCORE_ESP_VENDOR_NAME("bootloader_sha512_data");
void protocore_esp_image_sha512_take(void *work, const void *bytes, embed_size size)
{
    sha512.take((embed_u8 *)work, (const embed_u8 *)bytes, size);
}

/** @brief bootloader_sha512_finish. A digest of EMBED_NULL ends the hash with no result. */
void protocore_esp_image_sha512_finish(void *work, embed_u8 *digest)
    PROTOCORE_ESP_VENDOR_NAME("bootloader_sha512_finish");
void protocore_esp_image_sha512_finish(void *work, embed_u8 *digest)
{
    if (work == EMBED_NULL)
    {
        return;
    }
    const embed_u8 *const result = sha512.finish((embed_u8 *)work);

    if (digest != EMBED_NULL)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = digest, .src = result, .bytes = IDEMIP_SHA512_LEN);
    }
    image_release(&s_image_sha512_taken);
}

#endif // PROTOCORE_VENDOR_ESP
