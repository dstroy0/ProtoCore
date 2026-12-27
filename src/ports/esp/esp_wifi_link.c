// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_wifi_link.c
 * @brief The Espressif station as the link driver of interface 0. See esp_wifi_link.h.
 *
 * Each receive buffer of the stack is one loculus of an MMgr ring. The task of the Wi-Fi driver is the only producer.
 * It holds a free loculus with the buffer and the length of the frame as its keepout. Then it puts the number of the
 * buffer on the byte stream of the ring. The stack task is the only consumer. It reads the numbers in the order the
 * frames arrived, and drops the loculus when Dma gives the buffer back, in any order.
 */

#include "protocore_config.h"

#if PROTOCORE_VENDOR_ESP

#include "ports/esp/esp_wifi_link.h"

#include "cellularum_laboro/cellularum_laboro.h" // The length of the network name and key (cellul.len).
#include "embed_atomic.h"                        // The word of the join, which the two tasks share.
#include "memoria_anularis/memoria_anularis.h"   // The receive loculi and their byte stream (anularis).
#include "memoria_operor/memoria_operor.h"       // The copy of a received frame (memor).
#include "ports/esp/esp_wifi_start.h"            // The key of the network, and the beacons.
#include "ports/idemip/idemip_net.h"             // The frame buffers, the start of the stack, and its wake.

#include "esp_event.h"        // esp_event_loop_create_default, esp_event_handler_register: the station events
#include "esp_private/wifi.h" // esp_wifi_internal_reg_rxcb, esp_wifi_internal_free_rx_buffer, esp_wifi_internal_tx
#include "esp_wifi.h"         // esp_wifi_init, esp_wifi_set_config, esp_wifi_start, esp_wifi_connect
#include "nvs_flash.h"        // nvs_flash_init: the calibration data of the radio is in NVS

EMBED_BEGIN_DECLS

_Static_assert(IDEMIP_RX_DESCRIPTORS <= MMGR_RING_LOCULI,
               "each receive buffer is a loculus; raise MMGR_RING_LOCULI with the buffers");
_Static_assert(IDEMIP_RX_DESCRIPTORS <= 256u, "the byte stream carries the number of a receive buffer in one octet");

// The receive ring: its loculi are the receive buffers, and its byte stream holds the number of each filled buffer.
// The stream has room for each buffer at once, and a power of two of octets.
static mmgr_ring s_link_rx;
static embed_u8 s_link_rx_order[2u * IDEMIP_RX_DESCRIPTORS];

/** @brief The state of the link. Of these, only the word of the join is one that two tasks touch. */
typedef struct
{
    embed_u32 tx_next;    ///< the transmit buffer that the next claim gives
    embed_u8 *tx_claimed; ///< the buffer of the last claim
    embed_atomic_u32 up;  ///< 1 while the station has a join to its network
    embed_u8 mac[6];      ///< the address of the station
    embed_bool radio;     ///< the driver of the radio has its NVS, its event loop and its init
    embed_bool started;   ///< the station runs
    embed_word rx_window; ///< the frames that the open pass can still claim. Only the stack task touches it.
} EspWifiLink;

// The radio and the stack run for the whole program. Thus nothing else holds it.
static EspWifiLink s_link;

static embed_u32 link_load(embed_atomic_u32 *word)
{
    return EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = word);
}

static void link_store(embed_atomic_u32 *word, embed_u32 value)
{
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = word, .value = value);
}

// The station gives each received frame here, in the task of the driver. A frame with no free buffer drops, as a
// full ring of a MAC drops one. The buffer of the driver goes back in each case.
static esp_err_t link_receive(void *buffer, embed_u16 len, void *driver_buffer)
{
    if (buffer != EMBED_NULL && len != 0u && len <= IDEMIP_DMA_FRAME_MAX)
    {
        // The first free buffer, as in the allocation of the connection pool. It must be free and have no hold.
        // The mask has one bit for each buffer, from bit 0.
        _Static_assert(IDEMIP_RX_DESCRIPTORS >= 1 && IDEMIP_RX_DESCRIPTORS <= EMBED_WORD_BITS,
                       "the receive buffers must fit the bits of one word");
        const embed_word buffers = ~(embed_word)0u >> (EMBED_WORD_BITS - IDEMIP_RX_DESCRIPTORS);
        const embed_word ready = EMBED_CALL(anularis.loculus_ready, AnularisCfg, .ring = &s_link_rx);
        const embed_iword slot = EMBED_CALL(anularis.loculus_next, AnularisCfg, .mask = ready & buffers);
        embed_bool held = EMBED_FALSE;
        embed_u8 *frame = EMBED_NULL;
        if (slot >= 0)
        {
            // Explicit cast widens the index, which the test above holds at 0 or above
            frame = protocore_net_rx_frames() + ((embed_word)slot * IDEMIP_DMA_BUF_STRIDE);
            // Explicit cast widens the index, which the test above holds at 0 or above
            held = EMBED_CALL(anularis.loculus_hold, AnularisCfg, .ring = &s_link_rx, .index = (embed_word)slot,
                              .src = frame, .bytes = len);
        }
        if (held)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame, .src = buffer, .bytes = len);
            // Explicit cast narrows the index, which IDEMIP_RX_DESCRIPTORS holds below 256
            const embed_u8 number = (embed_u8)slot;
            (void)EMBED_CALL(anularis.put, AnularisCfg, .ring = &s_link_rx, .src = &number, .bytes = 1u);
            protocore_net_link_notify();
        }
    }
    esp_wifi_internal_free_rx_buffer(driver_buffer);
    return ESP_OK;
}

static IdemIpPhyLink link_state(void)
{
    const embed_bool up = link_load(&s_link.up) != 0u;
    const IdemIpPhyLink state = {
        .speed = up ? IDEMIP_PHY_SPEED_100 : IDEMIP_PHY_SPEED_NONE, .full_duplex = up, .up = up};
    return state;
}

static const embed_u8 *link_mac(void)
{
    return s_link.mac;
}

// The stream holds one octet for each filled buffer. Thus its count is the count of the frames that the pass can claim.
static void link_rx_open(void)
{
    s_link.rx_window = EMBED_CALL(anularis.available, AnularisCfg, .ring = &s_link_rx);
}

static embed_word link_rx_claim(const embed_u8 **frame)
{
    if (s_link.rx_window == 0u)
    {
        return 0u;
    }
    s_link.rx_window--;
    embed_u8 number = 0u;
    const embed_bool filled = EMBED_CALL(anularis.read_byte, AnularisCfg, .ring = &s_link_rx, .dst = &number);
    if (!filled)
    {
        return 0u;
    }
    const mmgr_ring_span *const held =
        EMBED_CALL(anularis.loculus_keepout, AnularisCfg, .ring = &s_link_rx, .index = number);
    *frame = held->buf;
    return held->bytes;
}

static void link_rx_release(const embed_u8 *frame)
{
    const embed_word slot = (embed_word)(frame - protocore_net_rx_frames()) / IDEMIP_DMA_BUF_STRIDE;
    EMBED_CALL(anularis.loculus_drop, AnularisCfg, .ring = &s_link_rx, .index = slot);
}

static embed_u8 *link_tx_claim(embed_word len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE)
    {
        return EMBED_NULL;
    }
    const embed_u32 slot = s_link.tx_next % IDEMIP_TX_DESCRIPTORS;
    s_link.tx_next++;
    s_link.tx_claimed = protocore_net_tx_frames() + ((embed_word)slot * IDEMIP_DMA_BUF_STRIDE);
    return s_link.tx_claimed;
}

static embed_bool link_tx_commit(embed_word len)
{
    if (s_link.tx_claimed == EMBED_NULL || link_load(&s_link.up) == 0u)
    {
        return EMBED_FALSE;
    }
    // The driver copies the frame before the call returns. Thus the buffer is free for the next claim.
    // Explicit cast narrows the length, which IDEMIP_DMA_FRAME_MAX holds below 65536
    return esp_wifi_internal_tx(WIFI_IF_STA, s_link.tx_claimed, (embed_u16)len) == ESP_OK;
}

// The buffers are in internal RAM, which the data cache of the part does not cover for the radio.
static void link_cache(const void *p, embed_word len)
{
    (void)p;
    (void)len;
}

// An 802.11 station has no Clause 22 management interface.
static embed_bool link_mdio_read(embed_u8 phy_addr, embed_u8 reg, embed_u16 *out)
{
    (void)phy_addr;
    (void)reg;
    (void)out;
    return EMBED_FALSE;
}

static embed_bool link_mdio_write(embed_u8 phy_addr, embed_u8 reg, embed_u16 val)
{
    (void)phy_addr;
    (void)reg;
    (void)val;
    return EMBED_FALSE;
}

static const IdemIpPhyDriver s_driver = {
    .link = link_state,
    .mac = link_mac,
    .rx_claim = link_rx_claim,
    .rx_open = link_rx_open,
    .rx_release = link_rx_release,
    .tx_claim = link_tx_claim,
    .tx_commit = link_tx_commit,
    .cache_invalidate = link_cache,
    .cache_clean = link_cache,
    .mdio_read = link_mdio_read,
    .mdio_write = link_mdio_write,
};

const IdemIpPhyDriver *protocore_net_link_driver(void)
{
    return &s_driver;
}

// The events of the station. The receive callback goes in at the start, because the driver takes one only for an
// interface that runs. A station that leaves its network joins it again.
static void link_event(void *handler_arg, esp_event_base_t base, embed_i32 id, void *event_data)
{
    (void)handler_arg;
    (void)base;
    (void)event_data;
    if (id == WIFI_EVENT_STA_START)
    {
        protocore_esp_wifi_beacons_take();
        (void)esp_wifi_internal_reg_rxcb(WIFI_IF_STA, link_receive);
        (void)esp_wifi_connect();
    }
    else if (id == WIFI_EVENT_STA_CONNECTED)
    {
        // The driver keeps one receive callback for each interface. Each join sets this one again.
        (void)esp_wifi_internal_reg_rxcb(WIFI_IF_STA, link_receive);
        link_store(&s_link.up, 1u);
        protocore_net_link_notify();
    }
    else if (id == WIFI_EVENT_STA_DISCONNECTED)
    {
        link_store(&s_link.up, 0u);
        (void)esp_wifi_connect();
    }
}

// Copies the string at @p text into the field at @p field, of @p capacity octets. False where it does not fit.
static embed_bool link_text(embed_u8 *field, embed_word capacity, const char *text)
{
    if (text == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = capacity + 1u);
    if (len > capacity)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = field, .src = text, .bytes = len);
    return EMBED_TRUE;
}

// The driver of the radio: the calibration data in NVS, the default event loop, and the init. The station and the
// radio alone both start here, and the second start changes nothing.
static embed_bool link_radio_init(void)
{
    if (s_link.radio)
    {
        return EMBED_TRUE;
    }
    esp_err_t status = nvs_flash_init();
    if (status == ESP_ERR_NVS_NO_FREE_PAGES || status == ESP_ERR_NVS_NEW_VERSION_FOUND)
    {
        (void)nvs_flash_erase();
        status = nvs_flash_init();
    }
    if (status != ESP_OK)
    {
        return EMBED_FALSE;
    }
    // The loop exists already where the core of Arduino made it.
    status = esp_event_loop_create_default();
    if (status != ESP_OK && status != ESP_ERR_INVALID_STATE)
    {
        return EMBED_FALSE;
    }
    const wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    s_link.radio = esp_wifi_init(&init) == ESP_OK && esp_wifi_get_mac(WIFI_IF_STA, s_link.mac) == ESP_OK;
    return s_link.radio;
}

embed_bool protocore_esp_wifi_radio_start(embed_u8 channel)
{
    if (!link_radio_init())
    {
        return EMBED_FALSE;
    }
    // The station mode with no join: the radio runs, and no network takes it.
    if (!s_link.started && (esp_wifi_set_mode(WIFI_MODE_STA) != ESP_OK || esp_wifi_start() != ESP_OK))
    {
        return EMBED_FALSE;
    }
    return channel == 0u || esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE) == ESP_OK;
}

embed_bool protocore_esp_wifi_link_start(const char *ssid, const char *password)
{
    if (s_link.started)
    {
        return EMBED_TRUE;
    }
    // The ring is laid before the radio can give a frame. A fresh ring marks each loculus free.
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &s_link_rx, .buf = s_link_rx_order,
                     .capacity = EMBED_SIZEOF(s_link_rx_order), .segment_count = 1u);
    wifi_config_t config = {0};
    const embed_bool has_key = password != EMBED_NULL && password[0] != '\0';
    if (!link_text(config.sta.ssid, EMBED_SIZEOF(config.sta.ssid), ssid) ||
        (has_key && !link_text(config.sta.password, EMBED_SIZEOF(config.sta.password), password)))
    {
        return EMBED_FALSE;
    }
    // The driver joins no weaker network than this one
    config.sta.threshold.authmode = has_key ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    if (!protocore_esp_wifi_key_set(ssid, password))
    {
        return EMBED_FALSE;
    }
    if (!link_radio_init())
    {
        return EMBED_FALSE;
    }
    // The stack binds interface 0 to this driver, and reads the address of the station at the bind.
    if (!protocore_net_start())
    {
        return EMBED_FALSE;
    }
    s_link.started = esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, link_event, EMBED_NULL) == ESP_OK &&
                     esp_wifi_set_mode(WIFI_MODE_STA) == ESP_OK &&
                     esp_wifi_set_config(WIFI_IF_STA, &config) == ESP_OK &&
                     esp_wifi_disable_pmf_config(WIFI_IF_STA) == ESP_OK && esp_wifi_start() == ESP_OK;
    if (s_link.started)
    {
        // A radio that another part of the program started already sent its STA_START. Thus the callbacks go in
        // and the join starts here too. On a radio that starts now, the event does the same a second time.
        protocore_esp_wifi_beacons_take();
        (void)esp_wifi_internal_reg_rxcb(WIFI_IF_STA, link_receive);
        (void)esp_wifi_connect();
    }
    return s_link.started;
}

embed_bool protocore_esp_wifi_link_up(void)
{
    return link_load(&s_link.up) != 0u;
}

EMBED_END_DECLS

#endif // PROTOCORE_VENDOR_ESP
