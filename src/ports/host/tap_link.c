// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tap_link.c
 * @brief A TAP device as the link driver of interface 0: the TAP device of Linux, or the control device of the Windows
 *        TAP driver. See tap_link.h.
 *
 * Each receive buffer of the stack is one loculus of an MMgr ring, as in esp_wifi_link.c. The open of a pass is the
 * producer. It reads each frame that waits on the device into a free loculus, with the buffer and the length of the
 * frame as its keepout. Then it puts the number of the buffer on the byte stream of the ring. The claims of the pass
 * are the consumer. Both run in the task of the pass, and the release drops a loculus when Dma gives the buffer back.
 *
 * The device layer below holds each call to the system: the attach, the read, the write and the close. A read that
 * finds no frame gives 0 octets or less at once on both systems. Thus the code above that layer is the same on both.
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#if defined(__linux__)
#include "ports/host/linux_call.h" // the calls of the kernel
#include <linux/if_tun.h>          // TUNSETIFF, IFF_TAP and IFF_NO_PI
#include <linux/ioctl.h>           // _IOW, which TUNSETIFF calls
#else
#include "ports/host/host_os.h"             // windows.h, with the window, message and drawing parts left out
#include "ports/host/win_tap/win_tap_abi.h" // the path of the control device, and the bounds of a frame
#endif

#include "cellularum_laboro/cellularum_laboro.h" // The length of the name of the device (cellul.len).
#include "memoria_anularis/memoria_anularis.h"   // The receive loculi and their byte stream (anularis).
#include "memoria_operor/memoria_operor.h"       // The name of the device into the request (memor).
#include "ports/idemip/idemip_net.h"             // The frame buffers of the stack, its start and its link.

EMBED_BEGIN_DECLS

_Static_assert(IDEMIP_RX_DESCRIPTORS <= MMGR_RING_LOCULI,
               "each receive buffer is a loculus; raise MMGR_RING_LOCULI with the buffers");
_Static_assert(IDEMIP_RX_DESCRIPTORS <= 256u, "the byte stream carries the number of a receive buffer in one octet");
_Static_assert(IDEMIP_DMA_BUF_STRIDE > IDEMIP_DMA_FRAME_MAX,
               "a read of one octet past the longest frame tells a longer frame, and the buffer holds that octet");
#if defined(_WIN32)
_Static_assert(IDEMIP_DMA_FRAME_MAX == PROTOCORE_WIN_TAP_FRAME_MAX,
               "the stack and the Windows TAP driver agree on the longest frame");
#endif

// The receive ring: its loculi are the receive buffers, and its byte stream holds the number of each filled buffer.
// The stream has room for each buffer at once, and a power of two of octets.
static mmgr_ring s_tap_rx;
static embed_u8 s_tap_rx_order[2u * IDEMIP_RX_DESCRIPTORS];

// ---------------------------------------------------------------------------
// The device layer: one arm for each system
// ---------------------------------------------------------------------------

#if defined(__linux__)

/** @brief The handle of an open device, and the value of no device. */
typedef int TapDevice;
#define TAP_DEVICE_NONE (-1)

/** @brief The struct ifreq of the kernel, with the two members of TUNSETIFF. The kernel reads its 40 octets. */
typedef struct
{
    char ifr_name[16];
    short ifr_flags;
    embed_u8 rest[22];
} TapRequest;
_Static_assert(EMBED_SIZEOF(TapRequest) == 40u,
               "the kernel copies EMBED_SIZEOF(struct ifreq), which is 40 on a 64-bit host");

// Attaches the TAP device @p name. IFF_NO_PI: each read and each write is one Ethernet frame, with no packet
// information in front of it. O_NONBLOCK: a read that finds no frame gives -1 at once.
static TapDevice tap_device_attach(const char *name)
{
    TapRequest request = {0};
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = EMBED_SIZEOF(request.ifr_name));
    if (len >= EMBED_SIZEOF(request.ifr_name))
    {
        return TAP_DEVICE_NONE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = request.ifr_name, .src = name, .bytes = len);
    request.ifr_flags = IFF_TAP | IFF_NO_PI;
    const int fd = protocore_linux_open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC, 0);
    if (fd < 0)
    {
        return TAP_DEVICE_NONE;
    }
    // Explicit casts give each operand the width of a register
    if (protocore_linux_call(__NR_ioctl, fd, (long)TUNSETIFF, (long)&request, 0) < 0)
    {
        protocore_linux_close(fd);
        return TAP_DEVICE_NONE;
    }
    return fd;
}

// Reads one frame into @p frame. Gives its length, or 0 or less when no frame waits.
static long tap_device_read(TapDevice device, embed_u8 *frame, embed_word capacity)
{
    return protocore_linux_read(device, frame, capacity);
}

// The write gives the whole frame to the kernel before it returns.
static embed_bool tap_device_write(TapDevice device, const embed_u8 *frame, embed_word len)
{
    // Explicit cast keeps the length, which is that of one frame
    return (embed_bool)(protocore_linux_write(device, frame, len) == (long)len);
}

static void tap_device_close(TapDevice device)
{
    protocore_linux_close(device);
}

#else

/** @brief The handle of an open device, and the value of no device. */
typedef HANDLE TapDevice;
#define TAP_DEVICE_NONE INVALID_HANDLE_VALUE

/** @brief The most octets of the name of the control device, as the name of a Linux interface. */
#define TAP_NAME_MAX 16u

// The path of the control device: the prefix, the name and a terminator. The open writes it, and nothing reads it
// after the open.
static char s_tap_path[EMBED_SIZEOF(PROTOCORE_WIN_TAP_PATH_PREFIX) + TAP_NAME_MAX];

// Opens the control device of the Windows TAP driver. The driver gives it to one handle at a time, and the link of
// its adapter is up while that handle is open. A read that finds no frame gives 0 octets at once.
static TapDevice tap_device_attach(const char *name)
{
    const embed_word prefix = EMBED_SIZEOF(PROTOCORE_WIN_TAP_PATH_PREFIX) - 1u;
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = TAP_NAME_MAX);
    if (len == 0u || len >= TAP_NAME_MAX)
    {
        return TAP_DEVICE_NONE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_tap_path, .src = PROTOCORE_WIN_TAP_PATH_PREFIX, .bytes = prefix);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_tap_path + prefix, .src = name, .bytes = len);
    s_tap_path[prefix + len] = '\0';
    return CreateFileA(s_tap_path, GENERIC_READ | GENERIC_WRITE, 0u, EMBED_NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                       EMBED_NULL);
}

// Reads one frame into @p frame. Gives its length, or 0 or less when no frame waits.
static long tap_device_read(TapDevice device, embed_u8 *frame, embed_word capacity)
{
    DWORD got = 0u;
    // Explicit cast narrows the capacity, which IDEMIP_DMA_BUF_STRIDE holds below 2^32
    if (!ReadFile(device, frame, (DWORD)capacity, &got, EMBED_NULL))
    {
        // The driver gives the start of a frame longer than the buffer, with ERROR_MORE_DATA. The length then tells
        // the caller that the frame is too long.
        return GetLastError() == ERROR_MORE_DATA ? (long)capacity : -1L;
    }
    return (long)got;
}

// The driver indicates the frame to Windows before the write returns.
static embed_bool tap_device_write(TapDevice device, const embed_u8 *frame, embed_word len)
{
    DWORD done = 0u;
    // Explicit cast narrows the length, which IDEMIP_DMA_BUF_STRIDE holds below 2^32
    return (embed_bool)(WriteFile(device, frame, (DWORD)len, &done, EMBED_NULL) && done == (DWORD)len);
}

static void tap_device_close(TapDevice device)
{
    (void)CloseHandle(device);
}

#endif

// ---------------------------------------------------------------------------
// The link driver
// ---------------------------------------------------------------------------

/** @brief The state of the device. The task of the pass alone touches it. */
typedef struct
{
    TapDevice device;     ///< the open device, TAP_DEVICE_NONE while the link has no device
    embed_u32 tx_next;    ///< the transmit buffer that the next claim gives
    embed_u8 *tx_claimed; ///< the buffer of the last claim
    embed_word rx_window; ///< the frames that the open pass can still claim
} TapLink;

// The device and the stack run for the whole program. Thus nothing else holds it.
static TapLink s_tap = {.device = TAP_DEVICE_NONE};

// A locally administered unicast address (IEEE 802 sec 8.2.2): the second bit of the first octet set, the first clear.
static const embed_u8 s_tap_mac[6] = {0x02u, 0x50u, 0x43u, 0x00u, 0x00u, 0x01u};

// Reads one frame from the device into the free buffer @p slot, and puts the buffer on the ring. Returns false when the
// device has no frame. A frame longer than the longest Ethernet frame drops, and the buffer stays free.
static embed_bool tap_rx_fill(embed_word slot)
{
    embed_u8 *const frame = protocore_net_rx_frames() + (slot * IDEMIP_DMA_BUF_STRIDE);
    const long len = tap_device_read(s_tap.device, frame, IDEMIP_DMA_FRAME_MAX + 1u);
    if (len <= 0)
    {
        return EMBED_FALSE;
    }
    if ((embed_word)len <= IDEMIP_DMA_FRAME_MAX)
    {
        (void)EMBED_CALL(anularis.loculus_hold, AnularisCfg, .ring = &s_tap_rx, .index = slot, .src = frame,
                         .bytes = (embed_word)len);
        // Explicit cast narrows the index, which IDEMIP_RX_DESCRIPTORS holds below 256
        const embed_u8 number = (embed_u8)slot;
        (void)EMBED_CALL(anularis.put, AnularisCfg, .ring = &s_tap_rx, .src = &number, .bytes = 1u);
    }
    return EMBED_TRUE;
}

// Reads each frame that waits on the device into a free buffer, and then opens the pass on the frames of the ring. A
// frame with no free buffer stays in the queue of the kernel for the next pass.
static void tap_rx_open(void)
{
    // A bit for each receive buffer. The shift is below the word, because the assert on MMGR_RING_LOCULI holds the
    // count of buffers from 1 to EMBED_WORD_BITS.
    const embed_word buffers = ~(embed_word)0u >> (EMBED_WORD_BITS - IDEMIP_RX_DESCRIPTORS);
    embed_bool more = EMBED_TRUE;
    for (embed_u32 guard = 0u; more && s_tap.device != TAP_DEVICE_NONE && guard < IDEMIP_RX_DESCRIPTORS; guard++)
    {
        const embed_word ready = EMBED_CALL(anularis.loculus_ready, AnularisCfg, .ring = &s_tap_rx);
        const embed_iword slot = EMBED_CALL(anularis.loculus_next, AnularisCfg, .mask = ready & buffers);
        // Explicit cast widens the index, which the first test holds at 0 or above
        more = slot >= 0 && tap_rx_fill((embed_word)slot);
    }
    // The stream holds one octet for each filled buffer. Thus its count is the count of the frames that the pass can
    // claim.
    s_tap.rx_window = EMBED_CALL(anularis.available, AnularisCfg, .ring = &s_tap_rx);
}

static embed_size tap_rx_claim(const embed_u8 **frame)
{
    if (s_tap.rx_window == 0u)
    {
        return 0u;
    }
    s_tap.rx_window--;
    embed_u8 number = 0u;
    const embed_bool filled = EMBED_CALL(anularis.read_byte, AnularisCfg, .ring = &s_tap_rx, .dst = &number);
    if (!filled)
    {
        return 0u;
    }
    const mmgr_ring_span *const held =
        EMBED_CALL(anularis.loculus_keepout, AnularisCfg, .ring = &s_tap_rx, .index = number);
    *frame = held->buf;
    return held->bytes;
}

static void tap_rx_release(const embed_u8 *frame)
{
    const embed_word slot = (embed_word)(frame - protocore_net_rx_frames()) / IDEMIP_DMA_BUF_STRIDE;
    EMBED_CALL(anularis.loculus_drop, AnularisCfg, .ring = &s_tap_rx, .index = slot);
}

static embed_u8 *tap_tx_claim(embed_size len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE)
    {
        return EMBED_NULL;
    }
    const embed_u32 slot = s_tap.tx_next % IDEMIP_TX_DESCRIPTORS;
    s_tap.tx_next++;
    s_tap.tx_claimed = protocore_net_tx_frames() + ((embed_word)slot * IDEMIP_DMA_BUF_STRIDE);
    return s_tap.tx_claimed;
}

static embed_bool tap_tx_commit(embed_size len)
{
    if (s_tap.tx_claimed == EMBED_NULL || s_tap.device == TAP_DEVICE_NONE)
    {
        return EMBED_FALSE;
    }
    // The write gives the whole frame to the system before it returns. Thus the buffer is free for the next claim.
    return tap_device_write(s_tap.device, s_tap.tx_claimed, len);
}

static IdemIpPhyLink tap_link_state(void)
{
    const embed_bool up = (embed_bool)(s_tap.device != TAP_DEVICE_NONE);
    const IdemIpPhyLink state = {
        .speed = up ? IDEMIP_PHY_SPEED_100 : IDEMIP_PHY_SPEED_NONE, .full_duplex = up, .up = up};
    return state;
}

static const embed_u8 *tap_link_mac(void)
{
    return s_tap_mac;
}

// The buffers are host memory, which no engine reads past the cache.
static void tap_cache(const void *p, embed_size len)
{
    (void)p;
    (void)len;
}

// A TAP device has no Clause 22 management interface.
static embed_bool tap_mdio_read(embed_u8 phy_addr, embed_u8 reg, embed_u16 *out)
{
    (void)phy_addr;
    (void)reg;
    *out = 0xFFFFu; // the value of a management bus where no PHY answers
    return EMBED_FALSE;
}

static embed_bool tap_mdio_write(embed_u8 phy_addr, embed_u8 reg, embed_u16 val)
{
    (void)phy_addr;
    (void)reg;
    (void)val;
    return EMBED_FALSE;
}

static const IdemIpPhyDriver s_tap_driver = {
    .link = tap_link_state,
    .mac = tap_link_mac,
    .rx_claim = tap_rx_claim,
    .rx_open = tap_rx_open,
    .rx_release = tap_rx_release,
    .tx_claim = tap_tx_claim,
    .tx_commit = tap_tx_commit,
    .cache_invalidate = tap_cache,
    .cache_clean = tap_cache,
    .mdio_read = tap_mdio_read,
    .mdio_write = tap_mdio_write,
};

const IdemIpPhyDriver *protocore_net_link_driver(void)
{
    return &s_tap_driver;
}

embed_bool protocore_tap_link_open(const char *name)
{
    if (s_tap.device != TAP_DEVICE_NONE)
    {
        return EMBED_TRUE;
    }
    const TapDevice device = tap_device_attach(name);
    if (device == TAP_DEVICE_NONE)
    {
        return EMBED_FALSE;
    }
    // The ring is laid before the first pass can read a frame. A fresh ring marks each loculus free.
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = &s_tap_rx, .buf = s_tap_rx_order,
                     .capacity = EMBED_SIZEOF(s_tap_rx_order), .segment_count = 1u);
    s_tap.device = device;
    // The stack binds interface 0 to this driver, and reads the address of the device at the bind.
    if (!protocore_net_start())
    {
        tap_device_close(device);
        s_tap.device = TAP_DEVICE_NONE;
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

embed_bool protocore_tap_link_up(void)
{
    return (embed_bool)(s_tap.device != TAP_DEVICE_NONE);
}

EMBED_END_DECLS

#endif // __linux__ || _WIN32
