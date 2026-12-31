// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file win_tap_driver.c
 * @brief A Windows NDIS 6.30 miniport: one virtual Ethernet adapter, and a control device that gives its frames to a
 *        host program. See win_tap_abi.h.
 *
 * Windows sends a frame on the adapter. The send handler takes a ticket and copies the frame into the entry of that
 * ticket on a ticket ring (embed_ticket_ring.h). A read of the control device pops the oldest ticket, copies its frame
 * out, and releases the entry. A write of the control device indicates one frame to Windows from the storage of the
 * lane that its pass holds. NDIS gives that storage back before the indication returns.
 *
 * No lock holds the state. Each word that two contexts share is an atomic word (embed_atomic.h). A send, a read, a
 * write and a link indication each run in a pass of the turnstiles (embed_turnstile.h). Pause, Halt, the close of the
 * control device and a change of the filter each store a word, then drain the turnstiles. Each pass that read the old
 * word then ends before the call goes on. Each pass runs at DISPATCH_LEVEL, and so the scheduler never stops a pass
 * that a drain waits for.
 *
 * The link is up while a handle holds the control device. The carrier of a Linux TAP device is up while a program
 * holds the device, and this link does the same. The adapter takes a received frame by the packet filter, with the
 * individual and group bit of IEEE 802.3 clause 3.2.3. A frame below 60 octets gets octets of zero to 60, as RFC 894
 * asks.
 *
 * Only `cl /kernel` builds this file. That compiler sets _KERNEL_MODE. Each other build sees an empty unit.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#if defined(_KERNEL_MODE)

#include <ndis.h>

#include "embed_ticket_ring.h"              // The queue of sent frames, the turnstiles, and the atomic words.
#include "memoria_operor/memoria_operor.h"  // The copies, fills and compares of the frames (memor).
#include "ports/host/win_tap/win_tap_abi.h" // The name of the control device, and the bounds of a frame.

/** @brief The entries of the queue as a shift, and their count. Each entry holds one frame for the host program. */
#define WIN_TAP_QUEUE_SHIFT 5u
#define WIN_TAP_QUEUE_FRAMES (1u << WIN_TAP_QUEUE_SHIFT)

/** @brief The group addresses that the multicast list holds. */
#define WIN_TAP_MULTICAST_MAX 32u

/** @brief The speed of the link in bits per second, the speed that tap_link.c gives the stack. */
#define WIN_TAP_LINK_SPEED 100000000ULL

/** @brief The packet filters of the adapter. */
#define WIN_TAP_FILTERS                                                                                                \
    (NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_MULTICAST | NDIS_PACKET_TYPE_ALL_MULTICAST |                         \
     NDIS_PACKET_TYPE_BROADCAST | NDIS_PACKET_TYPE_PROMISCUOUS)

/** @brief The counters of the adapter, as the general attributes name them. */
#define WIN_TAP_STATISTICS_SUPPORTED                                                                                   \
    (NDIS_STATISTICS_XMIT_OK_SUPPORTED | NDIS_STATISTICS_RCV_OK_SUPPORTED | NDIS_STATISTICS_XMIT_ERROR_SUPPORTED |     \
     NDIS_STATISTICS_RCV_ERROR_SUPPORTED | NDIS_STATISTICS_RCV_NO_BUFFER_SUPPORTED |                                   \
     NDIS_STATISTICS_DIRECTED_BYTES_XMIT_SUPPORTED | NDIS_STATISTICS_DIRECTED_FRAMES_XMIT_SUPPORTED |                  \
     NDIS_STATISTICS_MULTICAST_BYTES_XMIT_SUPPORTED | NDIS_STATISTICS_MULTICAST_FRAMES_XMIT_SUPPORTED |                \
     NDIS_STATISTICS_BROADCAST_BYTES_XMIT_SUPPORTED | NDIS_STATISTICS_BROADCAST_FRAMES_XMIT_SUPPORTED |                \
     NDIS_STATISTICS_DIRECTED_BYTES_RCV_SUPPORTED | NDIS_STATISTICS_DIRECTED_FRAMES_RCV_SUPPORTED |                    \
     NDIS_STATISTICS_MULTICAST_BYTES_RCV_SUPPORTED | NDIS_STATISTICS_MULTICAST_FRAMES_RCV_SUPPORTED |                  \
     NDIS_STATISTICS_BROADCAST_BYTES_RCV_SUPPORTED | NDIS_STATISTICS_BROADCAST_FRAMES_RCV_SUPPORTED |                  \
     NDIS_STATISTICS_BYTES_RCV_SUPPORTED | NDIS_STATISTICS_BYTES_XMIT_SUPPORTED |                                      \
     NDIS_STATISTICS_RCV_DISCARDS_SUPPORTED | NDIS_STATISTICS_XMIT_DISCARDS_SUPPORTED)

/** @brief The same counters, as OID_GEN_STATISTICS names them. */
#define WIN_TAP_STATISTICS_VALID                                                                                       \
    (NDIS_STATISTICS_FLAGS_VALID_DIRECTED_FRAMES_RCV | NDIS_STATISTICS_FLAGS_VALID_MULTICAST_FRAMES_RCV |              \
     NDIS_STATISTICS_FLAGS_VALID_BROADCAST_FRAMES_RCV | NDIS_STATISTICS_FLAGS_VALID_BYTES_RCV |                        \
     NDIS_STATISTICS_FLAGS_VALID_RCV_DISCARDS | NDIS_STATISTICS_FLAGS_VALID_RCV_ERROR |                                \
     NDIS_STATISTICS_FLAGS_VALID_DIRECTED_FRAMES_XMIT | NDIS_STATISTICS_FLAGS_VALID_MULTICAST_FRAMES_XMIT |            \
     NDIS_STATISTICS_FLAGS_VALID_BROADCAST_FRAMES_XMIT | NDIS_STATISTICS_FLAGS_VALID_BYTES_XMIT |                      \
     NDIS_STATISTICS_FLAGS_VALID_XMIT_ERROR | NDIS_STATISTICS_FLAGS_VALID_XMIT_DISCARDS |                              \
     NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_RCV | NDIS_STATISTICS_FLAGS_VALID_MULTICAST_BYTES_RCV |                \
     NDIS_STATISTICS_FLAGS_VALID_BROADCAST_BYTES_RCV | NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_XMIT |               \
     NDIS_STATISTICS_FLAGS_VALID_MULTICAST_BYTES_XMIT | NDIS_STATISTICS_FLAGS_VALID_BROADCAST_BYTES_XMIT)

_Static_assert(WIN_TAP_QUEUE_SHIFT <= EMBED_TICKET_RING_SHIFT_MAX, "the slots of the queue fit the ticket of a stamp");

/** @brief The run state that Pause and Restart store. */
typedef enum
{
    WIN_TAP_PAUSED = 0, ///< NDIS paused the adapter, or did not start it yet
    WIN_TAP_RUNNING = 1 ///< the adapter sends and receives
} WinTapRun;

/** @brief The hold of the control device. */
typedef enum
{
    WIN_TAP_FREE = 0,   ///< no handle holds the device, and the link is down
    WIN_TAP_HELD = 1,   ///< one handle holds the device, and the link is up
    WIN_TAP_CLOSING = 2 ///< the holder closed its handle, and the cleanup empties the queue
} WinTapHold;

/** @brief The class of a destination address (IEEE 802.3 clause 3.2.3), in the order of the counters below. */
typedef enum
{
    WIN_TAP_UNICAST = 0,   ///< the individual and group bit is 0
    WIN_TAP_MULTICAST = 1, ///< the individual and group bit is 1, and the address is not the broadcast address
    WIN_TAP_BROADCAST = 2  ///< each bit is 1
} WinTapCast;

/** @brief The counters of the adapter. Each group of three is in the order of WinTapCast. */
typedef enum
{
    WIN_TAP_IN_UCAST_PKTS = 0,
    WIN_TAP_IN_MCAST_PKTS,
    WIN_TAP_IN_BCAST_PKTS,
    WIN_TAP_IN_UCAST_OCTETS,
    WIN_TAP_IN_MCAST_OCTETS,
    WIN_TAP_IN_BCAST_OCTETS,
    WIN_TAP_IN_OCTETS,
    WIN_TAP_IN_ERRORS,
    WIN_TAP_IN_DISCARDS,
    WIN_TAP_OUT_UCAST_PKTS,
    WIN_TAP_OUT_MCAST_PKTS,
    WIN_TAP_OUT_BCAST_PKTS,
    WIN_TAP_OUT_UCAST_OCTETS,
    WIN_TAP_OUT_MCAST_OCTETS,
    WIN_TAP_OUT_BCAST_OCTETS,
    WIN_TAP_OUT_OCTETS,
    WIN_TAP_OUT_ERRORS,
    WIN_TAP_OUT_DISCARDS,
    WIN_TAP_COUNTERS ///< the count of counters
} WinTapCounter;

/** @brief What one take from the queue gave. */
typedef enum
{
    WIN_TAP_TAKE_NONE = 0,  ///< no frame waits, or another read holds the oldest one
    WIN_TAP_TAKE_WHOLE = 1, ///< the buffer holds the whole frame
    WIN_TAP_TAKE_CUT = 2    ///< the buffer holds the start of the frame, and the rest drops
} WinTapTake;

/** @brief The packet filter and the multicast list. A change fills the spare copy, then publishes it. */
typedef struct
{
    ULONG packet_filter;                                                ///< the NDIS_PACKET_TYPE_ bits
    ULONG multicast_count;                                              ///< the group addresses in multicast
    UCHAR multicast[WIN_TAP_MULTICAST_MAX * PROTOCORE_WIN_TAP_MAC_LEN]; ///< the multicast list
} WinTapFilter;

/** @brief One frame on its way to the host program. A length of 0 marks a frame that the send could not copy. */
typedef struct
{
    ULONG length;                                 ///< the octets of the frame, 60 at least, or 0
    embed_u8 octets[PROTOCORE_WIN_TAP_FRAME_MAX]; ///< the frame
} WinTapFrame;

/** @brief The pages that a buffer of PROTOCORE_WIN_TAP_FRAME_MAX octets spans at most, one more for a start in a page.
 */
#define WIN_TAP_MDL_PAGES (BYTES_TO_PAGES(PROTOCORE_WIN_TAP_FRAME_MAX) + 1u)

/** @brief The storage of one MDL: the header, and one page frame number for each page. */
typedef union {
    MDL header; ///< the MDL that NDIS reads
    embed_u8
        bytes[EMBED_SIZEOF(MDL) + (EMBED_SIZEOF(PFN_NUMBER) * WIN_TAP_MDL_PAGES)]; ///< the header and its frame numbers
} WinTapMdlStorage;

/**
 * @brief The storage of one indication. Each lane of the turnstiles owns one, and only the pass that holds the lane
 *        touches it.
 *
 * @note A frame of 60 octets or more goes up from the buffer of the write itself. The I/O manager takes that buffer
 *       from nonpaged pool, and it lives to the completion of the write. A shorter frame goes up from pad.
 */
typedef struct
{
    WinTapMdlStorage frame_mdl;                ///< the MDL over the buffer of the write
    WinTapMdlStorage pad_mdl;                  ///< the MDL over pad, laid once
    embed_u8 pad[PROTOCORE_WIN_TAP_FRAME_MIN]; ///< a short frame and its octets of zero (RFC 894)
    NET_BUFFER_LIST list;                      ///< the list that the indication carries
    NET_BUFFER buffer;                         ///< the one buffer of the list (Ethernet carries one)
} WinTapLane;

/** @brief The state of the adapter and of its control device. */
typedef struct
{
    embed_atomic_uptr adapter;                   ///< the handle of the adapter, 0 while no adapter exists
    NDIS_HANDLE device;                          ///< the handle of the control device, EMBED_NULL while there is none
    embed_atomic_word hold;                      ///< a WinTapHold
    embed_atomic_word run;                       ///< a WinTapRun
    embed_atomic_word filter_live;               ///< the index of the published copy in s_win_tap_filters
    ULONG lookahead;                             ///< the lookahead that the protocols set
    embed_atomic_u64 counters[WIN_TAP_COUNTERS]; ///< the counters, each a WinTapCounter
} WinTap;

// The driver holds one adapter for the time that Windows loads it. Thus nothing else holds this state.
static WinTap s_win_tap;

// The handle that NdisMRegisterMiniportDriver gives back.
static NDIS_HANDLE s_win_tap_driver;

// The turnstiles of each pass. A lane and the mask of the ring each take a cache line.
static EmbedTurnstiles s_win_tap_turnstiles;

// The queue (embed_ticket_ring.h). A send takes a ticket from the grantor, then grants, fills and pushes the entry of
// that ticket in its pass. A read pops the entry of the oldest ticket, copies the frame out, and releases the entry
// after a drain. Then it moves the read ticket on. The frame of an entry is s_win_tap_frames at the place of the entry.
static EmbedTicketRing s_win_tap_ring;
static EmbedTicketRingSlot s_win_tap_slots[WIN_TAP_QUEUE_FRAMES];
static WinTapFrame s_win_tap_frames[WIN_TAP_QUEUE_FRAMES];
// The grantor: the ticket of the next frame that a send queues.
static embed_atomic_word s_win_tap_queue_next;
// The ticket of the oldest frame that no read took.
static embed_atomic_word s_win_tap_queue_read;

// The two copies of the filter. filter_live names the published one.
static WinTapFilter s_win_tap_filters[2];

// The storage of each indication, one for each lane.
static WinTapLane s_win_tap_lanes[EMBED_TURNSTILE_LANES];

// A locally administered unicast address (IEEE 802 clause 8.2.2): the second bit of the first octet set, the first
// clear. The stack on the far side of the link uses 02:50:43:00:00:01, and thus this address differs from it.
static const UCHAR s_win_tap_mac[PROTOCORE_WIN_TAP_MAC_LEN] = {0x02u, 0x50u, 0x43u, 0x00u, 0x00u, 0xFEu};

// The broadcast address: each bit 1 (IEEE 802.3 clause 3.2.3).
static const UCHAR s_win_tap_broadcast[PROTOCORE_WIN_TAP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};

// The name that OID_GEN_VENDOR_DESCRIPTION gives, with its terminator.
static const char s_win_tap_vendor[] = "ProtoCore TAP";

// The class of the control device. IoCreateDeviceSecure, under NdisRegisterDeviceEx, keys its security on it.
static const GUID s_win_tap_class = {
    0xb6859d32u, 0x4182u, 0x4611u, {0xbeu, 0x53u, 0x5bu, 0x0au, 0x24u, 0x42u, 0xb4u, 0x41u}};

// The local system and the administrators get each access, and no one else gets any. A Linux TAP device asks for
// CAP_NET_ADMIN, and this rule is the same bound.
static const UNICODE_STRING s_win_tap_sddl = RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

// NdisRegisterDeviceEx takes the names through pointers that are not const.
static NDIS_STRING s_win_tap_device_name = RTL_CONSTANT_STRING(PROTOCORE_WIN_TAP_DEVICE_NAME);
static NDIS_STRING s_win_tap_link_name = RTL_CONSTANT_STRING(PROTOCORE_WIN_TAP_LINK_NAME);

// The dispatch table of the control device. DriverEntry fills it before NDIS can call the adapter.
static PDRIVER_DISPATCH s_win_tap_dispatch[IRP_MJ_MAXIMUM_FUNCTION + 1];

// The requests that the adapter answers. The list holds each OID of the table of mandatory OIDs for miniport drivers.
// It also holds the 802.3 OIDs of an Ethernet adapter, and the two power OIDs that a power state change needs.
static const NDIS_OID s_win_tap_oids[] = {
    OID_GEN_SUPPORTED_LIST,
    OID_GEN_HARDWARE_STATUS,
    OID_GEN_MEDIA_SUPPORTED,
    OID_GEN_MEDIA_IN_USE,
    OID_GEN_PHYSICAL_MEDIUM,
    OID_GEN_MAXIMUM_LOOKAHEAD,
    OID_GEN_CURRENT_LOOKAHEAD,
    OID_GEN_MAXIMUM_FRAME_SIZE,
    OID_GEN_MAXIMUM_TOTAL_SIZE,
    OID_GEN_TRANSMIT_BLOCK_SIZE,
    OID_GEN_RECEIVE_BLOCK_SIZE,
    OID_GEN_TRANSMIT_BUFFER_SPACE,
    OID_GEN_RECEIVE_BUFFER_SPACE,
    OID_GEN_VENDOR_ID,
    OID_GEN_VENDOR_DESCRIPTION,
    OID_GEN_VENDOR_DRIVER_VERSION,
    OID_GEN_DRIVER_VERSION,
    OID_GEN_MAC_OPTIONS,
    OID_GEN_LINK_SPEED,
    OID_GEN_MEDIA_CONNECT_STATUS,
    OID_GEN_CURRENT_PACKET_FILTER,
    OID_GEN_MAXIMUM_SEND_PACKETS,
    OID_GEN_XMIT_OK,
    OID_GEN_RCV_OK,
    OID_GEN_XMIT_ERROR,
    OID_GEN_RCV_ERROR,
    OID_GEN_RCV_NO_BUFFER,
    OID_GEN_STATISTICS,
    OID_GEN_INTERRUPT_MODERATION,
    OID_GEN_LINK_PARAMETERS,
    OID_802_3_PERMANENT_ADDRESS,
    OID_802_3_CURRENT_ADDRESS,
    OID_802_3_MULTICAST_LIST,
    OID_802_3_MAXIMUM_LIST_SIZE,
    OID_PNP_QUERY_POWER,
    OID_PNP_SET_POWER,
};

/** @brief One answer to a query, in the form that its OID names. */
typedef union {
    ULONG word;                                      ///< a 32-bit value
    ULONG64 wide;                                    ///< a 64-bit counter
    USHORT half;                                     ///< the NDIS version of the driver
    NDIS_HARDWARE_STATUS hardware;                   ///< OID_GEN_HARDWARE_STATUS
    NDIS_MEDIUM medium;                              ///< OID_GEN_MEDIA_SUPPORTED and OID_GEN_MEDIA_IN_USE
    NDIS_PHYSICAL_MEDIUM physical;                   ///< OID_GEN_PHYSICAL_MEDIUM
    NDIS_MEDIA_STATE media;                          ///< OID_GEN_MEDIA_CONNECT_STATUS
    NDIS_STATISTICS_INFO statistics;                 ///< OID_GEN_STATISTICS
    NDIS_INTERRUPT_MODERATION_PARAMETERS moderation; ///< OID_GEN_INTERRUPT_MODERATION
} WinTapAnswer;

/** @brief A pass of the turnstiles, and the IRQL that its end gives back. */
typedef struct
{
    KIRQL irql;         ///< the IRQL before the pass
    unsigned int place; ///< the lane that the pass holds
} WinTapPass;

DRIVER_INITIALIZE DriverEntry;
static MINIPORT_INITIALIZE win_tap_initialize;
static MINIPORT_HALT win_tap_halt;
static MINIPORT_UNLOAD win_tap_unload;
static MINIPORT_PAUSE win_tap_pause;
static MINIPORT_RESTART win_tap_restart;
static MINIPORT_OID_REQUEST win_tap_oid_request;
static MINIPORT_SEND_NET_BUFFER_LISTS win_tap_send;
static MINIPORT_RETURN_NET_BUFFER_LISTS win_tap_return;
static MINIPORT_CANCEL_SEND win_tap_cancel_send;
static MINIPORT_DEVICE_PNP_EVENT_NOTIFY win_tap_pnp_event;
static MINIPORT_SHUTDOWN win_tap_shutdown;
static MINIPORT_CANCEL_OID_REQUEST win_tap_cancel_oid;
static DRIVER_DISPATCH win_tap_create;
static DRIVER_DISPATCH win_tap_cleanup;
static DRIVER_DISPATCH win_tap_close;
static DRIVER_DISPATCH win_tap_read;
static DRIVER_DISPATCH win_tap_write;
static DRIVER_DISPATCH win_tap_unsupported;

// ---------------------------------------------------------------------------
// The hooks of the turnstiles
// ---------------------------------------------------------------------------

// The kernel has no wait on an address that runs at DISPATCH_LEVEL. A wait is a spin: the waiter reads the word after
// each pause of the processor, until the word moves or the limit passes. A wake does nothing, because each waiter reads
// the word again after its next pause. No call in this driver reads embed_thread_place. The table of the turnstiles
// names it, and so the driver defines it.

embed_word embed_clock_ns(void)
{
    ULONG64 counter = 0u;
    // The interrupt time counts in units of 100 ns. Explicit cast takes the product modulo the word, as the clock asks
    return (embed_word)(KeQueryInterruptTimePrecise(&counter) * 100u);
}

int embed_word_wait(const EmbedWordWaitCfg *args)
{
    const embed_word start_ns = embed_clock_ns();
    while (EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = args->word) == args->old_value)
    {
        // Explicit cast takes the difference modulo the word, which is correct across a roll
        const embed_word elapsed_ns = (embed_word)(embed_clock_ns() - start_ns);
        if ((args->nanoseconds != EMBED_WAIT_INFINITE) && (elapsed_ns >= args->nanoseconds))
        {
            return 0;
        }
        YieldProcessor();
    }
    return 1;
}

void embed_word_wake(const EmbedWordWakeCfg *args)
{
    (void)args;
}

embed_u32 embed_thread_place(void)
{
    // Explicit cast narrows the index of the processor, which the count of processors holds below 2^32
    return (embed_u32)KeGetCurrentProcessorIndex();
}

// ---------------------------------------------------------------------------
// Passes, words and counters
// ---------------------------------------------------------------------------

// Raises the IRQL to DISPATCH_LEVEL and enters a pass for the worker at @p worker. The scheduler then stops no pass.
// Thus a drain never waits for a pass that cannot run.
static WinTapPass win_tap_pass_enter(const void *worker)
{
    WinTapPass pass = {.irql = PASSIVE_LEVEL, .place = 0u};
    KeRaiseIrql(DISPATCH_LEVEL, &pass.irql);
    // Explicit cast carries the address of the worker, its constant place, as the integer that the entry takes
    pass.place = EMBED_CALL(embed_turnstile_table.enter, EmbedTurnstileEnterCfg, .set = &s_win_tap_turnstiles,
                            .address = (embed_atomic_uptr_value)(embed_address)worker);
    return pass;
}

// Ends @p pass, and gives back the IRQL from before it.
static void win_tap_pass_leave(const WinTapPass *pass)
{
    EMBED_CALL(embed_turnstile_table.leave, EmbedTurnstileLeaveCfg, .set = &s_win_tap_turnstiles, .place = pass->place);
    KeLowerIrql(pass->irql);
}

// Waits until each pass that began before this call ends.
static void win_tap_drain(void)
{
    EMBED_CALL(embed_turnstile_table.drain, EmbedTurnstilesDrainCfg, .set = &s_win_tap_turnstiles);
}

static embed_atomic_word_value win_tap_word(const embed_atomic_word *word)
{
    return EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = word);
}

static void win_tap_word_set(embed_atomic_word *word, embed_atomic_word_value value)
{
    EMBED_CALL(embed_atomic_word_table.store, EmbedAtomicWordStoreCfg, .word = word, .value = value);
}

// The handle of the adapter, or EMBED_NULL while no adapter exists.
static NDIS_HANDLE win_tap_adapter(void)
{
    // Explicit cast carries the integer that the word holds back to the handle that initialize stored
    return (NDIS_HANDLE)(embed_address)EMBED_CALL(embed_atomic_uptr_table.load, EmbedAtomicUptrLoadCfg,
                                                  .word = &s_win_tap.adapter);
}

static void win_tap_adapter_set(NDIS_HANDLE adapter)
{
    // Explicit cast carries the handle as the integer that the word holds
    EMBED_CALL(embed_atomic_uptr_table.store, EmbedAtomicUptrStoreCfg, .word = &s_win_tap.adapter,
               .value = (embed_atomic_uptr_value)(embed_address)adapter);
}

static void win_tap_count(WinTapCounter counter, ULONG64 value)
{
    (void)EMBED_CALL(embed_atomic_u64_table.fetch_add, EmbedAtomicU64FetchAddCfg, .word = &s_win_tap.counters[counter],
                     .value = value);
}

static ULONG64 win_tap_counter(WinTapCounter counter)
{
    return EMBED_CALL(embed_atomic_u64_table.load, EmbedAtomicU64LoadCfg, .word = &s_win_tap.counters[counter]);
}

// The counter @p cast places past @p first, in the order of WinTapCast.
static WinTapCounter win_tap_counter_of(WinTapCounter first, WinTapCast cast)
{
    // Explicit cast converts the sum back to the enumeration, and each group of three counters holds it
    return (WinTapCounter)((int)first + (int)cast);
}

// ---------------------------------------------------------------------------
// The filter
// ---------------------------------------------------------------------------

// The published copy of the filter. A pass reads it, and a drain after the next change ends each pass that read it.
static const WinTapFilter *win_tap_filter_live(void)
{
    return &s_win_tap_filters[win_tap_word(&s_win_tap.filter_live) & 1u];
}

// The spare copy, filled with the published one. NDIS gives the adapter one OID request at a time. Thus one change at
// a time writes the spare copy.
static WinTapFilter *win_tap_filter_spare(void)
{
    WinTapFilter *const spare = &s_win_tap_filters[(win_tap_word(&s_win_tap.filter_live) & 1u) ^ 1u];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spare, .src = win_tap_filter_live(), .bytes = EMBED_SIZEOF(WinTapFilter));
    return spare;
}

// Publishes the spare copy, then drains. Each pass that read the old copy then ended, and the next change can write it.
static void win_tap_filter_publish(void)
{
    win_tap_word_set(&s_win_tap.filter_live, (win_tap_word(&s_win_tap.filter_live) & 1u) ^ 1u);
    win_tap_drain();
}

// The class of a destination address: the broadcast address, or else the individual and group bit. That bit is the
// low bit of the first octet (IEEE 802.3 clause 3.2.3).
static WinTapCast win_tap_cast(const UCHAR *destination)
{
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = destination, .other = s_win_tap_broadcast,
                   .bytes = PROTOCORE_WIN_TAP_MAC_LEN) == 0)
    {
        return WIN_TAP_BROADCAST;
    }
    return (destination[0] & 0x01u) != 0u ? WIN_TAP_MULTICAST : WIN_TAP_UNICAST;
}

// TRUE when the multicast list of @p filter holds the group address.
static BOOLEAN win_tap_in_multicast_list(const WinTapFilter *filter, const UCHAR *destination)
{
    for (ULONG entry = 0u; entry < filter->multicast_count; entry++)
    {
        const UCHAR *const group = filter->multicast + ((embed_word)entry * PROTOCORE_WIN_TAP_MAC_LEN);
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = destination, .other = group, .bytes = PROTOCORE_WIN_TAP_MAC_LEN) ==
            0)
        {
            return TRUE;
        }
    }
    return FALSE;
}

// TRUE when @p filter takes a frame to the destination address.
static BOOLEAN win_tap_filter_accepts(const WinTapFilter *filter, const UCHAR *destination)
{
    const ULONG bits = filter->packet_filter;
    if ((bits & NDIS_PACKET_TYPE_PROMISCUOUS) != 0u)
    {
        return TRUE;
    }
    switch (win_tap_cast(destination))
    {
    case WIN_TAP_BROADCAST:
        return (BOOLEAN)((bits & NDIS_PACKET_TYPE_BROADCAST) != 0u);
    case WIN_TAP_MULTICAST:
        return (BOOLEAN)((bits & NDIS_PACKET_TYPE_ALL_MULTICAST) != 0u ||
                         ((bits & NDIS_PACKET_TYPE_MULTICAST) != 0u && win_tap_in_multicast_list(filter, destination)));
    default:
        return (BOOLEAN)((bits & NDIS_PACKET_TYPE_DIRECTED) != 0u &&
                         EMBED_CALL(memor.cmp, MemoriaCfg, .src = destination, .other = s_win_tap_mac,
                                    .bytes = PROTOCORE_WIN_TAP_MAC_LEN) == 0);
    }
}

// Adds one frame to the counters of its class, from the counters that @p packets and @p octets name.
static void win_tap_count_frame(const UCHAR *frame, ULONG64 bytes, WinTapCounter packets, WinTapCounter octets,
                                WinTapCounter total)
{
    const WinTapCast cast = win_tap_cast(frame);
    win_tap_count(total, bytes);
    win_tap_count(win_tap_counter_of(packets, cast), 1u);
    win_tap_count(win_tap_counter_of(octets, cast), bytes);
}

// Tells NDIS the state of the link. The caller holds a pass. Thus Halt cannot remove the adapter during the call.
static void win_tap_link_indicate(NDIS_MEDIA_CONNECT_STATE state)
{
    const NDIS_HANDLE adapter = win_tap_adapter();
    if (adapter == EMBED_NULL)
    {
        return;
    }
    const ULONG64 speed = state == MediaConnectStateConnected ? WIN_TAP_LINK_SPEED : NDIS_LINK_SPEED_UNKNOWN;
    NDIS_LINK_STATE link = {
        .Header = {.Type = NDIS_OBJECT_TYPE_DEFAULT,
                   .Revision = NDIS_LINK_STATE_REVISION_1,
                   .Size = NDIS_SIZEOF_LINK_STATE_REVISION_1},
        .MediaConnectState = state,
        .MediaDuplexState = MediaDuplexStateFull,
        .XmitLinkSpeed = speed,
        .RcvLinkSpeed = speed,
        .PauseFunctions = NdisPauseFunctionsUnsupported,
    };
    NDIS_STATUS_INDICATION indication = {
        .Header = {.Type = NDIS_OBJECT_TYPE_STATUS_INDICATION,
                   .Revision = NDIS_STATUS_INDICATION_REVISION_1,
                   .Size = NDIS_SIZEOF_STATUS_INDICATION_REVISION_1},
        .SourceHandle = adapter,
        .StatusCode = NDIS_STATUS_LINK_STATE,
        .StatusBuffer = &link,
        .StatusBufferSize = EMBED_SIZEOF(link),
    };
    NdisMIndicateStatusEx(adapter, &indication);
}

// ---------------------------------------------------------------------------
// The queue
// ---------------------------------------------------------------------------

// Empties the ring and sets both tickets to 0. Initialize calls this before NDIS can call the adapter. Thus no
// other context touches the ring.
static void win_tap_queue_reset(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_win_tap_slots, .bytes = EMBED_SIZEOF(s_win_tap_slots), .val = 0u);
    EMBED_CALL(embed_ticket_ring_table.begin, EmbedTicketRingBeginCfg, .ring = &s_win_tap_ring,
               .slots = s_win_tap_slots, .shift = WIN_TAP_QUEUE_SHIFT);
    win_tap_word_set(&s_win_tap_queue_next, 0u);
    win_tap_word_set(&s_win_tap_queue_read, 0u);
}

// Takes the next ticket into @p ticket where the ring has a free entry. FALSE where each entry holds a frame that no
// read took. A free entry is one that a read released. The read moves the read ticket on only after its release. Thus
// the entry of each ticket below the read ticket plus the count of entries is free.
static BOOLEAN win_tap_queue_reserve(embed_atomic_word_value *ticket)
{
    for (;;)
    {
        // The read ticket comes first. The grantor only moves up. Thus the difference below never wraps.
        const embed_atomic_word_value read = win_tap_word(&s_win_tap_queue_read);
        embed_atomic_word_value next = win_tap_word(&s_win_tap_queue_next);
        if (next - read >= WIN_TAP_QUEUE_FRAMES)
        {
            return FALSE;
        }
        if (EMBED_CALL(embed_atomic_word_table.swap_if, EmbedAtomicWordSwapIfCfg, .word = &s_win_tap_queue_next,
                       .expected = &next, .value = next + 1u))
        {
            *ticket = next;
            return TRUE;
        }
    }
}

// Copies one frame that Windows sent into the entry of a new ticket. A frame with no reader, or with no free entry,
// drops, as a frame drops on a wire with no peer. The caller holds a pass.
// @warning A grant that fails leaves its ticket with no push, and each read then stops at that ticket. Only a damaged
//          stamp word fails a grant of a free entry.
static void win_tap_queue_frame(PNET_BUFFER buffer)
{
    const ULONG len = NET_BUFFER_DATA_LENGTH(buffer);
    if (len < PROTOCORE_WIN_TAP_HEADER || len > PROTOCORE_WIN_TAP_FRAME_MAX)
    {
        win_tap_count(WIN_TAP_OUT_ERRORS, 1u);
        return;
    }
    embed_atomic_word_value ticket = 0u;
    if (win_tap_word(&s_win_tap.hold) != WIN_TAP_HELD || !win_tap_queue_reserve(&ticket))
    {
        win_tap_count(WIN_TAP_OUT_DISCARDS, 1u);
        return;
    }
    // The epoch is the high bits of the host clock, as embed_ticket_ring.h tells the grantor. A read takes it back
    // from the entry. Thus a roll of the clock changes no result.
    const embed_word stamp =
        EMBED_CALL(embed_ticket_ring_table.ticket_stamp, EmbedTicketStampCfg,
                   .epoch = embed_clock_ns() >> (EMBED_WORD_BITS - EMBED_TICKET_EPOCH_BITS), .ticket = ticket);
    embed_word found_stamp = 0u;
    if (!EMBED_CALL(embed_ticket_ring_table.grant, EmbedTicketRingGrantCfg, .ring = &s_win_tap_ring, .stamp = stamp,
                    .found_stamp = &found_stamp))
    {
        win_tap_count(WIN_TAP_OUT_ERRORS, 1u);
        return;
    }
    WinTapFrame *const frame = &s_win_tap_frames[EMBED_CALL(embed_ticket_ring_table.place, EmbedTicketRingPlaceCfg,
                                                            .ring = &s_win_tap_ring, .stamp = stamp)];
    // The call gives a pointer into the MDL when the frame is contiguous there. Else it copies the frame into octets.
    const embed_u8 *const data = (const embed_u8 *)NdisGetDataBuffer(buffer, len, frame->octets, 1u, 0u);
    frame->length = 0u;
    if (data != EMBED_NULL)
    {
        if (data != frame->octets)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame->octets, .src = data, .bytes = len);
        }
        ULONG bytes = len;
        if (bytes < PROTOCORE_WIN_TAP_FRAME_MIN)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = frame->octets + bytes,
                       .bytes = PROTOCORE_WIN_TAP_FRAME_MIN - bytes, .val = 0u);
            bytes = PROTOCORE_WIN_TAP_FRAME_MIN;
        }
        frame->length = bytes;
        win_tap_count_frame(frame->octets, bytes, WIN_TAP_OUT_UCAST_PKTS, WIN_TAP_OUT_UCAST_OCTETS, WIN_TAP_OUT_OCTETS);
    }
    else
    {
        win_tap_count(WIN_TAP_OUT_ERRORS, 1u);
    }
    // The push goes on with a length of 0 too. A read then releases the entry, and the next ticket can go up.
    (void)EMBED_CALL(embed_ticket_ring_table.push, EmbedTicketRingPushCfg, .ring = &s_win_tap_ring, .stamp = stamp,
                     .job = frame, .found_stamp = &found_stamp);
}

// Takes the oldest frame into @p out, at most @p capacity octets, and writes the octets that it gave to @p given. A
// frame of length 0 releases its entry, and the take goes on to the next ticket. A pop that loses to another read
// gives WIN_TAP_TAKE_NONE. That read then holds the entry, and releases it.
static WinTapTake win_tap_queue_take(embed_u8 *out, ULONG capacity, ULONG *given)
{
    *given = 0u;
    for (;;)
    {
        const embed_atomic_word_value read = win_tap_word(&s_win_tap_queue_read);
        const embed_word ticket = read & EMBED_TICKET_MASK;
        const embed_word place = EMBED_CALL(embed_ticket_ring_table.place, EmbedTicketRingPlaceCfg,
                                            .ring = &s_win_tap_ring, .stamp = ticket);
        const embed_word word = win_tap_word(&s_win_tap_slots[place].stamp);
        if (EMBED_CALL(embed_ticket_ring_table.ticket_of_stamp, EmbedTicketOfStampCfg, .stamp = word) != ticket ||
            (word & EMBED_TICKET_PUSHED_BIT) == 0u)
        {
            return WIN_TAP_TAKE_NONE;
        }
        const embed_word stamp =
            EMBED_CALL(embed_ticket_ring_table.ticket_fields_of_stamp, EmbedTicketFieldsOfStampCfg, .stamp = word);
        void *job = EMBED_NULL;
        embed_word found_stamp = 0u;
        KIRQL irql = PASSIVE_LEVEL;
        KeRaiseIrql(DISPATCH_LEVEL, &irql);
        // Explicit cast carries the address of the read ticket, the constant place of each read, as the integer that
        // the entry takes
        const embed_bool popped =
            EMBED_CALL(embed_ticket_ring_table.pass_pop, EmbedTicketRingPassPopCfg, .set = &s_win_tap_turnstiles,
                       .address = (embed_atomic_uptr_value)(embed_address)&s_win_tap_queue_read,
                       .ring = &s_win_tap_ring, .stamp = stamp, .job = &job, .found_stamp = &found_stamp);
        KeLowerIrql(irql);
        // The reserved bit marks a job pointer that failed its check. Each other failure is a pop that another read
        // won.
        if (!popped && (found_stamp & EMBED_TICKET_RESERVED_BIT) == 0u)
        {
            return WIN_TAP_TAKE_NONE;
        }
        WinTapTake take = WIN_TAP_TAKE_NONE;
        const WinTapFrame *const frame = (const WinTapFrame *)job;
        if (!popped)
        {
            win_tap_count(WIN_TAP_OUT_ERRORS, 1u);
        }
        else if (frame->length != 0u)
        {
            *given = frame->length <= capacity ? frame->length : capacity;
            take = frame->length <= capacity ? WIN_TAP_TAKE_WHOLE : WIN_TAP_TAKE_CUT;
            if (*given != 0u)
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = frame->octets, .bytes = *given);
            }
        }
        (void)EMBED_CALL(embed_ticket_ring_table.drain_release, EmbedTicketRingDrainReleaseCfg,
                         .set = &s_win_tap_turnstiles, .ring = &s_win_tap_ring, .stamp = stamp,
                         .found_stamp = &found_stamp);
        win_tap_word_set(&s_win_tap_queue_read, read + 1u);
        if (take != WIN_TAP_TAKE_NONE)
        {
            return take;
        }
    }
}

// ---------------------------------------------------------------------------
// The data path of the adapter
// ---------------------------------------------------------------------------

static VOID win_tap_send(NDIS_HANDLE context, PNET_BUFFER_LIST lists, NDIS_PORT_NUMBER port, ULONG flags)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(port);
    const WinTapPass pass = win_tap_pass_enter(lists);
    const NDIS_HANDLE adapter = win_tap_adapter();
    const NDIS_STATUS status =
        win_tap_word(&s_win_tap.run) == WIN_TAP_RUNNING ? NDIS_STATUS_SUCCESS : NDIS_STATUS_PAUSED;
    for (PNET_BUFFER_LIST list = lists; list != EMBED_NULL; list = NET_BUFFER_LIST_NEXT_NBL(list))
    {
        for (PNET_BUFFER buffer = NET_BUFFER_LIST_FIRST_NB(list); status == NDIS_STATUS_SUCCESS && buffer != EMBED_NULL;
             buffer = NET_BUFFER_NEXT_NB(buffer))
        {
            win_tap_queue_frame(buffer);
        }
        NET_BUFFER_LIST_STATUS(list) = status;
    }
    win_tap_pass_leave(&pass);
    // The copy of each frame is in the queue. Thus each list goes back to its protocol at once.
    const ULONG complete =
        (flags & NDIS_SEND_FLAGS_DISPATCH_LEVEL) != 0u ? NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL : 0u;
    NdisMSendNetBufferListsComplete(adapter, lists, complete);
}

// Each indication carries NDIS_RECEIVE_FLAGS_RESOURCES. Thus NDIS gives no list back through this handler.
static VOID win_tap_return(NDIS_HANDLE context, PNET_BUFFER_LIST lists, ULONG flags)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(lists);
    UNREFERENCED_PARAMETER(flags);
}

// The send handler completes each list before it returns. Thus no send waits for a cancel.
static VOID win_tap_cancel_send(NDIS_HANDLE context, PVOID cancel_id)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(cancel_id);
}

// ---------------------------------------------------------------------------
// The OID requests
// ---------------------------------------------------------------------------

// Gives back the answer to one query, or the octets that the answer needs.
static NDIS_STATUS win_tap_answer(struct _QUERY *query, const void *source, ULONG length)
{
    if (query->InformationBufferLength < length)
    {
        query->BytesNeeded = length;
        query->BytesWritten = 0u;
        return NDIS_STATUS_BUFFER_TOO_SHORT;
    }
    if (length != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = query->InformationBuffer, .src = source, .bytes = length);
    }
    query->BytesWritten = length;
    query->BytesNeeded = 0u;
    return NDIS_STATUS_SUCCESS;
}

// Gives back one counter. A buffer of 8 octets or more gets all 64 bits, and a smaller one gets the low 32 bits, as
// NDIS asks of each OID_GEN_ counter.
static NDIS_STATUS win_tap_answer_counter(struct _QUERY *query, WinTapAnswer *answer, ULONG64 value)
{
    if (query->InformationBufferLength >= EMBED_SIZEOF(ULONG64))
    {
        answer->wide = value;
        return win_tap_answer(query, &answer->wide, EMBED_SIZEOF(ULONG64));
    }
    // Explicit cast keeps the low 32 bits of the counter, as the smaller buffer asks
    answer->word = (ULONG)value;
    return win_tap_answer(query, &answer->word, EMBED_SIZEOF(ULONG));
}

// The sum of the three counters of one direction, from @p first, in the order of WinTapCast.
static ULONG64 win_tap_frames_total(WinTapCounter first)
{
    return win_tap_counter(first) + win_tap_counter(win_tap_counter_of(first, WIN_TAP_MULTICAST)) +
           win_tap_counter(win_tap_counter_of(first, WIN_TAP_BROADCAST));
}

// Fills @p statistics from the counters.
static void win_tap_statistics_fill(NDIS_STATISTICS_INFO *statistics)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = statistics, .bytes = EMBED_SIZEOF(NDIS_STATISTICS_INFO), .val = 0u);
    statistics->Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    statistics->Header.Revision = NDIS_STATISTICS_INFO_REVISION_1;
    statistics->Header.Size = NDIS_SIZEOF_STATISTICS_INFO_REVISION_1;
    statistics->SupportedStatistics = WIN_TAP_STATISTICS_VALID;
    statistics->ifInDiscards = win_tap_counter(WIN_TAP_IN_DISCARDS);
    statistics->ifInErrors = win_tap_counter(WIN_TAP_IN_ERRORS);
    statistics->ifHCInOctets = win_tap_counter(WIN_TAP_IN_OCTETS);
    statistics->ifHCInUcastPkts = win_tap_counter(WIN_TAP_IN_UCAST_PKTS);
    statistics->ifHCInMulticastPkts = win_tap_counter(WIN_TAP_IN_MCAST_PKTS);
    statistics->ifHCInBroadcastPkts = win_tap_counter(WIN_TAP_IN_BCAST_PKTS);
    statistics->ifHCInUcastOctets = win_tap_counter(WIN_TAP_IN_UCAST_OCTETS);
    statistics->ifHCInMulticastOctets = win_tap_counter(WIN_TAP_IN_MCAST_OCTETS);
    statistics->ifHCInBroadcastOctets = win_tap_counter(WIN_TAP_IN_BCAST_OCTETS);
    statistics->ifHCOutOctets = win_tap_counter(WIN_TAP_OUT_OCTETS);
    statistics->ifHCOutUcastPkts = win_tap_counter(WIN_TAP_OUT_UCAST_PKTS);
    statistics->ifHCOutMulticastPkts = win_tap_counter(WIN_TAP_OUT_MCAST_PKTS);
    statistics->ifHCOutBroadcastPkts = win_tap_counter(WIN_TAP_OUT_BCAST_PKTS);
    statistics->ifHCOutUcastOctets = win_tap_counter(WIN_TAP_OUT_UCAST_OCTETS);
    statistics->ifHCOutMulticastOctets = win_tap_counter(WIN_TAP_OUT_MCAST_OCTETS);
    statistics->ifHCOutBroadcastOctets = win_tap_counter(WIN_TAP_OUT_BCAST_OCTETS);
    statistics->ifOutErrors = win_tap_counter(WIN_TAP_OUT_ERRORS);
    statistics->ifOutDiscards = win_tap_counter(WIN_TAP_OUT_DISCARDS);
}

// Answers one query. NDIS gives the adapter one OID request at a time.
static NDIS_STATUS win_tap_query(struct _QUERY *query)
{
    WinTapAnswer answer = {.word = 0u};
    switch (query->Oid)
    {
    case OID_GEN_SUPPORTED_LIST:
        return win_tap_answer(query, s_win_tap_oids, EMBED_SIZEOF(s_win_tap_oids));
    case OID_GEN_HARDWARE_STATUS:
        answer.hardware = NdisHardwareStatusReady;
        return win_tap_answer(query, &answer.hardware, EMBED_SIZEOF(answer.hardware));
    case OID_GEN_MEDIA_SUPPORTED:
    case OID_GEN_MEDIA_IN_USE:
        answer.medium = NdisMedium802_3;
        return win_tap_answer(query, &answer.medium, EMBED_SIZEOF(answer.medium));
    case OID_GEN_PHYSICAL_MEDIUM:
        answer.physical = NdisPhysicalMedium802_3;
        return win_tap_answer(query, &answer.physical, EMBED_SIZEOF(answer.physical));
    case OID_GEN_MAXIMUM_LOOKAHEAD:
    case OID_GEN_MAXIMUM_FRAME_SIZE:
        answer.word = PROTOCORE_WIN_TAP_MTU;
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_GEN_CURRENT_LOOKAHEAD:
        answer.word = s_win_tap.lookahead;
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_GEN_MAXIMUM_TOTAL_SIZE:
    case OID_GEN_TRANSMIT_BLOCK_SIZE:
    case OID_GEN_RECEIVE_BLOCK_SIZE:
    case OID_GEN_RECEIVE_BUFFER_SPACE:
        answer.word = PROTOCORE_WIN_TAP_FRAME_MAX;
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_GEN_TRANSMIT_BUFFER_SPACE:
        answer.word = WIN_TAP_QUEUE_FRAMES * PROTOCORE_WIN_TAP_FRAME_MAX;
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_GEN_VENDOR_ID:
        // A vendor with no IEEE organizationally unique identifier gives 0xFFFFFF in the low three octets.
        answer.word = 0x00FFFFFFu;
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_GEN_VENDOR_DESCRIPTION:
        return win_tap_answer(query, s_win_tap_vendor, EMBED_SIZEOF(s_win_tap_vendor));
    case OID_GEN_VENDOR_DRIVER_VERSION:
        answer.word = 0x00010000u;
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_GEN_DRIVER_VERSION:
        answer.half = (USHORT)((NDIS_MINIPORT_MAJOR_VERSION << 8) | NDIS_MINIPORT_MINOR_VERSION);
        return win_tap_answer(query, &answer.half, EMBED_SIZEOF(answer.half));
    case OID_GEN_MAC_OPTIONS:
        answer.word =
            NDIS_MAC_OPTION_COPY_LOOKAHEAD_DATA | NDIS_MAC_OPTION_TRANSFERS_NOT_PEND | NDIS_MAC_OPTION_NO_LOOPBACK;
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_GEN_LINK_SPEED:
        // The unit of this OID is 100 bits per second.
        answer.word = (ULONG)(WIN_TAP_LINK_SPEED / 100u);
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_GEN_MEDIA_CONNECT_STATUS:
        answer.media =
            win_tap_word(&s_win_tap.hold) == WIN_TAP_HELD ? NdisMediaStateConnected : NdisMediaStateDisconnected;
        return win_tap_answer(query, &answer.media, EMBED_SIZEOF(answer.media));
    case OID_GEN_CURRENT_PACKET_FILTER:
        answer.word = win_tap_filter_live()->packet_filter;
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_GEN_MAXIMUM_SEND_PACKETS:
        answer.word = WIN_TAP_QUEUE_FRAMES;
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_GEN_XMIT_OK:
        return win_tap_answer_counter(query, &answer, win_tap_frames_total(WIN_TAP_OUT_UCAST_PKTS));
    case OID_GEN_RCV_OK:
        return win_tap_answer_counter(query, &answer, win_tap_frames_total(WIN_TAP_IN_UCAST_PKTS));
    case OID_GEN_XMIT_ERROR:
        return win_tap_answer_counter(query, &answer, win_tap_counter(WIN_TAP_OUT_ERRORS));
    case OID_GEN_RCV_ERROR:
        return win_tap_answer_counter(query, &answer, win_tap_counter(WIN_TAP_IN_ERRORS));
    case OID_GEN_RCV_NO_BUFFER:
        return win_tap_answer_counter(query, &answer, win_tap_counter(WIN_TAP_IN_DISCARDS));
    case OID_GEN_STATISTICS:
        win_tap_statistics_fill(&answer.statistics);
        return win_tap_answer(query, &answer.statistics, NDIS_SIZEOF_STATISTICS_INFO_REVISION_1);
    case OID_GEN_INTERRUPT_MODERATION:
        answer.moderation.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
        answer.moderation.Header.Revision = NDIS_INTERRUPT_MODERATION_PARAMETERS_REVISION_1;
        answer.moderation.Header.Size = NDIS_SIZEOF_INTERRUPT_MODERATION_PARAMETERS_REVISION_1;
        answer.moderation.InterruptModeration = NdisInterruptModerationNotSupported;
        return win_tap_answer(query, &answer.moderation, NDIS_SIZEOF_INTERRUPT_MODERATION_PARAMETERS_REVISION_1);
    case OID_802_3_PERMANENT_ADDRESS:
    case OID_802_3_CURRENT_ADDRESS:
        return win_tap_answer(query, s_win_tap_mac, PROTOCORE_WIN_TAP_MAC_LEN);
    case OID_802_3_MULTICAST_LIST:
        return win_tap_answer(query, win_tap_filter_live()->multicast,
                              win_tap_filter_live()->multicast_count * PROTOCORE_WIN_TAP_MAC_LEN);
    case OID_802_3_MAXIMUM_LIST_SIZE:
        answer.word = WIN_TAP_MULTICAST_MAX;
        return win_tap_answer(query, &answer.word, EMBED_SIZEOF(answer.word));
    case OID_PNP_QUERY_POWER:
        return win_tap_answer(query, EMBED_NULL, 0u);
    default:
        return NDIS_STATUS_NOT_SUPPORTED;
    }
}

// Takes a new multicast list. Each entry must be a group address (IEEE 802.3 clause 3.2.3).
static NDIS_STATUS win_tap_set_multicast(struct _SET *set)
{
    const ULONG len = set->InformationBufferLength;
    if (len % PROTOCORE_WIN_TAP_MAC_LEN != 0u)
    {
        return NDIS_STATUS_INVALID_LENGTH;
    }
    if (len > EMBED_SIZEOF(s_win_tap_filters[0].multicast))
    {
        return NDIS_STATUS_MULTICAST_FULL;
    }
    const UCHAR *const list = (const UCHAR *)set->InformationBuffer;
    for (ULONG offset = 0u; offset < len; offset += PROTOCORE_WIN_TAP_MAC_LEN)
    {
        if ((list[offset] & 0x01u) == 0u)
        {
            return NDIS_STATUS_INVALID_DATA;
        }
    }
    WinTapFilter *const spare = win_tap_filter_spare();
    if (len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spare->multicast, .src = list, .bytes = len);
    }
    spare->multicast_count = len / PROTOCORE_WIN_TAP_MAC_LEN;
    win_tap_filter_publish();
    set->BytesRead = len;
    return NDIS_STATUS_SUCCESS;
}

// Takes one ULONG from a set request into value. A shorter buffer is a refusal.
static NDIS_STATUS win_tap_set_word(struct _SET *set, ULONG *value)
{
    if (set->InformationBufferLength < EMBED_SIZEOF(ULONG))
    {
        set->BytesNeeded = EMBED_SIZEOF(ULONG);
        return NDIS_STATUS_INVALID_LENGTH;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = value, .src = set->InformationBuffer, .bytes = EMBED_SIZEOF(ULONG));
    set->BytesRead = EMBED_SIZEOF(ULONG);
    return NDIS_STATUS_SUCCESS;
}

// TRUE when a negotiated field asks for auto-negotiation, or asks for the value of the fixed link.
static BOOLEAN win_tap_link_field_holds(ULONG flags, ULONG auto_flag, BOOLEAN fixed_value)
{
    return (BOOLEAN)((flags & auto_flag) != 0u || fixed_value);
}

// Takes a set of the link parameters. The virtual link has one state: full duplex at WIN_TAP_LINK_SPEED, with no pause
// frames. A request for that state, or for auto-negotiation, succeeds and changes nothing. Thus no link state
// indication follows it. Each other request is a refusal.
static NDIS_STATUS win_tap_set_link(struct _SET *set)
{
    if (set->InformationBufferLength < NDIS_SIZEOF_LINK_PARAMETERS_REVISION_1)
    {
        set->BytesNeeded = NDIS_SIZEOF_LINK_PARAMETERS_REVISION_1;
        return NDIS_STATUS_INVALID_LENGTH;
    }
    const NDIS_LINK_PARAMETERS *const link = (const NDIS_LINK_PARAMETERS *)set->InformationBuffer;
    if (link->Header.Type != NDIS_OBJECT_TYPE_DEFAULT || link->Header.Revision < NDIS_LINK_PARAMETERS_REVISION_1 ||
        link->Header.Size < NDIS_SIZEOF_LINK_PARAMETERS_REVISION_1)
    {
        return NDIS_STATUS_INVALID_PARAMETER;
    }
    const ULONG flags = link->AutoNegotiationFlags;
    const BOOLEAN holds =
        (BOOLEAN)(win_tap_link_field_holds(flags, NDIS_LINK_STATE_DUPLEX_AUTO_NEGOTIATED,
                                           (BOOLEAN)(link->MediaDuplexState == MediaDuplexStateFull)) &&
                  win_tap_link_field_holds(flags, NDIS_LINK_STATE_XMIT_LINK_SPEED_AUTO_NEGOTIATED,
                                           (BOOLEAN)(link->XmitLinkSpeed == WIN_TAP_LINK_SPEED)) &&
                  win_tap_link_field_holds(flags, NDIS_LINK_STATE_RCV_LINK_SPEED_AUTO_NEGOTIATED,
                                           (BOOLEAN)(link->RcvLinkSpeed == WIN_TAP_LINK_SPEED)) &&
                  win_tap_link_field_holds(flags, NDIS_LINK_STATE_PAUSE_FUNCTIONS_AUTO_NEGOTIATED,
                                           (BOOLEAN)(link->PauseFunctions == NdisPauseFunctionsUnsupported)));
    if (!holds)
    {
        return NDIS_STATUS_INVALID_DATA;
    }
    set->BytesRead = NDIS_SIZEOF_LINK_PARAMETERS_REVISION_1;
    return NDIS_STATUS_SUCCESS;
}

// Answers one set request. NDIS gives the adapter one OID request at a time.
static NDIS_STATUS win_tap_set(struct _SET *set)
{
    ULONG value = 0u;
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;
    switch (set->Oid)
    {
    case OID_GEN_CURRENT_PACKET_FILTER:
        status = win_tap_set_word(set, &value);
        if (status == NDIS_STATUS_SUCCESS && (value & ~(ULONG)WIN_TAP_FILTERS) != 0u)
        {
            set->BytesRead = 0u;
            return NDIS_STATUS_NOT_SUPPORTED;
        }
        if (status == NDIS_STATUS_SUCCESS)
        {
            win_tap_filter_spare()->packet_filter = value;
            win_tap_filter_publish();
        }
        return status;
    case OID_GEN_CURRENT_LOOKAHEAD:
        status = win_tap_set_word(set, &value);
        if (status == NDIS_STATUS_SUCCESS && value > PROTOCORE_WIN_TAP_MTU)
        {
            set->BytesRead = 0u;
            return NDIS_STATUS_INVALID_DATA;
        }
        if (status == NDIS_STATUS_SUCCESS)
        {
            s_win_tap.lookahead = value;
        }
        return status;
    case OID_802_3_MULTICAST_LIST:
        return win_tap_set_multicast(set);
    case OID_GEN_LINK_PARAMETERS:
        return win_tap_set_link(set);
    case OID_PNP_SET_POWER:
        // The adapter has no hardware. Thus each device power state is the same to it.
        set->BytesRead = set->InformationBufferLength;
        return NDIS_STATUS_SUCCESS;
    case OID_GEN_INTERRUPT_MODERATION:
        return NDIS_STATUS_INVALID_DATA;
    default:
        return NDIS_STATUS_NOT_SUPPORTED;
    }
}

static NDIS_STATUS win_tap_oid_request(NDIS_HANDLE context, PNDIS_OID_REQUEST request)
{
    UNREFERENCED_PARAMETER(context);
    switch (request->RequestType)
    {
    case NdisRequestQueryInformation:
    case NdisRequestQueryStatistics:
        return win_tap_query(&request->DATA.QUERY_INFORMATION);
    case NdisRequestSetInformation:
        return win_tap_set(&request->DATA.SET_INFORMATION);
    default:
        return NDIS_STATUS_NOT_SUPPORTED;
    }
}

// Each request completes before win_tap_oid_request returns. Thus no request waits for a cancel.
static VOID win_tap_cancel_oid(NDIS_HANDLE context, PVOID request_id)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(request_id);
}

// ---------------------------------------------------------------------------
// The control device
// ---------------------------------------------------------------------------

// Completes one request of the control device.
static NTSTATUS win_tap_complete(PIRP irp, NTSTATUS status, ULONG_PTR bytes)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = bytes;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS win_tap_unsupported(PDEVICE_OBJECT device, PIRP irp)
{
    UNREFERENCED_PARAMETER(device);
    return win_tap_complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0u);
}

// One handle at a time holds the control device. The first handle brings the link up.
static NTSTATUS win_tap_create(PDEVICE_OBJECT device, PIRP irp)
{
    UNREFERENCED_PARAMETER(device);
    embed_atomic_word_value free_hold = WIN_TAP_FREE;
    if (!EMBED_CALL(embed_atomic_word_table.swap_if, EmbedAtomicWordSwapIfCfg, .word = &s_win_tap.hold,
                    .expected = &free_hold, .value = WIN_TAP_HELD))
    {
        return win_tap_complete(irp, STATUS_DEVICE_BUSY, 0u);
    }
    const WinTapPass pass = win_tap_pass_enter(irp);
    win_tap_link_indicate(MediaConnectStateConnected);
    win_tap_pass_leave(&pass);
    return win_tap_complete(irp, STATUS_SUCCESS, 0u);
}

// The holder closed its last handle. The hold goes to WIN_TAP_CLOSING, and each send from then on drops its frame. The
// drain ends each send that saw the old hold, and so each ticket that a send took holds its push. The cleanup then
// drops each frame that waits, and the link goes down. The device is free after that.
static NTSTATUS win_tap_cleanup(PDEVICE_OBJECT device, PIRP irp)
{
    UNREFERENCED_PARAMETER(device);
    win_tap_word_set(&s_win_tap.hold, WIN_TAP_CLOSING);
    win_tap_drain();
    ULONG given = 0u;
    while (win_tap_queue_take(EMBED_NULL, 0u, &given) != WIN_TAP_TAKE_NONE)
    {
    }
    const WinTapPass pass = win_tap_pass_enter(irp);
    win_tap_link_indicate(MediaConnectStateDisconnected);
    win_tap_pass_leave(&pass);
    win_tap_word_set(&s_win_tap.hold, WIN_TAP_FREE);
    return win_tap_complete(irp, STATUS_SUCCESS, 0u);
}

static NTSTATUS win_tap_close(PDEVICE_OBJECT device, PIRP irp)
{
    UNREFERENCED_PARAMETER(device);
    return win_tap_complete(irp, STATUS_SUCCESS, 0u);
}

// Gives the oldest frame that waits, or 0 octets at once when no frame waits. A buffer shorter than the frame gets
// the start of the frame and STATUS_BUFFER_OVERFLOW, and the frame drops.
static NTSTATUS win_tap_read(PDEVICE_OBJECT device, PIRP irp)
{
    UNREFERENCED_PARAMETER(device);
    const ULONG capacity = IoGetCurrentIrpStackLocation(irp)->Parameters.Read.Length;
    embed_u8 *const out = (embed_u8 *)irp->AssociatedIrp.SystemBuffer;
    if (capacity == 0u || out == EMBED_NULL)
    {
        return win_tap_complete(irp, STATUS_SUCCESS, 0u);
    }
    ULONG given = 0u;
    const WinTapTake take = win_tap_queue_take(out, capacity, &given);
    return win_tap_complete(irp, take == WIN_TAP_TAKE_CUT ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS, given);
}

// Lays the list and the buffer of @p lane over @p len octets of @p frame. A frame of 60 octets or more goes up from the
// buffer of the write, under the frame MDL. A shorter one goes into pad with octets of zero to 60 (RFC 894). Each
// indication lays the list again. A driver above can write the fields of a list while it holds it, and so no field
// carries over.
static void win_tap_lane_lay(WinTapLane *lane, NDIS_HANDLE adapter, const embed_u8 *frame, ULONG len)
{
    PMDL mdl = &lane->pad_mdl.header;
    ULONG bytes = PROTOCORE_WIN_TAP_FRAME_MIN;
    if (len < PROTOCORE_WIN_TAP_FRAME_MIN)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = lane->pad, .src = frame, .bytes = len);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = lane->pad + len, .bytes = PROTOCORE_WIN_TAP_FRAME_MIN - len,
                   .val = 0u);
    }
    else
    {
        // Explicit cast drops the const of the frame. NDIS and the drivers above read a received frame, and write
        // nothing to it.
        MmInitializeMdl(&lane->frame_mdl.header, (PVOID)frame, len);
        MmBuildMdlForNonPagedPool(&lane->frame_mdl.header);
        mdl = &lane->frame_mdl.header;
        bytes = len;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &lane->buffer, .bytes = EMBED_SIZEOF(lane->buffer), .val = 0u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &lane->list, .bytes = EMBED_SIZEOF(lane->list), .val = 0u);
    NET_BUFFER_FIRST_MDL(&lane->buffer) = mdl;
    NET_BUFFER_CURRENT_MDL(&lane->buffer) = mdl;
    NET_BUFFER_DATA_LENGTH(&lane->buffer) = bytes;
    NET_BUFFER_LIST_FIRST_NB(&lane->list) = &lane->buffer;
    lane->list.SourceHandle = adapter;
}

// Indicates one frame to Windows. The frame drops when the filter refuses it, or when NDIS paused the adapter. A
// receiver that does not take a frame drops it too. A frame outside the bounds of Ethernet is a refusal.
static NTSTATUS win_tap_write(PDEVICE_OBJECT device, PIRP irp)
{
    UNREFERENCED_PARAMETER(device);
    const ULONG len = IoGetCurrentIrpStackLocation(irp)->Parameters.Write.Length;
    const embed_u8 *const frame = (const embed_u8 *)irp->AssociatedIrp.SystemBuffer;
    if (len < PROTOCORE_WIN_TAP_HEADER || len > PROTOCORE_WIN_TAP_FRAME_MAX || frame == EMBED_NULL)
    {
        return win_tap_complete(irp, STATUS_INVALID_PARAMETER, 0u);
    }
    const WinTapPass pass = win_tap_pass_enter(irp);
    const NDIS_HANDLE adapter = win_tap_adapter();
    const BOOLEAN live = (BOOLEAN)(adapter != EMBED_NULL && win_tap_word(&s_win_tap.run) == WIN_TAP_RUNNING);
    if (live && win_tap_filter_accepts(win_tap_filter_live(), frame))
    {
        WinTapLane *const lane = &s_win_tap_lanes[pass.place];
        win_tap_lane_lay(lane, adapter, frame, len);
        win_tap_count_frame(frame, NET_BUFFER_DATA_LENGTH(&lane->buffer), WIN_TAP_IN_UCAST_PKTS,
                            WIN_TAP_IN_UCAST_OCTETS, WIN_TAP_IN_OCTETS);
        // The list comes back to the driver before the call returns. Thus the lane is free when the pass ends.
        NdisMIndicateReceiveNetBufferLists(adapter, &lane->list, NDIS_DEFAULT_PORT_NUMBER, 1u,
                                           NDIS_RECEIVE_FLAGS_RESOURCES | NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL);
    }
    else if (live)
    {
        win_tap_count(WIN_TAP_IN_DISCARDS, 1u);
    }
    win_tap_pass_leave(&pass);
    return win_tap_complete(irp, STATUS_SUCCESS, len);
}

// ---------------------------------------------------------------------------
// The adapter
// ---------------------------------------------------------------------------

// Lays the pad MDL of each lane. The data section of a driver stays in nonpaged memory, and so the MDL can describe it.
// Initialize calls this before NDIS can call the adapter.
static void win_tap_lanes_lay(void)
{
    for (embed_word place = 0u; place < EMBED_TURNSTILE_LANES; place++)
    {
        WinTapLane *const lane = &s_win_tap_lanes[place];
        MmInitializeMdl(&lane->pad_mdl.header, lane->pad, EMBED_SIZEOF(lane->pad));
        MmBuildMdlForNonPagedPool(&lane->pad_mdl.header);
    }
}

// Creates the control device. Its requests carry buffered copies. Thus each dispatch routine reads a kernel buffer.
static NDIS_STATUS win_tap_device_register(void)
{
    NDIS_DEVICE_OBJECT_ATTRIBUTES attributes = {
        .Header = {.Type = NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES,
                   .Revision = NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1,
                   .Size = NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1},
        .DeviceName = &s_win_tap_device_name,
        .SymbolicName = &s_win_tap_link_name,
        .MajorFunctions = s_win_tap_dispatch,
        .ExtensionSize = 0u,
        .DefaultSDDLString = &s_win_tap_sddl,
        .DeviceClassGuid = &s_win_tap_class,
    };
    PDEVICE_OBJECT object = EMBED_NULL;
    const NDIS_STATUS status = NdisRegisterDeviceEx(s_win_tap_driver, &attributes, &object, &s_win_tap.device);
    if (status != NDIS_STATUS_SUCCESS)
    {
        s_win_tap.device = EMBED_NULL;
        return status;
    }
    object->Flags |= DO_BUFFERED_IO;
    return NDIS_STATUS_SUCCESS;
}

// Tells NDIS the registration attributes and the general attributes of the adapter.
static NDIS_STATUS win_tap_attributes_set(NDIS_HANDLE adapter)
{
    NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES registration = {
        .Header = {.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES,
                   .Revision = NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_2,
                   .Size = NDIS_SIZEOF_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_2},
        .MiniportAdapterContext = &s_win_tap,
        .AttributeFlags = NDIS_MINIPORT_ATTRIBUTES_NO_HALT_ON_SUSPEND | NDIS_MINIPORT_ATTRIBUTES_SURPRISE_REMOVE_OK,
        .CheckForHangTimeInSeconds = 0u,
        .InterfaceType = NdisInterfaceInternal,
    };
    NDIS_STATUS status = NdisMSetMiniportAttributes(adapter, (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&registration);
    if (status != NDIS_STATUS_SUCCESS)
    {
        return status;
    }
    // The adapter has no hardware, and thus no wake event.
    NDIS_PM_CAPABILITIES power = {
        .Header = {.Type = NDIS_OBJECT_TYPE_DEFAULT,
                   .Revision = NDIS_PM_CAPABILITIES_REVISION_2,
                   .Size = NDIS_SIZEOF_NDIS_PM_CAPABILITIES_REVISION_2},
        .MinMagicPacketWakeUp = NdisDeviceStateUnspecified,
        .MinPatternWakeUp = NdisDeviceStateUnspecified,
        .MinLinkChangeWakeUp = NdisDeviceStateUnspecified,
    };
    const BOOLEAN held = (BOOLEAN)(win_tap_word(&s_win_tap.hold) == WIN_TAP_HELD);
    const ULONG64 speed = held ? WIN_TAP_LINK_SPEED : NDIS_LINK_SPEED_UNKNOWN;
    NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES general = {
        .Header = {.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES,
                   .Revision = NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2,
                   .Size = NDIS_SIZEOF_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2},
        .Flags = 0u,
        .MediaType = NdisMedium802_3,
        .PhysicalMediumType = NdisPhysicalMedium802_3,
        .MtuSize = PROTOCORE_WIN_TAP_MTU,
        .MaxXmitLinkSpeed = WIN_TAP_LINK_SPEED,
        .XmitLinkSpeed = speed,
        .MaxRcvLinkSpeed = WIN_TAP_LINK_SPEED,
        .RcvLinkSpeed = speed,
        .MediaConnectState = held ? MediaConnectStateConnected : MediaConnectStateDisconnected,
        .MediaDuplexState = MediaDuplexStateFull,
        .LookaheadSize = PROTOCORE_WIN_TAP_MTU,
        .PowerManagementCapabilities = EMBED_NULL,
        .MacOptions =
            NDIS_MAC_OPTION_COPY_LOOKAHEAD_DATA | NDIS_MAC_OPTION_TRANSFERS_NOT_PEND | NDIS_MAC_OPTION_NO_LOOPBACK,
        .SupportedPacketFilters = WIN_TAP_FILTERS,
        .MaxMulticastListSize = WIN_TAP_MULTICAST_MAX,
        .MacAddressLength = PROTOCORE_WIN_TAP_MAC_LEN,
        .RecvScaleCapabilities = EMBED_NULL,
        .AccessType = NET_IF_ACCESS_BROADCAST,
        .DirectionType = NET_IF_DIRECTION_SENDRECEIVE,
        .ConnectionType = NET_IF_CONNECTION_DEDICATED,
        .IfType = IF_TYPE_ETHERNET_CSMACD,
        .IfConnectorPresent = FALSE,
        .SupportedStatistics = WIN_TAP_STATISTICS_SUPPORTED,
        .SupportedPauseFunctions = NdisPauseFunctionsUnsupported,
        .DataBackFillSize = 0u,
        .ContextBackFillSize = 0u,
        // Explicit cast drops the const of the table. NDIS copies the list and writes nothing to it.
        .SupportedOidList = (PNDIS_OID)s_win_tap_oids,
        .SupportedOidListLength = EMBED_SIZEOF(s_win_tap_oids),
        .AutoNegotiationFlags = 0u,
        .PowerManagementCapabilitiesEx = &power,
    };
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = general.PermanentMacAddress, .src = s_win_tap_mac,
               .bytes = PROTOCORE_WIN_TAP_MAC_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = general.CurrentMacAddress, .src = s_win_tap_mac,
               .bytes = PROTOCORE_WIN_TAP_MAC_LEN);
    status = NdisMSetMiniportAttributes(adapter, (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&general);
    return status;
}

// The control device has one name. Thus the driver holds one adapter at a time, and refuses a second one.
//
// A pass holds a lane at DISPATCH_LEVEL, and so each processor holds one outer pass at most. A send inside an
// indication holds a second lane. Each nested send needs a free lane, and an outer pass holds its lane until that send
// ends. With fewer processors than lanes, one lane is always free of outer passes. A machine with as many processors
// as lanes or more is a refusal.
static NDIS_STATUS win_tap_initialize(NDIS_HANDLE adapter, NDIS_HANDLE driver_context,
                                      PNDIS_MINIPORT_INIT_PARAMETERS parameters)
{
    UNREFERENCED_PARAMETER(driver_context);
    UNREFERENCED_PARAMETER(parameters);
    if (win_tap_adapter() != EMBED_NULL)
    {
        return NDIS_STATUS_FAILURE;
    }
    if (KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS) >= EMBED_TURNSTILE_LANES)
    {
        return NDIS_STATUS_RESOURCES;
    }
    NDIS_STATUS status = win_tap_attributes_set(adapter);
    if (status != NDIS_STATUS_SUCCESS)
    {
        return status;
    }
    // The lanes, the queue, the filter and the counters are fresh before NDIS can call the adapter. NDIS starts the
    // adapter paused, and calls Restart next.
    win_tap_lanes_lay();
    win_tap_queue_reset();
    win_tap_word_set(&s_win_tap.run, WIN_TAP_PAUSED);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s_win_tap_filters, .bytes = EMBED_SIZEOF(s_win_tap_filters), .val = 0u);
    win_tap_word_set(&s_win_tap.filter_live, 0u);
    s_win_tap.lookahead = PROTOCORE_WIN_TAP_MTU;
    for (embed_word counter = 0u; counter < WIN_TAP_COUNTERS; counter++)
    {
        EMBED_CALL(embed_atomic_u64_table.store, EmbedAtomicU64StoreCfg, .word = &s_win_tap.counters[counter],
                   .value = 0u);
    }
    win_tap_adapter_set(adapter);
    status = win_tap_device_register();
    if (status != NDIS_STATUS_SUCCESS)
    {
        win_tap_adapter_set(EMBED_NULL);
        return status;
    }
    return NDIS_STATUS_SUCCESS;
}

// NDIS pauses the adapter before Halt. A handle can still hold the control device after the deregistration. The drain
// ends each pass that read the old handle of the adapter, and a later write then finds no adapter.
static VOID win_tap_halt(NDIS_HANDLE context, NDIS_HALT_ACTION action)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(action);
    if (s_win_tap.device != EMBED_NULL)
    {
        NdisDeregisterDeviceEx(s_win_tap.device);
        s_win_tap.device = EMBED_NULL;
    }
    win_tap_adapter_set(EMBED_NULL);
    win_tap_drain();
}

// The drain ends each send and each indication that saw the adapter run. Thus no indication follows the pause, and
// each later send completes with NDIS_STATUS_PAUSED.
static NDIS_STATUS win_tap_pause(NDIS_HANDLE context, PNDIS_MINIPORT_PAUSE_PARAMETERS parameters)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(parameters);
    win_tap_word_set(&s_win_tap.run, WIN_TAP_PAUSED);
    win_tap_drain();
    return NDIS_STATUS_SUCCESS;
}

static NDIS_STATUS win_tap_restart(NDIS_HANDLE context, PNDIS_MINIPORT_RESTART_PARAMETERS parameters)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(parameters);
    win_tap_word_set(&s_win_tap.run, WIN_TAP_RUNNING);
    return NDIS_STATUS_SUCCESS;
}

// The adapter has no hardware. Thus a Plug and Play event and a shutdown need no work.
static VOID win_tap_pnp_event(NDIS_HANDLE context, PNET_DEVICE_PNP_EVENT event)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(event);
}

static VOID win_tap_shutdown(NDIS_HANDLE context, NDIS_SHUTDOWN_ACTION action)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(action);
}

static VOID win_tap_unload(PDRIVER_OBJECT driver)
{
    UNREFERENCED_PARAMETER(driver);
    NdisMDeregisterMiniportDriver(s_win_tap_driver);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry)
{
    for (embed_word major = 0u; major <= IRP_MJ_MAXIMUM_FUNCTION; major++)
    {
        s_win_tap_dispatch[major] = win_tap_unsupported;
    }
    s_win_tap_dispatch[IRP_MJ_CREATE] = win_tap_create;
    s_win_tap_dispatch[IRP_MJ_CLEANUP] = win_tap_cleanup;
    s_win_tap_dispatch[IRP_MJ_CLOSE] = win_tap_close;
    s_win_tap_dispatch[IRP_MJ_READ] = win_tap_read;
    s_win_tap_dispatch[IRP_MJ_WRITE] = win_tap_write;

    NDIS_MINIPORT_DRIVER_CHARACTERISTICS characteristics = {
        .Header = {.Type = NDIS_OBJECT_TYPE_MINIPORT_DRIVER_CHARACTERISTICS,
                   .Revision = NDIS_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2,
                   .Size = NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2},
        .MajorNdisVersion = NDIS_MINIPORT_MAJOR_VERSION,
        .MinorNdisVersion = NDIS_MINIPORT_MINOR_VERSION,
        .MajorDriverVersion = 1u,
        .MinorDriverVersion = 0u,
        .Flags = 0u,
        .SetOptionsHandler = EMBED_NULL,
        .InitializeHandlerEx = win_tap_initialize,
        .HaltHandlerEx = win_tap_halt,
        .UnloadHandler = win_tap_unload,
        .PauseHandler = win_tap_pause,
        .RestartHandler = win_tap_restart,
        .OidRequestHandler = win_tap_oid_request,
        .SendNetBufferListsHandler = win_tap_send,
        .ReturnNetBufferListsHandler = win_tap_return,
        .CancelSendHandler = win_tap_cancel_send,
        .CheckForHangHandlerEx = EMBED_NULL,
        .ResetHandlerEx = EMBED_NULL,
        .DevicePnPEventNotifyHandler = win_tap_pnp_event,
        .ShutdownHandlerEx = win_tap_shutdown,
        .CancelOidRequestHandler = win_tap_cancel_oid,
    };
    // Explicit cast carries the status of NDIS as the status of the driver. Both are codes of the same width and sense
    return (NTSTATUS)NdisMRegisterMiniportDriver(driver, registry, EMBED_NULL, &characteristics, &s_win_tap_driver);
}

#endif // _KERNEL_MODE
