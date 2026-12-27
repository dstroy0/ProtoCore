// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hw_caps_prototypes.h
 * @brief The seams each hardware capability promises, declared only where the capability is 1.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HW_CAPS_PROTOTYPES_H
#define PROTOCORE_HW_CAPS_PROTOTYPES_H

// ---------------------------------------------------------------------------
// Device facts, power domains and stored images
// ---------------------------------------------------------------------------
//
// The core cannot name a vendor. Thus it asks here. Each seam sits under the capability that answers
// whether the part carries the thing at all: a build whose capability is 0 gets no declaration. Thus
// reaching for it is a compile error and not a link-time surprise, and the owning module keys
// its own refusing arm off the same macro.
//
// Every one is implemented once per arm - ports/<port> on silicon,
// src/ports/portable on the host - so a test drives the real module against the mock rather
// than compiling the module out. A count of bytes is an embed_word: the word of the platform holds each count of
// its memory. The other seams take int and the exact widths of <stdint.h>.

#include "embed_types.h" // embed_word: the width of a count of bytes

EMBED_BEGIN_DECLS

#if PROTOCORE_HAS_VENDOR_MAC
/** @brief The part's burned-in station address, six bytes. 0 when there was none to read. */
int protocore_platform_mac_read(embed_u8 mac[6]);
#endif
#if PROTOCORE_HAS_VENDOR_HEAP_INFO
embed_word protocore_platform_heap_free(void);      ///< bytes free in the allocator right now
embed_word protocore_platform_heap_min_free(void);  ///< its low-water mark since boot
embed_word protocore_platform_heap_size(void);      ///< its total size
embed_word protocore_platform_heap_max_alloc(void); ///< the largest single block it would hand out now
embed_word protocore_platform_stack_free(void);     ///< bytes never touched on the calling task's stack
#endif
#if PROTOCORE_HAS_VENDOR_PM
/** @brief The reset that started this boot was a brownout. Reads the cause; the caller latches it. */
int protocore_platform_reset_was_brownout(void);

/** @brief Die temperature in whole degrees C, or (-32767 - 1) where the part has no usable sensor. */
embed_i16 protocore_platform_die_temp_c(void);

/** @brief The CPU clock the part is running at, in MHz. */
embed_u16 protocore_platform_cpu_mhz(void);

/** @brief Set the CPU clock to @p mhz. 0 when the part refused it. */
int protocore_platform_set_cpu_mhz(embed_u32 mhz);
#endif
#if PROTOCORE_HAS_VENDOR_BT
/** @brief Disable the Bluetooth controller and hand its RAM back. 0 when nothing was released. */
int protocore_platform_bt_release(void);
#endif
#if PROTOCORE_HAS_VENDOR_OTA
embed_u8 protocore_platform_img_state(void); ///< the running image's state, PROTOCORE_PLATFORM_IMG_*
void protocore_platform_img_commit(void);    ///< mark it valid and cancel the pending rollback
void protocore_platform_img_rollback(void);  ///< mark it invalid and reboot into the previous one
int protocore_platform_ota_begin(void);      ///< open the next image partition for a write, 0 when it refused
/** @brief Append @p len bytes of the new image. 0 when the write failed. */
int protocore_platform_ota_write(const embed_u8 *data, embed_word len);
int protocore_platform_ota_end(void);    ///< close the image and boot it next, 0 when it is not valid
void protocore_platform_ota_abort(void); ///< drop the image that is open

/** @brief Longest partition label a walk carries, terminator included. */
#define PROTOCORE_PLATFORM_PARTITION_LABEL_MAX 17

/** @brief One entry of the flash partition table, in the library's own shape and not a vendor's. */
typedef struct
{
    char label[PROTOCORE_PLATFORM_PARTITION_LABEL_MAX]; ///< the name the table gives it
    embed_u32 address;                                  ///< offset in flash
    embed_u32 size;                                     ///< bytes it spans
    embed_u8 type;                                      ///< the table's type code
    embed_u8 subtype;                                   ///< the table's subtype code
    embed_u8 running;                                   ///< this is the image currently executing
} protocore_platform_partition;

/**
 * @brief Walk the partition table into @p out, at most @p max entries.
 *
 * The walk is the vendor's - only the SDK knows how the table is stored - so it lives beside the
 * vendor's other seams and not in src/, which never includes a vendor header.
 *
 * @return entries written. 0 where the part has no partition table to walk.
 */
embed_u8 protocore_platform_partition_walk(protocore_platform_partition *out, embed_u8 max);
#endif
#if PROTOCORE_HAS_VENDOR_COREDUMP
/** @brief Backtrace frames a crash summary carries. */
#ifndef PROTOCORE_PLATFORM_CRASH_FRAMES
#define PROTOCORE_PLATFORM_CRASH_FRAMES 32
#endif
/** @brief Longest faulting-task name a summary carries, terminator included. */
#define PROTOCORE_PLATFORM_CRASH_TASK_MAX 32

/**
 * @brief One crash, in the library's own shape and not a vendor's.
 *
 * @ref frame_count is 0 where the part stores a stack dump and not a walkable backtrace: those
 * need debug information that lives off the device. Thus the frames are absent, not invented.
 */
typedef struct
{
    embed_u32 pc;                                        ///< the faulting program counter
    embed_u32 fault_addr;                                ///< the address the fault names
    embed_u8 has_fault_addr;                             ///< that address is meaningful
    char task[PROTOCORE_PLATFORM_CRASH_TASK_MAX];        ///< the faulting task's name
    embed_u32 frame_pc[PROTOCORE_PLATFORM_CRASH_FRAMES]; ///< return addresses, as the part stored them
    embed_u8 frame_count;                                ///< frames present in @ref frame_pc
} protocore_crash_summary;

/** @brief Bytes of stored crash image, once it verifies. 0 when there is none or it is corrupt. */
embed_u32 protocore_platform_crashdump_size(void);
/** @brief Read @p len bytes at @p offset within the crash image. 0 on a short or failed read. */
int protocore_platform_crashdump_read(embed_u32 offset, embed_u8 *buf, embed_u32 len);
/** @brief Discard the stored crash image. */
int protocore_platform_crashdump_erase(void);
/** @brief The crash summary, where the stored image carries one. */
int protocore_platform_crashdump_summary(protocore_crash_summary *out);
#endif
#if PROTOCORE_HAS_VENDOR_CAN
/** @brief One received CAN frame, in the library's own shape and not a vendor's. */
typedef struct
{
    embed_u32 id;     ///< the identifier: 11-bit, or 29-bit when @ref ext is set
    embed_u8 ext;     ///< the identifier is the 29-bit extended form
    embed_u8 rtr;     ///< remote transmission request. Thus the frame carries no data
    embed_u8 len;     ///< data bytes present, 0 to 8
    embed_u8 data[8]; ///< the payload
} protocore_can_frame;

/** @brief Open the controller on @p tx_pin / @p rx_pin at @p bitrate, listening to every id. */
int protocore_platform_can_open(int tx_pin, int rx_pin, embed_u32 bitrate);
/** @brief Take one frame from the driver queue without blocking. 0 when the queue is empty. */
int protocore_platform_can_recv(protocore_can_frame *out);
/** @brief Stop the controller and release it. */
void protocore_platform_can_close(void);
#endif
#if PROTOCORE_HAS_VENDOR_XMSS_SIGN
// The hardware cryptographic module of NIST SP 800-208 sec 8.1. It holds each XMSS or XMSS^MT private key and its
// index, and gives each key a number. It moves the index forward before it gives out a signature.

/**
 * @brief The public key of key number @p key: u32str(OID) || root || SEED.
 * @param multi set to 1 for an XMSS^MT key, and to 0 for an XMSS key
 * @return its length, or 0 when the module has no key @p key or @p cap is short
 */
embed_word protocore_platform_xmss_public_key(embed_u32 key, embed_u8 *pub, embed_word cap, embed_u8 *multi);
/**
 * @brief Sign @p msg with key number @p key, in the format of RFC 8391 sec 4.1.8 or sec 4.2.4.
 * @return the signature length, or 0 when the module has no key @p key, the key has no index left, or @p cap is short
 */
embed_word protocore_platform_xmss_sign(embed_u32 key, const embed_u8 *msg, embed_word msg_len, embed_u8 *sig,
                                        embed_word cap);
/** @brief The signatures that key @p key can still make: 0 for a key that the module does not hold. */
embed_u64 protocore_platform_xmss_remaining(embed_u32 key);
#endif
#if PROTOCORE_HAS_VENDOR_NOISE_SOURCE
/**
 * @brief @p count raw samples of the physical noise source, one octet each, before any conditioning.
 *
 * Give this function to entropy_source.begin of idemIP. That module runs the health tests of SP 800-90B sec 4.4 on
 * these samples. Thus the seam must not whiten, hash or mix them.
 * @return EMBED_FALSE when the source cannot give the samples now. The octets of @p samples are then not samples.
 */
embed_bool protocore_platform_noise_fill(embed_u8 *samples, embed_word count);
#endif

EMBED_END_DECLS

#endif // PROTOCORE_HW_CAPS_PROTOTYPES_H
