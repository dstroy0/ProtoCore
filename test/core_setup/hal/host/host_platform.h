// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_platform.h
 * @brief What a test states before it drives a module that reads a device fact.
 *
 * The seams in protocore_platform.h answer questions only silicon can answer: the burned-in address,
 * allocator figures, the reset cause, the radio power domain, the stored image's state, the crash
 * image, the CAN controller. On the host those answers come from the table in host_platform.c, and
 * these are the setters that fill it. Thus a test says what the device would have said and then runs
 * the real module against it.
 */

#ifndef PROTOCORE_HOST_PLATFORM_H
#define PROTOCORE_HOST_PLATFORM_H

#include "config/platform/platform.h"

#if !PROTOCORE_VENDOR_SILICON

/** @brief Largest crash image the host table holds. */
#ifndef PROTOCORE_HOST_CRASHDUMP_CAP
#define PROTOCORE_HOST_CRASHDUMP_CAP 512u
#endif

/** @brief Frames the host CAN queue holds before it drops, as the driver queue does. */
#ifndef PROTOCORE_HOST_CAN_DEPTH
#define PROTOCORE_HOST_CAN_DEPTH 16u
#endif

/** @brief Clear every stated fact. A test calls this in setUp; it is what a reboot would give. */
void protocore_host_platform_reset(void);

#if PROTOCORE_HAS_VENDOR_MAC
void protocore_host_set_mac(const embed_u8 mac[6]); ///< the burned-in address
#endif

#if PROTOCORE_HAS_VENDOR_HEAP_INFO
void protocore_host_set_heap(embed_word free_now, embed_word min_free, embed_word total,
                             embed_word max_alloc);   ///< allocator figures
void protocore_host_set_stack(embed_word free_bytes); ///< the calling task's untouched stack
#endif

#if PROTOCORE_HAS_VENDOR_PM
void protocore_host_set_brownout(int on);        ///< the reset cause
void protocore_host_set_die_temp_c(embed_i16 c); ///< the die temperature, (-32767 - 1) for no sensor
void protocore_host_set_cpu_mhz(embed_u16 mhz);  ///< the clock the part reports it is running at
#endif

#if PROTOCORE_HAS_VENDOR_BT
int protocore_host_bt_released(void); ///< the radio power domain was handed back
#endif

#if PROTOCORE_HAS_VENDOR_OTA
void protocore_host_set_img_state(embed_u8 state); ///< PROTOCORE_PLATFORM_IMG_*
int protocore_host_img_committed(void);            ///< the module marked the running image valid
int protocore_host_img_rolled_back(void);          ///< the module asked for a rollback
embed_u32 protocore_host_ota_bytes(void);          ///< bytes the open image write took
int protocore_host_ota_ended(void);                ///< the last image write closed and asked to boot it
void protocore_host_ota_fail_next_write(void);     ///< the next image write fails
void protocore_host_ota_refuse_next_begin(void);   ///< the next open of an image fails
void protocore_host_ota_fail_next_end(void);       ///< the next image is not valid at its end
int protocore_host_ota_open(void);                 ///< an image write is open
void protocore_host_set_partitions(const protocore_platform_partition *table, embed_u8 count); ///< the flash table
#endif

#if PROTOCORE_HAS_VENDOR_COREDUMP
void protocore_host_set_crashdump(const embed_u8 *image, embed_u32 len);               ///< the stored crash image
void protocore_host_set_crash_summary(embed_u32 pc, embed_u32 addr, const char *task); ///< its summary
void protocore_host_set_crash_frames(const embed_u32 *pc, embed_u32 count);            ///< its backtrace
#endif

#if PROTOCORE_HAS_VENDOR_CAN
void protocore_host_can_push(const protocore_can_frame *f); ///< queue one received frame
embed_u32 protocore_host_can_bitrate(void);                 ///< the rate it was opened at, 0 when closed
#endif

#endif // !PROTOCORE_VENDOR_SILICON

#endif // PROTOCORE_HOST_PLATFORM_H
