// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_platform.c
 * @brief Host backend for the device seams in protocore_platform.h. Thus every caller above them runs.
 *
 * One table in BSS per seam, and a setter beside each so a test states the device fact it wants and
 * then drives the real module against it. Nothing here talks to hardware: the point is that
 * device_id, ota_rollback, power_mgmt, exc_coredump and bus_capture execute their own logic on the
 * host instead of compiling out.
 *
 * A build reaches this arm by raising the matching PROTOCORE_HAS_VENDOR_* capability, each of which is
 * #ifndef-guarded so an env defines it on the command line. Left at its host default of 0 the
 * capability compiles the seam away and the owning module takes its refusing arm, exactly as before.
 */

#include "config/platform/platform.h"

#if !PROTOCORE_VENDOR_SILICON

#include "test/core_setup/hal/host/host_platform.h"

// Every device fact the seams above answer with, owned by one instance (internal linkage): one
// named owner, unreachable from any other translation unit.
typedef struct
{
#if PROTOCORE_HAS_VENDOR_MAC
    embed_u8 mac[6];
    int mac_ok;
#endif
#if PROTOCORE_HAS_VENDOR_HEAP_INFO
    embed_word heap_free;
    embed_word heap_min_free;
    embed_word heap_size;
    embed_word heap_max_alloc;
    embed_word stack_free;
#endif
#if PROTOCORE_HAS_VENDOR_PM
    int brownout;
    embed_i16 die_temp_c;
    embed_u16 cpu_mhz;
#endif
#if PROTOCORE_HAS_VENDOR_BT
    int bt_released;
#endif
#if PROTOCORE_HAS_VENDOR_OTA
    embed_u8 img_state;
    int img_committed;
    int img_rolled_back;
    int ota_open;                                   ///< an image write is open
    embed_u32 ota_bytes;                            ///< bytes the open write took
    int ota_ended;                                  ///< the last write closed and asked to boot the image
    int ota_fail_next_write;                        ///< a test sets it, and the next write fails
    int ota_refuse_next_begin;                      ///< a test sets it, and the next open fails
    int ota_fail_next_end;                          ///< a test sets it, and the next image is not valid
    const protocore_platform_partition *partitions; ///< the flash table of the test, or EMBED_NULL
    embed_u8 partition_count;
#endif
#if PROTOCORE_HAS_VENDOR_COREDUMP
    embed_u8 crash[PROTOCORE_HOST_CRASHDUMP_CAP];
    embed_u32 crash_len;
    embed_u32 crash_pc;
    embed_u32 crash_addr;
    char crash_task[PROTOCORE_PLATFORM_CRASH_TASK_MAX];
    embed_u32 crash_frame_pc[PROTOCORE_PLATFORM_CRASH_FRAMES];
    embed_u32 crash_frames;
    int crash_has_summary;
#endif
#if PROTOCORE_HAS_VENDOR_CAN
    protocore_can_frame can[PROTOCORE_HOST_CAN_DEPTH];
    embed_u32 can_head;
    embed_u32 can_tail;
    int can_open;
    embed_u32 can_bitrate;
#endif
    int nonempty; ///< every group above can be compiled out; C forbids an empty struct
} HostPlatformCtx;

static HostPlatformCtx s_hp;

void protocore_host_platform_reset(void)
{
    HostPlatformCtx empty = {0};
    s_hp = empty;
#if PROTOCORE_HAS_VENDOR_PM
    s_hp.die_temp_c = (-32767 - 1); // no sensor stated yet, which is what a part without one reports
#endif
#if PROTOCORE_HAS_VENDOR_OTA
    s_hp.img_state = PROTOCORE_PLATFORM_IMG_UNDEFINED;
#endif
}

// --- what a test states ----------------------------------------------------

#if PROTOCORE_HAS_VENDOR_MAC
void protocore_host_set_mac(const embed_u8 mac[6])
{
    for (int i = 0; i < 6; i++)
    {
        s_hp.mac[i] = mac[i];
    }
    s_hp.mac_ok = 1;
}
#endif

#if PROTOCORE_HAS_VENDOR_HEAP_INFO
void protocore_host_set_heap(embed_word free_now, embed_word min_free, embed_word total, embed_word max_alloc)
{
    s_hp.heap_free = free_now;
    s_hp.heap_min_free = min_free;
    s_hp.heap_size = total;
    s_hp.heap_max_alloc = max_alloc;
}

void protocore_host_set_stack(embed_word free_bytes)
{
    s_hp.stack_free = free_bytes;
}
#endif

#if PROTOCORE_HAS_VENDOR_PM
void protocore_host_set_brownout(int on)
{
    s_hp.brownout = on;
}

void protocore_host_set_die_temp_c(embed_i16 c)
{
    s_hp.die_temp_c = c;
}

void protocore_host_set_cpu_mhz(embed_u16 mhz)
{
    s_hp.cpu_mhz = mhz;
}
#endif

#if PROTOCORE_HAS_VENDOR_OTA
void protocore_host_set_img_state(embed_u8 state)
{
    s_hp.img_state = state;
}

int protocore_host_img_committed(void)
{
    return s_hp.img_committed;
}

int protocore_host_img_rolled_back(void)
{
    return s_hp.img_rolled_back;
}

embed_u32 protocore_host_ota_bytes(void)
{
    return s_hp.ota_bytes;
}

int protocore_host_ota_ended(void)
{
    return s_hp.ota_ended;
}

void protocore_host_set_partitions(const protocore_platform_partition *table, embed_u8 count)
{
    s_hp.partitions = table;
    s_hp.partition_count = count;
}

void protocore_host_ota_refuse_next_begin(void)
{
    s_hp.ota_refuse_next_begin = 1;
}

void protocore_host_ota_fail_next_end(void)
{
    s_hp.ota_fail_next_end = 1;
}

int protocore_host_ota_open(void)
{
    return s_hp.ota_open;
}

void protocore_host_ota_fail_next_write(void)
{
    s_hp.ota_fail_next_write = 1;
}
#endif

#if PROTOCORE_HAS_VENDOR_BT
int protocore_host_bt_released(void)
{
    return s_hp.bt_released;
}
#endif

#if PROTOCORE_HAS_VENDOR_COREDUMP
void protocore_host_set_crashdump(const embed_u8 *image, embed_u32 len)
{
    s_hp.crash_len = len > PROTOCORE_HOST_CRASHDUMP_CAP ? PROTOCORE_HOST_CRASHDUMP_CAP : len;
    for (embed_u32 i = 0; i < s_hp.crash_len; i++)
    {
        s_hp.crash[i] = image[i];
    }
}

void protocore_host_set_crash_summary(embed_u32 pc, embed_u32 addr, const char *task)
{
    s_hp.crash_pc = pc;
    s_hp.crash_addr = addr;
    embed_u32 i = 0;
    while (task && task[i] != '\0' && i + 1 < PROTOCORE_PLATFORM_CRASH_TASK_MAX)
    {
        s_hp.crash_task[i] = task[i];
        i++;
    }
    s_hp.crash_task[i] = '\0';
    s_hp.crash_has_summary = 1;
}

void protocore_host_set_crash_frames(const embed_u32 *pc, embed_u32 count)
{
    s_hp.crash_frames = count > PROTOCORE_PLATFORM_CRASH_FRAMES ? PROTOCORE_PLATFORM_CRASH_FRAMES : count;
    for (embed_u32 i = 0; i < s_hp.crash_frames; i++)
    {
        s_hp.crash_frame_pc[i] = pc[i];
    }
}
#endif

#if PROTOCORE_HAS_VENDOR_CAN
void protocore_host_can_push(const protocore_can_frame *f)
{
    embed_u32 next = (s_hp.can_head + 1u) % PROTOCORE_HOST_CAN_DEPTH;
    if (next == s_hp.can_tail)
    {
        return; // full: a dropped frame is what the driver queue does too
    }
    s_hp.can[s_hp.can_head] = *f;
    s_hp.can_head = next;
}

embed_u32 protocore_host_can_bitrate(void)
{
    return s_hp.can_bitrate;
}
#endif

// --- the seams -------------------------------------------------------------

#if PROTOCORE_HAS_VENDOR_MAC
int protocore_platform_mac_read(embed_u8 mac[6])
{
    if (!s_hp.mac_ok)
    {
        return 0;
    }
    for (int i = 0; i < 6; i++)
    {
        mac[i] = s_hp.mac[i];
    }
    return 1;
}
#endif

#if PROTOCORE_HAS_VENDOR_HEAP_INFO
embed_word protocore_platform_heap_free(void)
{
    return s_hp.heap_free;
}

embed_word protocore_platform_heap_min_free(void)
{
    return s_hp.heap_min_free;
}

embed_word protocore_platform_heap_size(void)
{
    return s_hp.heap_size;
}

embed_word protocore_platform_heap_max_alloc(void)
{
    return s_hp.heap_max_alloc;
}

embed_word protocore_platform_stack_free(void)
{
    return s_hp.stack_free;
}
#endif

#if PROTOCORE_HAS_VENDOR_PM
int protocore_platform_reset_was_brownout(void)
{
    return s_hp.brownout;
}

embed_i16 protocore_platform_die_temp_c(void)
{
    return s_hp.die_temp_c;
}

embed_u16 protocore_platform_cpu_mhz(void)
{
    return s_hp.cpu_mhz;
}

int protocore_platform_set_cpu_mhz(embed_u32 mhz)
{
    s_hp.cpu_mhz = (embed_u16)mhz;
    return 1;
}
#endif

#if PROTOCORE_HAS_VENDOR_BT
int protocore_platform_bt_release(void)
{
    if (s_hp.bt_released)
    {
        return 0; // already handed back. Thus this call released nothing
    }
    s_hp.bt_released = 1;
    return 1;
}
#endif

#if PROTOCORE_HAS_VENDOR_OTA
embed_u8 protocore_platform_img_state(void)
{
    return s_hp.img_state;
}

void protocore_platform_img_commit(void)
{
    s_hp.img_committed = 1;
    s_hp.img_state = PROTOCORE_PLATFORM_IMG_VALID;
}

int protocore_platform_ota_begin(void)
{
    if (s_hp.ota_refuse_next_begin)
    {
        s_hp.ota_refuse_next_begin = 0;
        return 0;
    }
    s_hp.ota_open = 1;
    s_hp.ota_bytes = 0;
    s_hp.ota_ended = 0;
    return 1;
}

int protocore_platform_ota_write(const embed_u8 *data, embed_word len)
{
    (void)data;
    if (!s_hp.ota_open || s_hp.ota_fail_next_write)
    {
        s_hp.ota_fail_next_write = 0;
        return 0;
    }
    // Explicit cast narrows the length, which one HTTP body chunk holds far below 4 GB
    s_hp.ota_bytes += (embed_u32)len;
    return 1;
}

int protocore_platform_ota_end(void)
{
    const int ok = s_hp.ota_open && !s_hp.ota_fail_next_end;
    s_hp.ota_fail_next_end = 0;
    s_hp.ota_open = 0;
    s_hp.ota_ended = ok;
    return ok;
}

void protocore_platform_ota_abort(void)
{
    s_hp.ota_open = 0;
}

void protocore_platform_img_rollback(void)
{
    // The device call does not return; the host records it and does. Thus a test can assert on it.
    s_hp.img_rolled_back = 1;
    s_hp.img_state = PROTOCORE_PLATFORM_IMG_INVALID;
}

embed_u8 protocore_platform_partition_walk(protocore_platform_partition *out, embed_u8 max)
{
    // The host has no flash. Thus the walk reports the table that a test gives, and none without one.
    embed_u8 count = 0u;
    while (count < max && count < s_hp.partition_count)
    {
        out[count] = s_hp.partitions[count];
        count++;
    }
    return count;
}
#endif

#if PROTOCORE_HAS_VENDOR_COREDUMP
embed_u32 protocore_platform_crashdump_size(void)
{
    return s_hp.crash_len;
}

int protocore_platform_crashdump_read(embed_u32 offset, embed_u8 *buf, embed_u32 len)
{
    if (offset > s_hp.crash_len || len > s_hp.crash_len - offset)
    {
        return 0;
    }
    for (embed_u32 i = 0; i < len; i++)
    {
        buf[i] = s_hp.crash[offset + i];
    }
    return 1;
}

int protocore_platform_crashdump_erase(void)
{
    s_hp.crash_len = 0;
    s_hp.crash_has_summary = 0;
    return 1;
}

int protocore_platform_crashdump_summary(protocore_crash_summary *out)
{
    if (!s_hp.crash_has_summary)
    {
        return 0;
    }
    out->pc = s_hp.crash_pc;
    out->fault_addr = s_hp.crash_addr;
    out->has_fault_addr = 1;
    embed_u32 i = 0;
    while (i + 1 < PROTOCORE_PLATFORM_CRASH_TASK_MAX && s_hp.crash_task[i] != '\0')
    {
        out->task[i] = s_hp.crash_task[i];
        i++;
    }
    out->task[i] = '\0';
    for (embed_u32 f = 0; f < s_hp.crash_frames; f++)
    {
        out->frame_pc[f] = s_hp.crash_frame_pc[f];
    }
    out->frame_count = (embed_u8)s_hp.crash_frames;
    return 1;
}
#endif

#if PROTOCORE_HAS_VENDOR_CAN
int protocore_platform_can_open(int tx_pin, int rx_pin, embed_u32 bitrate)
{
    (void)tx_pin;
    (void)rx_pin;
    // The same four rates the controller has timing terms for. An unlisted one is refused here too,
    // so a test sees the device's answer and not a host that accepts anything.
    if (s_hp.can_open || (bitrate != 1000000u && bitrate != 500000u && bitrate != 250000u && bitrate != 125000u))
    {
        return 0;
    }
    s_hp.can_open = 1;
    s_hp.can_bitrate = bitrate;
    return 1;
}

int protocore_platform_can_recv(protocore_can_frame *out)
{
    if (!s_hp.can_open || s_hp.can_tail == s_hp.can_head)
    {
        return 0;
    }
    *out = s_hp.can[s_hp.can_tail];
    s_hp.can_tail = (s_hp.can_tail + 1u) % PROTOCORE_HOST_CAN_DEPTH;
    return 1;
}

void protocore_platform_can_close(void)
{
    s_hp.can_open = 0;
    s_hp.can_bitrate = 0;
    s_hp.can_head = 0;
    s_hp.can_tail = 0;
}
#endif

#endif // !PROTOCORE_VENDOR_SILICON
