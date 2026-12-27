// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_platform.c
 * @brief Espressif answers to the platform questions the core asks.
 *
 * The core cannot name a vendor. Thus it asks protocore_platform_*() and this supplies it: the
 * execution context id, the burned-in address, allocator figures, the reset cause, the radio power
 * domain, the stored image's rollback state, the crash image, and the CAN controller.
 *
 * Each body is the vendor call and the translation onto the library's own values. No state lives
 * here except the CAN driver's open flag, which the driver install/uninstall pair requires.
 */

#include "config/platform/platform.h"

#if PROTOCORE_VENDOR_ESP

#include "embed_turnstile.h" // embed_word_wait, embed_word_wake, embed_clock_ns: the hooks of the turnstiles
#include "esp_timer.h"       // esp_timer_get_time: the microsecond clock since boot
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "locus_carcerum/locus_carcerum.h" // mmgr_buf_zero

#if PROTOCORE_HAS_DRAM2
#include "heap_memory_layout.h"               // SOC_RESERVE_MEMORY_REGION: the bytes that the heap does not take
#include "ports/board_profiles/dram2_pools.h" // protocore_dram2_start

// The bounds of the sections, from src/<die>/protocore_names.ld.
extern embed_u8 protocore_dram2_first[];
extern embed_u8 protocore_dram2_last[];
// Explicit casts carry each bound as the signed word of the vendor table. Each address is below 0x40000000
SOC_RESERVE_MEMORY_REGION((embed_address)protocore_dram2_first, (embed_address)protocore_dram2_last, protocore_dram2)
#if PROTOCORE_HAS_DRAM3
extern embed_u8 protocore_dram3_first[];
extern embed_u8 protocore_dram3_last[];
SOC_RESERVE_MEMORY_REGION((embed_address)protocore_dram3_first, (embed_address)protocore_dram3_last, protocore_dram3)
#endif

static embed_bool s_dram2_started;

void protocore_dram2_start(void)
{
    if (s_dram2_started)
    {
        return;
    }
    // Explicit casts give the bytes of each section. The last bound is never before the first one
    mmgr_buf_zero(protocore_dram2_first, (embed_word)(protocore_dram2_last - protocore_dram2_first));
#if PROTOCORE_HAS_DRAM3
    mmgr_buf_zero(protocore_dram3_first, (embed_word)(protocore_dram3_last - protocore_dram3_first));
#endif
    s_dram2_started = EMBED_TRUE;
}
#endif // PROTOCORE_HAS_DRAM2

embed_address protocore_platform_context_id(void)
{
    return (embed_address)xTaskGetCurrentTaskHandle();
}

// The hooks that the turnstiles of embedded_types call. FreeRTOS has no wait on an address. A wait
// is a sleep in steps, and the waiter reads the word after each step. A step is a yield while the
// time left is less than one tick, and a delay of one tick otherwise. A wake does nothing, because
// each sleeper reads the word again within one tick. No call reads embed_thread_place, because the
// build sets MMGR_CARCER_REGIONS to 0.

embed_word embed_clock_ns(void)
{
    // Explicit cast takes the product modulo the word. The clock reports its count in that range
    return (embed_word)((embed_u64)esp_timer_get_time() * 1000u);
}

int embed_word_wait(const EmbedWordWaitCfg *args)
{
    // Explicit cast widens the tick period in milliseconds to the word of the clock
    const embed_word tick_ns = (embed_word)portTICK_PERIOD_MS * (embed_word)1000000u;
    const embed_word start_ns = embed_clock_ns();
    while (EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = args->word) == args->old_value)
    {
        // Explicit cast takes the difference modulo the word, which is correct across a roll
        const embed_word elapsed_ns = (embed_word)(embed_clock_ns() - start_ns);
        if ((args->nanoseconds != EMBED_WAIT_INFINITE) && (elapsed_ns >= args->nanoseconds))
        {
            return 0;
        }
        if ((args->nanoseconds - elapsed_ns) < tick_ns)
        {
            taskYIELD();
        }
        else
        {
            vTaskDelay(1);
        }
    }
    return 1;
}

void embed_word_wake(const EmbedWordWakeCfg *args)
{
    (void)args;
}

#if PROTOCORE_HAS_VENDOR_MAC
#include "esp_mac.h"

int protocore_platform_mac_read(embed_u8 mac[6])
{
    return esp_read_mac(mac, ESP_MAC_WIFI_STA) == ESP_OK; // the stable factory address
}
#endif // PROTOCORE_HAS_VENDOR_MAC

#if PROTOCORE_HAS_VENDOR_NOISE_SOURCE
#include "esp_random.h"

// The samples of the hardware RNG. A board states this seam only with a 90B assessment of these octets.
embed_bool protocore_platform_noise_fill(embed_u8 *samples, embed_word count)
{
    esp_fill_random(samples, count);
    return EMBED_TRUE;
}
#endif // PROTOCORE_HAS_VENDOR_NOISE_SOURCE

#if PROTOCORE_HAS_VENDOR_HEAP_INFO
#include "esp_heap_caps.h"
#include "esp_system.h"

// Each count of the vendor is 32 bits or an embed_word, and the word of an ESP32 is 32 bits. Thus each cast below
// keeps the whole count.
EMBED_STATIC_ASSERT(EMBED_WORD_BITS >= 32, "an ESP32 count of bytes needs a word of 32 bits");

embed_word protocore_platform_heap_free(void)
{
    // Explicit cast takes the count of the vendor into the word, which holds it whole
    return (embed_word)esp_get_free_heap_size();
}

embed_word protocore_platform_heap_min_free(void)
{
    // Explicit cast takes the count of the vendor into the word, which holds it whole
    return (embed_word)esp_get_minimum_free_heap_size();
}

embed_word protocore_platform_heap_size(void)
{
    // Explicit cast takes the count of the vendor into the word, which holds it whole
    return (embed_word)heap_caps_get_total_size(MALLOC_CAP_DEFAULT);
}

embed_word protocore_platform_heap_max_alloc(void)
{
    // Explicit cast takes the count of the vendor into the word, which holds it whole
    return (embed_word)heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT);
}

// The high-water mark counts stack words never touched; the seam reports bytes.
embed_word protocore_platform_stack_free(void)
{
    // Explicit casts take the count of words and the size of one word into the word, which holds each whole
    return (embed_word)uxTaskGetStackHighWaterMark(EMBED_NULL) * (embed_word)EMBED_SIZEOF(StackType_t);
}
#endif // PROTOCORE_HAS_VENDOR_HEAP_INFO

#if PROTOCORE_HAS_VENDOR_PM
#include "esp_system.h"
#if defined(ARDUINO)
#include "esp32-hal.h" // getCpuFrequencyMhz / setCpuFrequencyMhz / temperatureRead
#else
#include "esp_rom_sys.h" // esp_rom_get_cpu_ticks_per_us: the clock in MHz without the Arduino layer
#endif

int protocore_platform_reset_was_brownout(void)
{
    return esp_reset_reason() == ESP_RST_BROWNOUT;
}

embed_i16 protocore_platform_die_temp_c(void)
{
#if defined(ARDUINO) &&                                                                                                \
    (defined(SOC_TEMP_SENSOR_SUPPORTED) || defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3) || \
     defined(CONFIG_IDF_TARGET_ESP32C3) || defined(CONFIG_IDF_TARGET_ESP32C6) || defined(CONFIG_IDF_TARGET_ESP32P4))
    float t = temperatureRead();
    // The driver reports a sentinel far outside any real die temperature when the sensor is not up.
    if (t < -60.0f || t > 200.0f)
    {
        return (-32767 - 1);
    }
    return (embed_i16)(t + (t < 0 ? -0.5f : 0.5f));
#else
    return (-32767 - 1); // no usable internal sensor, or no Arduino layer to read it through
#endif
}

embed_u16 protocore_platform_cpu_mhz(void)
{
#if defined(ARDUINO)
    return (embed_u16)getCpuFrequencyMhz();
#else
    return (embed_u16)esp_rom_get_cpu_ticks_per_us();
#endif
}

int protocore_platform_set_cpu_mhz(embed_u32 mhz)
{
#if defined(ARDUINO)
    return setCpuFrequencyMhz(mhz) ? 1 : 0;
#else
    // Plain IDF moves the clock through esp_pm_configure(), which needs CONFIG_PM_ENABLE; report the
    // request as not taken and not pretend.
    (void)mhz;
    return 0;
#endif
}
#endif // PROTOCORE_HAS_VENDOR_PM

#if PROTOCORE_HAS_VENDOR_BT
#include "sdkconfig.h"    // CONFIG_BT_ENABLED: whether this build compiled the controller in
#include "soc/soc_caps.h" // SOC_BT_SUPPORTED: whether the die carries a controller

#if !defined(CONFIG_BT_ENABLED) || !defined(SOC_BT_SUPPORTED) || !SOC_BT_SUPPORTED
// This build did not compile a controller in, or the die has none (a die such as the P4 reaches Bluetooth through a
// coprocessor). Thus no memory was released.
int protocore_platform_bt_release(void)
{
    return 0;
}
#else
#include "esp_bt.h"

int protocore_platform_bt_release(void)
{
    // Disable before release: releasing an enabled controller's memory is rejected, and the whole
    // point is to drop the domain and not report a success that did not happen.
    if (esp_bt_controller_get_status() == ESP_BT_CONTROLLER_STATUS_ENABLED)
    {
        esp_bt_controller_disable();
    }
    return esp_bt_controller_mem_release(ESP_BT_MODE_BTDM) == ESP_OK;
}
#endif // CONFIG_BT_ENABLED
#endif // PROTOCORE_HAS_VENDOR_BT

#if PROTOCORE_HAS_VENDOR_OTA
#include "esp_ota_ops.h"

embed_u8 protocore_platform_img_state(void)
{
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    if (!running || esp_ota_get_state_partition(running, &st) != ESP_OK)
    {
        return PROTOCORE_PLATFORM_IMG_UNDEFINED;
    }
    switch (st)
    {
    case ESP_OTA_IMG_NEW:
        return PROTOCORE_PLATFORM_IMG_NEW;
    case ESP_OTA_IMG_PENDING_VERIFY:
        return PROTOCORE_PLATFORM_IMG_PENDING_VERIFY;
    case ESP_OTA_IMG_VALID:
        return PROTOCORE_PLATFORM_IMG_VALID;
    case ESP_OTA_IMG_INVALID:
        return PROTOCORE_PLATFORM_IMG_INVALID;
    case ESP_OTA_IMG_ABORTED:
        return PROTOCORE_PLATFORM_IMG_ABORTED;
    default:
        return PROTOCORE_PLATFORM_IMG_UNDEFINED;
    }
}

void protocore_platform_img_commit(void)
{
    esp_ota_mark_app_valid_cancel_rollback();
}

void protocore_platform_img_rollback(void)
{
    esp_ota_mark_app_invalid_rollback_and_reboot(); // does not return
}

// The image partition that a write fills, and the handle of the open write. One update runs at a time.
static const esp_partition_t *s_ota_slot;
static esp_ota_handle_t s_ota_handle;

int protocore_platform_ota_begin(void)
{
    s_ota_slot = esp_ota_get_next_update_partition(EMBED_NULL);
    return s_ota_slot != EMBED_NULL && esp_ota_begin(s_ota_slot, OTA_SIZE_UNKNOWN, &s_ota_handle) == ESP_OK;
}

int protocore_platform_ota_write(const embed_u8 *data, embed_word len)
{
    return esp_ota_write(s_ota_handle, data, len) == ESP_OK;
}

int protocore_platform_ota_end(void)
{
    return esp_ota_end(s_ota_handle) == ESP_OK && esp_ota_set_boot_partition(s_ota_slot) == ESP_OK;
}

void protocore_platform_ota_abort(void)
{
    (void)esp_ota_abort(s_ota_handle);
}

#include "esp_partition.h"

embed_u8 protocore_platform_partition_walk(protocore_platform_partition *out, embed_u8 max)
{
    if (!out || max == 0)
    {
        return 0;
    }
    const esp_partition_t *running = esp_ota_get_running_partition();
    embed_u8 n = 0;
    esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, EMBED_NULL);
    for (; it != EMBED_NULL && n < max; it = esp_partition_next(it))
    {
        const esp_partition_t *p = esp_partition_get(it);
        protocore_platform_partition *d = &out[n++];
        embed_word i = 0;
        while (i + 1 < EMBED_SIZEOF(d->label) && p->label[i])
        {
            d->label[i] = p->label[i];
            i++;
        }
        d->label[i] = '\0';
        d->type = (embed_u8)p->type;
        d->subtype = (embed_u8)p->subtype;
        d->address = p->address;
        d->size = p->size;
        d->running = (embed_u8)(running != EMBED_NULL && p->address == running->address);
    }
    esp_partition_iterator_release(it);
    return n;
}
#endif // PROTOCORE_HAS_VENDOR_OTA

#if PROTOCORE_HAS_VENDOR_COREDUMP
#include "esp_core_dump.h"
#include "esp_partition.h"

// The image's address is flash-absolute and a partition read wants an offset within the partition.
// Thus every reader converts here once.
static int crashdump_locate(const esp_partition_t **part_out, embed_u32 *base_out, embed_u32 *size_out)
{
    embed_size addr = 0;
    embed_size size = 0;
    if (esp_core_dump_image_get(&addr, &size) != ESP_OK || size == 0)
    {
        return 0;
    }
    const esp_partition_t *part =
        esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_COREDUMP, EMBED_NULL);
    if (!part || addr < part->address || (addr - part->address) + size > part->size)
    {
        return 0;
    }
    *part_out = part;
    *base_out = (embed_u32)(addr - part->address);
    *size_out = (embed_u32)size;
    return 1;
}

embed_u32 protocore_platform_crashdump_size(void)
{
    const esp_partition_t *part = EMBED_NULL;
    embed_u32 base = 0;
    embed_u32 size = 0;
    if (!crashdump_locate(&part, &base, &size))
    {
        return 0;
    }
    return esp_core_dump_image_check() == ESP_OK ? size : 0;
}

int protocore_platform_crashdump_read(embed_u32 offset, embed_u8 *buf, embed_u32 len)
{
    const esp_partition_t *part = EMBED_NULL;
    embed_u32 base = 0;
    embed_u32 size = 0;
    if (!crashdump_locate(&part, &base, &size) || offset > size || len > size - offset)
    {
        return 0;
    }
    return esp_partition_read(part, base + offset, buf, len) == ESP_OK;
}

int protocore_platform_crashdump_erase(void)
{
    return esp_core_dump_image_erase() == ESP_OK;
}

int protocore_platform_crashdump_summary(protocore_crash_summary *out)
{
#if CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH && CONFIG_ESP_COREDUMP_DATA_FORMAT_ELF
    esp_core_dump_summary_t s;
    for (embed_u32 z = 0; z < EMBED_SIZEOF(s); z++)
    {
        ((embed_u8 *)&s)[z] = 0;
    }
    if (esp_core_dump_get_summary(&s) != ESP_OK)
    {
        return 0;
    }
    out->pc = (embed_u32)s.exc_pc;
    embed_u32 i = 0;
    while (i + 1 < PROTOCORE_PLATFORM_CRASH_TASK_MAX && s.exc_task[i] != '\0')
    {
        out->task[i] = s.exc_task[i];
        i++;
    }
    out->task[i] = '\0';

#if CONFIG_IDF_TARGET_ARCH_XTENSA
    // The windowed ABI lets the part walk its own stack. Thus a real backtrace is stored.
    out->fault_addr = (embed_u32)s.ex_info.exc_vaddr;
    out->has_fault_addr = 1;
    embed_u32 depth = (embed_u32)s.exc_bt_info.depth;
    if (depth > PROTOCORE_PLATFORM_CRASH_FRAMES)
    {
        depth = PROTOCORE_PLATFORM_CRASH_FRAMES;
    }
    for (embed_u32 f = 0; f < depth; f++)
    {
        out->frame_pc[f] = (embed_u32)s.exc_bt_info.bt[f];
    }
    out->frame_count = (embed_u8)depth;
#else
    // A stack dump, not a backtrace: unwinding it needs debug information held off the device. Thus
    // the trap cause and value are reported and no frames are invented.
    out->fault_addr = (embed_u32)s.ex_info.mtval;
    out->has_fault_addr = 1;
    out->frame_count = 0;
#endif
    return 1;
#else
    (void)out;
    return 0; // built without flash/ELF crash images. Thus there is no summary to read
#endif
}
#endif // PROTOCORE_HAS_VENDOR_COREDUMP

#if PROTOCORE_HAS_VENDOR_CAN
#include "driver/twai.h"

static int s_can_open;

// The controller's timing terms for the bitrates the capture offers. An unlisted rate is refused
// and not approximated: a wrong prescaler samples every frame in the wrong place.
static int can_timing(embed_u32 bitrate, twai_timing_config_t *t)
{
    if (bitrate == 1000000u)
    {
        twai_timing_config_t c = TWAI_TIMING_CONFIG_1MBITS();
        *t = c;
        return 1;
    }
    if (bitrate == 500000u)
    {
        twai_timing_config_t c = TWAI_TIMING_CONFIG_500KBITS();
        *t = c;
        return 1;
    }
    if (bitrate == 250000u)
    {
        twai_timing_config_t c = TWAI_TIMING_CONFIG_250KBITS();
        *t = c;
        return 1;
    }
    if (bitrate == 125000u)
    {
        twai_timing_config_t c = TWAI_TIMING_CONFIG_125KBITS();
        *t = c;
        return 1;
    }
    return 0;
}

int protocore_platform_can_open(int tx_pin, int rx_pin, embed_u32 bitrate)
{
    twai_timing_config_t timing;
    if (s_can_open || !can_timing(bitrate, &timing))
    {
        return 0;
    }
    twai_general_config_t gen =
        TWAI_GENERAL_CONFIG_DEFAULT((gpio_num_t)tx_pin, (gpio_num_t)rx_pin, TWAI_MODE_LISTEN_ONLY);
    twai_filter_config_t filt = TWAI_FILTER_CONFIG_ACCEPT_ALL();
    if (twai_driver_install(&gen, &timing, &filt) != ESP_OK)
    {
        return 0;
    }
    if (twai_start() != ESP_OK)
    {
        twai_driver_uninstall();
        return 0;
    }
    s_can_open = 1;
    return 1;
}

int protocore_platform_can_recv(protocore_can_frame *out)
{
    twai_message_t m;
    if (!s_can_open || twai_receive(&m, 0) != ESP_OK) // 0 ticks = non-blocking drain
    {
        return 0;
    }
    out->id = m.identifier;
    out->ext = (embed_u8)(m.extd != 0);
    out->rtr = (embed_u8)(m.rtr != 0);
    out->len = m.data_length_code > 8 ? 8 : m.data_length_code;
    for (embed_u8 i = 0; i < out->len; i++)
    {
        out->data[i] = m.data[i];
    }
    return 1;
}

void protocore_platform_can_close(void)
{
    if (!s_can_open)
    {
        return;
    }
    twai_stop();
    twai_driver_uninstall();
    s_can_open = 0;
}
#endif // PROTOCORE_HAS_VENDOR_CAN

#if PROTOCORE_HAS_PSRAM_POOL
#include "esp_log.h"                      // ESP_EARLY_LOGE: the reason for a stop at boot
#include "esp_private/startup_internal.h" // ESP_SYSTEM_INIT_FN: a step of the system start
#include "esp_psram.h"                    // esp_psram_is_initialized: PSRAM started
#include "mmgr.h"                         // mmgr_buf_zero: the zero of a run of bytes

// The bounds of the external .bss, from the linker script of the vendor.
extern int _ext_ram_bss_start;
extern int _ext_ram_bss_end;

// The pools of ProtoCore sit in the external .bss (pool_placement.h). The Arduino core starts PSRAM in a step of
// priority 99, after the step that zeroes the external .bss. This step comes next, and zeroes it. A board that
// states PSRAM but has none stops here with a reason, before any code reads a pool.
ESP_SYSTEM_INIT_FN(protocore_psram_pools_zero, CORE, BIT(0), 100)
{
    if (!esp_psram_is_initialized())
    {
        ESP_EARLY_LOGE("protocore", "the pools need PSRAM, and PSRAM did not start");
        return ESP_FAIL;
    }
    // Explicit cast takes the byte count between the two bounds, which the linker orders
    const embed_word bytes = (embed_word)((embed_u8 *)&_ext_ram_bss_end - (embed_u8 *)&_ext_ram_bss_start);
    mmgr_buf_zero(&_ext_ram_bss_start, bytes);
    return ESP_OK;
}
#endif // PROTOCORE_HAS_PSRAM_POOL

#endif // PROTOCORE_VENDOR_ESP
