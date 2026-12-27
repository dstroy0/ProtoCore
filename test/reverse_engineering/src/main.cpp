// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.cpp
 * @brief reverse_engineering DAQ node - pulls a high-rate signal capture from one of two
 *        front ends and streams it to dpa_cpa_network_engine.py for analysis.
 *
 * ## Two front ends, one wire protocol (daq_protocol.h)
 *
 * **DAQ_FRONTEND_SCPI_SCOPE** (the default; build env `daq_scpi_scope`). The realistic case for most benches. The "high
 * speed DAQ" is a real oscilloscope. Its output is what `:WAVeform:DATA?` gives back over its SCPI port, with or
 * without the own trigger of the scope (see WITH_TRIGGER below).
 *
 * This node is a SCPI CONTROLLER. It opens a TCP connection to the SCPI-RAW socket of the scope, port 5025. Almost all
 * modern benches have it: Keysight/Rigol/Siglent all speak it. A Tektronix uses very similar `:WFMOutpre` mnemonics,
 * and then you swap the SCPI_* command macros below.
 *
 * The connection uses protocore_client_* of services/network_drivers/transport. The codec of
 * services/instrumentation/scpi drives it: protocore_scpi_build / protocore_scpi_parse_block /
 * protocore_scpi_parse_number. This library already ships all of it, for exactly this role of a device that drives a
 * bench instrument.
 *
 * The node needs no local capture buffer, because the scope already did its own pre/post-trigger acquisition. Thus a
 * pulled record goes directly to the network egress.
 *
 * **DAQ_FRONTEND_ADC_DMA** (build env `daq_adc_dma`). The bare-metal case for a bench with no scope. An external
 * high-speed ADC sits behind an FPGA/CPLD burst-capture front end. The ADC is an AD9226 (12-bit/65 MSPS single), or an
 * AD9238 (12-bit/ 20-65 MSPS dual). Its 12-bit parallel output bus is far past the direct reach of an ESP32 (see
 * server/peripherals/ad9238/ad9238.h).
 *
 * The front end drains a triggered burst into this node over SPI or UART DMA (mmgr/dma, PROTOCORE_DMA_SPI /
 * PROTOCORE_DMA_UART). The burst goes ISR-safe through the DMA lane of the preempt work queue
 * (services/system/preempt_queue) to `server/signaling/trace_capture`. That module assembles the pre/post-trigger
 * window, and fires the same network egress.
 *
 * The code sets up the SPI *configuration* port of the AD9238 over the real Arduino SPI library, through the codec of
 * server/peripherals/ad9238. That port has power-down, output format and test pattern, and not the sample data path. A
 * write/read-back self-test runs at boot.
 *
 * ## Analog front end (both DAQ_FRONTEND_ADC_DMA and an external scope probe)
 *
 *     NF/EM probe or shunt --> conditioning amp (fixed or VGA gain) --> ADC / scope input
 *
 * A near-field H-field probe, or a current-shunt / 1:1 isolation transformer on a power rail, into a low-noise
 * conditioning amplifier. The amplifier has an AC coupling. Thus the input range of the ADC holds the swing of the
 * signal around 0 V, and a DC bias does not use up full scale.
 *
 * Your amp can be a VGA with digital control. Reference designs usually put ADI's AD8331/AD8332 with an AD9226/ AD9238
 * front end. Then connect its gain control to @ref daq_set_frontend_gain_db below, and fold the applied gain into
 * Y_INCREMENT. Thus the volts of the network engine are physical, and not raw codes.
 *
 * ## Applications
 *
 * The same probe -> amp -> DAQ -> windowed-capture -> network pipeline serves three uses equally. They are side-channel
 * analysis (dpa_cpa_engine.py), and non-destructive tests (ultrasonic / eddy-current / acoustic emission transient
 * capture). The third is general hardware reverse engineering (bus/signal capture around an external trigger). Nothing
 * here is SCA-specific until the AES hypothesis stage on the Python side.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "daq_protocol.h"

#ifndef DAQ_FRONTEND
#define DAQ_FRONTEND DAQ_FRONTEND_SCPI_SCOPE
#endif

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/ntp_service/ntp_service.h" // protocore_ntp_* - wall-clock sync (see wall_clock_us_now())
#include "network_drivers/transport/tcp/client/client.h"         // protocore_client_*
#include "server/clock/clock.h" // protocore_millis(), pcdelay(), protocore_cycles_to_ns()
#include <Arduino.h>
#include <WiFi.h>

#if DAQ_FRONTEND == DAQ_FRONTEND_SCPI_SCOPE
#include "services/instrumentation/scpi/scpi.h"
#else
#include "mmgr/dma/dma.h"
#include "server/core/preempt_queue/preempt_queue.h"
#include "server/peripherals/ad9238/ad9238.h"
#include "server/signaling/trace_capture/trace_capture.h"
#include <SPI.h>
#endif

#ifndef WIFI_SSID
#define WIFI_SSID "YOUR_SSID"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS "YOUR_PASSWORD"
#endif
/** @brief Where dpa_cpa_network_engine.py's SideChannelStreamReceiver listens. */
#ifndef ANALYSIS_HOST
#define ANALYSIS_HOST "192.168.1.50"
#endif
#ifndef ANALYSIS_PORT
#define ANALYSIS_PORT 8080
#endif

// ── Shared: WiFi bring-up + the network egress link (both front ends) ─────────────────────

static int g_analysis_cid = -1;
static embed_u32 g_windows_dropped_total = 0;

/** @brief Weak hook: wire this to your VGA's gain-set control (e.g. an AD8331/AD8332) if the
 *         analog front end has one. Fold the applied dB into Y_INCREMENT so the network
 *         engine sees physical volts, not raw codes at an unknown gain. */
extern "C" __attribute__((weak)) void daq_set_frontend_gain_db(float db)
{
    (void)db; // no VGA wired - the amp (if any) runs at its fixed/manual gain
}

static void wifi_connect()
{
    WiFi.mode(WIFI_STA);
    WiFi.begin(WIFI_SSID, WIFI_PASS);
    Serial.print("[*] Connecting to WiFi");
    embed_u32 start = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - start < 20000)
    {
        delay(250);
        Serial.print('.');
    }
    Serial.println();
    if (WiFi.status() == WL_CONNECTED)
    {
        Serial.printf("[+] WiFi up, IP=%s\n", WiFi.localIP().toString().c_str());
        protocore_ntp_begin(); // async - protocore_ntp_synced() flips true once the first reply lands
    }
    else
    {
        Serial.println("[-] WiFi connect timed out; will keep retrying the analysis link");
    }
}

// ── Wall-clock timestamps: NTP now, a GNSS upgrade later ──────────────────────────────
//
// protocore_ntp_epoch() (network_drivers/application/ntp_service) resolves only whole seconds. protocore_micros() gives
// a microsecond counter that never stops, with no absolute sense of its own. The code combines them in an anchor pair
// (epoch, micros), and takes it again each time that the epoch ticks over.
//
// That gives every window a real Unix-epoch-microsecond timestamp, and not only a relative trace_id/assembly_ns. Its
// purpose is to compare the captures of this node against an INDEPENDENT clock. That clock can be another DAQ node on a
// different probe/channel, or an external log of the target itself. The usual few ms to tens of ms of SNTP over WiFi
// bound the accuracy. It is not sample-precise.
//
// A GNSS module upgrades this same anchor scheme to sub-microsecond precision, with no firmware change here. This
// repository ships GNSS position-survey primitives (services/timing_position/gnss), and generic NMEA frame primitives
// (services/timing_position/nmea0183). It does not ship a time source that parses the UTC field of $GPRMC yet.
//
// To add one, feed the NMEA sentence of a GPS module through the current frame codec. Pull its UTC field, and call
// wall_clock_anchor() with it, in place of protocore_ntp_epoch(). For the real precision gain, connect the PPS output
// of the module to the SAME external GPIO trigger ISR of this firmware (on_trigger_isr). That timestamps the anchor at
// a hardware edge, and not at a polled epoch tick. Several nodes on one PPS line then agree to within nanoseconds.
static embed_u32 g_wall_clock_anchor_epoch = 0;
static embed_u32 g_wall_clock_anchor_micros = 0;

static void wall_clock_maybe_anchor()
{
    if (!protocore_ntp_synced())
    {
        return;
    }
    embed_u32 epoch = (embed_u32)protocore_ntp_epoch();
    if (epoch != g_wall_clock_anchor_epoch)
    {
        g_wall_clock_anchor_epoch = epoch;
        g_wall_clock_anchor_micros = protocore_micros();
    }
}

/** @brief Current Unix epoch microseconds, or 0 if no time source is in sync yet. */
static embed_u64 wall_clock_us_now()
{
    wall_clock_maybe_anchor();
    if (g_wall_clock_anchor_epoch == 0)
    {
        return 0;
    }
    embed_u32 delta_us = protocore_micros() - g_wall_clock_anchor_micros; // wrap-safe unsigned delta
    return (embed_u64)g_wall_clock_anchor_epoch * 1000000ULL + delta_us;
}

static bool ensure_analysis_link()
{
    if (g_analysis_cid >= 0)
    {
        if (protocore_client_connected(g_analysis_cid) && !protocore_client_is_closed(g_analysis_cid))
        {
            return true;
        }
        protocore_client_close(g_analysis_cid);
        g_analysis_cid = -1;
    }
    g_analysis_cid = protocore_client_open(ANALYSIS_HOST, ANALYSIS_PORT, 2000);
    return g_analysis_cid >= 0;
}

/**
 * @brief Frame and send one completed window. Only binary memcpy frames, from end to end, with no snprintf/text format
 *        on this path. A text header costs ~3x the cycles of a raw struct copy. This runs one time per window, at the
 *        rate of the front end. Thus the cost counts. Best-effort: a down link drops the window, counted in the
 *        windows_dropped of the next header, and does not block the capture.
 */
static void send_window(embed_u8 frontend, embed_u32 trace_id, const embed_u8 *samples, embed_u32 n_samples,
                        embed_u16 pretrigger_samples, embed_u8 sample_bytes, embed_u8 channel_count,
                        float x_increment_s, float sample_rate_hz, float y_increment, float y_origin,
                        embed_u32 assembly_ns)
{
    if (!ensure_analysis_link())
    {
        g_windows_dropped_total++;
        return;
    }

    DaqPacketHeader hdr;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&hdr), .bytes = (EMBED_SIZEOF(hdr)), .val = (embed_u8)(0));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (hdr.magic), .src = (DAQ_MAGIC), .bytes = (4));
    hdr.version = DAQ_PROTO_VERSION;
    hdr.msg_type = DAQ_MSG_WINDOW;
    hdr.frontend = frontend;
    hdr.trace_id = trace_id;
    hdr.n_samples = n_samples;
    hdr.pretrigger_samples = pretrigger_samples;
    hdr.sample_bytes = sample_bytes;
    hdr.channel_count = channel_count;
    hdr.x_increment_s = x_increment_s;
    hdr.sample_rate_hz = sample_rate_hz;
    hdr.y_increment = y_increment;
    hdr.y_origin = y_origin;
    hdr.windows_dropped = g_windows_dropped_total;
    hdr.assembly_ns = assembly_ns;
    hdr.wall_clock_us = wall_clock_us_now();
    hdr.payload_len = (embed_u16)((embed_u32)n_samples * sample_bytes * channel_count);
    hdr.header_crc16 = 0;
    hdr.header_crc16 = daq_crc16((const embed_u8 *)&hdr, EMBED_SIZEOF(hdr));

    embed_u16 payload_crc = daq_crc16(samples, hdr.payload_len);
    embed_u8 trailer[2] = {(embed_u8)(payload_crc & 0xFF), (embed_u8)(payload_crc >> 8)};

    protocore_client_send(g_analysis_cid, &hdr, EMBED_SIZEOF(hdr));
    protocore_client_send(g_analysis_cid, samples, hdr.payload_len);
    protocore_client_send(g_analysis_cid, trailer, EMBED_SIZEOF(trailer));
}

#if DAQ_FRONTEND == DAQ_FRONTEND_SCPI_SCOPE
// ════════════════════════════════════════════════════════════════════════════════════════
// Front end: SCPI oscilloscope client
// ════════════════════════════════════════════════════════════════════════════════════════

#ifndef SCOPE_HOST
#define SCOPE_HOST "192.168.1.60"
#endif
#ifndef SCOPE_PORT
#define SCOPE_PORT PROTOCORE_SCPI_PORT
#endif
/** @brief Arm a single triggered acquisition, and wait for it before the :WAV:DATA? pull (1).
 *         Or free-run: pull the current screen on every loop (0). That matches an interface
 *         that is the output of a scope, with or without a trigger. Both are the same :WAV:DATA?
 *         pull. This only decides if we arm and wait for a trigger event first. */
#ifndef WITH_TRIGGER
#define WITH_TRIGGER 1
#endif
#ifndef SCPI_CHANNEL
#define SCPI_CHANNEL "CHAN1" // Tektronix: "CH1"
#endif
#define SCPI_WAVE_SOURCE ":WAVeform:SOURce"
#define SCPI_WAVE_FORMAT ":WAVeform:FORMat"
#define SCPI_WAVE_DATA_Q ":WAVeform:DATA?"
#define SCPI_WAVE_XINC_Q ":WAVeform:XINCrement?"
#define SCPI_WAVE_YINC_Q ":WAVeform:YINCrement?"
#define SCPI_WAVE_YORIGIN_Q ":WAVeform:YORigin?"
#define SCPI_ARM_SINGLE ":SINGle"

static int g_scope_cid = -1;
static embed_u32 g_trace_id = 0;

static bool scope_link()
{
    if (g_scope_cid >= 0)
    {
        if (protocore_client_connected(g_scope_cid) && !protocore_client_is_closed(g_scope_cid))
        {
            return true;
        }
        protocore_client_close(g_scope_cid);
        g_scope_cid = -1;
    }
    g_scope_cid = protocore_client_open(SCOPE_HOST, SCOPE_PORT, 3000);
    return g_scope_cid >= 0;
}

static bool scpi_send(const char *header, const char *const *args, embed_word argc)
{
    char line[128];
    embed_word n = protocore_scpi_build(line, EMBED_SIZEOF(line), header, args, argc);
    if (!n)
    {
        return false;
    }
    return protocore_client_send(g_scope_cid, line, n);
}

/** @brief Read up to the next '\n' into buf (NUL-terminated). Bounded by timeout_ms. */
static embed_word scpi_read_line(char *buf, embed_word cap, embed_u32 timeout_ms)
{
    embed_word total = 0;
    embed_u32 start = protocore_millis();
    while (protocore_millis() - start < timeout_ms && total + 1 < cap)
    {
        if (protocore_client_available(g_scope_cid) == 0)
        {
            pcdelay(2);
            continue;
        }
        embed_word n = protocore_client_read(g_scope_cid, (embed_u8 *)buf + total, cap - 1 - total);
        total += n;
        if (n && buf[total - 1] == '\n')
        {
            break;
        }
    }
    buf[total] = '\0';
    return total;
}

/** @brief Read an IEEE 488.2 arbitrary block (#<n><len><data>) into buf; *data points into buf. */
static bool scpi_read_block(embed_u8 *buf, embed_word cap, const embed_u8 **data, embed_word *data_len,
                            embed_u32 timeout_ms)
{
    embed_word total = 0;
    embed_u32 start = protocore_millis();
    while (protocore_millis() - start < timeout_ms && total < cap)
    {
        if (protocore_client_available(g_scope_cid) == 0)
        {
            pcdelay(2);
            continue;
        }
        total += protocore_client_read(g_scope_cid, buf + total, cap - total);
        embed_word consumed = 0;
        if (protocore_scpi_parse_block(buf, total, data, data_len, &consumed))
        {
            return true;
        }
    }
    return false;
}

static bool scpi_query_number(const char *header, double *out)
{
    if (!scpi_send(header, nullptr, 0))
    {
        return false;
    }
    char line[64];
    embed_word n = scpi_read_line(line, EMBED_SIZEOF(line), 2000);
    return n && protocore_scpi_parse_number(line, n, out);
}

/** @brief Block up to timeout_ms, and poll *OPC? until the scope finishes an armed acquisition. */
static bool scpi_wait_opc(embed_u32 timeout_ms)
{
    const char *opc = protocore_scpi_common(ScpiCommon::SCPI_OPC_Q);
    embed_u32 start = protocore_millis();
    while (protocore_millis() - start < timeout_ms)
    {
        if (!scpi_send(opc, nullptr, 0))
        {
            return false;
        }
        char line[16];
        embed_word n = scpi_read_line(line, EMBED_SIZEOF(line), 500);
        bool v = false;
        if (n && protocore_scpi_parse_bool(line, n, &v) && v)
        {
            return true;
        }
        pcdelay(20);
    }
    return false;
}

static embed_u8 g_wave_buf[16384]; // one pulled record (payload cap; grow if your scope's :WAV:POINts is larger)

static void pull_one_record()
{
    if (!scope_link())
    {
        return;
    }

    const char *args[] = {SCPI_CHANNEL};
    scpi_send(SCPI_WAVE_SOURCE, args, 1);
    const char *fmt[] = {"BYTE"};
    scpi_send(SCPI_WAVE_FORMAT, fmt, 1);

#if WITH_TRIGGER
    scpi_send(SCPI_ARM_SINGLE, nullptr, 0);
    if (!scpi_wait_opc(5000))
    {
        return; // acquisition never completed within budget - try again next loop
    }
#endif

    double x_inc = 0, y_inc = 1, y_or = 0;
    scpi_query_number(SCPI_WAVE_XINC_Q, &x_inc);
    scpi_query_number(SCPI_WAVE_YINC_Q, &y_inc);
    scpi_query_number(SCPI_WAVE_YORIGIN_Q, &y_or);

    scpi_send(SCPI_WAVE_DATA_Q, nullptr, 0);
    const embed_u8 *data = nullptr;
    embed_word data_len = 0;
    if (!scpi_read_block(g_wave_buf, EMBED_SIZEOF(g_wave_buf), &data, &data_len, 8000))
    {
        return;
    }

    // The scope already did its own pre/post-trigger acquisition. Report the whole record as post-trigger. Here
    // pretrigger_samples=0 means that the split already occurred upstream. It does not mean that no pre-roll exists.
    // The own :TIMebase:POSition of the scope puts the trigger in the record.
    send_window(DAQ_FRONTEND_SCPI_SCOPE, g_trace_id++, data, (embed_u32)data_len,
                /*pretrigger_samples=*/0, /*sample_bytes=*/1, /*channel_count=*/1, (float)x_inc,
                /*sample_rate_hz=*/0.0f, (float)y_inc, (float)y_or, /*assembly_ns=*/0);
}

void setup()
{
    Serial.begin(115200);
    delay(300);
    wifi_connect();

    if (scope_link())
    {
        char idn[96];
        protocore_scpi_build(idn, EMBED_SIZEOF(idn), protocore_scpi_common(ScpiCommon::SCPI_IDN_Q), nullptr, 0);
        protocore_client_send(g_scope_cid, idn,
                              EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (idn), .cap = MMGR_CARCER_MAX));
        char reply[96];
        scpi_read_line(reply, EMBED_SIZEOF(reply), 2000);
        Serial.printf("[+] Scope *IDN?: %s\n", reply);
    }
    else
    {
        Serial.println("[-] Could not reach the scope's SCPI-RAW port yet; will keep retrying");
    }
}

void loop()
{
    pull_one_record();
#if !WITH_TRIGGER
    pcdelay(20); // free-run: pace the poll, and do not overload the SCPI parser of the scope
#endif
}

#else // DAQ_FRONTEND_ADC_DMA

// ════════════════════════════════════════════════════════════════════════════════════════
// Front end: raw high-speed ADC (any sub-GSPS part - see adc_profiles.h) via mmgr/dma +
// trace_capture. It holds arbitrary ms of data in a ring, and flushes on a trigger. The pre/post
// split below has its size in MILLISECONDS, and the code converts it to samples at DAQ_SAMPLE_RATE_HZ.
//
// DAQ_SAMPLE_RATE_HZ is intentionally NOT DAQ_ADC_MAX_SAMPLE_RATE_HZ. The silicon maximum of the ADC (tens of MSPS) is
// the sample rate of the OWN block RAM of the FPGA/CPLD front end. One millisecond of that on the ESP32 (tens of
// thousands of samples) usually does not fit internal SRAM. There is also no reason for it, because the FPGA/CPLD
// already IS a pre/post-trigger ring at full rate.
//
// DAQ_SAMPLE_RATE_HZ here is the rate of the own ring of THIS node. That is a decimated/subsampled tap off the ADC (a
// common front-end feature), or a real lower-rate serial DAQ source.
//
// Your front end can capture the whole burst upstream, and only drain it to the ESP32. Then skip the ring role of
// trace_capture. Call protocore_tc_trigger() one time, then protocore_tc_feed() the drained burst as it arrives. Set
// posttrigger_samples = the burst length, and pretrigger_samples = 0. The API supports both.

#include "adc_profiles.h"

#define TRIGGER_PIN 4
#define AD9238_CS_PIN 5
#ifndef DAQ_PRETRIGGER_MS
#if DAQ_ADC_INTERNAL_POLLED
#define DAQ_PRETRIGGER_MS 20.0f // "capture what happened right before the sound" - a real lead-in
#else
#define DAQ_PRETRIGGER_MS 2.0f
#endif
#endif
#ifndef DAQ_POSTTRIGGER_MS
#if DAQ_ADC_INTERNAL_POLLED
#define DAQ_POSTTRIGGER_MS 200.0f // long enough to hold a whole click/clunk/coil-whine burst
#else
#define DAQ_POSTTRIGGER_MS 6.0f
#endif
#endif
#ifndef DAQ_SAMPLE_RATE_HZ
#if DAQ_ADC_INTERNAL_POLLED
#define DAQ_SAMPLE_RATE_HZ 20000.0f // a paced analogRead() poll rate - well in the audio band
#else
#define DAQ_SAMPLE_RATE_HZ 2000000.0f // this node's own ring rate (decimated tap or a slower serial DAQ) - see above
#endif
#endif
#ifndef DAQ_VREF_VOLTS
#define DAQ_VREF_VOLTS 2.0f // internal reference full-scale (datasheet-typical; confirm your part)
#endif
#ifndef FRONTEND_GAIN_LINEAR
#define FRONTEND_GAIN_LINEAR 1.0f // fold your conditioning amp's fixed gain in here if it has no VGA control
#endif
#define DAQ_PRETRIGGER_SAMPLES ((embed_u32)(DAQ_PRETRIGGER_MS * 0.001f * DAQ_SAMPLE_RATE_HZ))
#define DAQ_POSTTRIGGER_SAMPLES ((embed_u32)(DAQ_POSTTRIGGER_MS * 0.001f * DAQ_SAMPLE_RATE_HZ))
static const float Y_INCREMENT =
    (DAQ_VREF_VOLTS / (float)DAQ_ADC_FULL_SCALE_CODES) / FRONTEND_GAIN_LINEAR; // volts/code

static_assert((embed_u32)DAQ_PRETRIGGER_SAMPLES + (embed_u32)DAQ_POSTTRIGGER_SAMPLES <= PROTOCORE_TC_MAX_WINDOW_SAMPLES,
              "DAQ_PRETRIGGER_MS + DAQ_POSTTRIGGER_MS at DAQ_SAMPLE_RATE_HZ must fit PROTOCORE_TC_MAX_WINDOW_SAMPLES "
              "(raise PROTOCORE_TC_MAX_WINDOW_SAMPLES, or shrink the ms window / sample rate)");

static void on_window(const protocore_tc_window *w, void *)
{
    embed_u32 cpu_mhz = getCpuFrequencyMhz();
    embed_u32 ns = protocore_cycles_to_ns(w->assembly_cycles, cpu_mhz);
    send_window(DAQ_FRONTEND_ADC_DMA, w->trace_id, (const embed_u8 *)w->samples, w->n_samples, w->pretrigger_samples,
                /*sample_bytes=*/2, /*channel_count=*/1, /*x_increment_s=*/0.0f, DAQ_SAMPLE_RATE_HZ, Y_INCREMENT,
                /*y_origin=*/0.0f, ns);
}

#if !DAQ_ADC_INTERNAL_POLLED
// ── DMA-drained ingest (AD9226/AD9238-class front end over SPI/UART DMA) ──────────────────

// dma_msg must fit PROTOCORE_PQ_ITEM_SIZE, and platformio.ini keeps the two in sync. The DMA-complete ISR copies the
// bytes of the ping-pong buffer that it just filled here. See dma.h: a deferred consumer cannot keep the pointer of the
// event. Thus this copy must occur in the ISR callback itself.
struct dma_msg
{
    embed_u16 len;
    embed_u8 bytes[PROTOCORE_DMA_BUF_SIZE];
};
union pq_item {
    dma_msg msg;
    embed_u8 raw[PROTOCORE_PQ_ITEM_SIZE];
};
static_assert(EMBED_SIZEOF(pq_item) <= PROTOCORE_PQ_ITEM_SIZE, "dma_msg must fit PROTOCORE_PQ_ITEM_SIZE");

// Runs in the high-priority task of the DMA lane, and not in the ISR. Thus the samples_be16 -> uint16 unpack + feed()
// is safe here. protocore_tc_feed() is O(n) bounded, and ISR-safe. Thus a direct call from on_dma_complete() is also
// legal. The route through the preempt queue keeps the ISR to the tiny memcpy that the own docs of the library call
// for.
static void on_dma_frame(const void *item, void *)
{
    const dma_msg *m = &((const pq_item *)item)->msg;
    embed_u16 samples[PROTOCORE_DMA_BUF_SIZE / 2];
    embed_u16 n = m->len / 2;
    for (embed_u16 i = 0; i < n; i++)
    {
        samples[i] = (embed_u16)(m->bytes[2 * i] | (m->bytes[2 * i + 1] << 8)); // little-endian 12-bit-in-16 codes
    }
    protocore_tc_feed(samples, n);
}

static void on_dma_complete(const protocore_dma_event *ev, void *)
{
    if (ev->dir != protocore_dma_dir::PROTOCORE_DMA_RX)
    {
        return;
    }
    pq_item item;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&item), .bytes = (EMBED_SIZEOF(item)), .val = (embed_u8)(0));
    embed_u16 n = (ev->len < EMBED_SIZEOF(item.msg.bytes)) ? ev->len : EMBED_SIZEOF(item.msg.bytes);
    item.msg.len = n;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (item.msg.bytes), .src = (ev->data),
               .bytes = (n)); // must copy now - ev->data is only valid until the next completion
    protocore_pq_post_lane_from_isr(protocore_pq_lane::PROTOCORE_PQ_LANE_DMA, &item);
}

void IRAM_ATTR on_trigger_isr()
{
    protocore_tc_trigger();
}

#else // DAQ_ADC_INTERNAL_POLLED
// ── Internal-ADC polled ingest (no external chip - a $1-2 piezo/electret mic on one pin) ──
//
// No DMA peripheral to drive, because analogRead() is a single-shot conversion that blocks. Thus a dedicated task sets
// its own pace to DAQ_SAMPLE_RATE_HZ, and calls protocore_tc_feed() one sample at a time.
//
// Beside or in place of the external GPIO trigger, a moving-RMS amplitude trigger arms the capture. It arms at the
// instant that the input gets louder than the ambient noise floor. Thus a capture of a sound needs no external hardware
// trigger line. That is the purpose of this front end.

#ifndef AUDIO_ADC_PIN
#define AUDIO_ADC_PIN 34 // an ADC1 input pin (ADC1 stays available with WiFi active; ADC2 does not)
#endif
#ifndef AUDIO_AUTO_TRIGGER
#define AUDIO_AUTO_TRIGGER 1 // 1 = rolling-RMS amplitude trigger; 0 = external GPIO trigger only
#endif
#ifndef AUDIO_RMS_WINDOW
#define AUDIO_RMS_WINDOW 32 // samples averaged for the moving RMS envelope
#endif
#ifndef AUDIO_TRIGGER_MARGIN_CODES
#define AUDIO_TRIGGER_MARGIN_CODES 80.0f // RMS must rise this many codes above the learned floor to arm
#endif

void IRAM_ATTR on_trigger_isr()
{
    protocore_tc_trigger();
}

static void audio_poll_task(void *)
{
    pinMode(AUDIO_ADC_PIN, INPUT);
    const embed_u32 period_us = (embed_u32)(1000000.0f / DAQ_SAMPLE_RATE_HZ);

    float rms_floor = 0.0f; // a slow estimate of the ambient noise floor
    float sq_accum = 0.0f;  // sum of squared deviations over the current moving window
    embed_u16 window_n = 0;
    bool floor_seeded = false;

    embed_u32 next_us = micros();
    for (;;)
    {
        embed_u16 code = (embed_u16)analogRead(AUDIO_ADC_PIN); // 0..4095 on the ESP32's 12-bit ADC
        protocore_tc_feed(&code, 1);

#if AUDIO_AUTO_TRIGGER
        float centered = (float)code - (DAQ_ADC_FULL_SCALE_CODES / 2.0f);
        sq_accum += centered * centered;
        window_n++;
        if (window_n >= AUDIO_RMS_WINDOW)
        {
            float rms = sqrtf(sq_accum / window_n);
            sq_accum = 0.0f;
            window_n = 0;
            if (!floor_seeded)
            {
                rms_floor = rms;
                floor_seeded = true;
            }
            else if (rms > rms_floor + AUDIO_TRIGGER_MARGIN_CODES && !protocore_tc_capturing())
            {
                protocore_tc_trigger();
            }
            else if (!protocore_tc_capturing())
            {
                rms_floor = 0.98f * rms_floor + 0.02f * rms; // track slow ambient drift, not the event itself
            }
        }
#endif

        next_us += period_us;
        embed_i32 remaining = (embed_i32)(next_us - micros());
        if (remaining > 0)
        {
            delayMicroseconds((embed_u32)remaining); // pace only - this is not a DMA-grade deterministic clock
        }
    }
}
#endif // DAQ_ADC_INTERNAL_POLLED

#if DAQ_ADC_HAS_SPI_CONFIG
/** @brief Configure the SPI control port of the AD9238: power up, offset binary, no test pattern.
 *         Then read back the power-down register, to confirm that the SPI link works. This is
 *         real SPI I/O (the Arduino SPI library). The bulk DMA sample path below is different. It
 *         stays on the shipped ingress/egress simulator until a real protocore_dma_hw_* backend
 *         exists and passes a hardware test (docs/KNOWN_LIMITATIONS.md). */
static bool ad9238_bringup()
{
    SPI.begin();
    pinMode(AD9238_CS_PIN, OUTPUT);
    digitalWrite(AD9238_CS_PIN, HIGH);
    SPISettings settings(1000000, MSBFIRST, SPI_MODE0); // config port only - well under any SCLK max

    auto xfer = [&](const embed_u8 *out, embed_word n, embed_u8 *in) {
        SPI.beginTransaction(settings);
        digitalWrite(AD9238_CS_PIN, LOW);
        for (embed_word i = 0; i < n; i++)
        {
            embed_u8 rx = SPI.transfer(out[i]);
            if (in)
            {
                in[i] = rx;
            }
        }
        digitalWrite(AD9238_CS_PIN, HIGH);
        SPI.endTransaction();
    };

    embed_u8 buf[3];
    protocore_ad9238_build_write((embed_u16)Ad9238Reg::AD9238_REG_POWER_DOWN, 0x00, buf,
                                 EMBED_SIZEOF(buf)); // 0 = powered up
    xfer(buf, EMBED_SIZEOF(buf), nullptr);
    protocore_ad9238_build_write((embed_u16)Ad9238Reg::AD9238_REG_OUTPUT_MODE,
                                 (embed_u8)Ad9238OutputFormat::AD9238_FORMAT_OFFSET_BINARY, buf, EMBED_SIZEOF(buf));
    xfer(buf, EMBED_SIZEOF(buf), nullptr);
    protocore_ad9238_build_write((embed_u16)Ad9238Reg::AD9238_REG_TEST_IO, (embed_u8)Ad9238TestPattern::AD9238_TEST_OFF,
                                 buf, EMBED_SIZEOF(buf));
    xfer(buf, EMBED_SIZEOF(buf), nullptr);
    embed_u8 xfer_buf[3];
    protocore_ad9238_build_transfer(xfer_buf, EMBED_SIZEOF(xfer_buf)); // latch the shadowed writes above
    xfer(xfer_buf, EMBED_SIZEOF(xfer_buf), nullptr);

    embed_u8 rd[3] = {0, 0, 0};
    embed_u8 rd_hdr[2];
    protocore_ad9238_build_read((embed_u16)Ad9238Reg::AD9238_REG_POWER_DOWN, rd_hdr, EMBED_SIZEOF(rd_hdr));
    embed_u8 tx3[3] = {rd_hdr[0], rd_hdr[1], 0x00};
    xfer(tx3, 3, rd);
    return rd[2] == 0x00; // read back what we wrote (powered up)
}
#else
/** @brief The selected DAQ_ADC_PROFILE has no SPI port, for example AD9226, with pure parallel
 *         output. Its datasheet says that it needs no software configuration. Nothing to start. */
static bool ad9238_bringup()
{
    return true;
}
#endif // DAQ_ADC_HAS_SPI_CONFIG

void setup()
{
    Serial.begin(115200);
    delay(300);
    wifi_connect();

#if DAQ_ADC_HAS_SPI_CONFIG
    bool ad9238_ok = ad9238_bringup();
    Serial.printf("[%c] AD9238 SPI config-port bring-up (write/read-back)\n", ad9238_ok ? '+' : '-');
#else
    Serial.println("[*] Selected ADC profile has no SPI config port - nothing to bring up");
#endif
    // Pipeline latency is in the ADC's OWN encode-clock domain (DAQ_ADC_MAX_SAMPLE_RATE_HZ),
    // not this node's ring rate (DAQ_SAMPLE_RATE_HZ) - see the two clock domains note above.
    Serial.printf("[*] ADC pipeline latency: %d encode cycles (%.1f ns @ %.1f MSPS) - the burst-capture\n",
                  DAQ_ADC_PIPELINE_LATENCY_SAMPLES,
                  (double)DAQ_ADC_PIPELINE_LATENCY_SAMPLES * 1e9 / DAQ_ADC_MAX_SAMPLE_RATE_HZ,
                  DAQ_ADC_MAX_SAMPLE_RATE_HZ / 1e6);
    Serial.println("    front end should shift its trigger index back by this much before draining.");

    protocore_tc_config tc = {};
    tc.pretrigger_samples = DAQ_PRETRIGGER_SAMPLES;
    tc.posttrigger_samples = DAQ_POSTTRIGGER_SAMPLES;
    tc.sink = on_window;
    if (!protocore_tc_begin(&tc))
    {
        Serial.println("[-] trace_capture begin() failed - check PROTOCORE_TC_MAX_WINDOW_SAMPLES sizing");
        return;
    }

#if !DAQ_ADC_INTERNAL_POLLED
    protocore_pq_config pq = {};
    pq.handler = on_dma_frame;
    pq.priority = 0; // lane default (DMA lane ranks above the user lane)
    pq.core = 1;
    pq.name = "daq_rx";
    if (!protocore_pq_start_lane(protocore_pq_lane::PROTOCORE_PQ_LANE_DMA, &pq))
    {
        Serial.println("[-] preempt queue DMA lane failed to start");
        return;
    }

    protocore_dma_config ch = {};
    ch.channel = 0;
    ch.periph = protocore_dma_periph::PROTOCORE_DMA_SPI; // swap to PROTOCORE_DMA_UART for a serial DAQ stream
    ch.loopback = false;
    ch.on_complete = on_dma_complete;
    if (!protocore_dma_open(&ch))
    {
        Serial.println("[-] dma channel failed to open");
        return;
    }

    pinMode(TRIGGER_PIN, INPUT_PULLUP);
    attachInterrupt(digitalPinToInterrupt(TRIGGER_PIN), on_trigger_isr, RISING);

    Serial.println("[*] armed: DMA ingest -> preempt queue -> trace_capture -> network egress");
#if PROTOCORE_DMA_SIMULATE
    Serial.println("[*] PROTOCORE_DMA_SIMULATE=1 (the shipped, tested backend) - wire protocore_dma_hw_* for real");
    Serial.println("    silicon once bench-verified; see docs/KNOWN_LIMITATIONS.md.");
#endif
#else // DAQ_ADC_INTERNAL_POLLED
    pinMode(TRIGGER_PIN, INPUT_PULLUP);
    attachInterrupt(digitalPinToInterrupt(TRIGGER_PIN), on_trigger_isr, RISING);

    xTaskCreatePinnedToCore(audio_poll_task, "audio_poll", 4096, nullptr, 3, nullptr, 1);
    Serial.printf("[*] armed: analogRead(pin %d) @ %.0f Hz -> trace_capture -> network egress\n", AUDIO_ADC_PIN,
                  DAQ_SAMPLE_RATE_HZ);
#if AUDIO_AUTO_TRIGGER
    Serial.println("    auto-trigger: arms on a rolling-RMS rise over the learned ambient floor");
    Serial.println("    (plus the external GPIO trigger below, if you also wire one).");
#endif
#endif // DAQ_ADC_INTERNAL_POLLED
}

void loop()
{
#if !DAQ_ADC_INTERNAL_POLLED
    protocore_dma_poll(); // no-op on real silicon (ISRs drive it there); steps the simulator otherwise
#endif

    static embed_u32 last_stats = 0;
    if (protocore_millis() - last_stats > 5000)
    {
        last_stats = protocore_millis();
        protocore_tc_stats st;
        protocore_tc_get_stats(&st);
        g_windows_dropped_total = st.triggers_dropped + st.samples_dropped;
        Serial.printf("[stats] windows=%u triggers_dropped=%u samples_dropped=%u\n", (unsigned)st.windows_completed,
                      (unsigned)st.triggers_dropped, (unsigned)st.samples_dropped);
    }
}

#endif // DAQ_FRONTEND
