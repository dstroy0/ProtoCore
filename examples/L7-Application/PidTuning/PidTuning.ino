// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file PidTuning.ino
 * @brief PID control loop + the offline-tuning workflow (PROTOCORE_ENABLE_CONTROL).
 *
 * Shows the whole services/system/control tuning loop end to end:
 *   1. run a PID (`pid_update`) at a fixed rate against a plant,
 *   2. record each step (setpoint / measurement / output) into a buffer,
 *   3. serve the run as a CSV log at GET /log.csv, and
 *   4. feed that log to tools/pid_tune.py, which identifies the plant, simulates
 *      candidate Kp/Ki/Kd, and suggests better gains - then you edit KP/KI/KD
 *      below and re-flash.
 *
 * So it runs on ANY ESP32 with no extra hardware, the "plant" here is a simulated
 * first-order process. To tune a REAL loop, replace plant_read()/plant_write()
 * with your sensor read + actuator write (an ADC + an LEDC PWM, a dshot ESC, a
 * services/fieldbus/cia402 drive's actual velocity + target, ...); everything else is the same.
 *
 *   curl http://<ip>/log.csv > run.csv
 *   python tools/pid_tune.py run.csv --autotune --png tune.png
 *
 * Build flag (platformio.ini):  build_flags = -DPROTOCORE_ENABLE_CONTROL=1
 */

#define PROTOCORE_ENABLE_CONTROL 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/system/control/control.h"

static embed_u8 control_work[16]; // the borrow an entry takes; Control never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// --- the gains you tune (edit these from pid_tune.py's suggestion, then re-flash) ---
static const float KP = 1.5f;
static const float KI = 4.0f;
static const float KD = 0.05f;
static const float OUT_MIN = 0.0f;
static const float OUT_MAX = 50.0f;
static const embed_u32 PERIOD_MS = 20; // 50 Hz control rate

static Pid pid;

// Recorded run (BSS): the first LOG_N control steps after boot / GET /reset.
#define LOG_N 400
static float g_t[LOG_N];
static float g_sp[LOG_N];
static float g_meas[LOG_N];
static float g_out[LOG_N];
static float g_dt[LOG_N];
static int g_count = 0;

// --- the plant. Replace these two with your real sensor + actuator to tune live hardware. ---
static float sim_y = 0.0f;
static float plant_read()
{
    return sim_y; // e.g. analogRead(PIN) scaled to engineering units
}
static void plant_write(float u, float dt)
{
    const float K = 2.0f, tau = 0.5f;    // first-order lag: y' = (K*u - y)/tau
    sim_y += (K * u - sim_y) / tau * dt; // e.g. ledcWrite(CH, (int)u)
}

static float setpoint_now(embed_u32 ms)
{
    return ((ms / 2000) & 1) ? 10.0f : 0.0f; // a 0.25 Hz square wave -> a step to tune against
}

// --- CSV log source for GET /log.csv (self-describing: a `# pid ...` metadata line the tuner
//     reads for the baseline gains + limits, then the CONTROL_LOG_HEADER columns, then rows). ---
struct LogCtx
{
    int i;
};
static embed_word log_source(embed_u8 *buf, embed_word cap, void *vctx)
{
    LogCtx *c = (LogCtx *)vctx;
    int s = c->i++;
    if (s == 0)
    {
        return (embed_word)([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("# pid kp=") - 1u), "# pid kp="}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" ki=") - 1u), " ki="}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" kd=") - 1u), " kd="}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" out_min=") - 1u), " out_min="}, {MMGR_FK_FIX, 1u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" out_max=") - 1u), " out_max="}, {MMGR_FK_FIX, 1u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" dt=") - 1u), " dt="}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VFIX((double)(KP)), MMGR_VFIX((double)(KI)), MMGR_VFIX((double)(KD)), MMGR_VFIX((double)(OUT_MIN)), MMGR_VFIX((double)(OUT_MAX)), MMGR_VFIX((double)(PERIOD_MS / 1000.0f))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (embed_word)(cap), .spec = spec, .vals = values, .nvals = 6u); }());
    }
    if (s == 1)
    {
        return (embed_word)([&]() -> int { static const mmgr_field spec[] = {MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(CONTROL_LOG_HEADER))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (embed_word)(cap), .spec = spec, .vals = values, .nvals = 1u); }());
    }
    int idx = s - 2;
    if (idx >= g_count)
    {
        return 0; // done
    }
    return (embed_word)([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",") - 1u), ","}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",") - 1u), ","}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",") - 1u), ","}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",") - 1u), ","}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n") - 1u), "\n"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VFIX((double)(g_t[idx])), MMGR_VFIX((double)(g_sp[idx])), MMGR_VFIX((double)(g_meas[idx])), MMGR_VFIX((double)(g_out[idx])), MMGR_VFIX((double)(g_dt[idx]))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)((char *)buf), .cap = (embed_word)(cap), .spec = spec, .vals = values, .nvals = 5u); }());
}

static LogCtx s_log_ctx; // must outlive the chunked response

void handle_log(embed_u8 slot, HttpReq *)
{
    s_log_ctx.i = 0;
    send_chunked(slot, 200, "text/csv", log_source, &s_log_ctx);
}

void handle_reset(embed_u8 slot, HttpReq *)
{
    g_count = 0;
    ControlV.pid_reset_args.p = &pid;
    Control.pid_reset(control_work);
    sim_y = 0.0f;
    send_text(slot, 200, "text/plain", "recording restarted\n");
}

void handle_root(embed_u8 slot, HttpReq *)
{
    char page[512];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("PID tuning demo\n\ngains: Kp=") - 1u), "PID tuning demo\n\ngains: Kp="}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" Ki=") - 1u), " Ki="}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" Kd=") - 1u), " Kd="}, {MMGR_FK_FIX, 4u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("  (rate ") - 1u), "  (rate "}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" Hz)\nstate: setpoint=") - 1u), " Hz)\nstate: setpoint="}, {MMGR_FK_FIX, 3u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" measurement=") - 1u), " measurement="}, {MMGR_FK_FIX, 3u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" output=") - 1u), " output="}, {MMGR_FK_FIX, 3u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("  samples=") - 1u), "  samples="}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("/") - 1u), "/"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\n\ntune it:\n  curl http://<ip>/log.csv > run.csv\n  python tools/pid_tune.py run.csv --autotune --png tune.png\nthen edit KP/KI/KD, re-flash, and GET /reset to record a fresh run.\n") - 1u), "\n\ntune it:\n  curl http://<ip>/log.csv > run.csv\n  python tools/pid_tune.py run.csv --autotune --png tune.png\nthen edit KP/KI/KD, re-flash, and GET /reset to record a fresh run.\n"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VFIX((double)(KP)), MMGR_VFIX((double)(KI)), MMGR_VFIX((double)(KD)), MMGR_VU64((embed_u64)(1000UL / PERIOD_MS)), MMGR_VFIX((double)(g_count ? g_sp[g_count - 1] : 0.0f)), MMGR_VFIX((double)(g_count ? g_meas[g_count - 1] : 0.0f)), MMGR_VFIX((double)(g_count ? g_out[g_count - 1] : 0.0f)), MMGR_VI64((embed_i64)(g_count)), MMGR_VI64((embed_i64)(LOG_N))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(page), .cap = (embed_word)(EMBED_SIZEOF(page)), .spec = spec, .vals = values, .nvals = 9u); }());
    send_text(slot, 200, "text/plain", page);
}

void setup()
{
    Serial.begin(115200);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    ControlV.pid_init_args.p = &pid;
    ControlV.pid_init_args.kp = KP;
    ControlV.pid_init_args.ki = KI;
    ControlV.pid_init_args.kd = KD;
    Control.pid_init(control_work);
    ControlV.pid_set_output_limits_args.p = &pid;
    ControlV.pid_set_output_limits_args.lo = OUT_MIN;
    ControlV.pid_set_output_limits_args.hi = OUT_MAX;
    Control.pid_set_output_limits(control_work);
    ControlV.pid_set_rate_args.p = &pid; // fixed rate -> pid_update_fixed() skips the /dt divide
    ControlV.pid_set_rate_args.dt = PERIOD_MS * 0.001f;
    Control.pid_set_rate(control_work);

    on_http("/", HTTP_GET, handle_root);
    on_http("/log.csv", HTTP_GET, handle_log);
    on_http("/reset", HTTP_GET, handle_reset);
    begin_http(80, EMBED_NULL);
    Serial.println("GET /log.csv to capture the run for tools/pid_tune.py");
}

void loop()
{
    handle();

    static embed_u32 last = 0;
    embed_u32 now = millis();
    if (now - last < PERIOD_MS)
    {
        return;
    }
    float dt = PERIOD_MS * 0.001f; // fixed rate; * 0.001f, not / 1000.0f (a float divide is a __divsf3 call)
    last = now;

    float sp = setpoint_now(now);
    float meas = plant_read();
    float u = pid_update_fixed(&pid, sp, meas); // no per-tick /dt divide (rate cached in setup)
    plant_write(u, dt);

    if (g_count < LOG_N)
    {
        int i = g_count++;
        g_t[i] = now / 1000.0f;
        g_sp[i] = sp;
        g_meas[i] = meas;
        g_out[i] = u;
        g_dt[i] = dt;
    }
}
