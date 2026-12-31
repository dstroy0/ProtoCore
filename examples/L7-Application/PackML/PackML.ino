// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file PackML.ino
 * @brief PackML / OMAC machine state model over HTTP - a packaging machine that runs the ISA-TR88.00.02
 *        state machine and surfaces its PackTags so a line controller / HMI can observe and command it
 *        (PROTOCORE_ENABLE_PACKML).
 *
 * services/machine_tool/packml is a pure, fixed-BSS state engine + owned PackTags service; this sketch drives it as a
 * simulated machine and exposes it over the library's HTTP server:
 *
 *   GET /packml            -> the live Status/Admin PackTags as JSON (StateCurrent + name, UnitMode,
 *                             MachSpeedActual, ProdProcessedCount / ProdDefectiveCount, the timers)
 *   GET /packml/<command>  -> apply a control command: reset | start | stop | hold | unhold | suspend |
 *                             unsuspend | abort | clear | complete   (returns the resulting state)
 *
 * The loop auto-advances the transient "acting" states (Starting -> Execute, Aborting -> Aborted, ...)
 * after a short dwell, the way a real machine's State-Complete would, and produces a unit every second
 * while in Execute. Point a browser at http://<device-ip>/packml, then drive it with the command routes.
 *
 * Build flags (platformio.ini):  build_flags = -DPROTOCORE_ENABLE_PACKML=1
 */

#define PROTOCORE_ENABLE_PACKML 1

#include "protocore.h" // library entry header (also sets the src/ include root)
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/machine_tool/packml/packml.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static const embed_u32 ACTING_DWELL_MS = 800; // how long a transient state "takes" in this simulation

// GET /packml -> the live PackTags as JSON.
static void handle_status(embed_u8 slot, HttpReq *req)
{
    (void)req;
    PackMlStatus st;
    protocore_packml_svc_status(&st);
    char body[256];
    int n = ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"stateCurrent\":") - 1u), "{\"stateCurrent\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"state\":\"") - 1u), ",\"state\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"unitMode\":") - 1u), "\",\"unitMode\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"machSpeedActual\":") - 1u), ",\"machSpeedActual\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, 1u, "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"prodProcessedCount\":") - 1u), ",\"prodProcessedCount\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"prodDefectiveCount\":") - 1u), ",\"prodDefectiveCount\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"stateCurrentTimeMs\":") - 1u), ",\"stateCurrentTimeMs\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"accTimeSinceResetMs\":") - 1u), ",\"accTimeSinceResetMs\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned)st.state_current)), MMGR_VSTR((const char *)(protocore_packml_state_name(st.state_current))), MMGR_VU64((embed_u64)((unsigned)st.unit_mode_current)), MMGR_VU64(st.mach_speed_milli / 1000u), MMGR_VU64(st.mach_speed_milli / 100u % 10u), MMGR_VU64((embed_u64)((unsigned long)st.prod_processed)), MMGR_VU64((embed_u64)((unsigned long)st.prod_defective)), MMGR_VU64((embed_u64)((unsigned long)st.state_current_ms)), MMGR_VU64((embed_u64)((unsigned long)st.acc_time_since_reset_ms))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 9u); }());
    if (n < 0)
    {
        n = 0;
    }
    send_bin(slot, 200, "application/json", (const embed_u8 *)body, (embed_word)n);
}

// Apply a command and answer with the resulting state name.
static void apply(embed_u8 slot, PackMlCommand cmd)
{
    bool ok = protocore_packml_svc_command(cmd);
    char body[96];
    int n = ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"accepted\":") - 1u), "{\"accepted\":"}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"state\":\"") - 1u), ",\"state\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(ok ? "true" : "false")), MMGR_VSTR((const char *)(protocore_packml_state_name(protocore_packml_svc_state())))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 2u); }());
    send_bin(slot, ok ? 200 : 409, "application/json", (const embed_u8 *)body, (embed_word)(n < 0 ? 0 : n));
}

static void h_reset(embed_u8 s, HttpReq *r)
{
    (void)r;
    apply(s, PACK_ML_COMMAND_RESET);
}
static void h_start(embed_u8 s, HttpReq *r)
{
    (void)r;
    apply(s, PACK_ML_COMMAND_START);
}
static void h_stop(embed_u8 s, HttpReq *r)
{
    (void)r;
    apply(s, PACK_ML_COMMAND_STOP);
}
static void h_hold(embed_u8 s, HttpReq *r)
{
    (void)r;
    apply(s, PACK_ML_COMMAND_HOLD);
}
static void h_unhold(embed_u8 s, HttpReq *r)
{
    (void)r;
    apply(s, PACK_ML_COMMAND_UNHOLD);
}
static void h_suspend(embed_u8 s, HttpReq *r)
{
    (void)r;
    apply(s, PACK_ML_COMMAND_SUSPEND);
}
static void h_unsuspend(embed_u8 s, HttpReq *r)
{
    (void)r;
    apply(s, PACK_ML_COMMAND_UNSUSPEND);
}
static void h_abort(embed_u8 s, HttpReq *r)
{
    (void)r;
    apply(s, PACK_ML_COMMAND_ABORT);
}
static void h_clear(embed_u8 s, HttpReq *r)
{
    (void)r;
    apply(s, PACK_ML_COMMAND_CLEAR);
}

// End the production run: Execute -> Completing.
static void h_complete(embed_u8 s, HttpReq *r)
{
    (void)r;
    bool ok = protocore_packml_svc_complete_run();
    char body[96];
    int n = ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"accepted\":") - 1u), "{\"accepted\":"}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"state\":\"") - 1u), ",\"state\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(ok ? "true" : "false")), MMGR_VSTR((const char *)(protocore_packml_state_name(protocore_packml_svc_state())))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 2u); }());
    send_bin(s, ok ? 200 : 409, "application/json", (const embed_u8 *)body, (embed_word)(n < 0 ? 0 : n));
}

void setup()
{
    Serial.begin(115200);
    delay(300);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("PackML machine at http://%u.%u.%u.%u/packml\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2],
                  PhysicalV.ip[3]);

    protocore_packml_svc_init(PACK_ML_MODE_PRODUCING);
    protocore_packml_svc_set_speed(120000u); // 120 units/min commanded

    on_http("/packml", HTTP_GET, handle_status);
    on_http("/packml/reset", HTTP_GET, h_reset);
    on_http("/packml/start", HTTP_GET, h_start);
    on_http("/packml/stop", HTTP_GET, h_stop);
    on_http("/packml/hold", HTTP_GET, h_hold);
    on_http("/packml/unhold", HTTP_GET, h_unhold);
    on_http("/packml/suspend", HTTP_GET, h_suspend);
    on_http("/packml/unsuspend", HTTP_GET, h_unsuspend);
    on_http("/packml/abort", HTTP_GET, h_abort);
    on_http("/packml/clear", HTTP_GET, h_clear);
    on_http("/packml/complete", HTTP_GET, h_complete);
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();

    // Simulate the machine finishing each transient action: an acting state auto-advances after a dwell.
    static embed_u32 acting_since = 0;
    if (protocore_packml_is_acting(protocore_packml_svc_state()))
    {
        if (acting_since == 0)
        {
            acting_since = millis();
        }
        else if (millis() - acting_since >= ACTING_DWELL_MS)
        {
            protocore_packml_svc_state_complete();
            acting_since = 0;
        }
    }
    else
    {
        acting_since = 0;
    }

    // Produce one unit per second while executing (1-in-20 flagged defective, for the counters).
    static embed_u32 last_unit = 0;
    if (protocore_packml_svc_state() == PACK_ML_STATE_EXECUTE && millis() - last_unit >= 1000)
    {
        last_unit = millis();
        static embed_u32 made = 0;
        protocore_packml_svc_count((++made % 20) == 0);
    }
}
