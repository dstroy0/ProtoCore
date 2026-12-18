// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief An industrial edge gateway, as a program of the host on a TAP device: the twin of
 *        examples/esp-idf/Industrial_ESPIDF.
 *
 * One program gives three services at one time:
 *
 *   - Web dashboard    HTTP/80    a status page: uptime, free heap, and the live Modbus register
 *   - Modbus TCP slave TCP/502    a small model of coils and registers that a SCADA or PLC client reads and writes
 *   - SNMP agent       UDP/161    the system group of MIB-II (v1/v2c) and a private 64-bit gauge of free heap (v2c)
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24. Each loop moves the clock of the stack to the monotonic clock of the host. Then it runs one
 * pass of the stack, and then the server. Once each second, it publishes the uptime to an input register.
 *
 * The free heap comes from protocore_platform_heap_free(), the seam that each platform answers. Modbus and SNMP v1/v2c
 * have no authentication and no encryption. Run them only on a control network that you trust.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#if defined(__linux__)
#include <time.h> // The monotonic clock and the sleep of POSIX: clock_gettime and nanosleep.
#endif

#include <Arduino.h> // The clock of the stack on the host: millis and set_millis.

#include "cellularum_laboro/cellularum_laboro.h"             // The length of a line of the console: cellul.len.
#include "config/hardware_capabilities/hw_caps_prototypes.h" // The free heap of the platform: protocore_platform_heap_free.
#include "numeros_scribo/numeros_scribo.h"                   // The page and the lines of the console: numer.build.
#include "ports/host/host_os.h"                              // The console of the program.
#include "ports/idemip/idemip_net.h"                         // The address and the pass of the stack.

#include "protocore.h"                               // The server: on_http, begin_http, listen, handle and send_text.
#include "services/fieldbus/modbus/modbus/modbus.h"  // Modbus: the slave and its data model.
#include "services/net/snmp/snmp_agent/snmp_agent.h" // SnmpAgent: the agent and its MIB.

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define INDUSTRIAL_ADDRESS 0x0A4D0002u
#define INDUSTRIAL_MASK 0xFFFFFF00u

/** @brief A literal field of a numer.build spec, with its length from the text. */
#define INDUSTRIAL_LIT(text_) {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(text_) - 1u), (text_)}

// The addresses of the Modbus data model. The dashboard and SNMP show the same state.
#define MB_UPTIME_INPUT_REG 0u  // the application publishes the uptime in seconds here, read-only
#define MB_SETPOINT_HOLD_REG 0u // a setpoint that the client writes

// The private enterprise subtree 1.3.6.1.4.1.49374: a read-only gauge of free heap.
static const uint32_t OID_FREE_HEAP[] = {1u, 3u, 6u, 1u, 4u, 1u, 49374u, 10u, 0u};

// The page of the dashboard: uptime, free heap, the address of the holding register, and its value.
static const mmgr_field DASHBOARD_PAGE[] = {
    INDUSTRIAL_LIT("<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><title>PC "
                   "Industrial Gateway</title><h1>Industrial edge gateway</h1><ul><li>uptime: "),
    MMGR_U64,
    INDUSTRIAL_LIT(" s</li><li>free heap: "),
    MMGR_U64,
    INDUSTRIAL_LIT(" bytes</li><li>Modbus setpoint (holding reg "),
    MMGR_U64,
    INDUSTRIAL_LIT("): "),
    MMGR_U64,
    INDUSTRIAL_LIT("</li></ul><p>Modbus TCP on :502 &middot; SNMP on UDP:161 &middot; HTTP on :80</p>"),
    MMGR_END};

// The line of the console for each write of a Modbus client.
static const mmgr_field MODBUS_WRITE_LINE[] = {INDUSTRIAL_LIT("modbus client write: fc=0x"),
                                               {MMGR_FK_HEX, 2u, 0u, NULL},
                                               INDUSTRIAL_LIT(" start="),
                                               MMGR_U64,
                                               INDUSTRIAL_LIT(" count="),
                                               MMGR_U64,
                                               INDUSTRIAL_LIT("\n"),
                                               MMGR_END};

// Writes @p text to the output of the program.
static void industrial_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t industrial_now_ms(void)
{
#if defined(_WIN32)
    // Explicit cast keeps the low 32 bits of the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)GetTickCount64();
#else
    struct timespec now = {0};
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    // Explicit casts keep the low 32 bits. Unsigned arithmetic is modulo 2^32, and so the sum has the low 32 bits of
    // the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)now.tv_sec * 1000u + (uint32_t)(now.tv_nsec / 1000000L);
#endif
}

// Waits about one millisecond, the gap between two loops.
static void industrial_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

// The dynamic read of SNMP: the free heap as a CounterBasedGauge64 (RFC 2856 sec 4), which a Counter64 carries. The
// free memory of a host can be more than a Gauge32 holds. A v1 request does not see this object (RFC 3584 sec
// 4.2.2.1).
static embed_bool get_free_heap(SnmpValue *out)
{
    out->type = (uint8_t)SNMP_TAG_SNMP_COUNTER64;
    out->uval = protocore_platform_heap_free();
    return EMBED_TRUE;
}

// The note of each write of a Modbus client to a coil or a holding register.
static void on_modbus_write(uint8_t fc, uint16_t start, uint16_t count)
{
    char line[96];
    const mmgr_fval values[] = {MMGR_VHEX(fc), MMGR_VU64(start), MMGR_VU64(count)};
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = line, .cap = sizeof(line), .spec = MODBUS_WRITE_LINE,
                     .vals = values, .nvals = 3u);
    industrial_say(line);
}

// The web dashboard: one status page that shows the state that the fieldbus and the NMS see.
static void handle_root(uint8_t slot, HttpReq *request)
{
    (void)request;
    ModbusV.get_holding_reg_args.addr = MB_SETPOINT_HOLD_REG;
    Modbus.get_holding_reg(protocore_modbus_span());
    char body[512];
    const mmgr_fval values[] = {MMGR_VU64(millis() / 1000u), MMGR_VU64(protocore_platform_heap_free()),
                                MMGR_VU64(MB_SETPOINT_HOLD_REG), MMGR_VU64(ModbusV.value)};
    const size_t n = EMBED_CALL(numer.build, NumerosCfg, .out = body, .cap = sizeof(body), .spec = DASHBOARD_PAGE,
                                .vals = values, .nvals = 4u);
    if (n >= sizeof(body))
    {
        send_text(slot, 500, "text/plain", "render error");
        return;
    }
    send_text(slot, 200, "text/html", body);
}

int main(int argc, char **argv)
{
    const char *const name = argc > 1 ? argv[1] : "pctap0";
    set_millis(industrial_now_ms());
    if (!protocore_tap_link_open(name))
    {
        industrial_say("industrial: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(INDUSTRIAL_ADDRESS, INDUSTRIAL_MASK, 0u);

    // --- Fieldbus: the Modbus TCP slave on :502 ---
    Modbus.server_init(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = MB_SETPOINT_HOLD_REG; // the setpoint that the client writes
    ModbusV.set_holding_reg_args.value = 0u;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_input_reg_args.addr = MB_UPTIME_INPUT_REG; // the uptime that the application publishes
    ModbusV.set_input_reg_args.value = 0u;
    Modbus.set_input_reg(protocore_modbus_span());
    ModbusV.on_write_args.cb = on_modbus_write;
    Modbus.on_write(protocore_modbus_span());
    listen(502u, PROTO_MODBUS);

    // --- Management: the SNMP v1/v2c agent on UDP:161 ---
    SnmpAgentV.community.ro = "public";
    SnmpAgent.init(protocore_snmp_agent_span());
    SnmpAgentV.system.descr = "ProtoCore industrial gateway";
    SnmpAgentV.system.contact = "admin@example.com";
    SnmpAgentV.system.name = "host-pc-gw";
    SnmpAgentV.system.location = "plant floor";
    SnmpAgentV.system.services = 72;
    SnmpAgent.set_system(protocore_snmp_agent_span());
    SnmpAgentV.object.oid = OID_FREE_HEAP;
    SnmpAgentV.object.oid_len = sizeof(OID_FREE_HEAP) / sizeof(OID_FREE_HEAP[0]);
    SnmpAgentV.object.type = (uint8_t)SNMP_TAG_SNMP_COUNTER64;
    SnmpAgentV.object.getter = get_free_heap;
    SnmpAgent.add_dynamic(protocore_snmp_agent_span());
    SnmpAgentV.port = 161;
    SnmpAgent.listen(protocore_snmp_agent_span());

    // --- The web dashboard, and the start of the TCP server: HTTP/80 and the Modbus listener ---
    on_http("/", HTTP_GET, handle_root);
    if (begin_http(80, NULL) < 0)
    {
        industrial_say("industrial: the server did not start\n");
        return 1;
    }
    industrial_say("industrial: gateway ready on 10.77.0.2: HTTP :80, Modbus TCP :502, SNMP UDP :161\n");

    uint32_t published_ms = millis();
    for (;;)
    {
        set_millis(industrial_now_ms());
        protocore_net_pass();
        handle(); // HTTP and Modbus. The UDP callbacks of the stack serve SNMP.

        // Publish a live value that the PLC reads, and that the dashboard and SNMP show: the uptime in seconds.
        if (millis() - published_ms >= 1000u)
        {
            published_ms = millis();
            ModbusV.set_input_reg_args.addr = MB_UPTIME_INPUT_REG;
            // Explicit cast keeps the low 16 bits of the uptime, the width of one register
            ModbusV.set_input_reg_args.value = (uint16_t)(millis() / 1000u);
            Modbus.set_input_reg(protocore_modbus_span());
        }
        industrial_gap();
    }
}

#endif // __linux__ || _WIN32
