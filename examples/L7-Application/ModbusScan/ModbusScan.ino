// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ModbusScan.ino
 * @brief Modbus master codec + register scanner (PROTOCORE_ENABLE_MODBUS_MASTER).
 *
 * The master/client side of Modbus: build read-request ADUs and parse the
 * responses into register values. This example self-scans - it runs the requests
 * through the on-board Modbus slave (protocore_modbus_process_adu) so the build/parse codec
 * is demonstrated end-to-end without an external device; against a real slave you
 * would send the ADU over a TCP client instead. GET /scan returns the discovered
 * holding registers as JSON.
 *
 * NOTE: enable both flags for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_MODBUS=1 -DPROTOCORE_ENABLE_MODBUS_MASTER=1
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_MODBUS 1
#define PROTOCORE_ENABLE_MODBUS_MASTER 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/fieldbus/modbus/modbus/modbus.h"
#include "services/fieldbus/modbus/modbus_master/modbus_master.h"

static embed_u8 modbus_master_work[16]; // the borrow an entry takes; ModbusMaster never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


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

    // Seed a few holding registers (the "slave" data model).
    Modbus.server_init(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 0;
    ModbusV.set_holding_reg_args.value = 1234;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 1;
    ModbusV.set_holding_reg_args.value = 5678;
    Modbus.set_holding_reg(protocore_modbus_span());
    ModbusV.set_holding_reg_args.addr = 2;
    ModbusV.set_holding_reg_args.value = 4095;
    Modbus.set_holding_reg(protocore_modbus_span());
    listen(502, PROTO_MODBUS); // real Modbus TCP slave on :502

    // /scan: read holding registers 0..3 via the master codec (self-scan).
    on_http("/scan", HTTP_GET, [](embed_u8 id, HttpReq *) {
        embed_u8 req[16], resp[MODBUS_ADU_MAX];
        embed_word rn =
            ModbusMaster.build_read(modbus_master_work, (embed_u8)MODBUS_FC_READ_HOLDING_REGS, 1, 1, 0, 3, req, EMBED_SIZEOF(req));
        ModbusV.process_adu_args.req = req;
        ModbusV.process_adu_args.req_len = rn;
        ModbusV.process_adu_args.resp = resp;
        ModbusV.process_adu_args.protocore_resp_cap = EMBED_SIZEOF(resp);
        Modbus.process_adu(protocore_modbus_span());
        embed_word pn = ModbusV.n;
        embed_u16 regs[3];
        embed_u8 ex = 0;
        int n = -1;
        if (ModbusMaster.response_matches(modbus_master_work, req, resp, pn)) // the answer to this request
        {
            n = ModbusMaster.parse_response(modbus_master_work, resp, pn, regs, 3, &ex);
        }
        char b[96];
        if (n > 0)
        {
            ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"regs\":[") - 1u), "{\"regs\":["}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",") - 1u), ","}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",") - 1u), ","}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("]}") - 1u), "]}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(regs[0])), MMGR_VU64((embed_u64)(regs[1])), MMGR_VU64((embed_u64)(regs[2]))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 3u); }());
        }
        else
        {
            ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"exception\":") - 1u), "{\"exception\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(ex))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 1u); }());
        }
        send_text(id, 200, "application/json", b);
    });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
