// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the Bluetooth ATT codec + GATT bridge (services/radio/ble_gatt):
// building the common ATT PDUs (read/write/notify/error), parsing a PDU back out, and serializing a
// GATT characteristic table as JSON for the web stack - all pure (no heap, no radio). Worked pattern
// mirrors performance_benching/device/modbus (a pure protocol codec, no hardware involved): the ESP32's BLE radio is
// on-chip and owned by NimBLE/Bluedroid, but nothing in services/radio/ble_gatt touches it - this bench
// exercises the real production ATT/GATT byte-shuffling code path directly, no stubbing needed.
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/ble_gatt -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "services/radio/ble_gatt/ble_gatt.h"

static embed_u8 ble_gatt_work[16]; // the borrow an entry takes; BleGatt never reads it

void dbench_run(void)
{
    // Sample data lifted straight from test/test_ble_gatt/test_ble_gatt.cpp (known-good).
    static const embed_u8 wr_val[3] = {0xDE, 0xAD, 0xBE};
    static const embed_u8 write_req_pdu[] = {ATT_OP_WRITE_REQ, 0x31, 0x00, 0x01, 0x02};
    static const GattChar chars[2] = {
        {0x0025, 0x2A37, (embed_u8)(GATT_PROP_READ | GATT_PROP_NOTIFY)}, // Heart Rate Measurement
        {0x0031, 0x2A6E, GATT_PROP_READ}};                               // Temperature

    static embed_u8 buf[32];
    static char json[160];

    for (;;)
    {
        DBENCH_BANNER("ble_gatt");
        volatile embed_word sink = 0;
        AttPdu p;

        DBENCH_OP("att_read_req", 100000, sink += BleGatt.att_read_req(ble_gatt_work, 0x0025, buf, EMBED_SIZEOF(buf)));
        DBENCH_OP("att_write_req", 100000,
                  sink +=
                  BleGatt.att_write_req(ble_gatt_work, 0x0031, wr_val, EMBED_SIZEOF(wr_val), buf, EMBED_SIZEOF(buf)));
        DBENCH_OP("att_notify", 100000,
                  sink +=
                  BleGatt.att_notify(ble_gatt_work, 0x0031, wr_val, EMBED_SIZEOF(wr_val), buf, EMBED_SIZEOF(buf)));
        DBENCH_OP("att_error_rsp", 100000,
                  sink += BleGatt.att_error_rsp(ble_gatt_work, ATT_OP_READ_REQ, 0x0025, 0x0A, buf, EMBED_SIZEOF(buf)));
        DBENCH_OP("att_parse", 100000,
                  sink += (embed_word)BleGatt.att_parse(ble_gatt_work, write_req_pdu, EMBED_SIZEOF(write_req_pdu), &p));
        DBENCH_OP("protocore_gatt_char_json", 50000,
                  sink += BleGatt.char_json(ble_gatt_work, chars, 2, json, EMBED_SIZEOF(json)));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("ble_gatt")
