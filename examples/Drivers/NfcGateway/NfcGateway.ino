// NfcGateway - a PN532 NFC reader bridged to the gateway (tag read -> web event).
//
// A PN532 NFC/RFID reader over I2C: scanning a tag becomes a northbound event. The only
// hardware-specific code is the I2C carry of the frame bytes; the PN532 command-frame
// protocol (build a command, verify the ACK, parse the response) is services/pn532.
//
//   tag scan --PN532/I2C--> protocore_pn532_parse_frame() -> UID -> protocore_gateway_uplink()
//                                                          |
//                                       envelope + topic  nfc/0/<target>
//                                                          |
//                                              northbound publish (MQTT/HTTP/WS)
//
// Needs a PN532 on I2C to actually read; the frame codec is host-tested in test/test_pn532.
//
// Build flags (whole build): PROTOCORE_ENABLE_PN532=1 PROTOCORE_ENABLE_GATEWAY=1

#include "protocore.h" // discovers the library (adds src/ to the include path)
#include "server/net/gateway/gateway.h"
#include "server/peripherals/pn532/pn532.h"
#include <Wire.h>

static embed_u8 pn532_work[16]; // the borrow an entry takes; Pn532 never reads it

static const embed_u8 PN532_I2C_ADDR = 0x24;
static const embed_u8 RADIO_PORT = 0;

// I2C carry: write a frame, and read one (the PN532 prefixes a ready-status byte on reads).
static bool protocore_pn532_write(const embed_u8 *frame, embed_u8 n)
{
    Wire.beginTransmission(PN532_I2C_ADDR);
    Wire.write(frame, n);
    return Wire.endTransmission() == 0;
}
static int protocore_pn532_read(embed_u8 *buf, embed_u8 cap)
{
    Wire.requestFrom(PN532_I2C_ADDR, (embed_u8)(cap + 1));
    if (!Wire.available())
    {
        return -1;
    }
    if (!(Wire.read() & 0x01)) // status byte: bit0 = ready
    {
        return -1;
    }
    int i = 0;
    while (Wire.available() && i < cap)
    {
        buf[i++] = (embed_u8)Wire.read();
    }
    return i;
}

// Send a command and read past the ACK to the response frame; return its parsed PData.
static int protocore_pn532_command(const embed_u8 *cmd, embed_u8 cmd_len, embed_u8 *resp, embed_u8 protocore_resp_cap,
                            const embed_u8 **pdata, embed_u8 *pdata_len)
{
    embed_u8 frame[16 + 8];
    Pn532V.build_frame_args.tfi = PN532_TFI_HOST;
    Pn532V.build_frame_args.data = cmd;
    Pn532V.build_frame_args.len = cmd_len;
    Pn532V.build_frame_args.out = frame;
    Pn532V.build_frame_args.cap = EMBED_SIZEOF(frame);
    Pn532.build_frame(pn532_work);
    embed_u16 n = Pn532V.len;
    if (n == 0 || !protocore_pn532_write(frame, (embed_u8)n))
    {
        return -1;
    }
    delay(2);
    embed_u8 ack[8];
    if (protocore_pn532_read(ack, 6) < 6)
    {
        return -1;
    }
    Pn532V.is_ack_args.raw = ack;
    Pn532V.is_ack_args.len = 6;
    Pn532.is_ack(pn532_work);
    if (!Pn532V.ok)
    {
        return -1;
    }
    delay(5);
    int r = protocore_pn532_read(resp, protocore_resp_cap);
    if (r <= 0)
    {
        return -1;
    }
    embed_u8 tfi = 0;
    Pn532V.parse_frame_args.raw = resp;
    Pn532V.parse_frame_args.len = (embed_u16)r;
    Pn532V.parse_frame_args.tfi = &tfi;
    Pn532V.parse_frame_args.pdata = pdata;
    Pn532V.parse_frame_args.pdata_len = pdata_len;
    Pn532.parse_frame(pn532_work);
    return Pn532V.n > 0 ? 0 : -1;
}

static bool northbound_publish(const protocore_gateway_msg *m, void *)
{
    char topic[48];
    Gateway.topic(protocore_gateway_span(), m, topic, EMBED_SIZEOF(topic));
    Serial.printf("PUBLISH %s  (UID %u bytes)\n", topic, m->len);
    return true;
}

void setup()
{
    Serial.begin(115200);
    Wire.begin();
    delay(300);

    Gateway.reset(protocore_gateway_span());
    protocore_gateway_port_config p = {};
    p.port_id = RADIO_PORT;
    p.kind = protocore_gateway_kind::PROTOCORE_GW_NFC;
    Gateway.add_port(protocore_gateway_span(), &p);
    Gateway.set_uplink_cb(protocore_gateway_span(), northbound_publish, nullptr);
    Gateway.set_topic_prefix(protocore_gateway_span(), "nfc");

    const embed_u8 getver[1] = {0x02}; // GetFirmwareVersion
    embed_u8 resp[32];
    const embed_u8 *pd = nullptr;
    embed_u8 pdlen = 0;
    if (protocore_pn532_command(getver, 1, resp, EMBED_SIZEOF(resp), &pd, &pdlen) == 0 && pdlen >= 2)
    {
        Serial.printf("PN532 firmware %u.%u ready\n", pd[1], pd[2]);
    }
    else
    {
        Serial.println("no PN532 on I2C - check wiring");
    }

    Serial.println("NFC gateway: scan a tag -> publish (nfc/0/<target>)");
}

void loop()
{
    // InListPassiveTarget: 1 target, 106 kbps type A.
    const embed_u8 detect[3] = {0x4A, 0x01, 0x00};
    embed_u8 resp[48];
    const embed_u8 *pd = nullptr;
    embed_u8 pdlen = 0;
    if (protocore_pn532_command(detect, 3, resp, EMBED_SIZEOF(resp), &pd, &pdlen) == 0 && pdlen >= 7 && pd[1] >= 1)
    {
        // Response PData: 4B | NbTg | Tg | SENS_RES(2) | SEL_RES | IDLen | NFCID...
        embed_u8 id_len = pd[6];
        if (7u + id_len <= pdlen)
        {
            Gateway.uplink(protocore_gateway_span(), RADIO_PORT, pd[2], &pd[7], id_len, 0); // pd[2] = target number
        }
    }
    delay(500);
}
