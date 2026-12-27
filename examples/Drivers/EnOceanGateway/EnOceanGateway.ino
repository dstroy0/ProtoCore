// EnOceanGateway - an EnOcean (ESP3) radio bridged to the gateway over UART.
//
// A UART radio plugin (see RadioGateway): an EnOcean serial gateway module (TCM 310 /
// USB 300) streams ESP3 telegrams at 57600 baud. Unlike the SPI radios, there is no chip
// driver - the module does the RF, and the "driver" is purely the ESP3 framing codec.
// We accumulate incoming bytes, frame telegrams with Enocean.esp3_parse, pull the sender id +
// payload out of a RADIO_ERP1 telegram, and bridge it northbound.
//
//   TCM310 --UART--> Enocean.esp3_parse --> RADIO_ERP1 sender + payload -> Gateway.uplink
//                                                                         |
//                                                  envelope + topic  enocean/0/<sender>
//                                                                         |
//                                                          northbound publish (MQTT/HTTP/WS)
//
// Needs an EnOcean serial module on UART2 to receive; the ESP3 codec is host-tested in
// test/test_enocean.
//
// Build flags (whole build): PROTOCORE_ENABLE_ENOCEAN=1 PROTOCORE_ENABLE_GATEWAY=1

#include "protocore.h" // discovers the library (adds src/ to the include path)
#include "memoria_operor/memoria_operor.h"
#include "server/net/gateway/gateway.h"
#include "services/radio/enocean/enocean.h"

static embed_u8 enocean_work[16]; // the borrow an entry takes; Enocean never reads it

static const embed_u8 RADIO_PORT = 0;
static const int PIN_RX = 16, PIN_TX = 17; // UART2 to the EnOcean module

static embed_u8 g_buf[256]; // ESP3 accumulation buffer
static embed_u16 g_len = 0;

static bool northbound_publish(const protocore_gateway_msg *m, void *)
{
    char topic[48];
    Gateway.topic(protocore_gateway_span(), m, topic, EMBED_SIZEOF(topic));
    Serial.printf("PUBLISH %s  (%u bytes)\n", topic, m->len);
    return true;
}

void setup()
{
    Serial.begin(115200);
    Serial2.begin(57600, SERIAL_8N1, PIN_RX, PIN_TX); // ESP3 is 57600 8N1
    delay(300);

    Gateway.reset(protocore_gateway_span());
    protocore_gateway_port_config p = {};
    p.port_id = RADIO_PORT;
    p.kind = protocore_gateway_kind::PROTOCORE_GW_ENOCEAN;
    Gateway.add_port(protocore_gateway_span(), &p);
    Gateway.set_uplink_cb(protocore_gateway_span(), northbound_publish, nullptr);
    Gateway.set_topic_prefix(protocore_gateway_span(), "enocean");

    Serial.println("EnOcean gateway: ESP3 UART -> codec -> publish (enocean/0/<sender>)");
}

void loop()
{
    while (Serial2.available() && g_len < EMBED_SIZEOF(g_buf))
    {
        g_buf[g_len++] = (embed_u8)Serial2.read();
    }

    // Frame as many telegrams as the buffer holds.
    for (;;)
    {
        protocore_esp3_packet pkt = {};
        int n = Enocean.esp3_parse(enocean_work, g_buf, g_len, &pkt);
        if (n == 0)
        {
            break; // need more bytes
        }
        if (n < 0) // junk at the front: drop one byte and resync
        {
            EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (g_buf), .src = (g_buf + 1), .bytes = (--g_len));
            continue;
        }
        // A RADIO_ERP1 telegram ends with a 4-byte sender id + 1 status byte.
        if (pkt.type == protocore_esp3_type::ESP3_RADIO_ERP1 && pkt.data_len >= 6)
        {
            const embed_u8 *sender = pkt.data + pkt.data_len - 5;
            embed_u16 src = (embed_u16)((sender[2] << 8) | sender[3]); // low 16 bits of the id
            Gateway.uplink(protocore_gateway_span(), RADIO_PORT, src, pkt.data, (embed_u16)(pkt.data_len - 5), 0);
        }
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (g_buf), .src = (g_buf + n), .bytes = (g_len - n)); // consume the telegram
        g_len = (embed_u16)(g_len - n);
    }
}
