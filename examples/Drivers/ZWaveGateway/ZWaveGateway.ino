// ZWaveGateway - a Z-Wave mesh bridged to the gateway over the Serial API.
//
// A UART radio plugin (see RadioGateway): a Silicon Labs 500 / 700-series Z-Wave
// controller speaks the Serial API over UART, and this bridges its mesh to the web. When a
// node reports (an ApplicationCommandHandler frame), we pull the source node id + payload
// and publish it northbound. Each data frame is acknowledged with a single ACK byte.
//
//   Z-Wave mesh --UART--> protocore_zwave_parse_frame() --> node + payload -> protocore_gateway_uplink()
//                                                                        |
//                                                 envelope + topic  zwave/0/<node>
//                                                                        |
//                                                         northbound publish (MQTT/HTTP/WS)
//
// Needs a Z-Wave Serial API controller on UART2; the frame codec is host-tested in
// test/test_zwave.
//
// Build flags (whole build): PROTOCORE_ENABLE_ZWAVE=1 PROTOCORE_ENABLE_GATEWAY=1

#include "protocore.h" // discovers the library (adds src/ to the include path)
#include "memoria_operor/memoria_operor.h"
#include "server/net/gateway/gateway.h"
#include "services/radio/zwave/zwave.h"

static embed_u8 zwave_work[16]; // the borrow an entry takes; Zwave never reads it

static const embed_u8 RADIO_PORT = 0;
static const int PIN_RX = 16, PIN_TX = 17; // UART2 to the Z-Wave controller

static embed_u8 g_buf[256];
static embed_u16 g_len = 0;

// FUNC_ID_APPLICATION_COMMAND_HANDLER: a node sent an application command.
static const embed_u8 FUNC_APP_CMD_HANDLER = 0x04;

static bool northbound_publish(const protocore_gateway_msg *m, void *)
{
    char topic[48];
    Gateway.topic(protocore_gateway_span(), m, topic, EMBED_SIZEOF(topic));
    Serial.printf("PUBLISH %s  (%u bytes)\n", topic, m->len);
    return true;
}

static void drop_front(embed_u16 n)
{
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = (g_buf), .src = (g_buf + n), .bytes = (g_len - n));
    g_len = (embed_u16)(g_len - n);
}

void setup()
{
    Serial.begin(115200);
    Serial2.begin(115200, SERIAL_8N1, PIN_RX, PIN_TX);
    delay(300);

    Gateway.reset(protocore_gateway_span());
    protocore_gateway_port_config p = {};
    p.port_id = RADIO_PORT;
    p.kind = protocore_gateway_kind::PROTOCORE_GW_ZWAVE;
    Gateway.add_port(protocore_gateway_span(), &p);
    Gateway.set_uplink_cb(protocore_gateway_span(), northbound_publish, nullptr);
    Gateway.set_topic_prefix(protocore_gateway_span(), "zwave");

    embed_u8 frame[8];
    embed_u16 n = Zwave.build_frame(zwave_work, protocore_zwave_type::ZWAVE_REQ, 0x15, nullptr, 0, frame, EMBED_SIZEOF(frame)); // GetVersion
    Serial2.write(frame, n);
    Serial.println("Z-Wave gateway: Serial API -> codec -> publish (zwave/0/<node>)");
}

void loop()
{
    while (Serial2.available() && g_len < EMBED_SIZEOF(g_buf))
    {
        g_buf[g_len++] = (embed_u8)Serial2.read();
    }

    for (;;)
    {
        if (g_len == 0)
        {
            break;
        }
        // Single-byte control frames (ACK / NAK / CAN) are consumed and ignored.
        if (Zwave.is_ack(zwave_work, g_buf[0]) || Zwave.is_nak(zwave_work, g_buf[0]) || Zwave.is_can(zwave_work, g_buf[0]))
        {
            drop_front(1);
            continue;
        }
        embed_u8 type = 0, cmd = 0, pdlen = 0;
        const embed_u8 *pd = nullptr;
        int n = Zwave.parse_frame(zwave_work, g_buf, g_len, &type, &cmd, &pd, &pdlen);
        if (n == 0)
        {
            break; // need more
        }
        if (n < 0)
        {
            drop_front(1); // junk: resync
            continue;
        }
        embed_u8 ack = ZWAVE_ACK;
        Serial2.write(&ack, 1); // acknowledge the data frame
        // ApplicationCommandHandler payload: rxStatus | sourceNode | cmdLen | ZW cmd...
        if (cmd == FUNC_APP_CMD_HANDLER && pdlen >= 3)
        {
            embed_u8 node = pd[1];
            Gateway.uplink(protocore_gateway_span(), RADIO_PORT, node, &pd[3], (embed_u16)(pdlen - 3), 0);
        }
        drop_front((embed_u16)n);
    }
}
