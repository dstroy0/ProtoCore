// ThreadGateway - an OpenThread RCP bridged to the gateway over spinel / HDLC-lite.
//
// A UART radio plugin (see RadioGateway): an OpenThread radio co-processor (RCP - an
// nRF52840 / EFR32, or an ESP32-C6 running ot_rcp) speaks spinel over the HDLC-lite framing
// on a UART. Thus an 802.15.4 / Thread mesh is bridged to IP and the web. This decodes the
// HDLC-lite frames and both (a) decodes the named spinel property each one carries and (b)
// bridges the raw spinel payload northbound.
//
//   Thread RCP --UART--> Thread.spinel_frame_decode --> spinel command -> property registry
//                                                                     -> Gateway.uplink
//                                                                         |
//                                                  envelope + topic  thread/0/<tid>
//                                                                         |
//                                                          northbound publish (MQTT/HTTP/WS)
//
// The HDLC-lite framing (byte-stuffing + CRC-16/X-25 FCS), the spinel command layer, and the
// property registry + typed value accessors are services/radio/thread, host-tested in
// test/test_thread. This sketch queries NCP_VERSION / PROTOCOL_VERSION at boot and prints
// each inbound property update by name. Thus the value semantics are exercised end to end.
//
// Build flags (whole build): PROTOCORE_ENABLE_THREAD=1 PROTOCORE_ENABLE_GATEWAY=1

#include "protocore.h" // discovers the library (adds src/ to the include path)
#include "memoria_operor/memoria_operor.h"
#include "server/net/gateway/gateway.h"
#include "services/radio/thread/thread.h"

static embed_u8 thread_work[16]; // the borrow an entry takes; Thread never reads it

static const embed_u8 RADIO_PORT = 0;
static const int PIN_RX = 16, PIN_TX = 17; // UART2 to the Thread RCP

static embed_u8 g_buf[1024];
static embed_u16 g_len = 0;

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

// Frame a spinel PROP_VALUE_GET(prop) and write it to the RCP.
static void rcp_get(embed_u32 prop)
{
    embed_u8 payload[16];
    embed_u16 plen = Thread.spinel_command_build(thread_work, protocore_spinel_header(0, 1), SPINEL_CMD_PROP_VALUE_GET, prop, nullptr,
                                            0, payload, EMBED_SIZEOF(payload));
    embed_u8 frame[32];
    embed_u16 n = Thread.spinel_frame_encode(thread_work, payload, plen, frame, EMBED_SIZEOF(frame));
    if (n)
    {
        Serial2.write(frame, n);
    }
}

// Decode a spinel command payload by its registered property type and print it by name.
static void print_property(const embed_u8 *payload, embed_u16 plen)
{
    embed_u8 header = 0;
    embed_u32 cmd = 0, prop = 0;
    const embed_u8 *val = nullptr;
    embed_u16 vlen = 0;
    if (Thread.spinel_command_parse(thread_work, payload, plen, &header, &cmd, &prop, &val, &vlen) < 0)
    {
        return;
    }
    if (cmd != SPINEL_CMD_PROP_VALUE_IS)
    {
        return; // only report property updates
    }

    SpinelReader r;
    Thread.spinel_reader_init(thread_work, &r, val, vlen);
    const char *name = Thread.spinel_prop_name(thread_work, prop);
    if (prop == SPINEL_PROP_LAST_STATUS)
    {
        embed_u32 status = 0;
        if (Thread.spinel_get_uint(thread_work, &r, &status))
        {
            Serial.printf("  %s = %s (%u)\n", name, Thread.spinel_status_name(thread_work, status), status);
        }
    }
    else if (prop == SPINEL_PROP_NCP_VERSION || prop == SPINEL_PROP_NET_NETWORK_NAME)
    {
        const char *s = nullptr;
        embed_u16 slen = 0;
        if (Thread.spinel_get_utf8(thread_work, &r, &s, &slen))
        {
            Serial.printf("  %s = %.*s\n", name, (int)slen, s);
        }
    }
    else if (prop == SPINEL_PROP_PROTOCOL_VERSION)
    {
        embed_u32 major = 0, minor = 0;
        if (Thread.spinel_get_uint(thread_work, &r, &major) && Thread.spinel_get_uint(thread_work, &r, &minor))
        {
            Serial.printf("  %s = %u.%u\n", name, major, minor);
        }
    }
    else if (prop == SPINEL_PROP_MAC_15_4_PANID || prop == SPINEL_PROP_MAC_15_4_SADDR)
    {
        embed_u16 v = 0;
        if (Thread.spinel_get_u16(thread_work, &r, &v))
        {
            Serial.printf("  %s = 0x%04X\n", name, v);
        }
    }
    else if (prop == SPINEL_PROP_HWADDR || prop == SPINEL_PROP_MAC_15_4_LADDR)
    {
        const embed_u8 *eui = nullptr;
        if (Thread.spinel_get_eui64(thread_work, &r, &eui))
        {
            Serial.printf("  %s = %02X%02X%02X%02X%02X%02X%02X%02X\n", name, eui[0], eui[1], eui[2], eui[3], eui[4],
                          eui[5], eui[6], eui[7]);
        }
    }
    else
    {
        Serial.printf("  %s (%u bytes)\n", name, vlen);
    }
}

void setup()
{
    Serial.begin(115200);
    Serial2.begin(115200, SERIAL_8N1, PIN_RX, PIN_TX);
    delay(300);

    Gateway.reset(protocore_gateway_span());
    protocore_gateway_port_config p = {};
    p.port_id = RADIO_PORT;
    p.kind = protocore_gateway_kind::PROTOCORE_GW_THREAD;
    Gateway.add_port(protocore_gateway_span(), &p);
    Gateway.set_uplink_cb(protocore_gateway_span(), northbound_publish, nullptr);
    Gateway.set_topic_prefix(protocore_gateway_span(), "thread");

    // Reset the NCP: spinel RESET command (header | CMD_RESET), then query identity.
    const embed_u8 reset[2] = {protocore_spinel_header(0, 0), SPINEL_CMD_RESET};
    embed_u8 frame[8];
    embed_u16 n = Thread.spinel_frame_encode(thread_work, reset, 2, frame, EMBED_SIZEOF(frame));
    Serial2.write(frame, n);
    delay(200);
    rcp_get(SPINEL_PROP_PROTOCOL_VERSION);
    rcp_get(SPINEL_PROP_NCP_VERSION);
    rcp_get(SPINEL_PROP_HWADDR);
    Serial.println("Thread gateway: spinel/HDLC -> codec -> property decode + publish (thread/0/<tid>)");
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
        embed_u8 payload[PROTOCORE_THREAD_MAX_DATA];
        embed_u16 plen = 0;
        int n = Thread.spinel_frame_decode(thread_work, g_buf, g_len, payload, EMBED_SIZEOF(payload), &plen);
        if (n == 0)
        {
            break; // need more
        }
        if (n < 0)
        {
            drop_front(1); // resync past a bad frame
            continue;
        }
        // Decode the named property, then bridge the spinel payload; the header's low 4 bits
        // are the transaction id.
        if (plen > 0)
        {
            print_property(payload, plen);
            embed_u16 tid = payload[0] & 0x0F;
            Gateway.uplink(protocore_gateway_span(), RADIO_PORT, tid, payload, plen, 0);
        }
        drop_front((embed_u16)n);
    }
}
