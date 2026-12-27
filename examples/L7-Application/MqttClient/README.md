# MqttClient - the device publishes/subscribes to an MQTT broker

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_MQTT`

## What this example teaches

A full MQTT 3.1.1 client. The device connects to a broker, does a SUBSCRIBE to a topic, and does a PUBLISH
to the same topic once each second at QoS 1. Thus it receives its own messages back through the
`on_message` callback. That is a complete round trip, and you can watch it on Serial.
`Mqtt.loop()` does QoS 0/1/2, keep-alive and the DUP retransmission.

**Register the receive callback, then connect with options:**

```cpp
MqttV.delivery.on_message = on_message;
Mqtt.on_message(protocore_mqtt_span());

MqttV.server.host = BROKER;
MqttV.server.port = PORT;
MqttV.session.client_id = "pc-esp32-demo";
MqttV.session.keep_alive = 30;
MqttV.session.clean_session = true;
Mqtt.connect(protocore_mqtt_span()); // returns at once
```

**Run the protocol on each loop.** `Mqtt.loop()` drives the connect, the keep-alive PINGs, each QoS handshake
and each retransmission. If you do not call it, the session stops. Subscribe and publish after `Mqtt.connected()`
reports a session:

```cpp
void loop() {
    Mqtt.loop(protocore_mqtt_span());
    Mqtt.connected(protocore_mqtt_span());
    if (MqttV.ok && /* once a second */) {
        MqttV.message.topic_name = TOPIC;
        MqttV.message.payload = (const embed_u8 *)msg;
        MqttV.message.payload_len = len;
        MqttV.message.qos = 1;
        Mqtt.publish(protocore_mqtt_span());
    }
}
```

`BROKER`/`TOPIC` default to a public test broker; point them at your own broker
for real telemetry or command. For `mqtts://`, set
`MqttV.server.use_tls` and state the broker that you trust, as [HttpsClient](../HttpsClient) does.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_MQTT=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/MqttClient/MqttClient.ino
```

```sh
# watch the same topic from a host while the device runs:
mosquitto_sub -h broker.hivemq.com -t pc/demo
```

## Annotated source

The complete sketch ([`MqttClient.ino`](MqttClient.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file MqttClient.ino
 * @brief MQTT 3.1.1 client: the device publishes/subscribes to a broker.
 *
 * Connects to a broker, SUBSCRIBEs to a topic, and PUBLISHEs to the same topic
 * once a second at QoS 1 - so it receives its own messages back through the
 * on_message callback (a self-contained round trip). Point BROKER/TOPIC at your
 * own broker for real telemetry / command.
 *
 * Flash, open Serial @ 115200. Full QoS 0/1/2, keep-alive, and DUP retransmit are
 * handled by protocore_mqtt_loop(); call it every loop().
 *
 * NOTE: optional services are gated by a compile flag the *library* sources must
 * also see; for PlatformIO enable it for the whole build, e.g.:
 *     build_flags = -DPROTOCORE_ENABLE_MQTT=1
 * (Arduino IDE: they are already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_MQTT 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/iot/mqtt/mqtt/mqtt.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

static const char *BROKER = "broker.hivemq.com"; // public test broker
static const embed_u16 PORT = 1883;
static const char *TOPIC = "pc/demo";

void on_message(const char *topic, const embed_u8 *payload, embed_word len)
{
    Serial.printf("RX [%s]: %.*s\n", topic, (int)len, (const char *)payload);
}

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    MqttV.delivery.on_message = on_message;
    Mqtt.on_message(protocore_mqtt_span());

    MqttV.server.host = BROKER;
    MqttV.server.port = PORT;
    MqttV.server.use_tls = false;
    MqttV.session.client_id = "pc-esp32-demo";
    MqttV.session.user_name = nullptr;
    MqttV.session.password = nullptr;
    MqttV.session.keep_alive = 30;
    MqttV.session.clean_session = true;
    Mqtt.connect(protocore_mqtt_span());
    Serial.println(MqttV.ok ? "MQTT connect started" : "MQTT connect failed");
}

void loop()
{
    Mqtt.loop(protocore_mqtt_span());

    static embed_u32 last = 0;
    static embed_u32 n = 0;
    static bool subscribed = false;
    Mqtt.connected(protocore_mqtt_span());
    if (MqttV.ok && !subscribed)
    {
        // The broker accepted the connect. A subscribe before that has no session to use.
        Serial.println("MQTT connected");
        MqttV.filter.topic_filter = TOPIC;
        MqttV.filter.qos = 1;
        Mqtt.subscribe(protocore_mqtt_span());
        subscribed = MqttV.ok;
        Mqtt.connected(protocore_mqtt_span());
    }
    if (MqttV.ok && millis() - last >= 1000)
    {
        last = millis();
        char msg[48];
        int len = ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("hello from esp32 #") - 1u), "hello from esp32 #"}, MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)n++))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(msg), .cap = (embed_word)(EMBED_SIZEOF(msg)), .spec = spec, .vals = values, .nvals = 1u); }());
        MqttV.message.topic_name = TOPIC;
        MqttV.message.payload = (const embed_u8 *)msg;
        MqttV.message.payload_len = (embed_word)len;
        MqttV.message.qos = 1;
        MqttV.message.retain = false;
        Mqtt.publish(protocore_mqtt_span());
    }
}
```
