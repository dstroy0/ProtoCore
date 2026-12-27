// Minimal ESP-IDF + arduino-esp32 sketch: a one-route web server on the ProtoCore
// library, built with the ESP-IDF CMake toolchain (idf.py) instead of Arduino/PlatformIO.
//
// Arduino autostart is enabled (CONFIG_AUTOSTART_ARDUINO=y in sdkconfig.defaults). Thus the arduino-esp32
// component calls setup() once and loop() forever - the same shape as an .ino sketch. Set your Wi-Fi
// credentials below and flash with `idf.py flash monitor`.
#include "network_drivers/physical/physical/physical.h" // Physical: the Wi-Fi bring-up
#include "protocore.h"
#include <Arduino.h>

static const char *WIFI_SSID = "YOUR_SSID";
static const char *WIFI_PASS = "YOUR_PASSWORD";

static void handle_root(embed_u8 slot, HttpReq *)
{
    send_text(slot, 200, "text/plain", "Hello from ESP-IDF + ProtoCore\n");
}

void setup()
{
    Serial.begin(115200);
    delay(200);
    PhysicalV.wifi.ssid = WIFI_SSID;
    PhysicalV.wifi.password = WIFI_PASS;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("WiFi connecting");
    embed_u32 t0 = millis();
    while (!protocore_physical_wifi_up() && millis() - t0 < 20000)
    {
        delay(250);
        Serial.print('.');
    }
    if (!protocore_physical_wifi_up())
    {
        Serial.println(" no WiFi");
        return;
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/", HTTP_GET, handle_root);
    begin_http(80, EMBED_NULL);
    Serial.println("server ready on :80");
}

void loop()
{
    handle();
}
