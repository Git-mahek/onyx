// ONYX DHT11 temperature/humidity node  --  node3
// Wi-Fi -> TLS 1.2 (CA-verified) -> MQTT broker on port 8883 -> JSON payload.
// Pins match the ONYX Wiring Visualizer defaults. Change them there and here together.

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <time.h>
#include <DHT.h>              // Library Manager: "DHT sensor library" by Adafruit (+ Adafruit Unified Sensor)
#include "ca_cert.h"        // defines CA_CERT (generate with make_ca_header.py)

// ---------- EDIT THESE ----------
const char*    WIFI_SSID   = "T6-108";
const char*    WIFI_PASS   = "t6108@123";
const char*    BROKER_HOST = "192.168.0.161";   // laptop's LAN IP; must be in the broker certificate's SAN
const uint16_t BROKER_PORT = 8883;

#define NODE_ID  "node3"
#define SENSOR   "temp"                 // must match what mqtt_fake_sensors.py sends in "sensor"
#define TOPIC    "sensors/temp/node3"
const unsigned long PUBLISH_MS = 2000;        // collector rate limit is 20 msgs / 10 s per node

#define DHTPIN  4
#define DHTTYPE DHT11
DHT dht(DHTPIN, DHTTYPE);

// ---------- end of settings ----------

WiFiClientSecure net;
PubSubClient mqtt(net);
unsigned long lastPublish = 0;

void connectWifi() {
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("Wi-Fi connecting");
  while (WiFi.status() != WL_CONNECTED) { delay(500); Serial.print("."); }
  Serial.print("\nWi-Fi OK, IP "); Serial.println(WiFi.localIP());
}

// TLS checks the certificate's dates, so the clock must be right BEFORE connecting.
void syncTime() {
  configTime(0, 0, "pool.ntp.org", "time.google.com");
  time_t now = 0; int tries = 0;
  Serial.print("Syncing time");
  while (now < 1700000000 && tries++ < 40) { delay(500); time(&now); Serial.print("."); }
  Serial.println(now < 1700000000 ? "\nTIME SYNC FAILED (TLS will fail)" : "\nTime OK");
}

void isoNow(char* buf, size_t n) {
  time_t t = time(nullptr); struct tm tmv; gmtime_r(&t, &tmv);
  strftime(buf, n, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

void connectMqtt() {
  while (!mqtt.connected()) {
    Serial.print("MQTT/TLS connecting to "); Serial.print(BROKER_HOST); Serial.print(":"); Serial.println(BROKER_PORT);
    String cid = String(NODE_ID) + "-" + String((uint32_t)ESP.getEfuseMac(), HEX);
    if (mqtt.connect(cid.c_str())) { Serial.println("Connected (TLS handshake OK)"); return; }
    char err[100] = {0}; net.lastError(err, sizeof(err));
    Serial.print("FAILED, mqtt state="); Serial.print(mqtt.state());
    Serial.print(" tls error="); Serial.println(err);
    delay(3000);
  }
}

void setup() {
  Serial.begin(115200); delay(300);
  dht.begin();
  connectWifi();
  syncTime();
  net.setCACert(CA_CERT);
  mqtt.setServer(BROKER_HOST, BROKER_PORT);
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) connectWifi();
  if (!mqtt.connected()) connectMqtt();
  mqtt.loop();                                   // every pass

  if (millis() - lastPublish >= PUBLISH_MS) {
    lastPublish = millis();
    float t = dht.readTemperature();
    float h = dht.readHumidity();
    if (isnan(t) || isnan(h)) { Serial.println("DHT read failed (check wiring / pull-up)"); return; }
    char ts[25]; isoNow(ts, sizeof(ts));
    char msg[200];
    snprintf(msg, sizeof(msg),
      "{\"node_id\":\"%s\",\"sensor\":\"%s\",\"ts\":\"%s\",\"temperature_c\":%.1f,\"humidity_pct\":%.1f}",
      NODE_ID, SENSOR, ts, t, h);
    bool ok = mqtt.publish(TOPIC, msg);
    Serial.printf("%s  %s\n", ok ? "PUBLISHED" : "PUBLISH FAILED", msg);
  }
}
