// ONYX water level node  --  node1
// Wi-Fi -> TLS 1.2 (CA-verified) -> MQTT broker on port 8883 -> JSON payload.
// Pins match the ONYX Wiring Visualizer defaults. Change them there and here together.

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <time.h>
#include "ca_cert.h"        // defines CA_CERT (generate with make_ca_header.py)

// ---------- EDIT THESE ----------
const char*    WIFI_SSID   = "T6-108";
const char*    WIFI_PASS   = "t6108@123";
const char*    BROKER_HOST = "192.168.0.161";   // laptop's LAN IP; must be in the broker certificate's SAN
const uint16_t BROKER_PORT = 8883;

#define NODE_ID  "node1"
#define SENSOR   "water"                 // must match what mqtt_fake_sensors.py sends in "sensor"
#define TOPIC    "sensors/water/node1"
const unsigned long PUBLISH_MS = 2000;        // collector rate limit is 20 msgs / 10 s per node

const int WATER_SIGNAL_PIN = 36;   // ADC1 (works with Wi-Fi on)
const int WATER_POWER_PIN  = 17;   // pulsed sensor power
// CALIBRATE: measured (raw, cm) points for the water strip (increasing raw)
const int   CAL_PTS    = 5;
const int   CAL_RAW[5] = {0, 923, 1081, 1250, 1500};
const float CAL_CM[5]  = {0.0, 1.0, 2.0, 3.0, 4.0};
const float TANK_CM    = 4.0;      // height of your tank/strip in cm
const float LEAK_PCT   = 10.0;     // water seen above this % counts as a leak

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

int readWaterRaw() {
  digitalWrite(WATER_POWER_PIN, HIGH); delay(10);
  long sum = 0; for (int i = 0; i < 8; i++) { sum += analogRead(WATER_SIGNAL_PIN); delay(2); }
  digitalWrite(WATER_POWER_PIN, LOW);
  return sum / 8;
}

float rawToCm(int raw) {
  if (raw <= CAL_RAW[0]) return CAL_CM[0];
  for (int i = 1; i < CAL_PTS; i++) {
    if (raw <= CAL_RAW[i]) {
      float t = (float)(raw - CAL_RAW[i - 1]) / (CAL_RAW[i] - CAL_RAW[i - 1]);
      return CAL_CM[i - 1] + t * (CAL_CM[i] - CAL_CM[i - 1]);
    }
  }
  return CAL_CM[CAL_PTS - 1];
}

void setup() {
  Serial.begin(115200); delay(300);
  pinMode(WATER_POWER_PIN, OUTPUT); digitalWrite(WATER_POWER_PIN, LOW);
  analogSetPinAttenuation(WATER_SIGNAL_PIN, ADC_11db);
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
    int raw = readWaterRaw();
    float cm  = rawToCm(raw);
    float pct = constrain(cm * 100.0 / TANK_CM, 0.0, 100.0);
    bool leak = pct >= LEAK_PCT;
    char ts[25]; isoNow(ts, sizeof(ts));
    char msg[200];
    snprintf(msg, sizeof(msg),
      "{\"node_id\":\"%s\",\"sensor\":\"%s\",\"ts\":\"%s\",\"level_cm\":%.1f,\"level_pct\":%.1f,\"leak\":%s}",
      NODE_ID, SENSOR, ts, cm, pct, leak ? "true" : "false");
    bool ok = mqtt.publish(TOPIC, msg);
    Serial.printf("raw=%d  %s  %s\n", raw, ok ? "PUBLISHED" : "PUBLISH FAILED", msg);
  }
}
