/* ESPM demo for Arduino: connects to WiFi, then adds a few commands, settings
 * and telemetry values.
 *
 * The name is demo- plus the end of the MAC, like demo-bf60. To pick your own,
 * build with -DDEVICE_NAME=\"robot-1\". */

#include <Arduino.h>
#include <WiFi.h>

#include <atomic>

extern "C" {
#include "espm.h"
}

#include "wifi_secrets.h"

/* The blue LED on ESP32 DevKit boards. */
static const int LED_PIN = 2;
static const int32_t BLINK_MAX = 50;

/* Telemetry values. The library reads them when someone asks. */
static int32_t s_uptime_s;
static int32_t s_free_heap;
static int32_t s_rssi;     /* WiFi signal in dBm, 0 until known */
static int32_t s_commands; /* commands since boot */
static bool s_led;         /* is the LED on now */

/* Setting: how long the LED stays on and off in a blink, in ms. */
static int32_t s_blink_ms = 200;
/* Setting: any text, to tell boards apart. */
static char s_label[33] = "demo board";

/* What loop() should do next: a blink count, or LED_SET plus 1 (on) or 0 (off).
 * 0 means nothing. */
static const uint32_t LED_SET = 1u << 31;
static std::atomic<uint32_t> s_led_request{0};

/* Command handlers. Keep them short, so they only tell loop() what to do. */
static espm_status led_on(const espm_value *, void *) {
  s_commands++;
  s_led_request = LED_SET | 1;
  return ESPM_STATUS_OK;
}

static espm_status led_off(const espm_value *, void *) {
  s_commands++;
  s_led_request = LED_SET | 0;
  return ESPM_STATUS_OK;
}

static espm_status blink(const espm_value *arg, void *) {
  s_commands++;
  if (arg->u.i < 1 || arg->u.i > BLINK_MAX) {
    return ESPM_STATUS_BAD_VALUE;
  }
  s_led_request = static_cast<uint32_t>(arg->u.i);
  return ESPM_STATUS_OK;
}

static void led_set(bool on) {
  digitalWrite(LED_PIN, on ? HIGH : LOW);
  s_led = on;
}

static const char *device_name() {
#ifdef DEVICE_NAME
  return DEVICE_NAME;
#else
  static char name[sizeof "demo-xxxx"];
  uint8_t mac[6];
  WiFi.macAddress(mac);
  snprintf(name, sizeof name, "demo-%02x%02x", mac[4], mac[5]);
  return name;
#endif
}

static void wifi_connect() {
  WiFi.mode(WIFI_STA);
  /* With power save on, the board misses some DISCOVER packets. */
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  Serial.printf("connecting to \"%s\"", WIFI_SSID);
  while (WiFi.status() != WL_CONNECTED) {
    delay(250);
    Serial.print('.');
  }
  Serial.printf("\ngot ip %s\n", WiFi.localIP().toString().c_str());
}

/* Adds everything and starts the library. */
static bool espm_setup(const char *name) {
  espm_err err = espm_init(name, espm_fw_version{0, 1, 0});
  if (err == ESPM_ERR_OK) {
    err = espm_on_command("led_on", ESPM_VALUE_NONE, led_on, nullptr);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_on_command("led_off", ESPM_VALUE_NONE, led_off, nullptr);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_on_command("blink", ESPM_VALUE_INT, blink, nullptr);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_config_int("blink_ms", &s_blink_ms, 50, 2000);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_config_string("label", s_label, sizeof s_label);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_telemetry_int("uptime_s", &s_uptime_s);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_telemetry_int("free_heap", &s_free_heap);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_telemetry_int("rssi", &s_rssi);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_telemetry_int("commands", &s_commands);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_telemetry_bool("led", &s_led);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_start();
  }
  if (err != ESPM_ERR_OK) {
    Serial.printf("espm setup failed: %d\n", static_cast<int>(err));
    return false;
  }
  return true;
}

void setup() {
  Serial.begin(115200);
  pinMode(LED_PIN, OUTPUT);
  led_set(false);

  /* Arduino already runs nvs_flash_init() for us. */
  wifi_connect();

  const char *name = device_name();
  Serial.printf("device name \"%s\"\n", name);
  if (!espm_setup(name)) {
    for (;;) {
      delay(1000);
    }
  }
  Serial.printf("label \"%s\", blink_ms %d\n", s_label, (int)s_blink_ms);
}

void loop() {
  static uint32_t blink_left = 0; /* on and off steps left */
  static uint32_t blink_at = 0;   /* when the LED last changed */
  static uint32_t stats_at = 0;   /* when telemetry was last updated */
  uint32_t now = millis();

  uint32_t req = s_led_request.exchange(0);
  if (req & LED_SET) {
    blink_left = 0;
    led_set(req & 1);
  } else if (req != 0) {
    blink_left = req * 2; /* on + off for each blink */
    blink_at = now;
    led_set(false);
  }

  if (blink_left > 0 && now - blink_at >= static_cast<uint32_t>(s_blink_ms)) {
    blink_at = now;
    blink_left--;
    led_set(!s_led);
  }

  if (now - stats_at >= 1000) {
    stats_at = now;
    s_uptime_s = static_cast<int32_t>(now / 1000);
    s_free_heap = static_cast<int32_t>(ESP.getFreeHeap());
    if (WiFi.status() == WL_CONNECTED) {
      s_rssi = WiFi.RSSI(); /* else keep the last value */
    }
  }

  delay(5);
}
