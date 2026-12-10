/* ESPM demo for ESP-IDF: connects to WiFi, then adds a few commands, settings
 * and telemetry values.
 *
 * The name is demo- plus the end of the MAC, like demo-bf60. To pick your own,
 * build with -DDEVICE_NAME=\"robot-1\". */

#include "espm.h"
#include "wifi_secrets.h"

#include "driver/gpio.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include <stdio.h>
#include <string.h>

#define GOT_IP_BIT BIT0

/* The blue LED on ESP32 DevKit boards. */
#define LED_GPIO GPIO_NUM_2
#define BLINK_MAX 50

static const char *TAG = "demo";

static EventGroupHandle_t s_wifi_events;
static TaskHandle_t s_led_task;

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

/* What we send to the LED task: a blink count, or LED_SET plus 1 (on) or 0
 * (off). */
#define LED_SET (1u << 31)

/* Command handlers. Keep them short, so they only message the LED task. */
static enum espm_status led_on(const struct espm_value *arg, void *ctx) {
  (void)arg;
  (void)ctx;
  s_commands++;
  xTaskNotify(s_led_task, LED_SET | 1, eSetValueWithOverwrite);
  return ESPM_STATUS_OK;
}

static enum espm_status led_off(const struct espm_value *arg, void *ctx) {
  (void)arg;
  (void)ctx;
  s_commands++;
  xTaskNotify(s_led_task, LED_SET | 0, eSetValueWithOverwrite);
  return ESPM_STATUS_OK;
}

static enum espm_status blink(const struct espm_value *arg, void *ctx) {
  (void)ctx;
  s_commands++;
  if (arg->u.i < 1 || arg->u.i > BLINK_MAX) {
    return ESPM_STATUS_BAD_VALUE;
  }
  xTaskNotify(s_led_task, (uint32_t)arg->u.i, eSetValueWithOverwrite);
  return ESPM_STATUS_OK;
}

static void led_set(uint32_t level) {
  gpio_set_level(LED_GPIO, level);
  s_led = level != 0;
}

/* Controls the LED. A new command stops the current blinking. */
static void led_task(void *arg) {
  (void)arg;
  uint32_t left = 0; /* on and off steps left */

  for (;;) {
    uint32_t msg;
    TickType_t wait = left > 0 ? pdMS_TO_TICKS(s_blink_ms) : portMAX_DELAY;
    if (xTaskNotifyWait(0, 0, &msg, wait) == pdTRUE) {
      if (msg & LED_SET) {
        left = 0;
        led_set(msg & 1);
      } else {
        left = msg * 2; /* on + off for each blink */
        led_set(0);
      }
      continue;
    }
    left--; /* odd = on, so it ends off */
    led_set(left % 2);
  }
}

static void led_init(void) {
  gpio_reset_pin(LED_GPIO);
  gpio_set_direction(LED_GPIO, GPIO_MODE_OUTPUT);
  gpio_set_level(LED_GPIO, 0);
  xTaskCreate(led_task, "led", 2048, NULL, 4, &s_led_task);
}

static void on_wifi_event(void *arg, esp_event_base_t base, int32_t id,
                          void *data) {
  (void)arg;

  if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
    esp_wifi_connect();
  } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
    ESP_LOGW(TAG, "wifi disconnected, retrying");
    xEventGroupClearBits(s_wifi_events, GOT_IP_BIT);
    esp_wifi_connect();
  } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
    const ip_event_got_ip_t *ev = data;
    ESP_LOGI(TAG, "got ip " IPSTR, IP2STR(&ev->ip_info.ip));
    xEventGroupSetBits(s_wifi_events, GOT_IP_BIT);
  }
}

static const char *device_name(void) {
#ifdef DEVICE_NAME
  return DEVICE_NAME;
#else
  static char name[sizeof "demo-xxxx"];
  uint8_t mac[6] = {0};
  if (esp_read_mac(mac, ESP_MAC_WIFI_STA) != ESP_OK) {
    ESP_LOGW(TAG, "cannot read the MAC, name is demo-0000");
  }
  snprintf(name, sizeof name, "demo-%02x%02x", mac[4], mac[5]);
  return name;
#endif
}

static void wifi_connect(void) {
  esp_err_t err = nvs_flash_init();
  if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
      err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    ESP_ERROR_CHECK(nvs_flash_erase());
    err = nvs_flash_init();
  }
  ESP_ERROR_CHECK(err);

  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  esp_netif_create_default_wifi_sta();

  wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&init));

  s_wifi_events = xEventGroupCreate();
  ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                             on_wifi_event, NULL));
  ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                             on_wifi_event, NULL));

  wifi_config_t cfg = {0};
  strncpy((char *)cfg.sta.ssid, WIFI_SSID, sizeof cfg.sta.ssid);
  strncpy((char *)cfg.sta.password, WIFI_PASS, sizeof cfg.sta.password);

  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
  ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &cfg));
  ESP_ERROR_CHECK(esp_wifi_start());
  /* With power save on, the board misses some DISCOVER packets. */
  ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

  ESP_LOGI(TAG, "connecting to \"%s\"", WIFI_SSID);
  xEventGroupWaitBits(s_wifi_events, GOT_IP_BIT, pdFALSE, pdTRUE,
                      portMAX_DELAY);
}

void app_main(void) {
  led_init();
  wifi_connect();

  const char *name = device_name();
  ESP_LOGI(TAG, "device name \"%s\"", name);
  enum espm_err err = espm_init(name, (struct espm_fw_version){0, 1, 0});
  if (err == ESPM_ERR_OK) {
    err = espm_on_command("led_on", ESPM_VALUE_NONE, led_on, NULL);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_on_command("led_off", ESPM_VALUE_NONE, led_off, NULL);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_on_command("blink", ESPM_VALUE_INT, blink, NULL);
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
    ESP_LOGE(TAG, "espm setup failed: %d", (int)err);
    return;
  }

  /* The library runs in its own task, so here we just update telemetry. */
  for (;;) {
    s_uptime_s = (int32_t)(esp_timer_get_time() / 1000000);
    s_free_heap = (int32_t)esp_get_free_heap_size();
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
      s_rssi = ap.rssi; /* else keep the last value */
    }
    vTaskDelay(pdMS_TO_TICKS(1000));
  }
}
