/* ESPM demo for ESP-IDF: connects to WiFi, then adds a few commands, settings
 * and telemetry values. */

#include "espm.h"
#include "wifi_secrets.h"

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include <string.h>

#define GOT_IP_BIT BIT0

static const char *TAG = "demo";

static EventGroupHandle_t s_wifi_events;

/* Telemetry values. The library reads them when someone asks. */
static int32_t s_uptime_s;

/* Command handlers. Keep them short, so they only message the LED task. */
static enum espm_status led_on(const struct espm_value *arg, void *ctx) {
  (void)arg;
  (void)ctx;
  return ESPM_STATUS_OK;
}

static enum espm_status led_off(const struct espm_value *arg, void *ctx) {
  (void)arg;
  (void)ctx;
  return ESPM_STATUS_OK;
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
  wifi_connect();

  enum espm_err err = espm_init("demo-1", (struct espm_fw_version){0, 1, 0});
  if (err == ESPM_ERR_OK) {
    err = espm_on_command("led_on", ESPM_VALUE_NONE, led_on, NULL);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_on_command("led_off", ESPM_VALUE_NONE, led_off, NULL);
  }
  if (err == ESPM_ERR_OK) {
    err = espm_telemetry_int("uptime_s", &s_uptime_s);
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
    vTaskDelay(pdMS_TO_TICKS(1000));
  }
}
