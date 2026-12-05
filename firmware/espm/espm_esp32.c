
#include "esp_err.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_timer.h"
#include "espm.h"
#include "espm_core.h"
#include "espm_types.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "nvs.h"
#include "payload.h"
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum espm_device_state { ESPM_STATE_NONE, ESPM_STATE_INIT, ESPM_STATE_STARTED };

static struct espm_device s_dev;

static int s_fd = -1;

static enum espm_device_state state = ESPM_STATE_NONE;

/* The "espm" namespace in NVS. */
static nvs_handle_t s_nvs;

static const char *TAG = "espm";

static uint32_t uptime_ms(void *ctx) {
  (void)ctx;
  return (uint32_t)(esp_timer_get_time() / 1000);
}

/* Saves a config value. NVS can't store floats, so we save their bits. */
static bool nvs_save(const struct espm_entry *key,
                     const struct espm_value *value, void *ctx) {
  (void)ctx;
  const char *k = key->name.value;
  esp_err_t err;

  switch (value->type) {
  case ESPM_VALUE_INT:
    err = nvs_set_i32(s_nvs, k, value->u.i);
    break;
  case ESPM_VALUE_FLOAT: {
    uint32_t bits;
    memcpy(&bits, &value->u.f, sizeof bits);
    err = nvs_set_u32(s_nvs, k, bits);
    break;
  }
  case ESPM_VALUE_BOOL:
    err = nvs_set_u8(s_nvs, k, value->u.b ? 1 : 0);
    break;
  case ESPM_VALUE_STRING:
    err = nvs_set_str(s_nvs, k, value->u.s.value);
    break;
  default:
    return false;
  }

  if (err == ESP_OK) {
    err = nvs_commit(s_nvs);
  }
  if (err != ESP_OK) {
    ESP_LOGW(TAG, "saving %s failed: %s", k, esp_err_to_name(err));
    return false;
  }
  return true;
}

/* Loads the saved value, if there is one and it's valid. */
static void nvs_load(const char *name, enum espm_value_type type) {
  struct espm_value v;
  memset(&v, 0, sizeof v);
  v.type = type;
  esp_err_t err;

  switch (type) {
  case ESPM_VALUE_INT:
    err = nvs_get_i32(s_nvs, name, &v.u.i);
    break;
  case ESPM_VALUE_FLOAT: {
    uint32_t bits = 0;
    err = nvs_get_u32(s_nvs, name, &bits);
    memcpy(&v.u.f, &bits, sizeof bits);
    break;
  }
  case ESPM_VALUE_BOOL: {
    uint8_t b = 0;
    err = nvs_get_u8(s_nvs, name, &b);
    if (err == ESP_OK && b > 1) {
      err = ESP_ERR_INVALID_STATE;
    }
    v.u.b = b == 1;
    break;
  }
  case ESPM_VALUE_STRING: {
    size_t size = sizeof v.u.s.value;
    err = nvs_get_str(s_nvs, name, v.u.s.value, &size);
    if (err == ESP_OK) {
      v.u.s.len = (uint8_t)(size - 1);
    }
    break;
  }
  default:
    return;
  }

  if (err == ESP_ERR_NVS_NOT_FOUND) {
    return; /* nothing saved yet */
  }
  if (err != ESP_OK) {
    ESP_LOGW(TAG, "saved %s unreadable (%s), using default", name,
             esp_err_to_name(err));
    return;
  }

  struct espm_name key;
  espm_name_set(&key, name);
  enum espm_status st = espm_device_config_write(&s_dev, &key, &v);
  if (st != ESPM_STATUS_OK) {
    ESP_LOGW(TAG, "saved %s rejected (status %d), using default", name,
             (int)st);
  } else {
    ESP_LOGI(TAG, "loaded %s from nvs", name);
  }
}

enum espm_err espm_init(const char *name, struct espm_fw_version fw) {

  if (state != ESPM_STATE_NONE) {
    return ESPM_ERR_STATE;
  }

  uint8_t id[ESPM_ID_SIZE];

  esp_err_t err = esp_read_mac(id, ESP_MAC_WIFI_STA);

  if (err != ESP_OK) {
    return ESPM_ERR_UNEXP;
  }

  enum espm_err error = espm_device_init(&s_dev, name, id, fw);

  if (error != ESPM_ERR_OK) {
    return error;
  }

  err = nvs_open("espm", NVS_READWRITE, &s_nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "nvs_open failed: %s (was nvs_flash_init called?)",
             esp_err_to_name(err));
    return ESPM_ERR_UNEXP;
  }
  espm_device_set_config_save(&s_dev, nvs_save, NULL);
  espm_device_set_uptime(&s_dev, uptime_ms, NULL);

  state = ESPM_STATE_INIT;
  return ESPM_ERR_OK;
}

enum espm_err espm_on_command(const char *name, enum espm_value_type arg_type,
                              espm_command_fn fn, void *ctx) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }

  return espm_device_add_command(&s_dev, name, arg_type, fn, ctx);
}
enum espm_err espm_config_int(const char *name, int32_t *v, int32_t min,
                              int32_t max) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  enum espm_err err = espm_device_add_config_int(&s_dev, name, v, min, max);
  if (err == ESPM_ERR_OK) {
    nvs_load(name, ESPM_VALUE_INT);
  }
  return err;
}

enum espm_err espm_config_float(const char *name, float *v, float min,
                                float max) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  enum espm_err err = espm_device_add_config_float(&s_dev, name, v, min, max);
  if (err == ESPM_ERR_OK) {
    nvs_load(name, ESPM_VALUE_FLOAT);
  }
  return err;
}

enum espm_err espm_config_bool(const char *name, bool *v) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  enum espm_err err = espm_device_add_config_bool(&s_dev, name, v);
  if (err == ESPM_ERR_OK) {
    nvs_load(name, ESPM_VALUE_BOOL);
  }
  return err;
}

enum espm_err espm_config_string(const char *name, char *buf, size_t buf_size) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  enum espm_err err =
      espm_device_add_config_string(&s_dev, name, buf, buf_size);
  if (err == ESPM_ERR_OK) {
    nvs_load(name, ESPM_VALUE_STRING);
  }
  return err;
}

enum espm_err espm_telemetry_int(const char *name, const int32_t *v) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  return espm_device_add_telemetry_int(&s_dev, name, v);
}

enum espm_err espm_telemetry_float(const char *name, const float *v) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  return espm_device_add_telemetry_float(&s_dev, name, v);
}

enum espm_err espm_telemetry_bool(const char *name, const bool *v) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  return espm_device_add_telemetry_bool(&s_dev, name, v);
}

#define ESPM_TASK_STACK 6144 /* with 4096 only 1 KB was left */

/* Too big for the task stack. */
static uint8_t s_in[ESPM_MAX_PACKET + 1];
static uint8_t s_out[ESPM_MAX_PACKET];

static void espm_task(void *arg) {
  (void)arg;
  unsigned stack_low = ESPM_TASK_STACK;
  ESP_LOGI(TAG, "listening on udp port %d", ESPM_PORT);

  for (;;) {
    struct sockaddr_in from;
    socklen_t fromlen = sizeof from;
    int n = recvfrom(s_fd, s_in, sizeof s_in, 0, (struct sockaddr *)&from,
                     &fromlen);
    if (n < 0) {
      ESP_LOGW(TAG, "recvfrom failed: errno %d", errno);
      vTaskDelay(pdMS_TO_TICKS(100));
      continue;
    }

    uint32_t sender =
        espm_sender(ntohl(from.sin_addr.s_addr), ntohs(from.sin_port));
    size_t len =
        espm_handle(&s_dev, sender, s_in, (size_t)n, s_out, sizeof s_out);
    if (len > 0 &&
        sendto(s_fd, s_out, len, 0, (struct sockaddr *)&from, fromlen) < 0) {
      ESP_LOGW(TAG, "sendto failed: errno %d", errno);
    }

    /* Log each new low, to check that ESPM_TASK_STACK is big enough. */
    unsigned free_now = (unsigned)uxTaskGetStackHighWaterMark(NULL);
    if (free_now < stack_low) {
      ESP_LOGI(TAG, "stack free low: %u of %d bytes", free_now,
               ESPM_TASK_STACK);
      stack_low = free_now;
    }
  }
}

enum espm_err espm_start(void) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    return ESPM_ERR_UNEXP;
  }
  int on = 1;
  setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);

  struct sockaddr_in addr = {.sin_family = AF_INET,
                             .sin_port = htons(ESPM_PORT),
                             .sin_addr.s_addr = htonl(INADDR_ANY)};

  if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
    close(fd);
    return ESPM_ERR_UNEXP;
  }
  s_fd = fd;

  if (xTaskCreate(espm_task, "espm", ESPM_TASK_STACK, NULL, 5, NULL) !=
      pdPASS) {
    close(fd);
    s_fd = -1;
    return ESPM_ERR_UNEXP;
  }

  state = ESPM_STATE_STARTED;
  return ESPM_ERR_OK;
}
