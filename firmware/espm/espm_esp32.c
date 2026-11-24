#include "esp_err.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "espm.h"
#include "espm_core.h"
#include "espm_types.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "payload.h"
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

enum espm_device_state { ESPM_STATE_NONE, ESPM_STATE_INIT, ESPM_STATE_STARTED };

static struct espm_device s_dev;

static int s_fd = -1;

static enum espm_device_state state = ESPM_STATE_NONE;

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
    state = ESPM_STATE_NONE;
    return error;
  }
  state = ESPM_STATE_INIT;
  return error;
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
  return espm_device_add(&s_dev, name, ESPM_KIND_CONFIG, ESPM_VALUE_INT);
}
enum espm_err espm_config_float(const char *name, float *v, float min,
                                float max) {

  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  return espm_device_add(&s_dev, name, ESPM_KIND_CONFIG, ESPM_VALUE_FLOAT);
}
enum espm_err espm_config_bool(const char *name, bool *v) {

  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  return espm_device_add(&s_dev, name, ESPM_KIND_CONFIG, ESPM_VALUE_BOOL);
}
enum espm_err espm_config_string(const char *name, char *buf, size_t buf_size) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  return espm_device_add(&s_dev, name, ESPM_KIND_CONFIG, ESPM_VALUE_STRING);
}
enum espm_err espm_telemetry_int(const char *name, const int32_t *v) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  return espm_device_add(&s_dev, name, ESPM_KIND_TELEMETRY, ESPM_VALUE_INT);
}
enum espm_err espm_telemetry_float(const char *name, const float *v) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  return espm_device_add(&s_dev, name, ESPM_KIND_TELEMETRY, ESPM_VALUE_FLOAT);
}
enum espm_err espm_telemetry_bool(const char *name, const bool *v) {
  if (state != ESPM_STATE_INIT) {
    return ESPM_ERR_STATE;
  }
  return espm_device_add(&s_dev, name, ESPM_KIND_TELEMETRY, ESPM_VALUE_BOOL);
}

#define ESPM_TASK_STACK 4096

static const char *TAG = "espm";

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
