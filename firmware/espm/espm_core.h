#pragma once

/* The part of the library that handles the protocol. It has no ESP32 code, so
 * the tests can run it on a PC. */

#include "../../protocol/packet.h"
#include "../../protocol/payload.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* One command, config or telemetry entry, and what we need to use it. */
struct espm_item {
  struct espm_entry entry;
  union {
    struct {
      espm_command_fn fn;
      void *ctx;
    } command;
    struct {
      void *ptr;
      union {
        struct {
          int32_t min, max;
        } i;
        struct {
          float min, max;
        } f;
        size_t max_len;
      } limit;
    } config;
    struct {
      const void *ptr;
    } telemetry;
  } u;
};

/* NVS keys can't be longer. */
#define ESPM_MAX_CONFIG_NAME 15

/* Saves a config value before it changes. Return false if saving failed, then
 * the old value stays. */
typedef bool (*espm_config_save_fn)(const struct espm_entry *key,
                                    const struct espm_value *value, void *ctx);

/* Returns milliseconds since boot. Goes back to 0 after about 49.7 days. */
typedef uint32_t (*espm_uptime_fn)(void *ctx);

/* The last COMMAND or CONFIG_SET we answered. If the same request comes again,
 * we repeat the ACK and don't run it twice. */
struct espm_last_ack {
  bool valid;
  uint32_t sender;
  enum espm_type type;
  uint16_t seq;
  enum espm_status status;
};

/* Everything we know about this device. */
struct espm_device {
  struct espm_name name;
  uint8_t id[ESPM_ID_SIZE];
  struct espm_fw_version fw_version;
  uint8_t item_count;
  struct espm_item items[ESPM_MAX_ENTRIES];
  struct espm_last_ack last_ack;
  espm_config_save_fn config_save; /* NULL: values are not saved */
  void *config_save_ctx;
  espm_uptime_fn uptime; /* NULL: uptime is always 0 */
  void *uptime_ctx;
};

/* Makes one number from the address and port, to tell senders apart. Both are
 * in host byte order. */
static inline uint32_t espm_sender(uint32_t ipv4, uint16_t port) {
  return ipv4 ^ ((uint32_t)port * 2654435761u);
}

/* Start here. Clears dev and sets its name, ID and firmware version. */
enum espm_err espm_device_init(struct espm_device *dev, const char *name,
                               const uint8_t id[ESPM_ID_SIZE],
                               struct espm_fw_version fw_version);

/* Adds an entry that only shows up in ANNOUNCE. It has no handler or variable,
 * so using it gives HANDLER_FAILED. Normally you want one of the functions
 * below.
 *
 * All the add functions return the same errors and change nothing if they fail:
 * ESPM_ERR_NAME  - bad name
 * ESPM_ERR_KIND  - bad type, NULL pointer, bad limits, or the variable is
 *                  already outside the limits
 * ESPM_ERR_ENTRY - no room left, or the name is already used */
enum espm_err espm_device_add(struct espm_device *dev, const char *name,
                              enum espm_kind_type kind,
                              enum espm_value_type type);

/* Adds a command. We call fn with your ctx when it arrives. */
enum espm_err espm_device_add_command(struct espm_device *dev, const char *name,
                                      enum espm_value_type arg_type,
                                      espm_command_fn fn, void *ctx);

/* Adds a config value. We keep the pointer, so it must be global or static. */
enum espm_err espm_device_add_config_int(struct espm_device *dev,
                                         const char *name, int32_t *v,
                                         int32_t min, int32_t max);
enum espm_err espm_device_add_config_float(struct espm_device *dev,
                                           const char *name, float *v,
                                           float min, float max);
enum espm_err espm_device_add_config_bool(struct espm_device *dev,
                                          const char *name, bool *v);
/* Same for text, up to buf_size - 1 characters and never more than 64. */
enum espm_err espm_device_add_config_string(struct espm_device *dev,
                                            const char *name, char *buf,
                                            size_t buf_size);

/* Sets the function that saves config values. */
void espm_device_set_config_save(struct espm_device *dev,
                                 espm_config_save_fn fn, void *ctx);

/* Adds a telemetry value. We read the variable on every request, so it has to
 * be global or static. */
enum espm_err espm_device_add_telemetry_int(struct espm_device *dev,
                                            const char *name, const int32_t *v);
enum espm_err espm_device_add_telemetry_float(struct espm_device *dev,
                                              const char *name, const float *v);
enum espm_err espm_device_add_telemetry_bool(struct espm_device *dev,
                                             const char *name, const bool *v);

/* Sets the function that returns the uptime. */
void espm_device_set_uptime(struct espm_device *dev, espm_uptime_fn fn,
                            void *ctx);

/* Changes a config value without saving it. Used at startup to load saved
 * values. */
enum espm_status espm_device_config_write(struct espm_device *dev,
                                          const struct espm_name *key,
                                          const struct espm_value *value);

/* The main function: takes one received packet and writes the reply into out.
 * Returns the reply length, or 0 if there's nothing to send. We don't answer
 * broken packets.
 *
 * DISCOVER, IDENTIFY -> ANNOUNCE
 * COMMAND            -> ACK
 * CONFIG_GET         -> CONFIG_VALUE, or ACK if something is wrong
 * CONFIG_SET         -> ACK
 * TELEMETRY_GET      -> TELEMETRY, or ACK if something is wrong */
size_t espm_handle(struct espm_device *dev, uint32_t sender, const uint8_t *in,
                   size_t in_len, uint8_t *out, size_t out_size);
