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

/* The last COMMAND we answered. If the same request comes again,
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

/* The main function: takes one received packet and writes the reply into out.
 * Returns the reply length, or 0 if there's nothing to send. We don't answer
 * broken packets.
 *
 * DISCOVER, IDENTIFY -> ANNOUNCE
 * COMMAND            -> ACK */
size_t espm_handle(struct espm_device *dev, uint32_t sender, const uint8_t *in,
                   size_t in_len, uint8_t *out, size_t out_size);
