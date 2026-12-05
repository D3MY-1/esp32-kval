#pragma once

#include "espm_types.h"
#include "packet.h"
#include "wire.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ESPM_MAX_ENTRIES 32
#define ESPM_MAX_NAME 32

#define ESPM_ID_SIZE 6

enum espm_kind_type {
  ESPM_KIND_NONE,
  ESPM_KIND_COMMAND,
  ESPM_KIND_CONFIG,
  ESPM_KIND_TELEMETRY,

  ESPM_KIND_COUNT
};

struct espm_name {
  uint8_t len;
  char value[ESPM_MAX_NAME + 1];
};

struct espm_entry {
  struct espm_name name;
  enum espm_kind_type kind;
  enum espm_value_type type;
};

/* A name and its value, like "speed" and 10. */
struct espm_named_value {
  struct espm_name name;
  struct espm_value value;
};

struct espm_announce {
  struct espm_name name;
  uint8_t id[ESPM_ID_SIZE];
  struct espm_fw_version fw_version;
  uint8_t entry_count;
  struct espm_entry entries[ESPM_MAX_ENTRIES];
};

/* A name is 1-32 characters. No spaces, only printable ASCII. */
bool espm_name_valid(const char *name, uint8_t len);

/* Copies str into out if it's a valid name. */
enum espm_err espm_name_set(struct espm_name *out, const char *str);

/* The encode functions write a whole payload, the decode functions read one.
 * They return ESPM_ERR_PAYLOAD if something is wrong. */
enum espm_err espm_announce_encode(const struct espm_announce *announce,
                                   uint8_t *buf, size_t buf_size,
                                   uint16_t *out_len);

enum espm_err espm_announce_decode(struct espm_announce *announce,
                                   const uint8_t *buf, size_t len);

/* The write functions add one piece to a payload. They return false if it's
 * invalid or doesn't fit. */
bool espm_announce_head_write(struct writer *w, const struct espm_name *name,
                              const uint8_t id[ESPM_ID_SIZE],
                              struct espm_fw_version fw, uint8_t entry_count);

bool espm_name_write(struct writer *w, const struct espm_name *name);

bool espm_entry_write(struct writer *w, const struct espm_entry *entry);

/* Text is 0-64 printable ASCII characters, spaces allowed. */
bool espm_string_valid(const char *str, uint8_t len);

/* Copies str into out if it's valid text. */
enum espm_err espm_string_set(struct espm_string *out, const char *str);

/* NaN and infinity are not valid. */
bool espm_value_valid(const struct espm_value *value);

bool espm_value_write(struct writer *w, const struct espm_value *value);

/* Reads one value. Returns false if it's broken. */
bool espm_value_read(struct reader *r, struct espm_value *value);

/* For COMMAND, CONFIG_VALUE and CONFIG_SET. */
enum espm_err espm_named_value_encode(const struct espm_named_value *nv,
                                      uint8_t *buf, size_t buf_size,
                                      uint16_t *out_len);

enum espm_err espm_named_value_decode(struct espm_named_value *nv,
                                      const uint8_t *buf, size_t len);

/* For CONFIG_GET. */
enum espm_err espm_name_encode(const struct espm_name *name, uint8_t *buf,
                               size_t buf_size, uint16_t *out_len);

enum espm_err espm_name_decode(struct espm_name *name, const uint8_t *buf,
                               size_t len);

/* All telemetry values from one device. About 3.5 KB, so only the CLI and tests
 * use it. */
struct espm_telemetry {
  uint32_t uptime_ms;
  uint8_t count;
  struct espm_named_value values[ESPM_MAX_ENTRIES];
};

bool espm_telemetry_head_write(struct writer *w, uint32_t uptime_ms,
                               uint8_t count);

enum espm_err espm_telemetry_encode(const struct espm_telemetry *t,
                                    uint8_t *buf, size_t buf_size,
                                    uint16_t *out_len);

enum espm_err espm_telemetry_decode(struct espm_telemetry *t,
                                    const uint8_t *buf, size_t len);

/* For ACK. */
enum espm_err espm_ack_encode(enum espm_status status, uint8_t *buf,
                              size_t buf_size, uint16_t *out_len);

enum espm_err espm_ack_decode(enum espm_status *status, const uint8_t *buf,
                              size_t len);
