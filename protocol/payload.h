#pragma once

#include "packet.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ESPM_MAX_ENTRIES 32
#define ESPM_MAX_NAME 32

#define ESPM_ID_SIZE 6

enum espm_value_type {
  ESPM_VALUE_NONE,
  ESPM_VALUE_INT,
  ESPM_VALUE_FLOAT,
  ESPM_VALUE_STRING,
  ESPM_VALUE_BOOL,

  ESPM_VALUE_COUNT
};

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

struct espm_fw_version {
  uint8_t major;
  uint8_t minor;
  uint8_t patch;
};

struct espm_entry {
  struct espm_name name;
  enum espm_kind_type kind;
  enum espm_value_type type;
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
