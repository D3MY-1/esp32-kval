#pragma once

#include <stdint.h>

/* What the library and protocol functions return. */
enum espm_err {
  ESPM_ERR_OK,
  ESPM_ERR_MAGIC,
  ESPM_ERR_VERSION,
  ESPM_ERR_SIZE,
  ESPM_ERR_LENGTH,
  ESPM_ERR_TYPE,
  ESPM_ERR_CRC,

  ESPM_ERR_NAME,
  ESPM_ERR_KIND,
  ESPM_ERR_PAYLOAD,
  ESPM_ERR_ENTRY,

  ESPM_ERR_STATE,
  ESPM_ERR_UNEXP
};

/* Status in an ACK. The numbers go into the packet, so don't change them. */
enum espm_status {
  ESPM_STATUS_OK,
  ESPM_STATUS_UNKNOWN_COMMAND,
  ESPM_STATUS_UNKNOWN_KEY,
  ESPM_STATUS_BAD_TYPE,
  ESPM_STATUS_BAD_VALUE,
  ESPM_STATUS_HANDLER_FAILED,

  ESPM_STATUS_COUNT
};

/* Type of a value. The numbers go into the packet, so don't change them. */
enum espm_value_type {
  ESPM_VALUE_NONE,
  ESPM_VALUE_INT,
  ESPM_VALUE_FLOAT,
  ESPM_VALUE_STRING,
  ESPM_VALUE_BOOL,

  ESPM_VALUE_COUNT
};

struct espm_fw_version {
  uint8_t major;
  uint8_t minor;
  uint8_t patch;
};

struct espm_value;

/* Function for a command. arg is NULL if the command has no argument. */
typedef enum espm_status (*espm_command_fn)(const struct espm_value *arg,
                                            void *ctx);
