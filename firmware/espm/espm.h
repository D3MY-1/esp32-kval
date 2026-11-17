#pragma once

/* ESPM library for the ESP32. Call espm_init, add your commands, config and
 * telemetry, then call espm_start. Everything returns ESPM_ERR_OK or an error.
 *
 * Names can't have spaces. They can be up to 32 characters long, but config
 * names only 15, because that's the NVS limit. */

#include "../../protocol/espm_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Start here. Run nvs_flash_init() first, we keep config values in NVS. */
enum espm_err espm_init(const char *name, struct espm_fw_version fw);

/* Adds a command. fn is called with ctx when it arrives. Keep fn short: the CLI
 * waits only 300 ms for the reply. */
enum espm_err espm_on_command(const char *name, enum espm_value_type arg_type,
                              espm_command_fn fn, void *ctx);

/* Adds an int setting. Put the default in *v first, a saved value replaces it.
 * The library keeps the pointer, so use a global or static variable. */
enum espm_err espm_config_int(const char *name, int32_t *v, int32_t min,
                              int32_t max);

/* Same for float. */
enum espm_err espm_config_float(const char *name, float *v, float min,
                                float max);

/* Same for bool. */
enum espm_err espm_config_bool(const char *name, bool *v);

/* Same for text, up to buf_size - 1 characters and never more than 64. Another
 * task may see half of the new text during a change. */
enum espm_err espm_config_string(const char *name, char *buf, size_t buf_size);

/* Adds an int telemetry value. The library reads the variable on every request,
 * so it has to be global or static. */
enum espm_err espm_telemetry_int(const char *name, const int32_t *v);

/* Same for float. With NaN or infinity the whole request fails. */
enum espm_err espm_telemetry_float(const char *name, const float *v);

/* Same for bool. */
enum espm_err espm_telemetry_bool(const char *name, const bool *v);

/* Call this last. You can't add anything after it. */
enum espm_err espm_start(void);
