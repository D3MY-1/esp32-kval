/* Checks that a program needs only espm.h. Only compiled, never run. */

#include "../firmware/espm/espm.h"

/* This stops compiling if espm.h includes the internal headers. */
int espm_handle, espm_packet_decode, espm_name_valid, wr_u8;

static int32_t speed = 10, rpm;
static float gain, temp;
static bool armed, door;
static char label[16];

static enum espm_status on_move(const struct espm_value *arg, void *ctx) {
  (void)ctx;
  return arg->u.i > 0 ? ESPM_STATUS_OK : ESPM_STATUS_BAD_VALUE;
}

int main(void) {
  espm_init("robot-1", (struct espm_fw_version){1, 2, 3});
  espm_on_command("move", ESPM_VALUE_INT, on_move, NULL);
  espm_config_int("speed", &speed, 0, 100);
  espm_config_float("gain", &gain, 0.0f, 1.0f);
  espm_config_bool("armed", &armed);
  espm_config_string("label", label, sizeof label);
  espm_telemetry_int("rpm", &rpm);
  espm_telemetry_float("temp", &temp);
  espm_telemetry_bool("door", &door);
  return espm_start() == ESPM_ERR_OK ? 0 : 1;
}
