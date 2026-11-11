#include "../protocol/packet.h"
#include "../protocol/payload.h"

#include <float.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int checks = 0;
static int failures = 0;

#define CHECK(cond)                                                            \
  do {                                                                         \
    checks++;                                                                  \
    if (!(cond)) {                                                             \
      failures++;                                                              \
      fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
    }                                                                          \
  } while (0)

#define CHECK_ERR(got, want)                                                   \
  do {                                                                         \
    checks++;                                                                  \
    int g_ = (got), w_ = (want);                                               \
    if (g_ != w_) {                                                            \
      failures++;                                                              \
      fprintf(stderr, "%s:%d: %s returned %d, expected %s (%d)\n", __FILE__,   \
              __LINE__, #got, g_, #want, w_);                                  \
    }                                                                          \
  } while (0)

static uint8_t buf[ESPM_MAX_PAYLOAD + 16];
static uint8_t out[ESPM_MAX_PAYLOAD + 16];
static struct espm_announce in;
static struct espm_announce ann;

static const uint8_t test_id[ESPM_ID_SIZE] = {0x24, 0x6F, 0x28,
                                              0xAA, 0xBB, 0xCC};

/* A small announce with one command and one telemetry value. */
static const uint8_t small_bytes[] = {
    0x04, 'd',  'e',  'v',  '1',                   /* name */
    0x24, 0x6F, 0x28, 0xAA, 0xBB, 0xCC,            /* ID */
    0x01, 0x02, 0x03,                              /* fw_version */
    0x02,                                          /* number of entries */
    0x06, 'r',  'e',  'b',  'o',  'o',  't', 0x01, 0x00, /* command, none */
    0x04, 't',  'e',  'm',  'p',  0x03, 0x02,      /* telemetry, float */
};

static void set_name(struct espm_name *n, const char *s) {
  size_t len = strlen(s);
  memset(n, 0, sizeof(*n));
  memcpy(n->value, s, len);
  n->len = (uint8_t)len;
}

static void set_small(void) {
  memset(&in, 0, sizeof(in));
  set_name(&in.name, "dev1");
  memcpy(in.id, test_id, ESPM_ID_SIZE);
  in.fw_version.major = 1;
  in.fw_version.minor = 2;
  in.fw_version.patch = 3;
  in.entry_count = 2;
  set_name(&in.entries[0].name, "reboot");
  in.entries[0].kind = ESPM_KIND_COMMAND;
  in.entries[0].type = ESPM_VALUE_NONE;
  set_name(&in.entries[1].name, "temp");
  in.entries[1].kind = ESPM_KIND_TELEMETRY;
  in.entries[1].type = ESPM_VALUE_FLOAT;
}

/* The longest names, all different. */
static void set_max(void) {
  char name[ESPM_MAX_NAME + 1];

  memset(&in, 0, sizeof(in));
  memset(name, 'D', ESPM_MAX_NAME);
  name[ESPM_MAX_NAME] = '\0';
  set_name(&in.name, name);
  memcpy(in.id, test_id, ESPM_ID_SIZE);
  in.fw_version.major = 255;
  in.fw_version.minor = 0;
  in.fw_version.patch = 127;
  in.entry_count = ESPM_MAX_ENTRIES;

  for (int i = 0; i < ESPM_MAX_ENTRIES; i++) {
    memset(name, 'a' + (i % 26), ESPM_MAX_NAME);
    name[0] = (char)('0' + i / 10);
    name[1] = (char)('0' + i % 10);
    set_name(&in.entries[i].name, name);
    in.entries[i].kind = (enum espm_kind_type)(ESPM_KIND_COMMAND + i % 3);
    in.entries[i].type = (enum espm_value_type)(ESPM_VALUE_INT + i % 4);
  }
}

static bool same_name(const struct espm_name *a, const struct espm_name *b) {
  return a->len == b->len && memcmp(a->value, b->value, a->len) == 0;
}

static bool same_announce(const struct espm_announce *a,
                          const struct espm_announce *b) {
  if (!same_name(&a->name, &b->name) ||
      memcmp(a->id, b->id, ESPM_ID_SIZE) != 0 ||
      a->fw_version.major != b->fw_version.major ||
      a->fw_version.minor != b->fw_version.minor ||
      a->fw_version.patch != b->fw_version.patch ||
      a->entry_count != b->entry_count) {
    return false;
  }

  for (int i = 0; i < a->entry_count; i++) {
    if (!same_name(&a->entries[i].name, &b->entries[i].name) ||
        a->entries[i].kind != b->entries[i].kind ||
        a->entries[i].type != b->entries[i].type) {
      return false;
    }
  }
  return true;
}

/* ---- espm_announce_encode ---- */

/* Expected bytes, written by hand. */
static void test_encode_exact_bytes(void) {
  uint16_t n = 0;
  set_small();

  CHECK_ERR(espm_announce_encode(&in, out, sizeof(out), &n), ESPM_ERR_OK);
  CHECK(n == sizeof(small_bytes));
  CHECK(memcmp(out, small_bytes, sizeof(small_bytes)) == 0);
}

/* ---- espm_announce_decode ---- */

/* Anything cut short must fail. */
static void test_decode_truncated(void) {
  for (size_t len = 0; len < sizeof(small_bytes); len++) {
    CHECK_ERR(espm_announce_decode(&ann, small_bytes, len), ESPM_ERR_PAYLOAD);
  }
}

static void test_decode_bad_name_chars(void) {
  const uint8_t bad[] = {0x00, 0x1F, 0x20, 0x7F, 0x80, 0xFF};

  for (size_t i = 0; i < sizeof(bad); i++) {
    memcpy(buf, small_bytes, sizeof(small_bytes));
    buf[2] = bad[i]; /* inside the device name */
    CHECK_ERR(espm_announce_decode(&ann, buf, sizeof(small_bytes)),
              ESPM_ERR_PAYLOAD);

    memcpy(buf, small_bytes, sizeof(small_bytes));
    buf[25] = bad[i]; /* inside the second entry name */
    CHECK_ERR(espm_announce_decode(&ann, buf, sizeof(small_bytes)),
              ESPM_ERR_PAYLOAD);
  }
}

/* ---- encode + decode together ---- */

static void test_roundtrip_max(void) {
  uint16_t n = 0;
  set_max();

  CHECK_ERR(espm_announce_encode(&in, out, sizeof(out), &n), ESPM_ERR_OK);
  memset(&ann, 0, sizeof(ann));
  CHECK_ERR(espm_announce_decode(&ann, out, n), ESPM_ERR_OK);
  CHECK(same_announce(&in, &ann));
  CHECK(ann.entries[ESPM_MAX_ENTRIES - 1].name.value[ESPM_MAX_NAME] == '\0');
}
#define NONFINITE_COUNT (sizeof(nonfinite_bits) / sizeof(nonfinite_bits[0]))

/* One named value with its bytes written by hand. *value_off is where the type
 * starts. */

#define SAMPLE_COUNT 8
#define STATUS_BYTE_COUNT (sizeof(status_bytes) / sizeof(status_bytes[0]))

int main(void) {

  test_encode_exact_bytes();

  test_decode_truncated();
  test_decode_bad_name_chars();

  test_roundtrip_max();

  printf("test_payload: %d checks, %d failed\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
