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

/* ---- hand-built payloads ---- */

/* Built by hand, without espm_announce_encode. */
static void put_u8(uint8_t *b, size_t *pos, uint8_t v) { b[(*pos)++] = v; }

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

/* ---- writers ---- */

static bool untouched_from(size_t from) {
  for (size_t i = from; i < sizeof(out); i++) {
    if (out[i] != 0xEE) {
      return false;
    }
  }
  return true;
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

/* ==== string and typed values, named value, ACK ==== */

static void put_u32(uint8_t *b, size_t *pos, uint32_t v) {
  put_u8(b, pos, (uint8_t)(v >> 24));
  put_u8(b, pos, (uint8_t)(v >> 16));
  put_u8(b, pos, (uint8_t)(v >> 8));
  put_u8(b, pos, (uint8_t)v);
}

/* Every kind of NaN and infinity. */
static const uint32_t nonfinite_bits[] = {
    0x7FC00000, 0xFFC00000, 0x7F800001, 0xFF800001, 0x7FBFFFFF,
    0x7FFFFFFF, 0xFFFFFFFF, 0x7FA00000, 0x7F800000, 0xFF800000,
};
#define NONFINITE_COUNT (sizeof(nonfinite_bits) / sizeof(nonfinite_bits[0]))

static struct espm_value none_value(void) {
  struct espm_value v;
  memset(&v, 0, sizeof(v));
  v.type = ESPM_VALUE_NONE;
  return v;
}

static struct espm_value int_value(int32_t i) {
  struct espm_value v = none_value();
  v.type = ESPM_VALUE_INT;
  v.u.i = i;
  return v;
}

static struct espm_value float_value(float f) {
  struct espm_value v = none_value();
  v.type = ESPM_VALUE_FLOAT;
  v.u.f = f;
  return v;
}

static struct espm_value bool_value(bool b) {
  struct espm_value v = none_value();
  v.type = ESPM_VALUE_BOOL;
  v.u.b = b;
  return v;
}

/* No checks, so it can build invalid strings. */
static struct espm_value string_value(const char *s) {
  struct espm_value v = none_value();
  size_t len = strlen(s);
  v.type = ESPM_VALUE_STRING;
  memcpy(v.u.s.value, s, len);
  v.u.s.value[len] = '\0';
  v.u.s.len = (uint8_t)len;
  return v;
}

/* 64 different printable bytes, space included. */
static void fill_max_string(char *s) {
  for (int i = 0; i < ESPM_MAX_STRING; i++) {
    s[i] = (char)(0x20 + i);
  }
  s[ESPM_MAX_STRING] = '\0';
}

/* One named value with its bytes written by hand. *value_off is where the type
 * starts. */

#define SAMPLE_COUNT 8

static struct espm_named_value sample(int i) {
  char longest[ESPM_MAX_STRING + 1];
  fill_max_string(longest);
  const struct espm_value values[SAMPLE_COUNT] = {
      none_value(),       int_value(INT32_MIN), int_value(-2),
      float_value(-0.0f), float_value(1.5f),    bool_value(true),
      string_value(""),   string_value(longest)};
  struct espm_named_value nv;
  memset(&nv, 0, sizeof(nv));
  set_name(&nv.name, "sample");
  nv.value = values[i];
  return nv;
}

/* ---- espm_value_read ---- */

static void test_value_read_nonfinite(void) {
  for (size_t i = 0; i < NONFINITE_COUNT; i++) {
    uint8_t b[5];
    size_t pos = 0;
    put_u8(b, &pos, 0x02);
    put_u32(b, &pos, nonfinite_bits[i]);

    struct espm_value v;
    struct reader r = {.buf = b, .len = sizeof(b), .pos = 0};
    CHECK(!espm_value_read(&r, &v));
  }
}

/* ---- espm_named_value_encode ---- */

/* Written out byte by byte. */
static void test_named_value_encode_exact_bytes(void) {
  const uint8_t temp[] = {0x04, 't', 'e', 'm', 'p', 0x02, 0x3F, 0xC0, 0x00,
                          0x00};
  const uint8_t reboot[] = {0x06, 'r', 'e', 'b', 'o', 'o', 't', 0x00};
  const uint8_t led[] = {0x03, 'l', 'e', 'd', 0x04, 0x01};
  const uint8_t mode[] = {0x04, 'm', 'o', 'd', 'e', 0x03, 0x02, 'o', 'n'};
  const uint8_t lvl[] = {0x03, 'l', 'v', 'l', 0x01, 0x80, 0x00, 0x00, 0x00};
  struct espm_named_value nv;
  uint16_t n = 0;

  set_name(&nv.name, "temp");
  nv.value = float_value(1.5f);
  CHECK_ERR(espm_named_value_encode(&nv, out, sizeof(out), &n), ESPM_ERR_OK);
  CHECK(n == sizeof(temp) && memcmp(out, temp, sizeof(temp)) == 0);

  set_name(&nv.name, "reboot");
  nv.value = none_value();
  CHECK_ERR(espm_named_value_encode(&nv, out, sizeof(out), &n), ESPM_ERR_OK);
  CHECK(n == sizeof(reboot) && memcmp(out, reboot, sizeof(reboot)) == 0);

  set_name(&nv.name, "led");
  nv.value = bool_value(true);
  CHECK_ERR(espm_named_value_encode(&nv, out, sizeof(out), &n), ESPM_ERR_OK);
  CHECK(n == sizeof(led) && memcmp(out, led, sizeof(led)) == 0);

  set_name(&nv.name, "mode");
  nv.value = string_value("on");
  CHECK_ERR(espm_named_value_encode(&nv, out, sizeof(out), &n), ESPM_ERR_OK);
  CHECK(n == sizeof(mode) && memcmp(out, mode, sizeof(mode)) == 0);

  set_name(&nv.name, "lvl");
  nv.value = int_value(INT32_MIN);
  CHECK_ERR(espm_named_value_encode(&nv, out, sizeof(out), &n), ESPM_ERR_OK);
  CHECK(n == sizeof(lvl) && memcmp(out, lvl, sizeof(lvl)) == 0);
}

/* ---- espm_named_value_decode ---- */

static void test_named_value_decode_truncated(void) {
  for (int i = 0; i < SAMPLE_COUNT; i++) {
    struct espm_named_value nv = sample(i);
    uint16_t len = 0;
    CHECK_ERR(espm_named_value_encode(&nv, buf, sizeof(buf), &len),
              ESPM_ERR_OK);
    for (size_t cut = 0; cut < len; cut++) {
      CHECK_ERR(espm_named_value_decode(&nv, buf, cut), ESPM_ERR_PAYLOAD);
    }
  }
}

/* Values just past what the protocol allows. */
static void test_decode_bad_values(void) {
  struct espm_named_value nv;
  uint8_t text[4 + ESPM_MAX_STRING + 1] = {1, 'a', ESPM_VALUE_STRING,
                                           ESPM_MAX_STRING + 1};
  memset(&text[4], 'x', ESPM_MAX_STRING + 1);
  CHECK_ERR(espm_named_value_decode(&nv, text, sizeof(text)), ESPM_ERR_PAYLOAD);

  const uint8_t bad_bool[] = {1, 'a', ESPM_VALUE_BOOL, 2};
  CHECK_ERR(espm_named_value_decode(&nv, bad_bool, sizeof(bad_bool)),
            ESPM_ERR_PAYLOAD);

  const uint8_t bad_type[] = {1, 'a', ESPM_VALUE_COUNT};
  CHECK_ERR(espm_named_value_decode(&nv, bad_type, sizeof(bad_type)),
            ESPM_ERR_PAYLOAD);

  /* the kind of the last announce entry */
  memcpy(buf, small_bytes, sizeof(small_bytes));
  buf[sizeof(small_bytes) - 2] = ESPM_KIND_COUNT;
  CHECK_ERR(espm_announce_decode(&ann, buf, sizeof(small_bytes)),
            ESPM_ERR_PAYLOAD);
}

/* ---- ACK ---- */

static const struct {
  enum espm_status status;
  uint8_t byte;
} status_bytes[] = {
    {ESPM_STATUS_OK, 0},          {ESPM_STATUS_UNKNOWN_COMMAND, 1},
    {ESPM_STATUS_UNKNOWN_KEY, 2}, {ESPM_STATUS_BAD_TYPE, 3},
    {ESPM_STATUS_BAD_VALUE, 4},   {ESPM_STATUS_HANDLER_FAILED, 5},
};
#define STATUS_BYTE_COUNT (sizeof(status_bytes) / sizeof(status_bytes[0]))

static void test_ack_encode_bytes(void) {
  CHECK(STATUS_BYTE_COUNT == ESPM_STATUS_COUNT);

  for (size_t i = 0; i < STATUS_BYTE_COUNT; i++) {
    uint16_t n = 0xBEEF;
    memset(out, 0xEE, sizeof(out));
    CHECK_ERR(espm_ack_encode(status_bytes[i].status, out, sizeof(out), &n),
              ESPM_ERR_OK);
    CHECK(n == 1);
    CHECK(out[0] == status_bytes[i].byte);
    CHECK(untouched_from(1));
  }
}

/* ---- TELEMETRY ---- */

static struct espm_telemetry tin;
static struct espm_telemetry tout;

static void tel_add(struct espm_telemetry *t, const char *name,
                    struct espm_value v) {
  struct espm_named_value *nv = &t->values[t->count++];
  memset(nv, 0, sizeof *nv);
  espm_name_set(&nv->name, name);
  nv->value = v;
}

static struct espm_value tv_int(int32_t i) {
  struct espm_value v = {.type = ESPM_VALUE_INT};
  v.u.i = i;
  return v;
}

static struct espm_value tv_float(float f) {
  struct espm_value v = {.type = ESPM_VALUE_FLOAT};
  v.u.f = f;
  return v;
}

static struct espm_value tv_bool(bool b) {
  struct espm_value v = {.type = ESPM_VALUE_BOOL};
  v.u.b = b;
  return v;
}

static struct espm_value tv_str(const char *s) {
  struct espm_value v = {.type = ESPM_VALUE_STRING};
  espm_string_set(&v.u.s, s);
  return v;
}

/* uptime, then rpm = -2, temp = 1.5, door = true, msg = "hi" */
static const uint8_t TELEMETRY_SAMPLE[] = {
    0x01, 0x02, 0x03, 0x04,                         /* uptime, big-endian */
    0x04,                                           /* 4 values */
    0x03, 'r',  'p',  'm',  0x01, 0xff, 0xff, 0xff, 0xfe, /* int -2 */
    0x04, 't',  'e',  'm',  'p',  0x02, 0x3f, 0xc0, 0x00, 0x00, /* float 1.5 */
    0x04, 'd',  'o',  'o',  'r',  0x04, 0x01,       /* bool true */
    0x03, 'm',  's',  'g',  0x03, 0x02, 'h',  'i',  /* string "hi" */
};

static void setup_telemetry_sample(void) {
  memset(&tin, 0, sizeof tin);
  tin.uptime_ms = 0x01020304u;
  tel_add(&tin, "rpm", tv_int(-2));
  tel_add(&tin, "temp", tv_float(1.5f));
  tel_add(&tin, "door", tv_bool(true));
  tel_add(&tin, "msg", tv_str("hi"));
}

static void test_telemetry_encode_exact_bytes(void) {
  setup_telemetry_sample();
  uint16_t len = 0;
  CHECK_ERR(espm_telemetry_encode(&tin, out, sizeof out, &len), ESPM_ERR_OK);
  CHECK(len == sizeof TELEMETRY_SAMPLE);
  CHECK(memcmp(out, TELEMETRY_SAMPLE, sizeof TELEMETRY_SAMPLE) == 0);

  /* exactly the right buffer size is enough */
  CHECK_ERR(espm_telemetry_encode(&tin, out, sizeof TELEMETRY_SAMPLE, &len),
            ESPM_ERR_OK);
  CHECK(len == sizeof TELEMETRY_SAMPLE);
}

static void test_telemetry_decode_truncated(void) {
  for (size_t len = 0; len < sizeof TELEMETRY_SAMPLE; len++) {
    tout.count = 77;
    CHECK_ERR(espm_telemetry_decode(&tout, TELEMETRY_SAMPLE, len),
              ESPM_ERR_PAYLOAD);
    CHECK(tout.count == 0);
  }
  CHECK_ERR(espm_telemetry_decode(&tout, NULL, 0), ESPM_ERR_PAYLOAD);
}

int main(void) {

  test_encode_exact_bytes();

  test_decode_truncated();
  test_decode_bad_name_chars();

  test_roundtrip_max();

  test_value_read_nonfinite();

  test_named_value_encode_exact_bytes();

  test_named_value_decode_truncated();
  test_decode_bad_values();

  test_ack_encode_bytes();

  test_telemetry_encode_exact_bytes();
  test_telemetry_decode_truncated();

  printf("test_payload: %d checks, %d failed\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
