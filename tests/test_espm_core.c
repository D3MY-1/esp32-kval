#include "../firmware/espm/espm_core.h"
#include "../protocol/packet.h"
#include "../protocol/payload.h"

#include <float.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

static const uint8_t ID[ESPM_ID_SIZE] = {0x24, 0x6f, 0x28, 0xaa, 0xbb, 0xcc};
static const struct espm_fw_version FW = {1, 2, 3};

static struct espm_device dev;
static struct espm_packet pkt;
static struct espm_announce ann;
static uint8_t in[ESPM_MAX_PACKET + 16];
static uint8_t out[ESPM_MAX_PACKET + 16];

/* ---- helpers ---- */

static size_t make_request(enum espm_type type, uint16_t seq,
                           const uint8_t *payload, uint16_t len) {
  struct espm_packet req = {0};
  req.type = type;
  req.seq = seq;
  req.length = len;
  if (len > 0) {
    memcpy(req.payload, payload, len);
  }
  size_t n = 0;
  if (espm_packet_encode(&req, in, sizeof in, &n) != ESPM_ERR_OK) {
    return 0;
  }
  return n;
}

static void setup_robot(void) {
  espm_device_init(&dev, "robot-1", ID, FW);
  espm_device_add(&dev, "stop", ESPM_KIND_COMMAND, ESPM_VALUE_NONE);
  espm_device_add(&dev, "speed", ESPM_KIND_CONFIG, ESPM_VALUE_INT);
  espm_device_add(&dev, "temp", ESPM_KIND_TELEMETRY, ESPM_VALUE_FLOAT);
}

/* Decodes an ANNOUNCE reply. */
static bool reply_is_announce(size_t len, uint16_t seq) {
  return espm_packet_decode(&pkt, out, len) == ESPM_ERR_OK &&
         pkt.type == ESPM_ANNOUNCE && pkt.seq == seq &&
         espm_announce_decode(&ann, pkt.payload, pkt.length) == ESPM_ERR_OK;
}

static bool announce_matches_device(void) {
  if (ann.name.len != dev.announce.name.len ||
      strcmp(ann.name.value, dev.announce.name.value) != 0 ||
      memcmp(ann.id, dev.announce.id, ESPM_ID_SIZE) != 0 ||
      ann.fw_version.major != dev.announce.fw_version.major ||
      ann.fw_version.minor != dev.announce.fw_version.minor ||
      ann.fw_version.patch != dev.announce.fw_version.patch ||
      ann.entry_count != dev.announce.entry_count) {
    return false;
  }
  for (int i = 0; i < dev.announce.entry_count; i++) {
    if (strcmp(ann.entries[i].name.value, dev.announce.entries[i].name.value) != 0 ||
        ann.entries[i].kind != dev.announce.entries[i].kind ||
        ann.entries[i].type != dev.announce.entries[i].type) {
      return false;
    }
  }
  return true;
}

/* ---- espm_device_init ---- */

static void test_init(void) {
  CHECK_ERR(espm_device_init(&dev, "robot-1", ID, FW), ESPM_ERR_OK);
  CHECK(dev.announce.name.len == 7);
  CHECK(strcmp(dev.announce.name.value, "robot-1") == 0);
  CHECK(memcmp(dev.announce.id, ID, ESPM_ID_SIZE) == 0);
  CHECK(dev.announce.fw_version.major == 1 && dev.announce.fw_version.minor == 2 &&
        dev.announce.fw_version.patch == 3);
  CHECK(dev.announce.entry_count == 0);

  /* init clears entries left from before */
  espm_device_add(&dev, "stop", ESPM_KIND_COMMAND, ESPM_VALUE_NONE);
  CHECK_ERR(espm_device_init(&dev, "robot-2", ID, FW), ESPM_ERR_OK);
  CHECK(dev.announce.entry_count == 0);

  /* 32 characters accepted, 33 rejected */
  CHECK_ERR(espm_device_init(&dev, "abcdefghijklmnopqrstuvwxyz012345", ID, FW),
            ESPM_ERR_OK);
  CHECK(dev.announce.name.len == 32);
  CHECK_ERR(espm_device_init(&dev, "abcdefghijklmnopqrstuvwxyz0123456", ID, FW),
            ESPM_ERR_NAME);
}

/* ---- espm_handle: DISCOVER / IDENTIFY ---- */

static void test_discover(void) {
  setup_robot();

  size_t n = make_request(ESPM_DISCOVER, 0x1234, NULL, 0);
  CHECK(n == ESPM_HEADER_SIZE + ESPM_CHECKSUM_SIZE);

  size_t len = espm_handle(&dev, in, n, out, sizeof out);
  CHECK(len > 0);
  CHECK(reply_is_announce(len, 0x1234));
  CHECK(announce_matches_device());
}

static void test_identify(void) {
  setup_robot();

  size_t n = make_request(ESPM_IDENTIFY, 0xBEEF, NULL, 0);
  size_t len = espm_handle(&dev, in, n, out, sizeof out);
  CHECK(len > 0);
  CHECK(reply_is_announce(len, 0xBEEF));
  CHECK(announce_matches_device());
}

static void test_biggest_device(void) {
  espm_device_init(&dev, "abcdefghijklmnopqrstuvwxyz012345", ID, FW);
  char name[ESPM_MAX_NAME + 1];
  for (int i = 0; i < ESPM_MAX_ENTRIES; i++) {
    snprintf(name, sizeof name, "entry-%02d-abcdefghijklmnopqrstuvw", i);
    CHECK(strlen(name) == ESPM_MAX_NAME);
    CHECK_ERR(espm_device_add(&dev, name, ESPM_KIND_CONFIG, ESPM_VALUE_STRING),
              ESPM_ERR_OK);
  }

  size_t n = make_request(ESPM_DISCOVER, 99, NULL, 0);
  size_t len = espm_handle(&dev, in, n, out, sizeof out);
  CHECK(len <= ESPM_MAX_PACKET);
  CHECK(reply_is_announce(len, 99));
  CHECK(announce_matches_device());
}

/* ---- espm_handle: no reply ---- */

static void test_bad_packets(void) {
  setup_robot();
  size_t n = make_request(ESPM_DISCOVER, 1, NULL, 0);

  /* every truncation */
  for (size_t len = 0; len < n; len++) {
    CHECK(espm_handle(&dev, in, len, out, sizeof out) == 0);
  }

  /* any flipped bit */
  for (size_t byte = 0; byte < n; byte++) {
    for (int bit = 0; bit < 8; bit++) {
      in[byte] ^= (uint8_t)(1u << bit);
      CHECK(espm_handle(&dev, in, n, out, sizeof out) == 0);
      in[byte] ^= (uint8_t)(1u << bit);
    }
  }

  /* trailing garbage after a valid packet */
  in[n] = 0;
  CHECK(espm_handle(&dev, in, n + 1, out, sizeof out) == 0);

  CHECK(espm_handle(&dev, in, ESPM_MAX_PACKET + 1, out, sizeof out) == 0);

  CHECK(espm_handle(&dev, in, n, out, sizeof out) > 0);
}

/* ---- commands: recording handler ---- */

/* One counter per command, to see which one ran. */
struct counter {
  int calls;
};

#define ACK_PACKET_SIZE (ESPM_HEADER_SIZE + 1 + ESPM_CHECKSUM_SIZE)

/* ---- config keys: fixture ---- */

#define SPEED_MIN (-100)
#define SPEED_MAX 100
#define GAIN_MIN (-1.5f)
#define GAIN_MAX 2.5f

int main(void) {
  test_init();
  test_discover();
  test_identify();
  test_biggest_device();
  test_bad_packets();

  printf("test_espm_core: %d checks, %d failed\n", checks, failures);
  return failures ? 1 : 0;
}
