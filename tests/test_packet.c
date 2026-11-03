#include "../protocol/crc32.h"
#include "../protocol/packet.h"

#include <stdbool.h>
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

/* Builds a packet by hand. */
static size_t make_packet(uint8_t *buf, uint8_t type, uint16_t seq,
                          const uint8_t *payload, uint16_t payload_len) {
  size_t pos = 0;

  buf[pos++] = 0x45; /* 'E' */
  buf[pos++] = 0x53; /* 'S' */
  buf[pos++] = 0x50; /* 'P' */
  buf[pos++] = 0x4D; /* 'M' */
  buf[pos++] = 1;    /* version */
  buf[pos++] = type;
  buf[pos++] = (uint8_t)(seq >> 8);
  buf[pos++] = (uint8_t)seq;
  buf[pos++] = (uint8_t)(payload_len >> 8);
  buf[pos++] = (uint8_t)payload_len;

  if (payload_len > 0) {
    memcpy(&buf[pos], payload, payload_len);
    pos += payload_len;
  }

  uint32_t crc = crc32(buf, pos);
  buf[pos++] = (uint8_t)(crc >> 24);
  buf[pos++] = (uint8_t)(crc >> 16);
  buf[pos++] = (uint8_t)(crc >> 8);
  buf[pos++] = (uint8_t)crc;

  return pos;
}

/* Fixes the CRC after a test changed a byte. */
static void fix_crc(uint8_t *buf, size_t len) {
  uint32_t crc = crc32(buf, len - PKT_CHECKSUM_SIZE);
  buf[len - 4] = (uint8_t)(crc >> 24);
  buf[len - 3] = (uint8_t)(crc >> 16);
  buf[len - 2] = (uint8_t)(crc >> 8);
  buf[len - 1] = (uint8_t)crc;
}

static uint8_t buf[PKT_MAX_SIZE + 16];
static struct packet_t pkt;

static void test_valid_with_payload(void) {
  const uint8_t payload[] = {0x04, 's', 't', 'o', 'p', 0x00};
  size_t len = make_packet(buf, PKT_COMMAND, 0x1234, payload, sizeof(payload));

  CHECK_ERR(packet_decode(&pkt, buf, len), PKT_ERR_OK);
  CHECK(pkt.type == PKT_COMMAND);
  CHECK(pkt.seq == 0x1234);
  CHECK(pkt.lenght == sizeof(payload));
  CHECK(memcmp(pkt.payload, payload, sizeof(payload)) == 0);
}

static void test_bad_magic(void) {
  size_t len = make_packet(buf, PKT_DISCOVER, 1, NULL, 0);
  buf[0] = 'X';

  CHECK_ERR(packet_decode(&pkt, buf, len), PKT_ERR_MAGIC);
}

static void test_bad_version(void) {
  size_t len = make_packet(buf, PKT_DISCOVER, 1, NULL, 0);
  buf[4] = 2;
  fix_crc(buf, len);

  CHECK_ERR(packet_decode(&pkt, buf, len), PKT_ERR_PKTVERSION);
}

/* The CRC must catch any flipped bit. */
static void test_every_corrupted_bit(void) {
  const uint8_t payload[] = {1, 2, 3, 4, 5, 6, 7, 8};
  size_t len = make_packet(buf, PKT_CONFIG_SET, 42, payload, sizeof(payload));

  for (size_t i = 5; i < len; i++) {
    for (int bit = 0; bit < 8; bit++) {
      buf[i] ^= (uint8_t)(1 << bit);
      CHECK_ERR(packet_decode(&pkt, buf, len), PKT_ERR_CRC);
      buf[i] ^= (uint8_t)(1 << bit);
    }
  }

  CHECK_ERR(packet_decode(&pkt, buf, len), PKT_ERR_OK);
}

static void test_length_field_mismatch(void) {
  const uint8_t payload[] = {1, 2, 3, 4};
  size_t len = make_packet(buf, PKT_COMMAND, 1, payload, sizeof(payload));

  buf[9] = 5; /* length says 5, there are 4 */
  fix_crc(buf, len);
  CHECK_ERR(packet_decode(&pkt, buf, len), PKT_ERR_PAYLOAD_SIZE);

  buf[9] = 3; /* length says 3, there are 4 */
  fix_crc(buf, len);
  CHECK_ERR(packet_decode(&pkt, buf, len), PKT_ERR_PAYLOAD_SIZE);
}

int main(void) {
  test_valid_with_payload();
  test_bad_magic();
  test_bad_version();
  test_every_corrupted_bit();
  test_length_field_mismatch();

  printf("test_packet: %d checks, %d failed\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
