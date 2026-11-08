#pragma once
#include <stddef.h>
#include <stdint.h>

#define ESPM_PORT 28472
#define ESPM_MAX_PACKET 1400
#define ESPM_HEADER_SIZE 10
#define ESPM_CHECKSUM_SIZE 4
#define ESPM_MAX_PAYLOAD                                                       \
  (ESPM_MAX_PACKET - ESPM_HEADER_SIZE - ESPM_CHECKSUM_SIZE)

enum espm_type {
  ESPM_INVALID,
  ESPM_DISCOVER,
  ESPM_ANNOUNCE,
  ESPM_IDENTIFY,
  ESPM_COMMAND,
  ESPM_CONFIG_GET,
  ESPM_CONFIG_VALUE,
  ESPM_CONFIG_SET,
  ESPM_TELEMETRY_GET,
  ESPM_TELEMETRY,
  ESPM_ACK
};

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
  ESPM_ERR_ENTRY
};

struct espm_packet {
  uint8_t version;
  enum espm_type type;
  uint16_t seq;
  uint16_t length;
  uint8_t payload[ESPM_MAX_PAYLOAD];
};

/* Builds a packet: header, payload and CRC. out_len is the packet size, or 0 if
 * something is wrong. */
enum espm_err espm_packet_encode(const struct espm_packet *packet, uint8_t *buf,
                                 size_t buf_size, size_t *out_len);

/* Checks a received packet and copies it into packet. Returns the first error
 * it finds. Doesn't check what's inside the payload. */
enum espm_err espm_packet_decode(struct espm_packet *packet, const uint8_t *buf,
                                 size_t len);
