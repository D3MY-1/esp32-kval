#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define PKT_MAX_SIZE 1400
#define PKT_HEADER_SIZE 10
#define PKT_CHECKSUM_SIZE 4
#define PKT_MAX_PAYLOAD (PKT_MAX_SIZE - PKT_HEADER_SIZE - PKT_CHECKSUM_SIZE)

enum pkt_type {
  PKT_INVALID,
  PKT_DISCOVER,
  PKT_ANNOUNCE,
  PKT_IDENTIFY,
  PKT_COMMAND,
  PKT_CONFIG_GET,
  PKT_CONFIG_VALUE,
  PKT_CONFIG_SET,
  PKT_TELEMETRY_GET,
  PKT_TELEMETRY,
  PKT_ACK
};

enum pkt_err {
  PKT_ERR_OK,
  PKT_ERR_MAGIC,

  PKT_ERR_PKTVERSION,
  PKT_ERR_SIZE,
  PKT_ERR_PAYLOAD_SIZE,
  PKT_ERR_TYPE,
  PKT_ERR_CRC

};

struct packet_t {
  uint8_t version;
  enum pkt_type type;
  uint16_t seq;
  uint16_t lenght;
  uint8_t payload[1386];
  uint64_t checksumm;
};

enum pkt_err packet_encode(const struct packet_t *packet, uint8_t *buf,
                           size_t buf_size);

enum pkt_err packet_decode(struct packet_t *packet, const uint8_t *buf,
                           size_t len);
