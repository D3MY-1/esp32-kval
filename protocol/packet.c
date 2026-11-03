#include "packet.h"
#include "crc32.h"
#include "wire.h"

#define PKT_MAGIC 0x4553504D

#define PKT_VERSION 1

enum pkt_err packet_encode(const struct packet_t *packet, uint8_t *buf,
                           size_t buf_size) {}

enum pkt_err packet_decode(struct packet_t *packet, const uint8_t *buf,
                           size_t len) {

  struct reader read = {.buf = buf, .len = len, .pos = 0};

  if (len < 14 || len > PKT_MAX_SIZE) {
    return PKT_ERR_SIZE;
  }

  uint32_t magic;

  uint8_t type;

  if (!rd_u32(&read, &magic)) {
    return PKT_ERR_SIZE;
  }

  if (magic != PKT_MAGIC) {
    return PKT_ERR_MAGIC;
  }

  if (!rd_u8(&read, &packet->version)) {
    return PKT_ERR_SIZE;
  }

  if (packet->version != PKT_VERSION) {
    return PKT_ERR_PKTVERSION;
  }

  struct reader tail = {.buf = buf, .len = len, .pos = len - PKT_CHECKSUM_SIZE};
  uint32_t checksum;

  if (!rd_u32(&tail, &checksum)) {
    return PKT_ERR_SIZE;
  }

  if (checksum != crc32(buf, len - PKT_CHECKSUM_SIZE)) {
    return PKT_ERR_CRC;
  }

  if (!rd_u8(&read, &type) || !rd_u16(&read, &packet->seq) ||
      !rd_u16(&read, &packet->lenght)) {
    return PKT_ERR_SIZE;
  }

  if (type == PKT_INVALID || type > PKT_ACK) {
    return PKT_ERR_TYPE;
  }

  packet->type = type;

  if (packet->lenght > PKT_MAX_PAYLOAD ||
      packet->lenght != len - PKT_CHECKSUM_SIZE - PKT_HEADER_SIZE) {
    return PKT_ERR_PAYLOAD_SIZE;
  }

  if (!rd_bytes(&read, packet->payload, packet->lenght)) {
    return PKT_ERR_PAYLOAD_SIZE;
  }

  return PKT_ERR_OK;
}
