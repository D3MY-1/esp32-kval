
#include "packet.h"
#include "crc32.h"
#include "wire.h"
#include <stddef.h>
#include <stdint.h>

#define ESPM_MAGIC 0x4553504D

#define ESPM_VERSION 1

enum espm_err espm_packet_encode(const struct espm_packet *packet, uint8_t *buf,
                                 size_t buf_size, size_t *out_len) {

  *out_len = 0;

  if (packet->length > ESPM_MAX_PAYLOAD) {
    return ESPM_ERR_LENGTH;
  }

  if (packet->type > ESPM_ACK || packet->type == ESPM_INVALID) {
    return ESPM_ERR_TYPE;
  }

  struct writer write = {.buf = buf, .len = buf_size, .pos = 0};

  if (!wr_u32(&write, ESPM_MAGIC) || !wr_u8(&write, (uint8_t)ESPM_VERSION) ||
      !wr_u8(&write, (uint8_t)packet->type) || !wr_u16(&write, packet->seq) ||
      !wr_u16(&write, packet->length) ||
      !wr_bytes(&write, packet->payload, packet->length)) {
    return ESPM_ERR_SIZE;
  }

  uint32_t checksum = crc32(write.buf, write.pos);

  if (!wr_u32(&write, checksum)) {
    return ESPM_ERR_SIZE;
  }
  *out_len = write.pos;
  return ESPM_ERR_OK;
}

enum espm_err espm_packet_decode(struct espm_packet *packet, const uint8_t *buf,
                                 size_t len) {

  struct reader read = {.buf = buf, .len = len, .pos = 0};

  if (len < ESPM_HEADER_SIZE + ESPM_CHECKSUM_SIZE || len > ESPM_MAX_PACKET) {
    return ESPM_ERR_SIZE;
  }

  uint32_t magic;

  uint8_t type;

  if (!rd_u32(&read, &magic)) {
    return ESPM_ERR_SIZE;
  }

  if (magic != ESPM_MAGIC) {
    return ESPM_ERR_MAGIC;
  }

  if (!rd_u8(&read, &packet->version)) {
    return ESPM_ERR_SIZE;
  }

  if (packet->version != ESPM_VERSION) {
    return ESPM_ERR_VERSION;
  }

  struct reader tail = {.buf = buf, .len = len, .pos = len - ESPM_CHECKSUM_SIZE};
  uint32_t checksum;

  if (!rd_u32(&tail, &checksum)) {
    return ESPM_ERR_SIZE;
  }

  if (checksum != crc32(buf, len - ESPM_CHECKSUM_SIZE)) {
    return ESPM_ERR_CRC;
  }

  if (!rd_u8(&read, &type) || !rd_u16(&read, &packet->seq) ||
      !rd_u16(&read, &packet->length)) {
    return ESPM_ERR_SIZE;
  }

  if (type == ESPM_INVALID || type > ESPM_ACK) {
    return ESPM_ERR_TYPE;
  }

  packet->type = type;

  if (packet->length > ESPM_MAX_PAYLOAD ||
      packet->length != len - ESPM_CHECKSUM_SIZE - ESPM_HEADER_SIZE) {
    return ESPM_ERR_LENGTH;
  }

  if (!rd_bytes(&read, packet->payload, packet->length)) {
    return ESPM_ERR_LENGTH;
  }

  return ESPM_ERR_OK;
}
