#include "packet.h"
#include <stdbool.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define PKT_MAGIC 0x4553504D

#define PKT_VERSION 1

struct reader {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

static bool rd_u8(struct reader *r, uint8_t *out) {
  if (r->pos + sizeof(*out) > r->len) {
    return false;
  }

  *out = r->buf[r->pos];
  r->pos += sizeof(*out);
  return true;
}
static bool rd_u16(struct reader *r, uint16_t *out) {
  if (r->pos + sizeof(*out) > r->len) {
    return false;
  }

  *out = (uint16_t)((r->buf[r->pos] << 8) | r->buf[r->pos + 1]);
  r->pos += sizeof(*out);
  return true;
}

static bool rd_u32(struct reader *r, uint32_t *out) {

  if (r->pos + sizeof(*out) > r->len) {
    return false;
  }

  *out =
      (((uint32_t)r->buf[r->pos] << 24) | ((uint32_t)r->buf[r->pos + 1] << 16) |
       ((uint32_t)r->buf[r->pos + 2] << 8) | (uint32_t)r->buf[r->pos + 3]);
  r->pos += sizeof(*out);
  return true;
}

static bool rd_bytes(struct reader *r, uint8_t *out, size_t n) {
  if (r->pos + n > r->len) {
    return false;
  }

  memcpy(out, &r->buf[r->pos], n);
  r->pos += n;
  return true;
}

enum pkt_err packet_encode(const struct packet_t *packet, uint8_t *buf,
                           size_t buf_size) {
  return 0;
}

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

  if (!rd_u8(&read, &type) || !rd_u16(&read, &packet->seq) ||
      !rd_u16(&read, &packet->lenght)) {
    return PKT_ERR_SIZE;
  }

  if (type == PKT_INVALID || type > PKT_ACK) {
    return PKT_ERR_TYPE;
  }

  packet->type = type;

  if (packet->lenght > PKT_MAX_PAYLOAD) {
    return PKT_PAYLOAD_ERR_SIZE;
  }

  if (!rd_bytes(&read, packet->payload, packet->lenght)) {
    return PKT_PAYLOAD_ERR_SIZE;
  }

  uint32_t checksumm;

  if (!rd_u32(&read, &checksumm)) {
    return PKT_ERR_SIZE;
  }

  if (read.pos != read.len) {
    return PKT_ERR_SIZE;
  }

  return PKT_ERR_OK;
}
