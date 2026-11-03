#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Read and write numbers in network byte order. They return false if it doesn't
 * fit. */

struct reader {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

static inline bool rd_u8(struct reader *r, uint8_t *out) {
  if (r->pos + sizeof(*out) > r->len) {
    return false;
  }

  *out = r->buf[r->pos];
  r->pos += sizeof(*out);
  return true;
}
static inline bool rd_u16(struct reader *r, uint16_t *out) {
  if (r->pos + sizeof(*out) > r->len) {
    return false;
  }

  *out = (uint16_t)((r->buf[r->pos] << 8) | r->buf[r->pos + 1]);
  r->pos += sizeof(*out);
  return true;
}

static inline bool rd_u32(struct reader *r, uint32_t *out) {

  if (r->pos + sizeof(*out) > r->len) {
    return false;
  }

  *out =
      (((uint32_t)r->buf[r->pos] << 24) | ((uint32_t)r->buf[r->pos + 1] << 16) |
       ((uint32_t)r->buf[r->pos + 2] << 8) | (uint32_t)r->buf[r->pos + 3]);
  r->pos += sizeof(*out);
  return true;
}

static inline bool rd_bytes(struct reader *r, uint8_t *out, size_t n) {
  if (r->pos + n > r->len) {
    return false;
  }

  memcpy(out, &r->buf[r->pos], n);
  r->pos += n;
  return true;
}

struct writer {
  uint8_t *buf;
  size_t len;
  size_t pos;
};

static inline bool wr_u8(struct writer *w, uint8_t in) {
  if (w->pos + sizeof(in) > w->len) {
    return false;
  }

  w->buf[w->pos] = in;
  w->pos += sizeof(in);
  return true;
}

static inline bool wr_u16(struct writer *w, uint16_t in) {

  if (w->pos + sizeof(in) > w->len) {
    return false;
  }
  w->buf[w->pos] = (uint8_t)(in >> 8);
  w->buf[w->pos + 1] = (uint8_t)(in);
  w->pos += sizeof(in);
  return true;
}

static inline bool wr_u32(struct writer *w, uint32_t in) {

  if (w->pos + sizeof(in) > w->len) {
    return false;
  }
  w->buf[w->pos] = (uint8_t)(in >> 24);
  w->buf[w->pos + 1] = (uint8_t)(in >> 16);
  w->buf[w->pos + 2] = (uint8_t)(in >> 8);
  w->buf[w->pos + 3] = (uint8_t)(in);
  w->pos += sizeof(in);
  return true;
}

static inline bool wr_bytes(struct writer *w, const uint8_t *in, size_t n) {
  if (w->pos + n > w->len) {
    return false;
  }
  memcpy(&w->buf[w->pos], in, n);
  w->pos += n;
  return true;
}
