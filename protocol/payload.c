
#include "payload.h"
#include "packet.h"
#include "wire.h"
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

bool espm_name_write(struct writer *w, const struct espm_name *name) {

  if (!espm_name_valid(name->value, name->len)) {
    return false;
  }

  return wr_u8(w, name->len) &&
         wr_bytes(w, (const uint8_t *)name->value, name->len);
}

static bool name_read(struct reader *r, struct espm_name *name) {

  name->len = 0;

  uint8_t len = 0;

  if (!rd_u8(r, &len)) {
    return false;
  }

  if (len == 0 || len > ESPM_MAX_NAME) {
    return false;
  }

  if (!rd_bytes(r, (uint8_t *)name->value, len)) {
    return false;
  }

  if (!espm_name_valid(name->value, len)) {
    return false;
  }

  name->len = len;
  name->value[len] = '\0';
  return true;
}

static bool entry_valid(const struct espm_entry *entry) {
  return entry->kind != ESPM_KIND_NONE && entry->kind < ESPM_KIND_COUNT &&
         entry->type < ESPM_VALUE_COUNT &&
         (entry->kind == ESPM_KIND_COMMAND || entry->type != ESPM_VALUE_NONE);
}

bool espm_entry_write(struct writer *w, const struct espm_entry *entry) {

  if (!entry_valid(entry)) {
    return false;
  }

  return espm_name_write(w, &entry->name) &&
         wr_u8(w, (uint8_t)entry->kind) && wr_u8(w, (uint8_t)entry->type);
}

static bool entry_read(struct reader *r, struct espm_entry *entry_out) {
  uint8_t kind, type;

  if (!name_read(r, &entry_out->name) || !rd_u8(r, &kind) || !rd_u8(r, &type)) {
    return false;
  }

  entry_out->kind = kind;
  entry_out->type = type;

  return entry_valid(entry_out);
}

bool espm_name_valid(const char *name, uint8_t len) {
  if (len == 0 || len > ESPM_MAX_NAME) {
    return false;
  }

  for (uint8_t i = 0; i < len; i++) {
    uint8_t c = (uint8_t)name[i];

    if (c <= 0x20 || c > 0x7E) {
      return false;
    }
  }
  return true;
}

enum espm_err espm_name_set(struct espm_name *out, const char *str) {
  size_t len = strlen(str);

  if (len > ESPM_MAX_NAME || !espm_name_valid(str, (uint8_t)len)) {
    return ESPM_ERR_NAME;
  }

  memcpy(out->value, str, len);

  out->value[len] = '\0';
  out->len = (uint8_t)len;
  return ESPM_ERR_OK;
}

bool espm_announce_head_write(struct writer *w, const struct espm_name *name,
                              const uint8_t id[ESPM_ID_SIZE],
                              struct espm_fw_version fw, uint8_t entry_count) {
  if (entry_count > ESPM_MAX_ENTRIES) {
    return false;
  }

  if (!espm_name_write(w, name) || !wr_bytes(w, id, ESPM_ID_SIZE) ||
      !wr_u8(w, fw.major) || !wr_u8(w, fw.minor) || !wr_u8(w, fw.patch) ||
      !wr_u8(w, entry_count)) {
    return false;
  }

  return true;
}

enum espm_err espm_announce_encode(const struct espm_announce *announce,
                                   uint8_t *buf, size_t buf_size,
                                   uint16_t *out_len) {

  *out_len = 0;

  struct writer write = {.buf = buf, .len = buf_size, .pos = 0};

  if (!espm_announce_head_write(&write, &announce->name, announce->id,
                                announce->fw_version, announce->entry_count)) {
    return ESPM_ERR_PAYLOAD;
  }

  for (int i = 0; i < announce->entry_count; i++) {
    if (!espm_entry_write(&write, &announce->entries[i])) {
      return ESPM_ERR_PAYLOAD;
    }
  }
  *out_len = (uint16_t)write.pos;

  return ESPM_ERR_OK;
}

enum espm_err espm_announce_decode(struct espm_announce *announce,
                                   const uint8_t *buf, size_t len) {
  struct reader read = {.buf = buf, .len = len, .pos = 0};

  if (!name_read(&read, &announce->name) ||
      !rd_bytes(&read, announce->id, ESPM_ID_SIZE) ||
      !rd_u8(&read, &announce->fw_version.major) ||
      !rd_u8(&read, &announce->fw_version.minor) ||
      !rd_u8(&read, &announce->fw_version.patch) ||
      !rd_u8(&read, &announce->entry_count)) {
    return ESPM_ERR_PAYLOAD;
  }

  if (announce->entry_count > ESPM_MAX_ENTRIES) {
    return ESPM_ERR_PAYLOAD;
  }

  for (int i = 0; i < announce->entry_count; i++) {
    if (!entry_read(&read, &announce->entries[i])) {
      return ESPM_ERR_PAYLOAD;
    }
  }

  if (read.pos != len) {
    return ESPM_ERR_PAYLOAD;
  }

  return ESPM_ERR_OK;
}

bool espm_string_valid(const char *str, uint8_t len) {
  if (len > ESPM_MAX_STRING) {
    return false;
  }

  for (uint8_t i = 0; i < len; i++) {
    uint8_t c = (uint8_t)str[i];

    if (c < 0x20 || c > 0x7E) {
      return false;
    }
  }
  return true;
}

enum espm_err espm_string_set(struct espm_string *out, const char *str) {
  size_t len = strlen(str);

  if (len > ESPM_MAX_STRING || !espm_string_valid(str, (uint8_t)len)) {
    return ESPM_ERR_PAYLOAD;
  }

  memcpy(out->value, str, len);

  out->value[len] = '\0';
  out->len = (uint8_t)len;
  return ESPM_ERR_OK;
}

bool espm_value_valid(const struct espm_value *value) {
  switch (value->type) {
  case ESPM_VALUE_NONE:
  case ESPM_VALUE_INT:
  case ESPM_VALUE_BOOL:
    return true;
  case ESPM_VALUE_FLOAT:
    return isfinite(value->u.f);
  case ESPM_VALUE_STRING:
    return espm_string_valid(value->u.s.value, value->u.s.len);
  default:
    return false;
  }
}

bool espm_value_write(struct writer *w, const struct espm_value *value) {

  if (!espm_value_valid(value) || !wr_u8(w, (uint8_t)value->type)) {
    return false;
  }

  uint32_t bits;

  switch (value->type) {
  case ESPM_VALUE_NONE:
    return true;
  case ESPM_VALUE_INT:
    return wr_u32(w, (uint32_t)value->u.i);
  case ESPM_VALUE_FLOAT:
    memcpy(&bits, &value->u.f, sizeof bits);
    return wr_u32(w, bits);
  case ESPM_VALUE_BOOL:
    return wr_u8(w, value->u.b ? 1 : 0);
  case ESPM_VALUE_STRING:
    return wr_u8(w, value->u.s.len) &&
           wr_bytes(w, (const uint8_t *)value->u.s.value, value->u.s.len);
  default:
    return false;
  }
}

static bool string_read(struct reader *r, struct espm_string *s) {

  s->len = 0;

  uint8_t len = 0;

  if (!rd_u8(r, &len) || len > ESPM_MAX_STRING) {
    return false;
  }

  if (!rd_bytes(r, (uint8_t *)s->value, len) ||
      !espm_string_valid(s->value, len)) {
    return false;
  }

  s->len = len;
  s->value[len] = '\0';
  return true;
}

bool espm_value_read(struct reader *r, struct espm_value *value) {
  uint8_t type, b;
  uint32_t bits;

  if (!rd_u8(r, &type) || type >= ESPM_VALUE_COUNT) {
    return false;
  }

  value->type = type;

  switch (value->type) {
  case ESPM_VALUE_NONE:
    return true;
  case ESPM_VALUE_INT:
    if (!rd_u32(r, &bits)) {
      return false;
    }
    value->u.i = (int32_t)bits;
    return true;
  case ESPM_VALUE_FLOAT:
    if (!rd_u32(r, &bits)) {
      return false;
    }
    memcpy(&value->u.f, &bits, sizeof bits);
    return isfinite(value->u.f);
  case ESPM_VALUE_BOOL:
    if (!rd_u8(r, &b) || b > 1) {
      return false;
    }
    value->u.b = b == 1;
    return true;
  case ESPM_VALUE_STRING:
    return string_read(r, &value->u.s);
  default:
    return false;
  }
}

enum espm_err espm_named_value_encode(const struct espm_named_value *nv,
                                      uint8_t *buf, size_t buf_size,
                                      uint16_t *out_len) {

  *out_len = 0;

  struct writer write = {.buf = buf, .len = buf_size, .pos = 0};

  if (!espm_name_write(&write, &nv->name) ||
      !espm_value_write(&write, &nv->value)) {
    return ESPM_ERR_PAYLOAD;
  }

  *out_len = (uint16_t)write.pos;
  return ESPM_ERR_OK;
}

enum espm_err espm_named_value_decode(struct espm_named_value *nv,
                                      const uint8_t *buf, size_t len) {
  struct reader read = {.buf = buf, .len = len, .pos = 0};

  if (!name_read(&read, &nv->name) || !espm_value_read(&read, &nv->value)) {
    return ESPM_ERR_PAYLOAD;
  }

  if (read.pos != len) {
    return ESPM_ERR_PAYLOAD;
  }

  return ESPM_ERR_OK;
}

enum espm_err espm_name_encode(const struct espm_name *name, uint8_t *buf,
                               size_t buf_size, uint16_t *out_len) {

  *out_len = 0;

  struct writer write = {.buf = buf, .len = buf_size, .pos = 0};

  if (!espm_name_write(&write, name)) {
    return ESPM_ERR_PAYLOAD;
  }

  *out_len = (uint16_t)write.pos;
  return ESPM_ERR_OK;
}

enum espm_err espm_name_decode(struct espm_name *name, const uint8_t *buf,
                               size_t len) {
  struct reader read = {.buf = buf, .len = len, .pos = 0};

  if (!name_read(&read, name) || read.pos != len) {
    return ESPM_ERR_PAYLOAD;
  }

  return ESPM_ERR_OK;
}

enum espm_err espm_ack_encode(enum espm_status status, uint8_t *buf,
                              size_t buf_size, uint16_t *out_len) {

  *out_len = 0;

  struct writer write = {.buf = buf, .len = buf_size, .pos = 0};

  if (status >= ESPM_STATUS_COUNT || !wr_u8(&write, (uint8_t)status)) {
    return ESPM_ERR_PAYLOAD;
  }

  *out_len = (uint16_t)write.pos;
  return ESPM_ERR_OK;
}

enum espm_err espm_ack_decode(enum espm_status *status, const uint8_t *buf,
                              size_t len) {
  struct reader read = {.buf = buf, .len = len, .pos = 0};
  uint8_t s;

  if (len != 1 || !rd_u8(&read, &s) || s >= ESPM_STATUS_COUNT) {
    return ESPM_ERR_PAYLOAD;
  }

  *status = s;
  return ESPM_ERR_OK;
}

bool espm_telemetry_head_write(struct writer *w, uint32_t uptime_ms,
                               uint8_t count) {
  return count <= ESPM_MAX_ENTRIES && wr_u32(w, uptime_ms) && wr_u8(w, count);
}

enum espm_err espm_telemetry_encode(const struct espm_telemetry *t,
                                    uint8_t *buf, size_t buf_size,
                                    uint16_t *out_len) {

  *out_len = 0;

  struct writer write = {.buf = buf, .len = buf_size, .pos = 0};

  if (!espm_telemetry_head_write(&write, t->uptime_ms, t->count)) {
    return ESPM_ERR_PAYLOAD;
  }

  for (uint8_t i = 0; i < t->count; i++) {
    const struct espm_named_value *nv = &t->values[i];
    /* a reading always has a value */
    if (nv->value.type == ESPM_VALUE_NONE ||
        !espm_name_write(&write, &nv->name) ||
        !espm_value_write(&write, &nv->value)) {
      return ESPM_ERR_PAYLOAD;
    }
  }

  *out_len = (uint16_t)write.pos;
  return ESPM_ERR_OK;
}

enum espm_err espm_telemetry_decode(struct espm_telemetry *t,
                                    const uint8_t *buf, size_t len) {
  struct reader read = {.buf = buf, .len = len, .pos = 0};

  t->count = 0;

  uint8_t count;
  if (!rd_u32(&read, &t->uptime_ms) || !rd_u8(&read, &count) ||
      count > ESPM_MAX_ENTRIES) {
    return ESPM_ERR_PAYLOAD;
  }

  for (uint8_t i = 0; i < count; i++) {
    struct espm_named_value *nv = &t->values[i];
    if (!name_read(&read, &nv->name) || !espm_value_read(&read, &nv->value) ||
        nv->value.type == ESPM_VALUE_NONE) {
      return ESPM_ERR_PAYLOAD;
    }
  }

  if (read.pos != len) {
    return ESPM_ERR_PAYLOAD;
  }

  t->count = count;
  return ESPM_ERR_OK;
}
