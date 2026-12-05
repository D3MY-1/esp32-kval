#include "espm_core.h"

#include <math.h>
#include <stdbool.h>
#include <string.h>

enum espm_err espm_device_init(struct espm_device *dev, const char *name,
                               const uint8_t id[ESPM_ID_SIZE],
                               struct espm_fw_version fw_version) {
  struct espm_name n;
  if (espm_name_set(&n, name) != ESPM_ERR_OK) {
    return ESPM_ERR_NAME;
  }

  memset(dev, 0, sizeof(*dev));
  dev->name = n;
  memcpy(dev->id, id, ESPM_ID_SIZE);
  dev->fw_version = fw_version;
  return ESPM_ERR_OK;
}

static bool kind_type_valid(enum espm_kind_type kind,
                            enum espm_value_type type) {
  if (kind <= ESPM_KIND_NONE || kind >= ESPM_KIND_COUNT) {
    return false;
  }
  if (type < ESPM_VALUE_NONE || type >= ESPM_VALUE_COUNT) {
    return false;
  }
  return kind == ESPM_KIND_COMMAND || type != ESPM_VALUE_NONE;
}

static const struct espm_item *find_entry(const struct espm_device *dev,
                                          const struct espm_name *name,
                                          enum espm_kind_type kind) {

  for (uint8_t i = 0; i < dev->item_count; i++) {
    const struct espm_item *item = &dev->items[i];
    const struct espm_entry *e = &item->entry;
    if (e->kind == kind && e->name.len == name->len &&
        memcmp(e->name.value, name->value, name->len) == 0) {
      return item;
    }
  }
  return NULL;
}

enum espm_err espm_device_add(struct espm_device *dev, const char *name,
                              enum espm_kind_type kind,
                              enum espm_value_type type) {
  struct espm_name n;
  if (espm_name_set(&n, name) != ESPM_ERR_OK) {
    return ESPM_ERR_NAME;
  }
  if (!kind_type_valid(kind, type)) {
    return ESPM_ERR_KIND;
  }
  if (dev->item_count >= ESPM_MAX_ENTRIES || find_entry(dev, &n, kind)) {
    return ESPM_ERR_ENTRY;
  }

  struct espm_entry *e = &dev->items[dev->item_count++].entry;
  e->name = n;
  e->kind = kind;
  e->type = type;
  return ESPM_ERR_OK;
}

enum espm_err espm_device_add_command(struct espm_device *dev, const char *name,
                                      enum espm_value_type arg_type,
                                      espm_command_fn fn, void *ctx) {
  if (fn == NULL) {
    return ESPM_ERR_KIND;
  }

  enum espm_err err = espm_device_add(dev, name, ESPM_KIND_COMMAND, arg_type);
  if (err != ESPM_ERR_OK) {
    return err;
  }

  struct espm_item *item = &dev->items[dev->item_count - 1];
  item->u.command.fn = fn;
  item->u.command.ctx = ctx;
  return ESPM_ERR_OK;
}

static enum espm_err config_name_check(const char *name) {
  struct espm_name n;
  if (espm_name_set(&n, name) != ESPM_ERR_OK ||
      n.len > ESPM_MAX_CONFIG_NAME) {
    return ESPM_ERR_NAME;
  }
  return ESPM_ERR_OK;
}

static enum espm_err add_config(struct espm_device *dev, const char *name,
                                enum espm_value_type type, void *ptr,
                                struct espm_item **item) {
  enum espm_err err = espm_device_add(dev, name, ESPM_KIND_CONFIG, type);
  if (err != ESPM_ERR_OK) {
    return err;
  }
  *item = &dev->items[dev->item_count - 1];
  memset(&(*item)->u, 0, sizeof((*item)->u));
  (*item)->u.config.ptr = ptr;
  return ESPM_ERR_OK;
}

enum espm_err espm_device_add_config_int(struct espm_device *dev,
                                         const char *name, int32_t *v,
                                         int32_t min, int32_t max) {
  if (config_name_check(name) != ESPM_ERR_OK) {
    return ESPM_ERR_NAME;
  }
  if (v == NULL || min > max || *v < min || *v > max) {
    return ESPM_ERR_KIND;
  }

  struct espm_item *item;
  enum espm_err err = add_config(dev, name, ESPM_VALUE_INT, v, &item);
  if (err == ESPM_ERR_OK) {
    item->u.config.limit.i.min = min;
    item->u.config.limit.i.max = max;
  }
  return err;
}

enum espm_err espm_device_add_config_float(struct espm_device *dev,
                                           const char *name, float *v,
                                           float min, float max) {
  if (config_name_check(name) != ESPM_ERR_OK) {
    return ESPM_ERR_NAME;
  }
  if (v == NULL || !isfinite(min) || !isfinite(max) || min > max ||
      !isfinite(*v) || *v < min || *v > max) {
    return ESPM_ERR_KIND;
  }

  struct espm_item *item;
  enum espm_err err = add_config(dev, name, ESPM_VALUE_FLOAT, v, &item);
  if (err == ESPM_ERR_OK) {
    item->u.config.limit.f.min = min;
    item->u.config.limit.f.max = max;
  }
  return err;
}

enum espm_err espm_device_add_config_bool(struct espm_device *dev,
                                          const char *name, bool *v) {
  if (config_name_check(name) != ESPM_ERR_OK) {
    return ESPM_ERR_NAME;
  }
  if (v == NULL) {
    return ESPM_ERR_KIND;
  }

  struct espm_item *item;
  return add_config(dev, name, ESPM_VALUE_BOOL, v, &item);
}

static int string_in_buf(const char *buf, size_t max_len) {
  const char *nul = memchr(buf, '\0', max_len + 1);
  if (nul == NULL) {
    return -1;
  }
  uint8_t len = (uint8_t)(nul - buf);
  return espm_string_valid(buf, len) ? len : -1;
}

enum espm_err espm_device_add_config_string(struct espm_device *dev,
                                            const char *name, char *buf,
                                            size_t buf_size) {
  if (config_name_check(name) != ESPM_ERR_OK) {
    return ESPM_ERR_NAME;
  }
  if (buf == NULL || buf_size == 0) {
    return ESPM_ERR_KIND;
  }
  size_t max_len = buf_size - 1;
  if (max_len > ESPM_MAX_STRING) {
    max_len = ESPM_MAX_STRING;
  }
  if (string_in_buf(buf, max_len) < 0) {
    return ESPM_ERR_KIND;
  }

  struct espm_item *item;
  enum espm_err err = add_config(dev, name, ESPM_VALUE_STRING, buf, &item);
  if (err == ESPM_ERR_OK) {
    item->u.config.limit.max_len = max_len;
  }
  return err;
}

void espm_device_set_config_save(struct espm_device *dev,
                                 espm_config_save_fn fn, void *ctx) {
  dev->config_save = fn;
  dev->config_save_ctx = ctx;
}

static enum espm_err add_telemetry(struct espm_device *dev, const char *name,
                                   enum espm_value_type type, const void *ptr) {
  if (ptr == NULL) {
    return ESPM_ERR_KIND;
  }
  enum espm_err err = espm_device_add(dev, name, ESPM_KIND_TELEMETRY, type);
  if (err != ESPM_ERR_OK) {
    return err;
  }
  struct espm_item *item = &dev->items[dev->item_count - 1];
  memset(&item->u, 0, sizeof(item->u));
  item->u.telemetry.ptr = ptr;
  return ESPM_ERR_OK;
}

enum espm_err espm_device_add_telemetry_int(struct espm_device *dev,
                                            const char *name,
                                            const int32_t *v) {
  return add_telemetry(dev, name, ESPM_VALUE_INT, v);
}

enum espm_err espm_device_add_telemetry_float(struct espm_device *dev,
                                              const char *name,
                                              const float *v) {
  return add_telemetry(dev, name, ESPM_VALUE_FLOAT, v);
}

enum espm_err espm_device_add_telemetry_bool(struct espm_device *dev,
                                             const char *name, const bool *v) {
  return add_telemetry(dev, name, ESPM_VALUE_BOOL, v);
}

void espm_device_set_uptime(struct espm_device *dev, espm_uptime_fn fn,
                            void *ctx) {
  dev->uptime = fn;
  dev->uptime_ctx = ctx;
}

static enum espm_status config_read(const struct espm_item *item,
                                    struct espm_value *out) {
  const void *ptr = item->u.config.ptr;
  if (ptr == NULL) {
    return ESPM_STATUS_HANDLER_FAILED;
  }

  memset(out, 0, sizeof(*out));
  out->type = item->entry.type;
  switch (out->type) {
  case ESPM_VALUE_INT:
    out->u.i = *(const int32_t *)ptr;
    break;
  case ESPM_VALUE_FLOAT:
    out->u.f = *(const float *)ptr;
    break;
  case ESPM_VALUE_BOOL:
    out->u.b = *(const bool *)ptr;
    break;
  case ESPM_VALUE_STRING: {
    int len = string_in_buf(ptr, item->u.config.limit.max_len);
    if (len < 0) {
      return ESPM_STATUS_HANDLER_FAILED;
    }
    out->u.s.len = (uint8_t)len;
    memcpy(out->u.s.value, ptr, (size_t)len);
    out->u.s.value[len] = '\0';
    break;
  }
  default:
    return ESPM_STATUS_HANDLER_FAILED;
  }
  return espm_value_valid(out) ? ESPM_STATUS_OK : ESPM_STATUS_HANDLER_FAILED;
}

static enum espm_status config_check(const struct espm_device *dev,
                                     const struct espm_name *key,
                                     const struct espm_value *v,
                                     const struct espm_item **out) {
  const struct espm_item *item = find_entry(dev, key, ESPM_KIND_CONFIG);
  if (item == NULL) {
    return ESPM_STATUS_UNKNOWN_KEY;
  }
  if (item->entry.type != v->type) {
    return ESPM_STATUS_BAD_TYPE;
  }
  if (item->u.config.ptr == NULL) {
    return ESPM_STATUS_HANDLER_FAILED;
  }
  if (!espm_value_valid(v)) {
    return ESPM_STATUS_BAD_VALUE;
  }

  switch (v->type) {
  case ESPM_VALUE_INT:
    if (v->u.i < item->u.config.limit.i.min ||
        v->u.i > item->u.config.limit.i.max) {
      return ESPM_STATUS_BAD_VALUE;
    }
    break;
  case ESPM_VALUE_FLOAT:
    if (v->u.f < item->u.config.limit.f.min ||
        v->u.f > item->u.config.limit.f.max) {
      return ESPM_STATUS_BAD_VALUE;
    }
    break;
  case ESPM_VALUE_STRING:
    if (v->u.s.len > item->u.config.limit.max_len) {
      return ESPM_STATUS_BAD_VALUE;
    }
    break;
  default:
    break;
  }

  *out = item;
  return ESPM_STATUS_OK;
}

static void config_store(const struct espm_item *item,
                         const struct espm_value *v) {
  void *ptr = item->u.config.ptr;
  switch (v->type) {
  case ESPM_VALUE_INT:
    *(int32_t *)ptr = v->u.i;
    break;
  case ESPM_VALUE_FLOAT:
    *(float *)ptr = v->u.f;
    break;
  case ESPM_VALUE_BOOL:
    *(bool *)ptr = v->u.b;
    break;
  case ESPM_VALUE_STRING:
    memcpy(ptr, v->u.s.value, v->u.s.len);
    ((char *)ptr)[v->u.s.len] = '\0';
    break;
  default:
    break;
  }
}

enum espm_status espm_device_config_write(struct espm_device *dev,
                                          const struct espm_name *key,
                                          const struct espm_value *value) {
  const struct espm_item *item;
  enum espm_status status = config_check(dev, key, value, &item);
  if (status == ESPM_STATUS_OK) {
    config_store(item, value);
  }
  return status;
}

static bool build_ack(struct espm_packet *pkt, enum espm_status status) {
  pkt->type = ESPM_ACK;
  return espm_ack_encode(status, pkt->payload, ESPM_MAX_PAYLOAD,
                         &pkt->length) == ESPM_ERR_OK;
}

static enum espm_status run_command(struct espm_device *dev,
                                    const struct espm_named_value *nv) {
  const struct espm_item *item =
      find_entry(dev, &nv->name, ESPM_KIND_COMMAND);
  if (item == NULL) {
    return ESPM_STATUS_UNKNOWN_COMMAND;
  }
  if (item->entry.type != nv->value.type) {
    return ESPM_STATUS_BAD_TYPE;
  }
  if (item->u.command.fn == NULL) {
    return ESPM_STATUS_HANDLER_FAILED;
  }

  const struct espm_value *arg =
      nv->value.type == ESPM_VALUE_NONE ? NULL : &nv->value;
  enum espm_status status = item->u.command.fn(arg, item->u.command.ctx);

  if ((unsigned)status >= ESPM_STATUS_COUNT) {
    return ESPM_STATUS_HANDLER_FAILED;
  }
  return status;
}

/* Saves first, so if that fails, the variable keeps its old value. */
static enum espm_status run_config_set(struct espm_device *dev,
                                       const struct espm_named_value *nv) {
  const struct espm_item *item;
  enum espm_status status = config_check(dev, &nv->name, &nv->value, &item);
  if (status != ESPM_STATUS_OK) {
    return status;
  }
  if (dev->config_save != NULL &&
      !dev->config_save(&item->entry, &nv->value, dev->config_save_ctx)) {
    return ESPM_STATUS_HANDLER_FAILED;
  }
  config_store(item, &nv->value);
  return ESPM_STATUS_OK;
}

/* Handles COMMAND and CONFIG_SET. A repeated request gets the same ACK and
 * isn't run again. */
static bool handle_acked(struct espm_device *dev, uint32_t sender,
                         struct espm_packet *pkt,
                         enum espm_status (*run)(struct espm_device *,
                                                 const struct espm_named_value *)) {
  struct espm_named_value nv;
  if (espm_named_value_decode(&nv, pkt->payload, pkt->length) !=
      ESPM_ERR_OK) {
    return false;
  }

  struct espm_last_ack *last = &dev->last_ack;
  if (last->valid && last->sender == sender && last->type == pkt->type &&
      last->seq == pkt->seq) {
    return build_ack(pkt, last->status);
  }

  enum espm_status status = run(dev, &nv);
  *last = (struct espm_last_ack){.valid = true,
                                 .sender = sender,
                                 .type = pkt->type,
                                 .seq = pkt->seq,
                                 .status = status};
  return build_ack(pkt, status);
}

static bool handle_config_get(const struct espm_device *dev,
                              struct espm_packet *pkt) {
  struct espm_name key;
  if (espm_name_decode(&key, pkt->payload, pkt->length) != ESPM_ERR_OK) {
    return false;
  }

  const struct espm_item *item = find_entry(dev, &key, ESPM_KIND_CONFIG);
  if (item == NULL) {
    return build_ack(pkt, ESPM_STATUS_UNKNOWN_KEY);
  }

  struct espm_named_value nv = {.name = item->entry.name};
  enum espm_status status = config_read(item, &nv.value);
  if (status != ESPM_STATUS_OK) {
    return build_ack(pkt, status);
  }

  pkt->type = ESPM_CONFIG_VALUE;
  return espm_named_value_encode(&nv, pkt->payload, ESPM_MAX_PAYLOAD,
                                 &pkt->length) == ESPM_ERR_OK;
}

static bool telemetry_read(const struct espm_item *item,
                           struct espm_value *out) {
  const void *ptr = item->u.telemetry.ptr;
  if (ptr == NULL) {
    return false;
  }

  out->type = item->entry.type;
  switch (out->type) {
  case ESPM_VALUE_INT:
    out->u.i = *(const int32_t *)ptr;
    break;
  case ESPM_VALUE_FLOAT:
    out->u.f = *(const float *)ptr;
    break;
  case ESPM_VALUE_BOOL:
    out->u.b = *(const bool *)ptr;
    break;
  default:
    return false;
  }
  return espm_value_valid(out);
}

static bool handle_telemetry_get(const struct espm_device *dev,
                                 struct espm_packet *pkt) {
  if (pkt->length != 0) {
    return false; /* should be empty */
  }

  uint8_t count = 0;
  for (uint8_t i = 0; i < dev->item_count; i++) {
    if (dev->items[i].entry.kind == ESPM_KIND_TELEMETRY) {
      count++;
    }
  }

  uint32_t uptime = dev->uptime != NULL ? dev->uptime(dev->uptime_ctx) : 0;
  struct writer write = {
      .buf = pkt->payload, .len = ESPM_MAX_PAYLOAD, .pos = 0};
  if (!espm_telemetry_head_write(&write, uptime, count)) {
    return build_ack(pkt, ESPM_STATUS_HANDLER_FAILED);
  }

  for (uint8_t i = 0; i < dev->item_count; i++) {
    const struct espm_item *item = &dev->items[i];
    if (item->entry.kind != ESPM_KIND_TELEMETRY) {
      continue;
    }
    struct espm_value v;
    if (!telemetry_read(item, &v) ||
        !espm_name_write(&write, &item->entry.name) ||
        !espm_value_write(&write, &v)) {
      return build_ack(pkt, ESPM_STATUS_HANDLER_FAILED);
    }
  }

  pkt->type = ESPM_TELEMETRY;
  pkt->length = (uint16_t)write.pos;
  return true;
}

static bool build_announce(const struct espm_device *dev,
                           struct espm_packet *pkt) {

  struct writer write = {
      .buf = pkt->payload, .len = ESPM_MAX_PAYLOAD, .pos = 0};

  if (!espm_announce_head_write(&write, &dev->name, dev->id, dev->fw_version,
                                dev->item_count)) {
    return false;
  }

  pkt->type = ESPM_ANNOUNCE;

  for (int i = 0; i < dev->item_count; i++) {
    if (!espm_entry_write(&write, &dev->items[i].entry)) {
      return false;
    }
  }

  pkt->length = (uint16_t)write.pos;
  return true;
}

size_t espm_handle(struct espm_device *dev, uint32_t sender, const uint8_t *in,
                   size_t in_len, uint8_t *out, size_t out_size) {
  /* About 1.4 KB, so the request and the reply share it. */
  struct espm_packet pkt;
  if (espm_packet_decode(&pkt, in, in_len) != ESPM_ERR_OK) {
    return 0;
  }

  bool reply = false;

  switch (pkt.type) {
  case ESPM_DISCOVER:
  case ESPM_IDENTIFY:
    /* these have no payload */
    reply = pkt.length == 0 && build_announce(dev, &pkt);
    break;

  case ESPM_COMMAND:
    reply = handle_acked(dev, sender, &pkt, run_command);
    break;

  case ESPM_CONFIG_GET:
    reply = handle_config_get(dev, &pkt);
    break;

  case ESPM_CONFIG_SET:
    reply = handle_acked(dev, sender, &pkt, run_config_set);
    break;

  case ESPM_TELEMETRY_GET:
    reply = handle_telemetry_get(dev, &pkt);
    break;

  default:
    /* only devices send these */
    break;
  }

  if (!reply) {
    return 0;
  }

  size_t out_len;
  if (espm_packet_encode(&pkt, out, out_size, &out_len) != ESPM_ERR_OK) {
    return 0;
  }
  return out_len;
}
