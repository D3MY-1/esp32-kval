#include "espm_core.h"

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

static bool build_ack(struct espm_packet *pkt, enum espm_status status) {
  pkt->type = ESPM_ACK;
  return espm_ack_encode(status, pkt->payload, ESPM_MAX_PAYLOAD,
                         &pkt->length) == ESPM_ERR_OK;
}

static enum espm_status run_command(const struct espm_device *dev,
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

static bool handle_command(struct espm_device *dev, uint32_t sender,
                           struct espm_packet *pkt) {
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

  enum espm_status status = run_command(dev, &nv);
  *last = (struct espm_last_ack){.valid = true,
                                 .sender = sender,
                                 .type = pkt->type,
                                 .seq = pkt->seq,
                                 .status = status};
  return build_ack(pkt, status);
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
    reply = handle_command(dev, sender, &pkt);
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
