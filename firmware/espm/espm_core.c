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
  dev->announce.name = n;
  memcpy(dev->announce.id, id, ESPM_ID_SIZE);
  dev->announce.fw_version = fw_version;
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

static const struct espm_entry *find_entry(const struct espm_device *dev,
                                           const struct espm_name *name,
                                           enum espm_kind_type kind) {
  const struct espm_announce *a = &dev->announce;
  for (uint8_t i = 0; i < a->entry_count; i++) {
    const struct espm_entry *e = &a->entries[i];
    if (e->kind == kind && e->name.len == name->len &&
        memcmp(e->name.value, name->value, name->len) == 0) {
      return e;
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
  struct espm_announce *a = &dev->announce;
  if (a->entry_count >= ESPM_MAX_ENTRIES || find_entry(dev, &n, kind)) {
    return ESPM_ERR_ENTRY;
  }

  struct espm_entry *e = &a->entries[a->entry_count++];
  e->name = n;
  e->kind = kind;
  e->type = type;
  return ESPM_ERR_OK;
}

static bool build_announce(const struct espm_device *dev,
                           struct espm_packet *pkt) {
  pkt->type = ESPM_ANNOUNCE;
  return espm_announce_encode(&dev->announce, pkt->payload, ESPM_MAX_PAYLOAD,
                              &pkt->length) == ESPM_ERR_OK;
}

size_t espm_handle(struct espm_device *dev, const uint8_t *in, size_t in_len,
                   uint8_t *out, size_t out_size) {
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
