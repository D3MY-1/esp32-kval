#pragma once

/* Remembers the devices we found, so the user can type a name instead of an IP.
 * It's a text file with one device per line:
 *
 *   name id ip last_seen
 *
 * for example: demo-bf60 a0b1c2d3bf60 192.168.1.23 1797400000 */

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "payload.h"

#define ESPM_CACHE_MAX 64

struct espm_cache_entry {
  struct espm_name name;
  uint8_t id[ESPM_ID_SIZE];
  char ip[INET_ADDRSTRLEN]; /* like 192.168.1.23 */
  int64_t last_seen;        /* Unix time in seconds */
};

struct espm_cache {
  int count;
  struct espm_cache_entry entries[ESPM_CACHE_MAX];
};

/* Builds the cache file path: $XDG_CACHE_HOME/espm/devices, or
 * $HOME/.cache/espm/devices. Returns false if both are empty or the path is too
 * long. */
bool espm_cache_path(char *buf, size_t size, const char *xdg,
                     const char *home);

/* Reads one line of the file. Returns false if anything in it is wrong. */
bool espm_cache_parse_line(const char *line, struct espm_cache_entry *e);

/* Writes e as one line, without '\n'. */
bool espm_cache_format_line(const struct espm_cache_entry *e, char *buf,
                            size_t size);

/* Loads the cache. It's empty if there's no file. Broken lines are skipped and
 * counted in *skipped (can be NULL). */
bool espm_cache_load(struct espm_cache *c, const char *path, int *skipped);

/* Saves the cache and creates the folders if needed. Writes a .tmp file first,
 * so a failed save keeps the old file. */
bool espm_cache_save(const struct espm_cache *c, const char *path);

/* Adds a device, or updates the one with the same id. If the cache is full, the
 * oldest one is replaced. */
void espm_cache_upsert(struct espm_cache *c, const struct espm_cache_entry *e);

/* Finds a device by name, or returns NULL. If several have the name, returns
 * the one seen last. *count (can be NULL) is how many there are. */
const struct espm_cache_entry *espm_cache_find_name(const struct espm_cache *c,
                                                    const char *name,
                                                    int *count);

/* Removes devices not seen since the given time if another device has their
 * name now. Returns how many were removed. */
int espm_cache_drop_stale_names(struct espm_cache *c, int64_t since);
