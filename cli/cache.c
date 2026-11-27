#define _GNU_SOURCE

#include "cache.h"

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* Longer lines are broken. */
#define LINE_MAX_LEN 256

/* Also fits .tmp at the end. */
#define PATH_MAX_LEN 4096

#define FIELD_COUNT 4

bool espm_cache_path(char *buf, size_t size, const char *xdg,
                     const char *home) {
  int n;
  if (xdg != NULL && xdg[0] != '\0') {
    n = snprintf(buf, size, "%s/espm/devices", xdg);
  } else if (home != NULL && home[0] != '\0') {
    n = snprintf(buf, size, "%s/.cache/espm/devices", home);
  } else {
    return false;
  }
  return n >= 0 && (size_t)n < size;
}

static int hex_digit(char ch) {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if (ch >= 'a' && ch <= 'f') {
    return ch - 'a' + 10;
  }
  return -1;
}

static bool parse_id(const char *text, uint8_t id[ESPM_ID_SIZE]) {
  if (strlen(text) != 2 * ESPM_ID_SIZE) {
    return false;
  }
  for (int i = 0; i < ESPM_ID_SIZE; i++) {
    int hi = hex_digit(text[2 * i]);
    int lo = hex_digit(text[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    id[i] = (uint8_t)(hi * 16 + lo);
  }
  return true;
}

static bool parse_ip(const char *text, char ip[INET_ADDRSTRLEN]) {
  struct in_addr addr;
  if (strlen(text) > INET_ADDRSTRLEN - 1 ||
      inet_pton(AF_INET, text, &addr) != 1) {
    return false;
  }
  strcpy(ip, text);
  return true;
}

static bool parse_time(const char *text, int64_t *out) {
  if (text[0] < '0' || text[0] > '9') {
    return false;
  }
  char *end;
  errno = 0;
  long long n = strtoll(text, &end, 10);
  if (*end != '\0' || errno == ERANGE) {
    return false;
  }
  *out = (int64_t)n;
  return true;
}

bool espm_cache_parse_line(const char *line, struct espm_cache_entry *e) {
  size_t len = strlen(line);
  if (len > 0 && line[len - 1] == '\n') {
    len--;
    if (len > 0 && line[len - 1] == '\r') {
      len--;
    }
  }
  if (len == 0 || len >= LINE_MAX_LEN) {
    return false;
  }

  char copy[LINE_MAX_LEN];
  memcpy(copy, line, len);
  copy[len] = '\0';

  /* Two spaces in a row give an empty field, which the checks below reject. */
  char *fields[FIELD_COUNT];
  int count = 0;
  char *p = copy;
  for (;;) {
    if (count == FIELD_COUNT) {
      return false;
    }
    fields[count++] = p;
    char *space = strchr(p, ' ');
    if (space == NULL) {
      break;
    }
    *space = '\0';
    p = space + 1;
  }
  if (count != FIELD_COUNT) {
    return false;
  }

  struct espm_cache_entry parsed;
  memset(&parsed, 0, sizeof parsed);
  if (espm_name_set(&parsed.name, fields[0]) != ESPM_ERR_OK ||
      !parse_id(fields[1], parsed.id) || !parse_ip(fields[2], parsed.ip) ||
      !parse_time(fields[3], &parsed.last_seen)) {
    return false;
  }
  *e = parsed;
  return true;
}

bool espm_cache_format_line(const struct espm_cache_entry *e, char *buf,
                            size_t size) {
  int n = snprintf(buf, size, "%s %02x%02x%02x%02x%02x%02x %s %" PRId64,
                   e->name.value, e->id[0], e->id[1], e->id[2], e->id[3],
                   e->id[4], e->id[5], e->ip, e->last_seen);
  return n >= 0 && (size_t)n < size;
}

static int find_id(const struct espm_cache *c, const uint8_t id[ESPM_ID_SIZE]) {
  for (int i = 0; i < c->count; i++) {
    if (memcmp(c->entries[i].id, id, ESPM_ID_SIZE) == 0) {
      return i;
    }
  }
  return -1;
}

static void skip_rest_of_line(FILE *f) {
  int ch;
  do {
    ch = getc(f);
  } while (ch != '\n' && ch != EOF);
}

bool espm_cache_load(struct espm_cache *c, const char *path, int *skipped) {
  c->count = 0;
  if (skipped != NULL) {
    *skipped = 0;
  }

  FILE *f = fopen(path, "r");
  if (f == NULL) {
    return errno == ENOENT; /* no file yet is fine */
  }

  int bad = 0;
  char line[LINE_MAX_LEN];
  while (fgets(line, sizeof line, f) != NULL) {
    /* line is too long */
    if (strchr(line, '\n') == NULL && strlen(line) == sizeof line - 1) {
      skip_rest_of_line(f);
      bad++;
      continue;
    }

    struct espm_cache_entry e;
    if (!espm_cache_parse_line(line, &e)) {
      bad++;
      continue;
    }

    /* same device twice: keep the newest */
    int i = find_id(c, e.id);
    if (i >= 0) {
      if (e.last_seen > c->entries[i].last_seen) {
        c->entries[i] = e;
      }
    } else if (c->count < ESPM_CACHE_MAX) {
      c->entries[c->count++] = e;
    }
  }

  bool ok = !ferror(f);
  fclose(f);
  if (skipped != NULL) {
    *skipped = bad;
  }
  return ok;
}

static bool make_parent_dirs(const char *path) {
  char dir[PATH_MAX_LEN];
  if (strlen(path) >= sizeof dir) {
    return false;
  }
  strcpy(dir, path);

  for (char *p = dir + 1; *p != '\0'; p++) {
    if (*p != '/') {
      continue;
    }
    *p = '\0';
    if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
      return false;
    }
    *p = '/';
  }
  return true;
}

static bool write_entries(const struct espm_cache *c, FILE *f) {
  for (int i = 0; i < c->count; i++) {
    char line[LINE_MAX_LEN];
    if (!espm_cache_format_line(&c->entries[i], line, sizeof line) ||
        fprintf(f, "%s\n", line) < 0) {
      return false;
    }
  }
  return true;
}

bool espm_cache_save(const struct espm_cache *c, const char *path) {
  char tmp[PATH_MAX_LEN];
  int n = snprintf(tmp, sizeof tmp, "%s.tmp", path);
  if (n < 0 || (size_t)n >= sizeof tmp) {
    return false;
  }
  if (!make_parent_dirs(path)) {
    return false;
  }

  FILE *f = fopen(tmp, "w");
  if (f == NULL) {
    return false;
  }

  bool ok = write_entries(c, f);
  if (fflush(f) != 0) {
    ok = false;
  }
  if (fclose(f) != 0) {
    ok = false;
  }
  if (ok && rename(tmp, path) != 0) {
    ok = false;
  }
  if (!ok) {
    remove(tmp);
  }
  return ok;
}

void espm_cache_upsert(struct espm_cache *c, const struct espm_cache_entry *e) {
  int i = find_id(c, e->id);
  if (i >= 0) {
    c->entries[i].name = e->name;
    strcpy(c->entries[i].ip, e->ip);
    c->entries[i].last_seen = e->last_seen;
    return;
  }

  if (c->count < ESPM_CACHE_MAX) {
    c->entries[c->count++] = *e;
    return;
  }

  /* full, so replace the oldest one */
  int oldest = 0;
  for (i = 1; i < c->count; i++) {
    if (c->entries[i].last_seen < c->entries[oldest].last_seen) {
      oldest = i;
    }
  }
  c->entries[oldest] = *e;
}

const struct espm_cache_entry *espm_cache_find_name(const struct espm_cache *c,
                                                    const char *name,
                                                    int *count) {
  const struct espm_cache_entry *best = NULL;
  int matches = 0;
  for (int i = 0; i < c->count; i++) {
    const struct espm_cache_entry *e = &c->entries[i];
    if (strcmp(e->name.value, name) != 0) {
      continue;
    }
    matches++;
    if (best == NULL || e->last_seen > best->last_seen) {
      best = e;
    }
  }
  if (count != NULL) {
    *count = matches;
  }
  return best;
}

static bool name_seen_since(const struct espm_cache *c, const char *name,
                            int64_t since) {
  for (int i = 0; i < c->count; i++) {
    if (c->entries[i].last_seen >= since &&
        strcmp(c->entries[i].name.value, name) == 0) {
      return true;
    }
  }
  return false;
}

int espm_cache_drop_stale_names(struct espm_cache *c, int64_t since) {
  /* Mark first, then remove, so the list doesn't change while we check it. */
  bool drop[ESPM_CACHE_MAX];
  for (int i = 0; i < c->count; i++) {
    const struct espm_cache_entry *e = &c->entries[i];
    drop[i] = e->last_seen < since && name_seen_since(c, e->name.value, since);
  }

  int kept = 0;
  for (int i = 0; i < c->count; i++) {
    if (!drop[i]) {
      c->entries[kept++] = c->entries[i];
    }
  }
  int removed = c->count - kept;
  c->count = kept;
  return removed;
}
