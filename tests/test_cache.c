#define _GNU_SOURCE

#include "../cli/cache.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int checks = 0;
static int failures = 0;

#define CHECK(cond)                                                            \
  do {                                                                         \
    checks++;                                                                  \
    if (!(cond)) {                                                             \
      failures++;                                                              \
      fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
    }                                                                          \
  } while (0)

#define CHECK_ERR(got, want)                                                   \
  do {                                                                         \
    checks++;                                                                  \
    int g_ = (got), w_ = (want);                                               \
    if (g_ != w_) {                                                            \
      failures++;                                                              \
      fprintf(stderr, "%s:%d: %s returned %d, expected %s (%d)\n", __FILE__,   \
              __LINE__, #got, g_, #want, w_);                                  \
    }                                                                          \
  } while (0)

static struct espm_cache cache;
static struct espm_cache loaded;

/* Temp folder for the file tests. */
static char tmpdir[] = "/tmp/espm-test-XXXXXX";

/* ---- helpers ---- */

/* Only the last two bytes differ. */
static void make_id(uint8_t *id, int n) {
  const uint8_t base[ESPM_ID_SIZE] = {0x20, 0x50, 0x0d, 0xcf, 0xbf, 0x60};
  memcpy(id, base, ESPM_ID_SIZE);
  id[4] = (uint8_t)(n >> 8);
  id[5] = (uint8_t)n;
}

static struct espm_cache_entry make_entry(const char *name, int id_n,
                                          const char *ip, int64_t last_seen) {
  struct espm_cache_entry e;
  memset(&e, 0, sizeof(e));
  if (espm_name_set(&e.name, name) != ESPM_ERR_OK) {
    fprintf(stderr, "make_entry: bad test name \"%s\"\n", name);
    exit(2);
  }
  make_id(e.id, id_n);
  snprintf(e.ip, sizeof(e.ip), "%s", ip);
  e.last_seen = last_seen;
  return e;
}

static bool same_entry(const struct espm_cache_entry *a,
                       const struct espm_cache_entry *b) {
  return a->name.len == b->name.len &&
         memcmp(a->name.value, b->name.value, a->name.len) == 0 &&
         memcmp(a->id, b->id, ESPM_ID_SIZE) == 0 && strcmp(a->ip, b->ip) == 0 &&
         a->last_seen == b->last_seen;
}

static const struct espm_cache_entry *find_id(const struct espm_cache *c,
                                              int id_n) {
  uint8_t id[ESPM_ID_SIZE];
  make_id(id, id_n);
  for (int i = 0; i < c->count; i++) {
    if (memcmp(c->entries[i].id, id, ESPM_ID_SIZE) == 0) {
      return &c->entries[i];
    }
  }
  return NULL;
}

static bool has_entry(const struct espm_cache *c,
                      const struct espm_cache_entry *e) {
  for (int i = 0; i < c->count; i++) {
    if (same_entry(&c->entries[i], e)) {
      return true;
    }
  }
  return false;
}

static void tmp_path(char *buf, size_t size, const char *name) {
  snprintf(buf, size, "%s/%s", tmpdir, name);
}

static void write_file(const char *path, const char *text) {
  FILE *f = fopen(path, "w");
  if (f == NULL) {
    perror(path);
    exit(2);
  }
  fputs(text, f);
  fclose(f);
}

static bool file_exists(const char *path) { return access(path, F_OK) == 0; }

static bool parses(const char *line) {
  struct espm_cache_entry e;
  return espm_cache_parse_line(line, &e);
}

/* ---- espm_cache_path ---- */

static void test_path_home(void) {
  char buf[256];

  CHECK(espm_cache_path(buf, sizeof(buf), NULL, "/home/u"));
  CHECK(strcmp(buf, "/home/u/.cache/espm/devices") == 0);

  memset(buf, 0, sizeof(buf));
  CHECK(espm_cache_path(buf, sizeof(buf), "", "/home/u"));
  CHECK(strcmp(buf, "/home/u/.cache/espm/devices") == 0);
}

/* ---- espm_cache_format_line ---- */

static void test_format_exact(void) {
  char buf[128];
  struct espm_cache_entry e =
      make_entry("robot-1", 0xbf60, "192.168.23.41", 1764950000);

  CHECK(espm_cache_format_line(&e, buf, sizeof(buf)));
  CHECK(strcmp(buf, "robot-1 20500dcfbf60 192.168.23.41 1764950000") == 0);
}

/* ---- espm_cache_parse_line ---- */

static void test_parse_fields(void) {
  CHECK(!parses(""));
  CHECK(!parses("\n"));
  CHECK(!parses("robot-1"));
  CHECK(!parses("robot-1 20500dcfbf60"));
  CHECK(!parses("robot-1 20500dcfbf60 192.168.23.41"));
  CHECK(!parses("robot-1 20500dcfbf60 192.168.23.41\n"));
  CHECK(!parses("robot-1 20500dcfbf60 192.168.23.41 1764950000 extra"));
  CHECK(!parses("robot-1 20500dcfbf60 192.168.23.41 1764950000 extra\n"));
}

/* ---- espm_cache_load ---- */

static void test_load_missing(void) {
  char path[256];
  int skipped = 99;
  tmp_path(path, sizeof(path), "no-such-file");

  cache.count = 5;
  CHECK(espm_cache_load(&cache, path, &skipped));
  CHECK(cache.count == 0);
  CHECK(skipped == 0);

  cache.count = 5;
  CHECK(espm_cache_load(&cache, path, NULL));
  CHECK(cache.count == 0);
}

static void test_load_corrupt_line(void) {
  char path[256];
  int skipped = 99;
  struct espm_cache_entry a = make_entry("a", 1, "10.0.0.1", 100);
  struct espm_cache_entry c = make_entry("c", 3, "10.0.0.3", 300);
  tmp_path(path, sizeof(path), "corrupt");

  write_file(path, "a 20500dcf0001 10.0.0.1 100\n"
                   "b 20500dcf0002 300.0.0.2 200\n"
                   "c 20500dcf0003 10.0.0.3 300\n");
  CHECK(espm_cache_load(&cache, path, &skipped));
  CHECK(cache.count == 2);
  CHECK(skipped == 1);
  CHECK(has_entry(&cache, &a));
  CHECK(has_entry(&cache, &c));
  CHECK(find_id(&cache, 2) == NULL);

  /* skipped may be NULL */
  CHECK(espm_cache_load(&cache, path, NULL));
  CHECK(cache.count == 2);

  /* several kinds of corruption */
  write_file(path, "a 20500dcf0001 10.0.0.1 100\n"
                   "b 20500dcf0002 10.0.0.2\n"
                   "b 20500dcf002 10.0.0.2 200\n"
                   "b 20500dcf0002 10.0.0.2 -1\n"
                   "c 20500dcf0003 10.0.0.3 300\n"
                   "b 20500dcf0002 10.0.0.2 12x\n");
  CHECK(espm_cache_load(&cache, path, &skipped));
  CHECK(cache.count == 2);
  CHECK(skipped == 4);
  CHECK(has_entry(&cache, &a));
  CHECK(has_entry(&cache, &c));
  remove(path);
}

/* ---- espm_cache_save ---- */

static void fill_cache(struct espm_cache *c, int n) {
  char name[16];
  char ip[32];
  memset(c, 0, sizeof(*c));
  for (int i = 0; i < n; i++) {
    snprintf(name, sizeof(name), "dev-%d", i);
    snprintf(ip, sizeof(ip), "192.168.%d.%d", i / 200, i % 200 + 1);
    c->entries[i] = make_entry(name, 0x100 + i, ip, 1764950000 + i * 7);
  }
  c->count = n;
}

static void test_save_load(void) {
  char path[256];
  char tmp[300];
  int skipped = 99;
  tmp_path(path, sizeof(path), "saved");
  snprintf(tmp, sizeof(tmp), "%s.tmp", path);

  fill_cache(&cache, 5);
  CHECK(espm_cache_save(&cache, path));
  CHECK(file_exists(path));
  CHECK(!file_exists(tmp));

  memset(&loaded, 0, sizeof(loaded));
  CHECK(espm_cache_load(&loaded, path, &skipped));
  CHECK(skipped == 0);
  CHECK(loaded.count == cache.count);
  for (int i = 0; i < cache.count; i++) {
    CHECK(has_entry(&loaded, &cache.entries[i]));
  }

  /* a full cache, with the longest name */
  fill_cache(&cache, ESPM_CACHE_MAX);
  char name[ESPM_MAX_NAME + 1];
  memset(name, 'L', ESPM_MAX_NAME);
  name[ESPM_MAX_NAME] = '\0';
  cache.entries[3] = make_entry(name, 0xffff, "255.255.255.255", 0);
  CHECK(espm_cache_save(&cache, path));
  CHECK(!file_exists(tmp));
  CHECK(espm_cache_load(&loaded, path, &skipped));
  CHECK(skipped == 0);
  CHECK(loaded.count == ESPM_CACHE_MAX);
  for (int i = 0; i < cache.count; i++) {
    CHECK(has_entry(&loaded, &cache.entries[i]));
  }

  /* an empty cache */
  memset(&cache, 0, sizeof(cache));
  CHECK(espm_cache_save(&cache, path));
  loaded.count = 7;
  CHECK(espm_cache_load(&loaded, path, &skipped));
  CHECK(loaded.count == 0);
  CHECK(skipped == 0);
  remove(path);
}

/* ---- espm_cache_upsert ---- */

static void test_upsert_update(void) {
  struct espm_cache_entry a = make_entry("a", 1, "10.0.0.1", 100);
  struct espm_cache_entry b = make_entry("b", 2, "10.0.0.2", 200);
  struct espm_cache_entry c = make_entry("c", 3, "10.0.0.3", 300);
  struct espm_cache_entry b2 = make_entry("renamed", 2, "10.9.9.9", 900);
  memset(&cache, 0, sizeof(cache));

  espm_cache_upsert(&cache, &a);
  espm_cache_upsert(&cache, &b);
  espm_cache_upsert(&cache, &c);
  CHECK(cache.count == 3);

  espm_cache_upsert(&cache, &b2);
  CHECK(cache.count == 3);
  CHECK(has_entry(&cache, &a));
  CHECK(has_entry(&cache, &b2));
  CHECK(has_entry(&cache, &c));
  CHECK(!has_entry(&cache, &b));
  /* in place: still the second entry */
  CHECK(same_entry(&cache.entries[1], &b2));
}

static void test_upsert_full(void) {
  fill_cache(&cache, ESPM_CACHE_MAX);
  /* the oldest one sits in the middle */
  struct espm_cache_entry oldest = make_entry("oldest", 0x999, "10.0.0.1", 5);
  cache.entries[10] = oldest;
  struct espm_cache_entry kept[ESPM_CACHE_MAX];
  memcpy(kept, cache.entries, sizeof(kept));

  struct espm_cache_entry fresh = make_entry("fresh", 0x555, "10.0.0.2", 1);
  fresh.last_seen = 1764960000;
  espm_cache_upsert(&cache, &fresh);

  CHECK(cache.count == ESPM_CACHE_MAX);
  CHECK(has_entry(&cache, &fresh));
  CHECK(find_id(&cache, 0x999) == NULL);
  for (int i = 0; i < ESPM_CACHE_MAX; i++) {
    if (i != 10) {
      CHECK(has_entry(&cache, &kept[i]));
    }
  }

  /* updating an existing ID in a full cache drops nothing */
  struct espm_cache_entry again = kept[20];
  again.last_seen = 1764970000;
  espm_cache_upsert(&cache, &again);
  CHECK(cache.count == ESPM_CACHE_MAX);
  CHECK(has_entry(&cache, &again));
  CHECK(has_entry(&cache, &fresh));
  CHECK(has_entry(&cache, &kept[0]));
}

/* ---- espm_cache_find_name ---- */

static void test_find_name_shared(void) {
  struct espm_cache_entry older = make_entry("robot", 1, "10.0.0.1", 100);
  struct espm_cache_entry newer = make_entry("robot", 2, "10.0.0.2", 200);
  struct espm_cache_entry other = make_entry("other", 3, "10.0.0.3", 300);
  const struct espm_cache_entry *e;
  int count;

  /* newer last */
  memset(&cache, 0, sizeof(cache));
  espm_cache_upsert(&cache, &older);
  espm_cache_upsert(&cache, &other);
  espm_cache_upsert(&cache, &newer);
  count = 99;
  e = espm_cache_find_name(&cache, "robot", &count);
  CHECK(e != NULL && same_entry(e, &newer));
  CHECK(count == 2);

  /* newer first */
  memset(&cache, 0, sizeof(cache));
  espm_cache_upsert(&cache, &newer);
  espm_cache_upsert(&cache, &other);
  espm_cache_upsert(&cache, &older);
  count = 99;
  e = espm_cache_find_name(&cache, "robot", &count);
  CHECK(e != NULL && same_entry(e, &newer));
  CHECK(count == 2);

  e = espm_cache_find_name(&cache, "robot", NULL);
  CHECK(e != NULL && same_entry(e, &newer));
}

/* ---- espm_cache_drop_stale_names ---- */

static void test_drop_stale_moved_name(void) {
  struct espm_cache_entry old = make_entry("robot", 1, "10.0.0.1", 999);
  struct espm_cache_entry fresh = make_entry("robot", 2, "10.0.0.2", 1000);
  memset(&cache, 0, sizeof(cache));
  espm_cache_upsert(&cache, &old);
  espm_cache_upsert(&cache, &fresh);

  CHECK_ERR(espm_cache_drop_stale_names(&cache, 1000), 1);
  CHECK(cache.count == 1);
  CHECK(same_entry(&cache.entries[0], &fresh));

  /* nothing more to drop */
  CHECK_ERR(espm_cache_drop_stale_names(&cache, 1000), 0);
  CHECK(cache.count == 1);
}

int main(void) {
  if (mkdtemp(tmpdir) == NULL) {
    perror("mkdtemp");
    return 2;
  }

  test_path_home();

  test_format_exact();

  test_parse_fields();

  test_load_missing();
  test_load_corrupt_line();

  test_save_load();

  test_upsert_update();
  test_upsert_full();

  test_find_name_shared();

  test_drop_stale_moved_name();

  if (rmdir(tmpdir) != 0) {
    perror(tmpdir);
  }

  printf("test_cache: %d checks, %d failed\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
