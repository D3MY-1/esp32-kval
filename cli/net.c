#define _GNU_SOURCE

#include "net.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#define CACHE_PATH_SIZE 4096

#define ROUNDS 3     /* how many times we send DISCOVER */
#define ROUND_MS 500 /* how long we wait after each one */
#define MAX_FOUND 64

#define TRY_MS 300 /* how long we wait for a reply */
#define TRIES 4    /* 1 send + 3 resends */

/* For Ctrl+C to work */
volatile sig_atomic_t net_stop;

long now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static uint16_t new_seq(void) { return (uint16_t)(time(NULL) ^ getpid()); }

static bool fill_addr(const char *ip, struct sockaddr_in *dst) {
  memset(dst, 0, sizeof *dst);
  dst->sin_family = AF_INET;
  dst->sin_port = htons(ESPM_PORT);
  return inet_pton(AF_INET, ip, &dst->sin_addr) == 1;
}

/* Waits for the reply to our request and ignores everything else. Returns 1 if
 * we got it, 0 on timeout or Ctrl-C, -1 on an error. */
int wait_reply(int fd, const struct sockaddr_in *dst, uint16_t seq,
               enum espm_type want, long deadline, struct espm_packet *resp) {
  for (;;) {
    long left = deadline - now_ms();
    if (left <= 0) {
      return 0;
    }

    struct pollfd p = {.fd = fd, .events = POLLIN};
    int r = poll(&p, 1, (int)left);
    if (r < 0) {
      if (errno == EINTR) {
        if (net_stop) {
          return 0;
        }
        continue;
      }
      perror("poll");
      return -1;
    }
    if (r == 0) {
      return 0;
    }

    uint8_t buf[ESPM_MAX_PACKET];
    struct sockaddr_in from;
    socklen_t fromlen = sizeof from;
    ssize_t n =
        recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
    if (n < 0) {
      perror("recvfrom");
      continue;
    }

    if (from.sin_addr.s_addr != dst->sin_addr.s_addr ||
        from.sin_port != dst->sin_port ||
        espm_packet_decode(resp, buf, (size_t)n) != ESPM_ERR_OK ||
        resp->seq != seq || (resp->type != want && resp->type != ESPM_ACK)) {
      continue;
    }
    return 1;
  }
}

/* Sends a request and waits for the reply. Tries up to 4 times with the same
 * seq. */
int request(int fd, const struct sockaddr_in *dst,
            const struct espm_packet *req, enum espm_type want,
            struct espm_packet *resp) {
  uint8_t out[ESPM_MAX_PACKET];
  size_t out_len;
  if (espm_packet_encode(req, out, sizeof out, &out_len) != ESPM_ERR_OK) {
    fprintf(stderr, "request encode failed\n");
    return EXIT_USAGE;
  }

  for (int try = 0; try < TRIES; try++) {
    if (sendto(fd, out, out_len, 0, (const struct sockaddr *)dst, sizeof *dst) <
        0) {
      perror("sendto");
      return EXIT_USAGE;
    }

    int r = wait_reply(fd, dst, req->seq, want, now_ms() + TRY_MS, resp);
    if (r < 0) {
      return EXIT_USAGE;
    }
    if (r > 0) {
      return EXIT_OK;
    }
  }
  return EXIT_NO_REPLY;
}

int identify(int fd, const struct sockaddr_in *dst, uint16_t seq,
             struct espm_announce *ann) {
  struct espm_packet req = {.type = ESPM_IDENTIFY, .seq = seq, .length = 0};
  struct espm_packet resp;
  int rc = request(fd, dst, &req, ESPM_ANNOUNCE, &resp);
  if (rc != EXIT_OK) {
    return rc;
  }

  if (resp.type != ESPM_ANNOUNCE ||
      espm_announce_decode(ann, resp.payload, resp.length) != ESPM_ERR_OK) {
    fprintf(stderr, "bad IDENTIFY reply\n");
    return EXIT_NO_REPLY;
  }
  return EXIT_OK;
}

void id_hex(const uint8_t id[ESPM_ID_SIZE], char out[ID_HEX_SIZE]) {
  snprintf(out, ID_HEX_SIZE, "%02x%02x%02x%02x%02x%02x", id[0], id[1], id[2],
           id[3], id[4], id[5]);
}

static bool cache_path(char *path, size_t size) {
  if (!espm_cache_path(path, size, getenv("XDG_CACHE_HOME"), getenv("HOME"))) {
    fprintf(stderr, "no device cache: set HOME or XDG_CACHE_HOME\n");
    return false;
  }
  return true;
}

bool cache_load(struct espm_cache *c) {
  c->count = 0;
  char path[CACHE_PATH_SIZE];
  if (!cache_path(path, sizeof path)) {
    return false;
  }

  int skipped = 0;
  if (!espm_cache_load(c, path, &skipped)) {
    fprintf(stderr, "cannot read the device cache %s: %s\n", path,
            strerror(errno));
    c->count = 0;
    return false;
  }
  if (skipped > 0) {
    fprintf(stderr, "skipped %d corrupt line(s) in %s\n", skipped, path);
  }
  return true;
}

void cache_save(const struct espm_cache *c) {
  char path[CACHE_PATH_SIZE];
  if (cache_path(path, sizeof path) && !espm_cache_save(c, path)) {
    fprintf(stderr, "warning: cannot write the device cache %s\n", path);
  }
}

static void cache_seen(struct espm_cache *c, const struct espm_announce *ann,
                       const char *ip) {
  struct espm_cache_entry e;
  memset(&e, 0, sizeof e);
  e.name = ann->name;
  memcpy(e.id, ann->id, ESPM_ID_SIZE);
  snprintf(e.ip, sizeof e.ip, "%s", ip);
  e.last_seen = (int64_t)time(NULL);
  espm_cache_upsert(c, &e);
}

/* Finds devices on the network and adds them to the cache. Returns how many
 * answered, or -1 on an error. */
int discover_into(const char *bcast, struct espm_cache *c, bool print) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    perror("socket");
    return -1;
  }

  int yes = 1;
  if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof yes) < 0) {
    perror("setsockopt SO_BROADCAST");
    close(fd);
    return -1;
  }

  struct sockaddr_in dst;
  if (!fill_addr(bcast, &dst)) {
    fprintf(stderr, "bad address: %s\n", bcast);
    close(fd);
    return -1;
  }

  /* same packet and seq every time */
  struct espm_packet req = {0};
  req.type = ESPM_DISCOVER;
  req.seq = new_seq();
  req.length = 0;

  uint8_t out[ESPM_MAX_PACKET];
  size_t out_len;
  if (espm_packet_encode(&req, out, sizeof out, &out_len) != ESPM_ERR_OK) {
    fprintf(stderr, "discover encode failed\n");
    close(fd);
    return -1;
  }

  uint8_t found[MAX_FOUND][ESPM_ID_SIZE];
  int nfound = 0;

  for (int round = 0; round < ROUNDS; round++) {
    if (sendto(fd, out, out_len, 0, (struct sockaddr *)&dst, sizeof dst) < 0) {
      perror("sendto");
      close(fd);
      return -1;
    }

    long deadline = now_ms() + ROUND_MS;
    for (;;) {
      long left = deadline - now_ms();
      if (left <= 0) {
        break;
      }

      struct pollfd p = {.fd = fd, .events = POLLIN};
      int r = poll(&p, 1, (int)left);
      if (r < 0) {
        if (errno == EINTR) {
          continue;
        }
        perror("poll");
        close(fd);
        return -1;
      }
      if (r == 0) {
        break;
      }

      uint8_t buf[ESPM_MAX_PACKET];
      struct sockaddr_in from;
      socklen_t fromlen = sizeof from;
      ssize_t n =
          recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
      if (n < 0) {
        perror("recvfrom");
        continue;
      }

      struct espm_packet resp;
      if (espm_packet_decode(&resp, buf, (size_t)n) != ESPM_ERR_OK) {
        continue;
      }
      if (resp.type != ESPM_ANNOUNCE || resp.seq != req.seq) {
        continue;
      }

      struct espm_announce ann;
      if (espm_announce_decode(&ann, resp.payload, resp.length) !=
          ESPM_ERR_OK) {
        continue;
      }

      int dup = 0;
      for (int i = 0; i < nfound; i++) {
        if (memcmp(found[i], ann.id, ESPM_ID_SIZE) == 0) {
          dup = 1;
        }
      }
      if (dup || nfound == MAX_FOUND) {
        continue;
      }
      memcpy(found[nfound++], ann.id, ESPM_ID_SIZE);

      char ip[INET_ADDRSTRLEN];
      inet_ntop(AF_INET, &from.sin_addr, ip, sizeof ip);
      cache_seen(c, &ann, ip);
      if (print) {
        printf("%-15s %-20s fw %u.%u.%u  id %02x%02x%02x%02x%02x%02x  (%u "
               "entries)\n",
               ip, ann.name.value, ann.fw_version.major, ann.fw_version.minor,
               ann.fw_version.patch, ann.id[0], ann.id[1], ann.id[2], ann.id[3],
               ann.id[4], ann.id[5], ann.entry_count);
      }
    }
  }

  close(fd);
  return nfound;
}

/* Checks that the cached IP still belongs to the same device with the same
 * name. */
static bool identify_check(int fd, const struct espm_cache_entry *want,
                           uint16_t *seq, struct espm_cache *c,
                           struct sockaddr_in *dst, struct espm_announce *ann) {
  if (!fill_addr(want->ip, dst) ||
      identify(fd, dst, (*seq)++, ann) != EXIT_OK) {
    return false;
  }
  cache_seen(c, ann, want->ip);
  return memcmp(ann->id, want->id, ESPM_ID_SIZE) == 0 &&
         strcmp(ann->name.value, want->name.value) == 0;
}

static void print_name_clash(const struct espm_cache *c, const char *name,
                             int64_t since) {
  fprintf(stderr, "name \"%s\" is used by several devices:\n", name);
  for (int i = 0; i < c->count; i++) {
    const struct espm_cache_entry *e = &c->entries[i];
    if (e->last_seen >= since && strcmp(e->name.value, name) == 0) {
      char hex[ID_HEX_SIZE];
      id_hex(e->id, hex);
      fprintf(stderr, "  %s  id %s\n", e->ip, hex);
    }
  }
  fprintf(stderr, "use the IP\n");
}

static void print_not_found(const struct espm_cache *c, const char *name,
                            const struct espm_cache_entry *before) {
  fprintf(stderr, "device \"%s\" not found", name);
  for (int i = 0; before != NULL && i < c->count; i++) {
    const struct espm_cache_entry *e = &c->entries[i];
    if (memcmp(e->id, before->id, ESPM_ID_SIZE) == 0 &&
        strcmp(e->name.value, name) != 0) {
      char hex[ID_HEX_SIZE];
      id_hex(e->id, hex);
      fprintf(stderr, " (id %s is now \"%s\")", hex, e->name.value);
    }
  }
  fprintf(stderr, "\n");
}

/* Finds the device typed. An IP is used as it is. For a name we try the IP
 * from the cache, and if that's not the right device any more, we search the
 * network once. */
static int resolve_target(int fd, const char *target, struct sockaddr_in *dst,
                          uint16_t *seq, struct espm_announce *ann,
                          bool *have_ann) {
  *have_ann = false;
  if (fill_addr(target, dst)) {
    return EXIT_OK;
  }

  struct espm_name name;
  if (espm_name_set(&name, target) != ESPM_ERR_OK) {
    fprintf(stderr, "not an IPv4 address or a device name: %s\n", target);
    return EXIT_USAGE;
  }

  struct espm_cache cache;
  bool loaded = cache_load(&cache);

  /* first try the IP from the cache */
  int count = 0;
  const struct espm_cache_entry *hit =
      espm_cache_find_name(&cache, target, &count);
  bool was_cached = hit != NULL;
  struct espm_cache_entry before;
  memset(&before, 0, sizeof before);
  if (was_cached) {
    before = *hit;
  }
  if (count == 1 && identify_check(fd, &before, seq, &cache, dst, ann)) {
    if (loaded) {
      cache_save(&cache);
    }
    *have_ann = true;
    return EXIT_OK;
  }

  /* not there, so search the network */
  int64_t start = (int64_t)time(NULL);
  if (discover_into("255.255.255.255", &cache, false) < 0) {
    return EXIT_USAGE;
  }
  espm_cache_drop_stale_names(&cache, start);

  int fresh = 0;
  struct espm_cache_entry found;
  memset(&found, 0, sizeof found);
  for (int i = 0; i < cache.count; i++) {
    const struct espm_cache_entry *e = &cache.entries[i];
    if (e->last_seen >= start && strcmp(e->name.value, target) == 0) {
      found = *e;
      fresh++;
    }
  }

  bool ok = fresh == 1 && identify_check(fd, &found, seq, &cache, dst, ann);
  if (loaded) {
    cache_save(&cache);
  }
  if (ok) {
    *have_ann = true;
    return EXIT_OK;
  }
  if (fresh > 1) {
    print_name_clash(&cache, target, start);
    return EXIT_USAGE;
  }
  print_not_found(&cache, target, was_cached ? &before : NULL);
  return EXIT_NO_REPLY;
}

int open_target(const char *target, struct target *t) {
  t->fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (t->fd < 0) {
    perror("socket");
    return EXIT_USAGE;
  }

  t->seq = new_seq();
  int rc =
      resolve_target(t->fd, target, &t->dst, &t->seq, &t->ann, &t->have_ann);
  if (rc != EXIT_OK) {
    close(t->fd);
    return rc;
  }
  inet_ntop(AF_INET, &t->dst.sin_addr, t->ip, sizeof t->ip);
  return EXIT_OK;
}
