#define _GNU_SOURCE

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include "cache.h"
#include "net.h"
#include "packet.h"
#include "payload.h"

/* Limits for the watch interval */
#define WATCH_MIN_MS 100
#define WATCH_MAX_MS 60000

static void usage(void) {
  fprintf(stderr,
          "usage: espm discover [broadcast-address]\n"
          "       espm send [-t none|int|float|bool|string] <target> <command> "
          "[value]\n"
          "       espm config get <target> <key>\n"
          "       espm config set [-t none|int|float|bool|string] <target> "
          "<key> <value>\n"
          "       espm watch [-n count] <target> [interval_ms]\n"
          "       espm info <target>\n"
          "       espm ls\n"
          "       espm -h | --help\n"
          "\n"
          "<target> is an IPv4 address or a device name from the cache\n"
          "(espm discover fills it, espm ls shows it).\n"
          "discover broadcasts DISCOVER (default 255.255.255.255), prints\n"
          "every device that answers and updates the cache.\n"
          "info prints the device's name, IP, fw version and id, then its\n"
          "commands, config keys and telemetry with their types.\n"
          "ls prints the cache, newest first.\n"
          "send, config set: the value is parsed by the type the device\n"
          "announces for the command or key; -t skips that lookup and sends\n"
          "the value with this type.\n"
          "config get prints the value only.\n"
          "watch polls telemetry every interval_ms (default 1000, 100-60000)\n"
          "and prints one line per poll, until Ctrl-C or -n polls; a lost\n"
          "reply is not retried. It exits 0 if any telemetry arrived.\n"
          "exit codes: 0 OK, 1 usage, 2 no reply or device not found,\n"
          "3 ACK with an error status\n");
}

static const char *const status_names[ESPM_STATUS_COUNT] = {
    [ESPM_STATUS_OK] = "OK",
    [ESPM_STATUS_UNKNOWN_COMMAND] = "UNKNOWN_COMMAND",
    [ESPM_STATUS_UNKNOWN_KEY] = "UNKNOWN_KEY",
    [ESPM_STATUS_BAD_TYPE] = "BAD_TYPE",
    [ESPM_STATUS_BAD_VALUE] = "BAD_VALUE",
    [ESPM_STATUS_HANDLER_FAILED] = "HANDLER_FAILED",
};

static const char *const type_names[ESPM_VALUE_COUNT] = {
    [ESPM_VALUE_NONE] = "none",   [ESPM_VALUE_INT] = "int",
    [ESPM_VALUE_FLOAT] = "float", [ESPM_VALUE_STRING] = "string",
    [ESPM_VALUE_BOOL] = "bool",
};

static bool parse_value(enum espm_value_type type, const char *text,
                        struct espm_value *v) {
  memset(v, 0, sizeof *v);
  v->type = type;

  if (type == ESPM_VALUE_NONE) {
    if (text != NULL) {
      fprintf(stderr, "no value expected here\n");
      return false;
    }
    return true;
  }
  if (text == NULL) {
    fprintf(stderr, "a value of type %s is needed\n", type_names[type]);
    return false;
  }

  char *end;
  errno = 0;
  switch (type) {
  case ESPM_VALUE_INT: {
    long n = strtol(text, &end, 10);
    if (*text == '\0' || *end != '\0' || errno == ERANGE || n < INT32_MIN ||
        n > INT32_MAX) {
      fprintf(stderr, "not a 32-bit int: %s\n", text);
      return false;
    }
    v->u.i = (int32_t)n;
    return true;
  }
  case ESPM_VALUE_FLOAT:
    v->u.f = strtof(text, &end);
    if (*text == '\0' || *end != '\0' || errno == ERANGE ||
        !espm_value_valid(v)) {
      fprintf(stderr, "not a finite float: %s\n", text);
      return false;
    }
    return true;
  case ESPM_VALUE_BOOL:
    if (strcmp(text, "true") == 0 || strcmp(text, "1") == 0 ||
        strcmp(text, "on") == 0) {
      v->u.b = true;
    } else if (strcmp(text, "false") == 0 || strcmp(text, "0") == 0 ||
               strcmp(text, "off") == 0) {
      v->u.b = false;
    } else {
      fprintf(stderr, "not a bool (true/false, 1/0, on/off): %s\n", text);
      return false;
    }
    return true;
  case ESPM_VALUE_STRING:
    if (espm_string_set(&v->u.s, text) != ESPM_ERR_OK) {
      fprintf(stderr, "string must be at most %d printable ASCII characters\n",
              ESPM_MAX_STRING);
      return false;
    }
    return true;
  default:
    return false;
  }
}

/* Finds the type of a command or config name. If the device doesn't have it, we
 * send anyway and the device returns the error. */
static enum espm_value_type entry_type(const struct espm_announce *ann,
                                       enum espm_kind_type kind,
                                       const char *name, const char *value) {
  for (int i = 0; i < ann->entry_count; i++) {
    const struct espm_entry *e = &ann->entries[i];
    if (e->kind == kind && strcmp(e->name.value, name) == 0) {
      return e->type;
    }
  }

  fprintf(stderr, "%s does not announce a %s \"%s\"; sending anyway\n",
          ann->name.value, kind == ESPM_KIND_CONFIG ? "config key" : "command",
          name);
  return value == NULL ? ESPM_VALUE_NONE : ESPM_VALUE_STRING;
}

static void format_value(const struct espm_value *v, char *out, size_t size) {
  switch (v->type) {
  case ESPM_VALUE_INT:
    snprintf(out, size, "%" PRId32, v->u.i);
    break;
  case ESPM_VALUE_FLOAT:
    snprintf(out, size, "%.9g", (double)v->u.f);
    break;
  case ESPM_VALUE_BOOL:
    snprintf(out, size, "%s", v->u.b ? "true" : "false");
    break;
  case ESPM_VALUE_STRING:
    snprintf(out, size, "%s", v->u.s.value);
    break;
  default:
    snprintf(out, size, "(none)");
    break;
  }
}

static bool parse_type_flag(int argc, char **argv, int *i,
                            enum espm_value_type *type, bool *forced) {
  *forced = false;
  if (*i >= argc || strcmp(argv[*i], "-t") != 0) {
    return true;
  }
  if (*i + 1 >= argc) {
    usage();
    return false;
  }
  int t = 0;
  while (t < ESPM_VALUE_COUNT && strcmp(type_names[t], argv[*i + 1]) != 0) {
    t++;
  }
  if (t == ESPM_VALUE_COUNT) {
    fprintf(stderr, "unknown type: %s\n", argv[*i + 1]);
    return false;
  }
  *type = (enum espm_value_type)t;
  *forced = true;
  *i += 2;
  return true;
}

static int print_ack(const struct espm_packet *resp, const char *ip) {
  enum espm_status status;
  if (resp->type != ESPM_ACK ||
      espm_ack_decode(&status, resp->payload, resp->length) != ESPM_ERR_OK) {
    fprintf(stderr, "bad ACK from %s\n", ip);
    return EXIT_NO_REPLY;
  }
  printf("%s\n", status_names[status]);
  return status == ESPM_STATUS_OK ? EXIT_OK : EXIT_ACK_ERROR;
}

/* Used by send and config set. forced means the type came from -t. */
static int send_acked(const char *target, enum espm_type type,
                      enum espm_kind_type kind, const char *name,
                      const char *value, bool forced,
                      enum espm_value_type forced_type) {
  struct espm_named_value nv;
  if (espm_name_set(&nv.name, name) != ESPM_ERR_OK) {
    fprintf(stderr, "bad %s name: %s\n",
            kind == ESPM_KIND_CONFIG ? "key" : "command", name);
    return EXIT_USAGE;
  }

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    perror("socket");
    return EXIT_USAGE;
  }

  uint16_t seq = new_seq();
  struct sockaddr_in dst;
  struct espm_announce ann;
  bool have_ann = false;
  int rc = resolve_target(fd, target, &dst, &seq, &ann, &have_ann);
  if (rc != EXIT_OK) {
    close(fd);
    return rc;
  }

  char ip[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &dst.sin_addr, ip, sizeof ip);

  /* a name lookup already got this, an IP didn't */
  enum espm_value_type vtype = forced_type;
  if (!forced && !have_ann) {
    rc = identify(fd, &dst, seq++, &ann);
  }
  if (rc == EXIT_OK && !forced) {
    vtype = entry_type(&ann, kind, name, value);
  }
  if (rc == EXIT_OK && !parse_value(vtype, value, &nv.value)) {
    rc = EXIT_USAGE;
  }

  struct espm_packet req = {.type = type, .seq = seq};
  if (rc == EXIT_OK &&
      espm_named_value_encode(&nv, req.payload, sizeof req.payload,
                              &req.length) != ESPM_ERR_OK) {
    fprintf(stderr, "request encode failed\n");
    rc = EXIT_USAGE;
  }

  struct espm_packet resp;
  if (rc == EXIT_OK) {
    rc = request(fd, &dst, &req, ESPM_ACK, &resp);
  }
  close(fd);

  if (rc == EXIT_NO_REPLY) {
    fprintf(stderr, "no reply from %s\n", ip);
  }
  if (rc != EXIT_OK) {
    return rc;
  }
  return print_ack(&resp, ip);
}

static int cmd_send(int argc, char **argv) {
  int i = 1;
  bool forced;
  enum espm_value_type type = ESPM_VALUE_NONE;
  if (!parse_type_flag(argc, argv, &i, &type, &forced)) {
    return EXIT_USAGE;
  }

  if (argc - i < 2 || argc - i > 3) {
    usage();
    return EXIT_USAGE;
  }
  const char *value = argc - i == 3 ? argv[i + 2] : NULL;
  return send_acked(argv[i], ESPM_COMMAND, ESPM_KIND_COMMAND, argv[i + 1],
                    value, forced, type);
}

static int config_get(const char *target, const char *key) {
  struct espm_name name;
  if (espm_name_set(&name, key) != ESPM_ERR_OK) {
    fprintf(stderr, "bad key name: %s\n", key);
    return EXIT_USAGE;
  }

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    perror("socket");
    return EXIT_USAGE;
  }

  uint16_t seq = new_seq();
  struct sockaddr_in dst;
  struct espm_announce ann;
  bool have_ann;
  int rc = resolve_target(fd, target, &dst, &seq, &ann, &have_ann);
  if (rc != EXIT_OK) {
    close(fd);
    return rc;
  }

  char ip[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &dst.sin_addr, ip, sizeof ip);

  struct espm_packet req = {.type = ESPM_CONFIG_GET, .seq = seq};
  if (espm_name_encode(&name, req.payload, sizeof req.payload, &req.length) !=
      ESPM_ERR_OK) {
    fprintf(stderr, "request encode failed\n");
    rc = EXIT_USAGE;
  }

  struct espm_packet resp;
  if (rc == EXIT_OK) {
    rc = request(fd, &dst, &req, ESPM_CONFIG_VALUE, &resp);
    if (rc == EXIT_NO_REPLY) {
      fprintf(stderr, "no reply from %s\n", ip);
    }
  }
  close(fd);
  if (rc != EXIT_OK) {
    return rc;
  }

  if (resp.type == ESPM_ACK) {
    rc = print_ack(&resp, ip);
    /* we got an ACK, so there's no value */
    return rc == EXIT_OK ? EXIT_NO_REPLY : rc;
  }

  struct espm_named_value nv;
  if (espm_named_value_decode(&nv, resp.payload, resp.length) != ESPM_ERR_OK ||
      nv.name.len != name.len ||
      memcmp(nv.name.value, name.value, name.len) != 0) {
    fprintf(stderr, "bad CONFIG_VALUE reply from %s\n", ip);
    return EXIT_NO_REPLY;
  }

  char text[ESPM_MAX_STRING + 32];
  format_value(&nv.value, text, sizeof text);
  printf("%s\n", text);
  return EXIT_OK;
}

static int cmd_config(int argc, char **argv) {
  if (argc >= 2 && strcmp(argv[1], "get") == 0) {
    if (argc != 4) {
      usage();
      return EXIT_USAGE;
    }
    return config_get(argv[2], argv[3]);
  }

  if (argc >= 2 && strcmp(argv[1], "set") == 0) {
    int i = 2;
    bool forced;
    enum espm_value_type type = ESPM_VALUE_NONE;
    if (!parse_type_flag(argc, argv, &i, &type, &forced)) {
      return EXIT_USAGE;
    }
    if (argc - i != 3) {
      usage();
      return EXIT_USAGE;
    }
    return send_acked(argv[i], ESPM_CONFIG_SET, ESPM_KIND_CONFIG, argv[i + 1],
                      argv[i + 2], forced, type);
  }

  usage();
  return EXIT_USAGE;
}

static void on_sigint(int sig) {
  (void)sig;
  net_stop = 1;
}

static void sleep_until(long deadline) {
  long left;
  while (!net_stop && (left = deadline - now_ms()) > 0) {
    poll(NULL, 0, (int)left);
  }
}

static void print_telemetry(const struct espm_telemetry *t) {
  printf("up %.1fs", t->uptime_ms / 1000.0);
  for (int i = 0; i < t->count; i++) {
    const struct espm_named_value *nv = &t->values[i];
    char text[ESPM_MAX_STRING + 32];
    if (nv->value.type == ESPM_VALUE_FLOAT) {
      /* 6 digits are enough here */
      snprintf(text, sizeof text, "%g", (double)nv->value.u.f);
    } else {
      format_value(&nv->value, text, sizeof text);
    }
    printf(nv->value.type == ESPM_VALUE_STRING ? "  %s=\"%s\"" : "  %s=%s",
           nv->name.value, text);
  }
}

/* Prints one line of telemetry per interval. Lost replies aren't resent. */
static int cmd_watch(int argc, char **argv) {
  int i = 1;
  long polls = 0; /* 0: until Ctrl-C */
  if (i < argc && strcmp(argv[i], "-n") == 0) {
    char *end = NULL;
    errno = 0;
    if (i + 1 < argc) {
      polls = strtol(argv[i + 1], &end, 10);
    }
    if (end == NULL || *end != '\0' || errno == ERANGE || polls < 1) {
      fprintf(stderr, "-n needs a count of at least 1\n");
      return EXIT_USAGE;
    }
    i += 2;
  }
  if (argc - i < 1 || argc - i > 2) {
    usage();
    return EXIT_USAGE;
  }

  const char *target = argv[i];
  long interval = 1000;
  if (argc - i == 2) {
    char *end;
    errno = 0;
    interval = strtol(argv[i + 1], &end, 10);
    if (*end != '\0' || errno == ERANGE || interval < WATCH_MIN_MS ||
        interval > WATCH_MAX_MS) {
      fprintf(stderr, "interval_ms must be %d-%d\n", WATCH_MIN_MS,
              WATCH_MAX_MS);
      return EXIT_USAGE;
    }
  }

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    perror("socket");
    return EXIT_USAGE;
  }

  uint16_t seq = new_seq();
  struct sockaddr_in dst;
  struct espm_announce ann;
  bool have_ann;
  int rc = resolve_target(fd, target, &dst, &seq, &ann, &have_ann);
  if (rc != EXIT_OK) {
    close(fd);
    return rc;
  }

  /* no SA_RESTART, so Ctrl-C also stops the waiting */
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_sigint;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, NULL);

  /* about 3.5 KB, so not on the stack */
  static struct espm_telemetry t;
  bool have_uptime = false;
  uint32_t last_uptime = 0;
  int got_telemetry = 0, got_ack = 0;
  rc = EXIT_OK;

  long next = now_ms();
  for (long n = 0; !net_stop && (polls == 0 || n < polls); n++) {
    struct espm_packet req = {.type = ESPM_TELEMETRY_GET, .seq = seq++};
    uint8_t out[ESPM_MAX_PACKET];
    size_t out_len;
    if (espm_packet_encode(&req, out, sizeof out, &out_len) != ESPM_ERR_OK ||
        sendto(fd, out, out_len, 0, (const struct sockaddr *)&dst, sizeof dst) <
            0) {
      perror("sendto");
      rc = EXIT_USAGE;
      break;
    }

    long deadline = next + interval;
    struct espm_packet resp;
    int r = wait_reply(fd, &dst, req.seq, ESPM_TELEMETRY, deadline, &resp);
    if (r < 0) {
      rc = EXIT_USAGE;
      break;
    }
    if (net_stop) {
      break;
    }

    char stamp[16];
    time_t wall = time(NULL);
    struct tm tm;
    localtime_r(&wall, &tm);
    strftime(stamp, sizeof stamp, "%H:%M:%S", &tm);

    enum espm_status status;
    if (r == 0) {
      printf("%s  (no reply)\n", stamp);
    } else if (resp.type == ESPM_ACK) {
      if (espm_ack_decode(&status, resp.payload, resp.length) == ESPM_ERR_OK) {
        printf("%s  %s\n", stamp, status_names[status]);
        got_ack++;
      } else {
        printf("%s  (bad ACK)\n", stamp);
      }
    } else if (espm_telemetry_decode(&t, resp.payload, resp.length) !=
               ESPM_ERR_OK) {
      printf("%s  (bad TELEMETRY)\n", stamp);
    } else {
      if (have_uptime && t.uptime_ms < last_uptime) {
        printf("-- device rebooted (up %.1fs -> %.1fs)\n", last_uptime / 1000.0,
               t.uptime_ms / 1000.0);
      }
      have_uptime = true;
      last_uptime = t.uptime_ms;
      got_telemetry++;
      printf("%s  ", stamp);
      print_telemetry(&t);
      printf("\n");
    }
    fflush(stdout);

    /* No wait after the last one. If we're late, start counting from now. */
    if (polls == 0 || n + 1 < polls) {
      sleep_until(deadline);
    }
    next = deadline;
    if (now_ms() > next) {
      next = now_ms();
    }
  }
  close(fd);

  if (rc != EXIT_OK) {
    return rc;
  }
  if (got_telemetry > 0) {
    return EXIT_OK;
  }
  return got_ack > 0 ? EXIT_ACK_ERROR : EXIT_NO_REPLY;
}

static void print_group(const struct espm_announce *ann,
                        enum espm_kind_type kind, const char *heading,
                        int width) {
  printf("%s\n", heading);
  int shown = 0;
  for (int i = 0; i < ann->entry_count; i++) {
    const struct espm_entry *e = &ann->entries[i];
    if (e->kind != kind) {
      continue;
    }
    const char *type = e->type < ESPM_VALUE_COUNT ? type_names[e->type] : "?";
    if (kind == ESPM_KIND_COMMAND && e->type == ESPM_VALUE_NONE) {
      type = "(no argument)";
    }
    printf("  %-*s  %s\n", width, e->name.value, type);
    shown++;
  }
  if (shown == 0) {
    printf("  (none)\n");
  }
}

static void print_info(const struct espm_announce *ann, const char *ip) {
  char hex[ID_HEX_SIZE];
  id_hex(ann->id, hex);
  printf("%s  %s  fw %u.%u.%u  id %s\n", ann->name.value, ip,
         ann->fw_version.major, ann->fw_version.minor, ann->fw_version.patch,
         hex);

  int width = 0;
  for (int i = 0; i < ann->entry_count; i++) {
    if (ann->entries[i].name.len > width) {
      width = ann->entries[i].name.len;
    }
  }
  print_group(ann, ESPM_KIND_COMMAND, "commands:", width);
  print_group(ann, ESPM_KIND_CONFIG, "config:", width);
  print_group(ann, ESPM_KIND_TELEMETRY, "telemetry:", width);
}

static int cmd_info(int argc, char **argv) {
  if (argc != 2) {
    usage();
    return EXIT_USAGE;
  }

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    perror("socket");
    return EXIT_USAGE;
  }

  uint16_t seq = new_seq();
  struct sockaddr_in dst;
  struct espm_announce ann;
  bool have_ann;
  int rc = resolve_target(fd, argv[1], &dst, &seq, &ann, &have_ann);

  char ip[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &dst.sin_addr, ip, sizeof ip);

  /* a name lookup already got this, an IP didn't */
  if (rc == EXIT_OK && !have_ann) {
    rc = identify(fd, &dst, seq++, &ann);
    if (rc == EXIT_NO_REPLY) {
      fprintf(stderr, "no reply from %s\n", ip);
    }
  }
  close(fd);
  if (rc != EXIT_OK) {
    return rc;
  }

  print_info(&ann, ip);
  return EXIT_OK;
}

static int cmd_discover(int argc, char **argv) {
  const char *bcast = argc > 1 ? argv[1] : "255.255.255.255";

  struct espm_cache cache;
  bool loaded = cache_load(&cache);

  int64_t start = (int64_t)time(NULL);
  int nfound = discover_into(bcast, &cache, true);
  if (nfound < 0) {
    return 1;
  }

  espm_cache_drop_stale_names(&cache, start);
  if (loaded) {
    cache_save(&cache);
  }

  if (nfound == 0) {
    printf("no devices found\n");
    return 2;
  }
  return 0;
}

static void format_age(int64_t secs, char *buf, size_t size) {
  if (secs < 0) {
    secs = 0; /* the PC clock was changed */
  }
  if (secs >= 86400) {
    snprintf(buf, size, "%" PRId64 "d ago", secs / 86400);
  } else if (secs >= 3600) {
    snprintf(buf, size, "%" PRId64 "h ago", secs / 3600);
  } else if (secs >= 60) {
    snprintf(buf, size, "%" PRId64 "m ago", secs / 60);
  } else {
    snprintf(buf, size, "%" PRId64 "s ago", secs);
  }
}

static int cmd_ls(int argc, char **argv) {
  (void)argv;
  if (argc != 1) {
    usage();
    return EXIT_USAGE;
  }

  struct espm_cache cache;
  if (!cache_load(&cache)) {
    return EXIT_USAGE;
  }
  if (cache.count == 0) {
    printf("no cached devices (run espm discover)\n");
    return EXIT_OK;
  }

  /* newest first */
  for (int i = 1; i < cache.count; i++) {
    struct espm_cache_entry e = cache.entries[i];
    int j = i;
    while (j > 0 && cache.entries[j - 1].last_seen < e.last_seen) {
      cache.entries[j] = cache.entries[j - 1];
      j--;
    }
    cache.entries[j] = e;
  }

  int64_t now = (int64_t)time(NULL);
  for (int i = 0; i < cache.count; i++) {
    const struct espm_cache_entry *e = &cache.entries[i];
    char hex[ID_HEX_SIZE];
    char age[32];
    id_hex(e->id, hex);
    format_age(now - e->last_seen, age, sizeof age);
    printf("%-20s %-15s id %s  seen %s\n", e->name.value, e->ip, hex, age);
  }
  return EXIT_OK;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    usage();
    return 1;
  }
  if (strcmp(argv[1], "discover") == 0) {
    return cmd_discover(argc - 1, argv + 1);
  }
  if (strcmp(argv[1], "send") == 0) {
    return cmd_send(argc - 1, argv + 1);
  }
  if (strcmp(argv[1], "ls") == 0) {
    return cmd_ls(argc - 1, argv + 1);
  }
  if (strcmp(argv[1], "config") == 0) {
    return cmd_config(argc - 1, argv + 1);
  }
  if (strcmp(argv[1], "watch") == 0) {
    return cmd_watch(argc - 1, argv + 1);
  }
  if (strcmp(argv[1], "info") == 0) {
    return cmd_info(argc - 1, argv + 1);
  }
  if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
    usage();
    return 0;
  }

  fprintf(stderr, "unknown command: %s\n", argv[1]);
  usage();
  return 1;
}
