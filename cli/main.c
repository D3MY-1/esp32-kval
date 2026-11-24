#define _GNU_SOURCE

#include <errno.h>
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
#include <sys/socket.h>
#include <unistd.h>

#include "packet.h"
#include "payload.h"

#define ROUNDS 3     /* how many times we send DISCOVER */
#define ROUND_MS 500 /* how long we wait after each one */
#define MAX_FOUND 64

#define TRY_MS 300 /* how long we wait for a reply */
#define TRIES 4    /* 1 send + 3 resends */

/* Exit codes */
#define EXIT_OK 0
#define EXIT_USAGE 1
#define EXIT_NO_REPLY 2
#define EXIT_ACK_ERROR 3

static long now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void usage(void) {
  fprintf(stderr,
          "usage: espm discover [broadcast-address]\n"
          "       espm send [-t none|int|float|bool|string] <ip> <command> "
          "[value]\n"
          "\n"
          "send: the value is parsed by the type the device announces for the\n"
          "command; -t skips that lookup and sends the value with this type.\n"
          "exit codes: 0 OK, 1 usage, 2 no reply, 3 ACK with an error status\n");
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
    [ESPM_VALUE_NONE] = "none",     [ESPM_VALUE_INT] = "int",
    [ESPM_VALUE_FLOAT] = "float",   [ESPM_VALUE_STRING] = "string",
    [ESPM_VALUE_BOOL] = "bool",
};

static uint16_t new_seq(void) { return (uint16_t)(time(NULL) ^ getpid()); }

static int open_target(const char *ip, struct sockaddr_in *dst) {
  memset(dst, 0, sizeof *dst);
  dst->sin_family = AF_INET;
  dst->sin_port = htons(ESPM_PORT);
  if (inet_pton(AF_INET, ip, &dst->sin_addr) != 1) {
    fprintf(stderr, "bad address: %s\n", ip);
    return -1;
  }

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    perror("socket");
  }
  return fd;
}

/* Sends a request and waits for the reply. Tries up to 4 times with the same
 * seq. */
static int request(int fd, const struct sockaddr_in *dst,
                   const struct espm_packet *req, enum espm_type want,
                   struct espm_packet *resp) {
  uint8_t out[ESPM_MAX_PACKET];
  size_t out_len;
  if (espm_packet_encode(req, out, sizeof out, &out_len) != ESPM_ERR_OK) {
    fprintf(stderr, "request encode failed\n");
    return EXIT_USAGE;
  }

  for (int try = 0; try < TRIES; try++) {
    if (sendto(fd, out, out_len, 0, (const struct sockaddr *)dst,
               sizeof *dst) < 0) {
      perror("sendto");
      return EXIT_USAGE;
    }

    long deadline = now_ms() + TRY_MS;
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
        return EXIT_USAGE;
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

      if (from.sin_addr.s_addr != dst->sin_addr.s_addr ||
          from.sin_port != dst->sin_port ||
          espm_packet_decode(resp, buf, (size_t)n) != ESPM_ERR_OK ||
          resp->seq != req->seq ||
          (resp->type != want && resp->type != ESPM_ACK)) {
        continue;
      }
      return EXIT_OK;
    }
  }
  return EXIT_NO_REPLY;
}

static bool parse_value(enum espm_value_type type, const char *text,
                        struct espm_value *v) {
  memset(v, 0, sizeof *v);
  v->type = type;

  if (type == ESPM_VALUE_NONE) {
    if (text != NULL) {
      fprintf(stderr, "this command takes no value\n");
      return false;
    }
    return true;
  }
  if (text == NULL) {
    fprintf(stderr, "this command needs a value of type %s\n", type_names[type]);
    return false;
  }

  char *end;
  errno = 0;
  switch (type) {
  case ESPM_VALUE_INT: {
    long n = strtol(text, &end, 10);
    if (*text == '\0' || *end != '\0' || errno == ERANGE ||
        n < INT32_MIN || n > INT32_MAX) {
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
      fprintf(stderr,
              "string must be at most %d printable ASCII characters\n",
              ESPM_MAX_STRING);
      return false;
    }
    return true;
  default:
    return false;
  }
}

static int lookup_arg_type(int fd, const struct sockaddr_in *dst,
                           uint16_t seq, const char *command,
                           const char *value, enum espm_value_type *type) {
  struct espm_packet req = {.type = ESPM_IDENTIFY, .seq = seq, .length = 0};
  struct espm_packet resp;
  int rc = request(fd, dst, &req, ESPM_ANNOUNCE, &resp);
  if (rc != EXIT_OK) {
    return rc;
  }

  static struct espm_announce ann;
  if (resp.type != ESPM_ANNOUNCE ||
      espm_announce_decode(&ann, resp.payload, resp.length) != ESPM_ERR_OK) {
    fprintf(stderr, "bad IDENTIFY reply\n");
    return EXIT_NO_REPLY;
  }

  for (int i = 0; i < ann.entry_count; i++) {
    const struct espm_entry *e = &ann.entries[i];
    if (e->kind == ESPM_KIND_COMMAND && strcmp(e->name.value, command) == 0) {
      *type = e->type;
      return EXIT_OK;
    }
  }

  fprintf(stderr, "%s does not announce a command \"%s\"; sending anyway\n",
          ann.name.value, command);
  *type = value == NULL ? ESPM_VALUE_NONE : ESPM_VALUE_STRING;
  return EXIT_OK;
}

static int cmd_send(int argc, char **argv) {
  int i = 1;
  bool forced = false;
  enum espm_value_type type = ESPM_VALUE_NONE;

  if (i < argc && strcmp(argv[i], "-t") == 0) {
    if (i + 1 >= argc) {
      usage();
      return EXIT_USAGE;
    }
    int t = 0;
    while (t < ESPM_VALUE_COUNT && strcmp(type_names[t], argv[i + 1]) != 0) {
      t++;
    }
    if (t == ESPM_VALUE_COUNT) {
      fprintf(stderr, "unknown type: %s\n", argv[i + 1]);
      return EXIT_USAGE;
    }
    type = (enum espm_value_type)t;
    forced = true;
    i += 2;
  }

  if (argc - i < 2 || argc - i > 3) {
    usage();
    return EXIT_USAGE;
  }
  const char *ip = argv[i];
  const char *command = argv[i + 1];
  const char *value = argc - i == 3 ? argv[i + 2] : NULL;

  struct espm_named_value nv;
  if (espm_name_set(&nv.name, command) != ESPM_ERR_OK) {
    fprintf(stderr, "bad command name: %s\n", command);
    return EXIT_USAGE;
  }

  struct sockaddr_in dst;
  int fd = open_target(ip, &dst);
  if (fd < 0) {
    return EXIT_USAGE;
  }

  uint16_t seq = new_seq();
  int rc = EXIT_OK;

  if (!forced) {
    rc = lookup_arg_type(fd, &dst, seq++, command, value, &type);
  }
  if (rc == EXIT_OK && !parse_value(type, value, &nv.value)) {
    rc = EXIT_USAGE;
  }

  struct espm_packet req = {.type = ESPM_COMMAND, .seq = seq};
  if (rc == EXIT_OK &&
      espm_named_value_encode(&nv, req.payload, sizeof req.payload,
                              &req.length) != ESPM_ERR_OK) {
    fprintf(stderr, "command encode failed\n");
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

  enum espm_status status;
  if (espm_ack_decode(&status, resp.payload, resp.length) != ESPM_ERR_OK) {
    fprintf(stderr, "bad ACK from %s\n", ip);
    return EXIT_NO_REPLY;
  }
  printf("%s\n", status_names[status]);
  return status == ESPM_STATUS_OK ? EXIT_OK : EXIT_ACK_ERROR;
}

static int cmd_discover(int argc, char **argv) {
  const char *bcast = argc > 1 ? argv[1] : "255.255.255.255";

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    perror("socket");
    return 1;
  }

  int yes = 1;
  if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof yes) < 0) {
    perror("setsockopt SO_BROADCAST");
    close(fd);
    return 1;
  }

  struct sockaddr_in dst;
  memset(&dst, 0, sizeof(dst));
  dst.sin_family = AF_INET;
  dst.sin_port = htons(ESPM_PORT);
  if (inet_pton(AF_INET, bcast, &dst.sin_addr) != 1) {
    fprintf(stderr, "bad address: %s\n", bcast);
    close(fd);
    return 1;
  }

  struct espm_packet req = {0};
  req.type = ESPM_DISCOVER;
  req.seq = new_seq();
  req.length = 0;

  uint8_t out[ESPM_MAX_PACKET];
  size_t out_len;
  if (espm_packet_encode(&req, out, sizeof out, &out_len) != ESPM_ERR_OK) {
    fprintf(stderr, "discover encode failed\n");
    close(fd);
    return 1;
  }

  uint8_t found[MAX_FOUND][ESPM_ID_SIZE];
  int nfound = 0;

  for (int round = 0; round < ROUNDS; round++) {
    if (sendto(fd, out, out_len, 0, (struct sockaddr *)&dst, sizeof dst) < 0) {
      perror("sendto");
      close(fd);
      return 1;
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
        return 1;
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
      printf("%-15s %-20s fw %u.%u.%u  id %02x%02x%02x%02x%02x%02x  (%u "
             "entries)\n",
             ip, ann.name.value, ann.fw_version.major, ann.fw_version.minor,
             ann.fw_version.patch, ann.id[0], ann.id[1], ann.id[2], ann.id[3],
             ann.id[4], ann.id[5], ann.entry_count);
    }
  }

  close(fd);

  if (nfound == 0) {
    printf("no devices found\n");
    return 2;
  }
  return 0;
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
  if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
    usage();
    return 0;
  }

  fprintf(stderr, "unknown command: %s\n", argv[1]);
  usage();
  return 1;
}
