#define _GNU_SOURCE

#include <errno.h>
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

static long now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void usage(void) {
  fprintf(stderr, "usage: espm discover [broadcast-address]\n");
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
  req.seq = (uint16_t)(time(NULL) ^ getpid());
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

  fprintf(stderr, "unknown command: %s\n", argv[1]);
  usage();
  return 1;
}
