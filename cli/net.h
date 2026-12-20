#pragma once

#include "cache.h"
#include "packet.h"
#include "payload.h"

#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ID_HEX_SIZE (2 * ESPM_ID_SIZE + 1) /* 12 hex digits + '\0' */

/* Exit codes */
#define EXIT_OK 0
#define EXIT_USAGE 1
#define EXIT_NO_REPLY 2
#define EXIT_ACK_ERROR 3

extern volatile sig_atomic_t net_stop;

long now_ms(void);
int wait_reply(int fd, const struct sockaddr_in *dst, uint16_t seq,
               enum espm_type want, long deadline,
               struct espm_packet *resp);
int request(int fd, const struct sockaddr_in *dst,
            const struct espm_packet *req, enum espm_type want,
            struct espm_packet *resp);
int identify(int fd, const struct sockaddr_in *dst, uint16_t seq,
             struct espm_announce *ann);
void id_hex(const uint8_t id[ESPM_ID_SIZE], char out[ID_HEX_SIZE]);
bool cache_load(struct espm_cache *c);
void cache_save(const struct espm_cache *c);
int discover_into(const char *bcast, struct espm_cache *c, bool print);
int resolve_target(int fd, const char *target, struct sockaddr_in *dst,
                   uint16_t *seq, struct espm_announce *ann, bool *have_ann);
uint16_t new_seq(void);
bool fill_addr(const char *ip, struct sockaddr_in *dst);
