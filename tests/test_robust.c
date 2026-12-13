/* Robustness test: random and changed packets into the decoders and
 * espm_handle. Nothing may crash, and broken packets get no reply.
 *
 * Usage: test_robust [iterations] [seed]   (defaults 20000, 1)
 * The same seed gives the same inputs. */

#include "../firmware/espm/espm_core.h"
#include "../protocol/crc32.h"
#include "../protocol/packet.h"
#include "../protocol/payload.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static long checks = 0, failures = 0, iteration = 0;
static long n_replies = 0, n_handler_calls = 0, n_config_changes = 0;

/* Prints only the first few failures. */
#define CHECK(cond)                                                            \
  do {                                                                         \
    checks++;                                                                  \
    if (!(cond) && failures++ < 20) {                                          \
      fprintf(stderr, "%s:%d: iteration %ld: CHECK failed: %s\n", __FILE__,    \
              __LINE__, iteration, #cond);                                     \
    }                                                                          \
  } while (0)

/* Stops the test if its own setup is wrong. */
static void need(bool ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "test_robust: %s failed\n", what);
    exit(2);
  }
}

/* ---- random numbers (xorshift64*) ---- */

static uint64_t rng;

static uint32_t rnd(void) {
  rng ^= rng >> 12;
  rng ^= rng << 25;
  rng ^= rng >> 27;
  return (uint32_t)((rng * 2685821657736338717ull) >> 32);
}

/* A number in [0, n). */
static uint32_t rnd_below(size_t n) { return rnd() % (uint32_t)n; }

/* Often a byte at one of the protocol's limits. */
static uint8_t rnd_byte(void) {
  static const uint8_t edge[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x1F, 0x20,
                                 0x21, 0x40, 0x41, 0x7E, 0x7F, 0x80, 0xFF};
  return rnd_below(4) == 0 ? edge[rnd_below(sizeof edge)] : (uint8_t)rnd();
}

/* ---- the device ---- */

#define INT_LIMIT 100
#define FLOAT_LIMIT 2.5f

static struct espm_device dev;

static struct config_vars {
  int32_t i;
  float f;
  bool b;
  char s[17];
} cfg = {7, 0.5f, false, "start"};

static int32_t tel_i = 42;
static float tel_f = 1.25f;
static bool tel_b = true;

static bool save_result = true;
static int saves = 0;

static const enum espm_value_type TYPES[] = {ESPM_VALUE_NONE, ESPM_VALUE_INT,
                                             ESPM_VALUE_FLOAT, ESPM_VALUE_BOOL,
                                             ESPM_VALUE_STRING};
static const char *const COMMANDS[] = {"c_none", "c_int", "c_float", "c_bool",
                                       "c_string"};

/* ctx is the type this command must get. */
static enum espm_status on_command(const struct espm_value *arg, void *ctx) {
  enum espm_value_type want = *(const enum espm_value_type *)ctx;
  n_handler_calls++;
  if (want == ESPM_VALUE_NONE) {
    CHECK(arg == NULL);
  } else {
    CHECK(arg != NULL && arg->type == want && espm_value_valid(arg));
  }
  return (enum espm_status)rnd_below(ESPM_STATUS_COUNT + 2);
}

static bool on_save(const struct espm_entry *key, const struct espm_value *v,
                    void *ctx) {
  (void)ctx;
  CHECK(v->type == key->type && espm_value_valid(v));
  saves++;
  return save_result;
}

static void setup_device(void) {
  const uint8_t id[ESPM_ID_SIZE] = {0x02, 0, 0, 0xab, 0xcd, 0xef};
  int err = espm_device_init(&dev, "robust-1", id,
                             (struct espm_fw_version){1, 0, 0});
  for (int i = 0; i < 5; i++) {
    err |= espm_device_add_command(&dev, COMMANDS[i], TYPES[i], on_command,
                                   (void *)&TYPES[i]);
  }
  err |= espm_device_add_config_int(&dev, "k_int", &cfg.i, -INT_LIMIT,
                                    INT_LIMIT);
  err |= espm_device_add_config_float(&dev, "k_float", &cfg.f, -FLOAT_LIMIT,
                                      FLOAT_LIMIT);
  err |= espm_device_add_config_bool(&dev, "k_bool", &cfg.b);
  err |= espm_device_add_config_string(&dev, "k_string", cfg.s, sizeof cfg.s);
  err |= espm_device_add_telemetry_int(&dev, "t_int", &tel_i);
  err |= espm_device_add_telemetry_float(&dev, "t_float", &tel_f);
  err |= espm_device_add_telemetry_bool(&dev, "t_bool", &tel_b);
  need(err == ESPM_ERR_OK, "device setup");
  espm_device_set_config_save(&dev, on_save, NULL);
}

/* ---- checks ---- */

/* Heap copy of the exact size, so ASan catches reads past the end. */
static uint8_t *dup_exact(const uint8_t *buf, size_t len) {
  uint8_t *p = malloc(len + (len == 0));
  need(p != NULL, "malloc");
  memcpy(p, buf, len);
  return p;
}

/* If the decoder accepts the bytes, encoding must give the same bytes. */
#define CHECK_DECODER(type, decode, encode)                                    \
  do {                                                                         \
    static type v;                                                             \
    uint8_t again[ESPM_MAX_PAYLOAD];                                           \
    uint16_t n = 0;                                                            \
    if (decode(&v, buf, len) == ESPM_ERR_OK) {                                 \
      CHECK(encode(&v, again, sizeof again, &n) == ESPM_ERR_OK);               \
      CHECK(n == len && memcmp(again, buf, len) == 0);                         \
    }                                                                          \
  } while (0)

static void check_decoders(const uint8_t *payload, size_t len) {
  uint8_t *buf = dup_exact(payload, len);
  CHECK_DECODER(struct espm_announce, espm_announce_decode,
                espm_announce_encode);
  CHECK_DECODER(struct espm_named_value, espm_named_value_decode,
                espm_named_value_encode);
  CHECK_DECODER(struct espm_name, espm_name_decode, espm_name_encode);
  CHECK_DECODER(struct espm_telemetry, espm_telemetry_decode,
                espm_telemetry_encode);
  enum espm_status status;
  if (espm_ack_decode(&status, buf, len) == ESPM_ERR_OK) {
    CHECK(len == 1 && status < ESPM_STATUS_COUNT);
  }
  free(buf);
}

/* True if the device must answer this request. */
static bool must_answer(const struct espm_packet *req) {
  struct espm_named_value nv;
  struct espm_name name;
  switch (req->type) {
  case ESPM_DISCOVER:
  case ESPM_IDENTIFY:
  case ESPM_TELEMETRY_GET:
    return req->length == 0;
  case ESPM_COMMAND:
  case ESPM_CONFIG_SET:
    return espm_named_value_decode(&nv, req->payload, req->length) ==
           ESPM_ERR_OK;
  case ESPM_CONFIG_GET:
    return espm_name_decode(&name, req->payload, req->length) == ESPM_ERR_OK;
  default:
    return false;
  }
}

static void check_device(const uint8_t *bytes, size_t len) {
  static struct espm_packet req, reply;
  uint8_t *in = dup_exact(bytes, len);
  /* sometimes too small for the reply */
  size_t out_size = rnd_below(8) == 0 ? rnd_below(80) : ESPM_MAX_PACKET;
  uint8_t *out = malloc(out_size + 1);
  need(out != NULL, "malloc");

  struct config_vars before;
  memcpy(&before, &cfg, sizeof cfg); /* padding too, for the memcmp */
  int saves_before = saves;
  save_result = rnd_below(8) != 0;

  bool valid = espm_packet_decode(&req, in, len) == ESPM_ERR_OK;
  size_t n = espm_handle(&dev, 1 + rnd_below(3), in, len, out, out_size);

  CHECK(n <= out_size);
  if (!valid || !must_answer(&req)) {
    CHECK(n == 0);
  } else if (out_size == ESPM_MAX_PACKET) {
    CHECK(n > 0);
  }
  if (n > 0) {
    n_replies++;
    CHECK(espm_packet_decode(&reply, out, n) == ESPM_ERR_OK);
    CHECK(reply.seq == req.seq);
  }

  CHECK(cfg.i >= -INT_LIMIT && cfg.i <= INT_LIMIT);
  CHECK(cfg.f >= -FLOAT_LIMIT && cfg.f <= FLOAT_LIMIT);
  CHECK(memchr(cfg.s, '\0', sizeof cfg.s) != NULL);
  /* only a saved CONFIG_SET may change a variable */
  if (memcmp(&before, &cfg, sizeof cfg) != 0) {
    n_config_changes++;
    CHECK(req.type == ESPM_CONFIG_SET && saves > saves_before && save_result);
  }
  free(out);
  free(in);
}

/* ---- inputs ---- */

static struct {
  uint8_t bytes[ESPM_MAX_PACKET];
  size_t len;
} corpus[40];
static size_t corpus_count = 0;

/* Adds a valid request, and the device's reply to it. */
static void add_request(enum espm_type type, const uint8_t *payload,
                        uint16_t len) {
  static struct espm_packet p;
  need(corpus_count + 2 <= sizeof corpus / sizeof corpus[0], "corpus size");
  p.type = type;
  p.seq = (uint16_t)corpus_count;
  p.length = len;
  memcpy(p.payload, payload, len);
  uint8_t *req = corpus[corpus_count].bytes;
  size_t *req_len = &corpus[corpus_count++].len;
  need(espm_packet_encode(&p, req, ESPM_MAX_PACKET, req_len) == ESPM_ERR_OK,
       "request");
  corpus[corpus_count].len =
      espm_handle(&dev, 1, req, *req_len, corpus[corpus_count].bytes,
                  ESPM_MAX_PACKET);
  need(corpus[corpus_count++].len > 0, "reply");
}

static void add_named(enum espm_type type, const char *name,
                      enum espm_value_type value_type, const char *text) {
  struct espm_named_value nv = {.value.type = value_type};
  uint8_t buf[ESPM_MAX_PAYLOAD];
  uint16_t len = 0;
  if (value_type == ESPM_VALUE_INT) {
    nv.value.u.i = 50;
  } else if (value_type == ESPM_VALUE_FLOAT) {
    nv.value.u.f = 2.0f;
  } else if (value_type == ESPM_VALUE_BOOL) {
    nv.value.u.b = true;
  } else if (value_type == ESPM_VALUE_STRING) {
    espm_string_set(&nv.value.u.s, text);
  }
  espm_name_set(&nv.name, name);
  need(espm_named_value_encode(&nv, buf, sizeof buf, &len) == ESPM_ERR_OK,
       name);
  add_request(type, buf, len);
}

static void build_corpus(void) {
  const uint8_t key[] = {5, 'k', '_', 'i', 'n', 't'};
  char longest[ESPM_MAX_STRING + 1] = {0};
  memset(longest, 'x', ESPM_MAX_STRING);

  add_request(ESPM_DISCOVER, key, 0);
  add_request(ESPM_IDENTIFY, key, 0);
  add_request(ESPM_TELEMETRY_GET, key, 0);
  add_request(ESPM_CONFIG_GET, key, sizeof key);
  for (int i = 0; i < 5; i++) {
    add_named(ESPM_COMMAND, COMMANDS[i], TYPES[i], longest);
  }
  add_named(ESPM_CONFIG_SET, "k_int", ESPM_VALUE_INT, NULL);
  add_named(ESPM_CONFIG_SET, "k_float", ESPM_VALUE_FLOAT, NULL);
  add_named(ESPM_CONFIG_SET, "k_bool", ESPM_VALUE_BOOL, NULL);
  add_named(ESPM_CONFIG_SET, "k_string", ESPM_VALUE_STRING, "hello world");
}

/* Changes the bytes in one random way, the length stays <= cap. */
static size_t mutate(uint8_t *buf, size_t len, size_t cap) {
  size_t at = rnd_below(len + 1);
  switch (rnd_below(5)) {
  case 0: /* flip a bit */
    if (at < len) {
      buf[at] ^= (uint8_t)(1u << rnd_below(8));
    }
    return len;
  case 1: /* overwrite a byte */
    if (at < len) {
      buf[at] = rnd_byte();
    }
    return len;
  case 2: /* insert a byte */
    if (len < cap) {
      memmove(buf + at + 1, buf + at, len - at);
      buf[at] = rnd_byte();
      return len + 1;
    }
    return len;
  case 3: /* delete a byte */
    if (at < len) {
      memmove(buf + at, buf + at + 1, len - at - 1);
      return len - 1;
    }
    return len;
  default: /* cut the end off */
    return at;
  }
}

/* Makes the header, length and CRC valid again, so the payload is read. */
static void fix_packet(uint8_t *buf, size_t len) {
  size_t payload = len - ESPM_HEADER_SIZE - ESPM_CHECKSUM_SIZE;
  memcpy(buf, "ESPM\x01", 5);
  buf[8] = (uint8_t)(payload >> 8);
  buf[9] = (uint8_t)payload;
  uint32_t crc = crc32(buf, len - ESPM_CHECKSUM_SIZE);
  for (int i = 0; i < 4; i++) {
    buf[len - 1 - i] = (uint8_t)(crc >> (8 * i));
  }
}

int main(int argc, char **argv) {
  long iterations = argc > 1 ? strtol(argv[1], NULL, 10) : 20000;
  unsigned long long seed = argc > 2 ? strtoull(argv[2], NULL, 10) : 1;
  static uint8_t buf[ESPM_MAX_PACKET + 1]; /* one byte too many */
  static struct espm_packet p;

  rng = seed * 0x9E3779B97F4A7C15ull + 1; /* never 0 */
  setup_device();
  build_corpus();

  for (iteration = 0; iteration < iterations; iteration++) {
    size_t len;
    if (rnd_below(4) == 0) { /* random bytes */
      len = rnd_below(sizeof buf + 1);
      for (size_t i = 0; i < len; i++) {
        buf[i] = rnd_byte();
      }
    } else { /* a valid packet with 1 to 3 changes */
      size_t c = rnd_below(corpus_count);
      len = corpus[c].len;
      memcpy(buf, corpus[c].bytes, len);
      for (uint32_t k = 1 + rnd_below(3); k > 0; k--) {
        len = mutate(buf, len, sizeof buf);
      }
    }
    if (len >= ESPM_HEADER_SIZE + ESPM_CHECKSUM_SIZE && rnd_below(4) != 0) {
      fix_packet(buf, len);
    }

    check_device(buf, len);
    if (espm_packet_decode(&p, buf, len) == ESPM_ERR_OK) {
      check_decoders(p.payload, p.length);
    }
  }

  printf("test_robust: %ld iterations (seed %llu), %ld checks, %ld failed\n",
         iterations, seed, checks, failures);
  printf("  device: %ld replies, %ld handler calls, %ld config changes\n",
         n_replies, n_handler_calls, n_config_changes);
  return failures == 0 ? 0 : 1;
}
