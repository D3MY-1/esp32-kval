#include "../firmware/espm/espm_core.h"
#include "../protocol/packet.h"
#include "../protocol/payload.h"

#include <float.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static const uint8_t ID[ESPM_ID_SIZE] = {0x24, 0x6f, 0x28, 0xaa, 0xbb, 0xcc};
static const struct espm_fw_version FW = {1, 2, 3};

/* Used where the sender doesn't matter. */
static const uint32_t SENDER = 0xC0A80102u;

static struct espm_device dev;
static struct espm_packet pkt;
static struct espm_announce ann;
static uint8_t in[ESPM_MAX_PACKET + 16];
static uint8_t out[ESPM_MAX_PACKET + 16];

/* ---- helpers ---- */

static size_t make_request(enum espm_type type, uint16_t seq,
                           const uint8_t *payload, uint16_t len) {
  struct espm_packet req = {0};
  req.type = type;
  req.seq = seq;
  req.length = len;
  if (len > 0) {
    memcpy(req.payload, payload, len);
  }
  size_t n = 0;
  if (espm_packet_encode(&req, in, sizeof in, &n) != ESPM_ERR_OK) {
    return 0;
  }
  return n;
}

static void setup_robot(void) {
  espm_device_init(&dev, "robot-1", ID, FW);
  espm_device_add(&dev, "stop", ESPM_KIND_COMMAND, ESPM_VALUE_NONE);
  espm_device_add(&dev, "speed", ESPM_KIND_CONFIG, ESPM_VALUE_INT);
  espm_device_add(&dev, "temp", ESPM_KIND_TELEMETRY, ESPM_VALUE_FLOAT);
}

/* Decodes an ANNOUNCE reply. */
static bool reply_is_announce(size_t len, uint16_t seq) {
  return espm_packet_decode(&pkt, out, len) == ESPM_ERR_OK &&
         pkt.type == ESPM_ANNOUNCE && pkt.seq == seq &&
         espm_announce_decode(&ann, pkt.payload, pkt.length) == ESPM_ERR_OK;
}

static bool announce_matches_device(void) {
  if (ann.name.len != dev.name.len ||
      strcmp(ann.name.value, dev.name.value) != 0 ||
      memcmp(ann.id, dev.id, ESPM_ID_SIZE) != 0 ||
      ann.fw_version.major != dev.fw_version.major ||
      ann.fw_version.minor != dev.fw_version.minor ||
      ann.fw_version.patch != dev.fw_version.patch ||
      ann.entry_count != dev.item_count) {
    return false;
  }
  for (int i = 0; i < dev.item_count; i++) {
    if (strcmp(ann.entries[i].name.value, dev.items[i].entry.name.value) != 0 ||
        ann.entries[i].kind != dev.items[i].entry.kind ||
        ann.entries[i].type != dev.items[i].entry.type) {
      return false;
    }
  }
  return true;
}

/* ---- espm_device_init ---- */

static void test_init(void) {
  CHECK_ERR(espm_device_init(&dev, "robot-1", ID, FW), ESPM_ERR_OK);
  CHECK(dev.name.len == 7);
  CHECK(strcmp(dev.name.value, "robot-1") == 0);
  CHECK(memcmp(dev.id, ID, ESPM_ID_SIZE) == 0);
  CHECK(dev.fw_version.major == 1 && dev.fw_version.minor == 2 &&
        dev.fw_version.patch == 3);
  CHECK(dev.item_count == 0);

  /* init clears entries left from before */
  espm_device_add(&dev, "stop", ESPM_KIND_COMMAND, ESPM_VALUE_NONE);
  CHECK_ERR(espm_device_init(&dev, "robot-2", ID, FW), ESPM_ERR_OK);
  CHECK(dev.item_count == 0);

  /* 32 characters accepted, 33 rejected */
  CHECK_ERR(espm_device_init(&dev, "abcdefghijklmnopqrstuvwxyz012345", ID, FW),
            ESPM_ERR_OK);
  CHECK(dev.name.len == 32);
  CHECK_ERR(espm_device_init(&dev, "abcdefghijklmnopqrstuvwxyz0123456", ID, FW),
            ESPM_ERR_NAME);
}

/* ---- espm_handle: DISCOVER / IDENTIFY ---- */

static void test_discover(void) {
  setup_robot();

  size_t n = make_request(ESPM_DISCOVER, 0x1234, NULL, 0);
  CHECK(n == ESPM_HEADER_SIZE + ESPM_CHECKSUM_SIZE);

  size_t len = espm_handle(&dev, SENDER, in, n, out, sizeof out);
  CHECK(len > 0);
  CHECK(reply_is_announce(len, 0x1234));
  CHECK(announce_matches_device());
}

static void test_identify(void) {
  setup_robot();

  size_t n = make_request(ESPM_IDENTIFY, 0xBEEF, NULL, 0);
  size_t len = espm_handle(&dev, SENDER, in, n, out, sizeof out);
  CHECK(len > 0);
  CHECK(reply_is_announce(len, 0xBEEF));
  CHECK(announce_matches_device());
}

static void test_biggest_device(void) {
  espm_device_init(&dev, "abcdefghijklmnopqrstuvwxyz012345", ID, FW);
  char name[ESPM_MAX_NAME + 1];
  for (int i = 0; i < ESPM_MAX_ENTRIES; i++) {
    snprintf(name, sizeof name, "entry-%02d-abcdefghijklmnopqrstuvw", i);
    CHECK(strlen(name) == ESPM_MAX_NAME);
    CHECK_ERR(espm_device_add(&dev, name, ESPM_KIND_CONFIG, ESPM_VALUE_STRING),
              ESPM_ERR_OK);
  }

  size_t n = make_request(ESPM_DISCOVER, 99, NULL, 0);
  size_t len = espm_handle(&dev, SENDER, in, n, out, sizeof out);
  CHECK(len <= ESPM_MAX_PACKET);
  CHECK(reply_is_announce(len, 99));
  CHECK(announce_matches_device());
}

/* ---- espm_handle: no reply ---- */

static void test_bad_packets(void) {
  setup_robot();
  size_t n = make_request(ESPM_DISCOVER, 1, NULL, 0);

  /* every truncation */
  for (size_t len = 0; len < n; len++) {
    CHECK(espm_handle(&dev, SENDER, in, len, out, sizeof out) == 0);
  }

  /* any flipped bit */
  for (size_t byte = 0; byte < n; byte++) {
    for (int bit = 0; bit < 8; bit++) {
      in[byte] ^= (uint8_t)(1u << bit);
      CHECK(espm_handle(&dev, SENDER, in, n, out, sizeof out) == 0);
      in[byte] ^= (uint8_t)(1u << bit);
    }
  }

  /* trailing garbage after a valid packet */
  in[n] = 0;
  CHECK(espm_handle(&dev, SENDER, in, n + 1, out, sizeof out) == 0);

  /* oversized datagram */
  CHECK(espm_handle(&dev, SENDER, in, ESPM_MAX_PACKET + 1, out, sizeof out) ==
        0);

  /* still answers once the packet is intact again */
  CHECK(espm_handle(&dev, SENDER, in, n, out, sizeof out) > 0);
}

/* ---- commands: recording handler ---- */

/* One counter per command, to see which one ran. */
struct counter {
  int calls;
};

static struct counter c_stop, c_move, c_gain, c_led, c_say, c_speed;

/* What the last handler call got. */
static struct {
  int calls;
  void *ctx;
  bool arg_null;
  struct espm_value arg;
} last;

/* What the handler returns next. */
static enum espm_status handler_ret;

static enum espm_status rec_handler(const struct espm_value *arg, void *ctx) {
  last.calls++;
  last.ctx = ctx;
  last.arg_null = arg == NULL;
  if (arg != NULL) {
    last.arg = *arg;
  }
  if (ctx != NULL) {
    ((struct counter *)ctx)->calls++;
  }
  return handler_ret;
}

static void reset_calls(void) {
  memset(&last, 0, sizeof last);
  c_stop.calls = c_move.calls = c_gain.calls = 0;
  c_led.calls = c_say.calls = c_speed.calls = 0;
  handler_ret = ESPM_STATUS_OK;
}

static const uint32_t SENDER_A = 0x0A000001u;
static const uint32_t SENDER_B = 0x0A000002u;

/* One command per type, one without a handler, a config key and a telemetry
 * value. */
static void setup_commands(void) {
  reset_calls();
  CHECK_ERR(espm_device_init(&dev, "robot-1", ID, FW), ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_command(&dev, "stop", ESPM_VALUE_NONE, rec_handler,
                                    &c_stop),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_command(&dev, "move", ESPM_VALUE_INT, rec_handler,
                                    &c_move),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_command(&dev, "gain", ESPM_VALUE_FLOAT,
                                    rec_handler, &c_gain),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_command(&dev, "led", ESPM_VALUE_BOOL, rec_handler,
                                    &c_led),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_command(&dev, "say", ESPM_VALUE_STRING,
                                    rec_handler, &c_say),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add(&dev, "raw", ESPM_KIND_COMMAND, ESPM_VALUE_NONE),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add(&dev, "speed", ESPM_KIND_CONFIG, ESPM_VALUE_INT),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add(&dev, "temp", ESPM_KIND_TELEMETRY,
                            ESPM_VALUE_FLOAT),
            ESPM_ERR_OK);
}

static struct espm_value v_none(void) {
  struct espm_value v;
  memset(&v, 0, sizeof v);
  v.type = ESPM_VALUE_NONE;
  return v;
}

static struct espm_value v_int(int32_t i) {
  struct espm_value v = v_none();
  v.type = ESPM_VALUE_INT;
  v.u.i = i;
  return v;
}

static struct espm_value v_float(float f) {
  struct espm_value v = v_none();
  v.type = ESPM_VALUE_FLOAT;
  v.u.f = f;
  return v;
}

static struct espm_value v_bool(bool b) {
  struct espm_value v = v_none();
  v.type = ESPM_VALUE_BOOL;
  v.u.b = b;
  return v;
}

static struct espm_value v_str(const char *s) {
  struct espm_value v = v_none();
  v.type = ESPM_VALUE_STRING;
  espm_string_set(&v.u.s, s);
  return v;
}

static struct espm_value v_of(enum espm_value_type type) {
  switch (type) {
  case ESPM_VALUE_INT:
    return v_int(7);
  case ESPM_VALUE_FLOAT:
    return v_float(0.5f);
  case ESPM_VALUE_STRING:
    return v_str("x");
  case ESPM_VALUE_BOOL:
    return v_bool(true);
  default:
    return v_none();
  }
}

/* Sends a COMMAND with a raw payload. */
static size_t send_raw(uint32_t sender, uint16_t seq, const uint8_t *payload,
                       uint16_t len) {
  size_t n = make_request(ESPM_COMMAND, seq, payload, len);
  CHECK(n > 0);
  memset(out, 0xA5, sizeof out);
  return espm_handle(&dev, sender, in, n, out, sizeof out);
}

static size_t send_cmd(uint32_t sender, uint16_t seq, const char *name,
                       struct espm_value value) {
  struct espm_named_value nv;
  memset(&nv, 0, sizeof nv);
  CHECK_ERR(espm_name_set(&nv.name, name), ESPM_ERR_OK);
  nv.value = value;
  uint8_t payload[ESPM_MAX_PAYLOAD];
  uint16_t len = 0;
  CHECK_ERR(espm_named_value_encode(&nv, payload, sizeof payload, &len),
            ESPM_ERR_OK);
  return send_raw(sender, seq, payload, len);
}

#define ACK_PACKET_SIZE (ESPM_HEADER_SIZE + 1 + ESPM_CHECKSUM_SIZE)

/* The ACK status, or -1 if it isn't one. */
static int ack_status(size_t len, uint16_t seq) {
  enum espm_status status;
  if (len != ACK_PACKET_SIZE ||
      espm_packet_decode(&pkt, out, len) != ESPM_ERR_OK ||
      pkt.type != ESPM_ACK || pkt.seq != seq || pkt.length != 1 ||
      espm_ack_decode(&status, pkt.payload, pkt.length) != ESPM_ERR_OK) {
    return -1;
  }
  return (int)status;
}

/* Returns the ACK status, or -1. */
static int command(uint32_t sender, uint16_t seq, const char *name,
                   struct espm_value value) {
  return ack_status(send_cmd(sender, seq, name, value), seq);
}

/* ---- espm_device_add_command ---- */

static void test_add_command_errors(void) {
  setup_commands();
  struct espm_device before;
  memcpy(&before, &dev, sizeof dev); /* copies padding too, for the memcmp */

#define ADD_CMD_FAILS(name, type, fn, ctx, err)                                \
  do {                                                                         \
    CHECK_ERR(espm_device_add_command(&dev, name, type, fn, ctx), err);        \
    CHECK(memcmp(&dev, &before, sizeof dev) == 0);                             \
  } while (0)

  /* no handler */
  ADD_CMD_FAILS("new", ESPM_VALUE_NONE, NULL, &c_stop, ESPM_ERR_KIND);
  ADD_CMD_FAILS("new", ESPM_VALUE_INT, NULL, NULL, ESPM_ERR_KIND);

  /* names */
  ADD_CMD_FAILS("", ESPM_VALUE_NONE, rec_handler, NULL, ESPM_ERR_NAME);
  ADD_CMD_FAILS("go home", ESPM_VALUE_NONE, rec_handler, NULL, ESPM_ERR_NAME);
  ADD_CMD_FAILS("r\x7f", ESPM_VALUE_NONE, rec_handler, NULL, ESPM_ERR_NAME);
  ADD_CMD_FAILS("abcdefghijklmnopqrstuvwxyz0123456", ESPM_VALUE_NONE,
                rec_handler, NULL, ESPM_ERR_NAME);

  /* argument type */
  ADD_CMD_FAILS("new", ESPM_VALUE_COUNT, rec_handler, NULL, ESPM_ERR_KIND);
  ADD_CMD_FAILS("new", (enum espm_value_type)200, rec_handler, NULL,
                ESPM_ERR_KIND);

  /* duplicates, even with another type, and with a handler-less command */
  ADD_CMD_FAILS("stop", ESPM_VALUE_NONE, rec_handler, NULL, ESPM_ERR_ENTRY);
  ADD_CMD_FAILS("stop", ESPM_VALUE_INT, rec_handler, NULL, ESPM_ERR_ENTRY);
  ADD_CMD_FAILS("raw", ESPM_VALUE_NONE, rec_handler, NULL, ESPM_ERR_ENTRY);

  /* espm_device_add also finds duplicates */
  CHECK_ERR(espm_device_add(&dev, "move", ESPM_KIND_COMMAND, ESPM_VALUE_INT),
            ESPM_ERR_ENTRY);
  CHECK(memcmp(&dev, &before, sizeof dev) == 0);

  /* table full */
  espm_device_init(&dev, "robot-1", ID, FW);
  char name[8];
  for (int i = 0; i < ESPM_MAX_ENTRIES; i++) {
    snprintf(name, sizeof name, "c%d", i);
    CHECK_ERR(espm_device_add_command(&dev, name, ESPM_VALUE_NONE, rec_handler,
                                      NULL),
              ESPM_ERR_OK);
  }
  CHECK(dev.item_count == ESPM_MAX_ENTRIES);
  memcpy(&before, &dev, sizeof dev);
  ADD_CMD_FAILS("extra", ESPM_VALUE_NONE, rec_handler, NULL, ESPM_ERR_ENTRY);

#undef ADD_CMD_FAILS
}

/* ---- espm_handle: COMMAND dispatch ---- */

static void test_command_dispatch(void) {
  setup_commands();
  uint16_t seq = 100;

  /* no argument: arg is NULL */
  CHECK_ERR(command(SENDER_A, seq++, "stop", v_none()), ESPM_STATUS_OK);
  CHECK(last.calls == 1);
  CHECK(last.ctx == &c_stop);
  CHECK(last.arg_null);
  CHECK(c_stop.calls == 1);

  /* int, including the extremes */
  const int32_t ints[] = {0, 1, -1, -123456, INT32_MAX, INT32_MIN};
  for (size_t i = 0; i < sizeof ints / sizeof ints[0]; i++) {
    CHECK_ERR(command(SENDER_A, seq++, "move", v_int(ints[i])),
              ESPM_STATUS_OK);
    CHECK(last.ctx == &c_move);
    CHECK(!last.arg_null);
    CHECK(last.arg.type == ESPM_VALUE_INT);
    CHECK(last.arg.u.i == ints[i]);
  }
  CHECK(c_move.calls == (int)(sizeof ints / sizeof ints[0]));

  /* float */
  const float floats[] = {0.0f, -0.0f, 1.5f, -273.15f, 3.4e38f, 1e-45f};
  for (size_t i = 0; i < sizeof floats / sizeof floats[0]; i++) {
    CHECK_ERR(command(SENDER_A, seq++, "gain", v_float(floats[i])),
              ESPM_STATUS_OK);
    CHECK(last.ctx == &c_gain);
    CHECK(!last.arg_null);
    CHECK(last.arg.type == ESPM_VALUE_FLOAT);
    CHECK(memcmp(&last.arg.u.f, &floats[i], sizeof(float)) == 0);
  }

  /* bool */
  CHECK_ERR(command(SENDER_A, seq++, "led", v_bool(true)), ESPM_STATUS_OK);
  CHECK(last.ctx == &c_led);
  CHECK(last.arg.type == ESPM_VALUE_BOOL && last.arg.u.b == true);
  CHECK_ERR(command(SENDER_A, seq++, "led", v_bool(false)), ESPM_STATUS_OK);
  CHECK(last.arg.type == ESPM_VALUE_BOOL && last.arg.u.b == false);
  CHECK(c_led.calls == 2);

  /* string: empty, ordinary, and the longest */
  const char *strs[] = {
      "", "hello world",
      "0123456789012345678901234567890123456789012345678901234567890123"};
  for (size_t i = 0; i < sizeof strs / sizeof strs[0]; i++) {
    CHECK_ERR(command(SENDER_A, seq++, "say", v_str(strs[i])), ESPM_STATUS_OK);
    CHECK(last.ctx == &c_say);
    CHECK(!last.arg_null);
    CHECK(last.arg.type == ESPM_VALUE_STRING);
    CHECK((size_t)last.arg.u.s.len == strlen(strs[i]));
    CHECK(memcmp(last.arg.u.s.value, strs[i], strlen(strs[i]) + 1) == 0);
  }
  CHECK(strlen(strs[2]) == ESPM_MAX_STRING);

  /* every handler ran only for its own command */
  CHECK(c_stop.calls == 1);
  CHECK(c_gain.calls == (int)(sizeof floats / sizeof floats[0]));
  CHECK(c_say.calls == (int)(sizeof strs / sizeof strs[0]));
}

/* ---- espm_handle: COMMAND statuses ---- */

static void test_command_handler_status(void) {
  setup_commands();
  uint16_t seq = 1;

  /* every known status passes through unchanged */
  for (int s = 0; s < ESPM_STATUS_COUNT; s++) {
    handler_ret = (enum espm_status)s;
    CHECK_ERR(command(SENDER_A, seq++, "move", v_int(1)), s);
  }
  CHECK(c_move.calls == ESPM_STATUS_COUNT);

  /* an unknown status becomes HANDLER_FAILED */
  const unsigned bad[] = {ESPM_STATUS_COUNT, ESPM_STATUS_COUNT + 1, 200, 255,
                          256, 0xFFFFFFFFu};
  for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    handler_ret = (enum espm_status)bad[i];
    int calls = last.calls;
    CHECK_ERR(command(SENDER_A, seq++, "stop", v_none()),
              ESPM_STATUS_HANDLER_FAILED);
    CHECK(last.calls == calls + 1);
  }
}

static void test_command_unknown(void) {
  setup_commands();
  uint16_t seq = 1;

  CHECK_ERR(command(SENDER_A, seq++, "nope", v_none()),
            ESPM_STATUS_UNKNOWN_COMMAND);
  /* names that exist only as config key or telemetry reading */
  CHECK_ERR(command(SENDER_A, seq++, "speed", v_int(1)),
            ESPM_STATUS_UNKNOWN_COMMAND);
  CHECK_ERR(command(SENDER_A, seq++, "temp", v_float(1.0f)),
            ESPM_STATUS_UNKNOWN_COMMAND);
  /* case and prefix matter */
  CHECK_ERR(command(SENDER_A, seq++, "STOP", v_none()),
            ESPM_STATUS_UNKNOWN_COMMAND);
  CHECK_ERR(command(SENDER_A, seq++, "sto", v_none()),
            ESPM_STATUS_UNKNOWN_COMMAND);
  CHECK_ERR(command(SENDER_A, seq++, "stopp", v_none()),
            ESPM_STATUS_UNKNOWN_COMMAND);
  CHECK(last.calls == 0);

  /* no commands at all */
  espm_device_init(&dev, "bare", ID, FW);
  CHECK_ERR(command(SENDER_A, seq++, "stop", v_none()),
            ESPM_STATUS_UNKNOWN_COMMAND);
  CHECK(last.calls == 0);
}

static void test_command_bad_type(void) {
  setup_commands();
  uint16_t seq = 1;
  const char *names[ESPM_VALUE_COUNT] = {"stop", "move", "gain", "say", "led"};

  /* every command with every type except its own */
  for (int want = 0; want < ESPM_VALUE_COUNT; want++) {
    for (int got = 0; got < ESPM_VALUE_COUNT; got++) {
      if (got == want) {
        continue;
      }
      CHECK_ERR(command(SENDER_A, seq++, names[want],
                        v_of((enum espm_value_type)got)),
                ESPM_STATUS_BAD_TYPE);
    }
  }
  CHECK(last.calls == 0);

  /* a command without handler still checks the type first */
  CHECK_ERR(command(SENDER_A, seq++, "raw", v_int(1)), ESPM_STATUS_BAD_TYPE);
}

/* ---- espm_handle: COMMAND repeat protection ---- */

static void test_command_repeat(void) {
  setup_commands();

  /* a resend gets the stored ACK, the handler isn't asked */
  CHECK_ERR(command(SENDER_A, 10, "stop", v_none()), ESPM_STATUS_OK);
  CHECK(c_stop.calls == 1);
  CHECK(dev.last_ack.valid);
  CHECK(dev.last_ack.sender == SENDER_A);
  CHECK(dev.last_ack.seq == 10);
  CHECK(dev.last_ack.type == ESPM_COMMAND);
  CHECK(dev.last_ack.status == ESPM_STATUS_OK);
  handler_ret = ESPM_STATUS_BAD_VALUE;
  CHECK_ERR(command(SENDER_A, 10, "stop", v_none()), ESPM_STATUS_OK);
  CHECK_ERR(command(SENDER_A, 10, "stop", v_none()), ESPM_STATUS_OK);
  CHECK(c_stop.calls == 1);

  /* a stored error is repeated the same way */
  CHECK_ERR(command(SENDER_A, 11, "move", v_int(3)), ESPM_STATUS_BAD_VALUE);
  CHECK(c_move.calls == 1);
  CHECK(dev.last_ack.status == ESPM_STATUS_BAD_VALUE);
  handler_ret = ESPM_STATUS_OK;
  CHECK_ERR(command(SENDER_A, 11, "move", v_int(3)), ESPM_STATUS_BAD_VALUE);
  CHECK(c_move.calls == 1);

  /* also for an out-of-range status */
  handler_ret = (enum espm_status)200;
  CHECK_ERR(command(SENDER_A, 12, "led", v_bool(true)),
            ESPM_STATUS_HANDLER_FAILED);
  handler_ret = ESPM_STATUS_OK;
  CHECK_ERR(command(SENDER_A, 12, "led", v_bool(true)),
            ESPM_STATUS_HANDLER_FAILED);
  CHECK(c_led.calls == 1);

  /* UNKNOWN_COMMAND too; the name isn't compared */
  CHECK_ERR(command(SENDER_A, 13, "nope", v_none()),
            ESPM_STATUS_UNKNOWN_COMMAND);
  CHECK_ERR(command(SENDER_A, 13, "nope", v_none()),
            ESPM_STATUS_UNKNOWN_COMMAND);
  CHECK_ERR(command(SENDER_A, 13, "stop", v_none()),
            ESPM_STATUS_UNKNOWN_COMMAND);
  CHECK(c_stop.calls == 1);

  /* BAD_TYPE too */
  CHECK_ERR(command(SENDER_A, 14, "stop", v_int(1)), ESPM_STATUS_BAD_TYPE);
  CHECK_ERR(command(SENDER_A, 14, "stop", v_none()), ESPM_STATUS_BAD_TYPE);
  CHECK(c_stop.calls == 1);

  CHECK(last.calls == 3);
}

static void test_command_repeat_other_sender(void) {
  setup_commands();

  CHECK_ERR(command(SENDER_A, 20, "stop", v_none()), ESPM_STATUS_OK);
  /* the same seq from someone else is a new request */
  CHECK_ERR(command(SENDER_B, 20, "stop", v_none()), ESPM_STATUS_OK);
  CHECK(c_stop.calls == 2);
  CHECK(dev.last_ack.sender == SENDER_B);

  /* same IP, other port */
  uint32_t p1 = espm_sender(0xC0A80105u, 40000);
  uint32_t p2 = espm_sender(0xC0A80105u, 40001);
  CHECK_ERR(command(p1, 21, "stop", v_none()), ESPM_STATUS_OK);
  CHECK_ERR(command(p2, 21, "stop", v_none()), ESPM_STATUS_OK);
  CHECK_ERR(command(p2, 21, "stop", v_none()), ESPM_STATUS_OK);
  CHECK(c_stop.calls == 4);

  /* a new seq from the same sender runs again, also seq 0 and a wrap */
  CHECK_ERR(command(SENDER_A, 0xFFFF, "stop", v_none()), ESPM_STATUS_OK);
  CHECK_ERR(command(SENDER_A, 0, "stop", v_none()), ESPM_STATUS_OK);
  CHECK_ERR(command(SENDER_A, 1, "stop", v_none()), ESPM_STATUS_OK);
  CHECK(c_stop.calls == 7);
}

/* ---- config keys: fixture ---- */

#define SPEED_MIN (-100)
#define SPEED_MAX 100
#define GAIN_MIN (-1.5f)
#define GAIN_MAX 2.5f

int main(void) {
  test_init();
  test_discover();
  test_identify();
  test_biggest_device();
  test_bad_packets();
  test_add_command_errors();
  test_command_dispatch();
  test_command_handler_status();
  test_command_unknown();
  test_command_bad_type();
  test_command_repeat();
  test_command_repeat_other_sender();

  printf("test_espm_core: %d checks, %d failed\n", checks, failures);
  return failures ? 1 : 0;
}
