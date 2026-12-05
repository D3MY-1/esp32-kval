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

/* label holds 15 characters, note 64, tiny only "". */
static int32_t cfg_speed;
static float cfg_gain;
static bool cfg_led;
static char cfg_label[16];
static char cfg_note[100];
static char cfg_tiny[1];

/* What the save hook got, and what it returns next. */
static struct {
  int calls;
  bool ret;
  void *ctx;
  struct espm_entry key;
  struct espm_value value;
  int32_t speed_at_call; /* cfg_speed while the hook ran */
} saves;

static bool fake_save(const struct espm_entry *key,
                      const struct espm_value *value, void *ctx) {
  saves.calls++;
  saves.ctx = ctx;
  saves.key = *key;
  saves.value = *value;
  saves.speed_at_call = cfg_speed;
  return saves.ret;
}

static void reset_saves(void) {
  memset(&saves, 0, sizeof saves);
  saves.ret = true;
}

static void reset_cfg_vars(void) {
  cfg_speed = 10;
  cfg_gain = 0.5f;
  cfg_led = false;
  memset(cfg_label, 0, sizeof cfg_label);
  strcpy(cfg_label, "hi");
  memset(cfg_note, 0, sizeof cfg_note);
  strcpy(cfg_note, "note");
  cfg_tiny[0] = '\0';
}

/* One config key per type, one without a variable, two commands and a telemetry
 * value. "led" is both a command and a config key. */
static void setup_configs(void) {
  reset_calls();
  reset_saves();
  reset_cfg_vars();
  CHECK_ERR(espm_device_init(&dev, "robot-1", ID, FW), ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_config_int(&dev, "speed", &cfg_speed, SPEED_MIN,
                                       SPEED_MAX),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_config_float(&dev, "gain", &cfg_gain, GAIN_MIN,
                                         GAIN_MAX),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_config_bool(&dev, "led", &cfg_led), ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_config_string(&dev, "label", cfg_label,
                                          sizeof cfg_label),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_config_string(&dev, "note", cfg_note,
                                          sizeof cfg_note),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_config_string(&dev, "tiny", cfg_tiny,
                                          sizeof cfg_tiny),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add(&dev, "raw", ESPM_KIND_CONFIG, ESPM_VALUE_INT),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_command(&dev, "stop", ESPM_VALUE_NONE, rec_handler,
                                    &c_stop),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_command(&dev, "led", ESPM_VALUE_BOOL, rec_handler,
                                    &c_led),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add(&dev, "temp", ESPM_KIND_TELEMETRY,
                            ESPM_VALUE_FLOAT),
            ESPM_ERR_OK);
  espm_device_set_config_save(&dev, fake_save, &saves);
}

static uint32_t f_bits(float f) {
  uint32_t u;
  memcpy(&u, &f, sizeof u);
  return u;
}

static float bits_f(uint32_t u) {
  float f;
  memcpy(&f, &u, sizeof f);
  return f;
}

/* The next float further from zero. */
static float f_away(float f) { return bits_f(f_bits(f) + 1); }

static bool same_value(const struct espm_value *a,
                       const struct espm_value *b) {
  if (a->type != b->type) {
    return false;
  }
  switch (a->type) {
  case ESPM_VALUE_INT:
    return a->u.i == b->u.i;
  case ESPM_VALUE_FLOAT:
    return f_bits(a->u.f) == f_bits(b->u.f);
  case ESPM_VALUE_BOOL:
    return a->u.b == b->u.b;
  case ESPM_VALUE_STRING:
    return a->u.s.len == b->u.s.len &&
           memcmp(a->u.s.value, b->u.s.value, a->u.s.len) == 0;
  default:
    return true;
  }
}

static const char *repeat_char(char c, size_t n) {
  static char s[ESPM_MAX_STRING + 2];
  memset(s, c, n);
  s[n] = '\0';
  return s;
}

static size_t send_req(enum espm_type type, uint32_t sender, uint16_t seq,
                       const uint8_t *payload, uint16_t len) {
  size_t n = make_request(type, seq, payload, len);
  CHECK(n > 0);
  memset(out, 0xA5, sizeof out);
  return espm_handle(&dev, sender, in, n, out, sizeof out);
}

static size_t send_get(uint32_t sender, uint16_t seq, const char *key) {
  struct espm_name name;
  CHECK_ERR(espm_name_set(&name, key), ESPM_ERR_OK);
  uint8_t payload[ESPM_MAX_PAYLOAD];
  uint16_t len = 0;
  CHECK_ERR(espm_name_encode(&name, payload, sizeof payload, &len),
            ESPM_ERR_OK);
  return send_req(ESPM_CONFIG_GET, sender, seq, payload, len);
}

static bool reply_is_config_value(size_t len, uint16_t seq,
                                  struct espm_named_value *nv) {
  return len > 0 && espm_packet_decode(&pkt, out, len) == ESPM_ERR_OK &&
         pkt.type == ESPM_CONFIG_VALUE && pkt.seq == seq &&
         espm_named_value_decode(nv, pkt.payload, pkt.length) == ESPM_ERR_OK;
}

/* True if the reply has the value want. */
static bool get_is(uint16_t seq, const char *key, struct espm_value want) {
  struct espm_named_value nv;
  size_t len = send_get(SENDER_A, seq, key);
  return reply_is_config_value(len, seq, &nv) &&
         nv.name.len == strlen(key) && strcmp(nv.name.value, key) == 0 &&
         same_value(&nv.value, &want);
}

/* Returns the ACK status, or -1. */
static int get_ack(uint16_t seq, const char *key) {
  return ack_status(send_get(SENDER_A, seq, key), seq);
}

static size_t send_set(uint32_t sender, uint16_t seq, const char *key,
                       struct espm_value value) {
  struct espm_named_value nv;
  memset(&nv, 0, sizeof nv);
  CHECK_ERR(espm_name_set(&nv.name, key), ESPM_ERR_OK);
  nv.value = value;
  uint8_t payload[ESPM_MAX_PAYLOAD];
  uint16_t len = 0;
  CHECK_ERR(espm_named_value_encode(&nv, payload, sizeof payload, &len),
            ESPM_ERR_OK);
  return send_req(ESPM_CONFIG_SET, sender, seq, payload, len);
}

/* Returns the ACK status, or -1. */
static int config_set(uint32_t sender, uint16_t seq, const char *key,
                      struct espm_value value) {
  return ack_status(send_set(sender, seq, key, value), seq);
}

static int config_write(const char *key, struct espm_value value) {
  struct espm_name name;
  CHECK_ERR(espm_name_set(&name, key), ESPM_ERR_OK);
  return (int)espm_device_config_write(&dev, &name, &value);
}

/* ---- espm_device_add_config_* ---- */

static void test_add_config_errors(void) {
  setup_configs();
  int count = dev.item_count;
  int32_t i = 5;
  float f = 0.5f;
  bool b = false;
  char s[8] = "";
  char bad_char[4] = "a\n";
  char no_nul[4] = {'a', 'b', 'c', 'd'};

  /* no variable */
  CHECK_ERR(espm_device_add_config_int(&dev, "new", NULL, 0, 1), ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_config_float(&dev, "new", NULL, 0, 1),
            ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_config_bool(&dev, "new", NULL), ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_config_string(&dev, "new", NULL, 8), ESPM_ERR_KIND);

  /* min above max, value outside the limits, limit not finite */
  CHECK_ERR(espm_device_add_config_int(&dev, "new", &i, 10, 0), ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_config_int(&dev, "new", &i, 0, 4), ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_config_int(&dev, "new", &i, 6, 9), ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_config_float(&dev, "new", &f, 1, -1),
            ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_config_float(&dev, "new", &f, 1, 2), ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_config_float(&dev, "new", &f, 0, INFINITY),
            ESPM_ERR_KIND);

  /* string buffer: size 0, bad character, no NUL */
  CHECK_ERR(espm_device_add_config_string(&dev, "new", s, 0), ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_config_string(&dev, "new", bad_char,
                                          sizeof bad_char),
            ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_config_string(&dev, "new", no_nul, sizeof no_nul),
            ESPM_ERR_KIND);

  /* 16 characters is one too many for a config name */
  CHECK_ERR(espm_device_add_config_int(&dev, "i23456789abcdefg", &i, 0, 9),
            ESPM_ERR_NAME);

  /* the name is taken, whatever the type */
  CHECK_ERR(espm_device_add_config_int(&dev, "speed", &i, 0, 9),
            ESPM_ERR_ENTRY);
  CHECK_ERR(espm_device_add_config_bool(&dev, "speed", &b), ESPM_ERR_ENTRY);
  CHECK(dev.item_count == count);

  /* but a command may have the same name */
  CHECK_ERR(espm_device_add_config_int(&dev, "stop", &i, 0, 9), ESPM_ERR_OK);
  /* and 15 characters still fit */
  CHECK_ERR(espm_device_add_config_int(&dev, "i23456789abcdef", &i, 0, 9),
            ESPM_ERR_OK);
}

/* ---- espm_handle: CONFIG_GET ---- */

static void test_config_get_values(void) {
  setup_configs();
  uint16_t seq = 1;

  CHECK(get_is(seq++, "speed", v_int(10)));
  CHECK(get_is(seq++, "gain", v_float(0.5f)));
  CHECK(get_is(seq++, "led", v_bool(false)));
  CHECK(get_is(seq++, "label", v_str("hi")));
  CHECK(get_is(seq++, "note", v_str("note")));
  CHECK(get_is(seq++, "tiny", v_str("")));

  /* GET reads the variable each time */
  cfg_speed = -77;
  cfg_gain = -1.25f;
  cfg_led = true;
  strcpy(cfg_label, "hello world 15c");
  strcpy(cfg_note, repeat_char('z', ESPM_MAX_STRING));
  CHECK(get_is(seq++, "speed", v_int(-77)));
  CHECK(get_is(seq++, "gain", v_float(-1.25f)));
  CHECK(get_is(seq++, "led", v_bool(true)));
  CHECK(get_is(seq++, "label", v_str("hello world 15c")));
  CHECK(get_is(seq++, "note", v_str(repeat_char('z', ESPM_MAX_STRING))));

  /* GET never calls the hook nor a command handler */
  CHECK(saves.calls == 0);
  CHECK(last.calls == 0);
}

static void test_config_get_unknown(void) {
  setup_configs();
  uint16_t seq = 1;

  CHECK_ERR(get_ack(seq++, "nope"), ESPM_STATUS_UNKNOWN_KEY);
  /* names that exist only as a command or telemetry reading */
  CHECK_ERR(get_ack(seq++, "stop"), ESPM_STATUS_UNKNOWN_KEY);
  CHECK_ERR(get_ack(seq++, "temp"), ESPM_STATUS_UNKNOWN_KEY);
  /* case and prefix matter */
  CHECK_ERR(get_ack(seq++, "SPEED"), ESPM_STATUS_UNKNOWN_KEY);
  CHECK_ERR(get_ack(seq++, "spee"), ESPM_STATUS_UNKNOWN_KEY);
  CHECK_ERR(get_ack(seq++, "speedy"), ESPM_STATUS_UNKNOWN_KEY);
  /* a valid 32-character name is still just unknown */
  CHECK_ERR(get_ack(seq++, "abcdefghijklmnopqrstuvwxyz012345"),
            ESPM_STATUS_UNKNOWN_KEY);

  /* "led" is both a command and a config: GET answers the config */
  struct espm_named_value nv;
  CHECK(reply_is_config_value(send_get(SENDER_A, seq, "led"), seq, &nv));
  CHECK(nv.value.type == ESPM_VALUE_BOOL);
  seq++;

  /* no config keys at all */
  espm_device_init(&dev, "bare", ID, FW);
  CHECK_ERR(get_ack(seq++, "speed"), ESPM_STATUS_UNKNOWN_KEY);
  CHECK(saves.calls == 0 && last.calls == 0);
}

/* ---- espm_handle: CONFIG_SET ---- */

static void test_config_set_ok(void) {
  setup_configs();
  uint16_t seq = 1;

  CHECK_ERR(config_set(SENDER_A, seq++, "speed", v_int(-42)), ESPM_STATUS_OK);
  CHECK(cfg_speed == -42);
  CHECK(saves.calls == 1);
  CHECK(saves.ctx == &saves);
  CHECK(strcmp(saves.key.name.value, "speed") == 0);
  CHECK(saves.key.name.len == 5);
  CHECK(saves.key.kind == ESPM_KIND_CONFIG);
  CHECK(saves.key.type == ESPM_VALUE_INT);
  struct espm_value want = v_int(-42);
  CHECK(same_value(&saves.value, &want));
  /* the hook runs before the variable is written */
  CHECK(saves.speed_at_call == 10);

  CHECK_ERR(config_set(SENDER_A, seq++, "gain", v_float(-0.75f)),
            ESPM_STATUS_OK);
  CHECK(f_bits(cfg_gain) == f_bits(-0.75f));
  CHECK(saves.calls == 2);
  CHECK(strcmp(saves.key.name.value, "gain") == 0);
  CHECK(saves.key.type == ESPM_VALUE_FLOAT);
  want = v_float(-0.75f);
  CHECK(same_value(&saves.value, &want));

  CHECK_ERR(config_set(SENDER_A, seq++, "led", v_bool(true)), ESPM_STATUS_OK);
  CHECK(cfg_led == true);
  CHECK(saves.calls == 3);
  CHECK(strcmp(saves.key.name.value, "led") == 0);
  CHECK(saves.key.kind == ESPM_KIND_CONFIG);
  CHECK(saves.key.type == ESPM_VALUE_BOOL);
  want = v_bool(true);
  CHECK(same_value(&saves.value, &want));
  CHECK(c_led.calls == 0); /* the command "led" is not involved */
  CHECK_ERR(config_set(SENDER_A, seq++, "led", v_bool(false)), ESPM_STATUS_OK);
  CHECK(cfg_led == false);
  CHECK(saves.calls == 4);

  CHECK_ERR(config_set(SENDER_A, seq++, "label", v_str("a b~c")),
            ESPM_STATUS_OK);
  CHECK(strcmp(cfg_label, "a b~c") == 0);
  CHECK(saves.calls == 5);
  CHECK(strcmp(saves.key.name.value, "label") == 0);
  CHECK(saves.key.type == ESPM_VALUE_STRING);
  want = v_str("a b~c");
  CHECK(same_value(&saves.value, &want));

  /* GET returns what SET wrote */
  CHECK(get_is(seq++, "speed", v_int(-42)));
  CHECK(get_is(seq++, "gain", v_float(-0.75f)));
  CHECK(get_is(seq++, "led", v_bool(false)));
  CHECK(get_is(seq++, "label", v_str("a b~c")));

  /* other variables untouched; no command handler ran */
  CHECK(strcmp(cfg_note, "note") == 0);
  CHECK(last.calls == 0);
  CHECK(saves.calls == 5);
}

static void test_config_set_int_limits(void) {
  setup_configs();
  uint16_t seq = 1;

  CHECK_ERR(config_set(SENDER_A, seq++, "speed", v_int(SPEED_MIN)),
            ESPM_STATUS_OK);
  CHECK(cfg_speed == SPEED_MIN);
  CHECK_ERR(config_set(SENDER_A, seq++, "speed", v_int(SPEED_MAX)),
            ESPM_STATUS_OK);
  CHECK(cfg_speed == SPEED_MAX);
  CHECK(saves.calls == 2);

  const int32_t bad[] = {SPEED_MIN - 1, SPEED_MAX + 1, INT32_MIN, INT32_MAX};
  for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++) {
    CHECK_ERR(config_set(SENDER_A, seq++, "speed", v_int(bad[k])),
              ESPM_STATUS_BAD_VALUE);
    CHECK(cfg_speed == SPEED_MAX);
  }
  CHECK(saves.calls == 2);

  /* a key over the whole int range takes both extremes */
  int32_t wide = 0;
  CHECK_ERR(espm_device_add_config_int(&dev, "wide", &wide, INT32_MIN,
                                       INT32_MAX),
            ESPM_ERR_OK);
  CHECK_ERR(config_set(SENDER_A, seq++, "wide", v_int(INT32_MIN)),
            ESPM_STATUS_OK);
  CHECK(wide == INT32_MIN);
  CHECK_ERR(config_set(SENDER_A, seq++, "wide", v_int(INT32_MAX)),
            ESPM_STATUS_OK);
  CHECK(wide == INT32_MAX);

  /* min == max takes only that value */
  int32_t fixed = 7;
  CHECK_ERR(espm_device_add_config_int(&dev, "fixed", &fixed, 7, 7),
            ESPM_ERR_OK);
  CHECK_ERR(config_set(SENDER_A, seq++, "fixed", v_int(7)), ESPM_STATUS_OK);
  CHECK_ERR(config_set(SENDER_A, seq++, "fixed", v_int(6)),
            ESPM_STATUS_BAD_VALUE);
  CHECK_ERR(config_set(SENDER_A, seq++, "fixed", v_int(8)),
            ESPM_STATUS_BAD_VALUE);
  CHECK(fixed == 7);
}

static void test_config_set_float_limits(void) {
  setup_configs();
  uint16_t seq = 1;

  CHECK_ERR(config_set(SENDER_A, seq++, "gain", v_float(GAIN_MIN)),
            ESPM_STATUS_OK);
  CHECK(cfg_gain == GAIN_MIN);
  CHECK_ERR(config_set(SENDER_A, seq++, "gain", v_float(GAIN_MAX)),
            ESPM_STATUS_OK);
  CHECK(cfg_gain == GAIN_MAX);
  CHECK(saves.calls == 2);

  /* the nearest floats outside, and far outside */
  const float bad[] = {f_away(GAIN_MIN), f_away(GAIN_MAX), -FLT_MAX, FLT_MAX,
                       -1.6f, 2.6f};
  for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++) {
    CHECK_ERR(config_set(SENDER_A, seq++, "gain", v_float(bad[k])),
              ESPM_STATUS_BAD_VALUE);
    CHECK(cfg_gain == GAIN_MAX);
  }
  CHECK(saves.calls == 2);

  /* -0.0 and 0.0 are both inside */
  CHECK_ERR(config_set(SENDER_A, seq++, "gain", v_float(-0.0f)),
            ESPM_STATUS_OK);
  CHECK(cfg_gain == 0.0f);
  CHECK_ERR(config_set(SENDER_A, seq++, "gain", v_float(0.0f)),
            ESPM_STATUS_OK);
  CHECK(cfg_gain == 0.0f);
}

static void test_config_set_bad_type(void) {
  setup_configs();
  uint16_t seq = 1;
  const struct {
    const char *name;
    enum espm_value_type type;
  } keys[] = {{"speed", ESPM_VALUE_INT},
              {"gain", ESPM_VALUE_FLOAT},
              {"led", ESPM_VALUE_BOOL},
              {"label", ESPM_VALUE_STRING}};

  for (size_t k = 0; k < sizeof keys / sizeof keys[0]; k++) {
    for (int got = 0; got < ESPM_VALUE_COUNT; got++) {
      if ((enum espm_value_type)got == keys[k].type) {
        continue;
      }
      CHECK_ERR(config_set(SENDER_A, seq++, keys[k].name,
                           v_of((enum espm_value_type)got)),
                ESPM_STATUS_BAD_TYPE);
    }
  }
  /* "led" is also a bool command; an int is still wrong for the config */
  CHECK_ERR(config_set(SENDER_A, seq++, "led", v_int(1)), ESPM_STATUS_BAD_TYPE);

  CHECK(saves.calls == 0);
  CHECK(last.calls == 0);
  CHECK(cfg_speed == 10 && cfg_gain == 0.5f && cfg_led == false);
  CHECK(strcmp(cfg_label, "hi") == 0);
}

static void test_config_set_string(void) {
  setup_configs();
  uint16_t seq = 1;
  CHECK(sizeof cfg_label - 1 == 15);

  /* label: 15 characters fit, 16 do not */
  CHECK_ERR(config_set(SENDER_A, seq++, "label", v_str(repeat_char('L', 15))),
            ESPM_STATUS_OK);
  CHECK(strlen(cfg_label) == 15);
  CHECK(strcmp(cfg_label, repeat_char('L', 15)) == 0);
  CHECK(saves.calls == 1);
  CHECK_ERR(config_set(SENDER_A, seq++, "label", v_str(repeat_char('M', 16))),
            ESPM_STATUS_BAD_VALUE);
  CHECK_ERR(config_set(SENDER_A, seq++, "label",
                       v_str(repeat_char('M', ESPM_MAX_STRING))),
            ESPM_STATUS_BAD_VALUE);
  CHECK(strcmp(cfg_label, repeat_char('L', 15)) == 0);
  CHECK(saves.calls == 1);

  /* a shorter value leaves nothing of the longer one */
  CHECK_ERR(config_set(SENDER_A, seq++, "label", v_str("xy")), ESPM_STATUS_OK);
  CHECK(strcmp(cfg_label, "xy") == 0);
  CHECK(get_is(seq++, "label", v_str("xy")));
  CHECK_ERR(config_set(SENDER_A, seq++, "label", v_str("")), ESPM_STATUS_OK);
  CHECK(cfg_label[0] == '\0');
  CHECK(get_is(seq++, "label", v_str("")));
  CHECK(saves.calls == 3);

  /* note: a big buffer still stops at ESPM_MAX_STRING, which fits */
  CHECK_ERR(config_set(SENDER_A, seq++, "note",
                       v_str(repeat_char('N', ESPM_MAX_STRING))),
            ESPM_STATUS_OK);
  CHECK(strlen(cfg_note) == ESPM_MAX_STRING);
  CHECK(strcmp(cfg_note, repeat_char('N', ESPM_MAX_STRING)) == 0);
  CHECK_ERR(config_set(SENDER_A, seq++, "note", v_str("n")), ESPM_STATUS_OK);
  CHECK(strcmp(cfg_note, "n") == 0);

  /* tiny: a 1-byte buffer takes only "" */
  CHECK_ERR(config_set(SENDER_A, seq++, "tiny", v_str("a")),
            ESPM_STATUS_BAD_VALUE);
  CHECK(cfg_tiny[0] == '\0');
  CHECK_ERR(config_set(SENDER_A, seq++, "tiny", v_str("")), ESPM_STATUS_OK);
  CHECK(cfg_tiny[0] == '\0');

  /* a buffer of exactly ESPM_MAX_STRING + 1 takes the longest string */
  static char exact[ESPM_MAX_STRING + 1];
  exact[0] = '\0';
  CHECK_ERR(espm_device_add_config_string(&dev, "exact", exact, sizeof exact),
            ESPM_ERR_OK);
  CHECK_ERR(config_set(SENDER_A, seq++, "exact",
                       v_str(repeat_char('N', ESPM_MAX_STRING))),
            ESPM_STATUS_OK);
  CHECK(strcmp(exact, repeat_char('N', ESPM_MAX_STRING)) == 0);
}

static void test_config_set_hook_fails(void) {
  setup_configs();
  saves.ret = false;
  uint16_t seq = 1;

  CHECK_ERR(config_set(SENDER_A, seq++, "speed", v_int(50)),
            ESPM_STATUS_HANDLER_FAILED);
  CHECK(cfg_speed == 10);
  CHECK_ERR(config_set(SENDER_A, seq++, "gain", v_float(1.0f)),
            ESPM_STATUS_HANDLER_FAILED);
  CHECK(cfg_gain == 0.5f);
  CHECK_ERR(config_set(SENDER_A, seq++, "led", v_bool(true)),
            ESPM_STATUS_HANDLER_FAILED);
  CHECK(cfg_led == false);
  CHECK_ERR(config_set(SENDER_A, seq++, "label", v_str("new")),
            ESPM_STATUS_HANDLER_FAILED);
  CHECK(strcmp(cfg_label, "hi") == 0);
  CHECK(saves.calls == 4); /* it was asked each time */

  /* GET still returns the old values */
  CHECK(get_is(seq++, "speed", v_int(10)));
  CHECK(get_is(seq++, "label", v_str("hi")));

  /* once it works again, so does SET */
  saves.ret = true;
  CHECK_ERR(config_set(SENDER_A, seq++, "speed", v_int(50)), ESPM_STATUS_OK);
  CHECK(cfg_speed == 50);
}

/* ---- espm_handle: CONFIG_SET repeat protection ---- */

static void test_config_set_repeat(void) {
  setup_configs();

  /* a resend gets the stored ACK and changes nothing */
  CHECK_ERR(config_set(SENDER_A, 50, "speed", v_int(20)), ESPM_STATUS_OK);
  CHECK(saves.calls == 1);
  CHECK(dev.last_ack.valid);
  CHECK(dev.last_ack.sender == SENDER_A);
  CHECK(dev.last_ack.seq == 50);
  CHECK(dev.last_ack.type == ESPM_CONFIG_SET);
  CHECK(dev.last_ack.status == ESPM_STATUS_OK);
  cfg_speed = 99;
  CHECK_ERR(config_set(SENDER_A, 50, "speed", v_int(20)), ESPM_STATUS_OK);
  CHECK_ERR(config_set(SENDER_A, 50, "speed", v_int(20)), ESPM_STATUS_OK);
  CHECK(saves.calls == 1);
  CHECK(cfg_speed == 99);

  /* a new seq runs again */
  CHECK_ERR(config_set(SENDER_A, 51, "speed", v_int(20)), ESPM_STATUS_OK);
  CHECK(saves.calls == 2);
  CHECK(cfg_speed == 20);

  /* the same seq from another sender runs again */
  CHECK_ERR(config_set(SENDER_B, 51, "speed", v_int(21)), ESPM_STATUS_OK);
  CHECK(saves.calls == 3);
  CHECK(cfg_speed == 21);
  CHECK(dev.last_ack.sender == SENDER_B);

  /* BAD_VALUE is repeated, even if it would pass now */
  CHECK_ERR(config_set(SENDER_A, 52, "speed", v_int(SPEED_MAX + 1)),
            ESPM_STATUS_BAD_VALUE);
  CHECK_ERR(config_set(SENDER_A, 52, "speed", v_int(SPEED_MAX + 1)),
            ESPM_STATUS_BAD_VALUE);
  CHECK_ERR(config_set(SENDER_A, 52, "speed", v_int(5)),
            ESPM_STATUS_BAD_VALUE);
  CHECK(cfg_speed == 21);
  CHECK(saves.calls == 3);

  /* HANDLER_FAILED is repeated without calling the hook */
  saves.ret = false;
  CHECK_ERR(config_set(SENDER_A, 53, "speed", v_int(30)),
            ESPM_STATUS_HANDLER_FAILED);
  CHECK(saves.calls == 4);
  saves.ret = true;
  CHECK_ERR(config_set(SENDER_A, 53, "speed", v_int(30)),
            ESPM_STATUS_HANDLER_FAILED);
  CHECK(saves.calls == 4);
  CHECK(cfg_speed == 21);

  /* UNKNOWN_KEY and BAD_TYPE are stored too */
  CHECK_ERR(config_set(SENDER_A, 54, "nope", v_int(1)),
            ESPM_STATUS_UNKNOWN_KEY);
  CHECK_ERR(config_set(SENDER_A, 54, "speed", v_int(1)),
            ESPM_STATUS_UNKNOWN_KEY);
  CHECK_ERR(config_set(SENDER_A, 55, "speed", v_bool(true)),
            ESPM_STATUS_BAD_TYPE);
  CHECK_ERR(config_set(SENDER_A, 55, "speed", v_int(1)), ESPM_STATUS_BAD_TYPE);
  CHECK(cfg_speed == 21);
  CHECK(saves.calls == 4);
}

/* ---- espm_device_config_write ---- */

static void test_config_write(void) {
  setup_configs();

  CHECK_ERR(config_write("speed", v_int(-9)), ESPM_STATUS_OK);
  CHECK(cfg_speed == -9);
  CHECK_ERR(config_write("gain", v_float(2.0f)), ESPM_STATUS_OK);
  CHECK(cfg_gain == 2.0f);
  CHECK_ERR(config_write("led", v_bool(true)), ESPM_STATUS_OK);
  CHECK(cfg_led == true);
  CHECK_ERR(config_write("label", v_str("from nvs")), ESPM_STATUS_OK);
  CHECK(strcmp(cfg_label, "from nvs") == 0);
  CHECK_ERR(config_write("label", v_str("x")), ESPM_STATUS_OK);
  CHECK(strcmp(cfg_label, "x") == 0);

  /* limits */
  CHECK_ERR(config_write("speed", v_int(SPEED_MIN)), ESPM_STATUS_OK);
  CHECK_ERR(config_write("speed", v_int(SPEED_MAX)), ESPM_STATUS_OK);
  CHECK_ERR(config_write("speed", v_int(SPEED_MIN - 1)),
            ESPM_STATUS_BAD_VALUE);
  CHECK_ERR(config_write("speed", v_int(SPEED_MAX + 1)),
            ESPM_STATUS_BAD_VALUE);
  CHECK(cfg_speed == SPEED_MAX);
  CHECK_ERR(config_write("gain", v_float(GAIN_MIN)), ESPM_STATUS_OK);
  CHECK_ERR(config_write("gain", v_float(f_away(GAIN_MIN))),
            ESPM_STATUS_BAD_VALUE);
  CHECK_ERR(config_write("gain", v_float(f_away(GAIN_MAX))),
            ESPM_STATUS_BAD_VALUE);
  CHECK(cfg_gain == GAIN_MIN);
  CHECK_ERR(config_write("label", v_str(repeat_char('q', 15))),
            ESPM_STATUS_OK);
  CHECK_ERR(config_write("label", v_str(repeat_char('q', 16))),
            ESPM_STATUS_BAD_VALUE);
  CHECK(strcmp(cfg_label, repeat_char('q', 15)) == 0);
  CHECK_ERR(config_write("tiny", v_str("a")), ESPM_STATUS_BAD_VALUE);

  /* type, unknown key, no variable */
  CHECK_ERR(config_write("speed", v_float(1.0f)), ESPM_STATUS_BAD_TYPE);
  CHECK_ERR(config_write("led", v_int(1)), ESPM_STATUS_BAD_TYPE);
  CHECK_ERR(config_write("label", v_none()), ESPM_STATUS_BAD_TYPE);
  CHECK_ERR(config_write("nope", v_int(1)), ESPM_STATUS_UNKNOWN_KEY);
  CHECK_ERR(config_write("stop", v_none()), ESPM_STATUS_UNKNOWN_KEY);
  CHECK_ERR(config_write("temp", v_float(1.0f)), ESPM_STATUS_UNKNOWN_KEY);
  CHECK_ERR(config_write("raw", v_int(1)), ESPM_STATUS_HANDLER_FAILED);
  CHECK(cfg_speed == SPEED_MAX);

  /* the hook is never called, even when it would refuse */
  CHECK(saves.calls == 0);
  saves.ret = false;
  CHECK_ERR(config_write("speed", v_int(1)), ESPM_STATUS_OK);
  CHECK(cfg_speed == 1);
  CHECK(saves.calls == 0);
  CHECK(last.calls == 0);

  /* and GET sees what it wrote */
  CHECK(get_is(1, "speed", v_int(1)));
  CHECK(get_is(2, "label", v_str(repeat_char('q', 15))));
}

/* ---- telemetry ---- */

static int32_t tel_rpm;
static float tel_temp;
static bool tel_door;
static struct espm_telemetry tel;

static uint32_t uptime_value;
static int uptime_calls;
static void *uptime_ctx_seen;

static uint32_t fake_uptime(void *ctx) {
  uptime_calls++;
  uptime_ctx_seen = ctx;
  return uptime_value;
}

static size_t send_telemetry_get(uint16_t seq, const uint8_t *payload,
                                 uint16_t len) {
  size_t n = make_request(ESPM_TELEMETRY_GET, seq, payload, len);
  CHECK(n > 0);
  memset(out, 0xA5, sizeof out);
  return espm_handle(&dev, SENDER, in, n, out, sizeof out);
}

static bool reply_is_telemetry(size_t len, uint16_t seq) {
  return len > 0 && espm_packet_decode(&pkt, out, len) == ESPM_ERR_OK &&
         pkt.type == ESPM_TELEMETRY && pkt.seq == seq &&
         len == (size_t)ESPM_HEADER_SIZE + pkt.length + ESPM_CHECKSUM_SIZE &&
         espm_telemetry_decode(&tel, pkt.payload, pkt.length) == ESPM_ERR_OK;
}

/* Three telemetry values mixed with a command and a config key. */
static void setup_telemetry(void) {
  reset_calls();
  tel_rpm = 1200;
  tel_temp = 21.5f;
  tel_door = false;
  uptime_value = 5000;
  uptime_calls = 0;
  uptime_ctx_seen = NULL;
  CHECK_ERR(espm_device_init(&dev, "robot-1", ID, FW), ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_command(&dev, "stop", ESPM_VALUE_NONE, rec_handler,
                                    &c_stop),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_telemetry_int(&dev, "rpm", &tel_rpm), ESPM_ERR_OK);
  CHECK_ERR(espm_device_add(&dev, "speed", ESPM_KIND_CONFIG, ESPM_VALUE_INT),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_telemetry_float(&dev, "temp", &tel_temp),
            ESPM_ERR_OK);
  CHECK_ERR(espm_device_add_telemetry_bool(&dev, "door", &tel_door),
            ESPM_ERR_OK);
  espm_device_set_uptime(&dev, fake_uptime, &tel);
}

static bool tel_name_is(int i, const char *name) {
  return i < tel.count && strcmp(tel.values[i].name.value, name) == 0;
}

static void test_add_telemetry_errors(void) {
  setup_telemetry();
  struct espm_device before = dev;

  CHECK_ERR(espm_device_add_telemetry_int(&dev, "x", NULL), ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_telemetry_float(&dev, "x", NULL), ESPM_ERR_KIND);
  CHECK_ERR(espm_device_add_telemetry_bool(&dev, "x", NULL), ESPM_ERR_KIND);

  char too_long[ESPM_MAX_NAME + 2];
  memset(too_long, 'r', ESPM_MAX_NAME + 1);
  too_long[ESPM_MAX_NAME + 1] = '\0';
  CHECK_ERR(espm_device_add_telemetry_int(&dev, too_long, &tel_rpm),
            ESPM_ERR_NAME);
  CHECK_ERR(espm_device_add_telemetry_int(&dev, "", &tel_rpm), ESPM_ERR_NAME);
  CHECK_ERR(espm_device_add_telemetry_float(&dev, "a b", &tel_temp),
            ESPM_ERR_NAME);
  CHECK_ERR(espm_device_add_telemetry_bool(&dev, "t\x01", &tel_door),
            ESPM_ERR_NAME);

  /* a reading with that name exists already, whatever its type */
  CHECK_ERR(espm_device_add_telemetry_int(&dev, "rpm", &tel_rpm),
            ESPM_ERR_ENTRY);
  CHECK_ERR(espm_device_add_telemetry_bool(&dev, "temp", &tel_door),
            ESPM_ERR_ENTRY);

  CHECK(memcmp(&before, &dev, sizeof dev) == 0);

  /* table full */
  espm_device_init(&dev, "robot-1", ID, FW);
  for (int i = 0; i < ESPM_MAX_ENTRIES; i++) {
    char name[8];
    snprintf(name, sizeof name, "t%d", i);
    CHECK_ERR(espm_device_add_telemetry_int(&dev, name, &tel_rpm),
              ESPM_ERR_OK);
  }
  before = dev;
  CHECK_ERR(espm_device_add_telemetry_int(&dev, "more", &tel_rpm),
            ESPM_ERR_ENTRY);
  CHECK_ERR(espm_device_add_telemetry_float(&dev, "more", &tel_temp),
            ESPM_ERR_ENTRY);
  CHECK_ERR(espm_device_add_telemetry_bool(&dev, "more", &tel_door),
            ESPM_ERR_ENTRY);
  CHECK(memcmp(&before, &dev, sizeof dev) == 0);
}

static void test_telemetry_get_values(void) {
  setup_telemetry();
  CHECK(reply_is_telemetry(send_telemetry_get(0x1234, NULL, 0), 0x1234));
  CHECK(tel.uptime_ms == 5000);
  CHECK(uptime_calls == 1);
  CHECK(uptime_ctx_seen == &tel);
  /* registration order, telemetry only */
  CHECK(tel.count == 3);
  CHECK(tel_name_is(0, "rpm"));
  CHECK(tel_name_is(1, "temp"));
  CHECK(tel_name_is(2, "door"));
  CHECK(tel.values[0].value.type == ESPM_VALUE_INT);
  CHECK(tel.values[0].value.u.i == 1200);
  CHECK(tel.values[1].value.type == ESPM_VALUE_FLOAT);
  CHECK(tel.values[1].value.u.f == 21.5f);
  CHECK(tel.values[2].value.type == ESPM_VALUE_BOOL);
  CHECK(tel.values[2].value.u.b == false);
}

static void test_telemetry_get_reads_fresh(void) {
  setup_telemetry();
  CHECK(reply_is_telemetry(send_telemetry_get(1, NULL, 0), 1));
  CHECK(tel.values[0].value.u.i == 1200);

  /* every request reads the variables again */
  tel_rpm = -7;
  tel_temp = -FLT_MAX;
  tel_door = true;
  uptime_value = 0xFFFFFFFFu;
  CHECK(reply_is_telemetry(send_telemetry_get(2, NULL, 0), 2));
  CHECK(tel.uptime_ms == 0xFFFFFFFFu);
  CHECK(tel.values[0].value.u.i == -7);
  CHECK(tel.values[1].value.u.f == -FLT_MAX);
  CHECK(tel.values[2].value.u.b == true);

  tel_rpm = INT32_MIN;
  uptime_value = 0; /* e.g. after a reboot */
  CHECK(reply_is_telemetry(send_telemetry_get(3, NULL, 0), 3));
  CHECK(tel.uptime_ms == 0);
  CHECK(tel.values[0].value.u.i == INT32_MIN);
  CHECK(uptime_calls == 3);
}

static void test_telemetry_get_nonfinite(void) {
  const float bad[] = {NAN, INFINITY, -INFINITY};
  for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    setup_telemetry();
    tel_temp = bad[i];
    CHECK(ack_status(send_telemetry_get(5, NULL, 0), 5) ==
          ESPM_STATUS_HANDLER_FAILED);
    /* fixed by the program: answered again */
    tel_temp = 1.0f;
    CHECK(reply_is_telemetry(send_telemetry_get(6, NULL, 0), 6));
    CHECK(tel.values[1].value.u.f == 1.0f);
  }
}

static void test_telemetry_get_biggest(void) {
  /* 32 values with the longest names fit in one packet */
  const enum espm_value_type types[] = {ESPM_VALUE_INT, ESPM_VALUE_FLOAT,
                                        ESPM_VALUE_BOOL};
  for (size_t t = 0; t < 3; t++) {
    espm_device_init(&dev, "robot-1", ID, FW);
    tel_rpm = INT32_MAX;
    tel_temp = FLT_MAX;
    tel_door = true;
    for (int i = 0; i < ESPM_MAX_ENTRIES; i++) {
      char name[ESPM_MAX_NAME + 1];
      memset(name, 'n', ESPM_MAX_NAME);
      name[ESPM_MAX_NAME] = '\0';
      name[0] = (char)('a' + i % 26);
      name[1] = (char)('0' + i / 26);
      enum espm_err err =
          types[t] == ESPM_VALUE_INT
              ? espm_device_add_telemetry_int(&dev, name, &tel_rpm)
          : types[t] == ESPM_VALUE_FLOAT
              ? espm_device_add_telemetry_float(&dev, name, &tel_temp)
              : espm_device_add_telemetry_bool(&dev, name, &tel_door);
      CHECK_ERR(err, ESPM_ERR_OK);
    }
    size_t len = send_telemetry_get(77, NULL, 0);
    CHECK(reply_is_telemetry(len, 77));
    CHECK(len <= ESPM_MAX_PACKET);
    CHECK(tel.count == ESPM_MAX_ENTRIES);
    CHECK(tel.values[31].value.type == types[t]);
    CHECK(tel.values[31].name.len == ESPM_MAX_NAME);
  }
}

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
  test_add_config_errors();
  test_config_get_values();
  test_config_get_unknown();
  test_config_set_ok();
  test_config_set_int_limits();
  test_config_set_float_limits();
  test_config_set_bad_type();
  test_config_set_string();
  test_config_set_hook_fails();
  test_config_set_repeat();
  test_config_write();
  test_add_telemetry_errors();
  test_telemetry_get_values();
  test_telemetry_get_reads_fresh();
  test_telemetry_get_nonfinite();
  test_telemetry_get_biggest();

  printf("test_espm_core: %d checks, %d failed\n", checks, failures);
  return failures ? 1 : 0;
}
