# ESPM

Manage ESP32 devices over the local network. ESPM is a C library for the ESP32
and a Linux command-line tool, `espm`, that finds devices, runs commands,
changes settings and shows telemetry.

```
$ espm discover
192.168.1.23    demo-bf60            fw 0.1.0  id a0b1c2d3bf60  (10 entries)

$ espm info demo-bf60
demo-bf60  192.168.1.23  fw 0.1.0  id a0b1c2d3bf60
commands:
  led_on     (no argument)
  led_off    (no argument)
  blink      int
config:
  blink_ms   int
  label      string
telemetry:
  uptime_s   int
  free_heap  int
  rssi       int
  commands   int
  led        bool

$ espm send demo-bf60 blink 3
OK

$ espm config set demo-bf60 blink_ms 500
OK
```

`espm --help` shows all commands.

## Build

```
make cli    # builds bin/espm
make test   # runs the unit tests
```

## Flash the demo

You need [PlatformIO](https://platformio.org) and an ESP32 DevKit board.

```
cd firmware/demo-arduino
cp src/wifi_secrets.example.h src/wifi_secrets.h   # add your WiFi name and password
pio run -t upload
pio device monitor
```

There is also an ESP-IDF version in `firmware/demo`.

## Use the library

Connect to WiFi first, then:

```c
#include "espm.h"

static int32_t speed = 10;

static enum espm_status stop(const struct espm_value *arg, void *ctx) {
  speed = 0;
  return ESPM_STATUS_OK;
}

void start_espm(void) {
  espm_init("robot-1", (struct espm_fw_version){1, 0, 0});
  espm_on_command("stop", ESPM_VALUE_NONE, stop, NULL);
  espm_config_int("speed", &speed, 0, 100);
  espm_start();
}
```

All functions are described in [`espm.h`](firmware/espm/espm.h). The demos are
full examples with error checks.

## Security

There is no authentication or encryption: anyone on the same network can control
the devices. Use it only on a network you trust.
