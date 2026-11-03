

#include "../protocol/crc32.h"
#include <stdio.h>
#include <string.h>

int main(void) {
  const char *msg = "123456789";
  uint32_t got = crc32((const uint8_t *)msg, strlen(msg));

  printf("got 0x%08X, expected 0xCBF43926 -> %s\n", got,
         got == 0xCBF43926 ? "OK" : "FAIL");
  return got == 0xCBF43926 ? 0 : 1;
}
