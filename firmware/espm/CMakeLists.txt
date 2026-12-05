idf_component_register(
  SRCS espm_core.c espm_esp32.c ../../protocol/packet.c ../../protocol/payload.c
  INCLUDE_DIRS . ../../protocol
  PRIV_REQUIRES esp_hw_support esp_timer lwip freertos log nvs_flash
)
