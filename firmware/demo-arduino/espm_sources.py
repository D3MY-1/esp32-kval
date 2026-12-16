# Compiles the ESPM library from where it already lives (firmware/espm and
# protocol/), so this project uses the same files as the ESP-IDF demo.
import os

Import("env")

here = env.subst("$PROJECT_DIR")
env.BuildSources(
    os.path.join("$BUILD_DIR", "espm"),
    os.path.normpath(os.path.join(here, "..", "espm")),
    src_filter="+<espm_core.c> +<espm_esp32.c>",
)
env.BuildSources(
    os.path.join("$BUILD_DIR", "protocol"),
    os.path.normpath(os.path.join(here, "..", "..", "protocol")),
    src_filter="+<packet.c> +<payload.c>",
)
