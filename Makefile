CFLAGS = -std=c11 -Wall -Wextra -Iprotocol
TEST_BIN = tests/bin

TESTS = $(TEST_BIN)/test_crc32 $(TEST_BIN)/test_packet $(TEST_BIN)/test_payload $(TEST_BIN)/test_espm_core $(TEST_BIN)/test_cache $(TEST_BIN)/test_robust

.PHONY: test check-espm-h sanitize cli clean

test: $(TESTS) check-espm-h
	@for t in $(TESTS); do ./$$t || exit 1; done

$(TEST_BIN)/test_crc32: tests/crc32.c protocol/crc32.h | $(TEST_BIN)
	$(CC) $(CFLAGS) -o $@ tests/crc32.c

$(TEST_BIN)/test_packet: tests/test_packet.c protocol/packet.c protocol/*.h | $(TEST_BIN)
	$(CC) $(CFLAGS) -o $@ tests/test_packet.c protocol/packet.c

$(TEST_BIN)/test_payload: tests/test_payload.c protocol/payload.c protocol/*.h | $(TEST_BIN)
	$(CC) $(CFLAGS) -o $@ tests/test_payload.c protocol/payload.c

# espm.h must build on its own: no -Iprotocol, warnings are errors, and
# nothing is linked because the API has no bodies on the host.
check-espm-h: tests/test_espm_h.c firmware/espm/espm.h protocol/espm_types.h
	$(CC) -std=c11 -Wall -Wextra -Werror -fsyntax-only tests/test_espm_h.c

ESPM_CORE = firmware/espm/espm_core.c protocol/packet.c protocol/payload.c

$(TEST_BIN)/test_espm_core: tests/test_espm_core.c $(ESPM_CORE) firmware/espm/*.h protocol/*.h | $(TEST_BIN)
	$(CC) $(CFLAGS) -o $@ tests/test_espm_core.c $(ESPM_CORE)

$(TEST_BIN)/test_cache: tests/test_cache.c cli/cache.c cli/cache.h protocol/payload.c protocol/*.h | $(TEST_BIN)
	$(CC) $(CFLAGS) -Icli -o $@ tests/test_cache.c cli/cache.c protocol/payload.c

$(TEST_BIN)/test_robust: tests/test_robust.c $(ESPM_CORE) firmware/espm/*.h protocol/*.h | $(TEST_BIN)
	$(CC) $(CFLAGS) -o $@ tests/test_robust.c $(ESPM_CORE)

# Every test again, built with clang's address and undefined-behaviour
# sanitizers (any report stops the run), plus a long robustness run.
SAN_BIN = tests/bin-san
SAN_CFLAGS = $(CFLAGS) -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
ROBUST_ITERS = 1000000

sanitize:
	$(MAKE) --no-print-directory TEST_BIN=$(SAN_BIN) CC=clang CFLAGS="$(SAN_CFLAGS)" test
	./$(SAN_BIN)/test_robust $(ROBUST_ITERS) 1
	./$(SAN_BIN)/test_robust $(ROBUST_ITERS) 2

cli: bin/espm

bin/espm: cli/main.c cli/net.c cli/net.h cli/cache.c cli/cache.h protocol/packet.c protocol/payload.c protocol/*.h | bin
	$(CC) $(CFLAGS) -o $@ cli/main.c cli/net.c cli/cache.c protocol/packet.c protocol/payload.c

$(TEST_BIN) bin:
	mkdir -p $@

clean:
	rm -rf $(TEST_BIN) $(SAN_BIN) bin
