CFLAGS = -std=c11 -Wall -Wextra -Iprotocol
TEST_BIN = tests/bin

TESTS = $(TEST_BIN)/test_crc32 $(TEST_BIN)/test_packet $(TEST_BIN)/test_payload

.PHONY: test clean

test: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done

$(TEST_BIN)/test_crc32: tests/crc32.c protocol/crc32.h | $(TEST_BIN)
	$(CC) $(CFLAGS) -o $@ tests/crc32.c

$(TEST_BIN)/test_packet: tests/test_packet.c protocol/packet.c protocol/*.h | $(TEST_BIN)
	$(CC) $(CFLAGS) -o $@ tests/test_packet.c protocol/packet.c

$(TEST_BIN)/test_payload: tests/test_payload.c protocol/payload.c protocol/*.h | $(TEST_BIN)
	$(CC) $(CFLAGS) -o $@ tests/test_payload.c protocol/payload.c

$(TEST_BIN):
	mkdir -p $@

clean:
	rm -rf $(TEST_BIN)
