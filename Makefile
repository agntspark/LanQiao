CC ?= cc
CFLAGS ?= -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2
WARN = -std=c11 -Wall -Wextra -Wpedantic
SODIUM ?= -lsodium
LDLIBS = -lssl -lcrypto $(SODIUM) -ldl -pthread
all: lq
lq: lq.c envelope.h credentials.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -o $@ $< $(LDFLAGS) $(LDLIBS)
lq-test: lq.c envelope.h credentials.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -DLQ_TEST -o $@ $< $(LDFLAGS) $(LDLIBS)
test: lq lq-test
	python3 tests/check.py
	python3 -B tests/resilience.py
clean:
	rm -f lq lq-test
.PHONY: all clean test
