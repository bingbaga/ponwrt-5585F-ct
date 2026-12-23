CC ?= cc
CFLAGS ?= -std=c11 -O3 -Wall -Wextra -Werror
LDFLAGS ?=

SRC = src/diytun.c src/mieru_crypto.c
TEST_SRC = src/selftest.c src/mieru_crypto.c

.PHONY: all test clean npu

all: build/diytun build/selftest

build:
	mkdir -p build

build/diytun: $(SRC) src/mieru_crypto.h src/mieru_proto.h | build
	$(CC) $(CFLAGS) $(SRC) $(LDFLAGS) -o $@

build/selftest: $(TEST_SRC) src/mieru_crypto.h src/mieru_proto.h | build
	$(CC) $(CFLAGS) $(TEST_SRC) $(LDFLAGS) -o $@

build/selftest-scalar: $(TEST_SRC) src/mieru_crypto.h src/mieru_proto.h | build
	$(CC) $(CFLAGS) -DMIERU_FORCE_SCALAR $(TEST_SRC) $(LDFLAGS) -o $@

test: build/selftest
	./build/selftest

npu:
	./npu/build_diytun_npu.sh build/npu

clean:
	rm -rf build
