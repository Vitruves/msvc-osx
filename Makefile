CC     := /usr/bin/clang
CFLAGS := -arch arm64 -O2 -Wall -Wextra -Wno-unused-parameter -Wno-deprecated-declarations
SRCS   := $(wildcard src/*.c src/*.S)

# Sets everything up: msvc, Microsoft toolchain, C runtime.
all:
	@ACCEPT_LICENSE=$(ACCEPT_LICENSE) python3 tools/setup.py

msvc: $(SRCS) $(wildcard src/*.h)
	$(CC) $(CFLAGS) $(SRCS) -o $@
	strip -x $@

test: all
	@sh tests/run.sh

clean:
	rm -f msvc

distclean: clean
	rm -rf toolchain

.PHONY: all test clean distclean
