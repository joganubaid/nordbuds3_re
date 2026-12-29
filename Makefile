CC ?= gcc
PYTHON ?= python3
CFLAGS := -std=c11 -Wall -Wextra -Werror -O1 -DNB_HOST -Iinclude -Itests
BUILD := build
LOWLEVEL_BIN := $(BUILD)/lowlevel_tests

.DEFAULT_GOAL := all
.PHONY: all build test check check-all verify-fidelity selftest crypto-scan index clean

all: $(LOWLEVEL_BIN)

build: $(LOWLEVEL_BIN)

$(LOWLEVEL_BIN): src/lowlevel/system.c tests/host_bus.c tests/test_lowlevel.c \
                  include/nb/lowlevel.h tests/host_bus.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ src/lowlevel/system.c tests/host_bus.c tests/test_lowlevel.c

test: $(LOWLEVEL_BIN)
	./$(LOWLEVEL_BIN)
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v
	$(PYTHON) tools/crypto_hunt.py --self-test
	$(PYTHON) tools/elevoc_decrypt.py --self-test

verify-fidelity:
	$(PYTHON) tools/verify_fidelity.py

check: test verify-fidelity

selftest:
	$(PYTHON) tools/selftest.py

crypto-scan:
	$(PYTHON) tools/crypto_hunt.py firmware/nordbuds3_firmware_decompressed.bin \
		--base 0x2C010000 --json verification/evidence/crypto_hunt.json

index:
	$(PYTHON) tools/build_index.py

check-all: check selftest crypto-scan

clean:
	rm -rf $(BUILD)
