LLVM   ?= /opt/homebrew/opt/llvm
OSSL   ?= /opt/homebrew/opt/openssl@3
# Link with LLVM's lld: Homebrew clang 23 objects are rejected by Apple's ld-1167
# ("invalid r_symbolnum"), and an older `ld` from Anaconda on PATH cannot read the SDK stubs.
LINKER := /opt/homebrew/opt/lld/bin/ld64.lld
CC      = $(LLVM)/bin/clang --ld-path=$(LINKER)
WARN    = -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wno-sign-conversion -Werror
SAN     = -fsanitize=address,undefined -fno-sanitize-recover=undefined
INC     = -I$(OSSL)/include
LIBS    = -L$(OSSL)/lib -lcrypto -Wl,-rpath,$(OSSL)/lib
LIB_SRC = src/x509lite.c
ORA_SRC = src/oracle.c

all: build/fuzz_parse build/fuzz_diff build/test_corpus build/test_vectors

build:
	mkdir -p build

build/fuzz_parse: fuzz/fuzz_parse.c $(LIB_SRC) | build
	$(CC) $(WARN) -g -O1 $(SAN) -fsanitize=fuzzer $^ -o $@

build/fuzz_diff: fuzz/fuzz_diff.c $(LIB_SRC) $(ORA_SRC) | build
	$(CC) $(WARN) -g -O1 $(SAN) -fsanitize=fuzzer $(INC) $^ $(LIBS) -o $@

build/test_corpus: tests/test_corpus.c $(LIB_SRC) $(ORA_SRC) | build
	$(CC) $(WARN) -g -O1 $(SAN) $(INC) $^ $(LIBS) -o $@

build/cov_parse: fuzz/fuzz_parse.c $(LIB_SRC) | build
	$(CC) -g -O1 -fsanitize=fuzzer -fprofile-instr-generate -fcoverage-mapping $^ -o $@

clean:
	rm -rf build

.PHONY: all clean test

build/test_vectors: tests/test_vectors.c $(LIB_SRC) | build
	$(CC) $(WARN) -g -O1 $(SAN) $(INC) $^ $(LIBS) -o $@

# Regression suite: real certificates and fuzz findings must agree with OpenSSL,
# edge-case vectors must get the expected verdict.
test: build/test_corpus build/test_vectors
	build/test_corpus corpus/seeds/*.der tests/regress/*.der
	build/test_vectors tests/vectors > results/edge_vectors.md
	tail -1 results/edge_vectors.md
