#!/usr/bin/env bash
# mayhem/build.sh — builds binn (sanitized) + the four fuzz harnesses + their -standalone reproducers,
# and the upstream unit-test runner with NORMAL flags. Runs in /mayhem as `mayhem`; idempotent, offline.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

OUT=/mayhem
B=$SRC/mayhem/obj           # gitignored build dir
mkdir -p "$B"

# 1) the project itself, sanitized, with DWARF 3
# binn.o is the library linked into the libFuzzer harnesses: it needs SanCov (fuzzer-no-link) so the
# fuzzed code reports coverage; binn_plain.o (no SanCov) goes into the -standalone reproducers.
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link -c src/binn.c -o "$B/binn.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -c src/binn.c -o "$B/binn_plain.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

# 2) harnesses. Upstream's two #include ../src/binn.c themselves (compiled sanitized here);
#    ours link the sanitized binn.o.
#    Upstream's fuzz_encoder.c reads multi-byte values via `*(int*)buf->ptr` at arbitrary offsets (harness
#    misalignment, not a library bug), so the alignment check is relaxed for those two TUs only.
RELAX="-fno-sanitize=alignment"
for h in fuzz_decoder fuzz_encoder; do
  $CC $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS -O1 $LIB_FUZZING_ENGINE fuzzing/$h.c "$B/lsan_off.o" -o $OUT/$h
  $CC $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS -O1 fuzzing/$h.c "$B/standalone_main.o" "$B/lsan_off.o" -o $OUT/$h-standalone
done
for h in fuzz_open fuzz_lookup; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $LIB_FUZZING_ENGINE mayhem/$h.c "$B/binn.o" "$B/lsan_off.o" -o $OUT/$h
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 mayhem/$h.c "$B/standalone_main.o" "$B/binn_plain.o" "$B/lsan_off.o" -o $OUT/$h-standalone
done

# 3) upstream unit tests, NORMAL flags (as upstream's `make test`), for mayhem/test.sh
$CC -g -DDEBUG $COVERAGE_FLAGS -o "$B/test_binn" test/test_binn.c test/test_binn2.c src/binn.c -lm
