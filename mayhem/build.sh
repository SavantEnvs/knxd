#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

TARGETS="busmon_decode eibnetip_packet emi_decode tpdu_apdu ini_parse bcu_image"
CONF_ARGS="--disable-systemd --disable-usb --disable-java"

# 0) Generate configure (autoreconf via upstream's bootstrap.sh; local tools only, no network).
#    Its outputs are gitignored, so a `git clean -ffdX` tree regenerates them here.
#    configure.ac takes its version from tools/version.sh, which prints the nearest git tag and
#    nothing when there is none: the savantenvs fork carries no tags (GitHub does not copy them and
#    the CI checkout has none), and git refuses a .git owned by another uid (PATCH re-run). An empty
#    version makes AC_INIT fail ("AC_INIT should be called with package and version arguments"). So
#    when it prints nothing, bootstrap runs with a `git` wrapper (gitignored dir, bootstrap only)
#    that answers version.sh's one query with a placeholder tag; every other git call passes through.
if [ ! -x configure ] || [ configure.ac -nt configure ]; then
  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*'
  if [ -n "$(./tools/version.sh 2>/dev/null || true)" ]; then
    sh bootstrap.sh
  else
    gitbin="$(command -v git || echo /usr/bin/git)"
    shim="$SRC/mayhem/build-gen/bin"
    mkdir -p "$shim"
    cat > "$shim/git" <<EOF
#!/bin/sh
if [ "\$*" = "log --format=format:%D" ]; then echo "tag: 0.0.0-mayhem"; exit 0; fi
exec "$gitbin" "\$@"
EOF
    chmod +x "$shim/git"
    PATH="$shim:$PATH" sh bootstrap.sh
  fi
  unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0
fi

# 1) Sanitized, coverage-instrumented (fuzzer-no-link) + DWARF-3 build of the libraries the harnesses link (libcommon, libeibstack),
#    out of tree in mayhem/build-fuzz (gitignored).
mkdir -p mayhem/build-fuzz
( cd mayhem/build-fuzz
  if [ ! -f config.status ] || [ ../../configure -nt config.status ]; then
    ../../configure $CONF_ARGS CC="$CC" CXX="$CXX" \
      CFLAGS="-O1 -fsanitize=fuzzer-no-link $SANITIZER_FLAGS $DEBUG_FLAGS" \
      CXXFLAGS="-O1 -fsanitize=fuzzer-no-link $SANITIZER_FLAGS $DEBUG_FLAGS" \
      LDFLAGS="$SANITIZER_FLAGS"
  fi
  make -j"$MAYHEM_JOBS" -C src/include
  make -j"$MAYHEM_JOBS" -C src/common libcommon.a
  make -j"$MAYHEM_JOBS" -C src/libserver libeibstack.a
)

# 2) Harnesses: libFuzzer binary + standalone reproducer each.
B="$SRC/mayhem/build-fuzz"
INC="-I$B -I$B/src/include -I$SRC/src/include -I$SRC/src/common -I$SRC/src/libserver -I$SRC/src/usb"
LIBS="$B/src/libserver/libeibstack.a $B/src/common/libcommon.a -lfmt -lev"
CXXSTD="-std=c++17"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"
build_harness() {  # <target> <source>
  local t="$1" src="$SRC/mayhem/harnesses/$2"
  $CXX $CXXSTD -O1 -fsanitize=fuzzer-no-link $SANITIZER_FLAGS $DEBUG_FLAGS $INC -c "$src" -o "$B/$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/$t.o" "$B/lsan_off.o" $LIBS -o "/mayhem/$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/standalone_main.o" "$B/$t.o" "$B/lsan_off.o" $LIBS -o "/mayhem/$t-standalone"
}
build_harness busmon_decode   fuzz_busmon.cpp
build_harness eibnetip_packet fuzz_eibnetip.cpp
build_harness emi_decode      fuzz_emi.cpp
build_harness tpdu_apdu       fuzz_tpdu.cpp
build_harness ini_parse       fuzz_ini.cpp
build_harness bcu_image       fuzz_bcuimage.cpp
for t in $TARGETS; do test -x "/mayhem/$t"; done

# 3) Upstream's own build with its NORMAL flags (knxd, knxtool, client library) for mayhem/test.sh,
#    out of tree in mayhem/build-test (gitignored).
mkdir -p mayhem/build-test
( cd mayhem/build-test
  if [ ! -f config.status ] || [ ../../configure -nt config.status ]; then
    env -u CFLAGS -u CXXFLAGS -u LDFLAGS ../../configure $CONF_ARGS \
      CFLAGS="-O2 $COVERAGE_FLAGS" CXXFLAGS="-O2 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS"
  fi
  make -j"$MAYHEM_JOBS"
)
# 4) LD_PRELOAD shim test.sh runs the suite's knxd under, so the suite passes with no network
#    (rlenv grades offline; see the comment in mayhem/netns_shim.c). Normal flags, not a fuzz artifact.
$CC -O2 -shared -fPIC "$SRC/mayhem/netns_shim.c" -o mayhem/build-test/netns_shim.so -ldl
