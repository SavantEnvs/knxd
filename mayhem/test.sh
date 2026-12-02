#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# knxd's own integration suite (test/integration: KNXnet/IP tunnelling over UDP and TCP, driven
# against a real knxd built by build.sh in mayhem/build-test). It asserts protocol replies byte by
# byte. Tests marked `multicast` need a network namespace (sudo/netns), so they are deselected.
# --maxfail=5: a broken knxd makes every test wait out its startup timeout; stop early instead.
B="$SRC/mayhem/build-test"
if [ ! -x "$B/src/server/knxd" ]; then
  echo "mayhem/test.sh: $B/src/server/knxd missing; run mayhem/build.sh first" >&2
  emit_ctrf "pytest" 0 1 0
  exit 1
fi
SHIM="$B/netns_shim.so"
[ -f "$SHIM" ] || { echo "mayhem/test.sh: $SHIM missing; run mayhem/build.sh first" >&2; emit_ctrf "pytest" 0 1 0; exit 1; }
J="$(mktemp -d)"
# The shim lets knxd's KNXnet/IP server start without a network (offline grading); it is appended
# to any LD_PRELOAD already set rather than replacing it.
LD_PRELOAD="$SHIM${LD_PRELOAD:+:$LD_PRELOAD}" \
PYTHONPATH="/opt/toolchains/deps/anyio-4.12.0/lib/python" \
KNXD_BUILD_ROOT="$B" PYTHONDONTWRITEBYTECODE=1 \
  python3 -m pytest -p no:cacheprovider -q -m "not multicast" --maxfail=5 \
    --junitxml="$J/junit.xml" "$SRC/test/integration"
rc=$?
if [ ! -s "$J/junit.xml" ]; then
  echo "mayhem/test.sh: pytest produced no report (exit $rc)" >&2
  emit_ctrf "pytest" 0 1 0
  exit 1
fi
read -r tests failures errors skipped < <(python3 -I - "$J/junit.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
r = ET.parse(sys.argv[1]).getroot()
s = r if r.tag == "testsuite" else r.find("testsuite")
print(s.get("tests", 0), s.get("failures", 0), s.get("errors", 0), s.get("skipped", 0))
PY
)
rm -rf "$J"
failed=$(( failures + errors ))
passed=$(( tests - failed - skipped ))
# pytest failing without a counted failure (e.g. collection error) is still a failure
[ "$rc" -ne 0 ] && [ "$failed" -eq 0 ] && failed=1
[ "$passed" -gt 0 ] || { [ "$failed" -gt 0 ] || failed=1; }
emit_ctrf "pytest" "$passed" "$failed" "$skipped"
