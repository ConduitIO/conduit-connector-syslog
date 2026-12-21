#!/bin/bash

# Copyright © 2026 Meroxa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Usage: scripts/fuzz.sh <package> <FuzzTarget> <fuzztime>
#
# Runs one fuzz target and fails on any real finding. It tolerates one failure
# and only after proving it: the Go fuzzing engine's shutdown race
# (golang/go#75804), where the coordinator reports its own -fuzztime deadline
# as "context deadline exceeded" after the run ends. See
# ConduitIO/conduit-connector-syslog#17.
#
# The same text could come from a real hang near the deadline, so the error is
# never accepted by elimination alone. It is tolerated only when all of these
# hold:
#   - no new file appeared under <package>/testdata/fuzz/<FuzzTarget> (the
#     race can hide a crash that is being minimized, but the input is still
#     written there);
#   - the output has no panic, failing input, hang or crash report;
#   - the only line of the target's failure is "context deadline exceeded";
#   - -fuzztime is a duration in seconds and the target ran at least that
#     long;
#   - the toolchain is one golang/go#75804 affects: before go1.26.12. The fix
#     (CL 774140) is in go1.26.12 and in every go1.27 release; on those, and on
#     any version this script cannot parse, the tolerance is off and the error
#     fails the job;
#   - a rerun of the target with an exec-count -fuzztime ($FUZZRERUN, default
#     200000x), which sets no deadline and so cannot hit the race, passes and
#     writes no new input.
# The fuzz targets also bound each input (see perInputBound in
# internal/framing), so a framer hang fails as a written input with its own
# message instead of looking like this error.
#
# GO overrides the go command (scripts/fuzz_test.sh uses it to replay outputs).

set -uo pipefail

if [ $# -ne 3 ]; then
	echo "usage: $0 <package> <FuzzTarget> <fuzztime>" >&2
	exit 2
fi
pkg=$1
target=$2
fuzztime=$3
rerun=${FUZZRERUN:-200000x}
GO=${GO:-go}

corpus="${pkg#./}/testdata/fuzz/${target}"
list_corpus() {
	if [ -d "$corpus" ]; then
		find "$corpus" -type f | LC_ALL=C sort
	fi
}

out=$(mktemp)
trap 'rm -f "$out"' EXIT

# run_target <fuzztime>: runs the target, sets rc, and exits 1 if the run wrote
# a new input under testdata/fuzz, whatever go test returned.
run_target() {
	local before new
	before=$(list_corpus)
	"$GO" test "$pkg" -run '^$' -fuzz "^${target}\$" -fuzztime "$1" 2>&1 | tee "$out"
	rc=${PIPESTATUS[0]}
	new=$(comm -13 <(printf '%s\n' "$before") <(list_corpus) | sed '/^$/d')
	if [ -n "$new" ]; then
		echo "fuzz.sh: ${target} wrote a new input under ${corpus}:" >&2
		echo "$new" >&2
		exit 1
	fi
}

# affected_go <version>: true for a toolchain golang/go#75804 affects (go1.18
# through go1.26.11). False for go1.26.12 and later, and for anything else.
affected_go() {
	[[ "$1" =~ ^go1\.([0-9]+)(\.([0-9]+))?$ ]] || return 1
	local minor=${BASH_REMATCH[1]} patch=${BASH_REMATCH[3]:-0}
	[ "$minor" -lt 26 ] || { [ "$minor" -eq 26 ] && [ "$patch" -lt 12 ]; }
}

run_target "$fuzztime"
if [ "$rc" -eq 0 ]; then
	exit 0
fi

# rc != 0 and no new input. Decide whether this can be the engine's shutdown race.
if grep -Eq 'panic:|Failing input written|fuzzing process hung|terminated unexpectedly|fuzz: minimizing|testdata/fuzz/' "$out"; then
	exit "$rc"
fi

# The body of the failure: the lines after "--- FAIL: <target> (Ns)" up to the
# first line that is not indented.
fail_line=$(grep -E "^--- FAIL: ${target} \([0-9.]+s\)\$" "$out")
if [ "$(printf '%s\n' "$fail_line" | sed '/^$/d' | wc -l | tr -d ' ')" != 1 ]; then
	exit "$rc"
fi
body=$(awk -v t="--- FAIL: ${target} (" '
	index($0, t) == 1 { in_body = 1; next }
	in_body && /^[ \t]/ { print; next }
	in_body { exit }
' "$out")
if [ "$body" != "    context deadline exceeded" ]; then
	exit "$rc"
fi

# The deadline must be the -fuzztime one: a duration in seconds, reached.
if ! [[ "$fuzztime" =~ ^([0-9]+)s$ ]]; then
	exit "$rc"
fi
want=${BASH_REMATCH[1]}
ran=$(printf '%s\n' "$fail_line" | sed -E 's/.*\(([0-9]+)(\.[0-9]+)?s\)$/\1/')
if [ "$ran" -lt "$want" ]; then
	exit "$rc"
fi

goversion=$("$GO" env GOVERSION 2>/dev/null)
if ! affected_go "$goversion"; then
	echo "fuzz.sh: ${target} failed with \"context deadline exceeded\" on ${goversion:-an unknown Go version}, which has the golang/go#75804 fix: not the engine race, treat it as a hang" >&2
	exit "$rc"
fi

echo "fuzz.sh: ${target}: \"context deadline exceeded\" on ${goversion} may be golang/go#75804; rerunning with -fuzztime ${rerun}, which has no deadline" >&2
first_rc=$rc
run_target "$rerun"
if [ "$rc" -ne 0 ]; then
	echo "fuzz.sh: ${target}: the exec-count rerun failed too: not the engine race" >&2
	exit "$rc"
fi

msg="${target}: ignored \"context deadline exceeded\" (exit ${first_rc}) after ${fuzztime} on ${goversion} with no failing input; the -fuzztime ${rerun} rerun passed (golang/go#75804, ConduitIO/conduit-connector-syslog#17)"
echo "fuzz.sh: $msg" >&2
if [ -n "${GITHUB_ACTIONS:-}" ]; then
	echo "::warning::$msg"
fi
exit 0
