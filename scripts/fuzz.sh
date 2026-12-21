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
# Runs one fuzz target and fails on any real finding. It tolerates exactly one
# failure: the Go fuzzing engine's shutdown race (golang/go#75804, fixed in
# go1.26.12 and go1.27), where the coordinator reports its own -fuzztime
# deadline as "context deadline exceeded" after the run ends. See
# ConduitIO/conduit-connector-syslog#17.
#
# The failure is tolerated only when all of these hold, so a real crasher
# still fails the job:
#   - no new file appeared under <package>/testdata/fuzz/<FuzzTarget> (the
#     race can hide a crash that is being minimized, but the input is still
#     written there);
#   - the output has no panic, failing input, hang or crash report;
#   - the only line of the target's failure is "context deadline exceeded";
#   - -fuzztime is a duration in seconds and the target ran at least that
#     long (an exec count such as 1000x sets no deadline, so the error cannot
#     come from it).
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
GO=${GO:-go}

corpus="${pkg#./}/testdata/fuzz/${target}"
list_corpus() {
	if [ -d "$corpus" ]; then
		find "$corpus" -type f | LC_ALL=C sort
	fi
}

before=$(list_corpus)
out=$(mktemp)
trap 'rm -f "$out"' EXIT

"$GO" test "$pkg" -run '^$' -fuzz "^${target}\$" -fuzztime "$fuzztime" 2>&1 | tee "$out"
rc=${PIPESTATUS[0]}

new=$(comm -13 <(printf '%s\n' "$before") <(list_corpus) | sed '/^$/d')
if [ -n "$new" ]; then
	echo "fuzz.sh: ${target} wrote a new input under ${corpus}:" >&2
	echo "$new" >&2
	exit 1
fi
if [ "$rc" -eq 0 ]; then
	exit 0
fi

# rc != 0 and no new input. Decide whether this is the engine's shutdown race.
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

msg="${target}: ignored the Go fuzzing engine's shutdown error \"context deadline exceeded\" after ${fuzztime} with no failing input (golang/go#75804, ConduitIO/conduit-connector-syslog#17)"
echo "fuzz.sh: $msg" >&2
if [ -n "${GITHUB_ACTIONS:-}" ]; then
	echo "::warning::$msg"
fi
exit 0
