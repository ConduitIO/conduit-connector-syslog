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

# Tests scripts/fuzz.sh against replayed `go test -fuzz` outputs: the engine's
# shutdown error passes, every real finding fails. Run by `make fuzz`.

set -uo pipefail

script="$(cd "$(dirname "$0")" && pwd)/fuzz.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work" || exit 1

# The stub go command prints $STUB_OUT, writes $STUB_WRITE if set (as the
# engine does with a crasher) and exits with $STUB_RC.
cat > stub-go <<'EOF'
#!/bin/bash
printf '%s\n' "$STUB_OUT"
if [ -n "${STUB_WRITE:-}" ]; then
	mkdir -p "$(dirname "$STUB_WRITE")" && echo 'go test fuzz v1' > "$STUB_WRITE"
fi
exit "$STUB_RC"
EOF
chmod +x stub-go

failed=0
# check <name> <want rc: 0 or nonzero> <fuzztime> <rc> <output> [file to write]
check() {
	local name=$1 want=$2 fuzztime=$3
	rm -rf p
	mkdir -p p
	STUB_RC=$4 STUB_OUT=$5 STUB_WRITE=${6:-} GO=./stub-go "$script" ./p FuzzX "$fuzztime" >/dev/null 2>&1
	local got=$?
	if { [ "$want" = 0 ] && [ "$got" -ne 0 ]; } || { [ "$want" != 0 ] && [ "$got" -eq 0 ]; }; then
		echo "FAIL: $name: exit $got, want $want"
		failed=1
	else
		echo "ok:   $name"
	fi
}

progress='fuzz: elapsed: 30s, execs: 3835322 (0/sec), new interesting: 24 (total: 26)'
deadline="$progress
--- FAIL: FuzzX (30.10s)
    context deadline exceeded
FAIL
FAIL	example.com/p	30.100s"

check "clean run" 0 30s 0 "$progress
PASS"
check "engine shutdown error (#17)" 0 30s 1 "$deadline"
check "shutdown error hiding a crasher being minimized" nonzero 30s 1 "$deadline" p/testdata/fuzz/FuzzX/0123abcd
check "new input on a passing run" nonzero 30s 0 "$progress
PASS" p/testdata/fuzz/FuzzX/0123abcd
check "failing input" nonzero 30s 1 "--- FAIL: FuzzX (2.01s)
    --- FAIL: FuzzX (0.00s)
        x_test.go:10: boom

    Failing input written to testdata/fuzz/FuzzX/0123abcd
    To re-run:
    go test -run=FuzzX/0123abcd
FAIL"
check "panic" nonzero 30s 2 "panic: runtime error: index out of range
goroutine 1 [running]:"
check "hung input" nonzero 30s 1 "--- FAIL: FuzzX (40.00s)
    fuzzing process hung or terminated unexpectedly: exit status 2
FAIL"
check "deadline before -fuzztime ended" nonzero 30s 1 "--- FAIL: FuzzX (12.00s)
    context deadline exceeded
FAIL"
check "deadline with an exec count" nonzero 1000x 1 "--- FAIL: FuzzX (30.10s)
    context deadline exceeded
FAIL"
check "deadline plus another failure line" nonzero 30s 1 "--- FAIL: FuzzX (30.10s)
    context deadline exceeded
    x_test.go:10: boom
FAIL"
check "build failure" nonzero 30s 1 "# example.com/p
./x.go:3:1: syntax error
FAIL	example.com/p [build failed]"

exit $failed
